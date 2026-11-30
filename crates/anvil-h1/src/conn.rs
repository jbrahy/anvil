//! Async HTTP/1 connection driver: timed head reads, body pumping, streamed responses.

use std::fmt;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;

use anvil_message::Reject;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, StatusCode};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::time::{Instant, timeout, timeout_at};

use crate::body::{BodySender, BoxError};
use crate::chunked::{Chunk, ChunkedDecoder};
use crate::head::{
    BodyFraming, HeadError, HeadLimits, HeadScan, RequestHead, request_line_version,
};
use crate::response::{
    LAST_CHUNK, ResponseFraming, encode_chunk, encode_head, encode_switching_head,
};

const READ_CHUNK: usize = 16 * 1024;
/// Lingering close: stop discarding client bytes after this long or this many bytes.
const LINGER_TIME: Duration = Duration::from_secs(2);
const LINGER_BYTES: usize = 256 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    pub head: HeadLimits,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub body_timeout: Duration,
    /// Minimum average body rate in bytes per second; 0 disables the rule.
    pub body_min_rate: u64,
    /// How long a body may run before `body_min_rate` is enforced.
    pub body_rate_grace: Duration,
}

#[derive(Debug)]
pub enum ConnError {
    Reject(Reject),
    /// Bytes arrived but the head did not finish: the caller answers 408.
    HeaderTimeout,
    BodyTimeout,
    /// The body arrived slower than `body_min_rate` after the grace period: the caller
    /// answers 408.
    BodyTooSlow,
    /// The body receiver was dropped; the connection must close.
    BodyAbandoned,
    /// The response body disagreed with its framing or failed; the connection must close.
    UpstreamBody,
    Io(io::Error),
}

impl fmt::Display for ConnError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Reject(r) => write!(f, "request rejected: {}", r.reason),
            Self::HeaderTimeout => f.write_str("request head timed out"),
            Self::BodyTimeout => f.write_str("body transfer timed out"),
            Self::BodyTooSlow => f.write_str("body below the minimum rate"),
            Self::BodyAbandoned => f.write_str("request body abandoned"),
            Self::UpstreamBody => f.write_str("response body invalid"),
            Self::Io(e) => write!(f, "io error: {e}"),
        }
    }
}

impl std::error::Error for ConnError {}

impl From<io::Error> for ConnError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}

pub struct H1Conn<IO> {
    io: IO,
    /// Bytes read but not yet consumed; after a body, whatever is left is the next request.
    buf: BytesMut,
    limits: ConnLimits,
    parse_attempts: u64,
    /// Buffer bytes the end-of-head scan has examined, over all parse attempts.
    head_scan_bytes: u64,
    /// The client closed its write side: nothing more can arrive.
    peer_eof: bool,
    /// When set and true, every response head written says `Connection: close`.
    closing: Option<Arc<AtomicBool>>,
    /// A response head written so far said `Connection: close`.
    announced_close: bool,
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send> H1Conn<IO> {
    pub fn new(io: IO, limits: ConnLimits) -> Self {
        Self {
            io,
            buf: BytesMut::new(),
            limits,
            parse_attempts: 0,
            head_scan_bytes: 0,
            peer_eof: false,
            closing: None,
            announced_close: false,
        }
    }

    /// Once `flag` is true, every response head written says `Connection: close` (the
    /// connection is being closed after its in-flight requests).
    pub fn close_when(&mut self, flag: Arc<AtomicBool>) {
        self.closing = Some(flag);
    }

    /// Whether a response head written so far said `Connection: close`: no request may be
    /// served after it.
    pub fn announced_close(&self) -> bool {
        self.announced_close
    }

    /// Whether bytes of a next request have been read already (a pipelined or partly sent
    /// request).
    pub fn has_buffered(&self) -> bool {
        !self.buf.is_empty()
    }

    /// `close`, or the connection is closing: noted, so it is never served again.
    fn closes(&mut self, close: bool) -> bool {
        let close = close
            || self
                .closing
                .as_ref()
                .is_some_and(|f| f.load(Ordering::SeqCst));
        self.announced_close |= close;
        close
    }

    /// How many times the head has been parsed (a `HeadScan` call: a scan of the new bytes,
    /// and the full parse once the head is complete). Pins the no-reparse rule in tests.
    #[doc(hidden)]
    pub fn head_parse_attempts(&self) -> u64 {
        self.parse_attempts
    }

    /// How many buffer bytes the end-of-head scan has examined. Pins linear scan work for a
    /// trickled head in tests.
    #[doc(hidden)]
    pub fn head_scan_bytes(&self) -> u64 {
        self.head_scan_bytes
    }

    /// The version in the request line of the head that `next_request` just failed on, when
    /// the line was complete (for logging the rejection).
    pub fn failed_head_version(&self) -> Option<http::Version> {
        request_line_version(&self.buf)
    }

    /// Waits up to `idle_timeout` for the first byte (`None` on clean EOF or idle timeout),
    /// then up to `header_timeout` for the whole head.
    ///
    /// The head is parsed again only when the newly read bytes hold a CR or LF, or the
    /// buffer reached `max_header_bytes` (so 431 still fires). Each parse scans only the
    /// bytes new since the last one (`HeadScan`), so a head trickled one byte at a time
    /// costs work linear in its size.
    pub async fn next_request(&mut self) -> Result<Option<RequestHead>, ConnError> {
        // Within this call the buffer only grows, as `HeadScan` needs.
        let mut scan = HeadScan::new();
        let mut deadline = None;
        let mut should_parse = !self.buf.is_empty();
        if should_parse {
            deadline = Some(Instant::now() + self.limits.header_timeout);
        }
        loop {
            if should_parse {
                self.parse_attempts += 1;
                let examined = scan.examined();
                let parsed = scan.parse(&self.buf, &self.limits.head);
                self.head_scan_bytes += scan.examined() - examined;
                match parsed {
                    Ok((head, used)) => {
                        self.buf.advance(used);
                        return Ok(Some(head));
                    }
                    Err(HeadError::Incomplete) => {}
                    Err(HeadError::Reject(r)) => return Err(ConnError::Reject(r)),
                }
            }
            let before = self.buf.len();
            self.buf.reserve(READ_CHUNK);
            let read = self.io.read_buf(&mut self.buf);
            let n = match deadline {
                None => match timeout(self.limits.idle_timeout, read).await {
                    Ok(r) => r?,
                    Err(_) => return Ok(None),
                },
                Some(d) => match timeout_at(d, read).await {
                    Ok(r) => r?,
                    Err(_) => return Err(ConnError::HeaderTimeout),
                },
            };
            if n == 0 {
                self.peer_eof = true;
                return if before == 0 {
                    Ok(None)
                } else {
                    Err(io::Error::from(io::ErrorKind::UnexpectedEof).into())
                };
            }
            if deadline.is_none() {
                deadline = Some(Instant::now() + self.limits.header_timeout);
            }
            should_parse = self.buf.len() >= self.limits.head.max_header_bytes
                || self.buf[before..]
                    .iter()
                    .any(|b| matches!(b, b'\r' | b'\n'));
        }
    }

    pub async fn write_continue(&mut self) -> Result<(), ConnError> {
        self.write_all(b"HTTP/1.1 100 Continue\r\n\r\n").await
    }

    /// Reads the framed body into `tx`. Always call it, also for `BodyFraming::None`, so the
    /// receiver sees a clean end. On failure an error frame is queued without waiting (a
    /// full channel drops it; the caller then drops `tx`, which fails the body anyway), so
    /// the error returns promptly even when the receiver has stopped reading.
    ///
    /// The caller keeps `tx`: if this future is cancelled the body is neither ended nor
    /// failed until the caller drops the sender.
    pub async fn pump_body(
        &mut self,
        framing: BodyFraming,
        tx: &BodySender,
    ) -> Result<(), ConnError> {
        let result = self.pump_inner(framing, tx).await;
        match &result {
            Ok(()) => tx.send_end().await,
            Err(ConnError::BodyAbandoned) => {}
            Err(e) => {
                tx.try_send_error(e.to_string().into());
            }
        }
        result
    }

    async fn pump_inner(&mut self, framing: BodyFraming, tx: &BodySender) -> Result<(), ConnError> {
        let mut rate = RateClock::new(self.limits.body_min_rate, self.limits.body_rate_grace);
        match framing {
            BodyFraming::None => Ok(()),
            BodyFraming::Length(len) => {
                let mut remaining = len;
                while remaining > 0 {
                    if self.buf.is_empty() {
                        self.fill(tx, &mut rate).await?;
                    }
                    let take = self
                        .buf
                        .len()
                        .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    let data = self.buf.split_to(take).freeze();
                    remaining -= take as u64;
                    rate.send(tx, data).await?;
                }
                Ok(())
            }
            BodyFraming::Chunked => {
                let mut decoder = ChunkedDecoder::new(self.limits.head.max_body);
                loop {
                    match decoder.decode(&mut self.buf).map_err(ConnError::Reject)? {
                        Chunk::Data(data) => rate.send(tx, data).await?,
                        Chunk::NeedMore => self.fill(tx, &mut rate).await?,
                        Chunk::End => return Ok(()),
                    }
                }
            }
        }
    }

    /// One bounded read of body bytes; stops early if the receiver is dropped. The read also
    /// ends when the client would fall below the minimum rate if it sent nothing more.
    async fn fill(&mut self, tx: &BodySender, rate: &mut RateClock) -> Result<(), ConnError> {
        self.buf.reserve(READ_CHUNK);
        let read = self.io.read_buf(&mut self.buf);
        let stall_at = Instant::now() + self.limits.body_timeout;
        let (deadline, rate_bound) = match rate.deadline() {
            Some(d) if d < stall_at => (d, true),
            _ => (stall_at, false),
        };
        let n = tokio::select! {
            () = tx.closed() => return Err(ConnError::BodyAbandoned),
            r = timeout_at(deadline, read) => match r {
                Ok(r) => r?,
                Err(_) if rate_bound => return Err(ConnError::BodyTooSlow),
                Err(_) => return Err(ConnError::BodyTimeout),
            },
        };
        if n == 0 {
            self.peer_eof = true;
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        rate.received += n as u64;
        Ok(())
    }

    /// Completes when the client has gone: it closed its side or the connection failed.
    /// Bytes it sends meanwhile are read and discarded (the connection closes after the
    /// answer this waits for, so they are never needed). Cancel-safe.
    pub async fn peer_gone(&mut self) {
        if self.peer_eof {
            return;
        }
        // Small: this lives in the connection's future.
        let mut sink = [0u8; 1024];
        loop {
            match self.io.read(&mut sink).await {
                Ok(0) => {
                    self.peer_eof = true;
                    return;
                }
                Err(_) => return,
                Ok(_) => {}
            }
        }
    }

    /// Completes when the client has gone, like `peer_gone`, but keeps what it sends
    /// meanwhile for the next request. It never reads past `max_header_bytes` buffered:
    /// from then on it reads no more and never completes. Cancel-safe.
    pub async fn peer_closed(&mut self) {
        if self.peer_eof {
            return;
        }
        let mut chunk = [0u8; 1024];
        loop {
            let kept = self.buf.len();
            let room = self.limits.head.max_header_bytes.saturating_sub(kept);
            if room == 0 {
                break;
            }
            let room = room.min(chunk.len());
            match self.io.read(&mut chunk[..room]).await {
                Ok(0) => {
                    self.peer_eof = true;
                    return;
                }
                Err(_) => return,
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
        std::future::pending().await
    }

    /// Ends the connection so a response already written is not lost. Unread client bytes
    /// make the kernel answer our close with a reset, which can destroy the response in
    /// flight. So the write side is half-closed first (`shutdown`: a TCP FIN, or a TLS
    /// close_notify then FIN), then client bytes are read and discarded, and only then is
    /// the connection dropped. The whole close, shutdown included, is bounded by 2s and
    /// the drain by 256 KiB.
    pub async fn close(mut self) {
        let deadline = Instant::now() + LINGER_TIME;
        let _ = timeout_at(deadline, self.io.shutdown()).await;
        if self.peer_eof {
            return;
        }
        let mut left = LINGER_BYTES.saturating_sub(self.buf.len());
        let io = &mut self.io;
        let drain = async {
            let mut sink = [0u8; READ_CHUNK];
            while left > 0 {
                match io.read(&mut sink).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => left = left.saturating_sub(n),
                }
            }
        };
        let _ = timeout_at(deadline, drain).await;
    }

    /// Streams the response, flushing after each frame. Returns body bytes written. For
    /// `Length(n)` a body that ends short or runs long is `UpstreamBody`; so is a body error.
    /// After any error the connection must close.
    pub async fn write_response<B>(
        &mut self,
        status: StatusCode,
        headers: &HeaderMap,
        framing: ResponseFraming,
        content_length: Option<u64>,
        close: bool,
        body: B,
    ) -> Result<u64, ConnError>
    where
        B: Body<Data = Bytes>,
        B::Error: Into<BoxError>,
    {
        let close = self.closes(close);
        let mut out = BytesMut::new();
        encode_head(status, headers, framing, content_length, close, &mut out);
        self.write_all(&out).await?;
        if framing == ResponseFraming::Empty {
            return Ok(0);
        }
        let mut body = std::pin::pin!(body);
        let mut written = 0u64;
        while let Some(frame) = body.frame().await {
            let frame = frame.map_err(|_| ConnError::UpstreamBody)?;
            let Ok(data) = frame.into_data() else {
                continue;
            };
            if data.is_empty() {
                continue;
            }
            let len = data.len() as u64;
            if let ResponseFraming::Length(n) = framing
                && written.saturating_add(len) > n
            {
                return Err(ConnError::UpstreamBody);
            }
            if framing == ResponseFraming::Chunked {
                out.clear();
                encode_chunk(&data, &mut out);
                self.write_all(&out).await?;
            } else {
                self.write_all(&data).await?;
            }
            written += len;
        }
        match framing {
            ResponseFraming::Length(n) if written != n => return Err(ConnError::UpstreamBody),
            ResponseFraming::Chunked => self.write_all(LAST_CHUNK).await?,
            _ => {}
        }
        Ok(written)
    }

    /// The 101 head, with `headers` as the switch needs them (see
    /// `encode_switching_head`). No `Connection: close` is added, closing or not: what
    /// follows is the new protocol, on `raw`.
    pub async fn write_switching(&mut self, headers: &HeaderMap) -> Result<(), ConnError> {
        let mut out = BytesMut::new();
        encode_switching_head(headers, &mut out);
        self.write_all(&out).await
    }

    /// The client stream after a 101: first the bytes already read past the request head,
    /// then the connection itself. No further request may be read from this connection.
    pub fn raw(&mut self) -> Raw<'_, IO> {
        Raw {
            buf: &mut self.buf,
            io: &mut self.io,
        }
    }

    /// An empty-body response with `Content-Length: 0` and `Connection: close`.
    pub async fn write_error(&mut self, status: StatusCode) -> Result<(), ConnError> {
        let mut out = BytesMut::new();
        encode_head(
            status,
            &HeaderMap::new(),
            ResponseFraming::Length(0),
            None,
            true,
            &mut out,
        );
        self.write_all(&out).await
    }

    /// A complete response generated by anvil itself. Returns body bytes written.
    pub async fn write_local(
        &mut self,
        status: StatusCode,
        headers: &HeaderMap,
        body: Bytes,
        close: bool,
    ) -> Result<u64, ConnError> {
        let len = body.len() as u64;
        let close = self.closes(close);
        let mut out = BytesMut::new();
        encode_head(
            status,
            headers,
            ResponseFraming::Length(len),
            None,
            close,
            &mut out,
        );
        out.put_slice(&body);
        self.write_all(&out).await?;
        Ok(len)
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), ConnError> {
        let io = &mut self.io;
        let op = async {
            io.write_all(data).await?;
            io.flush().await
        };
        match timeout(self.limits.body_timeout, op).await {
            Ok(r) => Ok(r?),
            Err(_) => Err(ConnError::BodyTimeout),
        }
    }
}

/// A connection as a plain byte stream (`H1Conn::raw`).
pub struct Raw<'a, IO> {
    buf: &'a mut BytesMut,
    io: &'a mut IO,
}

impl<IO: AsyncRead + Unpin> AsyncRead for Raw<'_, IO> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.buf.is_empty() {
            return Pin::new(&mut *this.io).poll_read(cx, out);
        }
        let n = this.buf.len().min(out.remaining());
        out.put_slice(&this.buf.split_to(n));
        Poll::Ready(Ok(()))
    }
}

impl<IO: AsyncWrite + Unpin> AsyncWrite for Raw<'_, IO> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut *self.get_mut().io).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().io).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut *self.get_mut().io).poll_shutdown(cx)
    }
}

/// The minimum-rate rule, shared by the HTTP/1 and HTTP/2 drivers: the instant at which a
/// body that has delivered `received` bytes since `start` falls below `min_rate` bytes per
/// second if nothing more arrives, never before `grace` has passed. `blocked` is time not
/// charged to the client (spent waiting on the receiving side). `None` when `min_rate` is 0.
pub fn rate_deadline(
    min_rate: u64,
    grace: Duration,
    start: Instant,
    blocked: Duration,
    received: u64,
) -> Option<Instant> {
    if min_rate == 0 {
        return None;
    }
    let earned =
        Duration::try_from_secs_f64(received as f64 / min_rate as f64).unwrap_or(Duration::MAX);
    let after = grace.max(earned);
    start.checked_add(blocked)?.checked_add(after)
}

/// Tracks the minimum-rate rule for one body. Time spent handing data to a slow receiver is
/// not the client's, so it is excluded from the elapsed time.
struct RateClock {
    min_rate: u64,
    grace: Duration,
    start: Instant,
    blocked: Duration,
    received: u64,
}

impl RateClock {
    fn new(min_rate: u64, grace: Duration) -> Self {
        Self {
            min_rate,
            grace,
            start: Instant::now(),
            blocked: Duration::ZERO,
            received: 0,
        }
    }

    /// The instant at which the client, sending nothing more, is below the minimum rate
    /// (never before the grace period ends). `None` when the rule is off.
    fn deadline(&self) -> Option<Instant> {
        rate_deadline(
            self.min_rate,
            self.grace,
            self.start,
            self.blocked,
            self.received,
        )
    }

    async fn send(&mut self, tx: &BodySender, data: Bytes) -> Result<(), ConnError> {
        let t = Instant::now();
        let r = tx
            .send_data(data)
            .await
            .map_err(|_| ConnError::BodyAbandoned);
        self.blocked += t.elapsed();
        r
    }
}
