//! Async HTTP/1 connection driver: timed head reads, body pumping, streamed responses.

use std::fmt;
use std::io;
use std::time::Duration;

use anvil_message::Reject;
use bytes::{Buf, BufMut, Bytes, BytesMut};
use http::{HeaderMap, StatusCode};
use http_body::Body;
use http_body_util::BodyExt;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::time::{Instant, timeout, timeout_at};

use crate::body::{BodySender, BoxError};
use crate::chunked::{Chunk, ChunkedDecoder};
use crate::head::{BodyFraming, HeadError, HeadLimits, RequestHead, parse_head};
use crate::response::{LAST_CHUNK, ResponseFraming, encode_chunk, encode_head};

const READ_CHUNK: usize = 16 * 1024;

#[derive(Debug, Clone, Copy)]
pub struct ConnLimits {
    pub head: HeadLimits,
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub body_timeout: Duration,
}

#[derive(Debug)]
pub enum ConnError {
    Reject(Reject),
    /// Bytes arrived but the head did not finish: the caller answers 408.
    HeaderTimeout,
    BodyTimeout,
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
}

impl<IO: AsyncRead + AsyncWrite + Unpin + Send> H1Conn<IO> {
    pub fn new(io: IO, limits: ConnLimits) -> Self {
        Self {
            io,
            buf: BytesMut::new(),
            limits,
            parse_attempts: 0,
        }
    }

    /// How many times `parse_head` has run. Pins the no-rescan rule in tests.
    #[doc(hidden)]
    pub fn head_parse_attempts(&self) -> u64 {
        self.parse_attempts
    }

    /// Waits up to `idle_timeout` for the first byte (`None` on clean EOF or idle timeout),
    /// then up to `header_timeout` for the whole head.
    ///
    /// `parse_head` rescans the buffer, so it runs again only when the newly read bytes hold
    /// a CR or LF, or the buffer reached `max_header_bytes` (so 431 still fires). A head
    /// trickled one byte at a time therefore costs linear work.
    pub async fn next_request(&mut self) -> Result<Option<RequestHead>, ConnError> {
        let mut deadline = None;
        let mut should_parse = !self.buf.is_empty();
        if should_parse {
            deadline = Some(Instant::now() + self.limits.header_timeout);
        }
        loop {
            if should_parse {
                self.parse_attempts += 1;
                match parse_head(&self.buf, &self.limits.head) {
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
        match framing {
            BodyFraming::None => Ok(()),
            BodyFraming::Length(len) => {
                let mut remaining = len;
                while remaining > 0 {
                    if self.buf.is_empty() {
                        self.fill(tx).await?;
                    }
                    let take = self
                        .buf
                        .len()
                        .min(usize::try_from(remaining).unwrap_or(usize::MAX));
                    let data = self.buf.split_to(take).freeze();
                    remaining -= take as u64;
                    tx.send_data(data)
                        .await
                        .map_err(|_| ConnError::BodyAbandoned)?;
                }
                Ok(())
            }
            BodyFraming::Chunked => {
                let mut decoder = ChunkedDecoder::new(self.limits.head.max_body);
                loop {
                    match decoder.decode(&mut self.buf).map_err(ConnError::Reject)? {
                        Chunk::Data(data) => tx
                            .send_data(data)
                            .await
                            .map_err(|_| ConnError::BodyAbandoned)?,
                        Chunk::NeedMore => self.fill(tx).await?,
                        Chunk::End => return Ok(()),
                    }
                }
            }
        }
    }

    /// One bounded read of body bytes; stops early if the receiver is dropped.
    async fn fill(&mut self, tx: &BodySender) -> Result<(), ConnError> {
        self.buf.reserve(READ_CHUNK);
        let read = self.io.read_buf(&mut self.buf);
        let n = tokio::select! {
            () = tx.closed() => return Err(ConnError::BodyAbandoned),
            r = timeout(self.limits.body_timeout, read) => match r {
                Ok(r) => r?,
                Err(_) => return Err(ConnError::BodyTimeout),
            },
        };
        if n == 0 {
            return Err(io::Error::from(io::ErrorKind::UnexpectedEof).into());
        }
        Ok(())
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
