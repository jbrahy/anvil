//! The connector behind every upstream client. It is the one place a server is chosen
//! and the one place anything is dialed: the address always comes from the configured
//! `servers` (a hostname with `dns_ttl` through the cache in `dns.rs`), never from the
//! request.
//!
//! The URI hyper-util hands to `call` is only a pool key. For TLS upstreams its host is
//! the SNI name, so hyper-util pools connections per SNI; for cleartext upstreams it is
//! a fixed per-upstream key. Its port is `1 + the index` of the server `Upstreams::send`
//! chose, so each server has its own pool entries: a down server is simply not chosen and
//! the pooled connections of the others are untouched. Round-robin is per request.

use crate::health::{Open, ServerState};
use crate::upstream::{BoxError, ProxyError};
use anvil_capacity::Held;
use anvil_limiter::Limiter;
use http::Uri;
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::task::{Context, Poll};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tower_service::Service;

/// How to name the server in the handshake.
#[derive(Clone)]
pub(crate) enum Sni {
    /// The URI host: the request Host chosen by `Upstreams::send`.
    FromUri,
    /// A fixed name from config.
    Fixed(ServerName<'static>),
}

#[derive(Clone)]
pub(crate) struct UpstreamConnector {
    servers: Arc<[Arc<ServerState>]>,
    connect_timeout: Duration,
    /// The upstream's limiter: its connection cap (read on every dial, so a reload's
    /// value holds at once), and it is told of every dial.
    limiter: Arc<Limiter>,
    /// Live connections to the upstream, capped at the limiter's connection cap so
    /// client-chosen pool keys cannot pile up connections without bound. Shared with the
    /// connectors a reload builds for the same upstream: a connection opened before it
    /// still counts.
    live: Arc<AtomicUsize>,
    /// `None` is cleartext.
    tls: Option<(TlsConnector, Sni)>,
    /// Whether a connection carries one request and nothing else (`send_once`). Such a
    /// connection looks for an answer head that states its end twice (see `HeadCheck`)
    /// and says what it found in the response (`AnswerEnd`), and it is closed with a
    /// reset (see `Checked`). Off for the pooled client.
    single_use: bool,
}

impl UpstreamConnector {
    pub(crate) fn new(
        servers: Vec<Arc<ServerState>>,
        connect_timeout: Duration,
        limiter: Arc<Limiter>,
        live: Arc<AtomicUsize>,
        tls: Option<(TlsConnector, Sni)>,
    ) -> Self {
        Self {
            servers: servers.into(),
            connect_timeout,
            limiter,
            live,
            tls,
            single_use: false,
        }
    }

    /// This connector, for connections that carry one request and whose response says
    /// whether its head had both a `Content-Length` and a `Transfer-Encoding`
    /// (`AnswerEnd`). They are counted in `live`, apart from the pooled connections, under
    /// the same cap, and each is closed with a reset.
    pub(crate) fn single_use(mut self, live: Arc<AtomicUsize>) -> Self {
        self.single_use = true;
        self.live = live;
        self
    }

    /// The server a pool key names: `Upstreams::send` puts `1 + index` in the URI port.
    /// Nothing is dialed for a server that went down since it was chosen, or for an
    /// index that names no server.
    fn server_for(&self, uri: &Uri) -> Result<Arc<ServerState>, ProxyError> {
        let server = uri
            .port_u16()
            .and_then(|p| usize::from(p).checked_sub(1))
            .and_then(|i| self.servers.get(i))
            .ok_or(ProxyError::Connect)?;
        if server.is_up() {
            Ok(server.clone())
        } else {
            Err(ProxyError::NoServer)
        }
    }
}

/// Whether a failed TCP connect says something about the server. Errors on anvil's side
/// (out of file descriptors or ports, no buffers) must not take a healthy server down.
fn points_at_server(e: &io::Error) -> bool {
    use io::ErrorKind::*;
    matches!(
        e.kind(),
        ConnectionRefused | TimedOut | HostUnreachable | NetworkUnreachable | ConnectionReset
    )
}

/// The server name for a URI host. A bracketed or bare IP literal becomes an IP name (no
/// SNI is sent for it, RFC 6066); anything else must be a valid DNS name for rustls.
pub(crate) fn server_name(uri_host: &str) -> Result<ServerName<'static>, BoxError> {
    let h = uri_host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(uri_host);
    ServerName::try_from(h.to_owned())
        .map_err(|_| format!("{h:?} is not a valid server name").into())
}

impl Service<Uri> for UpstreamConnector {
    type Response = Conn;
    type Error = BoxError;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, BoxError>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let this = self.clone();
        Box::pin(async move {
            // A server that went down after `send` chose it: answer at once, without
            // dialing or taking a permit.
            let server = this.server_for(&uri)?;
            // Held by the returned `Conn`, so it is released when the connection is
            // dropped. Never waits: a full upstream is a fast 502.
            let cap = this.limiter.connection_cap();
            let permit = Permit::take(&this.live, cap).ok_or(ProxyError::Limit)?;
            let name = match &this.tls {
                None => None,
                Some((_, Sni::Fixed(n))) => Some(n.clone()),
                Some((_, Sni::FromUri)) => Some(server_name(uri.host().unwrap_or_default())?),
            };
            // The limiter is told now and when this scope ends, however it ends: a
            // request in flight across a dial gives no latency sample.
            let _dialing = Dialing::start(&this.limiter);
            // Only a failed or timed-out TCP connect counts against the server; a TLS
            // failure is a certificate or protocol problem, not a dead server. The
            // timeout bounds TCP and handshake together.
            let started = tokio::time::Instant::now();
            let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
            let tcp = match tokio::time::timeout(this.connect_timeout, server.dial()).await {
                Ok(Ok(t)) => {
                    server.connect_succeeded();
                    if this.single_use {
                        // Reset when it is dropped (see `Checked`). Set before a byte
                        // is sent; a connection that cannot have it is not used.
                        t.set_zero_linger()?;
                    }
                    t
                }
                Ok(Err(e)) => {
                    if points_at_server(&e) {
                        server.connect_failed();
                    }
                    return Err(e.into());
                }
                Err(_) => {
                    server.connect_failed();
                    return Err(timed_out().into());
                }
            };
            // Counted from the connect, so a failed handshake below gives it back.
            let held = Held::new();
            let stream = match (&this.tls, name) {
                (Some((c, _)), Some(name)) => {
                    let left = this.connect_timeout.saturating_sub(started.elapsed());
                    let tls = tokio::time::timeout(left, c.connect(name, tcp))
                        .await
                        .map_err(|_| timed_out())??;
                    Stream::Tls(Box::new(tls))
                }
                _ => Stream::Plain(tcp),
            };
            let open = Open::new(&server.operator);
            let check = this
                .single_use
                .then(|| (HeadCheck::default(), AnswerEnd::default()));
            let stream = Checked { stream, check };
            Ok(Conn(TokioIo::new(stream), permit, open, held))
        })
    }
}

/// A connection to a server, cleartext or TLS.
pub enum Stream {
    Plain(TcpStream),
    Tls(Box<tokio_rustls::client::TlsStream<TcpStream>>),
}

impl AsyncRead for Stream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            Stream::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for Stream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_write(cx, buf),
            Stream::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_flush(cx),
            Stream::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            Stream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            Stream::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Whether the head of the answer on a `send_once` connection stated its end twice: with
/// a `Content-Length` and a `Transfer-Encoding` (RFC 9112 section 6.3). `send_once` puts
/// one in the extensions of every response. It is set before the response is returned:
/// the head's bytes pass the check on their way to the HTTP client.
#[derive(Clone, Default)]
pub struct AnswerEnd(Arc<std::sync::atomic::AtomicBool>);

impl AnswerEnd {
    pub fn stated_twice(&self) -> bool {
        self.0.load(Ordering::SeqCst)
    }
}

/// A `Stream` whose answer heads are read by a `HeadCheck` on their way to the HTTP
/// client, when it has one: then it is a `send_once` connection.
///
/// A `send_once` connection is closed with a reset, never with the ordinary exchange. It
/// is used once, so anvil closes one per request, and it closes first whenever the
/// request is given up (its client left, the time ran out, the answer was refused) or
/// the server keeps connections open. A socket closed first in the ordinary way keeps
/// its local port for the TCP wait time, 30 to 60 s; a client that is not logged in
/// could use up the ports towards the server that way, and every request after that
/// would fail to connect. So the socket has zero linger, set at the dial: when it is
/// dropped it is reset and gone. And the shutdown the HTTP client asks for before it
/// drops a connection does nothing here. A real shutdown sends a FIN; a server that
/// answers it with its own FIN before the drop puts the socket into the wait all the
/// same (measured on Linux: 66 of 40000 connections were left waiting with the shutdown
/// in place, none without it). Nothing unsent is lost for a request that was answered,
/// since the server has read it; an abandoned request is abandoned.
///
/// The cost: the server sees a reset where it would see a close, a TLS server gets no
/// close notice, and the wait that guards a port pair against segments of the old
/// connection is given up (sequence numbers make a false match very unlikely, and TLS
/// rules it out).
pub(crate) struct Checked {
    stream: Stream,
    check: Option<(HeadCheck, AnswerEnd)>,
}

impl AsyncRead for Checked {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let read = Pin::new(&mut this.stream).poll_read(cx, buf);
        if let (Poll::Ready(Ok(())), Some((check, end))) = (&read, &mut this.check)
            && check.stated_twice(&buf.filled()[before..])
        {
            end.0.store(true, Ordering::SeqCst);
        }
        read
    }
}

impl AsyncWrite for Checked {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.get_mut().stream).poll_write(cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.check.is_some() {
            // A `send_once` connection is not shut down: the drop resets it (see
            // `Checked`).
            return Poll::Ready(Ok(()));
        }
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

/// Finds an answer head that has both a `Content-Length` and a `Transfer-Encoding`
/// field, in the bytes of a connection that carries one request.
///
/// Such an answer states its end twice (RFC 9112 section 6.3: it "ought to be handled as
/// an error"). The HTTP client reads it by the coding and removes the length before
/// anyone can see that it was there, so the only place to notice is the bytes themselves.
/// What is found is reported in the response (`AnswerEnd`); the read itself goes on.
///
/// This is not a parser and decides nothing else: the HTTP client still parses the
/// head, and refuses what it refuses. It follows lines (ended by LF, as the client's
/// parser takes them), looks at each field name (the bytes before the first `:`) of
/// every head up to the end of the first one that is not interim (1xx), and then stops
/// for good: body bytes are never looked at. It keeps a fixed 18 bytes of state.
#[derive(Default)]
pub(crate) struct HeadCheck {
    /// The final head has ended: nothing more is looked at.
    done: bool,
    /// The line being read is the head's first, the status line.
    in_head: bool,
    /// The status line's status starts with `1`.
    interim: bool,
    /// On the status line: bytes seen since its first space, capped at 1.
    after_space: Option<u8>,
    /// The start of the line being read, as far as it can still be a field name.
    name: [u8; HeadCheck::LONGEST],
    /// Bytes of the line so far, capped at `LONGEST + 1`; and whether its `:` was seen.
    len: usize,
    named: bool,
    length: bool,
    coding: bool,
}

impl HeadCheck {
    /// `transfer-encoding`, the longer of the two names.
    const LONGEST: usize = 17;

    /// Takes the bytes just read. True once a head has both fields.
    pub(crate) fn stated_twice(&mut self, bytes: &[u8]) -> bool {
        for &b in bytes {
            if self.done {
                return false;
            }
            if self.byte(b) {
                return true;
            }
        }
        false
    }

    fn byte(&mut self, b: u8) -> bool {
        if b != b'\n' {
            self.in_line(b);
            return false;
        }
        // The line ends. A CR before the LF is part of no name.
        let empty = self.len == 0 || (self.len == 1 && self.name[0] == b'\r');
        self.len = 0;
        self.named = false;
        if !self.in_head {
            // That was the status line (an empty line before it is skipped, as the
            // client's parser skips it).
            if !empty {
                self.in_head = true;
            }
            return false;
        }
        if !empty {
            return self.length && self.coding;
        }
        // The head ends.
        let twice = self.length && self.coding;
        if self.interim {
            *self = HeadCheck::default();
        } else {
            self.done = true;
        }
        twice
    }

    fn in_line(&mut self, b: u8) {
        if !self.in_head {
            // The status line: `HTTP/1.1 1..` is interim.
            match self.after_space {
                None if b == b' ' => self.after_space = Some(0),
                Some(0) => {
                    self.interim = b == b'1';
                    self.after_space = Some(1);
                }
                _ => {}
            }
            // Counted, so an empty line can be told from this one.
            if self.len < Self::LONGEST {
                self.name[self.len] = b;
            }
            self.len = (self.len + 1).min(Self::LONGEST + 1);
            return;
        }
        if self.named {
            return;
        }
        if b == b':' {
            self.named = true;
            let name = &self.name[..self.len.min(Self::LONGEST)];
            if self.len <= Self::LONGEST {
                self.length |= name.eq_ignore_ascii_case(b"content-length");
                self.coding |= name.eq_ignore_ascii_case(b"transfer-encoding");
            }
            return;
        }
        if self.len < Self::LONGEST {
            self.name[self.len] = b;
        }
        self.len = (self.len + 1).min(Self::LONGEST + 1);
    }
}

/// Marks a dial (TCP connect and handshake) to the limiter at its start and at its end.
struct Dialing(Arc<Limiter>);

impl Dialing {
    fn start(limiter: &Arc<Limiter>) -> Dialing {
        limiter.note_dial();
        Dialing(limiter.clone())
    }
}

impl Drop for Dialing {
    fn drop(&mut self) {
        self.0.note_dial();
    }
}

/// One of the upstream's connections under its cap, given back when dropped.
struct Permit(Arc<AtomicUsize>);

impl Permit {
    /// `None` when `max` are taken (or more, after a reload lowered it).
    fn take(live: &Arc<AtomicUsize>, max: usize) -> Option<Permit> {
        live.try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
            (n < max).then(|| n + 1)
        })
        .ok()
        .map(|_| Permit(live.clone()))
    }
}

impl Drop for Permit {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// The permit, the server's open count and the process's socket count are held for the life
/// of the connection and released when it drops.
pub(crate) struct Conn(
    TokioIo<Checked>,
    #[allow(dead_code)] Permit,
    #[allow(dead_code)] Open,
    #[allow(dead_code)] Held,
);

impl Read for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_read(cx, buf)
    }
}

impl Write for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.0).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.0).poll_shutdown(cx)
    }
}

impl Connection for Conn {
    fn connected(&self) -> Connected {
        match &self.0.inner().check {
            Some((_, end)) => Connected::new().extra(end.clone()),
            None => Connected::new(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_limiter::{Outcome, Settings};

    /// Regression caught: every connect error counts, so anvil running out of file
    /// descriptors or ports marks healthy servers down and turns its own fault into 503s.
    #[test]
    fn only_server_side_connect_errors_count() {
        for kind in [
            io::ErrorKind::ConnectionRefused,
            io::ErrorKind::TimedOut,
            io::ErrorKind::HostUnreachable,
            io::ErrorKind::NetworkUnreachable,
            io::ErrorKind::ConnectionReset,
        ] {
            assert!(points_at_server(&io::Error::from(kind)), "{kind:?}");
        }
        for kind in [
            io::ErrorKind::AddrNotAvailable,
            io::ErrorKind::OutOfMemory,
            io::ErrorKind::PermissionDenied,
            io::ErrorKind::Other,
        ] {
            assert!(!points_at_server(&io::Error::from(kind)), "{kind:?}");
        }
        // EMFILE and ENFILE surface as raw OS errors, not as a server-side kind.
        assert!(!points_at_server(&io::Error::from_raw_os_error(24)));
        assert!(!points_at_server(&io::Error::from_raw_os_error(23)));
    }

    /// Feeds `text` to a new check in pieces of `step` bytes.
    fn twice_by(text: &str, step: usize) -> bool {
        let mut check = HeadCheck::default();
        text.as_bytes()
            .chunks(step)
            .fold(false, |found, piece| found | check.stated_twice(piece))
    }

    /// The same answer for every way of cutting `text` into reads.
    fn twice(text: &str) -> bool {
        let whole = twice_by(text, text.len().max(1));
        for step in 1..=text.len().max(1) {
            assert_eq!(twice_by(text, step), whole, "{text:?} in pieces of {step}");
        }
        whole
    }

    /// [S] Regression caught: an answer that states its end with both a length and a
    /// coding gets past the check: in either order, in any letter case, behind an interim
    /// response, with bare LF line ends, or cut anywhere between reads.
    #[test]
    fn head_check_finds_a_length_beside_a_coding() {
        for text in [
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 401 Unauthorized\r\ncontent-length: 5\r\nX-A: b\r\nTRANSFER-ENCODING: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\nContent-Length: 0\nTransfer-Encoding: chunked\n\n",
            "HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 103 Early Hints\r\nLink: </a>\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n",
            "\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            // Both in an interim head: refused as well.
            "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n",
            // Found at the second field's line end, before the head is whole.
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n",
        ] {
            assert!(twice(text), "{text:?}");
        }
    }

    /// Regression caught: the check refuses an answer that states its end once, or reads
    /// past the head: a body, or a later head, that only looks like the two fields.
    #[test]
    fn head_check_passes_an_end_stated_once() {
        for text in [
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            "HTTP/1.1 204 No Content\r\n\r\n",
            // One in an interim head, the other in the final one: two heads.
            "HTTP/1.1 100 Continue\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            // The body is not looked at.
            "HTTP/1.1 200 OK\r\nContent-Length: 60\r\n\r\nTransfer-Encoding: chunked\r\nContent-Length: 1\r\n\r\n",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n10\r\nContent-Length: 1\r\n0\r\n\r\n",
            // Other names, and the names inside values.
            "HTTP/1.1 200 OK\r\nX-Content-Length: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length-X: 1\r\nTransfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nTransfer-Encodings: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nX-A: Transfer-Encoding: chunked\r\n\r\n",
            "HTTP/1.1 200 OK\r\nContent-Length: 1\r\nA-Very-Long-Header-Name-Transfer-Encoding: x\r\n\r\n",
            // A second answer on the connection is not this check's to read.
            "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\nHTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n",
            "",
        ] {
            assert!(!twice(text), "{text:?}");
        }
    }

    fn state(addr: &str, up: bool) -> Arc<ServerState> {
        let s = Arc::new(ServerState::new(addr.to_string(), true));
        if !up {
            s.mark_down_for_test();
        }
        s
    }

    fn limiter(ceiling: Option<usize>) -> Arc<Limiter> {
        Arc::new(Limiter::new(Settings {
            adaptive: true,
            ceiling,
        }))
    }

    fn connector(servers: Vec<Arc<ServerState>>) -> UpstreamConnector {
        let l = limiter(Some(10));
        UpstreamConnector::new(servers, Duration::from_secs(1), l, Arc::default(), None)
    }

    /// Regression caught: the connector keeps a cap fixed at build time, so the limiter's
    /// connection cap (and a reload that changes it) is not what refuses a new connection;
    /// or a request in flight while a dial happens still gives a latency sample.
    #[tokio::test]
    async fn connector_cap_follows_the_limiter() {
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((s, _)) = l.accept().await {
                held.push(s);
            }
        });
        let lim = limiter(Some(1));
        let mut c = UpstreamConnector::new(
            vec![state(&addr, true)],
            Duration::from_secs(1),
            lim.clone(),
            Arc::default(),
            None,
        );
        let uri: Uri = "http://upstream.invalid:1/".parse().unwrap();
        let ticket = lim.admit(0).unwrap();
        let first = c.call(uri.clone()).await.unwrap();
        // The ticket saw a dial: no sample.
        ticket.finish(5, Outcome::Answered { latency_us: 5_000 });
        assert_eq!(lim.report().samples, 0);
        let err = c.call(uri.clone()).await.err().unwrap();
        assert_eq!(
            *err.downcast_ref::<ProxyError>().unwrap(),
            ProxyError::Limit
        );
        // A reload raises the ceiling: read on the next dial.
        lim.configure(Settings {
            adaptive: true,
            ceiling: Some(2),
        });
        let second = c.call(uri.clone()).await.unwrap();
        assert!(c.call(uri).await.is_err());
        drop((first, second));
    }

    /// Regression caught: a failed dial does not mark the limiter's dial epoch, so a
    /// request that waited on it gives a sample.
    #[tokio::test]
    async fn a_failed_dial_still_counts_as_a_dial() {
        let lim = limiter(None);
        let mut c = UpstreamConnector::new(
            vec![state("127.0.0.1:1", true)],
            Duration::from_secs(1),
            lim.clone(),
            Arc::default(),
            None,
        );
        let ticket = lim.admit(0).unwrap();
        assert!(
            c.call("http://upstream.invalid:1/".parse().unwrap())
                .await
                .is_err()
        );
        ticket.finish(5, Outcome::Answered { latency_us: 5_000 });
        assert_eq!(lim.report().samples, 0);
    }

    /// Regression caught: the connector picks a server itself (or follows a stale choice
    /// to a server that has since gone down) and dials it.
    #[tokio::test]
    async fn down_or_unknown_server_fails_fast_without_dialing() {
        // A listener that must see no connection.
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = l.local_addr().unwrap().to_string();
        let mut c = connector(vec![state(&addr, false), state("127.0.0.1:1", true)]);
        let uri = |port: u16| {
            format!("http://upstream.invalid:{port}/")
                .parse::<Uri>()
                .unwrap()
        };
        let err = c.call(uri(1)).await.err().unwrap();
        assert_eq!(
            *err.downcast_ref::<ProxyError>().unwrap(),
            ProxyError::NoServer
        );
        for bad in [3, 9999] {
            let err = c.call(uri(bad)).await.err().unwrap();
            assert_eq!(
                *err.downcast_ref::<ProxyError>().unwrap(),
                ProxyError::Connect
            );
        }
        let t = tokio::time::timeout(Duration::from_millis(100), l.accept()).await;
        assert!(t.is_err(), "the down server was dialed");
    }
}
