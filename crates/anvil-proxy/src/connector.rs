//! The connector behind every upstream client. It is the one place a server is chosen
//! and the one place anything is dialed: the address always comes from the configured
//! `servers`, never from the request.
//!
//! The URI hyper-util hands to `call` is only a pool key. For TLS upstreams its host is
//! the SNI name, so hyper-util pools connections per SNI; for cleartext upstreams it is
//! a fixed per-upstream key. Its port is an epoch counter and never dialed.

use crate::health::ServerState;
use crate::upstream::{BoxError, ProxyError};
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
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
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
    next: Arc<AtomicUsize>,
    connect_timeout: Duration,
    /// One permit per live connection, so client-chosen pool keys cannot pile up
    /// connections without bound.
    permits: Arc<Semaphore>,
    /// `None` is cleartext.
    tls: Option<(TlsConnector, Sni)>,
}

impl UpstreamConnector {
    pub(crate) fn new(
        servers: Vec<Arc<ServerState>>,
        connect_timeout: Duration,
        max_connections: usize,
        tls: Option<(TlsConnector, Sni)>,
    ) -> Self {
        Self {
            servers: servers.into(),
            next: Arc::new(AtomicUsize::new(0)),
            connect_timeout,
            permits: Arc::new(Semaphore::new(max_connections)),
            tls,
        }
    }

    /// Round-robin over new connections, skipping servers that are down. `None` when
    /// none is up (or there are none).
    fn pick(&self) -> Option<Arc<ServerState>> {
        let n = self.servers.len();
        if n == 0 {
            return None;
        }
        let start = self.next.fetch_add(1, Ordering::Relaxed);
        (0..n)
            .map(|k| &self.servers[start.wrapping_add(k) % n])
            .find(|s| s.is_up())
            .cloned()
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
            // Nothing up: answer at once, without dialing or taking a permit.
            let server = this.pick().ok_or(ProxyError::NoServer)?;
            // Held by the returned `Conn`, so it is released when hyper drops the
            // connection. Never waits: a full upstream is a fast 502.
            let permit = this
                .permits
                .clone()
                .try_acquire_owned()
                .map_err(|_| "upstream connection limit reached")?;
            let name = match &this.tls {
                None => None,
                Some((_, Sni::Fixed(n))) => Some(n.clone()),
                Some((_, Sni::FromUri)) => Some(server_name(uri.host().unwrap_or_default())?),
            };
            // Only a failed or timed-out TCP connect counts against the server; a TLS
            // failure is a certificate or protocol problem, not a dead server. The
            // timeout bounds TCP and handshake together.
            let started = tokio::time::Instant::now();
            let timed_out = || io::Error::new(io::ErrorKind::TimedOut, "connect timed out");
            let tcp =
                match tokio::time::timeout(this.connect_timeout, TcpStream::connect(&server.addr))
                    .await
                {
                    Ok(Ok(t)) => {
                        server.connect_succeeded();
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
            Ok(Conn(TokioIo::new(stream), permit))
        })
    }
}

pub(crate) enum Stream {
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

/// The permit is held for the life of the connection and released when it drops.
pub(crate) struct Conn(TokioIo<Stream>, #[allow(dead_code)] OwnedSemaphorePermit);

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
        Connected::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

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
}
