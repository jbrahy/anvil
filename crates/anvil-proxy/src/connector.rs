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
        }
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
    TokioIo<Stream>,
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
        Connected::new()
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
