//! The HTTP client instant-acme uses: hyper-util over rustls (aws-lc-rs), https only,
//! trusting the system roots plus any extra roots the caller adds. (instant-acme's own
//! default client pulls a crate outside the license allowlist.)

use crate::AcmeError;
use bytes::Bytes;
use http_body_util::{BodyExt, Full, LengthLimitError, Limited};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection, HttpConnector};
use hyper_util::rt::{TokioExecutor, TokioIo};
use instant_acme::{BodyWrapper, BytesResponse, HttpClient};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::future::Future;
use std::io;
use std::path::Path;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use tower_service::Service;

/// Bounds a whole request: connect, headers and body.
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);
/// No ACME response is larger than this; an endless body must not exhaust memory.
const MAX_BODY: usize = 1 << 20;

/// The operating system's trust roots.
pub fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    for e in &found.errors {
        tracing::warn!(error = %e, "loading a system root certificate failed");
    }
    let (added, ignored) = roots.add_parsable_certificates(found.certs);
    tracing::debug!(added, ignored, "system roots loaded");
    roots
}

/// The system roots plus the certificates in `extra` (a PEM file), if given.
pub fn roots_with_extra(extra: Option<&Path>) -> Result<RootCertStore, AcmeError> {
    let mut roots = system_roots();
    if let Some(path) = extra {
        let certs = CertificateDer::pem_file_iter(path)
            .and_then(|it| it.collect::<Result<Vec<_>, _>>())
            .map_err(|e| AcmeError::Roots(format!("{}: {e}", path.display())))?;
        let (added, _) = roots.add_parsable_certificates(certs);
        if added == 0 {
            return Err(AcmeError::Roots(format!(
                "{} holds no certificate",
                path.display()
            )));
        }
    }
    Ok(roots)
}

#[derive(Clone)]
struct Connector {
    http: HttpConnector,
    tls: TlsConnector,
    /// Plain `http://` is allowed, to a loopback host only (DNS provider endpoints in tests).
    allow_loopback_http: bool,
    /// Plain `http://` is also allowed to the OCI instance metadata address.
    allow_metadata_http: bool,
}

enum Conn {
    Tls(Box<TokioIo<tokio_rustls::client::TlsStream<TcpStream>>>),
    Plain(TokioIo<TcpStream>),
}

/// The OCI instance metadata service: plain http on a link-local address.
const METADATA_HOST: &str = "169.254.169.254";

/// Whether plain http may go to `host`: a loopback host, or the metadata address for a client
/// that allows it.
fn plain_http_allowed(host: &str, metadata: bool) -> bool {
    is_loopback_host(host) || (metadata && host == METADATA_HOST)
}

fn is_loopback_host(host: &str) -> bool {
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

impl Service<http::Uri> for Connector {
    type Response = Conn;
    type Error = Box<dyn std::error::Error + Send + Sync>;
    type Future = Pin<Box<dyn Future<Output = Result<Conn, Self::Error>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<Result<(), Self::Error>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: http::Uri) -> Self::Future {
        let mut this = self.clone();
        Box::pin(async move {
            let host = uri.host().unwrap_or_default();
            let host = host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host)
                .to_string();
            if uri.scheme_str() == Some("http") && this.allow_loopback_http {
                if !plain_http_allowed(&host, this.allow_metadata_http) {
                    return Err("plain http is allowed to a loopback host only".into());
                }
                let tcp = this
                    .http
                    .call(uri)
                    .await
                    .map_err(|e| format!("connecting to {host}: {e}"))?
                    .into_inner();
                return Ok(Conn::Plain(TokioIo::new(tcp)));
            }
            if uri.scheme_str() != Some("https") {
                return Err("an ACME URL must be https".into());
            }
            let name = ServerName::try_from(host.clone())
                .map_err(|_| format!("{host:?} is not a valid server name"))?;
            let tcp = this
                .http
                .call(uri)
                .await
                .map_err(|e| format!("connecting to {host}: {e}"))?
                .into_inner();
            let tls = this
                .tls
                .connect(name, tcp)
                .await
                .map_err(|e| format!("TLS to {host}: {e}"))?;
            Ok(Conn::Tls(Box::new(TokioIo::new(tls))))
        })
    }
}

impl Read for Conn {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: ReadBufCursor<'_>,
    ) -> Poll<io::Result<()>> {
        match &mut *self {
            Conn::Tls(c) => Pin::new(&mut **c).poll_read(cx, buf),
            Conn::Plain(c) => Pin::new(c).poll_read(cx, buf),
        }
    }
}

impl Write for Conn {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match &mut *self {
            Conn::Tls(c) => Pin::new(&mut **c).poll_write(cx, buf),
            Conn::Plain(c) => Pin::new(c).poll_write(cx, buf),
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Conn::Tls(c) => Pin::new(&mut **c).poll_flush(cx),
            Conn::Plain(c) => Pin::new(c).poll_flush(cx),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match &mut *self {
            Conn::Tls(c) => Pin::new(&mut **c).poll_shutdown(cx),
            Conn::Plain(c) => Pin::new(c).poll_shutdown(cx),
        }
    }
}

impl Connection for Conn {
    fn connected(&self) -> Connected {
        Connected::new()
    }
}

/// One response from a DNS provider's API.
pub(crate) struct ApiResponse {
    pub status: u16,
    pub body: Bytes,
}

/// The HTTP client for DNS provider APIs: https against the system roots, plain http to a
/// loopback host, every request bounded by 30 seconds and every body by 1 MiB. A transport
/// failure carries no text: URLs and headers must not reach an error.
pub(crate) struct ApiClient {
    client: Client<Connector, Full<Bytes>>,
}

impl ApiClient {
    pub(crate) fn new() -> Self {
        Self::with_roots(&system_roots())
    }

    /// A client that may also use plain http to the OCI instance metadata address. For the
    /// metadata service only.
    pub(crate) fn for_metadata() -> Self {
        Self::build(&RootCertStore::empty(), true)
    }

    pub(crate) fn with_roots(roots: &RootCertStore) -> Self {
        Self::build(roots, false)
    }

    fn build(roots: &RootCertStore, allow_metadata_http: bool) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default protocol versions")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(10)));
        let connector = Connector {
            http,
            tls: TlsConnector::from(Arc::new(config)),
            allow_loopback_http: true,
            allow_metadata_http,
        };
        ApiClient {
            client: Client::builder(TokioExecutor::new()).build(connector),
        }
    }

    /// Send `req`; `Err` means no response was read in time.
    pub(crate) async fn send(&self, req: http::Request<Full<Bytes>>) -> Result<ApiResponse, ()> {
        let fut = self.client.request(req);
        let work = async {
            let rsp = fut.await.map_err(|_| ())?;
            let (parts, body) = rsp.into_parts();
            let body = Limited::new(body, MAX_BODY)
                .collect()
                .await
                .map_err(|_| ())?
                .to_bytes();
            Ok(ApiResponse {
                status: parts.status.as_u16(),
                body,
            })
        };
        tokio::time::timeout(REQUEST_TIMEOUT, work)
            .await
            .map_err(|_| ())?
    }
}

/// The latest `Retry-After` a CA sent with an error response: when it was seen, and until
/// when to wait. Shared by an account's HTTP client and the account.
pub(crate) type RetrySlot = Arc<std::sync::Mutex<Option<(SystemTime, SystemTime)>>>;

pub(crate) struct AcmeHttp {
    client: Client<Connector, BodyWrapper<Bytes>>,
    timeout: Duration,
    retry: RetrySlot,
}

/// The longest wait a `Retry-After` can impose.
const RETRY_AFTER_MAX: Duration = Duration::from_secs(7 * 24 * 3600);

/// `Retry-After` as delay-seconds or an HTTP date, at most `RETRY_AFTER_MAX` from `now`.
fn parse_retry_after(value: &str, now: SystemTime) -> Option<SystemTime> {
    let value = value.trim();
    let wait = match value.parse::<u64>() {
        Ok(secs) => Duration::from_secs(secs),
        Err(_) => httpdate::parse_http_date(value)
            .ok()?
            .duration_since(now)
            .unwrap_or(Duration::ZERO),
    };
    now.checked_add(wait.min(RETRY_AFTER_MAX))
}

impl AcmeHttp {
    pub(crate) fn new(roots: &RootCertStore) -> Self {
        Self::with_timeout(roots, REQUEST_TIMEOUT)
    }

    fn with_timeout(roots: &RootCertStore, timeout: Duration) -> Self {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let config = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .expect("aws-lc-rs supports the default protocol versions")
            .with_root_certificates(roots.clone())
            .with_no_client_auth();
        let mut http = HttpConnector::new();
        http.enforce_http(false);
        http.set_connect_timeout(Some(Duration::from_secs(10)));
        let connector = Connector {
            http,
            tls: TlsConnector::from(Arc::new(config)),
            allow_loopback_http: false,
            allow_metadata_http: false,
        };
        AcmeHttp {
            client: Client::builder(TokioExecutor::new()).build(connector),
            timeout,
            retry: RetrySlot::default(),
        }
    }

    /// Record error responses' `Retry-After` into `slot`.
    pub(crate) fn with_retry_slot(mut self, slot: RetrySlot) -> Self {
        self.retry = slot;
        self
    }
}

fn chain(e: &dyn std::error::Error) -> String {
    let mut out = e.to_string();
    let mut src = e.source();
    while let Some(s) = src {
        out.push_str(": ");
        out.push_str(&s.to_string());
        src = s.source();
    }
    out
}

impl HttpClient for AcmeHttp {
    fn request(
        &self,
        req: http::Request<BodyWrapper<Bytes>>,
    ) -> Pin<Box<dyn Future<Output = Result<BytesResponse, instant_acme::Error>> + Send>> {
        let fut = self.client.request(req);
        let timeout = self.timeout;
        let retry = self.retry.clone();
        Box::pin(async move {
            // One deadline covers headers and body, and the body is read here, bounded,
            // so instant-acme only ever sees a fully buffered response.
            let work = async {
                let rsp = fut.await.map_err(|e| chain(&e))?;
                let (parts, body) = rsp.into_parts();
                if parts.status.is_client_error() || parts.status.is_server_error() {
                    let now = SystemTime::now();
                    if let Some(until) = parts
                        .headers
                        .get(http::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|v| parse_retry_after(v, now))
                    {
                        *retry.lock().unwrap_or_else(|p| p.into_inner()) = Some((now, until));
                    }
                }
                let bytes = Limited::new(body, MAX_BODY)
                    .collect()
                    .await
                    .map_err(|e| {
                        if e.downcast_ref::<LengthLimitError>().is_some() {
                            "the response body is larger than 1 MiB".to_string()
                        } else {
                            format!("reading the response: {e}")
                        }
                    })?
                    .to_bytes();
                Ok::<_, String>(http::Response::from_parts(parts, Full::new(bytes)))
            };
            match tokio::time::timeout(timeout, work).await {
                Ok(Ok(rsp)) => Ok(BytesResponse::from(rsp)),
                Ok(Err(m)) => Err(instant_acme::Error::Other(m.into())),
                Err(_) => Err(instant_acme::Error::Other("request timed out".into())),
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    /// Regression caught: the metadata allowance leaks into the provider API clients, so a
    /// plain http endpoint on a link-local or other address would carry a token in the clear;
    /// or it is missing, so the OCI provider cannot read its instance identity.
    #[test]
    fn plain_http_hosts() {
        for host in ["127.0.0.1", "::1", "localhost"] {
            assert!(plain_http_allowed(host, false));
            assert!(plain_http_allowed(host, true));
        }
        assert!(plain_http_allowed("169.254.169.254", true));
        assert!(!plain_http_allowed("169.254.169.254", false));
        for host in [
            "169.254.169.253",
            "0.0.0.0",
            "10.0.0.1",
            "example.com",
            "169.254.169.254.example.com",
        ] {
            assert!(!plain_http_allowed(host, true), "{host}");
        }
    }

    /// A loopback https server with a throwaway certificate; `serve` gets each connection
    /// after the request head was read.
    async fn server<F, Fut>(serve: F) -> (u16, RootCertStore)
    where
        F: Fn(tokio_rustls::server::TlsStream<TcpStream>) -> Fut + Send + Sync + 'static,
        Fut: Future<Output = ()> + Send + 'static,
    {
        let ck = rcgen::generate_simple_self_signed(vec!["localhost".to_string()]).unwrap();
        let mut roots = RootCertStore::empty();
        roots.add(ck.cert.der().clone()).unwrap();
        let key =
            rustls::pki_types::PrivateKeyDer::try_from(ck.signing_key.serialize_der()).unwrap();
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![ck.cert.der().clone()], key)
        .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let serve = Arc::new(serve);
        tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = listener.accept().await else {
                    return;
                };
                let (acceptor, serve) = (acceptor.clone(), serve.clone());
                tokio::spawn(async move {
                    let Ok(mut tls) = acceptor.accept(conn).await else {
                        return;
                    };
                    let mut head = Vec::new();
                    let mut b = [0u8; 1024];
                    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
                        match tls.read(&mut b).await {
                            Ok(n) if n > 0 => head.extend_from_slice(&b[..n]),
                            _ => return,
                        }
                    }
                    serve(tls).await;
                });
            }
        });
        (port, roots)
    }

    async fn get(
        port: u16,
        roots: &RootCertStore,
        timeout: Duration,
    ) -> Result<Bytes, instant_acme::Error> {
        let client = AcmeHttp::with_timeout(roots, timeout);
        let req = http::Request::get(format!("https://localhost:{port}/dir"))
            .body(BodyWrapper::default())
            .unwrap();
        let mut rsp = client.request(req).await?;
        rsp.body
            .into_bytes()
            .await
            .map_err(instant_acme::Error::Other)
    }

    /// Regression caught: a CA's `Retry-After` on a refusal is dropped, so a rate-limited
    /// account retries on its own short backoff and is refused again.
    #[tokio::test]
    async fn retry_after_of_an_error_is_recorded() {
        let (port, roots) = server(|mut tls| async move {
            let _ = tls
                .write_all(b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 120\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                .await;
            let _ = tls.shutdown().await;
        })
        .await;
        let slot = RetrySlot::default();
        let client =
            AcmeHttp::with_timeout(&roots, Duration::from_secs(5)).with_retry_slot(slot.clone());
        let req = http::Request::get(format!("https://localhost:{port}/dir"))
            .body(BodyWrapper::default())
            .unwrap();
        let before = SystemTime::now();
        client.request(req).await.unwrap();
        let (seen, until) = slot.lock().unwrap().expect("recorded");
        assert!(seen >= before);
        let wait = until.duration_since(seen).unwrap();
        assert_eq!(wait.as_secs(), 120);
        // A huge delay is capped at a week, and converts without overflow.
        let far = parse_retry_after("300000000000", before).unwrap();
        assert_eq!(far.duration_since(before).unwrap(), RETRY_AFTER_MAX);
        let date = httpdate::fmt_http_date(before + Duration::from_secs(3600));
        let parsed = parse_retry_after(&date, before).unwrap();
        assert!(parsed.duration_since(before).unwrap().as_secs() >= 3599);
    }

    #[tokio::test]
    async fn a_small_response_is_returned() {
        let (port, roots) = server(|mut tls| async move {
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok")
                .await;
            let _ = tls.shutdown().await;
        })
        .await;
        let body = get(port, &roots, Duration::from_secs(5)).await.unwrap();
        assert_eq!(&body[..], b"ok");
    }

    /// Regression caught: the deadline covers only the headers, so a CA that sends them and
    /// then stalls hangs the order forever.
    #[tokio::test]
    async fn a_stall_after_headers_times_out() {
        let (port, roots) = server(|mut tls| async move {
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\npartial")
                .await;
            tokio::time::sleep(Duration::from_secs(60)).await;
        })
        .await;
        let started = std::time::Instant::now();
        let err = get(port, &roots, Duration::from_millis(400))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("timed out"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    /// Regression caught: the body is read without a bound, so an endless response from a
    /// misbehaving CA exhausts memory.
    #[tokio::test]
    async fn an_endless_body_is_cut_off() {
        let (port, roots) = server(|mut tls| async move {
            let _ = tls
                .write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n")
                .await;
            let mut chunk = b"10000\r\n".to_vec();
            chunk.extend(std::iter::repeat_n(b'x', 0x10000));
            chunk.extend_from_slice(b"\r\n");
            while tls.write_all(&chunk).await.is_ok() {}
        })
        .await;
        let started = std::time::Instant::now();
        let err = get(port, &roots, Duration::from_secs(20))
            .await
            .unwrap_err();
        assert!(err.to_string().contains("larger than 1 MiB"), "{err}");
        assert!(started.elapsed() < Duration::from_secs(10));
    }
}
