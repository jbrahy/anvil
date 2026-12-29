//! Client for an x402 facilitator: `POST /verify` and `POST /settle`, over https, or over the
//! Unix socket of a payment helper on this host (`unix:/absolute/path`).
//!
//! Every call is bounded: a timeout, an in-flight cap that never waits, and a capped read of
//! the response. Nothing in any error or `Debug` output includes a token, a key or a payload.

use crate::cdp::Jwt;
use crate::types::{PaymentRequirements, SettleResponse, VerifyResponse};
use anvil_capacity::Held;
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, Request, Uri, header::AUTHORIZATION};
use http_body_util::{BodyExt, Full};
use hyper::rt::{Read, ReadBufCursor, Write};
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::{Connected, Connection};
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use rustls::RootCertStore;
use rustls::pki_types::ServerName;
use serde::de::DeserializeOwned;
use serde_json::{Value, json};
use std::fmt;
use std::future::Future;
use std::io;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use std::time::{Duration, SystemTime};
use tokio::net::{TcpStream, UnixStream};
use tokio::sync::Semaphore;
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use zeroize::Zeroize;

pub const VERIFY_TIMEOUT: Duration = Duration::from_secs(2);
pub const SETTLE_TIMEOUT: Duration = Duration::from_secs(5);
/// Facilitator calls in flight per client.
pub const MAX_IN_FLIGHT: usize = 64;
/// Permits kept back from `verify` so a settle can always get through: verify uses at most
/// `MAX_IN_FLIGHT - SETTLE_RESERVE` of the shared permits, settle may use all of them.
pub const SETTLE_RESERVE: usize = 8;
/// The longest `invalidReason`, `errorReason`, `payer`, `transaction` or `network` that is
/// passed on.
pub const MAX_FIELD_BYTES: usize = 256;
/// The largest facilitator response body that is read.
pub const MAX_RESPONSE_BYTES: usize = 64 * 1024;

/// How the client authenticates to the facilitator.
#[derive(Clone, PartialEq, Eq)]
pub enum FacilitatorAuth {
    None,
    Cdp { key_id: String, key_secret: String },
}

impl fmt::Debug for FacilitatorAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::None => f.write_str("None"),
            Self::Cdp { .. } => f.write_str("Cdp { .. }"),
        }
    }
}

/// Facilitator settings. `url` is the base, such as `https://host/path`, or
/// `unix:/absolute/path` for a payment helper's socket, which takes no `auth`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FacilitatorConfig {
    pub url: String,
    pub auth: FacilitatorAuth,
}

/// Why a facilitator call produced no usable answer. Fixed text only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FacError {
    /// The in-flight cap was reached; no call was made.
    Busy,
    Timeout,
    /// Could not connect, handshake or exchange HTTP.
    Transport,
    /// A non-2xx status, an oversized body or a body that is not the expected JSON.
    Bad,
}

impl fmt::Display for FacError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Busy => "facilitator calls in flight limit reached",
            Self::Timeout => "facilitator call timed out",
            Self::Transport => "facilitator connection failed",
            Self::Bad => "facilitator returned an unusable response",
        })
    }
}

impl std::error::Error for FacError {}

/// The system trust roots, for `Facilitator::new`.
pub fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    for cert in rustls_native_certs::load_native_certs().certs {
        let _ = roots.add(cert);
    }
    roots
}

/// Bound on TCP connect plus TLS handshake for each new connection. The pool may finish a
/// connect in the background after the call that asked for it has given up, so the connector
/// carries its own bound. Defaults to the verify timeout.
pub const CONNECT_TIMEOUT: Duration = VERIFY_TIMEOUT;

type HttpClient = Client<Connector, Full<Bytes>>;

fn build_client(tls: &TlsConnector, connect_timeout: Duration) -> HttpClient {
    Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_idle_timeout(Duration::from_secs(30))
        .pool_max_idle_per_host(4)
        .build(Connector {
            tls: tls.clone(),
            timeout: connect_timeout,
        })
}

/// Why [`HttpsClient::post`] has no answer. Fixed text only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HttpError {
    Timeout,
    /// Could not connect, handshake or exchange HTTP.
    Transport,
    /// A non-2xx status or an oversized body.
    Bad,
}

impl fmt::Display for HttpError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Timeout => "https call timed out",
            Self::Transport => "https connection failed",
            Self::Bad => "https server returned an unusable response",
        })
    }
}

impl std::error::Error for HttpError {}

/// The https client of this crate and of the payment helper: pooled connections, a bound on
/// each connect, on each call and on the size of each answer.
pub struct HttpsClient {
    client: HttpClient,
    tls: TlsConnector,
}

impl fmt::Debug for HttpsClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HttpsClient { .. }")
    }
}

impl HttpsClient {
    /// `roots` is the set of trusted CAs, normally `system_roots()`. `connect_timeout` bounds
    /// each new connection's TCP connect plus TLS handshake.
    pub fn new(roots: RootCertStore, connect_timeout: Duration) -> Result<HttpsClient, String> {
        let tls = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| "TLS protocol setup failed".to_owned())?
        .with_root_certificates(roots)
        .with_no_client_auth();
        let tls = TlsConnector::from(Arc::new(tls));
        let client = build_client(&tls, connect_timeout);
        Ok(HttpsClient { client, tls })
    }

    /// Replaces the bound on each new connection; pooled connections are dropped.
    fn set_connect_timeout(&mut self, timeout: Duration) {
        self.client = build_client(&self.tls, timeout);
    }

    /// One POST: the body of a 2xx answer of at most `max_bytes`, all within `timeout`.
    pub async fn post(
        &self,
        url: Uri,
        headers: HeaderMap,
        body: Vec<u8>,
        timeout: Duration,
        max_bytes: usize,
    ) -> Result<Vec<u8>, HttpError> {
        let mut request = Request::new(Full::new(Bytes::from(body)));
        *request.method_mut() = Method::POST;
        *request.uri_mut() = url;
        *request.headers_mut() = headers;
        let exchange = async {
            let response = self
                .client
                .request(request)
                .await
                .map_err(|_| HttpError::Transport)?;
            if !response.status().is_success() {
                return Err(HttpError::Bad);
            }
            read_capped(response.into_body(), max_bytes).await
        };
        tokio::time::timeout(timeout, exchange)
            .await
            .map_err(|_| HttpError::Timeout)?
    }
}

/// The id of one anvil process, which a payment helper binds each payment to: whoever holds
/// it can have a page paid through this process answered again. So it goes to a helper's
/// socket and nowhere else, and is never printed.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct InstanceId([u8; 16]);

impl InstanceId {
    pub fn random() -> Result<InstanceId, String> {
        let mut id = [0; 16];
        getrandom::fill(&mut id).map_err(|_| "no random bytes from the system".to_owned())?;
        Ok(InstanceId(id))
    }

    /// The value of the `anvil-instance` header: 32 hex digits.
    fn header(self) -> Option<HeaderValue> {
        let text = format!("{:032x}", u128::from_be_bytes(self.0));
        let mut value = HeaderValue::from_str(&text).ok()?;
        value.set_sensitive(true);
        Some(value)
    }
}

impl fmt::Debug for InstanceId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("InstanceId { .. }")
    }
}

/// Where the calls go, and what only that way carries.
enum Transport {
    Https {
        /// Boxed, as the key is: a socket's path is small beside them.
        https: Box<HttpsClient>,
        base: String,
        jwt: Option<Box<Jwt>>,
    },
    Unix {
        socket: PathBuf,
        instance: Option<HeaderValue>,
    },
}

pub struct Facilitator {
    to: Transport,
    permits: Arc<Semaphore>,
    verify_timeout: Duration,
    settle_timeout: Duration,
}

impl fmt::Debug for Facilitator {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Facilitator { .. }")
    }
}

impl Facilitator {
    /// `roots` is the set of trusted CAs, normally `system_roots()`. The URL must be https,
    /// or `unix:` and an absolute path, where `roots` and the timeouts of a TLS connect play
    /// no part.
    /// The config is taken by value so the caller does not keep the credentials; the secret
    /// is zeroized on every exit, success or error.
    pub fn new(mut cfg: FacilitatorConfig, roots: RootCertStore) -> Result<Facilitator, String> {
        let built = Facilitator::build(&mut cfg, roots);
        if let FacilitatorAuth::Cdp { key_secret, .. } = &mut cfg.auth {
            key_secret.zeroize();
        }
        built
    }

    fn build(cfg: &mut FacilitatorConfig, roots: RootCertStore) -> Result<Facilitator, String> {
        let to = match cfg.url.strip_prefix("unix:") {
            Some(socket) => Self::unix(socket, &cfg.auth)?,
            None => Self::https(cfg, roots)?,
        };
        Ok(Facilitator {
            to,
            permits: Arc::new(Semaphore::new(MAX_IN_FLIGHT)),
            verify_timeout: VERIFY_TIMEOUT,
            settle_timeout: SETTLE_TIMEOUT,
        })
    }

    fn unix(socket: &str, auth: &FacilitatorAuth) -> Result<Transport, String> {
        if !Path::new(socket).is_absolute() {
            return Err("facilitator unix: url must name an absolute path".to_owned());
        }
        if *auth != FacilitatorAuth::None {
            return Err("a unix: facilitator takes no credentials".to_owned());
        }
        Ok(Transport::Unix {
            socket: PathBuf::from(socket),
            instance: None,
        })
    }

    fn https(cfg: &mut FacilitatorConfig, roots: RootCertStore) -> Result<Transport, String> {
        let uri: Uri = cfg
            .url
            .parse()
            .map_err(|_| "facilitator url is not valid".to_owned())?;
        if uri.scheme_str() != Some("https") || uri.host().is_none() || uri.query().is_some() {
            return Err("facilitator url must be https with a host and no query".to_owned());
        }
        let jwt = match &mut cfg.auth {
            FacilitatorAuth::None => None,
            FacilitatorAuth::Cdp { key_id, key_secret } => {
                let jwt = Jwt::new(key_id, key_secret);
                key_secret.zeroize();
                Some(Box::new(jwt?))
            }
        };
        Ok(Transport::Https {
            https: Box::new(HttpsClient::new(roots, CONNECT_TIMEOUT)?),
            base: cfg.url.trim_end_matches('/').to_owned(),
            jwt,
        })
    }

    /// The `anvil-instance` header of every call to a `unix:` facilitator. An https one is
    /// never given it.
    #[must_use]
    pub fn with_instance(mut self, id: InstanceId) -> Facilitator {
        if let Transport::Unix { instance, .. } = &mut self.to {
            *instance = id.header();
        }
        self
    }

    /// Shares `permits` as the in-flight cap, so clients rebuilt on a config reload count
    /// against one per-process limit (normally `MAX_IN_FLIGHT` permits).
    #[must_use]
    pub fn with_permits(mut self, permits: Arc<Semaphore>) -> Facilitator {
        self.permits = permits;
        self
    }

    /// Overrides the per-call timeouts (tests use short ones).
    #[must_use]
    pub fn with_timeouts(mut self, verify: Duration, settle: Duration) -> Facilitator {
        self.verify_timeout = verify;
        self.settle_timeout = settle;
        self
    }

    /// Overrides the bound on each new connection's TCP connect plus TLS handshake.
    #[must_use]
    pub fn with_connect_timeout(mut self, timeout: Duration) -> Facilitator {
        if let Transport::Https { https, .. } = &mut self.to {
            https.set_connect_timeout(timeout);
        }
        self
    }

    /// `payment` is the client's payment JSON as `decode_signature` parsed it, sent
    /// re-serialized: top-level members anvil does not model go along unchecked.
    pub async fn verify(
        &self,
        payment: &Value,
        requirements: &PaymentRequirements,
    ) -> Result<VerifyResponse, FacError> {
        let mut v: VerifyResponse = self
            .call("/verify", self.verify_timeout, payment, requirements, true)
            .await?;
        clean(&mut v.invalid_reason);
        clean(&mut v.payer);
        Ok(v)
    }

    /// `payment` is the client's payment JSON as `decode_signature` parsed it, sent
    /// re-serialized: top-level members anvil does not model go along unchecked.
    pub async fn settle(
        &self,
        payment: &Value,
        requirements: &PaymentRequirements,
    ) -> Result<SettleResponse, FacError> {
        let mut s: SettleResponse = self
            .call("/settle", self.settle_timeout, payment, requirements, false)
            .await?;
        clean(&mut s.error_reason);
        clean(&mut s.payer);
        // An empty one stays empty and a named one stays named: the difference counts.
        clean_text(&mut s.transaction);
        clean_text(&mut s.network);
        Ok(s)
    }

    async fn call<T: DeserializeOwned>(
        &self,
        path: &str,
        timeout: Duration,
        payment: &Value,
        requirements: &PaymentRequirements,
        is_verify: bool,
    ) -> Result<T, FacError> {
        let _permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| FacError::Busy)?;
        // Checked after acquiring, so concurrent verifies cannot all slip past the reserve.
        if is_verify && self.permits.available_permits() < SETTLE_RESERVE {
            return Err(FacError::Busy);
        }
        // Forward the parsed Value, never the client's raw bytes. JSON allows duplicate keys,
        // and parsers differ on which one wins, so raw bytes could let anvil (replay key, time
        // window) and the facilitator read different authorizations. The Value's inner
        // `payload` was checked to be exactly EIP-3009 (`local_check`); its other top-level
        // members go as the client sent them, unchecked.
        let body = serde_json::to_vec(&json!({
            "x402Version": 2,
            "paymentPayload": payment,
            "paymentRequirements": requirements,
        }))
        .map_err(|_| FacError::Bad)?;
        let mut headers = HeaderMap::new();
        headers.insert(
            http::header::CONTENT_TYPE,
            HeaderValue::from_static("application/json"),
        );
        let answer = match &self.to {
            Transport::Https { https, base, jwt } => {
                let uri: Uri = format!("{base}{path}").parse().map_err(|_| FacError::Bad)?;
                if let Some(jwt) = jwt {
                    let token = jwt
                        .sign("POST", &uri, SystemTime::now())
                        .map_err(|_| FacError::Bad)?;
                    let mut value = HeaderValue::from_str(&format!("Bearer {token}"))
                        .map_err(|_| FacError::Bad)?;
                    value.set_sensitive(true);
                    headers.insert(AUTHORIZATION, value);
                }
                https
                    .post(uri, headers, body, timeout, MAX_RESPONSE_BYTES)
                    .await
            }
            Transport::Unix { socket, instance } => {
                if let Some(instance) = instance {
                    headers.insert("anvil-instance", instance.clone());
                }
                post_unix(socket, path, headers, body, timeout).await
            }
        };
        let bytes = answer.map_err(|e| match e {
            HttpError::Timeout => FacError::Timeout,
            HttpError::Transport => FacError::Transport,
            HttpError::Bad => FacError::Bad,
        })?;
        serde_json::from_slice(&bytes).map_err(|_| FacError::Bad)
    }
}

/// One POST to a helper's socket, on a connection of its own, since the helper takes one call
/// to a connection. The same bounds as [`HttpsClient::post`]: all within `timeout`, and a
/// capped answer.
async fn post_unix(
    socket: &Path,
    path: &str,
    mut headers: HeaderMap,
    body: Vec<u8>,
    timeout: Duration,
) -> Result<Vec<u8>, HttpError> {
    headers.insert(http::header::HOST, HeaderValue::from_static("anvil-pay"));
    let mut request = Request::new(Full::new(Bytes::from(body)));
    *request.method_mut() = Method::POST;
    *request.uri_mut() = path.parse().map_err(|_| HttpError::Bad)?;
    *request.headers_mut() = headers;
    let exchange = async {
        let stream = UnixStream::connect(socket)
            .await
            .map_err(|_| HttpError::Transport)?;
        let held = Held::new();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| HttpError::Transport)?;
        // It ends with the answer, or when a timeout drops `sender`.
        tokio::spawn(async move {
            drop(connection.await);
            drop(held);
        });
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| HttpError::Transport)?;
        if !response.status().is_success() {
            return Err(HttpError::Bad);
        }
        read_capped(response.into_body(), MAX_RESPONSE_BYTES).await
    };
    tokio::time::timeout(timeout, exchange)
        .await
        .map_err(|_| HttpError::Timeout)?
}

/// Bounds a facilitator-supplied string before it reaches a header, a body or a log: more than
/// `MAX_FIELD_BYTES` is cut on a char boundary, and anything with a character that cannot sit
/// in a header value (control characters, non-ASCII) is replaced with `invalid`.
fn clean(field: &mut Option<String>) {
    if let Some(text) = field {
        clean_text(text);
    }
}

/// [`clean`] for a field that is always there.
fn clean_text(text: &mut String) {
    if !text.chars().all(|c| c == ' ' || c.is_ascii_graphic()) {
        *text = "invalid".to_owned();
        return;
    }
    // ASCII only from here, so any byte index is a char boundary.
    text.truncate(MAX_FIELD_BYTES);
}

/// Reads at most `max_bytes`; anything longer is `Bad`.
async fn read_capped(
    mut body: hyper::body::Incoming,
    max_bytes: usize,
) -> Result<Vec<u8>, HttpError> {
    let mut out = Vec::new();
    while let Some(frame) = body.frame().await {
        let frame = frame.map_err(|_| HttpError::Transport)?;
        if let Some(data) = frame.data_ref() {
            if out.len() + data.len() > max_bytes {
                return Err(HttpError::Bad);
            }
            out.extend_from_slice(data);
        }
    }
    Ok(out)
}

#[derive(Clone)]
struct Connector {
    tls: TlsConnector,
    timeout: Duration,
}

impl tower_service::Service<Uri> for Connector {
    type Response = Conn;
    type Error = io::Error;
    type Future = Pin<Box<dyn Future<Output = io::Result<Conn>> + Send>>;

    fn poll_ready(&mut self, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn call(&mut self, uri: Uri) -> Self::Future {
        let (tls, timeout) = (self.tls.clone(), self.timeout);
        Box::pin(async move {
            // An IPv6 address is in brackets in a URL, and neither the certificate check nor
            // the connect takes them.
            let host = uri.host().unwrap_or_default();
            let host = host
                .trim_start_matches('[')
                .trim_end_matches(']')
                .to_owned();
            let port = uri.port_u16().unwrap_or(443);
            let name = ServerName::try_from(host.clone())
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "bad server name"))?;
            let connect = async {
                let tcp = TcpStream::connect((host.as_str(), port)).await?;
                // Counted from the connect, so a failed or timed-out handshake gives it
                // back with the socket.
                let held = Held::new();
                Ok::<_, io::Error>((tls.connect(name, tcp).await?, held))
            };
            let (stream, held) = tokio::time::timeout(timeout, connect)
                .await
                .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
            Ok(Conn(TokioIo::new(stream), held))
        })
    }
}

struct Conn(TokioIo<TlsStream<TcpStream>>, #[allow(dead_code)] Held);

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
