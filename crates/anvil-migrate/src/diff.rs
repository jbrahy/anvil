//! The shadow-run comparison: each sampled `GET` or `HEAD` request is sent to a baseline and
//! a candidate server, and the response heads are compared.
//!
//! What keeps this safe to point at a live proxy:
//!
//! * at most [`Options::concurrency`] requests are in flight, baseline then candidate for one
//!   sample line under one permit, and no more lines are read until a permit is free;
//! * connections go only to the addresses of the two base URLs, whatever the sample says,
//!   and a redirect is never followed;
//! * a response body is never polled: the connection is dropped once the head has arrived;
//! * the report shows no request query, replayed header value or response body. Compared
//!   response header values are printed as the server sent them, except the redacted ones.

use std::fmt;
use std::io::{self, BufRead, Write};
use std::net::SocketAddr;
use std::pin::pin;
use std::sync::Arc;
use std::time::Duration;

use anvil_policy::Host;
use bytes::Bytes;
use http::header::{CONNECTION, CONTENT_TYPE, HOST, LOCATION};
use http::uri::PathAndQuery;
use http::{HeaderMap, HeaderName, HeaderValue, Method, Uri};
use http_body_util::Empty;
use hyper_util::rt::TokioIo;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, RootCertStore, SignatureScheme};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::{JoinError, JoinSet};
use tokio::time::timeout;
use tokio_rustls::TlsConnector;

use crate::sample::{Request, SampleErrorKind, SampleReader};

pub const DEFAULT_CONCURRENCY: usize = 4;
pub const MAX_CONCURRENCY: usize = 64;
/// Sample lines read in one run; the rest of a longer sample is not used.
pub const MAX_LINES: u64 = 1_000_000;

/// The most characters of one path or header value that are printed.
const MAX_SHOWN: usize = 256;
/// The most bytes of a response head that are buffered, and the most header fields.
const MAX_HEAD_BYTES: usize = 64 * 1024;
const MAX_HEADERS: usize = 128;

/// Headers never replayed: credentials, framing, connection-level headers and Host (which has
/// its own field in the sample). Every `Proxy-` header is refused too.
const NOT_REPLAYABLE: [&str; 12] = [
    "authorization",
    "cookie",
    "set-cookie",
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "expect",
    "upgrade",
    "te",
    "trailer",
    "keep-alive",
];

/// Where one side's requests go. Only scheme, host and port: nothing else is accepted.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BaseUrl {
    tls: bool,
    host: String,
    port: u16,
}

impl BaseUrl {
    /// `http://host[:port]` or `https://host[:port]`, with at most one trailing slash.
    /// `None` for anything else, user information, a path, query or fragment included.
    pub fn parse(url: &str) -> Option<BaseUrl> {
        let (scheme, rest) = url.split_once("://")?;
        let tls = match scheme.to_ascii_lowercase().as_str() {
            "http" => false,
            "https" => true,
            _ => return None,
        };
        let authority = rest.strip_suffix('/').unwrap_or(rest);
        // Host::parse refuses every character that could start user information, a path,
        // a query or a fragment.
        Host::parse(authority).ok()?;
        let (host, port) = split_port(authority);
        let port = match port {
            Some(port) => port.parse().ok()?,
            None if tls => 443,
            None => 80,
        };
        Some(BaseUrl {
            tls,
            host: host.to_owned(),
            port,
        })
    }
}

/// A valid host split into the name (IPv6 without brackets) and the port.
fn split_port(host: &str) -> (&str, Option<&str>) {
    if let Some(inner) = host.strip_prefix('[') {
        let (address, rest) = inner.split_once(']').unwrap_or((inner, ""));
        return (address, rest.strip_prefix(':'));
    }
    match host.split_once(':') {
        Some((name, port)) => (name, Some(port)),
        None => (host, None),
    }
}

/// Whether `name` may be added to the replay allowlist.
pub fn replayable(name: &HeaderName) -> bool {
    let name = name.as_str();
    !NOT_REPLAYABLE.contains(&name) && !name.starts_with("proxy-")
}

/// What to compare and how hard to push.
#[derive(Debug, Clone)]
pub struct Options {
    pub baseline: BaseUrl,
    pub candidate: BaseUrl,
    /// 1 to [`MAX_CONCURRENCY`].
    pub concurrency: usize,
    /// For one request to one server, from connect to the response head.
    pub timeout: Duration,
    pub insecure_candidate: bool,
    /// Replayed besides User-Agent. Names that are not [`replayable`] are ignored.
    pub replay: Vec<HeaderName>,
    /// Compared besides Content-Type. Status and Location are always compared.
    pub compare: Vec<HeaderName>,
    pub verbose: bool,
    pub max_lines: u64,
}

/// How one compared request differs. Holds no response body.
pub struct Mismatch {
    pub request: Request,
    pub status_differs: Option<(u16, u16)>,
    pub location_differs: Option<(Fields, Fields)>,
    pub header_differs: Vec<(String, Fields, Fields)>,
}

/// The values of one response header, one per header field and in order, one `char` per
/// byte; `None` when the header is absent.
pub type Fields = Option<Vec<String>>;

/// Names what differs, with no query and no header or `Location` value: those can be secrets.
impl fmt::Debug for Mismatch {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let headers: Vec<&str> = self.header_differs.iter().map(|h| h.0.as_str()).collect();
        f.debug_struct("Mismatch")
            .field("method", &self.request.method)
            .field("host", &self.request.host)
            .field("path", &without_query(&self.request.path))
            .field("status_differs", &self.status_differs)
            .field("location_differs", &self.location_differs.is_some())
            .field("headers_differing", &headers)
            .finish_non_exhaustive()
    }
}

fn without_query(path: &str) -> &str {
    &path[..path.find('?').unwrap_or(path.len())]
}

/// The counts of one run. Lines about single requests are written as they finish and are not
/// kept, so memory does not grow with the sample.
#[derive(Debug, Default)]
pub struct Report {
    /// Sample lines read.
    pub total: u64,
    pub matched: u64,
    pub mismatched: u64,
    pub errors: u64,
    pub skipped_method: u64,
    pub skipped_invalid: u64,
    /// The sample is longer than [`Options::max_lines`].
    pub truncated: bool,
    pub verbose: bool,
}

impl Report {
    /// At least one request was compared, and nothing differed or failed.
    pub fn clean(&self) -> bool {
        self.matched > 0 && self.mismatched == 0 && self.errors == 0
    }

    fn write_summary<W: Write>(&self, out: &mut W) -> io::Result<()> {
        if self.truncated {
            writeln!(
                out,
                "sample truncated: only the first {} lines were used",
                self.total
            )?;
        }
        writeln!(out, "total lines: {}", self.total)?;
        writeln!(out, "compared: {}", self.matched + self.mismatched)?;
        writeln!(out, "matched: {}", self.matched)?;
        writeln!(out, "mismatched: {}", self.mismatched)?;
        writeln!(out, "errors: {}", self.errors)?;
        writeln!(
            out,
            "skipped (method not GET or HEAD): {}",
            self.skipped_method
        )?;
        writeln!(out, "skipped (invalid line): {}", self.skipped_invalid)?;
        out.flush()
    }
}

/// Why a run stopped. No variant holds anything from the sample or a URL.
#[derive(Debug, thiserror::Error)]
pub enum Fatal {
    #[error("cannot resolve the {0} host")]
    Resolve(&'static str),
    #[error("cannot read the sample: {0}")]
    Read(io::ErrorKind),
    #[error("cannot write the report: {}", .0.kind())]
    Write(#[from] io::Error),
    #[error("a request task failed")]
    Task,
}

/// Why one side of a comparison gave no response head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
enum Failure {
    #[error("cannot connect")]
    Connect,
    #[error("invalid server name")]
    ServerName,
    #[error("TLS handshake failed")]
    Tls,
    #[error("timed out")]
    Timeout,
    #[error("protocol error")]
    Protocol,
}

struct Side {
    addresses: Vec<SocketAddr>,
    tls: Option<TlsConnector>,
}

impl Side {
    async fn new(
        label: &'static str,
        url: &BaseUrl,
        verify: bool,
        limit: Duration,
    ) -> Result<Side, Fatal> {
        // Resolved once, so every request of the run goes to the same addresses.
        let lookup = tokio::net::lookup_host((url.host.as_str(), url.port));
        let addresses: Vec<_> = match timeout(limit, lookup).await {
            Ok(Ok(found)) => found.collect(),
            _ => return Err(Fatal::Resolve(label)),
        };
        if addresses.is_empty() {
            return Err(Fatal::Resolve(label));
        }
        // Each side gets its own configuration, so no TLS session is shared between them.
        let tls = url
            .tls
            .then(|| TlsConnector::from(Arc::new(tls_config(verify))));
        Ok(Side { addresses, tls })
    }
}

/// TLS 1.2 and 1.3, HTTP/1.1 only, verified against the system roots unless `verify` is off.
fn tls_config(verify: bool) -> ClientConfig {
    let provider = Arc::new(aws_lc_rs::default_provider());
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions");
    let mut config = if verify {
        let mut roots = RootCertStore::empty();
        roots.add_parsable_certificates(rustls_native_certs::load_native_certs().certs);
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider)))
            .with_no_client_auth()
    };
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    config
}

/// `--insecure-candidate`: accepts any certificate chain and name, but still checks that the
/// handshake signature was made by the certificate's key.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A sample request in the form it is sent.
struct Prepared {
    request: Request,
    method: Method,
    /// Origin-form: the sampled path bytes, with no scheme or authority.
    target: Uri,
    headers: HeaderMap,
}

/// `None` when the request cannot be sent exactly as sampled.
fn prepare(request: Request, replay: &[HeaderName]) -> Option<Prepared> {
    let method = Method::from_bytes(request.method.as_bytes()).ok()?;
    let path = PathAndQuery::try_from(request.path.as_str()).ok()?;
    // The HTTP types cut a fragment and may refuse bytes; nothing altered is sent.
    if path.as_str() != request.path {
        return None;
    }
    let mut parts = http::uri::Parts::default();
    parts.path_and_query = Some(path);
    let target = Uri::from_parts(parts).ok()?;
    let mut headers = HeaderMap::new();
    headers.insert(HOST, HeaderValue::from_str(&request.host).ok()?);
    for (name, value) in &request.headers {
        let name = HeaderName::from_bytes(name.as_bytes()).ok()?;
        let allowed = name == http::header::USER_AGENT || replay.contains(&name);
        if allowed && replayable(&name) {
            headers.append(name, HeaderValue::from_str(value).ok()?);
        }
    }
    headers.insert(CONNECTION, HeaderValue::from_static("close"));
    Some(Prepared {
        request,
        method,
        target,
        headers,
    })
}

struct Head {
    status: u16,
    headers: HeaderMap,
}

/// One request to one server. The connection is closed when this returns or is dropped.
async fn exchange(side: &Side, prepared: &Prepared) -> Result<Head, Failure> {
    let name = match &side.tls {
        // The certificate is checked for the sampled Host, not for the base URL.
        Some(_) => Some(server_name(&prepared.request.host).ok_or(Failure::ServerName)?),
        None => None,
    };
    let tcp = TcpStream::connect(side.addresses.as_slice())
        .await
        .map_err(|_| Failure::Connect)?;
    match (&side.tls, name) {
        (Some(tls), Some(name)) => {
            let stream = tls.connect(name, tcp).await.map_err(|_| Failure::Tls)?;
            send(stream, prepared).await
        }
        _ => send(tcp, prepared).await,
    }
}

fn server_name(host: &str) -> Option<ServerName<'static>> {
    let (name, _) = split_port(host);
    let name = name.strip_suffix('.').unwrap_or(name);
    ServerName::try_from(name.to_owned()).ok()
}

async fn send<S>(stream: S, prepared: &Prepared) -> Result<Head, Failure>
where
    S: AsyncRead + AsyncWrite + Unpin,
{
    let (mut sender, connection) = hyper::client::conn::http1::Builder::new()
        .max_buf_size(MAX_HEAD_BYTES)
        .max_headers(MAX_HEADERS)
        .handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
        .await
        .map_err(|_| Failure::Protocol)?;
    let mut request = http::Request::new(Empty::new());
    *request.method_mut() = prepared.method.clone();
    *request.uri_mut() = prepared.target.clone();
    *request.headers_mut() = prepared.headers.clone();
    let mut response = pin!(sender.send_request(request));
    // The connection is driven here, not in a task, so dropping this future closes it.
    let response = tokio::select! {
        response = &mut response => response,
        _ = connection => response.await,
    }
    .map_err(|_| Failure::Protocol)?;
    // The body is never polled; it goes away with the connection.
    let (head, _body) = response.into_parts();
    Ok(Head {
        status: head.status.as_u16(),
        headers: head.headers,
    })
}

/// How a header's value may be printed.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Show {
    Plain,
    /// A URL: printed without user information, query and fragment.
    Url,
    /// Compared, never printed.
    Redacted,
}

fn how_to_show(name: &str) -> Show {
    match name {
        "location" | "content-location" => Show::Url,
        // Link and Refresh carry URLs inside their own syntax.
        "authorization" | "cookie" | "proxy-authorization" | "set-cookie" | "link" | "refresh" => {
            Show::Redacted
        }
        _ => Show::Plain,
    }
}

/// Every field of a header, kept apart so that field counts and boundaries are compared.
fn fields(headers: &HeaderMap, name: &HeaderName) -> Fields {
    let values: Vec<String> = headers
        .get_all(name)
        .iter()
        .map(|v| v.as_bytes().iter().map(|&b| char::from(b)).collect())
        .collect();
    (!values.is_empty()).then_some(values)
}

/// A URL without its query, fragment and user information. When it is not clear which part
/// of the text is user information, none of it is shown.
fn redact_url(url: &str) -> String {
    const HIDDEN: &str = "<redacted>";
    let url = &url[..url.find(['?', '#']).unwrap_or(url.len())];
    let unusual = !url.bytes().all(|b| b.is_ascii_graphic());
    if unusual && url.contains('@') {
        return HIDDEN.to_owned();
    }
    let slash = |c: char| c == '/' || c == '\\';
    let mut chars = url.chars();
    if chars.next() == Some('/') && !chars.next().is_some_and(slash) {
        return url.to_owned();
    }
    let scheme = url.find(':').filter(|&colon| {
        url.starts_with(|c: char| c.is_ascii_alphabetic())
            && url[..colon]
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
    });
    let after_scheme = scheme.map_or(0, |colon| colon + 1);
    let rest = url[after_scheme..].trim_start_matches(slash);
    let start = url.len() - rest.len();
    if start == after_scheme {
        // No authority is marked.
        return if url.contains('@') {
            HIDDEN.to_owned()
        } else {
            url.to_owned()
        };
    }
    let end = rest.find(slash).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let host = &authority[authority.rfind('@').map_or(0, |at| at + 1)..];
    // `user:password` cut short by a `/`, `?` or `#` reads as a host with a bad port.
    let after_address = host.rfind(']').map_or(host, |i| &host[i..]);
    if let Some((_, port)) = after_address.split_once(':')
        && !port.bytes().all(|b| b.is_ascii_digit())
    {
        return format!("{}{HIDDEN}", &url[..start]);
    }
    format!("{}{host}{path}", &url[..start])
}

/// Printable ASCII as it is; quotes, backslashes and every other byte as `\xNN`. At most
/// [`MAX_SHOWN`] characters of the text are used.
fn escape(text: &str) -> String {
    let mut out = String::new();
    for (i, c) in text.chars().enumerate() {
        if i == MAX_SHOWN {
            out.push_str("...(truncated)");
            break;
        }
        match c {
            ' '..='~' if c != '"' && c != '\\' => out.push(c),
            _ => out.push_str(&format!("\\x{:02x}", u32::from(c))),
        }
    }
    out
}

/// The printable text of each field, before joining, escaping and cutting.
fn visible(show: Show, values: &[String]) -> Vec<String> {
    match show {
        Show::Url => values.iter().map(|v| redact_url(v)).collect(),
        _ => values.to_vec(),
    }
}

/// The fields of a header as one printed value.
fn shown(show: Show, values: Option<&[String]>) -> String {
    match values {
        None => "<absent>".to_owned(),
        Some(_) if show == Show::Redacted => "<redacted>".to_owned(),
        Some(values) => format!("\"{}\"", escape(&visible(show, values).join(", "))),
    }
}

/// `baseline=.. candidate=..` for two values that differ, with a note when the field counts
/// differ or both print alike.
fn pair(show: Show, baseline: Option<&[String]>, candidate: Option<&[String]>) -> String {
    let (a, b) = (shown(show, baseline), shown(show, candidate));
    let mut out = format!("baseline={a} candidate={b}");
    let (Some(x), Some(y)) = (baseline, candidate) else {
        return out;
    };
    if x.len() != y.len() {
        out.push_str(&format!(
            " (differs in number of fields: baseline {}, candidate {})",
            x.len(),
            y.len()
        ));
    } else if a == b && show != Show::Redacted {
        let (seen_x, seen_y) = (visible(show, x), visible(show, y));
        let unqueried = |values: &[String]| -> Vec<String> {
            values
                .iter()
                .map(|u| u[..u.find(['?', '#']).unwrap_or(u.len())].to_owned())
                .collect()
        };
        out.push_str(if seen_x.join(", ") != seen_y.join(", ") {
            " (differs past the shown part)"
        } else if seen_x != seen_y {
            " (differs in how the fields are split)"
        } else if show == Show::Url && unqueried(x) == unqueried(y) {
            " (differs in query or fragment)"
        } else {
            " (differs in userinfo or another redacted part)"
        });
    }
    out
}

/// Method, Host and the path without its query. All three passed sample validation.
fn describe(line: u64, request: &Request) -> String {
    let path = without_query(&request.path);
    format!(
        "line={line} {} {} {}",
        escape(&request.method),
        escape(&request.host),
        // Backslashes and quotes are shown as sent: the path is visible ASCII.
        cut(path)
    )
}

fn cut(path: &str) -> String {
    match path.char_indices().nth(MAX_SHOWN) {
        Some((end, _)) => format!("{}...(truncated)", &path[..end]),
        None => path.to_owned(),
    }
}

/// What happened to one sample line that was sent.
enum Outcome {
    /// With the compared values, for `--verbose`.
    Matched(String),
    Mismatched(Mismatch),
    Failed(&'static str, Failure),
}

struct Run {
    baseline: Side,
    candidate: Side,
    timeout: Duration,
    compare: Vec<HeaderName>,
    verbose: bool,
}

impl Run {
    async fn head(&self, side: &Side, prepared: &Prepared) -> Result<Head, Failure> {
        timeout(self.timeout, exchange(side, prepared))
            .await
            .unwrap_or(Err(Failure::Timeout))
    }

    /// Baseline first; when it fails the candidate is not asked.
    async fn compare(&self, line: u64, prepared: Prepared) -> (u64, Request, Outcome) {
        let heads = match self.head(&self.baseline, &prepared).await {
            Err(e) => Err(("baseline", e)),
            Ok(a) => match self.head(&self.candidate, &prepared).await {
                Err(e) => Err(("candidate", e)),
                Ok(b) => Ok((a, b)),
            },
        };
        let request = prepared.request;
        let (a, b) = match heads {
            Ok(heads) => heads,
            Err((side, failure)) => return (line, request, Outcome::Failed(side, failure)),
        };
        let status_differs = (a.status != b.status).then_some((a.status, b.status));
        let location = (fields(&a.headers, &LOCATION), fields(&b.headers, &LOCATION));
        let location_differs = (location.0 != location.1).then(|| location.clone());
        let mut header_differs = Vec::new();
        for name in &self.compare {
            let (x, y) = (fields(&a.headers, name), fields(&b.headers, name));
            if x != y {
                header_differs.push((name.as_str().to_owned(), x, y));
            }
        }
        let outcome = if status_differs.is_none()
            && location_differs.is_none()
            && header_differs.is_empty()
        {
            let mut seen = String::new();
            if self.verbose {
                seen = format!(
                    "status={} location={}",
                    a.status,
                    shown(Show::Url, location.0.as_deref())
                );
                for name in &self.compare {
                    let value = fields(&a.headers, name);
                    let value = shown(how_to_show(name.as_str()), value.as_deref());
                    seen.push_str(&format!(" {name}={value}"));
                }
            }
            Outcome::Matched(seen)
        } else {
            Outcome::Mismatched(Mismatch {
                request: request.clone(),
                status_differs,
                location_differs,
                header_differs,
            })
        };
        (line, request, outcome)
    }
}

fn mismatch_line(m: &Mismatch) -> String {
    let mut parts = Vec::new();
    if let Some((a, b)) = m.status_differs {
        parts.push(format!("status baseline={a} candidate={b}"));
    }
    if let Some((a, b)) = &m.location_differs {
        let values = pair(Show::Url, a.as_deref(), b.as_deref());
        parts.push(format!("location {values}"));
    }
    for (name, a, b) in &m.header_differs {
        let values = pair(how_to_show(name), a.as_deref(), b.as_deref());
        parts.push(format!("header {name} {values}"));
    }
    parts.join("; ")
}

fn record<W: Write>(
    done: Result<(u64, Request, Outcome), JoinError>,
    report: &mut Report,
    out: &mut W,
) -> Result<(), Fatal> {
    let (line, request, outcome) = done.map_err(|_| Fatal::Task)?;
    match outcome {
        Outcome::Matched(seen) => {
            report.matched += 1;
            if report.verbose {
                writeln!(out, "MATCH {}: {seen}", describe(line, &request))?;
            }
        }
        Outcome::Mismatched(m) => {
            report.mismatched += 1;
            writeln!(
                out,
                "MISMATCH {}: {}",
                describe(line, &m.request),
                mismatch_line(&m)
            )?;
        }
        Outcome::Failed(side, failure) => {
            report.errors += 1;
            writeln!(out, "ERROR {}: {side}: {failure}", describe(line, &request))?;
        }
    }
    Ok(())
}

/// Replays `sample` and writes one line per mismatch and error (and per match when verbose)
/// as requests finish, then the summary. Stops sending when the report cannot be written.
pub async fn run<R: BufRead, W: Write>(
    options: &Options,
    sample: R,
    out: &mut W,
) -> Result<Report, Fatal> {
    let limit = options.timeout;
    let mut compare = vec![CONTENT_TYPE];
    for name in &options.compare {
        // Location has its own comparison.
        if *name != LOCATION && !compare.contains(name) {
            compare.push(name.clone());
        }
    }
    let run = Arc::new(Run {
        baseline: Side::new("--baseline", &options.baseline, true, limit).await?,
        candidate: Side::new(
            "--candidate",
            &options.candidate,
            !options.insecure_candidate,
            limit,
        )
        .await?,
        timeout: limit,
        compare,
        verbose: options.verbose,
    });
    let concurrency = options.concurrency.clamp(1, MAX_CONCURRENCY);
    let permits = Arc::new(Semaphore::new(concurrency));
    let mut tasks = JoinSet::new();
    let mut report = Report {
        verbose: options.verbose,
        ..Report::default()
    };

    for item in SampleReader::new(sample) {
        if report.total == options.max_lines {
            report.truncated = true;
            break;
        }
        report.total += 1;
        let request = match item {
            Ok(request) => request,
            Err(e) => match e.kind {
                SampleErrorKind::Io(kind) => return Err(Fatal::Read(kind)),
                _ => {
                    report.skipped_invalid += 1;
                    continue;
                }
            },
        };
        // Only methods that are safe to repeat; there is no way to add others.
        if request.method != "GET" && request.method != "HEAD" {
            report.skipped_method += 1;
            continue;
        }
        let Some(prepared) = prepare(request, &options.replay) else {
            report.skipped_invalid += 1;
            continue;
        };
        // Waiting here bounds both the load on the servers and the tasks held in memory.
        let permit = permits
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| Fatal::Task)?;
        while let Some(done) = tasks.try_join_next() {
            record(done, &mut report, out)?;
        }
        let (run, line) = (run.clone(), report.total);
        tasks.spawn(async move {
            let done = run.compare(line, prepared).await;
            drop(permit);
            done
        });
    }
    while let Some(done) = tasks.join_next().await {
        record(done, &mut report, out)?;
    }
    report.write_summary(out)?;
    Ok(report)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression caught: part of a URL's user information, query or fragment is printed.
    #[test]
    fn urls_are_printed_without_userinfo_query_or_fragment() {
        for (url, shown) in [
            ("/a/b?SECRET", "/a/b"),
            ("/a#SECRET", "/a"),
            ("/pkg/@scope/x", "/pkg/@scope/x"),
            ("next?SECRET", "next"),
            (
                "https://t.example:8443/p?SECRET",
                "https://t.example:8443/p",
            ),
            ("https://[::1]:8443/p", "https://[::1]:8443/p"),
            ("https://SECRET@t.example/p", "https://t.example/p"),
            ("https://u:SECRET@x@t.example", "https://t.example"),
            ("//u:SECRET@t.example/p", "//t.example/p"),
            ("\\\\u:SECRET@t.example/p", "\\\\t.example/p"),
            ("/\\u:SECRET@t.example/p", "/\\t.example/p"),
            ("https:///u:SECRET@t.example", "https:///t.example"),
            ("https:u:SECRET@t.example", "<redacted>"),
            ("mailto:SECRET@t.example", "<redacted>"),
            ("u:SECRET@t.example", "<redacted>"),
            (" https://u:SECRET@t.example", "<redacted>"),
            ("ht\ttps://u:SECRET@t.example", "<redacted>"),
            ("https://u:SECRET/x@t.example", "https://<redacted>"),
            ("https://u:SECRET?x@t.example", "https://<redacted>"),
            ("https://u:SECRET#x@t.example", "https://<redacted>"),
        ] {
            assert_eq!(redact_url(url), shown, "{url:?}");
        }
    }

    #[test]
    fn base_urls_hold_only_scheme_host_and_port() {
        let parsed = |url| BaseUrl::parse(url).map(|u| (u.tls, u.host, u.port));
        assert_eq!(
            parsed("http://a.example"),
            Some((false, "a.example".into(), 80))
        );
        assert_eq!(
            parsed("https://a.example/"),
            Some((true, "a.example".into(), 443))
        );
        assert_eq!(
            parsed("https://[::1]:8443"),
            Some((true, "::1".into(), 8443))
        );
        assert_eq!(parsed("https://[::1]"), Some((true, "::1".into(), 443)));
        assert_eq!(parsed("https://[::1]x"), None);
    }

    #[test]
    fn the_server_name_drops_port_brackets_and_trailing_dot() {
        for (host, name) in [
            ("a.example:8443", "a.example"),
            ("a.example.", "a.example"),
            ("[::1]:8443", "::1"),
        ] {
            assert_eq!(
                server_name(host),
                ServerName::try_from(name.to_owned()).ok()
            );
            assert!(server_name(host).is_some());
        }
    }

    /// Regression caught: a sample of any length is replayed in full.
    #[test]
    fn a_long_sample_is_cut_at_the_line_limit() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let url = BaseUrl::parse("http://127.0.0.1:9").unwrap();
        let options = Options {
            baseline: url.clone(),
            candidate: url,
            concurrency: 1,
            timeout: Duration::from_secs(1),
            insecure_candidate: false,
            replay: Vec::new(),
            compare: Vec::new(),
            verbose: false,
            max_lines: 2,
        };
        // POST lines are never sent, so nothing is connected to.
        let line = "{\"method\":\"POST\",\"path\":\"/\",\"host\":\"a.example\",\"headers\":{}}\n";
        for (lines, truncated) in [(2, false), (3, true)] {
            let sample = line.repeat(lines);
            let mut out = Vec::new();
            let report = runtime
                .block_on(run(&options, sample.as_bytes(), &mut out))
                .unwrap();
            assert_eq!((report.total, report.truncated), (2, truncated));
            let out = String::from_utf8(out).unwrap();
            assert_eq!(out.contains("sample truncated"), truncated);
        }
    }

    /// Regression caught: `{:?}` of a result carries the query or a header value.
    #[test]
    fn debug_output_holds_no_query_or_header_value() {
        let secret = |s: &str| Some(vec![format!("SECRET-{s}")]);
        let mismatch = Mismatch {
            request: Request {
                method: "GET".into(),
                path: "/seen?q=SECRET-QUERY".into(),
                host: "a.example".into(),
                headers: [("X-Key".to_owned(), "SECRET-HEADER".to_owned())].into(),
            },
            status_differs: Some((200, 404)),
            location_differs: Some((secret("LOCATION"), None)),
            header_differs: vec![("x-other".into(), secret("A"), secret("B"))],
        };
        let report = Report::default();
        let debug = format!("{mismatch:?} {mismatch:#?} {report:?} {report:#?}");
        assert!(!debug.contains("SECRET"), "{debug}");
        for kept in ["a.example", "/seen", "404", "x-other"] {
            assert!(debug.contains(kept), "{kept}: {debug}");
        }
    }
}
