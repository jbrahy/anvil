//! Health checks, passive marking and the immediate 503. Upstreams are raw loopback
//! servers that record what they were asked and answer with a scripted status. Checks
//! run on real time with short intervals; the passive timer test uses paused time.

use anvil_config::Duration;
use anvil_config::schema::{HealthCheck, HealthHeaders, HealthKind, Upstream, UpstreamTls};
use anvil_policy::Host;
use anvil_proxy::{AdminState, ProxyBody, ProxyError, Upstreams};
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU16, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration as Std, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// (request line, Host header, SNI)
type Req = (String, String, Option<String>);
type Seen = Arc<Mutex<Vec<Req>>>;

const CHECK: &str = "/healthz";

/// A scripted origin. `status` answers every request.
struct Origin {
    addr: SocketAddr,
    status: Arc<AtomicU16>,
    accepted: Arc<AtomicUsize>,
    /// Connections that carried at least one non-check request.
    req_conns: Arc<AtomicUsize>,
    /// (request line, Host header, SNI) of every request.
    seen: Seen,
    /// The accept loop; it owns the listener.
    accept: Option<tokio::task::JoinHandle<()>>,
}

impl Origin {
    /// Closes the listener, and returns once the port refuses connections. Connections
    /// already accepted stay open.
    async fn stop(&self) {
        self.accept.as_ref().expect("an accept task").abort();
        let deadline = Instant::now() + Std::from_secs(5);
        while tokio::net::TcpStream::connect(self.addr).await.is_ok() {
            assert!(Instant::now() < deadline, "the listener never closed");
            tokio::time::sleep(Std::from_millis(5)).await;
        }
    }

    fn checks(&self) -> Vec<Req> {
        self.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(l, _, _)| l.contains(CHECK))
            .cloned()
            .collect()
    }
    fn non_checks(&self) -> usize {
        let total = self.seen.lock().unwrap().len();
        total - self.checks().len()
    }
}

async fn origin(status: u16) -> Origin {
    origin_on("127.0.0.1:0", status, None).await
}

async fn origin_on(bind: &str, status: u16, tls: Option<Arc<rustls::ServerConfig>>) -> Origin {
    origin_with(bind, status, tls, false).await
}

/// `keep`: serve many requests per connection (no `Connection: close`).
async fn origin_with(
    bind: &str,
    status: u16,
    tls: Option<Arc<rustls::ServerConfig>>,
    keep: bool,
) -> Origin {
    let l = TcpListener::bind(bind).await.unwrap();
    let mut o = Origin {
        addr: l.local_addr().unwrap(),
        status: Arc::new(AtomicU16::new(status)),
        accepted: Arc::default(),
        req_conns: Arc::default(),
        seen: Arc::default(),
        accept: None,
    };
    let (st, acc, seen, rc) = (
        o.status.clone(),
        o.accepted.clone(),
        o.seen.clone(),
        o.req_conns.clone(),
    );
    o.accept = Some(tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            acc.fetch_add(1, Ordering::SeqCst);
            let (st, seen, rc) = (st.clone(), seen.clone(), rc.clone());
            let tls = tls.clone();
            tokio::spawn(async move {
                match tls {
                    None => serve(s, None, st, seen, rc, keep).await,
                    Some(cfg) => {
                        let Ok(t) = TlsAcceptor::from(cfg).accept(s).await else {
                            return;
                        };
                        let sni = t.get_ref().1.server_name().map(str::to_owned);
                        serve(t, Some(sni), st, seen, rc, keep).await
                    }
                }
            });
        }
    }));
    o
}

async fn serve<S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin>(
    mut s: S,
    sni: Option<Option<String>>,
    st: Arc<AtomicU16>,
    seen: Seen,
    req_conns: Arc<AtomicUsize>,
    keep: bool,
) {
    let mut counted = false;
    let mut buf = Vec::new();
    let mut chunk = [0u8; 1024];
    loop {
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        buf.clear();
        let line = text.lines().next().unwrap_or_default().to_owned();
        let host = text
            .lines()
            .find_map(|l| {
                l.strip_prefix("Host: ")
                    .or_else(|| l.strip_prefix("host: "))
            })
            .unwrap_or_default()
            .to_owned();
        if !line.contains(CHECK) && !counted {
            counted = true;
            req_conns.fetch_add(1, Ordering::SeqCst);
        }
        seen.lock()
            .unwrap()
            .push((line, host, sni.clone().flatten()));
        let code = st.load(Ordering::SeqCst);
        let conn = if keep { "keep-alive" } else { "close" };
        let _ = s
            .write_all(
                format!("HTTP/1.1 {code} X\r\nContent-Length: 2\r\nConnection: {conn}\r\n\r\nok")
                    .as_bytes(),
            )
            .await;
        if !keep {
            let _ = s.shutdown().await;
            return;
        }
    }
}

fn tls_server(sans: &[&str]) -> Arc<rustls::ServerConfig> {
    tls_server_and_pem(sans).0
}

fn ms(n: u64) -> Duration {
    Duration(Std::from_millis(n))
}

fn health(interval: Duration) -> HealthCheck {
    HealthCheck {
        kind: HealthKind::Http,
        path: Some(CHECK.to_string()),
        interval,
        timeout: ms(40),
        method: None,
        host: None,
        headers: None,
        expect_status: None,
        rise: 2,
        fall: 3,
    }
}

fn cfg(
    servers: &[SocketAddr],
    health: Option<HealthCheck>,
    tls: Option<UpstreamTls>,
) -> BTreeMap<String, Upstream> {
    let mut m = BTreeMap::new();
    m.insert(
        "u".to_string(),
        Upstream {
            servers: servers.iter().map(|a| a.to_string().into()).collect(),
            health,
            connect_timeout: Some(Duration(Std::from_secs(2))),
            timeout: Some(Duration(Std::from_secs(5))),
            tls,
            max_connections: None,
            max_requests_per_client: None,
            adaptive_limit: None,
            all_backups: None,
        },
    );
    m
}

async fn get(ups: &Upstreams) -> Result<u16, ProxyError> {
    let body: ProxyBody = Full::new(Bytes::new())
        .map_err(|e: Infallible| match e {})
        .boxed();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/p")
        .header("host", "site.test")
        .body(body)
        .unwrap();
    let resp = ups
        .send("u", &Host::parse("site.test").unwrap(), req)
        .await?;
    let s = resp.status().as_u16();
    resp.into_body().collect().await.unwrap();
    Ok(s)
}

/// Polls `f` every 5ms for up to 10s.
async fn until<F: FnMut() -> bool>(mut f: F) {
    let deadline = Instant::now() + Std::from_secs(10);
    while !f() {
        assert!(Instant::now() < deadline, "condition not reached in 10s");
        tokio::time::sleep(Std::from_millis(5)).await;
    }
}

/// Polls requests until one returns `want` (Ok status, or the error).
async fn until_result(ups: &Upstreams, want: Result<u16, ProxyError>) {
    let deadline = Instant::now() + Std::from_secs(10);
    while get(ups).await != want {
        assert!(Instant::now() < deadline, "never saw {want:?}");
        tokio::time::sleep(Std::from_millis(5)).await;
    }
}

/// Regression caught: servers start down, so a fresh start or reload answers 503 until
/// the first checks pass.
#[tokio::test]
async fn starts_up() {
    let o = origin(500).await;
    // Interval of an hour: only the first check runs, one failure of three.
    let ups = Upstreams::from_config(&cfg(
        &[o.addr],
        Some(health(Duration(Std::from_secs(3600)))),
        None,
    ));
    assert_eq!(get(&ups).await, Ok(500));
}

/// Regression caught: `fall` is ignored (one failed check marks the server down, or it
/// never goes down).
#[tokio::test]
async fn goes_down_after_fall_failures() {
    let o = origin(500).await;
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(health(ms(60))), None));
    until_result(&ups, Err(ProxyError::NoServer)).await;
    // First seen down: no earlier than the third failed check.
    assert!(o.checks().len() >= 3, "{} checks", o.checks().len());
}

/// Regression caught: `rise` is ignored (one good check brings the server back), or a
/// recovered server is never put back.
#[tokio::test]
async fn recovers_after_rise() {
    let o = origin(500).await;
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(health(ms(60))), None));
    until_result(&ups, Err(ProxyError::NoServer)).await;
    let failed = o.checks().len();
    o.status.store(200, Ordering::SeqCst);
    until_result(&ups, Ok(200)).await;
    // Traffic returns on the second good check, not the first.
    assert!(
        o.checks().len() >= failed + 2,
        "{} checks",
        o.checks().len()
    );
}

/// Regression caught: `expect_status` is ignored and only 2xx counts, or any answer counts.
#[tokio::test]
async fn expect_status_classes() {
    // 302 is a failure by default.
    let o = origin(302).await;
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(health(ms(60))), None));
    until_result(&ups, Err(ProxyError::NoServer)).await;
    // "200,204" and "2xx,3xx" accept it.
    for (expect, status) in [("2xx,3xx", 302), ("200,204", 204)] {
        let o = origin(status).await;
        let mut h = health(ms(40));
        h.expect_status = Some(expect.to_string());
        let ups = Upstreams::from_config(&cfg(&[o.addr], Some(h), None));
        until(|| o.checks().len() >= 6).await;
        assert_eq!(get(&ups).await, Ok(status), "{expect}");
    }
    // "200,204" refuses a 201.
    let o = origin(201).await;
    let mut h = health(ms(60));
    h.expect_status = Some("200,204".to_string());
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(h), None));
    until_result(&ups, Err(ProxyError::NoServer)).await;
}

/// Regression caught: the check sends the wrong method or path, or the server address
/// instead of `host` as the Host header.
#[tokio::test]
async fn health_host_header_sent() {
    let o = origin(200).await;
    let mut h = health(ms(60));
    h.host = Some("app.internal".to_string());
    h.method = Some("HEAD".to_string());
    let _ups = Upstreams::from_config(&cfg(&[o.addr], Some(h), None));
    until(|| !o.checks().is_empty()).await;
    let (line, host, _) = o.checks()[0].clone();
    assert_eq!(line, format!("HEAD {CHECK} HTTP/1.1"));
    assert_eq!(host, "app.internal");

    // Default: the server address.
    let o = origin(200).await;
    let _ups = Upstreams::from_config(&cfg(&[o.addr], Some(health(ms(60))), None));
    until(|| !o.checks().is_empty()).await;
    assert_eq!(o.checks()[0].0, format!("GET {CHECK} HTTP/1.1"));
    assert_eq!(o.checks()[0].1, o.addr.to_string());
}

/// A loopback server that keeps the head of every request it gets and answers 200.
async fn head_recorder() -> (SocketAddr, Arc<Mutex<Vec<String>>>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let heads: Arc<Mutex<Vec<String>>> = Arc::default();
    let h = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let h = h.clone();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                h.lock()
                    .unwrap()
                    .push(String::from_utf8_lossy(&buf).into_owned());
                let _ = s
                    .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    (addr, heads)
}

fn headers(pairs: &[(&str, &str)]) -> HealthHeaders {
    HealthHeaders::from_iter(pairs.iter().map(|(n, v)| (n.to_string(), v.to_string())))
}

/// Regression caught: `health.headers` are not sent, are sent before anvil's own headers
/// or out of name order.
#[tokio::test]
async fn health_extra_headers_sent_after_own_in_name_order() {
    let (addr, heads) = head_recorder().await;
    let mut h = health(ms(60));
    h.headers = Some(headers(&[
        ("X-Zed", "last"),
        ("Authorization", "Bearer abc"),
        ("x-mid", "a b"),
    ]));
    let _ups = Upstreams::from_config(&cfg(&[addr], Some(h), None));
    until(|| !heads.lock().unwrap().is_empty()).await;
    let head = heads.lock().unwrap()[0].clone();
    assert_eq!(
        head,
        format!(
            "GET {CHECK} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: anvil-health\r\nAccept: */*\r\nConnection: close\r\nAuthorization: Bearer abc\r\nX-Zed: last\r\nx-mid: a b\r\n\r\n"
        )
    );
}

/// Regression caught: a config built without validation (compile refuses these) injects
/// a header or a second request through a value or name with CR or LF, or replaces Host.
#[tokio::test]
async fn health_invalid_extra_headers_are_never_sent() {
    let (addr, heads) = head_recorder().await;
    let mut h = health(ms(60));
    h.headers = Some(headers(&[
        ("X-Bad", "a\r\nX-Injected: 1"),
        ("X-Bad2\r\nX-Injected", "1"),
        ("Host", "evil.example"),
        ("X-Good", "yes"),
    ]));
    let _ups = Upstreams::from_config(&cfg(&[addr], Some(h), None));
    until(|| !heads.lock().unwrap().is_empty()).await;
    let head = heads.lock().unwrap()[0].clone();
    assert!(!head.contains("Injected"), "{head:?}");
    assert!(!head.contains("evil.example"), "{head:?}");
    assert!(!head.contains("X-Bad"), "{head:?}");
    assert!(
        head.ends_with("Connection: close\r\nX-Good: yes\r\n\r\n"),
        "{head:?}"
    );
}

/// Regression caught: a configured `Accept` is sent next to anvil's own `Accept: */*`,
/// so the origin sees two.
#[tokio::test]
async fn health_configured_accept_replaces_the_default() {
    let (addr, heads) = head_recorder().await;
    let mut h = health(ms(60));
    h.headers = Some(headers(&[("accept", "application/json"), ("X-A", "1")]));
    let _ups = Upstreams::from_config(&cfg(&[addr], Some(h), None));
    until(|| !heads.lock().unwrap().is_empty()).await;
    let head = heads.lock().unwrap()[0].clone();
    assert_eq!(
        head,
        format!(
            "GET {CHECK} HTTP/1.1\r\nHost: {addr}\r\nUser-Agent: anvil-health\r\nConnection: close\r\nX-A: 1\r\naccept: application/json\r\n\r\n"
        )
    );
}

/// Regression caught: a config built without validation (compile refuses these) puts CR
/// or LF into the request line or the Host header, injecting headers or a second request.
/// A bad value fails the check instead; nothing is sent.
#[tokio::test]
async fn health_invalid_request_line_or_host_is_never_sent() {
    let bad: [fn(&mut HealthCheck); 4] = [
        |h| h.method = Some("GET /x HTTP/1.1\r\nX-Injected: 1\r\n\r\nGET".to_string()),
        |h| h.path = Some("/h\r\nX-Injected: 1".to_string()),
        |h| h.path = Some("/h HTTP/1.1\r\nX-Injected: 1".to_string()),
        |h| h.host = Some("a.test\r\nX-Injected: 1".to_string()),
    ];
    for set in bad {
        let (addr, heads) = head_recorder().await;
        let mut h = health(ms(60));
        h.fall = 1;
        set(&mut h);
        let ups = Upstreams::from_config(&cfg(&[addr], Some(h), None));
        until(|| !healthy(&ups)).await;
        tokio::time::sleep(Std::from_millis(150)).await;
        let heads = heads.lock().unwrap();
        assert!(heads.iter().all(|h| !h.contains("Injected")), "{heads:?}");
        assert!(heads.is_empty(), "a request was sent: {heads:?}");
    }
}

fn tls_cfg(verify: bool, sni: &str) -> UpstreamTls {
    UpstreamTls {
        verify,
        sni: sni.to_string(),
        ca_file: None,
    }
}

/// Regression caught: checks to a TLS upstream are sent in cleartext, ignore `verify`,
/// or use the wrong SNI. A fixed `tls.sni` is what traffic sends, so the check sends it
/// too; `health.host` is the Host header, and the SNI only when `sni = "host"`.
#[tokio::test]
async fn tls_health_check() {
    // Fixed sni plus health.host: SNI is the fixed name, Host header is health.host.
    let o = origin_on("127.0.0.1:0", 200, Some(tls_server(&["app.internal"]))).await;
    let mut h = health(ms(60));
    h.host = Some("app.internal".to_string());
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(h), Some(tls_cfg(false, "fixed.test"))));
    until(|| !o.checks().is_empty()).await;
    assert_eq!(o.checks()[0].2.as_deref(), Some("fixed.test"));
    assert_eq!(o.checks()[0].1, "app.internal");
    drop(ups);

    // sni = "host" plus health.host: SNI and Host header are both health.host.
    let o = origin_on("127.0.0.1:0", 200, Some(tls_server(&["app.internal"]))).await;
    let mut h = health(ms(60));
    h.host = Some("app.internal".to_string());
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(h), Some(tls_cfg(false, "host"))));
    until(|| !o.checks().is_empty()).await;
    assert_eq!(o.checks()[0].2.as_deref(), Some("app.internal"));
    assert_eq!(o.checks()[0].1, "app.internal");
    drop(ups);

    // No health.host: the fixed sni.
    let o = origin_on("127.0.0.1:0", 200, Some(tls_server(&["fixed.test"]))).await;
    let _ups = Upstreams::from_config(&cfg(
        &[o.addr],
        Some(health(ms(60))),
        Some(tls_cfg(false, "fixed.test")),
    ));
    until(|| !o.checks().is_empty()).await;
    assert_eq!(o.checks()[0].2.as_deref(), Some("fixed.test"));

    // verify = true and an untrusted certificate: the check fails, the server goes down.
    let o = origin_on("127.0.0.1:0", 200, Some(tls_server(&["fixed.test"]))).await;
    let ups = Upstreams::from_config(&cfg(
        &[o.addr],
        Some(health(ms(60))),
        Some(tls_cfg(true, "fixed.test")),
    ));
    until_result(&ups, Err(ProxyError::NoServer)).await;
    assert!(o.checks().is_empty());
}

fn tcp_health(interval: Duration) -> HealthCheck {
    HealthCheck {
        kind: HealthKind::Tcp,
        path: None,
        ..health(interval)
    }
}

/// A loopback listener that accepts, keeps every connection open and never writes.
/// Returns its address, the connections accepted and the bytes received on them.
async fn silent() -> (SocketAddr, Arc<AtomicUsize>, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let (accepted, bytes) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (a, b) = (accepted.clone(), bytes.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            a.fetch_add(1, Ordering::SeqCst);
            let b = b.clone();
            tokio::spawn(async move {
                let mut chunk = [0u8; 1024];
                while let Ok(n) = s.read(&mut chunk).await {
                    if n == 0 {
                        return;
                    }
                    b.fetch_add(n, Ordering::SeqCst);
                }
            });
        }
    });
    (addr, accepted, bytes)
}

fn healthy(ups: &Upstreams) -> bool {
    ups.servers().next().unwrap().healthy
}

/// Regression caught: a TCP check sends an HTTP request or waits for an answer, so a
/// service that does not speak HTTP is marked down.
#[tokio::test]
async fn tcp_check_passes_on_connect_alone() {
    let (addr, accepted, bytes) = silent().await;
    let mut h = tcp_health(ms(60));
    h.fall = 1;
    let ups = Upstreams::from_config(&cfg(&[addr], Some(h), None));
    until(|| accepted.load(Ordering::SeqCst) >= 4).await;
    assert!(healthy(&ups), "a connect alone must pass");
    assert_eq!(bytes.load(Ordering::SeqCst), 0, "a TCP check sent bytes");

    // The same listener fails an HTTP check: it never answers.
    let (addr, _, _) = silent().await;
    let mut h = health(ms(60));
    h.fall = 1;
    let ups = Upstreams::from_config(&cfg(&[addr], Some(h), None));
    until(|| !healthy(&ups)).await;
}

/// Regression caught: a TCP check passes without a connection, or `fall` and `rise` do
/// not apply to it.
#[tokio::test]
async fn tcp_check_fails_on_a_closed_port_and_recovers() {
    let addr = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let mut h = tcp_health(ms(60));
    h.rise = 2;
    h.fall = 3;
    let ups = Upstreams::from_config(&cfg(&[addr], Some(h), None));
    let t = Instant::now();
    until(|| !healthy(&ups)).await;
    // Down on the third failure: the first runs at once, then one per 60ms.
    assert!(t.elapsed() >= Std::from_millis(100), "{:?}", t.elapsed());
    // Open the port: back up after `rise` connects.
    let l = TcpListener::bind(addr).await.unwrap();
    let accepted = Arc::new(AtomicUsize::new(0));
    let a = accepted.clone();
    tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            a.fetch_add(1, Ordering::SeqCst);
            held.push(s);
        }
    });
    until(|| healthy(&ups)).await;
    assert!(
        accepted.load(Ordering::SeqCst) >= 2,
        "up before rise connects"
    );
}

/// A TLS server for `sans` and its certificate as PEM, to trust with `tls.ca_file`.
fn tls_server_and_pem(sans: &[&str]) -> (Arc<rustls::ServerConfig>, String) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = sans
        .iter()
        .map(|s| rcgen::SanType::DnsName((*s).try_into().unwrap()))
        .collect();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der())),
    )
    .unwrap();
    (Arc::new(config), cert.pem())
}

/// Regression caught: a TCP check on a TLS upstream passes on the connect alone, so a
/// server whose TLS is broken or whose certificate fails verification stays up; or it
/// ignores `ca_file` and fails a server traffic would accept.
#[tokio::test]
async fn tcp_check_on_tls_upstream_needs_the_handshake() {
    // A listener that never speaks TLS: the handshake does not finish within timeout.
    let (addr, accepted, _) = silent().await;
    let mut h = tcp_health(ms(60));
    h.fall = 1;
    let ups = Upstreams::from_config(&cfg(
        &[addr],
        Some(h.clone()),
        Some(tls_cfg(false, "fixed.test")),
    ));
    until(|| !healthy(&ups)).await;
    assert!(accepted.load(Ordering::SeqCst) >= 1);
    drop(ups);

    // A certificate verification rejects: down.
    let o = origin_on("127.0.0.1:0", 200, Some(tls_server(&["fixed.test"]))).await;
    let ups = Upstreams::from_config(&cfg(
        &[o.addr],
        Some(h.clone()),
        Some(tls_cfg(true, "fixed.test")),
    ));
    until(|| !healthy(&ups)).await;
    drop(ups);

    // The same certificate trusted through ca_file: the handshake completes, the server
    // stays up, and no request is sent.
    let (server, pem) = tls_server_and_pem(&["fixed.test"]);
    let dir = tempfile::tempdir().unwrap();
    let ca = dir.path().join("ca.pem");
    std::fs::write(&ca, pem).unwrap();
    let o = origin_on("127.0.0.1:0", 200, Some(server)).await;
    let tls = UpstreamTls {
        ca_file: Some(ca),
        ..tls_cfg(true, "fixed.test")
    };
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(h), Some(tls)));
    until(|| o.accepted.load(Ordering::SeqCst) >= 4).await;
    assert!(healthy(&ups), "a verified handshake must pass");
    assert!(
        o.seen.lock().unwrap().is_empty(),
        "a TCP check sent a request"
    );
}

/// Regression caught: connect failures are not counted (a dead server is dialed forever),
/// or one failure marks it down.
#[tokio::test]
async fn passive_connect_failures_mark_down() {
    let dead = {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        l.local_addr().unwrap()
    };
    let ups = Upstreams::from_config(&cfg(&[dead], None, None));
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Err(ProxyError::Connect));
    }
    assert_eq!(get(&ups).await, Err(ProxyError::NoServer));
}

/// Regression caught: a passively downed server never returns when there is no active
/// check (permanent outage), or returns at once (no down time). Paused time.
#[tokio::test(start_paused = true)]
async fn passive_down_expires_without_active_check() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    drop(l);
    let ups = Upstreams::from_config(&cfg(&[addr], None, None));
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Err(ProxyError::Connect));
    }
    assert_eq!(get(&ups).await, Err(ProxyError::NoServer));
    tokio::time::advance(Std::from_secs(9)).await;
    assert_eq!(get(&ups).await, Err(ProxyError::NoServer));
    // Past 10s the server is tried again: a connect error, not an instant 503.
    tokio::time::advance(Std::from_secs(2)).await;
    assert_eq!(get(&ups).await, Err(ProxyError::Connect));
}

/// Regression caught: the connector rotates over every server, down ones included.
#[tokio::test]
async fn down_server_skipped_in_rotation() {
    let good = origin(200).await;
    let bad = origin(500).await;
    let mut h = health(Duration(Std::from_secs(3600)));
    h.fall = 1;
    // The check marks `bad` down on its first run; `good` stays up.
    let ups = Upstreams::from_config(&cfg(&[good.addr, bad.addr], Some(h), None));
    until(|| !bad.checks().is_empty() && !good.checks().is_empty()).await;
    tokio::time::sleep(Std::from_millis(100)).await;
    for _ in 0..8 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!(bad.non_checks(), 0, "a down server received requests");
    assert_eq!(good.non_checks(), 8);
}

/// Regression caught: with every server down the connector still dials (or waits on the
/// connect timeout), so the 503 is slow or a connect error.
#[tokio::test]
async fn all_down_503_fast() {
    let o = origin(500).await;
    let mut h = health(Duration(Std::from_secs(3600)));
    h.fall = 1;
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(h), None));
    until_result(&ups, Err(ProxyError::NoServer)).await;
    let conns = o.accepted.load(Ordering::SeqCst);
    for _ in 0..20 {
        let t = Instant::now();
        assert_eq!(get(&ups).await, Err(ProxyError::NoServer));
        assert!(t.elapsed() < Std::from_millis(100), "{:?}", t.elapsed());
    }
    assert_eq!(
        o.accepted.load(Ordering::SeqCst),
        conns,
        "a down server was dialed"
    );
}

/// Regression caught: check tasks outlive `Upstreams` (a reload would leak a set of
/// checks per reload and keep probing removed servers).
#[tokio::test]
async fn checks_stop_when_upstreams_dropped() {
    let o = origin(200).await;
    let ups = Upstreams::from_config(&cfg(&[o.addr], Some(health(ms(30))), None));
    until(|| o.checks().len() >= 3).await;
    drop(ups);
    tokio::time::sleep(Std::from_millis(100)).await;
    let n = o.accepted.load(Ordering::SeqCst);
    tokio::time::sleep(Std::from_millis(300)).await;
    assert_eq!(o.accepted.load(Ordering::SeqCst), n, "checks kept running");
}

/// Regression caught: probes take the request-path connection permits, so a saturated
/// upstream (max_connections reached) fails its health checks and goes down.
#[tokio::test]
async fn probes_do_not_use_connection_permits() {
    let o = origin(200).await;
    let mut c = cfg(&[o.addr], Some(health(ms(30))), None);
    c.get_mut("u").unwrap().max_connections = Some(1);
    let ups = Upstreams::from_config(&c);
    // Hold the only permit: a response whose body is never read keeps its connection.
    let body: ProxyBody = Full::new(Bytes::new())
        .map_err(|e: Infallible| match e {})
        .boxed();
    let req = Request::builder()
        .uri("/p")
        .header("host", "site.test")
        .body(body)
        .unwrap();
    let held = ups
        .send("u", &Host::parse("site.test").unwrap(), req)
        .await
        .unwrap();
    // Probes must still reach the origin, one after another.
    until(|| o.checks().len() >= 8).await;
    drop(held);
}

/// Two keep-alive origins with fast checks (fall = 1, so one failed probe marks down).
async fn warm_pair() -> (Origin, Origin, Upstreams) {
    let a = origin_with("127.0.0.1:0", 200, None, true).await;
    let b = origin_with("127.0.0.1:0", 200, None, true).await;
    let mut h = health(ms(30));
    h.fall = 1;
    let ups = Upstreams::from_config(&cfg(&[a.addr, b.addr], Some(h), None));
    (a, b, ups)
}

/// Waits for `o` to run `n` more checks than it had.
async fn more_checks(o: &Origin, n: usize) {
    let want = o.checks().len() + n;
    until(|| o.checks().len() >= want).await;
}

/// Regression caught: requests keep going to a server that went down (its pooled
/// keep-alive connection is reused, or the server is still chosen).
#[tokio::test]
async fn pooled_connection_to_down_server_not_reused() {
    let (a, b, ups) = warm_pair().await;
    until(|| !a.checks().is_empty() && !b.checks().is_empty()).await;
    // Round-robin per request: one keep-alive connection to each.
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!((a.non_checks(), b.non_checks()), (1, 1));
    // a's health check starts failing.
    a.status.store(500, Ordering::SeqCst);
    more_checks(&a, 3).await;
    for _ in 0..4 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!(a.non_checks(), 1, "a down server received a request");
    assert_eq!(b.non_checks(), 5);
}

/// Regression caught: one server going down abandons the pooled connections of the
/// healthy ones (a shared pool key), forcing reconnects and holding their permits.
#[tokio::test]
async fn healthy_pool_survives_peer_down() {
    let (a, b, ups) = warm_pair().await;
    until(|| !a.checks().is_empty() && !b.checks().is_empty()).await;
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(
        (
            a.req_conns.load(Ordering::SeqCst),
            b.req_conns.load(Ordering::SeqCst)
        ),
        (1, 1)
    );
    a.status.store(500, Ordering::SeqCst);
    more_checks(&a, 3).await;
    for _ in 0..5 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!(b.non_checks(), 6);
    assert_eq!(
        b.req_conns.load(Ordering::SeqCst),
        1,
        "b's connection was not reused"
    );
}

/// Regression caught: a recovered server is never chosen again (or only once new
/// connections are forced).
#[tokio::test]
async fn recovered_server_gets_traffic_again() {
    let a = origin_with("127.0.0.1:0", 500, None, true).await;
    let b = origin_with("127.0.0.1:0", 200, None, true).await;
    let mut h = health(ms(30));
    h.fall = 1;
    h.rise = 1;
    let ups = Upstreams::from_config(&cfg(&[a.addr, b.addr], Some(h), None));
    // a fails its first check and is down; b takes everything.
    until(|| !a.checks().is_empty()).await;
    more_checks(&a, 2).await;
    for _ in 0..4 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!(a.non_checks(), 0);
    a.status.store(200, Ordering::SeqCst);
    let deadline = Instant::now() + Std::from_secs(10);
    while a.non_checks() == 0 {
        assert!(Instant::now() < deadline, "a never got traffic back");
        assert_eq!(get(&ups).await, Ok(200));
        tokio::time::sleep(Std::from_millis(5)).await;
    }
}

/// Regression caught: with every server down a request is still proxied over a pooled
/// connection instead of answering 503 at once.
#[tokio::test]
async fn all_down_503_even_with_pooled_connections() {
    let (a, b, ups) = warm_pair().await;
    until(|| !a.checks().is_empty() && !b.checks().is_empty()).await;
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(get(&ups).await, Ok(200));
    let seen = a.non_checks() + b.non_checks();
    assert_eq!(seen, 2);
    a.status.store(500, Ordering::SeqCst);
    b.status.store(500, Ordering::SeqCst);
    more_checks(&a, 3).await;
    more_checks(&b, 3).await;
    let t = Instant::now();
    assert_eq!(get(&ups).await, Err(ProxyError::NoServer));
    assert!(t.elapsed() < Std::from_millis(100));
    assert_eq!(
        a.non_checks() + b.non_checks(),
        seen,
        "origin saw a request"
    );
}

/// Regression caught: a status line without a reason phrase ("HTTP/1.1 200\r\n", which
/// real servers send) failed to parse, so every probe failed and the upstream went down.
#[tokio::test]
async fn status_line_without_reason_phrase_stays_up() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            tokio::spawn(async move {
                let mut b = [0u8; 1024];
                let _ = s.read(&mut b).await;
                let _ = s
                    .write_all(b"HTTP/1.1 200\r\nContent-Length: 0\r\nConnection: close\r\n\r\n")
                    .await;
            });
        }
    });
    let ups = Upstreams::from_config(&cfg(&[addr], Some(health(ms(60))), None));
    tokio::time::sleep(Std::from_millis(500)).await;
    assert_eq!(get(&ups).await, Ok(200));
}

/// Marks the servers at `backups` as backups in upstream `u` of `cfg`.
fn with_backups(
    mut cfg: BTreeMap<String, Upstream>,
    backups: &[SocketAddr],
) -> BTreeMap<String, Upstream> {
    for spec in &mut cfg.get_mut("u").unwrap().servers {
        spec.backup = backups.iter().any(|b| spec.addr.as_str() == b.to_string());
    }
    cfg
}

/// Whether the server at `addr` is healthy, as `servers()` reports it.
fn server_healthy(ups: &Upstreams, addr: SocketAddr) -> bool {
    let addr = addr.to_string();
    ups.servers().find(|s| s.address == addr).unwrap().healthy
}

/// Regression caught: a backup takes requests while a normal server is up, is not used
/// when the normal server is down, or is still used after the normal server is back.
#[tokio::test]
async fn backup_takes_requests_only_while_normal_is_down() {
    let a = origin(200).await;
    let b = origin(200).await;
    let cfg = with_backups(
        cfg(&[a.addr, b.addr], Some(health(ms(30))), None),
        &[b.addr],
    );
    let ups = Upstreams::from_config(&cfg);
    for _ in 0..6 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!((a.non_checks(), b.non_checks()), (6, 0));

    a.stop().await;
    until(|| !server_healthy(&ups, a.addr)).await;
    for _ in 0..6 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!((a.non_checks(), b.non_checks()), (6, 6));

    let a = origin_on(&a.addr.to_string(), 200, None).await;
    until(|| server_healthy(&ups, a.addr)).await;
    for _ in 0..6 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!(
        a.non_checks(),
        6,
        "the normal server did not take its traffic back"
    );
    assert_eq!(b.non_checks(), 6, "the backup kept taking requests");
}

/// Regression caught: a drained normal server counts as usable for the choice, so new
/// requests find no server instead of the backup.
#[tokio::test]
async fn operator_drain_moves_new_requests_to_backup() {
    let a = origin(200).await;
    let b = origin(200).await;
    let cfg = with_backups(cfg(&[a.addr, b.addr], None, None), &[b.addr]);
    let ups = Upstreams::from_config(&cfg);
    assert_eq!(get(&ups).await, Ok(200));
    ups.set_admin_state("u", &a.addr.to_string(), AdminState::Drain)
        .unwrap();
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!((a.non_checks(), b.non_checks()), (1, 3));
    ups.set_admin_state("u", &a.addr.to_string(), AdminState::Up)
        .unwrap();
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!((a.non_checks(), b.non_checks()), (4, 3));
}

/// Regression caught: `all_backups` is not passed to the choice, so with the normal server
/// drained every request goes to the first backup.
#[tokio::test]
async fn all_backups_spreads_requests_over_the_backups() {
    let a = origin(200).await;
    let b1 = origin(200).await;
    let b2 = origin(200).await;
    let mut conf = with_backups(
        cfg(&[a.addr, b1.addr, b2.addr], None, None),
        &[b1.addr, b2.addr],
    );
    conf.get_mut("u").unwrap().all_backups = Some(true);
    let ups = Upstreams::from_config(&conf);
    ups.set_admin_state("u", &a.addr.to_string(), AdminState::Drain)
        .unwrap();
    for _ in 0..6 {
        assert_eq!(get(&ups).await, Ok(200));
    }
    assert_eq!(a.non_checks(), 0);
    assert!(
        b1.non_checks() > 0 && b2.non_checks() > 0,
        "only one backup took requests: {} and {}",
        b1.non_checks(),
        b2.non_checks()
    );
}

/// Regression caught: without `[health]`, a dead normal server's connect failures do not
/// move requests to the backup. Real time: the first three requests fail on the normal
/// server (502, no retry elsewhere), the fourth is answered by the backup.
#[tokio::test]
async fn passive_failover_reaches_the_backup() {
    let a = refused().await;
    let b = origin(200).await;
    let ups = Upstreams::from_config(&with_backups(cfg(&[a, b.addr], None, None), &[b.addr]));
    for _ in 0..3 {
        let r = get(&ups).await;
        assert_eq!(r, Err(ProxyError::Connect));
        assert_eq!(r.unwrap_err().status().as_u16(), 502);
    }
    assert_eq!(
        b.non_checks(),
        0,
        "a failed request was retried on the backup"
    );
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(b.non_checks(), 1);
}

/// Regression caught: backups are checked only once they are needed, so a dead backup is
/// found out by the request that was meant to be saved by it.
#[tokio::test]
async fn a_dead_backup_is_known_before_it_is_needed() {
    let a = origin(200).await;
    let b = origin(200).await;
    let cfg = with_backups(
        cfg(&[a.addr, b.addr], Some(health(ms(30))), None),
        &[b.addr],
    );
    let ups = Upstreams::from_config(&cfg);
    until(|| !b.checks().is_empty()).await;
    b.stop().await;
    until(|| !server_healthy(&ups, b.addr)).await;
    assert!(server_healthy(&ups, a.addr));
    assert_eq!(
        (a.non_checks(), b.non_checks()),
        (0, 0),
        "a request was sent"
    );
}

/// Regression caught: with the normal server and the backup both down the request is
/// dialed anyway (a slow connect error instead of the immediate 503).
#[tokio::test]
async fn all_down_is_503_without_a_dial() {
    let a = origin(500).await;
    let b = origin(500).await;
    let mut h = health(Duration(Std::from_secs(3600)));
    h.fall = 1;
    let cfg = with_backups(cfg(&[a.addr, b.addr], Some(h), None), &[b.addr]);
    let ups = Upstreams::from_config(&cfg);
    until(|| !server_healthy(&ups, a.addr) && !server_healthy(&ups, b.addr)).await;
    let (conns_a, conns_b) = (
        a.accepted.load(Ordering::SeqCst),
        b.accepted.load(Ordering::SeqCst),
    );
    for _ in 0..10 {
        assert_eq!(get(&ups).await, Err(ProxyError::NoServer));
    }
    assert_eq!(a.accepted.load(Ordering::SeqCst), conns_a, "a was dialed");
    assert_eq!(b.accepted.load(Ordering::SeqCst), conns_b, "b was dialed");
}

/// Regression caught: a passive mark that expires does not give the normal server its
/// place back, so the backup keeps the traffic after the 10 s are over. Paused time, so
/// both servers refuse connections (an origin that answers cannot be used: while a socket
/// is polled the paused clock jumps to the connect timeout). The clock also jumps by up
/// to the connect timeout per refused connect, so the steps allow for that drift and the
/// expiry boundary itself is left to `passive_down_expires_without_active_check`. Who was
/// tried is read from which server the failures landed on.
#[tokio::test(start_paused = true)]
async fn passive_mark_expiry_returns_to_normal() {
    // Both listeners are held until both addresses are taken, so the ports differ.
    let (la, lb) = (
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
        TcpListener::bind("127.0.0.1:0").await.unwrap(),
    );
    let (a, b) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    drop((la, lb));
    let ups = Upstreams::from_config(&with_backups(cfg(&[a, b], None, None), &[b]));
    // The normal server takes the three failures that mark it down; the backup is next.
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Err(ProxyError::Connect));
    }
    assert!(!server_healthy(&ups, a) && server_healthy(&ups, b));
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Err(ProxyError::Connect));
    }
    assert!(!server_healthy(&ups, b));
    assert_eq!(get(&ups).await, Err(ProxyError::NoServer));
    // Past both marks the servers are tried again, the normal server first: after three
    // failures it is the one marked down, and the backup was not touched.
    tokio::time::advance(Std::from_secs(11)).await;
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Err(ProxyError::Connect));
    }
    assert!(!server_healthy(&ups, a), "the normal server was not tried");
    assert!(server_healthy(&ups, b), "the backup took the requests");
}

/// Regression caught: the tier is never remembered, is reported on every request instead
/// of once per change, or the return to the normal servers is not reported.
#[tokio::test]
async fn tier_change_is_reported_once_each_way() {
    let a = origin(200).await;
    let b = origin(200).await;
    let cfg = with_backups(
        cfg(&[a.addr, b.addr], Some(health(ms(30))), None),
        &[b.addr],
    );
    let ups = Upstreams::from_config(&cfg);
    until_result(&ups, Ok(200)).await;
    assert_eq!(ups.on_backups("u"), Some(false));
    assert_eq!(ups.take_tier_changes(), vec![]);

    a.stop().await;
    until(|| !server_healthy(&ups, a.addr)).await;
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(ups.on_backups("u"), Some(true));
    assert_eq!(ups.take_tier_changes(), vec![("u".to_string(), true)]);
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(ups.take_tier_changes(), vec![], "reported twice");

    let a = origin_on(&a.addr.to_string(), 200, None).await;
    until(|| server_healthy(&ups, a.addr)).await;
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(ups.on_backups("u"), Some(false));
    // At most one report a second per upstream: the return waits out the window.
    tokio::time::sleep(Std::from_millis(1100)).await;
    assert_eq!(ups.take_tier_changes(), vec![("u".to_string(), false)]);
    assert_eq!(ups.take_tier_changes(), vec![]);
}

/// Regression caught: an upstream without backups is reported as on its backups, or an
/// unknown upstream is answered as if it were known.
#[tokio::test]
async fn upstream_without_backups_never_reports_a_tier() {
    let a = origin(200).await;
    let ups = Upstreams::from_config(&cfg(&[a.addr], None, None));
    assert_eq!(get(&ups).await, Ok(200));
    a.stop().await;
    let _ = get(&ups).await;
    assert_eq!(ups.on_backups("u"), Some(false));
    assert_eq!(ups.on_backups("nope"), None);
    assert_eq!(ups.take_tier_changes(), vec![]);
}

/// Regression caught: a flip to the backups and back before any report is reported as a
/// change, though the state last reported is the state now.
#[tokio::test]
async fn tier_flip_and_back_before_a_report_reports_nothing() {
    let a = origin(200).await;
    let b = origin(200).await;
    let ups = Upstreams::from_config(&with_backups(cfg(&[a.addr, b.addr], None, None), &[b.addr]));
    let a_addr = a.addr.to_string();
    ups.set_admin_state("u", &a_addr, AdminState::Drain)
        .unwrap();
    assert_eq!(get(&ups).await, Ok(200));
    ups.set_admin_state("u", &a_addr, AdminState::Up).unwrap();
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(ups.take_tier_changes(), vec![]);
}

/// Regression caught: a reload starts the tier over, so it reports a change that did not
/// happen, or loses one that was not yet reported.
#[tokio::test]
async fn tier_state_survives_a_reload() {
    let a = origin(200).await;
    let b = origin(200).await;
    let cfg = with_backups(cfg(&[a.addr, b.addr], None, None), &[b.addr]);
    let a_addr = a.addr.to_string();
    let first = Upstreams::from_config(&cfg);
    first
        .set_admin_state("u", &a_addr, AdminState::Drain)
        .unwrap();
    assert_eq!(get(&first).await, Ok(200));
    // Not yet reported when the reload comes: the new generation reports it.
    let second = Upstreams::replacing(&cfg, Some(&first));
    assert_eq!(second.on_backups("u"), Some(true));
    assert_eq!(second.take_tier_changes(), vec![("u".to_string(), true)]);
    // Reported, then a reload: nothing is reported again.
    let third = Upstreams::replacing(&cfg, Some(&second));
    assert_eq!(third.on_backups("u"), Some(true));
    assert_eq!(third.take_tier_changes(), vec![]);
    // The reload takes the backups away: no longer on them, and nothing to say.
    let none = Upstreams::replacing(&self::cfg(&[a.addr, b.addr], None, None), Some(&third));
    assert_eq!(none.on_backups("u"), Some(false));
    assert_eq!(none.take_tier_changes(), vec![]);
}

/// A loopback address that refuses connections (its listener is closed), for a dead server
/// that can come back with `origin_on`.
async fn refused() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

/// Regression caught: without `[health]`, each time the passive mark ends the next request is
/// given to the dead normal server, and that is taken for a return to the normal servers (a
/// false "usable again" line, then "using backup servers" three failures later). Real time,
/// two mark expiries and a third for the return: about 30 s.
#[tokio::test]
async fn retrying_a_dead_normal_server_does_not_report_recovery() {
    let a = refused().await;
    let b = origin(200).await;
    let ups = Upstreams::from_config(&with_backups(cfg(&[a, b.addr], None, None), &[b.addr]));
    for _ in 0..3 {
        assert_eq!(get(&ups).await, Err(ProxyError::Connect));
    }
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(ups.take_tier_changes(), vec![("u".to_string(), true)]);

    // Each expiry gives A three requests that fail before it is marked down again.
    let deadline = Instant::now() + Std::from_secs(40);
    let mut failures = 0;
    while failures < 6 {
        assert!(Instant::now() < deadline, "A was not retried twice");
        match get(&ups).await {
            Err(ProxyError::Connect) => failures += 1,
            other => assert_eq!(other, Ok(200)),
        }
        assert_eq!(ups.on_backups("u"), Some(true), "left the backups");
        assert_eq!(ups.take_tier_changes(), vec![], "a change was reported");
        tokio::time::sleep(Std::from_millis(100)).await;
    }

    // A comes back: the first request it answers is the return, reported once.
    let a = origin_on(&a.to_string(), 200, None).await;
    let deadline = Instant::now() + Std::from_secs(20);
    let mut reports = Vec::new();
    while a.non_checks() == 0 {
        assert!(Instant::now() < deadline, "A never answered");
        assert_eq!(get(&ups).await, Ok(200));
        reports.extend(ups.take_tier_changes());
        tokio::time::sleep(Std::from_millis(100)).await;
    }
    assert_eq!(ups.on_backups("u"), Some(false));
    assert_eq!(get(&ups).await, Ok(200));
    reports.extend(ups.take_tier_changes());
    assert_eq!(reports, vec![("u".to_string(), false)]);
}

/// Regression caught: a reload while on the backups starts every server up, the next request
/// is given to the dead normal server, and that is taken for a return to the normal servers.
#[tokio::test]
async fn reload_while_on_backups_does_not_report_recovery() {
    let a = refused().await;
    let b = origin(200).await;
    let conf = with_backups(cfg(&[a, b.addr], None, None), &[b.addr]);
    let first = Upstreams::from_config(&conf);
    for _ in 0..3 {
        assert_eq!(get(&first).await, Err(ProxyError::Connect));
    }
    assert_eq!(get(&first).await, Ok(200));
    assert_eq!(first.take_tier_changes(), vec![("u".to_string(), true)]);
    // Past the one-second window, so a change would be reported at once.
    tokio::time::sleep(Std::from_millis(1100)).await;
    let second = Upstreams::replacing(&conf, Some(&first));
    assert_eq!(
        get(&second).await,
        Err(ProxyError::Connect),
        "A was not tried"
    );
    assert_eq!(second.on_backups("u"), Some(true));
    assert_eq!(second.take_tier_changes(), vec![]);
}

/// Regression caught: `servers()` does not say which server is a backup.
#[tokio::test]
async fn server_status_says_which_is_a_backup() {
    let a = origin(200).await;
    let b = origin(200).await;
    let ups = Upstreams::from_config(&with_backups(cfg(&[a.addr, b.addr], None, None), &[b.addr]));
    let roles: Vec<(String, bool)> = ups
        .servers()
        .map(|s| (s.address.to_string(), s.backup))
        .collect();
    assert_eq!(
        roles,
        vec![(a.addr.to_string(), false), (b.addr.to_string(), true)]
    );
}

/// A time on the tier report clock, far from its start, for `take_tier_change_at`.
const T: u64 = 1_000_000;

/// Regression caught: a change inside the one-second window of the last report is reported
/// at once (two lines a second), or is lost instead of delivered after the window. The
/// report times are given, so nothing depends on real time passing.
#[tokio::test]
async fn tier_change_inside_the_window_waits_for_it() {
    let a = origin(200).await;
    let b = origin(200).await;
    let ups = Upstreams::from_config(&with_backups(cfg(&[a.addr, b.addr], None, None), &[b.addr]));
    let a_addr = a.addr.to_string();
    ups.set_admin_state("u", &a_addr, AdminState::Drain)
        .unwrap();
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(ups.take_tier_change_at("u", T), Some(true));
    ups.set_admin_state("u", &a_addr, AdminState::Up).unwrap();
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(
        ups.take_tier_change_at("u", T + 999),
        None,
        "reported inside the window"
    );
    assert_eq!(ups.take_tier_change_at("nope", T + 1000), None);
    assert_eq!(ups.take_tier_change_at("u", T + 1000), Some(false));
    assert_eq!(ups.take_tier_change_at("u", T + 5000), None);
}

/// Regression caught: a change held by the window on the old generation is stranded by a
/// reload, because the new generation never sees it. Report times are given.
#[tokio::test]
async fn tier_change_held_by_the_window_survives_a_reload() {
    let a = origin(200).await;
    let b = origin(200).await;
    let conf = with_backups(cfg(&[a.addr, b.addr], None, None), &[b.addr]);
    let a_addr = a.addr.to_string();
    let first = Upstreams::from_config(&conf);
    first
        .set_admin_state("u", &a_addr, AdminState::Drain)
        .unwrap();
    assert_eq!(get(&first).await, Ok(200));
    assert_eq!(first.take_tier_change_at("u", T), Some(true));
    first.set_admin_state("u", &a_addr, AdminState::Up).unwrap();
    assert_eq!(get(&first).await, Ok(200));
    assert_eq!(
        first.take_tier_change_at("u", T + 500),
        None,
        "reported inside the window"
    );
    let second = Upstreams::replacing(&conf, Some(&first));
    assert_eq!(second.take_tier_change_at("u", T + 999), None);
    assert_eq!(second.take_tier_change_at("u", T + 1000), Some(false));
}

/// An origin that answers 200 to every request once `release` is true, and holds each
/// request until then. Returns its address and how many requests it has read.
async fn holding_origin(
    release: tokio::sync::watch::Receiver<bool>,
) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let read = Arc::new(AtomicUsize::new(0));
    let counter = read.clone();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = l.accept().await else {
                return;
            };
            let (mut release, read) = (release.clone(), counter.clone());
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 1024];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => buf.extend_from_slice(&chunk[..n]),
                    }
                }
                read.fetch_add(1, Ordering::SeqCst);
                let _ = release.wait_for(|r| *r).await;
                let _ = s
                    .write_all(
                        b"HTTP/1.1 200 X\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                    )
                    .await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, read)
}

/// Regression caught: a request already in flight to a normal server when the upstream moved
/// to its backups (here: the operator drained it) is answered, and that answer is taken for a
/// return to the normal servers, so a false "usable again" line is logged (and, with slow
/// requests under a drain, again about once a second). Report times are given.
#[tokio::test]
async fn an_answer_from_a_drained_server_does_not_report_recovery() {
    let (release, released) = tokio::sync::watch::channel(false);
    let (a, a_read) = holding_origin(released).await;
    let b = origin(200).await;
    let ups = Arc::new(Upstreams::from_config(&with_backups(
        cfg(&[a, b.addr], None, None),
        &[b.addr],
    )));
    // One request held in flight to A.
    let held = tokio::spawn({
        let ups = ups.clone();
        async move { get(&ups).await }
    });
    until(|| a_read.load(Ordering::SeqCst) == 1).await;
    // A drained: the next request goes to the backup, and the move is reported.
    ups.set_admin_state("u", &a.to_string(), AdminState::Drain)
        .unwrap();
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(b.non_checks(), 1);
    assert_eq!(ups.take_tier_change_at("u", T), Some(true));
    // A answers the held request: the upstream is still on its backups.
    release.send(true).unwrap();
    assert_eq!(held.await.unwrap(), Ok(200));
    assert_eq!(ups.on_backups("u"), Some(true), "left the backups");
    assert_eq!(ups.take_tier_change_at("u", T + 5000), None);
    // A set up again and answering: the return, reported once.
    ups.set_admin_state("u", &a.to_string(), AdminState::Up)
        .unwrap();
    assert_eq!(get(&ups).await, Ok(200));
    assert_eq!(a_read.load(Ordering::SeqCst), 2);
    assert_eq!(ups.on_backups("u"), Some(false));
    assert_eq!(ups.take_tier_change_at("u", T + 10_000), Some(false));
    assert_eq!(ups.take_tier_change_at("u", T + 20_000), None);
}
