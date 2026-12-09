//! Upstream TLS: SNI from the request Host, pooled per SNI, dialed only at configured
//! servers. Test upstreams are rustls servers on loopback with throwaway rcgen
//! certificates. Keys live in memory only; the one file written is a CA certificate
//! (public) for `ca_file`, in a mode-0600 temp file.

use anvil_config::Duration;
use anvil_config::schema::{Upstream, UpstreamTls};
use anvil_policy::Host;
use anvil_proxy::{ProxyBody, ProxyError, Upstreams};
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pem: String,
}

impl Ca {
    fn new() -> Ca {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let key = rcgen::KeyPair::generate().unwrap();
        let pem = params.self_signed(&key).unwrap().pem();
        Ca {
            issuer: rcgen::Issuer::new(params, key),
            pem,
        }
    }

    fn leaf(&self, sans: &[&str]) -> Identity {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = sans.iter().map(|s| san(s)).collect();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        Identity {
            cert: cert.der().clone(),
            key: PrivatePkcs8KeyDer::from(key.serialize_der()),
        }
    }

    /// The CA certificate as a mode-0600 file, for `ca_file`.
    fn file(&self) -> tempfile::NamedTempFile {
        let f = tempfile::NamedTempFile::new().unwrap();
        std::fs::write(f.path(), &self.pem).unwrap();
        f
    }
}

fn san(s: &str) -> rcgen::SanType {
    match s.parse::<std::net::IpAddr>() {
        Ok(ip) => rcgen::SanType::IpAddress(ip),
        Err(_) => rcgen::SanType::DnsName(s.try_into().unwrap()),
    }
}

struct Identity {
    cert: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn self_signed(sans: &[&str]) -> Identity {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = sans.iter().map(|s| san(s)).collect();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Identity {
        cert: cert.der().clone(),
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

/// A TLS upstream: what it saw, per accepted TCP connection.
struct TlsUp {
    addr: SocketAddr,
    /// Accepted TCP connections.
    accepted: Arc<AtomicUsize>,
    /// SNI of every connection whose handshake completed (`None` = no SNI sent).
    snis: Arc<Mutex<Vec<Option<String>>>>,
    /// Host header of every request served.
    hosts: Arc<Mutex<Vec<String>>>,
}

async fn tls_up(id: Identity) -> TlsUp {
    tls_up_with(id, StdDuration::ZERO, false).await
}

/// `delay` before each response; `close` sends `Connection: close`.
async fn tls_up_with(id: Identity, delay: StdDuration, close: bool) -> TlsUp {
    let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![id.cert], PrivateKeyDer::Pkcs8(id.key))
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(cfg));
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let up = TlsUp {
        addr,
        accepted: Arc::default(),
        snis: Arc::default(),
        hosts: Arc::default(),
    };
    let (accepted, snis, hosts) = (up.accepted.clone(), up.snis.clone(), up.hosts.clone());
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            accepted.fetch_add(1, Ordering::SeqCst);
            let (acceptor, snis, hosts) = (acceptor.clone(), snis.clone(), hosts.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(s).await else {
                    return;
                };
                snis.lock()
                    .unwrap()
                    .push(tls.get_ref().1.server_name().map(str::to_owned));
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let hosts = hosts.clone();
                    async move {
                        let h = req
                            .headers()
                            .get("host")
                            .map(|v| v.to_str().unwrap().to_owned())
                            .unwrap_or_default();
                        hosts.lock().unwrap().push(h);
                        tokio::time::sleep(delay).await;
                        let mut r = http::Response::new(Full::new(Bytes::from_static(b"ok")));
                        if close {
                            r.headers_mut()
                                .insert("connection", http::HeaderValue::from_static("close"));
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    up
}

fn cfg(servers: Vec<String>, tls: Option<UpstreamTls>) -> BTreeMap<String, Upstream> {
    let mut m = BTreeMap::new();
    m.insert(
        "u".to_string(),
        Upstream {
            servers: servers.into_iter().map(Into::into).collect(),
            health: None,
            connect_timeout: Some(Duration(StdDuration::from_secs(2))),
            timeout: Some(Duration(StdDuration::from_secs(5))),
            tls,
            max_connections: None,
            max_requests_per_client: None,
            adaptive_limit: None,
            all_backups: None,
        },
    );
    m
}

fn tls(verify: bool, sni: &str, ca: Option<&tempfile::NamedTempFile>) -> UpstreamTls {
    UpstreamTls {
        verify,
        sni: sni.to_string(),
        ca_file: ca.map(|f| PathBuf::from(f.path())),
    }
}

/// GET `/p?q=1` with the Host header set as anvil sets it; returns status and body.
async fn get(ups: &Upstreams, host: &str) -> Result<(u16, Vec<u8>), ProxyError> {
    let body: ProxyBody = Full::new(Bytes::new())
        .map_err(|e: Infallible| match e {})
        .boxed();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/p?q=1")
        .header("host", host)
        .body(body)
        .unwrap();
    let resp = ups.send("u", &Host::parse(host).unwrap(), req).await?;
    let status = resp.status().as_u16();
    let bytes = resp
        .into_body()
        .collect()
        .await
        .unwrap()
        .to_bytes()
        .to_vec();
    // Let the connection return to the pool before the next request.
    tokio::time::sleep(StdDuration::from_millis(50)).await;
    Ok((status, bytes))
}

#[tokio::test]
async fn tls_upstream_get_works() {
    let ca = Ca::new();
    let up = tls_up(ca.leaf(&["site.test"])).await;
    let ca_file = ca.file();
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(true, "host", Some(&ca_file))),
    ));
    let (status, body) = get(&ups, "site.test").await.unwrap();
    assert_eq!((status, body.as_slice()), (200, &b"ok"[..]));
    // The origin sees the client's Host, not an internal pool key.
    assert_eq!(*up.hosts.lock().unwrap(), vec!["site.test"]);
}

/// Regression caught: the SNI is a fixed or empty name instead of the request Host, so a
/// multi-site upstream serves the wrong certificate.
#[tokio::test]
async fn sni_is_request_host() {
    let up = tls_up(self_signed(&["a.test", "b.test"])).await;
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(false, "host", None)),
    ));
    get(&ups, "a.test").await.unwrap();
    get(&ups, "b.test").await.unwrap();
    assert_eq!(
        *up.snis.lock().unwrap(),
        vec![Some("a.test".to_string()), Some("b.test".to_string())]
    );
}

#[tokio::test]
async fn fixed_sni_used() {
    let up = tls_up(self_signed(&["origin.test"])).await;
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(false, "origin.test", None)),
    ));
    get(&ups, "a.test").await.unwrap();
    get(&ups, "b.test").await.unwrap();
    // One pool key: both Hosts share the connection, and SNI is the fixed name.
    assert_eq!(
        *up.snis.lock().unwrap(),
        vec![Some("origin.test".to_string())]
    );
    // The Host header still carries each request's own Host.
    assert_eq!(*up.hosts.lock().unwrap(), vec!["a.test", "b.test"]);
}

/// Regression caught: the connector dials the URI authority (derived from the request
/// Host) instead of a configured server, so a client picks the address anvil connects to.
/// What this catches: such a connector would dial `<host>:443`, which has no listener,
/// so the 200 below would fail. The decoy assertion is only a backstop: `Host::parse`
/// strips a port, so a Host cannot name the decoy's port and the decoy count cannot
/// itself fail on that regression.
#[tokio::test]
async fn host_never_changes_dialed_address() {
    let real = tls_up(self_signed(&["real.test"])).await;
    let decoy = tls_up(self_signed(&["decoy.test"])).await;
    for sni in ["host", "real.test"] {
        let ups = Upstreams::from_config(&cfg(
            vec![real.addr.to_string()],
            Some(tls(false, sni, None)),
        ));
        for host in [
            "localhost",
            "127.0.0.1",
            "decoy.test",
            &format!("127.0.0.1:{}", decoy.addr.port()),
        ] {
            let (status, _) = get(&ups, host).await.unwrap();
            assert_eq!(status, 200, "{host}");
        }
    }
    assert_eq!(decoy.accepted.load(Ordering::SeqCst), 0);
    assert!(real.accepted.load(Ordering::SeqCst) >= 1);
}

/// Regression caught: pool key is the server address (or one fixed key) instead of the
/// SNI, so a connection negotiated for one Host serves another Host's request.
#[tokio::test]
async fn pool_not_shared_across_sni() {
    let up = tls_up(self_signed(&["a.test", "b.test"])).await;
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(false, "host", None)),
    ));
    get(&ups, "a.test").await.unwrap();
    get(&ups, "b.test").await.unwrap();
    assert_eq!(
        up.accepted.load(Ordering::SeqCst),
        2,
        "two Hosts, two connections"
    );
    get(&ups, "a.test").await.unwrap();
    get(&ups, "a.test").await.unwrap();
    get(&ups, "b.test").await.unwrap();
    assert_eq!(up.accepted.load(Ordering::SeqCst), 2, "same Host reuses");
}

/// Regression caught: verification is skipped or a verify error is mapped to something
/// other than a connect failure (502), so an untrusted upstream is used.
#[tokio::test]
async fn verify_on_rejects_untrusted_502() {
    let ca = Ca::new();
    let up = tls_up(ca.leaf(&["site.test"])).await;
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(true, "host", None)),
    ));
    let e = get(&ups, "site.test").await.unwrap_err();
    assert_eq!(e, ProxyError::Connect);
    assert_eq!(e.status(), 502);
    assert!(up.hosts.lock().unwrap().is_empty(), "no request reached it");
}

/// Regression caught: the name check is dropped when a ca_file is given, so a certificate
/// from a trusted CA but for another name is accepted.
#[tokio::test]
async fn verify_on_rejects_wrong_name() {
    let ca = Ca::new();
    let up = tls_up(ca.leaf(&["other.test"])).await;
    let ca_file = ca.file();
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(true, "host", Some(&ca_file))),
    ));
    assert_eq!(
        get(&ups, "site.test").await.unwrap_err(),
        ProxyError::Connect
    );
}

#[tokio::test]
async fn verify_on_accepts_ca_file() {
    let ca = Ca::new();
    let up = tls_up(ca.leaf(&["site.test"])).await;
    let ca_file = ca.file();
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(true, "host", Some(&ca_file))),
    ));
    assert_eq!(get(&ups, "site.test").await.unwrap().0, 200);
}

/// Regression caught: `verify = false` is implemented by not sending SNI. (Handshake
/// signature checks are covered by the verifier unit tests in `upstream.rs`.)
#[tokio::test]
async fn verify_off_accepts_self_signed_with_sni() {
    let up = tls_up(self_signed(&["site.test"])).await;
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(false, "host", None)),
    ));
    assert_eq!(get(&ups, "site.test").await.unwrap().0, 200);
    assert_eq!(
        *up.snis.lock().unwrap(),
        vec![Some("site.test".to_string())]
    );
}

/// Decision: an IP-literal Host becomes `ServerName::IpAddress`; per RFC 6066 no SNI is
/// sent for it. With `verify = true` the certificate must then carry an IP SAN.
#[tokio::test]
async fn ip_literal_host_sends_no_sni() {
    let ca = Ca::new();
    let up = tls_up(ca.leaf(&["127.0.0.1"])).await;
    let ca_file = ca.file();
    for verify in [false, true] {
        let ups = Upstreams::from_config(&cfg(
            vec![up.addr.to_string()],
            Some(tls(verify, "host", Some(&ca_file))),
        ));
        assert_eq!(
            get(&ups, "127.0.0.1").await.unwrap().0,
            200,
            "verify={verify}"
        );
    }
    assert_eq!(*up.snis.lock().unwrap(), vec![None, None]);
}

/// Decision: a Host that is neither a DNS name rustls accepts nor an IP fails closed as
/// a connect error (502) rather than connecting without a name.
#[tokio::test]
async fn unusable_host_is_connect_error() {
    let up = tls_up(self_signed(&["a.test"])).await;
    let ups = Upstreams::from_config(&cfg(
        vec![up.addr.to_string()],
        Some(tls(false, "host", None)),
    ));
    assert_eq!(
        get(&ups, "-bad.test").await.unwrap_err(),
        ProxyError::Connect
    );
    assert_eq!(up.accepted.load(Ordering::SeqCst), 0);
}

#[tokio::test]
async fn cleartext_unchanged() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<(String, String)>>> = Arc::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let s2 = s2.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let s2 = s2.clone();
                    async move {
                        let h = req.headers()["host"].to_str().unwrap().to_owned();
                        s2.lock().unwrap().push((req.uri().to_string(), h));
                        Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from_static(
                            b"ok",
                        ))))
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    let ups = Upstreams::from_config(&cfg(vec![addr.to_string()], None));
    assert_eq!(get(&ups, "site.test").await.unwrap().0, 200);
    assert_eq!(get(&ups, "other.test").await.unwrap().0, 200);
    assert_eq!(
        *seen.lock().unwrap(),
        vec![
            ("/p?q=1".to_string(), "site.test".to_string()),
            ("/p?q=1".to_string(), "other.test".to_string())
        ]
    );
}

/// Regression caught: no cap on live upstream connections, so a client sending many
/// distinct Hosts (one pool key each) leaves that many idle upstream TLS connections.
#[tokio::test]
async fn max_connections_caps_live_upstream_connections() {
    let delay = StdDuration::from_millis(600);
    let up = tls_up_with(
        self_signed(&["a.test", "b.test", "c.test", "d.test"]),
        delay,
        true,
    )
    .await;
    let mut c = cfg(vec![up.addr.to_string()], Some(tls(false, "host", None)));
    c.get_mut("u").unwrap().max_connections = Some(2);
    let ups = Upstreams::from_config(&c);
    let t = std::time::Instant::now();
    let (a, b, c3) = tokio::join!(
        async { (get(&ups, "a.test").await, t.elapsed()) },
        async { (get(&ups, "b.test").await, t.elapsed()) },
        async { (get(&ups, "c.test").await, t.elapsed()) },
    );
    let results = [a, b, c3];
    let ok = results.iter().filter(|(r, _)| r.is_ok()).count();
    let failed: Vec<_> = results.iter().filter(|(r, _)| r.is_err()).collect();
    assert_eq!(ok, 2, "two succeed");
    assert_eq!(failed.len(), 1);
    assert_eq!(failed[0].0, Err(ProxyError::Limit));
    assert!(failed[0].1 < delay, "the refusal is immediate, not queued");
    // Both connections were closed by the upstream, so the permits are back.
    tokio::time::sleep(StdDuration::from_millis(200)).await;
    assert_eq!(get(&ups, "d.test").await.unwrap().0, 200);
}
