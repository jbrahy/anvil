//! HTTPS listeners: SNI certificates, the Host-covered-by-certificate rule, forwarded
//! scheme, handshake limits. Certificates are generated at runtime; no key is committed.

mod common;

use anvil::AccessLog;
use common::*;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

fn req(host: &str) -> String {
    format!("GET /p HTTP/1.1\r\nHost: {host}\r\n\r\n")
}

struct Tls {
    anvil: Anvil,
    up: Upstream,
    ca: Ca,
    _dir: tempfile::TempDir,
}

/// Certificates `a` (a.test, www.a.test, 127.0.0.1) and `b` (b.test); `a` is the default
/// certificate when `default` is true.
async fn start_tls(default: bool, limits: &str) -> Tls {
    let up = upstream(|_| ok("hello")).await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test", "www.a.test", "127.0.0.1"]);
    ca.write_leaf(&certs, "b", &["b.test"]);
    let default_line = if default {
        "default_cert = \"a\"\n"
    } else {
        ""
    };
    let global = format!(
        "[tls]\ncert_dir = \"{}\"\n{default_line}\n{limits}\n",
        certs.display()
    );
    let cfg = config(up.addr, "5s", &global, "").replace("name = \"http\"", "name = \"https\"");
    let cfg = cfg.replace(
        "bind = [\"127.0.0.1:0\"]",
        "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
    );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = server_tls(&certs, default.then_some("a"));
    let anvil = start_with_tls(&cfg, access, log, Some(tls)).await;
    Tls {
        anvil,
        up,
        ca,
        _dir: dir,
    }
}

async fn get(t: &Tls, sni: &str, alpn: &[&[u8]], host: &str) -> Response {
    let mut c = tls_connect(t.anvil.addr, t.ca.client_config(alpn), sni)
        .await
        .unwrap();
    c.stream.write_all(req(host).as_bytes()).await.unwrap();
    read_response(&mut c, false).await.expect("a response")
}

/// Regression caught: the scheme passed to the upstream header rules stays "http" on a TLS
/// connection, so the app thinks the client used cleartext.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn https_get_proxied_with_xfp_https() {
    let t = start_tls(true, "").await;
    let resp = get(&t, "a.test", &[], "a.test").await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    let seen = t.up.seen();
    assert_eq!(seen[0].header("x-forwarded-proto").unwrap(), "https");
    assert_eq!(seen[0].header("host").unwrap(), "a.test");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn alpn_http11_and_none_both_work() {
    let t = start_tls(true, "").await;
    assert_eq!(
        get(&t, "a.test", &[b"http/1.1"], "a.test").await.status,
        200
    );
    assert_eq!(get(&t, "a.test", &[], "a.test").await.status, 200);
}

/// A second name on the same certificate is served over a connection opened for the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn coalesced_name_on_cert_served() {
    let t = start_tls(true, "").await;
    let resp = get(&t, "a.test", &[], "www.a.test").await;
    assert_eq!(resp.status, 200);
    assert_eq!(t.up.seen()[0].header("host").unwrap(), "www.a.test");
}

/// Regression caught: the Host-covered-by-certificate check is missing, so a request for
/// b.test sent over a connection that negotiated a.test's certificate is routed (another
/// site's content for a name the connection never proved). Expect 421, nothing upstream,
/// and the connection still usable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn name_not_on_cert_421() {
    let t = start_tls(true, "").await;
    let mut c = tls_connect(t.anvil.addr, t.ca.client_config(&[]), "a.test")
        .await
        .unwrap();
    c.stream.write_all(req("b.test").as_bytes()).await.unwrap();
    let resp = read_response(&mut c, false).await.expect("a response");
    assert_eq!(resp.status, 421);
    assert!(resp.body.is_empty());
    assert!(t.up.seen().is_empty(), "the request reached the upstream");
    // 421 keeps the connection alive: a name the certificate covers works next.
    c.stream.write_all(req("a.test").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut c, false).await.unwrap().status, 200);
    let lines = t.anvil.log.lines(2).await;
    assert_eq!(lines[0]["status"], 421);
    assert_eq!(lines[0]["host"], "b.test");
    assert_eq!(lines[0]["proto"], "http/1.1");
}

/// No SNI: the default certificate's names decide.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_sni_uses_default_cert_names() {
    let t = start_tls(true, "").await;
    // A client that connects by IP address sends no SNI; the certificate carries the IP.
    assert_eq!(get(&t, "127.0.0.1", &[], "www.a.test").await.status, 200);
    assert_eq!(get(&t, "127.0.0.1", &[], "b.test").await.status, 421);
}

/// Regression caught: a connection with an unknown SNI and no default certificate is served
/// anyway (some fallback certificate), instead of failing the handshake.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unknown_sni_without_default_handshake_fails() {
    let t = start_tls(false, "").await;
    // The client accepts any certificate, so only the server can refuse.
    let bad = tls_connect(t.anvil.addr, insecure_client_config(), "nowhere.test").await;
    assert!(bad.is_err(), "handshake for an unknown name succeeded");
    // A known name still works with no default configured.
    assert_eq!(get(&t, "b.test", &[], "b.test").await.status, 200);
}

/// A minimal ClientHello offering one ECDHE-ECDSA suite, `version` as the record and hello
/// version, and no supported_versions extension.
fn client_hello(version: [u8; 2]) -> Vec<u8> {
    let mut hello = Vec::new();
    hello.extend_from_slice(&version);
    hello.extend_from_slice(&[7u8; 32]); // random
    hello.push(0); // session id
    hello.extend_from_slice(&[0, 2, 0xc0, 0x2b]); // TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
    hello.extend_from_slice(&[1, 0]); // compression: null
    let ext: Vec<u8> = [
        &[0x00, 0x0a, 0x00, 0x04, 0x00, 0x02, 0x00, 0x17][..], // supported_groups: secp256r1
        &[0x00, 0x0d, 0x00, 0x04, 0x00, 0x02, 0x04, 0x03][..], // signature_algorithms
    ]
    .concat();
    hello.extend_from_slice(&u16::try_from(ext.len()).unwrap().to_be_bytes());
    hello.extend_from_slice(&ext);
    let mut hs = vec![1, 0];
    hs.extend_from_slice(&u16::try_from(hello.len()).unwrap().to_be_bytes());
    hs.extend_from_slice(&hello);
    let mut rec = vec![0x16];
    rec.extend_from_slice(&version);
    rec.extend_from_slice(&u16::try_from(hs.len()).unwrap().to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// First byte the server sends for a raw hello: 0x16 is a handshake record (a ServerHello),
/// 0x15 an alert, `None` a close with nothing sent.
async fn first_byte(addr: std::net::SocketAddr, hello: &[u8]) -> Option<u8> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(hello).await.unwrap();
    let mut b = [0u8; 1];
    match tokio::time::timeout(WAIT, s.read(&mut b)).await {
        Ok(Ok(1)) => Some(b[0]),
        _ => None,
    }
}

/// Regression caught: TLS 1.0 and 1.1 enabled on the listener. A TLS 1.1 hello must never
/// get a ServerHello. The TLS 1.2 hello is the control: the same bytes with version 1.2 are
/// answered with a handshake record, so the 1.1 refusal is about the version.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls11_client_refused() {
    let t = start_tls(true, "").await;
    assert_eq!(
        first_byte(t.anvil.addr, &client_hello([3, 3])).await,
        Some(0x16)
    );
    assert_ne!(
        first_byte(t.anvil.addr, &client_hello([3, 2])).await,
        Some(0x16)
    );
}

/// Regression caught: no timeout on the TLS handshake, so a client that connects and sends
/// nothing holds a connection (and a permit) forever. `header_timeout = "1s"` closes it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handshake_timeout_closes() {
    let t = start_tls(true, "[global.limits]\nheader_timeout = \"1s\"").await;
    let mut s = TcpStream::connect(t.anvil.addr).await.unwrap();
    let start = Instant::now();
    let mut b = [0u8; 16];
    let n = tokio::time::timeout(Duration::from_secs(4), s.read(&mut b))
        .await
        .expect("closed within about header_timeout")
        .unwrap_or(0);
    assert_eq!(n, 0, "no bytes are sent to a silent client");
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(800), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_log_has_proto() {
    let t = start_tls(true, "").await;
    assert_eq!(get(&t, "a.test", &[], "a.test").await.status, 200);
    let mut c = tls_connect(t.anvil.addr, t.ca.client_config(&[]), "a.test")
        .await
        .unwrap();
    c.stream
        .write_all(b"GET /p HTTP/1.0\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_response(&mut c, false).await.unwrap().status, 200);
    let lines = t.anvil.log.lines(2).await;
    let mut protos: Vec<&str> = lines.iter().map(|l| l["proto"].as_str().unwrap()).collect();
    protos.sort_unstable();
    assert_eq!(protos, ["http/1.0", "http/1.1"]);
}

/// A 421 on a request that carries a body closes the connection: the body is never read, so
/// the connection cannot be reused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn misdirected_request_with_body_closes() {
    let t = start_tls(true, "").await;
    let mut c = tls_connect(t.anvil.addr, t.ca.client_config(&[]), "a.test")
        .await
        .unwrap();
    c.stream
        .write_all(b"POST / HTTP/1.1\r\nHost: b.test\r\nContent-Length: 5\r\n\r\nhello")
        .await
        .unwrap();
    let resp = read_response(&mut c, false).await.expect("a response");
    assert_eq!(resp.status, 421);
    assert!(
        c.closed().await,
        "connection stayed open after 421 with a body"
    );
    assert!(t.up.seen().is_empty());
}

/// A stalled handshake is cut at `header_timeout` and gives its connection permit back:
/// with `max_connections = 1`, the next connection is served afterwards.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn stalled_handshake_releases_permit() {
    let t = start_tls(
        true,
        "[global.limits]\nheader_timeout = \"1s\"\nmax_connections = 1",
    )
    .await;
    let mut stalled = TcpStream::connect(t.anvil.addr).await.unwrap();
    let mut b = [0u8; 1];
    let n = tokio::time::timeout(Duration::from_secs(4), stalled.read(&mut b))
        .await
        .expect("the stalled connection is closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
    assert_eq!(get(&t, "a.test", &[], "a.test").await.status, 200);
}

/// Regression caught: an `h2` ALPN result is closed instead of served. The full HTTP/2
/// behaviour is in h2_e2e.rs.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_alpn_is_served() {
    let t = start_tls(true, "").await;
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    assert_eq!(c.stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    tokio::spawn(conn);
    let req = http::Request::get("https://a.test/p").body(()).unwrap();
    let (resp, _) = send.ready().await.unwrap().send_request(req, true).unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
}

/// Resolves a different certificate on each call: the first for a.test, later ones for b.test.
#[derive(Debug)]
struct Flip {
    keys: Vec<Arc<rustls::sign::CertifiedKey>>,
    calls: std::sync::atomic::AtomicUsize,
}

impl rustls::server::ResolvesServerCert for Flip {
    fn resolve(
        &self,
        _: rustls::server::ClientHello<'_>,
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        let n = self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        Some(self.keys[n.min(self.keys.len() - 1)].clone())
    }
}

/// Regression caught: the certificate is resolved once for the names checked against Host
/// and again inside rustls for the one served. A swap between the two (modelled by a
/// resolver that answers differently on its second call) would serve b.test's certificate
/// while Host is checked against a.test's names. The served certificate must be the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn served_certificate_is_the_one_whose_names_are_checked() {
    let up = upstream(|_| ok("hello")).await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    ca.write_leaf(&certs, "b", &["b.test"]);
    let (store, _) = anvil_tls::CertStore::load(&certs, None).unwrap();
    let keys: Vec<_> = store.entries().iter().map(|e| e.key.clone()).collect();
    let first = keys[0].cert[0].clone();
    let mut cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_cert_resolver(Arc::new(Flip {
        keys,
        calls: Default::default(),
    }));
    cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
    let global = format!("[tls]\ncert_dir = \"{}\"\n", certs.display());
    let text = config(up.addr, "5s", &global, "").replace(
        "bind = [\"127.0.0.1:0\"]",
        "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
    );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let anvil = start_with_tls(&text, access, log, Some(Arc::new(cfg))).await;
    let mut c = tls_connect(anvil.addr, insecure_client_config(), "a.test")
        .await
        .unwrap();
    let served = c.stream.get_ref().1.peer_certificates().unwrap()[0].clone();
    assert_eq!(
        served, first,
        "served a certificate other than the one resolved first"
    );
    c.stream.write_all(req("a.test").as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut c, false).await.unwrap().status, 200);
}
