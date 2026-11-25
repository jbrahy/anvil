//! HTTP-01 and TLS-ALPN-01 challenge answers served by anvil itself. Nothing here contacts
//! a real CA: the end-to-end test talks only to Pebble on loopback.

mod common;
// The same Pebble harness anvil-acme's tests use.
#[allow(dead_code)]
#[path = "../../anvil-acme/tests/common/pebble.rs"]
mod pebble;

use anvil::{AccessLog, AcmeChallenges, Http01, ListenerSpec, ReloadHandle, serve};
use anvil_acme::{Challenge, Challenges};
use anvil_policy::Policy;
use anvil_tls::{AlpnChallengeSource, CertStore, SniResolver};
use common::*;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

const TOKEN: &str = "tok-ABC_123";
const KEY_AUTH: &str = "tok-ABC_123.thumbprint";

/// Accepts any server certificate and signature: challenge certificates are self-signed and
/// carry a critical extension webpki refuses to parse (Pebble parses them itself).
#[derive(Debug)]
struct AcceptAny;

impl ServerCertVerifier for AcceptAny {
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
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &rustls::DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Ok(HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

fn provider() -> rustls::crypto::CryptoProvider {
    aws_lc_rs::default_provider()
}

async fn tls_connect(
    addr: SocketAddr,
    sni: &str,
    alpn: &[&[u8]],
) -> std::io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
    let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    cfg.alpn_protocols = alpn.iter().map(|a| a.to_vec()).collect();
    let tcp = TcpStream::connect(addr).await?;
    tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await
}

/// A cleartext listener with HTTP-01 on, `port_override` replacing the port anvil compares
/// against (None: the listener's own port), in front of a recording upstream.
struct Plain {
    addr: SocketAddr,
    log: LogBuf,
    up: Upstream,
}

async fn plain(challenges: &Arc<AcmeChallenges>, port_override: Option<u16>) -> Plain {
    let up = upstream(|_| ok("from-upstream")).await;
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, config(up.addr, "5s", "", "")).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    let policy = Policy::compile(&loaded).unwrap();
    let reload = ReloadHandle::new(&loaded, policy, None).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let port = port_override.unwrap_or(addr.port());
    let listeners = vec![ListenerSpec {
        name: "http".into(),
        socket,
        tls: None,
        http01: Some(Http01 {
            challenges: challenges.clone(),
            port,
        }),
    }];
    tokio::spawn(serve(reload, listeners, access));
    std::mem::forget(dir);
    Plain { addr, log, up }
}

async fn get(p: &Plain, method: &str, path: &str) -> Response {
    let mut c = Reader::new(TcpStream::connect(p.addr).await.unwrap());
    let req = format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n");
    c.stream.write_all(req.as_bytes()).await.unwrap();
    read_response(&mut c, method == "HEAD")
        .await
        .expect("a response")
}

fn challenge_path(token: &str) -> String {
    format!("/.well-known/acme-challenge/{token}")
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http01_answers_pending_token() {
    let ch = Arc::new(AcmeChallenges::new());
    ch.http01_put(TOKEN, KEY_AUTH);
    let p = plain(&ch, None).await;

    let r = get(&p, "GET", &challenge_path(TOKEN)).await;
    assert_eq!(r.status, 200);
    assert!(r.header("content-type").unwrap().starts_with("text/plain"));
    assert_eq!(r.body, KEY_AUTH.as_bytes());

    let h = get(&p, "HEAD", &challenge_path(TOKEN)).await;
    assert_eq!(h.status, 200);
    assert_eq!(
        h.header("content-length").unwrap(),
        KEY_AUTH.len().to_string()
    );

    let lines = p.log.lines(2).await;
    assert_eq!(lines[0]["outcome"], "acme");
    assert_eq!(lines[0]["status"], 200);
    assert_eq!(lines[1]["outcome"], "acme");
    // Regression caught: the token (a secret of the order) reaches the access log.
    assert!(
        !p.log.text().contains(TOKEN),
        "token in the log: {}",
        p.log.text()
    );
    assert_eq!(lines[0]["path"], "/.well-known/acme-challenge/");
    // Regression caught: a cacheable challenge answer is replayed by an intermediary.
    assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
    // The query string is not part of the token: the path alone is matched.
    let q = get(&p, "GET", &format!("{}?x=1", challenge_path(TOKEN))).await;
    assert_eq!(q.status, 200);
    assert_eq!(q.body, KEY_AUTH.as_bytes());
    // Answered before policy: the upstream never saw either request.
    assert!(p.up.seen().is_empty());

    // Once removed the token is gone.
    ch.remove_http01(TOKEN);
    let r = get(&p, "GET", &challenge_path(TOKEN)).await;
    assert_eq!(r.body, b"from-upstream");
}

/// Regression caught: anvil answers (or swallows) anything under /.well-known/acme-challenge/
/// instead of only its own pending tokens, so a site's own challenge files stop working; or
/// answers methods other than GET/HEAD, on a TLS listener, or on a port that is not
/// `http_port`; or a TLS-ALPN-01 handshake with no pending challenge is served a certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn challenge_endpoints_answer_only_own_tokens() {
    let ch = Arc::new(AcmeChallenges::new());
    ch.http01_put(TOKEN, KEY_AUTH);
    let p = plain(&ch, None).await;

    // Unknown token: the rules answer.
    let r = get(&p, "GET", &challenge_path("other")).await;
    assert_eq!(r.body, b"from-upstream");
    // A pending token is matched whole, not as a prefix.
    let r = get(&p, "GET", &challenge_path(&format!("{TOKEN}x"))).await;
    assert_eq!(r.body, b"from-upstream");
    // POST of a pending token falls through.
    let r = get(&p, "POST", &challenge_path(TOKEN)).await;
    assert_eq!(r.body, b"from-upstream");
    assert_eq!(p.up.seen().len(), 3);
    let lines = p.log.lines(3).await;
    assert!(lines.iter().all(|l| l["outcome"] != "acme"));

    // A listener whose port is not http_port does not answer.
    let other = plain(&ch, Some(1)).await;
    let r = get(&other, "GET", &challenge_path(TOKEN)).await;
    assert_eq!(r.body, b"from-upstream");

    // TLS: acme-tls/1 with no pending challenge fails the handshake.
    let tls = start_tls(&ch).await;
    assert!(
        tls_connect(tls.addr, "nochallenge.test", &[b"acme-tls/1"])
            .await
            .is_err()
    );
    // Even for a name the server has a real certificate for.
    assert!(
        tls_connect(tls.addr, "a.test", &[b"acme-tls/1"])
            .await
            .is_err()
    );
}

struct Tls {
    addr: SocketAddr,
    _dir: tempfile::TempDir,
}

/// A TLS listener with a real certificate for `a.test` and the challenge source on.
async fn start_tls(ch: &Arc<AcmeChallenges>) -> Tls {
    let up = upstream(|_| ok("from-upstream")).await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let global = format!("[tls]\ncert_dir = \"{}\"\n", certs.display());
    let cfg = config(up.addr, "5s", &global, "")
        .replace("name = \"http\"", "name = \"https\"")
        .replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        );
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, cfg).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    let policy = Policy::compile(&loaded).unwrap();
    let (store, _) = CertStore::load(&certs, Some("a")).unwrap();
    let resolver = Arc::new(SniResolver::new(&store));
    let source: Arc<dyn AlpnChallengeSource> = ch.clone();
    resolver.set_alpn_source(source);
    let reload = ReloadHandle::new(&loaded, policy, Some(resolver.clone())).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let listeners = vec![ListenerSpec {
        name: "https".into(),
        socket,
        tls: Some(anvil_tls::server_config(resolver)),
        // Set, but a TLS listener never answers HTTP-01.
        http01: Some(Http01 {
            challenges: ch.clone(),
            port: addr.port(),
        }),
    }];
    let access = AccessLog::new(Box::new(LogBuf::default()));
    tokio::spawn(serve(reload, listeners, access));
    std::mem::forget(up);
    Tls { addr, _dir: dir }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_alpn01_cert_has_acme_identifier() {
    let ch = Arc::new(AcmeChallenges::new());
    let digest = [7u8; 32];
    ch.tls_alpn01_put("Chal.Test", digest);
    let tls = start_tls(&ch).await;

    let mut conn = tls_connect(tls.addr, "chal.test", &[b"acme-tls/1"])
        .await
        .unwrap();
    let (_, session) = conn.get_ref();
    assert_eq!(session.alpn_protocol(), Some(b"acme-tls/1".as_slice()));
    let der = session.peer_certificates().unwrap()[0].clone();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    let san = cert.subject_alternative_name().unwrap().unwrap();
    assert_eq!(san.value.general_names.len(), 1);
    assert!(
        matches!(&san.value.general_names[0], x509_parser::extensions::GeneralName::DNSName(n) if *n == "chal.test"),
        "{:?}",
        san.value.general_names
    );
    let ext = cert
        .extensions()
        .iter()
        .find(|e| e.oid.to_id_string() == "1.3.6.1.5.5.7.1.31")
        .expect("acmeIdentifier extension");
    assert!(ext.critical);
    // An OCTET STRING of the 32-byte digest.
    let mut want = vec![0x04, 0x20];
    want.extend_from_slice(&digest);
    assert_eq!(ext.value, want.as_slice());

    // No HTTP: the server closes after the handshake.
    let mut rest = Vec::new();
    let eof = tokio::time::timeout(WAIT, conn.read_to_end(&mut rest)).await;
    assert!(eof.is_ok(), "the connection stayed open");
    assert!(rest.is_empty());

    // Removed: the same name fails.
    ch.remove_tls_alpn01("chal.test", &digest);
    assert!(
        tls_connect(tls.addr, "chal.test", &[b"acme-tls/1"])
            .await
            .is_err()
    );
}

/// Regression caught: acme-tls/1 negotiated for a normal client (so it gets no HTTP), h2 or
/// http/1.1 stops being negotiated, or a client offering acme-tls/1 among others is given
/// the challenge certificate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn normal_alpn_unchanged() {
    let ch = Arc::new(AcmeChallenges::new());
    ch.tls_alpn01_put("a.test", [1u8; 32]);
    let tls = start_tls(&ch).await;
    let alpn = |c: &tokio_rustls::client::TlsStream<TcpStream>| {
        c.get_ref().1.alpn_protocol().map(<[u8]>::to_vec)
    };
    let c = tls_connect(tls.addr, "a.test", &[b"h2", b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(alpn(&c), Some(b"h2".to_vec()));
    let c = tls_connect(tls.addr, "a.test", &[b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(alpn(&c), Some(b"http/1.1".to_vec()));
    let c = tls_connect(tls.addr, "a.test", &[b"acme-tls/1", b"http/1.1"])
        .await
        .unwrap();
    assert_eq!(alpn(&c), Some(b"http/1.1".to_vec()));
    // The real certificate, not the challenge one (which has no CA and the extension).
    let der = c.get_ref().1.peer_certificates().unwrap()[0].clone();
    let (_, cert) = x509_parser::parse_x509_certificate(&der).unwrap();
    assert!(
        cert.extensions()
            .iter()
            .all(|e| e.oid.to_id_string() != "1.3.6.1.5.5.7.1.31")
    );
    let c = tls_connect(tls.addr, "a.test", &[]).await.unwrap();
    assert_eq!(alpn(&c), None);
}

/// Regression caught: the pending maps grow without bound (a client that never finishes an
/// order, or a flood of puts), or removing one token removes another order's entry.
#[test]
fn pending_challenges_are_bounded_and_keyed() {
    let ch = AcmeChallenges::new();
    for i in 0..5000 {
        let (h, a) = (
            ch.http01_put(&format!("t{i}"), "ka"),
            ch.tls_alpn01_put(&format!("n{i}.test"), [0u8; 32]),
        );
        // Refused exactly beyond the cap, and the caller is told.
        assert_eq!((h, a), (i < 1024, i < 1024), "put {i}");
        assert!(ch.pending() <= 2048);
    }
    assert!(ch.pending() <= 2048);
    // Entries admitted before the cap stay; the overflow was refused, not evicted.
    assert!(ch.http01_get("t0").is_some());
    ch.remove_http01("t0");
    assert!(ch.http01_get("t0").is_none());
    assert!(ch.http01_get("t1").is_some());
    assert!(ch.alpn_cert("n1.test").is_some());
    // Re-putting an existing key at the cap replaces it.
    ch.http01_put("t1", "new");
    assert_eq!(ch.http01_get("t1").as_deref(), Some("new"));
}

/// Regression caught: two orders that share a name (a retry overlapping its predecessor)
/// collide on the name key, and the first order's cleanup removes the entry the CA is about to
/// validate for the second.
#[test]
fn alpn_removal_is_digest_aware() {
    let ch = AcmeChallenges::new();
    assert!(ch.tls_alpn01_put("x.test", [1u8; 32])); // order A
    let a = ch.alpn_cert("x.test").unwrap();
    assert!(ch.tls_alpn01_put("x.test", [2u8; 32])); // order B replaces A's entry
    let b = ch.alpn_cert("x.test").unwrap();
    assert!(!Arc::ptr_eq(&a, &b), "the newest put must win");
    ch.remove_tls_alpn01("X.test", &[1u8; 32]); // A's cleanup
    assert!(
        Arc::ptr_eq(&ch.alpn_cert("x.test").unwrap(), &b),
        "A's cleanup removed B's entry"
    );
    ch.remove_tls_alpn01("x.test", &[2u8; 32]); // B's cleanup
    assert!(ch.alpn_cert("x.test").is_none());
}

/// A full order through anvil's own listeners on Pebble's validation ports.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn issue_end_to_end_through_anvil() {
    use anvil_acme::account::load_or_create;
    use anvil_acme::order::issue;
    use anvil_acme::store::ManagedStore;

    let mut p = pebble::Pebble::start();
    let tmp = tempfile::tempdir().unwrap();
    let store = ManagedStore::open(&tmp.path().join("store")).unwrap();
    let acct = load_or_create(&store, &p.directory_url, "ops@example.test", &p.api_roots())
        .await
        .unwrap();

    let ch = Arc::new(AcmeChallenges::new());
    let up = upstream(|_| ok("from-upstream")).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg_path = dir.path().join("anvil.toml");
    std::fs::write(&cfg_path, config(up.addr, "5s", "", "")).unwrap();
    let loaded = anvil_config::load(&cfg_path).unwrap();
    let policy = Policy::compile(&loaded).unwrap();
    let certs = dir.path().join("certs");
    std::fs::create_dir(&certs).unwrap();
    let (cs, _) = CertStore::load(&certs, None).unwrap();
    let resolver = Arc::new(SniResolver::new(&cs));
    let source: Arc<dyn AlpnChallengeSource> = ch.clone();
    resolver.set_alpn_source(source);
    let reload = ReloadHandle::new(&loaded, policy, Some(resolver.clone())).unwrap();

    let to_tokio = |l: std::net::TcpListener| {
        l.set_nonblocking(true).unwrap();
        TcpListener::from_std(l).unwrap()
    };
    let http = to_tokio(p.take_http_listener());
    let tls = to_tokio(p.take_tls_listener());
    let http_port = http.local_addr().unwrap().port();
    let listeners = vec![
        ListenerSpec {
            name: "http".into(),
            socket: http,
            tls: None,
            http01: Some(Http01 {
                challenges: ch.clone(),
                port: http_port,
            }),
        },
        ListenerSpec {
            name: "http".into(),
            socket: tls,
            tls: Some(anvil_tls::server_config(resolver)),
            http01: None,
        },
    ];
    let access = AccessLog::new(Box::new(LogBuf::default()));
    tokio::spawn(serve(reload, listeners, access));

    for (challenge, name) in [
        (Challenge::Http01, "h.e2e.example"),
        (Challenge::TlsAlpn01, "t.e2e.example"),
    ] {
        let issued = issue(&acct, &[name.to_string()], challenge, ch.as_ref(), None)
            .await
            .unwrap_or_else(|e| panic!("{challenge:?}: {e}"));
        assert!(issued.chain_pem.contains("BEGIN CERTIFICATE"));
    }
    assert_eq!(ch.pending(), 0, "challenges left pending");
}
