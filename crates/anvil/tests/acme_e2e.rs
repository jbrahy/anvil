//! `anvil run`'s ACME wiring end to end against Pebble on loopback: the scheduler starts
//! with `[acme]`, answers challenges on anvil's own listeners, and swaps issued
//! certificates into the live resolver. Nothing here contacts a real CA.

mod common;
#[allow(dead_code)]
#[path = "../../anvil-acme/tests/common/pebble.rs"]
mod pebble;

use anvil::{AccessLog, prepare, serve};
use anvil_policy::Policy;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::{TcpListener, TcpStream};

/// Accepts any server certificate: the test inspects the certificate itself.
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
        aws_lc_rs::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// The leaf the server presents for `sni`: its DNS names and its DER.
async fn served(addr: SocketAddr, sni: &str) -> (Vec<String>, Vec<u8>) {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.unwrap();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await
        .unwrap();
    let leaf = tls.get_ref().1.peer_certificates().unwrap()[0].clone();
    let (_, cert) = x509_parser::parse_x509_certificate(leaf.as_ref()).unwrap();
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let x509_parser::extensions::GeneralName::DNSName(n) = gn {
                names.push(n.to_string());
            }
        }
    }
    (names, leaf.as_ref().to_vec())
}

/// The leaf for `sni`, or `None` when the handshake fails (no certificate to serve).
async fn try_served(addr: SocketAddr, sni: &str) -> Option<(Vec<String>, Vec<u8>)> {
    let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny))
        .with_no_client_auth();
    let tcp = TcpStream::connect(addr).await.ok()?;
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(ServerName::try_from(sni.to_string()).unwrap(), tcp)
        .await
        .ok()?;
    let _ = tls;
    Some(served(addr, sni).await)
}

/// Polls until `sni` is served a certificate for itself, for at most 60 seconds.
async fn wait_served(addr: SocketAddr, sni: &str) -> Vec<u8> {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some((names, der)) = try_served(addr, sni).await
            && names == [sni]
        {
            return der;
        }
        assert!(
            Instant::now() < end,
            "{sni} never served its own certificate"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

struct Rig {
    _pebble: pebble::Pebble,
    dir: tempfile::TempDir,
    store: PathBuf,
    config: PathBuf,
    tls_addr: SocketAddr,
    reload: anvil::ReloadHandle,
}

fn config_text(
    p: &pebble::Pebble,
    dir: &Path,
    http: u16,
    tls: u16,
    hosts: &[&str],
    default: &str,
) -> String {
    let roots = dir.join("pebble-api-ca.pem");
    std::fs::write(&roots, &p.api_ca_pem).unwrap();
    let mut rules = String::new();
    for h in hosts {
        rules.push_str(&format!(
            "[[listeners.rules]]\nmatch = {{ host = \"{h}\" }}\nthen = [{{ respond = {{ status = 200, body = \"ok\" }} }}]\n"
        ));
    }
    format!(
        r#"[acme]
email = "ops@example.test"
ca = "{url}"
staging_ca = "{url}"
store = "{store}"
ca_roots_file = "{roots}"
http_port = {http}
tls_port = {tls}

[tls]
default_cert = "{default}"

[[listeners]]
name = "https"
bind = ["127.0.0.1:{tls}"]
tls = "auto"
{rules}
[[listeners]]
name = "http"
bind = ["127.0.0.1:{http}"]
"#,
        url = p.directory_url,
        store = dir.join("store").display(),
        roots = roots.display(),
    )
}

/// Starts anvil's `run` wiring on Pebble's reserved challenge ports with `hosts` routed.
/// The store holds only an unmanaged default certificate.
async fn start(hosts: &[&str]) -> Rig {
    start_with_default(hosts, None).await
}

/// `default`: the default certificate's directory, `None` for an unmanaged one pre-seeded
/// as `default` (names `default.invalid`).
async fn start_with_default(hosts: &[&str], default: Option<&str>) -> Rig {
    let mut p = pebble::Pebble::start();
    let http = p.take_http_listener();
    let tls = p.take_tls_listener();
    let (http_port, tls_port) = (
        http.local_addr().unwrap().port(),
        tls.local_addr().unwrap().port(),
    );
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    anvil_acme::store::ManagedStore::open(&store).unwrap();
    if default.is_none() {
        common::Ca::new().write_leaf(&store.join("certs"), "default", &["default.invalid"]);
    }
    let config = dir.path().join("anvil.toml");
    std::fs::write(
        &config,
        config_text(
            &p,
            dir.path(),
            http_port,
            tls_port,
            hosts,
            default.unwrap_or("default"),
        ),
    )
    .unwrap();
    let loaded = anvil_config::load(&config).unwrap();
    let policy = Policy::compile(&loaded).unwrap();
    let sockets = [("https", tls), ("http", http)]
        .into_iter()
        .map(|(name, l)| {
            l.set_nonblocking(true).unwrap();
            (name.to_string(), TcpListener::from_std(l).unwrap())
        })
        .collect();
    let started = prepare(&loaded, policy, sockets).unwrap();
    let reload = started.reload.clone();
    tokio::spawn(serve(
        started.reload,
        started.listeners,
        AccessLog::new(Box::new(std::io::sink())),
    ));
    Rig {
        _pebble: p,
        store,
        config,
        tls_addr: SocketAddr::from(([127, 0, 0, 1], tls_port)),
        reload,
        dir,
    }
}

/// Regression caught: an issued certificate is written but only served after a SIGHUP (or a
/// restart); or a newly written pair that does not load replaces the working one in the
/// resolver.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn issued_cert_served_without_reload() {
    let name = "site.anvil.test";
    let rig = start(&[name]).await;
    // Before issuance: the default certificate. The store check proves this handshake ran
    // before the certificate existed, so the assertion is never vacuous.
    let (before, _) = served(rig.tls_addr, name).await;
    assert!(
        !rig.store.join("certs").join(name).exists(),
        "issued before the first handshake; the test proves nothing"
    );
    assert_eq!(before, ["default.invalid"]);

    let issued = wait_served(rig.tls_addr, name).await;

    // A new version whose key does not match its chain: the swap keeps the working pair.
    let store = anvil_acme::store::ManagedStore::open(&rig.store).unwrap();
    let meta = store.read_meta(name).unwrap().unwrap();
    let chain =
        std::fs::read_to_string(rig.store.join("certs").join(name).join("fullchain.pem")).unwrap();
    let wrong_key = rcgen::KeyPair::generate().unwrap().serialize_pem();
    store
        .write_cert(name, &chain, &zeroize::Zeroizing::new(wrong_key), &meta)
        .unwrap();
    let reload = rig.reload.clone();
    let dir = name.to_string();
    tokio::task::spawn_blocking(move || reload.certs_written(&dir))
        .await
        .unwrap();
    let (_, after) = served(rig.tls_addr, name).await;
    assert_eq!(
        after, issued,
        "a broken pair replaced the working certificate"
    );
    drop(rig.dir);
}

/// Regression caught: a reload that adds a routed name never feeds the scheduler a new
/// plan, so the name is only ordered after a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_adds_name_and_it_is_issued() {
    let first = "one.anvil.test";
    let second = "two.anvil.test";
    let rig = start(&[first]).await;
    wait_served(rig.tls_addr, first).await;
    let (names, _) = served(rig.tls_addr, second).await;
    assert_eq!(names, ["default.invalid"]);

    let text = std::fs::read_to_string(&rig.config).unwrap();
    let rule = format!(
        "[[listeners.rules]]\nmatch = {{ host = \"{second}\" }}\nthen = [{{ respond = {{ status = 200, body = \"ok\" }} }}]\n"
    );
    let text = text.replacen(
        "[[listeners]]\nname = \"http\"",
        &format!("{rule}\n[[listeners]]\nname = \"http\""),
        1,
    );
    std::fs::write(&rig.config, text).unwrap();
    rig.reload.reload().await.unwrap();
    wait_served(rig.tls_addr, second).await;
    // The first name is still served.
    let (names, _) = served(rig.tls_addr, first).await;
    assert_eq!(names, [first]);
}

/// Regression caught: with `[acme]`, a `default_cert` that anvil has yet to issue makes the
/// first start fail (the store is empty), or is never picked up as the default once issued.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn planned_default_cert_issued_then_served_as_default() {
    let name = "main.anvil.test";
    let rig = start_with_default(&[name], Some(name)).await;
    wait_served(rig.tls_addr, name).await;
    // Another SNI falls back to the default, which is now the issued certificate.
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some((names, _)) = try_served(rig.tls_addr, "other.invalid").await {
            assert_eq!(names, [name]);
            return;
        }
        assert!(
            Instant::now() < end,
            "no default certificate after issuance"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}
