//! `anvil run`'s ACME wiring end to end against Pebble on loopback: the scheduler starts
//! with `[acme]`, answers challenges on anvil's own listeners (and DNS-01 through the fake
//! Cloudflare API and the in-process fake DNS server), and swaps issued certificates into
//! the live resolver. Nothing here contacts a real CA, DNS provider or nameserver.

mod common;
#[allow(dead_code)]
#[path = "../../anvil-acme/tests/common/fakeapis.rs"]
mod fakeapis;
#[allow(dead_code)]
#[path = "../../anvil-acme/tests/common/fakedns.rs"]
mod fakedns;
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

/// Regression caught: the admin `renew-cert` never orders (the scheduler is not asked),
/// or reports `started: false` for an attempt that did start, so its answer cannot be
/// trusted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn admin_renew_cert_starts_an_attempt() {
    let name = "renew.anvil.test";
    let rig = start(&[name]).await;
    let first = wait_served(rig.tls_addr, name).await;
    let socket = rig.dir.path().join("admin.sock");
    let server = anvil::admin_listen(
        &socket,
        None,
        rig.reload.clone(),
        AccessLog::new(Box::new(std::io::sink())),
    )
    .await
    .unwrap();
    tokio::spawn(server);
    let ask = |socket: PathBuf| {
        tokio::task::spawn_blocking(move || {
            let (request, _) = anvil::parse_admin_args(
                "renew-cert".to_string(),
                &["--name".to_string(), "renew.anvil.test".to_string()],
            )
            .unwrap();
            anvil::admin_send(&socket, &request).unwrap()
        })
    };
    let r = ask(socket.clone()).await.unwrap();
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["started"], true, "{r}");
    // A new certificate replaces the fresh one, though it was not due.
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let (names, der) = served(rig.tls_addr, name).await;
        if names == [name] && der != first {
            break;
        }
        assert!(Instant::now() < end, "the forced renewal never issued");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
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

// ---------------------------------------------------------------------------------------
// DNS-01 through `[acme.dns]`

const CF_TOKEN: &str = "cf-test-token-7Qm2xZ";
const WILDCARD_RULE: &str = "[[listeners.rules]]\nmatch = { host = { suffix = \".example.test\" } }\nthen = [{ respond = { status = 200, body = \"ok\" } }]\n";

/// Writes the Cloudflare token file with `mode`.
fn token_file(dir: &Path, mode: u32) -> PathBuf {
    use std::os::unix::fs::PermissionsExt;
    let path = dir.join("cf-token");
    std::fs::write(&path, format!("{CF_TOKEN}\n")).unwrap();
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
    path
}

struct DnsRig {
    rig: Rig,
    fake: std::sync::Arc<fakedns::FakeDns>,
    cf: fakeapis::FakeCloudflare,
    token: PathBuf,
    http_addr: SocketAddr,
}

/// `config_text` with every subdomain of `example.test` routed (a wildcard certificate),
/// `[acme.dns.cf]` on the fake Cloudflare API, and the resolvers and nameserver port of
/// the fake DNS server.
fn dns_config(
    base: String,
    fake: &fakedns::FakeDns,
    cf: &fakeapis::FakeCloudflare,
    token: &Path,
) -> String {
    base.replacen("tls = \"auto\"\n", &format!("tls = \"auto\"\n{WILDCARD_RULE}"), 1)
        .replacen(
            "\n[tls]",
            &format!(
                "dns_resolvers = [\"{addr}\"]\nnameserver_port = {port}\n\n[acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = \"{token}\"\nendpoint = \"{endpoint}\"\n\n[tls]",
                addr = fake.addr(),
                port = fake.port(),
                token = token.display(),
                endpoint = cf.endpoint(),
            ),
            1,
        )
}

/// Bound loopback sockets in the shape `prepare` takes.
fn sockets(tls: std::net::TcpListener, http: std::net::TcpListener) -> Vec<(String, TcpListener)> {
    [("https", tls), ("http", http)]
        .into_iter()
        .map(|(name, l)| {
            l.set_nonblocking(true).unwrap();
            (name.to_string(), TcpListener::from_std(l).unwrap())
        })
        .collect()
}

/// anvil with `[acme.dns.cf]`: Pebble validating through the fake DNS server, whose zone
/// `example.test` is on Cloudflare-named nameservers (so Cloudflare serves it), and the
/// fake Cloudflare API writing into that zone.
async fn start_dns() -> DnsRig {
    let fake = std::sync::Arc::new(fakedns::FakeDns::start().await);
    fake.set_ns("ns.cloudflare.com", &[]);
    fake.add_nameserver("example.test", "amy.ns.cloudflare.com")
        .await;
    let cf = fakeapis::FakeCloudflare::start(&fake, CF_TOKEN).await;
    let mut p = pebble::Pebble::start_with_dns(fake.addr());
    let http = p.take_http_listener();
    let tls = p.take_tls_listener();
    let (http_port, tls_port) = (
        http.local_addr().unwrap().port(),
        tls.local_addr().unwrap().port(),
    );
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    anvil_acme::store::ManagedStore::open(&store).unwrap();
    common::Ca::new().write_leaf(&store.join("certs"), "default", &["default.invalid"]);
    let config = dir.path().join("anvil.toml");

    // A token file others can read stops the start.
    let token = token_file(dir.path(), 0o640);
    let base = config_text(&p, dir.path(), http_port, tls_port, &[], "default");
    std::fs::write(&config, dns_config(base, &fake, &cf, &token)).unwrap();
    let loaded = anvil_config::load(&config).unwrap();
    let policy = Policy::compile(&loaded).unwrap();
    let spare = || std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let err = match prepare(&loaded, policy, sockets(spare(), spare())) {
        Ok(_) => panic!("started with a group-readable credentials file"),
        Err(e) => e.to_string(),
    };
    assert!(err.contains("chmod 600"), "{err}");
    assert!(!err.contains(CF_TOKEN), "{err}");

    let token = token_file(dir.path(), 0o600);
    let policy = Policy::compile(&loaded).unwrap();
    let started = prepare(&loaded, policy, sockets(tls, http)).unwrap();
    let reload = started.reload.clone();
    tokio::spawn(serve(
        started.reload,
        started.listeners,
        AccessLog::new(Box::new(std::io::sink())),
    ));
    DnsRig {
        rig: Rig {
            _pebble: p,
            store,
            config,
            tls_addr: SocketAddr::from(([127, 0, 0, 1], tls_port)),
            reload,
            dir,
        },
        fake,
        cf,
        token,
        http_addr: SocketAddr::from(([127, 0, 0, 1], http_port)),
    }
}

/// Polls until `sni` is served a certificate with exactly `names`, for at most 60 seconds.
async fn wait_names(addr: SocketAddr, sni: &str, names: &[&str]) {
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        if let Some((got, _)) = try_served(addr, sni).await
            && got == names
        {
            return;
        }
        assert!(Instant::now() < end, "{sni} never served {names:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Regression caught: the scheduler is started without the DNS-01 solver (the order gets
/// `no_dns_provider` and the wildcard is never issued), the configured endpoint or
/// credentials file is not what the provider uses, the issued wildcard is only served after
/// a reload, or the challenge record stays in the zone.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn wildcard_end_to_end_through_anvil() {
    let r = start_dns().await;
    let (before, _) = served(r.rig.tls_addr, "x.example.test").await;
    assert_eq!(before, ["default.invalid"]);
    wait_names(r.rig.tls_addr, "x.example.test", &["*.example.test"]).await;
    // Any other subdomain gets the same certificate.
    let (other, _) = served(r.rig.tls_addr, "y.example.test").await;
    assert_eq!(other, ["*.example.test"]);
    assert!(
        r.cf.requests().iter().any(|q| q.starts_with("POST")),
        "{:?}",
        r.cf.requests()
    );
    let end = Instant::now() + Duration::from_secs(10);
    while !r.fake.txt_values("_acme-challenge.example.test").is_empty() {
        assert!(
            Instant::now() < end,
            "the challenge record was left in the zone"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(r.cf.records().is_empty(), "{:?}", r.cf.records());
}

/// The body of `GET /` on the cleartext listener.
async fn http_body(addr: SocketAddr) -> String {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let mut out = Vec::new();
    s.read_to_end(&mut out).await.unwrap();
    String::from_utf8_lossy(&out).into_owned()
}

/// Regression caught: a reload with a credentials file others can read is accepted (the
/// secret is used though exposed), or it fails but drops the running providers (the
/// wildcard is then never issued) or applies the rest of the new config; or the error
/// carries the token.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_with_bad_credentials_keeps_old() {
    use std::os::unix::fs::PermissionsExt;
    let r = start_dns().await;
    let before = http_body(r.http_addr).await;
    assert!(!before.contains("changed"), "{before}");

    // A visible change and an exposed token in the same reload.
    let text = std::fs::read_to_string(&r.rig.config).unwrap();
    let changed = format!(
        "{text}[[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"changed\" }} }}]\n"
    );
    std::fs::write(&r.rig.config, &changed).unwrap();
    std::fs::set_permissions(&r.token, std::fs::Permissions::from_mode(0o644)).unwrap();
    let errors = r.rig.reload.reload().await.unwrap_err().join("\n");
    assert!(errors.contains("chmod 600"), "{errors}");
    assert!(!errors.contains(CF_TOKEN), "{errors}");
    let after = http_body(r.http_addr).await;
    assert!(
        !after.contains("changed"),
        "the failed reload applied: {after}"
    );

    // The running providers still order.
    wait_names(r.rig.tls_addr, "x.example.test", &["*.example.test"]).await;

    std::fs::set_permissions(&r.token, std::fs::Permissions::from_mode(0o600)).unwrap();
    r.rig.reload.reload().await.unwrap();
    assert!(http_body(r.http_addr).await.contains("changed"));
}

/// Kills and reaps the child when dropped.
struct Child(std::process::Child);

impl Drop for Child {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Polls `done` for at most 60 seconds.
async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(60);
    while !done() {
        assert!(Instant::now() < end, "{what}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Regression caught: `anvil run` no longer shuts ACME down at the end (the process exits
/// with an order's DNS-01 record left in the zone), or does so before the drain is over
/// (the record is removed while a request is still in flight). A real `anvil run` child
/// and SIGTERM; the order waits for a propagation that never comes.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn sigterm_drains_then_removes_the_dns01_record() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fake = std::sync::Arc::new(fakedns::FakeDns::start().await);
    fake.set_ns("ns.cloudflare.com", &[]);
    fake.add_nameserver("example.test", "amy.ns.cloudflare.com")
        .await;
    fake.set_txt_lag("amy.ns.cloudflare.com", Duration::MAX);
    let cf = fakeapis::FakeCloudflare::start(&fake, CF_TOKEN).await;
    let mut p = pebble::Pebble::start_with_dns(fake.addr());
    let (http, tls) = (p.take_http_listener(), p.take_tls_listener());
    let http_addr = http.local_addr().unwrap();
    let tls_port = tls.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    anvil_acme::store::ManagedStore::open(&store).unwrap();
    common::Ca::new().write_leaf(&store.join("certs"), "default", &["default.invalid"]);
    let token = token_file(dir.path(), 0o600);

    // A request this upstream holds keeps the drain open.
    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let held = upstream.local_addr().unwrap();
    let (seen_tx, seen) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut s, _) = upstream.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.unwrap());
        }
        seen_tx.send(()).unwrap();
        released.await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nheld")
            .await
            .unwrap();
        // Kept open until anvil closes it.
        let _ = s.read_u8().await;
    });

    let base = config_text(&p, dir.path(), http_addr.port(), tls_port, &[], "default");
    // The cleartext listener is last, so this rule is its own.
    let config = dir.path().join("anvil.toml");
    let text = format!(
        "{}[[listeners.rules]]\nthen = [{{ site = \"held\" }}]\n\n\
         [upstreams.held]\nservers = [\"{held}\"]\n\n[sites.held]\nupstream = \"held\"\n",
        dns_config(base, &fake, &cf, &token)
    );
    std::fs::write(&config, text).unwrap();
    drop((http, tls));
    let mut anvil = Child(
        std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
            .arg("run")
            .arg(&config)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap(),
    );

    until("no challenge record was published", || {
        !cf.records().is_empty()
    })
    .await;
    let mut client = TcpStream::connect(http_addr).await.unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    tokio::time::timeout(Duration::from_secs(10), seen)
        .await
        .expect("the request did not reach the upstream")
        .unwrap();

    let pid = anvil.0.id().to_string();
    let st = std::process::Command::new("kill")
        .args(["-TERM", &pid])
        .status()
        .unwrap();
    assert!(st.success());
    until("the listener stayed open", || {
        std::net::TcpStream::connect(http_addr).is_err()
    })
    .await;
    // Time enough for a cleanup that did not wait for the drain.
    tokio::time::sleep(Duration::from_secs(1)).await;
    assert!(
        !cf.records().is_empty(),
        "ACME was shut down before the drain ended"
    );
    assert!(
        anvil.0.try_wait().unwrap().is_none(),
        "exited while draining"
    );

    release.send(()).unwrap();
    let mut out = Vec::new();
    client.read_to_end(&mut out).await.unwrap();
    assert!(out.ends_with(b"held"), "the request in flight was lost");
    drop(client);
    let mut status = None;
    until("anvil did not exit", || {
        status = anvil.0.try_wait().unwrap();
        status.is_some()
    })
    .await;
    assert!(status.unwrap().success());
    assert!(
        cf.records().is_empty(),
        "the challenge record was left in the zone"
    );
    assert!(fake.txt_values("_acme-challenge.example.test").is_empty());
}

/// A binary upgrade of an `anvil run` child with `[acme]` whose order waits with its
/// DNS-01 record published. `held`: a request in flight keeps the old process draining.
/// Returns once the new process has published its own record, with the most records the
/// zone held at once and whether it was empty, while the old process still ran, between
/// the old record and the new one.
#[cfg(unix)]
async fn upgrade_with_an_order_pending(held: bool) -> (usize, bool) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let fake = std::sync::Arc::new(fakedns::FakeDns::start().await);
    fake.set_ns("ns.cloudflare.com", &[]);
    fake.add_nameserver("example.test", "amy.ns.cloudflare.com")
        .await;
    fake.set_txt_lag("amy.ns.cloudflare.com", Duration::MAX);
    let cf = std::sync::Arc::new(fakeapis::FakeCloudflare::start(&fake, CF_TOKEN).await);
    // The old process's ACME shutdown takes a while, so a new process that does not wait
    // for it orders while the old record is still there.
    cf.set_delete_delay(Duration::from_millis(1500));
    let mut p = pebble::Pebble::start_with_dns(fake.addr());
    let (http, tls) = (p.take_http_listener(), p.take_tls_listener());
    let http_addr = http.local_addr().unwrap();
    let tls_port = tls.local_addr().unwrap().port();
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    anvil_acme::store::ManagedStore::open(&store).unwrap();
    common::Ca::new().write_leaf(&store.join("certs"), "default", &["default.invalid"]);
    let token = token_file(dir.path(), 0o600);

    let upstream = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let up = upstream.local_addr().unwrap();
    let (seen_tx, seen) = tokio::sync::oneshot::channel();
    let (release, released) = tokio::sync::oneshot::channel::<()>();
    tokio::spawn(async move {
        let (mut s, _) = upstream.accept().await.unwrap();
        let mut head = Vec::new();
        while !head.ends_with(b"\r\n\r\n") {
            head.push(s.read_u8().await.unwrap());
        }
        seen_tx.send(()).unwrap();
        released.await.unwrap();
        s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\n\r\nheld")
            .await
            .unwrap();
        let _ = s.read_u8().await;
    });
    // The admin socket in a directory of its own (the sandbox refuses one beside the config).
    let socket = {
        let own = dir.path().join("s");
        std::fs::create_dir(&own).unwrap();
        own.join("admin.sock")
    };
    let base = config_text(&p, dir.path(), http_addr.port(), tls_port, &[], "default");
    let text = format!(
        "[global]\nadmin_socket = \"{}\"\n\n{}[[listeners.rules]]\nthen = [{{ site = \"held\" }}]\n\n\
         [upstreams.held]\nservers = [\"{up}\"]\n\n[sites.held]\nupstream = \"held\"\n",
        socket.display(),
        dns_config(base, &fake, &cf, &token)
    );
    let config = dir.path().join("anvil.toml");
    std::fs::write(&config, text).unwrap();
    drop((http, tls));
    let anvil = |upgrade: bool| {
        let mut c = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"));
        c.arg("run").arg(&config);
        if upgrade {
            c.arg("--upgrade-from").arg(&socket);
        }
        c.stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null());
        Child(c.spawn().unwrap())
    };
    let mut old = anvil(false);
    until("no challenge record was published", || {
        !cf.records().is_empty()
    })
    .await;
    let mut client = None;
    if held {
        let mut c = TcpStream::connect(http_addr).await.unwrap();
        c.write_all(b"GET / HTTP/1.1\r\nHost: plain.test\r\nConnection: close\r\n\r\n")
            .await
            .unwrap();
        tokio::time::timeout(Duration::from_secs(10), seen)
            .await
            .expect("the request did not reach the upstream")
            .unwrap();
        client = Some(c);
    }

    // Watched from here on: how many records at once, and a gap with the old one gone
    // while the old process still runs.
    let old_pid = old.0.id();
    let running = move || {
        std::process::Command::new("kill")
            .args(["-0", &old_pid.to_string()])
            .status()
            .is_ok_and(|s| s.success())
    };
    let (most, gap) = (
        std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(1)),
        std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
    );
    let watch = {
        let (cf, most, gap) = (cf.clone(), most.clone(), gap.clone());
        tokio::spawn(async move {
            loop {
                let n = cf.records().len();
                most.fetch_max(n, std::sync::atomic::Ordering::SeqCst);
                if n == 0 && running() {
                    gap.store(true, std::sync::atomic::Ordering::SeqCst);
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
    };
    let mut new = anvil(true);
    if let Some(mut c) = client {
        // The old process's ACME stops at the handoff, not at the end of its drain.
        until(
            "the old order's record stayed while the old process drained",
            || gap.load(std::sync::atomic::Ordering::SeqCst),
        )
        .await;
        assert!(old.0.try_wait().unwrap().is_none(), "exited while draining");
        release.send(()).unwrap();
        let mut out = Vec::new();
        c.read_to_end(&mut out).await.unwrap();
        assert!(out.ends_with(b"held"), "the request in flight was lost");
    }
    let mut status = None;
    until("the old anvil did not exit", || {
        status = old.0.try_wait().unwrap();
        status.is_some()
    })
    .await;
    assert!(status.unwrap().success());
    // The new process orders once the old one has stopped.
    until("the new process published no record", || {
        !cf.records().is_empty()
    })
    .await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    watch.abort();
    assert!(new.0.try_wait().unwrap().is_none(), "the new anvil exited");
    let _ = new.0.kill();
    (
        most.load(std::sync::atomic::Ordering::SeqCst),
        gap.load(std::sync::atomic::Ordering::SeqCst),
    )
}

/// Regression caught: after an upgrade the old process exits before its ACME shutdown has
/// removed its order's DNS-01 record (its last steps race its exit), or the new process
/// starts ordering while the old one still does (two records at once).
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_stops_the_old_acme_before_the_new_one_orders() {
    let (most, _) = upgrade_with_an_order_pending(false).await;
    assert_eq!(most, 1, "both processes had an order's record published");
}

/// Regression caught: the old process keeps its ACME scheduler (and its order's record)
/// for the whole drain after an upgrade, instead of stopping it at the handoff.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn upgrade_stops_the_old_acme_at_the_handoff_not_after_the_drain() {
    let (most, gap) = upgrade_with_an_order_pending(true).await;
    assert!(gap);
    assert_eq!(most, 1, "both processes had an order's record published");
}

/// An `anvil run` child (the sandbox in enforce: Landlock on Linux) issues a certificate
/// and then renews it on `renew-cert`, both written into the store after confinement and
/// served. Regression caught: the store's rights missing what a write takes (a version
/// directory, the `current` symlink swapped, the `certs/<dir>` symlink made in
/// `versions/<dir>/` and renamed into `certs/`, which crosses directories and needs
/// Landlock `Refer`), so issuance or renewal fails in the confined process.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_confined_child_issues_and_renews_into_the_store() {
    let name = "confined.anvil.test";
    let mut p = pebble::Pebble::start();
    let (http, tls) = (p.take_http_listener(), p.take_tls_listener());
    let (http_port, tls_port) = (
        http.local_addr().unwrap().port(),
        tls.local_addr().unwrap().port(),
    );
    let dir = tempfile::tempdir().unwrap();
    let store = dir.path().join("store");
    anvil_acme::store::ManagedStore::open(&store).unwrap();
    common::Ca::new().write_leaf(&store.join("certs"), "default", &["default.invalid"]);
    let socket = {
        let own = dir.path().join("s");
        std::fs::create_dir(&own).unwrap();
        own.join("admin.sock")
    };
    let config = dir.path().join("anvil.toml");
    let text = format!(
        "[global]\nadmin_socket = \"{}\"\n\n{}",
        socket.display(),
        config_text(&p, dir.path(), http_port, tls_port, &[name], "default")
    );
    std::fs::write(&config, text).unwrap();
    let logs = tempfile::tempdir().unwrap();
    let log = logs.path().join("stderr");
    drop((http, tls));
    let _anvil = Child(
        std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
            .arg("run")
            .arg(&config)
            // The system trust roots from their default places, as on an edge host.
            .env_remove("SSL_CERT_FILE")
            .env_remove("SSL_CERT_DIR")
            .stdout(std::process::Stdio::null())
            .stderr(std::fs::File::create(&log).unwrap())
            .spawn()
            .unwrap(),
    );
    let tls_addr = SocketAddr::from(([127, 0, 0, 1], tls_port));
    let first = wait_served(tls_addr, name).await;
    if cfg!(target_os = "linux") {
        let text = std::fs::read_to_string(&log).unwrap();
        assert!(text.contains("sandbox: Landlock applied"), "{text}");
    }
    let r = tokio::task::spawn_blocking(move || {
        let (request, _) = anvil::parse_admin_args(
            "renew-cert".to_string(),
            &["--name".to_string(), name.to_string()],
        )
        .unwrap();
        anvil::admin_send(&socket, &request).unwrap()
    })
    .await
    .unwrap();
    assert_eq!(r["started"], true, "{r}");
    let end = Instant::now() + Duration::from_secs(60);
    loop {
        let (names, der) = served(tls_addr, name).await;
        if names == [name] && der != first {
            break;
        }
        assert!(
            Instant::now() < end,
            "the renewal was never served: {}",
            std::fs::read_to_string(&log).unwrap()
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let versions = std::fs::read_dir(store.join("versions").join(name))
        .unwrap()
        .count();
    assert!(versions >= 2, "{versions} versions");
    // The ACME client loads the system roots (with `ca_roots_file`): every one readable.
    let text = std::fs::read_to_string(&log).unwrap();
    assert!(!text.contains("root certificate failed"), "{text}");
}
