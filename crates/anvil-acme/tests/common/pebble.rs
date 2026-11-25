//! Pebble (Let's Encrypt's local test CA) and pebble-challtestsrv, started per test on
//! loopback with free ports and a generated config. Nothing here contacts a real CA.

use rcgen::{BasicConstraints, CertificateParams, IsCa, KeyPair};
use rustls::RootCertStore;
use rustls::pki_types::{CertificateDer, ServerName, pem::PemObject};
use std::io::Write;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

/// Kills and reaps the child when dropped, so a panicking test leaves nothing running.
struct Guard(Child);

impl Drop for Guard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

pub struct Pebble {
    pub directory_url: String,
    /// The CA that signed Pebble's own HTTPS certificate (the ACME API, not issued chains).
    pub api_ca_pem: String,
    mgmt_port: u16,
    /// Reserved listeners for the challenge responders. Pebble's `httpPort` and `tlsPort`
    /// are these ports; the test takes the listeners so no other process can steal them.
    http: Option<std::net::TcpListener>,
    tls: Option<std::net::TcpListener>,
    // Drop order: Pebble first, then challtestsrv, then the config directory.
    _pebble: Guard,
    _challtest: Option<Guard>,
    _tmp: tempfile::TempDir,
}

fn free_listener() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").expect("bind a free loopback port")
}

fn free_port() -> u16 {
    free_listener().local_addr().unwrap().port()
}

fn free_udp_port() -> u16 {
    std::net::UdpSocket::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
}

fn find_bin(env: &str, name: &str) -> PathBuf {
    if let Some(p) = std::env::var_os(env) {
        return PathBuf::from(p);
    }
    let gopath = Command::new("go")
        .args(["env", "GOPATH"])
        .output()
        .ok()
        .filter(|o| o.status.success())
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_string())
        .filter(|s| !s.is_empty())
        .or_else(|| std::env::var("HOME").ok().map(|h| format!("{h}/go")))
        .unwrap_or_default();
    let p = PathBuf::from(gopath).join("bin").join(name);
    assert!(
        p.exists(),
        "{name} not found at {}. Set {env}, or run scripts/check.sh, which installs the \
         pinned version with `go install`.",
        p.display()
    );
    p
}

/// Wait for `child` to listen on `port`. A child that exits first fails the test at once,
/// with whatever it printed to stderr.
fn wait_for_tcp(port: u16, what: &str, child: &mut Guard, log: &std::path::Path) {
    try_wait_for_tcp(port, what, child, log).unwrap_or_else(|e| panic!("{e}"));
}

/// Like `wait_for_tcp`, but a child that exits first is an `Err` with its stderr.
fn try_wait_for_tcp(
    port: u16,
    what: &str,
    child: &mut Guard,
    log: &std::path::Path,
) -> Result<(), String> {
    let addr = SocketAddr::from(([127, 0, 0, 1], port));
    let deadline = Instant::now() + Duration::from_secs(20);
    let output = || std::fs::read_to_string(log).unwrap_or_default();
    while Instant::now() < deadline {
        if let Some(status) = child.0.try_wait().unwrap() {
            return Err(format!(
                "{what} exited during startup ({status}). Its stderr:\n{}",
                output()
            ));
        }
        if TcpStream::connect_timeout(&addr, Duration::from_millis(200)).is_ok() {
            return Ok(());
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    panic!(
        "{what} did not listen on {addr} within 20s. Its stderr:\n{}",
        output()
    );
}

/// pebble-challtestsrv on a free port, answering DNS only.
fn start_challtestsrv(tmp: &tempfile::TempDir) -> (SocketAddr, Guard) {
    let challtest_bin = find_bin("CHALLTESTSRV_BIN", "pebble-challtestsrv");
    let dns_port = free_udp_port();
    let challtest_mgmt = free_port();
    let challtest_log = tmp.path().join("challtestsrv.log");
    let mut challtest = spawn(
        &challtest_bin,
        &[
            "-defaultIPv4",
            "127.0.0.1",
            "-defaultIPv6",
            "",
            "-dnsserver",
            &format!("127.0.0.1:{dns_port}"),
            "-management",
            &format!("127.0.0.1:{challtest_mgmt}"),
            "-http01",
            "",
            "-https01",
            "",
            "-tlsalpn01",
            "",
            "-doh",
            "",
        ],
        &[],
        &challtest_log,
    );
    wait_for_tcp(
        challtest_mgmt,
        "pebble-challtestsrv",
        &mut challtest,
        &challtest_log,
    );
    (SocketAddr::from(([127, 0, 0, 1], dns_port)), challtest)
}

fn spawn(
    bin: &std::path::Path,
    args: &[&str],
    envs: &[(&str, &str)],
    log: &std::path::Path,
) -> Guard {
    let stderr = std::fs::File::create(log).unwrap();
    let child = Command::new(bin)
        .args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(stderr)
        .spawn()
        .unwrap_or_else(|e| panic!("cannot start {}: {e}", bin.display()));
    Guard(child)
}

impl Pebble {
    /// Pebble with pebble-challtestsrv as its DNS server.
    pub fn start() -> Pebble {
        Pebble::start_inner(None)
    }

    /// Pebble resolving through `dns` (the fake DNS server), without challtestsrv. Pebble's VA
    /// reads DNS-01 TXT records from it, over TCP with recursion desired.
    pub fn start_with_dns(dns: SocketAddr) -> Pebble {
        Pebble::start_inner(Some(dns))
    }

    fn start_inner(dns: Option<SocketAddr>) -> Pebble {
        let pebble_bin = find_bin("PEBBLE_BIN", "pebble");
        let tmp = tempfile::tempdir().unwrap();

        // Pebble's HTTPS certificate: a throwaway CA and a localhost leaf.
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let leaf_key = KeyPair::generate().unwrap();
        let leaf = CertificateParams::new(vec!["localhost".into(), "127.0.0.1".into()])
            .unwrap()
            .signed_by(&leaf_key, &issuer)
            .unwrap();
        let cert_path = tmp.path().join("cert.pem");
        let key_path = tmp.path().join("key.pem");
        std::fs::write(&cert_path, leaf.pem()).unwrap();
        std::fs::write(&key_path, leaf_key.serialize_pem()).unwrap();

        let (dns_addr, challtest) = match dns {
            Some(addr) => (addr, None),
            None => {
                let (addr, guard) = start_challtestsrv(&tmp);
                (addr, Some(guard))
            }
        };

        let http = free_listener();
        let tls = free_listener();
        // A free port can be taken by another process before Pebble binds it; start again
        // with fresh ports when that happens.
        let mut attempt = 0;
        let (pebble, api_port, mgmt_port) = loop {
            attempt += 1;
            let api_port = free_port();
            let mgmt_port = free_port();
            let config = serde_json::json!({
                "pebble": {
                    "listenAddress": format!("127.0.0.1:{api_port}"),
                    "managementListenAddress": format!("127.0.0.1:{mgmt_port}"),
                    "certificate": cert_path,
                    "privateKey": key_path,
                    "httpPort": http.local_addr().unwrap().port(),
                    "tlsPort": tls.local_addr().unwrap().port(),
                    "ocspResponderURL": "",
                    "externalAccountBindingRequired": false,
                    "domainBlocklist": ["blocked-domain.example"],
                    "retryAfter": { "authz": 1, "order": 1 },
                    "keyAlgorithm": "ecdsa",
                    "profiles": {
                        "default": { "description": "default", "validityPeriod": 7776000 }
                    }
                }
            });
            let config_path = tmp.path().join("pebble-config.json");
            std::fs::File::create(&config_path)
                .unwrap()
                .write_all(config.to_string().as_bytes())
                .unwrap();
            let pebble_log = tmp.path().join("pebble.log");
            let mut pebble = spawn(
                &pebble_bin,
                &[
                    "-config",
                    config_path.to_str().unwrap(),
                    "-dnsserver",
                    &dns_addr.to_string(),
                ],
                &[
                    ("PEBBLE_VA_NOSLEEP", "1"),
                    ("PEBBLE_WFE_NONCEREJECT", "0"),
                    ("PEBBLE_AUTHZREUSE", "0"),
                ],
                &pebble_log,
            );
            let started =
                try_wait_for_tcp(api_port, "pebble", &mut pebble, &pebble_log).and_then(|()| {
                    try_wait_for_tcp(mgmt_port, "pebble management", &mut pebble, &pebble_log)
                });
            match started {
                Ok(()) => break (pebble, api_port, mgmt_port),
                Err(e) if attempt < 5 && e.contains("address already in use") => continue,
                Err(e) => panic!("{e}"),
            }
        };

        Pebble {
            directory_url: format!("https://localhost:{api_port}/dir"),
            api_ca_pem: ca.pem(),
            mgmt_port,
            http: Some(http),
            tls: Some(tls),
            _pebble: pebble,
            _challtest: challtest,
            _tmp: tmp,
        }
    }

    /// Trust roots for the ACME API connection: only Pebble's throwaway CA.
    pub fn api_roots(&self) -> RootCertStore {
        let mut roots = RootCertStore::empty();
        for der in CertificateDer::pem_slice_iter(self.api_ca_pem.as_bytes()) {
            roots.add(der.unwrap()).unwrap();
        }
        roots
    }

    /// The listener Pebble sends HTTP-01 validations to.
    pub fn take_http_listener(&mut self) -> std::net::TcpListener {
        self.http.take().expect("http listener already taken")
    }

    /// The listener Pebble sends TLS-ALPN-01 validations to.
    pub fn take_tls_listener(&mut self) -> std::net::TcpListener {
        self.tls.take().expect("tls listener already taken")
    }

    /// One request to Pebble's management interface; returns the whole response.
    async fn management(&self, request: &[u8]) -> String {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.api_roots())
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", self.mgmt_port))
            .await
            .unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(request).await.unwrap();
        let mut body = Vec::new();
        let _ = tls.read_to_end(&mut body).await;
        String::from_utf8_lossy(&body).into_owned()
    }

    /// Make Pebble's ARI answer for the leaf of `chain_pem` the window `start`..`end`
    /// (RFC 3339).
    pub async fn set_renewal_window(&self, chain_pem: &str, start: &str, end: &str) {
        let ari = serde_json::json!({ "suggestedWindow": { "start": start, "end": end } });
        let body = serde_json::json!({
            "Certificate": chain_pem,
            "ARIResponse": ari.to_string(),
        })
        .to_string();
        let req = format!(
            "POST /set-renewal-info/ HTTP/1.0\r\nHost: localhost\r\nUser-Agent: anvil-tests\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        );
        let resp = self.management(req.as_bytes()).await;
        assert!(
            resp.starts_with("HTTP/1.0 200"),
            "set-renewal-info: {resp:?}"
        );
    }

    /// Pebble's issuing root (the one that signs the chains it hands out), from its
    /// management interface.
    pub async fn issuing_root(&self) -> RootCertStore {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(self.api_roots())
            .with_no_client_auth();
        let tcp = tokio::net::TcpStream::connect(("127.0.0.1", self.mgmt_port))
            .await
            .unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
            .connect(ServerName::try_from("localhost").unwrap(), tcp)
            .await
            .unwrap();
        tls.write_all(b"GET /roots/0 HTTP/1.0\r\nHost: localhost\r\n\r\n")
            .await
            .unwrap();
        let mut body = Vec::new();
        let _ = tls.read_to_end(&mut body).await;
        let text = String::from_utf8_lossy(&body);
        let pem = text.split("\r\n\r\n").nth(1).expect("response body");
        let mut roots = RootCertStore::empty();
        for der in CertificateDer::pem_slice_iter(pem.as_bytes()) {
            roots.add(der.unwrap()).unwrap();
        }
        assert!(!roots.is_empty(), "Pebble returned no root: {text}");
        roots
    }
}
