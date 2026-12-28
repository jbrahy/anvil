//! Shared helpers for end-to-end tests: a scripted recording upstream, a config writer
//! that starts `serve` on an ephemeral loopback port, and a raw TCP client.
#![allow(dead_code)]

pub mod forward_auth;
pub mod ports;
pub mod x402;

use anvil::{AccessLog, ListenerSpec, ReloadHandle, serve};
use anvil_policy::Policy;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Upper bound for any single wait in a test.
pub const WAIT: Duration = Duration::from_secs(5);

/// Buffered reader over a socket with just enough HTTP/1 parsing for tests.
pub struct Reader<S = TcpStream> {
    pub stream: S,
    buf: Vec<u8>,
}

impl<S: AsyncRead + Unpin> Reader<S> {
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    /// Reads more bytes; false on EOF or error.
    async fn fill(&mut self) -> bool {
        let mut tmp = [0u8; 4096];
        match self.stream.read(&mut tmp).await {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                true
            }
        }
    }

    /// The head up to and including the blank line, or None on EOF first.
    pub async fn read_head(&mut self) -> Option<String> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n\r\n") {
                let head: Vec<u8> = self.buf.drain(..i + 4).collect();
                return Some(String::from_utf8_lossy(&head).into_owned());
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    pub async fn read_exact(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.buf.len() < n {
            if !self.fill().await {
                return None;
            }
        }
        Some(self.buf.drain(..n).collect())
    }

    async fn read_line(&mut self) -> Option<String> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..i + 2).collect();
                return Some(String::from_utf8_lossy(&line[..i]).into_owned());
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// Reads a body framed by `head`: chunked (decoded), Content-Length, or none.
    pub async fn read_body(&mut self, head: &str) -> Option<Vec<u8>> {
        if header(head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            let mut body = Vec::new();
            loop {
                let line = self.read_line().await?;
                let size = usize::from_str_radix(line.trim(), 16).ok()?;
                if size == 0 {
                    self.read_line().await?;
                    return Some(body);
                }
                body.extend(self.read_exact(size).await?);
                self.read_line().await?;
            }
        }
        match header(head, "content-length") {
            Some(n) => self.read_exact(n.parse().ok()?).await,
            None => Some(Vec::new()),
        }
    }

    /// Everything until EOF or `WAIT`, including bytes already buffered, and whether EOF
    /// (or a read error such as a reset) was reached before `WAIT` ran out.
    pub async fn read_until_close(&mut self) -> (Vec<u8>, bool) {
        let eof = tokio::time::timeout(WAIT, async { while self.fill().await {} })
            .await
            .is_ok();
        (std::mem::take(&mut self.buf), eof)
    }

    /// Like `read_until_close`, but only the bytes.
    pub async fn read_to_end(&mut self) -> Vec<u8> {
        self.read_until_close().await.0
    }

    /// True when the peer closed the connection within `WAIT` with no further bytes.
    /// A connection still open after `WAIT` is not closed.
    pub async fn closed(&mut self) -> bool {
        let (rest, eof) = self.read_until_close().await;
        eof && rest.is_empty()
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Case-insensitive lookup of the first header `name` in a raw head.
pub fn header(head: &str, name: &str) -> Option<String> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

/// One request as the fake upstream saw it.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub head: String,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<String> {
        header(&self.head, name)
    }

    pub fn request_line(&self) -> &str {
        self.head.split("\r\n").next().unwrap_or("")
    }
}

/// What the fake upstream does for one request.
pub enum Step {
    Write(Vec<u8>),
    Sleep(Duration),
    /// Wait until the watched value is true.
    Until(tokio::sync::watch::Receiver<bool>),
    Close,
}

/// A 200 with a Content-Length body.
pub fn ok(body: &str) -> Vec<Step> {
    vec![Step::Write(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )]
}

pub struct Upstream {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<Recorded>>>,
    /// Requests whose head arrived but whose body was cut off before it completed.
    pub aborted: Arc<Mutex<usize>>,
    /// Connections accepted and not yet closed.
    pub live: Arc<std::sync::atomic::AtomicUsize>,
}

impl Upstream {
    pub fn live(&self) -> usize {
        self.live.load(std::sync::atomic::Ordering::SeqCst)
    }

    /// Waits briefly so a late upstream log cannot slip past a following assertion.
    pub async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    pub fn aborted(&self) -> usize {
        *self.aborted.lock().unwrap()
    }

    pub fn seen(&self) -> Vec<Recorded> {
        self.seen.lock().unwrap().clone()
    }
}

/// A recording upstream that reads each whole request, then runs `reply`'s steps.
pub async fn upstream<F>(reply: F) -> Upstream
where
    F: Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
{
    upstream_with(true, reply).await
}

/// Like `upstream`, but with `read_body: false` it answers right after the head.
pub async fn upstream_with<F>(read_body: bool, reply: F) -> Upstream
where
    F: Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let reply = Arc::new(reply);
    let rec = seen.clone();
    let aborted = Arc::new(Mutex::new(0usize));
    let ab = aborted.clone();
    let live = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let live_all = live.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let reply = reply.clone();
            let rec = rec.clone();
            let ab = ab.clone();
            let live = live_all.clone();
            live.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            tokio::spawn(async move {
                let _live = LiveGuard(live);
                let mut r = Reader::new(stream);
                'conn: while let Some(head) = r.read_head().await {
                    let body = if read_body {
                        match r.read_body(&head).await {
                            Some(b) => b,
                            None => {
                                *ab.lock().unwrap() += 1;
                                return;
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    let req = Recorded { head, body };
                    rec.lock().unwrap().push(req.clone());
                    for step in reply(&req) {
                        match step {
                            Step::Write(b) => {
                                if r.stream.write_all(&b).await.is_err() {
                                    return;
                                }
                            }
                            Step::Sleep(d) => tokio::time::sleep(d).await,
                            Step::Until(mut open) => {
                                let _ = open.wait_for(|v| *v).await;
                            }
                            Step::Close => break 'conn,
                        }
                    }
                }
            });
        }
    });
    Upstream {
        addr,
        seen,
        aborted,
        live,
    }
}

/// Counts one accepted connection down when its task ends.
struct LiveGuard(Arc<std::sync::atomic::AtomicUsize>);

impl Drop for LiveGuard {
    fn drop(&mut self) {
        self.0.fetch_sub(1, std::sync::atomic::Ordering::SeqCst);
    }
}

/// A loopback address with nothing listening on it.
pub async fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

/// Shared in-memory sink for the access log.
#[derive(Clone, Default)]
pub struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// Waits until at least `n` lines are logged, then parses every line.
    pub async fn lines(&self, n: usize) -> Vec<serde_json::Value> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let text = self.text();
            if text.lines().count() >= n || tokio::time::Instant::now() >= deadline {
                return text
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// A running server on an ephemeral loopback port.
pub struct Anvil {
    pub addr: SocketAddr,
    pub log: LogBuf,
    pub access: AccessLog,
    pub reload: ReloadHandle,
    /// The config file the server was started from (and reloads).
    pub config_path: std::path::PathBuf,
    _dir: tempfile::TempDir,
}

impl Anvil {
    pub async fn connect(&self) -> Reader {
        Reader::new(TcpStream::connect(self.addr).await.unwrap())
    }

    /// Sends `req` on a new connection and reads one response.
    pub async fn roundtrip(&self, req: &str) -> Response {
        let mut c = self.connect().await;
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false).await.expect("a response")
    }
}

#[derive(Debug)]
pub struct Response {
    pub head: String,
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<String> {
        header(&self.head, name)
    }
}

/// Reads one response; `head_req` means the request was HEAD (no body follows).
pub async fn read_response<S: AsyncRead + Unpin>(
    r: &mut Reader<S>,
    head_req: bool,
) -> Option<Response> {
    let head = tokio::time::timeout(WAIT, r.read_head()).await.ok()??;
    let status = head.get(9..12)?.parse().ok()?;
    let body = if head_req || status == 204 || status == 304 || status / 100 == 1 {
        Vec::new()
    } else {
        tokio::time::timeout(WAIT, r.read_body(&head))
            .await
            .ok()??
    };
    Some(Response { head, status, body })
}

/// Writes `config` to a temp dir, compiles it and serves every listener on 127.0.0.1:0.
/// Tests use a single listener; its address is `addr`.
pub async fn start(config: &str) -> Anvil {
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    start_with(config, access, log).await
}

/// Like `start`, but with a caller-built access log. `log` is what `Anvil::log` reads.
pub async fn start_with(config: &str, access: AccessLog, log: LogBuf) -> Anvil {
    start_with_tls(config, access, log, None).await
}

/// Like `start_with`; every listener serves TLS with `tls` when it is set.
pub async fn start_with_tls(
    config: &str,
    access: AccessLog,
    log: LogBuf,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Anvil {
    start_with_roots(config, access, log, tls, None).await
}

/// Like `start_with_tls`; the x402 facilitator trusts only `roots` when it is set.
pub async fn start_with_roots(
    config: &str,
    access: AccessLog,
    log: LogBuf,
    tls: Option<Arc<rustls::ServerConfig>>,
    roots: Option<rustls::RootCertStore>,
) -> Anvil {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, config).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    let reload = match roots {
        None => ReloadHandle::new(&loaded, policy, None),
        Some(roots) => ReloadHandle::with_facilitator_roots(&loaded, policy, None, roots),
    }
    .unwrap();
    let mut listeners = Vec::new();
    for l in &loaded.config.listeners {
        listeners.push(ListenerSpec {
            name: l.name.clone(),
            socket: TcpListener::bind("127.0.0.1:0").await.unwrap(),
            tls: tls.clone(),
            http01: None,
        });
    }
    let addr = listeners[0].socket.local_addr().unwrap();
    tokio::spawn(serve(reload.clone(), listeners, access.clone()));
    Anvil {
        addr,
        log,
        access,
        reload,
        config_path: path,
        _dir: dir,
    }
}

/// A config with upstream `app` (at `up`, with `timeout`), site `app` as the default site of
/// listener `http`, then `extra` appended (listener rules or response ops), and `global`
/// prepended (for `[global.limits]`).
pub fn config(up: SocketAddr, timeout: &str, global: &str, extra: &str) -> String {
    format!(
        r#"{global}
[upstreams.app]
servers = ["{up}"]
timeout = "{timeout}"

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"
{extra}
"#
    )
}

/// `[lists.proxies]` and `[trusted_proxies.proxies]` (header `X-Real`) making loopback a
/// trusted proxy, for `global`. A request that names no client then takes no slot of an
/// upstream's per-client share, so a test of the `max_connections` cap is not refused by
/// the share first. The list file is written in `dir`.
pub fn trusted_loopback(dir: &tempfile::TempDir) -> String {
    let list = dir.path().join("proxies.txt");
    std::fs::write(&list, "127.0.0.0/8\n").unwrap();
    format!(
        "[lists.proxies]\nfile = {list:?}\nkind = \"cidr\"\n\
         [trusted_proxies.proxies]\nlist = \"proxies\"\nheader = \"X-Real\"\n"
    )
}

/// A throwaway certificate authority and the leaf certificates it signs. Keys exist only in
/// memory and in mode-0600 files inside test temp directories; nothing is committed.
pub struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    der: rustls::pki_types::CertificateDer<'static>,
    pem: String,
}

impl Ca {
    pub fn new() -> Ca {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let (der, pem) = (cert.der().clone(), cert.pem());
        Ca {
            issuer: rcgen::Issuer::new(params, key),
            der,
            pem,
        }
    }

    /// Writes what `[peers]` on node `node` names into `dir` (created if absent):
    /// `<node>.crt` with `node` as its DNS SAN, `<node>.key` (mode 0600) and `ca.crt`,
    /// this CA.
    pub fn write_peer(&self, dir: &std::path::Path, node: &str) {
        let mut params = rcgen::CertificateParams::new(vec![node.to_string()]).unwrap();
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(format!("{node}.crt")), cert.pem()).unwrap();
        std::fs::write(dir.join("ca.crt"), &self.pem).unwrap();
        let key_path = dir.join(format!("{node}.key"));
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// The `[peers]` section for node `node` listening on `bind`, with the files
    /// `write_peer` put in `dir`, and one `[peers.nodes.<name>]` per `(name, addr)`.
    pub fn peers_section(
        dir: &std::path::Path,
        node: &str,
        bind: &str,
        nodes: &[(&str, String)],
    ) -> String {
        let d = dir.display();
        let mut out = format!(
            "[peers]\nname = \"{node}\"\nbind = \"{bind}\"\ncert = \"{d}/{node}.crt\"\n\
             key = \"{d}/{node}.key\"\nca = \"{d}/ca.crt\"\n"
        );
        for (name, addr) in nodes {
            out.push_str(&format!("\n[peers.nodes.{name}]\naddr = \"{addr}\"\n"));
        }
        out
    }

    /// Writes `<root>/<dir>/fullchain.pem` and `privkey.pem` (mode 0600) for a leaf valid for
    /// `sans` (DNS names, or IP addresses when they parse as one).
    pub fn write_leaf(&self, root: &std::path::Path, dir: &str, sans: &[&str]) {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = sans
            .iter()
            .map(|s| match s.parse::<std::net::IpAddr>() {
                Ok(ip) => rcgen::SanType::IpAddress(ip),
                Err(_) => rcgen::SanType::DnsName((*s).try_into().unwrap()),
            })
            .collect();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let d = root.join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::fs::write(d.join("fullchain.pem"), cert.pem()).unwrap();
        let key_path = d.join("privkey.pem");
        std::fs::write(&key_path, key.serialize_pem()).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
    }

    /// A leaf certificate for `sans` (IP addresses) and its key, in memory only.
    pub fn leaf_der(
        &self,
        sans: &[&str],
    ) -> (
        rustls::pki_types::CertificateDer<'static>,
        rustls::pki_types::PrivateKeyDer<'static>,
    ) {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.subject_alt_names = sans
            .iter()
            .map(|s| rcgen::SanType::IpAddress(s.parse().unwrap()))
            .collect();
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der()),
        );
        (cert.der().clone(), key)
    }

    /// The CA certificate, as a trust file holds it.
    pub fn pem(&self) -> &str {
        &self.pem
    }

    /// A trust store holding only this CA.
    pub fn roots(&self) -> rustls::RootCertStore {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();
        roots
    }

    /// A TLS client config that trusts this CA, offering `alpn`.
    pub fn client_config(&self, alpn: &[&[u8]]) -> Arc<rustls::ClientConfig> {
        let mut roots = rustls::RootCertStore::empty();
        roots.add(self.der.clone()).unwrap();
        let mut cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        cfg.alpn_protocols = alpn.iter().map(|p| p.to_vec()).collect();
        Arc::new(cfg)
    }
}

/// The server TLS config over the certificates in `dir`, as `anvil run` builds it.
pub fn server_tls(dir: &std::path::Path, default: Option<&str>) -> Arc<rustls::ServerConfig> {
    let (store, errors) = anvil_tls::CertStore::load(dir, default).unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    anvil_tls::server_config(Arc::new(anvil_tls::SniResolver::new(&store)))
}

/// A TLS handshake to `addr` verifying the server as `name` (an IP address sends no SNI).
pub async fn tls_connect(
    addr: SocketAddr,
    cfg: Arc<rustls::ClientConfig>,
    name: &str,
) -> std::io::Result<Reader<tokio_rustls::client::TlsStream<TcpStream>>> {
    let tcp = TcpStream::connect(addr).await?;
    let name = rustls::pki_types::ServerName::try_from(name.to_owned()).unwrap();
    let tls = tokio_rustls::TlsConnector::from(cfg)
        .connect(name, tcp)
        .await?;
    Ok(Reader::new(tls))
}

/// Accepts any server certificate, so a test can tell "the server refused" from "the
/// client refused the certificate".
#[derive(Debug)]
struct AcceptAny(Arc<rustls::crypto::CryptoProvider>);

impl rustls::client::danger::ServerCertVerifier for AcceptAny {
    fn verify_server_cert(
        &self,
        _: &rustls::pki_types::CertificateDer<'_>,
        _: &[rustls::pki_types::CertificateDer<'_>],
        _: &rustls::pki_types::ServerName<'_>,
        _: &[u8],
        _: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            msg,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        msg: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            msg,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

/// A TLS client config that accepts any certificate (tests only, loopback only).
pub fn insecure_client_config() -> Arc<rustls::ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let cfg = rustls::ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAny(provider)))
        .with_no_client_auth();
    Arc::new(cfg)
}

/// The TCP sockets of this machine that are in TIME_WAIT with loopback `port` at either
/// end (closed, and keeping their port pair until the wait is over), each as its local
/// and remote port. Read from the system (`/proc/net/tcp` on Linux, `netstat` on macOS);
/// `None` where neither is there.
///
/// A port number alone does not say whose socket it is: a listener bound to "any port"
/// can be given a port that an earlier listener had, and that one's closed connections
/// may still be waiting. A caller that asks about its own connections compares the other
/// port of each pair with the ports its connections came from.
pub fn time_wait(port: u16) -> Option<Vec<(u16, u16)>> {
    let at_port = |pairs: Vec<(u16, u16)>| -> Vec<(u16, u16)> {
        pairs
            .into_iter()
            .filter(|(local, remote)| *local == port || *remote == port)
            .collect()
    };
    if cfg!(target_os = "linux") {
        // "sl local_address rem_address st ...": addresses as HEXIP:HEXPORT, state 06.
        let table = std::fs::read_to_string("/proc/net/tcp").ok()?;
        // A table without one socket is a table that was not read: this process has
        // listeners.
        if table.lines().count() < 2 {
            return None;
        }
        let hex_port = |addr: &str| u16::from_str_radix(addr.rsplit(':').next()?, 16).ok();
        Some(at_port(
            table
                .lines()
                .skip(1)
                .filter_map(|line| {
                    let f: Vec<&str> = line.split_whitespace().collect();
                    (f.len() > 3 && f[3] == "06")
                        .then(|| Some((hex_port(f[1])?, hex_port(f[2])?)))
                        .flatten()
                })
                .collect(),
        ))
    } else if cfg!(target_os = "macos") {
        // "tcp4 0 0 127.0.0.1.50000 127.0.0.1.8080 TIME_WAIT". (Asked for every
        // protocol: with `-p tcp` it prints nothing when run from a test binary.)
        let out = std::process::Command::new("netstat")
            .arg("-an")
            .output()
            .ok()?;
        let table = String::from_utf8_lossy(&out.stdout);
        let tcp: Vec<Vec<&str>> = table
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<&str>>())
            .filter(|f| f.len() > 5 && f[0].starts_with("tcp"))
            .collect();
        // A table without one TCP socket is a table that was not read: this process
        // has listeners.
        if !out.status.success() || tcp.is_empty() {
            return None;
        }
        let dot_port = |addr: &str| addr.rsplit('.').next()?.parse::<u16>().ok();
        Some(at_port(
            tcp.iter()
                .filter(|f| f[5] == "TIME_WAIT")
                .filter_map(|f| Some((dot_port(f[3])?, dot_port(f[4])?)))
                .collect(),
        ))
    } else {
        None
    }
}
