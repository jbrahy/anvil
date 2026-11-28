//! Fixtures shared by the click_redirect test binaries: loopback fakes only (see
//! `click_redirect.rs`).
#![allow(dead_code)]

use anvil_handlers::click_redirect::{ClickRedirectConfig, ClickRedirectHandler};
use anvil_handlers::{GuardedClient, HandlerRequest, Response};
use anvil_proxy::{Lookup, Resolve};
use http::{HeaderMap, HeaderValue, Method};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------- fake resolver

#[derive(Default)]
pub struct DnsState {
    /// Answers per name, in order; the last one repeats.
    pub answers: HashMap<String, VecDeque<Vec<IpAddr>>>,
    pub lookups: Vec<String>,
}

#[derive(Clone, Default)]
pub struct Dns(pub Arc<Mutex<DnsState>>);

impl Dns {
    pub fn answer(&self, name: &str, ips: &[&str]) {
        let ips = ips.iter().map(|i| i.parse().unwrap()).collect();
        self.0
            .lock()
            .unwrap()
            .answers
            .entry(name.to_owned())
            .or_default()
            .push_back(ips);
    }
    pub fn lookups(&self, name: &str) -> usize {
        let s = self.0.lock().unwrap();
        s.lookups.iter().filter(|n| *n == name).count()
    }
    pub fn all_lookups(&self) -> Vec<String> {
        self.0.lock().unwrap().lookups.clone()
    }
}

impl Resolve for Dns {
    fn resolve(&self, host: &str) -> Lookup {
        let mut s = self.0.lock().unwrap();
        s.lookups.push(host.to_owned());
        let found = s.answers.get_mut(host).map(|q| {
            if q.len() > 1 {
                q.pop_front().unwrap()
            } else {
                q.front().unwrap().clone()
            }
        });
        Box::pin(async move {
            let ips = found.ok_or_else(|| io::Error::other("name not in the fixture"))?;
            Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect())
        })
    }
}

// ---------------------------------------------------------------- fake servers

#[derive(Clone)]
pub enum Reply {
    Answer {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Reads the request and never answers.
    Stall,
}

#[derive(Clone, Debug)]
pub struct Seen {
    pub target: String,
    /// Lowercased names, in order.
    pub headers: Vec<(String, String)>,
}

impl Seen {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    pub fn names(&self) -> Vec<&str> {
        self.headers.iter().map(|(n, _)| n.as_str()).collect()
    }
}

#[derive(Clone)]
pub struct Fake {
    pub addr: SocketAddr,
    pub routes: Arc<Mutex<HashMap<String, Reply>>>,
    pub seen: Arc<Mutex<Vec<Seen>>>,
    pub accepted: Arc<Mutex<usize>>,
}

impl Fake {
    pub async fn start() -> Fake {
        Fake::start_with(None, false).await
    }

    pub async fn start_tls(
        identity: (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>),
    ) -> Fake {
        let cfg = rustls::ServerConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![identity.0], identity.1.into())
        .unwrap();
        Fake::start_with(Some(Arc::new(cfg)), false).await
    }

    /// Accepts TCP connections and never reads or writes.
    pub async fn start_silent() -> Fake {
        Fake::start_with(None, true).await
    }

    pub async fn start_with(tls: Option<Arc<rustls::ServerConfig>>, silent: bool) -> Fake {
        // A deep accept queue: `TcpListener::bind` listens with a backlog of 128, and on
        // Linux a burst of a few hundred connects (the lookup bounds test) overflows it.
        // Linux drops the SYNs it has no room for, the retry comes a second later, and
        // the client's 1 s connect bound has passed by then (seen as ListenOverflows in
        // /proc/net/netstat, and chains ending at 1 s in the click server's connect).
        let socket = tokio::net::TcpSocket::new_v4().unwrap();
        socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
        let l: TcpListener = socket.listen(4096).unwrap();
        let fake = Fake {
            addr: l.local_addr().unwrap(),
            routes: Arc::default(),
            seen: Arc::default(),
            accepted: Arc::default(),
        };
        let f = fake.clone();
        tokio::spawn(async move {
            loop {
                let Ok((s, _)) = l.accept().await else { return };
                *f.accepted.lock().unwrap() += 1;
                let f = f.clone();
                let tls = tls.clone();
                tokio::spawn(async move {
                    if silent {
                        let _hold = s;
                        std::future::pending::<()>().await;
                        return;
                    }
                    match tls {
                        None => f.serve(s).await,
                        Some(cfg) => {
                            if let Ok(t) = TlsAcceptor::from(cfg).accept(s).await {
                                f.serve(t).await
                            }
                        }
                    }
                });
            }
        });
        fake
    }

    pub async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, mut s: S) {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
            match s.read(&mut chunk).await {
                Ok(0) | Err(_) => return,
                Ok(n) => buf.extend_from_slice(&chunk[..n]),
            }
            if buf.len() > 1 << 16 {
                return;
            }
        }
        let text = String::from_utf8_lossy(&buf).into_owned();
        let mut lines = text.split("\r\n");
        let target = lines
            .next()
            .unwrap()
            .split(' ')
            .nth(1)
            .unwrap_or_default()
            .to_owned();
        let headers = lines
            .take_while(|l| !l.is_empty())
            .filter_map(|l| l.split_once(':'))
            .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_owned()))
            .collect();
        self.seen.lock().unwrap().push(Seen {
            target: target.clone(),
            headers,
        });
        let path = target.split('?').next().unwrap().to_owned();
        // The full target first (a route per token), then the path.
        let reply = {
            let routes = self.routes.lock().unwrap();
            routes.get(&target).or_else(|| routes.get(&path)).cloned()
        };
        let (status, headers, body) = match reply {
            Some(Reply::Stall) => {
                std::future::pending::<()>().await;
                return;
            }
            Some(Reply::Answer {
                status,
                headers,
                body,
            }) => (status, headers, body),
            None => (404, vec![], vec![]),
        };
        let mut out = format!("HTTP/1.1 {status} X\r\n");
        for (n, v) in headers {
            out.push_str(&format!("{n}: {v}\r\n"));
        }
        out.push_str(&format!(
            "content-length: {}\r\nconnection: close\r\n\r\n",
            body.len()
        ));
        let mut bytes = out.into_bytes();
        bytes.extend_from_slice(&body);
        let _ = s.write_all(&bytes).await;
        let _ = s.shutdown().await;
    }

    pub fn route(&self, path: &str, reply: Reply) {
        self.routes.lock().unwrap().insert(path.to_owned(), reply);
    }
    pub fn answer(&self, path: &str, status: u16, headers: &[(&str, &str)]) {
        let headers = headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), (*v).to_owned()))
            .collect();
        self.route(
            path,
            Reply::Answer {
                status,
                headers,
                body: b"page body".to_vec(),
            },
        );
    }
    pub fn redirect(&self, path: &str, to: &str) {
        self.answer(path, 302, &[("location", to)]);
    }
    pub fn ok(&self, path: &str) {
        self.answer(path, 200, &[]);
    }
    pub fn json(&self, path: &str, body: &str) {
        self.route(
            path,
            Reply::Answer {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: body.as_bytes().to_vec(),
            },
        );
    }
    pub fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    pub fn hits(&self, path: &str) -> usize {
        self.seen()
            .iter()
            .filter(|s| s.target.split('?').next() == Some(path))
            .count()
    }
    pub fn accepted(&self) -> usize {
        *self.accepted.lock().unwrap()
    }
}

// ---------------------------------------------------------------- world

/// Addresses the guard must refuse; all of them are mapped to the secret server, so a
/// guard that lets one through is seen there.
pub const PRIVATE: &[&str] = &[
    "127.0.0.1",
    "10.0.0.1",
    "172.16.0.1",
    "192.168.1.1",
    "169.254.169.254",
    "100.64.0.1",
    "0.0.0.0",
    "::1",
    "fd00::1",
    "fe80::1",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.1",
    "::7f00:1",
    "::ffff:a9fe:a9fe",
    "64:ff9b::a00:1",
];

pub struct World {
    pub dns: Dns,
    pub map: Arc<Mutex<HashMap<SocketAddr, SocketAddr>>>,
    /// Every address the client asked the hook to dial (after its own checks).
    pub dials: Arc<Mutex<Vec<SocketAddr>>>,
    pub secret: Fake,
    pub click: Fake,
    pub roots: Vec<CertificateDer<'static>>,
}

impl World {
    pub async fn new() -> World {
        let secret = Fake::start().await;
        secret.ok("/");
        let click = Fake::start().await;
        let world = World {
            dns: Dns::default(),
            map: Arc::default(),
            dials: Arc::default(),
            secret,
            click,
            roots: Vec::new(),
        };
        for ip in PRIVATE {
            for port in [80, 443, 8080, 8443] {
                world.map_addr(
                    SocketAddr::new(ip.parse().unwrap(), port),
                    world.secret.addr,
                );
            }
        }
        let c = world.click.addr;
        world.map_addr(c, c);
        world
    }

    pub fn map_addr(&self, from: SocketAddr, to: SocketAddr) {
        self.map.lock().unwrap().insert(from, to);
    }

    /// `name` resolves to `ip`, and `ip:port` dials `fake`.
    pub fn site(&self, name: &str, ip: &str, port: u16, fake: &Fake) {
        self.dns.answer(name, &[ip]);
        self.map_addr(SocketAddr::new(ip.parse().unwrap(), port), fake.addr);
    }

    pub fn client(&self) -> GuardedClient {
        self.client_resolving(Arc::new(self.dns.clone()))
    }

    /// The fixture's hook and roots with another resolver.
    pub fn client_resolving(&self, resolver: Arc<dyn Resolve>) -> GuardedClient {
        let map = self.map.clone();
        let dials = self.dials.clone();
        GuardedClient::with_test_seam(
            resolver,
            Arc::new(move |addr: SocketAddr| {
                dials.lock().unwrap().push(addr);
                map.lock()
                    .unwrap()
                    .get(&addr)
                    .copied()
                    .ok_or_else(|| io::Error::other("address not in the fixture"))
            }),
            self.roots.clone(),
        )
    }

    pub fn click_url(&self) -> String {
        format!("http://{}/click", self.click.addr)
    }

    pub fn handler_with(&self, extra: &str) -> ClickRedirectHandler {
        let cfg = config(&format!(
            "click_server_url = \"{}\"\n{extra}",
            self.click_url()
        ))
        .unwrap();
        ClickRedirectHandler::new(cfg, self.client())
    }

    /// A handler with `click_server_url` and `resolver` of the test's choosing.
    pub fn handler_custom(
        &self,
        click_url: &str,
        resolver: Arc<dyn Resolve>,
    ) -> ClickRedirectHandler {
        let cfg = config(&format!("click_server_url = \"{click_url}\"")).unwrap();
        ClickRedirectHandler::new(cfg, self.client_resolving(resolver))
    }

    pub fn handler(&self) -> ClickRedirectHandler {
        self.handler_with("")
    }

    /// The click server answers `destination_url` for every token.
    pub fn destination(&self, url: &str) {
        self.click
            .json("/click", &format!("{{\"destination_url\": \"{url}\"}}"));
    }

    pub fn secret_untouched(&self) {
        assert_eq!(self.secret.accepted(), 0, "a refused address was dialed");
    }
}

pub fn config(block: &str) -> Result<ClickRedirectConfig, Vec<String>> {
    let src = format!("listeners = []\n[handlers.click_redirect]\n{block}\n");
    let cfg = anvil_config::parse_str(&src, std::path::Path::new("t.toml"))
        .map_err(|d| vec![d.message])?;
    ClickRedirectConfig::from_schema(cfg.handlers.click_redirect.as_ref().unwrap())
}

pub fn get(path: &str) -> HandlerRequest {
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("TestBrowser/1.0"));
    request(Method::GET, path, headers)
}

pub fn request(method: Method, path: &str, headers: HeaderMap) -> HandlerRequest {
    HandlerRequest::new(
        method,
        path.to_owned(),
        headers,
        "198.51.100.77".parse().unwrap(),
    )
}

pub fn location(r: &Response) -> Option<&str> {
    r.headers().get("location").map(|v| v.to_str().unwrap())
}

pub const PUB1: &str = "11.1.0.1";
pub const PUB2: &str = "11.1.0.2";
pub const PUB3: &str = "11.1.0.3";
pub const PUB6: &str = "2600:1::5";

pub struct Ca {
    pub issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    pub der: CertificateDer<'static>,
}

impl Ca {
    pub fn new() -> Ca {
        let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
        let key = rcgen::KeyPair::generate().unwrap();
        let der = params.self_signed(&key).unwrap().der().clone();
        Ca {
            issuer: rcgen::Issuer::new(params, key),
            der,
        }
    }
    pub fn leaf(&self, name: &str) -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
        let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
        params.subject_alt_names = vec![rcgen::SanType::DnsName(name.try_into().unwrap())];
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.signed_by(&key, &self.issuer).unwrap();
        (
            cert.der().clone(),
            PrivatePkcs8KeyDer::from(key.serialize_der()),
        )
    }
}

pub fn self_signed(name: &str) -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.subject_alt_names = vec![rcgen::SanType::DnsName(name.try_into().unwrap())];
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()),
    )
}

/// The log lines of this thread, so use it from a current-thread test. One global
/// subscriber writes each line to the capture of the thread that logged it: a per-test
/// (thread-local) subscriber can lose lines to a callsite whose interest another test's
/// thread, with no subscriber, cached first.
#[derive(Clone, Default)]
pub struct Logs(pub Arc<Mutex<Vec<u8>>>);

thread_local! {
    static CAPTURE: std::cell::RefCell<Option<Logs>> = const { std::cell::RefCell::new(None) };
}

/// Clears this thread's capture when dropped.
pub struct Capturing;

impl Drop for Capturing {
    fn drop(&mut self) {
        CAPTURE.with(|c| c.borrow_mut().take());
    }
}

/// Writes to the capture of the current thread, or nowhere.
pub struct ThreadWriter;

impl io::Write for ThreadWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        CAPTURE.with(|c| {
            if let Some(logs) = c.borrow().as_ref() {
                logs.0.lock().unwrap().extend_from_slice(b);
            }
        });
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    pub fn capture() -> (Logs, Capturing) {
        static GLOBAL: std::sync::Once = std::sync::Once::new();
        GLOBAL.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(|| ThreadWriter)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
        let logs = Logs::default();
        CAPTURE.with(|c| *c.borrow_mut() = Some(logs.clone()));
        (logs, Capturing)
    }
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
    pub fn count(&self, part: &str) -> usize {
        self.text().lines().filter(|l| l.contains(part)).count()
    }
}
