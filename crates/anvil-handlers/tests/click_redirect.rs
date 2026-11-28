//! `click_redirect` against loopback fakes only. Nothing here can reach a real host: the
//! fake resolver answers only the names a test lists (anything else is an error), and the
//! dial hook maps only the addresses a test lists (anything else is an error, never passed
//! through). "Public" fixture addresses are global unicast addresses the hook maps to
//! loopback servers. Every private or special address a test can produce is mapped to the
//! `secret` server, which must never see a request.

use anvil_handlers::click_redirect::{ClickRedirectConfig, ClickRedirectHandler};
use anvil_handlers::{GuardedClient, Handler, HandlerRequest, Response};
use anvil_proxy::{Lookup, Resolve};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use rustls::pki_types::{CertificateDer, PrivatePkcs8KeyDer};
use std::collections::{HashMap, VecDeque};
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

// ---------------------------------------------------------------- fake resolver

#[derive(Default)]
struct DnsState {
    /// Answers per name, in order; the last one repeats.
    answers: HashMap<String, VecDeque<Vec<IpAddr>>>,
    lookups: Vec<String>,
}

#[derive(Clone, Default)]
struct Dns(Arc<Mutex<DnsState>>);

impl Dns {
    fn answer(&self, name: &str, ips: &[&str]) {
        let ips = ips.iter().map(|i| i.parse().unwrap()).collect();
        self.0
            .lock()
            .unwrap()
            .answers
            .entry(name.to_owned())
            .or_default()
            .push_back(ips);
    }
    fn lookups(&self, name: &str) -> usize {
        let s = self.0.lock().unwrap();
        s.lookups.iter().filter(|n| *n == name).count()
    }
    fn all_lookups(&self) -> Vec<String> {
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
enum Reply {
    Answer {
        status: u16,
        headers: Vec<(String, String)>,
        body: Vec<u8>,
    },
    /// Reads the request and never answers.
    Stall,
}

#[derive(Clone, Debug)]
struct Seen {
    target: String,
    /// Lowercased names, in order.
    headers: Vec<(String, String)>,
}

impl Seen {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }
    fn names(&self) -> Vec<&str> {
        self.headers.iter().map(|(n, _)| n.as_str()).collect()
    }
}

#[derive(Clone)]
struct Fake {
    addr: SocketAddr,
    routes: Arc<Mutex<HashMap<String, Reply>>>,
    seen: Arc<Mutex<Vec<Seen>>>,
    accepted: Arc<Mutex<usize>>,
}

impl Fake {
    async fn start() -> Fake {
        Fake::start_with(None, false).await
    }

    async fn start_tls(identity: (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)) -> Fake {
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
    async fn start_silent() -> Fake {
        Fake::start_with(None, true).await
    }

    async fn start_with(tls: Option<Arc<rustls::ServerConfig>>, silent: bool) -> Fake {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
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

    async fn serve<S: AsyncRead + AsyncWrite + Unpin>(&self, mut s: S) {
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
        let reply = self.routes.lock().unwrap().get(&path).cloned();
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

    fn route(&self, path: &str, reply: Reply) {
        self.routes.lock().unwrap().insert(path.to_owned(), reply);
    }
    fn answer(&self, path: &str, status: u16, headers: &[(&str, &str)]) {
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
    fn redirect(&self, path: &str, to: &str) {
        self.answer(path, 302, &[("location", to)]);
    }
    fn ok(&self, path: &str) {
        self.answer(path, 200, &[]);
    }
    fn json(&self, path: &str, body: &str) {
        self.route(
            path,
            Reply::Answer {
                status: 200,
                headers: vec![("content-type".into(), "application/json".into())],
                body: body.as_bytes().to_vec(),
            },
        );
    }
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
    fn hits(&self, path: &str) -> usize {
        self.seen()
            .iter()
            .filter(|s| s.target.split('?').next() == Some(path))
            .count()
    }
    fn accepted(&self) -> usize {
        *self.accepted.lock().unwrap()
    }
}

// ---------------------------------------------------------------- world

/// Addresses the guard must refuse; all of them are mapped to the secret server, so a
/// guard that lets one through is seen there.
const PRIVATE: &[&str] = &[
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

struct World {
    dns: Dns,
    map: Arc<Mutex<HashMap<SocketAddr, SocketAddr>>>,
    /// Every address the client asked the hook to dial (after its own checks).
    dials: Arc<Mutex<Vec<SocketAddr>>>,
    secret: Fake,
    click: Fake,
    roots: Vec<CertificateDer<'static>>,
}

impl World {
    async fn new() -> World {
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

    fn map_addr(&self, from: SocketAddr, to: SocketAddr) {
        self.map.lock().unwrap().insert(from, to);
    }

    /// `name` resolves to `ip`, and `ip:port` dials `fake`.
    fn site(&self, name: &str, ip: &str, port: u16, fake: &Fake) {
        self.dns.answer(name, &[ip]);
        self.map_addr(SocketAddr::new(ip.parse().unwrap(), port), fake.addr);
    }

    fn client(&self) -> GuardedClient {
        let map = self.map.clone();
        let dials = self.dials.clone();
        GuardedClient::with_test_seam(
            Arc::new(self.dns.clone()),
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

    fn click_url(&self) -> String {
        format!("http://{}/click", self.click.addr)
    }

    fn handler_with(&self, extra: &str) -> ClickRedirectHandler {
        let cfg = config(&format!(
            "click_server_url = \"{}\"\n{extra}",
            self.click_url()
        ))
        .unwrap();
        ClickRedirectHandler::new(cfg, self.client())
    }

    fn handler(&self) -> ClickRedirectHandler {
        self.handler_with("")
    }

    /// The click server answers `destination_url` for every token.
    fn destination(&self, url: &str) {
        self.click
            .json("/click", &format!("{{\"destination_url\": \"{url}\"}}"));
    }

    fn secret_untouched(&self) {
        assert_eq!(self.secret.accepted(), 0, "a refused address was dialed");
    }
}

fn config(block: &str) -> Result<ClickRedirectConfig, Vec<String>> {
    let src = format!("listeners = []\n[handlers.click_redirect]\n{block}\n");
    let cfg = anvil_config::parse_str(&src, std::path::Path::new("t.toml"))
        .map_err(|d| vec![d.message])?;
    ClickRedirectConfig::from_schema(cfg.handlers.click_redirect.as_ref().unwrap())
}

fn get(path: &str) -> HandlerRequest {
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("TestBrowser/1.0"));
    request(Method::GET, path, headers)
}

fn request(method: Method, path: &str, headers: HeaderMap) -> HandlerRequest {
    HandlerRequest::new(
        method,
        path.to_owned(),
        headers,
        "198.51.100.77".parse().unwrap(),
    )
}

fn location(r: &Response) -> Option<&str> {
    r.headers().get("location").map(|v| v.to_str().unwrap())
}

const PUB1: &str = "11.1.0.1";
const PUB2: &str = "11.1.0.2";
const PUB3: &str = "11.1.0.3";
const PUB6: &str = "2600:1::5";

// ---------------------------------------------------------------- tests

/// Regression caught: the token is not the path minus the configured prefix (prefix
/// ignored, or only the default honored), or a malformed token still calls the click
/// server.
#[tokio::test]
async fn token_extracted_by_fixed_prefix_strip() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");

    let r = w.handler().handle(&get("/Aabc123")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let seen = w.click.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].target, "/click?token=abc123");

    let other = w.handler_with("token_prefix = \"/go/\"");
    let r = other.handle(&get("/go/xyz9")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(w.click.seen()[1].target, "/click?token=xyz9");
    // The default prefix is not honored by a handler configured with another one.
    assert_eq!(
        other.handle(&get("/Axyz9")).await.status(),
        StatusCode::NOT_FOUND
    );

    let long = format!("/A{}", "a".repeat(65));
    for bad in [
        "/A",
        "/Aab-c",
        "/Aab/c",
        "/Aab%2Fc",
        "/Bxyz",
        "/",
        long.as_str(),
        "/Aäb",
    ] {
        let r = w.handler().handle(&get(bad)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{bad}");
        assert!(location(&r).is_none());
    }
    assert_eq!(
        w.click.seen().len(),
        2,
        "a malformed token reached the click server"
    );
    // 64 alphanumerics is the longest token.
    let max = format!("/A{}", "b".repeat(64));
    assert_eq!(
        w.handler().handle(&get(&max)).await.status(),
        StatusCode::FOUND
    );
}

/// Regression caught: the click server misses the client IP or User-Agent, or gets a
/// client header (cookie, authorization, the client's own forwarding headers).
#[tokio::test]
async fn click_server_called_with_token_xff_and_user_agent() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("TestBrowser/1.0"));
    headers.insert("cookie", HeaderValue::from_static("session=c00kie"));
    headers.insert("authorization", HeaderValue::from_static("Bearer s3cret"));
    headers.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
    headers.insert("referer", HeaderValue::from_static("http://ref.test/"));
    w.handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    let seen = w.click.seen();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    assert_eq!(s.target, "/click?token=tok42");
    assert_eq!(s.header("x-forwarded-for"), Some("198.51.100.77"));
    assert_eq!(s.header("user-agent"), Some("TestBrowser/1.0"));
    let mut names = s.names();
    names.sort();
    assert_eq!(
        names,
        [
            "accept",
            "connection",
            "host",
            "user-agent",
            "x-forwarded-for"
        ]
    );
}

/// Regression caught: `destination_url` is not what the 302 points at, or a destination
/// gets a client header or the client's address.
#[tokio::test]
async fn destination_url_parsed_from_json_and_302_returned() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/landing");
    w.site("a.test", PUB1, 80, &a);
    w.click.json(
        "/click",
        r#"{"first_name": "Zed", "destination_url": "http://a.test/landing?x=1", "n": 3}"#,
    );
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("TestBrowser/1.0"));
    headers.insert("cookie", HeaderValue::from_static("session=c00kie"));
    headers.insert("authorization", HeaderValue::from_static("Bearer s3cret"));
    let r = w
        .handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(location(&r), Some("http://a.test/landing?x=1"));
    assert!(r.body().is_empty());
    let seen = a.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].target, "/landing?x=1");
    assert_eq!(seen[0].header("host"), Some("a.test"));
    assert_eq!(seen[0].header("user-agent"), Some("TestBrowser/1.0"));
    let mut names = seen[0].names();
    names.sort();
    assert_eq!(names, ["connection", "host", "user-agent"]);
    // HEAD runs the handler too.
    let r = w
        .handler()
        .handle(&request(Method::HEAD, "/Atok42", HeaderMap::new()))
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    w.secret_untouched();
}

/// Regression caught: a method other than GET or HEAD calls the click server.
#[tokio::test]
async fn other_methods_are_405_without_a_call() {
    let w = World::new().await;
    w.destination("http://a.test/");
    for m in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
        let r = w
            .handler()
            .handle(&request(m, "/Atok42", HeaderMap::new()))
            .await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r.headers().get("allow").unwrap(), "GET, HEAD");
    }
    assert!(w.click.seen().is_empty());
}

/// A chain `/0 -> /1 -> ... -> /n` on one host.
fn chain(site: &Fake, redirects: usize) {
    for i in 0..redirects {
        site.redirect(&format!("/{i}"), &format!("/{}", i + 1));
    }
    site.ok(&format!("/{redirects}"));
}

/// Regression caught: fewer than ten redirects are followed, or a hop is not resolved
/// (and so not checked) again.
#[tokio::test]
async fn follows_chained_redirects_up_to_ten_hops() {
    let w = World::new().await;
    let h = Fake::start().await;
    w.site("h.test", PUB1, 80, &h);
    chain(&h, 10);
    w.destination("http://h.test/0");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://h.test/10"));
    // Ten redirects followed: eleven requests, one per URL, each resolved again.
    for i in 0..=10 {
        assert_eq!(h.hits(&format!("/{i}")), 1, "/{i}");
    }
    assert_eq!(w.dns.lookups("h.test"), 11);
}

/// Regression caught: an eleventh redirect is followed, or its target is answered.
#[tokio::test]
async fn eleventh_redirect_hop_stopped() {
    let w = World::new().await;
    let h = Fake::start().await;
    w.site("h.test", PUB1, 80, &h);
    chain(&h, 11);
    w.destination("http://h.test/0");
    let r = w.handler().handle(&get("/Atok42")).await;
    // The last URL fetched answered 3xx; its target was never fetched or returned.
    assert_eq!(location(&r), Some("http://h.test/10"));
    assert_eq!(h.hits("/11"), 0);
    assert_eq!(h.seen().len(), 11);
}

/// Regression caught: no total budget (the handler waits for a stalled hop until the
/// runner's limit), or the budget ends in a 5xx instead of the last good URL.
#[tokio::test]
async fn five_second_total_budget_stops_a_slow_chain() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://b.test/");
    let b = Fake::start().await;
    b.route("/", Reply::Stall);
    w.site("a.test", PUB1, 80, &a);
    w.site("b.test", PUB2, 80, &b);
    w.destination("http://a.test/");
    let started = Instant::now();
    let r = w.handler().handle(&get("/Atok42")).await;
    let took = started.elapsed();
    assert_eq!(location(&r), Some("http://a.test/"));
    assert!(took >= Duration::from_millis(4500), "{took:?}");
    assert!(took < Duration::from_secs(7), "{took:?}");
}

/// Regression caught: the budget does not cover the click server (a stalled click server
/// holds the handler until the runner's limit).
#[tokio::test]
async fn the_budget_covers_the_click_server() {
    let w = World::new().await;
    w.click.route("/click", Reply::Stall);
    let started = Instant::now();
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert!(location(&r).is_none());
    assert!(started.elapsed() < Duration::from_secs(7));
    const { assert!(anvil_handlers::TIME_LIMIT.as_secs() > 5 + 1) };
}

/// Regression caught: the TLS handshake (or a hung connect) is not bounded per hop, so
/// one hop takes the whole budget.
#[tokio::test]
async fn a_hop_that_never_handshakes_is_cut_at_one_second() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "https://slow.test/");
    let slow = Fake::start_silent().await;
    w.site("a.test", PUB1, 80, &a);
    w.site("slow.test", PUB2, 443, &slow);
    w.destination("http://a.test/");
    let started = Instant::now();
    let r = w.handler().handle(&get("/Atok42")).await;
    let took = started.elapsed();
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(slow.accepted(), 1);
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// Regression caught: only the first hop is checked, so a later hop (another name, or the
/// same name resolving anew, DNS rebinding) reaches a private address.
#[tokio::test]
async fn every_hop_rechecked_for_public_ip_not_just_first() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://b.test/");
    w.site("a.test", PUB1, 80, &a);
    w.dns.answer("b.test", &["10.0.0.1"]);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    w.secret_untouched();

    // Rebinding: the same name answers public, then private.
    let w = World::new().await;
    let r1 = Fake::start().await;
    r1.redirect("/", "/next");
    w.site("rebind.test", PUB1, 80, &r1);
    w.dns.answer("rebind.test", &["127.0.0.1"]);
    w.destination("http://rebind.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://rebind.test/"));
    assert_eq!(w.dns.lookups("rebind.test"), 2);
    assert_eq!(r1.hits("/next"), 0);
    w.secret_untouched();
}

/// Regression caught: the address dialed is not the one checked (a second resolution
/// between check and connect, or dialing the first answer after checking another).
#[tokio::test]
async fn the_checked_address_is_the_one_dialed() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    // A second answer that would be private: never asked for, because one lookup serves
    // the check and the connect.
    w.dns.answer("a.test", &["127.0.0.1"]);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(w.dns.lookups("a.test"), 1);
    let dials = w.dials.lock().unwrap().clone();
    let pub1: SocketAddr = format!("{PUB1}:80").parse().unwrap();
    assert!(dials.contains(&pub1));
    assert!(
        dials.iter().all(|d| *d == pub1 || *d == w.click.addr),
        "{dials:?}"
    );
    w.secret_untouched();
}

/// Regression caught: a name is accepted when only some of its addresses are public
/// (whichever one the dial uses, an attacker controls the order).
#[tokio::test]
async fn a_name_with_any_refused_address_is_refused() {
    for answer in [[PUB1, "10.0.0.1"], ["10.0.0.1", PUB1], [PUB6, "::1"]] {
        let w = World::new().await;
        let a = Fake::start().await;
        a.ok("/");
        w.dns.answer("mixed.test", &answer);
        w.map_addr(SocketAddr::new(PUB1.parse().unwrap(), 80), a.addr);
        w.map_addr(SocketAddr::new(PUB6.parse().unwrap(), 80), a.addr);
        w.destination("http://mixed.test/");
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{answer:?}");
        assert!(location(&r).is_none());
        assert_eq!(a.accepted(), 0);
        w.secret_untouched();
    }
}

/// Regression caught: an IP literal skips the address check, in any of the forms the URL
/// parser reads as an address.
#[tokio::test]
async fn ip_literal_destinations_are_checked() {
    let literals = [
        "http://127.0.0.1/",
        "http://2130706433/",
        "http://0x7f.1/",
        "http://0x7f000001/",
        "http://017700000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://10.1/",
        "http://0/",
        "http://169.254.169.254/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:7f00:1]/",
        "http://[fd00::1]/",
        "http://[fe80::1]/",
        "http://[64:ff9b::a00:1]/",
        "http://%31%32%37.0.0.1/",
        "http://127.0.0.1./",
        "http://[::127.0.0.1]/",
        "http://[::ffff:a9fe:a9fe]/",
    ];
    for lit in literals {
        let w = World::new().await;
        w.destination(lit);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{lit}");
        w.secret_untouched();
        assert!(w.dns.all_lookups().is_empty(), "{lit} was looked up");
    }
    // A public literal is fine.
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.map_addr(SocketAddr::new(PUB3.parse().unwrap(), 80), a.addr);
    w.map_addr(SocketAddr::new(PUB6.parse().unwrap(), 80), a.addr);
    for lit in [format!("http://{PUB3}/"), format!("http://[{PUB6}]/")] {
        w.destination(&lit);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some(lit.as_str()));
    }
}

/// Regression caught: a 403 challenge is followed past or treated as a failure (the
/// visitor then misses the challenge), or any 403 counts as a challenge.
#[tokio::test]
async fn cloudflare_challenge_403_stops_the_chain() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://b.test/c");
    let b = Fake::start().await;
    b.answer(
        "/c",
        403,
        &[
            ("cf-mitigated", "challenge"),
            ("location", "http://b.test/d"),
        ],
    );
    w.site("a.test", PUB1, 80, &a);
    w.site("b.test", PUB2, 80, &b);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://b.test/c"));
    assert_eq!(b.hits("/d"), 0);

    // A plain 403 is a failure: the last good URL.
    b.answer("/c", 403, &[("server", "cloudflare")]);
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
}

/// Regression caught: a 4xx or 5xx hop is returned to the visitor, or the fallback is not
/// the last URL that answered well.
#[tokio::test]
async fn status_4xx_5xx_falls_back_to_last_good_url() {
    for status in [404, 410, 500, 503] {
        let w = World::new().await;
        let a = Fake::start().await;
        a.redirect("/", "/two");
        a.redirect("/two", "http://b.test/");
        let b = Fake::start().await;
        b.answer("/", status, &[]);
        w.site("a.test", PUB1, 80, &a);
        w.site("b.test", PUB2, 80, &b);
        w.destination("http://a.test/");
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::FOUND);
        assert_eq!(location(&r), Some("http://a.test/two"), "{status}");
    }
    // The destination itself fails: it passed the guard, so it is the answer.
    let w = World::new().await;
    let a = Fake::start().await;
    a.answer("/", 500, &[]);
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    // Unreachable destination (nothing listening): the same.
    let w = World::new().await;
    w.dns.answer("gone.test", &[PUB1]);
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    w.map_addr(SocketAddr::new(PUB1.parse().unwrap(), 80), addr);
    w.destination("http://gone.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://gone.test/"));
}

/// Regression caught: a blocked domain is followed or returned, mid-chain or as the
/// destination; or the label and suffix rules match too much or too little.
#[tokio::test]
async fn blocked_domain_refused() {
    let w = World::new().await;
    let a = Fake::start().await;
    let g = Fake::start().await;
    g.ok("/");
    w.site("a.test", PUB1, 80, &a);
    // The fixture answers for these names, so only the block keeps them out.
    for name in [
        "www.google.co.uk",
        "www.yahoo.com",
        "bing.com",
        "x.ads.example.test",
        "ads.example.test",
        "notads.example.test",
        "googleish.test",
    ] {
        w.site(name, PUB2, 80, &g);
    }
    w.destination("http://a.test/");
    let h = w
        .handler_with("blocked_domains = [\"google\", \"Yahoo.\", \"bing\", \"ads.example.test\"]");
    for to in [
        "http://www.google.co.uk/",
        "http://WWW.YAHOO.COM./",
        "http://bing.com/",
        "http://x.ads.example.test/",
        "http://ads.example.test/",
    ] {
        a.redirect("/", to);
        let r = h.handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some("http://a.test/"), "{to}");
    }
    assert_eq!(g.accepted(), 0, "a blocked domain was dialed");
    // Not blocked: a label that only contains an entry, a sibling of a suffix entry.
    for to in ["http://googleish.test/", "http://notads.example.test/"] {
        a.redirect("/", to);
        let r = h.handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some(to));
    }

    // A blocked destination: nothing passed, so 502.
    w.destination("http://bing.com/");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    // The defaults are google, bing and yahoo.
    w.destination("http://a.test/");
    a.redirect("/", "http://www.google.co.uk/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
}

/// Regression caught: a scheme other than http or https, userinfo, or an unusual port is
/// followed or returned.
#[tokio::test]
async fn non_http_scheme_refused() {
    let w = World::new().await;
    let a = Fake::start().await;
    w.site("a.test", PUB1, 80, &a);
    let ok = Fake::start().await;
    ok.ok("/");
    w.site("b.test", PUB2, 80, &ok);
    w.map_addr(SocketAddr::new(PUB2.parse().unwrap(), 22), ok.addr);
    w.map_addr(SocketAddr::new(PUB2.parse().unwrap(), 8080), ok.addr);
    w.destination("http://a.test/");
    for to in [
        "ftp://b.test/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,hi",
        "gopher://b.test/",
        "ws://b.test/",
        "http://user:pw@b.test/",
        "http://user@b.test/",
        "http://b.test:22/",
    ] {
        a.redirect("/", to);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some("http://a.test/"), "{to}");
    }
    assert_eq!(ok.accepted(), 0);
    a.redirect("/", "http://b.test:8080/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://b.test:8080/"));
    for dest in [
        "ftp://b.test/",
        "http://u:p@b.test/",
        "http://b.test:22/",
        "mailto:x@b.test",
    ] {
        w.destination(dest);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{dest}");
    }
}

/// Regression caught: the click server's body or a hop's header block is read without a
/// bound, or an over-long URL is followed or returned.
#[tokio::test]
async fn response_size_cap_enforced() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://big.test/");
    let big = Fake::start().await;
    big.answer("/", 200, &[("x-filler", &"f".repeat(20_000))]);
    w.site("a.test", PUB1, 80, &a);
    w.site("big.test", PUB2, 80, &big);

    // A click answer over 64 KiB.
    let padding = "p".repeat(70_000);
    w.click.json(
        "/click",
        &format!("{{\"destination_url\": \"http://a.test/\", \"pad\": \"{padding}\"}}"),
    );
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(a.accepted(), 0);
    // Just under it is fine; the oversized header block of the next hop is a failure.
    let padding = "p".repeat(60_000);
    w.click.json(
        "/click",
        &format!("{{\"destination_url\": \"http://a.test/\", \"pad\": \"{padding}\"}}"),
    );
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    // An over-long destination or Location.
    let long = format!("http://a.test/{}", "l".repeat(5000));
    w.destination(&long);
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    w.destination("http://a.test/");
    a.redirect("/", &long);
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
}

/// Regression caught: a bad click-server answer is followed or returned anyway.
#[tokio::test]
async fn a_bad_click_server_answer_is_502() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    for body in [
        "not json",
        "[\"http://a.test/\"]",
        "{}",
        "{\"destination_url\": 5}",
        "{\"destination_url\": \"http://a.test/\"",
        "{\"destination_url\": \"http://a.test/\", \"destination_url\": \"http://a.test/\"}",
        "{\"destination_url\": \"\"}",
        "{\"destination_url\": \"/relative\"}",
    ] {
        w.click.json("/click", body);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{body}");
        assert!(location(&r).is_none());
    }
    // A usable body with a status that is not 2xx is still a failure.
    for (status, headers) in [
        (500, vec![]),
        (
            302,
            vec![("location".to_owned(), "http://a.test/".to_owned())],
        ),
    ] {
        w.click.route(
            "/click",
            Reply::Answer {
                status,
                headers,
                body: br#"{"destination_url": "http://a.test/"}"#.to_vec(),
            },
        );
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{status}");
    }
    assert_eq!(a.accepted(), 0);
}

struct Ca {
    issuer: rcgen::Issuer<'static, rcgen::KeyPair>,
    der: CertificateDer<'static>,
}

impl Ca {
    fn new() -> Ca {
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
    fn leaf(&self, name: &str) -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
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

fn self_signed(name: &str) -> (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>) {
    let mut params = rcgen::CertificateParams::new(vec![name.to_owned()]).unwrap();
    params.subject_alt_names = vec![rcgen::SanType::DnsName(name.try_into().unwrap())];
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    (
        cert.der().clone(),
        PrivatePkcs8KeyDer::from(key.serialize_der()),
    )
}

/// Regression caught: TLS verification is off for every host, or off for hosts that only
/// resemble an `insecure_hosts` entry, or on even for listed hosts, or a use is not logged.
#[tokio::test(flavor = "current_thread")]
async fn tls_verification_on_by_default_and_insecure_hosts_allowlisted() {
    let ca = Ca::new();
    let mut w = World::new().await;
    w.roots = vec![ca.der.clone()];
    let a = Fake::start().await;
    w.site("a.test", PUB1, 80, &a);
    let good = Fake::start_tls(ca.leaf("good.test")).await;
    good.ok("/");
    w.site("good.test", PUB2, 443, &good);
    let bad = Fake::start_tls(self_signed("bad.test")).await;
    bad.redirect("/", "http://a.test/end");
    a.ok("/end");
    w.site("bad.test", PUB3, 443, &bad);
    let sub = Fake::start_tls(self_signed("sub.bad.test")).await;
    sub.redirect("/", "http://a.test/end");
    w.dns.answer("sub.bad.test", &[PUB3]);
    w.map_addr(SocketAddr::new(PUB3.parse().unwrap(), 8443), sub.addr);
    w.destination("http://a.test/");

    // Verified against the roots: a good certificate works.
    a.redirect("/", "https://good.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("https://good.test/"));

    // A bad certificate fails: the last good URL.
    a.redirect("/", "https://bad.test/");
    let (logs, _guard) = Logs::capture();
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(bad.seen().len(), 0);
    assert_eq!(logs.count("insecure"), 0);

    // Listed: verification off, the chain goes on, and the use is logged.
    let h = w.handler_with("insecure_hosts = [\"bad.test\"]");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/end"));
    assert_eq!(bad.seen().len(), 1);
    assert_eq!(logs.count("insecure"), 1);

    // An exact match only: a subdomain of a listed host is verified.
    a.redirect("/", "https://sub.bad.test:8443/");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(sub.seen().len(), 0);
    assert_eq!(logs.count("insecure"), 1);
}

/// The log lines of this thread, so use it from a current-thread test. One global
/// subscriber writes each line to the capture of the thread that logged it: a per-test
/// (thread-local) subscriber can lose lines to a callsite whose interest another test's
/// thread, with no subscriber, cached first.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

thread_local! {
    static CAPTURE: std::cell::RefCell<Option<Logs>> = const { std::cell::RefCell::new(None) };
}

/// Clears this thread's capture when dropped.
struct Capturing;

impl Drop for Capturing {
    fn drop(&mut self) {
        CAPTURE.with(|c| c.borrow_mut().take());
    }
}

/// Writes to the capture of the current thread, or nowhere.
struct ThreadWriter;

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
    fn capture() -> (Logs, Capturing) {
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
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
    fn count(&self, part: &str) -> usize {
        self.text().lines().filter(|l| l.contains(part)).count()
    }
}

/// Regression caught: a log line carries the lead's name, phone or email, the click
/// server's JSON, the destination path or query, or a header value.
#[tokio::test(flavor = "current_thread")]
async fn click_redirect_logs_carry_no_pii() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/p/zeb-path", "http://b.test/q/secretseg?phone=5550142");
    let b = Fake::start().await;
    b.answer("/q/secretseg", 404, &[]);
    w.site("a.test", PUB1, 80, &a);
    w.site("b.test", PUB2, 80, &b);
    w.click.json(
        "/click",
        r#"{"first_name": "Zebulon", "last_name": "Quaxley", "phone": "5550142",
            "email": "zeb@lead.test",
            "destination_url": "http://a.test/p/zeb-path?email=zeb%40lead.test"}"#,
    );
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("UaMarker/9"));
    headers.insert("cookie", HeaderValue::from_static("cookiemarker"));
    let (logs, _guard) = Logs::capture();
    let r = w
        .handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    assert_eq!(
        location(&r),
        Some("http://a.test/p/zeb-path?email=zeb%40lead.test")
    );
    let text = logs.text();
    // The outcome line is there, with what it may carry.
    let line = text
        .lines()
        .find(|l| l.contains("click_redirect") && l.contains("outcome"))
        .expect("no outcome line");
    for part in [
        "token=tok42",
        "hops=2",
        "final_host=a.test",
        "outcome=fallback",
    ] {
        assert!(line.contains(part), "outcome line lacks {part}");
    }
    for secret in [
        "Zebulon",
        "Quaxley",
        "5550142",
        "zeb@lead.test",
        "zeb%40lead",
        "zeb-path",
        "secretseg",
        "first_name",
        "destination_url",
        "UaMarker",
        "cookiemarker",
        "198.51.100.77",
        "/click",
    ] {
        assert!(
            !text.contains(secret),
            "a log line carries fixture value #{}",
            secret.len()
        );
    }
}

/// Regression caught: the client's User-Agent is passed on unbounded or with bytes a
/// header must not carry.
#[tokio::test]
async fn user_agent_sanitized_and_bounded() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let mut headers = HeaderMap::new();
    let long = format!("Mozilla/5.0 {}", "x".repeat(1000));
    headers.insert("user-agent", HeaderValue::from_str(&long).unwrap());
    w.handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    let ua = a.seen()[0].header("user-agent").unwrap().to_owned();
    assert_eq!(ua.len(), 512);
    assert!(long.starts_with(&ua));
    let mut headers = HeaderMap::new();
    headers.insert(
        "user-agent",
        HeaderValue::from_bytes(b"Bad\xffAgent\t/1").unwrap(),
    );
    w.handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    assert_eq!(a.seen()[1].header("user-agent"), Some("BadAgent/1"));
    // No User-Agent from the client: none is sent.
    w.handler()
        .handle(&request(Method::GET, "/Atok42", HeaderMap::new()))
        .await;
    assert_eq!(a.seen()[2].header("user-agent"), None);
}

/// Regression caught: the Location answered is not a clean, bounded header value.
#[tokio::test]
async fn the_location_answered_is_normalized() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "/a b/\u{e9}?q=a b");
    a.ok("/a%20b/%C3%A9");
    w.site("a.test", PUB1, 80, &a);
    w.destination("HTTP://A.TEST/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/a%20b/%C3%A9?q=a%20b"));
}

// ---------------------------------------------------------------- config

/// Regression caught: a bad `[handlers.click_redirect]` value is accepted.
#[test]
fn config_is_validated() {
    let ok = "click_server_url = \"http://click.internal:8080/advertorialdata\"";
    assert!(config(ok).is_ok());
    assert!(config(&format!("{ok}\nunknown = 1")).is_err());
    let bad_urls = [
        "ftp://click.internal/",
        "http://user:pw@click.internal/",
        "http://user@click.internal/",
        "not a url",
        "/relative",
        "http://click.internal/#frag",
    ];
    for u in bad_urls {
        let errors = config(&format!("click_server_url = \"{u}\"")).unwrap_err();
        // An error never repeats the URL, which may carry a key.
        assert!(errors.iter().all(|e| !e.contains("click.internal")), "{u}");
    }
    let long = format!("click_server_url = \"http://c.test/{}\"", "a".repeat(2100));
    assert!(config(&long).is_err());
    for prefix in [
        "\"\"",
        "\"A\"",
        "\"/a b\"",
        "\"/a?\"",
        &format!("\"/{}\"", "a".repeat(64)),
    ] {
        assert!(
            config(&format!("{ok}\ntoken_prefix = {prefix}")).is_err(),
            "{prefix}"
        );
    }
    assert!(config(&format!("{ok}\ntoken_prefix = \"/go/\"")).is_ok());
    for list in [
        "[\"\"]",
        "[\"a..b\"]",
        "[\"1.2.3.4\"]",
        "[\"a b\"]",
        "[\"*.x\"]",
    ] {
        assert!(
            config(&format!("{ok}\nblocked_domains = {list}")).is_err(),
            "{list}"
        );
    }
    for list in ["[\"\"]", "[\"a b\"]", "[\"http://x\"]"] {
        assert!(
            config(&format!("{ok}\ninsecure_hosts = {list}")).is_err(),
            "{list}"
        );
    }
    let many: Vec<String> = (0..1025).map(|i| format!("\"d{i}.test\"")).collect();
    let many = many.join(",");
    assert!(config(&format!("{ok}\nblocked_domains = [{many}]")).is_err());
    assert!(config(&format!("{ok}\ninsecure_hosts = [{many}]")).is_err());
    // Unicode entries are compared in the URL parser's ASCII form.
    assert!(config(&format!("{ok}\nblocked_domains = [\"b\u{fc}cher.test\"]")).is_ok());
}

/// Regression caught: an IDNA host escapes a block written in Unicode.
#[tokio::test]
async fn a_unicode_block_matches_the_ascii_host() {
    let w = World::new().await;
    let a = Fake::start().await;
    let g = Fake::start().await;
    g.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.site("xn--bcher-kva.test", PUB2, 80, &g);
    w.destination("http://a.test/");
    a.redirect("/", "http://B\u{dc}CHER.test/");
    let h = w.handler_with("blocked_domains = [\"b\u{fc}cher.test\"]");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(g.accepted(), 0);
}

/// Regression caught: `Debug` of the validated config or the client shows the click
/// server's URL (which may carry a key).
#[test]
fn debug_hides_the_click_server_url() {
    let cfg = config("click_server_url = \"http://c.test/x?key=k3y\"").unwrap();
    assert!(!format!("{cfg:?}").contains("k3y"));
    let src = "listeners = []\n[handlers.click_redirect]\nclick_server_url = \"http://c.test/x?key=k3y\"\n";
    let parsed = anvil_config::parse_str(src, std::path::Path::new("t.toml")).unwrap();
    assert!(!format!("{parsed:?}").contains("k3y"));
}
