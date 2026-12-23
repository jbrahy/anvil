//! Hostname upstreams with `dns_ttl`: the shared resolution cache as the connector and the
//! health checks see it. Names are answered by the in-process fake DNS server or from
//! memory; origins listen on 127.0.0.1 and ::1. TTLs here are below the config's floor so
//! tests need not wait seconds (the clamp is applied when the config is loaded).

#[path = "common/fake_resolver.rs"]
mod fake_resolver;
#[path = "../../anvil-acme/tests/common/fakedns.rs"]
#[allow(dead_code)]
mod fakedns;

use anvil_config::Duration;
use anvil_config::schema::{
    HealthCheck, HealthKind, ServerAddr, ServerSpec, Upstream, UpstreamTls,
};
use anvil_policy::Host;
use anvil_proxy::{AdminState, ProxyBody, ProxyError, Resolve, SystemResolver, Upstreams};
use bytes::Bytes;
use fake_resolver::{FakeResolver, MemResolver};
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::io;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration as Std;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::time::Instant;
use tokio_rustls::TlsAcceptor;

const CHECK: &str = "/healthz";

/// (request line, Host header, SNI)
type Req = (String, String, Option<String>);

/// A keep-alive origin answering 200, recording requests and its open connections.
#[derive(Clone, Default)]
struct Origin {
    seen: Arc<Mutex<Vec<Req>>>,
    open: Arc<AtomicUsize>,
    accepted: Arc<AtomicUsize>,
}

impl Origin {
    fn count(&self, checks: bool) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter()
            .filter(|(l, _, _)| l.contains(CHECK) == checks)
            .count()
    }
    fn total(&self) -> usize {
        self.seen.lock().unwrap().len()
    }
}

fn serve_on(l: TcpListener, tls: Option<Arc<rustls::ServerConfig>>) -> Origin {
    let origin = Origin::default();
    let o = origin.clone();
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            o.accepted.fetch_add(1, Ordering::SeqCst);
            let (o, tls) = (o.clone(), tls.clone());
            tokio::spawn(async move {
                match tls {
                    None => {
                        o.open.fetch_add(1, Ordering::SeqCst);
                        answer(s, None, &o).await;
                    }
                    Some(cfg) => {
                        let Ok(t) = TlsAcceptor::from(cfg).accept(s).await else {
                            return;
                        };
                        let sni = t.get_ref().1.server_name().map(str::to_owned);
                        o.open.fetch_add(1, Ordering::SeqCst);
                        answer(t, sni, &o).await;
                    }
                }
                o.open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    origin
}

async fn answer<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, sni: Option<String>, o: &Origin) {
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
                let (n, v) = l.split_once(": ")?;
                n.eq_ignore_ascii_case("host").then(|| v.to_owned())
            })
            .unwrap_or_default();
        o.seen.lock().unwrap().push((line, host, sni.clone()));
        let close = text.contains("Connection: close");
        let mut sent = s
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\no")
            .await;
        // `/slow` holds the last byte of the body back.
        if text.starts_with("GET /slow ") {
            let _ = s.flush().await;
            tokio::time::sleep(ms(700)).await;
        }
        if sent.is_ok() {
            sent = s.write_all(b"k").await;
        }
        if close || sent.is_err() || s.flush().await.is_err() {
            let _ = s.shutdown().await;
            return;
        }
    }
}

async fn origin() -> (Origin, u16) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    (serve_on(l, None), port)
}

/// An origin on 127.0.0.1 and one on ::1 sharing a port number.
async fn pair() -> (Origin, Origin, u16) {
    for _ in 0..50 {
        let four = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = four.local_addr().unwrap().port();
        match TcpListener::bind(("::1", port)).await {
            Ok(six) => return (serve_on(four, None), serve_on(six, None), port),
            Err(e) if e.kind() == io::ErrorKind::AddrInUse => {}
            Err(e) => panic!("::1: {e}"),
        }
    }
    panic!("no port free on both loopback addresses");
}

fn ms(n: u64) -> Std {
    Std::from_millis(n)
}

fn named(addr: &str, ttl: Std) -> ServerSpec {
    ServerSpec {
        addr: ServerAddr::new(addr.to_string()),
        dns_ttl: Some(ttl),
        backup: false,
    }
}

fn upstream(servers: Vec<ServerSpec>) -> Upstream {
    Upstream {
        servers,
        health: None,
        connect_timeout: Some(Duration(Std::from_secs(2))),
        timeout: Some(Duration(Std::from_secs(5))),
        tls: None,
        max_connections: None,
        max_requests_per_client: None,
        adaptive_limit: None,
        all_backups: None,
    }
}

fn health(interval: Std) -> HealthCheck {
    HealthCheck {
        kind: HealthKind::Http,
        path: Some(CHECK.to_string()),
        interval: Duration(interval),
        timeout: Duration(ms(500)),
        method: None,
        host: None,
        headers: None,
        expect_status: None,
        rise: 2,
        fall: 1,
    }
}

fn config(upstreams: Vec<(&str, Upstream)>) -> BTreeMap<String, Upstream> {
    upstreams
        .into_iter()
        .map(|(n, u)| (n.to_string(), u))
        .collect()
}

/// One upstream `u` with one server.
fn single(addr: &str, ttl: Std) -> BTreeMap<String, Upstream> {
    config(vec![("u", upstream(vec![named(addr, ttl)]))])
}

async fn ready(ups: Upstreams) -> Upstreams {
    ups.dns_ready(Std::from_secs(5)).await;
    ups
}

async fn send(ups: &Upstreams, name: &str) -> Result<u16, ProxyError> {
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
        .send(name, &Host::parse("site.test").unwrap(), req)
        .await?;
    let status = resp.status().as_u16();
    resp.into_body().collect().await.unwrap();
    Ok(status)
}

fn healthy(ups: &Upstreams, name: &str) -> bool {
    ups.servers().any(|s| s.upstream == name && s.healthy)
}

/// Polls `f` every 10ms for up to 10s.
async fn until<F: FnMut() -> bool>(what: &str, mut f: F) {
    let deadline = Instant::now() + Std::from_secs(10);
    while !f() {
        assert!(Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(ms(10)).await;
    }
}

/// The log lines of this thread, so use it from a current-thread test.
#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

impl Logs {
    fn capture() -> (Logs, tracing::subscriber::DefaultGuard) {
        let logs = Logs::default();
        let writer = logs.clone();
        let subscriber = tracing_subscriber::fmt()
            .with_writer(move || writer.clone())
            .finish();
        (logs, tracing::subscriber::set_default(subscriber))
    }
    fn count(&self, part: &str) -> usize {
        let text = String::from_utf8(self.0.lock().unwrap().clone()).unwrap();
        text.lines().filter(|l| l.contains(part)).count()
    }
}

impl io::Write for Logs {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

const FAILED: &str = "keeping the last address";
const UNRESOLVED: &str = "did not resolve";

/// Regression caught: the connector or the health check looks the name up itself (or
/// keeps an address of its own), so they disagree about where the server is.
#[tokio::test]
async fn connector_and_health_check_see_same_resolved_address() {
    let dns = fakedns::FakeDns::start().await;
    dns.set_ns("test", &[]);
    dns.set_addrs("api.test", &["127.0.0.1".parse().unwrap()]);
    let (four, six, port) = pair().await;
    let resolver = Arc::new(FakeResolver {
        server: dns.addr(),
        calls: Arc::default(),
    });
    let addr = format!("api.test:{port}");
    let mut cfg = single(&addr, ms(200));
    cfg.get_mut("u").unwrap().health = Some(health(ms(100)));
    let ups = ready(Upstreams::with_resolver(&cfg, resolver)).await;

    assert_eq!(send(&ups, "u").await, Ok(200));
    until("checks on 127.0.0.1", || four.count(true) >= 2).await;
    assert_eq!(four.count(false), 1);
    assert_eq!(six.total(), 0);

    dns.set_addrs("api.test", &["::1".parse().unwrap()]);
    until("checks on ::1", || six.count(true) >= 1).await;
    assert_eq!(send(&ups, "u").await, Ok(200));
    assert_eq!(six.count(false), 1);
    // A probe already under way may still arrive; after that the old address is quiet.
    tokio::time::sleep(ms(150)).await;
    let before = four.total();
    let checks = six.count(true);
    for _ in 0..5 {
        assert_eq!(send(&ups, "u").await, Ok(200));
        tokio::time::sleep(ms(80)).await;
    }
    assert_eq!(four.total(), before);
    assert_eq!(six.count(false), 6);
    assert!(six.count(true) > checks);
    // The name sent is the configured one, never the address.
    assert!(
        six.seen
            .lock()
            .unwrap()
            .iter()
            .filter(|(l, _, _)| l.contains(CHECK))
            .all(|(_, host, _)| *host == addr)
    );
}

/// Regression caught: the pool does not follow the address, so a connection pooled
/// before the change keeps receiving requests (and, kept busy, never idles out).
#[tokio::test]
async fn address_change_moves_pooled_connections() {
    let (four, six, port) = pair().await;
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let cfg = single(&format!("api.test:{port}"), ms(100));
    let ups = ready(Upstreams::with_resolver(&cfg, dns.clone())).await;
    for _ in 0..3 {
        assert_eq!(send(&ups, "u").await, Ok(200));
    }
    assert_eq!(four.total(), 3);
    assert_eq!(four.open.load(Ordering::SeqCst), 1, "pooled");

    dns.set("api.test", &["::1"]);
    let lookups = dns.calls.count("api.test");
    until("a refresh", || dns.calls.count("api.test") >= lookups + 2).await;
    for _ in 0..3 {
        assert_eq!(send(&ups, "u").await, Ok(200));
    }
    assert_eq!(four.total(), 3, "the old address got a new request");
    assert_eq!(six.total(), 3);
    // Idle pooled connections live 90s: only dropping the pool closes this one now.
    until("the old connection closed", || {
        four.open.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(six.open.load(Ordering::SeqCst), 1, "the new one is pooled");
    // An unchanged answer keeps the pool.
    let lookups = dns.calls.count("api.test");
    until("more refreshes", || {
        dns.calls.count("api.test") >= lookups + 2
    })
    .await;
    assert_eq!(send(&ups, "u").await, Ok(200));
    assert_eq!(six.open.load(Ordering::SeqCst), 1);
    assert_eq!(
        six.accepted.load(Ordering::SeqCst),
        1,
        "the pool was replaced"
    );
}

/// Regression caught: a backup written as a name takes its index from the wrong place
/// (the position among backups or among names), so the request is dialed at another
/// server's address. The backup is first, in the middle and last of the list while the
/// normal servers, plain addresses, are down.
#[tokio::test]
async fn backup_hostname_with_dns_ttl_dials_its_own_address() {
    for position in 0..3 {
        let dns = Arc::new(MemResolver::default());
        dns.set("backup.test", &["127.0.0.1"]);
        let (backup, backup_port) = origin().await;
        let (n1, p1) = origin().await;
        let (n2, p2) = origin().await;
        let mut servers = vec![
            ServerSpec::from(format!("127.0.0.1:{p1}")),
            ServerSpec::from(format!("127.0.0.1:{p2}")),
        ];
        let mut spec = named(&format!("backup.test:{backup_port}"), Std::from_secs(5));
        spec.backup = true;
        servers.insert(position, spec);
        let cfg = config(vec![("u", upstream(servers))]);
        let ups = ready(Upstreams::with_resolver(&cfg, dns)).await;
        assert_eq!(send(&ups, "u").await, Ok(200));
        assert_eq!(
            backup.total(),
            0,
            "backup at {position}: used while normals are up"
        );
        for p in [p1, p2] {
            ups.set_admin_state("u", &format!("127.0.0.1:{p}"), AdminState::Down)
                .unwrap();
        }
        for _ in 0..3 {
            assert_eq!(send(&ups, "u").await, Ok(200), "backup at {position}");
        }
        assert_eq!(backup.total(), 3, "backup at {position}");
        assert_eq!(n1.total() + n2.total(), 1, "backup at {position}");
    }
}

/// Regression caught: replacing the client on an address change cuts a response still
/// arriving from the old address.
#[tokio::test]
async fn response_in_flight_survives_an_address_change() {
    let (four, six, port) = pair().await;
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let cfg = single(&format!("api.test:{port}"), ms(100));
    let ups = ready(Upstreams::with_resolver(&cfg, dns.clone())).await;
    let empty: ProxyBody = Full::new(Bytes::new())
        .map_err(|e: Infallible| match e {})
        .boxed();
    let req = Request::builder()
        .uri("/slow")
        .header("host", "site.test")
        .body(empty)
        .unwrap();
    let slow = ups
        .send("u", &Host::parse("site.test").unwrap(), req)
        .await
        .unwrap();
    dns.set("api.test", &["::1"]);
    let n = dns.calls.total();
    until("a refresh", || dns.calls.total() >= n + 2).await;
    assert_eq!(send(&ups, "u").await, Ok(200));
    assert_eq!(six.total(), 1);
    let body = slow.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ok");
    assert_eq!(four.total(), 1);
}

/// Regression caught: after a reload shortens `dns_ttl`, one failed lookup finds the
/// last success already 4 new TTLs old and takes the server down.
#[tokio::test(start_paused = true)]
async fn shortened_ttl_does_not_drop_a_host_on_its_first_failure() {
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let slow = single("api.test:1", Std::from_secs(3600));
    let fast = single("api.test:1", Std::from_secs(5));
    let first = ready(Upstreams::with_resolver(&slow, dns.clone())).await;
    tokio::time::sleep(Std::from_secs(100)).await;
    dns.remove("api.test");
    let next = Upstreams::replacing(&fast, Some(&first));
    next.commit_dns();
    tokio::time::sleep(Std::from_millis(4900)).await;
    assert_eq!(dns.calls.total(), 2, "no lookup right after the commit");
    assert!(healthy(&next, "u"));
    tokio::time::sleep(Std::from_millis(200)).await;
    assert!(!healthy(&next, "u"));
}

/// The system resolver's thread hands its answer back. An address as the name is parsed,
/// not looked up, so nothing is asked of any resolver.
#[tokio::test]
async fn system_resolver_returns_its_answer() {
    let found = SystemResolver.resolve("127.0.0.1").await.unwrap();
    assert_eq!(found, ["127.0.0.1:0".parse().unwrap()]);
}

/// Regression caught: a failed refresh clears the address, or every retry logs.
#[tokio::test]
async fn refresh_failure_keeps_last_address_and_logs_once() {
    let (logs, _guard) = Logs::capture();
    let (o, port) = origin().await;
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    // Stale after 2s.
    let cfg = single(&format!("api.test:{port}"), ms(500));
    let ups = ready(Upstreams::with_resolver(&cfg, dns.clone())).await;
    let lookups = || dns.calls.count("api.test");

    dns.remove("api.test");
    let n = lookups();
    until("two failures", || lookups() >= n + 2).await;
    assert_eq!(send(&ups, "u").await, Ok(200));
    until("six failures", || lookups() >= n + 6).await;
    assert_eq!(logs.count(FAILED), 1);

    dns.set("api.test", &["127.0.0.1"]);
    until("up again", || healthy(&ups, "u")).await;
    assert_eq!(send(&ups, "u").await, Ok(200));
    assert_eq!(o.total(), 2);

    // A new streak logs again.
    dns.remove("api.test");
    let n = lookups();
    until("two more failures", || lookups() >= n + 2).await;
    assert_eq!(logs.count(FAILED), 2);
}

/// Regression caught: the first failed refresh takes the server down (a resolver blip
/// flaps a healthy backend), or it never goes down and a stale address serves forever.
#[tokio::test(start_paused = true)]
async fn server_marked_down_only_after_four_ttls_of_failure() {
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let cfg = single("api.test:1", Std::from_secs(10));
    let ups = ready(Upstreams::with_resolver(&cfg, dns.clone())).await;
    let resolved = dns.calls.last("api.test").unwrap();
    dns.remove("api.test");

    tokio::time::sleep_until(resolved + Std::from_millis(39_900)).await;
    assert!(dns.calls.count("api.test") >= 4, "retries did not happen");
    assert!(healthy(&ups, "u"));
    tokio::time::sleep_until(resolved + Std::from_millis(40_100)).await;
    assert!(!healthy(&ups, "u"));
    assert_eq!(send(&ups, "u").await, Err(ProxyError::NoServer));

    // A success clears it.
    dns.set("api.test", &["127.0.0.1"]);
    tokio::time::sleep(Std::from_secs(6)).await;
    assert!(healthy(&ups, "u"));
}

/// Regression caught: an unresolvable name fails the build or takes other upstreams with
/// it, or the checks count a missing address against the server so that it stays down
/// after the name resolves.
#[tokio::test]
async fn startup_resolution_failure_is_warning_not_fatal() {
    let (logs, _guard) = Logs::capture();
    let (good, good_port) = origin().await;
    let (late, late_port) = origin().await;
    let dns = Arc::new(MemResolver::default());
    let mut gone = upstream(vec![named(&format!("gone.test:{late_port}"), ms(100))]);
    // One failed probe would take it down for an hour.
    gone.health = Some(health(Std::from_secs(3600)));
    let cfg = config(vec![
        (
            "good",
            upstream(vec![format!("127.0.0.1:{good_port}").into()]),
        ),
        ("gone", gone),
    ]);
    let ups = ready(Upstreams::with_resolver(&cfg, dns.clone())).await;

    assert_eq!(send(&ups, "good").await, Ok(200));
    assert_eq!(good.total(), 1);
    assert!(!healthy(&ups, "gone"));
    assert_eq!(send(&ups, "gone").await, Err(ProxyError::NoServer));
    until("some retries", || dns.calls.count("gone.test") >= 4).await;
    assert_eq!(logs.count(UNRESOLVED), 1);
    assert_eq!(late.total(), 0);

    dns.set("gone.test", &["127.0.0.1"]);
    until("resolved", || healthy(&ups, "gone")).await;
    assert_eq!(send(&ups, "gone").await, Ok(200));
}

/// Regression caught: startup waits on a resolver that never answers, or each retry
/// starts another lookup while the last is still running (system lookups cannot be
/// cancelled, so threads pile up).
#[tokio::test(start_paused = true)]
async fn hung_lookup_is_bounded_and_not_repeated() {
    let dns = Arc::new(MemResolver::default());
    dns.calls.hang(true);
    let start = Instant::now();
    let ups = Upstreams::with_resolver(&single("api.test:1", Std::from_secs(5)), dns.clone());
    ups.dns_ready(Std::from_secs(2)).await;
    assert!(start.elapsed() < Std::from_millis(2100));
    assert!(!healthy(&ups, "u"));
    tokio::time::sleep(Std::from_secs(50)).await;
    assert_eq!(dns.calls.count("api.test"), 1);
    // A lookup that never ends is given up on after a minute.
    dns.calls.hang(false);
    dns.set("api.test", &["127.0.0.1"]);
    tokio::time::sleep(Std::from_secs(30)).await;
    assert!(healthy(&ups, "u"));
}

/// Regression caught: a reload loses the last good address, starts a second refresh task
/// for a host that already has one, or leaves tasks running for hosts no config names.
#[tokio::test(start_paused = true)]
async fn reload_shares_one_task_per_host_and_stops_it_when_unused() {
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let ten = Std::from_secs(10);
    let cfg = config(vec![
        ("a", upstream(vec![named("Api.Test:1", ten)])),
        ("b", upstream(vec!["api.test.:2".into()])),
    ]);
    let other = config(vec![("a", upstream(vec!["127.0.0.1:1".into()]))]);
    let first = ready(Upstreams::with_resolver(&cfg, dns.clone())).await;
    assert!(healthy(&first, "a") && healthy(&first, "b"));
    assert_eq!(dns.calls.total(), 1, "one lookup for both spellings");

    // Drops the host while `first` still serves, then names it again with DNS broken.
    let without = Upstreams::replacing(&other, Some(&first));
    dns.remove("api.test");
    let again = ready(Upstreams::replacing(&cfg, Some(&without))).await;
    assert!(healthy(&again, "a"), "the last good address was lost");
    let n = dns.calls.total();
    dns.set("api.test", &["127.0.0.1"]);
    tokio::time::sleep(Std::from_secs(100)).await;
    let made = dns.calls.total() - n;
    assert!((9..=12).contains(&made), "{made} lookups in 100s at 10s");

    // The old snapshot alone keeps the task.
    drop(again);
    let n = dns.calls.total();
    tokio::time::sleep(Std::from_secs(30)).await;
    assert!(dns.calls.total() >= n + 2);
    assert!(healthy(&first, "a"));
    drop(first);
    drop(without);
    tokio::time::sleep(Std::from_secs(1)).await;
    let n = dns.calls.total();
    tokio::time::sleep(Std::from_secs(100)).await;
    assert_eq!(dns.calls.total(), n, "a task outlived every snapshot");
}

/// Regression caught: a reload's new `dns_ttl` never reaches the running task, or it does
/// before the reload commits (a failed reload would change the running config).
#[tokio::test(start_paused = true)]
async fn new_ttl_takes_effect_on_commit_only() {
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let slow = single("api.test:1", Std::from_secs(3600));
    let fast = single("api.test:1", Std::from_secs(5));
    let first = ready(Upstreams::with_resolver(&slow, dns.clone())).await;
    tokio::time::sleep(Std::from_secs(100)).await;
    let next = ready(Upstreams::replacing(&fast, Some(&first))).await;
    tokio::time::sleep(Std::from_secs(60)).await;
    assert_eq!(dns.calls.total(), 1);

    next.commit_dns();
    // 160s after the last success is past 4 x 5s, but nothing failed: not stale.
    assert!(healthy(&next, "u"));
    tokio::time::sleep(Std::from_secs(21)).await;
    assert!(
        (5..=6).contains(&dns.calls.total()),
        "{}",
        dns.calls.total()
    );
    assert!(healthy(&first, "u"));
}

/// Regression caught: servers without `dns_ttl` start going through the cache.
#[tokio::test]
async fn server_without_dns_ttl_is_dialed_as_before() {
    let (o, port) = origin().await;
    let dns = Arc::new(MemResolver::default());
    let cfg = config(vec![(
        "u",
        upstream(vec![format!("localhost:{port}").into()]),
    )]);
    let ups = ready(Upstreams::with_resolver(&cfg, dns.clone())).await;
    assert_eq!(send(&ups, "u").await, Ok(200));
    assert_eq!(o.total(), 1);
    assert_eq!(dns.calls.total(), 0);
}

/// Regression caught: the admin state keys on the resolved address, or resolution
/// overrides what the operator set.
#[tokio::test]
async fn admin_state_and_identity_stay_with_the_configured_address() {
    let (o, port) = origin().await;
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let addr = format!("API.test:{port}");
    let ups = ready(Upstreams::with_resolver(
        &single(&addr, ms(100)),
        dns.clone(),
    ))
    .await;
    assert_eq!(ups.servers().next().unwrap().address, addr);
    ups.set_admin_state("u", &addr, AdminState::Drain).unwrap();
    let n = dns.calls.total();
    until("refreshes", || dns.calls.total() >= n + 2).await;
    assert_eq!(send(&ups, "u").await, Err(ProxyError::NoServer));
    assert_eq!(o.total(), 0);
    ups.set_admin_state("u", &addr, AdminState::Up).unwrap();
    assert_eq!(send(&ups, "u").await, Ok(200));
}

/// A server certificate for `names` and a CA file that trusts it.
fn tls_origin_config(names: &[&str]) -> (Arc<rustls::ServerConfig>, tempfile::NamedTempFile) {
    let mut params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = names
        .iter()
        .map(|s| rcgen::SanType::DnsName((*s).try_into().unwrap()))
        .collect();
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let mut ca = tempfile::NamedTempFile::new().unwrap();
    io::Write::write_all(&mut ca, cert.pem().as_bytes()).unwrap();
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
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
    (Arc::new(server), ca)
}

/// Regression caught (security): the TLS name or the certificate check follows the
/// resolved address instead of the configured name, for traffic or for checks. With an
/// address as the name no SNI is sent and verification against these names fails.
#[tokio::test]
async fn tls_names_stay_the_configured_ones() {
    let (server, ca) = tls_origin_config(&["site.test", "api.test", "fixed.test"]);
    // (tls.sni, the SNI of traffic, the SNI of the check, which has no health.host)
    for (sni, traffic, check) in [
        ("fixed.test", "fixed.test", "fixed.test"),
        ("host", "site.test", "api.test"),
    ] {
        let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = l.local_addr().unwrap().port();
        let o = serve_on(l, Some(server.clone()));
        let dns = Arc::new(MemResolver::default());
        dns.set("api.test", &["127.0.0.1"]);
        let mut cfg = single(&format!("api.test:{port}"), ms(100));
        let u = cfg.get_mut("u").unwrap();
        u.health = Some(health(ms(50)));
        u.tls = Some(UpstreamTls {
            verify: true,
            sni: sni.to_string(),
            ca_file: Some(ca.path().to_path_buf()),
        });
        let ups = ready(Upstreams::with_resolver(&cfg, dns)).await;
        until("checks", || o.count(true) >= 2).await;
        assert_eq!(send(&ups, "u").await, Ok(200), "sni = {sni}");
        let seen = o.seen.lock().unwrap().clone();
        for (line, host, got) in seen {
            let want = if line.contains(CHECK) { check } else { traffic };
            assert_eq!(got.as_deref(), Some(want), "sni = {sni}: {line} {host}");
        }
    }
    // A name the certificate lacks still fails, whatever it resolves to.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = l.local_addr().unwrap().port();
    let o = serve_on(l, Some(server));
    let dns = Arc::new(MemResolver::default());
    dns.set("api.test", &["127.0.0.1"]);
    let mut cfg = single(&format!("api.test:{port}"), ms(100));
    cfg.get_mut("u").unwrap().tls = Some(UpstreamTls {
        verify: true,
        sni: "wrong.test".to_string(),
        ca_file: Some(ca.path().to_path_buf()),
    });
    let ups = ready(Upstreams::with_resolver(&cfg, dns)).await;
    assert_eq!(send(&ups, "u").await, Err(ProxyError::Connect));
    assert_eq!(o.total(), 0);
}
