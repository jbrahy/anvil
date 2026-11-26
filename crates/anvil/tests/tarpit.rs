//! The bounded tarpit: a held request waits for its delay, shutdown, or the client going
//! away, under a global cap. Loopback only. Delays are 1 s (the minimum) or longer when a
//! test ends the hold itself, so a few real waits are expected; "held" checks allow
//! generous slack and "at once" means well under a second.
//!
//! No assertion prints a key (an address or header value): only counts and statuses.

mod common;

use anvil::AccessLog;
use bytes::Bytes;
use common::*;
use http::Request;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

/// What "at once" means under full-suite load.
const AT_ONCE: Duration = Duration::from_millis(900);

const PER_IP: &str = r#"
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)"]
size = 1000
expire = "2m"
"#;

/// Every request on the listener is tarpitted.
fn all(delay: &str) -> String {
    format!(
        "[[listeners.rules]]\nthen = [{{ tarpit = {{ status = 429, delay = \"{delay}\" }} }}]\n"
    )
}

/// The second request from an address is tarpitted (a rate match, so `Retry-After`).
fn rate(delay: &str) -> String {
    format!(
        r#"
[[listeners.rules]]
then = [{{ track = "per_ip" }}]
[[listeners.rules]]
match = {{ rate = {{ table = "per_ip", counter = "http_req_rate", above = 1 }} }}
then = [{{ tarpit = {{ status = 429, delay = "{delay}" }} }}]
"#
    )
}

/// A path-matched tarpit: `/hold` is held, everything else goes to the upstream.
fn hold_path(delay: &str) -> String {
    format!(
        r#"
[[listeners.rules]]
match = {{ path = "/hold" }}
then = [{{ tarpit = {{ status = 429, delay = "{delay}" }} }}]
"#
    )
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n")
}

async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !f() {
        if tokio::time::Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    true
}

async fn app() -> Upstream {
    upstream(|_| ok("hello")).await
}

fn limits(max: usize) -> String {
    format!("[global.limits]\nmax_tarpit = {max}\n")
}

/// Regression caught: the tarpit answers at once (no hold), or the 429 loses its
/// `Retry-After`, or an idle/header/body watchdog ends the hold early (the short timeouts
/// here would).
/// Break used to prove it: make the hold return immediately.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_holds_then_answers() {
    let up = app().await;
    let global = format!(
        "{PER_IP}\n[global.limits]\nidle_timeout = \"1s\"\nheader_timeout = \"1s\"\nbody_timeout = \"1s\"\n"
    );
    let anvil = start(&config(up.addr, "5s", &global, &rate("3s"))).await;
    assert_eq!(anvil.roundtrip(&get("/")).await.status, 200);
    let start = Instant::now();
    let r = anvil.roundtrip(&get("/")).await;
    let held = start.elapsed();
    assert_eq!(r.status, 429);
    assert!(held >= Duration::from_secs(3), "answered after {held:?}");
    assert!(held < Duration::from_secs(6), "answered after {held:?}");
    assert_eq!(r.header("retry-after").as_deref(), Some("60"));
    let lines = anvil.log.lines(2).await;
    // Select by content: the two lines can be recorded in either order.
    let tarpits: Vec<_> = lines.iter().filter(|l| l["outcome"] == "tarpit").collect();
    assert_eq!(tarpits.len(), 1);
    assert_eq!(tarpits[0]["status"], 429);
    assert_eq!(anvil.reload.tarpit_held_for_tests(), 0);
}

/// Regression caught: the cap is not enforced (a third request is held, or waits for a
/// permit), or shutdown leaves held requests waiting out their delay.
/// Break used to prove it: (a) give every request a permit; (b) drop the shutdown release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_cap_and_shutdown() {
    let up = app().await;
    let anvil = start(&config(up.addr, "5s", &limits(2), &all("30s"))).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut c = anvil.connect().await;
        c.stream.write_all(get("/").as_bytes()).await.unwrap();
        held.push(c);
    }
    assert!(eventually(|| anvil.reload.tarpit_held_for_tests() == 2).await);
    // The third finds no permit: answered at once.
    let start = Instant::now();
    let r = anvil.roundtrip(&get("/")).await;
    assert_eq!(r.status, 429);
    assert!(start.elapsed() < AT_ONCE, "not answered at once");
    assert_eq!(anvil.reload.tarpit_held_for_tests(), 2);
    // Shutdown answers the held two at once.
    let start = Instant::now();
    anvil.reload.shutdown_tarpits().await;
    for c in &mut held {
        let r = read_response(c, false).await.expect("an answer");
        assert_eq!(r.status, 429);
    }
    assert!(start.elapsed() < AT_ONCE, "held requests outlived shutdown");
    assert_eq!(anvil.reload.tarpit_held_for_tests(), 0);
    let lines = anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3);
    assert!(lines.iter().all(|l| l["outcome"] == "tarpit"));
}

/// Regression caught: with `max_tarpit = 0` a request is held anyway.
/// Break used to prove it: size the semaphore at least 1.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_zero_cap_answers_at_once() {
    let up = app().await;
    let anvil = start(&config(up.addr, "5s", &limits(0), &all("30s"))).await;
    let start = Instant::now();
    let r = anvil.roundtrip(&get("/")).await;
    assert_eq!(r.status, 429);
    assert!(start.elapsed() < AT_ONCE, "not answered at once");
    assert_eq!(anvil.log.lines(1).await[0]["outcome"], "tarpit");
}

/// Regression caught: a tarpitted HTTP/1 connection stays open for keep-alive, so the
/// unread body would be parsed as a request.
/// Break used to prove it: skip the forced close after a tarpit answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_h1_closes_connection() {
    let up = app().await;
    let anvil = start(&config(up.addr, "5s", "", &all("1s"))).await;
    let mut c = anvil.connect().await;
    c.stream.write_all(get("/").as_bytes()).await.unwrap();
    let r = read_response(&mut c, false).await.expect("an answer");
    assert_eq!(r.status, 429);
    let conn = r.header("connection").unwrap_or_default().to_lowercase();
    assert_eq!(conn, "close");
    assert!(c.closed().await);
}

/// Regression caught: the permit is dropped when the hold ends, before the answer is
/// written and logged, so `run` stops the access log (or returns) with answers in flight.
/// The answers carry a large header, so writing them takes real time while the clients
/// read. Break used to prove it: drop the guard inside `hold`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn shutdown_waits_for_answers_and_logs() {
    const N: usize = 20;
    let up = app().await;
    let pad = "a".repeat(2_000_000);
    let extra = format!(
        "{}\n[[listeners.response]]\nset_header = {{ name = \"X-Pad\", value = \"{pad}\", always = true }}\n",
        all("30s")
    );
    let anvil = start(&config(up.addr, "5s", &limits(N), &extra)).await;
    let mut clients = Vec::new();
    for _ in 0..N {
        let mut c = anvil.connect().await;
        c.stream.write_all(get("/").as_bytes()).await.unwrap();
        clients.push(c);
    }
    assert!(eventually(|| anvil.reload.tarpit_held_for_tests() == N).await);
    // Read the answers while shutdown runs.
    let readers: Vec<_> = clients
        .into_iter()
        .map(|mut c| tokio::spawn(async move { c.read_to_end().await }))
        .collect();
    anvil.reload.shutdown_tarpits().await;
    // As `run` does next: the writer stops. Every line must already be queued.
    let access = anvil.access.clone();
    let drained = tokio::task::spawn_blocking(move || access.shutdown(WAIT))
        .await
        .unwrap();
    assert!(drained);
    assert_eq!(
        anvil.log.text().lines().count(),
        N,
        "tarpit lines lost at shutdown"
    );
    for r in readers {
        let bytes = tokio::time::timeout(WAIT, r).await.unwrap().unwrap();
        assert!(bytes.starts_with(b"HTTP/1.1 429"));
        assert!(bytes.len() > 2_000_000, "answer cut short");
    }
}

// ---- HTTP/2 ----

struct H2 {
    anvil: Anvil,
    ca: Ca,
    _dir: tempfile::TempDir,
    _up: Upstream,
}

async fn start_h2(global: &str, extra: &str) -> H2 {
    let up = app().await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let global = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{global}\n",
        certs.display()
    );
    let cfg = config(up.addr, "5s", &global, extra).replace(
        "bind = [\"127.0.0.1:0\"]",
        "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
    );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = server_tls(&certs, Some("a"));
    let anvil = start_with_tls(&cfg, access, log, Some(tls)).await;
    H2 {
        anvil,
        ca,
        _dir: dir,
        _up: up,
    }
}

async fn connect(
    t: &H2,
) -> (
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
) {
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    (send, tokio::spawn(conn))
}

fn h2_get(path: &str) -> Request<()> {
    Request::builder()
        .uri(format!("https://a.test{path}"))
        .body(())
        .unwrap()
}

/// Regression caught: a held HTTP/2 stream blocks its connection (the neighbour waits), or
/// the held stream is answered at once.
/// Break used to prove it: skip the hold on HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_h2_holds_one_stream() {
    let t = start_h2("", &hold_path("1s")).await;
    let (send, _conn) = connect(&t).await;
    let mut sr = send.ready().await.unwrap();
    let start = Instant::now();
    let (held, _) = sr.send_request(h2_get("/hold"), true).unwrap();
    // Another stream on the same connection is answered meanwhile.
    let mut sr2 = sr.clone().ready().await.unwrap();
    let (other, _) = sr2.send_request(h2_get("/other"), true).unwrap();
    let other = tokio::time::timeout(WAIT, other).await.unwrap().unwrap();
    assert_eq!(other.status().as_u16(), 200);
    assert!(start.elapsed() < AT_ONCE, "the neighbour waited");
    let held = tokio::time::timeout(WAIT, held).await.unwrap().unwrap();
    assert_eq!(held.status().as_u16(), 429);
    assert!(
        start.elapsed() >= Duration::from_secs(1),
        "held stream answered early"
    );
    let lines = t.anvil.log.lines(2).await;
    assert!(
        lines
            .iter()
            .any(|l| l["outcome"] == "tarpit" && l["status"] == 429)
    );
}

/// Regression caught: an HTTP/2 hold outlives shutdown.
/// Break used to prove it: drop the shutdown release.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_h2_shutdown_answers_held_stream() {
    let t = start_h2("", &hold_path("30s")).await;
    let (send, _conn) = connect(&t).await;
    let mut sr = send.ready().await.unwrap();
    let (held, _) = sr.send_request(h2_get("/hold"), true).unwrap();
    assert!(eventually(|| t.anvil.reload.tarpit_held_for_tests() == 1).await);
    let start = Instant::now();
    t.anvil.reload.shutdown_tarpits().await;
    let held = tokio::time::timeout(WAIT, held).await.unwrap().unwrap();
    assert_eq!(held.status().as_u16(), 429);
    assert!(start.elapsed() < AT_ONCE);
}

/// Regression caught: a client that left keeps its permit (and connection slot) for the
/// whole delay, so a flood of abandoned requests fills the cap.
/// Break used to prove it: remove the client-gone arm (HTTP/1) or the select (HTTP/2).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_gone_ends_hold() {
    let up = app().await;
    let anvil = start(&config(up.addr, "5s", &limits(1), &all("30s"))).await;
    let mut c = anvil.connect().await;
    c.stream.write_all(get("/").as_bytes()).await.unwrap();
    assert!(eventually(|| anvil.reload.tarpit_held_for_tests() == 1).await);
    drop(c);
    assert!(
        eventually(|| anvil.reload.tarpit_held_for_tests() == 0).await,
        "the permit was not released"
    );
    // Nothing was written, so no status is logged; the outcome is still tarpit.
    let lines = anvil.log.lines(1).await;
    assert_eq!(lines[0]["outcome"], "tarpit");
    assert!(lines[0]["status"].is_null());
    assert_eq!(lines[0]["term"], "client_abort");

    // HTTP/2: a reset stream drops the handler's future.
    let t = start_h2(&limits(1), &hold_path("30s")).await;
    let (send, _conn) = connect(&t).await;
    let mut sr = send.ready().await.unwrap();
    let (held, mut stream) = sr.send_request(h2_get("/hold"), true).unwrap();
    assert!(eventually(|| t.anvil.reload.tarpit_held_for_tests() == 1).await);
    drop(held);
    stream.send_reset(h2::Reason::CANCEL);
    assert!(
        eventually(|| t.anvil.reload.tarpit_held_for_tests() == 0).await,
        "the h2 permit was not released"
    );
    // The dropped stream is logged as a tarpit that was never answered.
    let lines = t.anvil.log.lines(1).await;
    assert_eq!(lines[0]["outcome"], "tarpit");
    assert!(lines[0]["status"].is_null());
    assert_eq!(lines[0]["term"], "client_abort");
}

/// Regression caught: a reload changes `max_tarpit` (the semaphore is built once).
/// Break used to prove it: drop `max_tarpit` from the `[global.limits]` comparison.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_changing_max_tarpit_is_refused() {
    let up = app().await;
    let cfg = config(up.addr, "5s", &limits(2), &all("1s"));
    let anvil = start(&cfg).await;
    std::fs::write(
        &anvil.config_path,
        cfg.replace("max_tarpit = 2", "max_tarpit = 3"),
    )
    .unwrap();
    let err = anvil.reload.reload().await.expect_err("refused");
    assert!(err.iter().any(|e| e.contains("[global.limits]")));
    // The same config reloads.
    std::fs::write(&anvil.config_path, &cfg).unwrap();
    anvil
        .reload
        .reload()
        .await
        .expect("unchanged limits reload");
}
