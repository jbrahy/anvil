//! The adaptive upstream limit end to end: a fake upstream with a fixed number of workers
//! and a service time a test can change, many concurrent clients over real sockets, and
//! the limit read the way an operator reads it, through `show-upstreams` on the admin
//! socket. Assertions are on counts and ratios, never on tight timings, so a loaded host
//! does not fail them. The tests in this file run one at a time.

mod common;

use anvil::{AdminRequest, admin_listen, admin_send};
use common::*;
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;

const GET: &str = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

/// The upstream's workers: requests it works on at once; the rest wait in its backlog.
const WORKERS: usize = 20;

/// A client refused (or failed) waits this long before its next request, so refusals do
/// not turn into a busy loop.
const BACKOFF: Duration = Duration::from_millis(50);

/// The longer wait of the 200-client loads after a 503. anvil closes the connection it
/// refuses on, so each retry is a new TCP connection, and at `BACKOFF` they came to about
/// 3000 a second, leaving tens of thousands of sockets in TIME_WAIT behind.
const REFUSED_WAIT: Duration = Duration::from_millis(500);

/// Most clients of one load that are connecting or awaiting their first answer on a new
/// connection. The kernel queues at most `somaxconn` connections a listener has not
/// accepted (128 on macOS) and resets the rest, so 200 clients connecting at once got
/// resets from it, and anvil, dialing the upstream for all of them at once, got the same
/// from the fake upstream and marked it down.
const OPENING: usize = 64;

/// Heavy tests here share the host's CPU; one at a time keeps their latencies honest.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// A fake upstream with `WORKERS` workers: each request waits for a worker, holds it for
/// the current service time, then gets a small 200. The backlog is unbounded, so an
/// overloaded upstream gets slower, not louder.
struct Fake {
    addr: SocketAddr,
    service_us: Arc<AtomicU64>,
    /// Requests whose head arrived.
    seen: Arc<AtomicUsize>,
    /// The most requests it has held at once, at work or waiting for a worker.
    peak: Arc<AtomicUsize>,
}

impl Fake {
    fn set_service(&self, d: Duration) {
        self.service_us
            .store(d.as_micros() as u64, Ordering::SeqCst);
    }
}

async fn fake(service: Duration) -> Fake {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let service_us = Arc::new(AtomicU64::new(service.as_micros() as u64));
    let seen = Arc::new(AtomicUsize::new(0));
    let peak = Arc::new(AtomicUsize::new(0));
    let held = Arc::new(AtomicUsize::new(0));
    let workers = Arc::new(Semaphore::new(WORKERS));
    let (us, s, most) = (service_us.clone(), seen.clone(), peak.clone());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let (us, s, workers) = (us.clone(), s.clone(), workers.clone());
            let (held, most) = (held.clone(), most.clone());
            tokio::spawn(async move {
                let mut r = Reader::new(stream);
                while r.read_head().await.is_some() {
                    s.fetch_add(1, Ordering::SeqCst);
                    most.fetch_max(held.fetch_add(1, Ordering::SeqCst) + 1, Ordering::SeqCst);
                    let worker = workers.acquire().await.unwrap();
                    let d = Duration::from_micros(us.load(Ordering::SeqCst));
                    tokio::time::sleep(d).await;
                    drop(worker);
                    held.fetch_sub(1, Ordering::SeqCst);
                    let ok = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
                    if r.stream.write_all(ok).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Fake {
        addr,
        service_us,
        seen,
        peak,
    }
}

/// Upstream `app` at `up` with `settings` added. Loopback is a trusted proxy and no
/// request names a client, so no request takes a slot of the per-client share: the
/// clients here stand for many addresses, and only the live limit (or the connection cap)
/// refuses.
fn e2e_config(up: SocketAddr, dir: &tempfile::TempDir, settings: &str) -> String {
    config(up, "30s", &trusted_loopback(dir), "").replace(
        "timeout = \"30s\"",
        &format!("timeout = \"30s\"\n{settings}"),
    )
}

/// The admin socket served in this process for one `Anvil`.
struct Admin {
    socket: PathBuf,
    _dir: tempfile::TempDir,
}

impl Admin {
    async fn new(anvil: &Anvil) -> Admin {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("s");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = sock_dir.join("admin.sock");
        let serve = admin_listen(&socket, None, anvil.reload.clone(), anvil.access.clone())
            .await
            .unwrap();
        tokio::spawn(serve);
        Admin { socket, _dir: dir }
    }

    /// Sends `cmd` with `fields`; the answer, which must be a success.
    async fn ok(&self, cmd: &str, fields: Value) -> Value {
        let socket = self.socket.clone();
        let req = AdminRequest {
            cmd: cmd.to_owned(),
            fields: fields.as_object().cloned().unwrap_or_default(),
        };
        let r = tokio::task::spawn_blocking(move || admin_send(&socket, &req))
            .await
            .unwrap()
            .unwrap();
        assert_eq!(r["ok"], true, "{cmd}: {r}");
        r
    }

    /// Upstream `app`'s entry in `show-upstreams`.
    async fn app(&self) -> Value {
        let r = self.ok("show-upstreams", json!({})).await;
        r["upstreams"]
            .as_array()
            .expect("upstreams is a list")
            .iter()
            .find(|e| e["name"] == "app")
            .unwrap_or_else(|| panic!("no upstream app: {r}"))
            .clone()
    }
}

fn num(e: &Value, key: &str) -> u64 {
    e[key]
        .as_u64()
        .unwrap_or_else(|| panic!("{key} is not a number: {e}"))
}

/// One finished request: when it ended, its status (0 for no answer) and how long it took.
type Done = (Instant, u16, Duration);

/// Clients sending GETs in a loop, each on a keep-alive connection of its own.
struct Load {
    stop: Arc<AtomicBool>,
    done: Arc<Mutex<Vec<Done>>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

/// Starts `clients` clients against `addr`; each waits `think` after an answered request,
/// `refused_wait` after a 503 and `BACKOFF` after anything else. At most `OPENING` of them
/// at once are opening a connection. A connect that fails counts as a request with no
/// answer.
fn load(addr: SocketAddr, clients: usize, think: Duration, refused_wait: Duration) -> Load {
    let opening = Arc::new(Semaphore::new(OPENING));
    let stop = Arc::new(AtomicBool::new(false));
    let done = Arc::new(Mutex::new(Vec::new()));
    let tasks = (0..clients)
        .map(|_| {
            let (stop, done) = (stop.clone(), done.clone());
            let opening = opening.clone();
            tokio::spawn(async move {
                let mut conn: Option<Reader> = None;
                // Held from before a connect until the first answer on that connection.
                let mut slot = None;
                while !stop.load(Ordering::SeqCst) {
                    let c = match &mut conn {
                        Some(c) => c,
                        None => {
                            slot = Some(opening.clone().acquire_owned().await.unwrap());
                            let t = Instant::now();
                            match tokio::net::TcpStream::connect(addr).await {
                                Ok(s) => conn.insert(Reader::new(s)),
                                Err(_) => {
                                    slot = None;
                                    done.lock().unwrap().push((Instant::now(), 0, t.elapsed()));
                                    tokio::time::sleep(BACKOFF).await;
                                    continue;
                                }
                            }
                        }
                    };
                    let t = Instant::now();
                    let sent = c.stream.write_all(GET.as_bytes()).await.is_ok();
                    let r = if sent {
                        read_response(c, false).await
                    } else {
                        None
                    };
                    drop(slot.take());
                    let status = r.as_ref().map_or(0, |r| r.status);
                    done.lock()
                        .unwrap()
                        .push((Instant::now(), status, t.elapsed()));
                    let close = r.as_ref().is_none_or(|r| {
                        r.header("connection")
                            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
                    });
                    if close {
                        conn = None;
                    }
                    let wait = match status {
                        200 => think,
                        503 => refused_wait,
                        _ => BACKOFF,
                    };
                    if !wait.is_zero() {
                        tokio::time::sleep(wait).await;
                    }
                }
            })
        })
        .collect();
    Load { stop, done, tasks }
}

impl Load {
    /// Stops every client after its current request; everything finished.
    async fn finish(self) -> Vec<Done> {
        self.stop.store(true, Ordering::SeqCst);
        for t in self.tasks {
            t.await.unwrap();
        }
        self.done.lock().unwrap().clone()
    }
}

/// The median latency of the answered (200) requests in `done` that ended after `from`.
fn p50_ok(done: &[Done], from: Instant) -> Duration {
    let mut ok: Vec<Duration> = done
        .iter()
        .filter(|(at, status, _)| *at >= from && *status == 200)
        .map(|(_, _, d)| *d)
        .collect();
    assert!(!ok.is_empty(), "no answered request after the warm-up");
    ok.sort();
    ok[ok.len() / 2]
}

/// How many requests in `done` ended with `status` after `from`.
fn count(done: &[Done], status: u16, from: Instant) -> usize {
    done.iter()
        .filter(|(at, s, _)| *at >= from && *s == status)
        .count()
}

/// Access log lines with term `upstream_overload`.
fn overload_lines(anvil: &Anvil) -> usize {
    anvil
        .log
        .text()
        .lines()
        .filter(|l| l.contains("\"term\":\"upstream_overload\""))
        .count()
}

/// A few clients well under the upstream's capacity for `d`: their median latency. With
/// in-flight far under half the limit, these windows teach the limiter its baseline.
async fn idle_p50(anvil: &Anvil, d: Duration) -> Duration {
    let l = load(anvil.addr, 4, Duration::ZERO, BACKOFF);
    let start = Instant::now();
    tokio::time::sleep(d).await;
    let done = l.finish().await;
    assert_eq!(
        count(&done, 200, start),
        done.len(),
        "a request failed at idle"
    );
    p50_ok(&done, start)
}

/// Waits (at most `WAIT`) until the upstream has seen `n` requests.
async fn wait_seen(up: &Fake, n: usize) {
    let deadline = Instant::now() + WAIT;
    while up.seen.load(Ordering::SeqCst) < n {
        assert!(Instant::now() < deadline, "the upstream never saw {n}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Regression caught: a healthy upstream under steady load well under its capacity is
/// cut (a noisy p50, or a baseline learned from too few answers), and clients get 503s
/// it did not cause.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn healthy_upstream_sees_no_overload_refusals() {
    let _one = SERIAL.lock().await;
    let up = fake(Duration::from_millis(10)).await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&e2e_config(up.addr, &dir, "")).await;
    let admin = Admin::new(&anvil).await;
    // 20 clients, each 10 ms of service and 20 ms of thinking: about 7 in flight against
    // 20 workers, a third of capacity.
    let l = load(anvil.addr, 20, Duration::from_millis(20), BACKOFF);
    tokio::time::sleep(Duration::from_secs(5)).await;
    let done = l.finish().await;
    let e = admin.app().await;
    assert!(
        done.len() > 500,
        "too little traffic to judge: {}",
        done.len()
    );
    assert_eq!(count(&done, 200, done[0].0), done.len(), "{e}");
    assert_eq!(overload_lines(&anvil), 0, "{e}");
    assert_eq!(num(&e, "refused_overload"), 0, "{e}");
    assert_eq!(num(&e, "overload_signals"), 0, "{e}");
    // Windows closed and were judged: the limit was live, not idle.
    assert!(!e["last_p50_ms"].is_null(), "no window closed: {e}");
    assert!(num(&e, "limit") >= 16, "{e}");
}

/// Regression caught: an upstream that queues (answers slower as more is sent) is given
/// whatever clients ask for, so every admitted request waits in its backlog; or the excess
/// is not refused at once with 503 `upstream_overload`.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn slow_upstream_is_limited_and_excess_is_503() {
    let _one = SERIAL.lock().await;
    let up = fake(Duration::from_millis(20)).await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&e2e_config(up.addr, &dir, "")).await;
    let admin = Admin::new(&anvil).await;
    let idle = idle_p50(&anvil, Duration::from_secs(2)).await;
    // 200 clients with no think time: 10 times the workers.
    let l = load(anvil.addr, 200, Duration::ZERO, REFUSED_WAIT);
    // The first windows dial new upstream connections (no samples) while requests are
    // refused, so slow start first raises the limit; the cuts that follow take some
    // seconds to bring it down.
    tokio::time::sleep(Duration::from_secs(8)).await;
    let warm = Instant::now();
    tokio::time::sleep(Duration::from_secs(4)).await;
    let e = admin.app().await;
    let done = l.finish().await;
    let limit = num(&e, "limit");
    assert!((8..=60).contains(&limit), "limit {limit}: {e}");
    let p50 = p50_ok(&done, warm);
    assert!(
        p50 < idle * 3,
        "admitted p50 {p50:?} against idle {idle:?}: {e}"
    );
    let refused = count(&done, 503, warm);
    assert!(refused > 0, "nothing refused: {e}");
    assert!(count(&done, 200, warm) > 0, "nothing admitted: {e}");
    assert_eq!(
        count(&done, 200, warm) + refused,
        done.iter().filter(|d| d.0 >= warm).count(),
        "an answer other than 200 or 503"
    );
    assert!(overload_lines(&anvil) > 0, "no upstream_overload line");
    assert!(num(&e, "refused_overload") > 0, "{e}");
    let line = anvil
        .log
        .text()
        .lines()
        .find(|l| l.contains("\"term\":\"upstream_overload\""))
        .map(|l| serde_json::from_str::<Value>(l).unwrap())
        .expect("an upstream_overload line");
    assert_eq!(line["status"], 503);
}

/// Regression caught: after an upstream's slowdown ends, its limit stays low (the baseline
/// learned the slow latency, or growth stalls) and clients keep getting 503s.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn limit_recovers_after_the_slowdown() {
    let _one = SERIAL.lock().await;
    let up = fake(Duration::from_millis(5)).await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&e2e_config(up.addr, &dir, "")).await;
    let admin = Admin::new(&anvil).await;
    let idle = idle_p50(&anvil, Duration::from_secs(2)).await;
    // 40 clients, 5 ms of service and 10 ms of thinking: about 13 in flight against 20
    // workers. All 40 start at once, under the start limit of 64, so nothing is refused
    // before the slowdown.
    let l = load(anvil.addr, 40, Duration::from_millis(10), BACKOFF);
    tokio::time::sleep(Duration::from_secs(1)).await;
    // 20 times slower: 20 workers now serve about 200 requests a second, far under the
    // demand, so all 40 wait in the upstream's backlog until the limit is cut under 40.
    let slow = Instant::now();
    up.set_service(Duration::from_millis(100));
    tokio::time::sleep(Duration::from_secs(8)).await;
    let cut = admin.app().await;
    up.set_service(Duration::from_millis(5));
    let normal = Instant::now();
    tokio::time::sleep(Duration::from_secs(7)).await;
    let last5 = Instant::now() - Duration::from_secs(5);
    let e = admin.app().await;
    let done = l.finish().await;
    let refused_slow = done
        .iter()
        .filter(|(at, s, _)| *at >= slow && *at < normal && *s == 503)
        .count();
    assert!(refused_slow > 0, "the slowdown was never limited: {cut}");
    assert!(
        num(&cut, "limit") < 40,
        "the slowdown was never limited: {cut}"
    );
    assert_eq!(count(&done, 503, last5), 0, "still refusing: {e}");
    assert!(count(&done, 200, last5) > 500, "too little traffic: {e}");
    let p50 = p50_ok(&done, last5);
    assert!(p50 < idle * 3, "p50 {p50:?} against idle {idle:?}: {e}");
    // The limit grew back from the cut, and the baseline relearned the normal latency.
    assert!(num(&e, "limit") > num(&cut, "limit"), "{cut} then {e}");
    let baseline = e["baseline_ms"].as_f64().expect("a baseline");
    assert!(
        baseline < 3.0 * idle.as_secs_f64() * 1000.0,
        "baseline {baseline} ms against idle {idle:?}: {e}"
    );
}

/// Drives upstream `app` (20 ms of service) with 200 clients for 4 s, after an idle
/// period: its limit is cut and requests are refused.
async fn overload(anvil: &Anvil) {
    idle_p50(anvil, Duration::from_secs(1)).await;
    let l = load(anvil.addr, 200, Duration::ZERO, REFUSED_WAIT);
    tokio::time::sleep(Duration::from_secs(4)).await;
    l.finish().await;
}

/// `limit`, `probes` and `refused_overload` before a reload must carry over: the limit
/// equal or one window's step away, the counters not lower.
fn assert_kept(before: &Value, after: &Value) {
    let (b, a) = (num(before, "limit"), num(after, "limit"));
    let step = (b as f64).sqrt().ceil() as u64 + b / 10 + 1;
    assert!(b.abs_diff(a) <= step, "limit {b} became {a}");
    for key in ["probes", "refused_overload", "overload_signals"] {
        assert!(
            num(after, key) >= num(before, key),
            "{key} went back: {before} then {after}"
        );
    }
}

/// Regression caught: a `reload` builds every upstream's limiter afresh, so a reload
/// during an overload lets the full start limit through again and the counters reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_keeps_the_limit() {
    let _one = SERIAL.lock().await;
    let up = fake(Duration::from_millis(20)).await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&e2e_config(up.addr, &dir, "")).await;
    let admin = Admin::new(&anvil).await;
    overload(&anvil).await;
    let before = admin.app().await;
    assert!(
        num(&before, "limit") < 64,
        "the limit never moved: {before}"
    );
    assert!(num(&before, "refused_overload") > 0, "{before}");
    admin.ok("reload", json!({})).await;
    let after = admin.app().await;
    assert_kept(&before, &after);
}

/// Regression caught: a `reload-map` rebuilds the upstreams, and with them their limits.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn reload_map_keeps_the_limit() {
    let _one = SERIAL.lock().await;
    let up = fake(Duration::from_millis(20)).await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&e2e_config(up.addr, &dir, "")).await;
    let admin = Admin::new(&anvil).await;
    overload(&anvil).await;
    let before = admin.app().await;
    assert!(
        num(&before, "limit") < 64,
        "the limit never moved: {before}"
    );
    assert!(num(&before, "refused_overload") > 0, "{before}");
    admin.ok("reload-map", json!({ "list": "proxies" })).await;
    let after = admin.app().await;
    assert_kept(&before, &after);
}

/// Regression caught: `adaptive_limit = false` still limits by latency, or loses 0.5.0's
/// numbers (a connection cap of 1024, a client share of 128, 502 `upstream_limit` when the
/// connections are full).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn adaptive_limit_false_behaves_like_0_5_0() {
    let _one = SERIAL.lock().await;
    let up = fake(Duration::from_millis(20)).await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&e2e_config(up.addr, &dir, "adaptive_limit = false")).await;
    let admin = Admin::new(&anvil).await;
    let e = admin.app().await;
    assert_eq!(num(&e, "connection_cap"), 1024, "{e}");
    assert_eq!(num(&e, "client_share"), 128, "{e}");
    assert!(e["max_connections"].is_null(), "{e}");
    // The same overload that the live limit refuses: here everything waits its turn.
    let l = load(anvil.addr, 200, Duration::ZERO, BACKOFF);
    tokio::time::sleep(Duration::from_secs(4)).await;
    let done = l.finish().await;
    let e = admin.app().await;
    assert!(
        done.len() > 500,
        "too little traffic to judge: {}",
        done.len()
    );
    assert_eq!(count(&done, 200, done[0].0), done.len(), "{e}");
    assert_eq!(overload_lines(&anvil), 0, "{e}");
    assert_eq!(num(&e, "refused_overload"), 0, "{e}");
    // It was the overload: far more waited at the upstream than the 64 a live limit starts
    // at.
    let peak = up.peak.load(Ordering::SeqCst);
    assert!(
        peak >= 150,
        "only {peak} of 200 at the upstream at once: {e}"
    );

    // A small connection cap: full, it answers 502 `upstream_limit`, as in 0.5.0.
    let up = fake(Duration::from_secs(3)).await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = e2e_config(up.addr, &dir, "adaptive_limit = false\nmax_connections = 4");
    let anvil = start(&cfg).await;
    let mut held = Vec::new();
    for _ in 0..4 {
        let mut c = anvil.connect().await;
        c.stream.write_all(GET.as_bytes()).await.unwrap();
        held.push(c);
    }
    wait_seen(&up, 4).await;
    let r = anvil.roundtrip(GET).await;
    assert_eq!(r.status, 502);
    // The answer can arrive before its log line is written.
    anvil.log.lines(1).await;
    let text = anvil.log.text();
    assert!(text.contains("\"term\":\"upstream_limit\""), "{text}");
    assert!(!text.contains("upstream_overload"), "{text}");
    drop(held);
}
