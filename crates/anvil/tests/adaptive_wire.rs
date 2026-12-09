//! The live upstream limit wired into the request path: what is admitted, what is
//! counted in flight, what gives a latency sample or an overload signal, and the
//! refusal summary line. Limiter state is read through `ReloadHandle::upstream_limiters`.

mod common;

use anvil::AccessLog;
use common::*;
use std::io::Write;
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

const GET: &str = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

/// The gates the fake upstream's stalled answers wait on.
struct Gates {
    /// `/hold`: a small 200 once open.
    hold: tokio::sync::watch::Sender<bool>,
    /// `/stream`: a chunked 200 whose head and first chunk come at once, the rest once
    /// open.
    stream: tokio::sync::watch::Sender<bool>,
    /// `/warm`: a small 200 once open.
    warm: tokio::sync::watch::Sender<bool>,
}

/// An upstream whose `/hold`, `/stream` and `/warm` stall on `Gates`; `/503`, `/500`
/// and `/429` answer with that status; `/upload` answers 10 ms after the whole body arrived;
/// anything else answers at once.
async fn gated_upstream() -> (Upstream, Gates) {
    let (hold, hold_rx) = tokio::sync::watch::channel(false);
    let (stream, stream_rx) = tokio::sync::watch::channel(false);
    let (warm, warm_rx) = tokio::sync::watch::channel(false);
    let up = upstream(move |req| {
        let line = req.request_line().to_owned();
        let path = line.split(' ').nth(1).unwrap_or("");
        match path {
            "/hold" => {
                let mut s = vec![Step::Until(hold_rx.clone())];
                s.extend(ok("held"));
                s
            }
            "/warm" => {
                let mut s = vec![Step::Until(warm_rx.clone())];
                s.extend(ok("warm"));
                s
            }
            "/stream" => vec![
                Step::Write(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".to_vec(),
                ),
                Step::Until(stream_rx.clone()),
                Step::Write(b"0\r\n\r\n".to_vec()),
            ],
            "/503" => vec![Step::Write(
                b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\n\r\n".to_vec(),
            )],
            "/500" => vec![Step::Write(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
            )],
            "/429" => vec![Step::Write(
                b"HTTP/1.1 429 Too Many Requests\r\nContent-Length: 0\r\n\r\n".to_vec(),
            )],
            "/upload" => {
                let mut s = vec![Step::Sleep(Duration::from_millis(10))];
                s.extend(ok("stored"));
                s
            }
            _ => ok("hello"),
        }
    })
    .await;
    (up, Gates { hold, stream, warm })
}

/// Upstream `app` at `up` with `settings` added (for example `max_connections = 4`).
/// Loopback is a trusted proxy and no request names a client, so no request takes a slot
/// of the per-client share: only the live limit refuses.
fn wire_config(up: std::net::SocketAddr, dir: &tempfile::TempDir, settings: &str) -> String {
    config(up, "30s", &trusted_loopback(dir), "").replace(
        "timeout = \"30s\"",
        &format!("timeout = \"30s\"\n{settings}"),
    )
}

/// A GET of `path`.
fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n")
}

/// Sends `req` on a new connection and leaves the answer unread.
async fn send_held(anvil: &Anvil, req: &str) -> Reader {
    let mut c = anvil.connect().await;
    c.stream.write_all(req.as_bytes()).await.unwrap();
    c
}

/// Waits (at most `WAIT`) until the upstream has seen `n` requests.
async fn wait_seen(up: &Upstream, n: usize) {
    let deadline = Instant::now() + WAIT;
    while up.seen().len() < n {
        assert!(
            Instant::now() < deadline,
            "the upstream saw {} requests, not {n}",
            up.seen().len()
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// The first access log line with `term`, waiting at most `WAIT` for it.
async fn line_with_term(anvil: &Anvil, term: &str) -> serde_json::Value {
    let deadline = Instant::now() + WAIT;
    loop {
        let found = anvil
            .log
            .text()
            .lines()
            .map(|l| serde_json::from_str::<serde_json::Value>(l).unwrap())
            .find(|l| l["term"] == term);
        if let Some(l) = found {
            return l;
        }
        assert!(
            Instant::now() < deadline,
            "no `{term}` line: {}",
            anvil.log.text()
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Upstream `name`'s limiter report.
fn report(anvil: &Anvil, name: &str) -> anvil_proxy::LimiterReport {
    anvil
        .reload
        .upstream_limiters()
        .into_iter()
        .find(|(n, _)| n == name)
        .map(|(_, r)| r)
        .expect("the upstream is reported")
}

/// Waits (at most `WAIT`) until upstream `app` has `n` requests in flight.
async fn in_flight_becomes(anvil: &Anvil, n: usize) {
    let deadline = Instant::now() + WAIT;
    loop {
        let now = report(anvil, "app").in_flight;
        if now == n {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "{now} requests in flight, not {n}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Regression caught: the live limit is not checked before the dial (the request is sent
/// or dialed and refused at the connection cap with 502), or the refusal is not a 503
/// with term `upstream_overload` and no `Retry-After`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_request_gets_503_upstream_overload_and_nothing_is_dialed() {
    let (up, gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&wire_config(up.addr, &dir, "max_connections = 4")).await;
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(send_held(&anvil, &get("/hold")).await);
    }
    wait_seen(&up, 4).await;
    assert_eq!(report(&anvil, "app").in_flight, 4);
    let live = up.live();
    let refused = anvil.roundtrip(GET).await;
    assert_eq!(refused.status, 503);
    assert!(refused.header("retry-after").is_none(), "{}", refused.head);
    let line = line_with_term(&anvil, "upstream_overload").await;
    assert_eq!(line["status"], 503);
    assert_eq!(line["outcome"], "error");
    assert_eq!(line["upstream"], "app");
    up.settle().await;
    assert_eq!(up.seen().len(), 4, "the refused request was sent upstream");
    assert_eq!(up.live(), live, "the refused request dialed");
    assert_eq!(report(&anvil, "app").refused_overload, 1);
    gates.hold.send(true).unwrap();
    for c in &mut held {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
    in_flight_becomes(&anvil, 0).await;
}

/// Regression caught: a request stays in flight until its response body ends, so a
/// download or event stream holds the live limit (and no window is ever clean).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_is_not_counted() {
    let (up, gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&wire_config(up.addr, &dir, "")).await;
    let mut hold = send_held(&anvil, &get("/hold")).await;
    let mut streams = Vec::new();
    for _ in 0..2 {
        let mut s = send_held(&anvil, &get("/stream")).await;
        let head = tokio::time::timeout(WAIT, s.read_head())
            .await
            .unwrap()
            .unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        // The first chunk: the body is under way.
        assert!(s.read_exact(10).await.is_some());
        streams.push(s);
    }
    wait_seen(&up, 3).await;
    // Only the request with no head yet is in flight.
    in_flight_becomes(&anvil, 1).await;
    gates.stream.send(true).unwrap();
    gates.hold.send(true).unwrap();
    assert_eq!(read_response(&mut hold, false).await.unwrap().status, 200);
    in_flight_becomes(&anvil, 0).await;
    drop(streams);
}

/// Sends one `/upload` whose body takes about 400 ms to arrive; its status.
async fn slow_upload(addr: std::net::SocketAddr) -> u16 {
    const PIECE: usize = 16 << 10;
    let mut c = Reader::new(tokio::net::TcpStream::connect(addr).await.unwrap());
    let head = format!(
        "POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: {}\r\n\r\n",
        4 * PIECE
    );
    c.stream.write_all(head.as_bytes()).await.unwrap();
    for _ in 0..4 {
        tokio::time::sleep(Duration::from_millis(100)).await;
        c.stream.write_all(&[b'u'; PIECE]).await.unwrap();
    }
    read_response(&mut c, false).await.unwrap().status
}

/// Regression caught: a request with a body is timed from its admission, so the client's
/// upload time is learned as upstream latency (here about 400 ms against 10 ms). The
/// spec's 2 s upload is scaled to 400 ms so enough windows close quickly; a p50 under
/// 100 ms still tells the two apart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_upload_gives_a_sample_from_the_end_of_the_body() {
    const CONCURRENT: usize = 25;
    let (up, gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&wire_config(up.addr, &dir, "")).await;
    // Pool CONCURRENT upstream connections first: a request in flight while anything
    // dials gives no sample.
    let mut warm = Vec::new();
    for _ in 0..CONCURRENT {
        warm.push(send_held(&anvil, &get("/warm")).await);
    }
    wait_seen(&up, CONCURRENT).await;
    gates.warm.send(true).unwrap();
    for c in &mut warm {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
    let deadline = Instant::now() + Duration::from_secs(20);
    loop {
        let round: Vec<_> = (0..CONCURRENT)
            .map(|_| tokio::spawn(slow_upload(anvil.addr)))
            .collect();
        for upload in round {
            assert_eq!(upload.await.unwrap(), 200);
        }
        let r = report(&anvil, "app");
        if r.samples >= 100
            && let Some(p50) = r.last_p50_us
        {
            assert!(p50 < 100_000, "p50 {p50} us: the upload was timed");
            break;
        }
        assert!(
            Instant::now() < deadline,
            "no window closed with samples: {r:?}"
        );
    }
}

/// Regression caught (M2): an upstream that answers while the client is still uploading
/// gives a sample timed from admission, so the client's upload time is learned as
/// upstream latency. A GET on the same pooled connection still gives one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_answer_during_an_upload_gives_no_sample() {
    // A request with a body is answered at once, without reading it, and the
    // connection closed; a GET is answered on a kept-alive connection.
    let up = upstream_with(false, |req| {
        if req.request_line().starts_with("POST") {
            vec![
                Step::Write(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nearly"
                        .to_vec(),
                ),
                Step::Close,
            ]
        } else {
            ok("hello")
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&wire_config(up.addr, &dir, "")).await;
    // The first GET dials (no sample); the second reuses the connection.
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
    let before = report(&anvil, "app").samples;
    assert_eq!(before, 1, "a pooled GET gives a sample");
    // 3 of 100 body bytes, then the client stalls; the upstream answers on the pooled
    // connection at once.
    let mut slow = anvil.connect().await;
    slow.stream
        .write_all(b"POST /early HTTP/1.1\r\nHost: example.test\r\nContent-Length: 100\r\n\r\nabc")
        .await
        .unwrap();
    assert_eq!(read_response(&mut slow, false).await.unwrap().status, 200);
    in_flight_becomes(&anvil, 0).await;
    let r = report(&anvil, "app");
    assert_eq!(r.samples, before, "the early answer gave a sample: {r:?}");
    assert_eq!(r.overload_signals, 0, "{r:?}");
}

/// Sends `path` one request at a time, about every 10 ms, for `d`; every status must be
/// `want`. A connection is reused until anvil closes it, so the test does not run the
/// host out of ephemeral ports.
async fn hammer(anvil: &Anvil, path: &str, want: u16, d: Duration) {
    let end = Instant::now() + d;
    let mut c = None;
    while Instant::now() < end {
        let conn = match &mut c {
            Some(conn) => conn,
            None => c.insert(anvil.connect().await),
        };
        conn.stream.write_all(get(path).as_bytes()).await.unwrap();
        let r = read_response(conn, false).await.unwrap();
        assert_eq!(r.status, want);
        if r.header("connection")
            .is_some_and(|v| v.eq_ignore_ascii_case("close"))
        {
            c = None;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Regression caught: an upstream 503 is taken as a fast answer (a latency sample)
/// rather than an overload signal, so a shedding upstream gets more traffic.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_503_is_a_signal_not_a_sample() {
    let (up, _gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&wire_config(up.addr, &dir, "")).await;
    // The warm-up window, then several windows each closed by a signal.
    hammer(&anvil, "/503", 503, Duration::from_millis(800)).await;
    let r = report(&anvil, "app");
    assert!(r.overload_signals > 0, "{r:?}");
    assert_eq!(r.samples, 0, "{r:?}");
    assert!(r.limit < 64, "the signals did not cut admission: {r:?}");
    assert_eq!(r.in_flight, 0);
}

/// Regression caught: an upstream 500 or 429 is taken as a sample or a signal. A 500
/// says nothing about queueing at the upstream; a 429 is about one client (RFC 6585), so
/// one client's 429s must not cut the shared limit for everyone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_500_and_429_are_neither() {
    for status in [500u16, 429] {
        let (up, _gates) = gated_upstream().await;
        let dir = tempfile::tempdir().unwrap();
        let anvil = start(&wire_config(up.addr, &dir, "")).await;
        // One answered request: the ticket is taken and finished.
        assert_eq!(anvil.roundtrip(GET).await.status, 200);
        let before = report(&anvil, "app");
        let path = format!("/{status}");
        hammer(&anvil, &path, status, Duration::from_millis(500)).await;
        let r = report(&anvil, "app");
        assert_eq!(r.overload_signals, 0, "{status}: {r:?}");
        assert_eq!(r.samples, before.samples, "{status}: {r:?}");
        assert_eq!(r.limit, 64, "{status}");
        assert_eq!(r.in_flight, 0, "{status}");
    }
}

/// Regression caught: a request whose client goes away mid-upload keeps its ticket, so
/// every cancelled request shrinks the upstream's live limit for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_request_frees_its_ticket() {
    let (up, _gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&wire_config(up.addr, &dir, "")).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1000\r\n\r\nabc",
        )
        .await
        .unwrap();
    in_flight_becomes(&anvil, 1).await;
    drop(c);
    in_flight_becomes(&anvil, 0).await;
    let r = report(&anvil, "app");
    assert_eq!((r.samples, r.overload_signals), (0, 0), "{r:?}");
}

/// Regression caught: a request refused for having no server up counts as an overload
/// signal (or stays in flight), so an upstream that is simply down has its limit cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_server_gives_no_signal() {
    let up = upstream(|_| {
        vec![Step::Write(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )]
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    // fall = 1 and a long interval: the first check marks the only server down.
    let cfg = wire_config(
        up.addr,
        &dir,
        "health = { path = \"/h\", interval = \"1h\", fall = 1 }",
    );
    let anvil = start(&cfg).await;
    wait_seen(&up, 1).await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    hammer(&anvil, "/", 503, Duration::from_millis(500)).await;
    line_with_term(&anvil, "no_server").await;
    let r = report(&anvil, "app");
    assert_eq!((r.samples, r.overload_signals), (0, 0), "{r:?}");
    assert_eq!((r.limit, r.in_flight), (64, 0));
}

/// Regression caught: a client that uploads slower than the upstream `timeout` gets its
/// request timed out and counted as an overload signal, so one slow uploader cuts the
/// shared limit for everyone. A request sent in full to an upstream that then stalls past
/// the timeout still is a signal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unfinished_upload_timeout_is_not_an_overload_signal() {
    let (up, gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let limits = "[global.limits]\nbody_min_rate = 0\n";
    let global = format!("{limits}{}", trusted_loopback(&dir));
    let anvil = start(&config(up.addr, "1s", &global, "")).await;
    // Two pooled upstream connections: a timed-out exchange drops its connection, so
    // each of the two requests below finds one ready.
    let mut warm = Vec::new();
    for _ in 0..2 {
        warm.push(send_held(&anvil, &get("/warm")).await);
    }
    wait_seen(&up, 2).await;
    gates.warm.send(true).unwrap();
    for c in &mut warm {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
    // The client sends 3 of 100 body bytes, then stalls past the timeout.
    let mut slow = anvil.connect().await;
    slow.stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: example.test\r\nContent-Length: 100\r\n\r\nabc")
        .await
        .unwrap();
    assert_eq!(read_response(&mut slow, false).await.unwrap().status, 504);
    line_with_term(&anvil, "upstream_timeout").await;
    let r = report(&anvil, "app");
    assert_eq!(r.overload_signals, 0, "the slow upload was a signal: {r:?}");
    // A whole request whose answer stalls past the timeout.
    let fast = anvil
        .roundtrip("POST /hold HTTP/1.1\r\nHost: example.test\r\nContent-Length: 3\r\n\r\nabc")
        .await;
    assert_eq!(fast.status, 504);
    let r = report(&anvil, "app");
    assert!(
        r.overload_signals >= 1,
        "the stalled upstream gave no signal: {r:?}"
    );
    assert_eq!(r.in_flight, 0);
}

/// An HTTPS listener with h2 in front of `cfg`'s upstream; the CA to reach it.
async fn start_h2(cfg: &str, dir: &tempfile::TempDir) -> (Anvil, Ca) {
    let ca = Ca::new();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let cfg = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}",
        certs.display(),
        cfg.replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
    );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = server_tls(&certs, Some("a"));
    (start_with_tls(&cfg, access, log, Some(tls)).await, ca)
}

/// Sends an h2 GET of `path`; the response future.
async fn h2_send(
    send: &h2::client::SendRequest<bytes::Bytes>,
    path: &str,
) -> h2::client::ResponseFuture {
    let req = http::Request::get(format!("https://a.test{path}"))
        .body(())
        .unwrap();
    let mut send = send.clone().ready().await.unwrap();
    send.send_request(req, true).unwrap().0
}

/// The status of an h2 response, its body read to the end.
async fn h2_status(resp: h2::client::ResponseFuture) -> u16 {
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    let (parts, mut body) = resp.into_parts();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
    }
    parts.status.as_u16()
}

/// Regression caught: over HTTP/2 the live limit counts the connection rather than each
/// stream, or a stream twice. With the limit at 4, four streams are admitted and a fifth
/// is refused. Also runs the h2 path with the adaptive limit on.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_streams_each_count_once() {
    let (up, gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let (anvil, ca) = start_h2(&wire_config(up.addr, &dir, "max_connections = 4"), &dir).await;
    let c = tls_connect(anvil.addr, ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    tokio::spawn(conn);
    let mut held = Vec::new();
    for _ in 0..4 {
        held.push(h2_send(&send, "/hold").await);
    }
    wait_seen(&up, 4).await;
    assert_eq!(report(&anvil, "app").in_flight, 4);
    assert_eq!(h2_status(h2_send(&send, "/").await).await, 503);
    let line = line_with_term(&anvil, "upstream_overload").await;
    assert_eq!(line["status"], 503);
    assert_eq!(up.seen().len(), 4, "the refused stream was sent upstream");
    gates.hold.send(true).unwrap();
    for r in held {
        assert_eq!(h2_status(r).await, 200);
    }
    in_flight_becomes(&anvil, 0).await;
    assert_eq!(h2_status(h2_send(&send, "/").await).await, 200);
}

/// Everything logged through `tracing` in this binary.
static TRACED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Traced;

impl Write for Traced {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        TRACED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Installs the process-wide subscriber once; the lines logged so far that contain
/// `needle`.
fn traced(needle: &str) -> Vec<String> {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_writer(|| Traced)
            .with_ansi(false)
            .init();
    });
    String::from_utf8_lossy(&TRACED.lock().unwrap_or_else(|p| p.into_inner()))
        .lines()
        .filter(|l| l.contains(needle))
        .map(str::to_owned)
        .collect()
}

/// Regression caught: every refusal is logged (a refusal storm floods the log), or the
/// count refused between two reports is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn summary_line_is_once_a_second() {
    const NEEDLE: &str = "upstream storm: requests refused:";
    traced(NEEDLE);
    let (up, gates) = gated_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let cfg = wire_config(up.addr, &dir, "max_connections = 1")
        .replace("[upstreams.app]", "[upstreams.storm]")
        .replace("upstream = \"app\"", "upstream = \"storm\"");
    let anvil = start(&cfg).await;
    let mut held = send_held(&anvil, &get("/hold")).await;
    wait_seen(&up, 1).await;
    let t = Instant::now();
    for _ in 0..20 {
        assert_eq!(anvil.roundtrip(GET).await.status, 503);
    }
    // One line per second at most: one for a storm under a second, one more for each
    // second a loaded box needed. The first refusal is reported at once.
    let seconds = t.elapsed().as_secs() as usize;
    let first = traced(NEEDLE);
    assert!(
        !first.is_empty() && first.len() <= 1 + seconds,
        "{seconds} s: {first:?}"
    );
    assert!(
        first[0].ends_with("upstream storm: requests refused: 1 since the last report (overload)"),
        "{first:?}"
    );
    // A second later, the next refusal reports those held back and itself: nothing is
    // lost.
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert_eq!(anvil.roundtrip(GET).await.status, 503);
    let lines = traced(NEEDLE);
    assert_eq!(lines.len(), first.len() + 1, "{lines:?}");
    let total: u64 = lines.iter().map(|l| refused_count(l)).sum();
    assert_eq!(total, 21, "{lines:?}");
    gates.hold.send(true).unwrap();
    assert_eq!(read_response(&mut held, false).await.unwrap().status, 200);
}

/// The count in a summary line, which must end exactly as
/// `requests refused: <n> since the last report (overload)`.
fn refused_count(line: &str) -> u64 {
    let rest = line
        .split("upstream storm: requests refused: ")
        .nth(1)
        .unwrap_or_else(|| panic!("{line}"));
    let n = rest
        .strip_suffix(" since the last report (overload)")
        .unwrap_or_else(|| panic!("{line}"));
    n.parse().unwrap_or_else(|_| panic!("{line}"))
}
