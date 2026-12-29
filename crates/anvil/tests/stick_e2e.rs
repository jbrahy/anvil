//! Stick tables in the running server: limits, error accounting, `conn_cur` per
//! connection, tables kept across reloads, the read-only `explain` view, and keys kept out
//! of the access log. Loopback only; every limit counts requests (no window waits).
//!
//! No assertion compares or prints a key (an address or header value used as a key):
//! counts are compared, keys only passed in.

mod common;

use anvil::AccessLog;
use anvil_policy::{Host, NormalizedPath, RequestFacts};
use anvil_stick::{Counter, Key};
use bytes::Bytes;
use common::*;
use http::{HeaderMap, Method, Request};
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// `per_ip`: request rate, error rate and `conn_cur`, keyed by client IP.
const PER_IP: &str = r#"
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)", "http_err_rate(1m)", "conn_cur"]
size = 1000
expire = "2m"
"#;

const TRACK: &str = r#"
[[listeners.rules]]
then = [{ track = "per_ip" }]
"#;

fn limit(counter: &str, above: u64, then: &str) -> String {
    format!(
        r#"
[[listeners.rules]]
match = {{ rate = {{ table = "per_ip", counter = "{counter}", above = {above} }} }}
then = [{then}]
"#
    )
}

/// The key loopback clients count under in a `src_ip` table.
fn loopback() -> Key {
    Key::from(vec![127, 0, 0, 1])
}

/// How long `/slow` holds the rest of its body.
const SLOW: Duration = Duration::from_secs(4);

/// A recording upstream: 500 for `/boom`; for `/slow` a 500 head and half its body, the
/// rest after `SLOW`; otherwise 200.
async fn app() -> Upstream {
    upstream(|r| {
        if r.request_line().contains("/slow") {
            vec![
                Step::Write(
                    b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\nab".to_vec(),
                ),
                Step::Sleep(SLOW),
                Step::Write(b"cd".to_vec()),
            ]
        } else if r.request_line().contains("/boom") {
            vec![Step::Write(
                b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
            )]
        } else {
            ok("hello")
        }
    })
    .await
}

fn get(path: &str, extra: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n{extra}Connection: close\r\n\r\n")
}

/// Waits until `f` holds, at most `WAIT`.
async fn eventually(mut f: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + WAIT;
    while tokio::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    f()
}

/// Writes a list file into `dir` and returns its absolute path.
fn list(dir: &tempfile::TempDir, name: &str, lines: &str) -> String {
    let p = dir.path().join(name);
    std::fs::write(&p, lines).unwrap();
    p.display().to_string()
}

/// Regression caught: tracks never applied (or the view reads nothing), so a limit
/// never trips; or the 429 lacks `Retry-After` or the log line lacks `limited`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limit_denies_after_threshold() {
    let up = app().await;
    let extra = format!("{TRACK}{}", limit("http_req_rate", 3, "{ deny = 429 }"));
    let anvil = start(&config(up.addr, "5s", PER_IP, &extra)).await;
    for i in 0..3 {
        let r = anvil.roundtrip(&get("/", "")).await;
        assert_eq!(r.status, 200, "request {}", i + 1);
        assert!(r.header("retry-after").is_none());
    }
    let r = anvil.roundtrip(&get("/", "")).await;
    assert_eq!(r.status, 429);
    assert_eq!(r.header("retry-after").as_deref(), Some("60"));
    let lines = anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4);
    // Lines are recorded after the answer is written, so their order is not the
    // request order: select by content.
    let proxied: Vec<_> = lines.iter().filter(|l| l["outcome"] == "proxy").collect();
    assert_eq!(proxied.len(), 3);
    for l in proxied {
        assert!(
            l["limited"].is_null(),
            "limited is set on a request no limit answered"
        );
    }
    let denied: Vec<_> = lines.iter().filter(|l| l["outcome"] == "deny").collect();
    assert_eq!(denied.len(), 1);
    assert_eq!(denied[0]["limited"], "per_ip.http_req_rate");
    assert_eq!(denied[0]["status"], 429);
}

/// Regression caught: the immediate tarpit answer is logged as a deny, or loses
/// `Retry-After`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tarpit_answers_at_once_and_logs_tarpit() {
    let up = app().await;
    let extra = format!(
        "{TRACK}{}",
        limit(
            "http_req_rate",
            1,
            r#"{ tarpit = { status = 429, delay = "10s" } }"#
        )
    );
    // No tarpit permits: the answer is immediate (the hold itself is in tarpit.rs).
    let global = format!("{PER_IP}\n[global.limits]\nmax_tarpit = 0\n");
    let anvil = start(&config(up.addr, "5s", &global, &extra)).await;
    assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    let r = anvil.roundtrip(&get("/", "")).await;
    assert_eq!(r.status, 429);
    assert_eq!(r.header("retry-after").as_deref(), Some("60"));
    let lines = anvil.log.lines(2).await;
    // Select by content: the two lines can be recorded in either order.
    let tarpits: Vec<_> = lines.iter().filter(|l| l["outcome"] == "tarpit").collect();
    assert_eq!(tarpits.len(), 1);
    assert_eq!(tarpits[0]["limited"], "per_ip.http_req_rate");
}

/// Regression caught: an exempt client is tracked and limited anyway.
/// Break used to prove it: make the `src_ip` list match never match.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn exempt_list_not_limited() {
    let up = app().await;
    let dir = tempfile::tempdir().unwrap();
    let exempt = list(&dir, "exempt.txt", "127.0.0.1/32\n");
    let global = format!("{PER_IP}\n[lists.exempt]\nfile = \"{exempt}\"\nkind = \"cidr\"\n");
    let extra = format!(
        "\n[[listeners.rules]]\nmatch = {{ src_ip = \"@exempt\" }}\nthen = [{{ site = \"app\" }}]\n{TRACK}{}",
        limit("http_req_rate", 1, "{ deny = 429 }")
    );
    let anvil = start(&config(up.addr, "5s", &global, &extra)).await;
    for i in 0..5 {
        let r = anvil.roundtrip(&get("/", "")).await;
        assert_eq!(r.status, 200, "request {}", i + 1);
    }
    assert_eq!(anvil.reload.stick_len_for_tests("per_ip"), Some(0));
}

/// Regression caught: the key is taken from the peer (the trusted proxy), so every
/// visitor behind it shares one count and one visitor's traffic limits the others.
/// Break used to prove it: build the `src_ip` key from the peer address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn real_ip_is_the_key_after_set_real_ip() {
    let up = app().await;
    let dir = tempfile::tempdir().unwrap();
    let proxies = list(&dir, "proxies.txt", "127.0.0.1/32\n");
    let global = format!(
        "{PER_IP}\n[lists.proxies]\nfile = \"{proxies}\"\nkind = \"cidr\"\n\
         [trusted_proxies.proxies]\nlist = \"proxies\"\nheader = \"X-Real\"\n"
    );
    let extra = format!(
        "\n[[listeners.rules]]\nmatch = {{ src_ip = \"@proxies\" }}\nthen = [{{ set_real_ip = \"proxies\" }}]\n{TRACK}{}",
        limit("http_req_rate", 3, "{ deny = 429 }")
    );
    let anvil = start(&config(up.addr, "5s", &global, &extra)).await;
    let (a, b) = ("X-Real: 203.0.113.1\r\n", "X-Real: 203.0.113.2\r\n");
    for i in 0..3 {
        let r = anvil.roundtrip(&get("/", a)).await;
        assert_eq!(r.status, 200, "visitor a request {}", i + 1);
    }
    for i in 0..3 {
        let r = anvil.roundtrip(&get("/", b)).await;
        assert_eq!(r.status, 200, "visitor b request {}", i + 1);
    }
    assert_eq!(anvil.roundtrip(&get("/", a)).await.status, 429);
    assert_eq!(anvil.roundtrip(&get("/", b)).await.status, 429);
    assert_eq!(anvil.reload.stick_len_for_tests("per_ip"), Some(2));
    assert_eq!(
        anvil
            .reload
            .stick_read_for_tests("per_ip", &loopback(), Counter::ReqRate),
        0,
        "the proxy address was counted"
    );
}

/// Regression caught: behind a proxy that appends to the header, a client that sends
/// its own is not counted under the address the proxy saw, or the log does not say that
/// a header named no address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_behind_an_appending_proxy_is_counted_as_itself() {
    let up = app().await;
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let proxies = list(&dir, "proxies.txt", "127.0.0.1/32\n");
    let global = format!(
        "{PER_IP}\n[lists.proxies]\nfile = \"{proxies}\"\nkind = \"cidr\"\n\
         [trusted_proxies.proxies]\nlist = \"proxies\"\nheader = \"X-Forwarded-For\"\n"
    );
    let extra = format!(
        "\n[[listeners.rules]]\nthen = [{{ set_real_ip = \"proxies\" }}]\n{TRACK}{}",
        limit("http_req_rate", 3, "{ deny = 429 }")
    );
    let anvil = start(&config(up.addr, "5s", &global, &extra)).await;
    // The client sends a different address each time; the proxy appends the real one,
    // to the same line or as its own.
    let sent = [
        "X-Forwarded-For: 198.51.100.1, 203.0.113.5\r\n",
        "X-Forwarded-For: 198.51.100.2\r\nX-Forwarded-For: 203.0.113.5\r\n",
        "X-Forwarded-For: unknown, 203.0.113.5\r\n",
        "X-Forwarded-For: 198.51.100.4, 203.0.113.5\r\n",
    ];
    for (i, header) in sent.into_iter().enumerate() {
        let r = anvil.roundtrip(&get("/", header)).await;
        assert_eq!(r.status, if i < 3 { 200 } else { 429 }, "request {}", i + 1);
    }
    // Another client behind the same proxy has its own count.
    let other = get("/", "X-Forwarded-For: 203.0.113.6\r\n");
    assert_eq!(anvil.roundtrip(&other).await.status, 200);
    let unusable = get("/unusable", "X-Forwarded-For: unknown\r\n");
    assert_eq!(anvil.roundtrip(&unusable).await.status, 200);
    let lines = anvil.log.lines(6).await;
    assert_eq!(lines.len(), 6);
    for l in &lines {
        if l["path"] == "/unusable" {
            assert_eq!(l["real_ip_unusable"], true, "{l}");
            assert_eq!(l["client_ip"], "127.0.0.1", "{l}");
        } else {
            assert!(l.get("real_ip_unusable").is_none(), "{l}");
            let ip = l["client_ip"].as_str().unwrap();
            assert!(ip == "203.0.113.5" || ip == "203.0.113.6", "{l}");
        }
    }
}

/// Regression caught: a site rule's track or limit applies to every method, or a site
/// phase decision is not applied at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_limit_on_post_only() {
    let up = app().await;
    let global = r#"
[stick_tables.posts]
key = "src_ip"
store = ["http_req_rate(1m)"]
size = 100
expire = "1m"
"#;
    let extra = r#"
[[sites.app.rules]]
match = { method = "POST" }
then = [{ track = "posts" }]
[[sites.app.rules]]
match = { all = [{ method = "POST" }, { rate = { table = "posts", counter = "http_req_rate", above = 2 } }] }
then = [{ deny = 429 }]
"#;
    let anvil = start(&config(up.addr, "5s", global, extra)).await;
    let post = "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    for i in 0..5 {
        assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200, "get {i}");
    }
    assert_eq!(anvil.roundtrip(post).await.status, 200);
    assert_eq!(anvil.roundtrip(post).await.status, 200);
    let r = anvil.roundtrip(post).await;
    assert_eq!(r.status, 429);
    assert_eq!(r.header("retry-after").as_deref(), Some("60"));
    assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    assert_eq!(
        anvil
            .reload
            .stick_read_for_tests("posts", &loopback(), Counter::ReqRate),
        3
    );
}

/// Regression caught: a request-rate limit's own 429s count as errors, so an error
/// limit trips on traffic that never failed (a limit feeding itself).
/// Break used to prove it: count `http_err_rate` on the limit's own 429.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn own_429_not_an_error() {
    let up = app().await;
    let extra = format!(
        "{TRACK}{}{}",
        limit("http_err_rate", 1, "{ deny = 403 }"),
        limit("http_req_rate", 2, "{ deny = 429 }")
    );
    let anvil = start(&config(up.addr, "5s", PER_IP, &extra)).await;
    assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    for i in 0..4 {
        let r = anvil.roundtrip(&get("/", "")).await;
        assert_eq!(r.status, 429, "limited request {}", i + 1);
    }
    // Errors are counted just after the head is written: let a wrong count land.
    tokio::time::sleep(SETTLE).await;
    assert_eq!(read_err(&anvil), 0);
}

/// Regression caught: upstream 5xx answers are not counted, so an error limit never
/// trips; or the count happens before the status is known.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_5xx_counts_as_error() {
    let up = app().await;
    let extra = format!("{TRACK}{}", limit("http_err_rate", 2, "{ deny = 429 }"));
    let anvil = start(&config(up.addr, "5s", PER_IP, &extra)).await;
    for i in 0..3 {
        let r = anvil.roundtrip(&get("/boom", "")).await;
        assert_eq!(r.status, 500, "request {}", i + 1);
    }
    // The count lands just after the client sees the answer: wait for it.
    assert!(
        within(WAIT, || read_err(&anvil) == 3).await,
        "errors not counted"
    );
    let r = anvil.roundtrip(&get("/", "")).await;
    assert_eq!(r.status, 429);
    let lines = anvil.log.lines(4).await;
    let limited = lines
        .iter()
        .filter(|l| l["limited"] == "per_ip.http_err_rate")
        .count();
    assert_eq!(limited, 1);
}

/// Waits until `f` holds, at most `d`.
/// Time for a wrong late count to land before a "stays zero" assertion.
const SETTLE: Duration = Duration::from_millis(100);

async fn within(d: Duration, mut f: impl FnMut() -> bool) -> bool {
    let deadline = tokio::time::Instant::now() + d;
    while tokio::time::Instant::now() < deadline {
        if f() {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    f()
}

fn read_err(anvil: &Anvil) -> u64 {
    anvil
        .reload
        .stick_read_for_tests("per_ip", &loopback(), Counter::ErrRate)
}

/// Regression caught: HTTP/1 counts an error only once the whole body is written, so a
/// client that holds a slow error response open is not counted until it ends.
/// Break used to prove it: count only at the end of the request (no count at the head).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_error_counted_when_head_written() {
    let up = app().await;
    let anvil = start(&config(up.addr, "10s", PER_IP, TRACK)).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(get("/slow", "").as_bytes())
        .await
        .unwrap();
    let head = c.read_head().await.unwrap();
    assert!(head.starts_with("HTTP/1.1 500"), "not the slow 500");
    // The body is still open (its rest comes after `SLOW`), yet the error is counted.
    assert!(
        within(SLOW / 2, || read_err(&anvil) == 1).await,
        "the error was not counted at the head"
    );
}

/// Regression caught: a request the client abandoned before any answer counts as an
/// error (a status is assumed where none was sent).
/// Break used to prove it: count a request with no status as a 500.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_gone_before_answer_counts_nothing() {
    let up = app().await;
    let anvil = start(&config(up.addr, "5s", PER_IP, TRACK)).await;
    let mut c = anvil.connect().await;
    // The upstream waits for the whole body, which never comes: no answer is ever sent.
    c.stream
        .write_all(b"POST /boom HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nab")
        .await
        .unwrap();
    drop(c);
    let lines = anvil.log.lines(1).await;
    assert_eq!(lines.len(), 1);
    assert!(lines[0]["status"].is_null(), "an answer was logged");
    assert_eq!(
        anvil
            .reload
            .stick_read_for_tests("per_ip", &loopback(), Counter::ReqRate),
        1
    );
    tokio::time::sleep(SETTLE).await;
    assert_eq!(read_err(&anvil), 0);
}

/// Regression caught: a 4xx that no limit produced (a plain deny) is not counted, so an
/// error limit misses clients probing forbidden paths.
/// Break used to prove it: treat every deny as a limit's own answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn plain_deny_counts_as_error() {
    let up = app().await;
    let extra = format!(
        "{TRACK}\n[[listeners.rules]]\nmatch = {{ path = \"/nope\" }}\nthen = [{{ deny = 403 }}]\n"
    );
    let anvil = start(&config(up.addr, "5s", PER_IP, &extra)).await;
    for _ in 0..2 {
        assert_eq!(anvil.roundtrip(&get("/nope", "")).await.status, 403);
    }
    assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    assert!(
        within(WAIT, || read_err(&anvil) == 2).await,
        "plain denies not counted as errors"
    );
    // The 200 must not add one.
    tokio::time::sleep(SETTLE).await;
    assert_eq!(read_err(&anvil), 2);
}

/// Regression caught: an `inc_gpc` (not a `track`) opens `conn_cur` or registers the
/// request for `http_err_rate` (ruling P9).
/// Breaks used to prove it: open `conn_cur` on a gpc track; register it for errors.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gpc_track_opens_no_conn_and_counts_no_error() {
    let up = app().await;
    let global = r#"
[stick_tables.g]
key = "src_ip"
store = ["gpc(1)", "http_err_rate(1m)", "conn_cur"]
size = 10
expire = "1m"
"#;
    let extra = "\n[[listeners.rules]]\nthen = [{ inc_gpc = { table = \"g\", index = 0 } }]\n";
    let anvil = start(&config(up.addr, "5s", global, extra)).await;
    let read = |c: Counter| anvil.reload.stick_read_for_tests("g", &loopback(), c);
    let mut c = anvil.connect().await;
    for _ in 0..2 {
        c.stream
            .write_all(b"GET /boom HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_response(&mut c, false).await.unwrap().status, 500);
    }
    // The connection is still open.
    assert_eq!(read(Counter::Gpc(0)), 2);
    assert_eq!(read(Counter::ConnCur), 0, "inc_gpc opened conn_cur");
    tokio::time::sleep(SETTLE).await;
    assert_eq!(read(Counter::ErrRate), 0, "inc_gpc counted an error");
}

/// An h2 client connection (SNI a.test) and the task driving it.
async fn h2_connect(
    anvil: &Anvil,
    ca: &Ca,
) -> (
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
) {
    let c = tls_connect(anvil.addr, ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    (send, tokio::spawn(conn))
}

async fn h2_get(send: &h2::client::SendRequest<Bytes>) -> u16 {
    h2_req(send, "/").await.0
}

/// An h2 GET of `path`: its status and `Retry-After`.
async fn h2_req(send: &h2::client::SendRequest<Bytes>, path: &str) -> (u16, Option<String>) {
    let req = Request::builder()
        .uri(format!("https://a.test{path}"))
        .body(())
        .unwrap();
    let mut send = send.clone().ready().await.unwrap();
    let (resp, _) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    let status = resp.status().as_u16();
    let retry = resp
        .headers()
        .get("retry-after")
        .map(|v| v.to_str().unwrap().to_owned());
    let mut body = resp.into_body();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.unwrap() {
        chunk.unwrap();
    }
    (status, retry)
}

/// An h2 (TLS, `a.test`) server for `up` with `PER_IP` and the listener rules `extra`.
async fn start_h2(up: &Upstream, extra: &str) -> (Anvil, Ca, tempfile::TempDir) {
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let global = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n{PER_IP}",
        certs.display()
    );
    // One client holds more requests than the default share (live limit / 8): the 0.5.0 limits.
    let cfg = config(up.addr, "5s", &global, extra)
        .replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
        .replace(
            "timeout = \"5s\"",
            "timeout = \"5s\"\nadaptive_limit = false",
        );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let anvil = start_with_tls(&cfg, access, log, Some(server_tls(&certs, Some("a")))).await;
    (anvil, ca, dir)
}

/// Regression caught: HTTP/2 never counts errors, or its limit answer lacks
/// `Retry-After`, or its log line lacks `limited` (h2 has its own code for each).
/// Breaks used to prove it: drop the h2 error count in `respond`; drop `log.limited`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_errors_limit_and_log() {
    let up = app().await;
    let extra = format!("{TRACK}{}", limit("http_err_rate", 2, "{ deny = 429 }"));
    let (anvil, ca, _dir) = start_h2(&up, &extra).await;
    let (send, _task) = h2_connect(&anvil, &ca).await;
    for i in 0..3 {
        assert_eq!(h2_req(&send, "/boom").await.0, 500, "request {}", i + 1);
    }
    assert!(
        within(WAIT, || read_err(&anvil) == 3).await,
        "errors not counted"
    );
    let (status, retry) = h2_req(&send, "/").await;
    assert_eq!(status, 429);
    assert_eq!(retry.as_deref(), Some("60"));
    let lines = anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4);
    let limited: Vec<_> = lines
        .iter()
        .filter(|l| l["limited"] == "per_ip.http_err_rate")
        .collect();
    assert_eq!(limited.len(), 1);
    assert_eq!(limited[0]["proto"], "h2");
}

/// Regression caught: `conn_cur` raised once per request or per stream (an h2 client
/// with 10 streams counts 10), or never lowered when the connection closes.
/// Break used to prove it: open `conn_cur` per request instead of once per connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conn_cur_one_per_connection_h1_and_h2() {
    let conn = |anvil: &Anvil| {
        anvil
            .reload
            .stick_read_for_tests("per_ip", &loopback(), Counter::ConnCur)
    };
    // HTTP/1: three requests on one keep-alive connection count 1; a second connection 2.
    let up = app().await;
    let anvil = start(&config(up.addr, "5s", PER_IP, TRACK)).await;
    let mut c1 = anvil.connect().await;
    for _ in 0..3 {
        c1.stream
            .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .unwrap();
        assert_eq!(read_response(&mut c1, false).await.unwrap().status, 200);
    }
    assert_eq!(conn(&anvil), 1, "one keep-alive connection");
    let mut c2 = anvil.connect().await;
    c2.stream
        .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    assert_eq!(read_response(&mut c2, false).await.unwrap().status, 200);
    assert_eq!(conn(&anvil), 2, "two connections");
    drop(c1);
    drop(c2);
    assert!(
        eventually(|| conn(&anvil) == 0).await,
        "h1 conn_cur not lowered"
    );

    // HTTP/2: ten concurrent streams on one connection count 1.
    let (anvil, ca, _dir) = start_h2(&up, TRACK).await;
    let (send, task) = h2_connect(&anvil, &ca).await;
    let mut streams = tokio::task::JoinSet::new();
    for _ in 0..10 {
        let send = send.clone();
        streams.spawn(async move { h2_get(&send).await });
    }
    while let Some(s) = streams.join_next().await {
        assert_eq!(s.unwrap(), 200);
    }
    assert_eq!(
        anvil
            .reload
            .stick_read_for_tests("per_ip", &loopback(), Counter::ReqRate),
        10
    );
    assert_eq!(conn(&anvil), 1, "ten streams on one h2 connection");
    drop(send);
    task.abort();
    let _ = task.await;
    assert!(
        eventually(|| conn(&anvil) == 0).await,
        "h2 conn_cur not lowered"
    );
}

/// Rewrites the server's config file and reloads it.
async fn reload(anvil: &Anvil, cfg: &str) {
    std::fs::write(&anvil.config_path, cfg).unwrap();
    anvil.reload.reload().await.unwrap();
}

/// Regression caught: a reload drops every table, so any reload resets every limit.
/// Break used to prove it: build every table anew on reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn counts_survive_reload_unchanged_table() {
    let up = app().await;
    let extra = format!("{TRACK}{}", limit("http_req_rate", 3, "{ deny = 429 }"));
    let anvil = start(&config(up.addr, "5s", PER_IP, &extra)).await;
    for _ in 0..3 {
        assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    }
    // Same identity; a new expire and another upstream timeout.
    let next = config(
        up.addr,
        "6s",
        &PER_IP.replace("expire = \"2m\"", "expire = \"3m\""),
        &extra,
    );
    reload(&anvil, &next).await;
    assert_eq!(
        anvil
            .reload
            .stick_read_for_tests("per_ip", &loopback(), Counter::ReqRate),
        3
    );
    assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 429);
}

/// Regression caught: a table whose identity changed keeps its old entries, counted
/// under rules they were not made for.
/// Break used to prove it: keep every table whose name is unchanged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn changed_table_starts_empty() {
    let up = app().await;
    let extra = format!("{TRACK}{}", limit("http_req_rate", 3, "{ deny = 429 }"));
    let anvil = start(&config(up.addr, "5s", PER_IP, &extra)).await;
    for _ in 0..3 {
        assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    }
    let next = config(
        up.addr,
        "5s",
        &PER_IP.replace("size = 1000", "size = 2000"),
        &extra,
    );
    reload(&anvil, &next).await;
    assert_eq!(anvil.reload.stick_len_for_tests("per_ip"), Some(0));
    assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    assert_eq!(
        anvil
            .reload
            .stick_read_for_tests("per_ip", &loopback(), Counter::ReqRate),
        1
    );
}

/// Regression caught: evaluating with the server's view creates or raises entries, so
/// an `explain` (or any read) counts as traffic.
/// Break used to prove it: make the view track the key it reads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explain_does_not_track() {
    let up = app().await;
    let extra = format!(
        "{TRACK}{}\n[[listeners.rules]]\nthen = [{{ inc_gpc = {{ table = \"g\", index = 0 }} }}]\n",
        limit("http_req_rate", 3, "{ deny = 429 }")
    );
    let global = format!(
        "{PER_IP}\n[stick_tables.g]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\", \"gpc(1)\"]\nsize = 10\nexpire = \"1m\"\n"
    );
    let anvil = start(&config(up.addr, "5s", &global, &extra)).await;
    for _ in 0..2 {
        assert_eq!(anvil.roundtrip(&get("/", "")).await.status, 200);
    }
    let read = |t: &str, c: Counter| anvil.reload.stick_read_for_tests(t, &loopback(), c);
    let before = (
        anvil.reload.stick_len_for_tests("per_ip"),
        anvil.reload.stick_len_for_tests("g"),
        read("per_ip", Counter::ReqRate),
        read("g", Counter::Gpc(0)),
    );
    assert_eq!(before, (Some(1), Some(1), 2, 2));
    let host = Host::parse("a.test").unwrap();
    let path = NormalizedPath::parse("/").unwrap();
    let headers = HeaderMap::new();
    for peer in ["127.0.0.1", "198.51.100.9"] {
        for _ in 0..5 {
            let facts = RequestFacts {
                method: &Method::GET,
                host: &host,
                path: &path,
                query: None,
                headers: &headers,
                peer_ip: peer.parse().unwrap(),
            };
            let (decision, trace) = anvil.reload.explain_for_tests("http", &facts);
            // The trace is not printed: it may name the client address.
            let _ = trace;
            assert_eq!(decision.tracks.len(), 2, "explain lost a track");
        }
    }
    let after = (
        anvil.reload.stick_len_for_tests("per_ip"),
        anvil.reload.stick_len_for_tests("g"),
        read("per_ip", Counter::ReqRate),
        read("g", Counter::Gpc(0)),
    );
    assert_eq!(after, before, "explain changed the live tables");
}

/// Regression caught: a key (the client address or a header value) is written into a new
/// access log field.
/// Break used to prove it: append the client IP to `limited`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keys_not_logged() {
    const IP: &str = "203.0.113.77";
    const API_KEY: &str = "k7f3a9c2e8d1secretvalue";
    let up = app().await;
    let dir = tempfile::tempdir().unwrap();
    let proxies = list(&dir, "proxies.txt", "127.0.0.1/32\n");
    let global = format!(
        "{PER_IP}\n[stick_tables.by_key]\nkey = {{ header = \"X-Api-Key\" }}\n\
         store = [\"http_req_rate(1m)\", \"gpc(1)\"]\nsize = 10\nexpire = \"1m\"\n\
         [lists.proxies]\nfile = \"{proxies}\"\nkind = \"cidr\"\n\
         [trusted_proxies.proxies]\nlist = \"proxies\"\nheader = \"X-Real\"\n\
         [global.limits]\nmax_tarpit = 0\n"
    );
    let extra = r#"
[[listeners.rules]]
match = { src_ip = "@proxies" }
then = [{ set_real_ip = "proxies" }]
[[listeners.rules]]
then = [{ track = "per_ip" }, { track = "by_key" }, { inc_gpc = { table = "by_key", index = 0 } }]
[[listeners.rules]]
match = { rate = { table = "by_key", counter = "gpc[0]", above = 3 } }
then = [{ tarpit = { status = 429, delay = "5s" } }]
[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 2 } }
then = [{ deny = 429 }]
"#;
    let anvil = start(&config(up.addr, "5s", &global, extra)).await;
    let hdrs = format!("X-Real: {IP}\r\nX-Api-Key: {API_KEY}\r\n");
    let mut statuses = Vec::new();
    for _ in 0..5 {
        statuses.push(anvil.roundtrip(&get("/", &hdrs)).await.status);
    }
    assert_eq!(statuses, [200, 200, 429, 429, 429]);
    let lines = anvil.log.lines(5).await;
    assert_eq!(lines.len(), 5);
    let mut seen = Vec::new();
    for line in &lines {
        // The new fields: `limited`, and the `outcome` values.
        let limited = &line["limited"];
        let outcome = line["outcome"].as_str().unwrap_or_default();
        for field in [limited.to_string(), outcome.to_string()] {
            assert!(!field.contains(IP), "a client IP is in a new log field");
            assert!(
                !field.contains(API_KEY),
                "a header key is in a new log field"
            );
            assert!(
                !field.contains("113"),
                "part of a client IP is in a new log field"
            );
        }
        if let Some(l) = limited.as_str() {
            assert!(
                ["per_ip.http_req_rate", "by_key.gpc[0]"].contains(&l),
                "limited is not <table>.<counter>"
            );
            seen.push(l.to_owned());
        }
        // A header value never appears anywhere in the line.
        assert!(
            !line.to_string().contains(API_KEY),
            "a header key is in the access log"
        );
    }
    // Log lines are recorded after each answer is written, so a closed
    // connection's line can land after the next request's line: compare
    // the labels and outcomes without relying on their order.
    seen.sort();
    assert_eq!(
        seen,
        ["by_key.gpc[0]", "by_key.gpc[0]", "per_ip.http_req_rate"]
    );
    let tarpits = lines.iter().filter(|l| l["outcome"] == "tarpit").count();
    assert_eq!(tarpits, 2);
}
