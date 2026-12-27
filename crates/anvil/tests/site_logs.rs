//! Per-site access log files end to end, in process: which lines go to a site's file and
//! which stay on stdout, what `skip` leaves out, what never reaches a file, that a file
//! nobody drains holds no request, and what `reopen-logs` does after a rotation. Each
//! test gets a log directory of its own, made as an operator makes it (dedicated, mode
//! 0750).

mod common;

use anvil::{AccessLog, ListenerSpec, OpenedLogs, ReloadHandle, serve};
use anvil_policy::Policy;
use bytes::Bytes;
use common::*;
use http::Request;
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

/// A log directory: resolved, not beneath a hidden directory, mode 0750. The first value
/// keeps it.
fn log_dir() -> (tempfile::TempDir, PathBuf) {
    let tmp = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let logs = std::fs::canonicalize(tmp.path()).unwrap().join("logs");
    std::fs::create_dir(&logs).unwrap();
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750)).unwrap();
    (tmp, logs)
}

/// Sites `a` (file `a.log`, skips `/healthz`, denies `/healthz/blocked` with a 204),
/// `down` (file `down.log`, skips `/healthz`, its upstream is `down`) and `plain` (no
/// file), on listener `http`: `a` is the default site, `down.test` and `plain.test` name
/// the others, and the listener itself denies `/listener-deny`.
fn sites(up: SocketAddr, down: SocketAddr, logs: &Path) -> String {
    format!(
        r#"
[upstreams.app]
servers = ["{up}"]
timeout = "5s"

[upstreams.gone]
servers = ["{down}"]
timeout = "5s"

[sites.a]
upstream = "app"
access_log = {{ file = "{a}", skip = [{{ path_prefix = "/healthz" }}] }}

[[sites.a.rules]]
match = {{ path = {{ prefix = "/healthz/blocked" }} }}
then = [{{ deny = 204 }}]

[sites.down]
upstream = "gone"
access_log = {{ file = "{d}", skip = [{{ path_prefix = "/healthz" }}] }}

[sites.plain]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "a"

[[listeners.rules]]
match = {{ path = "/listener-deny" }}
then = [{{ deny = 403 }}]

[[listeners.rules]]
match = {{ host = "down.test" }}
then = [{{ site = "down" }}]

[[listeners.rules]]
match = {{ host = "plain.test" }}
then = [{{ site = "plain" }}]
"#,
        a = logs.join("a.log").display(),
        d = logs.join("down.log").display(),
    )
}

/// What `path` holds; empty when it does not exist.
fn text_of(path: &Path) -> String {
    match std::fs::read(path) {
        Ok(bytes) => String::from_utf8(bytes).unwrap(),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => String::new(),
        Err(e) => panic!("{}: {e}", path.display()),
    }
}

/// Every line of `path`, parsed.
fn parsed(path: &Path) -> Vec<serde_json::Value> {
    text_of(path)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{l:?}: {e}")))
        .collect()
}

/// Waits until `path` holds at least `n` lines (at most `WAIT`), then parses every line.
async fn file_lines(path: &Path, n: usize) -> Vec<serde_json::Value> {
    let deadline = tokio::time::Instant::now() + WAIT;
    loop {
        if text_of(path).lines().count() >= n || tokio::time::Instant::now() >= deadline {
            return parsed(path);
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Waits until every line queued so far, for stdout and for every file, was written.
async fn settle(anvil: &Anvil) {
    let (reload, access) = (anvil.reload.clone(), anvil.access.clone());
    tokio::task::spawn_blocking(move || {
        reload.flush_site_logs_for_tests();
        access.flush_for_tests();
    })
    .await
    .unwrap();
}

/// Sends `request` (which asks for the connection to close) and reads the answer and then
/// the close. The request's line is queued before the server closes, so after this and
/// `settle` it is written, wherever it goes.
async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(c: &mut Reader<S>, request: &str) -> u16 {
    c.stream.write_all(request.as_bytes()).await.unwrap();
    c.stream.flush().await.unwrap();
    let status = read_response(c, false).await.expect("a response").status;
    let (_, closed) = c.read_until_close().await;
    assert!(closed, "the connection stayed open after {request:?}");
    status
}

fn request(host: &str, path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n")
}

/// One `GET` on a connection of its own, read to the close.
async fn get(anvil: &Anvil, host: &str, path: &str) -> u16 {
    exchange(&mut anvil.connect().await, &request(host, path)).await
}

/// The same server over TLS, with a certificate for `a.test` only.
struct Tls {
    anvil: Anvil,
    ca: Ca,
    _certs: tempfile::TempDir,
}

async fn start_tls(config: &str) -> Tls {
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let config = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}",
        certs.display(),
        config.replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
    );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = server_tls(&certs, Some("a"));
    Tls {
        anvil: start_with_tls(&config, access, log, Some(tls)).await,
        ca,
        _certs: dir,
    }
}

impl Tls {
    /// An HTTP/1 connection with SNI `a.test`.
    async fn h1(&self) -> Reader<tokio_rustls::client::TlsStream<tokio::net::TcpStream>> {
        tls_connect(self.anvil.addr, self.ca.client_config(&[]), "a.test")
            .await
            .unwrap()
    }

    /// One HTTP/2 request for `a.test` on a connection of its own; the status.
    async fn h2(&self, path: &str, headers: &[(&str, &str)]) -> u16 {
        let c = tls_connect(self.anvil.addr, self.ca.client_config(&[b"h2"]), "a.test")
            .await
            .unwrap();
        let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
        let conn = tokio::spawn(conn);
        let mut b = Request::builder()
            .method("GET")
            .uri(format!("https://a.test{path}"));
        for (name, value) in headers {
            b = b.header(*name, *value);
        }
        let mut send: h2::client::SendRequest<Bytes> = send.ready().await.unwrap();
        let (response, _) = send.send_request(b.body(()).unwrap(), true).unwrap();
        let response = tokio::time::timeout(WAIT, response)
            .await
            .expect("a response")
            .unwrap();
        let (parts, mut body) = response.into_parts();
        while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.expect("body") {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
        }
        drop(send);
        conn.abort();
        parts.status.as_u16()
    }
}

/// The keys of an ordinary line, in the order they are written: the "Log fields" table of
/// docs/running.md, and nothing that names the site or says a line could be skipped.
const KEYS: [&str; 18] = [
    "ts",
    "listener",
    "peer_ip",
    "proto",
    "client_ip",
    "method",
    "host",
    "path",
    "status",
    "bytes",
    "outcome",
    "upstream",
    "term",
    "dur_ms",
    "upstream_ms",
    "x402",
    "payer",
    "limited",
];

fn keys(line: &serde_json::Value) -> Vec<&str> {
    line.as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect()
}

/// Regression that fails it: a site with `access_log.file` still logs to stdout, to both
/// places, or with a changed line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_line_goes_to_its_file_not_stdout() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    assert_eq!(get(&anvil, "a.test", "/x?q=1").await, 200);
    settle(&anvil).await;
    let lines = parsed(&logs.join("a.log"));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = &lines[0];
    assert_eq!(line["host"], "a.test");
    assert_eq!(line["path"], "/x");
    assert_eq!(line["status"], 200);
    assert_eq!(line["outcome"], "proxy");
    assert_eq!(line["upstream"], "app");
    assert_eq!(line["proto"], "http/1.1");
    assert_eq!(line["listener"], "http");
    // serde_json keeps an object's keys sorted, so the order is checked on the text.
    let text = text_of(&logs.join("a.log"));
    let mut at = 0;
    for key in KEYS {
        let found = text[at..]
            .find(&format!("\"{key}\":"))
            .unwrap_or_else(|| panic!("{key} is missing or out of order: {text}"));
        at += found;
    }
    let mut sorted = KEYS.to_vec();
    sorted.sort_unstable();
    assert_eq!(keys(line), sorted);
    assert_eq!(anvil.log.text(), "", "the line also went to stdout");
    // The file is the one the start made: mode 0640 at most, never wider.
    let mode = std::fs::metadata(logs.join("a.log")).unwrap().permissions();
    assert_eq!(mode.mode() & 0o7777 & !0o640, 0, "{:o}", mode.mode());
}

/// Regression that fails it: a site without `file` loses its lines, or they land in
/// another site's file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_without_file_stays_on_stdout() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    assert_eq!(get(&anvil, "plain.test", "/y").await, 200);
    settle(&anvil).await;
    let lines = anvil.log.lines(1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["host"], "plain.test");
    assert_eq!(lines[0]["path"], "/y");
    assert_eq!(lines[0]["status"], 200);
    assert_eq!(keys(&lines[0]).len(), KEYS.len());
    assert_eq!(text_of(&logs.join("a.log")), "");
    assert_eq!(text_of(&logs.join("down.log")), "");
}

/// Regression that fails it: an answer no site gave (a listener rule's deny, a request
/// head anvil refused, a host the certificate does not cover) is written to the default
/// site's file, or to none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn listener_level_answers_stay_on_stdout() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    assert_eq!(get(&anvil, "a.test", "/listener-deny").await, 403);
    let bad = "GET / HTTP/1.1\r\nHost: a.test\r\nNo Colon Here\r\n\r\n";
    assert_eq!(exchange(&mut anvil.connect().await, bad).await, 400);
    settle(&anvil).await;
    let lines = anvil.log.lines(2).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[0]["status"], 403);
    assert_eq!(lines[0]["outcome"], "deny");
    assert_eq!(lines[0]["path"], "/listener-deny");
    assert_eq!(lines[1]["status"], 400);
    assert_eq!(lines[1]["term"], "bad_request");
    assert_eq!(text_of(&logs.join("a.log")), "");

    // A host the connection's certificate does not cover, then one it does.
    let (_tmp, logs) = log_dir();
    let tls = start_tls(&sites(up.addr, closed_port().await, &logs)).await;
    assert_eq!(
        exchange(&mut tls.h1().await, &request("plain.test", "/m")).await,
        421
    );
    assert_eq!(
        exchange(&mut tls.h1().await, &request("a.test", "/served")).await,
        200
    );
    settle(&tls.anvil).await;
    let lines = tls.anvil.log.lines(1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["status"], 421);
    assert_eq!(lines[0]["host"], "plain.test");
    let lines = parsed(&logs.join("a.log"));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["path"], "/served");
}

/// I9, N4. Regression that fails it: `skip` hides a line that states an error or a denial
/// (a 503 from a down upstream, a rule's `deny 204`), or a skipped line still goes to
/// stdout, or a path beside the prefix is skipped too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skip_drops_only_what_skip_when_states() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    // Answered 200 by the upstream: written nowhere.
    assert_eq!(get(&anvil, "a.test", "/healthz").await, 200);
    assert_eq!(get(&anvil, "a.test", "/healthz/deep?x=1").await, 200);
    settle(&anvil).await;
    assert_eq!(up.seen().len(), 2, "the skipped requests were not served");
    assert_eq!(text_of(&logs.join("a.log")), "");
    assert_eq!(anvil.log.text(), "");
    // The same path, answered with an error by a site whose upstream is down: written.
    let status = get(&anvil, "down.test", "/healthz").await;
    assert!(status >= 500, "{status}");
    // A rule's plain `deny 204` beneath the prefix, with no `rate` match: written.
    assert_eq!(get(&anvil, "a.test", "/healthz/blocked").await, 204);
    // A path that is not beneath the prefix: written.
    assert_eq!(get(&anvil, "a.test", "/health").await, 200);
    settle(&anvil).await;
    let down = parsed(&logs.join("down.log"));
    assert_eq!(down.len(), 1, "{down:?}");
    assert_eq!(down[0]["path"], "/healthz");
    assert_eq!(down[0]["status"], status);
    assert_ne!(down[0]["term"], "ok");
    let a = parsed(&logs.join("a.log"));
    assert_eq!(a.len(), 2, "{a:?}");
    assert_eq!(a[0]["path"], "/healthz/blocked");
    assert_eq!(a[0]["status"], 204);
    assert_eq!(a[0]["outcome"], "deny");
    assert_eq!(a[0]["limited"], serde_json::Value::Null);
    assert_eq!(a[1]["path"], "/health");
    assert_eq!(anvil.log.text(), "");
}

/// Two sites, `a` (the default) and `b` (`b.test`), that answer by themselves and share
/// the file `shared.log`.
fn shared(logs: &Path) -> String {
    let file = logs.join("shared.log");
    let site = |name: &str| {
        format!(
            "[sites.{name}]\naccess_log = {{ file = \"{}\" }}\n[[sites.{name}.rules]]\n\
             then = [{{ respond = {{ status = 200, body = \"{name}\" }} }}]\n",
            file.display()
        )
    };
    format!(
        "{}{}[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"a\"\n\
         [[listeners.rules]]\nmatch = {{ host = \"b.test\" }}\nthen = [{{ site = \"b\" }}]\n",
        site("a"),
        site("b")
    )
}

/// Review Focus 5. Regression that fails it: two sites naming one file get two writers,
/// whose lines interleave or tear; or a line is lost.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn two_sites_share_one_file() {
    let (_tmp, logs) = log_dir();
    let anvil = start(&shared(&logs)).await;
    // Two rounds of 100 connections: made first, then every request of the round at the
    // same moment. Never more than 100 at once, because connections wait to be accepted
    // while the machine is busy, and a host whose accept queue holds 128 resets the ones
    // beyond it (seen on macOS with 200), which is not what is tested.
    for round in 0..2 {
        let mut conns = Vec::new();
        for _ in 0..100 {
            conns.push(anvil.connect().await);
        }
        let go = std::sync::Arc::new(tokio::sync::Barrier::new(conns.len()));
        let mut tasks = Vec::new();
        for (n, mut c) in conns.into_iter().enumerate() {
            let go = go.clone();
            tasks.push(tokio::spawn(async move {
                let n = round * 100 + n;
                let host = if n % 2 == 0 { "a.test" } else { "b.test" };
                go.wait().await;
                exchange(&mut c, &request(host, &format!("/r/{n}"))).await
            }));
        }
        for task in tasks {
            assert_eq!(task.await.unwrap(), 200);
        }
    }
    settle(&anvil).await;
    // `parsed` fails on a line that is not one whole JSON object.
    let lines = parsed(&logs.join("shared.log"));
    assert_eq!(lines.len(), 200);
    let mut seen: Vec<(String, String)> = lines
        .iter()
        .map(|l| {
            (
                l["path"].as_str().unwrap().to_string(),
                l["host"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    seen.sort();
    let mut want: Vec<(String, String)> = (0..200)
        .map(|n| {
            let host = if n % 2 == 0 { "a.test" } else { "b.test" };
            (format!("/r/{n}"), host.to_string())
        })
        .collect();
    want.sort();
    assert_eq!(seen, want);
    assert_eq!(anvil.log.text(), "");
    assert_eq!(
        std::fs::read_dir(&logs).unwrap().count(),
        1,
        "one file for the two sites"
    );
}

const SECRET_HEADERS: [(&str, &str); 4] = [
    ("authorization", "Bearer s3cr3t-A"),
    ("cookie", "sid=s3cr3t-B"),
    ("x-payment", "s3cr3t-C"),
    ("proxy-authorization", "s3cr3t-D"),
];

/// [security] The spec's verify item. Regression that fails it: a line carries a request
/// header, a query string or any part of one, on a proxied answer, an error or a denial,
/// over HTTP/1 or HTTP/2.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn credential_headers_never_reach_the_file() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let tls = start_tls(&sites(up.addr, closed_port().await, &logs)).await;
    let h1 = |path: &str| {
        format!(
            "GET {path}?token=s3cr3t-E HTTP/1.1\r\nHost: a.test\r\n\
             Authorization: Bearer s3cr3t-A\r\nCookie: sid=s3cr3t-B\r\nX-PAYMENT: s3cr3t-C\r\n\
             Proxy-Authorization: s3cr3t-D\r\nConnection: close\r\n\r\n"
        )
    };
    // Proxied, denied by a site rule, and denied by the listener (stdout).
    assert_eq!(exchange(&mut tls.h1().await, &h1("/pay")).await, 200);
    assert_eq!(
        exchange(&mut tls.h1().await, &h1("/healthz/blocked")).await,
        204
    );
    assert_eq!(
        exchange(&mut tls.h1().await, &h1("/listener-deny")).await,
        403
    );
    assert_eq!(
        tls.h2("/pay2?token=s3cr3t-E", &SECRET_HEADERS).await,
        200,
        "the HTTP/2 request"
    );
    assert_eq!(
        tls.h2("/healthz/blocked?token=s3cr3t-E", &SECRET_HEADERS)
            .await,
        204
    );
    // A request head anvil refuses, carrying the same credentials (stdout).
    let refused = "GET /bad?token=s3cr3t-E HTTP/1.1\r\nHost: a.test\r\n\
                   Authorization: Bearer s3cr3t-A\r\nCookie: sid=s3cr3t-B\r\n\
                   X-PAYMENT: s3cr3t-C\r\nProxy-Authorization: s3cr3t-D\r\nNo Colon Here\r\n\r\n";
    assert_eq!(exchange(&mut tls.h1().await, refused).await, 400);
    // The upstream did get the credentials: the requests really carried them.
    let seen = up.seen();
    assert_eq!(seen.len(), 2, "{}", seen.len());
    assert!(
        seen.iter()
            .all(|r| r.header("authorization").as_deref() == Some("Bearer s3cr3t-A")),
        "a request reached the upstream without its Authorization header"
    );
    let lines = file_lines(&logs.join("a.log"), 4).await;
    settle(&tls.anvil).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    let mut paths: Vec<&str> = lines.iter().map(|l| l["path"].as_str().unwrap()).collect();
    paths.sort_unstable();
    assert_eq!(
        paths,
        ["/healthz/blocked", "/healthz/blocked", "/pay", "/pay2"]
    );
    // Both of stdout's lines first: a search of text still being written proves nothing.
    let stdout = tls.anvil.log.lines(2).await;
    assert_eq!(stdout.len(), 2, "the listener's deny and the refused head");
    for (place, text) in [
        ("the file", text_of(&logs.join("a.log"))),
        ("stdout", tls.anvil.log.text()),
    ] {
        let lower = text.to_ascii_lowercase();
        for banned in ["s3cr3t", "authorization", "cookie", "x-payment", "token"] {
            assert!(!lower.contains(banned), "{place} holds {banned:?}");
        }
        assert!(!text.contains('?'), "{place} holds a query string");
    }
    credentials_stay_out_of_a_tunnel_line().await;
}

/// The same credentials on a request that becomes a tunnel, and in the bytes it carries.
async fn credentials_stay_out_of_a_tunnel_line() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(
        backend.local_addr().unwrap(),
        closed_port().await,
        &logs,
    ))
    .await;
    let upgrade = "GET /ws?token=s3cr3t-E HTTP/1.1\r\nHost: a.test\r\n\
                   Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
                   Sec-WebSocket-Key: s3cr3t-K\r\nSec-WebSocket-Protocol: s3cr3t-P\r\n\
                   Authorization: Bearer s3cr3t-A\r\nCookie: sid=s3cr3t-B\r\n\
                   X-PAYMENT: s3cr3t-C\r\nProxy-Authorization: s3cr3t-D\r\n\r\n";
    let (mut c, mut u) = tunnel_with(&anvil, &backend, upgrade).await;
    c.stream.write_all(b"s3cr3t-payload").await.unwrap();
    let got = tokio::time::timeout(WAIT, u.read_exact(14)).await.unwrap();
    assert_eq!(got.as_deref(), Some(&b"s3cr3t-payload"[..]));
    c.stream.shutdown().await.unwrap();
    assert!(u.closed().await);
    drop(u);
    assert!(c.closed().await);
    let lines = file_lines(&logs.join("a.log"), 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["outcome"], "upgrade");
    assert_eq!(lines[0]["path"], "/ws");
    assert_eq!(lines[0]["bytes_client_to_upstream"], 14);
    let text = text_of(&logs.join("a.log")).to_ascii_lowercase();
    for banned in [
        "s3cr3t",
        "authorization",
        "cookie",
        "x-payment",
        "token",
        "websocket",
        "?",
    ] {
        assert!(!text.contains(banned), "the tunnel's line holds {banned:?}");
    }
    assert_eq!(anvil.log.text(), "");
}

/// [security] Regression that fails it: a client forges a second line, or a field of its
/// own line, through its path: an encoded newline or quote that is decoded before it is
/// written, or a raw quote written without escaping.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encoded_newline_in_a_path_is_one_line() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    let forged = "{\"ts\":\"forged\",\"status\":200}";
    for path in [
        "/a%0Ab".to_string(),
        "/a%0D%0Ab".to_string(),
        "/a%22,%22status%22:200".to_string(),
        "/a\",\"status\":299,\"x\":\"".to_string(),
        format!("/a%0A{}", forged.replace('"', "%22")),
    ] {
        let before = (
            text_of(&logs.join("a.log")).lines().count(),
            anvil.log.text().lines().count(),
        );
        // Refused (400) or served: either way one line, wherever it goes.
        let status = get(&anvil, "a.test", &path).await;
        settle(&anvil).await;
        let file = text_of(&logs.join("a.log"));
        let stdout = anvil.log.text();
        let new: Vec<&str> = file
            .lines()
            .skip(before.0)
            .chain(stdout.lines().skip(before.1))
            .collect();
        assert_eq!(new.len(), 1, "{path:?} made {new:?}");
        let line: serde_json::Value = serde_json::from_str(new[0]).expect("one JSON object");
        assert_eq!(line["status"], status, "{path:?}: {line}");
        assert_eq!(keys(&line).len(), KEYS.len(), "{path:?}: {line}");
        // The path as received, when the head was parsed that far.
        if !line["path"].is_null() {
            assert_eq!(line["path"], path.as_str(), "{line}");
        }
        assert!(!file.contains("forged\",") && !stdout.contains("\"ts\":\"forged\""));
    }
    // At least the encoded quote is served and so reaches the site's file.
    let file = parsed(&logs.join("a.log"));
    assert!(
        file.iter()
            .any(|l| l["path"] == "/a%22,%22status%22:200" && l["status"] == 200),
        "{file:?}"
    );
}

/// Regression that fails it: only the HTTP/1 driver routes its lines; an HTTP/2 stream's
/// line stays on stdout, and its skipped paths are written.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_lines_go_to_the_site_file() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let tls = start_tls(&sites(up.addr, closed_port().await, &logs)).await;
    assert_eq!(tls.h2("/healthz", &[]).await, 200);
    assert_eq!(tls.h2("/h2?q=1", &[]).await, 200);
    assert_eq!(tls.h2("/healthz/blocked", &[]).await, 204);
    let lines = file_lines(&logs.join("a.log"), 2).await;
    settle(&tls.anvil).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    let mut paths: Vec<&str> = lines.iter().map(|l| l["path"].as_str().unwrap()).collect();
    paths.sort_unstable();
    assert_eq!(paths, ["/h2", "/healthz/blocked"]);
    for line in &lines {
        assert_eq!(line["proto"], "h2");
        assert_eq!(line["host"], "a.test");
        assert_eq!(keys(line).len(), KEYS.len());
    }
    assert_eq!(parsed(&logs.join("a.log")).len(), 2);
    assert_eq!(tls.anvil.log.text(), "");
}

/// A writer whose `write` never returns: a disk or a mount that hangs.
struct Stuck;

impl std::io::Write for Stuck {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        loop {
            std::thread::park();
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// The spec's verify item. Regression that fails it: a request waits for room in its
/// site's queue, or a line that found none is lost without being counted, or is moved to
/// stdout instead.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn full_queue_never_blocks_a_request() {
    let (_tmp, logs) = log_dir();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, shared(&logs)).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    // Site `a` writes to an output that never takes a byte, over a queue of one line.
    let reload =
        ReloadHandle::with_site_log_over(&loaded, policy, None, "a", Box::new(Stuck), 1).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let listeners = vec![ListenerSpec {
        name: "http".into(),
        socket,
        tls: None,
        http01: None,
    }];
    let stdout = LogBuf::default();
    let access = AccessLog::new(Box::new(stdout.clone()));
    tokio::spawn(serve(reload.clone(), listeners, access.clone()));
    // On a plain thread: a tokio timer could not fire if the runtime's worker were blocked.
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for _ in 0..50 {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
                .unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            while !got.ends_with(b"\r\n\r\na") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0, "closed before the response ended");
                got.extend_from_slice(&buf[..n]);
            }
        }
        let _ = done.send(());
    });
    finished
        .recv_timeout(WAIT)
        .expect("50 requests must finish while the site's file takes nothing");
    // A client has its answer before the request's line is recorded, so the counts are
    // waited for, not read at once: every one of the 50 lines must turn up, as dropped
    // or as held (queued, or with the writer that never returns). A line lost without
    // being counted leaves the sum short for good, and this fails at the deadline.
    let counts = || {
        let (dropped, write_failed) = reload.site_log_counters_for_tests("a").unwrap();
        let held = reload.site_log_held_for_tests("a").unwrap();
        (dropped, held, write_failed)
    };
    // On a full queue a line is for a moment counted as dropped and as held, so the sum
    // can pass 50 and three lines can look held: the reading waited for is the settled
    // one, and the assertions below are on that same reading.
    let first = counts();
    let deadline = tokio::time::Instant::now() + WAIT;
    let mut reading = first;
    while {
        let (dropped, held, _) = reading;
        !(dropped + held == 50 && held <= 2) && tokio::time::Instant::now() < deadline
    } {
        tokio::time::sleep(Duration::from_millis(5)).await;
        reading = counts();
    }
    let (dropped, held, write_failed) = reading;
    assert_eq!(
        dropped + held,
        50,
        "{dropped} dropped and {held} held of 50 lines (at first {first:?})"
    );
    // One line is with the writer and at most one more is queued; the rest were dropped.
    assert!(
        (1..=2).contains(&held),
        "{held} lines held by a queue of one"
    );
    assert_eq!(write_failed, 0);
    // No line is counted twice or made up: the sum stays where it is.
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(counts(), (dropped, held, 0));
    tokio::task::spawn_blocking(move || access.flush_for_tests())
        .await
        .unwrap();
    assert_eq!(stdout.text(), "", "a dropped line was moved to stdout");
}

/// [security] Regression that fails it: a link planted at a log file's name after the
/// config was checked is followed, so anvil appends to a file outside its log directory.
#[tokio::test]
async fn start_refuses_a_symlinked_log_file() {
    let (tmp, logs) = log_dir();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, shared(&logs)).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    // A file of the right owner, mode and link count, outside the log directory.
    let outside = std::fs::canonicalize(tmp.path())
        .unwrap()
        .join("outside.log");
    std::fs::write(&outside, "").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::os::unix::fs::symlink(&outside, logs.join("shared.log")).unwrap();
    let Err(e) = OpenedLogs::open(&loaded.config) else {
        panic!("the log file was opened through a link");
    };
    let text = e.to_string();
    assert!(
        text.contains(&format!("log file {}", logs.join("shared.log").display())),
        "{text}"
    );
    assert!(text.contains("symbolic link"), "{text}");
    assert_eq!(text_of(&outside), "");
    // The handle refuses the same start: no server comes up beside the link.
    let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    let Err(text) = ReloadHandle::new(&loaded, policy, None).map(|_| ()) else {
        panic!("a handle was built over a linked log file");
    };
    assert!(text.contains("symbolic link"), "{text}");
    // Positive control: with the link gone the same config opens.
    std::fs::remove_file(logs.join("shared.log")).unwrap();
    assert!(OpenedLogs::open(&loaded.config).is_ok());
}

const UPGRADE: &str = "GET /healthz/ws HTTP/1.1\r\nHost: a.test\r\n\
Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\nSec-WebSocket-Key: k\r\n\r\n";

const SWITCH: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
Upgrade: websocket\r\nSec-WebSocket-Accept: accepted\r\n\r\n";

/// An open tunnel asked for with `upgrade`: the client's and the upstream's ends.
async fn tunnel_with(anvil: &Anvil, backend: &TcpListener, upgrade: &str) -> (Reader, Reader) {
    let mut c = anvil.connect().await;
    c.stream.write_all(upgrade.as_bytes()).await.unwrap();
    let (stream, _) = tokio::time::timeout(WAIT, backend.accept())
        .await
        .expect("an upstream connection")
        .unwrap();
    let mut u = Reader::new(stream);
    tokio::time::timeout(WAIT, u.read_head())
        .await
        .expect("the upgrade request in time")
        .expect("the upgrade request");
    u.stream.write_all(SWITCH.as_bytes()).await.unwrap();
    let answer = tokio::time::timeout(WAIT, c.read_head())
        .await
        .expect("the 101 in time")
        .expect("the 101");
    assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
    (c, u)
}

/// An open tunnel beneath the `skip` prefix.
async fn tunnel(anvil: &Anvil, backend: &TcpListener) -> (Reader, Reader) {
    tunnel_with(anvil, backend, UPGRADE).await
}

/// Closes `r` with a reset instead of a clean close.
fn reset(r: Reader) {
    rustix::net::sockopt::set_socket_linger(&r.stream, Some(Duration::ZERO)).unwrap();
    drop(r);
}

/// A WebSocket beneath a `skip` prefix is a 101, a status `skip` covers. Regression that
/// fails it: a tunnel is left out of the log, however it ended (cleanly, by its idle
/// timeout, by a client abort or by an upstream error): a tunnel can run for hours and
/// carry any number of bytes, and would leave no trace.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_under_a_skip_prefix_is_always_logged() {
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (_tmp, logs) = log_dir();
    let config = sites(backend.local_addr().unwrap(), closed_port().await, &logs).replace(
        "default_site = \"a\"",
        "default_site = \"a\"\nupgrade_idle_timeout = \"1s\"",
    );
    let anvil = start(&config).await;
    let file = logs.join("a.log");

    // Closed cleanly by the client: a 101 with term `ok`.
    let (mut c, mut u) = tunnel(&anvil, &backend).await;
    c.stream.shutdown().await.unwrap();
    assert!(u.closed().await, "the close was not passed on");
    drop(u);
    assert!(c.closed().await, "the tunnel stayed open");
    let lines = file_lines(&file, 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["term"], "ok");

    // Ended by the idle timeout.
    let (mut c, mut u) = tunnel(&anvil, &backend).await;
    assert!(c.closed().await, "the idle tunnel's client side stays open");
    assert!(u.closed().await);
    let lines = file_lines(&file, 2).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    assert_eq!(lines[1]["term"], "timeout");

    // Reset by the client.
    let (c, mut u) = tunnel(&anvil, &backend).await;
    reset(c);
    assert!(u.closed().await);
    let lines = file_lines(&file, 3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[2]["term"], "client_abort");

    // Reset by the upstream.
    let (mut c, u) = tunnel(&anvil, &backend).await;
    reset(u);
    assert!(c.closed().await);
    let lines = file_lines(&file, 4).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(lines[3]["term"], "upstream_abort");

    settle(&anvil).await;
    let lines = parsed(&file);
    assert_eq!(lines.len(), 4, "{lines:?}");
    for line in &lines {
        assert_eq!(line["outcome"], "upgrade");
        assert_eq!(line["status"], 101);
        assert_eq!(line["path"], "/healthz/ws");
    }
    assert_eq!(anvil.log.text(), "");
}

/// Regression that fails it: the log directory was replaced in place (the same path, now
/// another directory) and a reload applies as if nothing were wrong, while anvil keeps
/// writing into the directory it holds, which nobody reads any more.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_after_the_log_directory_was_replaced_is_refused() {
    let (_tmp, logs) = log_dir();
    let config = |body: &str| {
        format!(
            "[sites.a]\naccess_log = {{ file = \"{}\" }}\n[[sites.a.rules]]\n\
             then = [{{ respond = {{ status = 200, body = \"{body}\" }} }}]\n\
             [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"a\"\n",
            logs.join("a.log").display()
        )
    };
    let anvil = start(&config("one")).await;
    let reload = |text: String| {
        std::fs::write(&anvil.config_path, text).unwrap();
        anvil.reload.reload()
    };
    // Positive control: with the directory in place a reload applies.
    reload(config("two")).await.expect("the reload applies");
    // Moved aside, and a new directory made at its path.
    let aside = logs.with_file_name("logs.old");
    std::fs::rename(&logs, &aside).unwrap();
    std::fs::create_dir(&logs).unwrap();
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750)).unwrap();
    let errs = reload(config("three")).await.unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains(&format!(
            "log directory {} is no longer the directory anvil holds",
            logs.display()
        )) && e.contains("restart anvil")),
        "{errs:?}"
    );
    assert_eq!(std::fs::read_dir(&logs).unwrap().count(), 0);
    // The running config is kept, and its lines go on into the directory held.
    assert_eq!(get(&anvil, "a.test", "/kept").await, 200);
    settle(&anvil).await;
    assert_eq!(parsed(&aside.join("a.log")).len(), 1);
    // Put back, the same reload applies.
    std::fs::remove_dir(&logs).unwrap();
    std::fs::rename(&aside, &logs).unwrap();
    reload(config("three")).await.expect("the reload applies");
}

// `reopen-logs`, sent as an operator sends it: one line on the admin socket.

/// The admin socket of `anvil`, served in this process, in a directory of its own. The
/// first value keeps the directory.
async fn admin_socket(anvil: &Anvil) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let socket = std::fs::canonicalize(dir.path())
        .unwrap()
        .join("admin.sock");
    let serving = anvil::admin_listen(&socket, None, anvil.reload.clone(), anvil.access.clone())
        .await
        .unwrap();
    tokio::spawn(serving);
    (dir, socket)
}

/// Sends the command `cmd`, without fields, and reads the answer.
async fn admin(socket: &Path, cmd: &str) -> serde_json::Value {
    use tokio::io::AsyncReadExt;
    let exchange = async {
        let mut s = tokio::net::UnixStream::connect(socket).await.unwrap();
        s.write_all(format!("{{\"cmd\":\"{cmd}\"}}\n").as_bytes())
            .await
            .unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        answer
    };
    // `reopen-logs` itself waits up to 5 s for a writer before it answers `pending`.
    let answer = tokio::time::timeout(WAIT + Duration::from_secs(10), exchange)
        .await
        .unwrap_or_else(|_| panic!("{cmd} was not answered"));
    serde_json::from_str(&answer).unwrap_or_else(|e| panic!("{answer:?}: {e}"))
}

/// The entry of `file` in a `reopen-logs` answer.
fn entry<'a>(answer: &'a serde_json::Value, file: &Path) -> &'a serde_json::Value {
    answer["files"]
        .as_array()
        .unwrap_or_else(|| panic!("no files in {answer}"))
        .iter()
        .find(|f| f["file"] == file.display().to_string())
        .unwrap_or_else(|| panic!("no entry for {} in {answer}", file.display()))
}

/// The `path` of every line of `file`.
fn paths_in(file: &Path) -> Vec<String> {
    parsed(file)
        .iter()
        .map(|l| l["path"].as_str().unwrap().to_string())
        .collect()
}

/// The names in `dir`, sorted.
fn names_in(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn mode_of(path: &Path) -> u32 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
}

/// The process umask, read without changing it: the mode a file asked for as 0777 gets.
fn umask_now(scratch: &Path) -> u32 {
    use std::os::unix::fs::OpenOptionsExt;
    let probe = scratch.join("umask-probe");
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o777)
        .open(&probe)
        .unwrap();
    let mask = 0o777 & !mode_of(&probe);
    std::fs::remove_file(&probe).unwrap();
    mask
}

/// The admin lines on stdout, as (command, outcome); a line that is none panics.
fn admin_lines(anvil: &Anvil) -> Vec<(String, String)> {
    anvil
        .log
        .text()
        .lines()
        .map(|l| {
            let l: serde_json::Value = serde_json::from_str(l).unwrap();
            let field = |name: &str| {
                l[name]
                    .as_str()
                    .unwrap_or_else(|| panic!("stdout has a line that is no admin line: {l}"))
                    .to_string()
            };
            (field("command"), field("outcome"))
        })
        .collect()
}

/// The spec's verify item: a rotation loses no accepted line. 100 requests, the file is
/// renamed as logrotate renames it, 100 more while `reopen-logs` runs, 100 after it has
/// answered. Every one of the 300 lines is in the old file or the new one, whole and
/// once; every line of a request made after the answer is in the new file; the new file
/// has mode 0640; no line went anywhere else.
/// Regression: a line lost or cut at the switch; a line still written to the old file
/// after the command said `reopened` (logrotate may compress that file next); the new
/// file made with another mode; a site's line moved to stdout while its file changes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopen_after_rename_loses_no_accepted_line() {
    const EACH: usize = 100;
    let up = upstream(|_| ok("hello")).await;
    let (tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    let (_sock, socket) = admin_socket(&anvil).await;
    let (new, old) = (logs.join("a.log"), logs.join("a.log.1"));
    for n in 0..EACH {
        assert_eq!(get(&anvil, "a.test", &format!("/before/{n}")).await, 200);
    }
    std::fs::rename(&new, &old).unwrap();
    let during = async {
        for n in 0..EACH {
            assert_eq!(get(&anvil, "a.test", &format!("/during/{n}")).await, 200);
        }
    };
    let ((), answer) = tokio::join!(during, admin(&socket, "reopen-logs"));
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer.get("error"), None, "{answer}");
    assert_eq!(
        answer["files"],
        serde_json::json!([
            { "file": new.display().to_string(), "result": "reopened",
              "dropped": 0, "write_errors": 0 },
            { "file": logs.join("down.log").display().to_string(), "result": "reopened",
              "dropped": 0, "write_errors": 0 },
        ])
    );
    // The new file is there once the command has answered, with the mode asked for.
    assert_eq!(mode_of(&new), 0o640 & !umask_now(tmp.path()));
    for n in 0..EACH {
        assert_eq!(get(&anvil, "a.test", &format!("/after/{n}")).await, 200);
    }
    settle(&anvil).await;
    let (in_old, in_new) = (paths_in(&old), paths_in(&new));
    let mut all: Vec<&String> = in_old.iter().chain(&in_new).collect();
    all.sort();
    let mut want: Vec<String> = ["before", "during", "after"]
        .iter()
        .flat_map(|part| (0..EACH).map(move |n| format!("/{part}/{n}")))
        .collect();
    want.sort();
    assert_eq!(all, want.iter().collect::<Vec<_>>());
    for n in 0..EACH {
        let path = format!("/after/{n}");
        assert!(
            in_new.contains(&path),
            "{path} was written to the old file after reopen-logs answered"
        );
    }
    // Which file a line accepted before the answer is in depends on when its writer got
    // to it: a line queued before the rename may be written after the switch. Only the
    // lines of requests made after the answer have one place they must be.
    // Nothing else was made, and stdout has the command's line and no request.
    assert_eq!(names_in(&logs), ["a.log", "a.log.1", "down.log"]);
    assert_eq!(
        admin_lines(&anvil),
        [("reopen-logs".to_string(), "ok".to_string())]
    );
}

/// Review Focus 1: logrotate made the new file with a wider mode (`create 0644`). That
/// file is refused as it stands (never chmodded), the writer keeps the old file, the
/// other file reopens all the same, and the answer says so: `ok` false, the count, and
/// the reason under the file.
/// Regression: a file with a wider mode written to, or fixed; one refused file failing
/// the others; a failed reopen answered as `ok`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopen_refuses_a_file_owned_or_moded_wrong() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    let (_sock, socket) = admin_socket(&anvil).await;
    let (new, old) = (logs.join("a.log"), logs.join("a.log.1"));
    assert_eq!(get(&anvil, "a.test", "/before").await, 200);
    std::fs::rename(&new, &old).unwrap();
    std::fs::write(&new, "").unwrap();
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o644)).unwrap();
    let answer = admin(&socket, "reopen-logs").await;
    assert_eq!(answer["ok"], false, "{answer}");
    assert_eq!(
        answer["error"], "1 of 2 log files were not reopened",
        "{answer}"
    );
    let refused = entry(&answer, &new);
    assert_eq!(refused["result"], "failed", "{answer}");
    let why = refused["error"].as_str().unwrap();
    assert!(
        why.contains(&new.display().to_string()) && why.contains("0644"),
        "{why}"
    );
    assert_eq!(
        entry(&answer, &logs.join("down.log"))["result"],
        "reopened",
        "{answer}"
    );
    // The writer kept the old file, and the refused one is as logrotate left it.
    assert_eq!(get(&anvil, "a.test", "/after").await, 200);
    settle(&anvil).await;
    assert_eq!(paths_in(&old), ["/before", "/after"]);
    assert_eq!(text_of(&new), "");
    assert_eq!(mode_of(&new), 0o644);
    assert_eq!(
        admin_lines(&anvil),
        [("reopen-logs".to_string(), "error".to_string())]
    );
    // Fixed by the operator: the same command reopens, and the next line follows.
    std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o640)).unwrap();
    let answer = admin(&socket, "reopen-logs").await;
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(get(&anvil, "a.test", "/fixed").await, 200);
    settle(&anvil).await;
    assert_eq!(paths_in(&new), ["/fixed"]);
}

/// Security. After the rename, the file's name is a symbolic link to a file outside the
/// log directory, one that would pass every other check (a regular file of this user,
/// mode 0640, one link). The reopen is refused, nothing is written through the link,
/// and the lines go on into the old file.
/// Regression that fails it: the reopen following a link (`O_NOFOLLOW` lost from
/// `open_file`, or the file opened by its path): whoever can write the log directory
/// then points anvil's writes at any file its user can write.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopen_refuses_a_planted_symlink() {
    let up = upstream(|_| ok("hello")).await;
    let (tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    let (_sock, socket) = admin_socket(&anvil).await;
    let (new, old) = (logs.join("a.log"), logs.join("a.log.1"));
    let outside = std::fs::canonicalize(tmp.path())
        .unwrap()
        .join("outside.log");
    std::fs::write(&outside, "").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
    assert_eq!(get(&anvil, "a.test", "/before").await, 200);
    std::fs::rename(&new, &old).unwrap();
    std::os::unix::fs::symlink(&outside, &new).unwrap();
    let answer = admin(&socket, "reopen-logs").await;
    assert_eq!(answer["ok"], false, "{answer}");
    let refused = entry(&answer, &new);
    assert_eq!(refused["result"], "failed", "{answer}");
    let why = refused["error"].as_str().unwrap();
    assert!(why.contains("symbolic link"), "{why}");
    assert_eq!(get(&anvil, "a.test", "/after").await, 200);
    settle(&anvil).await;
    assert_eq!(text_of(&outside), "", "a line was written through the link");
    assert_eq!(paths_in(&old), ["/before", "/after"]);
    assert!(
        std::fs::symlink_metadata(&new)
            .unwrap()
            .file_type()
            .is_symlink(),
        "the link was replaced"
    );
    assert_eq!(anvil.log.lines(1).await.len(), 1, "{}", anvil.log.text());
}

/// Review Focus 4: the log directory itself was replaced (moved aside, a new one made at
/// its path). Every file fails, with the reason and the fix; nothing is made in the new
/// directory; the lines go on into the directory held. Put back, the command reopens.
/// Regression: a reopen that succeeds inside the directory held, which nobody reads any
/// more, so that the operator is told all is well; or one that opens by path, into a
/// directory the sandbox grant and the start's checks never covered.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopen_fails_when_the_directory_was_replaced() {
    let up = upstream(|_| ok("hello")).await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    let (_sock, socket) = admin_socket(&anvil).await;
    assert_eq!(get(&anvil, "a.test", "/before").await, 200);
    let aside = logs.with_file_name("logs.old");
    std::fs::rename(&logs, &aside).unwrap();
    std::fs::create_dir(&logs).unwrap();
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750)).unwrap();
    let answer = admin(&socket, "reopen-logs").await;
    assert_eq!(answer["ok"], false, "{answer}");
    assert_eq!(
        answer["error"], "2 of 2 log files were not reopened",
        "{answer}"
    );
    for file in ["a.log", "down.log"] {
        let refused = entry(&answer, &logs.join(file));
        assert_eq!(refused["result"], "failed", "{answer}");
        let why = refused["error"].as_str().unwrap();
        assert!(
            why.contains(&format!(
                "log directory {} is no longer the directory anvil holds",
                logs.display()
            )) && why.contains("restart anvil"),
            "{why}"
        );
    }
    assert_eq!(names_in(&logs), Vec::<String>::new());
    assert_eq!(get(&anvil, "a.test", "/after").await, 200);
    settle(&anvil).await;
    assert_eq!(paths_in(&aside.join("a.log")), ["/before", "/after"]);
    assert_eq!(names_in(&logs), Vec::<String>::new());
    // Put back: the same command reopens.
    std::fs::remove_dir(&logs).unwrap();
    std::fs::rename(&aside, &logs).unwrap();
    let answer = admin(&socket, "reopen-logs").await;
    assert_eq!(answer["ok"], true, "{answer}");
}

/// A draining process still writes the lines of the requests it is answering, and
/// logrotate still rotates: `reopen-logs` is not refused once a drain began (a `reload`
/// is), and the line of a request answered after it goes to the new file.
/// Regression: `reopen-logs` refused during a drain like `reload`, so that the last
/// lines of a drain go into a file logrotate has already renamed and may compress.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopen_logs_works_during_a_drain() {
    let (open, opened) = tokio::sync::watch::channel(false);
    let up = upstream(move |_| {
        let mut steps = vec![Step::Until(opened.clone())];
        steps.extend(ok("hello"));
        steps
    })
    .await;
    let (_tmp, logs) = log_dir();
    let anvil = start(&sites(up.addr, closed_port().await, &logs)).await;
    let (_sock, socket) = admin_socket(&anvil).await;
    let (new, old) = (logs.join("a.log"), logs.join("a.log.1"));
    // A request the upstream holds: in flight when the drain begins.
    let mut c = anvil.connect().await;
    c.stream
        .write_all(request("a.test", "/held").as_bytes())
        .await
        .unwrap();
    let deadline = tokio::time::Instant::now() + WAIT;
    while up.seen().is_empty() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "the request never reached the upstream"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    let answer = admin(&socket, "drain").await;
    assert_eq!(answer["ok"], true, "{answer}");
    // Draining: a reload is refused, which is what `reopen-logs` must not copy.
    let answer = admin(&socket, "reload").await;
    assert_eq!(answer["ok"], false, "{answer}");
    std::fs::rename(&new, &old).unwrap();
    let answer = admin(&socket, "reopen-logs").await;
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(entry(&answer, &new)["result"], "reopened", "{answer}");
    // The held request is answered now, and its line goes to the new file.
    open.send(true).unwrap();
    assert_eq!(
        read_response(&mut c, false)
            .await
            .expect("a response")
            .status,
        200
    );
    let lines = file_lines(&new, 1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["path"], "/held");
    assert_eq!(text_of(&old), "");
    assert_eq!(
        admin_lines(&anvil),
        [
            ("drain".to_string(), "ok".to_string()),
            ("reload".to_string(), "error".to_string()),
            ("reopen-logs".to_string(), "ok".to_string()),
        ]
    );
}

// Reload: files are added, kept and retired.

/// One `[sites.<name>]` per entry, answering with its name, each with its log file when
/// it has one; the first is the default site, the others are reached as `<name>.test`.
fn respond_sites(entries: &[(&str, Option<PathBuf>)]) -> String {
    let mut text = String::new();
    for (name, file) in entries {
        text.push_str(&format!("[sites.{name}]\n"));
        if let Some(file) = file {
            text.push_str(&format!(
                "access_log = {{ file = {:?} }}\n",
                file.display().to_string()
            ));
        }
        text.push_str(&format!(
            "[[sites.{name}.rules]]\nthen = [{{ respond = {{ status = 200, body = \"{name}\" }} }}]\n"
        ));
    }
    text.push_str(&format!(
        "[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"{}\"\n",
        entries[0].0
    ));
    for (name, _) in &entries[1..] {
        text.push_str(&format!(
            "[[listeners.rules]]\nmatch = {{ host = \"{name}.test\" }}\nthen = [{{ site = \"{name}\" }}]\n"
        ));
    }
    text
}

async fn reload(anvil: &Anvil, text: String) -> Result<(), Vec<String>> {
    std::fs::write(&anvil.config_path, text).unwrap();
    anvil.reload.reload().await.map(drop)
}

/// Waits until `n` site log writers are running.
async fn writers(anvil: &Anvil, n: usize) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while anvil.reload.site_log_writers_for_tests() != n {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{} writers, not {n}",
            anvil.reload.site_log_writers_for_tests()
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Regression that fails it: a reload that adds a file is refused, or routes nothing to
/// it, or `reopen-logs` leaves it out or answers out of name order.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_adds_a_file_in_the_same_directory() {
    let (_tmp, logs) = log_dir();
    let (b, a) = (logs.join("b.log"), logs.join("a.log"));
    let anvil = start(&respond_sites(&[("a", Some(b.clone())), ("new", None)])).await;
    assert_eq!(get(&anvil, "new.test", "/before").await, 200);
    reload(
        &anvil,
        respond_sites(&[("a", Some(b.clone())), ("new", Some(a.clone()))]),
    )
    .await
    .unwrap();
    assert_eq!(get(&anvil, "new.test", "/after").await, 200);
    assert_eq!(get(&anvil, "a.test", "/a").await, 200);
    settle(&anvil).await;
    assert_eq!(paths_in(&a), ["/after"]);
    assert_eq!(paths_in(&b), ["/a"]);
    assert_eq!(anvil.log.lines(1).await.len(), 1, "{}", anvil.log.text());
    assert_eq!(mode_of(&a) & !0o640, 0);
    let (_sock, socket) = admin_socket(&anvil).await;
    let answer = admin(&socket, "reopen-logs").await;
    assert_eq!(answer["ok"], true, "{answer}");
    let order: Vec<&str> = answer["files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["file"].as_str().unwrap())
        .collect();
    assert_eq!(
        order,
        [a.display().to_string(), b.display().to_string()],
        "{answer}"
    );
}

/// Ruling 8. Regression that fails it: a reload opens a file again that is already open,
/// so lines leave the renamed file without a `reopen-logs`; or the writer is replaced.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_keeps_an_open_file_open() {
    let (_tmp, logs) = log_dir();
    let file = logs.join("a.log");
    let old = logs.join("a.log.1");
    let anvil = start(&respond_sites(&[("a", Some(file.clone()))])).await;
    assert_eq!(get(&anvil, "a.test", "/before").await, 200);
    std::fs::rename(&file, &old).unwrap();
    // The site is renamed and another joins it: the file is the same, so is its writer.
    reload(
        &anvil,
        respond_sites(&[("c", Some(file.clone())), ("d", Some(file.clone()))]),
    )
    .await
    .unwrap();
    assert_eq!(anvil.reload.site_log_writers_for_tests(), 1);
    assert_eq!(get(&anvil, "a.test", "/c").await, 200);
    assert_eq!(get(&anvil, "d.test", "/d").await, 200);
    settle(&anvil).await;
    assert_eq!(paths_in(&old), ["/before", "/c", "/d"]);
    assert!(!file.exists(), "the file was opened again");
}

/// Regression that fails it: a removed file's writer stays for ever, or the site's later
/// lines still go there. That queued lines are not dropped is held by
/// `a_file_added_again_while_its_writer_drains_keeps_every_line` (`site_log.rs`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_removing_a_file_drains_it() {
    let (_tmp, logs) = log_dir();
    let (a, b) = (logs.join("a.log"), logs.join("b.log"));
    let anvil = start(&respond_sites(&[
        ("a", Some(a.clone())),
        ("b", Some(b.clone())),
    ]))
    .await;
    for n in 0..20 {
        assert_eq!(get(&anvil, "b.test", &format!("/{n}")).await, 200);
    }
    // A line is recorded after its answer: all must be the file's before the reload, or
    // the late ones go to stdout. The writer is healthy, so they show up in the file.
    tokio::time::timeout(WAIT, async {
        while text_of(&b).matches('\n').count() < 20 {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the lines were not written");
    reload(
        &anvil,
        respond_sites(&[("a", Some(a.clone())), ("b", None)]),
    )
    .await
    .unwrap();
    assert_eq!(get(&anvil, "b.test", "/stdout").await, 200);
    writers(&anvil, 1).await;
    settle(&anvil).await;
    let want: Vec<String> = (0..20).map(|n| format!("/{n}")).collect();
    assert_eq!(paths_in(&b), want);
    assert_eq!(text_of(&a), "");
    assert!(anvil.log.text().contains("/stdout"), "{}", anvil.log.text());
    // Every file removed, then one added again: the directory is still held.
    reload(&anvil, respond_sites(&[("a", None), ("b", None)]))
        .await
        .unwrap();
    writers(&anvil, 0).await;
    reload(
        &anvil,
        respond_sites(&[("a", None), ("b", Some(b.clone()))]),
    )
    .await
    .unwrap();
    assert_eq!(get(&anvil, "b.test", "/again").await, 200);
    settle(&anvil).await;
    // The file is not empty and a reload cannot read where it ends, so its new writer
    // starts with a newline: a blank line here, never a glued one.
    let text = text_of(&b);
    let (kept, added) = text.split_once("\n\n").expect("one blank line");
    assert_eq!(kept.lines().count(), 20, "{text}");
    let added: serde_json::Value = serde_json::from_str(added).expect("one whole line");
    assert_eq!(added["path"], "/again");
}

/// A site that moves to another file takes its lines with it, and no other site's do.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_moves_a_site_to_another_file() {
    let (_tmp, logs) = log_dir();
    let (one, two) = (logs.join("one.log"), logs.join("two.log"));
    let anvil = start(&respond_sites(&[
        ("a", Some(one.clone())),
        ("b", Some(two.clone())),
    ]))
    .await;
    reload(
        &anvil,
        respond_sites(&[("a", Some(two.clone())), ("b", Some(one.clone()))]),
    )
    .await
    .unwrap();
    assert_eq!(get(&anvil, "a.test", "/a").await, 200);
    assert_eq!(get(&anvil, "b.test", "/b").await, 200);
    settle(&anvil).await;
    assert_eq!(paths_in(&two), ["/a"]);
    assert_eq!(paths_in(&one), ["/b"]);
}

/// The running config serves and logs as before a refused reload.
async fn kept(anvil: &Anvil, file: &Path) {
    assert_eq!(get(anvil, "a.test", "/kept").await, 200);
    settle(anvil).await;
    assert_eq!(paths_in(file).last().unwrap(), "/kept");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_refuses_another_directory() {
    let (_tmp, logs) = log_dir();
    let (_other_tmp, other) = log_dir();
    let file = logs.join("a.log");
    let anvil = start(&respond_sites(&[("a", Some(file.clone()))])).await;
    let errs = reload(&anvil, respond_sites(&[("a", Some(other.join("a.log")))]))
        .await
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("site \"a\"")
            && e.contains(&logs.display().to_string())
            && e.contains("changing it takes a restart (or a binary upgrade)")),
        "{errs:?}"
    );
    assert_eq!(names_in(&other), Vec::<String>::new());
    kept(&anvil, &file).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_refuses_a_first_log_file() {
    let (_tmp, logs) = log_dir();
    let anvil = start(&respond_sites(&[("a", None)])).await;
    let errs = reload(&anvil, respond_sites(&[("a", Some(logs.join("a.log")))]))
        .await
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("site \"a\"")
            && e.contains("changing it takes a restart (or a binary upgrade)")),
        "{errs:?}"
    );
    assert_eq!(names_in(&logs), Vec::<String>::new());
    assert_eq!(get(&anvil, "a.test", "/kept").await, 200);
    assert_eq!(anvil.log.lines(1).await.len(), 1, "{}", anvil.log.text());
}

/// [security] Regression that fails it: a new file is opened through a link planted at
/// its name, so anvil writes wherever the link leads.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_refuses_a_symlinked_new_file() {
    let (tmp, logs) = log_dir();
    let outside = std::fs::canonicalize(tmp.path()).unwrap().join("outside");
    std::fs::write(&outside, "").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
    let file = logs.join("a.log");
    let link = logs.join("b.log");
    std::os::unix::fs::symlink(&outside, &link).unwrap();
    let anvil = start(&respond_sites(&[("a", Some(file.clone())), ("b", None)])).await;
    let errs = reload(
        &anvil,
        respond_sites(&[("a", Some(file.clone())), ("b", Some(link.clone()))]),
    )
    .await
    .unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains(&link.display().to_string()) && e.contains("symbolic link")),
        "{errs:?}"
    );
    assert_eq!(get(&anvil, "b.test", "/b").await, 200);
    assert_eq!(text_of(&outside), "");
    kept(&anvil, &file).await;
}

/// Regression that fails it: the writers started for a reload that fails (here at a
/// listener that cannot be bound, after the new files were opened) stay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn failed_reload_stops_its_new_writers() {
    let (_tmp, logs) = log_dir();
    let file = logs.join("a.log");
    let anvil = start(&respond_sites(&[("a", Some(file.clone())), ("b", None)])).await;
    assert_eq!(anvil.reload.site_log_writers_for_tests(), 1);
    let taken = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let text = respond_sites(&[("a", Some(file.clone())), ("b", Some(logs.join("b.log")))]);
    let errs = reload(
        &anvil,
        format!(
            "{text}[[listeners]]\nname = \"second\"\nbind = [\"{}\"]\ndefault_site = \"a\"\n",
            taken.local_addr().unwrap()
        ),
    )
    .await
    .unwrap_err();
    assert!(errs.iter().any(|e| e.contains("second")), "{errs:?}");
    writers(&anvil, 1).await;
    assert!(logs.join("b.log").exists(), "the file was not made");
    kept(&anvil, &file).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sixty_four_files_start_and_sixty_five_are_refused() {
    let (_tmp, logs) = log_dir();
    let names: Vec<String> = (0..65).map(|n| format!("s{n:02}")).collect();
    let config = |n: usize| {
        let entries: Vec<(&str, Option<PathBuf>)> = names[..n]
            .iter()
            .map(|s| (s.as_str(), Some(logs.join(format!("{s}.log")))))
            .collect();
        respond_sites(&entries)
    };
    let anvil = start(&config(64)).await;
    assert_eq!(anvil.reload.site_log_writers_for_tests(), 64);
    let errs = reload(&anvil, config(65)).await.unwrap_err();
    assert!(errs.iter().any(|e| e.contains("at most 64")), "{errs:?}");
    assert!(!logs.join("s64.log").exists());
    assert_eq!(anvil.reload.site_log_writers_for_tests(), 64);
}

/// M5. Regression that fails it: a reload that must fail for another reason still makes
/// the new files (and can wait 5 s on a hung mount for them).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_with_another_error_makes_no_file() {
    let (_tmp, logs) = log_dir();
    let file = logs.join("a.log");
    let anvil = start(&respond_sites(&[("a", Some(file.clone())), ("b", None)])).await;
    let text = respond_sites(&[("a", Some(file.clone())), ("b", Some(logs.join("b.log")))]);
    let errs = reload(&anvil, format!("[global.limits]\nmax_tarpit = 7\n{text}"))
        .await
        .unwrap_err();
    assert!(
        errs.iter().any(|e| e.contains("[global.limits]")),
        "{errs:?}"
    );
    assert!(!logs.join("b.log").exists(), "the file was made");
    assert_eq!(anvil.reload.site_log_writers_for_tests(), 1);
    kept(&anvil, &file).await;
}

/// M6. Once no site has a log file, what became of the directory held is nobody's
/// concern; a reload that wants files again is judged by it.
/// Regression: every reload refused until a restart because an unused directory was
/// moved.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_replaced_log_directory_matters_only_to_a_config_with_log_files() {
    let (_tmp, logs) = log_dir();
    let with = respond_sites(&[("a", Some(logs.join("a.log")))]);
    let without = respond_sites(&[("a", None)]);
    let anvil = start(&with).await;
    reload(&anvil, without.clone()).await.unwrap();
    writers(&anvil, 0).await;
    let aside = logs.with_file_name("logs.old");
    std::fs::rename(&logs, &aside).unwrap();
    reload(&anvil, without.clone())
        .await
        .expect("no log file: the directory is not looked at");
    std::fs::create_dir(&logs).unwrap();
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750)).unwrap();
    let errs = reload(&anvil, with.clone()).await.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("is no longer the directory anvil holds")),
        "{errs:?}"
    );
    assert_eq!(names_in(&logs), Vec::<String>::new());
    std::fs::remove_dir(&logs).unwrap();
    std::fs::rename(&aside, &logs).unwrap();
    reload(&anvil, with).await.expect("the directory is back");
    assert_eq!(get(&anvil, "a.test", "/again").await, 200);
    settle(&anvil).await;
    assert_eq!(paths_in(&logs.join("a.log")), ["/again"]);
}

/// An output whose first write blocks until it is released.
struct Held {
    release: std::sync::mpsc::Receiver<()>,
    released: bool,
}

impl std::io::Write for Held {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if !std::mem::replace(&mut self.released, true) {
            let _ = self.release.recv();
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// I1, through the admin socket: after a reload removed a file whose writer still has a
/// line to write, `reopen-logs` does not answer `ok`.
/// Regression: `ok: true` with no file listed while anvil still holds the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reopen_logs_is_not_ok_while_a_removed_file_is_still_written() {
    let (release, held) = std::sync::mpsc::channel();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, respond_sites(&[("a", None)])).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    let out = Box::new(Held {
        release: held,
        released: false,
    });
    let handle = ReloadHandle::with_site_log_over(&loaded, policy, None, "a", out, 8).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let listeners = vec![ListenerSpec {
        name: "http".into(),
        socket,
        tls: None,
        http01: None,
    }];
    let access = AccessLog::new(Box::new(LogBuf::default()));
    tokio::spawn(serve(handle.clone(), listeners, access.clone()));
    let mut c = Reader::new(tokio::net::TcpStream::connect(addr).await.unwrap());
    assert_eq!(exchange(&mut c, &request("a.test", "/held")).await, 200);
    // The line is recorded after the answer: it must be with the writer before the
    // reload, or it goes to stdout.
    tokio::time::timeout(WAIT, async {
        while handle.site_log_held_for_tests("a") != Some(1) {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("the line was not queued");
    // The same config: the stand-in is no file of it, so this removes it.
    handle.reload().await.unwrap();

    let admin_dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let admin_path = std::fs::canonicalize(admin_dir.path())
        .unwrap()
        .join("admin.sock");
    let serving = anvil::admin_listen(&admin_path, None, handle.clone(), access.clone())
        .await
        .unwrap();
    tokio::spawn(serving);
    let answer = admin(&admin_path, "reopen-logs").await;
    assert_eq!(answer["ok"], false, "{answer}");
    assert_eq!(answer["files"][0]["result"], "pending", "{answer}");
    release.send(()).unwrap();
    let answer = admin(&admin_path, "reopen-logs").await;
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(answer["files"], serde_json::json!([]), "{answer}");
    assert_eq!(handle.site_log_writers_for_tests(), 0);
}

/// Regression that fails it: a login redirect is a 3xx that no rule denied, so a `skip`
/// prefix over a gated path hides every request the login service turned away.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn skip_never_hides_a_request_forward_auth_stopped() {
    use common::forward_auth::{answer, cfg};
    let app = upstream(|_| ok("hello")).await;
    let auth = upstream(|r| {
        let status = if r.head.to_ascii_lowercase().contains("cookie: in") {
            204
        } else {
            401
        };
        answer(status, &[], b"")
    })
    .await;
    let (_tmp, logs) = log_dir();
    let file = logs.join("a.log");
    let fa = r#"copy_request = ["Cookie"], on_deny = { redirect = "https://login.example.test/" }"#;
    let src = cfg(app.addr, auth.addr, fa, "").replace(
        "[sites.app]\n",
        &format!(
            "[sites.app]\naccess_log = {{ file = {:?}, skip = [{{ path_prefix = \"/healthz\" }}] }}\n",
            file.display().to_string()
        ),
    );
    let anvil = start(&src).await;
    // Let through: the skip holds.
    let mut c = anvil.connect().await;
    let let_in =
        "GET /healthz/in HTTP/1.1\r\nHost: a.test\r\nCookie: in\r\nConnection: close\r\n\r\n";
    assert_eq!(exchange(&mut c, let_in).await, 200);
    // Sent to the login page: written.
    assert_eq!(get(&anvil, "a.test", "/healthz/out").await, 302);
    settle(&anvil).await;
    let lines = parsed(&file);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["path"], "/healthz/out");
    assert_eq!(lines[0]["status"], 302);
    assert_eq!(lines[0]["auth"], "redirected");
    assert_eq!(anvil.log.text(), "");
}
