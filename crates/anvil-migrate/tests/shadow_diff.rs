//! `anvil-shadow-diff`, driven as the built binary against loopback stub servers, so every
//! assertion about secrecy covers the real standard output and standard error.

use std::io::{ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Command, Output};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rustls::ServerConfig;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};

const HOST: &str = "shadow.example";

// ---------------------------------------------------------------------------------------
// Stub servers

#[derive(Default)]
struct Seen {
    /// Request heads, byte for byte, up to and including the blank line.
    heads: Mutex<Vec<String>>,
    hits: AtomicUsize,
    in_flight: AtomicUsize,
    peak: AtomicUsize,
    /// TLS server names asked for.
    names: Mutex<Vec<Option<String>>>,
}

struct Stub {
    port: u16,
    seen: Arc<Seen>,
}

impl Stub {
    fn url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }
    fn https(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }
    fn hits(&self) -> usize {
        self.seen.hits.load(Ordering::SeqCst)
    }
    fn heads(&self) -> Vec<String> {
        self.seen.heads.lock().unwrap().clone()
    }
}

#[derive(Clone)]
struct Reply {
    bytes: Vec<u8>,
    delay: Duration,
    /// Keep the connection open after the reply until the client closes it.
    hold: bool,
}

fn reply(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Reply {
    let mut bytes = format!("HTTP/1.1 {status} Stub\r\n").into_bytes();
    for (name, value) in headers {
        bytes.extend_from_slice(format!("{name}: {value}\r\n").as_bytes());
    }
    bytes.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
    bytes.extend_from_slice(body);
    Reply {
        bytes,
        delay: Duration::ZERO,
        hold: false,
    }
}

fn ok() -> Reply {
    reply(200, &[("Content-Type", "text/plain")], b"ok")
}

fn raw(bytes: &[u8]) -> Reply {
    Reply {
        bytes: bytes.to_vec(),
        delay: Duration::ZERO,
        hold: false,
    }
}

fn read_head(stream: &mut impl Read) -> Option<String> {
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        match stream.read(&mut byte) {
            Ok(1) => head.push(byte[0]),
            _ => return None,
        }
    }
    Some(String::from_utf8_lossy(&head).into_owned())
}

fn answer(stream: &mut (impl Read + Write), seen: &Seen, handler: &dyn Fn(&str) -> Reply) {
    let Some(head) = read_head(stream) else {
        return;
    };
    seen.hits.fetch_add(1, Ordering::SeqCst);
    let now = seen.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
    seen.peak.fetch_max(now, Ordering::SeqCst);
    let reply = handler(&head);
    seen.heads.lock().unwrap().push(head);
    thread::sleep(reply.delay);
    // Counted down before the reply, so the client's next request cannot overlap this one.
    seen.in_flight.fetch_sub(1, Ordering::SeqCst);
    // The client drops the connection after the response head: write errors are expected.
    let _ = stream.write_all(&reply.bytes);
    let _ = stream.flush();
    if reply.hold {
        let mut rest = [0u8; 64];
        while matches!(stream.read(&mut rest), Ok(n) if n > 0) {}
    }
}

fn serve(
    tls: Option<Arc<ServerConfig>>,
    handler: impl Fn(&str) -> Reply + Send + Sync + 'static,
) -> Stub {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let seen = Arc::new(Seen::default());
    let handler = Arc::new(handler);
    let shared = seen.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            let (seen, handler, tls) = (shared.clone(), handler.clone(), tls.clone());
            thread::spawn(move || {
                let limit = Some(Duration::from_secs(20));
                stream.set_read_timeout(limit).unwrap();
                stream.set_write_timeout(limit).unwrap();
                match tls {
                    None => answer(&mut stream, &seen, &*handler),
                    Some(config) => answer_tls(config, stream, &seen, &*handler),
                }
            });
        }
    });
    Stub { port, seen }
}

fn answer_tls(
    config: Arc<ServerConfig>,
    mut tcp: TcpStream,
    seen: &Seen,
    handler: &dyn Fn(&str) -> Reply,
) {
    let mut conn = rustls::ServerConnection::new(config).unwrap();
    while conn.is_handshaking() {
        if conn.complete_io(&mut tcp).is_err() {
            return;
        }
    }
    seen.names
        .lock()
        .unwrap()
        .push(conn.server_name().map(str::to_owned));
    let mut stream = rustls::Stream::new(&mut conn, &mut tcp);
    answer(&mut stream, seen, handler);
    conn.send_close_notify();
    let _ = conn.complete_io(&mut tcp);
}

fn fixed(r: Reply) -> Stub {
    serve(None, move |_| r.clone())
}

/// A TLS stub with a certificate for [`HOST`] made now, and that certificate as PEM.
fn tls_stub(r: Reply) -> (Stub, String) {
    let made = rcgen::generate_simple_self_signed(vec![HOST.to_owned()]).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let config = ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![made.cert.der().clone()], key)
    .unwrap();
    (
        serve(Some(Arc::new(config)), move |_| r.clone()),
        made.cert.pem(),
    )
}

// ---------------------------------------------------------------------------------------
// Running the binary

struct Run {
    code: i32,
    out: String,
    err: String,
}

impl Run {
    fn all(&self) -> String {
        format!("{}{}", self.out, self.err)
    }
    #[track_caller]
    fn has(&self, text: &str) {
        assert!(
            self.out.contains(text),
            "missing {text:?} in:\n{}",
            self.all()
        );
    }
    #[track_caller]
    fn lacks(&self, text: &str) {
        assert!(
            !self.all().contains(text),
            "found {text:?} in:\n{}",
            self.all()
        );
    }
    /// The summary counts: compared, matched, mismatched, errors.
    #[track_caller]
    fn counts(&self, compared: u64, matched: u64, mismatched: u64, errors: u64) {
        self.has(&format!(
            "\ncompared: {compared}\nmatched: {matched}\nmismatched: {mismatched}\nerrors: {errors}\n"
        ));
    }
}

fn line(method: &str, path: &str, host: &str, headers: &[(&str, &str)]) -> String {
    let headers: serde_json::Map<String, serde_json::Value> = headers
        .iter()
        .map(|(k, v)| ((*k).to_owned(), (*v).into()))
        .collect();
    serde_json::json!({"method": method, "path": path, "host": host, "headers": headers})
        .to_string()
}

fn get(path: &str) -> String {
    line("GET", path, HOST, &[])
}

fn sample(lines: &[String]) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("sample.jsonl");
    let mut text = lines.join("\n");
    text.push('\n');
    std::fs::write(&path, text).unwrap();
    (dir, path)
}

fn command() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_anvil-shadow-diff"));
    command
        .env_remove("SSL_CERT_FILE")
        .env_remove("SSL_CERT_DIR");
    command
}

fn finish(output: Output) -> Run {
    Run {
        code: output.status.code().expect("killed by a signal"),
        out: String::from_utf8(output.stdout).unwrap(),
        err: String::from_utf8(output.stderr).unwrap(),
    }
}

fn run_with(lines: &[String], baseline: &str, candidate: &str, extra: &[&str]) -> Run {
    let (_dir, path) = sample(lines);
    finish(
        command()
            .arg(&path)
            .args(["--baseline", baseline, "--candidate", candidate])
            .args(extra)
            .output()
            .unwrap(),
    )
}

fn run(lines: &[String], baseline: &Stub, candidate: &Stub, extra: &[&str]) -> Run {
    run_with(lines, &baseline.url(), &candidate.url(), extra)
}

// ---------------------------------------------------------------------------------------
// Comparison

#[test]
fn matching_responses_report_zero_mismatches() {
    let (a, b) = (fixed(ok()), fixed(ok()));
    let r = run(&[get("/one"), get("/two")], &a, &b, &[]);
    assert_eq!(r.code, 0, "{}", r.all());
    r.has("total lines: 2\n");
    r.counts(2, 2, 0, 0);
    r.lacks("MISMATCH");
    r.lacks("MATCH");
    assert_eq!((a.hits(), b.hits()), (2, 2));
}

#[test]
fn status_mismatch_is_reported_with_both_values() {
    let a = fixed(ok());
    let b = fixed(reply(404, &[("Content-Type", "text/plain")], b""));
    let r = run(&[get("/gone")], &a, &b, &[]);
    assert_eq!(r.code, 1, "{}", r.all());
    r.has("MISMATCH line=1 GET shadow.example /gone: status baseline=200 candidate=404\n");
    r.counts(1, 0, 1, 0);
}

#[test]
fn location_mismatch_is_reported_when_present() {
    let a = fixed(reply(302, &[("Location", "https://a.example/x")], b""));
    let b = fixed(reply(302, &[("Location", "https://b.example/y")], b""));
    let r = run(&[get("/go")], &a, &b, &[]);
    assert_eq!(r.code, 1);
    r.has("location baseline=\"https://a.example/x\" candidate=\"https://b.example/y\"");

    let c = fixed(reply(302, &[], b""));
    let r = run(&[get("/go")], &a, &c, &[]);
    assert_eq!(r.code, 1);
    r.has("location baseline=\"https://a.example/x\" candidate=<absent>");
}

#[test]
fn configured_header_mismatch_is_reported() {
    let a = fixed(reply(
        200,
        &[
            ("Content-Type", "text/plain"),
            ("Cache-Control", "max-age=1"),
        ],
        b"",
    ));
    let b = fixed(reply(
        200,
        &[("Content-Type", "text/html"), ("Cache-Control", "no-store")],
        b"",
    ));
    // Content-Type is compared by default; Cache-Control only when asked for.
    let r = run(&[get("/")], &a, &b, &[]);
    r.has("header content-type baseline=\"text/plain\" candidate=\"text/html\"");
    r.lacks("cache-control");
    let r = run(&[get("/")], &a, &b, &["--compare-header", "Cache-Control"]);
    r.has("header content-type baseline=\"text/plain\" candidate=\"text/html\"");
    r.has("header cache-control baseline=\"max-age=1\" candidate=\"no-store\"");
    assert_eq!(r.code, 1);
}

#[test]
fn repeated_headers_are_joined_in_order_and_absent_differs_from_empty() {
    let flags = ["--compare-header", "X-Many", "--compare-header", "X-Empty"];
    let a = fixed(reply(200, &[("X-Many", "1"), ("X-Many", "2")], b""));
    let b = fixed(reply(
        200,
        &[("X-Many", "2"), ("X-Many", "1"), ("X-Empty", "")],
        b"",
    ));
    let r = run(&[get("/")], &a, &b, &flags);
    r.has("header x-many baseline=\"1, 2\" candidate=\"2, 1\"");
    r.has("header x-empty baseline=<absent> candidate=\"\"");

    // A second Location counts too.
    let a = fixed(reply(302, &[("Location", "/a")], b""));
    let b = fixed(reply(302, &[("Location", "/a"), ("Location", "/b")], b""));
    let r = run(&[get("/")], &a, &b, &[]);
    r.has("location baseline=\"/a\" candidate=\"/a, /b\"");
}

/// Regression caught: the response body is polled, so the tool waits for (or keeps) it.
/// Regression caught: body bytes reach a report line.
#[test]
fn body_never_compared_or_logged() {
    let body = |marker: &str| {
        let mut body = marker.as_bytes().to_vec();
        body.extend((0..2_000_000u32).map(|i| (i % 251) as u8));
        body
    };
    let headers = [("Content-Type", "application/octet-stream")];
    let a = fixed(reply(200, &headers, &body("BASELINE-BODY-MARKER")));
    let b = fixed(reply(200, &headers, &body("CANDIDATE-BODY-MARKER")));
    for extra in [&[][..], &["--verbose"][..]] {
        let r = run(&[get("/big")], &a, &b, extra);
        assert_eq!(r.code, 0, "{}", r.all());
        r.counts(1, 1, 0, 0);
        r.lacks("BODY-MARKER");
        assert!(r.all().len() < 2000);
    }

    // A body that is announced and never finished: only the head may be waited for.
    let endless = Reply {
        bytes: b"HTTP/1.1 200 OK\r\nContent-Length: 1000000\r\n\r\nPARTIAL-BODY-MARKER".to_vec(),
        delay: Duration::ZERO,
        hold: true,
    };
    let (a, b) = (fixed(endless.clone()), fixed(endless));
    let started = Instant::now();
    let r = run(
        &[get("/endless")],
        &a,
        &b,
        &["--verbose", "--timeout", "10s"],
    );
    assert!(started.elapsed() < Duration::from_secs(8));
    assert_eq!(r.code, 0, "{}", r.all());
    r.counts(1, 1, 0, 0);
    r.lacks("BODY-MARKER");
}

/// Regression caught: a redirect is followed, so a third server is contacted.
#[test]
fn redirects_are_read_not_followed() {
    let third = fixed(ok());
    let to_a = format!("{}/from-baseline", third.url());
    let to_b = format!("{}/from-candidate", third.url());
    let a = fixed(reply(302, &[("Location", &to_a)], b""));
    let b = fixed(reply(302, &[("Location", &to_b)], b""));
    let r = run(&[get("/start")], &a, &b, &[]);
    assert_eq!(r.code, 1);
    r.has(&format!(
        "location baseline=\"{to_a}\" candidate=\"{to_b}\""
    ));
    assert_eq!((a.hits(), b.hits(), third.hits()), (1, 1, 0));
}

#[test]
fn verbose_flag_includes_matched_requests_in_report() {
    let (a, b) = (fixed(ok()), fixed(ok()));
    let r = run(&[get("/seen?q=1")], &a, &b, &["--verbose"]);
    assert_eq!(r.code, 0);
    r.has("MATCH line=1 GET shadow.example /seen: status=200 location=<absent> content-type=\"text/plain\"\n");
    let r = run(&[get("/seen?q=1")], &a, &b, &[]);
    r.lacks("/seen");
}

/// Regression caught: fields are joined before they are compared, so two header fields
/// equal one field holding both values with a comma.
#[test]
fn split_header_fields_differ_from_one_joined_field() {
    for (name, show) in [
        ("Set-Cookie", "baseline=<redacted> candidate=<redacted>"),
        ("X-Plain", "baseline=\"a=1, b=2\" candidate=\"a=1, b=2\""),
    ] {
        let split = fixed(reply(200, &[(name, "a=1"), (name, "b=2")], b""));
        let one = fixed(reply(200, &[(name, "a=1, b=2")], b""));
        let flags = ["--compare-header", name];
        let r = run(&[get("/")], &split, &one, &flags);
        assert_eq!(r.code, 1, "{}", r.all());
        r.counts(1, 0, 1, 0);
        r.has(&format!(
            "header {} {show} (differs in number of fields: baseline 2, candidate 1)\n",
            name.to_ascii_lowercase()
        ));
        r.lacks("redacted part");
        let r = run(&[get("/")], &split, &split, &flags);
        assert_eq!(r.code, 0, "{}", r.all());
    }
}

/// Regression caught: a difference in field count or field boundaries is described as a
/// difference in a redacted part.
#[test]
fn notes_name_field_count_and_field_boundary_differences() {
    let two = fixed(reply(302, &[("Location", "/a"), ("Location", "/b")], b""));
    let one = fixed(reply(302, &[("Location", "/a, /b")], b""));
    let r = run(&[get("/")], &two, &one, &[]);
    r.counts(1, 0, 1, 0);
    r.has("location baseline=\"/a, /b\" candidate=\"/a, /b\" (differs in number of fields: baseline 2, candidate 1)\n");

    // The count is named when the printed values differ too.
    let single = fixed(reply(302, &[("Location", "/a")], b""));
    let r = run(&[get("/")], &single, &two, &[]);
    r.has("location baseline=\"/a\" candidate=\"/a, /b\" (differs in number of fields: baseline 1, candidate 2)\n");

    let a = fixed(reply(200, &[("X-Many", "1, 2"), ("X-Many", "3")], b""));
    let b = fixed(reply(200, &[("X-Many", "1"), ("X-Many", "2, 3")], b""));
    let r = run(&[get("/")], &a, &b, &["--compare-header", "X-Many"]);
    r.counts(1, 0, 1, 0);
    r.has("header x-many baseline=\"1, 2, 3\" candidate=\"1, 2, 3\" (differs in how the fields are split)\n");
}

/// Regression caught: the binary replays more than 1000000 lines of a sample.
#[test]
fn the_binary_stops_at_a_million_lines() {
    // POST lines are never sent, so the stub stays idle and the run is quick.
    let stub = fixed(ok());
    let one = line("POST", "/", HOST, &[]);
    let (_dir, path) = sample(&vec![one; 1_000_001]);
    let r = finish(
        command()
            .arg(&path)
            .args(["--baseline", &stub.url(), "--candidate", &stub.url()])
            .output()
            .unwrap(),
    );
    r.has("sample truncated: only the first 1000000 lines were used\ntotal lines: 1000000\n");
    assert_eq!(stub.hits(), 0);
}

// ---------------------------------------------------------------------------------------
// What is sent, and where

/// Regression caught: a header outside the allowlist (credentials above all) is replayed.
#[test]
fn replay_header_allowlist_default_excludes_authorization_and_cookie() {
    let (a, b) = (fixed(ok()), fixed(ok()));
    let headers = [
        ("User-Agent", "probe/1"),
        ("Authorization", "Bearer SECRET-AUTH"),
        ("cookie", "session=SECRET-COOKIE"),
        ("Proxy-Authorization", "Basic SECRET-PROXY"),
        ("Set-Cookie", "SECRET-SET"),
        ("X-Other", "not-asked-for"),
    ];
    let lines = [line("GET", "/", "Shadow.Example:8443", &headers)];
    let r = run(&lines, &a, &b, &[]);
    assert_eq!(r.code, 0, "{}", r.all());
    for stub in [&a, &b] {
        let head = stub.heads().remove(0);
        let lower = head.to_ascii_lowercase();
        assert!(
            lower.contains("\r\nhost: shadow.example:8443\r\n"),
            "{head}"
        );
        assert!(head.contains("Shadow.Example:8443"), "{head}");
        assert!(lower.contains("\r\nuser-agent: probe/1\r\n"), "{head}");
        for absent in [
            "secret",
            "authorization",
            "cookie",
            "x-other",
            "content-length",
        ] {
            assert!(!lower.contains(absent), "{absent} in {head}");
        }
    }

    let r = run(&lines, &a, &b, &["--replay-header", "x-OTHER"]);
    assert_eq!(r.code, 0, "{}", r.all());
    let head = a.heads().remove(1).to_ascii_lowercase();
    assert!(head.contains("\r\nx-other: not-asked-for\r\n"), "{head}");
    assert!(head.contains("\r\nuser-agent: probe/1\r\n"), "{head}");
    assert!(!head.contains("secret"), "{head}");
}

/// Regression caught: a credential or framing header can be added to the replay allowlist.
#[test]
fn credential_and_framing_headers_are_refused_in_replay_header() {
    let (a, b) = (fixed(ok()), fixed(ok()));
    for name in [
        "Authorization",
        "cookie",
        "Proxy-Authorization",
        "Set-Cookie",
        "Host",
        "Connection",
        "Content-Length",
        "Transfer-Encoding",
        "Upgrade",
        "TE",
        "Trailer",
        "Keep-Alive",
        "Proxy-Connection",
        "proxy-anything",
        "Expect",
        "bad name: SECRET-ARG",
    ] {
        let r = run(&[get("/")], &a, &b, &["--replay-header", name]);
        assert_eq!(r.code, 2, "{name}: {}", r.all());
        r.lacks("SECRET-ARG");
    }
    assert_eq!((a.hits(), b.hits()), (0, 0));
    let r = run(
        &[get("/")],
        &a,
        &b,
        &["--compare-header", "bad: SECRET-ARG"],
    );
    assert_eq!(r.code, 2);
    r.lacks("SECRET-ARG");
}

/// Regression caught: a method other than GET or HEAD is sent.
#[test]
fn only_get_and_head_are_sent() {
    let (a, b) = (fixed(ok()), fixed(ok()));
    let lines: Vec<String> = [
        "POST", "PUT", "DELETE", "OPTIONS", "PATCH", "get", "GET", "HEAD",
    ]
    .iter()
    .map(|m| line(m, "/m", HOST, &[]))
    .collect();
    let r = run(&lines, &a, &b, &[]);
    assert_eq!(r.code, 0, "{}", r.all());
    r.has("total lines: 8\n");
    r.has("skipped (method not GET or HEAD): 6\n");
    r.counts(2, 2, 0, 0);
    for stub in [&a, &b] {
        let mut first: Vec<String> = stub
            .heads()
            .iter()
            .map(|h| h.lines().next().unwrap().to_owned())
            .collect();
        first.sort();
        assert_eq!(first, ["GET /m HTTP/1.1", "HEAD /m HTTP/1.1"]);
    }
}

/// Regression caught: the client normalises a path or sends an absolute URI.
/// Regression caught: a path or Host from the sample chooses the server connected to.
#[test]
fn paths_reach_the_server_unchanged_and_never_change_the_target() {
    let third = fixed(ok());
    let (a, b) = (fixed(ok()), fixed(ok()));
    let elsewhere = format!("127.0.0.1:{}", third.port);
    let paths = [
        format!("//{elsewhere}/x"),
        "//other.example/y".to_owned(),
        "/a/../b/./c/..".to_owned(),
        "/back\\slash\\..\\x".to_owned(),
        "/%2e%2E/%zz/%41?q=%20&r=a//b/../?".to_owned(),
        "/empty-query?".to_owned(),
        "/@other.example:80/".to_owned(),
        "////".to_owned(),
    ];
    let mut lines: Vec<String> = paths.iter().map(|p| get(p)).collect();
    // The Host header names another server; the connection must not follow it.
    lines.push(line("GET", "/by-host", &elsewhere, &[]));
    let r = run(&lines, &a, &b, &["--concurrency", "1"]);
    assert_eq!(r.code, 0, "{}", r.all());
    r.counts(9, 9, 0, 0);
    for stub in [&a, &b] {
        let heads = stub.heads();
        for (head, path) in heads.iter().zip(&paths) {
            assert!(
                head.starts_with(&format!("GET {path} HTTP/1.1\r\n")),
                "{path}: {head}"
            );
            assert!(head.contains(&format!("\r\nhost: {HOST}\r\n")), "{head}");
        }
        assert_eq!(heads.len(), 9);
    }
    assert_eq!(third.hits(), 0);
}

/// Regression caught: a sample line that is not validated reaches the wire.
#[test]
fn invalid_sample_lines_are_skipped_and_counted_without_content() {
    let (a, b) = (fixed(ok()), fixed(ok()));
    let long = format!("/{}", "a".repeat(600 * 1024));
    let lines = [
        "not json SECRET-LINE".to_owned(),
        String::new(),
        get("http://other.example/SECRET-LINE"),
        get("/has space SECRET-LINE"),
        get("/crlf\r\nX-Injected: SECRET-LINE"),
        line("GET", "/", "a.example/SECRET-LINE", &[]),
        line("GET", "/", HOST, &[("User-Agent", "x\r\nSECRET-LINE: 1")]),
        line("GET", "/", HOST, &[("Content-Length", "5")]),
        line("G T", "/SECRET-LINE", HOST, &[]),
        get(&long),
        // Valid, but past what an HTTP request target can hold.
        get(&format!("/{}", "b".repeat(70_000))),
        get("/fine"),
    ];
    let r = run(&lines, &a, &b, &[]);
    assert_eq!(r.code, 0, "{}", r.all());
    r.has("total lines: 12\n");
    r.has("skipped (invalid line): 11\n");
    r.counts(1, 1, 0, 0);
    r.lacks("SECRET-LINE");
    assert_eq!((a.hits(), b.hits()), (1, 1));
}

// ---------------------------------------------------------------------------------------
// Privacy of the output

/// Regression caught: a query, a replayed header value, a Location query, fragment or
/// userinfo, or a body is printed in a match, mismatch or error line.
#[test]
fn secrets_never_appear_in_output_at_any_verbosity() {
    let location = "https://user:SECRET-USERINFO@t.example/p?t=SECRET-LOC#SECRET-FRAG";
    let other = "https://t.example/q?t=SECRET-LOC2";
    let a = fixed(reply(
        302,
        &[("Location", location), ("Set-Cookie", "s=SECRET-SETA")],
        b"SECRET-BODY-A",
    ));
    let b = fixed(reply(
        302,
        &[("Location", other), ("Set-Cookie", "s=SECRET-SETB")],
        b"SECRET-BODY-B",
    ));
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let closed = format!("http://{}", dead.local_addr().unwrap());
    drop(dead);
    let lines = [line(
        "GET",
        "/visible?token=SECRET-QUERY",
        HOST,
        &[("User-Agent", "SECRET-AGENT"), ("X-Key", "SECRET-KEY")],
    )];
    let flags = [
        "--replay-header",
        "X-Key",
        "--compare-header",
        "Set-Cookie",
        "--compare-header",
        "Location",
    ];
    let verbose: Vec<&str> = flags.iter().copied().chain(["--verbose"]).collect();
    for extra in [&flags[..], &verbose[..]] {
        let mismatch = run(&lines, &a, &b, extra);
        mismatch.has("MISMATCH line=1 GET shadow.example /visible: ");
        mismatch.has("location baseline=\"https://t.example/p\" candidate=\"https://t.example/q\"");
        mismatch.has("header set-cookie baseline=<redacted> candidate=<redacted>");
        let matched = run(&lines, &a, &a, extra);
        assert_eq!(matched.code, 0, "{}", matched.all());
        let failed = run_with(&lines, &a.url(), &closed, extra);
        failed.has("ERROR line=1 GET shadow.example /visible: candidate: cannot connect\n");
        for r in [mismatch, matched, failed] {
            r.lacks("SECRET");
            r.lacks("token=");
        }
    }
    // The secrets did travel, so their absence above means something.
    assert!(a.heads()[0].contains("SECRET-QUERY"));
    assert!(a.heads()[0].contains("SECRET-AGENT"));
}

/// Regression caught: Location is compared after redaction, hiding a real difference.
#[test]
fn location_difference_only_in_redacted_parts_is_still_a_mismatch() {
    for (one, two, note) in [
        (
            "/p?a=SECRET-1",
            "/p?a=SECRET-2",
            "differs in query or fragment",
        ),
        ("/p#SECRET-1", "/p", "differs in query or fragment"),
        (
            "https://SECRET-1@t.example/p",
            "https://SECRET-2@t.example/p",
            "differs in userinfo",
        ),
    ] {
        let a = fixed(reply(302, &[("Location", one)], b""));
        let b = fixed(reply(302, &[("Location", two)], b""));
        let r = run(&[get("/")], &a, &b, &[]);
        assert_eq!(r.code, 1, "{}", r.all());
        r.has(note);
        r.counts(1, 0, 1, 0);
        r.lacks("SECRET");
    }
}

/// Regression caught: the values of credential headers named in --compare-header print.
#[test]
fn sensitive_compare_headers_are_compared_but_redacted() {
    for name in [
        "Authorization",
        "Cookie",
        "Proxy-Authorization",
        "Set-Cookie",
    ] {
        let a = fixed(reply(200, &[(name, "SECRET-A")], b""));
        let b = fixed(reply(200, &[(name, "SECRET-B")], b""));
        let r = run(
            &[get("/")],
            &a,
            &b,
            &["--compare-header", name, "--verbose"],
        );
        assert_eq!(r.code, 1, "{}", r.all());
        r.has(&format!(
            "header {} baseline=<redacted> candidate=<redacted>",
            name.to_ascii_lowercase()
        ));
        r.lacks("SECRET");
    }
}

/// Regression caught: a query inside Content-Location, Link or Refresh is printed.
#[test]
fn url_bearing_compare_headers_are_redacted_like_location() {
    let headers = [
        ("Content-Location", "/c?k=SECRET-C"),
        ("Link", "</l?k=SECRET-L>; rel=next"),
        ("Refresh", "0; url=/r?k=SECRET-R"),
    ];
    let a = fixed(reply(200, &headers, b""));
    let b = fixed(reply(200, &[], b""));
    let flags = [
        "--compare-header",
        "Content-Location",
        "--compare-header",
        "Link",
        "--compare-header",
        "Refresh",
    ];
    let r = run(&[get("/")], &a, &b, &flags);
    r.has("header content-location baseline=\"/c\" candidate=<absent>");
    r.has("header link baseline=<redacted> candidate=<absent>");
    r.has("header refresh baseline=<redacted> candidate=<absent>");
    r.lacks("SECRET");
}

/// Regression caught: server bytes reach the terminal unescaped, or without a length cap.
#[test]
fn printed_values_are_escaped_and_capped() {
    let a = fixed(raw(
        b"HTTP/1.1 200 OK\r\nContent-Type: a\tb\x9b31m\"c\\\r\nContent-Length: 0\r\n\r\n",
    ));
    let long = format!("{}END-OF-VALUE", "v".repeat(5000));
    let b = fixed(reply(200, &[("Content-Type", &long)], b""));
    let r = run(&[get("/")], &a, &b, &[]);
    r.has("baseline=\"a\\x09b\\x9b31m\\x22c\\x5c\"");
    r.has("...(truncated)");
    r.lacks("END-OF-VALUE");
    assert!(
        r.all()
            .chars()
            .all(|c| c == '\n' || (' '..='~').contains(&c))
    );
    assert!(r.all().len() < 1500);

    let other = format!("{}OTHER-END", "v".repeat(5000));
    let c = fixed(reply(200, &[("Content-Type", &other)], b""));
    let r = run(&[get("/")], &b, &c, &[]);
    assert_eq!(r.code, 1);
    r.has("differs past the shown part");

    // A long path is cut too.
    let path = format!("/{}", "p".repeat(5000));
    let r = run(&[get(&path)], &b, &c, &[]);
    assert!(r.all().len() < 1500, "{}", r.all().len());
}

// ---------------------------------------------------------------------------------------
// Base URLs, flags, exit codes

/// Regression caught: a base URL with credentials or a path is accepted, or echoed.
#[test]
fn bad_base_urls_are_rejected_without_echo() {
    let good = fixed(ok());
    for bad in [
        "http://user:SECRET-URL@127.0.0.1:1",
        "http://SECRET-URL@127.0.0.1:1",
        "http://127.0.0.1:1/SECRET-URL",
        "http://127.0.0.1:1?SECRET-URL",
        "http://127.0.0.1:1/?SECRET-URL",
        "http://127.0.0.1:1#SECRET-URL",
        "http://127.0.0.1:1//",
        "ftp://SECRET-URL.example",
        "SECRET-URL.example:80",
        "http://",
        "http://SECRET-URL.example:0",
        "http://SECRET-URL.example:99999",
        "http://SECRET URL.example",
        "http:\\\\SECRET-URL.example",
    ] {
        for (baseline, candidate) in [(bad, good.url()), (good.url().as_str(), bad.to_owned())] {
            let r = run_with(&[get("/")], baseline, &candidate, &[]);
            assert_eq!(r.code, 2, "{bad}: {}", r.all());
            r.lacks("SECRET");
        }
    }
    assert_eq!(good.hits(), 0);

    // A mistyped flag or a stray argument must not echo a URL either.
    let (_dir, path) = sample(&[get("/")]);
    for args in [
        vec!["--basline=http://u:SECRET-URL@h.example"],
        vec!["http://u:SECRET-URL@h.example"],
        vec!["u:SECRET-URL@h.example"],
    ] {
        let r = finish(
            command()
                .arg(&path)
                .args(["--baseline", &good.url(), "--candidate", &good.url()])
                .args(&args)
                .output()
                .unwrap(),
        );
        assert_eq!(r.code, 2);
        r.lacks("SECRET");
    }
}

#[test]
fn a_trailing_slash_and_a_host_name_are_accepted_in_a_base_url() {
    let a = fixed(ok());
    let url = format!("HTTP://localhost:{}/", a.port);
    let r = run_with(&[get("/")], &url, &url, &[]);
    assert_eq!(r.code, 0, "{}", r.all());
    assert_eq!(a.hits(), 2);
}

#[test]
fn bad_flags_and_unreadable_samples_are_fatal() {
    let a = fixed(ok());
    for extra in [
        ["--concurrency", "0"],
        ["--concurrency", "65"],
        ["--timeout", "999ms"],
        ["--timeout", "61s"],
        ["--timeout", "5"],
        ["--timeout", "-1s"],
    ] {
        let r = run(&[get("/")], &a, &a, &extra);
        assert_eq!(r.code, 2, "{extra:?}: {}", r.all());
    }
    let r = run(
        &[get("/")],
        &a,
        &a,
        &["--concurrency", "64", "--timeout", "60000ms"],
    );
    assert_eq!(r.code, 0, "{}", r.all());

    let dir = tempfile::tempdir().unwrap();
    for path in [dir.path().join("missing"), dir.path().to_path_buf()] {
        let r = finish(
            command()
                .arg(&path)
                .args(["--baseline", &a.url(), "--candidate", &a.url()])
                .output()
                .unwrap(),
        );
        assert_eq!(r.code, 2, "{}", r.all());
        assert!(r.out.is_empty());
    }
}

#[test]
fn nothing_compared_exits_one() {
    let a = fixed(ok());
    let r = run(&[line("POST", "/", HOST, &[])], &a, &a, &[]);
    assert_eq!(r.code, 1, "{}", r.all());
    r.counts(0, 0, 0, 0);
    let r = run(&[], &a, &a, &[]);
    assert_eq!(r.code, 1);
}

/// A loopback address that refuses connections for as long as the first value is held.
fn refused() -> (impl Sized, SocketAddr) {
    // The client's end of an open connection: its port is in use and nothing listens on
    // it. (A socket only bound would not do: macOS leaves its SYNs unanswered.)
    let server = TcpListener::bind("127.0.0.1:0").unwrap();
    let client = TcpStream::connect(server.local_addr().unwrap()).unwrap();
    let (accepted, _) = server.accept().unwrap();
    let address = client.local_addr().unwrap();
    ((client, accepted), address)
}

/// Regression caught: the port of the "refused" side is free, so a stub of a test running
/// beside this one can be given it and answer.
#[test]
fn the_refused_address_stays_reserved() {
    let (_held, address) = refused();
    // Without SO_REUSEADDR, which the standard library's listener sets.
    let other = tokio::net::TcpSocket::new_v4().unwrap();
    let taken = other.bind(address);
    assert_eq!(taken.map_err(|e| e.kind()), Err(ErrorKind::AddrInUse));
    drop(other);
    let connected = TcpStream::connect(address).map(drop);
    assert_eq!(
        connected.map_err(|e| e.kind()),
        Err(ErrorKind::ConnectionRefused)
    );
}

/// Regression caught: a failed side is counted as a match.
#[test]
fn failures_on_either_side_are_errors_never_matches() {
    let good = fixed(ok());
    let (_held, address) = refused();
    let closed = format!("http://{address}");
    let slow = fixed(Reply {
        delay: Duration::from_secs(5),
        ..ok()
    });
    let garbage = fixed(raw(b"this is not HTTP SECRET-WIRE\r\n\r\n"));
    let silent = fixed(raw(b""));
    for (bad, reason) in [
        (closed, "cannot connect"),
        (slow.url(), "timed out"),
        (garbage.url(), "protocol error"),
        (silent.url(), "protocol error"),
    ] {
        for (baseline, candidate, side) in [
            (&bad, good.url(), "baseline"),
            (&good.url(), bad.clone(), "candidate"),
        ] {
            let started = Instant::now();
            let r = run_with(
                &[get("/f?k=SECRET-Q")],
                baseline,
                &candidate,
                &["--timeout", "1s"],
            );
            assert!(started.elapsed() < Duration::from_secs(4), "{reason}");
            assert_eq!(r.code, 1, "{}", r.all());
            r.has(&format!(
                "ERROR line=1 GET shadow.example /f: {side}: {reason}\n"
            ));
            r.counts(0, 0, 0, 1);
            r.lacks("SECRET");
        }
    }
    // Both sides failing alike is still not a match.
    let r = run_with(&[get("/")], &garbage.url(), &garbage.url(), &[]);
    r.counts(0, 0, 0, 1);
}

/// Regression caught: after a baseline failure the candidate is still loaded.
#[test]
fn a_baseline_failure_sends_nothing_to_the_candidate() {
    let bad = fixed(raw(b""));
    let candidate = fixed(ok());
    let r = run(&[get("/")], &bad, &candidate, &[]);
    assert_eq!(r.code, 1);
    assert_eq!(candidate.hits(), 0);
}

// ---------------------------------------------------------------------------------------
// TLS

/// Regression caught: the candidate certificate is not verified without the flag, or the
/// flag also turns off verification of the baseline.
#[test]
fn insecure_candidate_flag_required_for_self_signed_cert() {
    let plain = fixed(ok());
    let (tls, _) = tls_stub(ok());

    let r = run_with(&[get("/")], &plain.url(), &tls.https(), &[]);
    assert_eq!(r.code, 1, "{}", r.all());
    r.has("candidate: TLS handshake failed\n");
    r.counts(0, 0, 0, 1);
    assert_eq!(tls.hits(), 0);

    let r = run_with(
        &[get("/")],
        &plain.url(),
        &tls.https(),
        &["--insecure-candidate"],
    );
    assert_eq!(r.code, 0, "{}", r.all());
    r.counts(1, 1, 0, 0);

    let r = run_with(
        &[get("/")],
        &tls.https(),
        &plain.url(),
        &["--insecure-candidate"],
    );
    assert_eq!(r.code, 1, "{}", r.all());
    r.has("baseline: TLS handshake failed\n");
    assert_eq!(tls.hits(), 1);
}

/// Regression caught: SNI and verification use the base URL's address instead of the
/// sample's Host name. The in-test certificate is trusted through `SSL_CERT_FILE`.
#[test]
fn tls_name_comes_from_the_sample_host() {
    let (tls, pem) = tls_stub(ok());
    let (_dir, path) = sample(&[
        line("GET", "/", &format!("{HOST}:8443"), &[]),
        line("GET", "/", "wrong.example", &[]),
        line("GET", "/", "under_score-.example", &[]),
    ]);
    let roots = path.with_file_name("roots.pem");
    std::fs::write(&roots, pem).unwrap();
    let r = finish(
        command()
            .env("SSL_CERT_FILE", &roots)
            .arg(&path)
            .args(["--baseline", &tls.https(), "--candidate", &tls.https()])
            .args(["--concurrency", "1"])
            .output()
            .unwrap(),
    );
    assert_eq!(r.code, 1, "{}", r.all());
    r.counts(1, 1, 0, 2);
    r.has("ERROR line=2 GET wrong.example /: baseline: TLS handshake failed\n");
    r.has("ERROR line=3 GET under_score-.example /: baseline: ");
    let names = tls.seen.names.lock().unwrap().clone();
    assert_eq!(names[..2], [Some(HOST.to_owned()), Some(HOST.to_owned())]);
}

/// A host the sample format accepts but TLS cannot name is an error, with no connection.
/// Regression caught: another name (the base address) is used in its place.
#[test]
fn a_host_that_is_no_tls_name_is_an_error() {
    let (tls, _) = tls_stub(ok());
    let lines = [line("GET", "/", "999.999.999.999", &[])];
    let r = run_with(&lines, &tls.https(), &tls.https(), &[]);
    r.has("baseline: invalid server name\n");
    r.counts(0, 0, 0, 1);
    assert_eq!(tls.hits(), 0);
}

// ---------------------------------------------------------------------------------------
// Load

/// Regression caught: requests are started without waiting for a permit.
#[test]
fn concurrency_cap_holds_under_large_sample() {
    let stub = fixed(Reply {
        delay: Duration::from_millis(20),
        ..ok()
    });
    let lines: Vec<String> = (0..200).map(|i| get(&format!("/{i}"))).collect();
    // One stub is both sides, so its peak is everything in flight.
    for (extra, cap) in [(&["--concurrency", "3"][..], 3), (&[][..], 4)] {
        stub.seen.peak.store(0, Ordering::SeqCst);
        let r = run(&lines, &stub, &stub, extra);
        assert_eq!(r.code, 0, "{}", r.all());
        r.counts(200, 200, 0, 0);
        let peak = stub.seen.peak.load(Ordering::SeqCst);
        assert!(peak <= cap, "peak {peak} over {cap}");
        assert!(peak >= 2, "requests never overlapped");
    }
    assert_eq!(stub.hits(), 800);
}

/// Regression caught: requests go on being sent after the report has nowhere to go.
#[test]
fn a_closed_report_stops_the_run() {
    let stub = fixed(Reply {
        delay: Duration::from_millis(20),
        ..ok()
    });
    let lines: Vec<String> = (0..200).map(|i| get(&format!("/{i}"))).collect();
    let (_dir, path) = sample(&lines);
    let mut child = command()
        .arg(&path)
        .args(["--baseline", &stub.url(), "--candidate", &stub.url()])
        .arg("--verbose")
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let r = child.wait_with_output().unwrap();
    assert_eq!(r.status.code(), Some(2));
    let err = String::from_utf8(r.stderr).unwrap();
    assert!(err.starts_with("error: cannot write the report: "), "{err}");
    assert!(stub.hits() < 100, "{} requests", stub.hits());
}

#[test]
fn help_states_the_limits() {
    let r = finish(command().arg("--help").output().unwrap());
    assert_eq!(r.code, 0);
    for text in [
        "HTTP/1.1 only",
        "GET and HEAD",
        "--insecure-candidate",
        "Host name",
        "values are printed",
        "Exit",
    ] {
        r.has(text);
    }
}
