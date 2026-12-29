//! HTTP/2 on HTTPS listeners: the `h2` client crate over tokio-rustls (ALPN h2), plus a few
//! hand-built frames for requests the client crate refuses to send. Certificates are
//! generated at runtime; no key is committed.

mod common;

use anvil::AccessLog;
use bytes::Bytes;
use common::*;
use h2::client::SendRequest;
use http::{HeaderMap, Request};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

struct H2 {
    anvil: Anvil,
    up: Upstream,
    ca: Ca,
    _dir: tempfile::TempDir,
}

/// An HTTPS listener in front of `up`. Certificates `a` (a.test, www.a.test; the default)
/// and `b` (b.test). `limits` is prepended (for `[global.limits]`), `extra` appended.
async fn start_h2(up: Upstream, limits: &str, extra: &str) -> H2 {
    start_h2_with(up, limits, extra, "").await
}

/// `start_h2` with `upstream_extra` lines added to the `app` upstream.
async fn start_h2_with(up: Upstream, limits: &str, extra: &str, upstream_extra: &str) -> H2 {
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test", "www.a.test"]);
    ca.write_leaf(&certs, "b", &["b.test"]);
    let global = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{limits}\n",
        certs.display()
    );
    let cfg = config(up.addr, "5s", &global, extra)
        .replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
        .replace(
            "timeout = \"5s\"",
            &format!("timeout = \"5s\"\n{upstream_extra}"),
        );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = server_tls(&certs, Some("a"));
    let anvil = start_with_tls(&cfg, access, log, Some(tls)).await;
    H2 {
        anvil,
        up,
        ca,
        _dir: dir,
    }
}

async fn hello() -> Upstream {
    upstream(|_| ok("hello")).await
}

/// An h2 client connection (SNI a.test) and the task driving it.
async fn connect(t: &H2) -> (SendRequest<Bytes>, JoinHandle<Result<(), h2::Error>>) {
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    assert_eq!(c.stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    (send, tokio::spawn(conn))
}

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }
}

/// What a request sends: method, authority, path, extra headers, DATA frames, and whether
/// trailers end the stream.
struct Send<'a> {
    method: &'a str,
    authority: &'a str,
    path: &'a str,
    headers: &'a [(&'a str, &'a str)],
    body: &'a [&'a [u8]],
    trailers: bool,
}

impl<'a> Send<'a> {
    fn get(path: &'a str) -> Self {
        Send {
            method: "GET",
            authority: "a.test",
            path,
            headers: &[],
            body: &[],
            trailers: false,
        }
    }
}

/// Sends one request and reads the whole response. Errors are the stream's reset or the
/// connection's error, as the client saw them.
async fn send(sr: &SendRequest<Bytes>, s: Send<'_>) -> Result<Resp, h2::Error> {
    let mut b = Request::builder()
        .method(s.method)
        .uri(format!("https://{}{}", s.authority, s.path));
    for (n, v) in s.headers {
        b = b.header(*n, *v);
    }
    let req = b.body(()).unwrap();
    let mut sr = sr.clone().ready().await?;
    let end = s.body.is_empty() && !s.trailers;
    let (resp, mut tx) = sr.send_request(req, end)?;
    for (i, chunk) in s.body.iter().enumerate() {
        let last = i + 1 == s.body.len() && !s.trailers;
        // A stream the server already answered may refuse more data; the response says why.
        let _ = tx.send_data(Bytes::copy_from_slice(chunk), last);
    }
    if s.trailers {
        let mut t = HeaderMap::new();
        t.insert("x-trailer", "t".parse().unwrap());
        let _ = tx.send_trailers(t);
    }
    let resp = tokio::time::timeout(WAIT, resp)
        .await
        .expect("a response")?;
    let (parts, mut body) = resp.into_parts();
    let mut data = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.expect("body") {
        let chunk = chunk?;
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    Ok(Resp {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body: data,
    })
}

async fn get(sr: &SendRequest<Bytes>, path: &str) -> Resp {
    send(sr, Send::get(path)).await.unwrap()
}

// ---- hand-built frames, for what the h2 client refuses to send ----

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const RST_STREAM: u8 = 3;
const GOAWAY: u8 = 7;
const HEADERS: u8 = 1;
const WINDOW_UPDATE: u8 = 8;

fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut f = vec![len[1], len[2], len[3], ty, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

fn hpack_str(s: &[u8]) -> Vec<u8> {
    assert!(s.len() < 127);
    let mut v = vec![u8::try_from(s.len()).unwrap()];
    v.extend_from_slice(s);
    v
}

/// A GET for https://a.test/ with `extra` fields, END_STREAM and END_HEADERS set. Every
/// field is a literal without indexing, so no HPACK state is needed.
fn get_headers(stream: u32, extra: &[(&[u8], &[u8])]) -> Vec<u8> {
    // :method GET, :scheme https, :path / (static table entries 2, 7, 4).
    let mut block = vec![0x82, 0x87, 0x84];
    // :authority (static name 1) a.test.
    block.push(0x01);
    block.extend(hpack_str(b"a.test"));
    for (n, v) in extra {
        block.push(0x00);
        block.extend(hpack_str(n));
        block.extend(hpack_str(v));
    }
    frame(HEADERS, 0x5, stream, &block)
}

#[derive(Debug, PartialEq)]
enum Ev {
    Settings(Vec<(u16, u32)>),
    WindowUpdate(u32, u32),
    /// A response HEADERS frame and the first byte of its block (0x88 is `:status 200`,
    /// 0x8c is `:status 400`).
    Headers(u32, u8),
    Reset(u32, u32),
    GoAway(u32),
    Other(u8),
    Closed,
}

struct Raw {
    s: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
}

impl Raw {
    async fn open(t: &H2) -> Raw {
        let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
            .await
            .unwrap();
        let mut raw = Raw { s: c.stream };
        let mut hello = PREFACE.to_vec();
        hello.extend(frame(SETTINGS, 0, 0, &[]));
        raw.s.write_all(&hello).await.unwrap();
        raw
    }

    async fn send(&mut self, bytes: &[u8]) {
        self.s.write_all(bytes).await.unwrap();
    }

    /// The next frame as an event. SETTINGS and PING are acknowledged on the way.
    async fn next(&mut self, wait: Duration) -> Ev {
        let mut head = [0u8; 9];
        match tokio::time::timeout(wait, self.s.read_exact(&mut head)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Ev::Closed,
            Err(_) => panic!("no frame within {wait:?}"),
        }
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (ty, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut p = vec![0u8; len];
        self.s.read_exact(&mut p).await.unwrap();
        let word = |i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
        match ty {
            SETTINGS if flags & 1 == 0 => {
                self.send(&frame(SETTINGS, 1, 0, &[])).await;
                let pairs = p
                    .chunks(6)
                    .map(|c| {
                        (
                            u16::from_be_bytes([c[0], c[1]]),
                            u32::from_be_bytes([c[2], c[3], c[4], c[5]]),
                        )
                    })
                    .collect();
                Ev::Settings(pairs)
            }
            PING if flags & 1 == 0 => {
                self.send(&frame(PING, 1, 0, &p)).await;
                Ev::Other(PING)
            }
            WINDOW_UPDATE => Ev::WindowUpdate(stream, word(0) & 0x7fff_ffff),
            HEADERS => Ev::Headers(stream, p[0]),
            RST_STREAM => Ev::Reset(stream, word(0)),
            GOAWAY => Ev::GoAway(word(4)),
            other => Ev::Other(other),
        }
    }

    /// The first HEADERS, RST_STREAM or GOAWAY for `stream` (or a GOAWAY / close).
    async fn outcome(&mut self, stream: u32) -> Ev {
        loop {
            match self.next(WAIT).await {
                e @ (Ev::Headers(s, _) | Ev::Reset(s, _)) if s == stream => return e,
                e @ (Ev::GoAway(_) | Ev::Closed) => return e,
                _ => {}
            }
        }
    }
}

const PROTOCOL_ERROR: u32 = 1;

// ---- tests ----

/// Regression caught: the `h2` ALPN result is still closed, or the request reaches the
/// upstream as something other than an HTTP/1.1 request with the client-facing scheme.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_get_proxied() {
    let t = start_h2(hello().await, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = get(&sr, "/p?q=1").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"hello");
    assert_eq!(r.header("content-length"), Some("5"));
    let seen = t.up.seen();
    assert_eq!(seen[0].request_line(), "GET /p?q=1 HTTP/1.1");
    assert_eq!(seen[0].header("host").as_deref(), Some("a.test"));
    assert_eq!(
        seen[0].header("x-forwarded-proto").as_deref(),
        Some("https")
    );
    assert!(seen[0].header("content-length").is_none());
    assert!(seen[0].header("transfer-encoding").is_none());
}

/// Regression caught: client headers some backends honor to override the path or client
/// IP reached the upstream as sent over HTTP/2. A rule that sets one deliberately still does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_client_override_headers_dropped_rule_set_kept() {
    let rule = r#"
[[listeners.rules]]
then = [{ set_header = { name = "X-Forwarded-Prefix", value = "/app" } }]
"#;
    let t = start_h2(hello().await, "", rule).await;
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            headers: &[
                ("x-original-url", "/admin"),
                ("x-rewrite-url", "/admin"),
                ("fastly-client-ip", "6.6.6.6"),
                ("x-originating-ip", "6.6.6.6"),
                ("x-forwarded-method", "DELETE"),
                ("cf-connecting-ipv6", "2001:db8::6"),
                ("x-forwarded-prefix", "/evil"),
            ],
            ..Send::get("/")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    let seen = t.up.seen();
    for n in [
        "x-original-url",
        "x-rewrite-url",
        "fastly-client-ip",
        "x-originating-ip",
        "x-forwarded-method",
        "cf-connecting-ipv6",
    ] {
        assert!(seen[0].header(n).is_none(), "{n}");
    }
    assert_eq!(
        seen[0].header("x-forwarded-prefix").as_deref(),
        Some("/app")
    );
}

/// Regression caught: the request body is not forwarded (or a trailers frame from the
/// client fails or hangs the upstream request). A body without Content-Length goes
/// upstream chunked, one with it keeps its length; `te: trailers` never reaches the
/// HTTP/1 upstream and trailers are discarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_post_body_forwarded_upstream_as_h1() {
    let t = start_h2(hello().await, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            method: "POST",
            authority: "a.test",
            path: "/f",
            headers: &[("te", "trailers")],
            body: &[b"hello ", b"world"],
            trailers: true,
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    let r = send(
        &sr,
        Send {
            method: "POST",
            authority: "a.test",
            path: "/g",
            headers: &[("content-length", "5")],
            body: &[b"hel", b"lo"],
            trailers: false,
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    let seen = t.up.seen();
    assert_eq!(seen[0].request_line(), "POST /f HTTP/1.1");
    assert_eq!(seen[0].body, b"hello world");
    assert_eq!(
        seen[0].header("transfer-encoding").as_deref(),
        Some("chunked")
    );
    assert!(seen[0].header("te").is_none());
    assert!(seen[0].header("x-trailer").is_none());
    assert_eq!(seen[1].body, b"hello");
    assert_eq!(seen[1].header("content-length").as_deref(), Some("5"));
}

/// Regression caught: the driver serves one stream and closes, or streams are serialised
/// into one at a time on the upstream side and lost. 50 concurrent streams on one
/// connection all succeed and each gets its own log line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_many_streams_one_connection() {
    // One client holds more requests than the default share (live limit / 8): the 0.5.0 limits.
    let t = start_h2_with(hello().await, "", "", "adaptive_limit = false").await;
    let (sr, _conn) = connect(&t).await;
    let mut tasks = Vec::new();
    for i in 0..50 {
        let sr = sr.clone();
        tasks.push(tokio::spawn(async move {
            let path = format!("/s{i}");
            send(&sr, Send::get(&path)).await.unwrap()
        }));
    }
    for task in tasks {
        let r = task.await.unwrap();
        assert_eq!(r.status, 200);
        assert_eq!(r.body, b"hello");
    }
    assert_eq!(t.up.seen().len(), 50);
    let lines = t.anvil.log.lines(50).await;
    assert_eq!(lines.len(), 50);
    assert!(
        lines
            .iter()
            .all(|l| l["proto"] == "h2" && l["status"] == 200)
    );
}

/// Regression caught: every HTTP/2 value left at the library default (spec 9.2). The
/// server's SETTINGS frame and connection WINDOW_UPDATE carry the pinned values.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_settings_are_pinned() {
    let t = start_h2(hello().await, "", "").await;
    let mut raw = Raw::open(&t).await;
    let mut settings = None;
    let mut conn_window = None;
    while settings.is_none() || conn_window.is_none() {
        match raw.next(WAIT).await {
            Ev::Settings(s) if settings.is_none() => settings = Some(s),
            Ev::WindowUpdate(0, inc) => conn_window = Some(inc),
            Ev::Closed => panic!("closed"),
            _ => {}
        }
    }
    let mut s = settings.unwrap();
    s.sort_unstable();
    assert_eq!(
        s,
        [
            (1, 4096),      // HEADER_TABLE_SIZE
            (3, 100),       // MAX_CONCURRENT_STREAMS
            (4, 1_048_576), // INITIAL_WINDOW_SIZE
            (5, 16_384),    // MAX_FRAME_SIZE
            (6, 16_384),    // MAX_HEADER_LIST_SIZE
        ]
    );
    assert_eq!(conn_window, Some(2_097_152 - 65_535));
}

/// Regression caught: the HTTP/2 receive windows fixed in code instead of following
/// `h2_connection_window`. At the smallest value the server advertises a 65 535 stream
/// window, and the connection window stays at the protocol's 65 535 (no WINDOW_UPDATE).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_connection_window_is_a_setting() {
    let t = start_h2(
        hello().await,
        "[global.limits]\nh2_connection_window = 65535",
        "",
    )
    .await;
    let mut raw = Raw::open(&t).await;
    let mut settings = None;
    let mut updates = Vec::new();
    while settings.is_none() {
        match raw.next(WAIT).await {
            Ev::Settings(s) => settings = Some(s),
            Ev::WindowUpdate(0, inc) => updates.push(inc),
            Ev::Closed => panic!("closed"),
            _ => {}
        }
    }
    assert!(settings.unwrap().contains(&(4, 65_535)));
    // Anything the server sends right after its SETTINGS is also read before judging.
    while let Ok(ev) = tokio::time::timeout(Duration::from_millis(300), raw.next(WAIT)).await {
        if let Ev::WindowUpdate(0, inc) = ev {
            updates.push(inc);
        }
    }
    assert!(updates.is_empty(), "{updates:?}");
}

/// Regression caught: a Host header that names a different site than `:authority` is
/// accepted, so routing and the upstream could disagree about the site. 400 with an empty
/// body on that stream only; the connection stays usable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_authority_host_mismatch_400() {
    let t = start_h2(hello().await, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            headers: &[("host", "b.test")],
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 400);
    assert!(r.body.is_empty());
    assert_eq!(r.header("content-length"), Some("0"));
    assert!(r.header("connection").is_none());
    assert!(t.up.seen().is_empty(), "the request reached the upstream");
    assert_eq!(get(&sr, "/p").await.status, 200);
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 400);
    assert_eq!(line["term"], "bad_request");
    assert_eq!(line["proto"], "h2");
}

/// h2 itself rejects a connection-specific field before anvil sees the request: the
/// stream is reset with PROTOCOL_ERROR, nothing reaches the upstream, and the connection
/// stays up for the next stream. anvil's own 400 for these fields is the defence behind
/// it (anvil-message unit tests). Regression caught: an h2 upgrade that stops rejecting
/// them, so the field would reach anvil (then 400) or the upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_connection_header_400() {
    let t = start_h2(hello().await, "", "").await;
    let mut raw = Raw::open(&t).await;
    raw.send(&get_headers(1, &[(b"connection", b"close")]))
        .await;
    assert_eq!(raw.outcome(1).await, Ev::Reset(1, PROTOCOL_ERROR));
    raw.send(&get_headers(3, &[])).await;
    assert_eq!(raw.outcome(3).await, Ev::Headers(3, 0x88));
    assert_eq!(t.up.seen().len(), 1);
}

/// `te: gzip` is reset by h2 (PROTOCOL_ERROR) before anvil sees it; `te: trailers` is
/// allowed, answered, and not forwarded to the HTTP/1 upstream. Regression caught: the
/// same h2 upgrade as above, or anvil refusing the one legal `te` value.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_te_gzip_400_te_trailers_ok() {
    let t = start_h2(hello().await, "", "").await;
    let mut raw = Raw::open(&t).await;
    raw.send(&get_headers(1, &[(b"te", b"gzip")])).await;
    assert_eq!(raw.outcome(1).await, Ev::Reset(1, PROTOCOL_ERROR));
    assert!(t.up.seen().is_empty());
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            headers: &[("te", "trailers")],
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert!(t.up.seen()[0].header("te").is_none());
}

/// Pinned (observed): h2 treats an uppercase field name (RFC 9113 8.2.1) as a connection
/// error, GOAWAY with PROTOCOL_ERROR, not a stream reset; anvil never sees the request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_uppercase_header_name_reset() {
    let t = start_h2(hello().await, "", "").await;
    let mut raw = Raw::open(&t).await;
    raw.send(&get_headers(1, &[(b"X-Upper", b"v")])).await;
    assert_eq!(raw.outcome(1).await, Ev::GoAway(PROTOCOL_ERROR));
    assert!(t.up.seen().is_empty());
}

/// Regression caught: `max_body` is not applied to HTTP/2 bodies. A declared length over
/// the limit gets 413 before the upstream is contacted; an undeclared body that grows
/// past it gets 413 too. Both answer on their own stream; the connection stays usable.
/// The declared case sends no body at all, so only the length check can answer it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_body_over_max_413() {
    let t = start_h2(hello().await, "[global.limits]\nmax_body = 16\n", "").await;
    let (sr, _conn) = connect(&t).await;
    let big = [b'x'; 20];
    let req = Request::builder()
        .method("POST")
        .uri("https://a.test/declared")
        .header("content-length", "20")
        .body(())
        .unwrap();
    let (resp, _tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, false)
        .unwrap();
    let resp = tokio::time::timeout(WAIT, resp)
        .await
        .expect("413 before any body")
        .unwrap();
    assert_eq!(resp.status(), 413);
    assert_eq!(resp.headers()["content-length"], "0");
    assert!(t.up.seen().is_empty());
    let r = send(
        &sr,
        Send {
            method: "POST",
            body: &[&big[..10], &big[..10]],
            ..Send::get("/streamed")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 413);
    t.up.settle().await;
    assert!(
        t.up.seen().is_empty(),
        "a cut-off body was completed upstream"
    );
    assert_eq!(get(&sr, "/p").await.status, 200);
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines[0]["status"], 413);
    assert_eq!(lines[0]["term"], "bad_request");
    assert_eq!(lines[1]["status"], 413);
    assert_eq!(lines[1]["term"], "bad_request");
}

/// Regression caught: the declared-length check ran only on proxy outcomes and after the
/// decision, so a local deny answered 403 and applied `always` response ops, where HTTP/1
/// answers 413 at the head. Now a declared length over `max_body` is 413 with no decision.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_declared_over_max_is_413_before_a_local_deny() {
    let extra = format!(
        "{LOCAL_RULES}\n[[listeners.response]]\nset_header = {{ name = \"X-Always\", value = \"yes\", always = true }}\n"
    );
    let t = start_h2(hello().await, "[global.limits]\nmax_body = 16\n", &extra).await;
    let (sr, _conn) = connect(&t).await;
    let req = Request::builder()
        .method("POST")
        .uri("https://a.test/admin")
        .header("content-length", "20")
        .body(())
        .unwrap();
    let (resp, _tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, false)
        .unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), 413);
    assert!(
        resp.headers().get("x-always").is_none(),
        "no decision, so no ops"
    );
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 413);
    assert_eq!(line["outcome"], "error");
}

/// Regression caught: once the upstream answered, a body that then grows past `max_body`
/// is still sent upstream in full. The response already started, so the stream is reset
/// (hyper resets a failed response body with INTERNAL_ERROR) and the log says why.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_body_over_max_after_response_started_resets() {
    // Answers at once with a streamed body it finishes only after 2s.
    let up = upstream_with(false, |_| {
        vec![
            Step::Write(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n".to_vec(),
            ),
            Step::Sleep(Duration::from_secs(2)),
            Step::Write(b"0\r\n\r\n".to_vec()),
        ]
    })
    .await;
    let t = start_h2(up, "[global.limits]\nmax_body = 16\n", "").await;
    let (sr, _conn) = connect(&t).await;
    let req = Request::builder()
        .method("POST")
        .uri("https://a.test/p")
        .body(())
        .unwrap();
    let mut s = sr.clone().ready().await.unwrap();
    let (resp, mut tx) = s.send_request(req, false).unwrap();
    tx.send_data(Bytes::from_static(b"0123456789"), false)
        .unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    tx.send_data(Bytes::from_static(b"0123456789"), false)
        .unwrap();
    let mut body = resp.into_body();
    let err = loop {
        match tokio::time::timeout(WAIT, body.data())
            .await
            .expect("ended")
        {
            Some(Ok(_)) => {}
            Some(Err(e)) => break e,
            None => panic!("the response completed"),
        }
    };
    assert_eq!(err.reason(), Some(h2::Reason::INTERNAL_ERROR), "{err:?}");
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 200);
    assert_eq!(line["term"], "bad_request");
}

/// Regression caught: a body that stops arriving holds the stream (and an upstream
/// connection) forever. With `body_timeout = "1s"` and no rate rule the stream gets 408.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_body_stall_408() {
    let limits = "[global.limits]\nbody_timeout = \"1s\"\nbody_min_rate = 0\n";
    let t = start_h2(hello().await, limits, "").await;
    let (sr, _conn) = connect(&t).await;
    let req = Request::builder()
        .method("POST")
        .uri("https://a.test/p")
        .body(())
        .unwrap();
    let mut s = sr.clone().ready().await.unwrap();
    let (resp, mut tx) = s.send_request(req, false).unwrap();
    tx.send_data(Bytes::from_static(b"abc"), false).unwrap();
    let start = Instant::now();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), 408);
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(800), "{took:?}");
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 408);
    assert_eq!(line["term"], "timeout");
}

/// Regression caught: `body_min_rate` is not applied to HTTP/2, so a client trickling a
/// body is held until `body_timeout` (30s) instead of getting 408 after the grace period.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_body_below_min_rate_408() {
    let limits = "[global.limits]\nbody_min_rate = 1024\nbody_rate_grace = \"1s\"\n";
    let t = start_h2(hello().await, limits, "").await;
    let (sr, _conn) = connect(&t).await;
    let req = Request::builder()
        .method("POST")
        .uri("https://a.test/p")
        .header("content-length", "1000")
        .body(())
        .unwrap();
    let mut s = sr.clone().ready().await.unwrap();
    let (resp, mut tx) = s.send_request(req, false).unwrap();
    let start = Instant::now();
    let trickle = tokio::spawn(async move {
        while tx
            .send_data(Bytes::from_static(b"0123456789"), false)
            .is_ok()
        {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    trickle.abort();
    assert_eq!(resp.status(), 408);
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "{:?}",
        start.elapsed()
    );
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "timeout");
}

/// Regression caught: the Host-covered-by-certificate check is skipped for HTTP/2, so a
/// stream for b.test on a connection that negotiated a.test's certificate is routed.
/// 421 on that stream; a second name on the same certificate is served on the same
/// connection (browsers coalesce), and so is the first.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_name_not_on_cert_421() {
    let t = start_h2(hello().await, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            authority: "b.test",
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 421);
    assert!(r.body.is_empty());
    assert!(t.up.seen().is_empty(), "the request reached the upstream");
    let r = send(
        &sr,
        Send {
            authority: "www.a.test",
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(get(&sr, "/p").await.status, 200);
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 421);
    assert_eq!(line["host"], "b.test");
    assert_eq!(line["proto"], "h2");
}

const LOCAL_RULES: &str = r#"
[[listeners.rules]]
match = { path = "/old" }
then = [{ redirect = { status = 301, location = "/new" } }]

[[listeners.rules]]
match = { path = "/healthz" }
then = [{ respond = { status = 200, body = "ok" } }]

[[listeners.rules]]
match = { path = "/admin" }
then = [{ deny = 403 }]
"#;

/// Redirect, respond and deny over HTTP/2, plus HEAD on the respond rule: the length is
/// kept and no body is sent. Regression caught: local outcomes copied wrongly for h2
/// (missing Location, a HEAD body, a missing Content-Length on an empty answer).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_local_outcomes() {
    let t = start_h2(hello().await, "", LOCAL_RULES).await;
    let (sr, _conn) = connect(&t).await;
    let r = get(&sr, "/old").await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location"), Some("/new"));
    assert_eq!(r.header("content-length"), Some("0"));
    assert!(r.header("date").is_some());
    let r = get(&sr, "/healthz").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"ok");
    assert_eq!(r.header("content-length"), Some("2"));
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    let r = get(&sr, "/admin").await;
    assert_eq!(r.status, 403);
    assert!(r.body.is_empty());
    assert_eq!(r.header("content-length"), Some("0"));
    let r = send(
        &sr,
        Send {
            method: "HEAD",
            ..Send::get("/healthz")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(r.header("content-length"), Some("2"));
    assert!(t.up.seen().is_empty());
    let lines = t.anvil.log.lines(4).await;
    let outcomes: Vec<&str> = lines
        .iter()
        .map(|l| l["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["redirect", "respond", "deny", "respond"]);
}

/// An encoded `;` in the path is refused over h2 as over HTTP/1; in the query it is not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_encoded_semicolon_in_the_path_is_refused_not_in_the_query() {
    let t = start_h2(hello().await, "", LOCAL_RULES).await;
    for path in ["/admin;a/public%3Bx/secret", "/a%3bb"] {
        let (sr, _conn) = connect(&t).await;
        assert_eq!(get(&sr, path).await.status, 400, "{path}");
    }
    assert!(t.up.seen().is_empty());
    let (sr, _conn) = connect(&t).await;
    assert_eq!(get(&sr, "/app?q=a%3Bb").await.status, 200);
    assert_eq!(t.up.seen().len(), 1);
}

/// The h2 path refuses a `;` parameter that changes a rule's answer with 400 and logs the
/// reason, as HTTP/1 does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_ambiguous_path_parameters_are_refused_and_logged() {
    let t = start_h2(hello().await, "", LOCAL_RULES).await;
    let (sr, _conn) = connect(&t).await;
    let r = get(&sr, "/admin;jsessionid=1").await;
    assert_eq!(r.status, 400);
    assert!(t.up.seen().is_empty());
    let lines = t.anvil.log.lines(1).await;
    assert_eq!(lines[0]["outcome"], "deny");
    assert_eq!(lines[0]["term"], "ambiguous_path");
}

/// A proxied HEAD keeps the upstream's Content-Length and sends no body; hyper does not
/// complain about the length versus the empty body. A 304 likewise. Regression caught:
/// the length is dropped, or a body is expected and the stream is reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_head_and_304_keep_length_no_body() {
    let up = upstream(|r| {
        if r.request_line().starts_with("HEAD") {
            vec![Step::Write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec(),
            )]
        } else {
            vec![Step::Write(
                b"HTTP/1.1 304 Not Modified\r\nContent-Length: 5\r\n\r\n".to_vec(),
            )]
        }
    })
    .await;
    let t = start_h2(up, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            method: "HEAD",
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert!(r.body.is_empty());
    assert_eq!(r.header("content-length"), Some("5"));
    let r = get(&sr, "/p").await;
    assert_eq!(r.status, 304);
    assert!(r.body.is_empty());
    let lines = t.anvil.log.lines(2).await;
    assert!(lines.iter().all(|l| l["term"] == "ok"), "{lines:?}");
}

/// Hop-by-hop fields from the upstream never reach the h2 response; the answer arrives
/// without them. Three layers strip them: core's upstream response check, h2.rs before
/// handing the response over, and hyper 1.13's own HTTP/2 response stripping. Mutation
/// check: removing both anvil layers still passes, because hyper strips `Connection` and
/// the fields it names; so this test pins the combined outcome, not one layer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_hop_by_hop_never_in_response() {
    let up = upstream(|_| {
        vec![Step::Write(
            b"HTTP/1.1 200 OK\r\nConnection: x-secret\r\nX-Secret: s\r\nKeep-Alive: timeout=5\r\nX-Keep: k\r\nContent-Length: 2\r\n\r\nok"
                .to_vec(),
        )]
    })
    .await;
    let t = start_h2(up, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = get(&sr, "/p").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"ok");
    for h in ["connection", "x-secret", "keep-alive"] {
        assert!(r.header(h).is_none(), "{h}");
    }
    assert_eq!(r.header("x-keep"), Some("k"));
}

/// RFC 9113 8.2.3: split `cookie` fields are joined with "; " for the HTTP/1.1 upstream.
/// Regression caught: several Cookie lines sent upstream, which HTTP/1 servers mishandle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_cookies_joined_for_h1_upstream() {
    let t = start_h2(hello().await, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            headers: &[("cookie", "a=1"), ("cookie", "b=2")],
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    let head = &t.up.seen()[0].head;
    assert_eq!(head.matches("ookie:").count(), 1, "{head}");
    assert_eq!(t.up.seen()[0].header("cookie").as_deref(), Some("a=1; b=2"));
}

/// Regression caught: an upstream connect failure on h2 resets the stream or takes the
/// connection down instead of answering 502 on that stream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_upstream_down_502() {
    let dead = Upstream {
        addr: closed_port().await,
        seen: Default::default(),
        aborted: Default::default(),
        live: Default::default(),
    };
    let t = start_h2(dead, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = get(&sr, "/p").await;
    assert_eq!(r.status, 502);
    assert!(r.body.is_empty());
    assert_eq!(r.header("content-length"), Some("0"));
    let r = get(&sr, "/p").await;
    assert_eq!(r.status, 502, "the connection survived the first 502");
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 502);
    assert_eq!(line["term"], "upstream_connect");
}

/// Regression caught: a stream refused by the upstream's `max_connections` cap is logged
/// as `upstream_connect` instead of `upstream_limit`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_upstream_cap_logs_upstream_limit() {
    let up = upstream(|_| {
        let mut s = vec![Step::Sleep(Duration::from_millis(800))];
        s.extend(ok("slow"));
        s
    })
    .await;
    // Loopback is a trusted proxy, so the per-client share does not refuse first. With
    // the live limit on, `max_connections = 1` also caps it at 1, and the second stream
    // would be refused as `upstream_overload` before any dial.
    let dir = tempfile::tempdir().unwrap();
    let t = start_h2_with(
        up,
        &trusted_loopback(&dir),
        "",
        "max_connections = 1\nadaptive_limit = false",
    )
    .await;
    let (sr, _conn) = connect(&t).await;
    let (a, b) = tokio::join!(get(&sr, "/p"), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        get(&sr, "/p").await
    });
    assert_eq!((a.status, b.status), (200, 502));
    let lines = t.anvil.log.lines(2).await;
    let refused = lines.iter().find(|l| l["status"] == 502).unwrap();
    assert_eq!(refused["term"], "upstream_limit");
}

/// Regression caught: an idle HTTP/2 connection is held open forever (hyper has no idle
/// timer of its own). With `idle_timeout = "1s"` a connection with no open streams gets a
/// GOAWAY with NO_ERROR and closes; one that never opened a stream too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_idle_connection_goaway() {
    let t = start_h2(
        hello().await,
        "[global.limits]\nidle_timeout = \"1s\"\n",
        "",
    )
    .await;
    // A connection that never opens a stream.
    let mut raw = Raw::open(&t).await;
    let start = Instant::now();
    let code = loop {
        match raw.next(Duration::from_secs(4)).await {
            Ev::GoAway(code) => break code,
            Ev::Closed => panic!("closed without GOAWAY"),
            _ => {}
        }
    };
    assert_eq!(code, 0, "GOAWAY NO_ERROR");
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(800), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
    // A connection that served a stream, then went idle: the finished stream must not
    // count as open.
    let mut raw = Raw::open(&t).await;
    raw.send(&get_headers(1, &[])).await;
    assert_eq!(raw.outcome(1).await, Ev::Headers(1, 0x88));
    let start = Instant::now();
    let code = loop {
        match raw.next(Duration::from_secs(4)).await {
            Ev::GoAway(code) => break code,
            Ev::Closed => panic!("closed without GOAWAY"),
            _ => {}
        }
    };
    assert_eq!(code, 0, "GOAWAY NO_ERROR");
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(800), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// Regression caught: a stream the client resets before the answer is not logged (the
/// stream's future is dropped by hyper). Exactly one line: null status, client_abort.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_client_reset_before_answer_logged() {
    let up = upstream(|_| {
        let mut steps = vec![Step::Sleep(Duration::from_secs(2))];
        steps.extend(ok("late"));
        steps
    })
    .await;
    let t = start_h2(up, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let req = Request::get("https://a.test/p").body(()).unwrap();
    let (_resp, mut tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    tx.send_reset(h2::Reason::CANCEL);
    let lines = t.anvil.log.lines(1).await;
    assert_eq!(lines.len(), 1);
    assert!(lines[0]["status"].is_null(), "{:?}", lines[0]);
    assert_eq!(lines[0]["term"], "client_abort");
    assert_eq!(lines[0]["proto"], "h2");
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(t.anvil.log.text().lines().count(), 1);
}

/// Regression caught: an upstream that dies mid-body is reported as a complete answer. The
/// stream is reset (observed: INTERNAL_ERROR) and logged as upstream_abort with status 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_upstream_dies_mid_body_resets() {
    let up = upstream(|_| {
        vec![
            Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhi".to_vec()),
            Step::Close,
        ]
    })
    .await;
    let t = start_h2(up, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let err = send(&sr, Send::get("/p")).await.unwrap_err();
    assert_eq!(err.reason(), Some(h2::Reason::INTERNAL_ERROR), "{err:?}");
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 200);
    assert_eq!(line["term"], "upstream_abort");
    assert_eq!(line["bytes"], 2);
}

/// Regression caught: a client that resets the stream mid-response is logged as ok.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_client_reset_mid_response_logged() {
    let up = upstream(|_| {
        vec![
            Step::Write(
                b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nhi\r\n".to_vec(),
            ),
            Step::Sleep(Duration::from_secs(2)),
            Step::Write(b"0\r\n\r\n".to_vec()),
        ]
    })
    .await;
    let t = start_h2(up, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let req = Request::get("https://a.test/p").body(()).unwrap();
    let (resp, mut tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    let mut body = resp.into_body();
    let first = tokio::time::timeout(WAIT, body.data())
        .await
        .unwrap()
        .unwrap()
        .unwrap();
    assert_eq!(&first[..], b"hi");
    tx.send_reset(h2::Reason::CANCEL);
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 200);
    assert_eq!(line["term"], "client_abort");
}

/// The pinned status table applies to HTTP/2 too: an `Expect` other than `100-continue` is
/// 417 and nothing reaches the upstream. Regression caught: the field is silently dropped
/// (core removes `Expect` before the upstream) and the request proxied.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_expect_other_417() {
    let t = start_h2(hello().await, "", "").await;
    let (sr, _conn) = connect(&t).await;
    let r = send(
        &sr,
        Send {
            headers: &[("expect", "something")],
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 417);
    assert_eq!(r.header("content-length"), Some("0"));
    assert!(t.up.seen().is_empty());
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "bad_request");
}

/// The access log gets one line per stream with `proto = "h2"`, the same 18 keys, and no
/// query string. Regression caught: h2 streams logged as http/1.1, or not logged.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_log_proto() {
    let t = start_h2(hello().await, "", "").await;
    let (sr, _conn) = connect(&t).await;
    assert_eq!(get(&sr, "/p?email=a@b.example").await.status, 200);
    let line = &t.anvil.log.lines(1).await[0];
    let text = t.anvil.log.text();
    assert!(!text.contains("email"), "{text}");
    assert_eq!(line.as_object().unwrap().len(), 18);
    assert_eq!(line["proto"], "h2");
    assert_eq!(line["method"], "GET");
    assert_eq!(line["host"], "a.test");
    assert_eq!(line["path"], "/p");
    assert_eq!(line["status"], 200);
    assert_eq!(line["bytes"], 5);
    assert_eq!(line["outcome"], "proxy");
    assert_eq!(line["upstream"], "app");
    assert_eq!(line["term"], "ok");
    assert!(line["upstream_ms"].is_u64());
}

/// An upstream that answers every request with a large Content-Length body, and sets the
/// returned flag when a write fails because anvil closed the socket under it.
async fn big_upstream() -> (Upstream, std::sync::Arc<std::sync::atomic::AtomicBool>) {
    use std::sync::atomic::{AtomicBool, Ordering};
    const CHUNK: usize = 64 * 1024;
    const CHUNKS: usize = 256; // 16 MiB, far more than the socket buffers hold
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let closed = std::sync::Arc::new(AtomicBool::new(false));
    let flag = closed.clone();
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            let flag = flag.clone();
            tokio::spawn(async move {
                let mut r = Reader::new(stream);
                if r.read_head().await.is_none() {
                    return;
                }
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                    CHUNK * CHUNKS
                );
                let chunk = vec![b'x'; CHUNK];
                let mut ok = r.stream.write_all(head.as_bytes()).await.is_ok();
                for _ in 0..CHUNKS {
                    ok = ok && r.stream.write_all(&chunk).await.is_ok();
                }
                if !ok {
                    flag.store(true, Ordering::SeqCst);
                }
            });
        }
    });
    let up = Upstream {
        addr,
        seen: Default::default(),
        aborted: Default::default(),
        live: Default::default(),
    };
    (up, closed)
}

/// Regression caught: a client that never grants flow-control window pins the stream and
/// its upstream connection forever (hyper waits for capacity without polling the body, so
/// no body timer runs, PINGs are still answered, and the open stream keeps the idle rule
/// off). With `body_timeout = "1s"` the upstream socket is closed, the stream is logged as
/// a timeout, and the connection is closed by the idle rule.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_client_that_never_reads_is_cut_off() {
    let (up, upstream_closed) = big_upstream().await;
    let limits = "[global.limits]\nbody_timeout = \"1s\"\nidle_timeout = \"1s\"\n";
    let t = start_h2(up, limits, "").await;
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (sr, conn) = h2::client::Builder::new()
        .initial_window_size(0)
        .handshake::<_, Bytes>(c.stream)
        .await
        .unwrap();
    let conn = tokio::spawn(conn);
    let req = Request::get("https://a.test/big").body(()).unwrap();
    let (resp, _tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    let _body = resp.into_body(); // never read, never released
    let start = Instant::now();
    let deadline = start + Duration::from_secs(6);
    while !upstream_closed.load(std::sync::atomic::Ordering::SeqCst) {
        assert!(Instant::now() < deadline, "upstream socket still open");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "timeout");
    assert_eq!(line["status"], 200);
    tokio::time::timeout(Duration::from_secs(6), conn)
        .await
        .expect("connection closed")
        .unwrap()
        .ok();
}

/// Regression caught: `max_headers` is not applied to HTTP/2, so a request may carry any
/// number of fields within the header list size. More than `max_headers` fields is 431.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_too_many_headers_431() {
    let t = start_h2(hello().await, "[global.limits]\nmax_headers = 4\n", "").await;
    let (sr, _conn) = connect(&t).await;
    let four = [("x-a", "1"), ("x-b", "1"), ("x-c", "1"), ("x-d", "1")];
    let r = send(
        &sr,
        Send {
            headers: &four,
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    let five = [
        ("x-a", "1"),
        ("x-b", "1"),
        ("x-c", "1"),
        ("x-d", "1"),
        ("x-e", "1"),
    ];
    let r = send(
        &sr,
        Send {
            headers: &five,
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 431);
    assert_eq!(r.header("content-length"), Some("0"));
    assert_eq!(t.up.seen().len(), 1);
}

/// Regression caught: a stream cut by the write watchdog is never reset while other streams
/// keep the connection busy, so a client can hold ~99 stuck streams (and their send
/// buffers) next to one rotating request forever. With a cut stream still held for
/// `idle_timeout`, the connection gets GOAWAY and is dropped one `idle_timeout` later, even
/// though a healthy stream keeps making requests.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_stuck_stream_closes_busy_connection() {
    let (up, _upstream_closed) = big_upstream().await;
    let limits = "[global.limits]\nbody_timeout = \"1s\"\nidle_timeout = \"1s\"\n";
    let t = start_h2(up, limits, LOCAL_RULES).await;
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    // Window 0: no response DATA can ever be sent. Deny answers have no body, so they
    // still complete.
    let (sr, conn) = h2::client::Builder::new()
        .initial_window_size(0)
        .handshake::<_, Bytes>(c.stream)
        .await
        .unwrap();
    let mut conn = tokio::spawn(conn);
    let req = Request::get("https://a.test/big").body(()).unwrap();
    let (resp, _tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    assert_eq!(resp.status(), 200);
    let _stuck = resp.into_body();
    let busy = tokio::spawn(async move {
        loop {
            match send(&sr, Send::get("/admin")).await {
                Ok(r) => assert_eq!(r.status, 403),
                Err(_) => return,
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let closed = tokio::time::timeout(Duration::from_secs(6), &mut conn).await;
    busy.abort();
    assert!(
        closed.is_ok(),
        "busy connection with a stuck stream stayed open"
    );
}

/// Regression caught: split cookie fields are counted one by one against `max_headers`, so a
/// browser's many cookies get 431 on HTTP/2 but 200 on HTTP/1 (one Cookie line).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_cookie_fields_count_as_one_header() {
    let t = start_h2(hello().await, "[global.limits]\nmax_headers = 4\n", "").await;
    let (sr, _conn) = connect(&t).await;
    let cookies = [
        ("cookie", "a=1"),
        ("cookie", "b=2"),
        ("cookie", "c=3"),
        ("cookie", "d=4"),
        ("cookie", "e=5"),
        ("cookie", "f=6"),
        ("x-a", "1"),
    ];
    let r = send(
        &sr,
        Send {
            headers: &cookies,
            ..Send::get("/p")
        },
    )
    .await
    .unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(
        t.up.seen()[0].header("cookie").as_deref(),
        Some("a=1; b=2; c=3; d=4; e=5; f=6")
    );
}

/// Regression caught: a proxied body whose last frame is never taken is logged as complete
/// and held for as long as the connection is busy.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_untaken_proxied_body_closes_busy_connection() {
    let body = "x".repeat(1000); // one frame
    let up = upstream(move |_| ok(&body)).await;
    let limits = "[global.limits]\nbody_timeout = \"1s\"\nidle_timeout = \"1s\"\n";
    let t = start_h2(up, limits, LOCAL_RULES).await;
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (sr, conn) = h2::client::Builder::new()
        .initial_window_size(1)
        .handshake::<_, Bytes>(c.stream)
        .await
        .unwrap();
    let mut conn = tokio::spawn(conn);
    let req = Request::get("https://a.test/small").body(()).unwrap();
    let (resp, _tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    let _stuck = resp.into_body();
    let busy = tokio::spawn(async move {
        while send(&sr, Send::get("/admin")).await.is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let closed = tokio::time::timeout(Duration::from_secs(8), &mut conn).await;
    busy.abort();
    assert!(
        closed.is_ok(),
        "busy connection with an untaken body stayed open"
    );
    let text = t.anvil.log.text();
    let line = text.lines().find(|l| l.contains("/small")).unwrap();
    assert!(line.contains("\"term\":\"timeout\""), "{line}");
}

/// Regression caught: a stream cut while anvil waits for more of the upstream's body is
/// neither reset nor ended, and its connection is closed for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_cut_while_upstream_is_quiet_resets_only_the_stream() {
    let up = upstream(|_| {
        vec![
            Step::Write(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n64\r\n".to_vec()),
            Step::Write([vec![b'x'; 100], b"\r\n".to_vec()].concat()),
            Step::Sleep(Duration::from_secs(60)),
        ]
    })
    .await;
    let limits = "[global.limits]\nbody_timeout = \"1s\"\nidle_timeout = \"3s\"\n";
    let t = start_h2(up, limits, LOCAL_RULES).await;
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (sr, conn) = h2::client::Builder::new()
        .initial_window_size(1)
        .handshake::<_, Bytes>(c.stream)
        .await
        .unwrap();
    let mut conn = tokio::spawn(conn);
    let req = Request::get("https://a.test/quiet").body(()).unwrap();
    let (resp, _tx) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    let mut body = tokio::time::timeout(WAIT, resp)
        .await
        .unwrap()
        .unwrap()
        .into_body();
    let reset = tokio::time::timeout(Duration::from_secs(4), async {
        while let Some(d) = body.data().await {
            if d.is_err() {
                return true;
            }
        }
        false
    })
    .await;
    assert_eq!(reset, Ok(true), "the stream was not reset");
    let closed = tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            tokio::select! {
                _ = &mut conn => return,
                () = tokio::time::sleep(Duration::from_millis(200)) => {
                    let _ = send(&sr, Send::get("/admin")).await;
                }
            }
        }
    })
    .await;
    assert!(
        closed.is_err(),
        "the connection was closed for one reset stream"
    );
}

/// Regression caught: an HTTP/2 line does not say that the real-IP header gave no
/// address.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_log_marks_a_real_ip_header_without_an_address() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let rule = "\n[[listeners.rules]]\nthen = [{ set_real_ip = \"proxies\" }]\n";
    let t = start_h2(hello().await, &trusted_loopback(&dir), rule).await;
    let (sr, _conn) = connect(&t).await;
    let req = Request::get("https://a.test/p")
        .header("x-real", "unknown")
        .body(())
        .unwrap();
    let (answer, _) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    assert_eq!(answer.await.unwrap().status(), 200);
    let line = &t.anvil.log.lines(1).await[0];
    assert_eq!(line["proto"], "h2", "{line}");
    assert_eq!(line["real_ip_unusable"], true, "{line}");
}
