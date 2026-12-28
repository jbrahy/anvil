//! `forward_auth` end to end: anvil in front of a recording app and a scripted auth
//! service, both on loopback.

mod common;

use bytes::Bytes;
use common::forward_auth::*;
use common::x402::until;
use common::*;
use http::Request;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

/// An auth service that never gives a verdict: every request is a 500.
fn refusing(_: &Recorded) -> Vec<Step> {
    answer(500, &[("X-User", "ada")], b"")
}

/// The access log line of a request the gate answered with anvil's own 503: the auth keys,
/// the `term` that says why, and no app. `upstream` is the auth upstream's name, absent
/// for a conflict.
fn assert_gate_line(line: &serde_json::Value, auth: &str, term: &str, upstream: Option<&str>) {
    assert_eq!(line["status"], 503, "{line}");
    assert_eq!(line["outcome"], "error", "{line}");
    assert_eq!(line["term"], term, "{line}");
    assert_eq!(line["auth"], auth, "{line}");
    match upstream {
        Some(name) => assert_eq!(line["auth_upstream"], name, "{line}"),
        None => assert!(line.get("auth_upstream").is_none(), "{line}"),
    }
    assert!(line["auth_ms"].is_u64(), "{line}");
    // The app was never contacted, no handler ran, and the gate's 503 is not a rate limit.
    assert!(line["upstream"].is_null(), "{line}");
    assert!(line["handler"].is_null(), "{line}");
    assert!(line["limited"].is_null(), "{line}");
}

/// A line of a request no `forward_auth` rule applied to has none of the three keys.
fn assert_no_auth_keys(line: &serde_json::Value) {
    for key in ["auth", "auth_upstream", "auth_ms"] {
        assert!(line.get(key).is_none(), "{key} in {line}");
    }
}

/// The one log line of the request for `path`. Lines of requests on different connections
/// are written by different tasks, so a line is picked by what it says, never by its
/// position. The caller waits for the lines first.
fn line_of<'a>(lines: &'a [serde_json::Value], path: &str) -> &'a serde_json::Value {
    let of = lines_with(lines, "path", path);
    assert_eq!(of.len(), 1, "{path}: {lines:?}");
    of[0]
}

/// Runs `request`, which makes one request for `path`, and gives its result with the line
/// that request logged, waiting for it: for requests whose lines do not tell each other
/// apart. Every earlier request of the test must have been logged when this is called.
async fn logged<R>(
    log: &LogBuf,
    path: &str,
    request: impl std::future::Future<Output = R>,
) -> (R, serde_json::Value) {
    let before = log.text().lines().count();
    let got = request.await;
    let lines = log.lines(before + 1).await;
    assert_eq!(lines.len(), before + 1, "{lines:?}");
    let line = lines[before].clone();
    assert_eq!(line["path"], path, "{line}");
    (got, line)
}

/// The one request the upstream recorded.
fn only(up: &Upstream) -> Recorded {
    let seen = up.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    seen[0].clone()
}

/// [S] Regression caught: a request the auth service gave no verdict on reaches the app,
/// an interim response is written for it, or bytes left on its connection are read as a
/// request. Whatever the method or body, the answer is a 503 with no body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn refused_request_is_503_and_nothing_reaches_the_app() {
    let t = setup(refusing, "", "").await;

    let r = t.anvil.roundtrip(&request("GET", "/account", &[])).await;
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");

    // A body that reads as a second request: it is never read, the connection closes.
    let smuggled = "GET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let mut c = t.anvil.connect().await;
    let req = format!(
        "POST /account HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n{smuggled}",
        smuggled.len()
    );
    c.stream.write_all(req.as_bytes()).await.unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");
    assert_eq!(r.header("connection").as_deref(), Some("close"), "{r:?}");
    let next = tokio::time::timeout(WAIT, c.read_head()).await.unwrap();
    assert_eq!(
        next, None,
        "a second answer on a connection that must close"
    );

    // `Expect: 100-continue`: the first and only answer is the 503, never a 100.
    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(
            b"POST /account HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\
              Expect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");
    let next = tokio::time::timeout(WAIT, c.read_head()).await.unwrap();
    assert_eq!(next, None, "an answer after the 503");

    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    // One question per request, each a bodyless GET of the fixed URI.
    let asked = t.auth.seen();
    assert_eq!(asked.len(), 3, "{asked:?}");
    for q in &asked {
        assert_eq!(q.request_line(), "GET /verify HTTP/1.1");
        assert!(q.body.is_empty(), "{q:?}");
    }
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    for line in &lines {
        assert_gate_line(line, "error", "auth_answer", Some("auth"));
    }
}

/// anvil serving `cfg` over TLS, and an HTTP/2 connection to it.
struct H2 {
    anvil: Anvil,
    app: Upstream,
    auth: Upstream,
    send: h2::client::SendRequest<Bytes>,
    conn: tokio::task::JoinHandle<Result<(), h2::Error>>,
    ca: Ca,
    _dir: tempfile::TempDir,
}

async fn h2_setup(
    auth_reply: impl Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
    fa: &str,
) -> H2 {
    h2_setup_with(auth_reply, fa, "").await
}

/// `h2_setup`, with `extra` appended to the config.
async fn h2_setup_with(
    auth_reply: impl Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
    fa: &str,
    extra: &str,
) -> H2 {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(auth_reply).await;
    let config = cfg(app.addr, auth.addr, fa, extra);
    let (anvil, ca, dir) = serve_tls(&config).await;
    let (send, conn) = h2_connect(anvil.addr, &ca).await;
    H2 {
        anvil,
        app,
        auth,
        send,
        conn,
        ca,
        _dir: dir,
    }
}

/// `config` with its listener serving TLS from the certificates in `certs`.
fn tlsify(config: &str, certs: &std::path::Path) -> String {
    format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}",
        certs.display(),
        config.replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
    )
}

/// anvil serving `config` on a TLS listener with a certificate for `a.test`, handlers
/// included; the authority that signed it and the directory that holds it.
async fn serve_tls(config: &str) -> (Anvil, Ca, tempfile::TempDir) {
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let tls = server_tls(&certs, Some("a"));
    let anvil = start_full_tls(&tlsify(config, &certs), None, Some(tls)).await;
    (anvil, ca, dir)
}

/// An HTTP/2 connection to anvil at `addr`.
async fn h2_connect(addr: std::net::SocketAddr, ca: &Ca) -> H2Conn {
    let c = tls_connect(addr, ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    assert_eq!(c.stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    (send, tokio::spawn(conn))
}

type H2Conn = (
    h2::client::SendRequest<Bytes>,
    tokio::task::JoinHandle<Result<(), h2::Error>>,
);

impl H2 {
    /// One more connection, whose streams take `window` bytes of a body and then no more
    /// unless the test releases them.
    async fn connect(&self, window: u32) -> H2Conn {
        let c = tls_connect(self.anvil.addr, self.ca.client_config(&[b"h2"]), "a.test")
            .await
            .unwrap();
        let (send, conn) = h2::client::Builder::new()
            .initial_window_size(window)
            .handshake::<_, Bytes>(c.stream)
            .await
            .unwrap();
        (send, tokio::spawn(conn))
    }

    /// One request: the status and the whole body. No interim response may come first
    /// and the stream must end cleanly.
    async fn ask(
        &self,
        method: &str,
        headers: &[(&str, &str)],
        body: Option<&'static [u8]>,
    ) -> (u16, Vec<u8>) {
        let uri = "https://a.test/account";
        let (status, _, data) = self.exchange(method, uri, headers, body).await;
        (status, data)
    }

    /// `ask` for `uri`, with the response's header fields.
    async fn exchange(
        &self,
        method: &str,
        uri: &str,
        headers: &[(&str, &str)],
        body: Option<&'static [u8]>,
    ) -> (u16, http::HeaderMap, Vec<u8>) {
        let mut b = Request::builder().method(method).uri(uri);
        for (n, v) in headers {
            b = b.header(*n, *v);
        }
        let mut send = self.send.clone().ready().await.unwrap();
        let (mut resp, mut tx) = send
            .send_request(b.body(()).unwrap(), body.is_none())
            .unwrap();
        if let Some(body) = body {
            // A stream the server already answered may refuse the data.
            let _ = tx.send_data(Bytes::from_static(body), true);
        }
        let interim =
            tokio::time::timeout(WAIT, std::future::poll_fn(|cx| resp.poll_informational(cx)))
                .await
                .expect("the final response");
        assert!(interim.is_none(), "an interim response: {interim:?}");
        let resp = tokio::time::timeout(WAIT, resp)
            .await
            .expect("a response")
            .unwrap();
        let status = resp.status().as_u16();
        let fields = resp.headers().clone();
        let mut body = resp.into_body();
        let mut data = Vec::new();
        while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.expect("body") {
            let chunk = chunk.expect("the stream ends without a reset");
            let _ = body.flow_control().release_capacity(chunk.len());
            data.extend_from_slice(&chunk);
        }
        assert!(body.is_end_stream());
        (status, fields, data)
    }

    /// Writes `config` (made TLS like the start config) over the config file and reloads.
    async fn reload(&self, config: &str) -> Result<(), Vec<String>> {
        let config = tlsify(config, &self._dir.path().join("certs"));
        std::fs::write(&self.anvil.config_path, config).unwrap();
        self.anvil.reload.reload().await.map(drop)
    }
}

/// [S] The same over TLS and HTTP/2: a stream the auth service gave no verdict on is
/// answered 503 with no body, with no interim response, the app sees nothing, and a
/// POST's body is never forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_refused_request_is_503() {
    let t = h2_setup(refusing, "").await;

    assert_eq!(t.ask("GET", &[], None).await, (503, Vec::new()));
    assert_eq!(
        t.ask("POST", &[("content-length", "4")], Some(b"body"))
            .await,
        (503, Vec::new())
    );
    assert_eq!(
        t.ask(
            "POST",
            &[("content-length", "4"), ("expect", "100-continue")],
            Some(b"body")
        )
        .await,
        (503, Vec::new())
    );

    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    let asked = t.auth.seen();
    assert_eq!(asked.len(), 3, "{asked:?}");
    for q in &asked {
        assert_eq!(q.request_line(), "GET /verify HTTP/1.1");
        assert!(q.body.is_empty(), "{q:?}");
    }
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    for line in &lines {
        assert_eq!(line["proto"], "h2", "{line}");
        assert_gate_line(line, "error", "auth_answer", Some("auth"));
    }
    t.conn.abort();
}

/// [S] Regression caught: over HTTP/2 the auth result is not applied to the proxied
/// request, so the client's own copy of a trusted header reaches the app, or the auth
/// service's value does not. Also: the auth service is told the scheme and the method of
/// the stream, and a deny is relayed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_allow_and_deny() {
    let t = h2_setup(
        |q| match q.header("cookie").as_deref() {
            Some("s=good") => answer(200, &[("X-User", "alice")], b""),
            _ => answer(401, &[("WWW-Authenticate", "Basic")], b"sign in"),
        },
        "copy_request = [\"Cookie\", \"X-Forwarded-Proto\"], copy_response = [\"X-User\", \"X-Email\"]",
    )
    .await;

    let sent = [
        ("cookie", "s=good"),
        ("x-user", "mallory"),
        ("x-email", "m@example.test"),
    ];
    let ask = t.ask("POST", &sent, Some(b"body"));
    let ((status, body), first) = logged(&t.anvil.log, "/account", ask).await;
    assert_eq!((status, body.as_slice()), (200, APP_BODY.as_bytes()));
    let got = only(&t.app);
    assert_eq!(got.request_line(), "POST /account HTTP/1.1");
    assert_eq!(got.body, b"body");
    assert_eq!(values(&got, "x-user"), ["alice"], "{got:?}");
    assert!(values(&got, "x-email").is_empty(), "{got:?}");
    let asked = only(&t.auth);
    assert_eq!(values(&asked, "x-forwarded-proto"), ["https"], "{asked:?}");
    assert_eq!(values(&asked, "x-forwarded-method"), ["POST"], "{asked:?}");
    assert_eq!(values(&asked, "x-forwarded-uri"), ["/account"], "{asked:?}");

    let ask = t.ask("GET", &[("cookie", "s=bad")], None);
    let ((status, body), second) = logged(&t.anvil.log, "/account", ask).await;
    assert_eq!((status, body.as_slice()), (401, b"sign in".as_slice()));
    t.app.settle().await;
    assert_eq!(t.app.seen().len(), 1);

    assert_eq!(first["auth"], "allowed", "{first}");
    assert_eq!(first["outcome"], "proxy", "{first}");
    assert_eq!(first["upstream"], "app", "{first}");
    assert_eq!(second["auth"], "denied", "{second}");
    assert_eq!(second["outcome"], "deny", "{second}");
    assert_eq!(second["status"], 401, "{second}");
    assert!(second["upstream"].is_null(), "{second}");
    for line in [&first, &second] {
        assert_eq!(line["proto"], "h2", "{line}");
        assert_eq!(line["auth_upstream"], "auth", "{line}");
        assert!(line["auth_ms"].is_u64(), "{line}");
    }
    t.conn.abort();
}

/// A request no `forward_auth` rule applies to is served as before, the auth service is
/// not asked about it and its log line has no auth key; the next request, to the gated
/// path, is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ungated_request_has_no_auth_keys() {
    let t = setup_edited(refusing, "", |c| {
        c.replace(
            "[[listeners.rules]]\nthen",
            "[[listeners.rules]]\nmatch = { path = { prefix = \"/private\" } }\nthen",
        )
    })
    .await;

    let r = t
        .anvil
        .roundtrip("GET /public HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, APP_BODY.as_bytes());
    let r = t
        .anvil
        .roundtrip("GET /private/x HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await;
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");
    // A `;` variant of the gated path is closed like the path itself.
    let r = t
        .anvil
        .roundtrip("GET /private;x/y HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await;
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");

    t.app.settle().await;
    let seen = t.app.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].request_line(), "GET /public HTTP/1.1");
    // Asked about the two gated requests only, with the path as the client wrote it.
    let asked = t.auth.seen();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert_eq!(values(&asked[0], "x-forwarded-uri"), ["/private/x"]);
    assert_eq!(values(&asked[1], "x-forwarded-uri"), ["/private;x/y"]);
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    let public = line_of(&lines, "/public");
    assert_eq!(public["status"], 200, "{public}");
    assert_eq!(public["upstream"], "app", "{public}");
    assert_no_auth_keys(public);
    for path in ["/private/x", "/private;x/y"] {
        assert_gate_line(line_of(&lines, path), "error", "auth_answer", Some("auth"));
    }
}

/// [S] Two different `forward_auth` actions on one request (a listener rule and a site
/// rule) are refused: 503, neither auth service is asked and the app sees nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn conflict_is_503_and_logged() {
    let t = setup(
        |_| answer(200, &[("X-User", "ada")], b""),
        "",
        "[[sites.app.rules]]\nthen = [{ forward_auth = { upstream = \"auth\", uri = \"/other\" } }]\n",
    )
    .await;

    let r = t
        .anvil
        .roundtrip("GET /account HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await;
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");

    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    t.auth.settle().await;
    assert!(t.auth.seen().is_empty(), "{:?}", t.auth.seen());
    let lines = t.anvil.log.lines(1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_gate_line(line_of(&lines, "/account"), "conflict", "internal", None);
}

/// [S] Regression caught: the gate guards only the proxy path, so a site rule's `respond`
/// behind a listener gate hands its body to a client no auth service allowed. The body is
/// the protected content here: a refused client gets the gate's answer with nothing of
/// it, and an allowed one gets the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_respond_behind_the_gate_waits_for_the_verdict() {
    let t = setup(
        |q| match q.header("cookie").as_deref() {
            Some("s=good") => answer(200, &[], b""),
            Some("s=none") => answer(401, &[], b""),
            _ => answer(500, &[], b""),
        },
        "copy_request = [\"Cookie\"]",
        "[[sites.app.rules]]\nthen = [{ respond = { status = 200, body = \"secret\" } }]\n",
    )
    .await;

    for (cookie, status) in [("s=bad", 503), ("s=none", 401)] {
        for method in ["GET", "HEAD"] {
            let req = request(method, "/account", &[("Cookie", cookie)]);
            let (r, line) = logged(&t.anvil.log, "/account", t.anvil.roundtrip(&req)).await;
            assert_eq!(r.status, status, "{method}: {r:?}");
            if status == 503 {
                assert_gate_line(&line, "error", "auth_answer", Some("auth"));
            } else {
                assert_eq!(line["auth"], "denied", "{line}");
                assert_eq!(line["outcome"], "deny", "{line}");
            }
            assert!(r.body.is_empty(), "{method}: {r:?}");
            // Not even the length of the page is stated.
            assert_eq!(r.header("content-length").as_deref(), Some("0"), "{r:?}");
        }
    }
    let req = request("GET", "/account", &[("Cookie", "s=good")]);
    let (r, allowed) = logged(&t.anvil.log, "/account", t.anvil.roundtrip(&req)).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, b"secret");

    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    assert_eq!(t.auth.seen().len(), 5);
    let lines = t.anvil.log.lines(5).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    assert_eq!(allowed["auth"], "allowed", "{allowed}");
    assert_eq!(allowed["outcome"], "respond", "{allowed}");
}

/// A gate rule reached through a `rate` matcher: the gate's 503 is logged as an auth
/// answer, never as `limited`, and requests under the rate are not gated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_matched_gate_503_is_not_logged_as_limited() {
    let t = setup_edited(refusing, "", |c| {
        let c = c.replace(
            "[[listeners.rules]]\nthen",
            "[[listeners.rules]]\nthen = [{ track = \"per_ip\" }]\n\n[[listeners.rules]]\n\
             match = { rate = { table = \"per_ip\", counter = \"http_req_rate\", above = 1 } }\nthen",
        );
        format!(
            "{c}\n[stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
             size = 1000\nexpire = \"2m\"\n"
        )
    })
    .await;

    let mut statuses = Vec::new();
    let mut each = Vec::new();
    for _ in 0..4 {
        let get = t
            .anvil
            .roundtrip("GET /account HTTP/1.1\r\nHost: a.test\r\n\r\n");
        let (r, line) = logged(&t.anvil.log, "/account", get).await;
        each.push(line);
        if r.status == 503 {
            assert!(r.body.is_empty(), "{r:?}");
            assert_eq!(r.header("retry-after"), None, "{r:?}");
        }
        statuses.push(r.status);
    }
    // Under the rate the rule does not match; once over it every request is gated.
    let first = statuses
        .iter()
        .position(|s| *s == 503)
        .expect("a gated request");
    assert!(first >= 1, "{statuses:?}");
    assert!(statuses[..first].iter().all(|s| *s == 200), "{statuses:?}");
    assert!(statuses[first..].iter().all(|s| *s == 503), "{statuses:?}");

    t.app.settle().await;
    assert_eq!(t.app.seen().len(), first);
    assert_eq!(t.auth.seen().len(), 4 - first);
    let lines = t.anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    for (i, line) in each.iter().enumerate() {
        if i < first {
            assert_eq!(line["status"], 200, "{line}");
            assert_no_auth_keys(line);
        } else {
            assert_gate_line(line, "error", "auth_answer", Some("auth"));
        }
    }
}

// The open gate: what the auth service is asked, and what each of its answers does.

const COPY_USER: &str = "copy_response = [\"X-User\", \"X-Email\"]";

/// Regression caught: an allowed request does not reach the app, reaches it without the
/// headers the auth service stated, or is logged as anything but an allowed proxy request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowed_request_reaches_the_app_with_the_copied_headers() {
    let t = setup(
        |_| {
            answer(
                200,
                &[("X-User", "alice"), ("X-Email", "a@example.test")],
                b"",
            )
        },
        COPY_USER,
        "",
    )
    .await;

    let r = t.anvil.roundtrip(&request("GET", "/account", &[])).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, APP_BODY.as_bytes());

    let got = only(&t.app);
    assert_eq!(got.request_line(), "GET /account HTTP/1.1");
    assert_eq!(values(&got, "x-user"), ["alice"], "{got:?}");
    assert_eq!(values(&got, "x-email"), ["a@example.test"], "{got:?}");
    assert_eq!(t.auth.seen().len(), 1);
    let lines = t.anvil.log.lines(1).await;
    let line = line_of(&lines, "/account");
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(line["status"], 200, "{line}");
    assert_eq!(line["auth"], "allowed", "{line}");
    assert_eq!(line["outcome"], "proxy", "{line}");
    assert_eq!(line["upstream"], "app", "{line}");
    assert_eq!(line["auth_upstream"], "auth", "{line}");
    assert!(line["auth_ms"].is_u64(), "{line}");
    assert_eq!(line["term"], "ok", "{line}");
}

/// [S] Regression caught: the auth service is sent the client's method, body or framing,
/// a header that is not listed, or the client's own word for its address, method, URI or
/// host. It gets a bodyless GET of the fixed URI, the listed headers, and anvil's typed
/// values for the rest.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subrequest_shape() {
    let t = setup(
        |_| answer(200, &[], b""),
        "copy_request = [\"Cookie\", \"Authorization\", \"X-Forwarded-For\"]",
        "",
    )
    .await;

    let req = "POST /p?q=1 HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\
               Cookie: c=1\r\nAuthorization: Bearer client\r\nX-Other: o\r\n\
               X-Forwarded-For: 203.0.113.9\r\nX-Forwarded-Method: DELETE\r\n\
               X-Forwarded-Uri: /admin\r\nX-Forwarded-Host: evil.example.test\r\n\r\nbody";
    let r = t.anvil.roundtrip(req).await;
    assert_eq!(r.status, 200, "{r:?}");

    let asked = only(&t.auth);
    assert_eq!(asked.request_line(), "GET /verify HTTP/1.1");
    assert!(asked.body.is_empty(), "{asked:?}");
    let mut sent = names(&asked);
    sent.sort();
    assert_eq!(
        sent,
        [
            "authorization",
            "connection",
            "cookie",
            "host",
            "x-forwarded-for",
            "x-forwarded-host",
            "x-forwarded-method",
            "x-forwarded-uri",
        ],
        "{asked:?}"
    );
    // anvil's own: the question's connection carries nothing else.
    assert_eq!(values(&asked, "connection"), ["close"]);
    assert_eq!(values(&asked, "cookie"), ["c=1"]);
    assert_eq!(values(&asked, "authorization"), ["Bearer client"]);
    assert_eq!(values(&asked, "x-forwarded-for"), ["127.0.0.1"]);
    assert_eq!(values(&asked, "x-forwarded-method"), ["POST"]);
    assert_eq!(values(&asked, "x-forwarded-uri"), ["/p?q=1"]);
    assert_eq!(values(&asked, "x-forwarded-host"), ["a.test"]);
    assert_eq!(values(&asked, "host"), ["a.test"]);

    // The app gets the request itself, body and all.
    let got = only(&t.app);
    assert_eq!(got.request_line(), "POST /p?q=1 HTTP/1.1");
    assert_eq!(got.body, b"body");
}

/// Regression caught: anvil's forwarding values are sent to the auth service unasked, or
/// are missing or the client's when they are listed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn forwarding_values_reach_auth_only_when_listed() {
    let client = [
        ("Cookie", "c=1"),
        ("X-Forwarded-For", "203.0.113.9"),
        ("X-Forwarded-Proto", "https"),
        ("X-Real-IP", "203.0.113.9"),
    ];
    let t = setup(|_| answer(200, &[], b""), "copy_request = [\"Cookie\"]", "").await;
    let r = t.anvil.roundtrip(&request("GET", "/", &client)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let asked = only(&t.auth);
    assert_eq!(values(&asked, "cookie"), ["c=1"]);
    for name in ["x-forwarded-for", "x-forwarded-proto", "x-real-ip"] {
        assert!(values(&asked, name).is_empty(), "{name}: {asked:?}");
    }

    let t = setup(
        |_| answer(200, &[], b""),
        "copy_request = [\"Cookie\", \"X-Forwarded-For\", \"X-Forwarded-Proto\", \"X-Real-IP\"]",
        "",
    )
    .await;
    let r = t.anvil.roundtrip(&request("GET", "/", &client)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let asked = only(&t.auth);
    assert_eq!(values(&asked, "x-forwarded-for"), ["127.0.0.1"]);
    assert_eq!(values(&asked, "x-forwarded-proto"), ["http"]);
    assert_eq!(values(&asked, "x-real-ip"), ["127.0.0.1"]);
}

/// [S] Regression caught: the auth service is told the address of the proxy in front of
/// anvil instead of the client `set_real_ip` resolved, so an auth service that allows by
/// address judges the wrong one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_is_told_the_resolved_client_address() {
    let dir = tempfile::tempdir().unwrap();
    let trusted = trusted_loopback(&dir);
    let t = setup_edited(
        |_| answer(200, &[], b""),
        "copy_request = [\"X-Forwarded-For\", \"X-Real-IP\"]",
        |c| {
            let c = c.replace(
                GATE_RULE,
                &format!(
                    "[[listeners.rules]]\nthen = [{{ set_real_ip = \"proxies\" }}]\n\n{GATE_RULE}"
                ),
            );
            format!("{trusted}\n{c}")
        },
    )
    .await;

    let r = t
        .anvil
        .roundtrip(&request("GET", "/", &[("X-Real", "198.51.100.7")]))
        .await;
    assert_eq!(r.status, 200, "{r:?}");
    let asked = only(&t.auth);
    assert_eq!(values(&asked, "x-forwarded-for"), ["198.51.100.7"]);
    assert_eq!(values(&asked, "x-real-ip"), ["198.51.100.7"]);
    // The proxy's own header is not a listed name.
    assert!(values(&asked, "x-real").is_empty(), "{asked:?}");
}

/// [S] (R1) Regression caught: a rule's `set_header` or `del_header` changes what the
/// auth service judges. With a rule that sets a service credential for the app, every
/// client would then be allowed on the rule's credential.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_set_header_does_not_change_what_auth_sees() {
    let t = setup_edited(
        |q| match q.header("authorization") {
            Some(_) => answer(200, &[], b""),
            None => answer(401, &[], b""),
        },
        "copy_request = [\"Authorization\", \"Cookie\"]",
        |c| {
            c.replace(
                GATE_RULE,
                &format!(
                    "[[listeners.rules]]\nthen = [\n  \
                     {{ set_header = {{ name = \"Authorization\", value = \"Bearer service-token\" }} }},\n  \
                     {{ del_header = \"Cookie\" }},\n]\n\n{GATE_RULE}"
                ),
            )
        },
    )
    .await;

    // (a) The auth service sees what the client sent; the app sees what the rule made.
    let sent = [("Authorization", "Bearer client"), ("Cookie", "c=1")];
    let r = t.anvil.roundtrip(&request("GET", "/", &sent)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let asked = only(&t.auth);
    assert_eq!(values(&asked, "authorization"), ["Bearer client"]);
    assert_eq!(values(&asked, "cookie"), ["c=1"]);
    let got = only(&t.app);
    assert_eq!(values(&got, "authorization"), ["Bearer service-token"]);
    assert!(values(&got, "cookie").is_empty(), "{got:?}");

    // (b) A client with no credential is asked about with none, and refused.
    let r = t.anvil.roundtrip(&request("GET", "/", &[])).await;
    assert_eq!(r.status, 401, "{r:?}");
    let asked = t.auth.seen();
    assert_eq!(asked.len(), 2, "{asked:?}");
    assert!(values(&asked[1], "authorization").is_empty(), "{asked:?}");
    assert!(values(&asked[1], "cookie").is_empty(), "{asked:?}");
    t.app.settle().await;
    assert_eq!(t.app.seen().len(), 1);
}

/// [S] (the spec's "never recurse") Regression caught: the subrequest passes through the
/// listener's rules, so a rule denies or gates it, and a stick table counts each client
/// request twice.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn subrequest_skips_the_policy() {
    let t = setup_edited(
        |_| answer(200, &[], b""),
        "",
        |c| {
            let c = c.replace(
                GATE_RULE,
                &format!(
                    "[[listeners.rules]]\nthen = [{{ track = \"t\" }}]\n\n\
                     [[listeners.rules]]\nmatch = {{ path = \"/verify\" }}\nthen = [{{ deny = 403 }}]\n\n\
                     {GATE_RULE}"
                ),
            );
            format!(
                "{c}\n[stick_tables.t]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
                 size = 1000\nexpire = \"2m\"\n"
            )
        },
    )
    .await;

    for i in 0..5 {
        let r = t.anvil.roundtrip(&request("GET", "/page", &[])).await;
        assert_eq!(r.status, 200, "request {i}: {r:?}");
    }
    let asked = t.auth.seen();
    assert_eq!(asked.len(), 5, "{asked:?}");
    for q in &asked {
        assert_eq!(q.request_line(), "GET /verify HTTP/1.1");
    }
    assert_eq!(t.app.seen().len(), 5);
    let loopback = anvil_stick::Key::from(vec![127, 0, 0, 1]);
    assert_eq!(
        t.anvil
            .reload
            .stick_read_for_tests("t", &loopback, anvil_stick::Counter::ReqRate),
        5,
        "the subrequests were counted"
    );
    // The rule itself works: a client asking for the auth URI is denied, unasked.
    let r = t.anvil.roundtrip(&request("GET", "/verify", &[])).await;
    assert_eq!(r.status, 403, "{r:?}");
    assert_eq!(t.auth.seen().len(), 5);
}

/// Regression caught: a header the client's `Connection` names (hop-by-hop, by the
/// client's own word) is copied to the auth service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn connection_named_header_is_not_copied() {
    let t = setup(|_| answer(200, &[], b""), "copy_request = [\"Cookie\"]", "").await;
    let sent = [("Connection", "close, Cookie"), ("Cookie", "c=1")];
    let r = t.anvil.roundtrip(&request("GET", "/", &sent)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let asked = only(&t.auth);
    assert!(values(&asked, "cookie").is_empty(), "{asked:?}");
}

/// [S] (the spec's header-injection test) Regression caught: a header of the auth answer
/// that is not listed reaches the app, replaces a value anvil states, or reaches the
/// client (R18).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_cannot_inject_headers() {
    let t = setup(
        |_| {
            answer(
                200,
                &[
                    ("X-User", "alice"),
                    ("X-Admin", "1"),
                    ("X-Forwarded-For", "10.0.0.1"),
                    ("Set-Cookie", "a=b"),
                ],
                b"",
            )
        },
        "copy_response = [\"X-User\"]",
        "",
    )
    .await;

    let r = t.anvil.roundtrip(&request("GET", "/", &[])).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.header("set-cookie"), None, "{r:?}");
    let got = only(&t.app);
    assert_eq!(values(&got, "x-user"), ["alice"]);
    assert!(values(&got, "x-admin").is_empty(), "{got:?}");
    assert!(values(&got, "set-cookie").is_empty(), "{got:?}");
    assert_eq!(values(&got, "x-forwarded-for"), ["127.0.0.1"]);
}

/// [S] (the spec's test) Regression caught: the auth service's value is added beside the
/// client's own copies, so an app that reads the first value reads the client's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_copy_is_overwritten_not_appended() {
    let t = setup(|_| answer(200, &[("X-User", "alice")], b""), COPY_USER, "").await;
    let sent = [("X-User", "mallory"), ("X-User", "mallory")];
    let r = t.anvil.roundtrip(&request("GET", "/", &sent)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let got = only(&t.app);
    assert_eq!(values(&got, "x-user"), ["alice"], "{got:?}");
}

/// [S] Regression caught: a listed header the auth service did not return reaches the app
/// with the client's value: the client names its own identity.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_copy_removed_when_auth_returns_none() {
    let t = setup(|_| answer(200, &[], b""), COPY_USER, "").await;
    let sent = [("X-User", "mallory"), ("x-EMAIL", "m@example.test")];
    let r = t.anvil.roundtrip(&request("GET", "/", &sent)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let got = only(&t.app);
    assert!(values(&got, "x-user").is_empty(), "{got:?}");
    assert!(values(&got, "x-email").is_empty(), "{got:?}");
}

/// The end result on the proxy path for the spellings a CGI-style app reads as one name.
/// (The proxy drops `_` names from clients anyway; the proof of the fold is the unit test
/// `apply_folds_underscores` and, end to end, the handler test in `handler_e2e.rs`.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn underscore_and_case_variants_never_reach_the_app() {
    let t = setup(|_| answer(200, &[("X-User", "alice")], b""), COPY_USER, "").await;
    let sent = [
        ("X_User", "mallory"),
        ("x-USER", "mallory"),
        ("X_USER", "mallory"),
    ];
    let r = t.anvil.roundtrip(&request("GET", "/", &sent)).await;
    assert_eq!(r.status, 200, "{r:?}");
    let got = only(&t.app);
    assert_eq!(values(&got, "x-user"), ["alice"], "{got:?}");
    assert!(values(&got, "x_user").is_empty(), "{got:?}");
    assert!(!got.head.contains("mallory"), "{got:?}");
}

/// (R2) Regression caught: a rule's `set_header` of a listed name stands in for a value
/// the auth service did not state.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rule_set_header_of_a_copied_name_loses_to_auth() {
    let t = setup_edited(
        |_| answer(200, &[], b""),
        COPY_USER,
        |c| {
            c.replace(
                GATE_RULE,
                &format!(
                    "[[listeners.rules]]\n\
                     then = [{{ set_header = {{ name = \"X-User\", value = \"rule\" }} }}]\n\n{GATE_RULE}"
                ),
            )
        },
    )
    .await;
    let r = t.anvil.roundtrip(&request("GET", "/", &[])).await;
    assert_eq!(r.status, 200, "{r:?}");
    let got = only(&t.app);
    assert!(values(&got, "x-user").is_empty(), "{got:?}");
}

/// (R3) Regression caught: an auth answer that states a listed header twice is taken as
/// one of the two identities.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_from_auth_is_503() {
    let t = setup(
        |_| answer(200, &[("X-User", "alice"), ("X-User", "root")], b""),
        COPY_USER,
        "",
    )
    .await;
    let r = t.anvil.roundtrip(&request("GET", "/", &[])).await;
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");
    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    let lines = t.anvil.log.lines(1).await;
    let line = line_of(&lines, "/");
    assert_gate_line(line, "error", "auth_answer", Some("auth"));
}

/// [S] Regression caught: a refusal is not relayed (its status, body, challenge or
/// cookie is lost), or more of the auth answer than that reaches the client, or the app
/// is asked anyway.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_401_and_403_are_relayed() {
    for status in [401u16, 403] {
        let t = setup(
            move |_| {
                answer(
                    status,
                    &[
                        ("WWW-Authenticate", "Basic realm=\"r\""),
                        ("Set-Cookie", "flow=1; Path=/"),
                        ("Content-Type", "text/html"),
                        ("Location", "https://evil.example.test/"),
                        ("X-User", "alice"),
                    ],
                    b"<p>sign in</p>",
                )
            },
            COPY_USER,
            "",
        )
        .await;

        let r = t.anvil.roundtrip(&request("GET", "/account", &[])).await;
        assert_eq!(r.status, status, "{r:?}");
        assert_eq!(r.body, b"<p>sign in</p>");
        assert_eq!(
            r.header("www-authenticate").as_deref(),
            Some("Basic realm=\"r\"")
        );
        assert_eq!(r.header("set-cookie").as_deref(), Some("flow=1; Path=/"));
        assert_eq!(r.header("content-type").as_deref(), Some("text/html"));
        assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));
        assert_eq!(r.header("location"), None, "{r:?}");
        assert_eq!(r.header("x-user"), None, "{r:?}");

        t.app.settle().await;
        assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
        let lines = t.anvil.log.lines(1).await;
        assert_eq!(lines.len(), 1, "{lines:?}");
        let line = line_of(&lines, "/account");
        assert_eq!(line["status"], status, "{line}");
        assert_eq!(line["auth"], "denied", "{line}");
        assert_eq!(line["outcome"], "deny", "{line}");
        assert!(line["upstream"].is_null(), "{line}");
        assert_eq!(line["term"], "ok", "{line}");
        assert_eq!(line["auth_upstream"], "auth", "{line}");
    }
}

/// Regression caught: a site's `replace_header` (or `del_header`) rewrites the cookie of
/// a relayed refusal.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_header_rules_do_not_touch_a_relayed_set_cookie() {
    let t = setup_edited(
        |_| answer(401, &[("Set-Cookie", "flow=1; Path=/")], b""),
        "",
        |c| {
            c.replace(
                "[sites.app]\nupstream = \"app\"\n",
                "[sites.app]\nupstream = \"app\"\nresponse = [\n  \
                 { replace_header = { name = \"Set-Cookie\", regex = \"flow=1\", replace = \"flow=2\" } },\n  \
                 { del_header = \"Set-Cookie\" },\n]\n",
            )
        },
    )
    .await;
    let r = t.anvil.roundtrip(&request("GET", "/", &[])).await;
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(r.header("set-cookie").as_deref(), Some("flow=1; Path=/"));
}

/// A body of `len` bytes that is not all one byte.
fn page(len: usize) -> Vec<u8> {
    (0..len).map(|i| b'a' + (i % 23) as u8).collect()
}

/// [S] Regression caught: a refusal's body over 65536 bytes is relayed, cut short, or
/// read without bound; or one of exactly 65536 bytes is refused. With a declared length,
/// with chunked framing, and with a chunked body that passes the limit and never ends
/// (the read must stop at the limit, not at the deadline).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_body_at_the_limit_and_one_over() {
    const LIMIT: usize = 65536;
    type Reply = fn(u16, &[(&str, &str)], &[u8]) -> Vec<Step>;
    let framings: [(&str, Reply); 2] = [("content-length", answer), ("chunked", answer_chunked)];
    for (framing, reply) in framings {
        let t = setup(
            move |q| {
                let len = match q.header("x-forwarded-uri").as_deref() {
                    Some("/at") => LIMIT,
                    _ => LIMIT + 1,
                };
                reply(401, &[("Content-Type", "text/plain")], &page(len))
            },
            "",
            "",
        )
        .await;

        let r = t.anvil.roundtrip(&request("GET", "/at", &[])).await;
        assert_eq!(r.status, 401, "{framing}");
        assert_eq!(r.body.len(), LIMIT, "{framing}");
        assert!(r.body == page(LIMIT), "{framing}: the body differs");

        let r = t.anvil.roundtrip(&request("GET", "/over", &[])).await;
        assert_eq!(r.status, 503, "{framing}");
        assert!(r.body.is_empty(), "{framing}: {} bytes", r.body.len());
        let lines = t.anvil.log.lines(2).await;
        assert_eq!(lines.len(), 2, "{lines:?}");
        let at = line_of(&lines, "/at");
        assert_eq!(at["auth"], "denied", "{framing}: {at}");
        let over = line_of(&lines, "/over");
        assert_gate_line(over, "error", "auth_answer", Some("auth"));
    }

    // One byte over the limit and no end: refused when the limit is passed.
    let (_hold, held) = tokio::sync::watch::channel(false);
    let t = setup(
        move |_| {
            let mut out =
                b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            out.extend_from_slice(format!("{:x}\r\n", LIMIT + 1).as_bytes());
            out.extend_from_slice(&page(LIMIT + 1));
            out.extend_from_slice(b"\r\n");
            vec![Step::Write(out), Step::Until(held.clone())]
        },
        "timeout = \"30s\"",
        "",
    )
    .await;
    let r = t.anvil.roundtrip(&request("GET", "/", &[])).await;
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{} bytes", r.body.len());
    let lines = t.anvil.log.lines(1).await;
    let line = line_of(&lines, "/");
    assert_gate_line(line, "error", "auth_answer", Some("auth"));
}

/// (R4) Regression caught: an allow with a body over the limit is taken, or one at the
/// limit is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allow_body_at_the_limit_and_one_over() {
    const LIMIT: usize = 65536;
    type Reply = fn(u16, &[(&str, &str)], &[u8]) -> Vec<Step>;
    let framings: [(&str, Reply); 2] = [("content-length", answer), ("chunked", answer_chunked)];
    for (framing, reply) in framings {
        let t = setup(
            move |q| {
                let len = match q.header("x-forwarded-uri").as_deref() {
                    Some("/at") => LIMIT,
                    _ => LIMIT + 1,
                };
                reply(200, &[], &page(len))
            },
            "",
            "",
        )
        .await;
        let r = t.anvil.roundtrip(&request("GET", "/at", &[])).await;
        assert_eq!(r.status, 200, "{framing}");
        assert_eq!(r.body, APP_BODY.as_bytes(), "{framing}");
        let r = t.anvil.roundtrip(&request("GET", "/over", &[])).await;
        assert_eq!(r.status, 503, "{framing}");
        assert!(r.body.is_empty(), "{framing}");
        t.app.settle().await;
        assert_eq!(t.app.seen().len(), 1, "{framing}");
        let lines = t.anvil.log.lines(2).await;
        let over = line_of(&lines, "/over");
        assert_gate_line(over, "error", "auth_answer", Some("auth"));
    }
}

/// [S] Regression caught: the redirect of a refusal is built from the request or from
/// the auth answer, so a client or the auth service chooses where the browser goes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_on_deny_is_the_fixed_target() {
    const TARGET: &str = "https://login.example.test/start";
    for status in [401u16, 403] {
        let t = setup(
            move |_| {
                answer(
                    status,
                    &[
                        ("Location", "https://evil.example.test/"),
                        ("Set-Cookie", "flow=1"),
                        ("WWW-Authenticate", "Basic"),
                    ],
                    b"go away",
                )
            },
            &format!("on_deny = {{ redirect = \"{TARGET}\" }}"),
            "",
        )
        .await;

        let req = "GET /evil.example.test?next=https://evil.example.test/ HTTP/1.1\r\n\
                   Host: evil.example.test\r\nReferer: https://evil.example.test/\r\n\
                   X-Forwarded-Host: evil.example.test\r\n\r\n";
        let r = t.anvil.roundtrip(req).await;
        assert_eq!(r.status, 302, "{r:?}");
        assert_eq!(r.header("location").as_deref(), Some(TARGET), "{r:?}");
        assert!(r.body.is_empty(), "{r:?}");
        assert!(!r.head.contains("evil"), "{r:?}");
        assert_eq!(r.header("set-cookie"), None, "{r:?}");
        assert_eq!(r.header("www-authenticate"), None, "{r:?}");
        assert_eq!(r.header("cache-control").as_deref(), Some("no-store"));

        t.app.settle().await;
        assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
        let lines = t.anvil.log.lines(1).await;
        let line = line_of(&lines, "/evil.example.test");
        assert_eq!(line["status"], 302, "{line}");
        assert_eq!(line["auth"], "redirected", "{line}");
        assert_eq!(line["outcome"], "redirect", "{line}");
        assert!(line["upstream"].is_null(), "{line}");
    }
}

/// Regression caught: a listener's `always` response header is missing from the gate's
/// answers, or one that is not `always` is on them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn always_response_ops_apply_to_gate_answers() {
    let t = setup(
        |q| match q.header("x-forwarded-uri").as_deref() {
            Some("/denied") => answer(401, &[], b"no"),
            _ => answer(500, &[], b""),
        },
        "",
        "[[listeners.response]]\nset_header = { name = \"X-Always\", value = \"yes\", always = true }\n\n\
         [[listeners.response]]\nset_header = { name = \"X-Sometimes\", value = \"no\" }\n",
    )
    .await;
    for (path, status) in [("/denied", 401), ("/broken", 503)] {
        let r = t.anvil.roundtrip(&request("GET", path, &[])).await;
        assert_eq!(r.status, status, "{r:?}");
        assert_eq!(r.header("x-always").as_deref(), Some("yes"), "{r:?}");
        assert_eq!(r.header("x-sometimes"), None, "{r:?}");
    }
}

/// Regression caught: a client that leaves while the auth service is asked keeps the
/// question, and its connection to the auth service, alive until the deadline.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_leaving_cancels_the_subrequest() {
    let (release, held) = tokio::sync::watch::channel(false);
    let t = setup(
        move |_| {
            let mut steps = vec![Step::Until(held.clone())];
            steps.extend(answer(200, &[], b""));
            steps
        },
        "timeout = \"30s\"",
        "",
    )
    .await;

    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(request("GET", "/account", &[]).as_bytes())
        .await
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    assert_eq!(t.auth.live(), 1);
    drop(c);

    // Logged while the auth service still holds its answer: the gate did not wait.
    let lines = t.anvil.log.lines(1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = line_of(&lines, "/account");
    assert_eq!(line["term"], "client_abort", "{line}");
    assert!(line["status"].is_null(), "{line}");
    assert!(line["upstream"].is_null(), "{line}");
    // The line says whom the client was waiting for. There was no verdict to log.
    assert_eq!(line["auth_upstream"], "auth", "{line}");
    assert!(line.get("auth").is_none(), "{line}");
    assert!(line.get("auth_ms").is_none(), "{line}");
    // The question's connection is closed, not kept: once the auth service looks at it
    // again, it is gone.
    release.send(true).unwrap();
    until("the auth connection closes", || t.auth.live() == 0).await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
}

/// [S] Regression caught: an auth answer whose `Transfer-Encoding` is not exactly
/// `chunked` is taken as a verdict. Its body is framed in a way anvil does not read, so
/// where the answer ends is the auth connection's word, not the message's.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn transfer_encoding_other_than_chunked_is_503() {
    let t = setup(
        |q| {
            let coding = match q.header("x-forwarded-uri").as_deref() {
                Some("/gzip") => "gzip",
                Some("/both") => "gzip, chunked",
                Some("/twice") => "chunked\r\nTransfer-Encoding: chunked",
                _ => "chunked",
            };
            let head = format!(
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: {coding}\r\nX-User: alice\r\n\r\n0\r\n\r\n"
            );
            vec![Step::Write(head.into_bytes()), Step::Close]
        },
        COPY_USER,
        "",
    )
    .await;

    let r = t.anvil.roundtrip(&request("GET", "/plain", &[])).await;
    assert_eq!(r.status, 200, "{r:?}");
    for path in ["/gzip", "/both", "/twice"] {
        let r = t.anvil.roundtrip(&request("GET", path, &[])).await;
        assert_eq!(r.status, 503, "{path}: {r:?}");
        assert!(r.body.is_empty(), "{path}: {r:?}");
    }
    t.app.settle().await;
    assert_eq!(t.app.seen().len(), 1);
    let lines = t.anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    let plain = line_of(&lines, "/plain");
    assert_eq!(plain["auth"], "allowed", "{plain}");
    for path in ["/gzip", "/both", "/twice"] {
        let line = line_of(&lines, path);
        assert_gate_line(line, "error", "auth_answer", Some("auth"));
    }
}

/// The whole header block of an auth answer is bounded by the HTTP client's own limits
/// (hyper's HTTP/1 defaults, which `anvil-proxy` does not change): at most 100 header
/// fields, and a read buffer of 417792 bytes. The client gives up on a head once that
/// many bytes are buffered without its end, and one read adds at most as many again, so a
/// head under 417792 bytes is read and none of twice that is. An answer over either bound
/// is no answer: 503. Regression caught: one of those bounds is lifted and the gate reads
/// an unbounded head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_answer_head_over_the_client_bounds_is_503() {
    const MAX_FIELDS: usize = 100;
    const MAX_HEAD: usize = 8192 + 4096 * 100;
    let t = setup(
        |q| {
            let filler = |fields: usize, each: usize| -> Vec<(String, String)> {
                (0..fields)
                    .map(|i| (format!("X-Pad-{i}"), "p".repeat(each)))
                    .collect()
            };
            // `Content-Length` is one of the fields.
            let pad = match q.header("x-forwarded-uri").as_deref() {
                Some("/fields-at") => filler(MAX_FIELDS - 2, 1),
                Some("/fields-over") => filler(MAX_FIELDS - 1, 1),
                Some("/bytes-under") => filler(50, MAX_HEAD / 50 - 200),
                _ => filler(50, 2 * MAX_HEAD / 50 + 200),
            };
            let mut headers: Vec<(&str, &str)> = vec![("X-User", "alice")];
            headers.extend(pad.iter().map(|(n, v)| (n.as_str(), v.as_str())));
            answer(200, &headers, b"")
        },
        COPY_USER,
        "",
    )
    .await;

    for (path, status) in [
        ("/fields-at", 200),
        ("/fields-over", 503),
        ("/bytes-under", 200),
        ("/bytes-over", 503),
    ] {
        let r = t.anvil.roundtrip(&request("GET", path, &[])).await;
        assert_eq!(r.status, status, "{path}: {r:?}");
    }
    t.app.settle().await;
    assert_eq!(t.app.seen().len(), 2);
    let lines = t.anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    for path in ["/fields-over", "/bytes-over"] {
        let line = line_of(&lines, path);
        assert_gate_line(line, "error", "upstream_abort", Some("auth"));
    }
}

/// Regression caught: body bytes the client sends while the auth service is asked are
/// lost or reordered (the watch for a departed client reads the connection meanwhile).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_sent_while_auth_is_asked_reaches_the_app() {
    let (release, held) = tokio::sync::watch::channel(false);
    let t = setup(
        move |_| {
            let mut steps = vec![Step::Until(held.clone())];
            steps.extend(answer(200, &[], b""));
            steps
        },
        "timeout = \"30s\"",
        "",
    )
    .await;

    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(b"POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nfirst")
        .await
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    c.stream.write_all(b"-rest").await.unwrap();
    release.send(true).unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 200, "{r:?}");
    let got = only(&t.app);
    assert_eq!(got.request_line(), "POST /upload HTTP/1.1");
    assert_eq!(got.body, b"first-rest");
    assert!(only(&t.auth).body.is_empty());
}

/// [S] Regression caught: a refusal sent in many small chunks is refused or cut although
/// its body is within the limit, or is read past the limit. 65536 bytes in one-byte
/// chunks are relayed whole; one more byte is a 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_body_in_one_byte_chunks_at_the_limit_and_one_over() {
    const LIMIT: usize = 65536;
    let t = setup(
        |q| {
            let len = match q.header("x-forwarded-uri").as_deref() {
                Some("/at") => LIMIT,
                _ => LIMIT + 1,
            };
            let mut out =
                b"HTTP/1.1 401 Unauthorized\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec();
            for byte in page(len) {
                out.extend_from_slice(b"1\r\n");
                out.push(byte);
                out.extend_from_slice(b"\r\n");
            }
            out.extend_from_slice(b"0\r\n\r\n");
            vec![Step::Write(out)]
        },
        // Not a test of time: 65536 chunks take a busy machine longer than the default 2 s.
        "timeout = \"30s\"",
        "",
    )
    .await;

    // The client waits as long as the gate may: `roundtrip` gives up after `WAIT`.
    let patient = async |path: &str| {
        let long = Duration::from_secs(30);
        let mut c = t.anvil.connect().await;
        c.stream
            .write_all(request("GET", path, &[]).as_bytes())
            .await
            .unwrap();
        let head = tokio::time::timeout(long, c.read_head())
            .await
            .expect("a head in time")
            .expect("a head");
        let body = tokio::time::timeout(long, c.read_body(&head))
            .await
            .expect("a body in time")
            .expect("a body");
        let status: u16 = head[9..12].parse().unwrap();
        (status, body)
    };
    let (status, body) = patient("/at").await;
    assert_eq!(status, 401);
    assert!(
        body == page(LIMIT),
        "the body differs: {} bytes",
        body.len()
    );
    let (status, body) = patient("/over").await;
    assert_eq!(status, 503);
    assert!(body.is_empty(), "{} bytes", body.len());
    let lines = t.anvil.log.lines(2).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    let at = line_of(&lines, "/at");
    assert_eq!(at["auth"], "denied", "{at}");
    let over = line_of(&lines, "/over");
    assert_gate_line(over, "error", "auth_answer", Some("auth"));
}

/// [S] Regression caught: an auth answer with neither `Content-Length` nor
/// `Transfer-Encoding` is taken as a verdict. It ends when the connection closes, so a
/// whole answer cannot be told from one that was cut. A 204 has no body and needs no
/// length; a stated length of zero is a stated end.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answer_without_a_stated_end_is_503() {
    let t = setup(
        |q| {
            let head = match q.header("x-forwarded-uri").as_deref() {
                Some("/old-401") => "HTTP/1.0 401 Unauthorized\r\n\r\nsign in",
                Some("/old-200") => "HTTP/1.0 200 OK\r\nX-User: alice\r\n\r\n",
                Some("/close-401") => {
                    "HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\nsign in"
                }
                Some("/close-200") => {
                    "HTTP/1.1 200 OK\r\nConnection: close\r\nX-User: alice\r\n\r\n"
                }
                Some("/204") => "HTTP/1.1 204 No Content\r\nX-User: alice\r\n\r\n",
                _ => "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nX-User: alice\r\n\r\n",
            };
            vec![Step::Write(head.as_bytes().to_vec()), Step::Close]
        },
        COPY_USER,
        "",
    )
    .await;

    for path in ["/old-401", "/old-200", "/close-401", "/close-200"] {
        let r = t.anvil.roundtrip(&request("GET", path, &[])).await;
        assert_eq!(r.status, 503, "{path}: {r:?}");
        assert!(r.body.is_empty(), "{path}: {r:?}");
    }
    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    for path in ["/204", "/zero"] {
        let r = t.anvil.roundtrip(&request("GET", path, &[])).await;
        assert_eq!(r.status, 200, "{path}: {r:?}");
    }
    let got = t.app.seen();
    assert_eq!(got.len(), 2, "{got:?}");
    for g in &got {
        assert_eq!(values(g, "x-user"), ["alice"], "{g:?}");
    }
    let lines = t.anvil.log.lines(6).await;
    assert_eq!(lines.len(), 6, "{lines:?}");
    for path in ["/old-401", "/old-200", "/close-401", "/close-200"] {
        let line = line_of(&lines, path);
        assert_gate_line(line, "error", "auth_answer", Some("auth"));
    }
    for path in ["/204", "/zero"] {
        let line = line_of(&lines, path);
        assert_eq!(line["auth"], "allowed", "{line}");
    }
}

/// Regression caught: a stream the client resets while the auth service is asked is
/// logged as if the app had been reached. Neither the app nor a handler ran: the line
/// names neither, as on HTTP/1, and the question's connection is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_reset_during_the_gate_names_no_upstream() {
    let (release, held) = tokio::sync::watch::channel(false);
    let t = h2_setup(
        move |_| {
            let mut steps = vec![Step::Until(held.clone())];
            steps.extend(answer(200, &[], b""));
            steps
        },
        "timeout = \"30s\"",
    )
    .await;

    let req = Request::builder()
        .method("GET")
        .uri("https://a.test/account")
        .body(())
        .unwrap();
    let mut send = t.send.clone().ready().await.unwrap();
    let (resp, mut tx) = send.send_request(req, false).unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    tx.send_reset(h2::Reason::CANCEL);
    drop(resp);

    // Logged while the auth service still holds its answer.
    let lines = t.anvil.log.lines(1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let line = line_of(&lines, "/account");
    assert_eq!(line["proto"], "h2", "{line}");
    assert_eq!(line["term"], "client_abort", "{line}");
    assert!(line["status"].is_null(), "{line}");
    assert!(line["upstream"].is_null(), "{line}");
    assert!(line["handler"].is_null(), "{line}");
    assert_eq!(line["auth_upstream"], "auth", "{line}");
    assert!(line.get("auth").is_none(), "{line}");
    assert!(line.get("auth_ms").is_none(), "{line}");
    release.send(true).unwrap();
    until("the auth connection closes", || t.auth.live() == 0).await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    t.conn.abort();
}

/// The response head of one request without a body on `send`, its body left untaken.
async fn h2_head(
    send: &h2::client::SendRequest<Bytes>,
    method: &str,
    path: &str,
) -> http::Response<h2::RecvStream> {
    h2_head_within(send, method, path, WAIT).await
}

/// `h2_head`, waiting up to `wait` for the response.
async fn h2_head_within(
    send: &h2::client::SendRequest<Bytes>,
    method: &str,
    path: &str,
    wait: Duration,
) -> http::Response<h2::RecvStream> {
    let req = Request::builder()
        .method(method)
        .uri(format!("https://a.test{path}"))
        .body(())
        .unwrap();
    let mut send = send.clone().ready().await.unwrap();
    let (resp, _) = send.send_request(req, true).unwrap();
    tokio::time::timeout(wait, resp)
        .await
        .expect("a response")
        .unwrap()
}

/// [S] (R19) Regression caught: a refusal page on HTTP/2 is held for a client that does
/// not take it without being counted, so a client that opens streams and takes nothing
/// makes anvil hold more than `h2_handler_room`; or a refusal waits for room, holding its
/// page uncounted while it waits; or a refusal without a body is refused for want of room
/// it does not need; or the room never comes back.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_deny_body_is_reserved_at_the_limit() {
    const PAGE: usize = 65536;
    const ROOM: usize = 1_048_576;
    let t = h2_setup_with(
        |q| match q.header("x-forwarded-uri").as_deref() {
            Some("/empty") => answer(401, &[], b""),
            _ => answer(401, &[("Content-Type", "text/html")], &page(PAGE)),
        },
        "",
        &format!(
            "[global.limits]\nh2_handler_room = {ROOM}\nh2_handler_room_per_client = {ROOM}\n\
             body_timeout = \"10s\"\n"
        ),
    )
    .await;

    // Sixteen pages, the whole room, on streams that take one byte each.
    let (stuck, stuck_conn) = t.connect(1).await;
    let mut untaken = Vec::new();
    for i in 0..ROOM / PAGE {
        let r = h2_head(&stuck, "GET", "/page").await;
        assert_eq!(r.status(), 401, "stream {i}");
        untaken.push(r);
    }
    assert_eq!(untaken.len(), 16);

    // The seventeenth, on another connection: refused at once, not after a wait for room.
    // A wait for room would end at `body_timeout`, so the answer is waited for longer
    // than that and its time is what is judged.
    let (other, other_conn) = t.connect(65_535).await;
    let asked = std::time::Instant::now();
    let r = h2_head_within(&other, "GET", "/page", 3 * WAIT).await;
    let took = asked.elapsed();
    assert_eq!(r.status(), 503);
    assert!(r.headers().get("www-authenticate").is_none(), "{r:?}");
    assert_eq!(r.headers()["content-length"], "0", "{r:?}");
    let mut body = r.into_body();
    let end = tokio::time::timeout(WAIT, body.data()).await.expect("end");
    assert!(end.is_none(), "a body: {end:?}");
    assert!(
        took < Duration::from_secs(2),
        "the 503 took {took:?}: it waited for room"
    );
    let lines = t.anvil.log.lines(1).await;
    let line = lines
        .iter()
        .find(|l| l["status"] == 503)
        .unwrap_or_else(|| panic!("no 503 in {lines:?}"));
    assert_gate_line(line, "denied", "handler_limit", Some("auth"));
    assert_eq!(line["proto"], "h2", "{line}");

    // A refusal that sends no body needs no room.
    let r = h2_head(&other, "GET", "/empty").await;
    assert_eq!(r.status(), 401);
    assert_eq!(r.headers()["content-length"], "0", "{r:?}");
    let r = h2_head(&other, "HEAD", "/page").await;
    assert_eq!(r.status(), 401);
    assert_eq!(r.headers()["content-length"], "65536", "{r:?}");
    assert!(r.into_body().is_end_stream());
    // Neither took any: a page is still refused.
    assert_eq!(h2_head(&other, "GET", "/page").await.status(), 503);

    // The sixteen go away and their room comes back.
    drop(untaken);
    drop(stuck);
    stuck_conn.abort();
    let back = tokio::time::timeout(WAIT, async {
        loop {
            let r = h2_head(&other, "GET", "/page").await;
            if r.status() == 401 {
                return r;
            }
            assert_eq!(r.status(), 503);
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the room comes back");
    let mut body = back.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.expect("body") {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        got.extend_from_slice(&chunk);
    }
    assert!(got == page(PAGE), "the page differs: {} bytes", got.len());
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    other_conn.abort();
    t.conn.abort();
}

/// One server that is the auth service and the app: `/verify` is allowed, anything else
/// gets the app's page.
async fn auth_and_app() -> Upstream {
    upstream(|q| {
        if q.request_line() == "GET /verify HTTP/1.1" {
            answer(200, &[], b"")
        } else {
            ok(APP_BODY)
        }
    })
    .await
}

/// The questions and the application requests `server` saw.
fn questions_and_pages(server: &Upstream) -> (usize, usize) {
    let seen = server.seen();
    let questions = seen
        .iter()
        .filter(|q| q.request_line() == "GET /verify HTTP/1.1")
        .count();
    (questions, seen.len() - questions)
}

/// Regression caught: two upstreams with one server address share a connection cap, so
/// the idle connection an application request leaves holds the auth upstream's only
/// slot and every gated request is refused (the reason a `forward_auth` upstream must
/// serve nothing else, and what the load tells the operator to declare instead).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_twin_of_the_auth_upstream_has_a_cap_of_its_own() {
    let server = auth_and_app().await;
    let cfg = format!(
        r#"[upstreams.app]
servers = ["{addr}"]
max_connections = 1
adaptive_limit = false

[upstreams.auth]
servers = ["{addr}"]
max_connections = 1
adaptive_limit = false

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"

[[listeners.rules]]
then = [{{ forward_auth = {{ upstream = "auth", uri = "/verify" }} }}]
"#,
        addr = server.addr
    );
    let anvil = start(&cfg).await;
    for i in 0..8 {
        let r = anvil.roundtrip(&request("GET", "/page", &[])).await;
        assert_eq!(r.status, 200, "request {i}: {r:?}");
        assert_eq!(r.body, APP_BODY.as_bytes(), "request {i}");
        // The application connection of this request is idle in the pool, at the app
        // upstream's cap, while the next question is asked.
        until("an application connection stays", || server.live() >= 1).await;
    }
    assert_eq!(questions_and_pages(&server), (8, 8));
}

/// Regression caught: after a reload that makes an application upstream the auth
/// upstream under the same name, the idle connections of its old role still count
/// under its connection cap, and questions are refused until they time out. Here a
/// request of the old role is still in flight across the reload, which keeps the old
/// configuration, and with it the old pool, alive.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_to_the_auth_role_frees_the_old_idle_connections() {
    let (release, held) = tokio::sync::watch::channel(false);
    let server = upstream(move |q| {
        if q.request_line() == "GET /verify HTTP/1.1" {
            answer(200, &[], b"")
        } else if q.request_line() == "GET /held HTTP/1.1" {
            let mut steps = vec![Step::Until(held.clone())];
            steps.extend(ok(APP_BODY));
            steps
        } else {
            ok(APP_BODY)
        }
    })
    .await;
    let app = upstream(|_| ok(APP_BODY)).await;
    let before = format!(
        r#"[upstreams.u]
servers = ["{addr}"]
max_connections = 2
max_requests_per_client = 2
adaptive_limit = false

[sites.app]
upstream = "u"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"
"#,
        addr = server.addr
    );
    let anvil = start(&before).await;
    // One request of the old role stays in flight; a second leaves its connection idle
    // in the pool. Together they hold both slots of the upstream.
    let mut waiting = anvil.connect().await;
    let held_request = request("GET", "/held", &[]);
    waiting
        .stream
        .write_all(held_request.as_bytes())
        .await
        .unwrap();
    until("the held request reaches the server", || {
        server.seen().len() == 1
    })
    .await;
    let r = anvil.roundtrip(&request("GET", "/page", &[])).await;
    assert_eq!(r.status, 200, "{r:?}");
    until("two connections of the old role", || server.live() == 2).await;

    let after = format!(
        r#"[upstreams.app]
servers = ["{app}"]

[upstreams.u]
servers = ["{addr}"]
max_connections = 2
max_requests_per_client = 2
adaptive_limit = false

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"

[[listeners.rules]]
then = [{{ forward_auth = {{ upstream = "u", uri = "/verify" }} }}]
"#,
        app = app.addr,
        addr = server.addr
    );
    std::fs::write(&anvil.config_path, after).unwrap();
    anvil
        .reload
        .reload()
        .await
        .unwrap_or_else(|d| panic!("{d:?}"));
    // The request in flight keeps its slot, rightly. The idle connection must not keep
    // the other: questions are asked and answered.
    for i in 0..4 {
        let r = anvil.roundtrip(&request("GET", "/page", &[])).await;
        assert_eq!(r.status, 200, "gated request {i}: {r:?}");
    }
    assert_eq!(questions_and_pages(&server), (4, 2));
    assert_eq!(app.seen().len(), 4);
    // The held request ends as it would have.
    release.send(true).unwrap();
    let r = read_response(&mut waiting, false).await.expect("an answer");
    assert_eq!(r.status, 200, "{r:?}");
}

// Order, bodies and upgrades: what runs before the gate, what waits for it, and what a
// request's body and an upgrade do while the auth service is asked.

/// `copy_request` and `copy_response` for `by_cookie`.
const BY_COOKIE: &str = "copy_request = [\"Cookie\"], copy_response = [\"X-User\"]";

/// The cookie `by_cookie` allows.
const GOOD: (&str, &str) = ("Cookie", "s=good");

/// An auth service that goes by the cookie: `s=good` is allowed as alice, `s=forbidden`
/// is a 403, `s=broken` is a 500 (no verdict), anything else is a 401 with a page.
fn by_cookie(q: &Recorded) -> Vec<Step> {
    match q.header("cookie").as_deref() {
        Some("s=good") => answer(200, &[("X-User", "alice")], b""),
        Some("s=forbidden") => answer(403, &[], b"no"),
        Some("s=broken") => answer(500, &[], b""),
        _ => answer(401, &[], b"login"),
    }
}

/// The `X-Forwarded-Uri` of every question the auth service got, in order.
fn asked_about(auth: &Upstream) -> Vec<String> {
    auth.seen()
        .iter()
        .map(|q| values(q, "x-forwarded-uri").join(","))
        .collect()
}

/// The log lines whose `key` is `value`. Lines of requests on different connections are
/// written by different tasks, so their order in the log is not the order of the
/// requests: a test picks its lines by what they say.
fn lines_with<'a>(
    lines: &'a [serde_json::Value],
    key: &str,
    value: impl Into<serde_json::Value>,
) -> Vec<&'a serde_json::Value> {
    let value = value.into();
    lines.iter().filter(|line| line[key] == value).collect()
}

/// The request line of every request the app got, in order.
fn reached(app: &Upstream) -> Vec<String> {
    app.seen()
        .iter()
        .map(|r| r.request_line().to_owned())
        .collect()
}

/// One allowed request for `path`, after which the app has seen exactly `want`: every
/// earlier request that was to stay away from the app did, with no wait for "nothing".
async fn only_these_reached_the_app(t: &T, path: &str, want: &[&str]) {
    let r = t.anvil.roundtrip(&request("GET", path, &[GOOD])).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, APP_BODY.as_bytes(), "{r:?}");
    assert_eq!(reached(&t.app), want);
}

/// Regression caught: a request a later rule denies is first put to the auth service, so
/// a refusal costs a subrequest (and a client that is denied anyway can load the auth
/// service). The gate rule matched it; the deny drops the mark.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_denied_request_makes_no_subrequest() {
    let t = setup(
        by_cookie,
        BY_COOKIE,
        "[[listeners.rules]]\nmatch = { path = \"/blocked\" }\nthen = [{ deny = 403 }]\n",
    )
    .await;

    for headers in [&[][..], &[GOOD]] {
        let r = t
            .anvil
            .roundtrip(&request("GET", "/blocked", headers))
            .await;
        assert_eq!(r.status, 403, "{r:?}");
        assert!(r.body.is_empty(), "{r:?}");
    }
    only_these_reached_the_app(&t, "/ok", &["GET /ok HTTP/1.1"]).await;
    // The one question is about the allowed request.
    assert_eq!(asked_about(&t.auth), ["/ok"]);
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    let blocked = lines_with(&lines, "path", "/blocked");
    assert_eq!(blocked.len(), 2, "{lines:?}");
    for line in blocked {
        assert_eq!(line["status"], 403, "{line}");
        assert_eq!(line["outcome"], "deny", "{line}");
        assert_no_auth_keys(line);
    }
    let ok = lines_with(&lines, "path", "/ok");
    assert_eq!(ok.len(), 1, "{lines:?}");
    assert_eq!(ok[0]["auth"], "allowed", "{}", ok[0]);
}

/// Regression caught: a client over its rate, or one held in the tarpit, is put to the
/// auth service before it is refused, so the clients anvil refuses for being too many
/// become load on the login service.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rate_limited_client_makes_no_subrequest() {
    let t = setup(
        by_cookie,
        BY_COOKIE,
        r#"
[[listeners.rules]]
match = { path = "/slow" }
then = [{ tarpit = { status = 429, delay = "1s" } }]

[[listeners.rules]]
match = { path = { prefix = "/limited" } }
then = [{ track = "per_ip" }]

[[listeners.rules]]
match = { path = { prefix = "/limited" }, rate = { table = "per_ip", counter = "http_req_rate", above = 1 } }
then = [{ deny = 429 }]

[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)"]
size = 1000
expire = "2m"
"#,
    )
    .await;

    let r = t.anvil.roundtrip(&request("GET", "/slow", &[GOOD])).await;
    assert_eq!(r.status, 429, "{r:?}");
    let mut want_app = Vec::new();
    let mut want_auth = Vec::new();
    let mut limited = 0;
    for _ in 0..8 {
        let r = t
            .anvil
            .roundtrip(&request("GET", "/limited", &[GOOD]))
            .await;
        match r.status {
            200 => {
                assert_eq!(limited, 0, "allowed again once over the rate");
                want_app.push("GET /limited HTTP/1.1");
                want_auth.push("/limited");
            }
            429 => limited += 1,
            other => panic!("status {other}: {r:?}"),
        }
    }
    assert!(!want_app.is_empty(), "no request under the rate");
    assert!(limited >= 2, "{limited} requests over the rate");
    // A path the rate rule does not read is still gated and allowed: the app and the auth
    // service saw the requests under the rate and this one, nothing of the refused ones.
    want_app.push("GET /end HTTP/1.1");
    want_auth.push("/end");
    only_these_reached_the_app(&t, "/end", &want_app).await;
    assert_eq!(asked_about(&t.auth), want_auth);
    let lines = t.anvil.log.lines(10).await;
    assert_eq!(lines.len(), 10, "{lines:?}");
    let slow = lines_with(&lines, "path", "/slow");
    assert_eq!(slow.len(), 1, "{lines:?}");
    assert_eq!(slow[0]["outcome"], "tarpit", "{}", slow[0]);
    assert_no_auth_keys(slow[0]);
    let counted = lines_with(&lines, "path", "/limited");
    assert_eq!(counted.len(), 8, "{lines:?}");
    for line in counted {
        if line["status"] == 429 {
            assert_eq!(line["outcome"], "deny", "{line}");
            assert!(line["limited"].is_string(), "{line}");
            assert_no_auth_keys(line);
        } else {
            assert_eq!(line["auth"], "allowed", "{line}");
        }
    }
}

/// The documented behaviour, pinned: a rule that answers before the gate rule is reached
/// is not gated. `/public/x` is answered with no question and no auth key; `/private`,
/// which only the gate rule matches, is gated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_public_rule_before_the_gate_makes_no_subrequest() {
    let t = setup_edited(by_cookie, BY_COOKIE, |c| {
        c.replace(
            GATE_RULE,
            &format!(
                "[[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/public\" }} }}\n\
                 then = [{{ respond = {{ status = 200, body = \"open\" }} }}]\n\n{GATE_RULE}"
            ),
        )
    })
    .await;

    let r = t.anvil.roundtrip(&request("GET", "/public/x", &[])).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, b"open");
    let r = t.anvil.roundtrip(&request("GET", "/private", &[])).await;
    assert_eq!(r.status, 401, "{r:?}");
    only_these_reached_the_app(&t, "/private", &["GET /private HTTP/1.1"]).await;
    assert_eq!(asked_about(&t.auth), ["/private", "/private"]);
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    let public = lines_with(&lines, "path", "/public/x");
    assert_eq!(public.len(), 1, "{lines:?}");
    assert_eq!(public[0]["outcome"], "respond", "{}", public[0]);
    assert_no_auth_keys(public[0]);
    assert_eq!(lines_with(&lines, "auth", "denied").len(), 1, "{lines:?}");
    assert_eq!(lines_with(&lines, "auth", "allowed").len(), 1, "{lines:?}");
}

/// [S] Regression caught: a gate on the exact path `/admin` is skipped by `/admin;x`,
/// which the rule does not match and a Java-style app routes to `/admin`: the request
/// reaches the app with no question asked. A path whose views with and without `;`
/// parameters disagree on a rule is refused before anything else looks at it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn path_param_variant_cannot_skip_the_gate() {
    let t = setup_edited(by_cookie, BY_COOKIE, |c| {
        c.replace(
            "[[listeners.rules]]\nthen",
            "[[listeners.rules]]\nmatch = { path = \"/admin\" }\nthen",
        )
    })
    .await;

    let variants = ["/admin;x", "/admin;jsessionid=1", "/admin;x?y=1"];
    for path in variants {
        for headers in [&[][..], &[GOOD]] {
            let r = t.anvil.roundtrip(&request("GET", path, headers)).await;
            assert_eq!(r.status, 400, "{path}: {r:?}");
            assert!(r.body.is_empty(), "{path}: {r:?}");
        }
    }
    let r = t.anvil.roundtrip(&request("GET", "/admin", &[])).await;
    assert_eq!(r.status, 401, "{r:?}");
    only_these_reached_the_app(&t, "/admin", &["GET /admin HTTP/1.1"]).await;
    // Neither the app nor the auth service saw a variant.
    assert_eq!(asked_about(&t.auth), ["/admin", "/admin"]);
    let lines = t.anvil.log.lines(8).await;
    assert_eq!(lines.len(), 8, "{lines:?}");
    let refused = lines_with(&lines, "status", 400);
    assert_eq!(refused.len(), 6, "{lines:?}");
    for line in refused {
        assert_eq!(line["term"], "ambiguous_path", "{line}");
        assert!(line["upstream"].is_null(), "{line}");
        assert_no_auth_keys(line);
    }
}

/// [S] Regression caught: the gate guards only the proxy path, so a `respond` rule's body
/// or a `redirect` rule's `Location` behind the gate is handed to a client the auth
/// service refused or gave no verdict on. Both are the protected content here.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn respond_and_redirect_outcomes_wait_for_auth() {
    let t = setup(
        by_cookie,
        BY_COOKIE,
        "[[sites.app.rules]]\nmatch = { path = \"/page\" }\n\
         then = [{ respond = { status = 200, body = \"secret\" } }]\n\n\
         [[sites.app.rules]]\nmatch = { path = \"/go\" }\n\
         then = [{ redirect = { status = 302, location = \"/secret-target\" } }]\n",
    )
    .await;

    let mut refused = 0;
    for path in ["/page", "/go"] {
        for (cookie, status) in [("s=none", 401), ("s=forbidden", 403), ("s=broken", 503)] {
            for method in ["GET", "HEAD", "POST"] {
                let mut c = t.anvil.connect().await;
                c.stream
                    .write_all(request(method, path, &[("Cookie", cookie)]).as_bytes())
                    .await
                    .unwrap();
                let r = read_response(&mut c, method == "HEAD")
                    .await
                    .expect("a response");
                assert_eq!(r.status, status, "{method} {path} {cookie}: {r:?}");
                assert!(!r.head.contains("secret"), "{method} {path}: {r:?}");
                assert!(
                    !String::from_utf8_lossy(&r.body).contains("secret"),
                    "{method} {path}: {r:?}"
                );
                assert_eq!(r.header("location"), None, "{method} {path}: {r:?}");
                refused += 1;
            }
        }
    }
    let r = t.anvil.roundtrip(&request("GET", "/page", &[GOOD])).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, b"secret");
    let r = t.anvil.roundtrip(&request("GET", "/go", &[GOOD])).await;
    assert_eq!(r.status, 302, "{r:?}");
    assert_eq!(r.header("location").as_deref(), Some("/secret-target"));

    only_these_reached_the_app(&t, "/other", &["GET /other HTTP/1.1"]).await;
    assert_eq!(t.auth.seen().len(), refused + 3);
    let lines = t.anvil.log.lines(refused + 3).await;
    assert_eq!(lines.len(), refused + 3, "{lines:?}");
    // Three requests were allowed, one of each outcome; no other line is a `respond` or
    // a `redirect`.
    let allowed = lines_with(&lines, "auth", "allowed");
    assert_eq!(allowed.len(), 3, "{lines:?}");
    for outcome in ["respond", "redirect", "proxy"] {
        let of = lines_with(&lines, "outcome", outcome);
        assert_eq!(of.len(), 1, "{outcome}: {lines:?}");
        assert_eq!(of[0]["auth"], "allowed", "{}", of[0]);
    }
}

/// [S] Regression caught: a handler answers before the gate has its verdict, so a file
/// `static_files` serves behind the gate goes to a client the auth service refused, or
/// gave no usable answer on. Nothing of the file leaves: not its bytes, its length, its
/// validators or its type.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_never_answers_a_refused_request() {
    const FILE: &str = "file-secret-0123456789";
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    std::fs::write(www.path().join("secret.txt"), FILE).unwrap();
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(|q| match q.header("cookie").as_deref() {
        Some("s=good") => answer(200, &[], b""),
        Some("s=forbidden") => answer(403, &[], b"no"),
        // Three answers that are no verdict: a 500, a close with nothing said, and
        // bytes that are not HTTP.
        Some("s=broken") => answer(500, &[], b""),
        Some("s=close") => vec![Step::Close],
        _ => vec![
            Step::Write(b"not http at all\r\n\r\n".to_vec()),
            Step::Close,
        ],
    })
    .await;
    let config = format!(
        "[handlers.static_files.files]\nroot = {:?}\n\n{}",
        www.path().display().to_string(),
        cfg(
            app.addr,
            auth.addr,
            "copy_request = [\"Cookie\"]",
            "[[listeners.rules]]\nmatch = { path = \"/secret.txt\" }\n\
             then = [{ handler = \"files\" }]\n",
        )
    );
    let anvil = start_full(&config, None).await;
    let t = T { anvil, app, auth };

    let rows = [
        ("s=forbidden", 403),
        ("s=broken", 503),
        ("s=close", 503),
        ("s=garbage", 503),
    ];
    for (cookie, status) in rows {
        for method in ["GET", "HEAD"] {
            let mut c = t.anvil.connect().await;
            c.stream
                .write_all(request(method, "/secret.txt", &[("Cookie", cookie)]).as_bytes())
                .await
                .unwrap();
            let r = read_response(&mut c, method == "HEAD")
                .await
                .expect("a response");
            assert_eq!(r.status, status, "{method} {cookie}: {r:?}");
            assert!(
                !String::from_utf8_lossy(&r.body).contains("file-secret"),
                "{method} {cookie}: {r:?}"
            );
            assert_ne!(
                r.header("content-length"),
                Some(FILE.len().to_string()),
                "{method} {cookie}: {r:?}"
            );
            for name in ["etag", "last-modified", "accept-ranges", "content-range"] {
                assert_eq!(r.header(name), None, "{method} {cookie}: {r:?}");
            }
        }
    }
    let r = t
        .anvil
        .roundtrip(&request("GET", "/secret.txt", &[GOOD]))
        .await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, FILE.as_bytes());

    only_these_reached_the_app(&t, "/other", &["GET /other HTTP/1.1"]).await;
    let lines = t.anvil.log.lines(10).await;
    assert_eq!(lines.len(), 10, "{lines:?}");
    // The handler ran once, for the allowed request; no other line names it.
    let ran = lines_with(&lines, "handler", "files");
    assert_eq!(ran.len(), 1, "{lines:?}");
    assert_eq!(ran[0]["auth"], "allowed", "{}", ran[0]);
    assert_eq!(ran[0]["status"], 200, "{}", ran[0]);
    assert_eq!(
        lines_with(&lines, "outcome", "handler").len(),
        1,
        "{lines:?}"
    );
    assert_eq!(lines_with(&lines, "auth", "allowed").len(), 2, "{lines:?}");
}

/// [S] Regression caught: the payment gate runs before the auth gate, so a client that
/// is not logged in is told the price (a 402 in place of the 401), and its payment
/// signature is sent to the facilitator, for a request that was never going to be
/// served. On both protocols: the facilitator hears nothing of a refused request, and an
/// allowed one gets the challenge and, paid, the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_runs_before_the_payment_gate() {
    use common::x402 as pay;
    for proto in pay::PROTOS {
        let auth = upstream(by_cookie).await;
        let addr = auth.addr;
        let t = pay::setup_with(proto, |cfg, _| {
            format!(
                "{cfg}\n[[listeners.rules]]\nthen = [{{ forward_auth = {{ upstream = \"auth\", \
                 uri = \"/verify\", copy_request = [\"Cookie\"] }} }}]\n\n\
                 [upstreams.auth]\nservers = [\"{addr}\"]\n"
            )
        })
        .await;
        let bot = ("user-agent", pay::BOT);

        // Allowed and unpaid: the challenge follows the auth answer.
        let r = t.send("GET", "/article", &[bot, GOOD]).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        let signature = pay::signature(&r.decoded("payment-required"));
        assert_eq!(t.fake.verifies(), 0, "{proto:?}");

        // Refused, with and without a payment: the auth answer, and no word of a price.
        t.fake.script(vec![pay::valid()], vec![pay::settled()]);
        for (headers, status) in [
            (&[bot][..], 401),
            (&[bot, ("payment-signature", signature.as_str())], 401),
            (
                &[
                    bot,
                    ("payment-signature", signature.as_str()),
                    ("Cookie", "s=forbidden"),
                ],
                403,
            ),
            (
                &[
                    bot,
                    ("payment-signature", signature.as_str()),
                    ("Cookie", "s=broken"),
                ],
                503,
            ),
        ] {
            let r = t.send("GET", "/article", headers).await;
            assert_eq!(r.status, status, "{proto:?}: {headers:?}: {r:?}");
            for name in ["payment-required", "payment-response"] {
                assert_eq!(r.header(name), None, "{proto:?}: {r:?}");
            }
            assert!(!r.text().contains(pay::UPSTREAM_BODY), "{proto:?}: {r:?}");
        }
        assert_eq!(
            t.fake.verifies(),
            0,
            "{proto:?}: a refused request was verified"
        );
        assert_eq!(
            t.fake.settles(),
            0,
            "{proto:?}: a refused request was settled"
        );
        assert!(t.up.seen().is_empty(), "{proto:?}: {:?}", t.up.seen());

        // Allowed and paid.
        let r = t
            .send(
                "GET",
                "/article",
                &[bot, GOOD, ("payment-signature", signature.as_str())],
            )
            .await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), pay::UPSTREAM_BODY, "{proto:?}");
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");
        // The auth service was asked about all six and never shown the payment.
        let asked = auth.seen();
        assert_eq!(asked.len(), 6, "{proto:?}: {asked:?}");
        for q in &asked {
            assert!(
                values(q, "payment-signature").is_empty(),
                "{proto:?}: {q:?}"
            );
        }
        let lines = t.anvil.log.lines(6).await;
        assert_eq!(lines.len(), 6, "{proto:?}: {lines:?}");
        // Two lines are of allowed requests, the challenge and the paid page; the four
        // refused ones say nothing of a payment.
        let allowed = lines_with(&lines, "auth", "allowed");
        let mut statuses: Vec<_> = allowed.iter().map(|l| l["status"].as_u64()).collect();
        statuses.sort();
        assert_eq!(statuses, [Some(200), Some(402)], "{proto:?}: {lines:?}");
        for line in &lines {
            if line["auth"] != "allowed" {
                assert!(line["x402"].is_null(), "{proto:?}: {line}");
                assert!(line["upstream"].is_null(), "{proto:?}: {line}");
            }
        }
    }
}

/// An ACME HTTP-01 answer comes before the policy, so before the gate: a pending token
/// is answered with no question, even behind a gate that covers every path. Any other
/// path under the prefix is an ordinary request and is gated. (A CA must reach the
/// token without logging in; anvil answers only tokens of its own pending orders.)
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn acme_challenge_is_not_gated() {
    use anvil_acme::Challenges;
    let challenges = std::sync::Arc::new(anvil::AcmeChallenges::new());
    assert!(challenges.http01_put("tok-1", "tok-1.thumbprint"));
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(by_cookie).await;
    let anvil = start_full(
        &cfg(app.addr, auth.addr, BY_COOKIE, ""),
        Some(challenges.clone()),
    )
    .await;
    let t = T { anvil, app, auth };

    let r = t
        .anvil
        .roundtrip(&request("GET", "/.well-known/acme-challenge/tok-1", &[]))
        .await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, b"tok-1.thumbprint");
    // Not a pending token: gated like any path.
    let other = "/.well-known/acme-challenge/tok-2";
    let r = t.anvil.roundtrip(&request("GET", other, &[])).await;
    assert_eq!(r.status, 401, "{r:?}");
    // A token no longer pending is gated too.
    challenges.remove_http01("tok-1");
    let gone = "/.well-known/acme-challenge/tok-1";
    let r = t.anvil.roundtrip(&request("GET", gone, &[])).await;
    assert_eq!(r.status, 401, "{r:?}");

    only_these_reached_the_app(&t, "/ok", &["GET /ok HTTP/1.1"]).await;
    assert_eq!(asked_about(&t.auth), [other, gone, "/ok"]);
    let lines = t.anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    let acme = lines_with(&lines, "outcome", "acme");
    assert_eq!(acme.len(), 1, "{lines:?}");
    assert_no_auth_keys(acme[0]);
}

/// An auth service that answers `s=good` at once and holds every other question until
/// `held` opens, then refuses it with a 401.
fn holding_the_refused(
    held: tokio::sync::watch::Receiver<bool>,
) -> impl Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static {
    move |q| {
        if q.header("cookie").as_deref() == Some("s=good") {
            return answer(200, &[("X-User", "alice")], b"");
        }
        let mut steps = vec![Step::Until(held.clone())];
        steps.extend(answer(401, &[], b"login"));
        steps
    }
}

/// [S] Regression caught: a request's body (or its head) is sent to the app while the
/// auth service is still asked, or after it refused. While the question is out the app
/// has no connection and no request; after the 401 the body the client sent is never
/// read, the connection closes, and the app has still seen nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_never_reaches_the_app_before_allow() {
    let (release, held) = tokio::sync::watch::channel(false);
    let t = setup(
        holding_the_refused(held),
        &format!("{BY_COOKIE}, timeout = \"30s\""),
        "",
    )
    .await;

    let body = "BODY-SECRET-".repeat(86);
    let body = &body[..1024];
    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(
            format!("POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: 1024\r\n\r\n{body}")
                .as_bytes(),
        )
        .await
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    // The question is out and the whole request is in anvil's hands: the app has neither
    // a connection nor a request.
    t.app.settle().await;
    assert_eq!(t.app.live(), 0);
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    release.send(true).unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(r.body, b"login");
    assert_eq!(r.header("connection").as_deref(), Some("close"), "{r:?}");
    assert!(c.closed().await, "the connection stays open after the 401");
    assert_eq!(t.app.live(), 0);

    // The auth service was sent a bodyless question.
    let q = only(&t.auth);
    assert!(q.body.is_empty(), "{q:?}");
    assert!(values(&q, "content-length").is_empty(), "{q:?}");

    // A chunked body that spells a request: refused, never read, never a next request.
    let smuggled = "GET /smuggled HTTP/1.1\r\nHost: a.test\r\nCookie: s=good\r\n\r\n";
    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(
            format!(
                "POST /chunked HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n\
                 {:x}\r\n{smuggled}\r\n0\r\n\r\n",
                smuggled.len()
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(r.header("connection").as_deref(), Some("close"), "{r:?}");
    assert!(c.closed().await, "the connection stays open after the 401");
    assert_eq!(t.app.live(), 0);
    assert_eq!(asked_about(&t.auth), ["/upload", "/chunked"]);

    only_these_reached_the_app(&t, "/after", &["GET /after HTTP/1.1"]).await;
    assert_eq!(t.app.aborted(), 0);
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    let chunked = line_of(&lines, "/chunked");
    assert_eq!(chunked["auth"], "denied", "{chunked}");
    assert!(chunked["upstream"].is_null(), "{chunked}");
    let upload = lines_with(&lines, "path", "/upload");
    assert_eq!(upload.len(), 1, "{lines:?}");
    assert_eq!(upload[0]["auth"], "denied", "{}", upload[0]);
    assert!(upload[0]["upstream"].is_null(), "{}", upload[0]);
}

/// Regression caught: a body the client sent while the gate waited is lost, cut, sent
/// twice or reordered once the request is allowed. The body is 32768 bytes, larger than
/// the 16384 anvil reads ahead while it waits (`max_header_bytes`), so part of it is in
/// anvil's buffer and part still on the socket when the answer comes. The app gets all
/// of it, intact and once; the auth service gets none of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowed_post_delivers_the_body_once() {
    const LEN: usize = 32768;
    let (release, held) = tokio::sync::watch::channel(false);
    let t = setup(
        move |_| {
            let mut steps = vec![Step::Until(held.clone())];
            steps.extend(answer(200, &[], b""));
            steps
        },
        "timeout = \"30s\"",
        "",
    )
    .await;

    // No two windows of the body are alike, so a repeat or a swap shows.
    let body: Vec<u8> = (0..LEN)
        .map(|i| u8::try_from((i * 31 + i / 251) % 251).unwrap())
        .collect();
    let mut message =
        format!("POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: {LEN}\r\n\r\n")
            .into_bytes();
    message.extend_from_slice(&body);
    let mut c = t.anvil.connect().await;
    // The whole request is written while the auth service holds its answer.
    tokio::time::timeout(WAIT, c.stream.write_all(&message))
        .await
        .expect("the request is written while the gate waits")
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    release.send(true).unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, APP_BODY.as_bytes());

    let got = only(&t.app);
    assert_eq!(got.request_line(), "POST /upload HTTP/1.1");
    assert_eq!(values(&got, "content-length"), [LEN.to_string()]);
    assert_eq!(got.body.len(), LEN);
    assert!(got.body == body, "the body arrived changed");
    assert_eq!(t.app.aborted(), 0);
    let q = only(&t.auth);
    assert_eq!(q.request_line(), "GET /verify HTTP/1.1");
    assert!(q.body.is_empty(), "the auth service was sent body bytes");
    assert!(values(&q, "content-length").is_empty(), "{q:?}");
    assert!(values(&q, "transfer-encoding").is_empty(), "{q:?}");
    // The connection is still good for a next request: nothing of the body was left on
    // it or taken for one.
    c.stream
        .write_all(request("GET", "/next", &[]).as_bytes())
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(
        reached(&t.app),
        ["POST /upload HTTP/1.1", "GET /next HTTP/1.1"]
    );
}

/// [S] Regression caught: `100 Continue` is written before the gate has its verdict, so
/// a client that is refused is first told to send its body. The first bytes it reads are
/// the 401, nothing follows, and the connection closes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_continue_refused_before_any_interim() {
    let t = setup(by_cookie, BY_COOKIE, "").await;

    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\
              Expect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    let (bytes, eof) = c.read_until_close().await;
    let text = String::from_utf8_lossy(&bytes);
    assert!(eof, "the connection stays open: {text}");
    assert!(text.starts_with("HTTP/1.1 401 "), "{text}");
    assert_eq!(text.matches("HTTP/1.1 ").count(), 1, "{text}");
    assert!(!text.contains("100"), "{text}");
    assert!(text.ends_with("\r\n\r\nlogin"), "{text}");

    only_these_reached_the_app(&t, "/after", &["GET /after HTTP/1.1"]).await;
    assert_eq!(asked_about(&t.auth), ["/upload", "/after"]);
}

/// Regression caught: an allowed request with `Expect: 100-continue` gets no interim
/// response (the client waits for one before it sends its body), gets it before the auth
/// service answered, or its body does not reach the app.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_continue_allowed_then_interim() {
    let (release, held) = tokio::sync::watch::channel(false);
    let t = setup(
        move |_| {
            let mut steps = vec![Step::Until(held.clone())];
            steps.extend(answer(200, &[], b""));
            steps
        },
        "timeout = \"30s\"",
        "",
    )
    .await;

    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(
            b"POST /upload HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\
              Expect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    // The question is out: nothing has been written to the client, the interim response
    // included.
    let mut byte = [0u8; 1];
    match c.stream.try_read(&mut byte) {
        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {}
        other => panic!("bytes or a close before the auth answer: {other:?}"),
    }
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    release.send(true).unwrap();
    let interim = tokio::time::timeout(WAIT, c.read_head())
        .await
        .expect("an interim response in time")
        .expect("an interim response");
    assert_eq!(interim, "HTTP/1.1 100 Continue\r\n\r\n");
    c.stream.write_all(b"data").await.unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, APP_BODY.as_bytes());

    let got = only(&t.app);
    assert_eq!(got.body, b"data");
    // anvil answered `Expect` itself: the app is not asked again.
    assert!(values(&got, "expect").is_empty(), "{got:?}");
    assert!(values(&only(&t.auth), "expect").is_empty());
}

/// A WebSocket handshake as a browser sends it, with `extra` header lines.
fn upgrade_request(connection: &str, extra: &str) -> String {
    format!(
        "GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: {connection}\r\nUpgrade: websocket\r\n\
         Sec-WebSocket-Key: key\r\n{extra}\r\n"
    )
}

/// [S] Regression caught: an upgrade request is sent to the app (which may answer 101
/// and get a raw tunnel) before the auth service allowed it, or the handshake's own
/// `Upgrade` and `Connection` are sent to the auth service, which could answer 101 itself.
/// A refused handshake is a 403 and never a 101; bytes sent after it are a new request,
/// judged afresh, never tunnel data.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_denied_never_reaches_the_app() {
    let (release, held) = tokio::sync::watch::channel(false);
    let t = setup(
        move |q| {
            // A refusal is held until the test has looked at the app.
            let mut steps = match q.header("cookie").as_deref() {
                Some("s=good") => Vec::new(),
                _ => vec![Step::Until(held.clone())],
            };
            steps.extend(by_cookie(q));
            steps
        },
        &format!("{BY_COOKIE}, timeout = \"30s\""),
        "",
    )
    .await;

    let mut c = t.anvil.connect().await;
    let handshake = upgrade_request("keep-alive, Upgrade", "Cookie: s=forbidden\r\n");
    // What a client would send into the tunnel it hoped for: here it is a request.
    let early = "GET /early HTTP/1.1\r\nHost: a.test\r\nCookie: s=forbidden\r\n\r\n";
    c.stream
        .write_all(format!("{handshake}{early}").as_bytes())
        .await
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    // No verdict yet: anvil has not even connected to the app.
    t.app.settle().await;
    assert_eq!(t.app.live(), 0);
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    release.send(true).unwrap();
    for _ in 0..2 {
        let r = read_response(&mut c, false).await.expect("a response");
        assert_eq!(r.status, 403, "{r:?}");
        assert_eq!(r.body, b"no");
        assert_eq!(r.header("upgrade"), None, "{r:?}");
    }
    assert_eq!(t.app.live(), 0);
    drop(c);

    only_these_reached_the_app(&t, "/after", &["GET /after HTTP/1.1"]).await;
    let asked = t.auth.seen();
    assert_eq!(asked_about(&t.auth), ["/ws", "/early", "/after"]);
    // The question is a plain request of its own: it carries nothing of the handshake
    // but the listed cookie, and the only `Connection` on it is anvil's `close`.
    let q = &asked[0];
    assert_eq!(q.request_line(), "GET /verify HTTP/1.1");
    assert!(values(q, "upgrade").is_empty(), "{q:?}");
    assert!(values(q, "sec-websocket-key").is_empty(), "{q:?}");
    assert_eq!(values(q, "connection"), ["close"], "{q:?}");
    assert_eq!(values(q, "x-forwarded-method"), ["GET"], "{q:?}");
    let lines = t.anvil.log.lines(3).await;
    let refused = lines_with(&lines, "status", 403);
    assert_eq!(refused.len(), 2, "{lines:?}");
    for line in refused {
        assert_eq!(line["auth"], "denied", "{line}");
        assert_ne!(line["outcome"], "upgrade", "{line}");
        assert!(line["upstream"].is_null(), "{line}");
    }
}

/// The next connection to `app` and its first request head.
async fn accept_at(app: &tokio::net::TcpListener) -> (Reader, String) {
    let (stream, _) = tokio::time::timeout(WAIT, app.accept())
        .await
        .expect("a connection to the app")
        .unwrap();
    let mut r = Reader::new(stream);
    let head = tokio::time::timeout(WAIT, r.read_head())
        .await
        .expect("a head in time")
        .expect("a head");
    (r, head)
}

/// The header values of `name` in a raw head, in order.
fn head_values(head: &str, name: &str) -> Vec<String> {
    values(
        &Recorded {
            head: head.to_owned(),
            body: Vec::new(),
        },
        name,
    )
}

/// `want` arrives on `r`, unchanged.
async fn expect_bytes(r: &mut Reader, want: &[u8]) {
    let got = tokio::time::timeout(WAIT, r.read_exact(want.len()))
        .await
        .expect("bytes in time")
        .expect("bytes");
    assert_eq!(got, want);
}

/// [S] An allowed upgrade tunnels, and the app's handshake carries the identity the auth
/// service stated. Regression caught: the client's own `X-User` reaches the app; or the
/// client's `Connection` goes upstream as sent, where a token in it (`X-User`) tells an
/// app that obeys `Connection` to drop the header the auth service stated. The app reads
/// `x-user: alice` once and a `Connection` with the one token `upgrade`. A `Connection`
/// that names `X-User` makes no upgrade at all: that request is proxied as a plain one,
/// with alice's name and no `Connection`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn websocket_allowed_tunnels_with_copied_headers() {
    let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let auth = upstream(by_cookie).await;
    let anvil = start(&cfg(app.local_addr().unwrap(), auth.addr, BY_COOKIE, "")).await;
    let mine = "Cookie: s=good\r\nX-User: mallory\r\nX_User: mallory\r\n";

    for connection in ["keep-alive, Upgrade", "Upgrade", "UPGRADE, close"] {
        let mut c = anvil.connect().await;
        c.stream
            .write_all(upgrade_request(connection, mine).as_bytes())
            .await
            .unwrap();
        let (mut u, head) = accept_at(&app).await;
        assert!(head.starts_with("GET /ws HTTP/1.1\r\n"), "{head}");
        assert_eq!(head_values(&head, "x-user"), ["alice"], "{head}");
        assert!(head_values(&head, "x_user").is_empty(), "{head}");
        assert_eq!(head_values(&head, "connection"), ["upgrade"], "{head}");
        assert_eq!(head_values(&head, "upgrade"), ["websocket"], "{head}");
        assert_eq!(head_values(&head, "sec-websocket-key"), ["key"], "{head}");
        u.stream
            .write_all(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\n\r\n",
            )
            .await
            .unwrap();
        let answer = tokio::time::timeout(WAIT, c.read_head())
            .await
            .expect("an answer in time")
            .expect("an answer");
        assert!(
            answer.starts_with("HTTP/1.1 101 "),
            "{connection}: {answer}"
        );
        c.stream.write_all(b"ping").await.unwrap();
        expect_bytes(&mut u, b"ping").await;
        u.stream.write_all(b"pong").await.unwrap();
        expect_bytes(&mut c, b"pong").await;
    }

    // `Connection` names the header the auth service states: no upgrade, a plain request.
    for connection in ["Upgrade, X-User", "x-user, upgrade"] {
        let mut c = anvil.connect().await;
        c.stream
            .write_all(upgrade_request(connection, mine).as_bytes())
            .await
            .unwrap();
        let (mut u, head) = accept_at(&app).await;
        assert_eq!(head_values(&head, "x-user"), ["alice"], "{head}");
        assert!(head_values(&head, "x_user").is_empty(), "{head}");
        assert!(head_values(&head, "connection").is_empty(), "{head}");
        assert!(head_values(&head, "upgrade").is_empty(), "{head}");
        u.stream
            .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\nConnection: close\r\n\r\nplain")
            .await
            .unwrap();
        let r = read_response(&mut c, false).await.expect("a response");
        assert_eq!(r.status, 200, "{connection}: {r:?}");
        assert_eq!(r.body, b"plain");
    }

    // Every question was a plain one.
    let asked = auth.seen();
    assert_eq!(asked.len(), 5, "{asked:?}");
    for q in &asked {
        assert!(values(q, "upgrade").is_empty(), "{q:?}");
        assert_eq!(values(q, "connection"), ["close"], "{q:?}");
    }
    // Three tunnels, logged as they end, and two plain requests.
    let lines = anvil.log.lines(5).await;
    assert_eq!(lines.len(), 5, "{lines:?}");
    assert_eq!(
        lines_with(&lines, "outcome", "upgrade").len(),
        3,
        "{lines:?}"
    );
    assert_eq!(lines_with(&lines, "outcome", "proxy").len(), 2, "{lines:?}");
    for line in &lines {
        assert_eq!(line["auth"], "allowed", "{line}");
    }
}

/// Regression caught: a verdict sticks to the connection. A bodyless request refused
/// with a 401 leaves the connection open; the next request on it is judged afresh and
/// allowed; and the one after that, with no cookie again, is refused again: an allowed
/// request does not open the connection for those that follow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn denied_then_allowed_on_one_connection() {
    let t = setup(by_cookie, BY_COOKIE, "").await;

    let mut c = t.anvil.connect().await;
    let mut send = async |path: &str, headers: &[(&str, &str)]| {
        c.stream
            .write_all(request("GET", path, headers).as_bytes())
            .await
            .unwrap();
        read_response(&mut c, false).await.expect("a response")
    };
    let r = send("/one", &[]).await;
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(r.body, b"login");
    assert_eq!(r.header("connection"), None, "{r:?}");
    let r = send("/two", &[GOOD]).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(r.body, APP_BODY.as_bytes());
    let r = send("/three", &[]).await;
    assert_eq!(r.status, 401, "{r:?}");
    let r = send("/four", &[("Cookie", "s=broken")]).await;
    assert_eq!(r.status, 503, "{r:?}");

    assert_eq!(reached(&t.app), ["GET /two HTTP/1.1"]);
    assert_eq!(values(&only(&t.app), "x-user"), ["alice"]);
    // One question per request, each on a connection of its own, each with that
    // request's cookie and no other's.
    let asked = t.auth.seen();
    assert_eq!(asked_about(&t.auth), ["/one", "/two", "/three", "/four"]);
    let cookies: Vec<Vec<String>> = asked.iter().map(|q| values(q, "cookie")).collect();
    assert_eq!(
        cookies,
        [
            vec![],
            vec!["s=good".to_owned()],
            vec![],
            vec!["s=broken".to_owned()]
        ]
    );
}

// HTTP/2, reload and secrets.

/// A header of an HTTP/2 response as text.
fn field<'a>(fields: &'a http::HeaderMap, name: &str) -> Option<&'a str> {
    fields.get(name).map(|v| v.to_str().unwrap())
}

/// Regression caught: the three outcomes of the gate differ over HTTP/2 from what they
/// are over HTTP/1: an allow that does not carry the verdict's headers, a refusal that
/// loses its challenge or relays more than it may, a broken answer that is not a 503.
/// Also: the auth service is told a host other than the stream's `:authority`, or gets
/// the client's split `cookie` fields as several lines, which it may read as one of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_allow_deny_and_error() {
    const URI: &str = "https://a.test:8443/account?q=1";
    let t = h2_setup(
        |q| match q.header("cookie").as_deref() {
            Some("a=1; s=good") => answer(200, &[("X-User", "alice")], b""),
            Some("a=1; s=none") => answer(
                401,
                &[
                    ("WWW-Authenticate", "Basic realm=\"r\""),
                    ("Set-Cookie", "flow=1; Path=/"),
                    ("Content-Type", "text/html"),
                    ("Location", "https://evil.example.test/"),
                    ("X-User", "alice"),
                ],
                b"<p>sign in</p>",
            ),
            _ => answer(500, &[("X-User", "alice")], b"broken"),
        },
        BY_COOKIE,
    )
    .await;
    let cookies = |last: &'static str| [("cookie", "a=1"), ("cookie", last), ("x-user", "mallory")];

    let sent = cookies("s=good");
    let ask = t.exchange("GET", URI, &sent, None);
    let ((status, fields, body), line) = logged(&t.anvil.log, "/account", ask).await;
    assert_eq!((status, body.as_slice()), (200, APP_BODY.as_bytes()));
    assert_eq!(field(&fields, "x-user"), None, "{fields:?}");
    assert_eq!(line["proto"], "h2", "{line}");
    assert_eq!(line["auth"], "allowed", "{line}");
    assert_eq!(line["outcome"], "proxy", "{line}");
    assert_eq!(line["upstream"], "app", "{line}");
    assert_eq!(line["auth_upstream"], "auth", "{line}");
    let got = only(&t.app);
    assert_eq!(values(&got, "x-user"), ["alice"], "{got:?}");
    assert_eq!(values(&got, "cookie"), ["a=1; s=good"], "{got:?}");

    let asked = only(&t.auth);
    assert_eq!(asked.request_line(), "GET /verify HTTP/1.1");
    assert_eq!(values(&asked, "cookie"), ["a=1; s=good"], "{asked:?}");
    assert_eq!(values(&asked, "x-forwarded-host"), ["a.test:8443"]);
    assert_eq!(values(&asked, "host"), ["a.test:8443"]);
    assert_eq!(values(&asked, "x-forwarded-uri"), ["/account?q=1"]);
    assert_eq!(values(&asked, "x-forwarded-method"), ["GET"]);

    let sent = cookies("s=none");
    let ask = t.exchange("GET", URI, &sent, None);
    let ((status, fields, body), line) = logged(&t.anvil.log, "/account", ask).await;
    assert_eq!(
        (status, body.as_slice()),
        (401, b"<p>sign in</p>".as_slice())
    );
    assert_eq!(
        field(&fields, "www-authenticate"),
        Some("Basic realm=\"r\"")
    );
    assert_eq!(field(&fields, "set-cookie"), Some("flow=1; Path=/"));
    assert_eq!(field(&fields, "content-type"), Some("text/html"));
    assert_eq!(field(&fields, "cache-control"), Some("no-store"));
    assert_eq!(field(&fields, "location"), None, "{fields:?}");
    assert_eq!(field(&fields, "x-user"), None, "{fields:?}");
    assert_eq!(line["auth"], "denied", "{line}");
    assert_eq!(line["outcome"], "deny", "{line}");
    assert_eq!(line["status"], 401, "{line}");
    assert_eq!(line["term"], "ok", "{line}");
    assert!(line["upstream"].is_null(), "{line}");

    let sent = cookies("s=broken");
    let ask = t.exchange("GET", URI, &sent, None);
    let ((status, fields, body), line) = logged(&t.anvil.log, "/account", ask).await;
    assert_eq!((status, body.as_slice()), (503, b"".as_slice()));
    for name in ["www-authenticate", "set-cookie", "location", "x-user"] {
        assert_eq!(field(&fields, name), None, "{fields:?}");
    }
    assert_gate_line(&line, "error", "auth_answer", Some("auth"));
    assert_eq!(line["proto"], "h2", "{line}");

    t.app.settle().await;
    assert_eq!(t.app.seen().len(), 1);
    assert_eq!(t.auth.seen().len(), 3);
    t.conn.abort();
}

/// [S] Regression caught: over HTTP/2 a POST's body (or its head) is sent to the app
/// while the auth service is still asked, or after it refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_denied_post_body_never_reaches_the_app() {
    let (release, held) = tokio::sync::watch::channel(false);
    let t = h2_setup(
        holding_the_refused(held),
        &format!("{BY_COOKIE}, timeout = \"30s\""),
    )
    .await;

    let req = Request::post("https://a.test/upload")
        .header("content-length", "22")
        .body(())
        .unwrap();
    let mut send = t.send.clone().ready().await.unwrap();
    let (resp, mut tx) = send.send_request(req, false).unwrap();
    tx.send_data(Bytes::from_static(b"BODY-SECRET-BODY-SECRE"), true)
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    // The question is out and the client has sent everything: the app has neither a
    // connection nor a request.
    t.app.settle().await;
    assert_eq!(t.app.live(), 0);
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    release.send(true).unwrap();
    let resp = tokio::time::timeout(WAIT, resp)
        .await
        .expect("a response")
        .unwrap();
    assert_eq!(resp.status(), 401);
    let mut body = resp.into_body();
    let mut got = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.expect("body") {
        got.extend_from_slice(&chunk.unwrap());
    }
    assert_eq!(got, b"login");
    assert_eq!(t.app.live(), 0);
    let q = only(&t.auth);
    assert!(q.body.is_empty(), "{q:?}");
    assert!(values(&q, "content-length").is_empty(), "{q:?}");
    let lines = t.anvil.log.lines(1).await;
    let upload = line_of(&lines, "/upload");
    assert_eq!(upload["auth"], "denied", "{upload}");
    assert!(upload["upstream"].is_null(), "{upload}");

    // One allowed request: it is the only thing the app has ever seen.
    let (status, body) = t.ask("GET", &[("cookie", "s=good")], None).await;
    assert_eq!((status, body.as_slice()), (200, APP_BODY.as_bytes()));
    assert_eq!(reached(&t.app), ["GET /account HTTP/1.1"]);
    assert_eq!(t.app.aborted(), 0);
    t.conn.abort();
}

/// Regression caught: a refused request behind a handler holds the room of the
/// handler's largest answer (or any room but its refusal page's), so clients who are
/// not logged in and take nothing keep the logged-in ones from being served.
///
/// Ten untaken 100-byte refusals hold 1000 bytes. The allowed request needs the room of
/// a `static_files` answer before its handler runs, 1048576 bytes whatever the file:
/// with 1048576 + 1000 of room it is served, and with one byte less it is not, which
/// shows that the ten hold their 1000 bytes while it asks.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_refused_handler_request_reserves_only_its_deny_body() {
    const LARGEST: usize = 1_048_576;
    const DENY: usize = 100;
    const SMALL: &[u8] = b"small-file";
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    std::fs::write(www.path().join("big.bin"), vec![b'b'; LARGEST]).unwrap();
    std::fs::write(www.path().join("small.txt"), SMALL).unwrap();

    for (room, status) in [(LARGEST + 10 * DENY, 200), (LARGEST + 10 * DENY - 1, 503)] {
        let t = h2_setup_with(
            |q| match q.header("cookie").as_deref() {
                Some("s=good") => answer(200, &[], b""),
                _ => answer(401, &[], &page(DENY)),
            },
            "copy_request = [\"Cookie\"]",
            &format!(
                "[[listeners.rules]]\nmatch = {{ path = \"/big.bin\" }}\n\
                 then = [{{ handler = \"files\" }}]\n\n\
                 [[listeners.rules]]\nmatch = {{ path = \"/small.txt\" }}\n\
                 then = [{{ handler = \"files\" }}]\n\n\
                 [handlers.static_files.files]\nroot = {:?}\n\n\
                 [global.limits]\nh2_handler_room = {room}\n\
                 h2_handler_room_per_client = {room}\n\
                 body_timeout = \"2s\"\nidle_timeout = \"30s\"\n",
                www.path().display().to_string()
            ),
        )
        .await;

        let (stuck, stuck_conn) = t.connect(1).await;
        let mut untaken = Vec::new();
        for i in 0..10 {
            let r = h2_head(&stuck, "GET", "/big.bin").await;
            assert_eq!(r.status(), 401, "room {room}, stream {i}");
            untaken.push(r);
        }

        let uri = "https://a.test/small.txt";
        let (got, _, body) = t.exchange("GET", uri, &[("cookie", "s=good")], None).await;
        assert_eq!(got, status, "room {room}");
        // The ten are cut at `body_timeout` and logged, maybe before this one.
        until("the request is logged", || {
            t.anvil.log.text().contains("\"/small.txt\"")
        })
        .await;
        let lines = t.anvil.log.lines(1).await;
        let line = line_of(&lines, "/small.txt");
        assert_eq!(line["auth"], "allowed", "{line}");
        if status == 200 {
            assert_eq!(body, SMALL);
            assert_eq!(line["handler"], "files", "{line}");
        } else {
            assert!(body.is_empty(), "{} bytes", body.len());
            assert_eq!(line["term"], "handler_limit", "{line}");
        }
        assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
        drop(untaken);
        stuck_conn.abort();
        t.conn.abort();
    }
}

/// Regression caught: a stream the client resets while the auth service is asked leaves
/// the question, and its connection, open until the deadline. The auth service here
/// never answers, and the deadline is far off: only the reset can close the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_reset_cancels_the_subrequest() {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = auth.local_addr().unwrap();
    let (anvil, ca, _dir) = serve_tls(&cfg(app.addr, addr, "timeout = \"30s\"", "")).await;
    let (send, conn) = h2_connect(anvil.addr, &ca).await;

    let req = Request::get("https://a.test/account").body(()).unwrap();
    let mut send = send.ready().await.unwrap();
    let (resp, mut tx) = send.send_request(req, false).unwrap();
    let (mut question, head) = accept_at(&auth).await;
    assert!(head.starts_with("GET /verify HTTP/1.1\r\n"), "{head}");
    tx.send_reset(h2::Reason::CANCEL);
    drop(resp);
    assert!(
        question.closed().await,
        "the question's connection stays open after the reset"
    );
    let lines = anvil.log.lines(1).await;
    let line = line_of(&lines, "/account");
    assert_eq!(line["term"], "client_abort", "{line}");
    assert_eq!(line["auth_upstream"], "auth", "{line}");
    assert!(app.seen().is_empty(), "{:?}", app.seen());
    assert_eq!(app.live(), 0);
    conn.abort();
}

/// Regression caught: a client that closes its whole HTTP/2 connection while the auth
/// service is asked leaves the question running until its timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_client_leaving_cancels_the_subrequest() {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = auth.local_addr().unwrap();
    let (anvil, ca, _dir) = serve_tls(&cfg(app.addr, addr, "timeout = \"30s\"", "")).await;
    let (send, conn) = h2_connect(anvil.addr, &ca).await;

    let req = Request::get("https://a.test/account").body(()).unwrap();
    let mut send = send.ready().await.unwrap();
    // The handles are kept: no reset is sent for the stream, the connection just goes.
    let _stream = send.send_request(req, false).unwrap();
    let (mut question, head) = accept_at(&auth).await;
    assert!(head.starts_with("GET /verify HTTP/1.1\r\n"), "{head}");
    conn.abort();
    assert!(
        question.closed().await,
        "the question's connection stays open after the client left"
    );
    let lines = anvil.log.lines(1).await;
    let line = line_of(&lines, "/account");
    assert_eq!(line["term"], "client_abort", "{line}");
    assert_eq!(line["auth_upstream"], "auth", "{line}");
    assert!(app.seen().is_empty(), "{:?}", app.seen());
    assert_eq!(app.live(), 0);
}

/// Regression caught: two streams of one HTTP/2 connection asked about at the same time
/// share a verdict. Both questions are held; the refusal is answered first, then the
/// allow, and each stream gets its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_streams_do_not_share_a_verdict() {
    let (refuse, refused) = tokio::sync::watch::channel(false);
    let (allow, allowed) = tokio::sync::watch::channel(false);
    let t = h2_setup(
        move |q| {
            let (held, rest) = match q.header("cookie").as_deref() {
                Some("s=good") => (allowed.clone(), answer(200, &[("X-User", "alice")], b"")),
                _ => (refused.clone(), answer(401, &[], b"no")),
            };
            let mut steps = vec![Step::Until(held)];
            steps.extend(rest);
            steps
        },
        &format!("{BY_COOKIE}, timeout = \"30s\""),
    )
    .await;

    const URI: &str = "https://a.test/account";
    let good = t.exchange("GET", URI, &[("cookie", "s=good")], None);
    let bad = t.exchange("GET", URI, &[("cookie", "s=bad")], None);
    let release = async {
        until("both are asked", || t.auth.seen().len() == 2).await;
        refuse.send(true).unwrap();
        assert_eq!(t.anvil.log.lines(1).await.len(), 1);
        t.app.settle().await;
        assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
        allow.send(true).unwrap();
    };
    let (good, bad, ()) = tokio::join!(good, bad, release);
    assert_eq!((good.0, good.2.as_slice()), (200, APP_BODY.as_bytes()));
    assert_eq!((bad.0, bad.2.as_slice()), (401, b"no".as_slice()));
    assert_eq!(values(&only(&t.app), "x-user"), ["alice"]);
    assert_eq!(values(&only(&t.app), "cookie"), ["s=good"]);
    t.conn.abort();
}

/// Regression caught: with `on_deny = { redirect }`, some method or protocol gets a
/// body, another status, or a `Location` that is not the configured one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_is_fixed_for_every_method_and_protocol() {
    const TARGET: &str = "https://login.example.test/start";
    const PATH: &str = "/evil.example.test";
    const QUERY: &str = "next=https://evil.example.test/";
    fn refuse(q: &Recorded) -> Vec<Step> {
        let status = match q.header("cookie").as_deref() {
            Some("s=forbidden") => 403,
            _ => 401,
        };
        answer(
            status,
            &[
                ("Location", "https://evil.example.test/"),
                ("Set-Cookie", "flow=1"),
                ("WWW-Authenticate", "Basic"),
            ],
            b"go away",
        )
    }
    let fa = format!("copy_request = [\"Cookie\"], on_deny = {{ redirect = \"{TARGET}\" }}");
    let cookies = ["s=none", "s=forbidden"];

    let t = setup(refuse, &fa, "").await;
    let mut sent = 0;
    for method in ["GET", "HEAD", "POST"] {
        for cookie in cookies {
            let body = if method == "POST" { "body" } else { "" };
            let mut c = t.anvil.connect().await;
            c.stream
                .write_all(
                    format!(
                        "{method} {PATH}?{QUERY} HTTP/1.1\r\nHost: a.test\r\nCookie: {cookie}\r\n\
                         Referer: https://evil.example.test/\r\nContent-Length: {}\r\n\
                         Connection: close\r\n\r\n{body}",
                        body.len()
                    )
                    .as_bytes(),
                )
                .await
                .unwrap();
            // Read to the close: not one byte follows the head.
            let (bytes, eof) = c.read_until_close().await;
            let text = String::from_utf8(bytes).unwrap();
            assert!(eof, "{method}: {text}");
            assert!(text.starts_with("HTTP/1.1 302 "), "{method}: {text}");
            assert!(text.ends_with("\r\n\r\n"), "{method}: {text}");
            assert_eq!(text.matches("\r\n\r\n").count(), 1, "{method}: {text}");
            assert_eq!(header(&text, "location").as_deref(), Some(TARGET), "{text}");
            assert_eq!(
                header(&text, "content-length").as_deref(),
                Some("0"),
                "{text}"
            );
            assert_eq!(header(&text, "cache-control").as_deref(), Some("no-store"));
            assert_eq!(header(&text, "set-cookie"), None, "{text}");
            assert_eq!(header(&text, "www-authenticate"), None, "{text}");
            assert!(!text.contains("evil"), "{method}: {text}");
            sent += 1;
        }
    }
    let lines = t.anvil.log.lines(sent).await;
    assert_eq!(lines.len(), sent, "{lines:?}");
    for line in &lines {
        assert_eq!(line["status"], 302, "{line}");
        assert_eq!(line["auth"], "redirected", "{line}");
        assert_eq!(line["outcome"], "redirect", "{line}");
        assert!(line["upstream"].is_null(), "{line}");
    }
    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());

    let t = h2_setup(refuse, &fa).await;
    let uri = format!("https://a.test{PATH}?{QUERY}");
    let mut sent = 0;
    for method in ["GET", "HEAD"] {
        for cookie in cookies {
            let headers = [
                ("cookie", cookie),
                ("referer", "https://evil.example.test/"),
            ];
            let (status, fields, body) = t.exchange(method, &uri, &headers, None).await;
            assert_eq!(status, 302, "{method} {cookie}: {fields:?}");
            assert!(body.is_empty(), "{method}: {} bytes", body.len());
            assert_eq!(field(&fields, "location"), Some(TARGET), "{fields:?}");
            assert_eq!(field(&fields, "content-length"), Some("0"), "{fields:?}");
            assert_eq!(field(&fields, "cache-control"), Some("no-store"));
            assert_eq!(field(&fields, "set-cookie"), None, "{fields:?}");
            assert_eq!(field(&fields, "www-authenticate"), None, "{fields:?}");
            sent += 1;
        }
    }
    let lines = t.anvil.log.lines(sent).await;
    assert_eq!(lines.len(), sent, "{lines:?}");
    for line in &lines {
        assert_eq!(line["proto"], "h2", "{line}");
        assert_eq!(line["auth"], "redirected", "{line}");
        assert!(line["upstream"].is_null(), "{line}");
    }
    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    t.conn.abort();
}

/// `cfg` with no `forward_auth` and no auth upstream.
fn ungated_cfg(app: std::net::SocketAddr) -> String {
    format!(
        "[upstreams.app]\nservers = [\"{app}\"]\n\n[sites.app]\nupstream = \"app\"\n\n\
         [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n"
    )
}

/// Writes `config` over the running anvil's file and reloads.
async fn reload(anvil: &Anvil, config: &str) -> Result<(), Vec<String>> {
    std::fs::write(&anvil.config_path, config).unwrap();
    anvil.reload.reload().await.map(drop)
}

/// An auth service that holds its first answers until `held` opens, then allows as `ada`.
fn holding_ada(
    held: tokio::sync::watch::Receiver<bool>,
) -> impl Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static {
    move |_| {
        let mut steps = vec![Step::Until(held.clone())];
        steps.extend(answer(200, &[("X-User", "ada")], b""));
        steps
    }
}

/// Regression caught: a request in flight across a reload that removes its gate reads
/// part of the new config: it loses the headers its auth service stated (the client's
/// own reach the app), or is answered without its verdict. The next request is judged by
/// the new config alone. On both protocols.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_with_a_call_in_flight_keeps_the_old_snapshot() {
    let fa = "copy_response = [\"X-User\"], timeout = \"30s\"";
    let mine = [("X-User", "mallory")];

    // HTTP/1.
    let (release, held) = tokio::sync::watch::channel(false);
    let t = setup(holding_ada(held), fa, "").await;
    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(request("GET", "/first", &mine).as_bytes())
        .await
        .unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    reload(&t.anvil, &ungated_cfg(t.app.addr)).await.unwrap();
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    release.send(true).unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(values(&only(&t.app), "x-user"), ["ada"]);
    // The same connection: the next request is ungated.
    c.stream
        .write_all(request("GET", "/next", &mine).as_bytes())
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(values(&t.app.seen()[1], "x-user"), ["mallory"]);
    assert_eq!(t.auth.seen().len(), 1);
    let lines = t.anvil.log.lines(2).await;
    assert_eq!(line_of(&lines, "/first")["auth"], "allowed", "{lines:?}");
    assert_no_auth_keys(line_of(&lines, "/next"));

    // HTTP/2.
    let (release, held) = tokio::sync::watch::channel(false);
    let t = h2_setup(holding_ada(held), fa).await;
    let req = Request::get("https://a.test/first")
        .header("x-user", "mallory")
        .body(())
        .unwrap();
    let mut send = t.send.clone().ready().await.unwrap();
    let (resp, _) = send.send_request(req, true).unwrap();
    until("the auth service is asked", || t.auth.seen().len() == 1).await;
    t.reload(&ungated_cfg(t.app.addr)).await.unwrap();
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    release.send(true).unwrap();
    let resp = tokio::time::timeout(WAIT, resp)
        .await
        .expect("a response")
        .unwrap();
    assert_eq!(resp.status(), 200);
    assert_eq!(values(&only(&t.app), "x-user"), ["ada"]);
    let (status, _, _) = t
        .exchange("GET", "https://a.test/next", &[("x-user", "mallory")], None)
        .await;
    assert_eq!(status, 200);
    assert_eq!(values(&t.app.seen()[1], "x-user"), ["mallory"]);
    assert_eq!(t.auth.seen().len(), 1);
    let lines = t.anvil.log.lines(2).await;
    assert_no_auth_keys(line_of(&lines, "/next"));
    t.conn.abort();
}

/// Regression caught: after a reload that moves the gate to another auth upstream, the
/// old one is still asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_to_a_new_auth_upstream_applies_to_the_next_request() {
    let t = setup(|_| answer(200, &[("X-User", "old")], b""), BY_COOKIE, "").await;
    let second = upstream(|q| match q.header("cookie").as_deref() {
        Some("s=good") => answer(200, &[("X-User", "new")], b""),
        _ => answer(401, &[], b"new login"),
    })
    .await;
    let r = t.anvil.roundtrip(&request("GET", "/first", &[])).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(values(&only(&t.app), "x-user"), ["old"]);

    let after = cfg(t.app.addr, second.addr, BY_COOKIE, "")
        .replace("[upstreams.auth]", "[upstreams.auth2]")
        .replace("upstream = \"auth\"", "upstream = \"auth2\"");
    reload(&t.anvil, &after).await.unwrap();

    let r = t.anvil.roundtrip(&request("GET", "/refused", &[])).await;
    assert_eq!(r.status, 401, "{r:?}");
    assert_eq!(r.body, b"new login");
    let r = t.anvil.roundtrip(&request("GET", "/second", &[GOOD])).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!(values(&t.app.seen()[1], "x-user"), ["new"]);
    assert_eq!(t.app.seen().len(), 2);
    assert_eq!(t.auth.seen().len(), 1, "the old auth service was asked");
    assert_eq!(asked_about(&second), ["/refused", "/second"]);
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(line_of(&lines, "/first")["auth_upstream"], "auth");
    assert_eq!(line_of(&lines, "/refused")["auth_upstream"], "auth2");
    assert_eq!(line_of(&lines, "/second")["auth_upstream"], "auth2");
}

/// Regression caught: a reload that names an auth upstream nobody declared is applied,
/// in whole or in part, and leaves requests ungated or unservable.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_names_an_unknown_auth_upstream_is_refused() {
    let t = setup(by_cookie, BY_COOKIE, "").await;
    let after = cfg(t.app.addr, t.auth.addr, BY_COOKIE, "")
        .replace("upstream = \"auth\"", "upstream = \"nowhere\"");
    let errors = reload(&t.anvil, &after).await.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("forward_auth upstream \"nowhere\" is not a declared upstream")),
        "{errors:?}"
    );

    let r = t.anvil.roundtrip(&request("GET", "/refused", &[])).await;
    assert_eq!(r.status, 401, "{r:?}");
    only_these_reached_the_app(&t, "/ok", &["GET /ok HTTP/1.1"]).await;
    assert_eq!(values(&only(&t.app), "x-user"), ["alice"]);
    assert_eq!(asked_about(&t.auth), ["/refused", "/ok"]);
}

/// The client's cookie and token, the auth service's identity header, its cookie and the
/// body of its refusal page, and the token in the query of a refused request.
const SECRETS: [&str; 6] = [
    "s3cr3t-cookie",
    "s3cr3t-token",
    "s3cr3t-user",
    "s3cr3t-set",
    "s3cr3t-page",
    "s3cr3t-query",
];
const DENY_PAGE: &[u8] = b"<p>s3cr3t-page</p>";
/// A refused request whose query holds a token.
const DENY_PATH: &str = "/deny?token=s3cr3t-query";
const SENT: [(&str, &str); 2] = [
    ("Cookie", "session=s3cr3t-cookie"),
    ("Authorization", "Bearer s3cr3t-token"),
];
const SECRET_FA: &str =
    "copy_request = [\"Cookie\", \"Authorization\"], copy_response = [\"X-User\"]";

/// An auth service that states `s3cr3t-user` and `s3cr3t-set` in every answer it gives,
/// good or broken; which answer goes by the path asked about.
fn secretive(q: &Recorded) -> Vec<Step> {
    const STATED: [(&str, &str); 2] = [("X-User", "s3cr3t-user"), ("Set-Cookie", "sid=s3cr3t-set")];
    let raw = |text: &str| vec![Step::Write(text.as_bytes().to_vec()), Step::Close];
    let uri = q.header("x-forwarded-uri");
    match uri.as_deref().and_then(|u| u.split('?').next()) {
        Some("/allow") => answer(200, &STATED, b""),
        Some("/deny") => answer(401, &STATED, DENY_PAGE),
        Some("/e500") => answer(500, &STATED, b""),
        Some("/twice") => answer(200, &[STATED[0], STATED[0], STATED[1]], b""),
        Some("/framing") => raw(
            "HTTP/1.1 200 OK\r\nX-User: s3cr3t-user\r\nSet-Cookie: sid=s3cr3t-set\r\n\
             Content-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        ),
        Some("/cut") => raw("HTTP/1.1 200 OK\r\nX-User: s3cr3t-user\r\nSet-Cookie: sid=s3cr3t-set"),
        _ => raw("s3cr3t-cookie s3cr3t-token s3cr3t-user s3cr3t-set\r\n\r\n"),
    }
}

/// What the library's diagnostics (`tracing`) say in this test binary, at the level
/// `anvil run` prints. Set once for the whole binary: a subscriber per thread could
/// miss a message.
fn diagnostics() -> LogBuf {
    static SAID: std::sync::OnceLock<LogBuf> = std::sync::OnceLock::new();
    SAID.get_or_init(|| {
        let said = LogBuf::default();
        let to = said.clone();
        tracing_subscriber::fmt()
            .with_writer(move || to.clone())
            .with_ansi(false)
            .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
            .init();
        said
    })
    .clone()
}

/// No secret is in `text`. The message names the secret, not the text.
fn assert_no_secret(what: &str, text: &str) {
    for secret in SECRETS {
        assert!(!text.contains(secret), "{secret} in {what}");
    }
}

/// [S] Regression caught: a credential of the client or of the auth answer is written
/// to the access log or to a diagnostic, on an allow, a refusal, a redirect or any of
/// the ways an answer is broken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_credential_in_logs() {
    let said = diagnostics();
    tracing::warn!("capture probe");
    assert!(said.text().contains("capture probe"), "nothing is captured");

    let t = setup(secretive, SECRET_FA, "").await;
    let rows = [
        ("/allow", 200),
        (DENY_PATH, 401),
        ("/e500", 503),
        ("/twice", 503),
        ("/framing", 503),
        ("/cut", 503),
        ("/garbage", 503),
    ];
    for (path, status) in rows {
        let r = t.anvil.roundtrip(&request("GET", path, &SENT)).await;
        assert_eq!(r.status, status, "{path}");
        if path == DENY_PATH {
            assert_eq!(r.body, DENY_PAGE);
        }
    }
    // The secrets did pass through anvil: both ways.
    let asked = t.auth.seen();
    assert_eq!(asked.len(), rows.len());
    assert_eq!(values(&asked[0], "cookie"), [SENT[0].1]);
    assert_eq!(values(&asked[0], "authorization"), [SENT[1].1]);
    assert_eq!(values(&asked[1], "x-forwarded-uri"), [DENY_PATH]);
    assert_eq!(values(&only(&t.app), "x-user"), ["s3cr3t-user"]);

    // HTTP/2 has a driver and a log path of its own: an allow, a refusal and an error.
    let h2 = h2_setup(secretive, SECRET_FA).await;
    for (path, status) in [("/allow", 200), (DENY_PATH, 401), ("/e500", 503)] {
        let uri = format!("https://a.test{path}");
        let (got, _, body) = h2.exchange("GET", &uri, &SENT, None).await;
        assert_eq!(got, status, "h2 {path}");
        if path == DENY_PATH {
            assert_eq!(body, DENY_PAGE);
        }
    }
    assert_eq!(values(&h2.auth.seen()[0], "cookie"), [SENT[0].1]);
    assert_eq!(values(&h2.auth.seen()[1], "x-forwarded-uri"), [DENY_PATH]);
    assert_eq!(values(&only(&h2.app), "x-user"), ["s3cr3t-user"]);

    let redirect = format!("{SECRET_FA}, on_deny = {{ redirect = \"/login\" }}");
    let r = setup(secretive, &redirect, "").await;
    let got = r.anvil.roundtrip(&request("GET", DENY_PATH, &SENT)).await;
    assert_eq!(got.status, 302);

    for (what, log, lines) in [
        ("the access log", &t.anvil.log, rows.len()),
        ("the redirect's access log", &r.anvil.log, 1),
        ("the HTTP/2 access log", &h2.anvil.log, 3),
    ] {
        assert_eq!(log.lines(lines).await.len(), lines);
        let text = log.text();
        assert_no_secret(what, &text);
        let lower = text.to_ascii_lowercase();
        for name in ["cookie", "authorization", "x-user", "set-cookie"] {
            assert!(!lower.contains(name), "{name} in {what}");
        }
    }
    assert_no_secret("a diagnostic", &said.text());
    h2.conn.abort();
}

/// A running `anvil run`, killed when dropped, and what it has written so far.
struct Binary {
    child: std::process::Child,
    stdout: Output,
    stderr: Output,
}

/// One output stream of a child, gathered by a thread of its own until it ends.
struct Output {
    text: std::sync::Arc<std::sync::Mutex<String>>,
    reader: Option<std::thread::JoinHandle<()>>,
}

impl Output {
    fn gather(stream: impl std::io::Read + Send + 'static) -> Output {
        let text = std::sync::Arc::new(std::sync::Mutex::new(String::new()));
        let to = text.clone();
        let reader = std::thread::spawn(move || {
            let mut lines = std::io::BufReader::new(stream);
            let mut line = String::new();
            while std::io::BufRead::read_line(&mut lines, &mut line).is_ok_and(|n| n > 0) {
                to.lock().unwrap().push_str(&line);
                line.clear();
            }
        });
        Output {
            text,
            reader: Some(reader),
        }
    }

    fn text(&self) -> String {
        self.text.lock().unwrap().clone()
    }
}

impl Binary {
    /// Kills the child and gathers the rest of both streams.
    fn stop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        for output in [&mut self.stdout, &mut self.stderr] {
            if let Some(reader) = output.reader.take() {
                reader.join().unwrap();
            }
        }
    }
}

impl Drop for Binary {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// [S] Regression caught: the program prints a credential on its standard error (or in
/// its access log, on standard output) for a refused request or a broken auth answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_credential_in_the_binary_output() {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(secretive).await;
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, cfg(app.addr, auth.addr, SECRET_FA, "")).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("run")
        .arg(&path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = Output::gather(child.stdout.take().unwrap());
    let stderr = Output::gather(child.stderr.take().unwrap());
    let mut anvil = Binary {
        child,
        stdout,
        stderr,
    };
    let listening = || {
        let text = anvil.stderr.text();
        let line = text
            .split_inclusive('\n')
            .find(|l| l.contains("listener") && l.ends_with('\n'))?;
        Some(line.rsplit(" on ").next()?.trim().to_owned())
    };
    until("anvil listens", || listening().is_some()).await;
    let addr = listening().unwrap();

    for (path, status) in [(DENY_PATH, 401), ("/garbage", 503)] {
        let mut c = Reader::new(tokio::net::TcpStream::connect(&addr).await.unwrap());
        c.stream
            .write_all(request("GET", path, &SENT).as_bytes())
            .await
            .unwrap();
        let r = read_response(&mut c, false).await.expect("a response");
        assert_eq!(r.status, status, "{path}");
    }
    until("both requests are logged", || {
        anvil.stdout.text().lines().count() >= 2
    })
    .await;
    anvil.stop();

    let (out, err) = (anvil.stdout.text(), anvil.stderr.text());
    assert!(out.contains("\"/deny\"") && out.contains("\"/garbage\""));
    assert!(err.contains("listener"));
    assert_eq!(auth.seen().len(), 2);
    assert_no_secret("standard error", &err);
    assert_no_secret("standard output", &out);
}

/// Listener `http` tracks every request and applies `action` to a client over 2 of them.
/// Everything else goes to the app.
fn rated_cfg(app: std::net::SocketAddr, auth: std::net::SocketAddr, action: &str) -> String {
    format!(
        "[upstreams.app]\nservers = [\"{app}\"]\n\n[upstreams.auth]\nservers = [\"{auth}\"]\n\n\
         [sites.app]\nupstream = \"app\"\n\n\
         [stick_tables.hits]\nkey = \"src_ip\"\nsize = 100\nexpire = \"2m\"\n\
         store = [\"http_req_rate(1m)\"]\n\n\
         [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n\n\
         [[listeners.rules]]\nthen = [{{ track = \"hits\" }}]\n\n\
         [[listeners.rules]]\n\
         match = {{ rate = {{ table = \"hits\", counter = \"http_req_rate\", above = 2 }} }}\n\
         then = [{action}]\n"
    )
}

/// The two ways a rate limit answers a client over it, and the status of each when the
/// auth service gives no verdict.
const OVER_LIMIT: [(&str, u16); 2] = [
    (
        "{ forward_auth = { upstream = \"auth\", uri = \"/verify\" } }",
        503,
    ),
    ("{ deny = 429 }", 429),
];

/// The config a reload puts in place of `rated_cfg`: listener `l2` on `bind`, with no
/// stick table and an unconditional gate.
fn renamed_cfg(app: std::net::SocketAddr, auth: std::net::SocketAddr, bind: &str) -> String {
    cfg(app, auth, "", "")
        .replace("name = \"http\"", "name = \"l2\"")
        .replace("127.0.0.1:0", bind)
}

/// Where the renamed listener binds: the address served now (it takes the socket over), or
/// a new port (the old listener is removed).
fn next_binds(served: std::net::SocketAddr) -> [(&'static str, String); 2] {
    [
        ("taken over", served.to_string()),
        ("removed", "127.0.0.1:0".to_owned()),
    ]
}

/// The last line is that of a request the retired listener `http` judged, and the app got
/// only the two requests under the limit.
async fn judged_by_the_old_listener(anvil: &Anvil, app: &Upstream, status: u16, what: &str) {
    let lines = anvil.log.lines(4).await;
    let last = line_of(&lines, "/held");
    assert_eq!(last["listener"], "http", "{what}: {last}");
    assert_eq!(last["status"], status, "{what}: {last}");
    app.settle().await;
    assert_eq!(app.seen().len(), 2, "{what}: {:?}", app.seen());
}

/// [S] Regression caught: a connection on a listener a reload renamed or removed is judged
/// with the old policy and the new stick tables. The table the old rule reads is not there,
/// so the rate is 0 and a client over the limit walks past the gate (or the deny) to the
/// app.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_listener_judges_with_its_own_tables() {
    for (action, status) in OVER_LIMIT {
        for takeover in [true, false] {
            let app = upstream(|_| ok(APP_BODY)).await;
            let auth = upstream(refusing).await;
            let anvil = start(&rated_cfg(app.addr, auth.addr, action)).await;
            let (how, bind) = next_binds(anvil.addr)[usize::from(!takeover)].clone();
            let what = format!("{action}, {how}");
            // Taken over: a connection that has sent nothing. Removed: one whose request
            // is still arriving, which is all a removed listener still serves.
            let mut held = anvil.connect().await;
            let whole = request("GET", "/held", &[]);
            let (first, rest) = whole.split_at(if how == "removed" { 20 } else { 0 });
            held.stream.write_all(first.as_bytes()).await.unwrap();
            // Accepted after `held`, so their answers show `held` was accepted too.
            for (path, want) in [("/1", 200), ("/2", 200), ("/3", status)] {
                let r = anvil.roundtrip(&request("GET", path, &[])).await;
                assert_eq!(r.status, want, "{what} {path}: {r:?}");
            }

            reload(&anvil, &renamed_cfg(app.addr, auth.addr, &bind))
                .await
                .unwrap();
            held.stream.write_all(rest.as_bytes()).await.unwrap();
            let r = read_response(&mut held, false).await;
            let r = r.unwrap_or_else(|| panic!("{what}: no response"));
            assert_eq!(r.status, status, "{what}: {r:?}");
            judged_by_the_old_listener(&anvil, &app, status, &what).await;
        }
    }
}

/// A client connection that can be told to stop reading, so the client does not see a
/// GOAWAY, or answer the ping that follows it, until it reads again.
struct Deaf<S> {
    inner: S,
    gate: Gate,
}

#[derive(Clone, Default)]
struct Gate(std::sync::Arc<std::sync::Mutex<(bool, Option<std::task::Waker>)>>);

impl Gate {
    fn set(&self, deaf: bool) {
        let mut g = self.0.lock().unwrap();
        g.0 = deaf;
        if !deaf && let Some(w) = g.1.take() {
            w.wake();
        }
    }
}

impl<S: tokio::io::AsyncRead + Unpin> tokio::io::AsyncRead for Deaf<S> {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        {
            let mut g = self.gate.0.lock().unwrap();
            if g.0 {
                g.1 = Some(cx.waker().clone());
                return std::task::Poll::Pending;
            }
        }
        std::pin::Pin::new(&mut self.inner).poll_read(cx, buf)
    }
}

impl<S: tokio::io::AsyncWrite + Unpin> tokio::io::AsyncWrite for Deaf<S> {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        std::pin::Pin::new(&mut self.inner).poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::pin::Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}

/// [S] The same over HTTP/2: a stream that reaches a retired listener's connection before
/// the client has taken the GOAWAY is judged with the old policy and its own tables.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn retired_h2_listener_judges_with_its_own_tables() {
    for (action, status) in OVER_LIMIT {
        for takeover in [true, false] {
            let app = upstream(|_| ok(APP_BODY)).await;
            let auth = upstream(refusing).await;
            let ca = Ca::new();
            let dir = tempfile::tempdir().unwrap();
            let certs = dir.path().join("certs");
            ca.write_leaf(&certs, "a", &["a.test"]);
            let config = tlsify(&rated_cfg(app.addr, auth.addr, action), &certs);
            let anvil = start_reloadable_tls(&config, &certs).await;
            let (how, bind) = next_binds(anvil.addr)[usize::from(!takeover)].clone();
            let what = format!("{action}, {how}");
            let tls = tls_connect(anvil.addr, ca.client_config(&[b"h2"]), "a.test")
                .await
                .unwrap();
            let gate = Gate::default();
            let io = Deaf {
                inner: tls.stream,
                gate: gate.clone(),
            };
            let (send, conn) = h2::client::handshake(io).await.unwrap();
            let conn = tokio::spawn(conn);
            let get = |path: &str| {
                let uri = format!("https://a.test{path}");
                Request::get(uri).body(()).unwrap()
            };
            let answered = |resp: h2::client::ResponseFuture| async {
                let resp = tokio::time::timeout(WAIT, resp).await.expect("a response");
                resp.expect("the stream").status().as_u16()
            };
            for (path, want) in [("/1", 200), ("/2", 200), ("/3", status)] {
                let mut s = send.clone().ready().await.unwrap();
                let (resp, _) = s.send_request(get(path), true).unwrap();
                assert_eq!(answered(resp).await, want, "{what} {path}");
            }
            let mut s = send.clone().ready().await.unwrap();

            gate.set(true);
            let config = renamed_cfg(app.addr, auth.addr, &bind);
            let config = tlsify(&config, &dir.path().join("certs"));
            reload(&anvil, &config).await.unwrap();
            let (resp, _) = s.send_request(get("/held"), true).unwrap();
            // Logged, so the server took the stream while the client was still deaf.
            anvil.log.lines(4).await;
            gate.set(false);
            assert_eq!(answered(resp).await, status, "{what}");
            judged_by_the_old_listener(&anvil, &app, status, &what).await;
            conn.abort();
        }
    }
}

/// Regression caught: a tunnel holds on to the snapshot its handshake was judged with, so
/// a table the reload removed (up to `size` entries of memory) is kept for as long as the
/// tunnel runs, once per reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_does_not_keep_a_removed_table() {
    let app = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let app_addr = app.local_addr().unwrap();
    let auth = upstream(by_cookie).await;
    let tracked = cfg(app_addr, auth.addr, BY_COOKIE, "").replace(
        "[[listeners.rules]]\nthen",
        "[[listeners.rules]]\nthen = [{ track = \"held\" }]\n\n[[listeners.rules]]\nthen",
    ) + "\n[stick_tables.held]\nkey = \"src_ip\"\nsize = 100\nexpire = \"2m\"\n\
         store = [\"conn_cur\"]\n";
    let anvil = start(&tracked).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(upgrade_request("Upgrade", "Cookie: s=good\r\n").as_bytes())
        .await
        .unwrap();
    let (mut u, _) = accept_at(&app).await;
    u.stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\n\r\n",
        )
        .await
        .unwrap();
    let answer = tokio::time::timeout(WAIT, c.read_head()).await.unwrap();
    assert!(answer.unwrap().starts_with("HTTP/1.1 101 "));
    let table = anvil
        .reload
        .stick_table_for_tests("held")
        .expect("the table");

    // The listener is renamed, so it retires, and the table goes.
    let next = cfg(app_addr, auth.addr, BY_COOKIE, "")
        .replace("name = \"http\"", "name = \"l2\"")
        .replace("127.0.0.1:0", &anvil.addr.to_string());
    reload(&anvil, &next).await.unwrap();
    until("the removed table is freed", || table.upgrade().is_none()).await;
    c.stream.write_all(b"ping").await.unwrap();
    expect_bytes(&mut u, b"ping").await;
}

/// A loopback address that never answers a connect: a listener with the shortest queue,
/// never accepted from, filled until a probe hangs. The listener and the connections that
/// fill it must be kept. `None` when this system answers or refuses a connect to a full
/// queue.
async fn never_answers() -> Option<(std::net::SocketAddr, Vec<Box<dyn Send>>)> {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let listener = socket.listen(1).unwrap();
    let addr = listener.local_addr().unwrap();
    let mut held: Vec<Box<dyn Send>> = vec![Box::new(listener)];
    for _ in 0..16 {
        let connect = tokio::net::TcpStream::connect(addr);
        match tokio::time::timeout(Duration::from_millis(500), connect).await {
            Ok(Ok(filler)) => held.push(Box::new(filler)),
            Ok(Err(_)) => return None,
            Err(_) => return Some((addr, held)),
        }
    }
    None
}

/// Says that `test` did not run: written past the test harness's capture, so it shows on a
/// passing run.
fn skipped(test: &str) {
    let why = "this system does not leave a connect to a full listen queue unanswered";
    let _ = std::io::Write::write_fmt(
        &mut std::io::stderr(),
        format_args!("SKIPPED {test}: {why}\n"),
    );
}

/// `cfg` with `servers` as the auth upstream's.
fn auth_servers(config: String, auth: std::net::SocketAddr, servers: &str) -> String {
    let one = format!("[upstreams.auth]\nservers = [\"{auth}\"]");
    assert!(config.contains(&one), "{config}");
    config.replace(&one, &format!("[upstreams.auth]\nservers = [{servers}]"))
}

/// Regression caught: an auth server that drops connects is never marked down, because the
/// question's deadline (2 s) abandons the dial before `connect_timeout` (3 s) fails it:
/// half of all gated requests are refused for as long as it is like that.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_auth_server_that_never_answers_a_connect_is_marked_down() {
    let Some((hung, _held)) = never_answers().await else {
        skipped("an_auth_server_that_never_answers_a_connect_is_marked_down");
        return;
    };
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(|_| answer(200, &[], b"")).await;
    let servers = format!("\"{}\", \"{hung}\"", auth.addr);
    let config = auth_servers(cfg(app.addr, auth.addr, "", ""), auth.addr, &servers);
    let anvil = start(&config).await;

    // The two servers take turns: three failed connects mark the hung one down.
    let mut statuses = Vec::new();
    for n in 0..6 {
        let r = anvil
            .roundtrip(&request("GET", &format!("/{n}"), &[]))
            .await;
        statuses.push(r.status);
    }
    assert_eq!(
        statuses.iter().filter(|s| **s == 503).count(),
        3,
        "{statuses:?}"
    );
    for n in 6..12 {
        let r = anvil
            .roundtrip(&request("GET", &format!("/{n}"), &[]))
            .await;
        assert_eq!(r.status, 200, "request {n} after {statuses:?}");
    }
    let lines = anvil.log.lines(12).await;
    for line in lines_with(&lines, "status", 503) {
        assert_eq!(line["term"], "upstream_connect", "{line}");
    }
}

/// Regression caught: a connect that the client's leaving abandons is counted against the
/// server, so clients that connect and leave mark healthy auth servers down.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_client_that_leaves_during_the_connect_marks_no_server_down() {
    let Some((hung, _held)) = never_answers().await else {
        skipped("a_client_that_leaves_during_the_connect_marks_no_server_down");
        return;
    };
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(|_| answer(200, &[], b"")).await;
    let config = cfg(app.addr, auth.addr, "timeout = \"2s\"", "");
    let config = auth_servers(config, auth.addr, &format!("\"{hung}\""));
    let anvil = start(&config).await;

    for n in 0..4 {
        let mut c = anvil.connect().await;
        c.stream
            .write_all(request("GET", &format!("/gone{n}"), &[]).as_bytes())
            .await
            .unwrap();
        // Long enough for the dial to start, well short of its 1.5 s.
        tokio::time::sleep(Duration::from_millis(100)).await;
        drop(c);
        anvil.log.lines(n + 1).await;
    }
    // Still dialed: a server marked down would be `no_server`.
    let r = anvil.roundtrip(&request("GET", "/last", &[])).await;
    assert_eq!(r.status, 503, "{r:?}");
    let lines = anvil.log.lines(5).await;
    assert_eq!(
        line_of(&lines, "/last")["term"],
        "upstream_connect",
        "{lines:?}"
    );
}

/// Regression caught: a short burst of 503s from the auth service cuts its upstream's
/// live limit and each client's share of it to 1, and they stay there: long after the
/// service is well again, a client's second request at a time is refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_auth_503s_leaves_no_lasting_cut() {
    const BURST: usize = 25;
    let (release, held) = tokio::sync::watch::channel(false);
    let asked = std::sync::atomic::AtomicUsize::new(0);
    let t = setup(
        move |_| {
            if asked.fetch_add(1, std::sync::atomic::Ordering::SeqCst) < BURST {
                return answer(503, &[], b"");
            }
            let mut steps = vec![Step::Until(held.clone())];
            steps.extend(answer(200, &[], b""));
            steps
        },
        "timeout = \"30s\"",
        "",
    )
    .await;
    for n in 0..BURST {
        let get = request("GET", &format!("/down{n}"), &[]);
        assert_eq!(t.anvil.roundtrip(&get).await.status, 503);
        // A live limit is cut at most once per window of 100 ms.
        tokio::time::sleep(Duration::from_millis(120)).await;
    }

    let mut waiting = Vec::new();
    for n in 0..4 {
        let mut c = t.anvil.connect().await;
        let get = request("GET", &format!("/up{n}"), &[]);
        c.stream.write_all(get.as_bytes()).await.unwrap();
        waiting.push(c);
    }
    // All four are at the auth service at once, or were already refused and logged.
    until("four requests are asked about or refused", || {
        t.auth.seen().len() + t.anvil.log.text().lines().count() >= 2 * BURST + 4
    })
    .await;
    release.send(true).unwrap();
    for mut c in waiting {
        let r = read_response(&mut c, false).await.expect("a response");
        assert_eq!(r.status, 200, "{r:?}");
    }
}

/// Regression caught: an upstream that a reload turns into the auth upstream keeps the
/// live limit it had as an application upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_to_the_auth_role_turns_the_live_limit_off() {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(|_| answer(200, &[], b"")).await;
    let gated = cfg(app.addr, auth.addr, "", "");
    let at = gated.find("[[listeners.rules]]").unwrap();
    let ungated = gated[..at].to_owned();
    let anvil = start(&ungated).await;
    let limit = || {
        let all = anvil.reload.upstream_limiters();
        all.iter().find(|(name, _)| name == "auth").unwrap().1.limit
    };
    assert_eq!(limit(), 64);
    reload(&anvil, &gated).await.unwrap();
    assert_eq!(limit(), 1024);
    reload(&anvil, &ungated).await.unwrap();
    assert_eq!(limit(), 64);
}

/// An HTTP/2 client of its own connection, `send`ing a GET of `path`, with the good cookie
/// or none. The server may close a connection that resets many streams, so the reset
/// tests take a new connection every few streams.
async fn h2_get(
    send: &h2::client::SendRequest<Bytes>,
    path: &str,
    good: bool,
) -> (h2::client::ResponseFuture, h2::SendStream<Bytes>) {
    let mut req = Request::get(format!("https://a.test{path}"));
    if good {
        req = req.header("cookie", "s=good");
    }
    let mut send = send.clone().ready().await.expect("the connection");
    send.send_request(req.body(()).unwrap(), false)
        .expect("a stream")
}

/// The status of a response that must come.
async fn h2_status(resp: h2::client::ResponseFuture) -> u16 {
    let resp = tokio::time::timeout(WAIT, resp).await.expect("a response");
    resp.expect("the stream").status().as_u16()
}

/// The path of each request the app got.
fn app_paths(app: &Upstream) -> Vec<String> {
    let seen = app.seen();
    let path = |q: &Recorded| q.request_line().split(' ').nth(1).unwrap().to_owned();
    seen.iter().map(path).collect()
}

/// [S] Regression caught: a stream reset while its gate waits, or as the verdict comes,
/// leaves a request the auth service did not allow (or has not yet judged) on its way to
/// the app; or sends an allowed one twice; or the reset leaves something behind that the
/// next stream on the connection is judged by.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_resets_never_get_a_refused_request_to_the_app() {
    let (release, held) = tokio::sync::watch::channel(false);
    let app = upstream(|_| ok(APP_BODY)).await;
    // `/held-*` waits for the test; anything else is judged at once.
    let auth = upstream(move |q| {
        let uri = q.header("x-forwarded-uri").unwrap_or_default();
        let mut steps = match uri.starts_with("/held-") {
            true => vec![Step::Until(held.clone())],
            false => Vec::new(),
        };
        steps.extend(by_cookie(q));
        steps
    })
    .await;
    let fa = format!("{BY_COOKIE}, timeout = \"30s\"");
    let (anvil, ca, _dir) = serve_tls(&cfg(app.addr, auth.addr, &fa, "")).await;

    // Before the verdict: reset while the question waits, with a new stream that has no
    // cookie right behind the reset.
    let (send, _conn) = h2_connect(anvil.addr, &ca).await;
    for good in [true, false] {
        let name = if good { "ok" } else { "no" };
        let asked = auth.seen().len();
        let (resp, mut tx) = h2_get(&send, &format!("/held-{name}"), good).await;
        until("the question is asked", || auth.seen().len() > asked).await;
        tx.send_reset(h2::Reason::CANCEL);
        drop(resp);
        let (next, _tx) = h2_get(&send, &format!("/no-after-{name}"), false).await;
        assert_eq!(h2_status(next).await, 401, "after a reset");
    }
    release.send(true).unwrap();

    // Around the verdict: a reset at a different moment each time, from before the
    // question is sent to after the app has answered.
    let mut send = None;
    for n in 0..200_u64 {
        if n % 10 == 0 {
            send = Some(h2_connect(anvil.addr, &ca).await);
        }
        let (send, _) = send.as_ref().unwrap();
        let good = n % 2 == 0;
        let name = if good { "ok" } else { "no" };
        let (resp, mut tx) = h2_get(send, &format!("/{name}-{n}"), good).await;
        // Spun, not slept: the timer is no finer than a millisecond.
        let started = std::time::Instant::now();
        while started.elapsed() < Duration::from_micros((n / 2) * 8) {
            tokio::task::yield_now().await;
        }
        tx.send_reset(h2::Reason::CANCEL);
        drop(resp);
        if n % 4 == 3 {
            let (next, _tx) = h2_get(send, &format!("/no-next-{n}"), false).await;
            assert_eq!(h2_status(next).await, 401, "after reset {n}");
        }
    }

    // Just after the verdict: the app has the request, then the stream is reset.
    let (send, _conn) = h2_connect(anvil.addr, &ca).await;
    let (resp, mut tx) = h2_get(&send, "/ok-after", true).await;
    until("the app has it", || {
        app_paths(&app).iter().any(|p| p == "/ok-after")
    })
    .await;
    tx.send_reset(h2::Reason::CANCEL);
    drop(resp);

    // Every stream has ended once a later one is answered and the upstreams are quiet.
    let (last, _tx) = h2_get(&send, "/ok-last", true).await;
    assert_eq!(h2_status(last).await, 200);
    app.settle().await;
    let mut paths = app_paths(&app);
    assert!(
        paths.iter().all(|p| p.starts_with("/ok-")),
        "a request that was not allowed reached the app: {paths:?}"
    );
    assert!(paths.iter().any(|p| p == "/ok-after") && paths.iter().any(|p| p == "/ok-last"));
    let all = paths.len();
    paths.sort();
    paths.dedup();
    assert_eq!(paths.len(), all, "a request reached the app twice");
}

/// [S] Regression caught: a value of a request or of an auth answer shows in an admin
/// command's answer or in `validate -v`, after gated traffic that put it in a stick table
/// key, an upstream's state and the access log.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_credential_in_admin_output() {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(secretive).await;
    let dir = tempfile::tempdir().unwrap();
    // The sandbox refuses a socket beside the config.
    let own = dir.path().join("s");
    std::fs::create_dir(&own).unwrap();
    let socket = own.join("admin.sock");
    let path = dir.path().join("anvil.toml");
    let tracked = cfg(app.addr, auth.addr, SECRET_FA, "").replace(
        "[[listeners.rules]]\nthen",
        "[[listeners.rules]]\nthen = [{ track = \"by_token\" }]\n\n[[listeners.rules]]\nthen",
    );
    let config = format!(
        "[global]\nadmin_socket = \"{}\"\n\n{tracked}\n[stick_tables.by_token]\n\
         key = {{ header = \"Authorization\" }}\nsize = 100\nexpire = \"2m\"\n\
         store = [\"http_req_rate(1m)\"]\n",
        socket.display()
    );
    std::fs::write(&path, config).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("run")
        .arg(&path)
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stdout = Output::gather(child.stdout.take().unwrap());
    let stderr = Output::gather(child.stderr.take().unwrap());
    let mut anvil = Binary {
        child,
        stdout,
        stderr,
    };
    let listening = || {
        let text = anvil.stderr.text();
        let line = text
            .split_inclusive('\n')
            .find(|l| l.contains("anvil: listener") && l.ends_with('\n'))?;
        Some(line.rsplit(" on ").next()?.trim().to_owned())
    };
    until("anvil listens", || listening().is_some()).await;
    let addr = listening().unwrap();
    for (path, status) in [("/allow", 200), (DENY_PATH, 401), ("/garbage", 503)] {
        let mut c = Reader::new(tokio::net::TcpStream::connect(&addr).await.unwrap());
        c.stream
            .write_all(request("GET", path, &SENT).as_bytes())
            .await
            .unwrap();
        let r = read_response(&mut c, false).await.expect("a response");
        assert_eq!(r.status, status, "{path}");
    }
    // The secrets did pass through anvil: both ways.
    assert_eq!(values(&auth.seen()[0], "authorization"), [SENT[1].1]);
    assert_eq!(values(&only(&app), "x-user"), ["s3cr3t-user"]);

    let run = |args: &[&str]| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
            .args(args)
            .output()
            .unwrap();
        let text = [out.stdout, out.stderr].concat();
        (out.status.success(), String::from_utf8(text).unwrap())
    };
    let socket = socket.to_str().unwrap();
    for cmd in [
        "show-config",
        "show-certs",
        "show-maps",
        "show-stick",
        "show-server",
        "show-capacity",
        "show-upstreams",
        "reload",
    ] {
        let (ok, text) = run(&["admin", cmd, "--socket", socket]);
        assert!(ok, "{cmd}: {text}");
        if cmd == "show-stick" {
            // The token is a key in the table: an entry is there.
            assert!(text.contains("\"entries\": 1"), "{text}");
        }
        assert_no_secret(cmd, &text);
    }
    let (ok, text) = run(&["validate", "-v", path.to_str().unwrap()]);
    assert!(
        ok && text.contains("forward_auth upstream \"auth\""),
        "{text}"
    );
    assert_no_secret("validate -v", &text);
    anvil.stop();
    assert_no_secret("standard error", &anvil.stderr.text());
    assert_no_secret("standard output", &anvil.stdout.text());
}
