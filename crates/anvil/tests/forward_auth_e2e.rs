//! `forward_auth` end to end: anvil in front of a recording app and a scripted auth
//! service, both on loopback.

mod common;

use anvil::AccessLog;
use bytes::Bytes;
use common::forward_auth::*;
use common::*;
use http::Request;
use tokio::io::AsyncWriteExt;

/// `setup` with the config passed through `edit` first. The auth service would allow.
async fn setup_edited(edit: impl Fn(String) -> String) -> T {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(|_| answer(200, &[("X-User", "ada")], b"")).await;
    let anvil = start(&edit(cfg(app.addr, auth.addr, "", ""))).await;
    T { anvil, app, auth }
}

/// The access log line of a request the closed gate answered: anvil's own 503, the auth
/// keys, and no app. `upstream` is the auth upstream's name, absent for a conflict.
fn assert_gate_line(line: &serde_json::Value, auth: &str, upstream: Option<&str>) {
    assert_eq!(line["status"], 503, "{line}");
    assert_eq!(line["outcome"], "error", "{line}");
    assert_eq!(line["term"], "internal", "{line}");
    assert_eq!(line["auth"], auth, "{line}");
    match upstream {
        Some(name) => assert_eq!(line["auth_upstream"], name, "{line}"),
        None => assert!(line.get("auth_upstream").is_none(), "{line}"),
    }
    assert!(line["auth_ms"].is_u64(), "{line}");
    // The app was never contacted, and the gate's 503 is not a rate limit.
    assert!(line["upstream"].is_null(), "{line}");
    assert!(line["limited"].is_null(), "{line}");
}

/// A line of a request no `forward_auth` rule applied to has none of the three keys.
fn assert_no_auth_keys(line: &serde_json::Value) {
    for key in ["auth", "auth_upstream", "auth_ms"] {
        assert!(line.get(key).is_none(), "{key} in {line}");
    }
}

/// [S] Regression caught: a gated request reaches the app before an auth service has
/// allowed it. The auth service here would answer 200; the gate does not ask it yet, so
/// every gated request is 503 with no body, whatever its method or body, no interim
/// response is written, and bytes left on the connection are never read as a request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gated_request_is_503_and_nothing_reaches_the_app() {
    let t = setup(|_| answer(200, &[("X-User", "ada")], b""), "", "").await;

    let r = t
        .anvil
        .roundtrip("GET /account HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await;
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
    // The closed gate asks nobody.
    t.auth.settle().await;
    assert!(t.auth.seen().is_empty(), "{:?}", t.auth.seen());
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    for line in &lines {
        assert_gate_line(line, "error", Some("auth"));
    }
}

/// [S] The same over TLS and HTTP/2: a gated stream is answered 503 with no body by the
/// gate, with no interim response, the app and the auth service see nothing, and a POST's
/// body is never forwarded.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_gated_request_is_503() {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(|_| answer(200, &[("X-User", "ada")], b"")).await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let config = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}",
        certs.display(),
        cfg(app.addr, auth.addr, "", "").replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
    );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = server_tls(&certs, Some("a"));
    let anvil = start_with_tls(&config, access, log, Some(tls)).await;

    let c = tls_connect(anvil.addr, ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    assert_eq!(c.stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    let conn = tokio::spawn(conn);

    // One request: the status, whether an interim response came first, the whole body,
    // and whether the stream ended cleanly.
    let ask = |method: &'static str,
               headers: &'static [(&'static str, &'static str)],
               body: Option<&'static [u8]>| {
        let send = send.clone();
        async move {
            let mut b = Request::builder()
                .method(method)
                .uri("https://a.test/account");
            for (n, v) in headers {
                b = b.header(*n, *v);
            }
            let mut send = send.ready().await.unwrap();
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
            let mut body = resp.into_body();
            let mut data = Vec::new();
            while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.expect("body") {
                data.extend_from_slice(&chunk.expect("the stream ends without a reset"));
            }
            assert!(body.is_end_stream());
            (status, data)
        }
    };

    assert_eq!(ask("GET", &[], None).await, (503, Vec::new()));
    assert_eq!(
        ask("POST", &[("content-length", "4")], Some(b"body")).await,
        (503, Vec::new())
    );
    assert_eq!(
        ask(
            "POST",
            &[("content-length", "4"), ("expect", "100-continue")],
            Some(b"body")
        )
        .await,
        (503, Vec::new())
    );

    app.settle().await;
    assert!(app.seen().is_empty(), "{:?}", app.seen());
    auth.settle().await;
    assert!(auth.seen().is_empty(), "{:?}", auth.seen());
    let lines = anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    for line in &lines {
        assert_eq!(line["proto"], "h2", "{line}");
        assert_gate_line(line, "error", Some("auth"));
    }
    conn.abort();
}

/// A request no `forward_auth` rule applies to is served as before, and its log line has
/// no auth key; the next request, to the gated path, is closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ungated_request_has_no_auth_keys() {
    let t = setup_edited(|c| {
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
    t.auth.settle().await;
    assert!(t.auth.seen().is_empty(), "{:?}", t.auth.seen());
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    assert_eq!(lines[0]["status"], 200, "{}", lines[0]);
    assert_eq!(lines[0]["upstream"], "app", "{}", lines[0]);
    assert_no_auth_keys(&lines[0]);
    assert_gate_line(&lines[1], "error", Some("auth"));
    assert_gate_line(&lines[2], "error", Some("auth"));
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
    assert_gate_line(&lines[0], "conflict", None);
}

/// [S] Regression caught: the gate guards only the proxy path, so a site rule's `respond`
/// behind a listener gate hands its body to a client no auth service allowed. The body is
/// the protected content here: the answer is the gate's 503 with no body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_respond_behind_the_gate_is_503_with_no_body() {
    let t = setup(
        |_| answer(200, &[("X-User", "ada")], b""),
        "",
        "[[sites.app.rules]]\nthen = [{ respond = { status = 200, body = \"secret\" } }]\n",
    )
    .await;

    for method in ["GET", "HEAD"] {
        let r = t
            .anvil
            .roundtrip(&format!(
                "{method} /account HTTP/1.1\r\nHost: a.test\r\n\r\n"
            ))
            .await;
        assert_eq!(r.status, 503, "{method}: {r:?}");
        assert!(r.body.is_empty(), "{method}: {r:?}");
        // Not even the length of the page is stated.
        assert_eq!(r.header("content-length").as_deref(), Some("0"), "{r:?}");
    }

    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    t.auth.settle().await;
    assert!(t.auth.seen().is_empty(), "{:?}", t.auth.seen());
    let lines = t.anvil.log.lines(2).await;
    assert_eq!(lines.len(), 2, "{lines:?}");
    for line in &lines {
        assert_gate_line(line, "error", Some("auth"));
    }
}

/// A gate rule reached through a `rate` matcher: the gate's 503 is logged as an auth
/// answer, never as `limited`, and requests under the rate are not gated.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rate_matched_gate_503_is_not_logged_as_limited() {
    let t = setup_edited(|c| {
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
    for _ in 0..4 {
        let r = t
            .anvil
            .roundtrip("GET /account HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await;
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
    t.auth.settle().await;
    assert!(t.auth.seen().is_empty(), "{:?}", t.auth.seen());
    let lines = t.anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    for (i, line) in lines.iter().enumerate() {
        if i < first {
            assert_eq!(line["status"], 200, "{line}");
            assert_no_auth_keys(line);
        } else {
            assert_gate_line(line, "error", Some("auth"));
        }
    }
}
