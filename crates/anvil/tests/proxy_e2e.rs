//! End to end: `serve` on loopback in front of a scripted fake upstream.

mod common;

use anvil::AccessLog;
use common::*;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;

const GET: &str = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

async fn simple() -> (Upstream, Anvil) {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    (up, anvil)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_is_proxied_with_xff_and_host() {
    let (up, anvil) = simple().await;
    let resp = anvil
        .roundtrip(
            "GET /a/b?x=1 HTTP/1.1\r\nHost: example.test\r\nX-Forwarded-For: 1.2.3.4\r\n\r\n",
        )
        .await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    let seen = up.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].request_line(), "GET /a/b?x=1 HTTP/1.1");
    assert_eq!(seen[0].header("x-forwarded-for").unwrap(), "127.0.0.1");
    assert_eq!(seen[0].header("host").unwrap(), "example.test");
}

/// Regression caught: client headers some backends honor to override the path or client
/// IP (`X-Original-URL`, `Client-IP`, ...) reached the upstream as sent. A rule that sets
/// one deliberately still does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_override_headers_dropped_rule_set_kept() {
    let up = upstream(|_| ok("hello")).await;
    let rule = r#"
[[listeners.rules]]
then = [{ set_header = { name = "X-Forwarded-Prefix", value = "/app" } }]
"#;
    let anvil = start(&config(up.addr, "5s", "", rule)).await;
    let resp = anvil
        .roundtrip(
            "GET / HTTP/1.1\r\nHost: example.test\r\nX-Original-URL: /admin\r\n\
             X-Rewrite-URL: /admin\r\nClient-IP: 6.6.6.6\r\nX-Cluster-Client-IP: 6.6.6.6\r\n\
             X-HTTP-Method-Override: DELETE\r\nX-Forwarded-Prefix: /evil\r\n\r\n",
        )
        .await;
    assert_eq!(resp.status, 200);
    let seen = up.seen();
    for n in [
        "x-original-url",
        "x-rewrite-url",
        "client-ip",
        "x-cluster-client-ip",
        "x-http-method-override",
    ] {
        assert!(seen[0].header(n).is_none(), "{n}");
    }
    assert_eq!(seen[0].header("x-forwarded-prefix").unwrap(), "/app");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_length_body_forwarded() {
    let (up, anvil) = simple().await;
    let resp = anvil
        .roundtrip("POST /f HTTP/1.1\r\nHost: example.test\r\nContent-Length: 5\r\n\r\nhello")
        .await;
    assert_eq!(resp.status, 200);
    let seen = up.seen();
    assert_eq!(seen[0].body, b"hello");
    assert_eq!(seen[0].header("content-length").unwrap(), "5");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn post_chunked_body_reframed_upstream() {
    let (up, anvil) = simple().await;
    let resp = anvil
        .roundtrip(
            "POST /f HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n\
             5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n",
        )
        .await;
    assert_eq!(resp.status, 200);
    assert_eq!(up.seen()[0].body, b"hello world");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn get_without_body_sends_no_framing_upstream() {
    let (up, anvil) = simple().await;
    for method in ["GET", "DELETE", "OPTIONS"] {
        let resp = anvil
            .roundtrip(&format!(
                "{method} / HTTP/1.1\r\nHost: example.test\r\n\r\n"
            ))
            .await;
        assert_eq!(resp.status, 200);
    }
    for req in up.seen() {
        assert!(req.header("transfer-encoding").is_none(), "{}", req.head);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_keeps_content_length_no_body() {
    let up = upstream(|req| {
        if req.request_line().starts_with("HEAD") {
            vec![Step::Write(
                b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\n".to_vec(),
            )]
        } else {
            ok("again")
        }
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(b"HEAD / HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .unwrap();
    let resp = read_response(&mut c, true).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("content-length").unwrap(), "5");
    c.stream.write_all(GET.as_bytes()).await.unwrap();
    let resp = read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"again");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn keep_alive_two_requests_one_connection() {
    let (up, anvil) = simple().await;
    let mut c = anvil.connect().await;
    for _ in 0..2 {
        c.stream.write_all(GET.as_bytes()).await.unwrap();
        let resp = read_response(&mut c, false).await.unwrap();
        assert_eq!(resp.status, 200);
        assert!(resp.header("connection").is_none());
    }
    assert_eq!(up.seen().len(), 2);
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

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_respond_deny_outcomes() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", LOCAL_RULES)).await;
    let mut c = anvil.connect().await;
    let mut next = async |path: &str| {
        let req = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n");
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false).await.unwrap()
    };
    let r = next("/old").await;
    assert_eq!(r.status, 301);
    assert_eq!(r.header("location").unwrap(), "/new");
    assert_eq!(r.header("content-length").unwrap(), "0");
    assert!(r.header("date").is_some());
    let r = next("/healthz").await;
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"ok");
    assert_eq!(
        r.header("content-type").unwrap(),
        "text/plain; charset=utf-8"
    );
    let r = next("/admin").await;
    assert_eq!(r.status, 403);
    assert!(r.body.is_empty());
    assert!(up.seen().is_empty());
    let lines = anvil.log.lines(3).await;
    let outcomes: Vec<&str> = lines
        .iter()
        .map(|l| l["outcome"].as_str().unwrap())
        .collect();
    assert_eq!(outcomes, ["redirect", "respond", "deny"]);
}

/// Regression caught: a redirect to `{path}/` sent `//3232235777/x` back as
/// `Location: //3232235777/x/`, a protocol-relative redirect to another host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn redirect_template_never_leads_with_client_slashes() {
    let up = upstream(|_| ok("hello")).await;
    let rules = r#"
[[listeners.rules]]
match = { path = { prefix = "/q" } }
then = [{ redirect = { status = 302, location = "https:{path}?{query}" } }]

[[listeners.rules]]
then = [{ redirect = { status = 301, location = "{path}/" } }]
"#;
    let anvil = start(&config(up.addr, "5s", "", rules)).await;
    let mut c = anvil.connect().await;
    let mut next = async |target: &str| {
        let req = format!("GET {target} HTTP/1.1\r\nHost: example.test\r\n\r\n");
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false).await.unwrap()
    };
    for (target, want) in [
        ("//3232235777/x", "/3232235777/x/"),
        ("///evil.example", "/evil.example/"),
        ("/a//b", "/a//b/"),
        ("/q?//evil.example", "/q?//evil.example"),
        ("//q/evil.example", "/q/evil.example?"),
    ] {
        let r = next(target).await;
        assert!(r.status == 301 || r.status == 302, "{target}: {}", r.status);
        assert_eq!(r.header("location").unwrap(), want, "{target}");
    }
    assert!(up.seen().is_empty());
}

/// Regression caught: a `Location` set by a response `set_header` skipped the redirect
/// slash collapse, so `{path}/` with `//evil.example/x` answered
/// `Location: //evil.example/x/`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_location_header_never_leads_with_client_slashes() {
    let up = upstream(|_| ok("hello")).await;
    let rules = r#"
[[listeners.rules]]
then = [{ respond = { status = 302 } }]

[[listeners.response]]
set_header = { name = "Location", value = "{path}/", always = true }
"#;
    let anvil = start(&config(up.addr, "5s", "", rules)).await;
    let r = anvil
        .roundtrip("GET //evil.example/x HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await;
    assert_eq!(r.status, 302);
    assert_eq!(r.header("location").unwrap(), "/evil.example/x/");
    assert!(up.seen().is_empty());
}

/// `{uri}` end to end: the raw path and query, an empty query kept, slashes from the path
/// never a host, and an absolute-form or authority-form target refused before any rule,
/// so its scheme and host can never reach a Location.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uri_redirects_and_never_carries_a_client_host() {
    let up = upstream(|_| ok("hello")).await;
    let rules = r#"
[[listeners.rules]]
match = { path = { prefix = "/bare" } }
then = [{ redirect = { status = 302, location = "{uri}" } }]

[[listeners.rules]]
then = [{ redirect = { status = 301, location = "https://{host}{uri}" } }]
"#;
    let anvil = start(&config(up.addr, "5s", "", rules)).await;
    let mut c = anvil.connect().await;
    let mut next = async |target: &str, host: &str| {
        let req = format!("GET {target} HTTP/1.1\r\nHost: {host}\r\n\r\n");
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false).await.unwrap()
    };
    for (target, host, want) in [
        ("/p?q=1", "Example.TEST:8080", "https://example.test/p?q=1"),
        ("/p?", "example.test", "https://example.test/p?"),
        ("/p", "example.test", "https://example.test/p"),
        ("/bare?x", "example.test", "/bare?x"),
        ("//bare/x?y", "example.test", "/bare/x?y"),
    ] {
        let r = next(target, host).await;
        assert!(r.status == 301 || r.status == 302, "{target}: {}", r.status);
        assert_eq!(r.header("location").unwrap(), want, "{target}");
    }
    for target in ["http://evil.example/p?q", "evil.example:443"] {
        let r = anvil
            .roundtrip(&format!(
                "GET {target} HTTP/1.1\r\nHost: example.test\r\n\r\n"
            ))
            .await;
        assert_eq!(r.status, 400, "{target}");
        assert_eq!(r.header("location"), None, "{target}");
    }
    // Without a Host no rule runs, so `https://{host}{uri}` never becomes `https:///p`
    // (HAProxy's `redirect scheme https` would send that).
    for version in ["HTTP/1.0", "HTTP/1.1"] {
        let r = anvil.roundtrip(&format!("GET /p {version}\r\n\r\n")).await;
        assert_eq!(r.status, 400, "{version}");
        assert_eq!(r.header("location"), None, "{version}");
    }
    assert!(up.seen().is_empty());
}

const ADMIN_EXCEPT_PUBLIC: &str = r#"
[[listeners.rules]]
match = { all = [{ path = { prefix = "/admin/" } }, { not = { path = { prefix = "/admin/public/" } } }] }
then = [{ deny = 403 }]
"#;

/// Regression: `/admin;a/public%3Bx/secret` is `/admin/public;x/secret` to Tomcat, which
/// this rule denies, but cutting `;` after decoding read it as `/admin/public/secret` and
/// let it through. An encoded `;` in the path is now refused, upper or lower case, before
/// any rule runs. In the query it is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn encoded_semicolon_in_the_path_is_refused_not_in_the_query() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", ADMIN_EXCEPT_PUBLIC)).await;
    // A 400 for a bad path closes the connection: one connection per request.
    let next = async |target: &str| {
        let mut c = anvil.connect().await;
        let req = format!("GET {target} HTTP/1.1\r\nHost: example.test\r\n\r\n");
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false).await.unwrap()
    };
    for target in ["/admin;a/public%3Bx/secret", "/admin/public%3bx/secret"] {
        assert_eq!(next(target).await.status, 400, "{target}");
    }
    assert!(up.seen().is_empty());
    assert_eq!(next("/admin/secret").await.status, 403);
    let r = next("/admin/public/page?q=a%3Bb;c=%3b").await;
    assert_eq!(r.status, 200);
    let seen = up.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(
        seen[0].request_line(),
        "GET /admin/public/page?q=a%3Bb;c=%3b HTTP/1.1"
    );
    let terms: Vec<String> = anvil
        .log
        .lines(4)
        .await
        .iter()
        .map(|l| format!("{} {}", l["status"], l["term"].as_str().unwrap()))
        .collect();
    assert_eq!(
        terms,
        ["400 bad_request", "400 bad_request", "403 ok", "200 ok"]
    );
}

/// A `;` parameter that changes a rule's answer is refused with 400 and the log says why;
/// one that does not change it passes. Here exact `/admin` holds for `/admin` but not for
/// `/admin;jsessionid=1`, while the stripped view is `/admin`: the two views disagree.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ambiguous_path_parameters_are_refused_and_logged() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", LOCAL_RULES)).await;
    let mut c = anvil.connect().await;
    let mut next = async |path: &str| {
        let req = format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n\r\n");
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false).await.unwrap()
    };
    let r = next("/admin;jsessionid=1").await;
    assert_eq!(r.status, 400);
    assert!(up.seen().is_empty());
    let r = next("/app;jsessionid=1").await;
    assert_eq!(r.status, 200);
    assert_eq!(up.seen().len(), 1);
    let lines = anvil.log.lines(2).await;
    assert_eq!(lines[0]["outcome"], "deny");
    assert_eq!(lines[0]["status"], 400);
    assert_eq!(lines[0]["term"], "ambiguous_path");
    assert_eq!(lines[1]["outcome"], "proxy");
    assert_eq!(lines[1]["term"], "ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_on_respond_rule_has_no_body() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", LOCAL_RULES)).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(b"HEAD /healthz HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .unwrap();
    let r = read_response(&mut c, true).await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.header("content-length").unwrap(), "2");
    c.stream
        .write_all(b"GET /healthz HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.unwrap();
    assert_eq!(r.body, b"ok");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_continue_gets_100_then_response() {
    let (up, anvil) = simple().await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(
            b"POST /f HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
        )
        .await
        .unwrap();
    let interim = read_response(&mut c, false).await.unwrap();
    assert_eq!(interim.status, 100);
    c.stream.write_all(b"hello").await.unwrap();
    let resp = read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 200);
    let seen = up.seen();
    assert_eq!(seen[0].body, b"hello");
    assert!(seen[0].header("expect").is_none(), "{}", seen[0].head);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_on_deny_closes_without_reading_body() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", LOCAL_RULES)).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(
            b"POST /admin HTTP/1.1\r\nHost: example.test\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n",
        )
        .await
        .unwrap();
    let resp = read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 403);
    assert_eq!(resp.header("connection").unwrap(), "close");
    assert!(c.closed().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_down_502() {
    let anvil = start(&config(closed_port().await, "5s", "", "")).await;
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 502);
    assert_eq!(resp.header("connection").unwrap(), "close");
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["outcome"], "error");
    assert_eq!(line["term"], "upstream_connect");
    assert_eq!(line["upstream"], "app");
    assert!(line["upstream_ms"].is_u64());
}

/// Regression caught: a request refused by the upstream's `max_connections` cap is logged
/// as `upstream_connect`, indistinguishable from a dead server.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_cap_logs_upstream_limit() {
    let up = upstream(|_| {
        let mut s = vec![Step::Sleep(Duration::from_millis(800))];
        s.extend(ok("slow"));
        s
    })
    .await;
    // Loopback is a trusted proxy, so the per-client share does not refuse first. With
    // the live limit on, `max_connections = 1` also caps it at 1, and the second request
    // would be refused as `upstream_overload` before any dial.
    let dir = tempfile::tempdir().unwrap();
    let cfg = config(up.addr, "5s", &trusted_loopback(&dir), "").replace(
        "timeout = \"5s\"",
        "timeout = \"5s\"\nmax_connections = 1\nadaptive_limit = false",
    );
    let anvil = start(&cfg).await;
    let mut a = anvil.connect().await;
    a.stream.write_all(GET.as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 502);
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 502);
    assert_eq!(line["term"], "upstream_limit");
    let first = read_response(&mut a, false).await.unwrap();
    assert_eq!(first.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_slow_504() {
    let up = upstream(|_| {
        let mut s = vec![Step::Sleep(Duration::from_secs(3))];
        s.extend(ok("late"));
        s
    })
    .await;
    let anvil = start(&config(up.addr, "1s", "", "")).await;
    let t = Instant::now();
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 504);
    assert!(t.elapsed() < Duration::from_millis(2500));
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "upstream_timeout");
    assert!(line["upstream_ms"].is_u64());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn short_upstream_body_closes_client() {
    let up = upstream(|_| {
        vec![
            Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345".to_vec()),
            Step::Close,
        ]
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    c.stream.write_all(GET.as_bytes()).await.unwrap();
    let (all, eof) = c.read_until_close().await;
    assert!(eof, "client connection must close");
    let text = String::from_utf8_lossy(&all);
    assert!(text.starts_with("HTTP/1.1 200 OK"), "{text}");
    assert!(text.ends_with("\r\n\r\n12345"), "{text}");
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "upstream_abort");
    assert_eq!(line["outcome"], "proxy");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_stall_mid_body_closes_with_upstream_abort() {
    let up = upstream(|_| {
        vec![
            Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345".to_vec()),
            Step::Sleep(Duration::from_secs(4)),
            Step::Write(b"67890".to_vec()),
        ]
    })
    .await;
    let anvil = start(&config(up.addr, "1s", "", "")).await;
    let t = Instant::now();
    let mut c = anvil.connect().await;
    c.stream.write_all(GET.as_bytes()).await.unwrap();
    let (all, eof) = c.read_until_close().await;
    assert!(eof, "client connection must close");
    assert!(String::from_utf8_lossy(&all).ends_with("12345"));
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "upstream_abort");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn response_streams_before_upstream_finishes() {
    let up = upstream(|_| {
        vec![
            Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nfirst".to_vec()),
            Step::Sleep(Duration::from_secs(2)),
            Step::Write(b"later".to_vec()),
        ]
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    c.stream.write_all(GET.as_bytes()).await.unwrap();
    let first = tokio::time::timeout(Duration::from_secs(1), async {
        let head = c.read_head().await.unwrap();
        (head, c.read_exact(5).await.unwrap())
    })
    .await
    .expect("first chunk within 1s");
    assert_eq!(first.1, b"first");
    assert_eq!(c.read_exact(5).await.unwrap(), b"later");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_204_has_no_content_length() {
    let up = upstream(|_| {
        vec![Step::Write(
            b"HTTP/1.1 204 No Content\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )]
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 204);
    assert!(resp.header("content-length").is_none(), "{}", resp.head);
}

/// A small early answer; `early_upstream_answer_body_not_truncated` covers a large, slow one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_answers_before_body_is_read() {
    let up = upstream_with(false, |_| {
        vec![
            Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno".to_vec()),
            Step::Close,
        ]
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 100000\r\n\r\nabc")
        .await
        .unwrap();
    let resp = read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"no");
    assert_eq!(resp.header("connection").unwrap(), "close");
    assert!(c.closed().await);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_chunk_gives_400_bad_request() {
    let (_up, anvil) = simple().await;
    let resp = anvil
        .roundtrip(
            "POST /f HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n",
        )
        .await;
    assert_eq!(resp.status, 400);
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "bad_request");
    assert_eq!(line["status"], 400);
    // The pump failed on its first poll, before the upstream exchange ever ran.
    assert!(line["upstream_ms"].is_null(), "{line}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_chunk_with_upstream_not_reading_gives_400_fast() {
    // The upstream reads the head, never reads the body and never answers.
    let up = upstream_with(false, |_| vec![Step::Sleep(Duration::from_secs(30))]).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let t = Instant::now();
    let mut c = anvil.connect().await;
    c.stream
        .write_all(b"POST /f HTTP/1.1\r\nHost: example.test\r\nTransfer-Encoding: chunked\r\n\r\n")
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    c.stream
        .write_all(b"1\r\na\r\n1\r\nb\r\n1\r\nc\r\n1\r\nd\r\n1\r\ne\r\nzz\r\n")
        .await
        .unwrap();
    let resp = read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 400);
    assert!(t.elapsed() < Duration::from_secs(2), "{:?}", t.elapsed());
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "bad_request");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn early_upstream_answer_body_not_truncated() {
    const BODY: usize = 128 * 1024;
    // Answers 413 right after the head, without reading the body: head, a pause, then
    // a large body.
    let up = upstream_with(false, |_| {
        vec![
            Step::Write(
                format!("HTTP/1.1 413 Payload Too Large\r\nContent-Length: {BODY}\r\n\r\n")
                    .into_bytes(),
            ),
            Step::Sleep(Duration::from_millis(200)),
            Step::Write(vec![b'y'; BODY]),
        ]
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let stream = tokio::net::TcpStream::connect(anvil.addr).await.unwrap();
    let (rd, mut wr) = stream.into_split();
    // The client keeps sending a large body while it reads the answer.
    let total = 8 * 1024 * 1024;
    let writer = tokio::spawn(async move {
        let head =
            format!("POST /up HTTP/1.1\r\nHost: example.test\r\nContent-Length: {total}\r\n\r\n");
        if wr.write_all(head.as_bytes()).await.is_err() {
            return;
        }
        let chunk = vec![b'x'; 16 * 1024];
        for _ in 0..total / chunk.len() {
            if wr.write_all(&chunk).await.is_err() {
                return;
            }
        }
    });
    let mut all = Vec::new();
    let mut rd = rd;
    let _ = tokio::time::timeout(WAIT, async {
        let mut buf = vec![0u8; 64 * 1024];
        loop {
            match tokio::io::AsyncReadExt::read(&mut rd, &mut buf).await {
                Ok(0) | Err(_) => break,
                Ok(n) => all.extend_from_slice(&buf[..n]),
            }
        }
    })
    .await;
    writer.abort();
    let text = String::from_utf8_lossy(&all[..all.len().min(200)]).into_owned();
    assert!(text.starts_with("HTTP/1.1 413"), "{text}");
    let body_start = all.windows(4).position(|w| w == b"\r\n\r\n").unwrap() + 4;
    assert_eq!(
        all.len() - body_start,
        BODY,
        "client must receive the full body"
    );
    let line = &anvil.log.lines(1).await[0];
    assert_ne!(line["term"], "upstream_abort", "{line}");
    assert_eq!(line["status"], 413);
    assert_eq!(line["bytes"], BODY as u64);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn client_body_timeout_is_client_abort() {
    let up = upstream(|_| ok("hello")).await;
    let global = "[global.limits]\nbody_timeout = \"500ms\"\n";
    let anvil = start(&config(up.addr, "5s", global, "")).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 10\r\n\r\nabc")
        .await
        .unwrap();
    assert!(c.closed().await, "connection must close with no response");
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["term"], "client_abort");
    assert_eq!(line["outcome"], "error");
    assert!(line["status"].is_null(), "{line}");
    up.settle().await;
    assert!(up.seen().is_empty(), "upstream completed {:?}", up.seen());
    assert_eq!(up.aborted(), 1, "upstream request must be cut off");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pipelined_proxied_requests_in_order() {
    let up = upstream(|r| ok(r.request_line())).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    let two = "GET /one HTTP/1.1\r\nHost: example.test\r\n\r\nGET /two HTTP/1.1\r\nHost: example.test\r\n\r\n";
    c.stream.write_all(two.as_bytes()).await.unwrap();
    let first = read_response(&mut c, false).await.unwrap();
    let second = read_response(&mut c, false).await.unwrap();
    assert_eq!(first.status, 200);
    assert_eq!(second.status, 200);
    assert_eq!(first.body, b"GET /one HTTP/1.1");
    assert_eq!(second.body, b"GET /two HTTP/1.1");
    let seen = up.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].request_line(), "GET /one HTTP/1.1");
    assert_eq!(seen[1].request_line(), "GET /two HTTP/1.1");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn half_close_still_gets_response() {
    let (_up, anvil) = simple().await;
    let mut c = anvil.connect().await;
    c.stream.write_all(GET.as_bytes()).await.unwrap();
    c.stream.shutdown().await.unwrap();
    let resp = read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn always_header_on_502() {
    let extra = r#"
[[listeners.response]]
set_header = { name = "X-Always", value = "yes", always = true }

[[listeners.response]]
set_header = { name = "X-Sometimes", value = "yes" }
"#;
    let anvil = start(&config(closed_port().await, "5s", "", extra)).await;
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 502);
    assert_eq!(resp.header("x-always").unwrap(), "yes");
    assert!(resp.header("x-sometimes").is_none(), "{}", resp.head);

    // Positive control: on a normal proxied response both headers are set.
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", extra)).await;
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.header("x-always").unwrap(), "yes");
    assert_eq!(resp.header("x-sometimes").unwrap(), "yes");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_connections_per_ip_refuses_extra() {
    let up = upstream(|_| ok("hello")).await;
    let global = "[global.limits]\nmax_connections_per_ip = 1\n";
    let anvil = start(&config(up.addr, "5s", global, "")).await;
    let mut first = anvil.connect().await;
    first.stream.write_all(GET.as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut first, false).await.unwrap().status, 200);
    let mut second = anvil.connect().await;
    let _ = second.stream.write_all(GET.as_bytes()).await;
    assert!(second.closed().await, "second connection must be closed");
    first.stream.write_all(GET.as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut first, false).await.unwrap().status, 200);
    drop(first);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
}

/// Opens `n` keep-alive connections that each got a response, so the server has accepted
/// them all, then returns them.
async fn open_held(anvil: &Anvil, n: usize) -> Vec<Reader> {
    let mut held = Vec::with_capacity(n);
    for _ in 0..n {
        let mut c = anvil.connect().await;
        c.stream.write_all(GET.as_bytes()).await.unwrap();
        assert_eq!(read_response(&mut c, false).await.unwrap().status, 200);
        held.push(c);
    }
    held
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn per_ip_cap_defaults_to_256() {
    let (_up, anvil) = simple().await;
    let held = open_held(&anvil, 256).await;
    let mut extra = anvil.connect().await;
    let _ = extra.stream.write_all(GET.as_bytes()).await;
    assert!(extra.closed().await, "the 257th connection must be closed");
    drop(held);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_proxy_peer_is_not_counted_against_the_per_ip_cap() {
    let up = upstream(|_| ok("hello")).await;
    let dir = tempfile::tempdir().unwrap();
    let list = dir.path().join("proxies.txt");
    std::fs::write(&list, "127.0.0.0/8\n").unwrap();
    let global = format!(
        "[lists.proxies]\nfile = {list:?}\nkind = \"cidr\"\n\
         [trusted_proxies.front]\nlist = \"proxies\"\nheader = \"x-forwarded-for\"\n"
    );
    let anvil = start(&config(up.addr, "5s", &global, "")).await;
    let held = open_held(&anvil, 257).await;
    assert_eq!(held.len(), 257);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn panic_in_one_connection_task_does_not_stop_server() {
    let (_up, anvil) = simple().await;
    let ran = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = ran.clone();
    anvil::spawn_conn(async move {
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
        panic!("boom")
    });
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert!(
        ran.load(std::sync::atomic::Ordering::SeqCst),
        "spawn_conn must run the future"
    );
    // A connection opened after the panic is still served.
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn access_log_line_has_no_query() {
    let (_up, anvil) = simple().await;
    let resp = anvil
        .roundtrip("GET /p?email=a@b.example HTTP/1.1\r\nHost: example.test\r\n\r\n")
        .await;
    assert_eq!(resp.status, 200);
    let lines = anvil.log.lines(1).await;
    let text = anvil.log.text();
    assert!(text.contains(r#""path":"/p""#), "{text}");
    assert!(!text.contains("email"), "{text}");
    let line = lines[0].as_object().unwrap();
    let mut keys: Vec<&str> = line.keys().map(String::as_str).collect();
    keys.sort_unstable();
    assert_eq!(
        keys,
        [
            "bytes",
            "client_ip",
            "dur_ms",
            "host",
            "limited",
            "listener",
            "method",
            "outcome",
            "path",
            "payer",
            "peer_ip",
            "proto",
            "status",
            "term",
            "ts",
            "upstream",
            "upstream_ms",
            "x402"
        ]
    );
    assert_eq!(line["listener"], "http");
    assert_eq!(line["peer_ip"], "127.0.0.1");
    assert_eq!(line["client_ip"], "127.0.0.1");
    assert_eq!(line["method"], "GET");
    assert_eq!(line["proto"], "http/1.1");
    assert_eq!(line["host"], "example.test");
    assert_eq!(line["status"], 200);
    assert_eq!(line["bytes"], 5);
    assert_eq!(line["outcome"], "proxy");
    assert_eq!(line["upstream"], "app");
    assert_eq!(line["term"], "ok");
    assert!(line["upstream_ms"].is_u64());
    assert!(line["x402"].is_null());
    assert!(line["payer"].is_null());
    assert!(line["limited"].is_null());
    let ts = line["ts"].as_str().unwrap();
    assert_eq!(ts.len(), "2026-11-23T10:00:00.000Z".len(), "{ts}");
    assert!(ts.ends_with('Z'), "{ts}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_request_logs_null_host_and_path() {
    let (_up, anvil) = simple().await;
    let resp = anvil.roundtrip("GET / HTTP/1.1\r\n\r\n").await;
    assert_eq!(resp.status, 400);
    let line = &anvil.log.lines(1).await[0];
    assert!(line["host"].is_null());
    assert!(line["path"].is_null());
    assert!(line["upstream_ms"].is_null());
    assert_eq!(line["term"], "bad_request");
    assert_eq!(line["outcome"], "error");
}

/// `anvil run` serves a `tls = "auto"` listener: the binary starts, prints the bound
/// address, and a TLS client trusting the test CA gets a proxied answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn run_starts_tls_listener() {
    use std::io::BufRead;
    use std::process::{Command, Stdio};
    let up = upstream(|_| ok("hello")).await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "web.test", &["web.test"]);
    // A stray file in the store is a warning on stderr, never a startup failure.
    std::fs::write(certs.join(".DS_Store"), b"x").unwrap();
    let path = dir.path().join("anvil.toml");
    let cfg = format!(
        r#"
[tls]
cert_dir = "{}"
default_cert = "web.test"

[upstreams.app]
servers = ["{}"]

[sites.app]
upstream = "app"

[[listeners]]
name = "web"
bind = ["127.0.0.1:0"]
tls = "auto"
default_site = "app"
"#,
        certs.display(),
        up.addr
    );
    std::fs::write(&path, cfg).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("run")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in std::io::BufReader::new(stderr)
            .lines()
            .map_while(Result::ok)
        {
            if tx.send(line).is_err() {
                return;
            }
        }
    });
    let mut seen = Vec::new();
    let addr = loop {
        match rx.recv_timeout(WAIT) {
            Ok(line) => {
                if let Some(a) = line.strip_prefix(r#"anvil: listener "web" on "#) {
                    break a.parse::<std::net::SocketAddr>().unwrap();
                }
                seen.push(line);
            }
            Err(_) => {
                let _ = child.kill();
                panic!("anvil did not start a listener: {seen:?}");
            }
        }
    };
    let result = async {
        let mut c = tls_connect(addr, ca.client_config(&[]), "web.test").await?;
        let req = "GET / HTTP/1.1\r\nHost: web.test\r\n\r\n";
        c.stream.write_all(req.as_bytes()).await?;
        Ok::<_, std::io::Error>(read_response(&mut c, false).await)
    }
    .await;
    let _ = child.kill();
    let _ = child.wait();
    let resp = result.unwrap().expect("a response");
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    assert!(!seen.iter().any(|l| l.contains("plan 1c")), "{seen:?}");
    assert!(
        seen.iter()
            .any(|l| l.contains("warning") && l.contains(".DS_Store")),
        "{seen:?}"
    );
}

/// Regression caught: closing with unread client bytes and no half-close/drain. The kernel
/// then answers with a reset (`ConnectionReset` on the client's read) instead of a FIN, and
/// can destroy the response in flight. The test asserts how the connection ends, not just
/// that the 403 arrived: a clean EOF, and the client's late write still accepted.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lingering_close_delivers_response_with_unread_body() {
    use tokio::io::AsyncReadExt;
    const BODY: usize = 64 * 1024;
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", LOCAL_RULES)).await;
    let mut c = anvil.connect().await;
    let head =
        format!("POST /admin HTTP/1.1\r\nHost: example.test\r\nContent-Length: {BODY}\r\n\r\n");
    c.stream.write_all(head.as_bytes()).await.unwrap();
    c.stream.write_all(&vec![b'x'; BODY]).await.unwrap();
    // The client now stops writing. The deny rule never reads the body.
    let mut got = Vec::new();
    let mut buf = [0u8; 1024];
    tokio::time::timeout(WAIT, async {
        while !got.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = c.stream.read(&mut buf).await.expect("read the 403 head");
            assert!(n > 0, "EOF before the 403");
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("403 head");
    let text = String::from_utf8_lossy(&got).into_owned();
    assert!(text.starts_with("HTTP/1.1 403"), "{text}");
    // The server is draining, not reset: a further small write is accepted...
    c.stream.write_all(b"late").await.expect("late write");
    // ...and the stream ends in a clean EOF, not ConnectionReset.
    let end = tokio::time::timeout(WAIT, c.stream.read(&mut buf))
        .await
        .expect("the server must half-close");
    assert!(
        matches!(end, Ok(0)),
        "stream must end in clean EOF: {end:?}"
    );
}

/// Regression caught: the minimum rate is never checked (the 10 bytes per second client
/// would be held until `body_timeout`, 30s, and get no 408).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_body_below_min_rate_408() {
    let up = upstream(|_| ok("hello")).await;
    let global = "[global.limits]\nbody_min_rate = 1024\nbody_rate_grace = \"1s\"\n";
    let anvil = start(&config(up.addr, "5s", global, "")).await;
    let std = std::net::TcpStream::connect(anvil.addr).unwrap();
    std.set_nonblocking(true).unwrap();
    let writer_half = tokio::net::TcpStream::from_std(std.try_clone().unwrap()).unwrap();
    let mut c = Reader::new(tokio::net::TcpStream::from_std(std).unwrap());
    let t = Instant::now();
    // Trickles 10 bytes per second against a body that promises 1000.
    let writer = tokio::spawn(async move {
        let mut w = writer_half;
        let head = b"POST / HTTP/1.1\r\nHost: example.test\r\nContent-Length: 1000\r\n\r\n";
        if w.write_all(head).await.is_err() {
            return;
        }
        while w.write_all(b"0123456789").await.is_ok() {
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let resp = read_response(&mut c, false).await.expect("a 408");
    writer.abort();
    assert_eq!(resp.status, 408);
    assert!(t.elapsed() < Duration::from_secs(3), "{:?}", t.elapsed());
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["status"], 408);
    assert_eq!(line["term"], "timeout");
}

/// Regression caught: a rate rule that cuts off a large upload at a normal rate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn large_body_at_normal_rate_completes() {
    const BODY: usize = 8 * 1024 * 1024;
    let up = upstream(|_| ok("done")).await;
    let global = "[global.limits]\nmax_body = 16777216\n";
    let anvil = start(&config(up.addr, "10s", global, "")).await;
    let mut c = anvil.connect().await;
    let head = format!("POST /up HTTP/1.1\r\nHost: example.test\r\nContent-Length: {BODY}\r\n\r\n");
    c.stream.write_all(head.as_bytes()).await.unwrap();
    let chunk = vec![b'x'; 64 * 1024];
    for _ in 0..BODY / chunk.len() {
        c.stream.write_all(&chunk).await.unwrap();
    }
    let resp = read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(up.seen()[0].body.len(), BODY);
}

/// Regression caught: every HTTP/1 head rejection logged `http/1.1`, even for an HTTP/1.0
/// request line. The version is read from the request line when it is complete; a head
/// with no readable version token keeps `http/1.1`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_head_logs_its_own_version() {
    let (_up, anvil) = simple().await;
    // No Host on HTTP/1.0 is accepted elsewhere; a bare LF is rejected at the head.
    let r = anvil
        .roundtrip("GET / HTTP/1.0\r\nHost: a\nX: y\r\n\r\n")
        .await;
    assert_eq!(r.status, 400);
    let r = anvil
        .roundtrip("GET / HTTP/1.1\r\nHost: a\nX: y\r\n\r\n")
        .await;
    assert_eq!(r.status, 400);
    let r = anvil.roundtrip("GET / HTTP/9.9\r\nHost: a\r\n\r\n").await;
    assert_eq!(r.status, 505);
    let lines = anvil.log.lines(3).await;
    let protos: Vec<_> = lines.iter().map(|l| l["proto"].as_str().unwrap()).collect();
    assert_eq!(protos, ["http/1.0", "http/1.1", "http/1.1"]);
}

/// A writer whose `write` never returns, like a stdout whose reader stopped reading.
struct StuckWriter;

impl std::io::Write for StuckWriter {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        loop {
            std::thread::park();
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Regression caught: a blocking log write inside the request path. With the old inline
/// write, the first two requests park both runtime workers (and the log mutex) forever, so
/// the 50 requests cannot finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn blocked_log_writer_does_not_stall_requests() {
    let up = upstream(|_| ok("hello")).await;
    let access = AccessLog::new(Box::new(StuckWriter));
    let anvil = start_with(&config(up.addr, "5s", "", ""), access, LogBuf::default()).await;
    // Plain threads and a std channel: if the runtime's workers were blocked, a tokio timer
    // could never fire, so the deadline must not depend on the runtime.
    let addr = anvil.addr;
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for _ in 0..50 {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(GET.as_bytes()).unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            while !got.ends_with(b"hello") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0, "closed before the response ended");
                got.extend_from_slice(&buf[..n]);
            }
            assert!(got.starts_with(b"HTTP/1.1 200"));
        }
        let _ = done.send(());
    });
    finished
        .recv_timeout(Duration::from_secs(5))
        .expect("50 requests must finish while the log writer is stuck");
}

/// A writer that blocks every write until `release` is dropped, then records lines.
struct GatedWriter {
    gate: std::sync::mpsc::Receiver<()>,
    sink: LogBuf,
    /// Told once the first write has started (and is now held at the gate).
    started: std::sync::mpsc::Sender<()>,
}

impl std::io::Write for GatedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        let _ = self.started.send(());
        let _ = self.gate.recv();
        self.sink.write(data)
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn gated_log(
    queue: usize,
) -> (
    AccessLog,
    std::sync::mpsc::Sender<()>,
    std::sync::mpsc::Receiver<()>,
    LogBuf,
) {
    let (release, gate) = std::sync::mpsc::channel::<()>();
    let (started, started_rx) = std::sync::mpsc::channel::<()>();
    let sink = LogBuf::default();
    let access = AccessLog::with_reporter(
        Box::new(GatedWriter {
            gate,
            sink: sink.clone(),
            started,
        }),
        queue,
        Duration::from_millis(20),
        Box::new(|_| {}),
    );
    (access, release, started_rx, sink)
}

/// Regression caught: an unbounded or blocking queue (requests would stall once it fills),
/// a drop that is not counted (lines would vanish silently), or a drop that is not reported
/// while the writer is stuck (the warning must come from the reporter thread, not the writer
/// and not the request path).
/// Deterministic: line 1 is held by the writer, 2 sit in the queue, so lines 4..=10 drop.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn full_log_queue_drops_and_counts() {
    let up = upstream(|_| ok("hello")).await;
    let (access, release, started, sink) = gated_log(2);
    let anvil = start_with(&config(up.addr, "5s", "", ""), access, LogBuf::default()).await;
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
    started
        .recv_timeout(WAIT)
        .expect("the writer takes the first line");
    for _ in 0..9 {
        assert_eq!(anvil.roundtrip(GET).await.status, 200);
    }
    // A line may be recorded just after its response, so wait for the count to settle.
    let deadline = Instant::now() + WAIT;
    while anvil.access.dropped_for_tests() < 7 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert_eq!(anvil.access.dropped_for_tests(), 7);
    // The reporter thread reports even though the writer is stuck.
    while anvil.access.reported_for_tests() < 1 && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        anvil.access.reported_for_tests() >= 1,
        "a drop must be reported while the writer is blocked"
    );
    drop(release);
    anvil.access.flush_for_tests();
    assert_eq!(sink.text().lines().count(), 3);
    // Shutdown reports the rest.
    assert!(anvil.access.shutdown(WAIT));
    assert_eq!(anvil.access.reported_for_tests(), 7);
}

/// Regression caught: lines still queued are lost when the process shuts down (the writer
/// thread is never drained or joined).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_writes_every_queued_line() {
    let up = upstream(|_| ok("hello")).await;
    let (access, release, started, sink) = gated_log(100);
    let anvil = start_with(&config(up.addr, "5s", "", ""), access, LogBuf::default()).await;
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
    started.recv_timeout(WAIT).unwrap();
    for _ in 0..7 {
        assert_eq!(anvil.roundtrip(GET).await.status, 200);
    }
    std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(200));
        drop(release);
    });
    let access = anvil.access.clone();
    let finished = tokio::task::spawn_blocking(move || access.shutdown(WAIT))
        .await
        .unwrap();
    assert!(finished, "the writer must finish once released");
    assert_eq!(sink.text().lines().count(), 8);
}

/// Regression caught: shutdown waits forever on a stuck stdout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shutdown_is_bounded_when_writer_is_stuck() {
    let access = AccessLog::new(Box::new(StuckWriter));
    let up = upstream(|_| ok("hello")).await;
    let anvil = start_with(&config(up.addr, "5s", "", ""), access, LogBuf::default()).await;
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
    let t = Instant::now();
    let a = anvil.access.clone();
    let finished = tokio::task::spawn_blocking(move || a.shutdown(Duration::from_millis(300)))
        .await
        .unwrap();
    assert!(!finished);
    assert!(t.elapsed() < Duration::from_secs(3));
}

/// Regression caught: the permit is taken before accept (a third connection waits in the
/// backlog instead of being closed), or the cap is not enforced at all.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_connections_refuses_extra() {
    let up = upstream(|_| ok("hello")).await;
    let global = "[global.limits]\nmax_connections = 2\n";
    let anvil = start(&config(up.addr, "5s", global, "")).await;
    let mut a = anvil.connect().await;
    let mut b = anvil.connect().await;
    for c in [&mut a, &mut b] {
        c.stream.write_all(GET.as_bytes()).await.unwrap();
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
    let mut third = anvil.connect().await;
    let _ = third.stream.write_all(GET.as_bytes()).await;
    assert!(third.closed().await, "third connection: EOF with no bytes");
    // The two open connections are still served.
    a.stream.write_all(GET.as_bytes()).await.unwrap();
    assert_eq!(read_response(&mut a, false).await.unwrap().status, 200);
    drop(b);
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(anvil.roundtrip(GET).await.status, 200);
}

/// A TLS upstream (self-signed chain via `Ca`) behind anvil: the request Host becomes the
/// SNI, `verify = false` accepts the certificate, and the origin sees the client's Host.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_upstream_gets_request_host_as_sni() {
    use std::sync::{Arc, Mutex};
    use tokio::io::AsyncReadExt;
    let certs = tempfile::tempdir().unwrap();
    Ca::new().write_leaf(certs.path(), "up", &["example.test"]);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls(certs.path(), None));
    let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    type Seen = Vec<(Option<String>, String)>;
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let s2 = seen.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let (acceptor, s2) = (acceptor.clone(), s2.clone());
            tokio::spawn(async move {
                let mut tls = acceptor.accept(s).await.unwrap();
                let sni = tls.get_ref().1.server_name().map(str::to_owned);
                let mut buf = vec![0u8; 4096];
                let n = tls.read(&mut buf).await.unwrap();
                let head = String::from_utf8_lossy(&buf[..n]).into_owned();
                s2.lock()
                    .unwrap()
                    .push((sni, header(&head, "host").unwrap()));
                tls.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 5\r\n\r\nhello")
                    .await
                    .unwrap();
                tls.flush().await.unwrap();
            });
        }
    });
    let cfg = format!(
        "[upstreams.app]\nservers = [\"{addr}\"]\n[upstreams.app.tls]\nverify = false\n\n\
         [sites.app]\nupstream = \"app\"\n\n\
         [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n"
    );
    let anvil = start(&cfg).await;
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"hello");
    assert_eq!(
        *seen.lock().unwrap(),
        vec![(Some("example.test".to_string()), "example.test".to_string())]
    );
}

/// Regression caught: a server the active check has marked down is still dialed, or the
/// all-down case answers 502 (a connect attempt) instead of an immediate 503 `no_server`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn all_servers_down_503_no_server() {
    let up = upstream(|_| {
        vec![Step::Write(
            b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )]
    })
    .await;
    // fall = 1 and a long interval: the first check marks the only server down.
    let cfg = format!(
        r#"
[upstreams.app]
servers = ["{}"]
health = {{ path = "/h", interval = "1h", fall = 1 }}

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"
"#,
        up.addr
    );
    let anvil = start(&cfg).await;
    // Wait for the first check to land.
    let deadline = Instant::now() + Duration::from_secs(5);
    while up.seen().is_empty() && Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(100)).await;
    let before = up.seen().len();
    let t = Instant::now();
    let resp = anvil.roundtrip(GET).await;
    assert_eq!(resp.status, 503);
    assert!(
        t.elapsed() < Duration::from_millis(100),
        "{:?}",
        t.elapsed()
    );
    assert_eq!(up.seen().len(), before, "a down server was dialed");
    let line = &anvil.log.lines(1).await[0];
    assert_eq!(line["outcome"], "error");
    assert_eq!(line["term"], "no_server");
    assert_eq!(line["status"], 503);
}

// One client's share of an upstream (`max_requests_per_client`).

/// The client addresses the share tests name in `X-Real`.
const A: &str = "198.51.100.1";
const B: &str = "198.51.100.2";

/// What holds the share upstream's answers back: each opens one kind of stalled request.
struct Gates {
    /// `/hold`: a small 200 once open.
    hold: tokio::sync::watch::Sender<bool>,
    /// `/big`: a 200 with an 8 MiB body once open.
    big: tokio::sync::watch::Sender<bool>,
    /// `/ws1`: a 101, then the upstream closes the tunnel once open.
    ws: tokio::sync::watch::Sender<bool>,
    /// `/ws2`: a 101 that the upstream keeps open while this lives.
    _ws2: tokio::sync::watch::Sender<bool>,
}

const BIG: usize = 8 << 20;

/// An upstream whose `/hold`, `/big` and `/ws*` requests stall on `Gates`; anything else
/// is answered at once.
async fn share_upstream() -> (Upstream, Gates) {
    let (hold, hold_rx) = tokio::sync::watch::channel(false);
    let (big, big_rx) = tokio::sync::watch::channel(false);
    let (ws, ws_rx) = tokio::sync::watch::channel(false);
    let (ws2, ws2_rx) = tokio::sync::watch::channel(false);
    let switch = b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                   Upgrade: websocket\r\n\r\n";
    let up = upstream(move |req| {
        let line = req.request_line();
        if line.starts_with("GET /hold ") {
            let mut s = vec![Step::Until(hold_rx.clone())];
            s.extend(ok("held"));
            s
        } else if line.starts_with("GET /big ") {
            let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {BIG}\r\n\r\n");
            vec![
                Step::Until(big_rx.clone()),
                Step::Write(head.into_bytes()),
                Step::Write(vec![b'x'; BIG]),
            ]
        } else if line.starts_with("GET /ws1 ") {
            vec![
                Step::Write(switch.to_vec()),
                Step::Until(ws_rx.clone()),
                Step::Close,
            ]
        } else if line.starts_with("GET /ws2 ") {
            vec![Step::Write(switch.to_vec()), Step::Until(ws2_rx.clone())]
        } else {
            ok("hello")
        }
    })
    .await;
    (
        up,
        Gates {
            hold,
            big,
            ws,
            _ws2: ws2,
        },
    )
}

/// `[lists]`, `[trusted_proxies]` and the rule that make `X-Real` name the client when
/// the peer is loopback, and upstream `app` with 8 connections and a share of 2.
fn share_config(up: std::net::SocketAddr, dir: &tempfile::TempDir) -> String {
    let global = trusted_loopback(dir);
    let rule = "[[listeners.rules]]\nmatch = { src_ip = \"@proxies\" }\n\
                then = [{ set_real_ip = \"proxies\" }]\n";
    config(up, "30s", &global, rule).replace(
        "timeout = \"30s\"",
        "timeout = \"30s\"\nmax_connections = 8\nmax_requests_per_client = 2",
    )
}

/// A GET of `path` from `client` (no `X-Real` when `client` is empty).
fn get_as(path: &str, client: &str) -> String {
    let real = if client.is_empty() {
        String::new()
    } else {
        format!("X-Real: {client}\r\n")
    };
    format!("GET {path} HTTP/1.1\r\nHost: example.test\r\n{real}\r\n")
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

/// Sends `req` until it is answered 200, refused (503) meanwhile, for at most `WAIT`.
async fn served_within_wait(anvil: &Anvil, req: &str) {
    let deadline = Instant::now() + WAIT;
    loop {
        let status = anvil.roundtrip(req).await.status;
        if status == 200 {
            return;
        }
        assert_eq!(status, 503);
        assert!(Instant::now() < deadline, "the share never came back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Regression caught: one client's slow requests take every connection of an upstream and
/// everyone else gets 502. Proved by removing the slot from `send_upstream`: the third
/// request is sent upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h1_client_over_its_upstream_share_is_refused() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&share_config(up.addr, &dir)).await;
    let mut a1 = send_held(&anvil, &get_as("/hold", A)).await;
    let mut a2 = send_held(&anvil, &get_as("/hold", A)).await;
    wait_seen(&up, 2).await;
    let refused = anvil.roundtrip(&get_as("/hold", A)).await;
    assert_eq!(refused.status, 503);
    assert!(refused.header("retry-after").is_none(), "{}", refused.head);
    let line = line_with_term(&anvil, "upstream_client_limit").await;
    assert_eq!(line["status"], 503);
    assert_eq!(line["outcome"], "error");
    assert_eq!(line["client_ip"], A);
    assert_eq!(anvil.roundtrip(&get_as("/", B)).await.status, 200);
    assert_eq!(up.seen().len(), 3, "the refused request was sent upstream");
    gates.hold.send(true).unwrap();
    for c in [&mut a1, &mut a2] {
        let r = read_response(c, false).await.unwrap();
        assert_eq!((r.status, r.body.as_slice()), (200, b"held".as_slice()));
    }
}

/// An HTTPS listener with h2 in front of `cfg`'s upstream; the client config to reach it.
async fn start_h2_share(cfg: &str, dir: &tempfile::TempDir) -> (Anvil, Ca) {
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

/// Sends an h2 GET of `path` from `client`; the response future.
async fn h2_send(
    send: &h2::client::SendRequest<bytes::Bytes>,
    path: &str,
    client: &str,
) -> h2::client::ResponseFuture {
    let req = http::Request::get(format!("https://a.test{path}"))
        .header("x-real", client)
        .body(())
        .unwrap();
    let mut send = send.clone().ready().await.unwrap();
    send.send_request(req, true).unwrap().0
}

/// Status and body of an h2 response.
async fn h2_read(resp: h2::client::ResponseFuture) -> (u16, Vec<u8>) {
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    let (parts, mut body) = resp.into_parts();
    let mut data = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    (parts.status.as_u16(), data)
}

/// Regression caught: the share counts connections rather than requests, so one HTTP/2
/// connection with many streams holds the whole upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_streams_count_against_the_upstream_share() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let (anvil, ca) = start_h2_share(&share_config(up.addr, &dir), &dir).await;
    let c = tls_connect(anvil.addr, ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    tokio::spawn(conn);
    let s1 = h2_send(&send, "/hold", A).await;
    let s2 = h2_send(&send, "/hold", A).await;
    wait_seen(&up, 2).await;
    let (status, _) = h2_read(h2_send(&send, "/hold", A).await).await;
    assert_eq!(status, 503);
    let line = line_with_term(&anvil, "upstream_client_limit").await;
    assert_eq!(line["status"], 503);
    assert_eq!(
        h2_read(h2_send(&send, "/", B).await).await,
        (200, b"hello".to_vec())
    );
    assert_eq!(up.seen().len(), 3, "the refused stream was sent upstream");
    gates.hold.send(true).unwrap();
    assert_eq!(h2_read(s1).await, (200, b"held".to_vec()));
    assert_eq!(h2_read(s2).await, (200, b"held".to_vec()));
}

/// Holds one `/hold` from `A`: sends it, and while the share refuses it (a slot is still
/// on its way back) sends it again, for at most `WAIT`. The connection is left unread.
async fn hold_one(anvil: &Anvil, up: &Upstream) -> Reader {
    let deadline = Instant::now() + WAIT;
    loop {
        let seen = up.seen().len();
        let mut c = send_held(anvil, &get_as("/hold", A)).await;
        let held = tokio::select! {
            _ = wait_seen(up, seen + 1) => true,
            head = c.read_head() => {
                let head = head.expect("anvil closed the connection");
                assert!(head.starts_with("HTTP/1.1 503 "), "{head}");
                false
            }
        };
        if held {
            return c;
        }
        assert!(Instant::now() < deadline, "the share never came back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Proves both of `A`'s slots are back: two held requests are accepted at once and a
/// third is refused. `/hold` must have no request waiting on it; it is closed for the
/// check, then opened and the two answers read.
async fn both_slots_back(anvil: &Anvil, up: &Upstream, hold: &tokio::sync::watch::Sender<bool>) {
    hold.send_replace(false);
    let mut h1 = hold_one(anvil, up).await;
    let mut h2 = hold_one(anvil, up).await;
    assert_eq!(anvil.roundtrip(&get_as("/", A)).await.status, 503);
    hold.send_replace(true);
    for c in [&mut h1, &mut h2] {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
}

/// Regression caught: a slot is given back only on some paths, so a client that was ever
/// at its share stays refused (or has fewer slots than its share). Covers answers read in
/// full and a client that leaves in the middle of a body, while the slot is in the body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_share_returns_when_the_response_ends() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&share_config(up.addr, &dir)).await;
    // The answers end.
    let mut a1 = send_held(&anvil, &get_as("/hold", A)).await;
    let mut a2 = send_held(&anvil, &get_as("/hold", A)).await;
    wait_seen(&up, 2).await;
    assert_eq!(anvil.roundtrip(&get_as("/", A)).await.status, 503);
    gates.hold.send(true).unwrap();
    for c in [&mut a1, &mut a2] {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
    both_slots_back(&anvil, &up, &gates.hold).await;

    // The client leaves in the middle of the body.
    let seen = up.seen().len();
    let mut b1 = send_held(&anvil, &get_as("/big", A)).await;
    let mut b2 = send_held(&anvil, &get_as("/big", A)).await;
    wait_seen(&up, seen + 2).await;
    gates.big.send(true).unwrap();
    for b in [&mut b1, &mut b2] {
        let head = tokio::time::timeout(WAIT, b.read_head())
            .await
            .unwrap()
            .unwrap();
        assert!(head.starts_with("HTTP/1.1 200 "), "{head}");
        assert!(b.read_exact(64 << 10).await.is_some());
    }
    // Part way through the bodies, both slots are still held.
    assert_eq!(anvil.roundtrip(&get_as("/", A)).await.status, 503);
    drop((b1, b2));
    both_slots_back(&anvil, &up, &gates.hold).await;
}

/// Sends an h2 GET of `/hold` from `A` and holds it, sending it again while the share
/// refuses it, for at most `WAIT`. The response future and the stream's send half.
async fn h2_hold_one(
    send: &h2::client::SendRequest<bytes::Bytes>,
    up: &Upstream,
) -> (h2::client::ResponseFuture, h2::SendStream<bytes::Bytes>) {
    let deadline = Instant::now() + WAIT;
    loop {
        let seen = up.seen().len();
        let req = http::Request::get("https://a.test/hold")
            .header("x-real", A)
            .body(())
            .unwrap();
        let mut ready = send.clone().ready().await.unwrap();
        let (mut resp, stream) = ready.send_request(req, true).unwrap();
        let held = tokio::select! {
            _ = wait_seen(up, seen + 1) => true,
            r = &mut resp => {
                assert_eq!(r.unwrap().status(), 503);
                false
            }
        };
        if held {
            return (resp, stream);
        }
        assert!(Instant::now() < deadline, "the share never came back");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Regression caught: an HTTP/2 stream reset by the client keeps its slot, so a client
/// that cancels requests loses its share for good.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_reset_stream_returns_its_upstream_share() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let (anvil, ca) = start_h2_share(&share_config(up.addr, &dir), &dir).await;
    let c = tls_connect(anvil.addr, ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    tokio::spawn(conn);
    let (r1, mut t1) = h2_hold_one(&send, &up).await;
    let (r2, mut t2) = h2_hold_one(&send, &up).await;
    let (status, _) = h2_read(h2_send(&send, "/", A).await).await;
    assert_eq!(status, 503);
    // The client cancels both; `/hold` stays closed, so only the resets can free them.
    t1.send_reset(h2::Reason::CANCEL);
    t2.send_reset(h2::Reason::CANCEL);
    drop((r1, r2, t1, t2));
    let (r1, _t1) = h2_hold_one(&send, &up).await;
    let (r2, _t2) = h2_hold_one(&send, &up).await;
    let (status, _) = h2_read(h2_send(&send, "/", A).await).await;
    assert_eq!(status, 503);
    gates.hold.send(true).unwrap();
    assert_eq!(h2_read(r1).await, (200, b"held".to_vec()));
    assert_eq!(h2_read(r2).await, (200, b"held".to_vec()));
}

/// Regression caught: a tunnel gives its slot back when the 101 is relayed, so a client
/// can hold every upstream connection with WebSockets. Proved by leaving the slot in the
/// response body, which is dropped when the tunnel starts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upgrade_holds_its_upstream_share() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&share_config(up.addr, &dir)).await;
    let upgrade = |path: &str| {
        format!(
            "GET {path} HTTP/1.1\r\nHost: example.test\r\nX-Real: {A}\r\n\
             Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n"
        )
    };
    let mut t1 = send_held(&anvil, &upgrade("/ws1")).await;
    let mut t2 = send_held(&anvil, &upgrade("/ws2")).await;
    for t in [&mut t1, &mut t2] {
        let head = tokio::time::timeout(WAIT, t.read_head())
            .await
            .unwrap()
            .unwrap();
        assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    }
    // Both tunnels are open: the share is held.
    assert_eq!(anvil.roundtrip(&get_as("/", A)).await.status, 503);
    assert_eq!(anvil.roundtrip(&get_as("/", B)).await.status, 200);
    // The upstream closes the first tunnel; its client closes too.
    gates.ws.send(true).unwrap();
    assert!(t1.closed().await, "the first tunnel did not close");
    drop(t1);
    served_within_wait(&anvil, &get_as("/", A)).await;
    drop(t2);
}

/// Regression caught: a balancer in `[trusted_proxies]` that sends no real address has
/// every client behind it counted as one, so it is refused at the share.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_peer_without_a_real_address_takes_no_slot() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&share_config(up.addr, &dir)).await;
    let mut held = Vec::new();
    for _ in 0..3 {
        held.push(send_held(&anvil, &get_as("/hold", "")).await);
    }
    wait_seen(&up, 3).await;
    gates.hold.send(true).unwrap();
    for c in &mut held {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
}

/// Regression caught: a client behind a trusted proxy that passes the client's own header
/// through sends a list (or garbage), `set_real_ip` keeps the peer address, and the request
/// was exempt as one from a proxy that named no client: it took no slot at all. Such
/// requests share the peer's slots; a trusted peer's request with no header takes none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trusted_peer_with_an_unusable_real_address_takes_a_slot() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&share_config(up.addr, &dir)).await;
    let list = format!("{A}, {B}");
    let mut m1 = send_held(&anvil, &get_as("/hold", &list)).await;
    let mut m2 = send_held(&anvil, &get_as("/hold", &list)).await;
    wait_seen(&up, 2).await;
    let refused = anvil.roundtrip(&get_as("/", &list)).await;
    assert_eq!(refused.status, 503);
    let line = line_with_term(&anvil, "upstream_client_limit").await;
    assert_eq!(line["client_ip"], "127.0.0.1");
    let mut none = send_held(&anvil, &get_as("/hold", "")).await;
    wait_seen(&up, 3).await;
    gates.hold.send(true).unwrap();
    for c in [&mut m1, &mut m2, &mut none] {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
}

/// Regression caught: each IPv6 address is its own client, so a host with a /64 has
/// billions of shares.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ipv6_clients_in_one_64_share_a_slot_pool() {
    let (up, gates) = share_upstream().await;
    let dir = tempfile::tempdir().unwrap();
    let anvil = start(&share_config(up.addr, &dir)).await;
    let mut a1 = send_held(&anvil, &get_as("/hold", "2001:db8:0:1::1")).await;
    let mut a2 = send_held(&anvil, &get_as("/hold", "2001:db8:0:1::1")).await;
    wait_seen(&up, 2).await;
    let same_64 = anvil.roundtrip(&get_as("/", "2001:db8:0:1::2")).await;
    assert_eq!(same_64.status, 503);
    let other_64 = anvil.roundtrip(&get_as("/", "2001:db8:0:2::1")).await;
    assert_eq!(other_64.status, 200);
    gates.hold.send(true).unwrap();
    for c in [&mut a1, &mut a2] {
        assert_eq!(read_response(c, false).await.unwrap().status, 200);
    }
}

/// Pins the two bounds on an upstream answer's head. 100 header fields are relayed and
/// 101 are a 502: that count is hyper's default, which `anvil-proxy` leaves unstated
/// because stating it costs a heap allocation per response, so a hyper upgrade that moves
/// it fails here. A head that fits the 417792-byte read buffer (`MAX_ANSWER_HEAD_BUFFER`
/// in `anvil-proxy`'s `pool_client`) is relayed and one of twice that is a 502. (The
/// client gives up once the buffer is full without the head's end, and one read adds at
/// most as much again, so the exact byte in between depends on read sizes.) Regression
/// caught: a dependency update or an edit changes either bound unnoticed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_answer_head_bounds() {
    const MAX_FIELDS: usize = 100;
    const MAX_HEAD: usize = 8192 + 4096 * 100;
    let up = upstream(|req| {
        // `Content-Length` is one of the fields.
        let (fields, each) = match req.request_line() {
            "GET /fields-at HTTP/1.1" => (MAX_FIELDS - 1, 1),
            "GET /fields-over HTTP/1.1" => (MAX_FIELDS, 1),
            "GET /bytes-under HTTP/1.1" => (50, MAX_HEAD / 50 - 200),
            _ => (50, 2 * MAX_HEAD / 50 + 200),
        };
        let mut out = String::from("HTTP/1.1 200 OK\r\n");
        for i in 0..fields {
            out.push_str(&format!("X-Pad-{i}: {}\r\n", "p".repeat(each)));
        }
        out.push_str("Content-Length: 2\r\n\r\nok");
        vec![Step::Write(out.into_bytes())]
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;

    for (path, status) in [
        ("/fields-at", 200),
        ("/fields-over", 502),
        ("/bytes-under", 200),
        ("/bytes-over", 502),
    ] {
        let r = anvil
            .roundtrip(&format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n"))
            .await;
        assert_eq!(r.status, status, "{path}: {} head bytes", r.head.len());
        if status == 200 {
            assert_eq!(r.body, b"ok", "{path}");
        }
    }
    let lines = anvil.log.lines(4).await;
    assert_eq!(lines.len(), 4, "{lines:?}");
    for line in [&lines[1], &lines[3]] {
        assert_eq!(line["term"], "upstream_abort", "{line}");
    }
}
