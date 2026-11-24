//! End-to-end request smuggling regression suite: raw bytes over TCP to a live anvil in
//! front of a recording upstream. Every rejection must close the connection and leave the
//! upstream with zero requests.

mod common;

use common::*;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const H: &str = "Host: a.example\r\n";

/// Reads the single rejection response on `c`: status, empty body, `Content-Length: 0`,
/// `Connection: close`, then EOF with no extra bytes.
async fn expect_rejection(c: &mut Reader, status: u16, what: &str) {
    let resp = read_response(c, false).await.expect("a response");
    assert_eq!(resp.status, status, "{what}: {}", resp.head);
    assert!(resp.body.is_empty());
    assert_eq!(resp.header("content-length").as_deref(), Some("0"));
    assert_eq!(resp.header("connection").as_deref(), Some("close"));
    assert!(
        c.closed().await,
        "{what}: connection must close with no extra bytes"
    );
}

/// Sends `raw` on a fresh connection, expects exactly one rejection with `status`, EOF, and
/// zero upstream heads (the upstream here logs a request as soon as its head arrives).
async fn assert_rejected(raw: &[u8], status: u16, limits: &str) {
    let up = upstream_with(false, |_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", limits, "")).await;
    let mut c = anvil.connect().await;
    c.stream.write_all(raw).await.unwrap();
    expect_rejection(&mut c, status, &String::from_utf8_lossy(raw)).await;
    up.settle().await;
    assert!(up.seen().is_empty(), "upstream saw {:?}", up.seen());
}

fn post(extra: &str) -> Vec<u8> {
    format!("POST / HTTP/1.1\r\n{H}{extra}\r\n").into_bytes()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn framing_and_syntax_rejections_400() {
    let cases: Vec<(&str, Vec<u8>)> = vec![
        (
            "cl_then_te",
            post("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n"),
        ),
        (
            "te_then_cl",
            post("Transfer-Encoding: chunked\r\nContent-Length: 3\r\n"),
        ),
        (
            "dup_identical_cl",
            post("Content-Length: 3\r\nContent-Length: 3\r\n"),
        ),
        (
            "dup_different_cl",
            post("Content-Length: 3\r\nContent-Length: 4\r\n"),
        ),
        ("empty_cl", post("Content-Length:\r\n")),
        ("cl_plus", post("Content-Length: +1\r\n")),
        ("cl_list", post("Content-Length: 1, 1\r\n")),
        (
            "cl_20_digits",
            post("Content-Length: 10000000000000000000\r\n"),
        ),
        (
            "te_twice",
            post("Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"),
        ),
        ("bare_lf", b"GET / HTTP/1.1\nHost: a.example\n\n".to_vec()),
        (
            "bare_lf_in_head",
            b"GET / HTTP/1.1\r\nHost: a.example\n\r\n".to_vec(),
        ),
        ("bare_cr_in_value", post("X-A: a\rb\r\n")),
        ("obs_fold", post("X-A: a\r\n b\r\n")),
        ("nul_in_value", post("X-A: a\0b\r\n")),
        ("space_before_colon", post("X-A : b\r\n")),
        (
            "dup_host",
            b"GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n".to_vec(),
        ),
        ("no_host_11", b"GET / HTTP/1.1\r\n\r\n".to_vec()),
        ("no_host_10", b"GET / HTTP/1.0\r\n\r\n".to_vec()),
        (
            "absolute_form",
            b"GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec(),
        ),
        (
            "te_on_http10",
            b"POST / HTTP/1.0\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n".to_vec(),
        ),
        (
            "leading_crlf",
            b"\r\nGET / HTTP/1.1\r\nHost: a.example\r\n\r\n".to_vec(),
        ),
    ];
    for (name, raw) in cases {
        eprintln!("case {name}");
        assert_rejected(&raw, 400, "").await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unsupported_transfer_coding_and_method_501() {
    assert_rejected(&post("Transfer-Encoding: chunked, gzip\r\n"), 501, "").await;
    assert_rejected(&post("Transfer-Encoding: gzip, chunked\r\n"), 501, "").await;
    assert_rejected(
        b"CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n",
        501,
        "",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http2_preface_505() {
    assert_rejected(b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n", 505, "").await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn expect_other_417() {
    assert_rejected(&post("Expect: foo\r\n"), 417, "").await;
    assert_rejected(
        &post("Expect: 100-continue\r\nExpect: 100-continue\r\n"),
        417,
        "",
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_too_large_or_too_many_431() {
    let limits = "[global.limits]\nmax_header_bytes = 1024\n";
    let big = format!("GET / HTTP/1.1\r\n{H}X-A: {}\r\n\r\n", "a".repeat(2000));
    assert_rejected(big.as_bytes(), 431, limits).await;
    // No terminator within the limit.
    let unterminated = format!("GET / HTTP/1.1\r\n{H}X-A: {}\r\n", "a".repeat(2000));
    assert_rejected(unterminated.as_bytes(), 431, limits).await;
    let limits = "[global.limits]\nmax_headers = 3\n";
    assert_rejected(
        b"GET / HTTP/1.1\r\nHost: a.example\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n",
        431,
        limits,
    )
    .await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn body_over_max_body_413() {
    let limits = "[global.limits]\nmax_body = 10\n";
    assert_rejected(&post("Content-Length: 11\r\n"), 413, limits).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunk_extension_400() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(&post("Transfer-Encoding: chunked\r\n"))
        .await
        .unwrap();
    c.stream
        .write_all(b"5;ext=1\r\nhello\r\n0\r\n\r\n")
        .await
        .unwrap();
    expect_rejection(&mut c, 400, "chunk_extension_400").await;
    up.settle().await;
    // The head may legitimately reach the upstream (the body pump runs concurrently with
    // the head write); observed here: anvil rejects before it ever connects, so the upstream
    // sees nothing. Either way the request must never complete there: if it started, it
    // must have been cut off.
    assert!(up.seen().is_empty(), "upstream saw {:?}", up.seen());
    assert_eq!(up.aborted(), 0, "anvil rejects before connecting upstream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn trailer_400() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(&post("Transfer-Encoding: chunked\r\n"))
        .await
        .unwrap();
    c.stream
        .write_all(b"5\r\nhello\r\n0\r\nX-Trailer: 1\r\n\r\n")
        .await
        .unwrap();
    expect_rejection(&mut c, 400, "trailer_400").await;
    up.settle().await;
    // The head may legitimately reach the upstream (the body pump runs concurrently with
    // the head write); observed here: anvil rejects before it ever connects, so the upstream
    // sees nothing. Either way the request must never complete there: if it started, it
    // must have been cut off.
    assert!(up.seen().is_empty(), "upstream saw {:?}", up.seen());
    assert_eq!(up.aborted(), 0, "anvil rejects before connecting upstream");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rejected_request_stops_the_connection() {
    let up = upstream_with(false, |_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    let mut raw = post("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n");
    raw.extend_from_slice(b"GET /smuggled HTTP/1.1\r\nHost: a.example\r\n\r\n");
    c.stream.write_all(&raw).await.unwrap();
    expect_rejection(&mut c, 400, "pipelined after reject").await;
    up.settle().await;
    assert!(up.seen().is_empty(), "upstream saw {:?}", up.seen());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cl_body_containing_a_request_is_body() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let inner = "GET /smuggled HTTP/1.1\r\nHost: a.example\r\n\r\n";
    let raw = format!(
        "POST /outer HTTP/1.1\r\n{H}Content-Length: {}\r\n\r\n{inner}",
        inner.len()
    );
    let resp = anvil.roundtrip(&raw).await;
    assert_eq!(resp.status, 200);
    let seen = up.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].request_line(), "POST /outer HTTP/1.1");
    assert_eq!(seen[0].body, inner.as_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn chunked_body_containing_a_request_is_body() {
    let up = upstream(|_| ok("hello")).await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let inner = "GET /smuggled HTTP/1.1\r\nHost: a.example\r\n\r\n";
    let raw = format!(
        "POST /outer HTTP/1.1\r\n{H}Transfer-Encoding: chunked\r\n\r\n{:x}\r\n{inner}\r\n0\r\n\r\n",
        inner.len()
    );
    let resp = anvil.roundtrip(&raw).await;
    assert_eq!(resp.status, 200);
    let seen = up.seen();
    assert_eq!(seen.len(), 1, "{seen:?}");
    assert_eq!(seen[0].request_line(), "POST /outer HTTP/1.1");
    assert_eq!(seen[0].body, inner.as_bytes());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_injection_via_template_blocked() {
    let up = upstream(|_| ok("hello")).await;
    let extra = r#"
[[sites.app.rules]]
then = [{ set_header = { name = "X-Orig-Path", value = "{path}" } }, { proxy = "app" }]
"#;
    let anvil = start(&config(up.addr, "5s", "", extra)).await;
    // Sanity: the template works for a clean path.
    let ok_resp = anvil
        .roundtrip("GET /clean HTTP/1.1\r\nHost: a.example\r\n\r\n")
        .await;
    assert_eq!(ok_resp.status, 200);
    assert_eq!(
        up.seen()[0].header("x-orig-path").as_deref(),
        Some("/clean")
    );

    let mut c = anvil.connect().await;
    c.stream
        .write_all(b"GET /a%0d%0aX-Injected:%201 HTTP/1.1\r\nHost: a.example\r\n\r\n")
        .await
        .unwrap();
    expect_rejection(&mut c, 400, "path injection").await;
    up.settle().await;
    assert_eq!(
        up.seen().len(),
        1,
        "only the clean request reached the upstream"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_response_splitting_blocked() {
    // Observed: hyper rejects a bare CR in an upstream header value as an invalid response,
    // so anvil answers 502 and none of the upstream's header bytes reach the client.
    let up = upstream(|_| {
        vec![Step::Write(
            b"HTTP/1.1 200 OK\r\nX-A: a\rSet-Cookie: pwned=1\r\nContent-Length: 0\r\n\r\n".to_vec(),
        )]
    })
    .await;
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    c.stream
        .write_all(b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n")
        .await
        .unwrap();
    let (bytes, eof) = c.read_until_close().await;
    assert!(eof, "connection must close");
    let text = String::from_utf8_lossy(&bytes).into_owned();
    assert!(text.starts_with("HTTP/1.1 502 "), "{text:?}");
    assert!(!text.contains("pwned"), "{text:?}");
    let lower = text.to_ascii_lowercase();
    assert!(!lower.contains("x-a"), "{text:?}");
    assert!(!lower.contains("set-cookie"), "{text:?}");
    for (i, b) in bytes.iter().enumerate() {
        if *b == b'\r' {
            assert_eq!(bytes.get(i + 1), Some(&b'\n'), "lone CR at {i}: {text:?}");
        }
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slowloris_head_408() {
    let up = upstream_with(false, |_| ok("hello")).await;
    let limits = "[global.limits]\nheader_timeout = \"1s\"\n";
    let anvil = start(&config(up.addr, "5s", limits, "")).await;
    let c = anvil.connect().await;
    // Trickle one byte every 500ms, ignoring write errors once the server has closed. The
    // timer must not reset per byte: the 408 arrives about 1s after the first byte.
    let (mut rd, mut wr) = c.stream.into_split();
    let start_at = std::time::Instant::now();
    let trickle = tokio::spawn(async move {
        for b in b"GET / HTTP/1.1\r\nHost: a.example\r\nX-A: b" {
            let _ = wr.write_all(&[*b]).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        wr
    });
    let mut buf = Vec::new();
    let _ = tokio::time::timeout(WAIT, async {
        use tokio::io::AsyncReadExt;
        let _ = rd.read_to_end(&mut buf).await;
    })
    .await;
    let elapsed = start_at.elapsed();
    let text = String::from_utf8_lossy(&buf).into_owned();
    assert!(text.starts_with("HTTP/1.1 408 "), "{text:?}");
    assert!(text.contains("Connection: close"), "{text:?}");
    assert!(
        elapsed >= Duration::from_millis(900) && elapsed < Duration::from_millis(1400),
        "408 after {elapsed:?}"
    );
    trickle.abort();
    up.settle().await;
    assert!(up.seen().is_empty());
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bare_lf_before_head_complete_400_at_once() {
    let up = upstream_with(false, |_| ok("hello")).await;
    // Default header_timeout is 5s; the answer must not wait for a terminator.
    let anvil = start(&config(up.addr, "5s", "", "")).await;
    let mut c = anvil.connect().await;
    let t = std::time::Instant::now();
    c.stream.write_all(b"GET / HTTP/1.1\nHo").await.unwrap();
    expect_rejection(&mut c, 400, "bare lf").await;
    assert!(
        t.elapsed() < Duration::from_secs(1),
        "took {:?}",
        t.elapsed()
    );
    up.settle().await;
    assert!(up.seen().is_empty());
}
