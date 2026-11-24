use anvil_h1::{BodyFraming, HeadError, HeadLimits, RequestHead, parse_head};

fn limits() -> HeadLimits {
    HeadLimits {
        max_header_bytes: 16384,
        max_headers: 100,
        max_body: 10_485_760,
    }
}

fn ok(raw: &str) -> (RequestHead, usize) {
    match parse_head(raw.as_bytes(), &limits()) {
        Ok(v) => v,
        Err(e) => panic!("expected ok for {raw:?}, got {e:?}"),
    }
}

fn status_bytes(raw: &[u8], l: &HeadLimits) -> u16 {
    match parse_head(raw, l) {
        Err(HeadError::Reject(r)) => r.status.as_u16(),
        other => panic!("expected reject for {raw:?}, got {other:?}"),
    }
}

fn status(raw: &str) -> u16 {
    status_bytes(raw.as_bytes(), &limits())
}

const H: &str = "Host: a.example\r\n";

fn req(extra: &str) -> String {
    format!("POST / HTTP/1.1\r\n{H}{extra}\r\n")
}

#[test]
fn default_limits() {
    let d = HeadLimits::default();
    assert_eq!(
        (d.max_header_bytes, d.max_headers, d.max_body),
        (16384, 100, 10_485_760)
    );
}

#[test]
fn cl_then_te_400() {
    assert_eq!(
        status(&req("Content-Length: 3\r\nTransfer-Encoding: chunked\r\n")),
        400
    );
}

#[test]
fn te_then_cl_400() {
    assert_eq!(
        status(&req("Transfer-Encoding: chunked\r\nContent-Length: 3\r\n")),
        400
    );
}

#[test]
fn duplicate_identical_cl_400() {
    assert_eq!(
        status(&req("Content-Length: 3\r\nContent-Length: 3\r\n")),
        400
    );
}

#[test]
fn duplicate_different_cl_400() {
    assert_eq!(
        status(&req("Content-Length: 3\r\nContent-Length: 4\r\n")),
        400
    );
}

#[test]
fn empty_cl_400() {
    assert_eq!(status(&req("Content-Length:\r\n")), 400);
}

#[test]
fn bare_lf_400() {
    assert_eq!(status("GET / HTTP/1.1\nHost: a.example\n\n"), 400);
    assert_eq!(status("GET / HTTP/1.1\r\nHost: a.example\n\r\n"), 400);
}

#[test]
fn bare_cr_in_value_400() {
    assert_eq!(status(&req("X-A: a\rb\r\n")), 400);
}

#[test]
fn obs_fold_400() {
    assert_eq!(status(&req("X-A: a\r\n b\r\n")), 400);
}

#[test]
fn te_chunked_gzip_501() {
    assert_eq!(status(&req("Transfer-Encoding: chunked, gzip\r\n")), 501);
}

#[test]
fn te_gzip_chunked_501() {
    assert_eq!(status(&req("Transfer-Encoding: gzip, chunked\r\n")), 501);
}

#[test]
fn te_twice_400() {
    assert_eq!(
        status(&req(
            "Transfer-Encoding: chunked\r\nTransfer-Encoding: chunked\r\n"
        )),
        400
    );
}

#[test]
fn te_mixed_case_chunked_ok() {
    let (h, _) = ok(&req("Transfer-Encoding:  ChUnKeD \r\n"));
    assert_eq!(h.framing, BodyFraming::Chunked);
}

#[test]
fn duplicate_host_400() {
    assert_eq!(
        status("GET / HTTP/1.1\r\nHost: a.example\r\nHost: b.example\r\n\r\n"),
        400
    );
}

#[test]
fn no_host_http11_400() {
    assert_eq!(status("GET / HTTP/1.1\r\n\r\n"), 400);
}

#[test]
fn no_host_http10_400() {
    assert_eq!(status("GET / HTTP/1.0\r\n\r\n"), 400);
}

#[test]
fn space_before_colon_400() {
    assert_eq!(status(&req("X-A : b\r\n")), 400);
}

#[test]
fn absolute_form_400() {
    assert_eq!(
        status("GET http://a.example/ HTTP/1.1\r\nHost: a.example\r\n\r\n"),
        400
    );
}

#[test]
fn nul_in_value_400() {
    assert_eq!(status(&req("X-A: a\0b\r\n")), 400);
}

#[test]
fn cl_plus_sign_400() {
    assert_eq!(status(&req("Content-Length: +1\r\n")), 400);
}

#[test]
fn cl_list_400() {
    assert_eq!(status(&req("Content-Length: 1, 1\r\n")), 400);
}

#[test]
fn te_on_http10_400() {
    assert_eq!(
        status("POST / HTTP/1.0\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n"),
        400
    );
}

#[test]
fn connect_501() {
    assert_eq!(
        status("CONNECT a.example:443 HTTP/1.1\r\nHost: a.example:443\r\n\r\n"),
        501
    );
}

#[test]
fn incomplete_returns_incomplete() {
    assert!(matches!(
        parse_head(b"GET / HTTP/1.1\r\nHost: a.exa", &limits()),
        Err(HeadError::Incomplete)
    ));
    assert!(matches!(
        parse_head(b"", &limits()),
        Err(HeadError::Incomplete)
    ));
    // A lone trailing CR may still become CRLF.
    assert!(matches!(
        parse_head(b"GET / HTTP/1.1\r", &limits()),
        Err(HeadError::Incomplete)
    ));
}

#[test]
fn bare_lf_rejected_before_head_complete() {
    assert_eq!(status("GET / HTTP/1.1\nHo"), 400);
}

#[test]
fn leading_crlf_400() {
    assert_eq!(status("\r\nGET / HTTP/1.1\r\nHost: a.example\r\n\r\n"), 400);
}

#[test]
fn head_too_large_431() {
    let l = HeadLimits {
        max_header_bytes: 64,
        ..limits()
    };
    // No terminator within the limit.
    let big = format!(
        "GET / HTTP/1.1\r\nHost: a.example\r\nX-A: {}\r\n",
        "a".repeat(100)
    );
    assert_eq!(status_bytes(big.as_bytes(), &l), 431);
    // Terminator present but the head itself exceeds the limit.
    let big = format!(
        "GET / HTTP/1.1\r\nHost: a.example\r\nX-A: {}\r\n\r\n",
        "a".repeat(100)
    );
    assert_eq!(status_bytes(big.as_bytes(), &l), 431);
}

#[test]
fn too_many_headers_431() {
    let l = HeadLimits {
        max_headers: 3,
        ..limits()
    };
    let raw = "GET / HTTP/1.1\r\nHost: a.example\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n";
    assert_eq!(status_bytes(raw.as_bytes(), &l), 431);
    let raw = "GET / HTTP/1.1\r\nHost: a.example\r\nA: 1\r\nB: 2\r\n\r\n";
    assert!(parse_head(raw.as_bytes(), &l).is_ok());
}

#[test]
fn http2_preface_505_or_400() {
    // Pinned from observation: httparse reports the "HTTP/2.0" version token
    // as Error::Version, which maps to 505.
    assert_eq!(status("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"), 505);
}

#[test]
fn cl_over_max_body_413() {
    let l = HeadLimits {
        max_body: 10,
        ..limits()
    };
    let raw = req("Content-Length: 11\r\n");
    assert_eq!(status_bytes(raw.as_bytes(), &l), 413);
    let raw = req("Content-Length: 10\r\n");
    assert!(parse_head(raw.as_bytes(), &l).is_ok());
}

#[test]
fn cl_19_digits_ok_20_digits_400() {
    let l = HeadLimits {
        max_body: u64::MAX,
        ..limits()
    };
    let raw = req("Content-Length: 1000000000000000000\r\n");
    let (h, _) = parse_head(raw.as_bytes(), &l).unwrap();
    assert_eq!(h.framing, BodyFraming::Length(1_000_000_000_000_000_000));
    let raw = req("Content-Length: 10000000000000000000\r\n");
    assert_eq!(status_bytes(raw.as_bytes(), &l), 400);
}

#[test]
fn cl_length_and_none() {
    assert_eq!(
        ok(&req("Content-Length: 5\r\n")).0.framing,
        BodyFraming::Length(5)
    );
    assert_eq!(
        ok(&req("Content-Length: 0\r\n")).0.framing,
        BodyFraming::Length(0)
    );
    assert_eq!(
        ok("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").0.framing,
        BodyFraming::None
    );
}

#[test]
fn expect_continue() {
    let (h, _) = ok(&req("Expect: 100-Continue\r\nContent-Length: 1\r\n"));
    assert!(h.expect_continue);
    assert!(!ok(&req("Content-Length: 1\r\n")).0.expect_continue);
}

#[test]
fn expect_other_417() {
    assert_eq!(status(&req("Expect: foo\r\n")), 417);
    assert_eq!(
        status(&req("Expect: 100-continue\r\nExpect: 100-continue\r\n")),
        417
    );
}

#[test]
fn expect_ignored_on_http10() {
    let (h, _) = ok("POST / HTTP/1.0\r\nHost: a.example\r\nExpect: foo\r\n\r\n");
    assert!(!h.expect_continue);
}

#[test]
fn keep_alive_rules() {
    assert!(ok("GET / HTTP/1.1\r\nHost: a.example\r\n\r\n").0.keep_alive);
    assert!(
        !ok("GET / HTTP/1.1\r\nHost: a.example\r\nConnection: close\r\n\r\n")
            .0
            .keep_alive
    );
    assert!(
        !ok("GET / HTTP/1.1\r\nHost: a.example\r\nConnection: TE, Close\r\n\r\n")
            .0
            .keep_alive
    );
    assert!(
        !ok("GET / HTTP/1.0\r\nHost: a.example\r\nConnection: keep-alive\r\n\r\n")
            .0
            .keep_alive
    );
}

#[test]
fn consumed_excludes_following_bytes() {
    let head = "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\n\r\n";
    let raw = format!("{head}XYZ");
    let (_, n) = ok(&raw);
    assert_eq!(n, head.len());
}

#[test]
fn rejection_ignores_bytes_after_head() {
    // A bare LF in the body must not turn a good head into a rejection.
    let raw = "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\n\r\n\n\r\r";
    assert!(parse_head(raw.as_bytes(), &limits()).is_ok());
}
