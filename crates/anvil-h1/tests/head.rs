use anvil_h1::{BodyFraming, HeadError, HeadLimits, RequestHead, parse_head, parse_head_in_pieces};

mod reference;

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

// The incremental scan must answer exactly as `parse_head` does on the same bytes, however
// the head is cut into reads (B13: the scan resumes where the last one stopped).

fn outcome(r: Result<(RequestHead, usize), HeadError>) -> String {
    format!("{r:?}")
}

/// Feeds `input` to one incremental scan as the prefixes ending at `cuts` (ascending) and
/// then at its full length, checking every answer against the frozen pre-B13 reference
/// and against `parse_head` on the same prefix, up to the first answer that is not
/// `Incomplete`.
fn check_pieces(input: &[u8], cuts: &[usize], l: &HeadLimits) {
    let answers = parse_head_in_pieces(input, cuts, l);
    let last = answers.len() - 1;
    for (i, (end, got)) in answers.into_iter().enumerate() {
        reference::assert_agrees(&input[..end], l, &got);
        let want = parse_head(&input[..end], l);
        if i < last {
            assert!(matches!(want, Err(HeadError::Incomplete)), "stopped late");
        }
        assert_eq!(
            outcome(got),
            outcome(want),
            "input {:?}, cuts {cuts:?}, at {end}, max_header_bytes {}",
            String::from_utf8_lossy(input),
            l.max_header_bytes
        );
    }
}

/// One byte at a time, then every 2-way split.
fn check_splits(input: &[u8], l: &HeadLimits) {
    let every: Vec<usize> = (1..input.len()).collect();
    check_pieces(input, &every, l);
    for cut in 1..input.len() {
        check_pieces(input, &[cut], l);
    }
}

/// Limits around where `input` ends its head and where it ends.
fn limits_around(input: &[u8]) -> Vec<HeadLimits> {
    let end = input
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| i + 4);
    let mut maxes = vec![
        1,
        2,
        3,
        4,
        5,
        16384,
        input.len().saturating_sub(1),
        input.len(),
    ];
    maxes.push(input.len() + 1);
    if let Some(e) = end {
        maxes.extend([e - 1, e, e + 1]);
    }
    maxes
        .into_iter()
        .map(|m| HeadLimits {
            max_header_bytes: m,
            ..limits()
        })
        .collect()
}

fn corpus() -> Vec<Vec<u8>> {
    let long = format!("GET / HTTP/1.1\r\n{H}X-A: {}\r\n\r\n", "a".repeat(60));
    let three = "GET / HTTP/1.1\r\nHost: a.example\r\nA: 1\r\nB: 2\r\nC: 3\r\n\r\n";
    [
        "GET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a.example\r\n\r\nGET /next HTTP/1.1\r\n",
        "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\n\r\n\n\r\r",
        "POST / HTTP/1.1\r\nHost: a.example\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\nhello",
        "POST / HTTP/1.1\r\nHost: a.example\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a.example\r\nContent-Length: 3\r\nTransfer-Encoding: chunked\r\n\r\n",
        "GET / HTTP/1.0\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\nHost: a.example\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a.example\rX\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a.example\r\n\n",
        "GET / HTTP/1.1\r\nHost: a.example\r\n\r\r\n",
        "GET / HTTP/1.1\r\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a.example\r\nX: a\r\n b\r\n\r\n",
        "\r\nGET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "\nGET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "\rGET / HTTP/1.1\r\nHost: a.example\r\n\r\n",
        "\r\n\r\n",
        "\r\r\n\n",
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a.exa",
        "GET / HTTP/1.1\r",
        &long,
        three,
    ]
    .iter()
    .map(|s| s.as_bytes().to_vec())
    .collect()
}

#[test]
fn head_scan_matches_parse_head_at_every_split() {
    for input in corpus() {
        for l in limits_around(&input) {
            check_splits(&input, &l);
        }
        let few = HeadLimits {
            max_headers: 3,
            ..limits()
        };
        check_splits(&input, &few);
    }
}

#[test]
fn head_scan_matches_parse_head_in_three_pieces() {
    for input in corpus() {
        for a in 1..input.len() {
            for b in a + 1..input.len() {
                check_pieces(&input, &[a, b], &limits());
            }
        }
    }
}

/// Inputs built from the bytes the scan cares about, in a fixed pseudo-random order.
#[test]
fn head_scan_matches_parse_head_on_generated_inputs() {
    const ALPHABET: &[u8] = b"\r\r\n\n\r\n:a ";
    let mut state: u64 = 0x2545_f491_4f6c_dd1d;
    let mut next = move || {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        state
    };
    for i in 0..3000 {
        let mut input = if i % 2 == 0 {
            b"GET / HTTP/1.1\r\nHost: a\r\n".to_vec()
        } else {
            Vec::new()
        };
        let len = (next() % 24) as usize;
        input.extend((0..len).map(|_| ALPHABET[(next() % ALPHABET.len() as u64) as usize]));
        if input.is_empty() {
            continue;
        }
        let l = HeadLimits {
            max_header_bytes: 1 + (next() % 48) as usize,
            ..limits()
        };
        check_splits(&input, &l);
        check_splits(&input, &limits());
    }
}

/// The size limit holds for a head fed one byte at a time: exactly at the limit is
/// accepted, one byte over is 431, and so is a buffer that reaches the limit with no
/// terminator yet.
#[test]
fn head_scan_limit_is_exact_when_trickled() {
    let head = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    let feed = |input: &[u8], max: usize| {
        let l = HeadLimits {
            max_header_bytes: max,
            ..limits()
        };
        let every: Vec<usize> = (1..input.len()).collect();
        let (at, r) = parse_head_in_pieces(input, &every, &l).pop().unwrap();
        assert!(
            !matches!(r, Err(HeadError::Incomplete)),
            "incomplete at {at}"
        );
        (at, r)
    };
    let (at, r) = feed(head, head.len());
    assert_eq!(at, head.len());
    assert_eq!(r.unwrap().1, head.len());
    let (at, r) = feed(head, head.len() - 1);
    // Rejected once the buffer is full, before the final LF arrives.
    assert_eq!(at, head.len() - 1);
    match r {
        Err(HeadError::Reject(r)) => assert_eq!(r.status.as_u16(), 431),
        other => panic!("expected 431, got {other:?}"),
    }
}

/// Cuts that are out of range or not ascending are skipped, so every call sees the bytes
/// of the call before with more appended.
#[test]
fn parse_head_in_pieces_keeps_reads_ascending() {
    let head = b"GET / HTTP/1.1\r\nHost: a.example\r\n\r\n";
    let ends: Vec<usize> = parse_head_in_pieces(head, &[0, 9, 9, 4, 20, 500], &limits())
        .into_iter()
        .map(|(end, _)| end)
        .collect();
    assert_eq!(ends, [9, 20, head.len()]);
}

/// Regression: a head with more fields than an `http::HeaderMap` holds (24,576) panicked
/// in `HeaderMap::with_capacity` when `max_headers` let it through. It is 431, as for
/// any head over `max_headers`. Both duplicate and distinct names.
#[test]
fn header_count_past_the_headermap_ceiling_is_431() {
    let l = HeadLimits {
        max_header_bytes: 1 << 20,
        max_headers: 40_000,
        ..limits()
    };
    let head = |fields: usize, distinct: bool| {
        let mut h = String::from("GET / HTTP/1.1\r\nHost: a.example\r\n");
        for i in 1..fields {
            if distinct {
                h += &format!("a{i}: 1\r\n");
            } else {
                h += "A: 1\r\n";
            }
        }
        h + "\r\n"
    };
    for distinct in [false, true] {
        let (h, _) = parse_head(head(24_576, distinct).as_bytes(), &l).unwrap();
        assert_eq!(h.headers.len(), 24_576);
        match parse_head(head(24_577, distinct).as_bytes(), &l) {
            Err(HeadError::Reject(r)) => {
                assert_eq!(r.status.as_u16(), 431);
                assert_eq!(r.reason, "too many headers");
            }
            other => panic!("expected 431, got {other:?}"),
        }
    }
}
