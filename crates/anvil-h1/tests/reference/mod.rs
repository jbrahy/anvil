//! The end-of-head decisions of `parse_head` as of commit 79136a5, before the scan became
//! incremental (B13), frozen as the reference the parser must keep agreeing with. Shared by
//! `tests/head.rs` and the `h1_head` fuzz target. Do not edit it to follow the parser.

use anvil_h1::{HeadError, HeadLimits, RequestHead, parse_head};

// From 79136a5, crates/anvil-h1/src/head.rs, unchanged.
fn find_head_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|i| i + 4)
}

// From 79136a5, crates/anvil-h1/src/head.rs, unchanged.
fn bad_line_ending(region: &[u8]) -> bool {
    region.iter().enumerate().any(|(i, &b)| match b {
        b'\n' => i == 0 || region[i - 1] != b'\r',
        b'\r' => region.get(i + 1).is_some_and(|&n| n != b'\n'),
        _ => false,
    })
}

enum Decision {
    Incomplete,
    Reject(u16, &'static str),
    /// The head ends at this offset; the full parse decides the rest.
    Complete(usize),
}

// The start of `parse_head` from 79136a5, up to the full parse.
fn decide(buf: &[u8], limits: &HeadLimits) -> Decision {
    if buf.starts_with(b"\r\n") {
        return Decision::Reject(400, "blank line before request line");
    }
    let end = find_head_end(buf);
    if bad_line_ending(&buf[..end.unwrap_or(buf.len())]) {
        return Decision::Reject(400, "bare CR or LF");
    }
    match end {
        Some(e) if e > limits.max_header_bytes => Decision::Reject(431, "head too large"),
        Some(e) => Decision::Complete(e),
        None if buf.len() >= limits.max_header_bytes => Decision::Reject(431, "head too large"),
        None => Decision::Incomplete,
    }
}

/// Panics unless `got`, the parser's answer for `buf`, is the frozen code's: the same
/// `Incomplete` or rejection before the full parse, and once the head is complete, the
/// full parse of exactly the head's bytes (that stage did not change with B13).
pub fn assert_agrees(
    buf: &[u8],
    limits: &HeadLimits,
    got: &Result<(RequestHead, usize), HeadError>,
) {
    let shown = || {
        format!(
            "{:?} (max_header_bytes {})",
            String::from_utf8_lossy(buf),
            limits.max_header_bytes
        )
    };
    match (decide(buf, limits), got) {
        (Decision::Incomplete, Err(HeadError::Incomplete)) => {}
        (Decision::Reject(status, reason), Err(HeadError::Reject(r)))
            if r.status.as_u16() == status && r.reason == reason => {}
        (Decision::Complete(end), got) => {
            if let Ok((_, used)) = got {
                assert_eq!(*used, end, "head length for {}", shown());
            }
            assert!(
                !matches!(got, Err(HeadError::Incomplete)),
                "incomplete for {}",
                shown()
            );
            let want = parse_head(&buf[..end], limits);
            assert_eq!(format!("{got:?}"), format!("{want:?}"), "for {}", shown());
        }
        (_, got) => panic!("frozen reference disagrees: got {got:?} for {}", shown()),
    }
}
