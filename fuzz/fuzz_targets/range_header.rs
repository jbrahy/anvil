#![no_main]
//! `Range` and `If-Range` parsing: any bytes, any length. Never panics, and a `Partial`
//! always lies inside the file (`start <= end_inclusive < len`).
use http::header::{IF_RANGE, RANGE};
use http::{HeaderMap, HeaderValue};
use libfuzzer_sys::fuzz_target;

// The handler crate keeps `http_cache` private on purpose: compile the one file here
// instead of widening its public API for a fuzz target.
#[allow(dead_code)]
#[path = "../../crates/anvil-handlers/src/http_cache.rs"]
mod http_cache;

const ETAG: &str = "\"5-1\"";

fuzz_target!(|data: &[u8]| {
    // Layout: 8 bytes of length, 1 selector byte (bit 0: small lengths, where the edges
    // are; bit 1: send our own tag as `If-Range`), then `Range` bytes, a 0x00, and
    // `If-Range` bytes.
    let Some((head, rest)) = data.split_at_checked(9) else {
        return;
    };
    let raw = u64::from_le_bytes(head[..8].try_into().unwrap());
    let len = if head[8] & 1 == 0 { raw } else { raw % 40 };
    let (range, if_range) = match rest.iter().position(|&b| b == 0) {
        Some(i) => (&rest[..i], Some(&rest[i + 1..])),
        None => (rest, None),
    };
    let mut headers = HeaderMap::new();
    if let Ok(v) = HeaderValue::from_bytes(range) {
        headers.insert(RANGE, v);
    }
    // Selector bit 1 sends the tag itself, so the matching branch runs, not just the
    // refusals. The tag is strong here: only a strong tag can match.
    if head[8] & 2 != 0 {
        headers.insert(IF_RANGE, HeaderValue::from_static(ETAG));
    } else if let Some(v) = if_range.and_then(|b| HeaderValue::from_bytes(b).ok()) {
        headers.insert(IF_RANGE, v);
    }
    if let http_cache::RangeOutcome::Partial {
        start,
        end_inclusive,
    } = http_cache::parse_range(&headers, len, ETAG)
    {
        assert!(start <= end_inclusive && end_inclusive < len);
    }
});
