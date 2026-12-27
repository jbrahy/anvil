#![no_main]
//! The conditional headers and `Accept-Encoding`: any bytes, any length. Never panics.
//! `evaluate` answers 304 only to a request that sent `If-None-Match` or
//! `If-Modified-Since`, and 412 only to one that sent `If-Match` or `If-Unmodified-Since`.
//! `acceptable_encodings` holds at most `MAX_ACCEPT_ENCODINGS` members, each with a weight
//! that is a number from 0 to 1. `pick_encoding`, for every subset of the codings, picks
//! only a configured coding that the client gave a weight above 0.
use anvil_config::schema::Precompressed;
use http::header::{
    ACCEPT_ENCODING, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_UNMODIFIED_SINCE,
};
use http::{HeaderMap, HeaderName, HeaderValue};
use libfuzzer_sys::fuzz_target;
use std::time::{Duration, UNIX_EPOCH};

// The handler crate keeps `http_cache` private on purpose: compile the one file here
// instead of widening its public API for a fuzz target.
#[allow(dead_code)]
#[path = "../../crates/anvil-handlers/src/http_cache.rs"]
mod http_cache;

use http_cache::Conditional;

const ETAG: &str = "W/\"5-1\"";
const ALL: [Precompressed; 3] = [Precompressed::Br, Precompressed::Zst, Precompressed::Gz];

/// Each line of `field` (split on `\n`, which no header value can hold) as one header
/// line of `name`; a line that is not a legal header value is left out.
fn add(headers: &mut HeaderMap, name: &HeaderName, field: &[u8]) {
    for line in field.split(|&b| b == b'\n') {
        if let Ok(v) = HeaderValue::from_bytes(line) {
            headers.append(name.clone(), v);
        }
    }
}

/// The weight the client gave `encoding`, worked out apart from the code under test: the
/// lowest among the members naming it, else the lowest `*`, else none.
fn weight(accepted: &[(String, f32)], encoding: Precompressed) -> Option<f32> {
    let name = http_cache::coding_name(encoding);
    let lowest = |star: bool| {
        accepted
            .iter()
            .filter(|(t, _)| {
                if star {
                    t == "*"
                } else {
                    t == name || (encoding == Precompressed::Gz && t == "x-gzip")
                }
            })
            .map(|(_, q)| *q)
            .reduce(f32::min)
    };
    lowest(false).or_else(|| lowest(true))
}

fuzz_target!(|data: &[u8]| {
    // Layout: 1 selector byte, 5 bytes of mtime (seconds, then a byte of 4 ms steps), then
    // five fields split on 0x00: `If-Match`, `If-Unmodified-Since`, `If-None-Match`,
    // `If-Modified-Since`, `Accept-Encoding`. Selector bits 0 to 3 leave one of the four
    // conditional headers out, so every mix of present and absent is reached; bit 4 sends
    // the file's own tag as `If-None-Match` and bit 5 as `If-Match`, so the matching
    // branches run, not just the refusals; bit 6 puts the mtime before 1970.
    let Some((head, rest)) = data.split_at_checked(6) else {
        return;
    };
    let select = head[0];
    let secs = u64::from(u32::from_le_bytes(head[1..5].try_into().unwrap()));
    let since = Duration::new(secs, u32::from(head[5]) * 4_000_000 % 1_000_000_000);
    let mtime = if select & 0x40 == 0 {
        UNIX_EPOCH + since
    } else {
        UNIX_EPOCH - since
    };
    let mut fields = rest.split(|&b| b == 0);
    let mut headers = HeaderMap::new();
    for (bit, name) in [
        (0x01, &IF_MATCH),
        (0x02, &IF_UNMODIFIED_SINCE),
        (0x04, &IF_NONE_MATCH),
        (0x08, &IF_MODIFIED_SINCE),
    ] {
        let field = fields.next().unwrap_or_default();
        if select & bit == 0 {
            add(&mut headers, name, field);
        }
    }
    if select & 0x10 != 0 {
        headers.append(IF_NONE_MATCH, HeaderValue::from_static(ETAG));
    }
    if select & 0x20 != 0 {
        headers.append(IF_MATCH, HeaderValue::from_static(ETAG));
    }
    add(
        &mut headers,
        &ACCEPT_ENCODING,
        fields.next().unwrap_or_default(),
    );

    // A weak tag, as `static_files` sends, and the same tag strong, which only this target
    // makes: the strong comparison of `If-Match` can match it.
    for etag in [ETAG, &ETAG[2..]] {
        match http_cache::evaluate(&headers, etag, mtime) {
            Conditional::Proceed => {}
            Conditional::NotModified => assert!(
                headers.contains_key(IF_NONE_MATCH) || headers.contains_key(IF_MODIFIED_SINCE)
            ),
            Conditional::PreconditionFailed => {
                assert!(headers.contains_key(IF_MATCH) || headers.contains_key(IF_UNMODIFIED_SINCE))
            }
        }
    }
    // Every tag `static_files` sends is weak, so `If-Match` holds for `*` alone: a request
    // that sent the tag itself is always a 412.
    if select & 0x20 != 0 {
        assert!(http_cache::evaluate(&headers, ETAG, mtime) == Conditional::PreconditionFailed);
    }

    let accepted = http_cache::acceptable_encodings(&headers);
    assert!(accepted.len() <= http_cache::MAX_ACCEPT_ENCODINGS);
    for (_, q) in &accepted {
        assert!(q.is_finite() && (0.0..=1.0).contains(q));
    }
    for subset in 0u8..8 {
        let configured: Vec<Precompressed> = ALL
            .into_iter()
            .enumerate()
            .filter(|(i, _)| subset & (1 << i) != 0)
            .map(|(_, e)| e)
            .collect();
        match http_cache::pick_encoding(&accepted, &configured) {
            Some(pick) => {
                assert!(configured.contains(&pick));
                assert!(weight(&accepted, pick).is_some_and(|q| q > 0.0));
            }
            // Nothing picked: nothing configured was acceptable.
            None => assert!(
                configured
                    .iter()
                    .all(|e| !weight(&accepted, *e).is_some_and(|q| q > 0.0))
            ),
        }
    }
});
