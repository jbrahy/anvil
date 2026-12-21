//! Validators and conditional requests (RFC 9110 section 8.8 and 13.1 to 13.2): a weak
//! `ETag`, an IMF-fixdate `Last-Modified`, and the `If-None-Match` and `If-Modified-Since`
//! checks a GET or HEAD answers with 304. Pure: no file is touched here.

use http::HeaderMap;
use http::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, RANGE};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What a request's conditional headers say to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Conditional {
    /// Answer in full.
    Proceed,
    /// Answer 304: the client's copy is current.
    NotModified,
}

/// `W/"<len hex>-<mtime nanos hex>"`, with `-<tag>` appended when a tag is given (a
/// variant of the same file, such as a precompressed copy). Weak only: the validator
/// is made from metadata, not from the bytes.
pub(crate) fn weak_etag(len: u64, mtime_ns: i128, tag: Option<&str>) -> String {
    match tag {
        Some(t) => format!("W/\"{len:x}-{mtime_ns:x}-{t}\""),
        None => format!("W/\"{len:x}-{mtime_ns:x}\""),
    }
}

/// The last second an IMF-fixdate can name: `9999-12-31T23:59:59Z`.
const MAX_HTTP_DATE_SECS: u64 = 253_402_300_799;

/// `t` as an IMF-fixdate in UTC (`Sun, 06 Nov 1994 08:49:37 GMT`); `None` for a time
/// before 1970 or after year 9999, which `httpdate` would panic on.
pub(crate) fn http_date(t: SystemTime) -> Option<String> {
    let secs = t.duration_since(UNIX_EPOCH).ok()?.as_secs();
    (secs <= MAX_HTTP_DATE_SECS).then(|| httpdate::fmt_http_date(t))
}

/// `If-None-Match` first (weak comparison, `*` matches anything), and only when it is
/// absent `If-Modified-Since`: not modified when the file's mtime, cut to whole seconds,
/// is not after the date. A date that does not parse, or a header repeated, is ignored.
pub(crate) fn evaluate(headers: &HeaderMap, etag: &str, mtime: SystemTime) -> Conditional {
    if headers.contains_key(IF_NONE_MATCH) {
        let mine = opaque(etag);
        let hit = headers
            .get_all(IF_NONE_MATCH)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(str::trim)
            .any(|t| t == "*" || opaque(t) == mine);
        return if hit {
            Conditional::NotModified
        } else {
            Conditional::Proceed
        };
    }
    let mut since = headers.get_all(IF_MODIFIED_SINCE).iter();
    let (Some(v), None) = (since.next(), since.next()) else {
        return Conditional::Proceed;
    };
    let Some(date) = v
        .to_str()
        .ok()
        .and_then(|s| httpdate::parse_http_date(s).ok())
    else {
        return Conditional::Proceed;
    };
    match (whole_seconds(mtime), whole_seconds(date)) {
        (Some(m), Some(d)) if m <= d => Conditional::NotModified,
        _ => Conditional::Proceed,
    }
}

/// What a request's `Range` and `If-Range` headers say to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum RangeOutcome {
    /// Answer 200 with the whole body: no usable `Range`, or `If-Range` did not match.
    Ignore,
    /// Answer 206 with bytes `start..=end_inclusive` (`start <= end_inclusive < len`).
    Partial { start: u64, end_inclusive: u64 },
    /// Answer 416 with `Content-Range: bytes */len`.
    Unsatisfiable,
}

/// `Range` and `If-Range` (RFC 9110 section 14 and 13.1.5) for a representation of `len`
/// bytes whose validators are `etag` and `mtime`.
///
/// Only one range of the `bytes` unit is honoured. Everything else that is not a
/// plain, well-formed single range gets the whole body ([`RangeOutcome::Ignore`]), which
/// RFC 9110 allows and which can never serve the wrong bytes: no `Range` header, more
/// than one `Range` header, another unit, several ranges, a spec that does not parse,
/// a number that does not fit a `u64`, a first position after the last, or an
/// `If-Range` that is repeated or does not match. An empty file, a start at or past the
/// end, and a zero-length suffix are [`RangeOutcome::Unsatisfiable`]. An end past the
/// end is cut to the last byte, and a suffix longer than the file is the whole file.
///
/// `If-Range` matches only a strong entity tag equal to `etag` character for character
/// (RFC 9110 13.1.5). Every tag `static_files` sends is weak, so today it never matches.
/// A date never matches either: it is one second wide, so a same-length rewrite inside
/// that second would be spliced onto older bytes. `If-Range` is checked before
/// satisfiability, so a stale client is never sent a 416.
pub(crate) fn parse_range(headers: &HeaderMap, len: u64, etag: &str) -> RangeOutcome {
    let mut ranges = headers.get_all(RANGE).iter();
    let (Some(value), None) = (ranges.next(), ranges.next()) else {
        return RangeOutcome::Ignore;
    };
    let Some(spec) = value.to_str().ok().and_then(parse_spec) else {
        return RangeOutcome::Ignore;
    };
    if headers.contains_key(IF_RANGE) && !if_range_matches(headers, etag) {
        return RangeOutcome::Ignore;
    }
    match spec {
        Spec::Suffix(0) => RangeOutcome::Unsatisfiable,
        _ if len == 0 => RangeOutcome::Unsatisfiable,
        Spec::Suffix(n) => RangeOutcome::Partial {
            start: len.saturating_sub(n),
            end_inclusive: len - 1,
        },
        Spec::From { start, .. } if start >= len => RangeOutcome::Unsatisfiable,
        Spec::From { start, end } => RangeOutcome::Partial {
            start,
            end_inclusive: end.map_or(len - 1, |e| e.min(len - 1)),
        },
    }
}

/// One syntactically valid byte-range-spec.
enum Spec {
    /// `-N`: the last N bytes.
    Suffix(u64),
    /// `S-` or `S-E`, with `S <= E` already checked.
    From { start: u64, end: Option<u64> },
}

/// The one range of a `bytes=` header value, or `None` for anything else.
fn parse_spec(value: &str) -> Option<Spec> {
    let value = value.trim_matches([' ', '\t']);
    let (unit, rest) = value.split_once('=')?;
    if !unit.eq_ignore_ascii_case("bytes") {
        return None;
    }
    let (first, last) = rest.split_once('-')?;
    match (number(first), number(last)) {
        (Some(None), Some(Some(n))) => Some(Spec::Suffix(n)),
        (Some(Some(start)), Some(None)) => Some(Spec::From { start, end: None }),
        (Some(Some(start)), Some(Some(end))) if start <= end => Some(Spec::From {
            start,
            end: Some(end),
        }),
        _ => None,
    }
}

/// `Some(None)` for an empty position, `Some(Some(n))` for ASCII digits that fit a
/// `u64`, and `None` for anything else (a sign, a space, a letter, an overflow).
fn number(s: &str) -> Option<Option<u64>> {
    if s.is_empty() {
        return Some(None);
    }
    if !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok().map(Some)
}

/// Whether the single `If-Range` header names this exact representation.
fn if_range_matches(headers: &HeaderMap, etag: &str) -> bool {
    let mut it = headers.get_all(IF_RANGE).iter();
    let (Some(v), None) = (it.next(), it.next()) else {
        return false;
    };
    let Ok(v) = v.to_str() else {
        return false;
    };
    // Only an entity tag can name this exact representation. A date is one second wide: a
    // file rewritten to the same length inside that second would be spliced onto the
    // client's older bytes, so a date validator always gets the whole file (RFC 9110 13.1.5).
    // Strong comparison (RFC 9110 13.1.5): both tags strong and identical. A weak tag, ours
    // included, never matches, because it does not promise the same bytes.
    let v = v.trim_matches([' ', '\t']);
    !etag.starts_with("W/") && !v.starts_with("W/") && v == etag
}

/// An entity tag without its weakness prefix, for weak comparison.
fn opaque(tag: &str) -> &str {
    tag.strip_prefix("W/").unwrap_or(tag)
}

/// Seconds since the epoch; `None` before it.
fn whole_seconds(t: SystemTime) -> Option<Duration> {
    t.duration_since(UNIX_EPOCH)
        .ok()
        .map(|d| Duration::from_secs(d.as_secs()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    fn headers(pairs: &[(&http::HeaderName, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append((*k).clone(), HeaderValue::from_str(v).unwrap());
        }
        h
    }

    fn at(secs: u64, nanos: u32) -> SystemTime {
        UNIX_EPOCH + Duration::new(secs, nanos)
    }

    const ETAG: &str = "W/\"5-1\"";

    #[test]
    fn etag_is_weak_and_stable() {
        let e = weak_etag(255, 4096, None);
        assert_eq!(e, "W/\"ff-1000\"");
        assert_eq!(e, weak_etag(255, 4096, None));
        assert_ne!(e, weak_etag(256, 4096, None));
        assert_ne!(e, weak_etag(255, 4097, None));
        assert_eq!(weak_etag(255, 4096, Some("br")), "W/\"ff-1000-br\"");
        assert_eq!(
            http_date(at(784_111_777, 0)).unwrap(),
            "Sun, 06 Nov 1994 08:49:37 GMT"
        );
    }

    #[test]
    fn a_time_httpdate_cannot_format_has_no_date() {
        assert_eq!(
            http_date(at(MAX_HTTP_DATE_SECS, 999_999_999)).as_deref(),
            Some("Fri, 31 Dec 9999 23:59:59 GMT")
        );
        assert_eq!(http_date(at(MAX_HTTP_DATE_SECS + 1, 0)), None);
        assert_eq!(http_date(UNIX_EPOCH - Duration::from_secs(1)), None);
        assert!(http_date(UNIX_EPOCH).is_some());
    }

    #[test]
    fn star_matches_any_etag() {
        let h = headers(&[(&IF_NONE_MATCH, "*")]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::NotModified);
    }

    #[test]
    fn list_with_weak_and_strong_tags_matches_by_weak_comparison() {
        for v in [
            "\"a\", W/\"5-1\"",
            "\"5-1\"",
            "W/\"x\" ,\"y\",  \"5-1\"",
            "W/\"5-1\"",
        ] {
            let h = headers(&[(&IF_NONE_MATCH, v)]);
            assert_eq!(
                evaluate(&h, ETAG, at(10, 0)),
                Conditional::NotModified,
                "{v}"
            );
        }
        for v in ["\"5-2\", W/\"6-1\"", "", "W/", "5-1"] {
            let h = headers(&[(&IF_NONE_MATCH, v)]);
            assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::Proceed, "{v}");
        }
        // A second header line counts as more of the list.
        let h = headers(&[(&IF_NONE_MATCH, "\"a\""), (&IF_NONE_MATCH, "W/\"5-1\"")]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::NotModified);
    }

    // Regression caught: `If-Modified-Since` is consulted when `If-None-Match` is present
    // and does not match, so a changed file (new etag) is answered 304 on its old date.
    #[test]
    fn if_none_match_wins_over_if_modified_since() {
        let late = http_date(at(2_000_000_000, 0)).unwrap();
        let h = headers(&[(&IF_NONE_MATCH, "\"other\""), (&IF_MODIFIED_SINCE, &late)]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::Proceed);
        let h = headers(&[
            (&IF_NONE_MATCH, "W/\"5-1\""),
            (&IF_MODIFIED_SINCE, "garbage"),
        ]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::NotModified);
    }

    #[test]
    fn garbage_date_is_ignored() {
        for v in [
            "",
            "yesterday",
            "0",
            "Sun, 32 Nov 1994 08:49:37 GMT",
            "\u{e9}",
        ] {
            let h = HeaderMap::from_iter([(
                IF_MODIFIED_SINCE,
                HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            )]);
            assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::Proceed, "{v:?}");
        }
        // Two dates: ambiguous, ignored.
        let d = http_date(at(2_000_000_000, 0)).unwrap();
        let h = headers(&[(&IF_MODIFIED_SINCE, &d), (&IF_MODIFIED_SINCE, &d)]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::Proceed);
    }

    // Regression caught: a file newer than the client's date is answered 304.
    #[test]
    fn future_if_modified_since_is_not_modified_only_when_not_newer() {
        let future = http_date(at(4_000_000_000, 0)).unwrap();
        let h = headers(&[(&IF_MODIFIED_SINCE, &future)]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::NotModified);
        let past = http_date(at(100, 0)).unwrap();
        let h = headers(&[(&IF_MODIFIED_SINCE, &past)]);
        assert_eq!(evaluate(&h, ETAG, at(101, 0)), Conditional::Proceed);
        assert_eq!(evaluate(&h, ETAG, at(100, 0)), Conditional::NotModified);
    }

    // Regression caught: the sub-second part of the mtime is compared, so a file written
    // at 100.5 s never matches the date `100 s` its own `Last-Modified` carried.
    #[test]
    fn mtime_is_compared_at_second_resolution() {
        let d = http_date(at(100, 500_000_000)).unwrap();
        let h = headers(&[(&IF_MODIFIED_SINCE, &d)]);
        assert_eq!(
            evaluate(&h, ETAG, at(100, 500_000_000)),
            Conditional::NotModified
        );
        assert_eq!(evaluate(&h, ETAG, at(101, 0)), Conditional::Proceed);
    }

    fn range_of(len: u64, pairs: &[(&http::HeaderName, &str)]) -> RangeOutcome {
        parse_range(&headers(pairs), len, ETAG)
    }

    fn part(start: u64, end_inclusive: u64) -> RangeOutcome {
        RangeOutcome::Partial {
            start,
            end_inclusive,
        }
    }

    #[test]
    fn a_single_range_is_a_slice() {
        assert_eq!(range_of(10, &[(&RANGE, "bytes=2-5")]), part(2, 5));
        assert_eq!(range_of(10, &[(&RANGE, "bytes=0-0")]), part(0, 0));
        assert_eq!(range_of(10, &[(&RANGE, "bytes=9-9")]), part(9, 9));
        assert_eq!(range_of(10, &[(&RANGE, "bytes=4-")]), part(4, 9));
        assert_eq!(range_of(10, &[(&RANGE, "bytes=-3")]), part(7, 9));
        assert_eq!(range_of(10, &[(&RANGE, "  bytes=2-5 ")]), part(2, 5));
        assert_eq!(range_of(10, &[]), RangeOutcome::Ignore);
    }

    #[test]
    fn two_ranges_are_ignored() {
        for v in [
            "bytes=0-1,3-4",
            "bytes=0-1, 3-4",
            "bytes=0-1,",
            "bytes=,0-1",
        ] {
            assert_eq!(range_of(10, &[(&RANGE, v)]), RangeOutcome::Ignore, "{v}");
        }
    }

    #[test]
    fn suffix_zero_is_unsatisfiable() {
        assert_eq!(
            range_of(10, &[(&RANGE, "bytes=-0")]),
            RangeOutcome::Unsatisfiable
        );
    }

    #[test]
    fn start_after_end_is_ignored() {
        assert_eq!(range_of(10, &[(&RANGE, "bytes=9-2")]), RangeOutcome::Ignore);
        assert_eq!(
            range_of(10, &[(&RANGE, "bytes=50-2")]),
            RangeOutcome::Ignore
        );
    }

    #[test]
    fn huge_numbers_are_ignored() {
        for v in [
            "bytes=0-99999999999999999999",
            "bytes=99999999999999999999-",
            "bytes=-99999999999999999999",
            "bytes=18446744073709551616-18446744073709551617",
        ] {
            assert_eq!(range_of(10, &[(&RANGE, v)]), RangeOutcome::Ignore, "{v}");
        }
        // The largest u64 is a number, not garbage: past the end, so 416.
        assert_eq!(
            range_of(10, &[(&RANGE, "bytes=18446744073709551615-")]),
            RangeOutcome::Unsatisfiable
        );
        assert_eq!(
            range_of(10, &[(&RANGE, "bytes=0-18446744073709551615")]),
            part(0, 9)
        );
    }

    #[test]
    fn unit_name_is_case_insensitive() {
        for v in ["Bytes=0-1", "BYTES=0-1", "bYtEs=0-1"] {
            assert_eq!(range_of(10, &[(&RANGE, v)]), part(0, 1), "{v}");
        }
    }

    #[test]
    fn two_range_headers_are_ignored() {
        let h = [(&RANGE, "bytes=0-1"), (&RANGE, "bytes=3-4")];
        assert_eq!(range_of(10, &h), RangeOutcome::Ignore);
    }

    #[test]
    fn other_unit_is_ignored() {
        for v in ["items=0-1", "byte=0-1", "bytes 0-1", "=0-1", "0-1"] {
            assert_eq!(range_of(10, &[(&RANGE, v)]), RangeOutcome::Ignore, "{v}");
        }
    }

    #[test]
    fn a_malformed_spec_is_ignored() {
        for v in [
            "",
            "bytes",
            "bytes=",
            "bytes=-",
            "bytes=a-b",
            "bytes=1-2-3",
            "bytes=+1-2",
            "bytes=0x1-2",
            "bytes= 0-1",
            "bytes=0 -1",
            "bytes=1",
            "bytes=--1",
        ] {
            assert_eq!(range_of(10, &[(&RANGE, v)]), RangeOutcome::Ignore, "{v:?}");
        }
        let h = HeaderMap::from_iter([(RANGE, HeaderValue::from_bytes(b"bytes=0-\xe9").unwrap())]);
        assert_eq!(parse_range(&h, 10, ETAG), RangeOutcome::Ignore);
    }

    #[test]
    fn range_on_empty_file_is_unsatisfiable() {
        for v in ["bytes=0-0", "bytes=0-", "bytes=-1", "bytes=5-9"] {
            assert_eq!(
                range_of(0, &[(&RANGE, v)]),
                RangeOutcome::Unsatisfiable,
                "{v}"
            );
        }
    }

    #[test]
    fn suffix_longer_than_file_is_the_whole_file() {
        assert_eq!(range_of(10, &[(&RANGE, "bytes=-100")]), part(0, 9));
        assert_eq!(range_of(10, &[(&RANGE, "bytes=-10")]), part(0, 9));
        assert_eq!(range_of(10, &[(&RANGE, "bytes=-9")]), part(1, 9));
    }

    #[test]
    fn end_past_length_is_clamped() {
        assert_eq!(range_of(10, &[(&RANGE, "bytes=5-100")]), part(5, 9));
        assert_eq!(range_of(10, &[(&RANGE, "bytes=0-")]), part(0, 9));
        assert_eq!(
            range_of(10, &[(&RANGE, "bytes=10-")]),
            RangeOutcome::Unsatisfiable
        );
        assert_eq!(
            range_of(10, &[(&RANGE, "bytes=10-20")]),
            RangeOutcome::Unsatisfiable
        );
    }

    #[test]
    fn if_range_with_a_different_etag_ignores_the_range() {
        let h = [(&RANGE, "bytes=0-1"), (&IF_RANGE, "W/\"5-2\"")];
        assert_eq!(range_of(10, &h), RangeOutcome::Ignore);
        // An unsatisfiable range is not reported while If-Range says the copy is stale.
        let h = [(&RANGE, "bytes=50-"), (&IF_RANGE, "W/\"5-2\"")];
        assert_eq!(range_of(10, &h), RangeOutcome::Ignore);
        // Strong comparison: our tag is weak, so the same opaque tag sent as strong
        // never matches, and neither does a prefix or a different case.
        for v in [
            "\"5-1\"",
            "W/\"5-1",
            "w/\"5-1\"",
            "W/\"5-1\", W/\"5-1\"",
            "",
        ] {
            let h = [(&RANGE, "bytes=0-1"), (&IF_RANGE, v)];
            assert_eq!(range_of(10, &h), RangeOutcome::Ignore, "{v:?}");
        }
    }

    #[test]
    fn if_range_compares_strongly_so_a_weak_tag_never_applies_the_range() {
        // RFC 9110 13.1.5: both tags must be strong and identical. Every tag we send is
        // weak (it encodes length and mtime, not content), so our own tag, returned
        // verbatim, still gets the whole file.
        for r in ["bytes=0-1", "bytes=50-"] {
            let h = [(&RANGE, r), (&IF_RANGE, "W/\"5-1\"")];
            assert_eq!(range_of(10, &h), RangeOutcome::Ignore, "{r}");
        }
    }

    #[test]
    fn if_range_with_an_identical_strong_tag_applies_the_range() {
        // Not reachable from `static_files` today; the rule is the RFC's, and holds the
        // day a strong tag is sent.
        let strong = "\"5-1\"";
        let h = headers(&[(&RANGE, "bytes=0-1"), (&IF_RANGE, strong)]);
        assert_eq!(parse_range(&h, 10, strong), part(0, 1));
        let h = headers(&[(&RANGE, "bytes=50-"), (&IF_RANGE, strong)]);
        assert_eq!(parse_range(&h, 10, strong), RangeOutcome::Unsatisfiable);
        // A weak tag never equals a strong one, whatever its opaque part.
        let h = headers(&[(&RANGE, "bytes=0-1"), (&IF_RANGE, "W/\"5-1\"")]);
        assert_eq!(parse_range(&h, 10, strong), RangeOutcome::Ignore);
        let h = headers(&[(&RANGE, "bytes=0-1"), (&IF_RANGE, strong)]);
        assert_eq!(parse_range(&h, 10, "\"5-2\""), RangeOutcome::Ignore);
    }

    #[test]
    fn if_range_with_a_date_never_applies_the_range() {
        // A date is a second wide: a file rewritten to the same length within the same
        // second as the client's copy would be spliced onto the old bytes. RFC 9110
        // 13.1.5 wants a strong comparison, which a date cannot give, so a date
        // validator always gets the whole file, matching or not.
        for t in [99, 100, 101, 4_000_000_000] {
            let d = http_date(at(t, 0)).unwrap();
            let h = [(&RANGE, "bytes=0-1"), (&IF_RANGE, &d)];
            assert_eq!(range_of(10, &h), RangeOutcome::Ignore, "{t}");
        }
    }

    #[test]
    fn if_range_that_is_garbage_or_repeated_ignores_the_range() {
        for v in ["yesterday", "0", "Sun, 32 Nov 1994 08:49:37 GMT", "*"] {
            let h = [(&RANGE, "bytes=0-1"), (&IF_RANGE, v)];
            assert_eq!(range_of(10, &h), RangeOutcome::Ignore, "{v:?}");
        }
        let d = http_date(at(100, 0)).unwrap();
        let h = [(&RANGE, "bytes=0-1"), (&IF_RANGE, &d), (&IF_RANGE, &d)];
        assert_eq!(range_of(10, &h), RangeOutcome::Ignore);
        // If-Range without Range changes nothing.
        assert_eq!(range_of(10, &[(&IF_RANGE, &d)]), RangeOutcome::Ignore);
    }

    // Property: for every length and every shape, a Partial is inside the file.
    #[test]
    fn a_partial_always_lies_inside_the_file() {
        let numbers = ["0", "1", "2", "9", "10", "11", "18446744073709551615"];
        for len in [0u64, 1, 2, 9, 10, 11] {
            for a in numbers {
                for b in numbers {
                    for v in [
                        format!("bytes={a}-{b}"),
                        format!("bytes={a}-"),
                        format!("bytes=-{b}"),
                    ] {
                        let h = headers(&[(&RANGE, &v)]);
                        if let RangeOutcome::Partial {
                            start,
                            end_inclusive,
                        } = parse_range(&h, len, ETAG)
                        {
                            assert!(start <= end_inclusive && end_inclusive < len, "{len} {v}");
                        }
                    }
                }
            }
        }
    }
}
