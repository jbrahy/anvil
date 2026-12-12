//! Validators and conditional requests (RFC 9110 section 8.8 and 13.1 to 13.2): a weak
//! `ETag`, an IMF-fixdate `Last-Modified`, and the `If-None-Match` and `If-Modified-Since`
//! checks a GET or HEAD answers with 304. Pure: no file is touched here.

use http::HeaderMap;
use http::header::{IF_MODIFIED_SINCE, IF_NONE_MATCH};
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
}
