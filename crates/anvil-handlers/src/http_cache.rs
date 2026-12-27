//! Validators and conditional requests (RFC 9110 section 8.8 and 13.1 to 13.2): a weak
//! `ETag`, an IMF-fixdate `Last-Modified`, the `If-Match` and `If-Unmodified-Since`
//! preconditions a GET or HEAD answers with 412, and the `If-None-Match` and
//! `If-Modified-Since` checks it answers with 304; `Range` and `If-Range` (section 14); and which
//! content coding an `Accept-Encoding` allows (section 12.5.3). Pure: no file is touched
//! here.

use anvil_config::schema::Precompressed;
use http::HeaderMap;
use http::header::{
    ACCEPT_ENCODING, IF_MATCH, IF_MODIFIED_SINCE, IF_NONE_MATCH, IF_RANGE, IF_UNMODIFIED_SINCE,
    RANGE,
};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// What a request's conditional headers say to do.
#[derive(Debug, PartialEq, Eq)]
pub(crate) enum Conditional {
    /// Answer in full.
    Proceed,
    /// Answer 304: the client's copy is current.
    NotModified,
    /// Answer 412: the file is not the one the client's `If-Match` or
    /// `If-Unmodified-Since` asked for.
    PreconditionFailed,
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

/// The conditional headers of a GET or HEAD, in the order of RFC 9110 section 13.2.2:
///
/// 1. `If-Match`: the request goes on only when the whole value is `*`, or a listed tag
///    is the representation's by strong comparison (both tags strong and identical). A
///    weak `etag` therefore matches no tag at all, its own included. Otherwise
///    [`Conditional::PreconditionFailed`]. Several lines are one list. A value that is
///    not text fails.
/// 2. `If-Unmodified-Since`, read only when there is no `If-Match`: fails when the file's
///    mtime, cut to whole seconds, is after the date. A date that does not parse, or a
///    header repeated, is ignored.
/// 3. `If-None-Match` (weak comparison, `*` matches anything), and
/// 4. only when it is absent `If-Modified-Since`: not modified when the file's mtime, cut
///    to whole seconds, is not after the date. A date that does not parse, or a header
///    repeated, is ignored. "Not after" (RFC 9110 section 13.1.3), not "equal": a file
///    rolled back to an older mtime is a 304 to a client that sends only the date of the
///    newer copy.
///
/// `Range` and `If-Range` (step 5) are [`parse_range`], which the caller runs only on
/// [`Conditional::Proceed`].
pub(crate) fn evaluate(headers: &HeaderMap, etag: &str, mtime: SystemTime) -> Conditional {
    if headers.contains_key(IF_MATCH) {
        if !if_match_holds(headers, etag) {
            return Conditional::PreconditionFailed;
        }
    } else if let Some(date) = single_date(headers, &IF_UNMODIFIED_SINCE)
        && let (Some(m), Some(d)) = (whole_seconds(mtime), whole_seconds(date))
        && m > d
    {
        return Conditional::PreconditionFailed;
    }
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
    let Some(date) = single_date(headers, &IF_MODIFIED_SINCE) else {
        return Conditional::Proceed;
    };
    match (whole_seconds(mtime), whole_seconds(date)) {
        (Some(m), Some(d)) if m <= d => Conditional::NotModified,
        _ => Conditional::Proceed,
    }
}

/// Whether `If-Match` (present) lets the request go on: the whole value is `*`, or one of
/// its tags is `etag` by strong comparison.
fn if_match_holds(headers: &HeaderMap, etag: &str) -> bool {
    let mut lines = headers.get_all(IF_MATCH).iter();
    // `*` is the whole field or it is not `*`: in a list, or on two lines, it names nothing.
    if let (Some(only), None) = (lines.next(), lines.next())
        && only
            .to_str()
            .is_ok_and(|v| v.trim_matches([' ', '\t']) == "*")
    {
        return true;
    }
    !etag.starts_with("W/")
        && headers
            .get_all(IF_MATCH)
            .iter()
            .filter_map(|v| v.to_str().ok())
            .flat_map(|v| v.split(','))
            .map(|t| t.trim_matches([' ', '\t']))
            .any(|t| t == etag)
}

/// The date of the header `name` when it is sent once and parses as an HTTP date.
fn single_date(headers: &HeaderMap, name: &http::HeaderName) -> Option<SystemTime> {
    let mut values = headers.get_all(name).iter();
    let (Some(v), None) = (values.next(), values.next()) else {
        return None;
    };
    httpdate::parse_http_date(v.to_str().ok()?).ok()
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
/// bytes whose validator is `etag`.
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

/// The most `Accept-Encoding` list members read, over all of its header lines. A
/// browser sends four or five.
pub(crate) const MAX_ACCEPT_ENCODINGS: usize = 16;

/// The content codings of `Accept-Encoding` (RFC 9110 section 12.5.3) with their weights:
/// each name lowercased, `*` kept as itself, a member without a weight at `1.0`, in the
/// order sent. Several header lines are one list, and empty members are skipped.
///
/// All or nothing: the list is empty when there is no header, and also when any member
/// is not `token [ OWS ";" OWS "q=" qvalue ]` exactly (a weight over 1 or with more than
/// three decimals, another parameter, a byte outside visible ASCII) or when there are
/// more than [`MAX_ACCEPT_ENCODINGS`] members. A header that is not understood in full
/// selects no coding, so the unencoded file answers: skipping the one bad member could
/// drop the `q=0` that refused a coding.
///
/// `identity` is a member like any other here and is never weighed by
/// [`pick_encoding`], which chooses among sidecar codings only: `identity;q=0` does not
/// make the unencoded file unacceptable, and it is what answers when no sidecar does
/// (there is no 406).
pub(crate) fn acceptable_encodings(headers: &HeaderMap) -> Vec<(String, f32)> {
    let mut out = Vec::new();
    for value in headers.get_all(ACCEPT_ENCODING) {
        let Ok(value) = value.to_str() else {
            return Vec::new();
        };
        for member in value.split(',') {
            let member = member.trim_matches([' ', '\t']);
            if member.is_empty() {
                continue;
            }
            let Some(parsed) = parse_coding(member) else {
                return Vec::new();
            };
            if out.len() == MAX_ACCEPT_ENCODINGS {
                return Vec::new();
            }
            out.push(parsed);
        }
    }
    out
}

/// One `Accept-Encoding` member, already trimmed: a coding name and its weight.
fn parse_coding(member: &str) -> Option<(String, f32)> {
    let (name, weight) = match member.split_once(';') {
        Some((name, weight)) => (name.trim_end_matches([' ', '\t']), Some(weight)),
        None => (member, None),
    };
    if name.is_empty() || !name.bytes().all(is_tchar) {
        return None;
    }
    let q = match weight {
        Some(w) => {
            let w = w.trim_start_matches([' ', '\t']);
            let digits = w.strip_prefix("q=").or_else(|| w.strip_prefix("Q="))?;
            parse_qvalue(digits)?
        }
        None => 1.0,
    };
    Some((name.to_ascii_lowercase(), q))
}

/// A `token` character (RFC 9110 section 5.6.2).
fn is_tchar(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b)
}

/// `qvalue` (RFC 9110 section 12.4.2): `0` or `1`, then at most three decimals, which
/// are all zero after a `1`. Nothing else: no sign, no exponent, no missing integer part.
fn parse_qvalue(s: &str) -> Option<f32> {
    let (whole, decimals) = match s.split_once('.') {
        Some((whole, decimals)) => (whole, decimals),
        None => (s, ""),
    };
    if decimals.len() > 3 || !decimals.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    // Thousandths, so `0.5` and `0.500` are the same weight exactly.
    let thousandths = decimals
        .bytes()
        .chain(std::iter::repeat(b'0'))
        .take(3)
        .fold(0u16, |n, b| n * 10 + u16::from(b - b'0'));
    match (whole, thousandths) {
        ("0", n) => Some(f32::from(n) / 1000.0),
        ("1", 0) => Some(1.0),
        _ => None,
    }
}

/// The `Accept-Encoding` and `Content-Encoding` name of a sidecar's coding.
pub(crate) fn coding_name(encoding: Precompressed) -> &'static str {
    match encoding {
        Precompressed::Br => "br",
        Precompressed::Zst => "zstd",
        Precompressed::Gz => "gzip",
    }
}

/// The weight the client gave `encoding`, when it accepts it at all: the lowest weight
/// among the members that name it (so one `q=0` refuses it wherever it stands), or with
/// none naming it the lowest `*`. `x-gzip` names `gzip` (RFC 9110 section 8.4.1.3).
/// `None` when it is not accepted: not named and no `*`, or a weight that is not above 0.
fn weight_of(accepted: &[(String, f32)], encoding: Precompressed) -> Option<f32> {
    let name = coding_name(encoding);
    let lowest = |named: &dyn Fn(&str) -> bool| {
        accepted
            .iter()
            .filter(|(token, _)| named(token))
            // A weight that is not a number refuses, like 0.
            .map(|(_, q)| if q.is_nan() { 0.0 } else { *q })
            .reduce(f32::min)
    };
    let alias = |t: &str| t == name || (encoding == Precompressed::Gz && t == "x-gzip");
    lowest(&alias)
        .or_else(|| lowest(&|t| t == "*"))
        .filter(|q| *q > 0.0)
}

/// The one of `configured` to serve for what the client `accepted` (the output of
/// [`acceptable_encodings`]): the accepted one with the highest weight, and among equal
/// weights the one listed first in `configured`. `None` when the client accepts none of
/// them; a coding that is not in `configured` is never picked.
pub(crate) fn pick_encoding(
    accepted: &[(String, f32)],
    configured: &[Precompressed],
) -> Option<Precompressed> {
    let mut best: Option<(Precompressed, f32)> = None;
    for &encoding in configured {
        if let Some(q) = weight_of(accepted, encoding)
            && best.is_none_or(|(_, top)| q > top)
        {
            best = Some((encoding, q));
        }
    }
    best.map(|(encoding, _)| encoding)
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

    // Regression caught: `If-Match` is not read, so a request guarded by it is answered
    // from a file that is not the one the client named.
    #[test]
    fn if_match_star_passes_and_any_tag_fails() {
        let h = headers(&[(&IF_MATCH, "*")]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::Proceed);
        let h = headers(&[(&IF_MATCH, " * ")]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::Proceed);
        // Strong comparison: the file's own weak tag does not match itself, with or
        // without its prefix, alone or in a list.
        for v in [
            "W/\"5-1\"",
            "\"5-1\"",
            "\"a\", W/\"5-1\", \"5-1\"",
            "\"other\"",
            "",
            "garbage",
            // `*` is the whole value or it is not `*`.
            "*, \"5-1\"",
            "\"5-1\", *",
        ] {
            let h = headers(&[(&IF_MATCH, v)]);
            assert_eq!(
                evaluate(&h, ETAG, at(10, 0)),
                Conditional::PreconditionFailed,
                "{v:?}"
            );
        }
        // Two lines are one list, and `*` in a list is not `*`.
        let h = headers(&[(&IF_MATCH, "*"), (&IF_MATCH, "*")]);
        assert_eq!(
            evaluate(&h, ETAG, at(10, 0)),
            Conditional::PreconditionFailed
        );
        // Bytes that are not text cannot name the file.
        let h = HeaderMap::from_iter([(IF_MATCH, HeaderValue::from_bytes(b"\xe9").unwrap())]);
        assert_eq!(
            evaluate(&h, ETAG, at(10, 0)),
            Conditional::PreconditionFailed
        );
        // A strong tag of the representation would match, were one ever made.
        let h = headers(&[(&IF_MATCH, "\"a\", \"5-1\"")]);
        assert_eq!(evaluate(&h, "\"5-1\"", at(10, 0)), Conditional::Proceed);
        let h = headers(&[(&IF_MATCH, "W/\"5-1\"")]);
        assert_eq!(
            evaluate(&h, "\"5-1\"", at(10, 0)),
            Conditional::PreconditionFailed
        );
    }

    // Regression caught: the order of RFC 9110 section 13.2.2 is not kept, so a failed
    // `If-Match` is answered 304 by an `If-None-Match` that matches, or a passed one
    // skips the checks after it.
    #[test]
    fn if_match_is_judged_before_if_none_match() {
        let h = headers(&[(&IF_MATCH, "\"x\""), (&IF_NONE_MATCH, "W/\"5-1\"")]);
        assert_eq!(
            evaluate(&h, ETAG, at(10, 0)),
            Conditional::PreconditionFailed
        );
        let h = headers(&[(&IF_MATCH, "\"x\""), (&IF_NONE_MATCH, "*")]);
        assert_eq!(
            evaluate(&h, ETAG, at(10, 0)),
            Conditional::PreconditionFailed
        );
        let h = headers(&[(&IF_MATCH, "*"), (&IF_NONE_MATCH, "W/\"5-1\"")]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::NotModified);
        let h = headers(&[(&IF_MATCH, "*"), (&IF_NONE_MATCH, "\"other\"")]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::Proceed);
        let late = http_date(at(2_000_000_000, 0)).unwrap();
        let h = headers(&[(&IF_MATCH, "*"), (&IF_MODIFIED_SINCE, &late)]);
        assert_eq!(evaluate(&h, ETAG, at(10, 0)), Conditional::NotModified);
    }

    // Regression caught: `If-Unmodified-Since` is not read, or is read although
    // `If-Match` is present, or compares the sub-second part of the mtime.
    #[test]
    fn if_unmodified_since_fails_only_when_the_file_is_later_and_if_match_is_absent() {
        let d = http_date(at(100, 0)).unwrap();
        let h = headers(&[(&IF_UNMODIFIED_SINCE, &d)]);
        assert_eq!(evaluate(&h, ETAG, at(99, 0)), Conditional::Proceed);
        assert_eq!(evaluate(&h, ETAG, at(100, 0)), Conditional::Proceed);
        // Whole seconds: the file's own `Last-Modified` always passes.
        assert_eq!(
            evaluate(&h, ETAG, at(100, 999_999_999)),
            Conditional::Proceed
        );
        assert_eq!(
            evaluate(&h, ETAG, at(101, 0)),
            Conditional::PreconditionFailed
        );
        // A file from before 1970 is later than no date a header can hold.
        assert_eq!(
            evaluate(&h, ETAG, UNIX_EPOCH - Duration::from_secs(5)),
            Conditional::Proceed
        );
        // With `If-Match` the date is not read at all.
        let h = headers(&[(&IF_MATCH, "*"), (&IF_UNMODIFIED_SINCE, &d)]);
        assert_eq!(evaluate(&h, ETAG, at(101, 0)), Conditional::Proceed);
        // It is judged before `If-None-Match` and `If-Modified-Since`.
        let h = headers(&[(&IF_UNMODIFIED_SINCE, &d), (&IF_NONE_MATCH, "*")]);
        assert_eq!(
            evaluate(&h, ETAG, at(101, 0)),
            Conditional::PreconditionFailed
        );
        assert_eq!(evaluate(&h, ETAG, at(100, 0)), Conditional::NotModified);
        let h = headers(&[(&IF_UNMODIFIED_SINCE, &d), (&IF_MODIFIED_SINCE, &d)]);
        assert_eq!(
            evaluate(&h, ETAG, at(101, 0)),
            Conditional::PreconditionFailed
        );
    }

    #[test]
    fn an_if_unmodified_since_that_is_garbage_or_repeated_is_ignored() {
        for v in [
            "",
            "yesterday",
            "0",
            "Sun, 32 Nov 1994 08:49:37 GMT",
            "\u{e9}",
        ] {
            let h = HeaderMap::from_iter([(
                IF_UNMODIFIED_SINCE,
                HeaderValue::from_bytes(v.as_bytes()).unwrap(),
            )]);
            assert_eq!(
                evaluate(&h, ETAG, at(4_000_000_000, 0)),
                Conditional::Proceed,
                "{v:?}"
            );
        }
        let d = http_date(at(100, 0)).unwrap();
        let h = headers(&[(&IF_UNMODIFIED_SINCE, &d), (&IF_UNMODIFIED_SINCE, &d)]);
        assert_eq!(evaluate(&h, ETAG, at(101, 0)), Conditional::Proceed);
    }

    // Without the two precondition headers nothing is ever a 412.
    #[test]
    fn no_precondition_header_never_fails_a_precondition() {
        for h in [
            headers(&[]),
            headers(&[(&IF_NONE_MATCH, "\"x\"")]),
            headers(&[(&IF_MODIFIED_SINCE, "garbage")]),
            headers(&[(&IF_RANGE, "\"x\""), (&RANGE, "bytes=0-1")]),
        ] {
            assert_ne!(
                evaluate(&h, ETAG, at(4_000_000_000, 0)),
                Conditional::PreconditionFailed
            );
        }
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

    use Precompressed::{Br, Gz, Zst};

    /// What `value` as the one `Accept-Encoding` header picks from `configured`.
    fn pick(value: &str, configured: &[Precompressed]) -> Option<Precompressed> {
        let h = headers(&[(&ACCEPT_ENCODING, value)]);
        pick_encoding(&acceptable_encodings(&h), configured)
    }

    #[test]
    fn accept_encoding_is_parsed_to_lowercase_tokens_and_weights() {
        let h = headers(&[(&ACCEPT_ENCODING, "BR;q=0.5, *, gzip ; Q=0 ,,zstd;q=1.000")]);
        assert_eq!(
            acceptable_encodings(&h),
            vec![
                ("br".to_owned(), 0.5),
                ("*".to_owned(), 1.0),
                ("gzip".to_owned(), 0.0),
                ("zstd".to_owned(), 1.0),
            ]
        );
        // A second header line is more of the list.
        let h = headers(&[(&ACCEPT_ENCODING, "gzip"), (&ACCEPT_ENCODING, "br;q=0.001")]);
        assert_eq!(
            acceptable_encodings(&h),
            vec![("gzip".to_owned(), 1.0), ("br".to_owned(), 0.001)]
        );
    }

    // Regression caught: a coding the client refused with `q=0` is served anyway, so the
    // client gets bytes it said it cannot decode.
    #[test]
    fn q_zero_excludes_an_encoding() {
        assert_eq!(pick("br;q=0, gzip", &[Br, Gz]), Some(Gz));
        assert_eq!(pick("br;q=0, gzip", &[Br]), None);
        for zero in [
            "gzip;q=0",
            "gzip;q=0.",
            "gzip;q=0.0",
            "gzip;q=0.000",
            "gzip; q=0",
        ] {
            assert_eq!(pick(zero, &[Gz]), None, "{zero}");
        }
        assert_eq!(pick("gzip;q=0.001", &[Gz]), Some(Gz));
    }

    #[test]
    fn star_accepts_the_rest() {
        assert_eq!(pick("*", &[Zst, Br]), Some(Zst));
        // A coding named with q=0 is not rescued by the star.
        assert_eq!(pick("br;q=0, *", &[Br, Zst, Gz]), Some(Zst));
        assert_eq!(pick("*, br;q=0", &[Br]), None);
        assert_eq!(pick("*;q=0", &[Br, Zst, Gz]), None);
        assert_eq!(pick("*;q=0, gzip", &[Br, Gz]), Some(Gz));
        // The star's own weight is the weight of each coding it stands for.
        assert_eq!(pick("gzip;q=0.5, *", &[Gz, Br]), Some(Br));
        assert_eq!(pick("gzip, *;q=0.5", &[Br, Gz]), Some(Gz));
    }

    #[test]
    fn configured_order_breaks_ties() {
        assert_eq!(pick("gzip, br, zstd", &[Br, Zst, Gz]), Some(Br));
        assert_eq!(pick("gzip, br, zstd", &[Gz, Br, Zst]), Some(Gz));
        assert_eq!(pick("gzip;q=0.8, br;q=0.8", &[Br, Gz]), Some(Br));
        // Not a tie: the client's higher weight wins over the configured order.
        assert_eq!(pick("gzip;q=0.9, br;q=0.8", &[Br, Gz]), Some(Gz));
        // Only a configured coding is ever picked.
        assert_eq!(pick("zstd, gzip;q=0.1", &[Gz]), Some(Gz));
        assert_eq!(pick("zstd, br", &[Gz]), None);
        assert_eq!(pick("gzip", &[]), None);
    }

    #[test]
    fn no_accept_encoding_picks_nothing() {
        assert_eq!(
            pick_encoding(&acceptable_encodings(&HeaderMap::new()), &[Br, Zst, Gz]),
            None
        );
        for v in [
            "",
            " ",
            ",",
            "identity",
            "deflate, compress",
            "identity;q=0",
        ] {
            assert_eq!(pick(v, &[Br, Zst, Gz]), None, "{v:?}");
        }
    }

    #[test]
    fn coding_names_are_case_insensitive_and_x_gzip_is_gzip() {
        assert_eq!(pick("GZip", &[Gz]), Some(Gz));
        assert_eq!(pick("x-gzip", &[Gz]), Some(Gz));
        assert_eq!(pick("X-GZIP;q=0, gzip", &[Gz]), None);
        assert_eq!(pick("ZSTD", &[Zst]), Some(Zst));
        assert_eq!(pick("Br", &[Br]), Some(Br));
        // The sidecar's file extension is not a coding name.
        assert_eq!(pick("gz, zst", &[Gz, Zst]), None);
    }

    // Regression caught: the first or the last mention of a coding wins, so
    // `gzip, gzip;q=0` (or the reverse) serves a coding the client refused once.
    #[test]
    fn the_lowest_weight_wins_for_a_repeated_coding() {
        assert_eq!(pick("gzip, gzip;q=0", &[Gz]), None);
        assert_eq!(pick("gzip;q=0, gzip", &[Gz]), None);
        assert_eq!(pick("*;q=0, *", &[Gz]), None);
        assert_eq!(
            pick("gzip;q=0.2, gzip;q=0.9, br;q=0.5", &[Gz, Br]),
            Some(Br)
        );
    }

    // Regression caught: a list member that does not parse is skipped, so the rest of a
    // header we do not understand still picks a coding (`gzip;q=zero, *` would serve gzip
    // through the star).
    #[test]
    fn a_malformed_accept_encoding_picks_nothing() {
        for v in [
            "gzip;q=zero, *",
            "gzip;q=2",
            "gzip;q=1.5",
            "gzip;q=1.001",
            "gzip;q=0.0001",
            "gzip;q=-1",
            "gzip;q=+1",
            "gzip;q=",
            "gzip;q",
            "gzip;",
            "gzip;level=9",
            "gzip;q=1;q=1",
            "gzip br",
            ";q=1",
            "gz ip, br",
            "gzip;q=.5",
            "gzip;q=1e0",
            "gzip;q=NaN",
            "gzip;q=inf",
            "\"gzip\"",
            "gzip/br",
        ] {
            let h = headers(&[(&ACCEPT_ENCODING, v), (&ACCEPT_ENCODING, "br")]);
            assert_eq!(acceptable_encodings(&h), Vec::new(), "{v:?}");
            assert_eq!(pick(v, &[Br, Zst, Gz]), None, "{v:?}");
        }
        // Bytes that are not visible ASCII.
        let mut h = HeaderMap::new();
        h.insert(
            ACCEPT_ENCODING,
            HeaderValue::from_bytes(b"gzip, \xe9").unwrap(),
        );
        assert_eq!(acceptable_encodings(&h), Vec::new());
    }

    // The limit: `MAX_ACCEPT_ENCODINGS` members are read; one more and the header is not
    // negotiated at all (the original file answers).
    #[test]
    fn an_accept_encoding_list_is_read_up_to_its_limit_and_no_further() {
        let at = vec!["gzip"; MAX_ACCEPT_ENCODINGS].join(", ");
        let h = headers(&[(&ACCEPT_ENCODING, &at)]);
        assert_eq!(acceptable_encodings(&h).len(), MAX_ACCEPT_ENCODINGS);
        assert_eq!(pick(&at, &[Gz]), Some(Gz));
        let over = vec!["gzip"; MAX_ACCEPT_ENCODINGS + 1].join(", ");
        let h = headers(&[(&ACCEPT_ENCODING, &over)]);
        assert_eq!(acceptable_encodings(&h), Vec::new());
        assert_eq!(pick(&over, &[Gz]), None);
        // The limit counts across header lines, and empty members do not count.
        let lines: Vec<_> = (0..=MAX_ACCEPT_ENCODINGS)
            .map(|_| (&ACCEPT_ENCODING, "br"))
            .collect();
        assert_eq!(acceptable_encodings(&headers(&lines)), Vec::new());
        let padded = format!("{},,,,", at);
        assert_eq!(pick(&padded, &[Gz]), Some(Gz));
    }

    // A weight that is not a number between 0 and 1 (only a caller other than
    // `acceptable_encodings` can pass one) never picks a coding and never panics.
    #[test]
    fn a_weight_out_of_range_never_picks() {
        for q in [f32::NAN, -1.0, 0.0, -0.0, f32::NEG_INFINITY] {
            assert_eq!(pick_encoding(&[("gzip".to_owned(), q)], &[Gz]), None);
            assert_eq!(pick_encoding(&[("*".to_owned(), q)], &[Gz]), None);
        }
        assert_eq!(
            pick_encoding(
                &[("gzip".to_owned(), f32::NAN), ("br".to_owned(), 0.1)],
                &[Gz, Br]
            ),
            Some(Br)
        );
    }
}
