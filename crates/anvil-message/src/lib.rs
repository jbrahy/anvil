//! Protocol-neutral request checks shared by the HTTP/1 codec and HTTP/2.

mod hop;

use anvil_policy::{Host, NormalizedPath};
use http::{HeaderMap, HeaderValue, Method, StatusCode};

pub use hop::{header_value_ok, strip_hop_by_hop};

/// A rejected request. `reason` is a fixed phrase for logs, never client data.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Reject {
    pub status: StatusCode,
    pub reason: &'static str,
}

/// A request that passed every shared check.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidRequest {
    pub host: Host,
    pub host_header: HeaderValue,
    pub path: NormalizedPath,
    pub query: Option<String>,
}

const ALLOWED: [Method; 7] = [
    Method::GET,
    Method::HEAD,
    Method::POST,
    Method::PUT,
    Method::DELETE,
    Method::OPTIONS,
    Method::PATCH,
];

/// Checks method, then target, then path, then Host.
pub fn validate_request(
    method: &Method,
    target: &str,
    headers: &HeaderMap,
) -> Result<ValidRequest, Reject> {
    validate(method, target, || {
        let mut hosts = headers.get_all(http::header::HOST).iter();
        match (hosts.next(), hosts.next()) {
            (Some(v), None) => Ok(v.clone()),
            (None, _) => Err(reject(StatusCode::BAD_REQUEST, "missing host")),
            _ => Err(reject(StatusCode::BAD_REQUEST, "duplicate host")),
        }
    })
}

/// Fields that only make sense on an HTTP/1 connection (RFC 9113 8.2.2).
const CONNECTION_SPECIFIC: [&str; 5] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "transfer-encoding",
    "upgrade",
];

/// The HTTP/2 entry point. `:authority` is required and becomes the Host; a Host header
/// that names something else, a header value with a forbidden byte, or a
/// connection-specific field (`te` other than `trailers` included) is 400. Then the same
/// method, target, path and Host rules as `validate_request`. `path` is `:path`.
pub fn validate_h2_request(
    method: &Method,
    authority: Option<&str>,
    path: &str,
    headers: &HeaderMap,
) -> Result<ValidRequest, Reject> {
    let bad = |reason| reject(StatusCode::BAD_REQUEST, reason);
    let authority = authority.ok_or_else(|| bad("missing authority"))?;
    let mut hosts = headers.get_all(http::header::HOST).iter();
    match (hosts.next(), hosts.next()) {
        (None, _) => {}
        (Some(h), None) if h.as_bytes().eq_ignore_ascii_case(authority.as_bytes()) => {}
        _ => return Err(bad("host differs from authority")),
    }
    if !headers.values().all(|v| header_value_ok(v.as_bytes())) {
        return Err(bad("invalid header value"));
    }
    if CONNECTION_SPECIFIC.iter().any(|n| headers.contains_key(*n))
        || headers
            .get_all(http::header::TE)
            .iter()
            .any(|v| v != "trailers")
    {
        return Err(bad("connection-specific header"));
    }
    validate(method, path, || {
        HeaderValue::from_str(authority).map_err(|_| bad("invalid host"))
    })
}

/// The `Expect` rule shared by HTTP/1.1 and HTTP/2: no field is `Ok(false)`, exactly one
/// `100-continue` (case-insensitive, optional whitespace) is `Ok(true)`, anything else
/// (another expectation, or several fields) is 417.
pub fn expect_continue(headers: &HeaderMap) -> Result<bool, Reject> {
    let mut values = headers.get_all(http::header::EXPECT).iter();
    match (values.next(), values.next()) {
        (None, _) => Ok(false),
        (Some(v), None)
            if v.as_bytes()
                .trim_ascii()
                .eq_ignore_ascii_case(b"100-continue") =>
        {
            Ok(true)
        }
        _ => Err(reject(
            StatusCode::EXPECTATION_FAILED,
            "unsupported expectation",
        )),
    }
}

fn reject(status: StatusCode, reason: &'static str) -> Reject {
    Reject { status, reason }
}

/// Method, then target, then path, then the Host value `host` yields.
fn validate(
    method: &Method,
    target: &str,
    host: impl FnOnce() -> Result<HeaderValue, Reject>,
) -> Result<ValidRequest, Reject> {
    if !ALLOWED.contains(method) {
        return Err(reject(StatusCode::NOT_IMPLEMENTED, "method not allowed"));
    }
    let bad_target = |reason| reject(StatusCode::BAD_REQUEST, reason);
    if !target.starts_with('/') {
        return Err(bad_target("target is not origin-form"));
    }
    if !target
        .bytes()
        .all(|b| (0x21..=0x7e).contains(&b) && b != b'#')
    {
        return Err(bad_target("target has an invalid byte"));
    }
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q.to_owned())),
        None => (target, None),
    };
    let path =
        NormalizedPath::parse(path).map_err(|_| reject(StatusCode::BAD_REQUEST, "invalid path"))?;
    let host_header = host()?;
    let host = host_header
        .to_str()
        .ok()
        .and_then(|h| Host::parse(h).ok())
        .ok_or_else(|| reject(StatusCode::BAD_REQUEST, "invalid host"))?;
    Ok(ValidRequest {
        host,
        host_header,
        path,
        query,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hdrs(host: &str) -> HeaderMap {
        let mut h = HeaderMap::new();
        h.insert("host", HeaderValue::from_str(host).unwrap());
        h
    }

    fn status(m: &Method, t: &str, h: &HeaderMap) -> StatusCode {
        validate_request(m, t, h).unwrap_err().status
    }

    #[test]
    fn allowed_methods_pass() {
        for m in ["GET", "HEAD", "POST", "PUT", "DELETE", "OPTIONS", "PATCH"] {
            let m = Method::from_bytes(m.as_bytes()).unwrap();
            assert!(validate_request(&m, "/", &hdrs("a.example")).is_ok(), "{m}");
        }
    }

    #[test]
    fn connect_trace_and_junk_are_501() {
        for m in ["CONNECT", "TRACE", "FOO"] {
            let m = Method::from_bytes(m.as_bytes()).unwrap();
            assert_eq!(status(&m, "a.example:443", &hdrs("a.example")), 501);
            assert_eq!(status(&m, "/", &hdrs("a.example")), 501);
        }
    }

    #[test]
    fn targets() {
        let h = hdrs("a.example");
        for t in [
            "*",
            "http://a.example/",
            "a",
            "/a#b",
            "/a b",
            "/\x7f",
            "/caf\u{e9}",
            "",
        ] {
            assert_eq!(status(&Method::GET, t, &h), 400, "{t:?}");
        }
        let v = validate_request(&Method::GET, "/a?b=c", &h).unwrap();
        assert_eq!(v.query.as_deref(), Some("b=c"));
        let v = validate_request(&Method::GET, "/a?", &h).unwrap();
        assert_eq!(v.query.as_deref(), Some(""));
        let v = validate_request(&Method::GET, "/a", &h).unwrap();
        assert_eq!(v.query, None);
    }

    #[test]
    fn host_missing_400() {
        assert_eq!(status(&Method::GET, "/", &HeaderMap::new()), 400);
    }

    #[test]
    fn host_twice_400() {
        let mut h = hdrs("a.example");
        h.append("host", HeaderValue::from_static("b.example"));
        assert_eq!(status(&Method::GET, "/", &h), 400);
    }

    #[test]
    fn host_invalid_400() {
        for bad in ["a..b", "", "[::1"] {
            assert_eq!(status(&Method::GET, "/", &hdrs(bad)), 400, "{bad:?}");
        }
    }

    #[test]
    fn host_with_port_ok() {
        let v = validate_request(&Method::GET, "/", &hdrs("A.example:8080")).unwrap();
        assert_eq!(v.host.as_str(), "a.example");
        assert_eq!(v.host_header, "A.example:8080");
    }

    #[test]
    fn path_errors_are_400() {
        let h = hdrs("a.example");
        for t in ["/a/../b", "/a%2fb"] {
            assert_eq!(status(&Method::GET, t, &h), 400, "{t:?}");
        }
    }

    fn h2_hdrs(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (n, v) in pairs {
            h.append(
                http::HeaderName::from_bytes(n.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    fn h2_status(authority: Option<&str>, path: &str, pairs: &[(&str, &str)]) -> StatusCode {
        validate_h2_request(&Method::GET, authority, path, &h2_hdrs(pairs))
            .unwrap_err()
            .status
    }

    /// Regression caught: `:authority` is ignored and the request is routed with no Host.
    #[test]
    fn h2_authority_becomes_host() {
        let v = validate_h2_request(
            &Method::GET,
            Some("A.example:8443"),
            "/a?b",
            &HeaderMap::new(),
        )
        .unwrap();
        assert_eq!(v.host.as_str(), "a.example");
        assert_eq!(v.host_header, "A.example:8443");
        assert_eq!(v.path.raw(), "/a");
        assert_eq!(v.query.as_deref(), Some("b"));
        assert_eq!(h2_status(None, "/", &[]), 400);
        assert_eq!(h2_status(None, "/", &[("host", "a.example")]), 400);
        assert_eq!(h2_status(Some("a..b"), "/", &[]), 400);
        assert_eq!(h2_status(Some("user@a.example"), "/", &[]), 400);
    }

    /// The `{uri}` placeholder's inputs. Only an origin-form target reaches a rule, so the
    /// path always starts with `/` and never carries a scheme or host: an absolute-form or
    /// authority-form target is a 400 on HTTP/1 and as an HTTP/2 `:path`. "No `?`" and "an
    /// empty query" stay apart on both, including after HTTP/2's own `:path` parse.
    #[test]
    fn uri_inputs_are_origin_form_and_keep_an_empty_query() {
        let h = hdrs("a.example");
        for t in [
            "http://evil.example/p?q",
            "https://evil.example",
            "HTTP://evil.example/p",
            "evil.example:443",
            "evil.example/p",
        ] {
            assert_eq!(status(&Method::GET, t, &h), 400, "{t:?}");
            assert_eq!(h2_status(Some("a.example"), t, &[]), 400, "h2 {t:?}");
        }
        for (target, query) in [("/a?", Some("")), ("/a", None), ("/a?x=1", Some("x=1"))] {
            let v = validate_request(&Method::GET, target, &h).unwrap();
            assert_eq!(v.query.as_deref(), query, "{target}");
            let pq = http::uri::PathAndQuery::try_from(target).unwrap();
            let v = validate_h2_request(&Method::GET, Some("a.example"), pq.as_str(), &h).unwrap();
            assert_eq!(v.query.as_deref(), query, "h2 {target}");
        }
    }

    /// Regression caught: a Host header naming another site than `:authority` is accepted,
    /// so routing and the upstream could disagree about the site.
    #[test]
    fn h2_host_must_match_authority() {
        assert_eq!(
            h2_status(Some("a.example"), "/", &[("host", "b.example")]),
            400
        );
        assert_eq!(
            h2_status(
                Some("a.example"),
                "/",
                &[("host", "a.example"), ("host", "a.example")]
            ),
            400
        );
        let same = h2_hdrs(&[("host", "A.Example")]);
        let v = validate_h2_request(&Method::GET, Some("a.example"), "/", &same).unwrap();
        assert_eq!(v.host_header, "a.example");
    }

    /// Regression caught: connection-specific fields are passed through to the HTTP/1
    /// upstream path, where they would change framing or connection handling.
    #[test]
    fn h2_connection_specific_fields_400() {
        for (n, v) in [
            ("connection", "close"),
            ("keep-alive", "5"),
            ("proxy-connection", "keep-alive"),
            ("transfer-encoding", "chunked"),
            ("upgrade", "websocket"),
            ("te", "gzip"),
            ("te", "trailers, gzip"),
        ] {
            assert_eq!(
                h2_status(Some("a.example"), "/", &[(n, v)]),
                400,
                "{n}: {v}"
            );
        }
        let te = h2_hdrs(&[("te", "trailers")]);
        assert!(validate_h2_request(&Method::GET, Some("a.example"), "/", &te).is_ok());
    }

    /// The shared method, target and path rules still apply.
    #[test]
    fn h2_shared_rules() {
        let none = HeaderMap::new();
        let m = Method::from_bytes(b"CONNECT").unwrap();
        assert_eq!(
            validate_h2_request(&m, Some("a.example:443"), "", &none)
                .unwrap_err()
                .status,
            501
        );
        assert_eq!(h2_status(Some("a.example"), "*", &[]), 400);
        assert_eq!(h2_status(Some("a.example"), "/a/../b", &[]), 400);
        assert_eq!(h2_status(Some("a.example"), "", &[]), 400);
    }

    /// The one Expect rule for both protocols. Regression caught: a second expectation or
    /// an unknown one slips through and the request is proxied without it.
    #[test]
    fn expect_rule() {
        assert_eq!(expect_continue(&HeaderMap::new()), Ok(false));
        assert_eq!(
            expect_continue(&h2_hdrs(&[("expect", " 100-Continue ")])),
            Ok(true)
        );
        for bad in [
            &[("expect", "something")][..],
            &[("expect", "100-continue"), ("expect", "100-continue")],
        ] {
            assert_eq!(expect_continue(&h2_hdrs(bad)).unwrap_err().status, 417);
        }
    }
}
