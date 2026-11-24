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
    let reject = |status, reason| Reject { status, reason };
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
    let mut hosts = headers.get_all(http::header::HOST).iter();
    let host_header = match (hosts.next(), hosts.next()) {
        (Some(v), None) => v.clone(),
        (None, _) => return Err(reject(StatusCode::BAD_REQUEST, "missing host")),
        _ => return Err(reject(StatusCode::BAD_REQUEST, "duplicate host")),
    };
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
}
