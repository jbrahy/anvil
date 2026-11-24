//! Hop-by-hop header removal and header value byte rules.

use http::{HeaderMap, HeaderName};

/// True when every byte is HTAB, SP, visible ASCII or obs-text.
pub fn header_value_ok(bytes: &[u8]) -> bool {
    bytes
        .iter()
        .all(|&b| b == b'\t' || b == b' ' || (0x21..=0x7e).contains(&b) || b >= 0x80)
}

/// Removes the fixed hop-by-hop fields and every field named in a `Connection` value.
pub fn strip_hop_by_hop(headers: &mut HeaderMap) {
    let named: Vec<HeaderName> = headers
        .get_all(http::header::CONNECTION)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .filter_map(|tok| HeaderName::from_bytes(tok.trim_ascii()).ok())
        .collect();
    for name in named {
        headers.remove(name);
    }
    for name in FIXED {
        headers.remove(name);
    }
}

const FIXED: [&str; 7] = [
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "transfer-encoding",
    "upgrade",
];

#[cfg(test)]
mod tests {
    use super::*;
    use http::HeaderValue;

    #[test]
    fn header_value_bytes() {
        for bad in [&b"a\0b"[..], b"a\rb", b"a\nb", b"a\x7fb"] {
            assert!(!header_value_ok(bad), "{bad:?}");
        }
        assert!(header_value_ok(b"a\tb c"));
        assert!(header_value_ok(b"caf\xe9"));
        assert!(header_value_ok(b""));
    }

    #[test]
    fn strip_hop_by_hop_named_in_connection() {
        let mut h = HeaderMap::new();
        h.append("connection", HeaderValue::from_static("close, X-Secret"));
        h.append("connection", HeaderValue::from_static("x-other"));
        for n in [
            "keep-alive",
            "proxy-connection",
            "te",
            "trailer",
            "transfer-encoding",
            "upgrade",
            "x-secret",
            "x-other",
            "x-keep",
        ] {
            h.append(n, HeaderValue::from_static("v"));
        }
        strip_hop_by_hop(&mut h);
        let names: Vec<_> = h.keys().map(|k| k.as_str().to_owned()).collect();
        assert_eq!(names, vec!["x-keep"]);
    }

    #[test]
    fn strip_hop_by_hop_bad_token_ignored() {
        let mut h = HeaderMap::new();
        h.insert("connection", HeaderValue::from_static("bad name"));
        h.insert("x-a", HeaderValue::from_static("v"));
        strip_hop_by_hop(&mut h);
        assert!(h.get("connection").is_none());
        assert!(h.get("x-a").is_some());
    }
}
