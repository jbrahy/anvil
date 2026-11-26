//! AWS Signature Version 4 request signing, as Route53 needs it.

use aws_lc_rs::{digest, hmac};
use http::header::{AUTHORIZATION, HeaderMap, HeaderName, HeaderValue};
use time::OffsetDateTime;
use time::macros::format_description;
use url::Url;
use zeroize::Zeroizing;

const ALGORITHM: &str = "AWS4-HMAC-SHA256";

/// Sign a request. `headers` are the request's own headers that must be signed (for example
/// `content-type`); `host` and `x-amz-date` are added here. Returns the headers to send in
/// addition: `x-amz-date` and `authorization`.
#[allow(clippy::too_many_arguments)]
pub fn sign(
    method: &str,
    url: &Url,
    headers: &HeaderMap,
    body: &[u8],
    access_key_id: &str,
    secret: &str,
    region: &str,
    service: &str,
    time: OffsetDateTime,
) -> HeaderMap {
    let time = time.to_offset(time::UtcOffset::UTC);
    let amz_date = time
        .format(format_description!(
            "[year][month][day]T[hour][minute][second]Z"
        ))
        .expect("a UTC time formats");
    let date = &amz_date[..8];

    let host = match (url.host_str().unwrap_or_default(), url.port()) {
        (h, Some(p)) => format!("{h}:{p}"),
        (h, None) => h.to_string(),
    };
    // Header name -> trimmed, whitespace-collapsed value, sorted by name.
    let mut canon: Vec<(String, String)> = vec![
        ("host".into(), host),
        ("x-amz-date".into(), amz_date.clone()),
    ];
    for (name, value) in headers {
        let name = name.as_str().to_string();
        if matches!(name.as_str(), "host" | "x-amz-date" | "authorization") {
            continue;
        }
        let value = String::from_utf8_lossy(value.as_bytes());
        canon.push((name, value.split_whitespace().collect::<Vec<_>>().join(" ")));
    }
    canon.sort();
    let canonical_headers: String = canon.iter().map(|(n, v)| format!("{n}:{v}\n")).collect();
    let signed_headers = canon
        .iter()
        .map(|(n, _)| n.as_str())
        .collect::<Vec<_>>()
        .join(";");

    // The path in the request is already encoded once; the canonical form encodes it again.
    let canonical_uri = encode(url.path(), false);
    let mut query: Vec<(String, String)> = url
        .query_pairs()
        .map(|(k, v)| (encode(&k, true), encode(&v, true)))
        .collect();
    query.sort();
    let canonical_query = query
        .iter()
        .map(|(k, v)| format!("{k}={v}"))
        .collect::<Vec<_>>()
        .join("&");

    let canonical_request = format!(
        "{method}\n{canonical_uri}\n{canonical_query}\n{canonical_headers}\n{signed_headers}\n{}",
        hex(digest::digest(&digest::SHA256, body).as_ref())
    );
    let scope = format!("{date}/{region}/{service}/aws4_request");
    let string_to_sign = format!(
        "{ALGORITHM}\n{amz_date}\n{scope}\n{}",
        hex(digest::digest(&digest::SHA256, canonical_request.as_bytes()).as_ref())
    );

    let k_secret = Zeroizing::new(format!("AWS4{secret}"));
    let k_date = hmac_sha256(k_secret.as_bytes(), date.as_bytes());
    let k_region = hmac_sha256(&k_date, region.as_bytes());
    let k_service = hmac_sha256(&k_region, service.as_bytes());
    let k_signing = Zeroizing::new(hmac_sha256(&k_service, b"aws4_request"));
    let signature = hex(&hmac_sha256(&k_signing, string_to_sign.as_bytes()));

    let authorization = format!(
        "{ALGORITHM} Credential={access_key_id}/{scope}, SignedHeaders={signed_headers}, Signature={signature}"
    );
    let mut out = HeaderMap::new();
    out.insert(
        HeaderName::from_static("x-amz-date"),
        HeaderValue::from_str(&amz_date).expect("a date is a header value"),
    );
    let mut auth = HeaderValue::from_str(&authorization)
        .expect("an authorization header holds visible ASCII only");
    auth.set_sensitive(true);
    out.insert(AUTHORIZATION, auth);
    out
}

fn hmac_sha256(key: &[u8], data: &[u8]) -> Vec<u8> {
    let key = hmac::Key::new(hmac::HMAC_SHA256, key);
    hmac::sign(&key, data).as_ref().to_vec()
}

fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    bytes.iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

/// Percent-encode everything but the unreserved characters (and `/` in a path).
fn encode(s: &str, encode_slash: bool) -> String {
    use std::fmt::Write;
    let mut out = String::with_capacity(s.len());
    for b in s.bytes() {
        if b.is_ascii_alphanumeric()
            || matches!(b, b'-' | b'_' | b'.' | b'~')
            || (b == b'/' && !encode_slash)
        {
            out.push(b as char);
        } else {
            let _ = write!(out, "%{b:02X}");
        }
    }
    out
}
