//! OCI HTTP request signing, version 1 (draft-cavage HTTP signatures, RSA-SHA256), as OCI's
//! identity and DNS APIs need it.

use aws_lc_rs::rand::SystemRandom;
use aws_lc_rs::rsa::KeyPair;
use aws_lc_rs::{digest, signature};
use base64::Engine;
use base64::engine::general_purpose::STANDARD;
use http::header::{AUTHORIZATION, CONTENT_LENGTH, CONTENT_TYPE, DATE, HOST};
use http::header::{HeaderMap, HeaderName, HeaderValue};
use std::time::SystemTime;
use url::Url;

const BODY_HEADERS: [&str; 3] = ["content-length", "content-type", "x-content-sha256"];

/// Whether a request with this method signs its body.
fn has_body(method: &str) -> bool {
    matches!(
        method.to_ascii_uppercase().as_str(),
        "POST" | "PUT" | "PATCH"
    )
}

/// The `host` header for `url`: the host, and the port when the URL names one.
fn host_header(url: &Url) -> String {
    match (url.host_str().unwrap_or_default(), url.port()) {
        (h, Some(p)) => format!("{h}:{p}"),
        (h, None) => h.to_string(),
    }
}

/// The path and query as sent.
fn request_target(url: &Url) -> String {
    match url.query() {
        Some(q) => format!("{}?{q}", url.path()),
        None => url.path().to_string(),
    }
}

/// The headers to sign, in order, with their values. `date` is taken from `headers` when
/// present, otherwise the current time; `content-type` from `headers`, otherwise
/// `application/json`.
fn signed_headers(
    method: &str,
    url: &Url,
    headers: &HeaderMap,
    body: &[u8],
) -> Vec<(&'static str, String)> {
    let date = headers
        .get(DATE)
        .and_then(|v| v.to_str().ok())
        .map(str::to_string)
        .unwrap_or_else(|| httpdate::fmt_http_date(SystemTime::now()));
    let mut out = vec![
        ("date", date),
        (
            "(request-target)",
            format!("{} {}", method.to_ascii_lowercase(), request_target(url)),
        ),
        ("host", host_header(url)),
    ];
    if has_body(method) {
        let content_type = headers
            .get(CONTENT_TYPE)
            .and_then(|v| v.to_str().ok())
            .unwrap_or("application/json")
            .to_string();
        let hash = STANDARD.encode(digest::digest(&digest::SHA256, body));
        out.push((BODY_HEADERS[0], body.len().to_string()));
        out.push((BODY_HEADERS[1], content_type));
        out.push((BODY_HEADERS[2], hash));
    }
    out
}

/// The string OCI signs for this request: `name: value` lines joined by `\n`.
pub fn signing_string(method: &str, url: &Url, headers: &HeaderMap, body: &[u8]) -> String {
    join(&signed_headers(method, url, headers, body))
}

fn join(signed: &[(&str, String)]) -> String {
    signed
        .iter()
        .map(|(n, v)| format!("{n}: {v}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// Sign a request. `headers` may carry the request's `date` and `content-type`; both get
/// defaults. Returns the headers to send: `date`, `host`, `authorization`, and for POST, PUT and
/// PATCH also `content-length`, `content-type` and `x-content-sha256`. The `authorization`
/// value is marked sensitive.
pub fn sign(
    method: &str,
    url: &Url,
    headers: &HeaderMap,
    body: &[u8],
    key_id: &str,
    key: &KeyPair,
) -> HeaderMap {
    let signed = signed_headers(method, url, headers, body);
    let string = join(&signed);
    let mut sig = vec![0u8; key.public_modulus_len()];
    key.sign(
        &signature::RSA_PKCS1_SHA256,
        &SystemRandom::new(),
        string.as_bytes(),
        &mut sig,
    )
    .expect("RSA PKCS#1 v1.5 signing with a buffer of the modulus length succeeds");
    let names = signed.iter().map(|(n, _)| *n).collect::<Vec<_>>().join(" ");
    let authorization = format!(
        "Signature version=\"1\",keyId=\"{key_id}\",algorithm=\"rsa-sha256\",headers=\"{names}\",signature=\"{}\"",
        STANDARD.encode(&sig)
    );

    let mut out = HeaderMap::new();
    for (name, value) in &signed {
        let name = match *name {
            "(request-target)" => continue,
            "date" => DATE,
            "host" => HOST,
            "content-length" => CONTENT_LENGTH,
            "content-type" => CONTENT_TYPE,
            other => HeaderName::from_static(other),
        };
        if let Ok(v) = HeaderValue::from_str(value) {
            out.insert(name, v);
        }
    }
    // A key id is an OCID path or `ST$<token>`; anything else cannot be a header value, and
    // the request is then sent unsigned and refused.
    if let Ok(mut auth) = HeaderValue::from_str(&authorization) {
        auth.set_sensitive(true);
        out.insert(AUTHORIZATION, auth);
    }
    out
}
