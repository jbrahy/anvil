//! The `forward_auth` action: its compiled form, its limits and its load-time rules.

use crate::compile::PROXY_OWNED_HEADERS;
use crate::forwarding::CLIENT_FORWARDING_HEADERS;
use anvil_config::schema::{ForwardAuthAction, OnDeny, Upstream};
use http::{HeaderName, HeaderValue, Uri};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

/// How long the whole auth subrequest may take when the action sets no `timeout`.
pub const DEFAULT_FORWARD_AUTH_TIMEOUT: Duration = Duration::from_secs(2);
/// The most names in each of `copy_request` and `copy_response`.
pub const MAX_FORWARD_AUTH_NAMES: usize = 32;
/// The most bytes in one header name of those lists.
pub const MAX_FORWARD_AUTH_NAME: usize = 256;
/// The most bytes in `uri`.
pub const MAX_FORWARD_AUTH_URI: usize = 2048;
/// The most bytes in an `on_deny` redirect target.
pub const MAX_FORWARD_AUTH_REDIRECT: usize = 2048;

const MIN_TIMEOUT: Duration = Duration::from_millis(100);
const MAX_TIMEOUT: Duration = Duration::from_secs(30);

/// A compiled `forward_auth` action. Every field passed the load-time rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForwardAuth {
    /// A declared `[upstreams.<name>]`.
    pub upstream: String,
    /// Origin-form: the fixed path, and query if any, the auth service is asked.
    pub uri: Uri,
    /// Request header names shown to the auth service, as listed.
    pub copy_request: Vec<HeaderName>,
    /// Auth response header names set on the request when it is allowed, as listed.
    pub copy_response: Vec<HeaderName>,
    pub on_deny: AuthDeny,
    /// Bounds the whole subrequest.
    pub timeout: Duration,
}

/// What the `forward_auth` rules a request met ask of the gate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthPlan {
    /// Ask this action's auth service before anything answers the request.
    Gate(Arc<ForwardAuth>),
    /// Two different `forward_auth` actions marked the request: it is refused, never
    /// judged by one of them.
    Conflict,
}

/// What a client gets when the auth service answers 401 or 403.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AuthDeny {
    /// The auth service's own status and body.
    Respond,
    /// A redirect to this fixed target.
    Redirect(HeaderValue),
}

/// Request header names `copy_request` may not list, besides `PROXY_OWNED_HEADERS`:
/// `Host` and the three `X-Forwarded-*` names are stated by anvil from the typed request,
/// and a payment signature is a bearer instrument only anvil may submit.
const COPY_REQUEST_REFUSED: [&str; 6] = [
    "host",
    "x-forwarded-method",
    "x-forwarded-uri",
    "x-forwarded-host",
    "payment-signature",
    "payment-authorization",
];

/// Header names `copy_response` may not list, besides `PROXY_OWNED_HEADERS` and
/// `CLIENT_FORWARDING_HEADERS`: the auth service's answer would become a header of the
/// proxied request that anvil states itself, or a payment only anvil may submit.
const COPY_RESPONSE_REFUSED: [&str; 6] = [
    "host",
    "forwarded",
    "x-forwarded-for",
    "x-forwarded-proto",
    "payment-signature",
    "payment-authorization",
];

/// The punctuation fixed text may hold besides ASCII letters and digits: what RFC 3986
/// allows in a path, a query and an authority. A fragment's `#` is allowed where the
/// caller says so.
const TEXT_PUNCTUATION: &str = "-._~!$&'()*+,;=:@/?%[]";

/// The one character rule of `uri` and of both `redirect` forms: ASCII letters and
/// digits, `TEXT_PUNCTUATION` and, with `fragment`, `#`. So no space, control or
/// non-ASCII character, no `\` (browsers and some servers read it as `/`), no `{` or `}`
/// (nobody should expect a template) and no quote or angle bracket. The error names the
/// first character that breaks it.
fn text(key: &str, src: &str, fragment: bool) -> Result<(), String> {
    let allowed = |c: char| {
        c.is_ascii_alphanumeric() || TEXT_PUNCTUATION.contains(c) || (fragment && c == '#')
    };
    match src.chars().find(|c| !allowed(*c)) {
        None => Ok(()),
        Some(c) => Err(format!(
            "forward_auth {key} {src:?} has the character {c:?}, which is not allowed: it is \
             fixed text of ASCII letters, digits and {TEXT_PUNCTUATION}{}",
            if fragment { "#" } else { "" }
        )),
    }
}

/// The load-time rules of one action. Reports every problem, not the first; each message
/// starts with the key it is about.
pub(crate) fn compile(
    a: &ForwardAuthAction,
    upstreams: &BTreeMap<String, Upstream>,
) -> Result<ForwardAuth, Vec<String>> {
    let mut errors = Vec::new();
    // Only a declared upstream is ever dialed: the name is looked up, never parsed.
    if !upstreams.contains_key(&a.upstream) {
        errors.push(format!(
            "forward_auth upstream {:?} is not a declared upstream",
            a.upstream
        ));
    }
    let uri = uri(&a.uri).map_err(|m| errors.push(m)).ok();
    let copy_request = names(
        "copy_request",
        &a.copy_request,
        |n| {
            (PROXY_OWNED_HEADERS.contains(&n) || COPY_REQUEST_REFUSED.contains(&n)).then_some(
                "it frames the message, is stated by anvil itself or carries a payment, \
                 so it is never copied to the auth service",
            )
        },
        &mut errors,
    );
    let copy_response = names(
        "copy_response",
        &a.copy_response,
        |n| {
            (PROXY_OWNED_HEADERS.contains(&n)
                || COPY_RESPONSE_REFUSED.contains(&n)
                || CLIENT_FORWARDING_HEADERS.contains(&n))
            .then_some(
                "it frames the message, is stated by anvil itself, carries a payment or \
                 overrides the path, method, host, scheme or client for a backend, so the \
                 auth service may not set it (a rule's set_header can)",
            )
        },
        &mut errors,
    );
    let on_deny = match &a.on_deny {
        OnDeny::Respond => Some(AuthDeny::Respond),
        OnDeny::Redirect(target) => redirect(target)
            .map(AuthDeny::Redirect)
            .map_err(|m| errors.push(m))
            .ok(),
    };
    let timeout = a.timeout.map_or(DEFAULT_FORWARD_AUTH_TIMEOUT, |d| d.0);
    if !(MIN_TIMEOUT..=MAX_TIMEOUT).contains(&timeout) {
        errors.push(format!(
            "forward_auth timeout {timeout:?} is out of range: it must be from 100ms to 30s"
        ));
    }
    match (uri, copy_request, copy_response, on_deny) {
        (Some(uri), Some(copy_request), Some(copy_response), Some(on_deny))
            if errors.is_empty() =>
        {
            Ok(ForwardAuth {
                upstream: a.upstream.clone(),
                uri,
                copy_request,
                copy_response,
                on_deny,
                timeout,
            })
        }
        _ => Err(errors),
    }
}

/// `uri` is fixed text (see `text`; no fragment): an origin-form path that starts with
/// one `/`.
fn uri(src: &str) -> Result<Uri, String> {
    if src.len() > MAX_FORWARD_AUTH_URI {
        return Err(format!(
            "forward_auth uri is {} bytes; the limit is {MAX_FORWARD_AUTH_URI}",
            src.len()
        ));
    }
    text("uri", src, false)?;
    if !src.starts_with('/') || src.starts_with("//") {
        return Err(format!(
            "forward_auth uri {src:?} must start with one \"/\": it is the path the auth \
             service is asked"
        ));
    }
    src.parse::<Uri>()
        .ok()
        .filter(|u| u.scheme().is_none() && u.authority().is_none())
        .ok_or_else(|| format!("forward_auth uri {src:?} is not a valid request path"))
}

/// One of the two header name lists. `refused` gives the reason a valid name may not be
/// listed. Returns `None` when it pushed an error.
fn names(
    key: &str,
    list: &[String],
    refused: impl Fn(&str) -> Option<&'static str>,
    errors: &mut Vec<String>,
) -> Option<Vec<HeaderName>> {
    if list.len() > MAX_FORWARD_AUTH_NAMES {
        errors.push(format!(
            "forward_auth {key} has {} names; the limit is {MAX_FORWARD_AUTH_NAMES}",
            list.len()
        ));
        return None;
    }
    let before = errors.len();
    let mut out: Vec<HeaderName> = Vec::with_capacity(list.len());
    for (i, name) in list.iter().enumerate() {
        if name.len() > MAX_FORWARD_AUTH_NAME {
            errors.push(format!(
                "forward_auth {key} name {} is {} bytes; the limit is {MAX_FORWARD_AUTH_NAME}",
                i + 1,
                name.len()
            ));
            continue;
        }
        // CGI-style backends fold `_` into `-`, so `X_User` and `X-User` would be one name
        // to the app and two to anvil.
        if name.contains('_') {
            errors.push(format!(
                "forward_auth {key} name {name:?} contains \"_\", which is not allowed here"
            ));
            continue;
        }
        // `HeaderName` is lower-case, so every comparison below ignores case.
        let Ok(n) = HeaderName::from_bytes(name.as_bytes()) else {
            errors.push(format!("forward_auth {key}: bad header name {name:?}"));
            continue;
        };
        if let Some(why) = refused(n.as_str()) {
            errors.push(format!("forward_auth {key} may not list {name:?}: {why}"));
            continue;
        }
        if out.contains(&n) {
            errors.push(format!("forward_auth {key} lists {name:?} more than once"));
            continue;
        }
        out.push(n);
    }
    (errors.len() == before).then_some(out)
}

/// The redirect target is fixed text (see `text`; a fragment is allowed) of at most
/// `MAX_FORWARD_AUTH_REDIRECT` bytes: a path that starts with one `/`, or a lower-case
/// `http://` or `https://` URL whose authority is a host and, at most, a port.
fn redirect(src: &str) -> Result<HeaderValue, String> {
    const KEY: &str = "on_deny redirect";
    if src.is_empty() {
        return Err(format!(
            "forward_auth {KEY} \"\" is empty: give a path that starts with one \"/\" or an \
             http:// or https:// URL"
        ));
    }
    if src.len() > MAX_FORWARD_AUTH_REDIRECT {
        return Err(format!(
            "forward_auth {KEY} is {} bytes; the limit is {MAX_FORWARD_AUTH_REDIRECT}",
            src.len()
        ));
    }
    text(KEY, src, true)?;
    let url = src
        .strip_prefix("https://")
        .or_else(|| src.strip_prefix("http://"));
    match url {
        Some(rest) => {
            let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
            authority(&rest[..end]).map_err(|why| format!("forward_auth {KEY} {src:?} {why}"))?;
            if src.parse::<Uri>().is_err() {
                return Err(format!("forward_auth {KEY} {src:?} is not a valid URL"));
            }
        }
        None if src.starts_with('/') && !src.starts_with("//") => {}
        None => {
            return Err(format!(
                "forward_auth {KEY} {src:?} must be a path that starts with one \"/\", or a \
                 URL that starts with \"http://\" or \"https://\""
            ));
        }
    }
    HeaderValue::from_str(src)
        .map_err(|_| format!("forward_auth {KEY} {src:?} cannot be sent as a header value"))
}

/// The authority of a redirect URL: a host (a DNS name, an IPv4 address or a bracketed
/// IPv6 address), then nothing or `:` and a port from 1 to 65535. No user name:
/// `https://login@other/` reads as one host and goes to another. The error is the end of
/// a sentence about the whole value.
fn authority(a: &str) -> Result<(), &'static str> {
    if a.contains('@') {
        return Err("has a user name before \"@\", which is not allowed");
    }
    const HOST: &str = "needs a host after the scheme: a DNS name, an IPv4 address or a \
                        bracketed IPv6 address";
    let (host, after) = match a.strip_prefix('[') {
        // An IPv6 literal: everything to the closing bracket.
        Some(v6) => {
            let (addr, after) = v6.split_once(']').ok_or(HOST)?;
            if addr.parse::<std::net::Ipv6Addr>().is_err() {
                return Err(HOST);
            }
            (addr, after)
        }
        None => {
            let at = a.find(':').unwrap_or(a.len());
            (&a[..at], &a[at..])
        }
    };
    // Outside brackets the host is an IPv4 address or a DNS name.
    if !a.starts_with('[')
        && host.parse::<std::net::Ipv4Addr>().is_err()
        && rustls_pki_types::DnsName::try_from(host).is_err()
    {
        return Err(HOST);
    }
    const PORT: &str = "has a bad port: after the host comes nothing, or \":\" and a port \
                        from 1 to 65535";
    match after.strip_prefix(':') {
        None if after.is_empty() => Ok(()),
        None => Err(PORT),
        // A second `:` outside brackets is not a host and a port.
        Some(port) if port.contains(':') => Err(HOST),
        Some(port) => match port.parse::<u16>() {
            Ok(n) if n > 0 && port.bytes().all(|b| b.is_ascii_digit()) => Ok(()),
            _ => Err(PORT),
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn action(copy_request: &[&str], copy_response: &[&str]) -> ForwardAuthAction {
        let owned = |l: &[&str]| l.iter().map(|n| (*n).to_string()).collect();
        ForwardAuthAction {
            upstream: "auth".to_string(),
            uri: "/verify?realm=a".to_string(),
            copy_request: owned(copy_request),
            copy_response: owned(copy_response),
            on_deny: OnDeny::Respond,
            timeout: None,
        }
    }

    fn upstreams() -> BTreeMap<String, Upstream> {
        anvil_config::parse_str(
            "[upstreams.auth]\nservers = [\"127.0.0.1:2\"]\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:1\"]\n",
            std::path::Path::new("t.toml"),
        )
        .unwrap()
        .upstreams
    }

    /// The compiled action holds what was written: names lower-cased and in order, the
    /// uri and the redirect byte for byte, and the default timeout when none is set.
    #[test]
    fn compiled_values() {
        let fa = compile(
            &action(
                &["Cookie", "Authorization", "X-Forwarded-For"],
                &["X-User", "X-Email"],
            ),
            &upstreams(),
        )
        .unwrap();
        assert_eq!(fa.upstream, "auth");
        assert_eq!(fa.uri.to_string(), "/verify?realm=a");
        assert_eq!(
            fa.copy_request,
            ["cookie", "authorization", "x-forwarded-for"]
        );
        assert_eq!(fa.copy_response, ["x-user", "x-email"]);
        assert_eq!(fa.on_deny, AuthDeny::Respond);
        assert_eq!(fa.timeout, DEFAULT_FORWARD_AUTH_TIMEOUT);
        assert_eq!(fa.timeout, Duration::from_secs(2));

        let fa = compile(
            &ForwardAuthAction {
                on_deny: OnDeny::Redirect("https://login.example.test/".to_string()),
                timeout: Some(anvil_config::Duration(Duration::from_millis(250))),
                ..action(&[], &[])
            },
            &upstreams(),
        )
        .unwrap();
        assert_eq!(
            fa.on_deny,
            AuthDeny::Redirect(HeaderValue::from_static("https://login.example.test/"))
        );
        assert_eq!(fa.timeout, Duration::from_millis(250));
    }
}
