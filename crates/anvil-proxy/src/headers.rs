//! Request and response header rewriting.

use crate::upstream::ProxyError;
use anvil_message::{Reject, ValidRequest, strip_hop_by_hop};
use anvil_policy::{
    CLIENT_FORWARDING_HEADERS, Decision, EvalState, HeaderOp, RequestFacts, ResponseOp,
};
use http::header::{
    CONNECTION, CONTENT_LENGTH, CONTENT_LOCATION, HOST, LOCATION, TRANSFER_ENCODING, UPGRADE,
};
use http::{HeaderMap, HeaderName, HeaderValue, StatusCode, Version};
use hyper::body::Incoming;
use hyper::upgrade::OnUpgrade;
use hyper_util::rt::TokioIo;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};

/// Builds the header map sent upstream.
///
/// Copies the client headers (dropping names that contain `_`, which CGI-style
/// backends fold into `-`), strips hop-by-hop fields, drops the client's
/// framing headers (hyper derives framing from the body), replaces
/// `X-Forwarded-For` and `X-Forwarded-Proto`, removes `Forwarded` and the
/// `CLIENT_FORWARDING_HEADERS`, sets Host from the validated request, then
/// applies the decision's request ops. With `upgrade`
/// (an upgrade candidate, see `is_upgrade_request`) the client's `Upgrade` is kept as
/// sent and `Connection` is anvil's own `upgrade`, never the client's.
pub fn upstream_request_headers(
    client: &HeaderMap,
    valid: &ValidRequest,
    decision: &Decision,
    scheme: &'static str,
    upgrade: bool,
) -> Result<HeaderMap, Reject> {
    let mut h = sanitized(client, valid, decision.client_ip, scheme, upgrade);
    for op in &decision.request_ops {
        match op {
            HeaderOp::Set(name, tpl) => {
                let v = HeaderValue::from_str(tpl.as_str()).map_err(|_| Reject {
                    status: StatusCode::INTERNAL_SERVER_ERROR,
                    reason: "request header render",
                })?;
                h.insert(name.clone(), v);
            }
            HeaderOp::Del(name) => {
                h.remove(name);
            }
        }
    }
    if !h.contains_key(HOST) {
        h.insert(HOST, valid.host_header.clone());
    }
    Ok(h)
}

/// The client's headers as anvil forwards them, before any rule's header operation: what
/// `upstream_request_headers` starts from, with no upgrade pass-through. A `forward_auth`
/// question is built from this, so a rule's `set_header` (a service token, say) is never
/// in it.
pub fn forwarded_client_headers(
    client: &HeaderMap,
    valid: &ValidRequest,
    client_ip: IpAddr,
    scheme: &'static str,
) -> HeaderMap {
    sanitized(client, valid, client_ip, scheme, false)
}

/// The sanitizing both views share: the client's headers without names that contain `_`,
/// hop-by-hop fields, framing, `Forwarded` and the `CLIENT_FORWARDING_HEADERS`, with
/// `X-Forwarded-For`, `X-Forwarded-Proto`, `X-Real-IP` and Host as anvil states them.
/// With `upgrade` the client's `Upgrade` is kept as sent and `Connection: upgrade` is set.
fn sanitized(
    client: &HeaderMap,
    valid: &ValidRequest,
    client_ip: IpAddr,
    scheme: &'static str,
    upgrade: bool,
) -> HeaderMap {
    let mut h = HeaderMap::with_capacity(client.len() + 3);
    for (name, value) in client {
        if !name.as_str().contains('_') {
            h.append(name.clone(), value.clone());
        }
    }
    strip_hop_by_hop(&mut h);
    if upgrade {
        // anvil states the switch itself. The client's `Connection` never goes upstream:
        // a token in it could name a header anvil, a rule or an auth service states, and
        // an app that obeys `Connection` would drop that header (RFC 9110 section 7.6.1).
        h.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        for value in client.get_all(UPGRADE) {
            h.append(UPGRADE, value.clone());
        }
    }
    h.remove(CONTENT_LENGTH);
    h.remove(TRANSFER_ENCODING);
    h.remove(http::header::FORWARDED);
    for n in CLIENT_FORWARDING_HEADERS {
        h.remove(n);
    }
    let xff = HeaderValue::from_str(&client_ip.to_string())
        .expect("an IP address is a valid header value");
    h.insert(HeaderName::from_static("x-forwarded-for"), xff);
    h.insert(
        HeaderName::from_static("x-forwarded-proto"),
        HeaderValue::from_static(scheme),
    );
    h.insert(
        HeaderName::from_static("x-real-ip"),
        HeaderValue::from_str(&client_ip.to_string())
            .expect("an IP address is a valid header value"),
    );
    h.insert(HOST, valid.host_header.clone());
    h
}

/// Applies response ops in order. An invalid rendered or replaced value keeps
/// the original and logs the header name only.
pub fn apply_response_ops(
    headers: &mut HeaderMap,
    ops: &[ResponseOp],
    facts: &RequestFacts,
    client_ip: IpAddr,
) {
    let state = EvalState {
        client_ip,
        vars: BTreeMap::new(),
    };
    for op in ops {
        match op {
            ResponseOp::Set { name, value, .. } => {
                // A URL a client follows gets the redirect location rules.
                let rendered = if name == LOCATION || name == CONTENT_LOCATION {
                    value.render_location(facts, &state)
                } else {
                    value.render(facts, &state)
                };
                match HeaderValue::from_str(&rendered) {
                    Ok(v) => {
                        headers.insert(name.clone(), v);
                    }
                    Err(_) => {
                        tracing::warn!(header = %name, "response header value invalid, skipped")
                    }
                }
            }
            ResponseOp::Del(name) => {
                headers.remove(name);
            }
            ResponseOp::Replace {
                name,
                regex,
                replace,
            } => {
                let old: Vec<HeaderValue> = headers.get_all(name).iter().cloned().collect();
                if old.is_empty() {
                    continue;
                }
                headers.remove(name);
                for v in old {
                    let new = v
                        .to_str()
                        .ok()
                        .map(|s| regex.replace_all(s, replace.as_str()))
                        .and_then(|s| HeaderValue::from_str(&s).ok());
                    match new {
                        Some(nv) => headers.append(name.clone(), nv),
                        None => {
                            tracing::warn!(header = %name, "replaced header value invalid, kept original");
                            headers.append(name.clone(), v)
                        }
                    };
                }
            }
        }
    }
}

/// The comma-separated members of every `name` field, trimmed, empty ones left out.
fn members<'a>(headers: &'a HeaderMap, name: &HeaderName) -> impl Iterator<Item = &'a [u8]> {
    headers
        .get_all(name)
        .iter()
        .flat_map(|v| v.as_bytes().split(|&b| b == b','))
        .map(<[u8]>::trim_ascii)
        .filter(|m| !m.is_empty())
}

/// An `Upgrade` member: `name` or `name/version`, both tokens.
fn is_protocol(member: &[u8]) -> bool {
    let mut parts = member.split(|&b| b == b'/');
    let token = |p: &[u8]| HeaderName::from_bytes(p).is_ok();
    parts.next().is_some_and(token) && parts.next().is_none_or(token) && parts.next().is_none()
}

/// Whether the headers ask for an upgrade anvil passes through: `Connection` names the
/// `upgrade` token and nothing besides `keep-alive` and `close`, and `Upgrade` lists at
/// least one protocol, all well formed and none of them `h2c` (an HTTP/2 connection to
/// the upstream that no rule would see). Tokens compare without case. The caller adds
/// what the headers do not say: HTTP/1.1, no request body, not payment-gated.
pub fn is_upgrade_request(headers: &HeaderMap) -> bool {
    let mut upgrade = false;
    for token in members(headers, &CONNECTION) {
        if token.eq_ignore_ascii_case(b"upgrade") {
            upgrade = true;
        } else if !token.eq_ignore_ascii_case(b"keep-alive")
            && !token.eq_ignore_ascii_case(b"close")
        {
            return false;
        }
    }
    let mut protocols = members(headers, &UPGRADE).peekable();
    upgrade
        && protocols.peek().is_some()
        && protocols.all(|p| {
            let name = p.split(|&b| b == b'/').next().unwrap_or(p);
            is_protocol(p) && !name.eq_ignore_ascii_case(b"h2c")
        })
}

/// Whether a 101 answers the upgrade `asked` (the client's headers) asked for: HTTP/1.1,
/// `Connection` naming `upgrade`, and `Upgrade` listing only protocols the client listed
/// (compared whole, version included, without case).
fn switches_as_asked(version: Version, answer: &HeaderMap, asked: &HeaderMap) -> bool {
    let mut protocols = members(answer, &UPGRADE).peekable();
    version == Version::HTTP_11
        && members(answer, &CONNECTION).any(|t| t.eq_ignore_ascii_case(b"upgrade"))
        && protocols.peek().is_some()
        && protocols.all(|p| members(asked, &UPGRADE).any(|a| a.eq_ignore_ascii_case(p)))
}

/// The upstream connection of a 101, once hyper hands it over. Dropping it closes the
/// connection.
pub struct PendingUpgrade {
    on: OnUpgrade,
    /// The upstream's `Upgrade` values, as it sent them.
    protocols: Vec<HeaderValue>,
}

/// How long hyper may take to hand over a connection after its 101.
const HANDOVER_WAIT: Duration = Duration::from_secs(5);

impl PendingUpgrade {
    /// Replaces whatever `headers` say about the switch with `Connection: upgrade` and
    /// the upstream's `Upgrade`, and removes any framing field: no response op can drop,
    /// forge or add to them.
    pub fn set_switch_headers(&self, headers: &mut HeaderMap) {
        strip_hop_by_hop(headers);
        headers.remove(CONTENT_LENGTH);
        headers.insert(CONNECTION, HeaderValue::from_static("upgrade"));
        for p in &self.protocols {
            headers.append(UPGRADE, p.clone());
        }
    }

    /// The raw upstream stream, starting with whatever it sent after the 101 head. It
    /// holds the connection's `max_connections` slot and open count until dropped, and
    /// never returns to the pool.
    pub async fn io(self) -> Result<impl AsyncRead + AsyncWrite + Unpin + Send, ProxyError> {
        match tokio::time::timeout(HANDOVER_WAIT, self.on).await {
            Ok(Ok(upgraded)) => Ok(TokioIo::new(upgraded)),
            _ => Err(ProxyError::Protocol),
        }
    }
}

/// Takes the connection of a 101 that answers the upgrade `asked` for, stripping
/// hop-by-hop fields from the response. Any other 101 is a protocol error; the caller
/// drops the response, which closes the upstream connection.
pub fn accept_upgrade(
    resp: &mut http::Response<Incoming>,
    asked: &HeaderMap,
) -> Result<PendingUpgrade, ProxyError> {
    if resp.status() != StatusCode::SWITCHING_PROTOCOLS
        || !switches_as_asked(resp.version(), resp.headers(), asked)
    {
        return Err(ProxyError::Protocol);
    }
    let protocols = resp.headers().get_all(UPGRADE).iter().cloned().collect();
    let on = hyper::upgrade::on(&mut *resp);
    strip_hop_by_hop(resp.headers_mut());
    Ok(PendingUpgrade { on, protocols })
}

/// Rejects any 1xx response (including 101) and strips hop-by-hop fields.
pub fn check_upstream_response(resp: &mut http::Response<Incoming>) -> Result<(), ProxyError> {
    if resp.status().is_informational() {
        return Err(ProxyError::Protocol);
    }
    strip_hop_by_hop(resp.headers_mut());
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_message::ValidRequest;
    use anvil_policy::{Decision, HeaderOp, Host, NormalizedPath, Outcome, ResponseOp, Template};
    use http::{HeaderMap, HeaderName, HeaderValue};

    fn valid(host: &str) -> ValidRequest {
        ValidRequest {
            host: Host::parse(host).unwrap(),
            host_header: HeaderValue::from_str(host).unwrap(),
            path: NormalizedPath::parse("/p").unwrap(),
            query: None,
        }
    }

    fn decision(ops: Vec<HeaderOp>) -> Decision {
        Decision {
            outcome: Outcome::Proxy {
                site: "s".into(),
                upstream: "u".into(),
            },
            payment: None,
            auth: None,
            client_ip: "203.0.113.9".parse().unwrap(),
            request_ops: ops,
            response_ops: vec![],
            tracks: vec![],
            limited: None,
            ambiguous_path: false,
            real_ip_header: false,
            real_ip_unusable: false,
            site: None,
            skip_log: false,
        }
    }

    fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.append(
                HeaderName::from_bytes(k.as_bytes()).unwrap(),
                HeaderValue::from_str(v).unwrap(),
            );
        }
        h
    }

    #[test]
    fn xff_replaced_not_appended() {
        let c = hm(&[
            ("host", "a.test"),
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-proto", "https"),
        ]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        let xff: Vec<_> = h.get_all("x-forwarded-for").iter().collect();
        assert_eq!(xff, vec!["203.0.113.9"]);
        assert_eq!(
            h.get_all("x-forwarded-proto").iter().collect::<Vec<_>>(),
            vec!["http"]
        );
    }

    #[test]
    fn forwarded_header_removed() {
        let c = hm(&[("forwarded", "for=1.2.3.4")]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        assert!(h.get("forwarded").is_none());
    }

    #[test]
    fn hop_by_hop_and_connection_named_stripped() {
        let c = hm(&[
            ("connection", "x-secret, close"),
            ("x-secret", "1"),
            ("keep-alive", "5"),
            ("te", "trailers"),
            ("upgrade", "websocket"),
            ("x-keep", "yes"),
        ]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        for n in ["connection", "x-secret", "keep-alive", "te", "upgrade"] {
            assert!(h.get(n).is_none(), "{n}");
        }
        assert_eq!(h["x-keep"], "yes");
    }

    #[test]
    fn connection_naming_host_keeps_host() {
        let c = hm(&[("host", "a.test"), ("connection", "host")]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        assert_eq!(h["host"], "a.test");
    }

    #[test]
    fn underscore_header_names_dropped() {
        let c = hm(&[("x_forwarded_for", "6.6.6.6"), ("x-ok", "1")]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        assert!(h.get("x_forwarded_for").is_none());
        assert_eq!(h["x-ok"], "1");
    }

    #[test]
    fn client_framing_headers_removed() {
        let c = hm(&[("content-length", "0005"), ("transfer-encoding", "chunked")]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        assert!(h.get("content-length").is_none());
        assert!(h.get("transfer-encoding").is_none());
    }

    #[test]
    fn client_forwarding_headers_dropped() {
        let c = hm(&[
            ("x-real-ip", "6.6.6.6"),
            ("x-forwarded-host", "evil.test"),
            ("x-forwarded-port", "1"),
            ("x-client-ip", "6.6.6.6"),
            ("true-client-ip", "6.6.6.6"),
            ("cf-connecting-ip", "6.6.6.6"),
        ]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        assert_eq!(
            h.get_all("x-real-ip").iter().collect::<Vec<_>>(),
            vec!["203.0.113.9"]
        );
        for n in [
            "x-forwarded-host",
            "x-forwarded-port",
            "x-client-ip",
            "true-client-ip",
            "cf-connecting-ip",
        ] {
            assert!(h.get(n).is_none(), "{n}");
        }
    }

    /// The headers the security review requires dropped: path, method, scheme, server,
    /// client address and client certificate overrides that some backends (IIS, Symfony,
    /// Spring, Rack, Envoy, WebLogic, client-IP libraries) honor.
    const SPEC: [&str; 55] = [
        "x-original-url",
        "x-rewrite-url",
        "x-forwarded-prefix",
        "x-forwarded-uri",
        "x-forwarded-path",
        "x-original-uri",
        "x-envoy-original-path",
        "x-http-method-override",
        "x-http-method",
        "x-method-override",
        "x-forwarded-server",
        "x-forwarded-ssl",
        "x-forwarded-scheme",
        "x-forwarded-protocol",
        "x-scheme",
        "front-end-https",
        "x-url-scheme",
        "x-host",
        "x-original-host",
        "x-cluster-client-ip",
        "fastly-client-ip",
        "client-ip",
        "x-originating-ip",
        "x-forwarded",
        "forwarded-for",
        "proxy-client-ip",
        "wl-proxy-client-ip",
        "x-original-forwarded-for",
        "x-ssl-client-cert",
        "x-client-cert",
        "x-forwarded-client-cert",
        "x-forwarded-tls-client-cert",
        "x-proxyuser-ip",
        "x-remote-ip",
        "x-remote-addr",
        "x-arr-ssl",
        "x-forwarded-method",
        "x-original-method",
        "x-script-name",
        "x-envoy-external-address",
        "x-envoy-internal",
        "cf-connecting-ipv6",
        "cf-pseudo-ipv4",
        "do-connecting-ip",
        "x-appengine-user-ip",
        "fly-client-ip",
        "x-azure-clientip",
        "x-azure-socketip",
        "cf-visitor",
        "x-arr-clientcert",
        "x-ssl-client-verify",
        "x-client-verify",
        "ssl-client-cert",
        "x-ssl-client-dn",
        "x-middleware-subrequest",
    ];

    /// Regression caught: an override header the review named was left off the list.
    #[test]
    fn every_spec_header_is_in_the_dropped_list() {
        for n in SPEC {
            assert!(CLIENT_FORWARDING_HEADERS.contains(&n), "{n}");
        }
        for n in CLIENT_FORWARDING_HEADERS {
            assert_eq!(n, n.to_ascii_lowercase(), "{n} must be lowercase");
        }
    }

    /// Regression caught: a client's `X-Original-URL: /admin` (or a spoofed client IP in
    /// `Client-IP`, `Fastly-Client-IP` and the like) reached the upstream as sent, on a
    /// plain request and on an upgrade alike. `X-Real-IP` is replaced, not dropped.
    #[test]
    fn client_override_headers_dropped() {
        let pairs: Vec<(&str, &str)> = CLIENT_FORWARDING_HEADERS
            .iter()
            .map(|n| (*n, "6.6.6.6"))
            .collect();
        let c = hm(&pairs);
        for upgrade in [false, true] {
            let h =
                upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", upgrade)
                    .unwrap();
            for n in CLIENT_FORWARDING_HEADERS {
                let want: Vec<&str> = if n == "x-real-ip" {
                    vec!["203.0.113.9"]
                } else {
                    vec![]
                };
                let got: Vec<&str> = h.get_all(n).iter().map(|v| v.to_str().unwrap()).collect();
                assert_eq!(got, want, "{n} (upgrade {upgrade})");
            }
        }
    }

    /// A rule that sets one of the dropped headers deliberately still reaches the upstream,
    /// in place of the client's value.
    #[test]
    fn set_op_for_dropped_header_reaches_upstream() {
        let ops = vec![
            HeaderOp::Set(
                HeaderName::from_static("x-forwarded-prefix"),
                Template::parse("/app").unwrap(),
            ),
            HeaderOp::Set(
                HeaderName::from_static("x-original-url"),
                Template::parse("/from-rule").unwrap(),
            ),
        ];
        let c = hm(&[
            ("x-forwarded-prefix", "/evil"),
            ("x-original-url", "/admin"),
        ]);
        let h =
            upstream_request_headers(&c, &valid("a.test"), &decision(ops), "http", false).unwrap();
        assert_eq!(
            h.get_all("x-forwarded-prefix").iter().collect::<Vec<_>>(),
            vec!["/app"]
        );
        assert_eq!(
            h.get_all("x-original-url").iter().collect::<Vec<_>>(),
            vec!["/from-rule"]
        );
    }

    #[test]
    fn del_host_op_keeps_client_host() {
        let ops = vec![HeaderOp::Del(HeaderName::from_static("host"))];
        let h = upstream_request_headers(&hm(&[]), &valid("a.test"), &decision(ops), "http", false)
            .unwrap();
        assert_eq!(h["host"], "a.test");
    }

    #[test]
    fn set_host_op_overrides_host() {
        let ops = vec![HeaderOp::Set(
            HeaderName::from_static("host"),
            Template::parse("backend.internal").unwrap(),
        )];
        let h = upstream_request_headers(&hm(&[]), &valid("a.test"), &decision(ops), "http", false)
            .unwrap();
        assert_eq!(h["host"], "backend.internal");
    }

    #[test]
    fn del_op_removes_header() {
        let ops = vec![HeaderOp::Del(HeaderName::from_static("x-drop"))];
        let h = upstream_request_headers(
            &hm(&[("x-drop", "1")]),
            &valid("a.test"),
            &decision(ops),
            "http",
            false,
        )
        .unwrap();
        assert!(h.get("x-drop").is_none());
    }

    #[test]
    fn request_op_render_failure_is_500() {
        let ops = vec![HeaderOp::Set(
            HeaderName::from_static("x-bad"),
            Template::parse("a\u{1}b").unwrap(),
        )];
        let r = upstream_request_headers(&hm(&[]), &valid("a.test"), &decision(ops), "http", false)
            .unwrap_err();
        assert_eq!(r.status, http::StatusCode::INTERNAL_SERVER_ERROR);
        assert_eq!(r.reason, "request header render");
    }

    /// Every header as an ordered `name: value` list: `HeaderMap` equality ignores order.
    fn ordered(h: &HeaderMap) -> Vec<String> {
        h.iter()
            .map(|(n, v)| format!("{n}: {}", v.to_str().unwrap()))
            .collect()
    }

    /// A request with every kind of header the sanitizing treats: named by `Connection`,
    /// hop-by-hop, `_` in the name, framing, `Forwarded`, override, and plain ones.
    fn mixed_client() -> HeaderMap {
        hm(&[
            ("host", "a.test"),
            ("x-first", "1"),
            ("connection", "x-secret, upgrade"),
            ("upgrade", "websocket"),
            ("x-secret", "1"),
            ("keep-alive", "5"),
            ("x_user", "mallory"),
            ("content-length", "5"),
            ("transfer-encoding", "chunked"),
            ("forwarded", "for=1.2.3.4"),
            ("x-forwarded-for", "1.2.3.4"),
            ("x-forwarded-proto", "https"),
            ("x-real-ip", "6.6.6.6"),
            ("x-forwarded-host", "evil.test"),
            ("x-original-url", "/admin"),
            ("authorization", "Bearer client"),
            ("cookie", "a=1"),
            ("cookie", "b=2"),
            ("x-last", "2"),
        ])
    }

    /// Regression caught: the split of the sanitizing out of `upstream_request_headers`
    /// changes a header, a value or the order of what goes upstream. The expected lists
    /// are what the code before the split gave (the order is the map's, not the client's).
    #[test]
    fn upstream_request_headers_order_is_pinned() {
        let ops = vec![
            HeaderOp::Set(
                HeaderName::from_static("x-rule"),
                Template::parse("r").unwrap(),
            ),
            HeaderOp::Del(HeaderName::from_static("x-last")),
        ];
        let h = upstream_request_headers(
            &mixed_client(),
            &valid("a.test"),
            &decision(ops.clone()),
            "http",
            false,
        )
        .unwrap();
        assert_eq!(
            ordered(&h),
            [
                "host: a.test",
                "x-first: 1",
                "authorization: Bearer client",
                "cookie: a=1",
                "cookie: b=2",
                "x-rule: r",
                "x-forwarded-proto: http",
                "x-forwarded-for: 203.0.113.9",
                "x-real-ip: 203.0.113.9",
            ]
        );
        let h = upstream_request_headers(
            &mixed_client(),
            &valid("a.test"),
            &decision(ops),
            "https",
            true,
        )
        .unwrap();
        assert_eq!(
            ordered(&h),
            [
                "host: a.test",
                "x-first: 1",
                "authorization: Bearer client",
                "cookie: a=1",
                "cookie: b=2",
                "x-rule: r",
                "x-forwarded-for: 203.0.113.9",
                "upgrade: websocket",
                "x-forwarded-proto: https",
                "connection: upgrade",
                "x-real-ip: 203.0.113.9",
            ]
        );
    }

    /// [S] Regression caught: on an upgrade the client's `Connection` goes upstream as
    /// sent, so a token in it names a header anvil, a rule or the auth service states
    /// (`X-Forwarded-For`, `X-User`) and an app that obeys `Connection` drops that header
    /// (RFC 9110 section 7.6.1). anvil states the switch itself: one `Connection` with
    /// the one token `upgrade`, however the client spelled, spread or padded its own,
    /// and the client's `Upgrade` values as sent.
    #[test]
    fn upgrade_connection_is_anvils_own() {
        for connection in [
            &["upgrade"][..],
            &["Upgrade"],
            &["keep-alive, Upgrade"],
            &["UPGRADE , close"],
            &["keep-alive", "Upgrade"],
            &["upgrade", "upgrade"],
            &["Upgrade, X-User"],
            &["x-forwarded-for, upgrade, x-real-ip, x-rule, host"],
            &["x-user", "upgrade"],
        ] {
            let mut c = hm(&[
                ("host", "a.test"),
                ("upgrade", "WebSocket"),
                ("upgrade", "IRC/6.9"),
                ("x-user", "mallory"),
            ]);
            for value in connection {
                c.append("connection", HeaderValue::from_str(value).unwrap());
            }
            let ops = vec![HeaderOp::Set(
                HeaderName::from_static("x-rule"),
                Template::parse("r").unwrap(),
            )];
            let h = upstream_request_headers(&c, &valid("a.test"), &decision(ops), "http", true)
                .unwrap();
            let all = |name: &str| -> Vec<&str> {
                h.get_all(name)
                    .iter()
                    .map(|v| v.to_str().unwrap())
                    .collect()
            };
            assert_eq!(all("connection"), ["upgrade"], "{connection:?}");
            assert_eq!(all("upgrade"), ["WebSocket", "IRC/6.9"], "{connection:?}");
            // What anvil and the rule state is there, and nothing names it.
            assert_eq!(all("x-forwarded-for"), ["203.0.113.9"], "{connection:?}");
            assert_eq!(all("x-real-ip"), ["203.0.113.9"], "{connection:?}");
            assert_eq!(all("x-rule"), ["r"], "{connection:?}");
            assert_eq!(all("host"), ["a.test"], "{connection:?}");
        }
        // Without the flag neither header goes upstream.
        let c = hm(&[("connection", "upgrade"), ("upgrade", "websocket")]);
        let h = upstream_request_headers(&c, &valid("a.test"), &decision(vec![]), "http", false)
            .unwrap();
        assert!(h.get("connection").is_none());
        assert!(h.get("upgrade").is_none());
    }

    /// With no rule op the two views are one: same headers, same values, same order.
    #[test]
    fn forwarded_client_headers_is_the_proxy_view_without_ops() {
        let c = mixed_client();
        let d = decision(vec![]);
        let proxy = upstream_request_headers(&c, &valid("a.test"), &d, "http", false).unwrap();
        let forwarded = forwarded_client_headers(&c, &valid("a.test"), d.client_ip, "http");
        assert_eq!(forwarded, proxy);
        assert_eq!(ordered(&forwarded), ordered(&proxy));
        for n in [
            "connection",
            "upgrade",
            "x-secret",
            "keep-alive",
            "x_user",
            "content-length",
            "transfer-encoding",
            "forwarded",
            "x-forwarded-host",
            "x-original-url",
        ] {
            assert!(forwarded.get(n).is_none(), "{n}");
        }
        assert_eq!(forwarded["x-forwarded-for"], "203.0.113.9");
        assert_eq!(forwarded["x-real-ip"], "203.0.113.9");
        assert_eq!(forwarded["x-forwarded-proto"], "http");
        assert_eq!(forwarded["host"], "a.test");
    }

    /// Regression caught: a rule's header operation shows in the view the auth service is
    /// asked with, so a rule's service credential is sent there for every client (and
    /// every client is allowed), or a rule's `del_header` hides the client's own.
    #[test]
    fn forwarded_client_headers_has_no_rule_ops() {
        let ops = vec![
            HeaderOp::Set(
                HeaderName::from_static("authorization"),
                Template::parse("Bearer service").unwrap(),
            ),
            HeaderOp::Del(HeaderName::from_static("cookie")),
        ];
        let c = hm(&[("authorization", "Bearer client"), ("cookie", "a=1")]);
        let d = decision(ops);
        let proxy = upstream_request_headers(&c, &valid("a.test"), &d, "http", false).unwrap();
        assert_eq!(
            proxy.get_all("authorization").iter().collect::<Vec<_>>(),
            vec!["Bearer service"]
        );
        assert!(proxy.get("cookie").is_none());
        let forwarded = forwarded_client_headers(&c, &valid("a.test"), d.client_ip, "http");
        assert_eq!(
            forwarded
                .get_all("authorization")
                .iter()
                .collect::<Vec<_>>(),
            vec!["Bearer client"]
        );
        assert_eq!(
            forwarded.get_all("cookie").iter().collect::<Vec<_>>(),
            vec!["a=1"]
        );
        // A client that sent neither has neither: the rule's credential is not there.
        let bare = forwarded_client_headers(&hm(&[]), &valid("a.test"), d.client_ip, "http");
        assert!(bare.get("authorization").is_none());
    }

    struct Ctx {
        host: Host,
        path: NormalizedPath,
        headers: HeaderMap,
    }

    fn run_ops(headers: &mut HeaderMap, ops: &[ResponseOp]) {
        run_ops_at(headers, ops, "/p");
    }

    fn run_ops_at(headers: &mut HeaderMap, ops: &[ResponseOp], path: &str) {
        let ctx = Ctx {
            host: Host::parse("a.test").unwrap(),
            path: NormalizedPath::parse(path).unwrap(),
            headers: HeaderMap::new(),
        };
        let facts = anvil_policy::RequestFacts {
            method: &http::Method::GET,
            host: &ctx.host,
            path: &ctx.path,
            query: None,
            headers: &ctx.headers,
            peer_ip: "127.0.0.1".parse().unwrap(),
        };
        apply_response_ops(headers, ops, &facts, "203.0.113.9".parse().unwrap());
    }

    fn replace(re: &str, with: &str) -> ResponseOp {
        ResponseOp::Replace {
            name: HeaderName::from_static("location"),
            regex: regex::Regex::new(re).unwrap(),
            replace: with.into(),
        }
    }

    #[test]
    fn replace_location_http_to_https() {
        let mut h = hm(&[("location", "http://a.test/x")]);
        run_ops(&mut h, &[replace("^http://", "https://")]);
        assert_eq!(h["location"], "https://a.test/x");
    }

    #[test]
    fn replace_applies_to_every_value() {
        let mut h = hm(&[("location", "http://a/1"), ("location", "http://a/2")]);
        run_ops(&mut h, &[replace("^http://", "https://")]);
        let v: Vec<_> = h.get_all("location").iter().collect();
        assert_eq!(v, vec!["https://a/1", "https://a/2"]);
    }

    #[test]
    fn replace_producing_crlf_keeps_original() {
        let mut h = hm(&[("location", "http://a.test/x")]);
        run_ops(&mut h, &[replace("^http://", "x\r\nSet-Cookie: a=b\r\n")]);
        assert_eq!(h["location"], "http://a.test/x");
    }

    /// Regression caught: a response `set_header` for `Location` skipped the redirect
    /// slash collapse, so `{path}/` with `//evil.example/x` sent the client to another host.
    #[test]
    fn response_location_set_collapses_client_slashes() {
        let set = |name: &'static str| ResponseOp::Set {
            name: HeaderName::from_static(name),
            value: Template::parse("{path}/").unwrap(),
            always: true,
        };
        let mut h = HeaderMap::new();
        run_ops_at(
            &mut h,
            &[set("location"), set("content-location"), set("x-other")],
            "//evil.example/x",
        );
        assert_eq!(h["location"], "/evil.example/x/");
        assert_eq!(h["content-location"], "/evil.example/x/");
        // Not a URL header: rendered as is.
        assert_eq!(h["x-other"], "//evil.example/x/");
    }

    #[test]
    fn always_set_applies() {
        let mut h = hm(&[("x-v", "old")]);
        let ops = [
            ResponseOp::Set {
                name: HeaderName::from_static("x-v"),
                value: Template::parse("ip={src_ip}").unwrap(),
                always: true,
            },
            ResponseOp::Del(HeaderName::from_static("x-gone")),
        ];
        h.insert("x-gone", HeaderValue::from_static("1"));
        run_ops(&mut h, &ops);
        assert_eq!(h["x-v"], "ip=203.0.113.9");
        assert!(h.get("x-gone").is_none());
    }
}
