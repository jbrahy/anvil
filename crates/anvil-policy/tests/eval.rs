use anvil_config::{DataSet, LoadedConfig, RawEntry, RawFile, parse_str};
use anvil_policy::{
    Decision, EvalState, HeaderOp, Host, NoCounters, NormalizedPath, Outcome, Policy, RequestFacts,
    ResponseOp, Template,
};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Build a policy from TOML plus in-memory data files. Each file is
/// `(name, lines)`; a line is `key` (list) or `key value` (map). The name is
/// looked up in the config's `maps` first, then `lists`.
fn policy(src: &str, files: &[(&str, &[&str])]) -> Policy {
    let config = parse_str(src, Path::new("t.toml")).unwrap();
    let mut data = DataSet::default();
    for (name, lines) in files {
        let entries = lines
            .iter()
            .enumerate()
            .map(|(i, l)| {
                let mut f = l.split_whitespace();
                RawEntry {
                    line: i + 1,
                    key: f.next().unwrap().to_string(),
                    value: f.next().map(str::to_string),
                }
            })
            .collect();
        let file = RawFile {
            path: PathBuf::from(format!("{name}.txt")),
            entries,
        };
        if config.maps.contains_key(*name) {
            data.maps.insert((*name).to_string(), file);
        } else {
            data.lists.insert((*name).to_string(), file);
        }
    }
    let loaded = LoadedConfig {
        config,
        config_path: PathBuf::from("t.toml"),
        data,
    };
    Policy::compile(&loaded).unwrap_or_else(|e| panic!("compile failed: {e:?}"))
}

struct Req {
    host: Host,
    path: NormalizedPath,
    query: Option<String>,
    headers: HeaderMap,
    peer: IpAddr,
}

fn req(host: &str, path: &str) -> Req {
    Req {
        host: Host::parse(host).unwrap(),
        path: NormalizedPath::parse(path).unwrap(),
        query: None,
        headers: HeaderMap::new(),
        peer: "9.9.9.9".parse().unwrap(),
    }
}

impl Req {
    fn header(mut self, k: &'static str, v: &str) -> Self {
        self.headers.append(k, HeaderValue::from_str(v).unwrap());
        self
    }
    fn query(mut self, q: &str) -> Self {
        self.query = Some(q.to_owned());
        self
    }
    fn peer(mut self, ip: &str) -> Self {
        self.peer = ip.parse().unwrap();
        self
    }
    fn facts<'a>(&'a self, method: &'a Method) -> RequestFacts<'a> {
        RequestFacts {
            method,
            host: &self.host,
            path: &self.path,
            query: self.query.as_deref(),
            headers: &self.headers,
            peer_ip: self.peer,
        }
    }
    fn eval(&self, p: &Policy, listener: &str) -> Decision {
        p.evaluate(listener, &self.facts(&Method::GET), &NoCounters)
    }
}

const BASE: &str = r#"
[upstreams.sms_up]
servers = ["10.0.0.1:80"]
[upstreams.x_up]
servers = ["10.0.0.2:80"]
[sites.sms]
upstream = "sms_up"
[sites.x402]
upstream = "x_up"
"#;

fn proxy(site: &str, upstream: &str) -> Outcome {
    Outcome::Proxy {
        site: site.into(),
        upstream: upstream.into(),
    }
}

#[test]
fn listener_chooses_site_then_site_proxies() {
    let src = format!(
        r#"{BASE}
[lists.sms_hosts]
file = "h"
kind = "host"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ host = "@sms_hosts" }}
then = [{{ site = "sms" }}]
"#
    );
    let p = policy(&src, &[("sms_hosts", &["a.example"])]);
    let d = req("a.example", "/").eval(&p, "https");
    assert_eq!(d.outcome, proxy("sms", "sms_up"));
}

#[test]
fn ua_rule_before_host_rule_wins() {
    let src = format!(
        r#"{BASE}
[lists.sms]
file = "h"
kind = "host"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ host = "@sms", header = {{ name = "User-Agent", contains_any = ["googlebot"] }} }}
then = [{{ site = "x402" }}]
[[listeners.rules]]
match = {{ host = "@sms" }}
then = [{{ site = "sms" }}]
"#
    );
    let p = policy(&src, &[("sms", &["a.example"])]);
    let bot = req("a.example", "/").header("user-agent", "Googlebot/2.1");
    assert_eq!(bot.eval(&p, "https").outcome, proxy("x402", "x_up"));
    let human = req("a.example", "/").header("user-agent", "Mozilla");
    assert_eq!(human.eval(&p, "https").outcome, proxy("sms", "sms_up"));
}

#[test]
fn real_ip_from_trusted_proxy_only() {
    let src = format!(
        r#"{BASE}
[lists.cf]
file = "cf"
kind = "cidr"
[trusted_proxies.cloudflare]
list = "cf"
header = "CF-Connecting-IP"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
then = [{{ set_real_ip = "cloudflare" }}]
"#
    );
    let p = policy(&src, &[("cf", &["173.245.48.0/20"])]);
    let ip = |s: &str| s.parse::<IpAddr>().unwrap();

    let d = req("a.example", "/")
        .peer("173.245.48.5")
        .header("cf-connecting-ip", "1.2.3.4")
        .eval(&p, "https");
    assert_eq!(d.client_ip, ip("1.2.3.4"));

    let d = req("a.example", "/")
        .peer("9.9.9.9")
        .header("cf-connecting-ip", "1.2.3.4")
        .eval(&p, "https");
    assert_eq!(d.client_ip, ip("9.9.9.9"));

    let d = req("a.example", "/")
        .peer("173.245.48.5")
        .header("cf-connecting-ip", "garbage")
        .eval(&p, "https");
    assert_eq!(d.client_ip, ip("173.245.48.5"));

    let d = req("a.example", "/")
        .peer("173.245.48.5")
        .header("cf-connecting-ip", "1.2.3.4")
        .header("cf-connecting-ip", "5.6.7.8")
        .eval(&p, "https");
    assert_eq!(d.client_ip, ip("5.6.7.8"));
}

/// A listener that trusts `X-Forwarded-For` from two ranges of proxies.
fn behind_proxies() -> Policy {
    let src = format!(
        r#"{BASE}
[lists.cf]
file = "cf"
kind = "cidr"
[trusted_proxies.front]
list = "cf"
header = "X-Forwarded-For"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
then = [{{ set_real_ip = "front" }}]
"#
    );
    policy(
        &src,
        &[(
            "cf",
            &["192.0.2.0/24", "198.51.100.0/24", "2001:db8:1::/48"],
        )],
    )
}

/// The decision for a request from the trusted proxy `192.0.2.1` with these
/// `X-Forwarded-For` lines.
fn forwarded(p: &Policy, lines: &[&str]) -> Decision {
    let mut r = req("a.example", "/").peer("192.0.2.1");
    for l in lines {
        r.headers.append(
            "x-forwarded-for",
            HeaderValue::from_bytes(l.as_bytes()).unwrap(),
        );
    }
    r.eval(p, "https")
}

/// Regression caught: a repeated or comma-separated header leaves the proxy's address,
/// or an entry other than the last one the proxies did not write is taken.
#[test]
fn real_ip_is_the_rightmost_address_that_is_not_a_proxy() {
    let p = behind_proxies();
    for (lines, want) in [
        (&["203.0.113.5"][..], "203.0.113.5"),
        (&["203.0.113.9, 203.0.113.5"], "203.0.113.5"),
        (&["203.0.113.9", "203.0.113.5"], "203.0.113.5"),
        // Two proxies in a chain, in one value and in two lines.
        (&["203.0.113.9, 203.0.113.5, 198.51.100.7"], "203.0.113.5"),
        (&["203.0.113.9, 203.0.113.5", "198.51.100.7"], "203.0.113.5"),
        // What is left of the client is never read.
        (&["unknown, 203.0.113.5, 198.51.100.7"], "203.0.113.5"),
        (&["\u{e9}, 203.0.113.5"], "203.0.113.5"),
        (&["not an address", "203.0.113.5"], "203.0.113.5"),
        // All of them proxies: the leftmost.
        (&["198.51.100.9, 198.51.100.7"], "198.51.100.9"),
        // IPv4 written as IPv6 is the IPv4 address, in the list and in the result.
        (&["::ffff:203.0.113.5, ::ffff:198.51.100.7"], "203.0.113.5"),
        (&["2001:db8:2::9 , 2001:db8:1::1"], "2001:db8:2::9"),
    ] {
        let d = forwarded(&p, lines);
        assert_eq!(d.client_ip, want.parse::<IpAddr>().unwrap(), "{lines:?}");
        assert!(d.real_ip_header && !d.real_ip_unusable, "{lines:?}");
    }
}

/// Regression caught: a trusted proxy written `::ffff:a.b.c.d`, as a dual-stack listener
/// sees it, is not trusted.
#[test]
fn a_mapped_peer_is_trusted_as_its_ipv4_address() {
    let p = behind_proxies();
    assert!(p.is_trusted_peer("::ffff:192.0.2.1".parse().unwrap()));
    assert!(!p.is_trusted_peer("::ffff:203.0.113.1".parse().unwrap()));
}

/// Regression caught: reading that stops short of the client, at a proxy, looks in the
/// log like a header read to its end.
#[test]
fn real_ip_stopped_after_a_proxy_is_marked() {
    let p = behind_proxies();
    for lines in [
        &["203.0.113.5, unknown, 198.51.100.7"][..],
        &["203.0.113.5, , 198.51.100.7"],
        &["unknown", "198.51.100.7"],
    ] {
        let d = forwarded(&p, lines);
        assert_eq!(d.client_ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert!(d.real_ip_header && d.real_ip_unusable, "{lines:?}");
    }
}

/// Regression caught: a header that names no address changes the client address, or
/// looks in the log like a usable one or like none.
#[test]
fn real_ip_without_an_address_is_marked() {
    let p = behind_proxies();
    for lines in [
        &["unknown"][..],
        &[""],
        &["203.0.113.5, unknown"],
        &["203.0.113.5", "203.0.113.6:443"],
        &["203.0.113.5,"],
    ] {
        let d = forwarded(&p, lines);
        assert_eq!(d.client_ip, "192.0.2.1".parse::<IpAddr>().unwrap());
        assert!(d.real_ip_header && d.real_ip_unusable, "{lines:?}");
    }
    let none = forwarded(&p, &[]);
    assert!(!none.real_ip_header && !none.real_ip_unusable);
    let other = req("a.example", "/")
        .peer("203.0.113.200")
        .header("x-forwarded-for", "unknown")
        .eval(&p, "https");
    assert_eq!(other.client_ip, "203.0.113.200".parse::<IpAddr>().unwrap());
    assert!(!other.real_ip_header && !other.real_ip_unusable);
}

/// Regression caught: a request whose trusted header is present but unusable (repeated,
/// a list, garbage) looks the same as one with no header, so the upstream client share
/// exempts it as "a proxy that named no client".
#[test]
fn real_ip_header_records_presence_from_a_trusted_peer() {
    let src = format!(
        r#"{BASE}
[lists.cf]
file = "cf"
kind = "cidr"
[trusted_proxies.cloudflare]
list = "cf"
header = "CF-Connecting-IP"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
then = [{{ set_real_ip = "cloudflare" }}]
"#
    );
    let p = policy(&src, &[("cf", &["173.245.48.0/20"])]);
    let trusted = || req("a.example", "/").peer("173.245.48.5");
    assert!(!trusted().eval(&p, "https").real_ip_header);
    for d in [
        trusted().header("cf-connecting-ip", "1.2.3.4"),
        trusted().header("cf-connecting-ip", "garbage"),
        trusted().header("cf-connecting-ip", "1.2.3.4, 5.6.7.8"),
        trusted()
            .header("cf-connecting-ip", "1.2.3.4")
            .header("cf-connecting-ip", "5.6.7.8"),
    ]
    .iter()
    .map(|r| r.eval(&p, "https"))
    {
        assert!(d.real_ip_header, "{:?}", d.client_ip);
    }
    let untrusted = req("a.example", "/")
        .peer("9.9.9.9")
        .header("cf-connecting-ip", "garbage")
        .eval(&p, "https");
    assert!(!untrusted.real_ip_header);
}

#[test]
fn parked_root_redirect_template() {
    let src = r#"
[lists.parked]
file = "p"
kind = "host"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = { host = "@parked", path = "/" }
then = [{ redirect = { status = 301, location = "https://parking.example.net/?domain={host}" } }]
"#;
    let p = policy(src, &[("parked", &["parked.example"])]);
    let d = req("Parked.Example:443", "/").eval(&p, "https");
    assert_eq!(
        d.outcome,
        Outcome::Redirect {
            status: StatusCode::MOVED_PERMANENTLY,
            location: "https://parking.example.net/?domain=parked.example".into(),
        }
    );
}

#[test]
fn template_values_are_not_reexpanded() {
    let src = r#"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
then = [{ redirect = { status = 302, location = "https://x{path}" } }]
"#;
    let p = policy(src, &[]);
    let d = req("a.example", "/%7Bhost%7D/{path}").eval(&p, "https");
    match d.outcome {
        Outcome::Redirect { location, .. } => assert_eq!(location, "https://x/%7Bhost%7D/{path}"),
        other => panic!("unexpected {other}"),
    }
}

#[test]
fn from_map_miss_falls_through() {
    let src = format!(
        r#"{BASE}
[maps.apps]
file = "m"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
then = [{{ set_header = {{ name = "X-Queued", value = "1" }} }}, {{ site = {{ from_map = "apps" }} }}]
[[listeners.rules]]
then = [{{ respond = {{ status = 418 }} }}]
"#
    );
    let p = policy(&src, &[("apps", &["a.example sms"])]);
    let d = req("b.example", "/").eval(&p, "https");
    assert_eq!(
        d.outcome,
        Outcome::Respond {
            status: StatusCode::IM_A_TEAPOT,
            content_type: None,
            body: String::new()
        }
    );
    assert!(d.request_ops.is_empty(), "queued ops must be discarded");
    let d = req("a.example", "/").eval(&p, "https");
    assert_eq!(d.outcome, proxy("sms", "sms_up"));
    assert_eq!(d.request_ops.len(), 1);
}

#[test]
fn always_ops_survive_on_redirect_others_dropped() {
    let src = r#"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
response = [
  { set_header = { name = "Strict-Transport-Security", value = "max-age=1", always = true } },
  { set_header = { name = "X-Other", value = "x" } },
  { del_header = "Server" },
]
[[listeners.rules]]
then = [{ redirect = { status = 301, location = "https://x/" } }]
"#;
    let p = policy(src, &[]);
    let d = req("a.example", "/").eval(&p, "https");
    assert_eq!(d.response_ops.len(), 1);
    match &d.response_ops[0] {
        ResponseOp::Set { name, always, .. } => {
            assert_eq!(name.as_str(), "strict-transport-security");
            assert!(*always);
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn no_terminal_no_default_is_404() {
    let src = r#"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
"#;
    let p = policy(src, &[]);
    let d = req("a.example", "/").eval(&p, "https");
    assert_eq!(
        d.outcome,
        Outcome::Respond {
            status: StatusCode::NOT_FOUND,
            content_type: None,
            body: String::new()
        }
    );
}

/// A policy whose only rule redirects every request to `location`.
fn redirect_to(location: &str) -> Policy {
    let src = format!(
        r#"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
then = [{{ redirect = {{ status = 302, location = "{location}" }} }}]
"#
    );
    policy(&src, &[])
}

fn location_of(d: &Decision) -> &str {
    match &d.outcome {
        Outcome::Redirect { location, .. } => location,
        other => panic!("unexpected {other}"),
    }
}

/// Regression caught: `{path}/` with the raw path `//3232235777/x` rendered
/// `//3232235777/x/`, a protocol-relative redirect to another host. A leading run of
/// slashes that came from a placeholder collapses to one `/`.
#[test]
fn redirect_leading_slashes_from_path_collapse() {
    for (tpl, path, want) in [
        ("{path}/", "//3232235777/x", "/3232235777/x/"),
        ("{path}", "//evil.example", "/evil.example"),
        ("{path}", "///evil.example", "/evil.example"),
        ("{path}/", "//evil.example", "/evil.example/"),
        ("{path}?{query}", "//evil.example/a", "/evil.example/a?"),
        // A literal slash followed by a path that starts with one.
        ("/{path}", "/evil.example", "/evil.example"),
        ("/{path}", "//evil.example", "/evil.example"),
        // Nothing to collapse.
        ("{path}", "/a//b", "/a//b"),
        ("{path}/", "/a", "/a/"),
    ] {
        let p = redirect_to(tpl);
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(location_of(&d), want, "{tpl} with {path}");
    }
}

/// Renders `tpl` as a location for a request to `path` with `query`, skipping the
/// compiler (which refuses `{query}` before a `?` in a location).
fn location(tpl: &str, path: &str, query: Option<&str>) -> String {
    let r = match query {
        Some(q) => req("a.example", path).query(q),
        None => req("a.example", path),
    };
    let st = EvalState {
        client_ip: r.peer,
        vars: Default::default(),
    };
    Template::parse(tpl)
        .unwrap()
        .render_location(&r.facts(&Method::GET), &st)
}

/// A backslash next to a slash reads as `//` to browsers. The path never carries one
/// (rejected raw or encoded), and the compiler keeps `{query}` after a `?`, so this checks
/// the render step on its own.
#[test]
fn location_leading_slash_backslash_mix_collapses() {
    for (tpl, query, want) in [
        ("/{query}", "\\evil.example", "/evil.example"),
        ("/{query}", "/evil.example", "/evil.example"),
        ("{query}", "//evil.example", "/evil.example"),
        ("{query}", "/\\evil.example", "/evil.example"),
        ("{query}", "\\/evil.example", "/evil.example"),
        ("/{query}", "\t/evil.example", "/evil.example"),
        // An encoded slash stays encoded: a path segment, not an authority.
        ("/{query}", "%2fevil.example", "/%2fevil.example"),
        ("/x?{query}", "//evil.example", "/x?//evil.example"),
    ] {
        assert_eq!(
            location(tpl, "/", Some(query)),
            want,
            "{tpl} with {query:?}"
        );
    }
}

/// Regression caught: `https:{path}` with the path `//evil.example/x` rendered
/// `https://evil.example/x`. After a literal `scheme:`, slashes a placeholder helped make
/// are never an authority: the scheme goes too, since `https:/evil.example/x` still names
/// the host `evil.example` to a browser on a page of another scheme.
#[test]
fn location_slashes_after_literal_scheme_from_placeholder_dropped() {
    for (tpl, path, want) in [
        ("https:{path}", "//evil.example/x", "/evil.example/x"),
        ("https:{path}", "/evil.example/x", "/evil.example/x"),
        ("http:/{path}", "/evil.example/x", "/evil.example/x"),
        ("https://{path}", "/evil.example/x", "/evil.example/x"),
        ("HTTPS:{path}/", "///evil.example", "/evil.example/"),
        // Literal authorities are kept.
        (
            "https://other.example{path}",
            "//evil.example",
            "https://other.example//evil.example",
        ),
        (
            "https://{host}{path}",
            "//evil.example",
            "https://a.example//evil.example",
        ),
        ("https:{host}{path}", "/x", "https:a.example/x"),
        ("https://other.example/", "/x", "https://other.example/"),
    ] {
        assert_eq!(location(tpl, path, None), want, "{tpl} with {path}");
    }
}

/// What the operator wrote literally is kept: a protocol-relative or absolute target,
/// and `{host}` after a literal `//` (the host is validated).
#[test]
fn redirect_literal_leading_slashes_kept() {
    for (tpl, path, want) in [
        ("//other.example/x", "/", "//other.example/x"),
        ("//other.example{path}", "//evil", "//other.example//evil"),
        (
            "https://other.example{path}",
            "//evil",
            "https://other.example//evil",
        ),
        ("//{host}{path}", "/a", "//a.example/a"),
        ("https://{host}{path}", "//evil", "https://a.example//evil"),
    ] {
        let p = redirect_to(tpl);
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(location_of(&d), want, "{tpl} with {path}");
    }
}

/// The path never carries what would make a slash run: an encoded slash or backslash,
/// a raw backslash, or a control character is refused before any rule runs.
#[test]
fn path_placeholder_inputs_refused_upstream_of_templates() {
    for raw in [
        "/%2fevil", "/%2Fevil", "/\\evil", "/%5cevil", "/\tevil", "/a\r\nb",
    ] {
        assert!(NormalizedPath::parse(raw).is_err(), "{raw:?}");
    }
}

#[test]
fn template_rejects_unknown_placeholder() {
    assert!(Template::parse("{nope}").is_err());
    assert!(Template::parse("{{lit}}").is_ok());
}

#[test]
fn site_rules_run_after_listener_and_ops_accumulate_in_order() {
    let src = r#"
[upstreams.u]
servers = ["10.0.0.1:80"]
[sites.s]
upstream = "u"
response = [{ del_header = "X-Powered-By" }]
[[sites.s.rules]]
match = { path = { prefix = "/blocked" } }
then = [{ deny = 403 }]
[[sites.s.rules]]
then = [{ set_header = { name = "X-Site", value = "{host}" } }]
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "s"
response = [{ del_header = "Server" }]
[[listeners.rules]]
then = [{ set_header = { name = "X-L", value = "{method}" } }]
"#;
    let p = policy(src, &[]);
    let d = req("a.example", "/ok").eval(&p, "https");
    assert_eq!(d.outcome, proxy("s", "u"));
    let names: Vec<_> = d
        .request_ops
        .iter()
        .map(|o| match o {
            HeaderOp::Set(n, _) | HeaderOp::Del(n) => n.as_str().to_string(),
        })
        .collect();
    assert_eq!(names, ["x-l", "x-site"]);
    assert_eq!(d.response_ops.len(), 2);
    let d = req("a.example", "/blocked/x").eval(&p, "https");
    assert_eq!(
        d.outcome,
        Outcome::Deny {
            status: StatusCode::FORBIDDEN
        }
    );
}

#[test]
fn explain_traces_rules_and_decision() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ path = "/nope" }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
then = [{{ site = "sms" }}]
"#
    );
    let p = policy(&src, &[]);
    let r = req("a.example", "/");
    let (d, trace) = p.explain("https", &r.facts(&Method::GET), &NoCounters);
    assert_eq!(d.outcome.to_string(), "proxy site=sms upstream=sms_up");
    assert_eq!(
        trace,
        [
            "listener https rule 1: no match",
            "listener https rule 2: matched",
            "decision: proxy site=sms upstream=sms_up",
        ]
    );
}

#[test]
fn site_proxy_action_overrides_upstream() {
    let src = format!(
        r#"{BASE}
[[sites.sms.rules]]
match = {{ path = {{ prefix = "/x" }} }}
then = [{{ proxy = "x_up" }}]
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
"#
    );
    let p = policy(&src, &[]);
    assert_eq!(
        req("a.example", "/x/1").eval(&p, "https").outcome,
        proxy("sms", "x_up")
    );
    assert_eq!(
        req("a.example", "/y").eval(&p, "https").outcome,
        proxy("sms", "sms_up")
    );
}

#[test]
fn site_redirect_or_deny_keeps_only_always_response_ops() {
    let src = r#"
[upstreams.u]
servers = ["10.0.0.1:80"]
[sites.s]
upstream = "u"
response = [
  { set_header = { name = "X-Site-Always", value = "a", always = true } },
  { set_header = { name = "X-Site-Plain", value = "p" } },
  { del_header = "X-Gone" },
]
[[sites.s.rules]]
match = { path = "/r" }
then = [{ redirect = { status = 302, location = "https://x/" } }]
[[sites.s.rules]]
match = { path = "/d" }
then = [{ deny = 403 }]
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "s"
response = [{ set_header = { name = "X-L-Plain", value = "p" } }]
"#;
    let p = policy(src, &[]);
    for path in ["/r", "/d"] {
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(d.response_ops.len(), 1, "{path}");
        match &d.response_ops[0] {
            ResponseOp::Set { name, always, .. } => {
                assert_eq!(name.as_str(), "x-site-always");
                assert!(*always);
            }
            other => panic!("unexpected {other:?}"),
        }
    }
}

#[test]
fn from_map_miss_rolls_back_client_ip_and_vars() {
    let src = format!(
        r#"{BASE}
[lists.cf]
file = "cf"
kind = "cidr"
[trusted_proxies.cloudflare]
list = "cf"
header = "CF-Connecting-IP"
[maps.apps]
file = "m"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
then = [
  {{ set_real_ip = "cloudflare" }},
  {{ set_var = {{ name = "v", value = "1" }} }},
  {{ site = {{ from_map = "apps" }} }},
]
[[listeners.rules]]
match = {{ var = {{ name = "v", equals = "1" }} }}
then = [{{ respond = {{ status = 418 }} }}]
[[listeners.rules]]
then = [{{ set_header = {{ name = "X-Ip", value = "{{src_ip}}" }} }}, {{ deny = 403 }}]
"#
    );
    let p = policy(
        &src,
        &[("cf", &["173.245.48.0/20"]), ("apps", &["a.example sms"])],
    );
    let d = req("b.example", "/")
        .peer("173.245.48.5")
        .header("cf-connecting-ip", "1.2.3.4")
        .eval(&p, "https");
    // The var must not survive (rule 2 does not fire) and the IP must be restored.
    assert_eq!(
        d.outcome,
        Outcome::Deny {
            status: StatusCode::FORBIDDEN
        }
    );
    assert_eq!(d.client_ip, "173.245.48.5".parse::<IpAddr>().unwrap());
    assert!(
        !d.real_ip_header,
        "the rolled-back set_real_ip left its header mark"
    );
    match &d.request_ops[0] {
        HeaderOp::Set(_, t) => {
            let r = req("b.example", "/");
            let st = EvalState {
                client_ip: d.client_ip,
                vars: Default::default(),
            };
            assert_eq!(t.render(&r.facts(&Method::GET), &st), "173.245.48.5");
        }
        other => panic!("unexpected {other:?}"),
    }
}

#[test]
fn src_ip_template_renders_client_ip_after_set_real_ip() {
    let src = format!(
        r#"{BASE}
[lists.cf]
file = "cf"
kind = "cidr"
[trusted_proxies.cloudflare]
list = "cf"
header = "CF-Connecting-IP"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
then = [
  {{ set_header = {{ name = "X-Before", value = "{{src_ip}}" }} }},
  {{ set_real_ip = "cloudflare" }},
  {{ set_header = {{ name = "X-After", value = "{{src_ip}}" }} }},
]
"#
    );
    let p = policy(&src, &[("cf", &["173.245.48.0/20"])]);
    let r = req("a.example", "/")
        .peer("173.245.48.5")
        .header("cf-connecting-ip", "1.2.3.4");
    let d = r.eval(&p, "https");
    let st = EvalState {
        client_ip: d.client_ip,
        vars: Default::default(),
    };
    let m = Method::GET;
    let rendered: Vec<String> = d
        .request_ops
        .iter()
        .map(|o| match o {
            HeaderOp::Set(_, t) => t.render(&r.facts(&m), &st),
            HeaderOp::Del(_) => unreachable!(),
        })
        .collect();
    assert_eq!(rendered, ["173.245.48.5", "1.2.3.4"]);
}

#[test]
fn doubled_braces_render_as_literal_placeholder_text() {
    let t = Template::parse("{{host}}").unwrap();
    let r = req("a.example", "/");
    let st = EvalState {
        client_ip: r.peer,
        vars: Default::default(),
    };
    assert_eq!(t.render(&r.facts(&Method::GET), &st), "{host}");
}

#[test]
fn ipv6_host_deny_matches_non_canonical_spelling() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
match = {{ host = "[::1]" }}
then = [{{ deny = 403 }}]
"#
    );
    let p = policy(&src, &[]);
    let d = req("[0:0::1]", "/").eval(&p, "https");
    assert_eq!(
        d.outcome,
        Outcome::Deny {
            status: StatusCode::FORBIDDEN
        }
    );
}

#[test]
fn ipv4_mapped_cidrs_match_ipv4_clients() {
    let src = format!(
        r#"{BASE}
[lists.mapped]
file = "m"
kind = "cidr"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
match = {{ src_ip = "@mapped" }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
match = {{ src_ip = ["::ffff:5.6.7.8"] }}
then = [{{ deny = 401 }}]
"#
    );
    let p = policy(&src, &[("mapped", &["::ffff:1.2.3.0/120"])]);
    let deny = |s| Outcome::Deny {
        status: StatusCode::from_u16(s).unwrap(),
    };
    for (peer, want) in [
        ("1.2.3.4", deny(403)),
        ("::ffff:1.2.3.200", deny(403)),
        ("5.6.7.8", deny(401)),
        ("::ffff:5.6.7.8", deny(401)),
    ] {
        let d = req("a.example", "/").peer(peer).eval(&p, "https");
        assert_eq!(d.outcome, want, "{peer}");
    }
    let d = req("a.example", "/").peer("1.2.4.1").eval(&p, "https");
    assert_eq!(d.outcome, proxy("sms", "sms_up"));
}

#[test]
fn double_slash_path_hits_exact_path_deny() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
match = {{ path = "/admin" }}
then = [{{ deny = 403 }}]
"#
    );
    let p = policy(&src, &[]);
    for path in ["/admin", "//admin", "///admin"] {
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(
            d.outcome,
            Outcome::Deny {
                status: StatusCode::FORBIDDEN
            },
            "{path}"
        );
    }
}

// ---- x402 ----

const X402_SECTION: &str = r#"
[x402]
pay_to = "0x0000000000000000000000000000000000000001"
facilitator = "https://facilitator.invalid"
"#;

fn x402_policy(rules: &str, site_rules: &str) -> Policy {
    let src = format!(
        r#"{BASE}{X402_SECTION}{site_rules}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
{rules}
"#
    );
    policy(&src, &[])
}

const BOT: &str = "Mozilla/5.0 (compatible; GPTBot/1.1)";

#[test]
fn x402_action_sets_payment() {
    // Regression: the x402 action ending the walk (terminal) would stop
    // routing, or failing to record the payment would let bots through free.
    let p = x402_policy(
        "[[listeners.rules]]\nmatch = { bot = true, method = [\"GET\", \"HEAD\"] }\nthen = [{ x402 = {} }]",
        "",
    );
    let d = req("a.example", "/")
        .header("user-agent", BOT)
        .eval(&p, "https");
    let pay = d.payment.expect("payment");
    assert_eq!((pay.amount_atomic, pay.price.as_str()), (250_000, "0.25"));
    // Non-terminal: routing still decides the outcome.
    assert_eq!(d.outcome, proxy("sms", "sms_up"));
    // A browser is not gated.
    let d = req("a.example", "/")
        .header("user-agent", "Mozilla/5.0 Safari/605")
        .eval(&p, "https");
    assert!(d.payment.is_none());
    let d = req("a.example", "/").eval(&p, "https");
    assert!(d.payment.is_none());
}

#[test]
fn site_price_override() {
    // Regression: a per-rule price ignored, or applied to the wrong request.
    let p = x402_policy(
        "[[listeners.rules]]\nmatch = { bot = true }\nthen = [{ x402 = {} }, { site = \"x402\" }]",
        "[[sites.x402.rules]]\nmatch = { path = { prefix = \"/premium\" } }\nthen = [{ x402 = { price = \"0.10\" } }]",
    );
    let d = req("a.example", "/premium/a")
        .header("user-agent", BOT)
        .eval(&p, "https");
    let pay = d.payment.unwrap();
    assert_eq!((pay.amount_atomic, pay.price.as_str()), (100_000, "0.10"));
    let d = req("a.example", "/free")
        .header("user-agent", BOT)
        .eval(&p, "https");
    assert_eq!(d.payment.unwrap().amount_atomic, 250_000);
}

#[test]
fn deny_clears_payment() {
    // Regression: charging a request that is then denied.
    let p = x402_policy(
        "[[listeners.rules]]\nmatch = { bot = true }\nthen = [{ x402 = {} }]\n[[listeners.rules]]\nmatch = { bot = true }\nthen = [{ deny = 403 }]",
        "",
    );
    let d = req("a.example", "/")
        .header("user-agent", BOT)
        .eval(&p, "https");
    assert_eq!(
        d.outcome,
        Outcome::Deny {
            status: StatusCode::FORBIDDEN
        }
    );
    assert!(d.payment.is_none());
}

// Ruling R6: a path with `;` is evaluated per rule on two views, as received and with
// every segment's `;` parameters removed (as Tomcat and Spring route it). When the
// views disagree on a rule, the request is refused with 400.

fn bad_request() -> Outcome {
    Outcome::Deny {
        status: StatusCode::BAD_REQUEST,
    }
}

fn forbidden() -> Outcome {
    Outcome::Deny {
        status: StatusCode::FORBIDDEN,
    }
}

/// A deny with an exception for static files, the shape Shiro's CVE-2020-1957 bypassed.
#[test]
fn path_params_cannot_dodge_a_deny_exception() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ all = [{{ path = {{ prefix = "/manager/" }} }}, {{ not = {{ path = {{ regex = '\.(css|js|png)$' }} }} }}] }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
then = [{{ site = "sms" }}]
"#
    );
    let p = policy(&src, &[]);
    assert_eq!(
        req("a.example", "/manager/html").eval(&p, "https").outcome,
        forbidden()
    );
    assert_eq!(
        req("a.example", "/manager/style.css")
            .eval(&p, "https")
            .outcome,
        proxy("sms", "sms_up")
    );
    for path in [
        "/manager/html;.css",
        "/manager;x/html;.js",
        "/manager/html;x=.png",
    ] {
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(d.outcome, bad_request(), "{path}");
        assert!(d.ambiguous_path, "{path}");
    }
    // Both views agree: an exception that holds either way still applies.
    assert_eq!(
        req("a.example", "/manager/a;v=1/style.css")
            .eval(&p, "https")
            .outcome,
        proxy("sms", "sms_up")
    );
}

#[test]
fn path_params_cannot_dodge_a_negated_prefix() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ not = {{ path = {{ prefix = "/api/" }} }} }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
then = [{{ site = "sms" }}]
"#
    );
    let p = policy(&src, &[]);
    assert_eq!(
        req("a.example", "/x/api/foo").eval(&p, "https").outcome,
        forbidden()
    );
    assert_eq!(
        req("a.example", "/api/foo").eval(&p, "https").outcome,
        proxy("sms", "sms_up")
    );
    for path in ["/;x/api/foo", "/api;x/foo"] {
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(d.outcome, bad_request(), "{path}");
        assert!(d.ambiguous_path, "{path}");
    }
    let d = req("a.example", "/api/foo;jsessionid=1").eval(&p, "https");
    assert_eq!(d.outcome, proxy("sms", "sms_up"));
    assert!(!d.ambiguous_path);
}

#[test]
fn jsessionid_on_a_prefix_agrees_and_on_an_exact_path_is_refused() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ path = "/admin" }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
match = {{ path = "/login" }}
then = [{{ site = "x402" }}]
[[listeners.rules]]
match = {{ path = {{ prefix = "/app/" }} }}
then = [{{ site = "sms" }}]
"#
    );
    let p = policy(&src, &[]);
    for path in [
        "/app/page;jsessionid=1",
        "/app/a;jsessionid=1/b",
        "/app/page;jsessionid=1;x=2",
    ] {
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(d.outcome, proxy("sms", "sms_up"), "{path}");
        assert!(!d.ambiguous_path, "{path}");
    }
    // An exact match differs between the views, deny or route alike.
    for path in ["/login;jsessionid=1", "/admin;jsessionid=1", "/admin;"] {
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(d.outcome, bad_request(), "{path}");
        assert!(d.ambiguous_path, "{path}");
        assert!(d.limited.is_none());
        assert!(d.payment.is_none());
    }
    assert_eq!(
        req("a.example", "/login").eval(&p, "https").outcome,
        proxy("x402", "x_up")
    );
}

/// The remedy running.md gives for an exact path that takes a session id: a regex that
/// allows the parameter holds on both views, so the request is routed, not refused.
#[test]
fn a_regex_that_allows_the_parameter_agrees() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ path = {{ regex = "^/login(;[^/]*)?$" }} }}
then = [{{ site = "x402" }}]
"#
    );
    let p = policy(&src, &[]);
    for path in ["/login", "/login;jsessionid=1"] {
        let d = req("a.example", path).eval(&p, "https");
        assert_eq!(d.outcome, proxy("x402", "x_up"), "{path}");
        assert!(!d.ambiguous_path, "{path}");
    }
}

#[test]
fn site_routing_with_path_params() {
    let src = r#"
[upstreams.a_up]
servers = ["10.0.0.1:80"]
[upstreams.b_up]
servers = ["10.0.0.2:80"]
[sites.a]
upstream = "a_up"
[[sites.a.rules]]
match = { path = "/a/admin" }
then = [{ deny = 403 }]
[sites.b]
upstream = "b_up"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = { path = { prefix = "/a/" } }
then = [{ site = "a" }]
[[listeners.rules]]
then = [{ site = "b" }]
"#;
    let p = policy(src, &[]);
    let go = |path: &str| req("a.example", path).eval(&p, "https");
    assert_eq!(go("/a/x;v=1").outcome, proxy("a", "a_up"));
    assert_eq!(go("/other;v=1/x").outcome, proxy("b", "b_up"));
    // The listener's `site` rule disagrees: refused, not sent to either site.
    let d = go("/a;v=1/x");
    assert_eq!(d.outcome, bad_request());
    assert!(d.ambiguous_path);
    // The listener agrees, the site rule does not.
    let d = go("/a/admin;x");
    assert_eq!(d.outcome, bad_request());
    assert!(d.ambiguous_path);
    assert_eq!(go("/a/admin").outcome, forbidden());
    assert!(!go("/a/x").ambiguous_path);
}

#[test]
fn explain_names_the_ambiguous_rule() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
[[listeners.rules]]
match = {{ header = {{ name = "X-Nope", present = true }} }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
match = {{ path = "/x" }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
then = [{{ site = "sms" }}]
"#
    );
    let p = policy(&src, &[]);
    let r = req("a.example", "/x;y");
    let (d, trace) = p.explain("https", &r.facts(&Method::GET), &NoCounters);
    assert_eq!(d.outcome, bad_request());
    assert_eq!(
        trace,
        [
            "listener https rule 1: no match",
            "listener https rule 2: ambiguous path parameters (the path with and without `;` parameters disagree), refused",
            "decision: deny 400",
        ]
    );
}

/// The rule running.md gives for an ASP.NET backend: cookieless session segments such as
/// `/(S(abc))/admin` are not stripped by anvil, so the documented regex refuses them.
#[test]
fn the_documented_aspnet_cookieless_rule_refuses_session_segments() {
    let src = format!(
        r#"{BASE}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
default_site = "sms"
[[listeners.rules]]
match = {{ path = {{ regex = '^/\([A-Z]\(' }} }}
then = [{{ deny = 400 }}]
"#
    );
    let p = policy(&src, &[]);
    for path in ["/(S(abc))/admin", "/(A(x))(F(y))/a"] {
        assert_eq!(
            req("a.example", path).eval(&p, "https").outcome,
            bad_request(),
            "{path}"
        );
    }
    for path in ["/admin", "/(x)/a", "/a/(S(abc))"] {
        assert_eq!(
            req("a.example", path).eval(&p, "https").outcome,
            proxy("sms", "sms_up"),
            "{path}"
        );
    }
}

/// Every counter reads 9, so a `rate` match above a lower value is true.
struct Nine;

impl anvil_policy::Counters for Nine {
    fn read(&self, _: &str, _: &anvil_stick::Key, _: anvil_stick::Counter) -> u64 {
        9
    }
    fn conn_key_held(&self, _: &str) -> bool {
        false
    }
}

/// Listener `l` sends host `a.example` to site `s`, whose `access_log` and rules are
/// given, and answers every other host itself with 200. Site `plain` has no `access_log`.
fn logged(access_log: &str, site_rules: &str) -> String {
    format!(
        r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)"]
size = 100
expire = "2m"
[sites.plain]
upstream = "up"
[sites.s]
upstream = "up"
{access_log}
{site_rules}
[[listeners]]
name = "l"
bind = ["127.0.0.1:8080"]
[[listeners.rules]]
match = {{ host = "a.example" }}
then = [{{ site = "s" }}]
[[listeners.rules]]
match = {{ host = "plain.example" }}
then = [{{ site = "plain" }}]
[[listeners.rules]]
match = {{ host = "denied.example" }}
then = [{{ deny = 403 }}]
[[listeners.rules]]
then = [{{ respond = {{ status = 200, body = "listener" }} }}]
"#
    )
}

/// `logged`, compiled with the handler `echo` registered.
fn logged_policy(access_log: &str, site_rules: &str) -> Policy {
    let loaded = LoadedConfig {
        config: parse_str(&logged(access_log, site_rules), Path::new("t.toml")).unwrap(),
        config_path: PathBuf::from("t.toml"),
        data: DataSet::default(),
    };
    let handlers = ["echo".to_string()].into_iter().collect();
    Policy::compile_with_handlers(&loaded, &handlers)
        .unwrap_or_else(|e| panic!("compile failed: {e:?}"))
}

const HEALTH_LOG: &str =
    r#"access_log = { file = "/var/log/anvil/s.log", skip = [{ path_prefix = "/healthz/" }] }"#;

/// Site rules answering under `/healthz/`: a redirect, a handler, a plain `deny 204`, a
/// rate-limited `deny 204`, a tarpit and a `respond 204`. Anything else is proxied.
const HEALTH_RULES: &str = r#"
[[sites.s.rules]]
match = { path = { prefix = "/healthz/redirect" } }
then = [{ redirect = { status = 302, location = "https://b.example/" } }]
[[sites.s.rules]]
match = { path = { prefix = "/healthz/handler" } }
then = [{ handler = "echo" }]
[[sites.s.rules]]
match = { path = { prefix = "/healthz/deny" } }
then = [{ deny = 204 }]
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/limited" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }] }
then = [{ deny = 204 }]
[[sites.s.rules]]
match = { path = { prefix = "/healthz/tarpit" } }
then = [{ tarpit = { status = 429, delay = "1s" } }]
[[sites.s.rules]]
match = { path = { prefix = "/healthz/respond" } }
then = [{ respond = { status = 204 } }]
"#;

/// Regression caught: only a proxied request names its site, so a site's denies,
/// redirects and handler answers would go to stdout instead of the site's log.
#[test]
fn site_is_set_for_every_outcome_decided_in_a_site() {
    let p = logged_policy("", HEALTH_RULES);
    for (path, outcome) in [
        ("/", "proxy site=s upstream=up"),
        ("/healthz/deny", "deny 204"),
        ("/healthz/limited", "deny 204"),
        ("/healthz/tarpit", "tarpit 429 1s"),
        ("/healthz/redirect", "redirect 302 https://b.example/"),
        ("/healthz/handler", "handler echo"),
        ("/healthz/respond", "respond 204"),
        // Refused in the site's rules for a path that reads differently in its two views.
        ("/healthz;x/deny", "deny 400"),
    ] {
        let r = req("a.example", path);
        let d = p.evaluate("l", &r.facts(&Method::GET), &Nine);
        assert_eq!(d.outcome.to_string(), outcome, "{path}");
        assert_eq!(d.site.as_deref(), Some("s"), "{path}");
    }
    // A site with neither a rule that answers nor an upstream: its 404 is still its own.
    let src = "[sites.bare]\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:8080\"]\n\
               default_site = \"bare\"\n";
    let d = req("a.example", "/").eval(&policy(src, &[]), "l");
    assert_eq!(d.outcome.to_string(), "respond 404");
    assert_eq!(d.site.as_deref(), Some("bare"));
}

/// Regression caught: a request the listener's own rules answered, or one no site took, is
/// given a site, and its line would land in a site's file.
#[test]
fn site_is_none_when_the_listener_decides() {
    let p = logged_policy(HEALTH_LOG, HEALTH_RULES);
    for (host, outcome) in [
        ("denied.example", "deny 403"),
        ("other.example", "respond 200"),
    ] {
        let d = req(host, "/healthz/x").eval(&p, "l");
        assert_eq!(d.outcome.to_string(), outcome, "{host}");
        assert_eq!(d.site, None, "{host}");
        assert!(!d.skip_log, "{host}");
    }
    // An unknown listener, and a listener with no rule and no default site.
    let d = req("a.example", "/healthz/x").eval(&p, "nope");
    assert_eq!((d.site, d.skip_log), (None, false));
    let src = "[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:8080\"]\n";
    let d = req("a.example", "/").eval(&policy(src, &[]), "l");
    assert_eq!(d.outcome.to_string(), "respond 404");
    assert_eq!((d.site, d.skip_log), (None, false));
}

/// [security] Regression caught: `skip` is decided on one view of the path, so a request
/// whose `;` parameters make it read as a health check in one view and as something else
/// in the other (the view a Java backend routes) leaves no line in the log.
#[test]
fn skip_matches_prefix_on_every_view() {
    let p = logged_policy(HEALTH_LOG, "");
    let skip = |p: &Policy, path: &str| req("a.example", path).eval(p, "l").skip_log;
    assert!(skip(&p, "/healthz/x"));
    assert!(skip(&p, "/healthz/"));
    // Both views are under the prefix.
    assert!(skip(&p, "/healthz/x;a=1"));
    // Without parameters this is `/healthz/x`; as received it is not under `/healthz/`.
    assert!(!skip(&p, "/healthz;a/x"));
    // Not a segment match and not a match anywhere but the start, as a rule's prefix.
    assert!(!skip(&p, "/healthz"));
    assert!(!skip(&p, "/x/healthz/"));
    assert!(!skip(&p, "/"));

    // Several prefixes: each view may be under any one of them.
    let log = r#"access_log = { file = "/var/log/anvil/s.log", skip = [{ path_prefix = "/ready" }, { path_prefix = "/healthz/" }] }"#;
    let p = logged_policy(log, "");
    assert!(skip(&p, "/ready"));
    assert!(skip(&p, "/readyz"));
    assert!(skip(&p, "/healthz/x"));
    assert!(!skip(&p, "/live"));
    // The prefix is compared decoded, as a request is.
    let log = r#"access_log = { file = "/var/log/anvil/s.log", skip = [{ path_prefix = "/he%61lthz/" }] }"#;
    assert!(skip(&logged_policy(log, ""), "/h%65althz/x"));
}

/// A site without `skip`, a site without `access_log` and a request under another site's
/// prefix never set `skip_log`.
#[test]
fn skip_false_without_prefixes() {
    for log in ["", r#"access_log = { file = "/var/log/anvil/s.log" }"#] {
        let p = logged_policy(log, "");
        let d = req("a.example", "/healthz/x").eval(&p, "l");
        assert_eq!(d.site.as_deref(), Some("s"), "{log}");
        assert!(!d.skip_log, "{log}");
    }
    // Site `s` has the prefix; site `plain` does not.
    let p = logged_policy(HEALTH_LOG, "");
    let d = req("plain.example", "/healthz/x").eval(&p, "l");
    assert_eq!(d.site.as_deref(), Some("plain"));
    assert!(!d.skip_log);
}

/// Regression caught (N4): `deny` takes any status from 200, so a `deny 204` under a skip
/// prefix would pass the status test and the refused request would leave no line. A deny
/// or tarpit is never skipped, rate-limited or not.
#[test]
fn skip_is_false_for_a_denied_request() {
    let p = logged_policy(HEALTH_LOG, HEALTH_RULES);
    for (path, outcome, limited) in [
        ("/healthz/deny", "deny 204", false),
        ("/healthz/limited", "deny 204", true),
        ("/healthz/tarpit", "tarpit 429 1s", false),
        ("/healthz;x/deny", "deny 400", false),
    ] {
        let r = req("a.example", path);
        let d = p.evaluate("l", &r.facts(&Method::GET), &Nine);
        assert_eq!(d.outcome.to_string(), outcome, "{path}");
        assert_eq!(d.limited.is_some(), limited, "{path}");
        assert_eq!(d.site.as_deref(), Some("s"), "{path}");
        assert!(!d.skip_log, "{path}");
    }
    for (path, outcome) in [
        ("/healthz/respond", "respond 204"),
        ("/healthz/redirect", "redirect 302 https://b.example/"),
        ("/healthz/handler", "handler echo"),
        ("/healthz/x", "proxy site=s upstream=up"),
    ] {
        let r = req("a.example", path);
        let d = p.evaluate("l", &r.facts(&Method::GET), &Nine);
        assert_eq!(d.outcome.to_string(), outcome, "{path}");
        assert!(d.skip_log, "{path}");
    }
}

/// Regression: a limit the operator wrote that answers with a redirect or a response
/// below 400 (or does anything but deny) leaving its throttled requests without a line.
#[test]
fn skip_is_false_for_a_request_that_matched_a_rate_condition() {
    const RULES: &str = r#"
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/redirect" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }] }
then = [{ redirect = { location = "https://b.example/", status = 302 } }]
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/respond" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }] }
then = [{ respond = { status = 204 } }]
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/mark" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }] }
then = [{ set_header = { name = "x-slow", value = "1" } }]
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/quiet" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 100 } }] }
then = [{ respond = { status = 204 } }]
"#;
    let p = logged_policy(HEALTH_LOG, RULES);
    let skipped = |path: &str| {
        let r = req("a.example", path);
        p.evaluate("l", &r.facts(&Method::GET), &Nine).skip_log
    };
    for path in ["/healthz/redirect", "/healthz/respond", "/healthz/mark"] {
        assert!(!skipped(path), "{path}");
    }
    // A rate condition that does not match changes nothing.
    assert!(skipped("/healthz/quiet"));
}

/// Regression: a throttle written as "under the limit" (`not` over a rate), or a rate
/// condition inside a branch that then fails, leaving the requests over the rate without a
/// line, because the rate hit is dropped with the branch.
#[test]
fn skip_is_false_when_any_rate_condition_was_true() {
    const RULES: &str = r#"
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/under" } }, { not = { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } } }] }
then = [{ respond = { status = 204 } }]
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/failed-all" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }, { path = { prefix = "/never" } }] }
then = [{ respond = { status = 204 } }]
[[sites.s.rules]]
match = { any = [{ all = [{ path = { prefix = "/healthz/failed-any" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }, { path = { prefix = "/never" } }] }, { path = { prefix = "/never" } }] }
then = [{ respond = { status = 204 } }]
[[sites.s.rules]]
match = { all = [{ path = { prefix = "/healthz/not-true" } }, { not = { rate = { table = "per_ip", counter = "http_req_rate", above = 100 } } }] }
then = [{ set_header = { name = "x-under", value = "1" } }]
"#;
    let p = logged_policy(HEALTH_LOG, RULES);
    let decided = |path: &str| {
        let r = req("a.example", path);
        p.evaluate("l", &r.facts(&Method::GET), &Nine)
    };
    for path in [
        "/healthz/under",
        "/healthz/failed-all",
        "/healthz/failed-any",
    ] {
        let d = decided(path);
        assert!(!d.skip_log, "{path}");
        // Only the log line changes: no rule applied, and no limit is reported.
        assert_eq!(d.outcome.to_string(), "proxy site=s upstream=up", "{path}");
        assert!(d.limited.is_none(), "{path}");
    }
    // A rate condition that is not true, under `not` or not, changes nothing.
    assert!(decided("/healthz/not-true").skip_log);
}

/// An `[x402]` section and a site rule that gates `/healthz/paid`; the request then goes on
/// to the upstream. `/healthz/paid-deny` is gated and then denied.
const PAID_RULES: &str = r#"
[[sites.s.rules]]
match = { path = { prefix = "/healthz/paid-deny" } }
then = [{ x402 = {} }, { deny = 403 }]
[[sites.s.rules]]
match = { path = { prefix = "/healthz/paid" } }
then = [{ x402 = {} }]
[x402]
pay_to = "0x0000000000000000000000000000000000000001"
facilitator = "https://facilitator.invalid"
"#;

/// Regression caught: a request the payment gate ran on is marked `skip_log` under a skip
/// prefix, so whether a charge leaves a line rests on the server's later check alone, and
/// `explain` says the line may be left out when it never is.
#[test]
fn skip_is_false_for_a_paid_request() {
    let p = logged_policy(HEALTH_LOG, PAID_RULES);
    let (d, trace) = explain_logged(&p, "a.example", "/healthz/paid");
    assert_eq!(d.outcome.to_string(), "proxy site=s upstream=up");
    assert!(d.payment.is_some());
    assert!(!d.skip_log);
    assert_eq!(trace.last().unwrap(), "access log: /var/log/anvil/s.log");
    // Gated, then denied: not charged, and logged because it was denied.
    let (d, trace) = explain_logged(&p, "a.example", "/healthz/paid-deny");
    assert_eq!(d.outcome.to_string(), "deny 403");
    assert!(d.payment.is_none());
    assert!(!d.skip_log);
    assert_eq!(trace.last().unwrap(), "access log: /var/log/anvil/s.log");
    // Positive control: the same site, no gate on this path.
    let (d, trace) = explain_logged(&p, "a.example", "/healthz/x");
    assert!(d.payment.is_none());
    assert!(d.skip_log);
    assert!(
        trace.last().unwrap().contains("not written when"),
        "{trace:?}"
    );
}

/// Regression caught: `explain` prints a skip prefix decoded, which is not the text the
/// operator can find in the config.
#[test]
fn explain_prints_the_skip_prefix_as_written() {
    let log = r#"access_log = { file = "/var/log/anvil/s.log", skip = [{ path_prefix = "/ready" }, { path_prefix = "/he%61lthz/" }] }"#;
    let p = logged_policy(log, "");
    let (d, trace) = explain_logged(&p, "a.example", "/healthz/x");
    assert!(d.skip_log);
    assert_eq!(
        *trace.last().unwrap(),
        format!(
            "access log: /var/log/anvil/s.log; not written when {} (path_prefix \"/he%61lthz/\")",
            anvil_policy::SKIP_WHEN
        )
    );
}

/// `skip_applies` at each edge of `SKIP_WHEN` (I9): only an `ok` line with a status from
/// 100 to 399 that the payment gate did not touch, and that is not a tunnel's, is left out.
#[test]
fn skip_applies_at_each_edge() {
    use anvil_policy::skip_applies;
    assert!(skip_applies(true, Some(100), false, false, false));
    assert!(skip_applies(true, Some(200), false, false, false));
    assert!(skip_applies(true, Some(399), false, false, false));
    assert!(!skip_applies(true, Some(400), false, false, false));
    assert!(!skip_applies(true, Some(99), false, false, false));
    assert!(!skip_applies(true, Some(599), false, false, false));
    assert!(!skip_applies(true, None, false, false, false));
    // A paid 200.
    assert!(!skip_applies(true, Some(200), true, false, false));
    // A response that did not end well.
    assert!(!skip_applies(false, Some(200), false, false, false));
    assert!(!skip_applies(false, None, true, false, false));
    // A tunnel, however it ended: its 101 is a status a skip would otherwise cover.
    assert!(!skip_applies(true, Some(101), false, true, false));
    assert!(!skip_applies(false, Some(101), false, true, false));
    // A 101 that is no tunnel's is like any other status.
    assert!(skip_applies(true, Some(101), false, false, false));
    // A forward_auth gate that did not let the request through: a login redirect, a 200.
    assert!(!skip_applies(true, Some(302), false, false, true));
    assert!(!skip_applies(true, Some(200), false, false, true));
}

/// `explain` on host `host` and `path`: the decision and the trace.
fn explain_logged(p: &Policy, host: &str, path: &str) -> (Decision, Vec<String>) {
    let r = req(host, path);
    p.explain("l", &r.facts(&Method::GET), &Nine)
}

/// Regression caught: `explain` says a site logs to its file and nothing of `skip`, or
/// states the condition in words that drift from `SKIP_WHEN`, so the operator cannot tell
/// which health check lines are left out.
#[test]
fn explain_states_skip_when() {
    use anvil_policy::SKIP_WHEN;
    assert_eq!(
        SKIP_WHEN,
        "the request was not denied and matched no rate condition, it did not become a tunnel \
         (an upgrade), term is ok, the status is from 100 to 399, the payment gate did not \
         run and no forward_auth gate answered or refused it"
    );
    let p = logged_policy(HEALTH_LOG, HEALTH_RULES);
    let (d, trace) = explain_logged(&p, "a.example", "/healthz/x");
    assert!(d.skip_log);
    let [.., decision, log] = &trace[..] else {
        panic!("{trace:?}");
    };
    assert_eq!(decision, "decision: proxy site=s upstream=up");
    assert_eq!(
        *log,
        format!(
            "access log: /var/log/anvil/s.log; not written when {SKIP_WHEN} (path_prefix \"/healthz/\")"
        )
    );
    // Not under a prefix, under it in one view only, or denied under it: always written.
    for path in ["/", "/healthz;a/x", "/healthz/deny", "/healthz/tarpit"] {
        let (d, trace) = explain_logged(&p, "a.example", path);
        assert!(!d.skip_log, "{path}");
        let [.., decision, log] = &trace[..] else {
            panic!("{path}: {trace:?}");
        };
        assert!(decision.starts_with("decision: "), "{path}: {trace:?}");
        assert_eq!(log, "access log: /var/log/anvil/s.log", "{path}");
    }
}

/// Regression caught (P1): `explain` gains a line for a config without log files, which
/// changes its output for every existing config.
#[test]
fn explain_is_unchanged_without_a_log_file() {
    let unchanged = |p: &Policy, host: &str, path: &str| {
        let (_, trace) = explain_logged(p, host, path);
        assert!(
            trace.last().unwrap().starts_with("decision: "),
            "{host}{path}: {trace:?}"
        );
        assert!(
            trace.iter().all(|l| !l.starts_with("access log:")),
            "{host}{path}: {trace:?}"
        );
    };
    // A site without `access_log`.
    let p = logged_policy("", HEALTH_RULES);
    unchanged(&p, "a.example", "/healthz/x");
    unchanged(&p, "a.example", "/healthz/deny");
    // Another site has a file: a listener-level decision, a site without one and an
    // unknown listener still get no line.
    let p = logged_policy(HEALTH_LOG, HEALTH_RULES);
    unchanged(&p, "denied.example", "/healthz/x");
    unchanged(&p, "other.example", "/healthz/x");
    unchanged(&p, "plain.example", "/healthz/x");
    let r = req("a.example", "/healthz/x");
    let (_, trace) = p.explain("nope", &r.facts(&Method::GET), &Nine);
    assert_eq!(trace.last().unwrap(), "decision: respond 404");
}
