use anvil_config::diag::Diagnostic;
use anvil_config::schema::{Action, IpMatch, ResponseAction, SiteTarget};
use std::path::Path;

#[test]
fn parses_spec_style_config() {
    let src = r#"
        [lists.cf]
        file = "lists/cf.txt"
        kind = "cidr"
        [trusted_proxies.cloudflare]
        list = "cf"
        header = "CF-Connecting-IP"
        [upstreams.sms]
        servers = ["127.0.0.1:8080"]
        health = { path = "/healthz", interval = "5s" }
        [sites.sms]
        upstream = "sms"
        response = [{ del_header = "Server" }]
        [[listeners]]
        name = "http"
        bind = ["0.0.0.0:80"]
        [[listeners.rules]]
        match = { src_ip = "@cf" }
        then = [{ set_real_ip = "cloudflare" }]
        [[listeners.rules]]
        match = { host = { suffix = "example.com" }, path = { regex = "^/A[a-zA-Z0-9]{5,10}$" } }
        then = [{ site = "sms" }]
        [[listeners.rules]]
        match = { path = "/robots.txt" }
        then = [{ respond = { status = 200, content_type = "text/plain", body = "User-agent: *\nDisallow: /" } }]
    "#;
    let cfg = anvil_config::parse_str(src, Path::new("t.toml")).unwrap();
    assert_eq!(cfg.listeners[0].rules.len(), 3);
    assert_eq!(
        cfg.listeners[0].rules[1].then,
        vec![Action::Site(SiteTarget::Named("sms".into()))]
    );
    assert_eq!(
        cfg.sites["sms"].response,
        vec![ResponseAction::DelHeader("Server".into())]
    );
    assert!(
        matches!(cfg.listeners[0].rules[0].matcher.src_ip, Some(IpMatch::List(ref s)) if s == "@cf")
    );
}

#[test]
fn unknown_key_is_an_error_with_line() {
    let src = "[[listeners]]\nname = \"a\"\nbind = []\nbogus = 1\n";
    let d = anvil_config::parse_str(src, Path::new("t.toml")).unwrap_err();
    assert_eq!(d.line, Some(4));
    assert!(d.message.contains("bogus"));
}

#[test]
fn diagnostic_display() {
    let d = Diagnostic {
        file: "a.toml".into(),
        line: Some(3),
        message: "boom".into(),
    };
    assert_eq!(d.to_string(), "error: a.toml:3: boom");
}

fn rejects(rule_body: &str) {
    let src = format!("[[listeners]]\nname = \"a\"\nbind = []\n[[listeners.rules]]\n{rule_body}\n");
    assert!(
        anvil_config::parse_str(&src, Path::new("t.toml")).is_err(),
        "should reject: {rule_body}"
    );
}

#[test]
fn unknown_key_in_respond_action_is_an_error() {
    rejects(r#"then = [{ respond = { status = 200, contnet_type = "x" } }]"#);
}

#[test]
fn unknown_key_in_set_header_action_is_an_error() {
    rejects(r#"then = [{ set_header = { name = "a", value = "b", bogus = 1 } }]"#);
}

#[test]
fn unknown_key_in_host_match_is_an_error() {
    rejects("match = { host = { suffix = \"a\", bogus = 1 } }\nthen = []");
}

#[test]
fn unknown_key_in_other_variants_is_an_error() {
    rejects("match = { path = { prefix = \"/\", bogus = 1 } }\nthen = []");
    rejects(r#"then = [{ site = { from_map = "m", bogus = 1 } }]"#);
    rejects(r#"then = [{ redirect = { status = 301, location = "/", bogus = 1 } }]"#);
}

const MIN: &str = "[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";

#[test]
fn limits_default_values() {
    let c = anvil_config::parse_str(MIN, Path::new("t.toml")).unwrap();
    let l = &c.global.limits;
    let s = |n| anvil_config::Duration(std::time::Duration::from_secs(n));
    assert_eq!(l.header_timeout, s(5));
    assert_eq!(l.idle_timeout, s(15));
    assert_eq!(l.body_timeout, s(30));
    assert_eq!(l.body_min_rate, 1024);
    assert_eq!(l.body_rate_grace, s(10));
    assert_eq!(l.max_body, 10_485_760);
    assert_eq!(l.max_header_bytes, 16_384);
    assert_eq!(l.max_headers, 100);
    assert_eq!(l.max_connections, 8000);
    assert_eq!(l.max_connections_per_ip, None);
}

#[test]
fn partial_limits_table() {
    let src = format!("[global.limits]\nmax_body = 1024\n{MIN}");
    let c = anvil_config::parse_str(&src, Path::new("t.toml")).unwrap();
    assert_eq!(c.global.limits.max_body, 1024);
    assert_eq!(c.global.limits.max_headers, 100);
}

#[test]
fn unknown_limit_key_rejected() {
    let src = format!("[global.limits]\nmax_bodyy = 1\n{MIN}");
    assert!(anvil_config::parse_str(&src, Path::new("t.toml")).is_err());
}
