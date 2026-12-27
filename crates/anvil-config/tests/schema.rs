use anvil_config::diag::Diagnostic;
use anvil_config::duration::Duration;
use anvil_config::schema::{
    Action, ForwardAuthAction, IpMatch, OnDeny, ResponseAction, SiteTarget,
};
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
    assert_eq!(l.max_connections, None);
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

#[test]
fn health_defaults() {
    let src = r#"
        [upstreams.a]
        servers = ["127.0.0.1:1"]
        health = { path = "/h" }
        [[listeners]]
        name = "l"
        bind = ["127.0.0.1:80"]
    "#;
    let cfg = anvil_config::parse_str(src, Path::new("t.toml")).unwrap();
    let h = cfg.upstreams["a"].health.clone().unwrap();
    let s = std::time::Duration::from_secs;
    assert_eq!((h.interval.0, h.timeout.0), (s(5), s(2)));
    assert_eq!((h.method(), h.expect_status()), ("GET", "2xx"));
    assert_eq!((h.rise, h.fall, h.host), (2, 3, None));
    assert_eq!(h.kind, anvil_config::schema::HealthKind::Http);
}

/// Regression caught: a health header value (often a token) shows in Debug output, which
/// ends up in test failures and logs; or headers come back out of name order.
#[test]
fn health_headers_parse_in_name_order_and_debug_hides_values() {
    let src = r#"
        [upstreams.a]
        servers = ["127.0.0.1:1"]
        health = { path = "/h", headers = { "X-Zed" = "zed-s3cr3t", "Authorization" = "Bearer abc-s3cr3t" } }
        [[listeners]]
        name = "l"
        bind = ["127.0.0.1:80"]
    "#;
    let cfg = anvil_config::parse_str(src, Path::new("t.toml")).unwrap();
    let h = cfg.upstreams["a"].health.clone().unwrap();
    let headers = h.headers.clone().unwrap();
    assert_eq!(headers.len(), 2);
    assert_eq!(
        headers.iter().collect::<Vec<_>>(),
        [
            ("Authorization", "Bearer abc-s3cr3t"),
            ("X-Zed", "zed-s3cr3t")
        ]
    );
    for shown in [
        format!("{h:?}"),
        format!("{h:#?}"),
        format!("{headers:?}"),
        format!("{cfg:?}"),
    ] {
        assert!(!shown.contains("s3cr3t"), "a value is shown: {shown}");
        assert!(shown.contains("Authorization"), "{shown}");
    }
    // Absent: no headers.
    let src = src.replace(
        r#", headers = { "X-Zed" = "zed-s3cr3t", "Authorization" = "Bearer abc-s3cr3t" }"#,
        "",
    );
    let cfg = anvil_config::parse_str(&src, Path::new("t.toml")).unwrap();
    assert_eq!(cfg.upstreams["a"].health.clone().unwrap().headers, None);
}

#[test]
fn health_interval_must_be_a_duration() {
    let src = r#"
        [upstreams.a]
        servers = ["127.0.0.1:1"]
        health = { path = "/h", interval = "soon" }
        [[listeners]]
        name = "l"
        bind = ["127.0.0.1:80"]
    "#;
    assert!(anvil_config::parse_str(src, Path::new("t.toml")).is_err());
}

#[test]
fn expect_status_matching() {
    use anvil_config::schema::ExpectStatus;
    let e = ExpectStatus::parse("200, 204,3xx").unwrap();
    for (code, want) in [
        (200, true),
        (204, true),
        (201, false),
        (301, true),
        (399, true),
        (400, false),
        (500, false),
    ] {
        assert_eq!(e.matches(code), want, "{code}");
    }
    assert!(ExpectStatus::parse("2xx").unwrap().matches(299));
    for bad in [
        "", "2x", "600", "099", "6xx", "0xx", "200,", "abc", "20", "2000",
    ] {
        assert!(ExpectStatus::parse(bad).is_err(), "{bad:?}");
    }
}

#[test]
fn x402_section_defaults_and_strictness() {
    let base = "[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n";
    let ok = format!(
        "[x402]\npay_to = \"0x0000000000000000000000000000000000000001\"\nfacilitator = \"https://f.invalid\"\n{base}"
    );
    let x = anvil_config::parse_str(&ok, Path::new("t.toml"))
        .unwrap()
        .x402
        .unwrap();
    assert_eq!(x.price, "0.25");
    assert_eq!(x.network, "eip155:8453");
    assert_eq!(x.asset, "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913");
    assert_eq!((x.asset_decimals, x.max_timeout_seconds), (6, 60));
    // Unset, the window accepted is the one offered (the compiler fills it in).
    assert_eq!(
        (x.max_authorization_seconds, x.replay_capacity),
        (None, 65_536)
    );
    assert_eq!(
        (x.asset_name.as_str(), x.asset_version.as_str()),
        ("USD Coin", "2")
    );
    assert_eq!(x.auth, anvil_config::schema::X402Auth::None);
    // pay_to and facilitator are required; unknown keys are refused.
    assert!(anvil_config::parse_str(&format!("[x402]\n{base}"), Path::new("t.toml")).is_err());
    assert!(anvil_config::parse_str(&ok, Path::new("t.toml")).is_ok());
    let unknown = ok.replace("[x402]\n", "[x402]\nbogus = 1\n");
    assert!(anvil_config::parse_str(&unknown, Path::new("t.toml")).is_err());
}

#[test]
fn global_admin_fields_parse_and_default() {
    let min = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n";
    let c = anvil_config::parse_str(min, Path::new("t.toml")).unwrap();
    assert_eq!(c.global.admin_socket, None);
    assert_eq!(c.global.admin_group, None);
    assert_eq!(c.global.limits.drain_cap.0.as_secs(), 30);
    assert_eq!(c.global.limits.upgrade_timeout.0.as_secs(), 30);

    let set = format!(
        "[global]\nadmin_socket = \"/run/anvil/admin.sock\"\nadmin_group = \"ops\"\n\
         [global.limits]\ndrain_cap = \"2m\"\nupgrade_timeout = \"5s\"\n{min}"
    );
    let c = anvil_config::parse_str(&set, Path::new("t.toml")).unwrap();
    assert_eq!(
        c.global.admin_socket.as_deref(),
        Some(Path::new("/run/anvil/admin.sock"))
    );
    assert_eq!(c.global.admin_group.as_deref(), Some("ops"));
    assert_eq!(c.global.limits.drain_cap.0.as_secs(), 120);
    assert_eq!(c.global.limits.upgrade_timeout.0.as_secs(), 5);
}

#[test]
fn global_rejects_unknown_admin_field() {
    let src = "[global]\nadmin_sockets = \"/x\"\n[[listeners]]\nname = \"a\"\nbind = []\n";
    let e = anvil_config::parse_str(src, Path::new("t.toml")).unwrap_err();
    assert!(e.message.contains("admin_sockets"), "{}", e.message);
}

#[test]
fn adaptive_limit_parses_as_a_bool_and_rejects_a_string() {
    let src = |v: &str| {
        format!(
            "[upstreams.up]\nservers = [\"127.0.0.1:80\"]\nadaptive_limit = {v}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        )
    };
    let cfg = anvil_config::parse_str(&src("false"), Path::new("t.toml")).unwrap();
    assert_eq!(cfg.upstreams["up"].adaptive_limit, Some(false));
    assert!(anvil_config::parse_str(&src("\"no\""), Path::new("t.toml")).is_err());
}

/// The spec's `[peers]` example: every field lands where the schema says, and `shared`
/// defaults to false on a table that does not write it.
#[test]
fn peers_section_and_shared_tables_parse() {
    let src = r#"
        [peers]
        name = "edge-a"
        bind = "10.0.0.11:7946"
        cert = "/etc/anvil/peers/edge-a.crt"
        key  = "/etc/anvil/peers/edge-a.key"
        ca   = "/etc/anvil/peers/ca.crt"
        [peers.nodes.edge-b]
        addr = "10.0.0.12:7946"
        [stick_tables.per_ip]
        key = "src_ip"
        store = ["http_req_rate(1m)", "conn_cur"]
        size = 100_000
        expire = "2m"
        shared = true
        [stick_tables.local]
        key = "src_ip"
        store = ["http_req_rate(1m)"]
        size = 10
        expire = "2m"
        [[listeners]]
        name = "http"
        bind = ["127.0.0.1:80"]
    "#;
    let cfg = anvil_config::parse_str(src, Path::new("t.toml")).unwrap();
    let p = cfg.peers.expect("peers parsed");
    assert_eq!(p.name, "edge-a");
    assert_eq!(p.bind, "10.0.0.11:7946");
    assert_eq!(p.cert, Path::new("/etc/anvil/peers/edge-a.crt"));
    assert_eq!(p.key, Path::new("/etc/anvil/peers/edge-a.key"));
    assert_eq!(p.ca, Path::new("/etc/anvil/peers/ca.crt"));
    assert_eq!(p.nodes.len(), 1);
    assert_eq!(p.nodes["edge-b"].addr, "10.0.0.12:7946");
    assert_eq!(cfg.stick_tables["per_ip"].shared, Some(true));
    assert!(cfg.stick_tables["per_ip"].shared());
    assert_eq!(cfg.stick_tables["local"].shared, None);
    assert!(!cfg.stick_tables["local"].shared());
}

/// Regression caught: `[peers]` or a node accepts an unknown field (a typo such as
/// `verify = false` would be silently ignored).
#[test]
fn peers_section_rejects_unknown_fields() {
    let base = |extra: &str, node_extra: &str| {
        format!(
            "[peers]\nname = \"edge-a\"\nbind = \"10.0.0.11:7946\"\ncert = \"c\"\nkey = \"k\"\nca = \"a\"\n{extra}\n[peers.nodes.edge-b]\naddr = \"10.0.0.12:7946\"\n{node_extra}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        )
    };
    assert!(anvil_config::parse_str(&base("", ""), Path::new("t.toml")).is_ok());
    assert!(anvil_config::parse_str(&base("verify = false", ""), Path::new("t.toml")).is_err());
    assert!(anvil_config::parse_str(&base("", "tls = false"), Path::new("t.toml")).is_err());
}

#[test]
fn server_table_takes_backup() {
    use anvil_config::schema::Upstream;
    let u: Upstream =
        toml::from_str(r#"servers = ["192.0.2.1:80", { addr = "192.0.2.2:80", backup = true }]"#)
            .unwrap();
    assert!(!u.servers[0].backup);
    assert!(u.servers[1].backup);
    assert!(!u.all_backups());
}

#[test]
fn all_backups_parses() {
    use anvil_config::schema::Upstream;
    let u: Upstream = toml::from_str(
        r#"servers = ["192.0.2.1:80", { addr = "192.0.2.2:80", backup = true }]
all_backups = true"#,
    )
    .unwrap();
    assert!(u.all_backups());
}

#[test]
fn backup_must_be_a_boolean() {
    use anvil_config::schema::Upstream;
    assert!(
        toml::from_str::<Upstream>(r#"servers = [{ addr = "192.0.2.2:80", backup = "yes" }]"#)
            .is_err()
    );
}

/// The one `forward_auth` action of a rule whose `then` holds `action`.
fn forward_auth(action: &str) -> ForwardAuthAction {
    let src = format!(
        "[[listeners]]\nname = \"a\"\nbind = []\n[[listeners.rules]]\nthen = [{{ forward_auth = {action} }}]\n"
    );
    let cfg = anvil_config::parse_str(&src, Path::new("t.toml")).unwrap();
    match &cfg.listeners[0].rules[0].then[..] {
        [Action::ForwardAuth(a)] => a.clone(),
        other => panic!("not one forward_auth action: {other:?}"),
    }
}

#[test]
fn forward_auth_parses_the_spec_example() {
    let a = forward_auth(
        r#"{ upstream = "auth", uri = "/verify", copy_request = ["Cookie", "Authorization", "X-Forwarded-For"], copy_response = ["X-User", "X-Email"], on_deny = "respond" }"#,
    );
    assert_eq!(a.upstream, "auth");
    assert_eq!(a.uri, "/verify");
    assert_eq!(
        a.copy_request,
        ["Cookie", "Authorization", "X-Forwarded-For"]
    );
    assert_eq!(a.copy_response, ["X-User", "X-Email"]);
    assert_eq!(a.on_deny, OnDeny::Respond);
    assert_eq!(a.timeout, None);
}

#[test]
fn forward_auth_defaults() {
    let a = forward_auth(r#"{ upstream = "auth", uri = "/verify" }"#);
    assert_eq!(
        a,
        ForwardAuthAction {
            upstream: "auth".into(),
            uri: "/verify".into(),
            copy_request: vec![],
            copy_response: vec![],
            on_deny: OnDeny::Respond,
            timeout: None,
        }
    );
}

#[test]
fn forward_auth_redirect_form() {
    let a = forward_auth(
        r#"{ upstream = "auth", uri = "/verify", on_deny = { redirect = "https://login.example.test/" }, timeout = "500ms" }"#,
    );
    assert_eq!(
        a.on_deny,
        OnDeny::Redirect("https://login.example.test/".into())
    );
    assert_eq!(
        a.timeout,
        Some(Duration(std::time::Duration::from_millis(500)))
    );
}

#[test]
fn forward_auth_refuses_unknown_keys() {
    // Each case with the text its load error must carry, so a case cannot pass for another
    // reason (a TOML syntax slip, say).
    for (action, needle) in [
        (
            r#"{ upstream = "auth", uri = "/verify", retries = 1 }"#,
            "retries",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = "allow" }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = { redirect = "/x", status = 301 } }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = { status = 301 } }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = { redirect = "/x", redirect2 = "/y" } }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = { redirect = 302 } }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = {} }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = 1 }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = ["respond"] }"#,
            "on_deny",
        ),
        // Only a table: a list would make field order decide which names are copied which way.
        (
            r#"["auth", "/verify", [], [], "respond", "1s"]"#,
            "forward_auth takes a table",
        ),
        (r#"["auth", "/verify"]"#, "forward_auth takes a table"),
        ("[]", "forward_auth takes a table"),
        (r#""auth""#, "forward_auth takes a table"),
        ("1", "forward_auth takes a table"),
        ("true", "forward_auth takes a table"),
        (r#"{ uri = "/verify" }"#, "upstream"),
        (r#"{ upstream = "auth" }"#, "uri"),
        (
            r#"{ upstream = "auth", uri = "/verify", timeout = "0s" }"#,
            "must not be zero",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", copy_request = "Cookie" }"#,
            "expected a sequence",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", copy_response = "X-User" }"#,
            "expected a sequence",
        ),
    ] {
        let src = format!(
            "[[listeners]]\nname = \"a\"\nbind = []\n[[listeners.rules]]\nthen = [{{ forward_auth = {action} }}]\n"
        );
        let d = anvil_config::parse_str(&src, Path::new("t.toml"))
            .expect_err(&format!("should reject: {action}"));
        assert!(
            d.message.contains(needle),
            "{action}: {d:?} lacks {needle:?}"
        );
        assert!(!d.message.contains('\n'), "{action}: {d:?} is not one line");
    }
}

/// The merged `conf.d` config is deserialized from a `toml::Value`, not from text: the same
/// refusals hold on that path.
#[test]
fn forward_auth_takes_a_table_from_a_value_too() {
    use serde::Deserialize;
    let parse = |action: &str| {
        let src = format!(
            "[[listeners]]\nname = \"a\"\nbind = []\n[[listeners.rules]]\nthen = [{{ forward_auth = {action} }}]\n"
        );
        let table: toml::Table = toml::from_str(&src).unwrap();
        anvil_config::Config::deserialize(toml::Value::Table(table))
    };
    assert!(parse(r#"{ upstream = "auth", uri = "/verify" }"#).is_ok());
    for (action, needle) in [
        (
            r#"["auth", "/verify", [], [], "respond", "1s"]"#,
            "forward_auth takes a table",
        ),
        (r#"["auth", "/verify"]"#, "forward_auth takes a table"),
        (r#""auth""#, "forward_auth takes a table"),
        ("1", "forward_auth takes a table"),
        (
            r#"{ upstream = "auth", uri = "/verify", retries = 1 }"#,
            "retries",
        ),
        (r#"{ upstream = "auth" }"#, "uri"),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = { redirect = 302 } }"#,
            "on_deny",
        ),
        (
            r#"{ upstream = "auth", uri = "/verify", on_deny = {} }"#,
            "on_deny",
        ),
    ] {
        let e = parse(action).expect_err(action).message().to_string();
        assert!(e.contains(needle), "{action}: {e:?} lacks {needle:?}");
        assert!(!e.contains('\n'), "{action}: {e:?} is not one line");
    }
}

/// A config with one site `a` whose table holds `body`.
fn site_a(body: &str) -> String {
    format!("[sites.a]\n{body}\n[[listeners]]\nname = \"l\"\nbind = []\n")
}

#[test]
fn access_log_parses() {
    use anvil_config::schema::{LogSkip, SiteAccessLog};
    let src = site_a(
        r#"access_log = { file = "/var/log/anvil/a.log", skip = [{ path_prefix = "/healthz" }] }"#,
    );
    let cfg = anvil_config::parse_str(&src, Path::new("t.toml")).unwrap();
    assert_eq!(
        cfg.sites["a"].access_log,
        Some(SiteAccessLog {
            file: Some("/var/log/anvil/a.log".into()),
            skip: vec![LogSkip {
                path_prefix: "/healthz".into()
            }],
        })
    );
    // Each key alone: `skip` defaults to empty, `file` to none.
    let cfg = anvil_config::parse_str(
        &site_a(r#"access_log = { file = "/var/log/anvil/a.log" }"#),
        Path::new("t.toml"),
    )
    .unwrap();
    let log = cfg.sites["a"].access_log.clone().unwrap();
    assert_eq!(log.file.as_deref(), Some(Path::new("/var/log/anvil/a.log")));
    assert!(log.skip.is_empty());
    let cfg = anvil_config::parse_str(&site_a("access_log = {}"), Path::new("t.toml")).unwrap();
    assert_eq!(
        cfg.sites["a"].access_log,
        Some(SiteAccessLog {
            file: None,
            skip: Vec::new()
        })
    );
}

#[test]
fn access_log_rejects_unknown_keys() {
    for (value, needle) in [
        (r#"{ file = "/x/a.log", mode = "0600" }"#, "mode"),
        (r#"{ file = "/x/a.log", skip = [{ path = "/x" }] }"#, "path"),
        (
            r#"{ file = "/x/a.log", skip = [{ path_prefix = "/x", extra = 1 }] }"#,
            "extra",
        ),
        // `path_prefix` is required in each entry, and strictly a string.
        (r#"{ file = "/x/a.log", skip = [{}] }"#, "path_prefix"),
        (
            r#"{ file = "/x/a.log", skip = [{ path_prefix = 1 }] }"#,
            "string",
        ),
        (r#"{ file = 1 }"#, "string"),
    ] {
        let src = site_a(&format!("access_log = {value}"));
        let d = anvil_config::parse_str(&src, Path::new("t.toml")).expect_err(value);
        assert!(
            d.message.contains(needle),
            "{value}: {d:?} lacks {needle:?}"
        );
    }
}

/// The values `access_log` and a `skip` entry refuse because they are not tables. A list
/// matters most: serde's derived struct deserializer would take one by position, so
/// `["/x/a.log", []]` would load with nothing naming which value is the file.
const ACCESS_LOG_NOT_TABLES: [(&str, &str); 9] = [
    (r#"["/x/a.log", []]"#, "access_log takes a table"),
    (r#"["/x/a.log"]"#, "access_log takes a table"),
    ("[]", "access_log takes a table"),
    (r#""/x/a.log""#, "access_log takes a table"),
    ("true", "access_log takes a table"),
    ("1", "access_log takes a table"),
    (
        r#"{ file = "/x/a.log", skip = [["/healthz"]] }"#,
        "skip entry takes a table",
    ),
    (
        r#"{ file = "/x/a.log", skip = [[]] }"#,
        "skip entry takes a table",
    ),
    (
        r#"{ file = "/x/a.log", skip = ["/healthz"] }"#,
        "skip entry takes a table",
    ),
];

#[test]
fn access_log_takes_tables_only() {
    for (value, needle) in ACCESS_LOG_NOT_TABLES {
        let src = site_a(&format!("access_log = {value}"));
        let d = anvil_config::parse_str(&src, Path::new("t.toml")).expect_err(value);
        assert!(
            d.message.contains(needle),
            "{value}: {d:?} lacks {needle:?}"
        );
    }
}

/// The merged `conf.d` config is deserialized from a `toml::Value`, not from text: the same
/// refusals hold on that path.
#[test]
fn access_log_takes_tables_only_from_a_value_too() {
    use serde::Deserialize;
    let parse = |value: &str| {
        let table: toml::Table = toml::from_str(&site_a(&format!("access_log = {value}"))).unwrap();
        anvil_config::Config::deserialize(toml::Value::Table(table))
    };
    assert!(parse(r#"{ file = "/x/a.log", skip = [{ path_prefix = "/healthz" }] }"#).is_ok());
    for (value, needle) in ACCESS_LOG_NOT_TABLES {
        let e = parse(value).expect_err(value).to_string();
        assert!(e.contains(needle), "{value}: {e:?} lacks {needle:?}");
    }
    let e = parse(r#"{ file = "/x/a.log", mode = "0600" }"#)
        .expect_err("mode")
        .to_string();
    assert!(e.contains("mode"), "{e:?}");
}

#[test]
fn access_log_absent_is_none() {
    let cfg = anvil_config::parse_str(&site_a("upstream = \"up\""), Path::new("t.toml")).unwrap();
    assert_eq!(cfg.sites["a"].access_log, None);
}
