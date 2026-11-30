//! Mapping a parsed haproxy.cfg to anvil's configuration. All hosts are examples.

use anvil_haproxy::{MapResult, Unsupported, map, parse, write_output};
use anvil_policy::{Host, NoCounters, NormalizedPath, Outcome, Policy, RequestFacts};
use std::path::{Path, PathBuf};

fn fixtures() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures")
}

fn fixture(name: &str) -> (String, MapResult) {
    let text = std::fs::read_to_string(fixtures().join(name)).unwrap();
    let result = run_in(&fixtures(), &text);
    (text, result)
}

fn run_in(dir: &Path, text: &str) -> MapResult {
    map(&parse(text).unwrap(), dir).unwrap()
}

/// Map `text` with the fixtures directory as the config directory.
fn run(text: &str) -> MapResult {
    run_in(&fixtures(), text)
}

/// A one-frontend config; `body` lines go into the frontend.
fn front(body: &str) -> String {
    format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n{body}\n default_backend app\n\
         backend app\n server a 127.0.0.1:19001\nbackend other\n server b 127.0.0.1:19002\n"
    )
}

fn compiled(r: &MapResult) -> Policy {
    Policy::compile(&r.loaded(Path::new("out/anvil.toml")))
        .unwrap_or_else(|e| panic!("does not compile: {e:?}\n{}", r.toml))
}

fn at(r: &MapResult, line: usize) -> Vec<&Unsupported> {
    r.unsupported.iter().filter(|u| u.line == line).collect()
}

fn line_of(text: &str, needle: &str) -> usize {
    1 + text
        .lines()
        .position(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no line containing {needle:?}"))
}

fn reported(r: &MapResult, text: &str, needle: &str) -> Unsupported {
    let line = line_of(text, needle);
    let found = at(r, line);
    assert!(
        !found.is_empty(),
        "line {line} ({needle:?}) is not reported in\n{text}\n{:#?}\n{}",
        r.unsupported,
        r.toml
    );
    found[0].clone()
}

fn table(src: &str) -> toml::Value {
    toml::Value::Table(toml::from_str(src).unwrap())
}

fn out(r: &MapResult) -> toml::Value {
    table(&r.toml)
}

/// Every rule of the config, listeners' and sites', as text.
fn rules_text(r: &MapResult) -> String {
    let listeners = r.config.listeners.iter().map(|l| &l.rules);
    let sites = r.config.sites.values().map(|s| &s.rules);
    format!("{:?}", listeners.chain(sites).collect::<Vec<_>>())
}

fn rule_count(r: &MapResult) -> usize {
    r.config.listeners[0].rules.len()
}

fn decide(p: &Policy, method: &str, host: &str, path: &str, ip: &str) -> Outcome {
    let method: http::Method = method.parse().unwrap();
    let host = Host::parse(host).unwrap();
    let path = NormalizedPath::parse(path).unwrap();
    let headers = http::HeaderMap::new();
    let facts = RequestFacts {
        method: &method,
        host: &host,
        path: &path,
        query: None,
        headers: &headers,
        peer_ip: ip.parse().unwrap(),
    };
    p.evaluate("web", &facts, &NoCounters).outcome
}

fn is_503(o: Outcome) -> bool {
    matches!(o, Outcome::Respond { status, .. } if status == 503)
}

#[test]
fn frontend_acl_use_backend_round_trips() {
    let (_, r) = fixture("chain.cfg");
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let expected = table(
        r#"
        [global.limits]
        max_connections = 2000

        [lists.internal]
        file = "internal.lst"
        kind = "cidr"

        [upstreams.api]
        servers = ["127.0.0.1:19001"]
        [upstreams.static]
        servers = ["127.0.0.1:19002"]
        [upstreams.app]
        servers = ["127.0.0.1:19003", "127.0.0.1:19004"]

        [sites.api]
        upstream = "api"
        [sites.static]
        upstream = "static"
        [sites.app]
        upstream = "app"

        [[listeners]]
        name = "web"
        bind = ["127.0.0.1:18080"]
        default_site = "app"
        response = [{ del_header = "server" }]

        [[listeners.rules]]
        match = { all = [{ path = { prefix = "/api" } }, { not = { src_ip = "@internal" } }] }
        then = [{ deny = 403 }]

        [[listeners.rules]]
        match = {}
        then = [{ set_header = { name = "x-edge", value = "yes" } }]

        [[listeners.rules]]
        match = { any = [{ all = [{ host = "example.test" }, { path = { prefix = "/api" } }] }, { method = "POST" }] }
        then = [{ site = "api" }]

        [[listeners.rules]]
        match = { not = { host = "example.test" } }
        then = [{ site = "static" }]
        "#,
    );
    assert_eq!(out(&r), expected, "{}", r.toml);
    assert_eq!(
        r.config,
        anvil_config::parse_str(&r.toml, Path::new("x")).unwrap()
    );

    let p = compiled(&r);
    let proxy = |s: &str| Outcome::Proxy {
        site: s.to_string(),
        upstream: s.to_string(),
    };
    let outside = "198.51.100.1";
    assert_eq!(
        decide(&p, "GET", "example.test", "/", outside),
        proxy("app")
    );
    assert_eq!(
        decide(&p, "GET", "example.test", "/api/x", "192.0.2.7"),
        proxy("api")
    );
    assert_eq!(
        decide(&p, "GET", "other.test", "/", outside),
        proxy("static")
    );
    assert!(matches!(
        decide(&p, "GET", "example.test", "/api", outside),
        Outcome::Deny { status } if status == 403
    ));
    // The path and host approximations are disclosed.
    assert!(
        r.notes.iter().any(|n| n.text.contains("decoded")),
        "{:?}",
        r.notes
    );
    assert!(r.toml.contains("decoded"), "{}", r.toml);
    assert!(r.notes.iter().any(|n| n.text.contains("port")));
}

/// Regression: a criterion anvil lacks is guessed at, or its deny vanishes unreported.
#[test]
fn unmappable_acl_is_reported_not_guessed() {
    let (text, r) = fixture("unsupported.cfg");
    let acl = reported(&r, &text, "acl scripted");
    assert_eq!(acl.directive, "acl");
    let deny = reported(&r, &text, "http-request deny if scripted");
    assert!(deny.reason.starts_with("SECURITY: "), "{}", deny.reason);
    assert!(deny.reason.contains("fall through"), "{}", deny.reason);
    assert!(!rules_text(&r).contains("Deny("), "{}", r.toml);
}

/// Regression: a rule is emitted with only the translatable part of its condition.
#[test]
fn a_partly_unmappable_condition_drops_the_whole_rule() {
    for cond in [
        "if known unknown",
        "if known or unknown",
        "if known !unknown",
        "unless unknown known",
        "if { path /x }",
        "if known !{ path /x }",
        "if known TRUE",
        "if missing",
        "if",
        "if known ||",
    ] {
        let text = front(&format!(
            " acl known path /a\n acl unknown req.ssl_sni x\n http-request deny {cond}"
        ));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{cond}: {}", r.toml);
        assert!(
            reported(&r, &text, "http-request deny").is_security(),
            "{cond}"
        );
    }
    // One bad line of a repeated ACL spoils the name: the lines are ORed.
    let text = front(" acl a path /a\n acl a path_reg ^/b\n http-request deny if a");
    let r = run(&text);
    assert_eq!(rule_count(&r), 0, "{}", r.toml);
}

#[test]
fn unsupported_matcher_forms_are_reported() {
    for acl in [
        "path_reg ^/a",
        "path_end .php",
        "path -i /a",
        "path /a%20b",
        "path //a",
        "path a",
        "path /a/../b",
        "path_beg -f internal.lst",
        "url_param(id) 1",
        "urlp(id) -m str 1",
        "hdr(host) example.test",
        "hdr(host) -i example.test:443",
        "hdr(host) -i example.test.",
        "hdr(host) -i @list",
        "hdr_end(host) -i .example.test",
        "hdr_dom(host) -i example.test",
        "hdr_sub(host) -i example",
        "hdr(x-a) -m str v",
        "hdr(x-a) -m found",
        "hdr_sub(x-a) v",
        "hdr_sub(x-a) -i a,b",
        "hdr(x-a,1) -i -m sub v",
        "req.fhdr(x-a) -i v",
        "req.fhdr(x-a) -m str @v",
        "req.fhdr(x-a) -m reg v",
        "method get",
        "method -i GET",
        "src example.test",
        "src -m str 192.0.2.1",
        "var(sess.a) -m str v",
        "var(txn.a) v",
        "req.hdr(host),lower,map_beg(hosts.map) -m found",
        "path -u 3 /a",
        "base_beg example.test/a",
        "ssl_fc",
        "always_true",
    ] {
        let text = front(&format!(" acl a {acl}\n http-request deny if a"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{acl}: {}", r.toml);
        reported(&r, &text, "acl a ");
        reported(&r, &text, "http-request deny");
        compiled(&r);
    }
}

#[test]
fn supported_matcher_forms_map_exactly() {
    for (acl, matcher) in [
        (
            "path /a /b",
            r#"{ any = [{ path = "/a" }, { path = "/b" }] }"#,
        ),
        ("path -m beg /a", r#"{ path = { prefix = "/a" } }"#),
        (
            "hdr(host) -i A.Example.Test",
            r#"{ host = "a.example.test" }"#,
        ),
        ("req.hdr(Host) -i -m str a.test", r#"{ host = "a.test" }"#),
        (
            "req.fhdr(X-A) -m str Vv",
            r#"{ header = { name = "x-a", exact = "Vv" } }"#,
        ),
        (
            "req.fhdr(x-a) -m found",
            r#"{ header = { name = "x-a", present = true } }"#,
        ),
        (
            "hdr_sub(user-agent) -i BadBot",
            r#"{ header = { name = "user-agent", contains = "badbot" } }"#,
        ),
        (
            "hdr(user-agent) -i -m sub aa BB",
            r#"{ header = { name = "user-agent", contains_any = ["aa", "bb"] } }"#,
        ),
        ("method GET HEAD", r#"{ method = ["GET", "HEAD"] }"#),
        (
            "src 192.0.2.1 10.0.0.0/8",
            r#"{ src_ip = ["192.0.2.1/32", "10.0.0.0/8"] }"#,
        ),
    ] {
        let text = front(&format!(" acl a {acl}\n http-request deny if a"));
        let r = run(&text);
        assert!(r.unsupported.is_empty(), "{acl}: {:#?}", r.unsupported);
        let rule = &out(&r)["listeners"][0]["rules"][0];
        assert_eq!(
            rule["match"],
            table(&format!("m = {matcher}"))["m"],
            "{acl}"
        );
        compiled(&r);
    }
}

#[test]
fn conditions_combine_like_haproxy() {
    let acls = " acl a path /a\n acl a path /a2\n acl b path /b\n acl c path /c\n";
    let a = r#"{ any = [{ path = "/a" }, { path = "/a2" }] }"#;
    let (b, c) = (r#"{ path = "/b" }"#, r#"{ path = "/c" }"#);
    for (cond, matcher) in [
        ("if a", a.to_string()),
        ("if !b", format!("{{ not = {b} }}")),
        ("if ! b", format!("{{ not = {b} }}")),
        ("if a b", format!("{{ all = [{a}, {b}] }}")),
        (
            "if a b || c",
            format!("{{ any = [{{ all = [{a}, {b}] }}, {c}] }}"),
        ),
        ("if b or c", format!("{{ any = [{b}, {c}] }}")),
        ("unless b c", format!("{{ not = {{ all = [{b}, {c}] }} }}")),
        (
            "unless b or c",
            format!("{{ not = {{ any = [{b}, {c}] }} }}"),
        ),
    ] {
        let text = front(&format!("{acls} http-request deny {cond}"));
        let r = run(&text);
        assert!(r.unsupported.is_empty(), "{cond}: {:#?}", r.unsupported);
        let rule = &out(&r)["listeners"][0]["rules"][0];
        assert_eq!(
            rule["match"],
            table(&format!("m = {matcher}"))["m"],
            "{cond}"
        );
    }
}

#[test]
fn an_acl_nothing_reads_is_noted() {
    let text = front(" acl unread path_reg ^/a");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let line = line_of(&text, "acl unread");
    assert!(r.notes.iter().any(|n| n.line == line), "{:?}", r.notes);
}

#[test]
fn unmappable_backend_reference_is_reported() {
    let (text, r) = fixture("unsupported.cfg");
    for needle in ["use_backend nowhere", "use_backend legacy"] {
        let u = reported(&r, &text, needle);
        assert!(u.reason.contains("fall through"), "{}", u.reason);
    }
    reported(&r, &text, "backend legacy");
    reported(&r, &text, "server l ");
    assert!(!r.config.sites.contains_key("legacy"));
    assert!(!r.toml.contains("19009"), "{}", r.toml);
    compiled(&r);

    // A default_backend that is not translated is reported and fails closed.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n default_backend gone\n";
    let r = run(text);
    reported(&r, text, "default_backend gone");
    assert!(is_503(decide(
        &compiled(&r),
        "GET",
        "a.test",
        "/",
        "192.0.2.1"
    )));
}

#[test]
fn a_frontend_without_a_default_backend_answers_503() {
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n acl g method GET\n \
                use_backend app if g\nbackend app\n server a 127.0.0.1:2\n";
    let r = run(text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert!(is_503(decide(
        &compiled(&r),
        "POST",
        "a.test",
        "/",
        "192.0.2.1"
    )));
    // A backend with no server line answers 503 too, not 404.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n default_backend none\n\
                backend none\n";
    let r = run(text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert!(is_503(decide(
        &compiled(&r),
        "GET",
        "a.test",
        "/",
        "192.0.2.1"
    )));
}

#[test]
fn http_request_rules_come_before_use_backend() {
    let text = front(" acl a path /a\n use_backend other if a\n http-request deny if a");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert_eq!(rule_count(&r), 1, "{}", r.toml);
    assert!(
        out(&r)["listeners"][0]["rules"][0]["then"][0]
            .get("deny")
            .is_some()
    );
    // The use_backend can never be reached, in either server: noted, not emitted.
    let line = line_of(&text, "use_backend other if a");
    assert!(r.notes.iter().any(|n| n.line == line), "{:?}", r.notes);
    compiled(&r);
}

#[test]
fn named_defaults_rules_run_first_and_defaults_apply_forward() {
    // A defaults section holding a rule, used by a frontend and a backend: HAProxy
    // refuses that, so neither side is guessed.
    let text = "defaults base\n mode http\n default_backend app\n http-request set-header x-a 1\n\
                frontend web from base\n bind 127.0.0.1:1\nbackend app from base\n \
                server a 127.0.0.1:2\n";
    let r = run(text);
    reported(&r, text, "backend app from base");

    let text = "defaults base\n mode http\n default_backend app\n http-request set-header x-a 1\n\
                defaults other\n mode http\n\
                frontend web from base\n bind 127.0.0.1:1\n http-request set-header x-b 2\n\
                backend app\n server a 127.0.0.1:2\n";
    let r = run(text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert_eq!(r.config.listeners[0].default_site.as_deref(), Some("app"));
    assert!(
        r.toml.find("x-a").unwrap() < r.toml.find("x-b").unwrap(),
        "{}",
        r.toml
    );

    for text in [
        "frontend web\n bind 127.0.0.1:1\n",
        "defaults\n mode tcp\nfrontend web\n bind 127.0.0.1:1\n",
        "defaults\n mode http\ndefaults\n timeout client 1s\nfrontend web\n bind 127.0.0.1:1\n",
        "frontend web from nothing\n mode http\n bind 127.0.0.1:1\n",
        "defaults\n mode http\nfrontend web\n disabled\n bind 127.0.0.1:1\n",
        "defaults\n mode http\nfrontend web 127.0.0.1:2\n bind 127.0.0.1:1\n",
    ] {
        let r = run(text);
        assert!(r.config.listeners.is_empty(), "{text}: {}", r.toml);
        reported(&r, text, "frontend web");
        reported(&r, text, "bind");
    }
}

#[test]
fn what_haproxy_forbids_in_defaults_is_not_inherited() {
    let text = "defaults\n mode http\n server s 127.0.0.1:3\n use_backend other\n\
                frontend web\n bind 127.0.0.1:1\n default_backend app\nbackend app\n \
                server a 127.0.0.1:2\nbackend other\n server b 127.0.0.1:4\n";
    let r = run(text);
    assert_eq!(rule_count(&r), 0, "{}", r.toml);
    assert!(!r.toml.contains("127.0.0.1:3"), "{}", r.toml);
    reported(&r, text, "server s ");
    reported(&r, text, "use_backend other");
}

/// Regression: a rule that a security audit would care about is reported without the mark.
#[test]
fn security_relevant_lines_are_marked() {
    for body in [
        " http-request deny if { x }",
        " http-request reject",
        " http-request auth",
        " http-request allow",
        " tcp-request connection reject",
        " stats auth a:b",
        " acl office src 192.0.2.1\n http-request redirect scheme https if !office",
        " stick-table type string size 1 expire 1m store http_req_rate(1s)",
        " http-request track-sc0 req.hdr(a)",
    ] {
        let text = front(body);
        let r = run(&text);
        let last = body.rsplit('\n').next().unwrap().trim();
        assert!(reported(&r, &text, last).is_security(), "{body}");
        assert!(r.security_count() > 0);
    }
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1 ssl verify required\n";
    assert!(reported(&run(text), text, "bind ").is_security());
}

/// Regression: some mix of lines produces a config `anvil validate` refuses (an
/// unreachable rule, a bad value, a dangling name), or panics the mapper.
#[test]
fn every_mix_of_lines_gives_a_config_that_compiles() {
    const POOL: [&str; 40] = [
        "frontend f1",
        "frontend f2",
        "backend app",
        "backend b2",
        "listen l1",
        "defaults",
        " mode http",
        " bind 127.0.0.1:1",
        " bind 127.0.0.1:2 ssl crt a.pem",
        " acl a path /a",
        " acl a src 192.0.2.1",
        " acl a src 192.0.2.9/24",
        " acl h hdr(host) -i a.test",
        " acl v var(txn.a) -m str 1",
        " acl r sc0_http_req_rate gt 1",
        " acl s req.fhdr(x) -m sub -i AB ab",
        " stick-table type ip size 5 expire 1m store http_req_rate(1s)",
        " http-request track-sc0 src",
        " http-request set-var(txn.a) str(1)",
        " http-request deny if a",
        " http-request deny",
        " http-request deny if !a v",
        " http-request deny if r or h",
        " http-request set-header x v if s",
        " http-request tarpit if a",
        " http-request redirect location /x if h",
        " timeout connect 2s",
        " use_backend app if a",
        " use_backend app",
        " use_backend b2 if v",
        " use_backend l1 if h",
        " use_backend %[req.hdr(host),lower,map(hosts.map)]",
        " use_backend %[req.hdr(host),lower,map(hosts.map,app)] if h",
        " default_backend app",
        " default_backend l1",
        " server s1 127.0.0.1:9 check",
        " server s2 [::1]:9",
        " option httpchk",
        " http-response set-header x 1",
        " http-response del-header x",
    ];
    let mut seed = 0x2545_f491_4f6c_dd1d_u64;
    let mut next = |n: usize| {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        usize::try_from(seed % n as u64).unwrap()
    };
    let mut listening = 0;
    for _ in 0..6000 {
        let mut text = String::from("defaults\n mode http\nfrontend web\n bind 127.0.0.1:7\n");
        for _ in 0..next(40) {
            text.push_str(POOL[next(POOL.len())]);
            text.push('\n');
        }
        text.push_str("backend b2\n server x 127.0.0.1:8\nbackend app\n");
        let r = run(&text);
        if !r.config.listeners.is_empty() {
            listening += 1;
            if let Err(e) = Policy::compile(&r.loaded(Path::new("out/anvil.toml"))) {
                panic!("{e:?}\n{text}\n{}", r.toml);
            }
        }
    }
    assert!(listening > 1000, "{listening}");
}

#[test]
fn mode_tcp_without_tls_route_is_unsupported() {
    let (text, r) = fixture("unsupported.cfg");
    let u = reported(&r, &text, "frontend raw");
    assert!(u.reason.contains("tcp"), "{}", u.reason);
    reported(&r, &text, "bind 127.0.0.1:18084");
    assert!(reported(&r, &text, "tcp-request connection reject").is_security());
    assert_eq!(r.config.listeners.len(), 1);
    assert!(!r.toml.contains("18084"));
}

#[test]
fn unsupported_list_never_empty_when_directive_unknown() {
    let (text, r) = fixture("unsupported.cfg");
    let u = reported(&r, &text, "frobnicate");
    assert_eq!(u.directive, "frobnicate");
    assert_eq!(u.args, ["the", "widget"]);
    assert_eq!(u.line, line_of(&text, "frobnicate"));
    assert!(u.section.contains("frontend web"), "{}", u.section);
}

/// Regression: a directive the mapper does not look at disappears without a report.
#[test]
fn unknown_directive_is_reported_in_every_section_kind() {
    for header in [
        "global",
        "defaults",
        "frontend f",
        "backend b",
        "listen l",
        "userlist u",
        "resolvers r",
        "peers p",
        "cache c",
        "http-errors e",
    ] {
        for before in ["", "defaults\n mode http\n"] {
            let text = format!("{before}{header}\n xyzzy 1 2\n");
            reported(&run(&text), &text, "xyzzy");
            // Also among sections that are otherwise translated.
            let text = format!("{}{header}\n xyzzy 1 2\n", front(""));
            reported(&run(&text), &text, "xyzzy");
        }
    }
}

/// Regression: a directive line is neither translated, noted nor reported.
#[test]
fn every_directive_line_of_the_fixtures_is_accounted_for() {
    for name in [
        "chain.cfg",
        "stick.cfg",
        "health.cfg",
        "unsupported.cfg",
        "conditional.cfg",
        "tls.cfg",
        "maps.cfg",
    ] {
        let (text, r) = fixture(name);
        let parsed = parse(&text).unwrap();
        let lines = parsed
            .sections
            .iter()
            .flat_map(|s| std::iter::once(s.line).chain(s.directives.iter().map(|d| d.line)))
            .chain(parsed.preprocessor.iter().map(|d| d.line));
        for line in lines {
            assert!(
                r.translated.contains(&line)
                    || r.unsupported.iter().any(|u| u.line == line)
                    || r.notes.iter().any(|n| n.line == line),
                "{name}:{line} is unaccounted for"
            );
        }
        compiled(&r);
    }
}

#[test]
fn stick_table_and_rate_criteria_map_to_3a_shapes() {
    let (_, r) = fixture("stick.cfg");
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let v = out(&r);
    assert_eq!(
        v["stick_tables"]["web"],
        table(
            r#"
            key = "src_ip"
            store = ["http_req_rate(60000ms)"]
            size = 102400
            expire = "120000ms"
            ipv6_prefix = 128
            "#
        )
    );
    let rules = v["listeners"][0]["rules"].as_array().unwrap();
    assert_eq!(rules[0], table("match = {}\nthen = [{ track = \"web\" }]"));
    assert_eq!(
        rules[1],
        table(
            "match = { rate = { table = \"web\", counter = \"http_req_rate\", above = 100 } }\n\
             then = [{ deny = 429 }]"
        )
    );
    assert_eq!(
        rules[2],
        table(
            "match = { src_ip = [\"192.0.2.1/32\"] }\n\
             then = [{ tarpit = { status = 500, delay = \"5000ms\" } }]"
        )
    );
    assert_eq!(
        rules[3]["match"]["rate"]["above"],
        toml::Value::Integer(499)
    );
    compiled(&r);
}

/// Regression: a rate limit is emitted where anvil would count differently from HAProxy.
#[test]
fn rate_criteria_need_the_track_haproxy_needs() {
    let head = " stick-table type ip size 10 expire 1m store http_req_rate(10s)\n";
    let acl = " acl fast sc0_http_req_rate gt 5\n";
    let deny = " http-request deny if fast";
    for body in [
        // No track at all.
        format!("{head}{acl}{deny}"),
        // Tracked after the rule that reads it.
        format!("{head}{acl}{deny}\n http-request track-sc0 src"),
        // Tracked only sometimes: HAProxy reads nothing otherwise, anvil reads the table.
        format!("{head}{acl} acl p path /p\n http-request track-sc0 src if p\n{deny}"),
        // The track itself is not translated.
        format!("{head}{acl} http-request track-sc0 req.hdr(x-a)\n{deny}"),
        format!(
            "{head}{acl} tcp-request connection track-sc0 src\n http-request track-sc0 src\n{deny}"
        ),
        // The source was rewritten by a rule that is dropped.
        format!("{head}{acl} http-request set-src hdr(x-a)\n http-request track-sc0 src\n{deny}"),
        // The table does not store the counter.
        format!(
            " stick-table type ip size 10 expire 1m store conn_cur\n http-request track-sc0 src\n\
             {acl}{deny}"
        ),
        // Another comparison.
        format!("{head} acl fast sc0_http_req_rate lt 5\n http-request track-sc0 src\n{deny}"),
    ] {
        let text = front(&body);
        let r = run(&text);
        assert!(!rules_text(&r).contains("rate: Some"), "{body}: {}", r.toml);
        assert!(!rules_text(&r).contains("Deny("), "{body}: {}", r.toml);
        assert!(
            reported(&r, &text, "http-request deny").is_security(),
            "{body}"
        );
        compiled(&r);
    }
    for table_line in [
        "type string size 10 expire 1m store http_req_rate(10s)",
        "type ip size 10 store http_req_rate(10s)",
        "type ip size 100m expire 1m store http_req_rate(10s)",
        "type ip size 10 expire 5s store http_req_rate(10s)",
        "type ip size 10 expire 1m nopurge store http_req_rate(10s)",
        "type ip size 10 expire 1m peers p store http_req_rate(10s)",
    ] {
        let text = front(&format!(
            " stick-table {table_line}\n http-request track-sc0 src"
        ));
        let r = run(&text);
        assert!(r.config.stick_tables.is_empty(), "{table_line}: {}", r.toml);
        reported(&r, &text, "stick-table");
        reported(&r, &text, "track-sc0");
        compiled(&r);
    }
    // A slot the frontend tracks is already taken when the backend rules run.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
                stick-table type ip size 10 expire 1m store http_req_rate(10s)\n \
                http-request track-sc0 src\n default_backend app\nbackend app\n \
                stick-table type ip size 10 expire 1m store http_req_rate(10s)\n \
                http-request track-sc0 src table app\n server a 127.0.0.1:2\n";
    let r = run(text);
    reported(&r, text, "track-sc0 src table app");
}

#[test]
fn health_check_lines_map_to_upstream_health() {
    let (text, r) = fixture("health.cfg");
    let v = out(&r);
    assert_eq!(
        v["upstreams"]["app"]["health"],
        table(
            r#"
            method = "GET"
            path = "/healthz"
            host = "app.example.test"
            expect_status = "200,204"
            interval = "5000ms"
            timeout = "4999ms"
            rise = 3
            fall = 4
            "#
        )
    );
    let d = &v["upstreams"]["defaulted"]["health"];
    assert_eq!(d["method"].as_str(), Some("OPTIONS"));
    assert_eq!(d["path"].as_str(), Some("/"));
    assert_eq!(d["expect_status"].as_str(), Some("2xx,3xx"));
    assert_eq!(d["interval"].as_str(), Some("2000ms"));
    assert_eq!(d["rise"].as_integer(), Some(2));
    assert_eq!(d["fall"].as_integer(), Some(3));
    assert!(d.get("host").is_none());
    let s = &v["upstreams"]["sent"]["health"];
    assert_eq!(s["method"].as_str(), Some("HEAD"));
    assert_eq!(s["path"].as_str(), Some("/ping"));
    assert_eq!(s["host"].as_str(), Some("ping.example.test"));
    // HAProxy probes `defaulted` with HTTP/1.0 and no Host, which anvil cannot: the one
    // thing reported.
    assert_eq!(r.unsupported.len(), 1, "{:#?}", r.unsupported);
    let u = &r.unsupported[0];
    assert!(u.reason.contains("HTTP/1.0"), "{}", u.reason);
    let defaulted = 1 + text.lines().position(|l| l == "backend defaulted").unwrap();
    assert_eq!(u.line, defaulted + 1);
    compiled(&r);
}

#[test]
fn health_checks_that_differ_are_not_emitted() {
    let ok = " option httpchk GET /h HTTP/1.1 a.test\n";
    for body in [
        " server a 127.0.0.1:2 check".to_string(),
        format!("{ok} http-check expect string ok\n server a 127.0.0.1:2 check"),
        format!("{ok} http-check expect ! status 500\n server a 127.0.0.1:2 check"),
        format!("{ok} http-check expect status 200-204\n server a 127.0.0.1:2 check"),
        format!("{ok} http-check connect port 81\n server a 127.0.0.1:2 check"),
        " option httpchk GET //h\n server a 127.0.0.1:2 check".to_string(),
        format!("{ok} server a 127.0.0.1:2 check\n server b 127.0.0.1:3"),
        format!("{ok} server a 127.0.0.1:2 check inter 3s\n server b 127.0.0.1:3 check"),
        format!("{ok} no option httpchk\n server a 127.0.0.1:2 check"),
    ] {
        let text = format!(
            "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n default_backend app\n\
             backend app\n{body}\n"
        );
        let r = run(&text);
        assert!(
            r.config.upstreams["app"].health.is_none(),
            "{body}: {}",
            r.toml
        );
        assert!(!r.unsupported.is_empty(), "{body}");
        compiled(&r);
    }
}

/// Regression: a backup, disabled or TLS server takes live cleartext traffic.
#[test]
fn server_lines_with_options_anvil_lacks_are_left_out() {
    for option in [
        "backup",
        "disabled",
        "weight 0",
        "maxconn 5",
        "ssl",
        "ssl verify none",
        "send-proxy",
        "send-proxy-v2",
        "cookie a",
        "track other/a",
    ] {
        let text = front(&format!(
            "\nbackend x\n server good 127.0.0.1:2\n server bad 127.0.0.1:3 {option}"
        ));
        let r = run(&text);
        let servers = &out(&r)["upstreams"]["x"]["servers"];
        assert_eq!(servers.as_array().unwrap().len(), 1, "{option}");
        reported(&r, &text, "server bad");
    }
    // `default-server` changes every server: none can be trusted.
    let text = front("\nbackend x\n default-server ssl\n server a 127.0.0.1:2");
    let r = run(&text);
    assert!(!r.config.upstreams.contains_key("x"), "{}", r.toml);
    reported(&r, &text, "server a 127.0.0.1:2");
    for (line, needle) in [
        (" balance source", "balance"),
        (" balance leastconn", "balance"),
        (" server h backend.example.test:80", "server h"),
        (" server-template s 3 x.example.test:80", "server-template"),
        (" server nop 127.0.0.1", "server nop"),
    ] {
        let text = front(&format!("\nbackend x\n server a 127.0.0.1:2\n{line}"));
        reported(&run(&text), &text, needle);
    }
}

#[test]
fn actions_map_with_haproxy_defaults() {
    for (line, action) in [
        ("deny", "{ deny = 403 }"),
        ("deny deny_status 429", "{ deny = 429 }"),
        ("deny status 404", "{ deny = 404 }"),
        (
            "tarpit deny_status 429",
            r#"{ tarpit = { status = 429, delay = "3000ms" } }"#,
        ),
        (
            "redirect location https://example.test/x",
            r#"{ redirect = { status = 302, location = "https://example.test/x" } }"#,
        ),
        (
            "redirect location /x code 308",
            r#"{ redirect = { status = 308, location = "/x" } }"#,
        ),
        (
            "redirect prefix https://example.test drop-query code 301",
            r#"{ redirect = { status = 301, location = "https://example.test{path}" } }"#,
        ),
        (
            "set-header X-A \"b c\"",
            r#"{ set_header = { name = "x-a", value = "b c" } }"#,
        ),
        ("del-header X-A", r#"{ del_header = "x-a" }"#),
        (
            "set-var(txn.a) str(b)",
            r#"{ set_var = { name = "txn.a", value = "b" } }"#,
        ),
    ] {
        let text = front(&format!(" timeout tarpit 3s\n http-request {line}"));
        let r = run(&text);
        // `timeout tarpit` has no use without a tarpit.
        let left: Vec<_> = r
            .unsupported
            .iter()
            .filter(|u| u.directive != "timeout")
            .collect();
        assert!(left.is_empty(), "{line}: {left:#?}");
        let then = &out(&r)["listeners"][0]["rules"][0]["then"][0];
        assert_eq!(then, &table(&format!("a = {action}"))["a"], "{line}");
        compiled(&r);
    }
    // `timeout connect` is the tarpit delay without `timeout tarpit`, and is still
    // reported as a connect timeout.
    let text = front(" timeout connect 4s\n http-request tarpit");
    let r = run(&text);
    assert!(r.toml.contains("4000ms"), "{}", r.toml);
    reported(&r, &text, "timeout connect");
}

#[test]
fn a_variable_set_by_a_translated_rule_can_be_matched() {
    let text = front(
        " http-request set-var(txn.a) str(b)\n acl v var(txn.a) -m str b c\n \
         http-request deny if v",
    );
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert!(matches!(
        decide(&compiled(&r), "GET", "a.test", "/", "192.0.2.1"),
        Outcome::Deny { .. }
    ));
}

#[test]
fn unsupported_actions_and_values_are_reported() {
    for line in [
        "deny content-type text/plain string no",
        "deny deny_status 600",
        "tarpit",
        "redirect scheme https",
        "redirect prefix https://example.test",
        "redirect prefix / drop-query",
        "redirect location https://%[req.hdr(host)]/",
        "redirect location /a%20b",
        "redirect location /{host}",
        "redirect location @x",
        "redirect location /x code 300",
        "set-header x-a %[src]",
        "set-header x-a %ci",
        "set-header x-a ${1}",
        "set-header x-a {host}",
        "set-header x-a @list",
        "set-header x-a \"$EXAMPLE_VAR\"",
        "set-header Content-Length 0",
        "del-header host",
        "del-header x- -m beg",
        "add-header x-a b",
        "set-var(sess.a) str(b)",
        "set-var(txn.a) hdr(x-b)",
        "set-var-fmt(txn.a) b",
        "set-path /b",
        "allow",
        "auth realm x",
        "lua.example",
        "return status 200",
        "reject",
        "silent-drop",
    ] {
        let text = front(&format!(" http-request {line}"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{line}: {}", r.toml);
        reported(&r, &text, "http-request ");
        compiled(&r);
    }
    for line in [
        "set-header x-a b if { x }",
        "set-header x-a %[status]",
        "add-header x-a b",
        "replace-header location a b",
        "deny",
    ] {
        let text = front(&format!(" http-response {line}"));
        let r = run(&text);
        assert!(
            r.config.listeners[0].response.is_empty(),
            "{line}: {}",
            r.toml
        );
        reported(&r, &text, "http-response ");
    }
    // A response rule after one that may stop evaluation is not translated.
    let text = front(" http-response allow\n http-response set-header x-a b");
    let r = run(&text);
    assert!(r.config.listeners[0].response.is_empty());
    reported(&r, &text, "http-response set-header");
}

/// Regression: dropping an `allow` (or another rule that ends evaluation) leaves the
/// later deny applying to the requests HAProxy let through.
#[test]
fn rules_after_an_untranslated_allow_are_not_emitted() {
    for ending in [
        "allow if office",
        "allow",
        "return status 200 if office",
        "auth realm x",
        "lua.decide if office",
        "use-service prometheus-exporter if office",
    ] {
        let text = front(&format!(
            " acl office src 192.0.2.0/24\n http-request {ending}\n http-request deny\n \
             http-request set-header x-a b\n use_backend other if office"
        ));
        let r = run(&text);
        assert!(!rules_text(&r).contains("Deny("), "{ending}: {}", r.toml);
        assert!(
            !rules_text(&r).contains("SetHeader"),
            "{ending}: {}",
            r.toml
        );
        let u = reported(&r, &text, "http-request deny");
        assert!(u.is_security(), "{ending}");
        assert!(u.reason.contains("end rule evaluation"), "{}", u.reason);
        reported(&r, &text, "set-header x-a");
        compiled(&r);
    }
    // HAProxy still chooses a backend after an `allow`.
    let text = front(
        " acl office src 192.0.2.0/24\n http-request allow if office\n \
         use_backend other if office",
    );
    let r = run(&text);
    assert_eq!(rule_count(&r), 1, "{}", r.toml);
    let u = reported(&r, &text, "http-request allow");
    assert!(u.reason.contains("anvil has no allow"), "{}", u.reason);
    assert!(!u.reason.contains("fall through"), "{}", u.reason);
    // An allow in the frontend does not stop the backend's rules.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n http-request allow\n \
                default_backend app\nbackend app\n http-request deny\n server a 127.0.0.1:2\n";
    assert_eq!(run(text).config.sites["app"].rules.len(), 1);
}

#[test]
fn a_type_ip_table_with_an_ipv6_bind_is_reported() {
    let table = " stick-table type ip size 10 expire 1m store http_req_rate(10s)";
    let r = run(&front(table));
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let text = front(&format!(" bind [::1]:1\n{table}"));
    assert!(
        reported(&run(&text), &text, "stick-table")
            .reason
            .contains("IPv6")
    );
}

/// Regression: anvil matches the client's original request, HAProxy the rewritten one.
#[test]
fn conditions_on_something_an_earlier_rule_changed_are_reported() {
    for (change, acl) in [
        ("set-header X-A v", "req.fhdr(x-a) -m str v"),
        ("del-header x-a", "req.fhdr(x-a) -m found"),
        ("add-header x-a v", "req.fhdr(x-a) -m str v"),
        ("set-header host b.test", "hdr(host) -i a.test"),
        ("set-path /b", "path /a"),
        ("set-uri /b", "path_beg /a"),
        ("replace-path (.*) /b", "path /a"),
        ("set-method GET", "method POST"),
        ("set-src hdr(x-b)", "src 192.0.2.1"),
        ("lua.rewrite", "path /a"),
        ("set-var(txn.a) hdr(x-b)", "var(txn.a) -m str v"),
    ] {
        for reader in [" http-request deny if a", " use_backend other if a"] {
            let text = front(&format!(" acl a {acl}\n http-request {change}\n{reader}"));
            let r = run(&text);
            reported(&r, &text, reader.trim());
            assert!(!rules_text(&r).contains("Deny("), "{change}: {}", r.toml);
            assert!(
                !rules_text(&r).contains("\"other\""),
                "{change}: {}",
                r.toml
            );
            compiled(&r);
        }
    }
    // The backend sees what the frontend changed.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
                http-request set-header x-a v\n default_backend app\nbackend app\n \
                acl a req.fhdr(x-a) -m str v\n http-request deny if a\n server a 127.0.0.1:2\n";
    reported(&run(text), text, "http-request deny");
    // Without a change in between, the same rules are translated.
    let text = text.replace("set-header x-a v", "set-header x-b v");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
}

#[test]
fn backend_rules_become_site_rules() {
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n default_backend app\n\
                backend app\n acl a path /a\n http-request deny if a\n \
                http-response set-header x-b 1\n server a 127.0.0.1:2\n";
    let r = run(text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert_eq!(r.config.sites["app"].rules.len(), 1);
    assert_eq!(r.config.sites["app"].response.len(), 1);
    compiled(&r);
    // anvil applies the frontend's response ops first, HAProxy the backend's.
    let text = text.replace(
        " default_backend app\n",
        " default_backend app\n http-response set-header X-B 2\n",
    );
    let r = run(&text);
    assert!(r.config.listeners[0].response.is_empty(), "{}", r.toml);
    reported(&r, &text, "http-response set-header X-B 2");
}

#[test]
fn listen_sections_serve_their_own_servers() {
    let text = "defaults\n mode http\nlisten both\n bind 127.0.0.1:1\n acl a path /a\n \
                http-request deny if a\n server a 127.0.0.1:2\n";
    let r = run(text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert_eq!(r.config.listeners[0].default_site.as_deref(), Some("both"));
    assert_eq!(r.config.listeners[0].rules.len(), 1);
    assert!(r.config.sites["both"].rules.is_empty());
    compiled(&r);
    // Used as a backend by another frontend, its rules would run in the other phase.
    let text = format!("{text}frontend f\n bind 127.0.0.1:3\n default_backend both\n");
    let r = run(&text);
    reported(&r, &text, "default_backend both");
}

#[test]
fn duplicate_names_are_reported_never_merged() {
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n default_backend app\n\
                backend app\n server a 127.0.0.1:2\nbackend app\n server b 127.0.0.1:3\n";
    let r = run(text);
    assert!(r.config.upstreams.is_empty(), "{}", r.toml);
    reported(&r, text, "server a");
    reported(&r, text, "server b");
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\nfrontend web\n \
                bind 127.0.0.1:2\n";
    assert!(run(text).config.listeners.is_empty());
    let text = "defaults\n mode http\nfrontend a\n bind 127.0.0.1:1\nfrontend b\n \
                bind 127.0.0.1:1\n";
    let r = run(text);
    assert_eq!(r.config.listeners.len(), 1);
    reported(&r, text, "frontend b");
}

/// Regression: a bind that requires client certificates or the PROXY protocol is
/// opened without them.
#[test]
fn bind_lines_with_options_anvil_lacks_open_nothing() {
    for bind in [
        "127.0.0.1:1 accept-proxy",
        "127.0.0.1:1 ssl crt x.pem verify required ca-file ca.pem",
        "127.0.0.1:1 ssl crt x.pem alpn h2",
        "127.0.0.1:1-5",
        "/run/x.sock",
        "example.test:80",
        "127.0.0.1:1 crt x.pem",
    ] {
        let text = format!("defaults\n mode http\nfrontend web\n bind {bind}\n");
        let r = run(&text);
        assert!(r.config.listeners.is_empty(), "{bind}: {}", r.toml);
        reported(&r, &text, "bind ");
    }
    let r = run("defaults\n mode http\nfrontend web\n bind *:8080,:8081,:::8082\n");
    assert_eq!(
        r.config.listeners[0].bind,
        ["0.0.0.0:8080", "0.0.0.0:8081", "[::]:8082"]
    );
    // A default-bind may add any option to every bind.
    let text = "defaults\n mode http\nfrontend web\n default-bind ssl\n bind 127.0.0.1:1\n";
    assert!(run(text).config.listeners.is_empty());
}

#[test]
fn crt_list_noted_not_errored() {
    let (text, r) = fixture("tls.cfg");
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let line = line_of(&text, "crt-list");
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text.contains("anvil import certbot")),
        "{:?}",
        r.notes
    );
    assert_eq!(r.config.listeners[0].tls.as_deref(), Some("auto"));
    assert!(r.config.tls.as_ref().unwrap().cert_dir.is_some());
    assert!(r.config.acme.is_none());
    assert!(r.copied_files.is_empty());
    compiled(&r);
    // Cleartext and TLS binds of one frontend become two listeners.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
                bind 127.0.0.1:2 ssl crt /etc/example/a.pem\n";
    let r = run(text);
    assert_eq!(r.config.listeners.len(), 2);
    assert!(r.config.listeners[0].tls.is_none());
    assert_eq!(r.config.listeners[1].tls.as_deref(), Some("auto"));
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    compiled(&r);
}

#[test]
fn global_user_is_mapped_and_flagged_as_not_applied() {
    let text = format!(
        "global\n user example\n group example\n maxconn 5\n{}",
        front("")
    );
    let r = run(&text);
    assert_eq!(r.config.global.user.as_deref(), Some("example"));
    assert_eq!(r.config.global.limits.max_connections, 5);
    assert!(reported(&r, &text, "user example").is_security());
    reported(&r, &text, "group example");
}

#[test]
fn copied_map_and_list_files_match_anvil_format() {
    let (_, r) = fixture("maps.cfg");
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let dir = tempfile::tempdir().unwrap();
    let summary = write_output(&r, dir.path(), false).unwrap();
    assert_eq!(summary.written.len(), 5, "{summary:?}");
    let read = |n: &str| std::fs::read_to_string(dir.path().join(n)).unwrap();
    let data = |n: &str| -> Vec<String> {
        read(n)
            .lines()
            .filter(|l| !l.starts_with('#'))
            .map(str::to_string)
            .collect()
    };
    assert_eq!(
        data("hosts.map"),
        ["a.example.test app", "b.example.test other"]
    );
    assert_eq!(data("internal.lst"), ["127.0.0.0/8", "192.0.2.7"]);
    assert_eq!(data("parked.lst"), ["parked.example.test"]);
    assert!(read("unsupported.txt").lines().all(|l| l.starts_with('#')));
    // The written tree loads exactly as `anvil validate` loads it.
    let loaded = anvil_config::load(&dir.path().join("anvil.toml")).unwrap();
    assert_eq!(loaded.config, r.config);
    Policy::compile(&loaded).unwrap();
    let rules = &out(&r)["listeners"][0]["rules"];
    assert_eq!(
        rules[1]["then"][0],
        table(r#"a = { site = { from_map = "hosts" } }"#)["a"]
    );
    assert_eq!(rules[2]["then"][0], table(r#"a = { site = "app" }"#)["a"]);
}

#[test]
fn map_lookups_that_differ_are_reported() {
    let dir = tempfile::tempdir().unwrap();
    let write = |n: &str, t: &str| std::fs::write(dir.path().join(n), t).unwrap();
    write("m.map", "a.test app\n");
    write(
        "bad.map",
        "a.test app\nB.test other\nc.test:80 app\nd.test gone\ne.test two words\na.test other\n",
    );
    let go = |rules: &str| {
        let text = front(rules);
        let r = run_in(dir.path(), &text);
        compiled(&r);
        (text, r)
    };
    for rule in [
        " use_backend %[req.hdr(host),map(m.map)]",
        " use_backend %[req.hdr(host),lower,map_beg(m.map)]",
        " use_backend %[req.hdr(host),lower,map_dom(m.map)]",
        " use_backend %[req.hdr(x-a),lower,map(m.map)]",
        " use_backend %[req.hdr(host),lower,map(m.map,gone)]",
        " use_backend be_%[req.hdr(host)]",
        // HAProxy stops at a dynamic rule that names no backend; anvil would go on.
        " use_backend %[req.hdr(host),lower,map(m.map)]\n use_backend other if { x }",
        // An entry left out would reach the map's default instead of default_backend.
        " use_backend %[req.hdr(host),lower,map(bad.map,other)]",
    ] {
        let (text, r) = go(rule);
        assert!(!r.toml.contains("from_map"), "{rule}: {}", r.toml);
        reported(&r, &text, rule.trim().lines().next().unwrap());
    }
    // Entries anvil cannot hold are left out one by one, each with its line.
    let (text, r) = go(" use_backend %[req.hdr(host),lower,map(bad.map)]");
    assert_eq!(r.copied_files.len(), 1);
    assert!(r.copied_files[0].contents.ends_with("\na.test app\n"));
    let found = at(&r, line_of(&text, "use_backend"));
    assert_eq!(found.len(), 5, "{found:#?}");
}

/// Regression: an untrusted config makes the converter copy files from outside its
/// directory, or read something that is not a bounded regular file.
#[test]
fn referenced_files_outside_the_config_directory_are_not_copied() {
    let outer = tempfile::tempdir().unwrap();
    let dir = outer.path().join("conf");
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::fs::write(outer.path().join("secret.lst"), "192.0.2.99\n").unwrap();
    std::os::unix::fs::symlink(outer.path().join("secret.lst"), dir.join("link.lst")).unwrap();
    std::os::unix::fs::symlink(outer.path(), dir.join("up")).unwrap();
    std::fs::write(dir.join("two.lst"), "192.0.2.1 192.0.2.2\n").unwrap();
    std::fs::write(dir.join("big.lst"), "192.0.2.1\n".repeat(500_000)).unwrap();
    let absolute = outer.path().join("secret.lst").display().to_string();
    // An absolute path is refused even when it points inside the directory.
    std::fs::write(dir.join("in.lst"), "192.0.2.50\n").unwrap();
    let inside = dir.join("in.lst").display().to_string();
    for file in [
        absolute.as_str(),
        inside.as_str(),
        "../secret.lst",
        "sub/../../secret.lst",
        "link.lst",
        "up/secret.lst",
        "sub",
        "missing.lst",
        "/dev/null",
        "two.lst",
        "big.lst",
    ] {
        let text = front(&format!(" acl a src -f {file}\n http-request deny if a"));
        let r = run_in(&dir, &text);
        assert!(r.copied_files.is_empty(), "{file}");
        assert!(!r.toml.contains("192.0.2"), "{file}");
        reported(&r, &text, "acl a ");
    }
    // Two sources with one file name stay two files, and none takes an output's name.
    std::fs::write(dir.join("n.lst"), "192.0.2.1\n").unwrap();
    std::fs::write(dir.join("sub/n.lst"), "192.0.2.2\n").unwrap();
    std::fs::write(dir.join("anvil.toml"), "192.0.2.3\n").unwrap();
    let text = front(
        " acl a src -f n.lst\n acl b src -f sub/n.lst\n acl c src -f anvil.toml\n \
         http-request deny if a\n http-request deny if b\n http-request deny if c",
    );
    let r = run_in(&dir, &text);
    let names: std::collections::BTreeSet<_> = r
        .copied_files
        .iter()
        .map(|f| f.target.to_lowercase())
        .collect();
    assert_eq!(names.len(), 3, "{names:?}");
    assert!(!names.contains("anvil.toml"));
    compiled(&r);
    // `default-path` moves where HAProxy resolves files.
    let text = format!(
        "global\n default-path config\n{}",
        front(" acl a src -f n.lst\n http-request deny if a")
    );
    assert!(run_in(&dir, &text).copied_files.is_empty());
}

/// Regression: the output overwrites the input, a file it did not write, or what a link
/// at a destination points to.
#[test]
fn write_output_refuses_the_input_directory_symlinks_and_foreign_files() {
    let src = tempfile::tempdir().unwrap();
    let r = run_in(src.path(), &front(""));
    assert!(write_output(&r, src.path(), false).is_err());
    assert!(write_output(&r, src.path(), true).is_err());
    assert!(std::fs::read_dir(src.path()).unwrap().next().is_none());

    let out = tempfile::tempdir().unwrap();
    let victim = out.path().join("victim");
    std::fs::write(&victim, "# generated by anvil import haproxy\nkeep\n").unwrap();
    std::os::unix::fs::symlink(&victim, out.path().join("anvil.toml")).unwrap();
    assert!(write_output(&r, out.path(), false).is_err());
    assert!(
        std::fs::read_to_string(&victim)
            .unwrap()
            .ends_with("keep\n")
    );
    assert!(!out.path().join("unsupported.txt").exists());

    let out = tempfile::tempdir().unwrap();
    std::fs::write(out.path().join("anvil.toml"), "# hand written\n").unwrap();
    assert!(write_output(&r, out.path(), false).is_err());

    // Its own earlier output is replaced.
    let out = tempfile::tempdir().unwrap();
    write_output(&r, out.path(), false).unwrap();
    write_output(&r, out.path(), false).unwrap();
    assert_eq!(std::fs::read_dir(out.path()).unwrap().count(), 2);
}

#[test]
fn dry_run_writes_nothing() {
    let (_, r) = fixture("maps.cfg");
    let out = tempfile::tempdir().unwrap();
    let target = out.path().join("new");
    let summary = write_output(&r, &target, true).unwrap();
    assert_eq!(summary.written.len(), 5);
    assert!(!target.exists());
}

/// Regression: a directive inside `.if` is applied unconditionally.
#[test]
fn conditional_block_contents_reported_unsupported_with_line() {
    let (text, r) = fixture("conditional.cfg");
    let u = reported(&r, &text, "http-request deny");
    assert_eq!(u.line, 6);
    assert!(u.reason.contains("conditional"), "{}", u.reason);
    assert!(u.is_security());
    reported(&r, &text, ".if ");
    reported(&r, &text, ".endif");
    assert!(!rules_text(&r).contains("Deny("), "{}", r.toml);
    compiled(&r);
}

/// Regression: HAProxy may read a continued line as two, so a header or rule swallowed by
/// a trailing backslash changes what everything after it means.
#[test]
fn nothing_at_or_after_a_continued_line_is_translated() {
    // A swallowed `backend` header.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n default_backend app\n \
                timeout client 5s \\\nbackend app\n server a 127.0.0.1:2\n";
    let r = run(text);
    assert!(r.config.upstreams.is_empty(), "{}", r.toml);
    let u = reported(&r, text, "server a");
    assert!(u.reason.contains("continued line"), "{}", u.reason);
    reported(&r, text, "timeout client");

    // A swallowed `http-request deny`.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
                http-request set-header x-a b \\\n http-request deny\n \
                http-request set-header x-c d\nbackend app\n server a 127.0.0.1:2\n";
    let r = run(text);
    assert!(!r.toml.contains("x-a"), "{}", r.toml);
    assert!(!r.toml.contains("x-c"), "{}", r.toml);
    assert!(reported(&r, text, "set-header x-a").is_security());
    reported(&r, text, "set-header x-c");
    assert!(r.config.upstreams.is_empty());
    // A continued line with no words still makes the output incomplete.
    let r = run(&format!("{}\\\n\n", front("")));
    assert!(!r.unsupported.is_empty());
}

/// Regression: a directive whose section or text is unknown is translated as read.
#[test]
fn include_and_environment_references_are_reported() {
    let text = format!("{}.include extra.cfg\n", front(""));
    reported(&run(&text), &text, ".include");
    // Directives after it may belong to a section the included file opened.
    let text = front(" .include extra.cfg\n http-request deny");
    let r = run(&text);
    assert!(!rules_text(&r).contains("Deny("), "{}", r.toml);
    reported(&r, &text, "http-request deny");
    let text = "defaults\n mode http\nfrontend \"$NAME\"\n bind 127.0.0.1:1\n";
    assert!(run(text).config.listeners.is_empty());
    let text = front(" acl a src -f \"$FILE\"\n http-request deny if a");
    let r = run(&text);
    assert!(r.copied_files.is_empty());
    reported(&r, &text, "acl a ");
}

/// Regression: a report or the printed lines show a credential from the config.
#[test]
fn reports_never_echo_credentials() {
    const SECRET: &str = "s3cr3tvalue";
    for line in [
        "stats auth admin:{S}",
        "http-request set-header Authorization \"Bearer {S}\" if { x }",
        "http-request add-header Cookie sid={S}",
        "http-request set-header X-Api-Key {S} if { x }",
        "http-request set-header x-session-token {S} if { x }",
        "http-response set-header Set-Cookie a={S} if { x }",
        "http-request add-header Proxy-Authorization {S}",
        "http-check send hdr Authorization {S}",
        "http-check send hdr x-auth {S} foo",
        "option httpchk GET / \"HTTP/1.1\\r\\nAuthorization:\\ {S}\"",
        "acl a req.hdr(authorization) -m str {S}",
        "acl a req.fhdr(x-api-key) {S}",
        "acl a hdr_sub(cookie) {S}",
        "acl a req.cook(session) {S}",
        "acl a urlp(token) {S}",
        "http-request deny if { req.hdr(x-auth-token) {S} }",
        "redirect location https://user:{S}@example.test/",
        "http-request redirect location https://example.test/?token={S}",
        "server a 127.0.0.1:2 password {S}",
        "dynamic-cookie-key {S}",
        "frobnicate secret {S}",
        "frobnicate password={S}",
        "frobnicate Basic {S}",
        "setenv API_TOKEN {S}",
        "presetenv EXAMPLE {S}",
        "tcp-check send \"AUTH {S}\\r\\n\"",
        "http-check send meth POST body {S}",
        "ssl-passphrase {S}",
        "reqadd Authorization:\\ {S}",
    ] {
        let line = line.replace("{S}", SECRET);
        for section in [
            "frontend f",
            "backend b",
            "userlist u",
            "global",
            "defaults",
        ] {
            let text = format!("defaults\n mode http\n{section}\n {line}\n");
            let r = run(&text);
            let shown = format!("{:?}{:?}{}", r.unsupported, r.notes, r.report_text());
            assert!(!shown.contains(SECRET), "{section} {line}: {shown}");
        }
    }
    let text = format!("userlist u\n user ops password {SECRET}\n group g users {SECRET}\n");
    let r = run(&text);
    assert!(!r.report_text().contains(SECRET), "{}", r.report_text());
    assert!(r.report_text().contains("<redacted>"));
}

/// Regression: text from the config reaches a terminal as control characters.
#[test]
fn report_text_escapes_control_characters() {
    let text = "global\n xyzzy \"a\\x1b[31mb\\nc\"\n";
    let r = run(text);
    let t = r.report_text();
    assert!(!t.contains('\x1b'), "{t:?}");
    assert!(t.contains("\\u{1b}"), "{t:?}");
    assert_eq!(t.lines().filter(|l| l.contains("xyzzy")).count(), 1);
}

#[test]
fn incomplete_output_says_so_first() {
    let (_, r) = fixture("unsupported.cfg");
    let head: String = r.toml.lines().take(3).collect();
    assert!(head.contains("INCOMPLETE"), "{head}");
    assert!(head.contains("unsupported.txt"), "{head}");
    assert!(head.contains(&r.unsupported.len().to_string()), "{head}");
    let (_, r) = fixture("chain.cfg");
    assert!(!r.toml.contains("INCOMPLETE"));
}
