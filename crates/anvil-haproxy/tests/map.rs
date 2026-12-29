//! Mapping a parsed haproxy.cfg to anvil's configuration. All hosts are examples.

use anvil_haproxy::{
    MapResult, Options, Service, Unsupported, map, map_with, parse, write_output, write_report,
};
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

/// Nothing is missing from the output; what is only approximate is allowed.
fn nothing_lost(r: &MapResult) {
    let lost: Vec<_> = r
        .unsupported
        .iter()
        .filter(|u| !u.is_approximate())
        .collect();
    assert!(lost.is_empty(), "{lost:#?}");
}

/// The one approximation entry of the line holding `needle`.
fn approximate(r: &MapResult, text: &str, needle: &str) -> Unsupported {
    let line = line_of(text, needle);
    let found: Vec<_> = at(r, line)
        .into_iter()
        .filter(|u| u.is_approximate())
        .collect();
    assert_eq!(
        found.len(),
        1,
        "line {line} ({needle:?}) in\n{text}\n{:#?}",
        r.unsupported
    );
    found[0].clone()
}

fn rule_count(r: &MapResult) -> usize {
    r.config.listeners[0].rules.len()
}

fn decide(p: &Policy, method: &str, host: &str, path: &str, ip: &str) -> Outcome {
    decide_with(p, method, host, path, ip, &[])
}

fn decide_with(
    p: &Policy,
    method: &str,
    host: &str,
    path: &str,
    ip: &str,
    fields: &[(&'static str, &'static str)],
) -> Outcome {
    let method: http::Method = method.parse().unwrap();
    let host = Host::parse(host).unwrap();
    let path = NormalizedPath::parse(path).unwrap();
    let mut headers = http::HeaderMap::new();
    for (name, value) in fields {
        headers.append(
            *name,
            http::HeaderValue::from_bytes(value.as_bytes()).unwrap(),
        );
    }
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

fn proxy(site: &str) -> Outcome {
    Outcome::Proxy {
        site: site.to_string(),
        upstream: site.to_string(),
    }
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
        match = { all = [{ header = { name = "x-api", exact = "yes" } }, { not = { src_ip = "@internal" } }] }
        then = [{ deny = 403 }]

        [[listeners.rules]]
        match = {}
        then = [{ set_header = { name = "x-edge", value = "yes" } }]

        [[listeners.rules]]
        match = { any = [{ all = [{ header = { name = "x-canary", exact = "on" } }, { header = { name = "x-api", exact = "yes" } }] }, { method = "POST" }] }
        then = [{ site = "api" }]

        [[listeners.rules]]
        match = { not = { header = { name = "x-canary", exact = "on" } } }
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
    let go = |ip, fields: &[(&'static str, &'static str)]| {
        decide_with(&p, "GET", "example.test", "/", ip, fields)
    };
    let canary = ("x-canary", "on");
    let api = ("x-api", "yes");
    assert_eq!(go(outside, &[canary]), proxy("app"));
    assert_eq!(go("192.0.2.7", &[canary, api]), proxy("api"));
    assert_eq!(go(outside, &[]), proxy("static"));
    assert!(matches!(
        go(outside, &[api]),
        Outcome::Deny { status } if status == 403
    ));
}

/// Regression: a mapping anvil only approximates exits 0, or a deny that anvil applies to
/// fewer requests (or a routing choice) goes unmarked.
#[test]
fn approximate_mappings_are_emitted_and_reported() {
    // (ACL, rule, differs how, SECURITY)
    for (acl, rule, how, security) in [
        // anvil matches more: stricter in a deny, looser under negation.
        (
            "hdr(host) -i a.test",
            "http-request deny if a",
            "port",
            false,
        ),
        (
            "hdr(host) -i a.test",
            "http-request deny unless a",
            "port",
            true,
        ),
        (
            "hdr(host) -i a.test",
            "http-request deny if !a",
            "port",
            true,
        ),
        (
            "hdr(host) -i a.test",
            "http-request deny unless !a",
            "port",
            false,
        ),
        (
            "hdr(host) -i a.test",
            "http-request tarpit if !a",
            "port",
            true,
        ),
        ("path /a", "http-request deny if a", "decoded", false),
        ("path_beg /a", "http-request deny unless a", "decoded", true),
        // Presence of an empty header is not verified either way.
        (
            "req.fhdr(x) -m found",
            "http-request deny if a",
            "empty",
            true,
        ),
        // Anything that routes, rewrites or redirects.
        ("path /a", "use_backend other if a", "decoded", true),
        (
            "hdr(host) -i a.test",
            "http-request redirect location /x if a",
            "port",
            true,
        ),
        (
            "path /a",
            "http-request set-header x-b 1 if a",
            "decoded",
            true,
        ),
        (
            "path /a",
            "http-request set-var(txn.b) str(1) if a",
            "decoded",
            true,
        ),
    ] {
        let delay = if rule.contains("tarpit") {
            " timeout tarpit 2s\n"
        } else {
            ""
        };
        let text = front(&format!("{delay} acl a {acl}\n {rule}"));
        let r = run(&text);
        nothing_lost(&r);
        assert_eq!(rule_count(&r), 1, "{acl} {rule}: {}", r.toml);
        let line = line_of(&text, rule);
        let entries: Vec<_> = at(&r, line)
            .into_iter()
            .filter(|u| u.reason.contains(how))
            .collect();
        assert_eq!(entries.len(), 1, "{acl} {rule}: {:#?}", r.unsupported);
        let reason = &entries[0].reason;
        let prefix = if security {
            "SECURITY: APPROXIMATE: "
        } else {
            "APPROXIMATE: "
        };
        assert!(reason.starts_with(prefix), "{acl} {rule}: {reason}");
        assert!(!reason.contains("fall through"), "{reason}");
        assert!(r.approximate_count() >= 1);
        assert!(r.report_text().contains("APPROXIMATE"));
        assert!(r.toml.contains("INCOMPLETE"), "{}", r.toml);
        compiled(&r);
    }
    // An approximate rule that can never run is not emitted, so says nothing.
    let text = front(" acl a path /a\n http-request deny\n http-request deny if a");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
}

/// The path approximation tells the operator what anvil does with `;` parameters:
/// it refuses a path whose parameters change a rule's answer (400), where HAProxy
/// matches the path as received.
#[test]
fn path_approximation_names_the_parameter_refusal() {
    let text = front(" acl a path_beg /admin/\n http-request deny if a");
    let r = run(&text);
    let u = approximate(&r, &text, "deny if a");
    assert!(
        u.reason.contains("HAProxy reads the path as received"),
        "{}",
        u.reason
    );
    assert!(u.reason.contains("refuses with 400"), "{}", u.reason);
    assert!(
        u.reason.contains("refuses an encoded \";\" (%3B)"),
        "{}",
        u.reason
    );
    assert!(u.reason.contains("\";\" parameters"), "{}", u.reason);
}

/// anvil matches header values as bytes, as HAProxy does, so a header substring
/// mapping is exact: no approximation is reported for it, under negation or not.
#[test]
fn header_substring_is_not_approximate() {
    for (acl, rule) in [
        ("hdr_sub(user-agent) -i sqlmap", "http-request deny if a"),
        ("req.fhdr(x) -i -m sub a b", "http-request deny if a"),
        ("hdr(x) -i -m sub a", "http-request deny unless a"),
    ] {
        let text = front(&format!(" acl a {acl}\n {rule}"));
        let r = run(&text);
        nothing_lost(&r);
        assert_eq!(rule_count(&r), 1, "{acl} {rule}: {}", r.toml);
        assert!(
            r.unsupported.is_empty(),
            "{acl} {rule}: {:#?}",
            r.unsupported
        );
        assert_eq!(r.approximate_count(), 0, "{acl} {rule}");
        compiled(&r);
    }
}

/// Regression: a setting anvil only approximates is written without saying so.
#[test]
fn approximate_settings_are_reported() {
    let (text, r) = fixture("stick.cfg");
    nothing_lost(&r);
    for needle in [
        "stick-table",
        "deny deny_status 429",
        "tarpit if blocked",
        "tarpit if very_fast",
    ] {
        assert!(
            at(&r, line_of(&text, needle))
                .iter()
                .any(|u| u.reason.starts_with("SECURITY: APPROXIMATE: ")),
            "{needle}: {:#?}",
            r.unsupported
        );
    }
    // The rate itself, and the header anvil adds to a rate-limited 429.
    let deny = at(&r, line_of(&text, "deny deny_status 429"));
    assert!(
        deny.iter().any(|u| u.reason.contains("window")),
        "{deny:#?}"
    );
    assert!(
        deny.iter()
            .any(|u| u.reason.starts_with("APPROXIMATE: ") && u.reason.contains("Retry-After")),
        "{deny:#?}"
    );
    // No Retry-After without a rate match, or with another status.
    let blocked = at(&r, line_of(&text, "tarpit if blocked"));
    assert!(!blocked.iter().any(|u| u.reason.contains("Retry-After")));
    let r = run(&front(" http-request deny deny_status 429"));
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    // A 429 behind an earlier rate rule, also in the backend, gains it too.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
                stick-table type ip size 9 expire 1m store http_req_rate(1s)\n \
                http-request track-sc0 src\n acl r sc0_http_req_rate gt 1\n \
                http-request set-header x-r 1 if r\n default_backend app\nbackend app\n \
                http-request deny deny_status 429\n server a 127.0.0.1:2\n";
    let r = run(text);
    let late = at(&r, line_of(text, "http-request deny"));
    assert!(
        late.iter().any(|u| u.reason.contains("Retry-After")),
        "{late:#?}"
    );

    // Translated, but anvil closes where HAProxy queues.
    let text = format!("global\n maxconn 10\n{}", front(""));
    let r = run(&text);
    let u = approximate(&r, &text, "maxconn");
    assert!(u.reason.starts_with("APPROXIMATE: "), "{}", u.reason);
    assert!(
        !r.notes.iter().any(|n| n.line == line_of(&text, "maxconn")),
        "{:?}",
        r.notes
    );
    assert_eq!(r.config.global.limits.max_connections, Some(10));
    for (body, needle, prefix) in [
        (
            "\nbackend x\n balance source\n server a 127.0.0.1:2",
            "balance",
            "SECURITY: APPROXIMATE: ",
        ),
        (
            "\nbackend x\n server h backend.example.test:80",
            "server h",
            "SECURITY: APPROXIMATE: ",
        ),
        // A health check decides availability only.
        (
            "\nbackend x\n option httpchk GET / HTTP/1.1 a.test\n server a 127.0.0.1:2 check",
            "option httpchk",
            "APPROXIMATE: ",
        ),
        (
            " stick-table type ip size 9 expire 1m store http_req_rate(1s),conn_rate(1s)",
            "stick-table",
            "SECURITY: APPROXIMATE: ",
        ),
    ] {
        let text = front(body);
        let r = run(&text);
        assert!(
            at(&r, line_of(&text, needle))
                .iter()
                .any(|u| u.reason.starts_with(prefix)),
            "{needle}: {:#?}",
            r.unsupported
        );
        compiled(&r);
    }
    let (text, r) = fixture("maps.cfg");
    nothing_lost(&r);
    let u = approximate(&r, &text, "use_backend");
    assert!(
        u.reason.starts_with("SECURITY: APPROXIMATE: "),
        "{}",
        u.reason
    );
}

/// Regression: an IPv6 client carrying an IPv4 address HAProxy matches passes anvil.
#[test]
fn source_patterns_cover_the_address_families_haproxy_matches() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("n.lst"), "192.0.2.0/24\n").unwrap();
    // (pattern, matched, not matched)
    let cases: [(&str, &[&str], &[&str]); 7] = [
        (
            "192.0.2.1",
            &[
                "192.0.2.1",
                "::ffff:192.0.2.1",
                "2002:c000:201::7",
                "::192.0.2.1",
            ],
            &[
                "192.0.2.2",
                "2002:c000:202::",
                "::192.0.2.2",
                "2001:db8::c000:201",
                "::1:c000:201",
            ],
        ),
        (
            "192.0.2.77/24",
            &["192.0.2.9", "2002:c000:2ff:1::", "::192.0.2.200"],
            &["192.0.3.1", "2002:c000:300::", "::192.0.3.1"],
        ),
        (
            "0.0.0.0/0",
            &["203.0.113.1", "2002::1", "::1", "::203.0.113.1"],
            &["2001:db8::1", "::1:0:1", "2003::"],
        ),
        ("::/0", &["203.0.113.1", "2001:db8::1", "::1"], &[]),
        (
            "::ffff:0:0/96",
            &["203.0.113.1"],
            &["2001:db8::1", "::203.0.113.1"],
        ),
        (
            "::ffff:192.0.2.1/80",
            &["203.0.113.1", "::1"],
            &["2001:db8::1", "::1:0:0:1"],
        ),
        (
            "2001:db8::/32",
            &["2001:db8::5"],
            &["203.0.113.1", "2001:db9::"],
        ),
    ];
    for (pattern, yes, no) in cases {
        for source in [
            pattern.to_string(),
            // The same through a list file.
            "-f p.lst".to_string(),
        ] {
            std::fs::write(dir.path().join("p.lst"), format!("{pattern}\n")).unwrap();
            let text = front(&format!(" acl a src {source}\n http-request deny if a"));
            let r = run_in(dir.path(), &text);
            assert!(r.unsupported.is_empty(), "{pattern}: {:#?}", r.unsupported);
            let p = compiled(&r);
            for (ips, denied) in [(yes, true), (no, false)] {
                for ip in ips {
                    let got = decide(&p, "GET", "a.test", "/", ip);
                    assert_eq!(
                        matches!(got, Outcome::Deny { .. }),
                        denied,
                        "{source} {pattern} {ip}: {}",
                        r.toml
                    );
                }
            }
        }
    }
}

/// Regression: dropping an `http-request` rule that blocks or hides something is not
/// marked.
#[test]
fn a_dropped_http_request_rule_is_security_unless_harmless() {
    for rule in [
        "return status 403",
        "return status 503 content-type text/plain string no",
        "redirect scheme https",
        "redirect prefix https://a.test",
        "del-header x-forwarded-user",
        "set-header x-a %[src]",
        "replace-path /a /b",
        "lua.check",
        "wait-for-body time 1s",
        "cache-use c",
        "set-var(txn.a) src",
    ] {
        // A condition that cannot be translated drops even a rule anvil has.
        let text = front(&format!(" acl q req.ssl_sni x\n http-request {rule} if q"));
        let r = run(&text);
        assert!(reported(&r, &text, "http-request").is_security(), "{rule}");
    }
    for rule in [
        // A capture of the Host is translated (anvil logs it), so another one.
        "capture req.hdr(x-a) len 10",
        "set-log-level silent",
        "set-nice 1",
    ] {
        let text = front(&format!(" http-request {rule}"));
        let r = run(&text);
        assert!(!reported(&r, &text, "http-request").is_security(), "{rule}");
    }
    let text = front(" redirect scheme https");
    assert!(reported(&run(&text), &text, "redirect scheme").is_security());
}

/// Regression: an ACL whose rules were all dropped is described as untranslatable.
#[test]
fn an_acl_read_only_by_dropped_rules_says_so() {
    let text = front(" acl a path /a\n http-request set-path /b if a");
    let r = run(&text);
    let u = reported(&r, &text, "acl a ");
    assert!(
        u.reason
            .contains("the rules that read this ACL were not translated"),
        "{}",
        u.reason
    );
}

/// Regression: a TLS bind silently starts offering HTTP/2.
#[test]
fn a_tls_bind_without_alpn_is_noted() {
    let note = |bind: &str| {
        let text = format!("defaults\n mode http\nfrontend web\n bind {bind}\n");
        let r = run(&text);
        r.notes
            .iter()
            .any(|n| n.line == 4 && n.text.contains("ALPN"))
    };
    assert!(note("127.0.0.1:1 ssl crt a.pem"));
    assert!(!note("127.0.0.1:1 ssl crt a.pem alpn h2,http/1.1"));
    assert!(!note("127.0.0.1:1"));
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
        "if { path_end /x }",
        "if known !{ path_end /x }",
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
    let text = front(" acl a path /a\n acl a path_end /b\n http-request deny if a");
    let r = run(&text);
    assert_eq!(rule_count(&r), 0, "{}", r.toml);
}

#[test]
fn unsupported_matcher_forms_are_reported() {
    for acl in [
        "path_end .php",
        "path /a%20b",
        "path //a",
        "path a",
        "path /a/../b",
        "path_beg -f internal.lst",
        "url_param(id) 1",
        "urlp(id) -m str 1",
        "hdr(host) -i example.test:443",
        "hdr(host) -i example.test.",
        "hdr(host) -i @list",
        "hdr_end(host) -i -f parked.lst",
        "hdr_end(host) -i example.com:443",
        "hdr(host) -m reg -f parked.lst",
        "req.hdr(host),lower -m reg ^a",
        "hdr_dom(host) -i example.test",
        "hdr_sub(host) -i example",
        "hdr(x-a) -m str v",
        "hdr(x-a) -m found",
        "hdr_sub(x-a) v",
        "hdr_sub(x-a) -i a,b",
        "hdr(x-a,1) -i -m sub v",
        "req.fhdr(x-a) -i v",
        "req.fhdr(x-a) -m str @v",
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
            r#"{ src_ip = ["192.0.2.1/32", "2002:c000:201::/48", "::c000:201/128", "10.0.0.0/8", "2002:a00::/24", "::a00:0/104"] }"#,
        ),
    ] {
        let text = front(&format!(" acl a {acl}\n http-request deny if a"));
        let r = run(&text);
        nothing_lost(&r);
        let exact = ["method", "src", "-m str Vv", "hdr_sub", "-m sub"]
            .iter()
            .any(|e| acl.contains(e));
        assert_eq!(
            r.approximate_count(),
            usize::from(!exact),
            "{acl}: {:#?}",
            r.unsupported
        );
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
        nothing_lost(&r);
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

/// Regression: a rule whose backend cannot be translated is omitted, so the requests it
/// matches reach later rules and the default backend (public traffic at an admin one).
#[test]
fn unmappable_backend_reference_is_reported() {
    let (text, r) = fixture("unsupported.cfg");
    // An ACL that cannot be compiled leaves nothing to answer 503 to.
    let u = reported(&r, &text, "use_backend nowhere");
    assert!(u.is_security(), "{}", u.reason);
    assert!(
        u.reason
            .contains("go to later rules or the default backend"),
        "{}",
        u.reason
    );
    let u = reported(&r, &text, "use_backend legacy");
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("answered 503"), "{}", u.reason);
    assert!(!u.reason.contains("later rules"), "{}", u.reason);
    reported(&r, &text, "backend legacy");
    reported(&r, &text, "server l ");
    assert!(!r.config.sites.contains_key("legacy"));
    assert!(!r.toml.contains("19009"), "{}", r.toml);
    let p = compiled(&r);
    let go = |path| decide(&p, "GET", "a.test", path, "192.0.2.1");
    assert!(is_503(go("/old")), "{}", r.toml);
    assert_eq!(go("/new"), proxy("app"));
    // The ACL the 503 rule reads is in the output.
    assert!(at(&r, line_of(&text, "acl is_old")).is_empty());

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

/// A frontend routing to an admin backend by default, with a backend that cannot be
/// translated (its only server has a weight).
fn losing(rules: &str) -> String {
    format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
         acl public hdr(host) -i public.test\n{rules}\n default_backend admin\n\
         backend public\n server p 127.0.0.1:2 weight 10\n\
         backend ok\n server o 127.0.0.1:3\n\
         backend admin\n server a 127.0.0.1:4\n\
         listen ruled\n bind 127.0.0.1:5\n http-request deny if {{ path /x }}\n \
         server r 127.0.0.1:6\n"
    )
}

/// The outcome of a `GET /` to `host` on the listener `web`.
fn at_host(p: &Policy, host: &str) -> Outcome {
    decide(p, "GET", host, "/", "192.0.2.1")
}

/// The line was turned into a 503, and says only that.
fn answers_503(r: &MapResult, text: &str, needle: &str) {
    let found = at(r, line_of(text, needle));
    let lost: Vec<_> = found.iter().filter(|u| !u.is_approximate()).collect();
    assert!(!lost.is_empty(), "{text}\n{:#?}", r.unsupported);
    for u in lost {
        assert!(u.is_security(), "{}", u.reason);
        assert!(u.reason.contains("answered 503"), "{}", u.reason);
    }
    for u in found {
        assert!(!u.reason.contains("fall through"), "{}", u.reason);
        assert!(!u.reason.contains("later rules"), "{}", u.reason);
    }
}

/// Regression: a `use_backend` whose condition compiles but whose target is lost is
/// omitted, so its requests reach the default backend.
#[test]
fn a_use_backend_that_loses_its_target_answers_503() {
    for rule in [
        // No usable server, no such backend, and a listen section with its own rules.
        " use_backend public if public",
        " use_backend gone if public",
        " use_backend ruled if public",
        // Dynamic: not a map, an unreadable map, and a lost default.
        " use_backend be_%[req.hdr(host)] if public",
        " use_backend %[req.hdr(host),lower,map(missing.map)] if public",
        " use_backend %[req.hdr(host),lower,map(hosts.map,public)] if public",
    ] {
        let text = losing(rule);
        let r = run(&text);
        answers_503(&r, &text, rule.trim().lines().next().unwrap());
        let p = compiled(&r);
        assert!(is_503(at_host(&p, "public.test")), "{rule}: {}", r.toml);
        assert_eq!(at_host(&p, "other.test"), proxy("admin"), "{rule}");
    }
    // Without a condition every request would have gone there.
    for rule in [" use_backend public", " use_backend be_%[req.hdr(host)]"] {
        let text = losing(rule);
        let r = run(&text);
        answers_503(&r, &text, rule.trim());
        let p = compiled(&r);
        assert!(is_503(at_host(&p, "other.test")), "{rule}: {}", r.toml);
    }
    // A later rule for the same requests does not take them over.
    let text = losing(" use_backend public if public\n use_backend ok if public");
    let r = run(&text);
    assert!(is_503(at_host(&compiled(&r), "public.test")), "{}", r.toml);
    // An earlier rule for the same requests still wins, and nothing is added.
    let text = losing(" use_backend ok if public\n use_backend public if public");
    let r = run(&text);
    assert_eq!(at_host(&compiled(&r), "public.test"), proxy("ok"));
    assert_eq!(rule_count(&r), 1, "{}", r.toml);
    reported(&r, &text, "use_backend public");
}

/// Regression: the 503 of an approximate condition loses its APPROXIMATE entry.
#[test]
fn an_approximate_condition_on_a_503_is_still_reported() {
    for (word, security) in [("if", false), ("unless", true)] {
        let text = losing(&format!(" acl p path /p\n use_backend public {word} p"));
        let r = run(&text);
        answers_503(&r, &text, "use_backend public");
        let how = approximate(&r, &text, "use_backend public");
        assert!(how.reason.contains("percent-decoded"), "{}", how.reason);
        assert_eq!(how.is_security(), security, "{}", how.reason);
        compiled(&r);
    }
}

/// Regression: a rule that cannot be reproduced does not say where its requests go.
#[test]
fn a_use_backend_with_an_unusable_condition_says_where_its_requests_go() {
    for rule in [
        " use_backend ok if { path_end /x }",
        " use_backend public if { path_end /x }",
        " .if defined(A)\n use_backend public if public\n .endif",
        // The condition, or the number of words, depends on the environment.
        " use_backend \"$BE\" if { path \"$P\" }",
        " use_backend \"${BE[*]}\" if public",
    ] {
        let text = losing(rule);
        let r = run(&text);
        let needle = rule.lines().find(|l| l.contains("use_backend")).unwrap();
        let u = reported(&r, &text, needle.trim());
        assert!(u.is_security(), "{}", u.reason);
        assert!(
            u.reason
                .contains("go to later rules or the default backend"),
            "{rule}: {}",
            u.reason
        );
        assert!(!u.reason.contains("answered 503"), "{}", u.reason);
        assert_eq!(rule_count(&r), 0, "{rule}: {}", r.toml);
        compiled(&r);
    }
}

/// Regression: a target holding an environment variable drops the rule although its
/// condition is certain.
#[test]
fn an_environment_target_with_a_certain_condition_answers_503() {
    for rule in [
        " use_backend \"$BE\" if public",
        " use_backend \"be_${BE}\" if public",
    ] {
        let text = losing(rule);
        let r = run(&text);
        answers_503(&r, &text, "use_backend");
        let u = reported(&r, &text, "use_backend");
        assert!(u.reason.contains("environment"), "{}", u.reason);
        // The untrusted-line entry, which sends requests onward, is replaced.
        let lost = at(&r, u.line).into_iter().filter(|u| !u.is_approximate());
        assert_eq!(lost.count(), 1, "{:#?}", r.unsupported);
        let p = compiled(&r);
        assert!(is_503(at_host(&p, "public.test")), "{rule}: {}", r.toml);
        assert_eq!(at_host(&p, "other.test"), proxy("admin"), "{rule}");
        assert!(!r.toml.contains("BE}"), "{}", r.toml);
    }
}

/// Regression: a map entry naming a backend that cannot be translated is left out, so
/// its host reaches the default backend.
#[test]
fn a_map_entry_that_loses_its_backend_answers_503() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join("m.map"),
        "lost.test public\nfine.test ok\ngone.test nowhere\nruled.test ruled\n\
         twice.test public\ntwice.test ok\nBig.test public\n",
    )
    .unwrap();
    for condition in ["", " if get"] {
        let text = losing(&format!(
            " acl get method GET\n use_backend %[req.hdr(host),lower,map(m.map)]{condition}"
        ));
        let r = run_in(dir.path(), &text);
        let p = compiled(&r);
        for host in ["lost.test", "LOST.test:80", "ruled.test", "twice.test"] {
            assert!(is_503(at_host(&p, host)), "{host}: {}", r.toml);
        }
        // `nowhere` is no backend: HAProxy then uses the default backend.
        assert_eq!(at_host(&p, "gone.test"), proxy("admin"), "{}", r.toml);
        assert_eq!(at_host(&p, "fine.test"), proxy("ok"), "{}", r.toml);
        assert_eq!(at_host(&p, "other.test"), proxy("admin"));
        // The condition still bounds the 503.
        let post = decide(&p, "POST", "lost.test", "/", "192.0.2.1");
        if condition.is_empty() {
            assert!(is_503(post), "{}", r.toml);
        } else {
            assert_eq!(post, proxy("admin"), "{}", r.toml);
        }
        let line = line_of(&text, "use_backend");
        let entry = |n: usize| {
            let wanted = format!("map file line {n} ");
            let found: Vec<_> = at(&r, line)
                .into_iter()
                .filter(|u| u.reason.contains(&wanted))
                .collect();
            assert_eq!(found.len(), 1, "{n}: {:#?}", r.unsupported);
            assert!(found[0].is_security(), "{}", found[0].reason);
            found[0].reason.clone()
        };
        for n in [1, 4, 5] {
            assert!(entry(n).contains("answered 503"), "{}", entry(n));
        }
        assert!(
            at(&r, line)
                .iter()
                .all(|u| !u.reason.contains("map file line 3 "))
        );
        assert!(entry(6).contains("repeats"), "{}", entry(6));
        // A key anvil cannot hold leaves nothing to match.
        assert!(entry(7).contains("default backend"), "{}", entry(7));
        assert!(!r.copied_files[0].contents.contains("twice.test"));
    }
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
    nothing_lost(&r);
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
        " acl office src 192.0.2.1\n http-request redirect location /%[src] if !office",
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
    const POOL: [&str; 46] = [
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
        " server s3 127.0.0.1:9 ssl verify none sni req.hdr(host),field(1,:) check check-ssl",
        " server s4 127.0.0.1:9 ssl verify required ca-file @system-ca check",
        " timeout server 30s",
        " http-check expect rstatus ^2",
        " http-check send meth GET uri /h hdr X-A 1",
        " http-check send meth GET uri /h hdr Host a.test",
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

/// Regression: a 429 behind a rate-matched `use_backend` gains Retry-After in anvil
/// without being reported.
#[test]
fn a_rate_matched_use_backend_marks_later_429s() {
    let build = |switch: &str| {
        format!(
            "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
             stick-table type ip size 9 expire 1m store http_req_rate(1s)\n \
             http-request track-sc0 src\n acl busy sc0_http_req_rate gt 1\n \
             acl put method PUT\n http-request deny deny_status 429 if put\n {switch}\n \
             default_backend app\nbackend app\n server a 127.0.0.1:2\n\
             backend slow\n http-request deny deny_status 429\n"
        )
    };
    let gains = |text: &str, needle: &str| {
        let r = run(text);
        at(&r, line_of(text, needle))
            .iter()
            .any(|u| u.reason.contains("Retry-After"))
    };
    for switch in ["use_backend slow if busy", "use_backend slow unless busy"] {
        let text = build(switch);
        let r = run(&text);
        let backend = 1 + text
            .lines()
            .position(|l| l == " http-request deny deny_status 429")
            .unwrap();
        assert!(
            at(&r, backend)
                .iter()
                .any(|u| u.reason.contains("Retry-After")),
            "{switch}: {:#?}",
            r.unsupported
        );
        // The frontend's own rules run before the backend is chosen.
        assert!(!gains(&text, "429 if put"), "{switch}");
    }
    // No rate match anywhere before it.
    let text = build("use_backend slow if put");
    assert!(
        !run(&text)
            .unsupported
            .iter()
            .any(|u| u.reason.contains("Retry-After"))
    );
}

/// Regression: a rule whose loss reroutes traffic, lifts a source restriction or drops a
/// security response header ranks below an approximation.
#[test]
fn a_dropped_rule_is_security_unless_harmless() {
    for line in [
        "use_backend other if { x }",
        "use_backend nowhere",
        "use-server s if { x }",
        "http-response set-header Strict-Transport-Security max-age=1 if { x }",
        "http-response set-header Content-Security-Policy %[x]",
        "http-response del-header Server if { x }",
        "http-response add-header x-a b",
        "http-after-response set-header x-a b",
        "tcp-request content accept",
        "tcp-request connection set-var(sess.a) src",
        "tcp-response content close",
        "redirect location /x",
    ] {
        let text = front(&format!(" {line}"));
        let r = run(&text);
        assert!(
            reported(&r, &text, line).is_security(),
            "{line}: {:#?}",
            r.unsupported
        );
    }
    for line in [
        "http-request capture req.hdr(x-a) len 5",
        "http-response set-log-level silent",
        "http-response capture res.hdr(a) id 0",
        "tcp-request content capture req.hdr(host) len 5",
        "tcp-request inspect-delay 5s",
        "tcp-response inspect-delay 5s",
    ] {
        let text = front(&format!(" {line}"));
        let r = run(&text);
        let u = reported(&r, &text, line);
        assert!(!u.is_security(), "{line}: {}", u.reason);
        assert!(!u.reason.contains("fall through"), "{line}: {}", u.reason);
        assert!(!u.reason.contains("as it would"), "{line}: {}", u.reason);
    }
}

/// Regression: a backend that shares an ACL's name is taken for a use of the ACL.
#[test]
fn only_condition_words_read_an_acl() {
    let text = front(" acl app path_reg ^/a");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let line = line_of(&text, "acl app");
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text.contains("nothing reads")),
        "{:?}",
        r.notes
    );
}

/// Regression: the summary reads as if APPROXIMATE and SECURITY entries were disjoint.
#[test]
fn the_counts_say_they_overlap() {
    let (_, r) = fixture("stick.cfg");
    for text in [r.report_text(), r.toml.clone()] {
        assert!(text.contains("an entry can be both"), "{text}");
    }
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
    nothing_lost(&r);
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
            "match = { src_ip = [\"192.0.2.1/32\", \"2002:c000:201::/48\", \"::c000:201/128\"] }\n\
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
    nothing_lost(&r);
    // One approximation per health check, each on its `option httpchk`.
    assert_eq!(r.unsupported.len(), 3, "{:#?}", r.unsupported);
    let defaulted = 1 + text.lines().position(|l| l == "backend defaulted").unwrap();
    let old: Vec<_> = r
        .unsupported
        .iter()
        .filter(|u| u.reason.contains("HTTP/1.0"))
        .map(|u| u.line)
        .collect();
    assert_eq!(old, [defaulted + 1]);
    compiled(&r);
}

#[test]
fn health_checks_that_differ_are_not_emitted() {
    let ok = " option httpchk GET /h HTTP/1.1 a.test\n";
    for body in [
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
        "disabled",
        "weight 0",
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

/// A frontend sending to `backend app`, whose lines are `body`.
fn with_app(body: &str) -> String {
    format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n default_backend app\n\
         backend app\n{body}\n"
    )
}

const BACKUP_WITHOUT_CHECK: &str = "HAProxy never leaves a server that has no check, so it \
                                    would not use this backup; anvil moves to it after 3 \
                                    failed connects and returns after 10 seconds";

#[test]
fn server_backup_translates() {
    let text = with_app(
        " option httpchk\n server a 192.0.2.1:80 check\n server b 192.0.2.2:80 check backup",
    );
    let r = run(&text);
    assert!(
        r.toml
            .contains(r#"servers = ["192.0.2.1:80", { addr = "192.0.2.2:80", backup = true }]"#),
        "{}",
        r.toml
    );
    assert!(r.translated.contains(&line_of(&text, "server b")));
    assert!(
        at(&r, line_of(&text, "server b")).is_empty(),
        "{:#?}",
        r.unsupported
    );
    // The same servers without `backup` produce the same entries.
    let plain =
        with_app(" option httpchk\n server a 192.0.2.1:80 check\n server b 192.0.2.2:80 check");
    let before: Vec<_> = run(&plain)
        .unsupported
        .iter()
        .map(|u| (u.line, u.reason.clone()))
        .collect();
    let after: Vec<_> = r
        .unsupported
        .iter()
        .map(|u| (u.line, u.reason.clone()))
        .collect();
    assert_eq!(before, after);
    compiled(&r);
}

#[test]
fn option_allbackups_translates() {
    let text =
        with_app(" option allbackups\n server a 192.0.2.1:80\n server b 192.0.2.2:80 backup");
    let r = run(&text);
    assert_eq!(
        out(&r)["upstreams"]["app"]["all_backups"].as_bool(),
        Some(true),
        "{}",
        r.toml
    );
    let line = line_of(&text, "option allbackups");
    assert!(r.translated.contains(&line));
    assert!(at(&r, line).is_empty(), "{:#?}", r.unsupported);
    assert!(r.notes.iter().all(|n| n.line != line), "{:#?}", r.notes);
    compiled(&r);
    // A defaults section's option reaches every backend after it.
    let text = "defaults\n mode http\n option allbackups\nfrontend web\n bind 127.0.0.1:18080\n \
                default_backend app\nbackend app\n server a 192.0.2.1:80\n server b 192.0.2.2:80 backup\n\
                backend plain\n server c 192.0.2.3:80\n";
    let r = run(text);
    let o = out(&r);
    assert_eq!(o["upstreams"]["app"]["all_backups"].as_bool(), Some(true));
    assert!(
        o["upstreams"]["plain"].get("all_backups").is_none(),
        "{}",
        r.toml
    );
    let line = line_of(text, "option allbackups");
    assert!(r.translated.contains(&line));
    assert!(at(&r, line).is_empty(), "{:#?}", r.unsupported);
    assert!(r.notes.iter().all(|n| n.line != line), "{:#?}", r.notes);
}

#[test]
fn backup_without_check_is_approximate() {
    // With a check on the backup alone, anvil's health check cannot be emitted for an
    // upstream whose servers are not checked alike, which is reported as it is without
    // `backup`.
    for (body, alone) in [
        (
            " server a 192.0.2.1:80\n server b 192.0.2.2:80 backup",
            true,
        ),
        (
            " option httpchk\n server a 192.0.2.1:80\n server b 192.0.2.2:80 check backup",
            false,
        ),
    ] {
        let text = with_app(body);
        let r = run(&text);
        assert!(r.toml.contains("backup = true"), "{}", r.toml);
        let entry = approximate(&r, &text, "server b");
        assert!(!entry.is_security());
        assert_eq!(entry.reason, format!("APPROXIMATE: {BACKUP_WITHOUT_CHECK}"));
        if alone {
            assert!(
                at(&r, line_of(&text, "server a")).is_empty(),
                "{:#?}",
                r.unsupported
            );
        }
    }
    // Checked normal servers: nothing to say.
    let text = with_app(" server a 192.0.2.1:80 check\n server b 192.0.2.2:80 check backup");
    let r = run(&text);
    assert!(
        r.unsupported
            .iter()
            .all(|u| !u.reason.contains("never leaves")),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn only_backup_servers_is_refused() {
    let text = with_app(" server a 192.0.2.1:80 backup\n server b 192.0.2.2:80 backup");
    let r = run(&text);
    assert!(!r.config.upstreams.contains_key("app"), "{}", r.toml);
    let header = 1 + text.lines().position(|l| l == "backend app").unwrap();
    let entry = at(&r, header);
    assert_eq!(entry.len(), 1, "{:#?}", r.unsupported);
    assert!(entry[0].is_security());
    assert_eq!(
        entry[0].reason,
        "SECURITY: every server is a backup; anvil needs one that is not"
    );
    // The servers are not in the output, so no line claims to be translated.
    assert!(!r.translated.contains(&line_of(&text, "server a")));
}

#[test]
fn allbackups_without_a_backup_is_a_note() {
    let text = with_app(" option allbackups\n server a 192.0.2.1:80");
    let r = run(&text);
    assert!(!r.toml.contains("all_backups"), "{}", r.toml);
    let line = line_of(&text, "option allbackups");
    assert!(at(&r, line).is_empty(), "{:#?}", r.unsupported);
    assert!(
        r.notes.iter().any(|n| n.line == line
            && n.text == "option allbackups has no effect: no server in this backend is a backup"),
        "{:#?}",
        r.notes
    );
    compiled(&r);
}

#[test]
fn a_hostname_backup_is_one_table() {
    let text = with_app(" server a 192.0.2.1:80\n server b backend.example.test:80 backup");
    let r = run(&text);
    assert!(
        r.toml
            .contains(r#"{ addr = "backend.example.test:80", backup = true }"#),
        "{}",
        r.toml
    );
    // The hostname approximation is the one it always had.
    assert!(
        at(&r, line_of(&text, "server b"))
            .iter()
            .any(|u| u.reason.contains("resolves a hostname")),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn no_option_allbackups_turns_an_inherited_one_off() {
    let text = "defaults\n mode http\n option allbackups\nfrontend web\n bind 127.0.0.1:18080\n \
                default_backend app\nbackend app\n no option allbackups\n server a 192.0.2.1:80\n \
                server b 192.0.2.2:80 backup\n";
    let r = run(text);
    assert!(!r.toml.contains("all_backups"), "{}", r.toml);
    compiled(&r);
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
            "redirect prefix https://example.test",
            r#"{ redirect = { status = 302, location = "https://example.test{uri}" } }"#,
        ),
        (
            "redirect scheme https",
            r#"{ redirect = { status = 302, location = "https://{host}{uri}" } }"#,
        ),
        (
            "redirect location /{host}",
            r#"{ redirect = { status = 302, location = "/{{host}}" } }"#,
        ),
        (
            "return status 503 content-type text/plain string busy",
            r#"{ respond = { status = 503, content_type = "text/plain", body = "busy" } }"#,
        ),
        ("return", "{ respond = { status = 200 } }"),
        (
            "set-header X-A {host}",
            r#"{ set_header = { name = "x-a", value = "{{host}}" } }"#,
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
            .filter(|u| u.directive != "timeout" && !u.is_approximate())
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
        "redirect scheme https set-cookie a=b",
        "redirect prefix https://example.test append-slash",
        "redirect location https://%[req.hdr(x-a)]/",
        "redirect location /a%20b",
        "redirect location @x",
        "redirect location /x code 300",
        "set-header x-a ip=%[src]",
        "set-header x-a %ci",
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
        "return status 200 hdr x-a b",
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
        "replace-value location a b",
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
        "return status 200 hdr x-a b if office",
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
    assert!(!r.unsupported.iter().any(|u| u.reason.contains("IPv6")));
    let text = front(&format!(" bind [::1]:1\n{table}"));
    let r = run(&text);
    assert!(
        at(&r, line_of(&text, "stick-table"))
            .iter()
            .any(|u| u.reason.starts_with("SECURITY: APPROXIMATE: ") && u.reason.contains("IPv6"))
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
    nothing_lost(&r);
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
    nothing_lost(&r);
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
fn plain_crt_list_noted_not_errored() {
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

/// A frontend with one TLS bind reading `certs.crt-list`, holding `list`, and one
/// cleartext bind.
fn with_crt_list(list: Option<&str>, named: &str) -> (tempfile::TempDir, String, MapResult) {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    if let Some(list) = list {
        std::fs::write(dir.path().join("certs.crt-list"), list).unwrap();
    }
    let text = format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:1\n \
         bind 127.0.0.1:2 ssl crt-list {named} alpn h2,http/1.1\n default_backend app\n\
         backend app\n server a 127.0.0.1:19001\n"
    );
    let r = run_in(dir.path(), &text);
    (dir, text, r)
}

/// The TLS address is left closed and every entry of its line is SECURITY; returns them.
fn crt_list_refused(r: &MapResult, text: &str) -> String {
    let found = at(r, line_of(text, "crt-list"));
    assert!(!found.is_empty(), "nothing reported:\n{}", r.toml);
    assert!(found.iter().all(|u| u.is_security()), "{found:#?}");
    assert!(!r.toml.contains("127.0.0.1:2"), "{}", r.toml);
    assert_eq!(r.config.listeners.len(), 1, "{}", r.toml);
    let reasons: Vec<&str> = found.iter().map(|u| u.reason.as_str()).collect();
    reasons.join("\n")
}

/// Regression: an option of a `crt-list` line, a client certificate check among them, is
/// lost and the import reports itself complete.
#[test]
fn crt_list_options_are_security_entries_naming_file_and_line() {
    for (options, names) in [
        ("[verify required]", "verify"),
        ("[verify optional ca-file ca.pem]", "verify"),
        ("[ca-file ca.pem]", "ca-file"),
        ("[crl-file list.pem]", "crl-file"),
        ("[ca-verify-file ca.pem]", "ca-verify-file"),
        ("[alpn h2 verify required]", "verify"),
        ("[alpn h2]", "alpn"),
        ("[ssl-min-ver TLSv1.3]", "ssl-min-ver"),
        ("[ssl-max-ver TLSv1.2]", "ssl-max-ver"),
        ("[no-alpn]", "no-alpn"),
        ("[ocsp-update on]", "ocsp-update"),
        ("[something-new]", "an option anvil does not know"),
    ] {
        for space in [" ", ""] {
            let list = format!("# one\na.pem\nb.pem{space}{options} b.example\n");
            let (_dir, text, r) = with_crt_list(Some(&list), "certs.crt-list");
            let why = crt_list_refused(&r, &text);
            assert!(why.contains("certs.crt-list line 3"), "{why}");
            assert!(why.contains(names), "{names}: {why}");
        }
    }
}

/// Regression: a list anvil cannot read or cannot parse is taken for one with no options.
#[test]
fn crt_list_unread_or_malformed_is_a_security_entry() {
    let large = "#\n".repeat(3 * 1024 * 1024);
    for (list, named) in [
        (None, "certs.crt-list"),
        (None, "/etc/haproxy/certs.crt-list"),
        (Some(large.as_str()), "certs.crt-list"),
        (Some("a.pem [verify required\n"), "certs.crt-list"),
        (Some("a.pem verify required]\n"), "certs.crt-list"),
        (Some("a.pem [] [verify required]\n"), "certs.crt-list"),
        (Some("[verify required] a.pem\n"), "certs.crt-list"),
        (
            Some("a.pem b.example [alpn h2,http/1.1]\n"),
            "certs.crt-list",
        ),
        (Some("a.pem\0 [verify required]\n"), "certs.crt-list"),
    ] {
        let (_dir, text, r) = with_crt_list(list, named);
        let why = crt_list_refused(&r, &text);
        assert!(why.contains("crt-list"), "{why}");
    }
}

/// Regression: a list outside the config's directory is read, or taken for one with no
/// options.
#[test]
fn a_crt_list_outside_the_config_directory_is_not_read() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    let config = dir.path().join("config");
    std::fs::create_dir(&config).unwrap();
    std::fs::write(dir.path().join("outside.crt-list"), "a.pem\n").unwrap();
    let text = front(" bind 127.0.0.1:2 ssl crt-list ../outside.crt-list");
    let r = run_in(&config, &text);
    let why = reported(&r, &text, "crt-list").reason;
    assert!(why.contains("outside the config's directory"), "{why}");
    assert!(!r.toml.contains("127.0.0.1:2"), "{}", r.toml);
}

/// Regression: a list that holds nothing anvil does otherwise stops the import.
#[test]
fn crt_list_without_other_options_stays_a_note() {
    for list in [
        "# c [verify required]\n\n  a.pem\nb.pem []\n",
        "a.pem [alpn h2,http/1.1 ssl-min-ver TLSv1.2]\n",
    ] {
        let (_dir, _text, r) = with_crt_list(Some(list), "certs.crt-list");
        assert!(r.unsupported.is_empty(), "{list:?}: {:#?}", r.unsupported);
        assert_eq!(r.config.listeners.len(), 2, "{}", r.toml);
        compiled(&r);
    }
}

/// Regression: SNI filters, which say who gets which certificate and under strict-sni
/// who is served at all, are dropped and the import reports itself complete.
#[test]
fn crt_list_sni_filters_are_a_security_approximation() {
    for list in [
        "a.pem *.example.com !admin.example.com\n",
        "a.pem [alpn h2,http/1.1] www.example.com\n",
    ] {
        let (_dir, text, r) = with_crt_list(Some(list), "certs.crt-list");
        let u = approximate(&r, &text, "crt-list");
        assert!(u.is_security(), "{}", u.reason);
        assert!(u.reason.contains("certs.crt-list line 1"), "{}", u.reason);
        assert!(u.reason.contains("SNI filters"), "{}", u.reason);
        // The address is opened: no client check is lost.
        assert_eq!(r.config.listeners.len(), 2, "{}", r.toml);
        compiled(&r);
    }
}

/// Regression: only the first `crt-list` of a bind line is read, or the output of a
/// refused one loads without the INCOMPLETE line.
#[test]
fn every_crt_list_of_a_line_is_read_and_the_output_is_incomplete() {
    let dir = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    std::fs::write(dir.path().join("plain"), "a.pem\n").unwrap();
    std::fs::write(dir.path().join("checked"), "b.pem [verify required]\n").unwrap();
    let text = front(" bind 127.0.0.1:2 ssl crt-list plain crt-list checked");
    let r = run_in(dir.path(), &text);
    let why = reported(&r, &text, "crt-list").reason;
    assert!(why.contains("checked line 1"), "{why}");
    let out = tempfile::tempdir_in(env!("CARGO_TARGET_TMPDIR")).unwrap();
    write_output(&r, &out.path().join("out"), false).unwrap();
    let written = std::fs::read_to_string(out.path().join("out/anvil.toml")).unwrap();
    assert!(written.contains("\n# INCOMPLETE:"), "{written}");
}

#[test]
fn global_user_is_mapped_and_flagged_as_not_applied() {
    let text = format!(
        "global\n user example\n group example\n maxconn 5\n{}",
        front("")
    );
    let r = run(&text);
    assert_eq!(r.config.global.user.as_deref(), Some("example"));
    assert_eq!(r.config.global.limits.max_connections, Some(5));
    assert!(reported(&r, &text, "user example").is_security());
    reported(&r, &text, "group example");
}

#[test]
fn copied_map_and_list_files_match_anvil_format() {
    let (_, r) = fixture("maps.cfg");
    nothing_lost(&r);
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
    assert_eq!(
        data("internal.lst"),
        [
            "127.0.0.0/8",
            "2002:7f00::/24",
            "::7f00:0/104",
            "192.0.2.7/32",
            "2002:c000:207::/48",
            "::c000:207/128",
        ]
    );
    assert_eq!(data("parked.lst"), ["parked.example.test"]);
    assert_eq!(read("unsupported.txt"), r.report_text());
    // The written tree is marked INCOMPLETE (an APPROXIMATE entry), so loading refuses
    // it until the operator deletes that line; then it loads exactly as `anvil validate`
    // loads it.
    assert!(!r.unsupported.is_empty());
    let path = dir.path().join("anvil.toml");
    let errs = anvil_config::load(&path).unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(
        (errs[0].file.as_path(), errs[0].line),
        (path.as_path(), Some(2))
    );
    assert!(errs[0].message.contains("not fully translated"), "{errs:?}");
    let reviewed: String = read("anvil.toml")
        .lines()
        .filter(|l| !l.starts_with("# INCOMPLETE:"))
        .map(|l| format!("{l}\n"))
        .collect();
    std::fs::write(&path, reviewed).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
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
        " use_backend %[req.hdr(host),lower,map_beg(m.map)]",
        " use_backend %[req.hdr(host),lower,map_dom(m.map)]",
        " use_backend %[req.hdr(x-a),lower,map(m.map)]",
        " use_backend be_%[req.hdr(host)]",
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
    let found: Vec<_> = at(&r, line_of(&text, "use_backend"))
        .into_iter()
        .filter(|u| u.reason.contains("map file line"))
        .collect();
    // Lines 4 and 5 name no backend: HAProxy and anvil both use the default.
    assert_eq!(found.len(), 3, "{found:#?}");
    for n in [4, 5] {
        let wanted = format!("map file line {n} ");
        assert!(
            r.notes.iter().any(|x| x.text.contains(&wanted)),
            "{:?}",
            r.notes
        );
    }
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

/// Regression: a run without usable output leaves the earlier run's anvil.toml, which
/// then passes for current output; or the removal takes a file that is not ours.
#[test]
fn a_report_only_write_removes_only_its_own_earlier_config() {
    let good = run(&front(""));
    let bad = run("frontend f\n bind 127.0.0.1:1\n");
    assert!(bad.config.listeners.is_empty());
    for by_output in [false, true] {
        let out = tempfile::tempdir().unwrap();
        let config = out.path().join("anvil.toml");
        write_output(&good, out.path(), false).unwrap();
        let go = |dry| {
            if by_output {
                write_output(&bad, out.path(), dry).unwrap()
            } else {
                write_report(&bad, out.path(), dry).unwrap()
            }
        };
        assert_eq!(go(true).removed, Some(config.clone()));
        assert!(config.exists());
        assert_eq!(go(false).removed, Some(config.clone()));
        assert!(!config.exists());
        assert_eq!(go(false).removed, None);
    }

    // A file without the marker stays.
    let out = tempfile::tempdir().unwrap();
    let config = out.path().join("anvil.toml");
    std::fs::write(&config, "# hand written\n").unwrap();
    assert_eq!(write_report(&bad, out.path(), false).unwrap().removed, None);
    assert_eq!(
        std::fs::read_to_string(&config).unwrap(),
        "# hand written\n"
    );

    // A link stays, and so does what it points to, marker or not.
    let out = tempfile::tempdir().unwrap();
    let victim = out.path().join("victim");
    let config = out.path().join("anvil.toml");
    std::fs::write(&victim, &good.toml).unwrap();
    std::os::unix::fs::symlink(&victim, &config).unwrap();
    assert_eq!(write_report(&bad, out.path(), false).unwrap().removed, None);
    assert!(std::fs::symlink_metadata(&config).unwrap().is_symlink());
    assert_eq!(std::fs::read_to_string(&victim).unwrap(), good.toml);

    // The stale config goes even when the report cannot be written.
    let out = tempfile::tempdir().unwrap();
    let config = out.path().join("anvil.toml");
    std::fs::write(&config, &good.toml).unwrap();
    std::fs::write(out.path().join("unsupported.txt"), "mine\n").unwrap();
    let error = write_report(&bad, out.path(), false).unwrap_err();
    assert!(error.to_string().contains("was removed"), "{error}");
    assert!(!config.exists());

    // Nothing is touched in the input's own directory.
    let src = tempfile::tempdir().unwrap();
    let r = run_in(src.path(), "frontend f\n bind 127.0.0.1:1\n");
    let config = src.path().join("anvil.toml");
    std::fs::write(&config, &good.toml).unwrap();
    assert!(write_report(&r, src.path(), false).is_err());
    assert!(config.exists());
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
        "option httpchk GET /h HTTP/1.1\\r\\nX-Check:\\ {S}",
        "option httpchk GET /h HTTP/1.0\\nX-Check:\\ {S}",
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

/// Regression: the old way of adding check headers, after a CR or LF in the version,
/// showed their values whatever their names.
#[test]
fn headers_in_the_httpchk_version_are_redacted() {
    let text = backend(
        " option httpchk GET /h HTTP/1.1\\r\\nX-Check:\\ s3cr3tvalue\n \
         server a 192.0.2.10:80 check",
    );
    let r = run(&text);
    let u = reported(&r, &text, "option httpchk");
    assert!(!format!("{:?}", u.args).contains("s3cr3tvalue"));
    let shown = format!("{}{}", r.report_text(), r.note_lines().concat());
    assert!(!shown.contains("s3cr3tvalue"), "{shown}");
    assert!(shown.contains("HTTP/1.1<redacted>"), "{shown}");
}

/// Regression: a regex anvil refuses was quoted in the reason, so one compared with a
/// credential header printed the credential.
#[test]
fn refused_regexes_are_never_quoted() {
    const SECRET: &str = "s3cr3tvalue";
    // The line itself is shown, redacted where it compares a credential; the reason
    // never quotes the pattern.
    for (line, credential) in [
        (
            "acl tok req.fhdr(authorization) -m reg ^Bearer\\ {S}(x{1000}){1000}$\n \
             http-request deny if tok",
            true,
        ),
        (
            "http-request deny if { req.fhdr(x-api-key) -m reg ^{S}(y{1000}){1000}$ }",
            true,
        ),
        (
            "http-response replace-header Set-Cookie ^{S}(z{1000}){1000}$ x",
            true,
        ),
        (
            "http-request deny if { req.fhdr(x-plain) -m reg ^{S}(y{1000}){1000}$ }",
            false,
        ),
        (
            "http-request deny if { hdr(host) -m reg ^{S}(y{1000}){1000}$ }",
            false,
        ),
        (
            "http-request deny if { path_reg ^/{S}(y{1000}){1000}$ }",
            false,
        ),
    ] {
        let text = front(&format!(" {}", line.replace("{S}", SECRET)));
        let r = run(&text);
        assert!(!r.unsupported.is_empty(), "{line}");
        for u in &r.unsupported {
            assert!(!u.reason.contains(SECRET), "{line}: {}", u.reason);
        }
        if credential {
            let shown = format!(
                "{:?}{:?}{}{}",
                r.unsupported,
                r.notes,
                r.report_text(),
                r.note_lines().concat()
            );
            assert!(!shown.contains(SECRET), "{line}: {shown}");
        }
        assert!(
            r.unsupported.iter().any(|u| u
                .reason
                .contains("the regex compiles larger than anvil allows")),
            "{line}: {:#?}",
            r.unsupported
        );
    }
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
    // Line 2, right under the generated-by line: well inside the 10 lines loading checks
    // for the marker, whatever the notes below it say.
    let second = r.toml.lines().nth(1).unwrap();
    assert!(second.starts_with("# INCOMPLETE: "), "{}", r.toml);
    assert!(second.contains("unsupported.txt"), "{second}");
    assert!(
        second.contains(&format!("{} items", r.unsupported.len())),
        "{second}"
    );
    assert_eq!(
        r.toml.lines().filter(|l| l.contains("INCOMPLETE")).count(),
        1,
        "{}",
        r.toml
    );
    let (_, r) = fixture("chain.cfg");
    assert!(!r.toml.contains("INCOMPLETE"));
}

// Host fetch chains, host maps and lists, anonymous ACLs (importer idioms, Task 4).

/// A frontend with the default backend `app` (or `default`) and the backends `app`,
/// `other` and `third`; map and list files come from `dir`.
fn routed(dir: &Path, body: &str, default: Option<&str>) -> (String, MapResult) {
    let default = default.map_or(String::new(), |d| format!(" {d}\n"));
    let text = format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n{body}\n{default}\
         backend app\n server a 127.0.0.1:19001\nbackend other\n server b 127.0.0.1:19002\n\
         backend third\n server c 127.0.0.1:19003\n"
    );
    let r = run_in(dir, &text);
    (text, r)
}

fn files(entries: &[(&str, &str)]) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    for (name, text) in entries {
        std::fs::write(dir.path().join(name), text).unwrap();
    }
    dir
}

fn denied(o: Outcome) -> bool {
    matches!(o, Outcome::Deny { status } if status == 403)
}

fn get(p: &Policy, host: &str, path: &str) -> Outcome {
    decide(p, "GET", host, path, "192.0.2.1")
}

const HOST_NOTE: &str = "ignore a port and a trailing dot";
const CASE_NOTE: &str = "HAProxy compares this Host with letter case";
const CONVERTERS: &str = "anvil has no converters or occurrence numbers on a criterion";

#[test]
fn host_converter_chains_match_with_the_host_note() {
    for fetch in ["hdr(host)", "req.hdr(host)", "req.hdr(Host)"] {
        for chain in [
            ",lower",
            ",field(1,:)",
            ",lower,field(1,:)",
            ",field(1,:),lower",
        ] {
            for flag in ["", "-i "] {
                let body =
                    format!(" acl h {fetch}{chain} {flag}a.example.com\n use_backend other if h");
                let (text, r) = routed(Path::new("."), &body, Some("default_backend app"));
                let p = compiled(&r);
                let case = format!("{fetch}{chain} {flag}");
                assert_eq!(get(&p, "a.example.com", "/"), proxy("other"), "{case}");
                assert_eq!(get(&p, "A.Example.com:443", "/"), proxy("other"), "{case}");
                assert_eq!(get(&p, "b.example.com", "/"), proxy("app"), "{case}");
                let u = approximate(&r, &text, "use_backend other");
                assert!(u.reason.contains(HOST_NOTE), "{case}: {}", u.reason);
                // Without lower or -i HAProxy compares with case; anvil does not.
                let folds = chain.contains("lower") || !flag.is_empty();
                assert_eq!(u.reason.contains(CASE_NOTE), !folds, "{case}: {}", u.reason);
                assert!(at(&r, line_of(&text, "acl h")).is_empty(), "{case}");
            }
        }
    }
}

#[test]
fn other_converters_stay_refused_with_the_same_reason() {
    for acl in [
        "req.hdr(host),upper -i a.example.com",
        "req.hdr(host),lower,lower a.example.com",
        "req.hdr(host),field(2,:) a.example.com",
        "req.hdr(host),field(1,.) a.example.com",
        "req.hdr(x-a),lower a.example.com",
        "req.hdr(host,1),lower a.example.com",
        "path,lower /a",
    ] {
        let text = front(&format!(" acl a {acl}\n http-request deny if a"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{acl}: {}", r.toml);
        let u = reported(&r, &text, "acl a ");
        assert!(u.reason.contains(CONVERTERS), "{acl}: {}", u.reason);
        reported(&r, &text, "http-request deny");
    }
}

#[test]
fn a_host_list_without_case_folding_is_translated_with_the_host_note() {
    let dir = files(&[("hosts.lst", "a.example.com\nb.example.com\n")]);
    for acl in [
        "hdr(host) -f hosts.lst",
        "hdr(host) -i -f hosts.lst",
        "req.hdr(host),lower -f hosts.lst",
    ] {
        let body = format!(" acl h {acl}\n use_backend other if h");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        let p = compiled(&r);
        assert_eq!(get(&p, "a.example.com", "/"), proxy("other"), "{acl}");
        assert_eq!(get(&p, "B.example.com:8080", "/"), proxy("other"), "{acl}");
        assert_eq!(get(&p, "c.example.com", "/"), proxy("app"), "{acl}");
        assert!(rules_text(&r).contains("@hosts"), "{acl}: {}", r.toml);
        let u = approximate(&r, &text, "use_backend other");
        assert!(u.reason.contains(HOST_NOTE), "{acl}: {}", u.reason);
        let folds = acl.contains("-i") || acl.contains("lower");
        assert_eq!(u.reason.contains(CASE_NOTE), !folds, "{acl}: {}", u.reason);
    }
    // A plain value without -i: HAProxy compares with case, so this is noted.
    let (text, r) = routed(
        dir.path(),
        " acl h hdr(host) a.example.com\n http-request deny if h",
        Some("default_backend app"),
    );
    let p = compiled(&r);
    assert!(denied(get(&p, "A.example.com", "/")));
    let u = approximate(&r, &text, "http-request deny");
    assert!(u.reason.contains(CASE_NOTE), "{}", u.reason);
    // anvil denies more, which is not a security difference for a deny.
    assert!(!u.is_security(), "{}", u.reason);
    // An upper-case pattern behind `lower` never matches in HAProxy; anvil matches it.
    let (text, r) = routed(
        dir.path(),
        " acl h hdr(host),lower A.example.com\n use_backend other if h",
        Some("default_backend app"),
    );
    let u = approximate(&r, &text, "use_backend other");
    assert!(u.reason.contains(CASE_NOTE), "{}", u.reason);
}

/// The map of the exact-map tests: values are backends.
const EXACT_MAP: &str = "a.example.com third\nb.example.com other\n";

#[test]
fn an_exact_host_map_lookup_found_routes_by_host() {
    let dir = files(&[("m.map", EXACT_MAP)]);
    for chain in ["req.hdr(host),lower", "hdr(host),lower,field(1,:)"] {
        let body = format!(" acl known {chain},map(m.map) -m found\n use_backend third if known");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        let p = compiled(&r);
        assert_eq!(get(&p, "a.example.com", "/"), proxy("third"), "{chain}");
        assert_eq!(get(&p, "A.Example.com:443", "/"), proxy("third"), "{chain}");
        assert_eq!(get(&p, "b.example.com", "/"), proxy("third"), "{chain}");
        assert_eq!(get(&p, "c.example.com", "/"), proxy("app"), "{chain}");
        let u = approximate(&r, &text, "use_backend third");
        assert!(u.reason.contains(HOST_NOTE), "{chain}: {}", u.reason);
        assert!(at(&r, line_of(&text, "acl known")).is_empty(), "{chain}");
    }
    // Only `-m found`, without a default, is a matcher anvil has.
    for acl in [
        "req.hdr(host),lower,map(m.map) third",
        "req.hdr(host),lower,map(m.map) -m str third",
        "req.hdr(host),lower,map(m.map,app) -m found",
        "req.hdr(host),lower,map_beg(m.map) -m found",
    ] {
        let body = format!(" acl known {acl}\n use_backend third if known");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        reported(&r, &text, "acl known");
        assert!(!rules_text(&r).contains("third"), "{acl}: {}", r.toml);
    }
}

#[test]
fn a_dynamic_exact_map_routes_by_host() {
    let dir = files(&[("m.map", EXACT_MAP)]);
    for chain in [
        "req.hdr(host),lower",
        "hdr(host),lower",
        "req.hdr(host),field(1,:),lower",
        "req.hdr(host),lower,field(1,:)",
        "req.hdr(host),field(1,:)",
    ] {
        for map in ["map", "map_str"] {
            let body = format!(" use_backend %[{chain},{map}(m.map)]");
            let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
            let p = compiled(&r);
            let case = format!("{chain},{map}");
            assert_eq!(
                get(&p, "a.example.com", "/"),
                proxy("third"),
                "{case}: {}",
                r.toml
            );
            assert_eq!(get(&p, "A.Example.com:443", "/"), proxy("third"), "{case}");
            assert_eq!(get(&p, "b.example.com", "/"), proxy("other"), "{case}");
            assert_eq!(get(&p, "c.example.com", "/"), proxy("app"), "{case}");
            reported(&r, &text, "use_backend");
        }
    }
}

#[test]
fn a_dynamic_map_host_note_says_what_haproxy_keeps() {
    let dir = files(&[("m.map", EXACT_MAP)]);
    for (chain, port, case) in [
        ("req.hdr(host),lower", true, false),
        ("req.hdr(host),lower,field(1,:)", false, false),
        ("req.hdr(host),field(1,:)", false, true),
    ] {
        let body = format!(" use_backend %[{chain},map(m.map)]");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        let notes: Vec<_> = at(&r, line_of(&text, "use_backend"))
            .into_iter()
            .map(|u| u.reason.clone())
            .collect();
        let all = notes.join("\n");
        assert!(
            notes
                .iter()
                .all(|n| n.starts_with("SECURITY: APPROXIMATE: ")),
            "{all}"
        );
        let ported = "looked up with the Host without its port or trailing dot, which \
                      HAProxy keeps";
        let dotted = "looked up with the Host without its trailing dot, which HAProxy keeps";
        assert_eq!(all.contains(ported), port, "{chain}: {all}");
        assert_eq!(all.contains(dotted), !port, "{chain}: {all}");
        assert_eq!(all.contains(CASE_NOTE), case, "{chain}: {all}");
    }
}

/// Suffix map: keys with a leading dot, as HAProxy's byte suffix reads them.
const SUFFIX_MAP: &str = ".example.net third\n.other.example.com other\n";

#[test]
fn a_suffix_map_with_dotted_keys_routes_exactly_like_haproxy() {
    let dir = files(&[("s.map", SUFFIX_MAP)]);
    let dynamic = " use_backend %[req.hdr(host),lower,map_end(s.map)]";
    let found =
        " acl known req.hdr(host),lower,map_end(s.map) -m found\n use_backend third if known";
    for body in [dynamic, found] {
        let (text, r) = routed(dir.path(), body, Some("default_backend app"));
        let p = compiled(&r);
        assert_eq!(
            get(&p, "x.y.example.net", "/"),
            proxy("third"),
            "{body}: {}",
            r.toml
        );
        assert_eq!(get(&p, "X.Example.NET:443", "/"), proxy("third"), "{body}");
        // HAProxy's ".example.net" is not a byte suffix of "example.net"; anvil's
        // subdomain-only key does not match it either.
        assert_eq!(get(&p, "example.net", "/"), proxy("app"), "{body}");
        assert_eq!(get(&p, "badexample.net", "/"), proxy("app"), "{body}");
        let u = approximate(&r, &text, "use_backend");
        assert!(!u.reason.contains("byte suffix"), "{body}: {}", u.reason);
    }
    let (_, r) = routed(dir.path(), dynamic, Some("default_backend app"));
    let p = compiled(&r);
    assert_eq!(get(&p, "a.other.example.com", "/"), proxy("other"));
    assert_eq!(get(&p, "other.example.com", "/"), proxy("app"));
}

#[test]
fn suffix_map_keys_without_a_dot_are_approximate_and_named() {
    let keys = [
        "k1.example.com",
        "k2.example.com",
        "k3.example.com",
        "k4.example.com",
        "k5.example.com",
        "k6.example.com",
        "k7.example.com",
    ];
    let map: String = keys.iter().map(|k| format!("{k} third\n")).collect();
    let dir = files(&[("s.map", &map), ("one.map", "example.com third\n")]);
    for body in [
        " use_backend %[req.hdr(host),lower,map_end(s.map)]",
        " acl known req.hdr(host),lower,map_end(s.map) -m found\n use_backend third if known",
    ] {
        let (text, r) = routed(dir.path(), body, Some("default_backend app"));
        let p = compiled(&r);
        assert_eq!(get(&p, "k1.example.com", "/"), proxy("third"), "{body}");
        assert_eq!(get(&p, "a.k7.example.com", "/"), proxy("third"), "{body}");
        // HAProxy also matches "xk1.example.com"; anvil's suffix is whole labels.
        assert_eq!(get(&p, "xk1.example.com", "/"), proxy("app"), "{body}");
        let notes: Vec<_> = at(&r, line_of(&text, "use_backend"))
            .into_iter()
            .filter(|u| u.reason.contains("byte suffix"))
            .collect();
        assert_eq!(notes.len(), 1, "{body}: {:#?}", r.unsupported);
        let how = &notes[0].reason;
        assert!(how.starts_with("SECURITY: APPROXIMATE: "), "{how}");
        for k in &keys[..5] {
            assert!(how.contains(k), "{how}");
        }
        assert!(!how.contains(keys[5]) && !how.contains(keys[6]), "{how}");
        assert!(how.contains("and 2 more"), "{how}");
    }
    // One key: named, with nothing more.
    let (text, r) = routed(
        dir.path(),
        " acl known req.hdr(host),lower,map_end(one.map) -m found\n http-request deny if !known",
        Some("default_backend app"),
    );
    let u = approximate(&r, &text, "http-request deny");
    assert!(
        u.reason.contains("byte suffix") && u.reason.contains("example.com"),
        "{}",
        u.reason
    );
    assert!(!u.reason.contains("more"), "{}", u.reason);
    // Under a negation the deny refuses more in anvil (it matches fewer hosts): no
    // SECURITY for that, but the Host note under `!` is.
    assert!(u.is_security(), "{}", u.reason);
}

#[test]
fn a_suffix_key_after_one_it_ends_with_is_left_out() {
    // HAProxy's map_end takes the first key in file order; anvil's the longest.
    let dir = files(&[("s.map", ".example.net third\n.a.example.net other\n")]);
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(s.map)]",
        Some("default_backend app"),
    );
    let p = compiled(&r);
    assert_eq!(
        get(&p, "x.a.example.net", "/"),
        proxy("third"),
        "{}",
        r.toml
    );
    let line = line_of(&text, "use_backend");
    assert!(
        at(&r, line)
            .iter()
            .any(|u| u.reason.contains("map file line 2")
                && u.reason
                    .contains("an earlier key is a suffix of it, so HAProxy never uses it")),
        "{:#?}",
        r.unsupported
    );
    // The other order keeps both, and the longer key wins in both servers.
    let dir = files(&[("s.map", ".a.example.net other\n.example.net third\n")]);
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(s.map)]",
        Some("default_backend app"),
    );
    let p = compiled(&r);
    assert_eq!(get(&p, "x.a.example.net", "/"), proxy("other"));
    assert_eq!(get(&p, "x.example.net", "/"), proxy("third"));
    assert!(
        !at(&r, line_of(&text, "use_backend"))
            .iter()
            .any(|u| u.reason.contains("map file"))
    );
}

#[test]
fn a_lost_suffix_key_answers_503_only_where_haproxy_uses_it() {
    // HAProxy sends x.a.example.net to the first key, which anvil keeps; only the rest
    // of example.net reaches the lost backend.
    let dir = files(&[("s.map", ".a.example.net third\n.example.net gone\n")]);
    let (text, _) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(s.map)]",
        Some("default_backend app"),
    );
    // `gone` is a backend HAProxy has and the output lacks.
    let text = format!("{text}backend gone\n server g 127.0.0.1:19004 weight 10\n");
    let r = run_in(dir.path(), &text);
    let p = compiled(&r);
    assert_eq!(
        get(&p, "x.a.example.net", "/"),
        proxy("third"),
        "{}",
        r.toml
    );
    assert!(is_503(get(&p, "x.example.net", "/")), "{}", r.toml);
    assert_eq!(get(&p, "example.com", "/"), proxy("app"));
    answers_503(&r, &text, "use_backend");
}

#[test]
fn a_found_suffix_lookup_is_bounded() {
    let map = |n: usize| -> String {
        (0..n)
            .map(|i| format!(".h{i}.example.com third\n"))
            .collect()
    };
    let dir = files(&[("at.map", &map(1024)), ("over.map", &map(1025))]);
    let acl = |f: &str| {
        format!(" acl known req.hdr(host),lower,map_end({f}) -m found\n use_backend third if known")
    };
    let (_, r) = routed(dir.path(), &acl("at.map"), Some("default_backend app"));
    let p = compiled(&r);
    assert_eq!(get(&p, "x.h1023.example.com", "/"), proxy("third"));
    let (text, r) = routed(dir.path(), &acl("over.map"), Some("default_backend app"));
    let u = reported(&r, &text, "acl known");
    assert!(u.reason.contains("1024"), "{}", u.reason);
    assert!(!rules_text(&r).contains("third"), "{}", r.toml);
}

#[test]
fn a_dynamic_use_backend_that_is_not_last_sends_a_miss_to_the_default() {
    let dir = files(&[("m.map", EXACT_MAP)]);
    let later = "\n use_backend other if { path_beg /x }";
    // default_backend, then the map's own default.
    for (map, miss) in [("m.map", "app"), ("m.map,third", "third")] {
        let body = format!(" use_backend %[req.hdr(host),lower,map({map})]{later}");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        let p = compiled(&r);
        assert_eq!(
            get(&p, "a.example.com", "/x"),
            proxy("third"),
            "{map}: {}",
            r.toml
        );
        assert_eq!(
            get(&p, "c.example.com", "/x"),
            proxy(miss),
            "{map}: {}",
            r.toml
        );
        assert_eq!(get(&p, "c.example.com", "/"), proxy(miss), "{map}");
        // The later line can never be reached, here or in HAProxy.
        let later = line_of(&text, "use_backend other");
        assert!(r.notes.iter().any(|n| n.line == later), "{:?}", r.notes);
    }
    // No default backend at all: HAProxy answers 503, and so does anvil.
    let body = format!(" use_backend %[req.hdr(host),lower,map(m.map)]{later}");
    let (text, r) = routed(dir.path(), &body, None);
    let p = compiled(&r);
    assert!(is_503(get(&p, "c.example.com", "/x")), "{}", r.toml);
    assert_eq!(get(&p, "b.example.com", "/x"), proxy("other"));
    let line = line_of(&text, "use_backend %");
    assert!(
        at(&r, line).iter().all(|u| u.is_approximate()),
        "{:#?}",
        r.unsupported
    );
    // A default backend that is lost: the miss is answered 503, and that is reported.
    let (text, r) = routed(dir.path(), &body, Some("default_backend gone"));
    let p = compiled(&r);
    assert!(is_503(get(&p, "c.example.com", "/x")), "{}", r.toml);
    answers_503(&r, &text, "use_backend %");
    let line = line_of(&text, "use_backend %");
    let missed = "a lookup that finds no backend goes to the default backend, which is not \
                  translated; those requests are answered 503";
    assert!(
        at(&r, line).iter().any(|u| u.reason.contains(missed)),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn a_guarded_dynamic_use_backend_routes_like_haproxy() {
    let dir = files(&[("m.map", EXACT_MAP)]);
    let body = " acl is_app hdr(host),lower,map(m.map) -m found\n \
                use_backend %[hdr(host),lower,map(m.map)] if is_app\n \
                use_backend other if { path_beg /x }";
    let (_, r) = routed(dir.path(), body, Some("default_backend app"));
    let p = compiled(&r);
    // Hit; miss; miss on /x.
    assert_eq!(get(&p, "a.example.com", "/x"), proxy("third"), "{}", r.toml);
    assert_eq!(get(&p, "c.example.com", "/"), proxy("app"));
    assert_eq!(get(&p, "c.example.com", "/x"), proxy("other"));
}

#[test]
fn anonymous_acls_compile_like_named_ones() {
    let body = " http-request deny if !{ path_beg /m/ }";
    let (_, r) = routed(Path::new("."), body, Some("default_backend app"));
    let p = compiled(&r);
    assert!(denied(get(&p, "a.example.com", "/x")));
    assert_eq!(get(&p, "a.example.com", "/m/a"), proxy("app"));
    // In a use_backend, with a named ACL, ORed.
    let body =
        " acl api path_beg /api/\n use_backend other if api || { hdr(host) -i b.example.com }";
    let (_, r) = routed(Path::new("."), body, Some("default_backend app"));
    let p = compiled(&r);
    assert_eq!(get(&p, "a.example.com", "/api/1"), proxy("other"));
    assert_eq!(get(&p, "b.example.com", "/"), proxy("other"));
    assert_eq!(get(&p, "a.example.com", "/"), proxy("app"));
    // What a named ACL line cannot translate, an anonymous one cannot either, and the
    // rule says why.
    for (cond, why) in [
        ("{ path_beg -i /m//x }", "would not compare as written"),
        ("{ req.hdr(host),upper -i a }", CONVERTERS),
        ("{ path_beg /m/", "}"),
        ("{path_beg /m/ }", "separate words"),
        ("!{path_beg /m/ }", "separate words"),
    ] {
        let text = front(&format!(" http-request deny if {cond}"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{cond}: {}", r.toml);
        let u = reported(&r, &text, "http-request deny");
        assert!(u.reason.contains(why), "{cond}: {}", u.reason);
        assert!(u.is_security(), "{cond}");
    }
}

#[test]
fn hdr_end_host_is_a_label_suffix_noted() {
    for (value, byte) in [("example.com", true), (".example.com", false)] {
        let body = format!(" acl h hdr_end(host) -i {value}\n use_backend other if h");
        let (text, r) = routed(Path::new("."), &body, Some("default_backend app"));
        let p = compiled(&r);
        assert_eq!(
            get(&p, "a.example.com", "/"),
            proxy("other"),
            "{value}: {}",
            r.toml
        );
        assert_eq!(get(&p, "badexample.com", "/"), proxy("app"), "{value}");
        assert_eq!(
            get(&p, "example.com", "/"),
            proxy(if byte { "other" } else { "app" })
        );
        let u = approximate(&r, &text, "use_backend other");
        assert!(u.reason.contains(HOST_NOTE), "{}", u.reason);
        let named = "HAProxy matches a byte suffix and anvil whole labels, so anvil does not \
                     match a host that only ends in the same letters as example.com";
        assert_eq!(u.reason.contains(named), byte, "{value}: {}", u.reason);
    }
    // anvil holds no suffix list.
    let text = front(" acl h hdr_end(host) -i -f hosts.lst\n http-request deny if h");
    reported(&run(&text), &text, "acl h");
}

const H2_NOTE: &str = "anvil reads the Host header as sent";

#[test]
fn a_host_regex_reads_the_host_header() {
    let body = " acl h hdr(host) -m reg -i ^a\\.example\\.com(:\\d+)?$\n use_backend other if h";
    let (text, r) = routed(Path::new("."), body, Some("default_backend app"));
    assert!(
        rules_text(&r).contains("(?i)^a\\\\.example\\\\.com"),
        "{}",
        r.toml
    );
    let p = compiled(&r);
    let go = |host: &'static str| decide_with(&p, "GET", host, "/", "192.0.2.1", &[("host", host)]);
    assert_eq!(go("A.Example.com:443"), proxy("other"));
    assert_eq!(go("a.example.com"), proxy("other"));
    assert_eq!(go("b.example.com"), proxy("app"));
    let u = approximate(&r, &text, "use_backend other");
    assert!(u.reason.contains(H2_NOTE), "{}", u.reason);
    // Only what Rust's engine reads as PCRE does, with simple escapes, for now.
    for re in [
        "^a\\bb", "(?=a)", "a(", "\\Qa\\E", "a\\1", "[a&&b]", "(?R)", "x{,3}",
    ] {
        let text = front(&format!(
            " acl h hdr(host) -m reg {re}\n http-request deny if h"
        ));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{re}: {}", r.toml);
        reported(&r, &text, "acl h");
    }
}

// Review fixes, round 1.

#[test]
fn possessive_and_non_ascii_regexes_are_refused() {
    // PCRE reads `++` as possessive: `[a-z.]++` eats the whole host and never matches.
    // Rust reads it as a repetition of a repetition, which matches.
    let text = "defaults\n mode http\nfrontend fe\n bind 127.0.0.1:18080\n \
                http-request deny unless { hdr(host) -m reg ^[a-z.]++\\.ok\\.com$ }\n \
                default_backend web\nbackend web\n server s1 127.0.0.1:19001\n";
    let r = run(text);
    assert_eq!(rule_count(&r), 0, "{}", r.toml);
    let u = reported(&r, text, "http-request deny");
    assert!(u.is_security(), "{}", u.reason);
    for re in ["a++", "a*+", "a?+", "a{2}+", "^(a)++$", "caf\u{e9}"] {
        let text = front(&format!(
            " acl h hdr(host) -m reg {re}\n http-request deny if h"
        ));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{re}: {}", r.toml);
        reported(&r, &text, "acl h");
    }
    // A lazy quantifier is read alike.
    let text = front(" acl h hdr(host) -m reg ^a+?\\.example\\.com$\n http-request deny if h");
    assert_eq!(rule_count(&run(&text)), 1);
}

#[test]
fn the_host_regex_note_assumes_pcre() {
    let body = " acl h hdr(host) -m reg ^a\\.example\\.com$\n use_backend other if h";
    let (text, r) = routed(Path::new("."), body, Some("default_backend app"));
    let u = approximate(&r, &text, "use_backend other");
    assert!(
        u.reason
            .contains("assumes HAProxy built with PCRE or PCRE2"),
        "{}",
        u.reason
    );
}

#[test]
fn a_folded_regex_is_held_to_anvils_length_limit() {
    for (fold, len, ok) in [
        ("-i ", 1020, true),
        ("-i ", 1021, false),
        ("", 1024, true),
        ("", 1025, false),
    ] {
        let re = format!("^{}", "a".repeat(len - 1));
        let text = front(&format!(
            " acl h hdr(host) -m reg {fold}{re}\n http-request deny if h"
        ));
        let r = run(&text);
        compiled(&r);
        assert_eq!(rule_count(&r), usize::from(ok), "{fold}{len}");
        if !ok {
            reported(&r, &text, "acl h");
        }
    }
}

#[test]
fn a_map_end_line_without_one_backend_still_shadows_later_keys() {
    // HAProxy matches line 1 first; its value names no backend, so the default is used.
    for first in [".example.com", ".example.com other extra"] {
        let dir = files(&[("hosts.map", &format!("{first}\n.a.example.com other\n"))]);
        let (text, r) = routed(
            dir.path(),
            " use_backend %[req.hdr(host),lower,map_end(hosts.map)]",
            Some("default_backend app"),
        );
        let p = compiled(&r);
        assert_eq!(
            get(&p, "x.a.example.com", "/"),
            proxy("app"),
            "{first}: {}",
            r.toml
        );
        assert_eq!(get(&p, "y.example.com", "/"), proxy("app"), "{first}");
        let line = line_of(&text, "use_backend");
        let all: Vec<_> = at(&r, line).into_iter().map(|u| u.reason.clone()).collect();
        assert!(
            all.iter()
                .any(|u| u.contains("map file line 2") && u.contains("suffix of it")),
            "{first}: {all:#?}"
        );
        assert!(
            !all.iter().any(|u| u.contains("map file line 1")),
            "{first}: {all:#?}"
        );
        assert!(
            r.notes
                .iter()
                .any(|n| n.line == line && n.text.contains("map file line 1")),
            "{first}: {:?}",
            r.notes
        );
    }
}

#[test]
fn field_cut_ipv6_hosts_are_refused() {
    let dir = files(&[
        ("v6.lst", "[::1]\n"),
        ("v6.map", "[::1] other\nb.example.com third\n"),
    ]);
    for acl in [
        "hdr(host),field(1,:),lower -i [::1]",
        "hdr(host),field(1,:) -f v6.lst",
        "hdr(host),lower,field(1,:),map(v6.map) -m found",
    ] {
        let text = front(&format!(" acl v6 {acl}\n http-request deny if !v6"));
        let r = run_in(dir.path(), &text);
        assert_eq!(rule_count(&r), 0, "{acl}: {}", r.toml);
        let u = reported(&r, &text, "acl v6");
        assert!(u.reason.contains("IPv6"), "{acl}: {}", u.reason);
    }
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),field(1,:),lower,map(v6.map)]",
        Some("default_backend app"),
    );
    let p = compiled(&r);
    assert_eq!(get(&p, "[::1]:8080", "/"), proxy("app"), "{}", r.toml);
    assert_eq!(get(&p, "b.example.com", "/"), proxy("third"));
    let line = line_of(&text, "use_backend");
    assert!(
        at(&r, line)
            .iter()
            .any(|u| u.reason.contains("map file line 1") && u.reason.contains("IPv6")),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn a_dynamic_byte_suffix_note_says_another_backend() {
    let dir = files(&[("s.map", "a.example.com other\n.example.com third\n")]);
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(s.map)]",
        Some("default_backend app"),
    );
    let notes: Vec<_> = at(&r, line_of(&text, "use_backend"))
        .into_iter()
        .filter(|u| u.reason.contains("byte suffix"))
        .collect();
    assert_eq!(notes.len(), 1, "{:#?}", r.unsupported);
    let how = &notes[0].reason;
    assert!(how.starts_with("SECURITY: APPROXIMATE: "), "{how}");
    assert!(
        how.contains("anvil may send such a host to the backend of another key, or to the default"),
        "{how}"
    );
    assert!(how.contains("a.example.com"), "{how}");
}

#[test]
fn a_map_value_naming_no_backend_goes_to_the_default() {
    let dir = files(&[(
        "m.map",
        "a.example.com nowhere\nb.example.com public\nc.example.com ok\n",
    )]);
    let text = losing(" use_backend %[req.hdr(host),lower,map(m.map)]");
    let r = run_in(dir.path(), &text);
    let p = compiled(&r);
    // As in HAProxy: a name that is no backend sends the request to default_backend.
    assert_eq!(at_host(&p, "a.example.com"), proxy("admin"), "{}", r.toml);
    assert_eq!(at_host(&p, "c.example.com"), proxy("ok"));
    // A backend HAProxy has and the output lacks: 503, naming where HAProxy sends it.
    assert!(is_503(at_host(&p, "b.example.com")), "{}", r.toml);
    let line = line_of(&text, "use_backend");
    let lost: Vec<_> = at(&r, line)
        .into_iter()
        .filter(|u| !u.is_approximate())
        .collect();
    assert_eq!(lost.len(), 1, "{:#?}", r.unsupported);
    assert!(
        lost[0].reason.contains("map file line 2"),
        "{}",
        lost[0].reason
    );
    assert!(
        lost[0].reason.contains("HAProxy sends these to public"),
        "{}",
        lost[0].reason
    );
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text.contains("map file line 1"))
    );
    // The map's own default: no backend, then a lost one.
    let text = losing(" use_backend %[req.hdr(host),lower,map(m.map,nowhere)]");
    let r = run_in(dir.path(), &text);
    let p = compiled(&r);
    assert_eq!(at_host(&p, "d.example.com"), proxy("admin"), "{}", r.toml);
    assert_eq!(at_host(&p, "c.example.com"), proxy("ok"));
    let text = losing(" use_backend %[req.hdr(host),lower,map(m.map,public)]");
    let r = run_in(dir.path(), &text);
    let p = compiled(&r);
    assert!(is_503(at_host(&p, "d.example.com")), "{}", r.toml);
    assert_eq!(at_host(&p, "c.example.com"), proxy("ok"));
    assert_eq!(at_host(&p, "a.example.com"), proxy("admin"));
    let line = line_of(&text, "use_backend");
    assert!(
        at(&r, line).iter().any(|u| !u.is_approximate()
            && u.reason.contains("default")
            && u.reason.contains("HAProxy sends these to public")),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn a_map_default_ignores_entries_haproxy_never_uses() {
    let dir = files(&[
        ("m.map", "a.example.com other\na.example.com app\n"),
        ("s.map", ".example.com other\n.a.example.com app\n"),
    ]);
    for (lookup, hit) in [
        ("map(m.map,third)", "a.example.com"),
        ("map_end(s.map,third)", "x.a.example.com"),
    ] {
        let body = format!(" use_backend %[req.hdr(host),lower,{lookup}]");
        let (_, r) = routed(dir.path(), &body, Some("default_backend app"));
        assert!(r.toml.contains("from_map"), "{lookup}: {}", r.toml);
        let p = compiled(&r);
        assert_eq!(get(&p, hit, "/"), proxy("other"), "{lookup}: {}", r.toml);
        assert_eq!(get(&p, "c.example.net", "/"), proxy("third"), "{lookup}");
    }
}

#[test]
fn a_large_suffix_map_is_read() {
    let map: String = (0..60_000)
        .map(|i| format!(".h{i}.example.com third\n"))
        .collect();
    let dir = files(&[("big.map", &map)]);
    let (_, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(big.map)]",
        Some("default_backend app"),
    );
    let p = compiled(&r);
    assert_eq!(get(&p, "x.h59999.example.com", "/"), proxy("third"));
    assert_eq!(get(&p, "x.example.com", "/"), proxy("app"));
}

#[test]
fn map_lines_split_on_space_and_tab_only() {
    let dir = files(&[
        ("tab.map", "b.example.com\tthird\n"),
        ("vt.map", "a.example.com\u{b}other\nb.example.com third\n"),
        ("nb.map", "a.example.com\u{a0}other\n"),
        ("ff.map", "a.example.com third\u{c}\n"),
    ]);
    let (_, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map(tab.map)]",
        Some("default_backend app"),
    );
    assert_eq!(
        get(&compiled(&r), "b.example.com", "/"),
        proxy("third"),
        "{}",
        r.toml
    );
    for file in ["vt.map", "nb.map", "ff.map"] {
        let body = format!(" use_backend %[req.hdr(host),lower,map({file})]");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        assert!(!r.toml.contains("from_map"), "{file}: {}", r.toml);
        let u = reported(&r, &text, "use_backend");
        assert!(u.reason.contains("space or tab"), "{file}: {}", u.reason);
        let body =
            format!(" acl k req.hdr(host),lower,map({file}) -m found\n use_backend third if k");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        let u = reported(&r, &text, "acl k");
        assert!(u.reason.contains("space or tab"), "{file}: {}", u.reason);
    }
}

#[test]
fn a_host_map_without_lower_is_case_noted() {
    let dir = files(&[("m.map", EXACT_MAP)]);
    let (text, r) = routed(
        dir.path(),
        " acl k hdr(host),map(m.map) -m found\n use_backend third if k",
        Some("default_backend app"),
    );
    let p = compiled(&r);
    assert_eq!(get(&p, "b.example.com", "/"), proxy("third"), "{}", r.toml);
    let u = approximate(&r, &text, "use_backend third");
    assert!(u.reason.contains(CASE_NOTE), "{}", u.reason);
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),map(m.map)]",
        Some("default_backend app"),
    );
    let p = compiled(&r);
    assert_eq!(get(&p, "b.example.com", "/"), proxy("other"), "{}", r.toml);
    let u = approximate(&r, &text, "use_backend");
    assert!(u.reason.contains(CASE_NOTE), "{}", u.reason);
}

// Review fixes, round 2.

#[test]
fn map_and_list_lines_with_control_characters_are_refused() {
    // HAProxy reads a line as a C string: the key or value stops at the NUL.
    let dir = files(&[
        ("nul.map", "a.example.com other\0x\nb.example.com third\n"),
        ("nul.lst", "a.example.com\0x\n"),
        ("bell.map", "a.example.com oth\u{7}er\n"),
    ]);
    for file in ["nul.map", "bell.map"] {
        let body = format!(" use_backend %[req.hdr(host),lower,map({file})]");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        assert!(!r.toml.contains("from_map"), "{file}: {}", r.toml);
        let u = reported(&r, &text, "use_backend");
        assert!(
            u.reason.contains("control character"),
            "{file}: {}",
            u.reason
        );
        let body =
            format!(" acl k req.hdr(host),lower,map({file}) -m found\n use_backend third if k");
        let (text, r) = routed(dir.path(), &body, Some("default_backend app"));
        let u = reported(&r, &text, "acl k");
        assert!(
            u.reason.contains("control character"),
            "{file}: {}",
            u.reason
        );
    }
    let text = front(" acl k hdr(host),lower -f nul.lst\n http-request deny unless k");
    let r = run_in(dir.path(), &text);
    assert_eq!(rule_count(&r), 0, "{}", r.toml);
    let u = reported(&r, &text, "acl k");
    assert!(u.reason.contains("control character"), "{}", u.reason);
}

#[test]
fn map_and_list_lines_longer_than_haproxys_buffer_are_refused() {
    // HAProxy reads at most 16383 bytes of a line at a time; the rest is a new line.
    let comment = |n: usize| format!("#{}\n", "x".repeat(n - 1));
    let dir = files(&[
        (
            "at.map",
            &format!("{}b.example.com third\n", comment(16383)),
        ),
        (
            "over.map",
            &format!("{}b.example.com third\n", comment(16384)),
        ),
        ("at.lst", &format!("{}b.example.com\n", comment(16383))),
        ("over.lst", &format!("{}b.example.com\n", comment(16384))),
    ]);
    let (_, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map(at.map)]",
        Some("default_backend app"),
    );
    assert_eq!(
        get(&compiled(&r), "b.example.com", "/"),
        proxy("third"),
        "{}",
        r.toml
    );
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map(over.map)]",
        Some("default_backend app"),
    );
    let u = reported(&r, &text, "use_backend");
    assert!(u.reason.contains("16383"), "{}", u.reason);
    assert!(
        u.reason.contains("default tune.bufsize (16384)"),
        "{}",
        u.reason
    );
    let text = front(" acl k hdr(host),lower -f at.lst\n http-request deny unless k");
    assert_eq!(rule_count(&run_in(dir.path(), &text)), 1);
    let text = front(" acl k hdr(host),lower -f over.lst\n http-request deny unless k");
    let r = run_in(dir.path(), &text);
    assert_eq!(rule_count(&r), 0, "{}", r.toml);
    let u = reported(&r, &text, "acl k");
    assert!(u.reason.contains("16383"), "{}", u.reason);
}

#[test]
fn a_bracket_key_cut_by_field_is_one_anvil_cannot_hold() {
    // field(1,:) cuts every bracketed IPv6 Host to `[`, which this key matches.
    let dir = files(&[("v.map", "[ other\nb.example.com third\n")]);
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),field(1,:),lower,map(v.map)]",
        Some("default_backend app"),
    );
    let line = line_of(&text, "use_backend");
    let entries: Vec<_> = at(&r, line)
        .into_iter()
        .filter(|u| u.reason.contains("map file line 1"))
        .collect();
    assert_eq!(entries.len(), 1, "{:#?}", r.unsupported);
    assert!(
        !entries[0].reason.contains("never uses"),
        "{}",
        entries[0].reason
    );
    assert!(entries[0].reason.contains("IPv6"), "{}", entries[0].reason);
    // With a map default, anvil would give those hosts the default.
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),field(1,:),lower,map(v.map,third)]",
        Some("default_backend app"),
    );
    assert!(!r.toml.contains("from_map"), "{}", r.toml);
    reported(&r, &text, "use_backend");
}

#[test]
fn very_long_map_keys_are_read_quickly() {
    // Keys as long as HAProxy reads a line, after another key, so every suffix of each
    // would be looked up.
    let long: String = (0..200)
        .map(|i| format!(".{i}{}.example.com other\n", "a".repeat(16_000)))
        .collect();
    let dir = files(&[("s.map", &format!("b.example.com third\n{long}"))]);
    let start = std::time::Instant::now();
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(s.map)]",
        Some("default_backend app"),
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(20),
        "{:?}",
        start.elapsed()
    );
    assert_eq!(
        get(&compiled(&r), "b.example.com", "/"),
        proxy("third"),
        "{}",
        r.toml
    );
    let line = line_of(&text, "use_backend");
    assert!(
        at(&r, line)
            .iter()
            .any(|u| u.reason.contains("map file line 2") && u.reason.contains("254")),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn stacked_or_leading_quantifiers_are_refused() {
    // PCRE2 refuses these, so HAProxy would not load the config.
    for re in [
        "^a**$",
        "^a+*$",
        "^a*{2}$",
        "^a{2}{3}$",
        "^a???$",
        "^a+??$",
        "^{2}a$",
        "*a",
        "^*a",
        "(*a)",
        "a|*b",
        "^a$*",
        "(?i)*a",
    ] {
        let text = front(&format!(
            " acl h hdr(host) -m reg {re}\n http-request deny if h"
        ));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{re}: {}", r.toml);
        reported(&r, &text, "acl h");
    }
    for re in [
        "^a+?$",
        "^a{2}?$",
        "^(a)*$",
        "^(?:ab)+\\.example\\.com$",
        "^a{2,}b{1,3}$",
    ] {
        let text = front(&format!(
            " acl h hdr(host) -m reg {re}\n http-request deny if h"
        ));
        let r = run(&text);
        assert_eq!(rule_count(&r), 1, "{re}: {:#?}", r.unsupported);
    }
}

#[test]
fn only_a_hash_in_the_first_column_starts_a_map_comment() {
    let dir = files(&[("m.map", " #x.example.com other\nb.example.com third\n")]);
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map(m.map)]",
        Some("default_backend app"),
    );
    let line = line_of(&text, "use_backend");
    assert!(
        at(&r, line)
            .iter()
            .any(|u| u.reason.contains("map file line 1")),
        "{:#?}",
        r.unsupported
    );
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map(m.map,third)]",
        Some("default_backend app"),
    );
    assert!(!r.toml.contains("from_map"), "{}", r.toml);
    reported(&r, &text, "use_backend");
}

#[test]
fn list_entries_keep_trailing_spaces_and_indented_hashes() {
    // HAProxy keeps a trailing space in the pattern, and reads an indented # as data.
    let dir = files(&[
        ("trail.lst", "a.example.com \n"),
        ("hash.lst", " #a.example.com\n"),
        ("ok.lst", "# a comment\n  a.example.com\n"),
    ]);
    for file in ["trail.lst", "hash.lst"] {
        let text = front(&format!(
            " acl k hdr(host),lower -f {file}\n http-request deny unless k"
        ));
        let r = run_in(dir.path(), &text);
        assert_eq!(rule_count(&r), 0, "{file}: {}", r.toml);
        let u = reported(&r, &text, "acl k");
        assert!(
            u.reason.contains("list file line 1"),
            "{file}: {}",
            u.reason
        );
    }
    let text = front(" acl k hdr(host),lower -f ok.lst\n http-request deny unless k");
    assert_eq!(rule_count(&run_in(dir.path(), &text)), 1);
}

#[test]
fn a_map_key_without_a_value_looks_up_the_backend_named_dash() {
    // HAProxy writes `-` for an empty sample, so the backend looked up is `-`.
    let dir = files(&[("m.map", "a.example.com\n")]);
    let (text, _) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map(m.map)]",
        Some("default_backend app"),
    );
    let text = format!("{text}backend -\n server d 127.0.0.1:19005\n");
    let r = run_in(dir.path(), &text);
    let p = compiled(&r);
    assert_ne!(get(&p, "a.example.com", "/"), proxy("app"), "{}", r.toml);
    assert!(
        !r.notes.iter().any(|n| n.text.contains("names no backend")),
        "{:?}",
        r.notes
    );
}

// Review fixes, round 3.

#[test]
fn an_empty_map_default_looks_up_the_backend_named_dash() {
    let dir = files(&[("m.map", "a.example.com other\n")]);
    let body = " use_backend %[req.hdr(host),lower,map(m.map,)]";
    let (text, _) = routed(dir.path(), body, Some("default_backend app"));
    // A backend `-` the output has: a miss goes there.
    let kept = format!("{text}backend -\n server d 127.0.0.1:19005\n");
    let r = run_in(dir.path(), &kept);
    let p = compiled(&r);
    assert_eq!(get(&p, "a.example.com", "/"), proxy("other"), "{}", r.toml);
    assert_eq!(get(&p, "d.example.com", "/"), proxy("-"), "{}", r.toml);
    // A backend `-` the output lacks: a miss is answered 503, and the report names it.
    let lost = format!("{text}backend -\n server d 127.0.0.1:19005 weight 10\n");
    let r = run_in(dir.path(), &lost);
    let p = compiled(&r);
    assert!(is_503(get(&p, "d.example.com", "/")), "{}", r.toml);
    assert_eq!(get(&p, "a.example.com", "/"), proxy("other"), "{}", r.toml);
    let line = line_of(&lost, "use_backend");
    assert!(
        at(&r, line)
            .iter()
            .any(|u| u.reason.contains("HAProxy sends these to -;")),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn a_long_key_haproxy_never_uses_does_not_refuse_a_map_default() {
    let long = format!(".{}.example.com", "a".repeat(300));
    let dir = files(&[
        (
            "s.map",
            format!(".example.com other\n{long} app\n").as_str(),
        ),
        ("twice.map", format!("{long} other\n{long} app\n").as_str()),
    ]);
    // Shadowed by the earlier `.example.com`.
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(s.map,third)]",
        Some("default_backend app"),
    );
    assert!(r.toml.contains("from_map"), "{:#?}", r.unsupported);
    let p = compiled(&r);
    assert_eq!(get(&p, "x.example.com", "/"), proxy("other"), "{}", r.toml);
    assert_eq!(get(&p, "x.example.net", "/"), proxy("third"), "{}", r.toml);
    let line = line_of(&text, "use_backend");
    assert!(
        at(&r, line)
            .iter()
            .any(|u| u.reason.contains("map file line 2") && u.reason.contains("suffix of it")),
        "{:#?}",
        r.unsupported
    );
    // A repeat of a long key is a repeat; the first stays one anvil cannot hold.
    let (text, r) = routed(
        dir.path(),
        " use_backend %[req.hdr(host),lower,map_end(twice.map)]",
        Some("default_backend app"),
    );
    let line = line_of(&text, "use_backend");
    let all: Vec<_> = at(&r, line).into_iter().map(|u| u.reason.clone()).collect();
    assert!(
        all.iter()
            .any(|u| u.contains("map file line 1") && u.contains("254")),
        "{all:#?}"
    );
    assert!(
        all.iter()
            .any(|u| u.contains("map file line 2") && u.contains("repeats")),
        "{all:#?}"
    );
}

// Paths, regexes and replace-header (importer idioms, Task 5).

const PATH_NOTE: &str = "HAProxy reads the path as received";
const PATH_REGEX_NOTE: &str = "so anvil can match more requests or fewer";

/// The one rule's matcher.
fn first_match(r: &MapResult) -> toml::Value {
    out(r)["listeners"][0]["rules"][0]["match"].clone()
}

fn matcher(src: &str) -> toml::Value {
    table(&format!("m = {src}"))["m"].clone()
}

#[test]
fn a_folded_path_matches_every_case_of_it() {
    let (text, r) = routed(
        Path::new("."),
        " acl f path -i /favicon.ico\n use_backend other if f",
        Some("default_backend app"),
    );
    nothing_lost(&r);
    assert_eq!(
        first_match(&r),
        matcher(r#"{ path = { regex = '(?i)^/favicon\.ico$' } }"#),
        "{}",
        r.toml
    );
    let p = compiled(&r);
    for (path, site) in [
        ("/favicon.ico", "other"),
        ("/FAVICON.ICO", "other"),
        ("/Favicon.Ico", "other"),
        ("/favicon.icox", "app"),
        ("/favicon.ico/", "app"),
        ("/favicon-ico", "app"),
        ("/x/favicon.ico", "app"),
    ] {
        assert_eq!(get(&p, "a.example.com", path), proxy(site), "{path}");
    }
    let u = approximate(&r, &text, "use_backend other");
    assert!(u.reason.contains(PATH_NOTE), "{}", u.reason);
    assert!(!u.reason.contains(PATH_REGEX_NOTE), "{}", u.reason);
}

#[test]
fn a_folded_path_prefix_matches_every_case_of_it() {
    for acl in ["path_beg -i /Members/", "path -m beg -i /Members/"] {
        let (text, r) = routed(
            Path::new("."),
            &format!(" acl m {acl}\n use_backend other if m"),
            Some("default_backend app"),
        );
        nothing_lost(&r);
        assert_eq!(
            first_match(&r),
            matcher(r#"{ path = { regex = '(?i)^/Members/' } }"#),
            "{acl}: {}",
            r.toml
        );
        let p = compiled(&r);
        for (path, site) in [
            ("/members/x", "other"),
            ("/MEMBERS/", "other"),
            ("/Members/a/b", "other"),
            ("/member/x", "app"),
            ("/membersx", "app"),
            ("/x/members/", "app"),
        ] {
            assert_eq!(get(&p, "a.example.com", path), proxy(site), "{acl} {path}");
        }
        let u = approximate(&r, &text, "use_backend other");
        assert!(u.reason.contains(PATH_NOTE), "{}", u.reason);
    }
}

/// anvil matches more than HAProxy with a folded literal path, so a deny refuses more
/// and is not SECURITY, unless negated.
#[test]
fn a_folded_path_in_a_deny_is_security_only_when_negated() {
    for (cond, security) in [
        ("if { path_beg -i /m/ }", false),
        ("if !{ path_beg -i /m/ }", true),
        ("unless { path -i /m }", true),
    ] {
        let text = front(&format!(" http-request deny {cond}"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 1, "{cond}: {:#?}", r.unsupported);
        let u = approximate(&r, &text, "http-request deny");
        assert_eq!(u.is_security(), security, "{cond}: {}", u.reason);
    }
}

#[test]
fn a_path_regex_is_passed_as_written() {
    for acl in [
        "path_reg ^/A[a-zA-Z0-9]{5,10}$",
        "path -m reg ^/A[a-zA-Z0-9]{5,10}$",
    ] {
        let (text, r) = routed(
            Path::new("."),
            &format!(" acl a {acl}\n use_backend other if a"),
            Some("default_backend app"),
        );
        nothing_lost(&r);
        assert_eq!(
            first_match(&r),
            matcher(r#"{ path = { regex = '^/A[a-zA-Z0-9]{5,10}$' } }"#),
            "{acl}: {}",
            r.toml
        );
        let p = compiled(&r);
        for (path, site) in [
            ("/Aabc12", "other"),
            ("/Aabcdefghij", "other"),
            ("/Aabc", "app"),
            ("/aabc12", "app"),
            ("/Aabcdefghijk", "app"),
            ("/Aabc12/", "app"),
        ] {
            assert_eq!(get(&p, "a.example.com", path), proxy(site), "{acl} {path}");
        }
        let u = approximate(&r, &text, "use_backend other");
        assert!(u.reason.contains(PATH_REGEX_NOTE), "{}", u.reason);
        assert!(
            u.reason
                .contains("assumes HAProxy built with PCRE or PCRE2"),
            "{}",
            u.reason
        );
    }
}

#[test]
fn a_folded_path_regex_and_several_values() {
    let (_, r) = routed(
        Path::new("."),
        " acl a path_reg -i ^/a$ ^/b/\n use_backend other if a",
        Some("default_backend app"),
    );
    nothing_lost(&r);
    assert_eq!(
        first_match(&r),
        matcher(
            r#"{ any = [{ path = { regex = '(?i)^/a$' } }, { path = { regex = '(?i)^/b/' } }] }"#
        ),
        "{}",
        r.toml
    );
    let p = compiled(&r);
    assert_eq!(get(&p, "a.example.com", "/A"), proxy("other"));
    assert_eq!(get(&p, "a.example.com", "/B/x"), proxy("other"));
    assert_eq!(get(&p, "a.example.com", "/c"), proxy("app"));
}

/// anvil runs a path regex on the decoded path and HAProxy on the raw one, so anvil
/// can match fewer requests: `^/a/.{3}$` matches the raw `/a/%41`, and anvil reads
/// `/a/A`. A deny on it is SECURITY even when not negated.
#[test]
fn a_path_regex_is_security_in_a_deny() {
    let text = front(" acl a path_reg ^/a/.{3}$\n http-request deny if a");
    let r = run(&text);
    assert_eq!(rule_count(&r), 1, "{:#?}", r.unsupported);
    let u = approximate(&r, &text, "http-request deny");
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.contains(PATH_REGEX_NOTE), "{}", u.reason);
    // The difference itself: HAProxy denies the raw `/a/%41`, anvil does not.
    let p = compiled(&r);
    assert!(!denied(get(&p, "a.example.com", "/a/%41")));
    assert!(denied(get(&p, "a.example.com", "/a/abc")));
}

/// PCRE and Rust both read a backslash before ASCII punctuation as the character itself
/// (Rust reserves `\<` and `\>` for word boundaries).
#[test]
fn escaped_punctuation_reads_alike() {
    let (_, r) = routed(
        Path::new("."),
        " acl a path_reg ^/api\\/v1\\-x[\\]\\-]$\n use_backend other if a",
        Some("default_backend app"),
    );
    nothing_lost(&r);
    let p = compiled(&r);
    assert_eq!(
        get(&p, "a.example.com", "/api/v1-x]"),
        proxy("other"),
        "{}",
        r.toml
    );
    assert_eq!(get(&p, "a.example.com", "/api/v1-x-"), proxy("other"));
    assert_eq!(get(&p, "a.example.com", "/api/v1x-"), proxy("app"));
    for re in ["^/a\\<", "^/a\\>"] {
        let why = regex_refusal("path_reg", re);
        assert!(why.contains("word boundary"), "{re}: {why}");
    }
}

/// The reason `acl a <criterion> <re>`, read by a deny, is refused.
fn regex_refusal(criterion: &str, re: &str) -> String {
    let text = front(&format!(" acl a {criterion} {re}\n http-request deny if a"));
    let r = run(&text);
    assert_eq!(rule_count(&r), 0, "{criterion} {re}: {}", r.toml);
    compiled(&r);
    assert!(reported(&r, &text, "http-request deny").is_security());
    reported(&r, &text, "acl a ").reason
}

#[test]
fn path_forms_anvil_cannot_hold_are_refused() {
    for (acl, why) in [
        ("path_reg ^/a%20b", "%"),
        ("path_reg -f paths.lst", "list"),
        ("path -i /a%20b", "would not compare as written"),
        ("path_beg -i //a", "would not compare as written"),
        ("path_beg -i /a/../b", "would not compare as written"),
        ("path_beg -i a", "would not compare as written"),
        ("path_beg -m reg ^/a", "-m"),
        ("path_end -i /a", "no matcher"),
    ] {
        let text = front(&format!(" acl a {acl}\n http-request deny if a"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{acl}: {}", r.toml);
        let u = reported(&r, &text, "acl a ");
        assert!(u.reason.contains(why), "{acl}: {}", u.reason);
    }
}

/// A folded literal becomes a longer regex: anvil's length limit is checked on it.
#[test]
fn a_folded_path_is_held_to_anvils_regex_limit() {
    // `(?i)^` and `$` add 6 characters, each `.` one more.
    for (len, ok) in [(1018, true), (1019, false)] {
        let value = format!("/{}", "a".repeat(len - 1));
        let text = front(&format!(" acl a path -i {value}\n http-request deny if a"));
        let r = run(&text);
        compiled(&r);
        assert_eq!(rule_count(&r), usize::from(ok), "{len}");
    }
}

#[test]
fn backreferences_are_refused_by_name() {
    for (re, named) in [
        ("^/(a)\\1$", "\\1"),
        ("^/(a)\\9$", "\\9"),
        ("^/(a)\\g1$", "\\g"),
        ("^/(a)\\g{1}$", "\\g"),
        ("^/(?:a)\\k<n>$", "\\k"),
    ] {
        let why = regex_refusal("path_reg", re);
        assert!(why.contains("backreference"), "{re}: {why}");
        assert!(why.contains(named), "{re}: {why}");
    }
}

#[test]
fn lookaround_is_refused_by_name() {
    for (re, named) in [
        ("^/(?=a)", "lookahead (?="),
        ("^/(?!a)", "lookahead (?!"),
        ("^/a(?<=a)", "lookbehind (?<="),
        ("^/a(?<!b)", "lookbehind (?<!"),
    ] {
        let why = regex_refusal("path_reg", re);
        assert!(why.contains(named), "{re}: {why}");
    }
}

#[test]
fn atomic_groups_are_refused_by_name() {
    let why = regex_refusal("path_reg", "^/(?>a+)b");
    assert!(why.contains("atomic group (?>"), "{why}");
}

#[test]
fn possessive_quantifiers_are_refused_by_name() {
    for re in ["^/a*+", "^/a++", "^/a?+", "^/a{2}+"] {
        let why = regex_refusal("path_reg", re);
        assert!(why.contains("possessive quantifier"), "{re}: {why}");
    }
}

#[test]
fn pcre_only_escapes_are_refused_by_name() {
    for (re, named) in [
        ("^/a\\Kb", "\\K"),
        ("^/a\\R", "\\R"),
        ("^/a\\h", "\\h"),
        ("^/a\\H", "\\H"),
        ("^/a\\V", "\\V"),
        ("^/a\\v", "\\v"),
        ("^/a\\Z", "\\Z"),
        ("^/a\\z", "\\z"),
        ("\\A/a", "\\A"),
        ("\\G/a", "\\G"),
        ("^/\\Qa.b\\E", "\\Q"),
        ("^/a\\E", "\\E"),
        ("^/a\\b", "\\b"),
        ("^/\\\\x41", "\\x"),
        ("^/\\p{L}", "\\p"),
        ("^/\\012", "\\0"),
    ] {
        let why = regex_refusal("path_reg", re);
        assert!(why.contains(named), "{re}: {why}");
    }
}

#[test]
fn inline_flags_other_than_i_are_refused_by_name() {
    for (re, named) in [
        ("(?s)^/a.b", "(?s)"),
        ("(?m)^/a$", "(?m)"),
        ("(?x)^/a", "(?x)"),
        ("(?i)(?-i)^/a", "(?-i)"),
        ("(?U)^/a+", "(?U)"),
        ("(?is)^/a", "(?is)"),
        ("^/(?s:a.b)", "(?s:"),
    ] {
        let why = regex_refusal("path_reg", re);
        assert!(why.contains("inline flag"), "{re}: {why}");
        assert!(why.contains(named), "{re}: {why}");
    }
    // Only `i` is read alike.
    for re in ["(?i)^/a", "^/(?i:a)b", "^/(?:a)"] {
        let text = front(&format!(" acl a path_reg {re}\n http-request deny if a"));
        assert_eq!(rule_count(&run(&text)), 1, "{re}");
    }
}

/// Task 4's host regex refusals hold through the shared vetting, each now named, and the
/// new ones apply to the Host too.
#[test]
fn host_regex_refusals_hold_through_the_shared_vetting() {
    for (re, named) in [
        ("^[a-z.]++\\.example\\.com$", "possessive quantifier"),
        ("caf\u{e9}", "outside ASCII"),
        ("^\\Qa.b\\E$", "\\Q"),
        ("^\\\\x{61}$", "\\x"),
        ("^\\p{L}+$", "\\p"),
        ("(?s)^a", "(?s)"),
        ("^[[:alpha:]]+$", "POSIX"),
        ("^[a&&b]$", "&&"),
        ("^[a--b]$", "--"),
        ("^a\\z", "\\z"),
        ("\\Aa", "\\A"),
        ("^\\012", "\\0"),
        ("^x{,3}$", "repetition"),
        ("^a**$", "quantifier on a quantifier"),
        ("*a", "nothing to repeat"),
        ("(?R)", "recursion"),
        ("(*UTF)a", "(*"),
        ("^(?=a)", "lookahead (?="),
        ("^(a)\\1$", "backreference"),
        ("^(?>a)$", "atomic group"),
        ("^a\\K", "\\K"),
        ("^a(?<n>b)$", "named group"),
    ] {
        let why = regex_refusal("hdr(host) -m reg", re);
        assert!(why.contains(named), "{re}: {why}");
    }
    // What Task 4 read alike still is, and escaped punctuation besides.
    for re in [
        "^a+?\\.example\\.com$",
        "^(?:ab)+\\.example\\.com$",
        "^[^.]+\\.example\\.com(:\\d+)?$",
        "^a\\-b\\.example\\.com$",
    ] {
        let text = front(&format!(
            " acl h hdr(host) -m reg {re}\n http-request deny if h"
        ));
        let r = run(&text);
        assert_eq!(rule_count(&r), 1, "{re}: {:#?}", r.unsupported);
        compiled(&r);
    }
}

/// The response headers anvil sends for `GET /` on the listener `web`, given what the
/// upstream sent: the policy's response ops applied by anvil-proxy itself.
fn responded(p: &Policy, sent: &[(&'static str, &[u8])]) -> http::HeaderMap {
    let method = http::Method::GET;
    let host = Host::parse("a.example.com").unwrap();
    let path = NormalizedPath::parse("/").unwrap();
    let request = http::HeaderMap::new();
    let facts = RequestFacts {
        method: &method,
        host: &host,
        path: &path,
        query: None,
        headers: &request,
        peer_ip: "192.0.2.1".parse().unwrap(),
    };
    let decision = p.evaluate("web", &facts, &NoCounters);
    let mut headers = http::HeaderMap::new();
    for (name, value) in sent {
        headers.append(*name, http::HeaderValue::from_bytes(value).unwrap());
    }
    anvil_proxy::apply_response_ops(&mut headers, &decision.response_ops, &facts, facts.peer_ip);
    headers
}

fn values(h: &http::HeaderMap, name: &str) -> Vec<String> {
    h.get_all(name)
        .iter()
        .map(|v| String::from_utf8_lossy(v.as_bytes()).into_owned())
        .collect()
}

#[test]
fn replace_header_rewrites_a_location_like_haproxy() {
    let text = front(" http-response replace-header Location ^http://(.*)$ https://\\1");
    let r = run(&text);
    let p = compiled(&r);
    let h = responded(&p, &[("location", b"http://a.example.com/x")]);
    assert_eq!(
        values(&h, "location"),
        ["https://a.example.com/x"],
        "{}",
        r.toml
    );
    let h = responded(&p, &[("location", b"https://a.example.com/x")]);
    assert_eq!(values(&h, "location"), ["https://a.example.com/x"]);
    // Every occurrence is rewritten.
    let h = responded(
        &p,
        &[
            ("location", b"http://a.example.com/1"),
            ("location", b"http://b.example.com/2"),
        ],
    );
    assert_eq!(
        values(&h, "location"),
        ["https://a.example.com/1", "https://b.example.com/2"]
    );
}

/// HAProxy searches the value for the regex and replaces the whole value with the
/// expanded replacement, not only the part that matched.
#[test]
fn replace_header_replaces_the_whole_value() {
    let text = front(" http-response replace-header X-A b(.) <\\1>");
    let r = run(&text);
    let p = compiled(&r);
    for (sent, want) in [
        (&b"abcd"[..], "<c>"),
        (b"bxbybz", "<x>"),
        (b"zzz", "zzz"),
        (b"ab", "ab"),
    ] {
        let h = responded(&p, &[("x-a", sent)]);
        assert_eq!(values(&h, "x-a"), [want], "{sent:?}: {}", r.toml);
    }
    // A regex that matches the empty string replaces once.
    let text = front(" http-response replace-header X-A x* y");
    let p = compiled(&run(&text));
    assert_eq!(values(&responded(&p, &[("x-a", b"abc")]), "x-a"), ["y"]);
    // An unmatched group is empty, as in HAProxy.
    let text = front(" http-response replace-header X-A ^a(b)?(c)$ [\\1][\\2]");
    let p = compiled(&run(&text));
    assert_eq!(values(&responded(&p, &[("x-a", b"ac")]), "x-a"), ["[][c]"]);
}

#[test]
fn a_dollar_in_the_replacement_stays_literal() {
    let text = front(" http-response replace-header X-Price ^(\\d+)$ $\\1.00/$1/${1}/$$");
    let r = run(&text);
    nothing_lost(&r);
    let p = compiled(&r);
    let h = responded(&p, &[("x-price", b"42")]);
    assert_eq!(values(&h, "x-price"), ["$42.00/$1/${1}/$$"], "{}", r.toml);
    // A digit after a group reference stays a digit: HAProxy reads one digit.
    let text = front(" http-response replace-header X-A ^(a)$ \\12");
    let p = compiled(&run(&text));
    assert_eq!(values(&responded(&p, &[("x-a", b"a")]), "x-a"), ["a2"]);
}

/// anvil leaves a value that is not printable ASCII as it is; HAProxy rewrites it.
#[test]
fn replace_header_notes_values_anvil_leaves() {
    let text = front(" http-response replace-header Set-Cookie ^(.*)$ \\1;\\ Secure");
    let r = run(&text);
    let u = approximate(&r, &text, "replace-header");
    assert!(u.reason.contains("printable ASCII"), "{}", u.reason);
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("PCRE"), "{}", u.reason);
    let p = compiled(&r);
    let h = responded(&p, &[("set-cookie", b"a=b"), ("set-cookie", b"c=\xc3\xa9")]);
    assert_eq!(values(&h, "set-cookie"), ["a=b; Secure", "c=\u{e9}"]);
}

#[test]
fn replace_header_in_a_backend_is_a_site_response_op() {
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n default_backend app\n\
                backend app\n http-response replace-header Location ^http://(.*)$ https://\\1\n \
                server a 127.0.0.1:19001\n";
    let r = run(text);
    let p = compiled(&r);
    let h = responded(&p, &[("location", b"http://a.example.com/")]);
    assert_eq!(
        values(&h, "location"),
        ["https://a.example.com/"],
        "{}",
        r.toml
    );
    approximate(&r, text, "replace-header");
}

#[test]
fn replace_header_forms_anvil_cannot_hold_are_refused() {
    for (line, why) in [
        ("replace-header X-A ^(a)$ \\0", "\\0"),
        ("replace-header X-A ^(a)$ \\2", "group 2"),
        ("replace-header X-A ^a$ %[src]", "log-format"),
        ("replace-header X-A ^a$ \\\\x41", "\\x"),
        ("replace-header X-A ^a$ \\q", "\\q"),
        ("replace-header X-A ^a$ \"b\\\\\"", "backslash"),
        ("replace-header X-A ^a$ caf\u{e9}", "printable ASCII"),
        ("replace-header X-A (?=a) b", "lookahead (?="),
        ("replace-header X-A a) b", "regex"),
        ("replace-header X-A a)|(?:b b", "regex"),
        ("replace-header Content-Length a b", "manages this header"),
        ("replace-header X-A a b if { x }", ""),
        ("replace-value X-A a b", ""),
    ] {
        let text = front(&format!(" http-response {line}"));
        let r = run(&text);
        assert!(
            r.config.listeners[0].response.is_empty(),
            "{line}: {}",
            r.toml
        );
        let u = reported(&r, &text, "http-response ");
        assert!(u.reason.contains(why), "{line}: {}", u.reason);
        compiled(&r);
    }
}

// Review fixes for paths, regexes and replace-header, round 1.

/// PCRE reads `[]-a]` as the range from `]` to `a`, Rust as three characters, so a
/// class may not start with `]`: it must be written `\]`, which both read alike.
#[test]
fn a_class_starting_with_a_bracket_is_refused() {
    let text = front(" http-request deny unless { hdr(host) -m reg ^a[]-a]b\\.example$ }");
    let r = run(&text);
    assert_eq!(rule_count(&r), 0, "{}", r.toml);
    let u = reported(&r, &text, "http-request deny");
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("\\]"), "{}", u.reason);
    for re in ["^/[]-a]admin", "^/[^]-a]admin", "^/[]a]"] {
        let why = regex_refusal("path_reg", re);
        assert!(why.contains("\\]"), "{re}: {why}");
    }
    let text = front(" http-response replace-header X-Foo ^([]-a]+)$ y\\1");
    let r = run(&text);
    assert!(r.config.listeners[0].response.is_empty(), "{}", r.toml);
    let u = reported(&r, &text, "http-response ");
    assert!(u.reason.contains("\\]"), "{}", u.reason);
    // Escaped, the range reads alike: `]` to `a` holds `_` and not `-`.
    let text = front(" http-request deny if { path_reg ^/[\\]-a]x$ }");
    let r = run(&text);
    let p = compiled(&r);
    assert!(denied(get(&p, "a.example.com", "/_x")), "{}", r.toml);
    assert!(!denied(get(&p, "a.example.com", "/-x")));
}

/// A group that repeats keeps a different last value in PCRE and Rust when an
/// iteration can match empty: `^([a-z]*,?)*$` on `a,b` leaves group 1 empty in
/// HAProxy and `b` in anvil. A replacement may not refer to such a group.
#[test]
fn a_replacement_may_not_refer_to_a_repeated_group() {
    for (line, group) in [
        ("^([a-z]*,?)*$ last=\\1", "group 1"),
        ("^(?:([a-z]*),?)*$ \\1", "group 1"),
        ("^(a)(b){2}$ \\1\\2", "group 2"),
        ("^(?:x(a)|(b))+$ \\2", "group 2"),
        ("^((a)|b){1,3}$ \\2", "group 2"),
    ] {
        let text = front(&format!(" http-response replace-header X-List {line}"));
        let r = run(&text);
        assert!(
            r.config.listeners[0].response.is_empty(),
            "{line}: {}",
            r.toml
        );
        let u = reported(&r, &text, "http-response ");
        assert!(u.reason.contains(group), "{line}: {}", u.reason);
        assert!(u.reason.contains("repeat"), "{line}: {}", u.reason);
    }
    // A group repeated at most once, or one the replacement does not use, is fine.
    let text = front(" http-response replace-header X-A ^(a)+(b)?(c){1}$ <\\2\\3>");
    let r = run(&text);
    let p = compiled(&r);
    let h = responded(&p, &[("x-a", b"aabc")]);
    assert_eq!(values(&h, "x-a"), ["<bc>"], "{}", r.toml);
}

const BYTES_NOTE: &str = "not valid UTF-8";

/// `req.fhdr(<name>) -m reg` reads the whole value as bytes, as HAProxy's PCRE does
/// without UTF mode: `(?-u)` makes `.` one byte in anvil too.
#[test]
fn a_header_regex_reads_bytes_like_haproxy() {
    let text = front(" http-request deny if { req.fhdr(x-a) -m reg ^.{0,10}$ }");
    let r = run(&text);
    assert_eq!(
        first_match(&r),
        matcher(r#"{ header = { name = "x-a", regex = '(?-u)^.{0,10}$' } }"#),
        "{}",
        r.toml
    );
    let u = approximate(&r, &text, "http-request deny");
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.contains(BYTES_NOTE), "{}", u.reason);
    let p = compiled(&r);
    let at =
        |v: &'static str| decide_with(&p, "GET", "a.example.com", "/", "192.0.2.1", &[("x-a", v)]);
    // Six two-byte characters are twelve bytes.
    assert!(!denied(at("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}")));
    assert!(denied(at("\u{e9}\u{e9}\u{e9}\u{e9}\u{e9}")));
    assert!(denied(at("abc")));
    // An empty value is a value.
    assert!(denied(at("")));
    let text = front(" http-request deny if { req.fhdr(x-a) -i -m reg ^abc$ }");
    let r = run(&text);
    assert_eq!(
        first_match(&r),
        matcher(r#"{ header = { name = "x-a", regex = '(?i-u)^abc$' } }"#),
        "{}",
        r.toml
    );
    let p = compiled(&r);
    let at =
        |v: &'static str| decide_with(&p, "GET", "a.example.com", "/", "192.0.2.1", &[("x-a", v)]);
    assert!(denied(at("ABC")));
    assert!(!denied(at("abd")));
}

#[test]
fn a_header_regex_is_security_either_way() {
    for cond in [
        "if { req.fhdr(x-a) -m reg ^a$ }",
        "unless { req.fhdr(x-a) -m reg ^a$ }",
        "if !{ req.fhdr(x-a) -m reg ^a$ }",
    ] {
        let text = front(&format!(" http-request deny {cond}"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 1, "{cond}: {:#?}", r.unsupported);
        assert!(
            approximate(&r, &text, "http-request deny").is_security(),
            "{cond}"
        );
    }
    // An absent header matches no regex, so its negation holds, as in HAProxy.
    let text = front(" http-request deny if !{ req.fhdr(x-a) -m reg ^a$ }");
    let p = compiled(&run(&text));
    let at = |fields: &[(&'static str, &'static str)]| {
        denied(decide_with(
            &p,
            "GET",
            "a.example.com",
            "/",
            "192.0.2.1",
            fields,
        ))
    };
    assert!(at(&[]));
    assert!(at(&[("x-a", "b")]));
    assert!(!at(&[("x-a", "a")]));
    assert!(!at(&[("x-a", "b"), ("x-a", "a")]));
}

#[test]
fn header_regex_forms_anvil_cannot_hold_are_refused() {
    for (acl, why) in [
        ("hdr(x-a) -m reg ^a$", "use req.fhdr"),
        ("req.hdr(x-a) -m reg ^a$", "use req.fhdr"),
        ("hdr_reg(x-a) ^a$", "use req.fhdr"),
        ("req.fhdr(x-a,1) -m reg ^a$", "occurrence"),
        ("req.fhdr(x-a,-1) -m reg ^a$", "occurrence"),
        ("req.fhdr(x-a) -m reg ^a\\b", "word boundary"),
        ("req.fhdr(x-a) -m reg -f list.lst", "list"),
    ] {
        let text = front(&format!(" acl a {acl}\n http-request deny if a"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{acl}: {}", r.toml);
        let u = reported(&r, &text, "acl a ");
        assert!(u.reason.contains(why), "{acl}: {}", u.reason);
        assert!(
            reported(&r, &text, "http-request deny").is_security(),
            "{acl}"
        );
        compiled(&r);
    }
    // What an earlier rule changes is not matched as received.
    let text =
        front(" http-request set-header x-a b\n http-request deny if { req.fhdr(x-a) -m reg ^a$ }");
    let r = run(&text);
    let u = reported(&r, &text, "http-request deny");
    assert!(u.reason.contains("earlier rule"), "{}", u.reason);
}

#[test]
fn a_negated_path_regex_in_a_deny_is_security() {
    let text = front(" http-request deny unless { path_reg ^/a/ }");
    let r = run(&text);
    assert_eq!(rule_count(&r), 1, "{:#?}", r.unsupported);
    assert!(approximate(&r, &text, "http-request deny").is_security());
}

/// anvil refuses with 400 a path whose `;` parameters change a rule's answer.
#[test]
fn a_folded_path_with_parameters_is_refused_with_400() {
    let text = front(" http-request deny if { path -i /ask }");
    let p = compiled(&run(&text));
    for path in ["/ASK;x=1", "/ask;x"] {
        assert_eq!(
            get(&p, "a.example.com", path),
            Outcome::Deny {
                status: http::StatusCode::BAD_REQUEST
            },
            "{path}"
        );
    }
    assert!(denied(get(&p, "a.example.com", "/AsK")));
}

/// anvil folds case by Unicode: the Kelvin sign is a `k`, where HAProxy compares the
/// raw `%E2%84%AA` with ASCII case. anvil denies more, and the note says so.
#[test]
fn a_folded_path_matches_the_kelvin_sign_and_says_so() {
    let text = front(" http-request deny if { path -i /ask }");
    let r = run(&text);
    let u = approximate(&r, &text, "http-request deny");
    assert!(!u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("Kelvin sign"), "{}", u.reason);
    assert!(u.reason.contains("long s"), "{}", u.reason);
    let p = compiled(&r);
    assert!(denied(get(&p, "a.example.com", "/as%E2%84%AA")));
    let text = front(" http-request deny if { path_reg ^/a\\w$ }");
    let u = approximate(&run(&text), &text, "http-request deny");
    assert!(u.reason.contains("Kelvin sign"), "{}", u.reason);
    assert!(u.reason.contains("\\w"), "{}", u.reason);
}

// Review fixes for paths, regexes and replace-header, round 2.

/// anvil joins an HTTP/2 client's cookie fields with "; " before rules run, as HAProxy
/// does, so a cookie regex is translated like any other whole-value header regex.
#[test]
fn a_cookie_regex_is_translated_like_other_headers() {
    let text = front(" http-request deny if { req.fhdr(cookie) -m reg ^a=b$ }");
    let r = run(&text);
    assert_eq!(
        first_match(&r),
        matcher(r#"{ header = { name = "cookie", regex = '(?-u)^a=b$' } }"#),
        "{}",
        r.toml
    );
    let u = approximate(&r, &text, "http-request deny");
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.contains(BYTES_NOTE), "{}", u.reason);
    let p = compiled(&r);
    let at = |v: &'static str| {
        denied(decide_with(
            &p,
            "GET",
            "a.example.com",
            "/",
            "192.0.2.1",
            &[("cookie", v)],
        ))
    };
    assert!(at("a=b"));
    assert!(!at("a=b; c=d"));
}

/// Inside a class PCRE reads `\b` as a backspace, not a word boundary.
#[test]
fn a_backspace_in_a_class_is_refused_as_one() {
    let why = regex_refusal("path_reg", "^/a[\\b]");
    assert!(
        why.contains("a backspace in PCRE, which anvil refuses"),
        "{why}"
    );
    let why = regex_refusal("path_reg", "^/a\\b");
    assert!(why.contains("word boundary"), "{why}");
}

// Redirects, `return` and header templates.

/// What anvil decides for a GET of `target` (path, then perhaps `?query`) to `host`,
/// from 192.0.2.7, with the header `fields`.
fn evaluate(
    p: &Policy,
    host: &str,
    target: &str,
    fields: &[(&str, &str)],
) -> anvil_policy::Decision {
    let method = http::Method::GET;
    let host = Host::parse(host).unwrap();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let path = NormalizedPath::parse(path).unwrap();
    let headers = header_map(fields);
    let facts = RequestFacts {
        method: &method,
        host: &host,
        path: &path,
        query,
        headers: &headers,
        peer_ip: "192.0.2.7".parse().unwrap(),
    };
    p.evaluate("web", &facts, &NoCounters)
}

fn header_map(fields: &[(&str, &str)]) -> http::HeaderMap {
    let mut headers = http::HeaderMap::new();
    for (name, value) in fields {
        headers.append(
            http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
            http::HeaderValue::from_str(value).unwrap(),
        );
    }
    headers
}

/// The status and Location anvil redirects a GET of `target` to.
fn redirected(p: &Policy, host: &str, target: &str) -> (u16, String) {
    match evaluate(p, host, target, &[]).outcome {
        Outcome::Redirect { status, location } => (status.as_u16(), location),
        other => panic!("{target}: {other:?}"),
    }
}

/// The request headers the upstream receives for a GET of `/` to `host` with `fields`,
/// on a cleartext listener.
fn upstream_headers(p: &Policy, host: &str, fields: &[(&str, &str)]) -> http::HeaderMap {
    upstream_headers_on(p, host, fields, "http")
}

/// As `upstream_headers`, on a listener of `scheme`.
fn upstream_headers_on(
    p: &Policy,
    host: &str,
    fields: &[(&str, &str)],
    scheme: &'static str,
) -> http::HeaderMap {
    let decision = evaluate(p, host, "/", fields);
    let mut sent = vec![("host", host)];
    sent.extend_from_slice(fields);
    let client = header_map(&sent);
    let valid = anvil_message::validate_request(&http::Method::GET, "/", &client).unwrap();
    anvil_proxy::upstream_request_headers(&client, &valid, &decision, scheme, false).unwrap()
}

#[test]
fn redirect_scheme_keeps_the_path_and_query_on_the_normalized_host() {
    let text = front(" http-request redirect scheme https code 301");
    let r = run(&text);
    nothing_lost(&r);
    let u = approximate(&r, &text, "redirect scheme");
    assert!(!u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("lower case"), "{}", u.reason);
    assert!(u.reason.contains("400"), "{}", u.reason);
    let p = compiled(&r);
    for (host, target, want) in [
        ("example.com", "/p?q=1", "https://example.com/p?q=1"),
        ("example.com", "/p", "https://example.com/p"),
        ("Example.COM:8080", "/p", "https://example.com/p"),
    ] {
        assert_eq!(redirected(&p, host, target), (301, want.to_string()));
    }
    // A request without a Host never reaches a rule (anvil answers 400, see
    // proxy_e2e.rs), so `{host}` is never empty and no `https:///p` is sent.
    assert!(Host::parse("").is_err());
    let r = run(&front(" http-request redirect scheme https drop-query"));
    assert_eq!(
        redirected(&compiled(&r), "example.com", "/p?q=1"),
        (302, "https://example.com/p".to_string())
    );
}

#[test]
fn redirect_prefix_keeps_path_and_query() {
    let text = front(" http-request redirect prefix https://x.example.net");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let p = compiled(&r);
    assert_eq!(
        redirected(&p, "example.com", "/p?q=1"),
        (302, "https://x.example.net/p?q=1".to_string())
    );
    assert_eq!(
        redirected(&p, "example.com", "/a/b"),
        (302, "https://x.example.net/a/b".to_string())
    );
    let r = run(&front(
        " http-request redirect prefix https://x.example.net drop-query",
    ));
    assert_eq!(
        redirected(&compiled(&r), "example.com", "/p?q=1"),
        (302, "https://x.example.net/p".to_string())
    );
}

/// HAProxy inserts nothing for the prefix `/`: the client is sent to the same URI.
#[test]
fn redirect_prefix_slash_redirects_to_the_same_uri() {
    let text = front(" http-request redirect prefix / code 301");
    let r = run(&text);
    nothing_lost(&r);
    let u = approximate(&r, &text, "redirect prefix");
    assert!(!u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("\"//\""), "{}", u.reason);
    assert!(u.reason.contains("/.//"), "{}", u.reason);
    let p = compiled(&r);
    assert_eq!(
        redirected(&p, "example.com", "/p?q=1"),
        (301, "/p?q=1".to_string())
    );
    // HAProxy would send `//evil.example/x`, a Location on another host.
    assert_eq!(
        redirected(&p, "example.com", "//evil.example/x"),
        (301, "/evil.example/x".to_string())
    );
    let r = run(&front(" http-request redirect prefix / drop-query"));
    assert_eq!(
        redirected(&compiled(&r), "example.com", "/p?q=1"),
        (302, "/p".to_string())
    );
}

#[test]
fn redirect_location_puts_the_host_in_place_of_its_fetch() {
    for fetch in ["req.hdr(Host)", "hdr(host)", "req.hdr(host),lower"] {
        let text = front(&format!(
            " http-request redirect location https://p.example.net/?domain=%[{fetch}]"
        ));
        let r = run(&text);
        nothing_lost(&r);
        assert!(!approximate(&r, &text, "redirect location").is_security());
        assert_eq!(
            redirected(&compiled(&r), "Example.com", "/x?y"),
            (302, "https://p.example.net/?domain=example.com".to_string()),
            "{fetch}"
        );
    }
    // Braces are literal to HAProxy, so they are escaped for anvil.
    let text = front(" http-request redirect location /a{b}c drop-query");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert_eq!(
        redirected(&compiled(&r), "example.com", "/x"),
        (302, "/a{b}c".to_string())
    );
}

#[test]
fn redirect_options_anvil_lacks_are_refused() {
    for (line, why) in [
        ("redirect scheme https set-cookie a=b", "cookie"),
        ("redirect scheme https clear-cookie a=", "cookie"),
        ("redirect prefix /a append-slash drop-query", "slash"),
        ("redirect scheme https code 300", "status"),
        ("redirect scheme %[req.hdr(x-a)]", ""),
        ("redirect location /%[src]", ""),
        ("redirect location /a%20b", ""),
        ("redirect location %[req.hdr(host),map(hosts.map)]", ""),
        ("redirect location /x ignore-empty", ""),
        ("redirect location @x", ""),
    ] {
        let text = front(&format!(" http-request {line}"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{line}: {}", r.toml);
        let u = reported(&r, &text, "http-request ");
        assert!(u.is_security(), "{line}");
        assert!(u.reason.contains(why), "{line}: {}", u.reason);
        compiled(&r);
    }
}

/// HAProxy's redirect carries the path and Host as earlier rules left them.
#[test]
fn redirect_after_a_host_or_path_change_is_refused() {
    for (before, redirect) in [
        ("set-path /b", "redirect prefix https://x.example.net"),
        (
            "set-path /b",
            "redirect prefix https://x.example.net drop-query",
        ),
        ("set-query a=b", "redirect scheme https"),
        ("set-header Host a.example.com", "redirect scheme https"),
        (
            "set-header Host a.example.com",
            "redirect location /?h=%[req.hdr(host)]",
        ),
    ] {
        let text = front(&format!(" http-request {before}\n http-request {redirect}"));
        let r = run(&text);
        assert!(
            !rules_text(&r).contains("Redirect"),
            "{redirect}: {}",
            r.toml
        );
        reported(&r, &text, redirect);
    }
    // A location that carries neither still is translated.
    let text = front(" http-request set-path /b\n http-request redirect location /x");
    let r = run(&text);
    assert!(rules_text(&r).contains("Redirect"), "{}", r.toml);
}

#[test]
fn return_status_with_lf_string_gives_that_body() {
    let text = front(
        " acl robots path /robots.txt\n http-request return status 200 content-type \
         \"text/plain\" lf-string \"User-agent: *\\nDisallow: /\" if robots",
    );
    let r = run(&text);
    // Only the path matcher is approximate.
    nothing_lost(&r);
    assert!(
        r.unsupported
            .iter()
            .all(|u| u.reason.contains("path matchers")),
        "{:#?}",
        r.unsupported
    );
    let p = compiled(&r);
    match evaluate(&p, "example.com", "/robots.txt", &[]).outcome {
        Outcome::Respond {
            status,
            content_type,
            body,
        } => {
            assert_eq!(status, 200);
            assert_eq!(content_type.as_deref(), Some("text/plain"));
            assert_eq!(body, "User-agent: *\nDisallow: /");
        }
        other => panic!("{other:?}"),
    }
    assert_eq!(evaluate(&p, "example.com", "/x", &[]).outcome, proxy("app"));
    let r = run(&front(
        " http-request return status 403 content-type text/html string <p>no</p>",
    ));
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert!(matches!(
        evaluate(&compiled(&r), "example.com", "/", &[]).outcome,
        Outcome::Respond { status, body, .. } if status == 403 && body == "<p>no</p>"
    ));
}

/// HAProxy's empty answer has no Content-Type; anvil's has one.
#[test]
fn return_without_a_body_is_approximate() {
    let text = front(" http-request return status 404");
    let r = run(&text);
    nothing_lost(&r);
    let u = approximate(&r, &text, "return status");
    assert!(!u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("Content-Type"), "{}", u.reason);
    assert!(matches!(
        evaluate(&compiled(&r), "example.com", "/", &[]).outcome,
        Outcome::Respond { status, content_type: None, body, .. }
            if status == 404 && body.is_empty()
    ));
    // HAProxy drops the content type of an empty payload.
    for body in ["string \"\"", "lf-string \"\""] {
        let text = front(&format!(
            " http-request return status 403 content-type text/html {body}"
        ));
        let r = run(&text);
        let u = approximate(&r, &text, "return status");
        assert!(u.reason.contains("Content-Type"), "{}", u.reason);
        assert!(matches!(
            evaluate(&compiled(&r), "example.com", "/", &[]).outcome,
            Outcome::Respond { status, content_type: None, body, .. }
                if status == 403 && body.is_empty()
        ));
    }
    // `return` with no status answers 200.
    let r = run(&front(
        " http-request return content-type text/plain string ok",
    ));
    assert!(matches!(
        evaluate(&compiled(&r), "example.com", "/", &[]).outcome,
        Outcome::Respond { status, .. } if status == 200
    ));
}

#[test]
fn return_arguments_anvil_lacks_are_refused() {
    for line in [
        "return status 200 content-type text/plain lf-string %[src]",
        "return status 200 content-type text/plain lf-string a%%b",
        "return status 503 errorfile /etc/haproxy/errors/503.http",
        "return status 503 errorfiles site",
        "return status 503 default-errorfiles",
        "return status 200 content-type text/plain file /srv/robots.txt",
        "return status 200 content-type text/plain lf-file /srv/robots.txt",
        "return status 200 content-type text/plain string ok hdr x-a b",
        "return status 200 string ok",
        "return status 204 content-type text/plain string ok",
        "return status 100",
        "return status 600",
        "return status 200 content-type text/plain string",
    ] {
        let text = front(&format!(" http-request {line}"));
        let r = run(&text);
        assert_eq!(rule_count(&r), 0, "{line}: {}", r.toml);
        assert!(reported(&r, &text, "http-request ").is_security(), "{line}");
        compiled(&r);
    }
}

/// Regression: an untranslated `return` made every later rule "follow an untranslated
/// rule"; a translated one ends evaluation as HAProxy's does.
#[test]
fn rules_after_a_translated_return_are_emitted() {
    let text = front(
        " acl robots path /robots.txt\n acl private path_beg /private\n \
         http-request return status 200 content-type text/plain string ok if robots\n \
         http-request deny if private\n http-request set-header x-a b",
    );
    let r = run(&text);
    nothing_lost(&r);
    assert!(
        r.unsupported
            .iter()
            .all(|u| u.reason.contains("path matchers")),
        "{:#?}",
        r.unsupported
    );
    assert_eq!(rule_count(&r), 3, "{}", r.toml);
    let p = compiled(&r);
    assert!(matches!(
        evaluate(&p, "example.com", "/private/x", &[]).outcome,
        Outcome::Deny { status } if status == 403
    ));
    // After an unconditional return nothing runs, here or in HAProxy.
    let text = front(" http-request return status 200\n http-request deny");
    let r = run(&text);
    assert_eq!(rule_count(&r), 1, "{}", r.toml);
    assert!(at(&r, line_of(&text, "http-request deny")).is_empty());
    let line = line_of(&text, "http-request deny");
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text.contains("never reached")),
        "{:?}",
        r.notes
    );
}

const CLIENT_XFF: &str = "SECURITY: anvil never forwards a client-supplied X-Forwarded-For; \
                          the upstream will see only the real client address";

#[test]
fn client_xff_append_is_refused_as_security() {
    for body in [
        " http-request set-var(txn.xff) req.hdr(X-Forwarded-For)\n \
         http-request set-header X-Forwarded-For \"%[var(txn.xff)], %[src]\"",
        " http-request set-var(req.xff) req.hdr(x-forwarded-for)\n \
         http-request set-header x-forwarded-for %[var(req.xff)],%[src] if { method GET }",
        " http-request set-header X-Forwarded-For \"%[req.hdr(X-Forwarded-For)], %[src]\"",
        " http-request set-header X-Forwarded-For %[hdr(x-forwarded-for)]",
        " http-request set-header X-Forwarded-For \"%[req.fhdr(X-Forwarded-For)], %[src]\"",
        " http-request set-header X-Forwarded-For \"%[hdr(x-forwarded-for,-1)], %[src]\"",
        " http-request set-header X-Forwarded-For %[req.hdr(x-forwarded-for,1),lower]",
        " http-request set-var(txn.xff,ifnotexists) req.hdr(x-forwarded-for)\n \
         http-request set-header X-Forwarded-For %[var(txn.xff)],%[src]",
        " tcp-request content set-var(txn.xff) req.fhdr(x-forwarded-for)\n \
         http-request set-header X-Forwarded-For %[var(txn.xff)],%[src]",
        " http-request set-var-fmt(txn.xff) \"%[req.hdr(x-forwarded-for)]\"\n \
         http-request set-header X-Forwarded-For %[var(txn.xff),lower]",
        " http-request set-var(txn.c) req.hdr(x-forwarded-for)\n \
         http-request set-header X-Forwarded-For %[var(txn.c,none)]",
    ] {
        let text = front(body);
        let r = run(&text);
        assert!(!rules_text(&r).contains("forwarded"), "{}", r.toml);
        let line = line_of(&text, "set-header");
        let u = at(&r, line);
        assert!(
            u.iter().any(|u| u.reason.starts_with(CLIENT_XFF)),
            "{body}: {u:#?}"
        );
    }
}

/// anvil replaces any X-Forwarded-For the client sent with the client's address before
/// any rule; `set-header X-Forwarded-For %[src]` is emitted with `{src_ip}` so that it
/// also undoes an earlier rule's value, as in HAProxy.
#[test]
fn xff_from_src_sets_the_client_address_where_the_rule_is() {
    let text = front(" http-request set-header X-Forwarded-For %[src]");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    assert!(rules_text(&r).contains("{src_ip}"), "{}", r.toml);
    let sent = upstream_headers(
        &compiled(&r),
        "example.com",
        &[("x-forwarded-for", "203.0.113.50")],
    );
    assert_eq!(values(&sent, "x-forwarded-for"), ["192.0.2.7"]);
    // Where the condition fails HAProxy forwards the client's value, say a load
    // balancer's; anvil sends the load balancer's own address.
    let text = front(" http-request set-header X-Forwarded-For %[src] if !{ src 10.0.0.0/8 }");
    let r = run(&text);
    nothing_lost(&r);
    assert!(
        at(&r, line_of(&text, "X-Forwarded-For"))
            .iter()
            .any(|u| u.is_security() && u.reason.contains("condition")),
        "{:#?}",
        r.unsupported
    );
    // When the client address can be another than the peer's, HAProxy's `%[src]` may
    // not be anvil's.
    for change in [
        " http-request set-src hdr(x-real-ip) if { src 10.0.0.0/8 }",
        " tcp-request connection expect-proxy layer4 if { src 10.0.0.0/8 }",
        " tcp-request connection expect-netscaler-cip layer4",
        " tcp-request connection set-src hdr_ip(x-real-ip)",
        " tcp-request session set-src src,ipmask(24)",
        " tcp-request content set-src hdr_ip(x-real-ip)",
    ] {
        let text = front(&format!(
            "{change}\n http-request set-header X-Forwarded-For %[src]"
        ));
        let r = run(&text);
        assert!(
            approximate(&r, &text, "X-Forwarded-For").is_security(),
            "{change}"
        );
    }
    // Keywords are whole words: a value that only contains one changes nothing, and
    // set-src-port changes no address.
    for other in [
        " http-request set-header X-Note expect-proxy-later",
        " http-request set-header X-Note not-set-src",
        " tcp-request connection set-src-port int(4000)",
    ] {
        let text = front(&format!(
            "{other}\n http-request set-header X-Forwarded-For %[src]"
        ));
        let r = run(&text);
        let line = line_of(&text, "X-Forwarded-For");
        assert!(at(&r, line).is_empty(), "{other}: {:#?}", r.unsupported);
    }
    // A bind with these is not translated, but its section may reach the same backends.
    for bind in ["accept-netscaler-cip 1234", "accept-proxy"] {
        let text = format!(
            "{}frontend lb\n bind 127.0.0.1:18081 {bind}\n default_backend app\n",
            front(" http-request set-header X-Forwarded-For %[src]")
        );
        let r = run(&text);
        assert!(
            approximate(&r, &text, "X-Forwarded-For").is_security(),
            "{bind}"
        );
    }
}

/// anvil inserts its own X-Forwarded-For and X-Forwarded-Proto before any rule, so
/// emitting nothing for HAProxy's would let an earlier rule's change stand.
#[test]
fn forwarding_headers_follow_earlier_rules_on_them() {
    // The frontend deletes both, the backend sets them again.
    let text = "defaults\n mode http\nfrontend web\n \
                bind 127.0.0.1:18443 ssl crt /etc/ssl/example.pem alpn h2,http/1.1\n \
                http-request del-header X-Forwarded-For\n \
                http-request del-header X-Forwarded-Proto\n default_backend app\n\
                backend app\n http-request set-header X-Forwarded-For %[src]\n \
                http-request set-header X-Forwarded-Proto https\n \
                server a 127.0.0.1:19001\n";
    let r = run(text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let sent = upstream_headers_on(
        &compiled(&r),
        "example.com",
        &[("x-forwarded-for", "203.0.113.50")],
        "https",
    );
    assert_eq!(values(&sent, "x-forwarded-for"), ["192.0.2.7"]);
    assert_eq!(values(&sent, "x-forwarded-proto"), ["https"]);
    // An earlier literal value is replaced by the client address.
    let text = front(
        " http-request set-header X-Forwarded-For 10.9.9.9\n \
         http-request set-header X-Forwarded-For %[src]",
    );
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let sent = upstream_headers(&compiled(&r), "example.com", &[]);
    assert_eq!(values(&sent, "x-forwarded-for"), ["192.0.2.7"]);
    // On a cleartext listener the upstream sees the https the rule says.
    let text = front(" http-request set-header X-Forwarded-Proto https");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let sent = upstream_headers(&compiled(&r), "example.com", &[]);
    assert_eq!(values(&sent, "x-forwarded-proto"), ["https"]);
}

/// Where only some backends set X-Forwarded-For from `%[src]`, HAProxy passes the
/// client's own through the others; anvil replaces it everywhere.
#[test]
fn xff_on_some_backends_only_is_noted() {
    let xff = "http-request set-header X-Forwarded-For %[src]";
    let config = |front_rule: &str, app_rule: &str| {
        format!(
            "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n{front_rule}\n \
             use_backend other if {{ path_beg /o }}\n default_backend app\n\
             backend app\n{app_rule}\n server a 127.0.0.1:19001\n\
             backend other\n server b 127.0.0.1:19002\n"
        )
    };
    let noted = |text: &str| {
        let r = run(text);
        let line = line_of(text, "X-Forwarded-For");
        r.notes
            .iter()
            .any(|n| n.line == line && n.text.contains("passes the client's X-Forwarded-For"))
    };
    assert!(noted(&config("", &format!(" {xff}"))));
    assert!(!noted(&config(&format!(" {xff}"), "")));
}

/// What a translated plain `option forwardfor` notes.
const FORWARDFOR_NOTE: &str =
    "HAProxy appends the client address after the client's own X-Forwarded-For";

/// The note for backends nothing sets X-Forwarded-For for.
const XFF_SOME_NOTE: &str = "passes the client's X-Forwarded-For";

fn noted_at(r: &MapResult, line: usize, text: &str) -> bool {
    r.notes
        .iter()
        .any(|n| n.line == line && n.text.contains(text))
}

fn xff_some(r: &MapResult) -> bool {
    r.notes.iter().any(|n| n.text.contains(XFF_SOME_NOTE))
}

/// A frontend reaching `app` by default and `other` for `/o`, with these lines in each.
fn forwarding(front: &str, app: &str, other: &str) -> String {
    format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n{front}\n \
         use_backend other if {{ path_beg /o }}\n default_backend app\n\
         backend app\n{app}\n server a 127.0.0.1:19001\n\
         backend other\n{other}\n server b 127.0.0.1:19002\n"
    )
}

/// Plain `option forwardfor` appends `X-Forwarded-For: <src>` after the rules have run;
/// anvil already sends the client address there, so nothing is emitted and it is noted.
#[test]
fn plain_option_forwardfor_is_translated_with_a_note() {
    let ff = " option forwardfor";
    let in_defaults = "defaults\n mode http\n option forwardfor\nfrontend web\n \
                       bind 127.0.0.1:18080\n default_backend app\n\
                       backend app\n server a 127.0.0.1:19001\n"
        .to_string();
    let in_listen = "defaults\n mode http\nlisten web\n bind 127.0.0.1:18080\n \
                     option forwardfor\n server a 127.0.0.1:19001\n"
        .to_string();
    let named = forwarding(" option forwardfor header X-Forwarded-For", "", "");
    for text in [
        in_defaults,
        forwarding(ff, "", ""),
        forwarding("", ff, ff),
        in_listen,
        named,
    ] {
        let r = run(&text);
        nothing_lost(&r);
        let line = line_of(&text, "option forwardfor");
        assert!(at(&r, line).is_empty(), "{text}\n{:#?}", r.unsupported);
        assert!(r.translated.contains(&line), "{text}");
        assert!(noted_at(&r, line, FORWARDFOR_NOTE), "{text}\n{:?}", r.notes);
        assert!(!xff_some(&r), "{text}\n{:?}", r.notes);
        let sent = upstream_headers(
            &compiled(&r),
            "example.com",
            &[("x-forwarded-for", "203.0.113.50")],
        );
        assert_eq!(values(&sent, "x-forwarded-for"), ["192.0.2.7"], "{text}");
    }
}

/// HAProxy appends the address a set-src leaves; so does anvil after set_real_ip. A
/// set-src that is not translated may leave HAProxy another address.
#[test]
fn option_forwardfor_after_set_src_sends_the_address_it_leaves() {
    let set_src = " acl lb src 192.0.2.0/24\n http-request set-src hdr(X-Client-IP) if lb";
    let text = forwarding(&format!("{set_src}\n option forwardfor"), "", "");
    let r = run(&text);
    let line = line_of(&text, "option forwardfor");
    assert!(r.translated.contains(&line), "{:#?}", r.unsupported);
    assert!(at(&r, line).is_empty(), "{:#?}", at(&r, line));
    let src_line = line_of(&text, "set-src");
    assert!(
        noted_at(&r, line, &format!("set-src on line {src_line}")),
        "{:?}",
        r.notes
    );
    let sent = upstream_headers(
        &compiled(&r),
        "example.com",
        &[
            ("x-client-ip", "198.51.100.9"),
            ("x-forwarded-for", "203.0.113.50"),
        ],
    );
    assert_eq!(values(&sent, "x-forwarded-for"), ["198.51.100.9"]);
    let text = forwarding(
        " http-request set-src hdr(X-Client-IP) if { path /a }\n option forwardfor",
        "",
        "",
    );
    let r = run(&text);
    assert!(approximate(&r, &text, "option forwardfor").is_security());
}

/// A rule that reads the client address after a translated set-src points back to it,
/// as a `%[src]` header does: the address is the one the set-src leaves. The lines stay
/// exact; the difference is the set-src line's own entry.
#[test]
fn src_readers_after_a_set_src_point_back_to_it() {
    let set_src = " acl lb src 192.0.2.0/24\n http-request set-src hdr(X-Client-IP) if lb";
    let text = format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
         stick-table type ip size 100 expire 1m store http_req_rate(10s)\n\
         {set_src}\n \
         http-request track-sc0 src\n \
         http-request deny if {{ sc0_http_req_rate gt 50 }}\n \
         acl blocked src 198.51.100.0/24\n \
         http-request deny if blocked\n \
         http-request deny if {{ src 203.0.113.7 }}\n \
         use_backend other if {{ src 198.51.100.77 }}\n \
         default_backend app\n\
         backend app\n http-request deny if {{ src 203.0.113.8 }}\n server a 127.0.0.1:19001\n\
         backend other\n server b 127.0.0.1:19002\n"
    );
    let r = run(&text);
    let src_line = line_of(&text, "set-src");
    let pointer = format!("set-src on line {src_line}");
    for needle in [
        "track-sc0 src",
        "sc0_http_req_rate gt 50",
        "deny if blocked",
        "src 203.0.113.7",
        "use_backend other",
        "src 203.0.113.8",
    ] {
        let line = line_of(&text, needle);
        assert!(
            r.translated.contains(&line),
            "{needle}: {:#?}",
            r.unsupported
        );
        // The rate check keeps its own approximation of anvil's counting.
        let rate = "anvil's rate window";
        assert!(
            at(&r, line)
                .iter()
                .all(|u| !u.is_security() || u.reason.contains(rate)),
            "{needle}: {:#?}",
            at(&r, line)
        );
        assert!(noted_at(&r, line, &pointer), "{needle}: {:?}", r.notes);
    }
    // Before the set-src, a rule sees the proxy's address; it has no such pointer.
    let text = front(&format!(
        " http-request deny if {{ src 203.0.113.7 }}\n{set_src}"
    ));
    let r = run(&text);
    let line = line_of(&text, "src 203.0.113.7");
    assert!(!r.notes.iter().any(|n| n.line == line), "{:?}", r.notes);
}

/// What HAProxy does with the arguments is not what anvil does.
#[test]
fn option_forwardfor_variants_stay_refused() {
    for (args, why, security) in [
        ("except 10.0.0.0/8", "except", false),
        (
            "if-none",
            "anvil never forwards a client-supplied X-Forwarded-For",
            true,
        ),
        ("header X-Real-IP", "X-Real-IP", false),
        ("header X-Client-IP", "appends", false),
        ("sometimes", "except, header and if-none", false),
    ] {
        let text = forwarding(&format!(" option forwardfor {args}"), "", "");
        let r = run(&text);
        let u = reported(&r, &text, "option forwardfor");
        assert!(u.reason.contains(why), "{args}: {}", u.reason);
        assert_eq!(u.is_security(), security, "{args}: {}", u.reason);
        assert!(!u.is_approximate(), "{args}: {}", u.reason);
        assert!(
            !r.translated.contains(&line_of(&text, "option forwardfor")),
            "{args}"
        );
        // anvil still sends the client address alone.
        let sent = upstream_headers(
            &compiled(&r),
            "example.com",
            &[("x-forwarded-for", "203.0.113.50")],
        );
        assert_eq!(values(&sent, "x-forwarded-for"), ["192.0.2.7"], "{args}");
    }
}

/// HAProxy appends after the rules: where one sets or deletes X-Forwarded-For on the
/// way, it sends the rule's value and then the address, anvil the rule's value alone.
#[test]
fn option_forwardfor_with_a_rule_on_x_forwarded_for_is_refused() {
    let set = " http-request set-header X-Forwarded-For %[src]";
    let del = " http-request del-header X-Forwarded-For";
    let ff = " option forwardfor";
    for (text, rule) in [
        // The frontend's option reaches the backend with the rule.
        (forwarding(ff, "", set), set),
        (forwarding(del, ff, ""), del),
        (forwarding(&format!("{set}\n{ff}"), "", ""), set),
    ] {
        let r = run(&text);
        let u = reported(&r, &text, "option forwardfor");
        let at = line_of(&text, rule.trim());
        assert!(
            u.reason.contains(&format!("line {at}")),
            "{text}\n{}",
            u.reason
        );
        assert!(u.reason.contains("appends"), "{}", u.reason);
    }
    // A rule only on ways the option is not on changes nothing.
    let two = |admin_reach: &str| {
        format!(
            "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n option forwardfor\n \
             default_backend app\nfrontend admin\n bind 127.0.0.1:18081\n\
             {set}\n{admin_reach}\n default_backend other\n\
             backend app\n option forwardfor\n server a 127.0.0.1:19001\n\
             backend other\n server b 127.0.0.1:19002\n"
        )
    };
    let text = two("");
    let r = run(&text);
    nothing_lost(&r);
    assert!(!xff_some(&r), "{:?}", r.notes);
    // The backend's option is on the admin frontend's ways too once it reaches it.
    let text = two(" use_backend app if { path_beg /a }");
    let r = run(&text);
    let web = line_of(&text, "option forwardfor");
    assert!(at(&r, web).is_empty(), "{:#?}", at(&r, web));
    let backend = line_of(&text, "default_backend other") + 2;
    let found = at(&r, backend);
    assert_eq!(found.len(), 1, "{:#?}", r.unsupported);
    assert!(!found[0].is_approximate(), "{}", found[0].reason);
    assert!(
        found[0]
            .reason
            .contains(&format!("line {}", line_of(&text, set.trim()))),
        "{}",
        found[0].reason
    );
}

/// HAProxy does not load a config holding `no option forwardfor`.
#[test]
fn no_option_forwardfor_is_refused_like_haproxy_refuses_it() {
    let text = "defaults\n mode http\n option forwardfor\nfrontend web\n \
                bind 127.0.0.1:18080\n default_backend app\n\
                backend app\n no option forwardfor\n server a 127.0.0.1:19001\n";
    let r = run(text);
    let u = reported(&r, text, "no option forwardfor");
    assert!(u.reason.contains("negation"), "{}", u.reason);
}

/// The note on X-Forwarded-For passed through counts the option as setting it, in a
/// frontend for every backend it reaches.
#[test]
fn option_forwardfor_counts_for_the_x_forwarded_for_note() {
    let set = " http-request set-header X-Forwarded-For %[src]";
    let ff = " option forwardfor";
    // A rule on one backend and the option on the other.
    let r = run(&forwarding("", set, ff));
    assert!(!xff_some(&r), "{:?}", r.notes);
    // The option on one backend only: noted at the option.
    let text = forwarding("", ff, "");
    let r = run(&text);
    assert!(
        noted_at(&r, line_of(&text, "option forwardfor"), XFF_SOME_NOTE),
        "{:?}",
        r.notes
    );
    // It names the backends left uncovered, not the one the option covers.
    let line = line_of(&text, "option forwardfor");
    assert!(noted_at(&r, line, "on backend other,"), "{:?}", r.notes);
    assert!(!noted_at(&r, line, "backend app"), "{:?}", r.notes);
    let text = forwarding(ff, "", "");
    assert!(!xff_some(&run(&text)));
    let text = forwarding("", "", "");
    assert!(
        !xff_some(&run(&text)),
        "nothing sets it anywhere: no anchor"
    );
    let text = format!(
        "{}backend third\n server c 127.0.0.1:19003\n",
        forwarding(" use_backend third if { path_beg /t }", ff, "")
    );
    let r = run(&text);
    assert!(
        noted_at(
            &r,
            line_of(&text, "option forwardfor"),
            "on backends other, third,"
        ),
        "{:?}",
        r.notes
    );
    // Two frontends: covered only where both are.
    let two = |web: &str| {
        format!(
            "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n{web}\n \
             default_backend app\nfrontend admin\n bind 127.0.0.1:18081\n \
             option forwardfor\n default_backend app\n\
             backend app\n server a 127.0.0.1:19001\n"
        )
    };
    let r = run(&two(""));
    assert!(xff_some(&r));
    assert!(
        r.notes.iter().any(|n| n.text.contains("on backend app,")),
        "{:?}",
        r.notes
    );
    assert!(!xff_some(&run(&two(ff))));
    assert!(!xff_some(&run(&two(set))));
}

/// Lua and SPOE agents can set any variable, so no variable is known to hold the Host.
#[test]
fn a_host_variable_with_lua_or_spoe_is_refused_naming_them() {
    let rules = " http-request set-var(txn.site) req.hdr(host)\n \
                 http-request set-header X-Site %[var(txn.site)]";
    let lua = format!("global\n lua-load /etc/haproxy/a.lua\n{}", front(rules));
    let spoe = front(&format!(
        " filter spoe engine e config /etc/haproxy/spoe.conf\n{rules}"
    ));
    let per_thread = format!(
        "global\n lua-load-per-thread /etc/haproxy/a.lua\n{}",
        front(rules)
    );
    let action = front(&format!("{rules}\n http-request lua.auth"));
    let fetch = front(&format!("{rules}\n http-request set-header X-L %[lua.f]"));
    let group = front(&format!("{rules}\n http-request send-spoe-group e g"));
    for (text, why) in [
        (lua, "Lua"),
        (per_thread, "Lua"),
        (action, "Lua"),
        (fetch, "Lua"),
        (spoe, "SPOE"),
        (group, "SPOE"),
    ] {
        let r = run(&text);
        let u = reported(&r, &text, "set-var(txn.site)");
        assert!(u.reason.contains(why), "{why}: {}", u.reason);
        assert!(!rules_text(&r).contains("{host}"), "{}", r.toml);
    }
    // Names that only contain the words are neither.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
                http-request set-var(txn.h) req.hdr(host)\n \
                http-request set-header X-H %[var(txn.h)]\n default_backend evaluation\n\
                backend evaluation\n server a 127.0.0.1:19003\n\
                backend despoe\n server b 127.0.0.1:19004\n";
    let r = run(text);
    nothing_lost(&r);
    assert!(rules_text(&r).contains("{host}"), "{}", r.toml);
}

/// A header set to exactly `%[src]` is the client address, as `{src_ip}` renders it.
#[test]
fn any_header_from_src_uses_the_client_address() {
    let text = front(" http-request set-header X-Client %[src]");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let sent = upstream_headers(&compiled(&r), "example.com", &[]);
    assert_eq!(values(&sent, "x-client"), ["192.0.2.7"]);
    let text = front(" http-request set-header X-Real-IP %[src]");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let sent = upstream_headers(&compiled(&r), "example.com", &[("x-real-ip", "10.1.1.1")]);
    assert_eq!(values(&sent, "x-real-ip"), ["192.0.2.7"]);
    // anvil sets X-Real-IP itself for every request, as it does X-Forwarded-For.
    let text = front(" http-request set-header X-Real-IP %[src] if { method GET }");
    let r = run(&text);
    assert!(approximate(&r, &text, "X-Real-IP").is_security());
    // Another header with a condition is exact.
    let text = front(" http-request set-header X-Client %[src] if { method GET }");
    assert!(run(&text).unsupported.is_empty());
    // When HAProxy's `%[src]` may not be the peer.
    let text =
        front(" http-request set-src hdr_ip(x-real-ip)\n http-request set-header X-Client %[src]");
    let r = run(&text);
    assert!(approximate(&r, &text, "X-Client").is_security());
    // Mixed values stay refused.
    let text = front(" http-request set-header X-Client ip=%[src]");
    reported(&run(&text), &text, "X-Client");
}

#[test]
fn header_values_may_hold_bytes_above_ascii_but_no_control() {
    let text = front(" http-request set-header X-City café");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let sent = upstream_headers(&compiled(&r), "example.com", &[]);
    assert_eq!(sent["x-city"].as_bytes(), "café".as_bytes());
    let text = front(" http-request set-header X-A \"a\\tb\"");
    let r = run(&text);
    let u = reported(&r, &text, "X-A");
    assert!(u.reason.contains("control"), "{}", u.reason);
}

/// HAProxy adds `Cache-Control: no-cache` to a 302, 303 or 307; anvil does not. That is
/// a behaviour note once for the config, never an entry that marks it INCOMPLETE.
#[test]
fn redirect_cache_control_is_one_note() {
    let cache_note = |r: &MapResult| {
        r.notes
            .iter()
            .filter(|n| n.line == 0 && n.text.contains("Cache-Control"))
            .count()
    };
    for code in ["", " code 302", " code 303", " code 307"] {
        let text = front(&format!(
            " http-request redirect prefix https://x.example.net{code}\n \
             http-request redirect location /moved{code} if {{ path /old }}"
        ));
        let r = run(&text);
        assert!(r.unsupported.is_empty(), "{code}: {:#?}", r.unsupported);
        assert!(!r.toml.contains("INCOMPLETE"), "{}", r.toml);
        assert_eq!(cache_note(&r), 1, "{code}: {:?}", r.notes);
        assert!(r.toml.contains("Cache-Control"), "{}", r.toml);
    }
    for code in [" code 301", " code 308"] {
        let text = front(&format!(
            " http-request redirect prefix https://x.example.net{code}"
        ));
        let r = run(&text);
        assert!(r.unsupported.is_empty(), "{code}");
        assert_eq!(cache_note(&r), 0, "{code}: {:?}", r.notes);
    }
    // `redirect scheme https` carries the note, and its only entry is the Host's.
    let text = front(" http-request redirect scheme https");
    let r = run(&text);
    assert_eq!(cache_note(&r), 1, "{:?}", r.notes);
    let u = approximate(&r, &text, "redirect scheme");
    assert!(u.reason.contains("{host}"), "{}", u.reason);
}

#[test]
fn request_set_header_from_the_host_uses_the_host_placeholder() {
    let text = front(" http-request set-header X-Orig-Host %[req.hdr(Host)]");
    let r = run(&text);
    nothing_lost(&r);
    assert!(!approximate(&r, &text, "X-Orig-Host").is_security());
    let sent = upstream_headers(&compiled(&r), "Example.com:8080", &[]);
    assert_eq!(values(&sent, "x-orig-host"), ["example.com"]);
    // After the Host is changed HAProxy copies the new one.
    let text = front(
        " http-request set-header Host a.example.com\n \
         http-request set-header X-Orig-Host %[req.hdr(Host)]",
    );
    let r = run(&text);
    reported(&r, &text, "X-Orig-Host");
    assert!(!r.toml.contains("{host}"), "{}", r.toml);
}

#[test]
fn a_header_from_a_host_variable_uses_the_host_placeholder() {
    let text = front(
        " http-request set-var(txn.site) req.hdr(host),lower\n \
         http-response set-header X-Site %[var(txn.site)]",
    );
    let r = run(&text);
    nothing_lost(&r);
    assert!(r.translated.contains(&line_of(&text, "set-var(txn.site)")));
    assert!(at(&r, line_of(&text, "set-var(txn.site)")).is_empty());
    assert!(!approximate(&r, &text, "X-Site").is_security());
    let p = compiled(&r);
    let decision = evaluate(&p, "Example.com", "/", &[]);
    let mut response = http::HeaderMap::new();
    let host = Host::parse("example.com").unwrap();
    let path = NormalizedPath::parse("/").unwrap();
    let facts = RequestFacts {
        method: &http::Method::GET,
        host: &host,
        path: &path,
        query: None,
        headers: &http::HeaderMap::new(),
        peer_ip: "192.0.2.7".parse().unwrap(),
    };
    anvil_proxy::apply_response_ops(
        &mut response,
        &decision.response_ops,
        &facts,
        decision.client_ip,
    );
    assert_eq!(values(&response, "x-site"), ["example.com"]);

    // A backend's response sees what every frontend reaching it set.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
                http-request set-var(txn.site) req.hdr(host)\n default_backend app\n\
                backend app\n http-response set-header X-Site %[var(txn.site)]\n \
                server a 127.0.0.1:19001\n";
    let r = run(text);
    nothing_lost(&r);
    assert!(
        format!("{:?}", r.config.sites["app"].response).contains("{host}"),
        "{}",
        r.toml
    );

    // A reader anvil does not have keeps the variable's line in the report.
    let text = front(
        " http-request set-var(txn.site) req.hdr(host)\n \
         http-response set-header X-Site %[var(txn.site)]\n \
         http-after-response set-header X-Other %[var(txn.site)]",
    );
    let r = run(&text);
    reported(&r, &text, "set-var(txn.site)");
    // So does a second writer, which may set something else.
    let text = front(
        " http-request set-var(txn.site) req.hdr(host)\n \
         http-request set-var(txn.site) str(x) if { method POST }\n \
         http-response set-header X-Site %[var(txn.site)]",
    );
    let r = run(&text);
    reported(&r, &text, "X-Site");
    assert!(!r.toml.contains("{host}"), "{}", r.toml);
}

#[test]
fn a_capture_of_the_host_is_accounted_with_a_note() {
    let text = front(" http-request capture req.hdr(Host) len 64");
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    let line = line_of(&text, "capture");
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text == "anvil logs Host in every access-log line"),
        "{:?}",
        r.notes
    );
    // Another capture is still reported, as harmless.
    let text = front(" http-request capture req.hdr(user-agent) len 64");
    let r = run(&text);
    assert!(!reported(&r, &text, "capture").is_security());
}

/// The client address the rules leave, for a GET from `peer` carrying `fields`.
fn client_after(p: &Policy, peer: &str, fields: &[(&str, &str)]) -> String {
    let method = http::Method::GET;
    let host = Host::parse("example.com").unwrap();
    let path = NormalizedPath::parse("/").unwrap();
    let headers = header_map(fields);
    let facts = RequestFacts {
        method: &method,
        host: &host,
        path: &path,
        query: None,
        headers: &headers,
        peer_ip: peer.parse().unwrap(),
    };
    p.evaluate("web", &facts, &NoCounters).client_ip.to_string()
}

/// What the import says of a translated `set-src`: emitted, approximate only for the
/// header values anvil reads otherwise.
fn real_ip_entry(r: &MapResult, text: &str) -> Unsupported {
    let u = approximate(r, text, "set-src");
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("comma"), "{}", u.reason);
    u
}

const SET_SRC_NOTE: &str = "rules before this one see the proxy's address, as in HAProxy; \
                            anvil's docs recommend set_real_ip first";

#[test]
fn set_src_from_a_trusted_header_is_set_real_ip_in_place() {
    let text = front(
        " acl from_cdn src 192.0.2.0/24\n acl bad src 198.51.100.7\n \
         http-request set-src hdr(cf-connecting-ip) if from_cdn\n http-request deny if bad",
    );
    let r = run(&text);
    nothing_lost(&r);
    real_ip_entry(&r, &text);
    // Nothing else is reported: the later `src` rule reads the address set-src left.
    assert_eq!(r.unsupported.len(), 1, "{:#?}", r.unsupported);
    let o = out(&r);
    let tp = &o["trusted_proxies"]["from_cdn"];
    assert_eq!(
        tp["header"].as_str(),
        Some("cf-connecting-ip"),
        "{}",
        r.toml
    );
    let list = tp["list"].as_str().unwrap();
    assert_eq!(
        o["lists"][list]["kind"].as_str(),
        Some("cidr"),
        "{}",
        r.toml
    );
    let rules = o["listeners"][0]["rules"].as_array().unwrap();
    assert_eq!(
        rules[0]["then"][0]["set_real_ip"].as_str(),
        Some("from_cdn"),
        "{}",
        r.toml
    );
    assert!(
        rules[0]
            .get("match")
            .is_none_or(|m| m.as_table().unwrap().is_empty())
    );
    assert!(rules[1]["then"][0].get("deny").is_some(), "{}", r.toml);
    let p = compiled(&r);
    let cdn = [("cf-connecting-ip", "198.51.100.7")];
    // A request through a listed proxy is the client the header names.
    let got = decide_with(&p, "GET", "example.com", "/", "192.0.2.10", &cdn);
    assert!(matches!(got, Outcome::Deny { .. }), "{got:?}");
    let other = [("cf-connecting-ip", "198.51.100.8")];
    let got = decide_with(&p, "GET", "example.com", "/", "192.0.2.10", &other);
    assert_eq!(got, proxy("app"));
    // From a peer that is not listed the header is ignored.
    let got = decide_with(&p, "GET", "example.com", "/", "203.0.113.5", &cdn);
    assert_eq!(got, proxy("app"));
    assert_eq!(client_after(&p, "203.0.113.5", &cdn), "203.0.113.5");
    // `req.hdr` is the same fetch.
    let text = text.replace("hdr(cf-connecting-ip)", "req.hdr(CF-Connecting-IP)");
    let r = run(&text);
    nothing_lost(&r);
    assert_eq!(
        out(&r)["trusted_proxies"]["from_cdn"]["header"].as_str(),
        Some("cf-connecting-ip")
    );
    let got = decide_with(&compiled(&r), "GET", "example.com", "/", "192.0.2.10", &cdn);
    assert!(matches!(got, Outcome::Deny { .. }), "{got:?}");
}

#[test]
fn set_src_reads_the_header_as_haproxy_does_where_it_says_so() {
    let text = front(" acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if cdn");
    let r = run(&text);
    let u = real_ip_entry(&r, &text);
    let p = compiled(&r);
    let peer = "192.0.2.10";
    // Exact: one value that is an address, with spaces around it or not.
    for (value, want) in [
        ("198.51.100.7", "198.51.100.7"),
        (" 198.51.100.7 ", "198.51.100.7"),
        ("2001:db8::7", "2001:db8::7"),
        // Not an address to either: the address stays the peer's.
        ("[2001:db8::7]", peer),
        ("[2001:db8::7]:443", peer),
        ("not-an-address", peer),
        ("", peer),
        ("198.51.100.7,", peer),
    ] {
        assert_eq!(
            client_after(&p, peer, &[("x-client", value)]),
            want,
            "{value:?}"
        );
    }
    assert_eq!(client_after(&p, peer, &[]), peer);
    // Both take the last value of a list or of a repeated header.
    for fields in [
        &[("x-client", "198.51.100.7, 198.51.100.8")][..],
        &[("x-client", "198.51.100.7"), ("x-client", "198.51.100.8")][..],
    ] {
        assert_eq!(client_after(&p, peer, fields), "198.51.100.8", "{fields:?}");
    }
    // Where HAProxy takes a last value that is a trusted address, or reads an IPv4
    // address up to what follows it, anvil does otherwise; the report says so.
    let fields = [("x-client", "198.51.100.7, 192.0.2.9")];
    assert_eq!(client_after(&p, peer, &fields), "198.51.100.7");
    for value in ["198.51.100.7:443", "198.051.100.7"] {
        let got = client_after(&p, peer, &[("x-client", value)]);
        assert_eq!(got, peer, "{value:?}");
    }
    for words in [
        "comma",
        "repeated",
        "trusted",
        "leading zeros",
        "192.0.2.1:443",
    ] {
        assert!(u.reason.contains(words), "{words}: {}", u.reason);
    }
}

#[test]
fn set_src_trusts_exactly_the_peers_haproxy_matches() {
    let dir = tempfile::tempdir().unwrap();
    // (pattern, trusted peers, other peers)
    let cases: [(&str, &[&str], &[&str]); 6] = [
        // A bare address is one address.
        (
            "192.0.2.1",
            &[
                "192.0.2.1",
                "::ffff:192.0.2.1",
                "2002:c000:201::7",
                "::192.0.2.1",
            ],
            &["192.0.2.2", "2001:db8::c000:201"],
        ),
        (
            "2001:db8::1",
            &["2001:db8::1"],
            &["2001:db8::2", "192.0.2.1"],
        ),
        (
            "192.0.2.77/24",
            &["192.0.2.9", "2002:c000:2ff:1::", "::192.0.2.200"],
            &["192.0.3.1", "2002:c000:300::"],
        ),
        (
            "::ffff:0:0/96",
            &["203.0.113.1"],
            &["2001:db8::1", "::203.0.113.1"],
        ),
        (
            "::ffff:192.0.2.1/80",
            &["203.0.113.1", "::1"],
            &["2001:db8::1", "::1:0:0:1"],
        ),
        (
            "2001:db8::/32",
            &["2001:db8::5"],
            &["203.0.113.1", "2001:db9::"],
        ),
    ];
    let header = [("x-client", "198.51.100.7")];
    for (pattern, yes, no) in cases {
        std::fs::write(dir.path().join("p.lst"), format!("{pattern}\n")).unwrap();
        for source in [pattern.to_string(), "-f p.lst".to_string()] {
            let text = front(&format!(
                " acl cdn src {source}\n http-request set-src hdr(x-client) if cdn"
            ));
            let r = run_in(dir.path(), &text);
            nothing_lost(&r);
            let p = compiled(&r);
            for (peers, trusted) in [(yes, true), (no, false)] {
                for peer in peers {
                    let got = client_after(&p, peer, &header);
                    assert_eq!(
                        got == "198.51.100.7",
                        trusted,
                        "{source} {peer}: {}",
                        r.toml
                    );
                }
            }
        }
    }
    // Several lines, inline values and files together, are one list.
    std::fs::write(dir.path().join("v6.lst"), "# edge\n2001:db8::/32\n").unwrap();
    std::fs::write(dir.path().join("v4.lst"), "203.0.113.0/24\n").unwrap();
    let text = front(
        " acl cdn src 192.0.2.0/24 198.51.100.1\n acl cdn src -f v6.lst -f v4.lst\n \
         http-request set-src hdr(x-client) if cdn",
    );
    let r = run_in(dir.path(), &text);
    nothing_lost(&r);
    let p = compiled(&r);
    for peer in ["192.0.2.9", "198.51.100.1", "2001:db8::9", "203.0.113.9"] {
        assert_eq!(client_after(&p, peer, &header), "198.51.100.7", "{peer}");
    }
    for peer in ["198.51.100.2", "2001:db9::1", "192.0.3.1"] {
        assert_eq!(client_after(&p, peer, &header), peer, "{peer}");
    }
    // A list file anvil cannot read as HAProxy does refuses the rule, as for any `src`.
    std::fs::write(
        dir.path().join("bad.lst"),
        "192.0.2.0/24\nedge.example.com\n",
    )
    .unwrap();
    for (acl, why) in [
        ("src -f bad.lst", "list file line 2"),
        ("src -f /etc/haproxy/cdn.lst", "absolute"),
        ("src -f missing.lst", "cannot be read"),
    ] {
        let text = front(&format!(
            " acl cdn {acl}\n http-request set-src hdr(x-client) if cdn"
        ));
        let r = run_in(dir.path(), &text);
        let u = reported(&r, &text, "set-src");
        assert!(
            !u.is_approximate() && u.is_security(),
            "{acl}: {}",
            u.reason
        );
        assert!(
            r.unsupported.iter().any(|u| u.reason.contains(why)),
            "{acl}: {:#?}",
            r.unsupported
        );
        assert!(out(&r).get("trusted_proxies").is_none(), "{}", r.toml);
    }
}

/// The list file read for a trusted proxy is bounded as every list file is.
#[test]
fn a_trusted_proxy_list_file_is_read_up_to_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let limit = 4 * 1024 * 1024;
    let entry = "192.0.2.0/24\n";
    let mut text = String::from(entry);
    let comment = format!("#{}\n", "x".repeat(1000));
    while text.len() + comment.len() <= limit {
        text.push_str(&comment);
    }
    text.push_str(&"\n".repeat(limit - text.len()));
    assert_eq!(text.len(), limit);
    std::fs::write(dir.path().join("cdn.lst"), &text).unwrap();
    let cfg = front(" acl cdn src -f cdn.lst\n http-request set-src hdr(x-client) if cdn");
    let r = run_in(dir.path(), &cfg);
    nothing_lost(&r);
    let p = compiled(&r);
    assert_eq!(
        client_after(&p, "192.0.2.9", &[("x-client", "198.51.100.7")]),
        "198.51.100.7"
    );
    text.push('\n');
    std::fs::write(dir.path().join("cdn.lst"), &text).unwrap();
    let r = run_in(dir.path(), &cfg);
    let u = reported(&r, &cfg, "set-src");
    assert!(!u.is_approximate(), "{}", u.reason);
    assert!(
        r.unsupported.iter().any(|u| u.reason.contains("4 MiB")),
        "{:#?}",
        r.unsupported
    );
}

#[test]
fn set_src_after_a_rule_reading_the_address_keeps_its_place_with_a_note() {
    let head = " stick-table type ip size 10 expire 1m store http_req_rate(10s)\n \
                acl cdn src 192.0.2.0/24\n";
    let set_src = " http-request set-src hdr(x-client) if cdn";
    for before in [
        " http-request track-sc0 src",
        " acl bad src 198.51.100.9\n http-request deny if bad",
        " http-request track-sc0 src\n acl fast sc0_http_req_rate gt 5\n \
          http-request deny if fast",
    ] {
        let text = front(&format!("{head}{before}\n{set_src}"));
        let r = run(&text);
        nothing_lost(&r);
        let line = line_of(&text, "set-src");
        assert!(
            r.notes
                .iter()
                .any(|n| n.line == line && n.text == SET_SRC_NOTE),
            "{before}: {:#?}",
            r.notes
        );
        // The order is HAProxy's.
        let rules = rules_text(&r);
        let real_ip = rules.find("SetRealIp").unwrap();
        let first = rules.find("Track").or(rules.find("Deny")).unwrap();
        assert!(first < real_ip, "{before}: {rules}");
        compiled(&r);
    }
    // A track in the frontend comes before a set-src in the backend.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
                stick-table type ip size 10 expire 1m store http_req_rate(10s)\n \
                http-request track-sc0 src\n default_backend app\nbackend app\n \
                acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if cdn\n \
                server a 127.0.0.1:19001\n";
    let r = run(text);
    nothing_lost(&r);
    let line = line_of(text, "set-src");
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text == SET_SRC_NOTE),
        "{:#?}",
        r.notes
    );
    let p = compiled(&r);
    assert_eq!(
        client_after(&p, "192.0.2.9", &[("x-client", "198.51.100.7")]),
        "198.51.100.7"
    );
    // So does a use_backend reading the address.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
                acl office src 198.51.100.0/24\n use_backend app if office\n \
                default_backend app\nbackend app\n acl cdn src 192.0.2.0/24\n \
                http-request set-src hdr(x-client) if cdn\n server a 127.0.0.1:19001\n";
    let r = run(text);
    let line = line_of(text, "set-src");
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text == SET_SRC_NOTE)
    );
    // With nothing before it, no note.
    let text = front(&format!("{head}{set_src}\n http-request track-sc0 src"));
    let r = run(&text);
    nothing_lost(&r);
    assert!(
        !r.notes.iter().any(|n| n.text == SET_SRC_NOTE),
        "{:#?}",
        r.notes
    );
}

#[test]
fn set_src_with_any_other_condition_or_fetch_is_refused() {
    let dir = tempfile::tempdir().unwrap();
    let acls = " acl cdn src 192.0.2.0/24\n acl p path_beg /a\n \
                acl mixed src 192.0.2.0/24\n acl mixed path_beg /a\n";
    for rule in [
        "set-src hdr(x) if { path_beg /a }",
        "set-src hdr(x) if { src 192.0.2.0/24 }",
        "set-src hdr(x)",
        "set-src hdr(x) if !cdn",
        "set-src hdr(x) unless cdn",
        "set-src hdr(x) if cdn p",
        "set-src hdr(x) if cdn || p",
        "set-src hdr(x) if p",
        "set-src hdr(x) if mixed",
        "set-src hdr(x) if nowhere",
        "set-src hdr(x,1) if cdn",
        "set-src hdr(x,-1) if cdn",
        "set-src hdr_ip(x) if cdn",
        "set-src hdr(x),ipmask(24) if cdn",
        "set-src req.fhdr(x) if cdn",
        "set-src src if cdn",
        "set-src hdr(host) if cdn",
        "set-src hdr(x) y if cdn",
    ] {
        let text = front(&format!("{acls} http-request {rule}"));
        let r = run_in(dir.path(), &text);
        let u = reported(&r, &text, "set-src");
        assert!(
            !u.is_approximate() && u.is_security(),
            "{rule}: {}",
            u.reason
        );
        assert!(!rules_text(&r).contains("SetRealIp"), "{rule}: {}", r.toml);
        assert!(
            out(&r).get("trusted_proxies").is_none(),
            "{rule}: {}",
            r.toml
        );
        compiled(&r);
    }
    // An ACL with flags anvil has no equivalent for, or declared in defaults.
    for acl in [
        " acl cdn src -i 192.0.2.0/24",
        " acl cdn src -m str 192.0.2.1",
    ] {
        let text = front(&format!("{acl}\n http-request set-src hdr(x) if cdn"));
        let r = run(&text);
        assert!(!reported(&r, &text, "set-src").is_approximate(), "{acl}");
    }
    let text = "defaults\n mode http\n acl cdn src 192.0.2.0/24\nfrontend web\n \
                bind 127.0.0.1:18080\n http-request set-src hdr(x) if cdn\n \
                default_backend app\nbackend app\n server a 127.0.0.1:19001\n";
    let r = run(text);
    assert!(!reported(&r, text, "set-src").is_approximate());
    // A header an earlier rule changed: anvil reads the header as received.
    let text = front(
        " acl cdn src 192.0.2.0/24\n http-request set-header x-client 198.51.100.1\n \
         http-request set-src hdr(x-client) if cdn",
    );
    let r = run(&text);
    assert!(!reported(&r, &text, "set-src").is_approximate());
    // An earlier set-src that is not translated changes the address the list is
    // compared with.
    let text = front(
        " acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-a)\n \
         http-request set-src hdr(x-client) if cdn",
    );
    let r = run(&text);
    assert!(!reported(&r, &text, "hdr(x-client)").is_approximate());
}

#[test]
fn trusted_proxy_names_never_collide() {
    // One ACL, two headers: two trusted proxies; the same header again: the same one.
    let text = front(
        " acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-a) if cdn\n \
         http-request set-src hdr(x-b) if cdn\n http-request set-src hdr(x-a) if cdn",
    );
    let r = run(&text);
    nothing_lost(&r);
    let o = out(&r);
    let tp = o["trusted_proxies"].as_table().unwrap();
    assert_eq!(tp.len(), 2, "{}", r.toml);
    assert_eq!(tp["cdn"]["header"].as_str(), Some("x-a"));
    assert_eq!(tp["cdn-2"]["header"].as_str(), Some("x-b"));
    let rules = o["listeners"][0]["rules"].as_array().unwrap();
    let names: Vec<_> = rules
        .iter()
        .map(|r| r["then"][0]["set_real_ip"].as_str().unwrap())
        .collect();
    assert_eq!(names, ["cdn", "cdn-2", "cdn"]);
    let p = compiled(&r);
    // x-a gives 192.0.2.50, still listed, so x-b is read from it; x-a again comes from
    // 198.51.100.7, which is not listed.
    let got = client_after(
        &p,
        "192.0.2.9",
        &[("x-a", "192.0.2.50"), ("x-b", "198.51.100.7")],
    );
    assert_eq!(got, "198.51.100.7");
    // The same name in two sections with different lists.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
                acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-a) if cdn\n \
                default_backend app\nbackend app\n acl cdn src 203.0.113.0/24\n \
                http-request set-src hdr(x-a) if cdn\n server a 127.0.0.1:19001\n";
    let r = run(text);
    nothing_lost(&r);
    let o = out(&r);
    let tp = o["trusted_proxies"].as_table().unwrap();
    assert_eq!(tp.len(), 2, "{}", r.toml);
    assert_ne!(tp["cdn"]["list"], tp["cdn-2"]["list"], "{}", r.toml);
    compiled(&r);
    // HAProxy's other name characters are kept, as a quoted key.
    let text = front(
        " acl cdn.v4:edge-1_a src 192.0.2.0/24\n http-request set-src hdr(x-a) if cdn.v4:edge-1_a",
    );
    let r = run(&text);
    nothing_lost(&r);
    assert!(
        out(&r)["trusted_proxies"].get("cdn.v4:edge-1_a").is_some(),
        "{}",
        r.toml
    );
    let p = compiled(&r);
    assert_eq!(
        client_after(&p, "192.0.2.9", &[("x-a", "198.51.100.7")]),
        "198.51.100.7"
    );
    // A name HAProxy refuses is not guessed at.
    let text = front(" acl cdn/x src 192.0.2.0/24\n http-request set-src hdr(x-a) if cdn/x");
    let r = run(&text);
    let u = reported(&r, &text, "set-src");
    assert!(u.reason.contains("name"), "{}", u.reason);
}

/// A `%[src]` after a translated set-src is the address anvil has there too.
#[test]
fn src_headers_follow_a_translated_set_src_in_order() {
    let set_src = " acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if cdn";
    let header = [("x-client", "198.51.100.7")];
    for (name, before) in [
        ("X-Forwarded-For", true),
        ("X-Forwarded-For", false),
        ("X-Peer", true),
        ("X-Peer", false),
    ] {
        let set = format!(" http-request set-header {name} %[src]");
        let body = if before {
            format!("{set}\n{set_src}")
        } else {
            format!("{set_src}\n{set}")
        };
        let text = front(&body);
        let r = run(&text);
        nothing_lost(&r);
        let line = line_of(&text, "set-header");
        assert!(at(&r, line).is_empty(), "{body}: {:#?}", r.unsupported);
        let sent = upstream_headers(&compiled(&r), "example.com", &header);
        // `upstream_headers` sends from 192.0.2.7, a listed proxy.
        let want = if before { "192.0.2.7" } else { "198.51.100.7" };
        assert_eq!(values(&sent, &name.to_ascii_lowercase()), [want], "{body}");
        // anvil's own headers carry the client address after set_real_ip.
        if name != "X-Forwarded-For" {
            assert_eq!(values(&sent, "x-forwarded-for"), ["198.51.100.7"], "{body}");
        }
        assert_eq!(values(&sent, "x-real-ip"), ["198.51.100.7"], "{body}");
    }
    // A set-src that is not translated still marks them.
    for change in [
        " acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if !cdn",
        " tcp-request content set-src hdr_ip(x-client)",
    ] {
        let text = front(&format!("{change}\n http-request set-header X-Peer %[src]"));
        let r = run(&text);
        assert!(approximate(&r, &text, "X-Peer").is_security(), "{change}");
    }
    // As does one in another section, translated in one place and not the other.
    let text = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
                http-request set-header X-Peer %[src]\n default_backend app\nbackend app\n \
                http-request set-src hdr(x-client) if { path_beg /a }\n \
                server a 127.0.0.1:19001\n";
    let r = run(text);
    assert!(approximate(&r, text, "X-Peer").is_security());
}

#[test]
fn trusted_proxies_note_their_exemption_from_per_address_limits() {
    let text = front(" acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if cdn");
    let r = run(&text);
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == 0 && n.text.contains("max_connections_per_ip")),
        "{:#?}",
        r.notes
    );
    let r = run(&front(""));
    assert!(
        !r.notes
            .iter()
            .any(|n| n.text.contains("max_connections_per_ip"))
    );
}

/// The `[lists]` file a trusted proxy names.
fn trusted_list<'r>(r: &'r MapResult, name: &str) -> &'r anvil_haproxy::CopiedFile {
    let o = out(r);
    let list = o["trusted_proxies"][name]["list"]
        .as_str()
        .unwrap()
        .to_string();
    let file = o["lists"][&list]["file"].as_str().unwrap().to_string();
    r.copied_files.iter().find(|f| f.target == file).unwrap()
}

#[test]
fn a_merged_trusted_list_holds_each_source_once() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.lst"), "192.0.2.0/24\n2001:db8::/32\n").unwrap();
    std::fs::write(dir.path().join("b.lst"), "203.0.113.0/24\n2001:db8::/32\n").unwrap();
    let mut body = String::new();
    for _ in 0..50 {
        body.push_str(" acl cdn src -f a.lst -f ./a.lst\n");
    }
    body.push_str(" acl cdn src -f b.lst 198.51.100.1 198.51.100.1\n");
    body.push_str(" http-request set-src hdr(x-client) if cdn");
    let text = front(&body);
    let r = run_in(dir.path(), &text);
    nothing_lost(&r);
    let file = trusted_list(&r, "cdn");
    let lines: Vec<&str> = file
        .contents
        .lines()
        .filter(|l| !l.starts_with('#'))
        .collect();
    let mut once = lines.clone();
    once.sort();
    once.dedup();
    assert_eq!(lines.len(), once.len(), "{}", file.contents);
    // Only the merged list is written: nothing names a copy of a.lst or b.lst.
    assert_eq!(r.copied_files.len(), 1, "{:#?}", r.copied_files);
    let p = compiled(&r);
    for peer in ["192.0.2.9", "2001:db8::9", "203.0.113.9", "198.51.100.1"] {
        assert_eq!(
            client_after(&p, peer, &[("x-client", "198.51.100.7")]),
            "198.51.100.7",
            "{peer}"
        );
    }
    // A file another rule also reads stays.
    let text = front(
        " acl cdn src -f a.lst\n acl cdn src -f b.lst\n acl a src -f a.lst\n \
         http-request deny if a\n http-request set-src hdr(x-client) if cdn",
    );
    let r = run_in(dir.path(), &text);
    nothing_lost(&r);
    assert_eq!(r.copied_files.len(), 2, "{:#?}", r.copied_files);
    compiled(&r);
}

/// A merged list is written up to 4 MiB, as much as one list file read.
#[test]
fn a_merged_trusted_list_is_written_up_to_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let limit = 4 * 1024 * 1024;
    let header = "# generated by anvil import haproxy\n";
    // Networks written as anvil writes them, in two lengths.
    let long = |n: usize| {
        format!(
            "2001:db8:{:x}:{:x}::/64\n",
            0x1000 + n / 0xe000,
            0x1000 + n % 0xe000
        )
    };
    let short = |n: usize| {
        format!(
            "2001:db8:{:x}:{:x}::/64\n",
            0x1000 + n / 0xf00,
            0x100 + n % 0xf00
        )
    };
    let (la, lb) = (long(0).len(), short(0).len());
    assert_eq!(la, lb + 1);
    let room = limit - header.len();
    let a = (0..lb)
        .find(|a| (room - a * la).is_multiple_of(lb))
        .unwrap();
    let b = (room - a * la) / lb;
    let write = |a: usize, b: usize| {
        let lines: Vec<String> = (0..a).map(long).chain((0..b).map(short)).collect();
        let half = lines.len() / 2;
        std::fs::write(dir.path().join("one.lst"), lines[..half].concat()).unwrap();
        std::fs::write(dir.path().join("two.lst"), lines[half..].concat()).unwrap();
    };
    let text =
        front(" acl cdn src -f one.lst -f two.lst\n http-request set-src hdr(x-client) if cdn");
    write(a, b);
    let r = run_in(dir.path(), &text);
    nothing_lost(&r);
    assert_eq!(trusted_list(&r, "cdn").contents.len(), limit);
    // One byte more: a short network written long.
    write(a + 1, b - 1);
    let r = run_in(dir.path(), &text);
    let u = reported(&r, &text, "set-src");
    assert!(!u.is_approximate() && u.is_security(), "{}", u.reason);
    assert!(u.reason.contains("4 MiB"), "{}", u.reason);
    assert!(out(&r).get("trusted_proxies").is_none());
    assert!(r.copied_files.is_empty(), "{:#?}", r.copied_files);
}

/// A PROXY header changes the address a `src` ACL reads, as an untranslated set-src does.
#[test]
fn src_after_a_proxy_header_is_refused() {
    for change in [
        " tcp-request connection expect-proxy layer4 if { src 10.0.0.0/8 }",
        " tcp-request connection expect-netscaler-cip layer4",
        " bind 127.0.0.1:18081 accept-proxy",
        " bind 127.0.0.1:18081 accept-netscaler-cip 1234",
    ] {
        for rule in [
            " acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if cdn",
            " acl bad src 198.51.100.7\n http-request deny if bad",
        ] {
            let text = front(&format!("{change}\n{rule}"));
            let r = run(&text);
            let line = line_of(&text, " http-request");
            let u = at(&r, line);
            assert!(
                u.iter().any(|u| !u.is_approximate() && u.is_security()),
                "{change} {rule}: {:#?}",
                r.unsupported
            );
            compiled(&r);
        }
    }
}

#[test]
fn set_src_names_haproxy_versions_that_keep_the_address() {
    let text = front(
        " acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if cdn\n \
         http-request set-header X-Peer %[src]",
    );
    let r = run(&text);
    nothing_lost(&r);
    let u = real_ip_entry(&r, &text);
    assert!(
        u.reason.contains("2.5") && u.reason.contains("connection"),
        "{}",
        u.reason
    );
    // The header line stays exact, and points at the set-src.
    let line = line_of(&text, "X-Peer");
    assert!(at(&r, line).is_empty(), "{:#?}", r.unsupported);
    let set_src = line_of(&text, "set-src");
    assert!(
        r.notes.iter().any(|n| n.line == line
            && n.text.contains(&format!("line {set_src}"))
            && n.text.contains("2.5")),
        "{:#?}",
        r.notes
    );
    // Without a set-src before it, no such note.
    let text = front(" http-request set-header X-Peer %[src]");
    let r = run(&text);
    let line = line_of(&text, "X-Peer");
    assert!(!r.notes.iter().any(|n| n.line == line), "{:#?}", r.notes);
}

#[test]
fn set_src_counts_every_earlier_reader_of_the_address() {
    let backend = "backend app\n acl cdn src 192.0.2.0/24\n \
                   http-request set-src hdr(x-client) if cdn\n server a 127.0.0.1:19001\n";
    for reader in [
        " acl office src 198.51.100.0/24\n redirect location /office code 302 if office",
        " http-request set-header X-B %[base32+src]",
        " http-request set-header X-B %[url32+src]",
        " monitor-uri /health\n acl bad src 198.51.100.7\n monitor fail if bad",
    ] {
        let text = format!(
            "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n{reader}\n \
             default_backend app\n{backend}"
        );
        let r = run(&text);
        let line = line_of(&text, "set-src");
        assert!(
            r.notes
                .iter()
                .any(|n| n.line == line && n.text == SET_SRC_NOTE),
            "{reader}: {:#?}",
            r.notes
        );
    }
    // HAProxy answers the monitor URI before any http-request rule.
    let text = front(
        " monitor-uri /health\n acl bad src 198.51.100.7\n monitor fail if bad\n \
         acl cdn src 192.0.2.0/24\n http-request set-src hdr(x-client) if cdn",
    );
    let r = run(&text);
    let line = line_of(&text, "set-src");
    assert!(
        r.notes
            .iter()
            .any(|n| n.line == line && n.text == SET_SRC_NOTE),
        "{:#?}",
        r.notes
    );
}

// Server TLS, per-backend timeouts and health checks (spec 4.12 to 4.14).

/// One frontend sending everything to backend `app`, whose lines are `body`.
fn backend(body: &str) -> String {
    format!(
        "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n default_backend app\n\
         backend app\n{body}\n"
    )
}

fn health_of(r: &MapResult) -> Option<&anvil_config::schema::HealthCheck> {
    r.config
        .upstreams
        .get("app")
        .and_then(|u| u.health.as_ref())
}

fn rstatus(re: &str) -> (String, MapResult) {
    let text = backend(&format!(
        " option httpchk GET /h HTTP/1.1 a.example.com\n http-check expect rstatus {re}\n \
         server a 192.0.2.10:80 check"
    ));
    let r = run(&text);
    (text, r)
}

#[test]
fn rstatus_becomes_the_codes_it_matches() {
    for (re, want) in [
        ("^200$", "200"),
        ("^2[0-9][0-9]$", "2xx"),
        ("^(200|301)$", "200,301"),
        ("^5..$|^200$", "200,5xx"),
        ("^2\\d\\d$", "2xx"),
        ("^[23][0-9][0-9]$", "2xx,3xx"),
        ("^(?i)20[04]$", "200,204"),
        ("^2", "2xx"),
    ] {
        let (_, r) = rstatus(re);
        let got = health_of(&r).and_then(|h| h.expect_status.clone());
        assert_eq!(got.as_deref(), Some(want), "{re}: {:#?}", r.unsupported);
        nothing_lost(&r);
        compiled(&r);
    }
}

/// HAProxy searches the status code text for the regex: an unanchored pattern matches
/// any code holding it. The emitted set accepts exactly those codes.
#[test]
fn rstatus_is_searched_like_haproxy_does() {
    type Holds = fn(&str) -> bool;
    let cases: [(&str, Holds); 5] = [
        ("2", |s| s.contains('2')),
        ("0$", |s| s.ends_with('0')),
        ("^1|9$", |s| s.starts_with('1') || s.ends_with('9')),
        ("[45]0", |s| s.contains("40") || s.contains("50")),
        ("^3.[17]", |s| {
            s.starts_with('3') && (s.ends_with('1') || s.ends_with('7'))
        }),
    ];
    for (re, matches) in cases {
        let (_, r) = rstatus(re);
        let got = health_of(&r)
            .and_then(|h| h.expect_status.clone())
            .unwrap_or_else(|| panic!("{re}: {:#?}", r.unsupported));
        let set = anvil_config::schema::ExpectStatus::parse(&got).unwrap();
        for code in 100..=599u16 {
            assert_eq!(
                set.matches(code),
                matches(&code.to_string()),
                "{re} on {code}: {got}"
            );
        }
        compiled(&r);
    }
}

#[test]
fn rstatus_without_a_code_or_unlike_in_pcre_is_refused() {
    for (re, why) in [
        ("^9", "no status code from 100 to 599"),
        ("^2..$x", "no status code from 100 to 599"),
        ("^(?=2)", "lookahead"),
        ("^2\\z", "anchor"),
        ("^(2", "regex"),
        // HAProxy's tokenizer reads `\x32` as `2`; `\\x32` reaches the regex as `\x32`.
        ("^\\\\x32", "hex escape"),
    ] {
        let (text, r) = rstatus(re);
        assert!(health_of(&r).is_none(), "{re}: {}", r.toml);
        let u = reported(&r, &text, "rstatus");
        assert!(u.reason.contains(why), "{re}: {}", u.reason);
        compiled(&r);
    }
}

/// Codes outside 100 to 599 are not in anvil's expect_status: a server answering one
/// passes HAProxy's check and fails anvil's.
#[test]
fn rstatus_matching_codes_anvil_cannot_list_is_approximate() {
    let (text, r) = rstatus("^[0-9]{3}$");
    let got = health_of(&r).and_then(|h| h.expect_status.clone());
    assert_eq!(got.as_deref(), Some("1xx,2xx,3xx,4xx,5xx"));
    let u = approximate(&r, &text, "rstatus");
    assert!(u.reason.contains("100 to 599"), "{}", u.reason);
    // anvil fails such a server where HAProxy passes it: stricter, not a security gap.
    assert!(!u.is_security(), "{}", u.reason);
    let (text, r) = rstatus("^2");
    assert!(at(&r, line_of(&text, "rstatus")).is_empty());
}

/// The codes are read from the regex as PCRE reads it, which the report says.
#[test]
fn rstatus_notes_that_it_assumes_pcre() {
    for re in ["^2", "^[0-9]{3}$"] {
        let (text, r) = rstatus(re);
        let line = line_of(&text, "rstatus");
        assert!(
            r.notes
                .iter()
                .any(|n| n.line == line && n.text.contains("PCRE")),
            "{re}: {:#?}",
            r.notes
        );
    }
}

#[test]
fn http_check_send_headers_go_to_host_and_headers() {
    let text = backend(
        " option httpchk\n http-check send meth GET uri /h ver HTTP/1.1 hdr Host \
         a.example.com hdr X-Probe yes\n server a 192.0.2.10:80 check",
    );
    let r = run(&text);
    let v = out(&r);
    let h = &v["upstreams"]["app"]["health"];
    assert_eq!(h["host"].as_str(), Some("a.example.com"));
    assert_eq!(h["headers"], table("X-Probe = \"yes\""));
    assert!(h.get("kind").is_none() || h["kind"].as_str() == Some("http"));
    nothing_lost(&r);
    compiled(&r);
}

#[test]
fn http_check_headers_anvil_refuses_refuse_the_check() {
    for (hdr, why) in [
        ("hdr Connection close", "\"Connection\""),
        ("hdr User-Agent probe", "\"User-Agent\""),
        ("hdr Content-Length 0", "\"Content-Length\""),
        ("hdr Transfer-Encoding chunked", "\"Transfer-Encoding\""),
        ("hdr TE trailers", "\"TE\""),
        ("hdr Upgrade h2c", "\"Upgrade\""),
        ("hdr Expect 100-continue", "\"Expect\""),
        ("hdr X-A 1 hdr x-a 2", "twice"),
        ("hdr Host a.example.com hdr Host b.example.com", "Host"),
        ("hdr X-A %[src]", "log-format"),
        ("hdr X-A \"a\\tb\"", "visible ASCII"),
        ("hdr X-A", "send"),
    ] {
        let text = backend(&format!(
            " option httpchk\n http-check send meth GET uri /h {hdr}\n \
             server a 192.0.2.10:80 check"
        ));
        let r = run(&text);
        assert!(health_of(&r).is_none(), "{hdr}: {}", r.toml);
        let u = reported(&r, &text, "http-check send");
        assert!(u.reason.contains(why), "{hdr}: {}", u.reason);
        compiled(&r);
    }
}

/// anvil sends at most 16 extra headers.
#[test]
fn http_check_headers_are_bounded() {
    let headers = |n: usize| -> String { (0..n).map(|i| format!(" hdr X-H{i} v")).collect() };
    let text = backend(&format!(
        " option httpchk\n http-check send meth GET uri /h{}\n server a 192.0.2.10:80 check",
        headers(16)
    ));
    let r = run(&text);
    assert_eq!(health_of(&r).unwrap().headers.as_ref().unwrap().len(), 16);
    compiled(&r);
    let text = backend(&format!(
        " option httpchk\n http-check send meth GET uri /h{}\n server a 192.0.2.10:80 check",
        headers(17)
    ));
    let r = run(&text);
    assert!(health_of(&r).is_none(), "{}", r.toml);
    let u = reported(&r, &text, "http-check send");
    assert!(u.reason.contains("at most 16"), "{}", u.reason);
}

/// A check header value may be a credential: the report never shows one.
#[test]
fn http_check_header_values_are_not_reported() {
    let text = backend(
        " option httpchk\n http-check send meth GET uri /h hdr X-Probe s3cr3tvalue \
         hdr Connection close\n server a 192.0.2.10:80 check",
    );
    let r = run(&text);
    reported(&r, &text, "http-check send");
    assert!(
        !r.report_text().contains("s3cr3tvalue"),
        "{}",
        r.report_text()
    );
    assert!(!format!("{:?}", r.unsupported).contains("s3cr3tvalue"));
    assert!(!r.note_lines().concat().contains("s3cr3tvalue"));
    // Emitted, the value is in the config and nowhere in the report.
    let text = backend(
        " option httpchk\n http-check send meth GET uri /h hdr X-Probe s3cr3tvalue\n \
         server a 192.0.2.10:80 check",
    );
    let r = run(&text);
    assert!(r.toml.contains("s3cr3tvalue"));
    assert!(!r.report_text().contains("s3cr3tvalue"));
    assert!(!r.note_lines().concat().contains("s3cr3tvalue"));
}

#[test]
fn check_without_httpchk_is_a_tcp_check() {
    let text = backend(" server a 192.0.2.10:80 check inter 3s rise 4 fall 5");
    let r = run(&text);
    let v = out(&r);
    assert_eq!(
        v["upstreams"]["app"]["health"],
        table(
            r#"
            kind = "tcp"
            interval = "3000ms"
            timeout = "2999ms"
            rise = 4
            fall = 5
            "#
        )
    );
    nothing_lost(&r);
    approximate(&r, &text, "server a");
    compiled(&r);
}

#[test]
fn other_check_kinds_are_not_tcp_checks() {
    for option in [
        "option tcp-check",
        "option ssl-hello-chk",
        "option mysql-check",
        "option pgsql-check user u",
        "option redis-check",
        "option smtpchk",
        "option ldap-check",
        "option external-check",
        "option spop-check",
        "http-check expect status 200",
    ] {
        let text = backend(&format!(" {option}\n server a 192.0.2.10:80 check"));
        let r = run(&text);
        assert!(health_of(&r).is_none(), "{option}: {}", r.toml);
        reported(&r, &text, "server a");
        compiled(&r);
    }
}

const NOT_VERIFIED: &str = "upstream certificate not verified, as in HAProxy";

/// The 26-server shape: TLS without verification, SNI from the Host.
#[test]
fn ssl_verify_none_with_the_host_as_sni_is_emitted() {
    let servers: String = (1..=3)
        .map(|i| {
            format!(
                " server s{i} 192.0.2.{i}:443 ssl verify none sni req.hdr(host),field(1,:) \
                 check check-ssl\n"
            )
        })
        .collect();
    let text = backend(&format!(
        " option httpchk\n http-check send meth GET uri /h ver HTTP/1.1 hdr Host \
         a.example.com\n{servers}"
    ));
    let r = run(&text);
    let v = out(&r);
    let u = &v["upstreams"]["app"];
    assert_eq!(u["servers"].as_array().unwrap().len(), 3, "{}", r.toml);
    assert_eq!(u["tls"], table("verify = false\nsni = \"host\""));
    for i in 1..=3 {
        let a = approximate(&r, &text, &format!("server s{i} "));
        assert!(a.is_security(), "{}", a.reason);
        assert!(a.reason.contains(NOT_VERIFIED), "{}", a.reason);
    }
    nothing_lost(&r);
    compiled(&r);
    // A TCP check on it is accepted by anvil: nothing is verified.
    let text = backend(
        " server s1 192.0.2.1:443 ssl verify none sni req.hdr(host),field(1,:) check check-ssl",
    );
    let r = run(&text);
    assert_eq!(
        out(&r)["upstreams"]["app"]["health"]["kind"].as_str(),
        Some("tcp")
    );
    nothing_lost(&r);
    compiled(&r);
}

/// Without `field(1,:)` HAProxy sends a Host's port in the SNI, anvil never does.
#[test]
fn sni_from_the_whole_host_notes_the_port() {
    let text = backend(" server s1 192.0.2.1:443 ssl verify none sni req.hdr(Host)");
    let r = run(&text);
    assert_eq!(
        out(&r)["upstreams"]["app"]["tls"],
        table("verify = false\nsni = \"host\"")
    );
    let line = line_of(&text, "server s1");
    let port = |r: &MapResult| -> Unsupported {
        at(r, line)
            .into_iter()
            .find(|u| u.reason.contains("port"))
            .unwrap_or_else(|| panic!("{:#?}", r.unsupported))
            .clone()
    };
    assert!(!port(&r).is_security(), "{}", port(&r).reason);
    compiled(&r);
    // Verifying, HAProxy checks the certificate against host:port and fails where anvil
    // connects.
    let text = backend(
        " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca sni req.hdr(Host)",
    );
    let r = run(&text);
    assert!(port(&r).is_security(), "{}", port(&r).reason);
    compiled(&r);
}

/// A PEM file anvil's compile accepts, in a fresh directory.
fn ca_file() -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ca.pem");
    std::fs::write(
        &path,
        "-----BEGIN CERTIFICATE-----\nMIIBAA==\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let path = path.to_str().unwrap().to_string();
    (dir, path)
}

#[test]
fn ssl_verify_required_with_a_ca_file_and_fixed_sni() {
    let (_dir, ca) = ca_file();
    for check in ["", " check"] {
        let text = backend(&format!(
            " server s1 192.0.2.1:443 ssl verify required ca-file {ca} sni \
             str(app.example.com){check}"
        ));
        let r = run(&text);
        let v = out(&r);
        let u = &v["upstreams"]["app"];
        assert_eq!(u["tls"]["verify"].as_bool(), Some(true), "{}", r.toml);
        assert_eq!(u["tls"]["sni"].as_str(), Some("app.example.com"));
        assert_eq!(u["tls"]["ca_file"].as_str(), Some(ca.as_str()));
        if check.is_empty() {
            assert!(u.get("health").is_none());
        } else {
            assert_eq!(u["health"]["kind"].as_str(), Some("tcp"), "{}", r.toml);
        }
        // anvil adds the file to the system roots, HAProxy trusts it alone.
        let line = line_of(&text, "server s1");
        assert!(
            at(&r, line)
                .iter()
                .any(|u| u.is_security() && u.reason.contains("system")),
            "{:#?}",
            r.unsupported
        );
        nothing_lost(&r);
        compiled(&r);
    }
    // The system roots alone are exact.
    let text = backend(
        " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca sni str(app.example.com)",
    );
    let r = run(&text);
    let u = &out(&r)["upstreams"]["app"];
    assert_eq!(u["tls"], table("verify = true\nsni = \"app.example.com\""));
    assert!(
        at(&r, line_of(&text, "server s1")).is_empty(),
        "{:#?}",
        r.unsupported
    );
    compiled(&r);
}

/// Without `sni` HAProxy sends none and checks only the chain; anvil sends the Host and
/// checks the name too.
#[test]
fn ssl_verify_required_without_sni_verifies_the_host() {
    let text = backend(
        " option httpchk\n http-check send meth GET uri /h hdr Host a.example.com\n \
         server s1 192.0.2.1:443 ssl verify required ca-file @system-ca check",
    );
    let r = run(&text);
    let v = out(&r);
    assert_eq!(
        v["upstreams"]["app"]["tls"],
        table("verify = true\nsni = \"host\"")
    );
    assert_eq!(
        v["upstreams"]["app"]["health"]["host"].as_str(),
        Some("a.example.com")
    );
    let line = line_of(&text, "server s1");
    assert!(
        at(&r, line)
            .iter()
            .any(|u| u.is_approximate() && !u.is_security() && u.reason.contains("chain")),
        "{:#?}",
        r.unsupported
    );
    compiled(&r);
}

/// anvil refuses a TCP check on a TLS upstream verifying by the request Host: it would
/// have no name to verify. A fixed name from HAProxy is used, else the check is refused.
#[test]
fn a_tcp_check_needs_a_name_to_verify_by() {
    let conflict = "no name to verify";
    // No fixed name anywhere.
    for sni in ["", " sni req.hdr(host)", " sni req.hdr(host),field(1,:)"] {
        let text = backend(&format!(
            " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca{sni} check"
        ));
        let r = run(&text);
        let v = out(&r);
        assert!(
            v["upstreams"]["app"].get("health").is_none(),
            "{sni}: {}",
            r.toml
        );
        assert_eq!(v["upstreams"]["app"]["tls"]["sni"].as_str(), Some("host"));
        let u = reported(&r, &text, "server s1");
        let all: Vec<_> = at(&r, line_of(&text, "server s1"));
        assert!(
            all.iter().any(|u| u.reason.contains(conflict)),
            "{sni}: {:#?} {}",
            all,
            u.reason
        );
        compiled(&r);
    }
    // check-sni names the server when traffic sends no SNI.
    let text = backend(
        " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca check \
         check-sni app.example.com",
    );
    let r = run(&text);
    let v = out(&r);
    assert_eq!(
        v["upstreams"]["app"]["tls"]["sni"].as_str(),
        Some("app.example.com")
    );
    assert_eq!(
        v["upstreams"]["app"]["health"]["kind"].as_str(),
        Some("tcp")
    );
    nothing_lost(&r);
    compiled(&r);
    // Traffic sends the Host as SNI: check-sni cannot replace it for checks alone.
    let text = backend(
        " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca \
         sni req.hdr(host) check check-sni app.example.com",
    );
    let r = run(&text);
    let v = out(&r);
    assert!(v["upstreams"]["app"].get("health").is_none(), "{}", r.toml);
    assert_eq!(v["upstreams"]["app"]["tls"]["sni"].as_str(), Some("host"));
    assert!(
        at(&r, line_of(&text, "server s1"))
            .iter()
            .any(|u| u.reason.contains(conflict)),
        "{:#?}",
        r.unsupported
    );
    compiled(&r);
}

/// The HTTP check of such an upstream needs a Host for the same reason.
#[test]
fn an_http_check_verifying_by_host_needs_a_host() {
    let server = " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca \
                  sni req.hdr(host),field(1,:) check";
    let text = backend(&format!(" option httpchk GET /h\n{server}"));
    let r = run(&text);
    assert!(health_of(&r).is_none(), "{}", r.toml);
    let u = reported(&r, &text, "option httpchk");
    assert!(u.reason.contains("Host"), "{}", u.reason);
    compiled(&r);
    let text = backend(&format!(
        " option httpchk\n http-check send meth GET uri /h hdr Host a.example.com\n{server}"
    ));
    let r = run(&text);
    assert_eq!(
        health_of(&r).unwrap().host.as_deref(),
        Some("a.example.com")
    );
    compiled(&r);
}

#[test]
fn server_tls_options_anvil_lacks_refuse_the_server() {
    for (option, why) in [
        ("check-ssl", "check-ssl"),
        ("ssl", "verify"),
        // Translatable alone (see below), but not the TLS of server good.
        ("ssl verify none", "TLS settings differ"),
        ("ssl verify required", "ca-file"),
        (
            "ssl verify required ca-file ca.pem sni str(a.example.com)",
            "relative",
        ),
        ("ssl verify none sni req.hdr(host) alpn h2", "option"),
        ("ssl verify none sni req.hdr(host) crt c.pem", "option"),
        ("ssl verify none sni req.hdr(host),lower", "sni"),
        ("ssl verify none sni str(-bad-)", "sni"),
        (
            "ssl verify required ca-file @system-ca verifyhost a.example.com",
            "option",
        ),
        (
            "ssl verify none sni req.hdr(host) check-sni bad_name",
            "check-sni",
        ),
        ("verify none", "without ssl"),
        ("sni req.hdr(host)", "without ssl"),
        ("ssl verify none verify none sni req.hdr(host)", "twice"),
    ] {
        let text = front(&format!(
            "\nbackend x\n server good 127.0.0.1:2\n server bad 192.0.2.1:443 {option}"
        ));
        let r = run(&text);
        let servers = &out(&r)["upstreams"]["x"]["servers"];
        assert_eq!(servers.as_array().unwrap().len(), 1, "{option}");
        let u = reported(&r, &text, "server bad");
        assert!(u.reason.contains(why), "{option}: {}", u.reason);
        compiled(&r);
    }
}

const NO_SNI: &str = "HAProxy sends no SNI; anvil sends the request Host as SNI, so an \
                      upstream that picks a certificate or vhost by SNI may answer differently";

/// `ssl verify none` without `sni`: HAProxy sends no SNI, anvil the request Host.
#[test]
fn verify_none_without_sni_sends_the_host() {
    let text = backend(" server s 192.0.2.1:443 ssl verify none");
    let r = run(&text);
    let v = out(&r);
    let tls = &v["upstreams"]["app"]["tls"];
    assert_eq!(tls["verify"].as_bool(), Some(false), "{}", r.toml);
    assert_eq!(tls["sni"].as_str(), Some("host"), "{}", r.toml);
    let entries = at(&r, line_of(&text, "server s"));
    let sni = entries
        .iter()
        .find(|u| u.reason.contains(NO_SNI))
        .unwrap_or_else(|| panic!("{entries:#?}"));
    assert!(sni.is_security(), "{}", sni.reason);
    assert!(
        sni.reason.starts_with("SECURITY: APPROXIMATE: "),
        "{}",
        sni.reason
    );
    assert!(entries.iter().any(|u| u.reason.contains(NOT_VERIFIED)));
    compiled(&r);
    // A check of such a server says what SNI anvil's check sends.
    let text = backend(
        " option httpchk\n http-check send meth GET uri /h ver HTTP/1.1 hdr Host \
         www.example.com\n server s 192.0.2.1:443 ssl verify none check",
    );
    let r = run(&text);
    let v = out(&r);
    assert_eq!(v["upstreams"]["app"]["tls"]["sni"].as_str(), Some("host"));
    assert!(v["upstreams"]["app"].get("health").is_some(), "{}", r.toml);
    let check = approximate(&r, &text, "option httpchk");
    assert!(
        check
            .reason
            .contains("HAProxy's TLS check sends no SNI, anvil's sends SNI www.example.com"),
        "{}",
        check.reason
    );
    assert!(!check.is_security(), "{}", check.reason);
    compiled(&r);
}

/// anvil has one TLS setting per upstream.
#[test]
fn servers_with_different_tls_are_not_mixed() {
    let text = backend(
        " server a 192.0.2.1:443 ssl verify none sni req.hdr(host)\n \
         server b 192.0.2.2:80\n \
         server c 192.0.2.3:443 ssl verify none sni str(app.example.com)",
    );
    let r = run(&text);
    let v = out(&r);
    assert_eq!(
        v["upstreams"]["app"]["servers"].as_array().unwrap().len(),
        1,
        "{}",
        r.toml
    );
    for s in ["server b", "server c"] {
        let u = reported(&r, &text, s);
        assert!(u.reason.contains("TLS"), "{s}: {}", u.reason);
    }
    compiled(&r);
}

const MAXCONN: &str = "HAProxy queues requests past maxconn; anvil answers at once, 503 while its adaptive limit (it starts at 64 or this ceiling, whichever is less, and moves under it) is full, 502 when the connections are; anvil's limit counts live connections including idle pooled ones";

/// `maxconn` on every server becomes one upstream-wide limit, their sum.
#[test]
fn server_maxconn_becomes_the_upstream_limit() {
    let text = backend(" server a 192.0.2.1:80 maxconn 30\n server b 192.0.2.2:80 maxconn 20");
    let r = run(&text);
    let v = out(&r);
    let up = &v["upstreams"]["app"];
    assert_eq!(up["servers"].as_array().unwrap().len(), 2, "{}", r.toml);
    assert_eq!(up["max_connections"].as_integer(), Some(50), "{}", r.toml);
    assert_eq!(up["max_requests_per_client"].as_integer(), Some(50));
    for needle in ["server a", "server b"] {
        let u = approximate(&r, &text, needle);
        assert!(!u.is_security(), "{}", u.reason);
        assert!(u.reason.contains(MAXCONN), "{}", u.reason);
        assert!(u.reason.contains("upstream-wide"), "{}", u.reason);
    }
    nothing_lost(&r);
    compiled(&r);
    // Above anvil's most the sum is clamped, and the note says so.
    let text =
        backend(" server a 192.0.2.1:80 maxconn 60000\n server b 192.0.2.2:80 maxconn 70000");
    let r = run(&text);
    let v = out(&r);
    assert_eq!(
        v["upstreams"]["app"]["max_connections"].as_integer(),
        Some(100000)
    );
    assert_eq!(
        v["upstreams"]["app"]["max_requests_per_client"].as_integer(),
        Some(100000)
    );
    let u = approximate(&r, &text, "server a");
    assert!(u.reason.contains("130000"), "{}", u.reason);
    assert!(u.reason.contains("100000"), "{}", u.reason);
    compiled(&r);
    // maxconn 0 is HAProxy's unlimited: no limit is written, nothing is lost.
    let text = backend(" server a 192.0.2.1:80 maxconn 0\n server b 192.0.2.2:80");
    let r = run(&text);
    let v = out(&r);
    assert_eq!(
        v["upstreams"]["app"]["servers"].as_array().unwrap().len(),
        2
    );
    assert!(v["upstreams"]["app"].get("max_connections").is_none());
    nothing_lost(&r);
    compiled(&r);
}

const MAXCONN_MIXED: &str = "servers in this backend have different maxconn; anvil applies its default upstream limit (adaptive, starting at 64 requests in flight, a per-client share of an eighth) instead";

/// A limit on some servers only has no upstream-wide form: every server is kept, under
/// anvil's default limit. `maxconn 0` is unlimited, as a missing one is.
#[test]
fn server_maxconn_on_some_servers_only_keeps_every_server() {
    for servers in [
        [" maxconn 5", "", ""],
        ["", " maxconn 10", " maxconn 10"],
        [" maxconn 0", " maxconn 5", ""],
        [" maxconn 5", " maxconn 0", " maxconn 0"],
    ] {
        let text = backend(&format!(
            " server a 192.0.2.1:80{}\n server b 192.0.2.2:80{}\n server c 192.0.2.3:80{}",
            servers[0], servers[1], servers[2]
        ));
        let r = run(&text);
        let v = out(&r);
        let up = &v["upstreams"]["app"];
        assert_eq!(
            up["servers"].as_array().unwrap().len(),
            3,
            "{servers:?}: {}",
            r.toml
        );
        assert!(up.get("max_connections").is_none(), "{}", r.toml);
        assert!(up.get("max_requests_per_client").is_none(), "{}", r.toml);
        for (name, option) in ["a", "b", "c"].iter().zip(servers) {
            let line = line_of(&text, &format!("server {name} "));
            let entries = at(&r, line);
            if option.is_empty() {
                assert!(entries.is_empty(), "{servers:?} {name}: {entries:#?}");
            } else {
                assert_eq!(entries.len(), 1, "{servers:?} {name}: {entries:#?}");
                let u = &entries[0];
                assert!(u.is_approximate() && !u.is_security(), "{}", u.reason);
                assert!(u.reason.contains(MAXCONN_MIXED), "{}", u.reason);
            }
        }
        nothing_lost(&r);
        compiled(&r);
    }
}

/// A maxconn anvil cannot read leaves the server out.
#[test]
fn an_unreadable_server_maxconn_is_refused() {
    for (option, why) in [
        ("maxconn x", "bad maxconn"),
        ("maxconn 5 maxconn 6", "twice"),
    ] {
        let text = backend(&format!(
            " server a 192.0.2.1:80 maxconn 5\n server b 192.0.2.2:80 {option}"
        ));
        let r = run(&text);
        let v = out(&r);
        assert_eq!(
            v["upstreams"]["app"]["servers"].as_array().unwrap().len(),
            1,
            "{option}: {}",
            r.toml
        );
        let u = reported(&r, &text, "server b");
        assert!(!u.is_approximate(), "{}", u.reason);
        assert!(u.reason.contains(why), "{option}: {}", u.reason);
        compiled(&r);
    }
}

const TIMEOUT_SERVER: &str = "anvil bounds sending the request and waiting for the response \
                              headers as one span, then each pause between response body \
                              chunks; HAProxy bounds each pause of inactivity throughout, so \
                              anvil can cut a slow but steady exchange HAProxy lets run";

#[test]
fn timeout_server_and_connect_become_upstream_timeouts() {
    let text = backend(" timeout server 100s\n timeout connect 5s\n server a 192.0.2.1:80");
    let r = run(&text);
    let v = out(&r);
    assert_eq!(v["upstreams"]["app"]["timeout"].as_str(), Some("100s"));
    assert_eq!(
        v["upstreams"]["app"]["connect_timeout"].as_str(),
        Some("5s")
    );
    let u = approximate(&r, &text, "timeout server");
    assert!(u.is_security(), "{}", u.reason);
    assert!(u.reason.ends_with(TIMEOUT_SERVER), "{}", u.reason);
    assert!(at(&r, line_of(&text, "timeout connect")).is_empty());
    nothing_lost(&r);
    compiled(&r);
    // From defaults, as HAProxy inherits them.
    let text = "defaults\n mode http\n timeout server 30s\n timeout connect 4s\n\
                frontend web\n bind 127.0.0.1:18080\n default_backend app\n\
                backend app\n server a 192.0.2.1:80\n";
    let r = run(text);
    let v = out(&r);
    assert_eq!(v["upstreams"]["app"]["timeout"].as_str(), Some("30s"));
    assert_eq!(
        v["upstreams"]["app"]["connect_timeout"].as_str(),
        Some("4s")
    );
    nothing_lost(&r);
    compiled(&r);
}

/// HAProxy's units (us, ms, s, m, h, d; ms without one) become anvil's (ms, s, m, h),
/// and only what converts exactly within anvil's bounds is taken.
#[test]
fn timeouts_convert_exactly_or_are_refused() {
    for (kind, value, want) in [
        ("server", "1500", Some("1500ms")),
        ("server", "250ms", Some("250ms")),
        ("server", "90000", Some("90s")),
        ("server", "120s", Some("2m")),
        ("server", "2m", Some("2m")),
        ("server", "1h", Some("1h")),
        ("server", "60m", Some("1h")),
        ("server", "3000us", Some("3ms")),
        ("server", "1500us", None),
        ("server", "0", None),
        ("server", "61m", None),
        ("server", "1d", None),
        ("server", "5x", None),
        ("server", "1.5s", None),
        ("connect", "1d", Some("24h")),
        ("connect", "2d", None),
        ("connect", "0ms", None),
    ] {
        let text = backend(&format!(" timeout {kind} {value}\n server a 192.0.2.1:80"));
        let r = run(&text);
        let key = if kind == "server" {
            "timeout"
        } else {
            "connect_timeout"
        };
        let v = out(&r);
        let got = v["upstreams"]["app"].get(key).and_then(|v| v.as_str());
        assert_eq!(got, want, "{kind} {value}: {}", r.toml);
        if want.is_none() {
            let u = reported(&r, &text, "timeout");
            assert!(!u.is_approximate(), "{kind} {value}: {}", u.reason);
        }
        compiled(&r);
    }
}

/// `ca_file` with this content, in a fresh directory.
fn ca_file_holding(content: &str) -> (tempfile::TempDir, String) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ca.pem");
    std::fs::write(&path, content).unwrap();
    let path = path.to_str().unwrap().to_string();
    (dir, path)
}

/// anvil reads ca_file when it loads the config: a server whose file it could not use is
/// refused at import, naming the file and what is wrong with it.
#[test]
fn a_ca_file_anvil_cannot_use_refuses_the_server() {
    let (dir, empty) = ca_file_holding("no certificate here\n");
    let missing = dir.path().join("missing.pem").to_str().unwrap().to_string();
    let directory = dir.path().to_str().unwrap().to_string();
    for (path, why) in [
        (&missing, "cannot be read"),
        (&directory, "is not a file"),
        (&empty, "no PEM certificate"),
    ] {
        let text = backend(&format!(
            " server s1 192.0.2.1:443 ssl verify required ca-file {path} sni \
             str(app.example.com)\n server s2 192.0.2.2:80"
        ));
        let r = run(&text);
        let u = reported(&r, &text, "server s1");
        assert!(u.reason.contains(path.as_str()), "{}", u.reason);
        assert!(u.reason.contains(why), "{path}: {}", u.reason);
        assert!(u.is_security(), "{}", u.reason);
        let v = out(&r);
        assert_eq!(
            v["upstreams"]["app"]["servers"].as_array().map(Vec::len),
            Some(1),
            "{}",
            r.toml
        );
        compiled(&r);
    }
}

/// HAProxy bounds a check's connect by `timeout connect` and the rest by `timeout check`
/// once that is set, each also by inter; anvil bounds the whole check by one timeout,
/// which is then the least of them.
#[test]
fn timeout_check_bounds_the_health_check() {
    let httpchk = " option httpchk GET /h HTTP/1.1 a.example.com\n";
    for (timeouts, check, want) in [
        ("timeout check 1s", "", "1000ms"),
        ("timeout check 1s", httpchk, "1000ms"),
        ("timeout check 1500ms\n timeout connect 500ms", "", "500ms"),
        (
            "timeout check 1500ms\n timeout connect 500ms",
            httpchk,
            "500ms",
        ),
        ("timeout check 10s", "", "1999ms"),
        ("timeout check 10s\n timeout connect 1h", httpchk, "1999ms"),
        // Without timeout check, HAProxy bounds the whole check by inter alone.
        ("timeout connect 500ms", "", "1999ms"),
    ] {
        let text = format!(
            "defaults\n mode http\n {timeouts}\nfrontend web\n bind 127.0.0.1:18080\n \
             default_backend app\nbackend app\n{check} server a 192.0.2.10:80 check\n"
        );
        let r = run(&text);
        let got = health_of(&r).map(|h| h.timeout.0.as_millis());
        let want_ms: u128 = want.trim_end_matches("ms").parse().unwrap();
        assert_eq!(
            got,
            Some(want_ms),
            "{timeouts} {check}: {:#?}",
            r.unsupported
        );
        nothing_lost(&r);
        let how = if check.is_empty() {
            approximate(&r, &text, "server a")
        } else {
            approximate(&r, &text, "option httpchk")
        };
        assert!(how.reason.contains(want), "{timeouts}: {}", how.reason);
        if timeouts.contains("timeout check") {
            assert!(how.reason.contains("timeout check"), "{}", how.reason);
        }
        compiled(&r);
    }
}

/// Regression: every check approximation was SECURITY. A health check decides only
/// whether a server of the upstream takes traffic, so what it does otherwise is
/// availability: anvil taking servers out sooner, or keeping one in that HAProxy takes
/// out, never blocks, routes or counts otherwise.
#[test]
fn health_check_differences_are_not_security() {
    for (timeouts, check, needle) in [
        ("timeout check 1s", "", "server s"),
        ("timeout check 10s\n timeout connect 5s", "", "server s"),
        ("", "", "server s"),
        (
            "timeout check 1s",
            " option httpchk GET /h\n",
            "option httpchk",
        ),
        ("", " option httpchk\n", "option httpchk"),
    ] {
        let text = format!(
            "defaults\n mode http\n {timeouts}\nfrontend web\n bind 127.0.0.1:18080\n \
             default_backend app\nbackend app\n{check} server s 192.0.2.1:80 check\n"
        );
        let r = run(&text);
        assert!(health_of(&r).is_some(), "{timeouts} {check}: {}", r.toml);
        let u = approximate(&r, &text, needle);
        assert!(!u.is_security(), "{timeouts} {check}: {}", u.reason);
        nothing_lost(&r);
    }
    // A TLS check's SNI differs: still a matter of which server is up.
    let text = backend(
        " server s 192.0.2.1:443 ssl verify none sni req.hdr(host) check check-sni \
         app.example.com",
    );
    let r = run(&text);
    let entries = at(&r, line_of(&text, "server s"));
    let check = entries
        .iter()
        .find(|u| u.reason.contains("failed connects"))
        .unwrap_or_else(|| panic!("{entries:#?}"));
    assert!(!check.is_security(), "{}", check.reason);
}

/// One rule for "no health check is emitted" while HAProxy checks the server: anvil
/// keeps routing to a server HAProxy would take out, which may serve the wrong thing.
#[test]
fn no_health_check_is_security() {
    let verify = " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca check";
    for (body, needle) in [
        // The TCP check on an upstream verifying by the Host has no name to verify.
        (verify.to_string(), "server s1"),
        // The same for an HTTP check without a Host.
        (
            format!(" option httpchk GET /h\n{verify} sni req.hdr(host)"),
            "option httpchk",
        ),
        // HAProxy checks the body; anvil cannot.
        (
            " option httpchk GET /h\n http-check expect string OK\n server s1 192.0.2.1:80 check"
                .to_string(),
            "http-check expect",
        ),
        (
            " option httpchk GET /h\n http-check expect status 200\n http-check expect \
             status 201\n server s1 192.0.2.1:80 check"
                .to_string(),
            "option httpchk",
        ),
        (
            " option httpchk GET /h\n http-check expect rstatus (\n server s1 192.0.2.1:80 \
             check"
                .to_string(),
            "http-check expect",
        ),
        // A check header anvil refuses, on a line naming a credential header.
        (
            " option httpchk\n http-check send meth GET uri /auth hdr Authorization x \
             hdr Connection close\n server s1 192.0.2.1:80 check"
                .to_string(),
            "http-check send",
        ),
        (
            " option httpchk GET /auth HTTP/2\n server s1 192.0.2.1:80 check".to_string(),
            "option httpchk",
        ),
        (
            " timeout check 5x\n server s1 192.0.2.1:443 ssl verify none sni req.hdr(host) check"
                .to_string(),
            "server s1",
        ),
        (
            " option tcp-check\n server s1 192.0.2.1:443 ssl verify none sni req.hdr(host) check"
                .to_string(),
            "server s1",
        ),
    ] {
        let text = backend(&body);
        let r = run(&text);
        assert!(health_of(&r).is_none(), "{body}: {}", r.toml);
        let line = line_of(&text, needle);
        let lost: Vec<_> = at(&r, line)
            .into_iter()
            .filter(|u| u.reason.contains("health check") || u.reason.contains("checked"))
            .collect();
        assert!(!lost.is_empty(), "{body}: {:#?}", r.unsupported);
        for u in lost {
            assert!(u.is_security(), "{body}: {}", u.reason);
            assert!(!u.is_approximate(), "{body}: {}", u.reason);
        }
    }
}

/// A translated expect accepts no status HAProxy's refuses: such a check would keep a
/// server HAProxy takes out, which is security. Where the two differ, anvil's is the
/// stricter one, which is availability only.
#[test]
fn translated_expects_accept_no_more_than_haproxy() {
    for (expect, status, stricter) in [
        ("", "2xx,3xx", false),
        ("\n http-check expect status 200", "200", false),
        ("\n http-check expect status 200-299,404", "2xx,404", false),
        ("\n http-check expect rstatus ^5", "5xx", false),
        ("\n http-check expect rstatus ^(200|204)$", "200,204", false),
        // HAProxy also passes 600 to 999 here.
        (
            "\n http-check expect rstatus ^[2-9]",
            "2xx,3xx,4xx,5xx",
            true,
        ),
    ] {
        let text = backend(&format!(
            " option httpchk GET /h{expect}\n server s1 192.0.2.1:80 check"
        ));
        let r = run(&text);
        let v = out(&r);
        assert_eq!(
            v["upstreams"]["app"]["health"]["expect_status"].as_str(),
            Some(status),
            "{expect}: {}",
            r.toml
        );
        let wide: Vec<_> = r
            .unsupported
            .iter()
            .filter(|u| u.reason.contains("which expect_status cannot list"))
            .collect();
        assert_eq!(wide.len(), usize::from(stricter), "{expect}: {wide:#?}");
        for u in wide {
            assert!(
                u.reason
                    .contains("passes HAProxy's check and fails anvil's")
            );
            assert!(!u.is_security(), "{}", u.reason);
        }
        assert!(
            r.unsupported.iter().all(|u| !u.is_security()),
            "{expect}: {:#?}",
            r.unsupported
        );
        compiled(&r);
    }
}

#[test]
fn an_unusable_timeout_check_emits_no_health_check() {
    for timeouts in ["timeout check 5x", "timeout check 1s\n timeout check 2s"] {
        let text = backend(&format!(" {timeouts}\n server a 192.0.2.10:80 check"));
        let r = run(&text);
        assert!(health_of(&r).is_none(), "{timeouts}: {}", r.toml);
        reported(&r, &text, "timeout check");
        compiled(&r);
    }
    // With nothing checked it is without effect, as in HAProxy.
    let text = backend(" timeout check 1s\n server a 192.0.2.10:80");
    let r = run(&text);
    nothing_lost(&r);
    compiled(&r);
}

/// Global settings HAProxy applies to every `ssl` server are not carried over, and
/// leaving them out can weaken upstream TLS.
#[test]
fn global_server_tls_settings_are_security() {
    for global in [
        "ssl-default-server-options ssl-min-ver TLSv1.3",
        "ssl-default-server-ciphers ECDHE-ECDSA-AES256-GCM-SHA384",
        "ssl-default-server-ciphersuites TLS_AES_256_GCM_SHA384",
        "ssl-default-server-curves X25519",
        "ssl-default-server-sigalgs ECDSA+SHA256",
        "ssl-security-level 3",
        "ssl-server-verify none",
    ] {
        let text = format!(
            "global\n {global}\ndefaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
             default_backend app\nbackend app\n server s1 192.0.2.1:443 ssl verify required \
             ca-file @system-ca sni str(app.example.com)\n"
        );
        let r = run(&text);
        let u = reported(&r, &text, global);
        assert!(u.is_security(), "{global}: {}", u.reason);
        assert!(u.reason.contains("ssl server"), "{global}: {}", u.reason);
        compiled(&r);
    }
    for option in ["ssl-min-ver TLSv1.3", "ssl-max-ver TLSv1.2"] {
        let text = backend(&format!(
            " server s1 192.0.2.1:443 ssl verify required ca-file @system-ca sni \
             str(app.example.com) {option}\n server s2 192.0.2.2:80"
        ));
        let r = run(&text);
        let u = reported(&r, &text, "server s1");
        assert!(u.is_security(), "{option}: {}", u.reason);
    }
}

/// The note on anvil's upstream timeouts holds when a backend sets its own.
#[test]
fn the_upstream_timeout_note_names_the_settings() {
    let r = run(&backend(" timeout server 5s\n server a 192.0.2.1:80"));
    let note = r
        .note_lines()
        .into_iter()
        .find(|n| n.contains("toward upstreams"))
        .unwrap();
    assert!(note.contains("connect_timeout"), "{note}");
}

/// A config with `global` holding `settings` and one TLS frontend.
fn tls_front(settings: &str) -> String {
    format!(
        "global\n{settings}\ndefaults\n mode http\nfrontend web\n bind 127.0.0.1:18443 ssl \
         crt-list certs.crt-list alpn h2,http/1.1\n default_backend app\nbackend app\n \
         server a 192.0.2.10:80\n"
    )
}

/// The note given for the line holding `needle`, which is in the header and not in
/// the report.
fn harmless(r: &MapResult, text: &str, needle: &str) -> String {
    let line = line_of(text, needle);
    assert!(
        at(r, line).is_empty(),
        "line {line} ({needle:?}) is reported: {:#?}",
        at(r, line)
    );
    let note = r
        .notes
        .iter()
        .find(|n| n.line == line)
        .unwrap_or_else(|| panic!("line {line} ({needle:?}) has no note\n{}", r.toml));
    assert!(
        r.toml.contains(&format!("#   haproxy line {line}: ")),
        "{needle:?}: {}",
        r.toml
    );
    note.text.clone()
}

/// The ciphers Mozilla's intermediate profile lists: every TLS 1.2 suite anvil offers,
/// and two it does not.
const MOZILLA_CIPHERS: &str = "ECDHE-ECDSA-AES128-GCM-SHA256:ECDHE-RSA-AES128-GCM-SHA256:\
     ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-RSA-AES256-GCM-SHA384:ECDHE-ECDSA-CHACHA20-POLY1305:\
     ECDHE-RSA-CHACHA20-POLY1305:DHE-RSA-AES128-GCM-SHA256:DHE-RSA-AES256-GCM-SHA384";

/// Spec 4.15: settings anvil needs no equivalent of are one header note each, not a
/// report entry.
#[test]
fn harmless_settings_land_in_the_header_not_the_report() {
    let settings = [
        " chroot /var/empty",
        " pidfile /run/haproxy.pid",
        " daemon",
        " nbthread 4",
        " tune.ssl.default-dh-param 2048",
        " tune.ssl.cachesize 100000",
        " tune.ssl.maxrecord 1400",
        " tune.ssl.hard-maxrecord 16384",
        " tune.ssl.capture-buffer-size 96",
        " tune.ssl.ssl-ctx-cache-size 1000",
        " tune.ssl.force-private-cache",
        " tune.ssl.keylog on",
        " ssl-default-bind-options prefer-client-ciphers no-sslv3 no-tlsv10 no-tlsv11 \
         no-tls-tickets",
        &format!(" ssl-default-bind-ciphers {MOZILLA_CIPHERS}"),
        " ssl-default-bind-ciphersuites \
         TLS_AES_128_GCM_SHA256:TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256",
        " ssl-default-bind-client-sigalgs ECDSA+SHA256",
        " lua-prepend-path /etc/haproxy/lua.d/?.lua",
    ];
    let text = format!(
        "{}resolvers dns\n nameserver ns1 192.0.2.53:53\n hold valid 10s\n",
        tls_front(&settings.join("\n"))
    );
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}\n{}", r.unsupported, r.toml);
    assert!(!r.toml.contains("# INCOMPLETE:"), "{}", r.toml);
    for s in settings {
        let word = s.split_whitespace().next().unwrap();
        let note = harmless(&r, &text, s.trim());
        assert!(!note.is_empty(), "{word}");
    }
    assert!(
        harmless(&r, &text, "resolvers dns").contains("no server"),
        "{}",
        r.toml
    );
    for inside in ["nameserver ns1", "hold valid"] {
        assert!(at(&r, line_of(&text, inside)).is_empty(), "{inside}");
    }
    // Only where Landlock confines anvil does anything stand in for chroot.
    let chroot = harmless(&r, &text, "chroot");
    assert!(
        chroot.contains("Landlock") && chroot.contains("nothing replaces chroot"),
        "{chroot}"
    );
    compiled(&r);
    // The TLS versions anvil refuses anyway.
    for options in [
        "ssl-min-ver TLSv1.2",
        "ssl-min-ver TLSv1.0 no-sslv3",
        "ssl-max-ver TLSv1.3",
    ] {
        let text = tls_front(&format!(" ssl-default-bind-options {options}"));
        let r = run(&text);
        assert!(r.unsupported.is_empty(), "{options}: {:#?}", r.unsupported);
        harmless(&r, &text, options);
    }
    // Without a TLS listener the bind defaults apply to nothing, here or in HAProxy.
    let text = format!(
        "global\n ssl-default-bind-options ssl-min-ver TLSv1.3\n{}",
        front("")
    );
    let r = run(&text);
    assert!(r.unsupported.is_empty(), "{:#?}", r.unsupported);
    harmless(&r, &text, "ssl-default-bind-options");
}

/// Bind defaults stricter than anvil's listeners are not harmless: anvil accepts TLS 1.2
/// where HAProxy would not, or offers suites HAProxy's list may leave out.
#[test]
fn bind_defaults_anvil_holds_less_than_are_approximate() {
    for options in [
        "ssl-min-ver TLSv1.3",
        "force-tlsv13",
        "no-sslv3 no-tlsv10 no-tlsv11 no-tlsv12",
    ] {
        let line = format!("ssl-default-bind-options {options}");
        let text = tls_front(&format!(" {line}"));
        let r = run(&text);
        let u = approximate(&r, &text, &line);
        assert!(u.is_security(), "{options}: {}", u.reason);
        assert!(u.reason.contains("TLS 1.2"), "{options}: {}", u.reason);
        compiled(&r);
    }
    for (line, names) in [
        (
            "ssl-default-bind-ciphers ECDHE-RSA-AES256-GCM-SHA384",
            "ECDHE-ECDSA-CHACHA20-POLY1305",
        ),
        (
            "ssl-default-bind-ciphers HIGH:!aNULL:!MD5",
            "ECDHE-RSA-AES128-GCM-SHA256",
        ),
        (
            "ssl-default-bind-ciphersuites TLS_AES_256_GCM_SHA384",
            "TLS_CHACHA20_POLY1305_SHA256",
        ),
        ("ssl-default-bind-curves X25519:P-256", "X25519MLKEM768"),
        ("ssl-default-bind-sigalgs ECDSA+SHA256", "signature"),
    ] {
        let text = tls_front(&format!(" {line}"));
        let r = run(&text);
        let u = approximate(&r, &text, line);
        assert!(!u.is_security(), "{line}: {}", u.reason);
        assert!(u.reason.contains(names), "{line}: {}", u.reason);
    }
    // An option nothing here knows stays reported, not approximated.
    let text = tls_front(" ssl-default-bind-options no-sslv3 no-ca-names");
    let u = reported(&run(&text), &text, "ssl-default-bind-options");
    assert!(!u.is_approximate(), "{}", u.reason);
}

/// A script some rule calls does something anvil does not, so its `lua-load` stays
/// reported; so does a resolvers section a server or rule names.
#[test]
fn a_called_lua_load_or_a_used_resolvers_stays_reported() {
    for call in [
        " http-request lua.check",
        " http-request set-header x-a %[lua.f]",
        " http-request set-header x-a %[req.hdr(x-b),lua.conv]",
        " http-request use-service lua.svc",
        " acl a lua.is yes\n http-request deny if a",
        " filter lua.trace",
    ] {
        for load in [
            "lua-load /etc/haproxy/a.lua",
            "lua-load-per-thread /etc/haproxy/a.lua",
        ] {
            let text = format!("global\n {load}\n{}", front(call));
            let r = run(&text);
            assert!(reported(&r, &text, load).is_security(), "{call}");
            assert!(
                !r.notes.iter().any(|n| n.line == line_of(&text, load)),
                "{call}"
            );
            // Called from a backend.
            let text = format!(
                "global\n {load}\n{}\nbackend b\n{call}\n server c 192.0.2.11:80\n",
                front("")
            );
            reported(&run(&text), &text, load);
        }
    }
    for user in [
        "\nbackend b\n server c 192.0.2.11:80 resolvers dns",
        " http-request do-resolve(txn.ip,dns) hdr(host)",
    ] {
        let text = format!(
            "{}resolvers dns\n nameserver ns1 192.0.2.53:53\n",
            front(user)
        );
        reported(&run(&text), &text, "resolvers dns");
    }
}

/// Map `text` with `--service` values `services`.
fn run_services(text: &str, services: &[&str]) -> MapResult {
    let services = services.iter().map(|s| s.parse::<Service>().unwrap());
    let options = Options::new(services.collect()).unwrap();
    map_with(&parse(text).unwrap(), &fixtures(), &options).unwrap()
}

/// What `anvil validate` compiles against: the handler names the stubs define.
fn compiled_with_handlers(r: &MapResult) -> Policy {
    let handlers = &r.config.handlers;
    let mut names: std::collections::BTreeSet<String> =
        handlers.static_files.keys().cloned().collect();
    if handlers.click_redirect.is_some() {
        names.insert("click_redirect".to_string());
    }
    Policy::compile_with_handlers(&r.loaded(Path::new("out/anvil.toml")), &names)
        .unwrap_or_else(|e| panic!("does not compile: {e:?}\n{}", r.toml))
}

fn handler(name: &str) -> Outcome {
    Outcome::Handler {
        name: name.to_string(),
    }
}

/// Spec 4.16: an operator-mapped Lua service becomes a handler rule at its place, with a
/// stub that cannot start until it is filled.
#[test]
fn a_mapped_lua_service_becomes_a_handler_rule_and_a_stub() {
    let text = format!(
        "global\n lua-load /etc/haproxy/follow.lua\n{}",
        front(
            " acl click path_beg /A\n http-request use-service lua.follow if click\n \
             use_backend other if { path_beg /b }"
        )
    );
    let r = run_services(&text, &["follow=click_redirect"]);
    let rules = &out(&r)["listeners"][0]["rules"];
    assert_eq!(
        rules[0],
        table(
            r#"
            match = { path = { prefix = "/A" } }
            then = [{ handler = "click_redirect" }]
            "#
        ),
        "{}",
        r.toml
    );
    assert_eq!(
        rules[1]["then"][0]["site"].as_str(),
        Some("other"),
        "{}",
        r.toml
    );
    assert_eq!(
        out(&r)["handlers"],
        table("click_redirect = { click_server_url = \"\" }"),
        "{}",
        r.toml
    );
    let mapping = at(&r, line_of(&text, "use-service"))
        .into_iter()
        .find(|u| {
            u.reason.contains(
                "translated by operator mapping; the handler's behavior was not compared \
                 with the Lua",
            )
        })
        .unwrap_or_else(|| panic!("{:#?}", r.unsupported))
        .clone();
    assert!(
        mapping.is_approximate() && mapping.is_security(),
        "{mapping:?}"
    );
    // The only Lua call is mapped: the script is not run, which may leave out tasks.
    let load = approximate(&r, &text, "lua-load");
    assert!(
        load.is_security() && load.reason.contains(LUA_NOT_RUN),
        "{}",
        load.reason
    );
    // The mapping (and the path matchers) are approximate, nothing is lost, and the
    // INCOMPLETE line stays.
    nothing_lost(&r);
    assert!(
        r.toml.lines().nth(1).unwrap().starts_with("# INCOMPLETE: "),
        "{}",
        r.toml
    );
    assert!(
        r.note_lines()
            .iter()
            .any(|n| n.contains("click_server_url") && n.contains("stub")),
        "{:?}",
        r.note_lines()
    );
    let p = compiled_with_handlers(&r);
    assert_eq!(
        decide(&p, "GET", "example.com", "/Atoken", "192.0.2.1"),
        handler("click_redirect")
    );
    assert_eq!(
        decide(&p, "GET", "example.com", "/b", "192.0.2.1"),
        proxy("other")
    );
    assert_eq!(
        decide(&p, "GET", "example.com", "/c", "192.0.2.1"),
        proxy("app")
    );
    // A static_files handler takes the Lua name, and its root is left empty.
    let text = front(" http-request use-service lua.pages if { path_beg /static }");
    let r = run_services(&text, &["pages=static_files"]);
    assert_eq!(
        out(&r)["handlers"],
        table("static_files = { pages = { root = \"\" } }"),
        "{}",
        r.toml
    );
    let p = compiled_with_handlers(&r);
    assert_eq!(
        decide(&p, "GET", "example.com", "/static/a.css", "192.0.2.1"),
        handler("pages")
    );
    // The stub note names the table as TOML writes its key.
    let text = front(" http-request use-service lua.a.b if { path_beg /static }");
    let r = run_services(&text, &["a.b=static_files"]);
    assert!(
        r.toml.contains("[handlers.static_files.\"a.b\"]"),
        "{}",
        r.toml
    );
    assert!(
        r.note_lines()
            .iter()
            .any(|n| n.starts_with("[handlers.static_files.\"a.b\"] is a stub")),
        "{:?}",
        r.note_lines()
    );
    // Handler and site names are apart: one named like a backend takes only its rule.
    let text = front(" http-request use-service lua.app if { path_beg /static }");
    let r = run_services(&text, &["app=static_files"]);
    let p = compiled_with_handlers(&r);
    assert_eq!(
        decide(&p, "GET", "example.com", "/static/a", "192.0.2.1"),
        handler("app")
    );
    assert_eq!(
        decide(&p, "GET", "example.com", "/x", "192.0.2.1"),
        proxy("app")
    );
}

/// Without a matching `--service` a Lua service stays refused, and the reason names the
/// flag; a `--service` no translated rule uses is noted, not silent.
#[test]
fn an_unmapped_lua_service_is_refused_and_an_unused_mapping_noted() {
    let text = front(" http-request use-service lua.follow if { path_beg /A }");
    for services in [&[][..], &["other=click_redirect"][..]] {
        let r = run_services(&text, services);
        let u = reported(&r, &text, "use-service");
        assert!(u.reason.contains("--service"), "{}", u.reason);
        assert!(u.reason.contains("follow"), "{}", u.reason);
        assert!(r.config.handlers.click_redirect.is_none(), "{}", r.toml);
    }
    let r = run_services(&text, &["other=click_redirect"]);
    assert!(
        r.note_lines()
            .iter()
            .any(|n| n.contains("--service other=click_redirect")),
        "{:?}",
        r.note_lines()
    );
    // A Lua call besides the mapped service keeps the lua-load reported.
    let text = format!(
        "global\n lua-load /etc/haproxy/a.lua\n{}",
        front(" http-request lua.log\n http-request use-service lua.follow if { path_beg /A }")
    );
    let r = run_services(&text, &["follow=click_redirect"]);
    reported(&r, &text, "lua-load");
}

/// `--service` values: `<lua-name>=<handler kind>`, the name 1 to 64 of
/// `A-Z a-z 0-9 _ . -`, a kind anvil has, at most 16, and no handler name twice.
#[test]
fn service_flags_are_bounded_and_checked() {
    let name = |n: usize| "a".repeat(n);
    assert!(
        format!("{}=click_redirect", name(64))
            .parse::<Service>()
            .is_ok()
    );
    assert!("a.b-c_9=static_files".parse::<Service>().is_ok());
    for bad in [
        format!("{}=click_redirect", name(65)),
        "a b=click_redirect".to_string(),
        "a/b=static_files".to_string(),
        "lua.a=static_files".to_string().replace('.', "\u{e9}"),
        "=click_redirect".to_string(),
        "follow".to_string(),
        "follow=".to_string(),
        "follow=lua".to_string(),
        "follow=x402".to_string(),
        "follow=Click_Redirect".to_string(),
    ] {
        assert!(bad.parse::<Service>().is_err(), "{bad}");
    }
    let unknown = "follow=nope".parse::<Service>().unwrap_err();
    assert!(
        unknown.contains("click_redirect") && unknown.contains("static_files"),
        "{unknown}"
    );
    let services = |n: usize| -> Vec<Service> {
        (0..n)
            .map(|i| format!("s{i}=static_files").parse().unwrap())
            .collect()
    };
    assert!(Options::new(services(16)).is_ok());
    let e = Options::new(services(17)).unwrap_err();
    assert!(e.contains("--service") && e.contains("16"), "{e}");
    for pair in [
        ["a=static_files", "a=click_redirect"],
        ["a=click_redirect", "b=click_redirect"],
        ["click_redirect=static_files", "b=click_redirect"],
    ] {
        let services = pair.iter().map(|s| s.parse().unwrap()).collect();
        let e = Options::new(services).unwrap_err();
        assert!(e.contains("--service"), "{e}");
    }
    // The name of the one click_redirect handler is free when nothing else takes it.
    let services = vec!["click_redirect=static_files".parse().unwrap()];
    assert!(Options::new(services).is_ok());
}

/// What an uncalled Lua script's line says it leaves out.
const LUA_NOT_RUN: &str = "anvil does not run this script; if it registers tasks or init \
                           code that change maps, ACLs or servers, nothing replaces them";

/// No rule calls the script, but its tasks and init code could change maps, ACLs or
/// servers, which nothing replaces: a SECURITY approximation, not a header note.
#[test]
fn an_uncalled_lua_load_is_a_security_approximation() {
    for load in [
        "lua-load /etc/haproxy/unused.lua",
        "lua-load-per-thread /etc/haproxy/lua.d/unused.lua",
    ] {
        let text = format!("global\n {load}\n{}", front(""));
        let r = run(&text);
        let u = approximate(&r, &text, load);
        assert!(u.is_security(), "{load}: {}", u.reason);
        assert!(u.reason.contains(LUA_NOT_RUN), "{load}: {}", u.reason);
        assert!(
            !r.notes.iter().any(|n| n.line == line_of(&text, load)),
            "{load}"
        );
        compiled(&r);
    }
}

/// TLS tuning is an allowlist: what turns off or limits session reuse is SECURITY,
/// OCSP updates an approximation, and anything else stays reported.
#[test]
fn tls_tuning_anvil_holds_less_than_is_approximate_or_reported() {
    for (line, needle) in [
        ("tune.ssl.cachesize 0", "256"),
        ("tune.ssl.lifetime 30", "time limit"),
        ("tune.ssl.lifetime 86400", "time limit"),
    ] {
        let text = tls_front(&format!(" {line}"));
        let r = run(&text);
        let u = approximate(&r, &text, line);
        assert!(u.is_security(), "{line}: {}", u.reason);
        assert!(u.reason.contains(needle), "{line}: {}", u.reason);
        compiled(&r);
    }
    for line in [
        "tune.ssl.ocsp-update.mode on",
        "tune.ssl.ocsp-update.maxdelay 3600",
    ] {
        let text = tls_front(&format!(" {line}"));
        let r = run(&text);
        let u = approximate(&r, &text, line);
        assert!(!u.is_security(), "{line}: {}", u.reason);
        assert!(u.reason.contains("OCSP"), "{line}: {}", u.reason);
    }
    for line in [
        "tune.ssl.some-future-key on",
        "tune.ssl.cachesize lots",
        "tune.ssl.cachesize",
    ] {
        let text = tls_front(&format!(" {line}"));
        let u = reported(&run(&text), &text, line);
        assert!(!u.is_approximate(), "{line}: {}", u.reason);
    }
}

/// A line whose words the converter cannot know (an `.include`, an environment
/// reference, a continued line) may call Lua or name a resolvers section, so neither is
/// declared unused; the reason names that line.
#[test]
fn an_unreadable_line_keeps_lua_load_and_resolvers_reported() {
    let base = format!(
        "global\n lua-load /etc/haproxy/check.lua\n{}resolvers dns\n nameserver ns1 \
         192.0.2.53:53\n",
        front("")
    );
    for (extra, at_needle, why) in [
        (".include /etc/haproxy/more.cfg\n", ".include", ".include"),
        (
            "backend b\n http-request set-header x-a \"${A}\"\n server c 192.0.2.11:80\n",
            "set-header x-a",
            "environment",
        ),
        (
            "backend b\n server c 192.0.2.11:80 \\\n check\n",
            "server c",
            "continued",
        ),
    ] {
        let text = format!("{base}{extra}");
        let r = run(&text);
        let why = format!("line {} ({why}", line_of(&text, at_needle));
        // Its tasks are not run either way.
        assert!(reported(&r, &text, "lua-load").is_security(), "{why}");
        for needle in ["lua-load", "resolvers dns"] {
            let found = at(&r, line_of(&text, needle));
            assert!(
                found
                    .iter()
                    .any(|u| !u.is_approximate() && u.reason.contains(&why)),
                "{needle} with {why}: {found:#?}"
            );
            assert!(
                !r.notes.iter().any(|n| n.line == line_of(&text, needle)),
                "{needle} with {why}"
            );
        }
    }
}

/// The decision on `listener` of the edge fixture for a GET of `target` (a path, then
/// any query) to `host`, from `peer`, carrying `fields`.
fn edge_decision(
    p: &Policy,
    listener: &str,
    host: &str,
    target: &str,
    peer: &str,
    fields: &[(&str, &str)],
) -> anvil_policy::Decision {
    let method = http::Method::GET;
    let host = Host::parse(host).unwrap();
    let (path, query) = match target.split_once('?') {
        Some((path, query)) => (path, Some(query)),
        None => (target, None),
    };
    let path = NormalizedPath::parse(path).unwrap();
    let headers = header_map(fields);
    let facts = RequestFacts {
        method: &method,
        host: &host,
        path: &path,
        query,
        headers: &headers,
        peer_ip: peer.parse().unwrap(),
    };
    p.evaluate(listener, &facts, &NoCounters)
}

/// A client of the edge fixture that is not the CDN.
const EDGE_CLIENT: &str = "203.0.113.10";
/// An address in `edge-cdn.lst`, the CDN in front.
const EDGE_CDN: &str = "198.51.100.20";

/// Spec 7: an edge-shaped config holding every idiom at once. Its output loads once the
/// INCOMPLETE line is deleted and the `--service` stub filled, routes, redirects and
/// answers as HAProxy does, and reports exactly the lines that differ.
#[test]
fn an_edge_shaped_config_imports_whole() {
    let text = std::fs::read_to_string(fixtures().join("edge.cfg")).unwrap();
    let r = run_services(&text, &["follow=click_redirect"]);

    // Every line is translated, noted or reported.
    let parsed = parse(&text).unwrap();
    for line in parsed
        .sections
        .iter()
        .flat_map(|s| std::iter::once(s.line).chain(s.directives.iter().map(|d| d.line)))
    {
        assert!(
            r.translated.contains(&line)
                || r.unsupported.iter().any(|u| u.line == line)
                || r.notes.iter().any(|n| n.line == line),
            "edge.cfg:{line} is unaccounted for"
        );
    }

    // unsupported.txt: exactly these entries, each once. (line, SECURITY, APPROXIMATE,
    // what the reason says).
    const PATH: &str = "path matchers read the percent-decoded path";
    const HOST: &str = "host matchers ignore a port and a trailing dot";
    const HOST_VALUE: &str = "anvil's {host} is the Host in lower case";
    const TIMEOUT: &str = "HAProxy bounds each pause of inactivity throughout";
    const MAP_HOST: &str =
        "the map is looked up with the Host without its port or trailing dot, which HAProxy keeps";
    let expected: [(&str, bool, bool, &str); 28] = [
        (
            "lua-load",
            true,
            true,
            "no rule calls Lua except the services --service answers",
        ),
        (
            "timeout client",
            false,
            false,
            "has no equivalent for it as written here",
        ),
        ("timeout server 30s", true, true, TIMEOUT),
        ("redirect scheme https", true, true, PATH),
        ("redirect scheme https", false, true, HOST_VALUE),
        (
            "stick-table",
            true,
            true,
            "rate window is aligned on the clock",
        ),
        (
            "set-src",
            true,
            true,
            "anvil skips the values that are addresses in the trusted list",
        ),
        ("deny if banned_host", false, true, HOST),
        ("deny if admin_path", false, true, PATH),
        ("return status 200", true, true, PATH),
        ("redirect prefix", true, true, HOST),
        (
            "redirect location",
            true,
            true,
            "anvil runs the regex on the percent-decoded path",
        ),
        ("redirect location", false, true, HOST_VALUE),
        ("use-service", true, true, PATH),
        (
            "use-service",
            true,
            true,
            "translated by operator mapping; the handler's behavior was not compared with \
             the Lua",
        ),
        ("X-Edge-Host", false, true, HOST_VALUE),
        ("replace-header", true, true, "outside printable ASCII"),
        ("use_backend api", true, true, HOST),
        ("if known_site", true, true, HOST),
        ("if known_site", true, true, MAP_HOST),
        ("map_end(edge-wild.map)]", true, true, MAP_HOST),
        (
            "option httpchk",
            false,
            true,
            "HAProxy's TLS check sends no SNI, anvil's sends SNI www.example.com",
        ),
        ("timeout server 60s", true, true, TIMEOUT),
        (
            "server www1",
            true,
            true,
            "upstream certificate not verified, as in HAProxy",
        ),
        ("timeout server 10s", true, true, TIMEOUT),
        (
            "option httpchk GET /status",
            false,
            true,
            "HAProxy probes with HTTP/1.0 or without Host here",
        ),
        (
            "server shop1",
            false,
            true,
            "anvil also marks a server down after 3 failed connects",
        ),
        (
            "server blog2",
            false,
            true,
            "HAProxy never leaves a server that has no check, so it would not use this backup",
        ),
    ];
    let mut matched = std::collections::BTreeSet::new();
    for (needle, security, approximate, says) in expected {
        let line = line_of(&text, needle);
        let found: Vec<usize> = r
            .unsupported
            .iter()
            .enumerate()
            .filter(|(_, u)| {
                u.line == line
                    && u.is_security() == security
                    && u.is_approximate() == approximate
                    && u.reason.contains(says)
            })
            .map(|(i, _)| i)
            .collect();
        assert_eq!(
            found.len(),
            1,
            "line {line} ({needle:?}, {says:?}): {:#?}",
            r.unsupported
        );
        matched.insert(found[0]);
    }
    assert_eq!(matched.len(), expected.len());
    assert_eq!(
        r.unsupported.len(),
        expected.len(),
        "unexpected entries: {:#?}",
        r.unsupported
            .iter()
            .enumerate()
            .filter(|(i, _)| !matched.contains(i))
            .collect::<Vec<_>>()
    );

    // Settings anvil needs no equivalent of are header notes, not entries.
    for (needle, says) in [
        ("daemon", "anvil runs in the foreground"),
        ("pidfile", "anvil writes no pid file"),
        ("nbthread", "one worker thread per CPU"),
        ("chroot", "anvil has no chroot"),
        ("default-dh-param", "no finite-field Diffie-Hellman"),
        ("ssl-default-bind-options", "at least as strict"),
        ("set-src", SET_SRC_NOTE),
    ] {
        let line = line_of(&text, needle);
        assert!(
            r.notes
                .iter()
                .any(|n| n.line == line && n.text.contains(says)),
            "line {line} ({needle:?}): {:#?}",
            r.notes
        );
    }
    // Plain option forwardfor on www and api: nothing emitted, noted, and the address
    // HAProxy appends is the one the set-src leaves. shop sets X-Forwarded-For by a rule;
    // blog has neither, which the rule's line notes.
    let set_src = format!("set-src on line {}", line_of(&text, "set-src"));
    let forwardfor: Vec<usize> = text
        .lines()
        .enumerate()
        .filter(|(_, l)| l.trim() == "option forwardfor")
        .map(|(i, _)| i + 1)
        .collect();
    assert_eq!(forwardfor.len(), 2);
    for line in forwardfor {
        assert!(r.translated.contains(&line), "line {line}");
        for says in [FORWARDFOR_NOTE, set_src.as_str()] {
            assert!(
                noted_at(&r, line, says),
                "line {line} {says:?}: {:#?}",
                r.notes
            );
        }
    }
    let shop_rule = line_of(&text, "X-Forwarded-For %[src]");
    assert!(noted_at(&r, shop_rule, XFF_SOME_NOTE), "{:#?}", r.notes);
    assert!(
        noted_at(&r, shop_rule, "on backend blog,"),
        "{:#?}",
        r.notes
    );
    let notes = r.note_lines();
    for says in [
        "[handlers.click_redirect] is a stub for the Lua service follow: fill in \
         click_server_url",
        "HAProxy adds Cache-Control: no-cache to a 302, 303 or 307 redirect",
    ] {
        assert!(notes.iter().any(|n| n.contains(says)), "{says}: {notes:#?}");
    }

    // Server TLS, timeouts and health checks.
    let o = out(&r);
    let upstreams = &o["upstreams"];
    assert_eq!(
        upstreams["www"]["tls"],
        table("verify = false\nsni = \"host\""),
        "{}",
        r.toml
    );
    assert_eq!(upstreams["www"]["timeout"].as_str(), Some("1m"));
    let www = &upstreams["www"]["health"];
    assert_eq!(www["expect_status"].as_str(), Some("2xx"), "{}", r.toml);
    assert_eq!(www["host"].as_str(), Some("www.example.com"));
    assert_eq!(www["headers"], table("X-Check = \"edge\""));
    assert_eq!(upstreams["api"]["timeout"].as_str(), Some("10s"));
    assert_eq!(upstreams["api"]["connect_timeout"].as_str(), Some("2s"));
    assert_eq!(upstreams["api"]["health"]["path"].as_str(), Some("/status"));
    assert_eq!(upstreams["shop"]["health"]["kind"].as_str(), Some("tcp"));
    assert_eq!(upstreams["shop"]["all_backups"].as_bool(), Some(true));
    assert_eq!(
        upstreams["shop"]["servers"][1]["backup"].as_bool(),
        Some(true)
    );
    assert_eq!(
        upstreams["blog"]["servers"][1]["addr"].as_str(),
        Some("192.0.2.52:8080")
    );
    assert!(upstreams["blog"].get("health").is_none(), "{}", r.toml);
    assert_eq!(
        o["trusted_proxies"]["from_cdn"]["header"].as_str(),
        Some("cf-connecting-ip")
    );

    // Written out it is refused until reviewed: line 2 is the INCOMPLETE marker.
    let dir = tempfile::tempdir().unwrap();
    write_output(&r, dir.path(), false).unwrap();
    let path = dir.path().join("anvil.toml");
    let read = |n: &str| std::fs::read_to_string(dir.path().join(n)).unwrap();
    assert_eq!(read("unsupported.txt"), r.report_text());
    let errs = anvil_config::load(&path).unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].line, Some(2), "{errs:?}");
    assert!(errs[0].message.contains("not fully translated"), "{errs:?}");
    // The operator deletes that line and fills in the stub.
    let stub = "click_server_url = \"\"";
    let written = read("anvil.toml");
    assert_eq!(written.matches(stub).count(), 1, "{written}");
    let reviewed: String = written
        .lines()
        .filter(|l| !l.starts_with("# INCOMPLETE:"))
        .map(|l| format!("{l}\n"))
        .collect::<String>()
        .replace(
            stub,
            "click_server_url = \"https://click.example.net/follow\"",
        );
    std::fs::write(&path, reviewed).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|e| panic!("{e:?}"));
    let handlers = std::collections::BTreeSet::from(["click_redirect".to_string()]);
    let p = Policy::compile_with_handlers(&loaded, &handlers)
        .unwrap_or_else(|e| panic!("does not compile: {e:?}"));

    // What HAProxy does with each request, and anvil with the same.
    let said = |listener: &str, host: &str, target: &str, peer: &str, fields: &[(&str, &str)]| {
        edge_decision(&p, listener, host, target, peer, fields)
            .outcome
            .to_string()
    };
    let web = |host: &str, target: &str| said("web", host, target, EDGE_CLIENT, &[]);
    let site = |s: &str| format!("proxy site={s} upstream={s}");
    // known_site finds the lowered Host in edge-sites.map, and the guarded dynamic
    // use_backend looks the same key up: "shop".
    assert_eq!(web("shop.example.com", "/"), site("shop"));
    // `lower` folds the Host before both lookups.
    assert_eq!(web("Blog.Example.com", "/posts"), site("blog"));
    // No exact key; map_end finds ".shop.example.net" at the end of the Host.
    assert_eq!(web("a.shop.example.net", "/"), site("shop"));
    assert_eq!(web("x.y.blog.example.net", "/"), site("blog"));
    // ".shop.example.net" is not a suffix of "shop.example.net": the last dynamic
    // use_backend finds nothing, so HAProxy uses default_backend.
    assert_eq!(web("shop.example.net", "/"), site("www"));
    // field(1,:) drops the port before the compare.
    assert_eq!(web("Api.Example.com:8443", "/v1"), site("api"));
    // No ACL and no map key: default_backend.
    assert_eq!(web("unknown.example.org", "/"), site("www"));
    // banned_host reads edge-banned.lst; the deny runs before any use_backend, even
    // for a path another rule would answer.
    assert_eq!(web("banned.example.com", "/"), "deny 403");
    assert_eq!(web("banned.example.com", "/r/abc"), "deny 403");
    // path_beg -i: any case of /admin.
    assert_eq!(web("www.example.com", "/Admin/users"), "deny 403");
    // The return comes before the redirect for example.com, so it answers first.
    assert_eq!(web("example.com", "/healthz"), "respond 200");
    match edge_decision(&p, "web", "www.example.com", "/healthz", EDGE_CLIENT, &[]).outcome {
        Outcome::Respond {
            content_type, body, ..
        } => {
            assert_eq!(content_type.as_deref(), Some("text/plain"));
            // HAProxy decodes \n in the quoted string.
            assert_eq!(body, "ok\n");
        }
        other => panic!("{other:?}"),
    }
    // redirect prefix keeps the path and the query.
    assert_eq!(
        web("example.com", "/p?q=1"),
        "redirect 301 https://www.example.com/p?q=1"
    );
    // path_reg ^/old/[0-9]+$; redirect location's default code is 302, and %[req.hdr(Host)]
    // copies the Host.
    assert_eq!(
        web("www.example.com", "/old/42"),
        "redirect 302 https://www.example.com/articles/"
    );
    assert_eq!(web("www.example.com", "/old/4x"), site("www"));
    // use-service lua.follow, mapped by --service to click_redirect.
    assert_eq!(web("www.example.com", "/r/abc"), "handler click_redirect");
    // The plain frontend: redirect scheme https keeps the Host, path and query.
    let plain = |host: &str, target: &str| said("plain", host, target, EDGE_CLIENT, &[]);
    assert_eq!(
        plain("example.com", "/p?q=1"),
        "redirect 301 https://example.com/p?q=1"
    );
    // ... except under the anonymous negated ACL, which goes to default_backend.
    assert_eq!(
        plain("example.com", "/.well-known/acme-challenge/t1"),
        site("www")
    );

    // set-src: from the CDN, CF-Connecting-IP becomes the client address, which the later
    // `src` deny then reads.
    let cdn_for = |client: &'static str| [("cf-connecting-ip", client)];
    let d = edge_decision(
        &p,
        "web",
        "www.example.com",
        "/",
        EDGE_CDN,
        &cdn_for("203.0.113.66"),
    );
    assert_eq!(d.outcome.to_string(), "deny 403");
    assert_eq!(d.client_ip.to_string(), "203.0.113.66");
    let fields = cdn_for("203.0.113.77");
    let d = edge_decision(&p, "web", "www.example.com", "/", EDGE_CDN, &fields);
    assert_eq!(d.outcome.to_string(), site("www"));
    assert_eq!(d.client_ip.to_string(), "203.0.113.77");
    // X-Forwarded-For %[src] after the set-src: the address it left.
    let mut sent = vec![("host", "www.example.com")];
    sent.extend_from_slice(&fields);
    let client = header_map(&sent);
    let valid = anvil_message::validate_request(&http::Method::GET, "/", &client).unwrap();
    let upstream =
        anvil_proxy::upstream_request_headers(&client, &valid, &d, "https", false).unwrap();
    assert_eq!(values(&upstream, "x-forwarded-for"), ["203.0.113.77"]);
    assert_eq!(values(&upstream, "x-forwarded-proto"), ["https"]);
    assert_eq!(values(&upstream, "x-edge-host"), ["www.example.com"]);
    // A client sending its own X-Forwarded-For. HAProxy sends it, then the address it
    // appends, to www and api (option forwardfor); the address alone to shop (the rule);
    // and the client's alone to blog. anvil sends the address alone to each.
    let xff_to = |listener: &str, host: &str, target: &str, scheme: &'static str| {
        let fields = [("x-forwarded-for", "192.0.2.99")];
        let d = edge_decision(&p, listener, host, target, EDGE_CLIENT, &fields);
        let mut sent = vec![("host", host)];
        sent.extend_from_slice(&fields);
        let client = header_map(&sent);
        let valid = anvil_message::validate_request(&http::Method::GET, target, &client).unwrap();
        let upstream =
            anvil_proxy::upstream_request_headers(&client, &valid, &d, scheme, false).unwrap();
        (d.outcome.to_string(), values(&upstream, "x-forwarded-for"))
    };
    for (listener, host, target, scheme, backend) in [
        ("web", "www.example.com", "/", "https", "www"),
        (
            "plain",
            "www.example.com",
            "/.well-known/acme-challenge/t1",
            "http",
            "www",
        ),
        ("web", "api.example.com", "/v1", "https", "api"),
        ("web", "shop.example.com", "/", "https", "shop"),
        ("web", "blog.example.com", "/", "https", "blog"),
    ] {
        assert_eq!(
            xff_to(listener, host, target, scheme),
            (site(backend), vec![EDGE_CLIENT.to_string()]),
            "{listener} {host}{target}"
        );
    }
    // From a peer outside edge-cdn.lst the header is ignored.
    let d = edge_decision(
        &p,
        "web",
        "www.example.com",
        "/",
        EDGE_CLIENT,
        &cdn_for("203.0.113.66"),
    );
    assert_eq!(d.outcome.to_string(), site("www"));
    assert_eq!(d.client_ip.to_string(), EDGE_CLIENT);
    // The blocked client connecting directly.
    assert_eq!(
        said("web", "www.example.com", "/", "203.0.113.66", &[]),
        "deny 403"
    );

    // replace-header rewrites the Location of a response.
    let h = responded(&p, &[("location", b"http://www.example.com/x")]);
    assert_eq!(values(&h, "location"), ["https://www.example.com/x"]);
    assert_eq!(
        values(&h, "strict-transport-security"),
        ["max-age=31536000"]
    );
}
