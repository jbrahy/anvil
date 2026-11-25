use anvil_config::{DataSet, Diagnostic, LoadedConfig, RawEntry, RawFile, parse_str};
use anvil_policy::{CertPlan, Challenge, Host, Policy, cert_names};
use std::path::{Path, PathBuf};

fn compile(src: &str, files: &[(&str, &[&str])]) -> Result<Policy, Vec<Diagnostic>> {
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
    Policy::compile(&LoadedConfig {
        config,
        config_path: PathBuf::from("t.toml"),
        data,
    })
}

const HEAD: &str = r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.a]
upstream = "up"
[lists.hosts]
file = "hosts"
kind = "host"
[maps.m]
file = "m"
[maps.sm]
file = "sm"
match = "suffix"
[acme]
email = "ops@example.com"
store = "/var/lib/anvil"
"#;

const FILES: &[(&str, &[&str])] = &[
    ("hosts", &["l2.example.com", "l1.example.com"]),
    ("m", &["m1.example.com a", "m2.example.com a"]),
    ("sm", &[".dot.example.org a", "bare.example.org a"]),
];

/// `https` listener on 443 with tls = "auto", plus a cleartext one on 80, plus `extra`.
fn cfg(extra: &str, rules: &str) -> String {
    format!(
        "{HEAD}{extra}\n[tls]\ndefault_cert = \"x\"\n\
         [[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\ntls = \"auto\"\n{rules}\n\
         [[listeners]]\nname = \"http\"\nbind = [\"0.0.0.0:80\"]\n"
    )
}

fn plan(src: &str) -> CertPlan {
    cert_names(&compile(src, FILES).unwrap())
}

fn names(p: &CertPlan) -> Vec<String> {
    p.certs.iter().flat_map(|c| c.names.clone()).collect()
}

fn site_rule(m: &str) -> String {
    format!("[[listeners.rules]]\nmatch = {m}\nthen = [{{ site = \"a\" }}]\n")
}

#[test]
fn exact_list_and_map_names_derived() {
    let rules = [
        site_rule("{ host = \"Shop.Example.com\" }"),
        site_rule("{ host = \"@hosts\" }"),
        site_rule("{ host = { map = \"m\" } }"),
        // a name repeated in two rules is one certificate
        site_rule("{ all = [{ host = \"shop.example.com\" }, { path = \"/x\" }] }"),
    ]
    .concat();
    let p = plan(&cfg("", &rules));
    assert_eq!(
        names(&p),
        [
            "l1.example.com",
            "l2.example.com",
            "m1.example.com",
            "m2.example.com",
            "shop.example.com"
        ]
    );
    assert!(
        p.certs
            .iter()
            .all(|c| c.names.len() == 1 && c.dir == c.names[0])
    );
    assert!(p.unissuable.is_empty(), "{:?}", p.unissuable);
}

#[test]
fn excluded_positions_get_no_cert() {
    // Regression caught: a name under `not` ("everything except x") would be ordered.
    let not = site_rule("{ not = { host = \"not.example.com\" } }");
    // Regression caught: a rule that only denies a host would earn it a certificate.
    let deny =
        "[[listeners.rules]]\nmatch = { host = \"deny.example.com\" }\nthen = [{ deny = 403 }]\n";
    // Regression caught: names from site rules (not listener rules) would be ordered.
    let site = "[sites.s2]\nupstream = \"up\"\n[[sites.s2.rules]]\nmatch = { host = \"site.example.com\" }\nthen = [{ proxy = \"up\" }]\n";
    // Regression caught: a nested `not` inside `all` would leak through the positive walk.
    let nested = site_rule(
        "{ all = [{ host = \"in-all.example.com\" }, { not = { host = \"in-not.example.com\" } }] }",
    );
    // Regression caught: `any` must count as a positive position.
    let any = site_rule("{ any = [{ host = \"in-any.example.com\" }] }");
    let src = cfg(site, &[not, deny.to_string(), nested, any].concat());
    // Regression caught: rules on cleartext-only listeners would earn certificates.
    let src = format!(
        "{src}[[listeners.rules]]\nmatch = {{ host = \"clear.example.com\" }}\nthen = [{{ site = \"a\" }}]\n"
    );
    let p = plan(&src);
    assert_eq!(names(&p), ["in-all.example.com", "in-any.example.com"]);
    assert!(p.unissuable.is_empty(), "{:?}", p.unissuable);
}

#[test]
fn deny_terminated_rules_earn_none_others_do() {
    // Regression caught: a rule that sets a header and then denies would earn a certificate
    // (its only terminal action is the deny; the header changes nothing).
    let deny = "[[listeners.rules]]\nmatch = { host = \"mix.example.com\" }\nthen = [{ set_header = { name = \"x\", value = \"1\" } }, { deny = 403 }]\n";
    // A header and then a routing outcome still earns one, as do redirect and respond.
    let site = "[[listeners.rules]]\nmatch = { host = \"routed.example.com\" }\nthen = [{ set_header = { name = \"x\", value = \"1\" } }, { site = \"a\" }]\n";
    let redirect = "[[listeners.rules]]\nmatch = { host = \"redir.example.com\" }\nthen = [{ redirect = { status = 301, location = \"https://routed.example.com/\" } }]\n";
    // Regression caught: a rule with no terminal action (routing goes on to later rules or
    // the default site, so the host is served) earned no certificate.
    let none = "[[listeners.rules]]\nmatch = { host = \"header-only.example.com\" }\nthen = [{ set_header = { name = \"x\", value = \"1\" } }]\n";
    let rules = [deny, site, redirect, none].concat();
    assert_eq!(
        names(&plan(&cfg("", &rules))),
        [
            "header-only.example.com",
            "redir.example.com",
            "routed.example.com"
        ]
    );
}

#[test]
fn suffix_reported_needs_dns01() {
    let rules = [
        site_rule("{ host = { suffix = \".dotted.example.net\" } }"),
        site_rule("{ host = { suffix = \"bare.example.net\" } }"),
        site_rule("{ host = { map = \"sm\" } }"),
    ]
    .concat();
    let p = plan(&cfg("", &rules));
    assert!(p.certs.is_empty(), "{:?}", p.certs);
    let want = "needs DNS-01 (plan 2b)";
    let got: Vec<(&str, &str)> = p.unissuable.iter().map(|(n, r)| (n.as_str(), *r)).collect();
    assert_eq!(
        got,
        [
            ("*.bare.example.net", want),
            ("*.bare.example.org", want),
            ("*.dot.example.org", want),
            ("*.dotted.example.net", want),
            ("bare.example.net", want),
            ("bare.example.org", want),
        ]
    );
}

#[test]
fn suffix_apex_not_double_reported_when_exact_name_exists() {
    // Regression caught: the apex would be both issued and reported unissuable.
    let rules = [
        site_rule("{ host = \"example.net\" }"),
        site_rule("{ host = { suffix = \"example.net\" } }"),
    ]
    .concat();
    let p = plan(&cfg("", &rules));
    assert_eq!(names(&p), ["example.net"]);
    assert_eq!(p.unissuable.len(), 1);
    assert_eq!(p.unissuable[0].0, "*.example.net");
}

#[test]
fn ip_and_invalid_names_unissuable() {
    let files: &[(&str, &[&str])] = &[(
        "hosts",
        &["10.1.2.3", "under_score.example.com", "ok.example.com"],
    )];
    let rules = [
        site_rule("{ host = \"@hosts\" }"),
        site_rule("{ host = \"[2001:db8::1]\" }"),
        site_rule("{ host = \"localhost\" }"),
    ]
    .concat();
    let p = cert_names(
        &compile(
            &cfg("", &rules).replace(
                "[maps.m]\nfile = \"m\"\n[maps.sm]\nfile = \"sm\"\nmatch = \"suffix\"\n",
                "",
            ),
            files,
        )
        .unwrap(),
    );
    assert_eq!(names(&p), ["ok.example.com"]);
    let got: Vec<(&str, &str)> = p.unissuable.iter().map(|(n, r)| (n.as_str(), *r)).collect();
    assert_eq!(
        got,
        [
            ("10.1.2.3", "IP address"),
            ("[2001:db8::1]", "IP address"),
            ("localhost", "not a fully qualified name"),
            ("under_score.example.com", "not a valid DNS name"),
        ]
    );
}

fn ports(http: u16, tls: u16, listeners: &str) -> String {
    format!(
        "{}\nhttp_port = {http}\ntls_port = {tls}\n[tls]\ndefault_cert = \"x\"\n{listeners}",
        HEAD.replace(
            "[maps.m]\nfile = \"m\"\n[maps.sm]\nfile = \"sm\"\nmatch = \"suffix\"\n",
            ""
        )
    )
}

const RULE: &str =
    "[[listeners.rules]]\nmatch = { host = \"a.example.com\" }\nthen = [{ site = \"a\" }]\n";

#[test]
fn challenge_availability_follows_ports() {
    let tls_l =
        format!("[[listeners]]\nname = \"s\"\nbind = [\"0.0.0.0:8443\"]\ntls = \"auto\"\n{RULE}");
    let http_l = "[[listeners]]\nname = \"c\"\nbind = [\"0.0.0.0:8080\"]\n";
    let go = |http, tls, ls: &str| cert_names(&compile(&ports(http, tls, ls), FILES).unwrap());
    // Regression caught: HTTP-01 offered when only the TLS port is bound.
    let p = go(8080, 8443, &tls_l);
    assert_eq!(p.certs[0].challenges, [Challenge::TlsAlpn01]);
    // Regression caught: order of challenges must be TLS-ALPN-01 then HTTP-01.
    let p = go(8080, 8443, &format!("{tls_l}{http_l}"));
    assert_eq!(
        p.certs[0].challenges,
        [Challenge::TlsAlpn01, Challenge::Http01]
    );
    // Regression caught: HTTP-01 must come from a cleartext listener; a tls listener on
    // http_port does not make it available, and a cleartext one on tls_port gives no ALPN.
    let p = go(8443, 8080, &format!("{tls_l}{http_l}"));
    assert!(p.certs.is_empty());
    // Regression caught: a name with no challenge would still be ordered.
    let p = go(80, 443, &tls_l);
    assert!(p.certs.is_empty());
    assert_eq!(
        p.unissuable,
        [(
            "a.example.com".to_string(),
            "no listener on http_port or tls_port"
        )]
    );
    // Only http bound (a cleartext listener cannot hold names; the tls one is elsewhere).
    let p = go(8080, 443, &format!("{tls_l}{http_l}"));
    assert_eq!(p.certs[0].challenges, [Challenge::Http01]);
}

#[test]
fn no_acme_means_empty_plan() {
    // Regression caught: a config without [acme] would plan certificates.
    let src = cfg("", &site_rule("{ host = \"a.example.com\" }"))
        .replace(
            "[acme]\nemail = \"ops@example.com\"\nstore = \"/var/lib/anvil\"\n",
            "",
        )
        .replace("[tls]\ndefault_cert = \"x\"", "[tls]\ncert_dir = \"/c\"");
    let p = plan(&src);
    assert!(p.certs.is_empty() && p.unissuable.is_empty());
}

#[test]
fn derivation_is_deterministic() {
    // Regression caught: hash-set iteration order leaking into the plan.
    let rules = [
        site_rule("{ host = \"@hosts\" }"),
        site_rule("{ host = { map = \"m\" } }"),
        site_rule("{ host = { map = \"sm\" } }"),
    ]
    .concat();
    let src = cfg("", &rules);
    let first = plan(&src);
    for _ in 0..20 {
        assert_eq!(plan(&src), first);
    }
    let n = names(&first);
    let mut sorted = n.clone();
    sorted.sort();
    assert_eq!(n, sorted);
}

#[test]
fn acme_and_cert_dir_conflict() {
    let src = cfg("", &site_rule("{ host = \"a.example.com\" }"))
        .replace("[tls]\ndefault_cert = \"x\"", "[tls]\ncert_dir = \"/c\"");
    let e = compile(&src, FILES).err().unwrap();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].message.contains("store replaces [tls] cert_dir"),
        "{:?}",
        e[0]
    );
}

#[test]
fn tls_auto_with_acme_needs_no_tls_section() {
    // Regression caught: [acme] alone must satisfy a tls = "auto" listener.
    let src = cfg("", "").replace("[tls]\ndefault_cert = \"x\"", "");
    assert!(compile(&src, FILES).is_ok());
}

#[test]
fn tls_section_without_cert_dir_or_acme_is_an_error() {
    // Regression caught: cert_dir became optional; a bare [tls] must still be rejected.
    let src = cfg("", "").replace(
        "[acme]\nemail = \"ops@example.com\"\nstore = \"/var/lib/anvil\"\n",
        "",
    );
    let e = compile(&src, FILES).err().unwrap();
    assert!(e.iter().any(|d| d.message.contains("cert_dir")), "{e:?}");
}

#[test]
fn acme_field_bounds() {
    let try_with = |field: &str| {
        let src = cfg(&format!("{field}\n"), "");
        let src = if field.starts_with("email") {
            src.replace("email = \"ops@example.com\"\n", "")
        } else {
            src
        };
        compile(&src, FILES)
    };
    // The acme fields are written after `store`, inside [acme], because `cfg` puts
    // `extra` right after HEAD, which ends inside the [acme] table.
    for (field, bad) in [
        ("orders_per_hour", [0u32, 1001]),
        ("concurrent_orders", [0, 65]),
        ("per_domain_per_week", [0, 1001]),
    ] {
        for v in bad {
            let e = try_with(&format!("{field} = {v}"))
                .err()
                .unwrap_or_else(|| panic!("{field}={v} accepted"));
            assert!(e.iter().any(|d| d.message.contains(field)), "{e:?}");
        }
    }
    for (field, ok) in [
        ("orders_per_hour", [1u32, 1000]),
        ("concurrent_orders", [1, 64]),
        ("per_domain_per_week", [1, 1000]),
    ] {
        for v in ok {
            assert!(try_with(&format!("{field} = {v}")).is_ok(), "{field}={v}");
        }
    }
    for bad in [
        "http_port = 0",
        "tls_port = 0",
        "ca = \"http://ca.example/dir\"",
        "ca = \"nonsense\"",
        "staging_ca = \"ftp://x\"",
        "email = \"\"",
        "ca_roots_file = \"/nonexistent/roots.pem\"",
    ] {
        assert!(try_with(bad).is_err(), "{bad} accepted");
    }
    for ok in [
        "ca = \"letsencrypt-staging\"",
        "ca = \"https://ca.example/dir\"",
        "staging_ca = \"https://stg.example/dir\"",
        "alert_days = 7",
    ] {
        assert!(try_with(ok).is_ok(), "{ok} rejected");
    }
}

#[test]
fn acme_unknown_field_rejected() {
    let src = format!("{HEAD}bogus = 1\n[[listeners]]\nname = \"l\"\nbind = []\n");
    assert!(parse_str(&src, Path::new("t.toml")).is_err());
}

#[test]
fn certificate_for_reports_managed_store_or_none() {
    let rules = site_rule("{ host = \"a.example.com\" }");
    let p = compile(&cfg("", &rules), FILES).unwrap();
    let h = |s: &str| Host::parse(s).unwrap();
    assert_eq!(
        p.certificate_for("https", &h("a.example.com")),
        Some("a.example.com (managed)".to_string())
    );
    assert_eq!(
        p.certificate_for("https", &h("other.example.com")),
        Some("(served from store)".to_string())
    );
    // Regression caught: a cleartext listener has no certificate at all.
    assert_eq!(
        p.certificate_for("http", &h("a.example.com")),
        Some("none".to_string())
    );
}

#[test]
fn certificate_for_is_silent_without_acme() {
    let src = cfg("", "")
        .replace(
            "[acme]\nemail = \"ops@example.com\"\nstore = \"/var/lib/anvil\"\n",
            "",
        )
        .replace("[tls]\ndefault_cert = \"x\"", "[tls]\ncert_dir = \"/c\"");
    let p = compile(&src, FILES).unwrap();
    assert_eq!(
        p.certificate_for("https", &Host::parse("a.example.com").unwrap()),
        None
    );
}
