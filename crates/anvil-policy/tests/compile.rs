use anvil_config::{DataSet, Diagnostic, LoadedConfig, RawEntry, RawFile, parse_str};
use anvil_policy::Policy;
use std::path::{Path, PathBuf};

/// Compile TOML plus in-memory data files. Each file is `(name, lines)`; a line
/// is `key` (list) or `key value` (map), numbered from 1.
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
    let loaded = LoadedConfig {
        config,
        config_path: PathBuf::from("t.toml"),
        data,
    };
    Policy::compile(&loaded)
}

const BASE: &str = r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.a]
upstream = "up"
[lists.hosts]
file = "h"
kind = "host"
[lists.nets]
file = "n"
kind = "cidr"
[trusted_proxies.cf]
list = "nets"
header = "x-forwarded-for"
"#;

const FILES: &[(&str, &[&str])] = &[("hosts", &["a.example"]), ("nets", &["10.0.0.0/8"])];

fn listener(rules: &str) -> String {
    format!("{BASE}\n[[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\n{rules}\n")
}

/// Compile `src` with the standard data files and require errors.
fn errs(src: &str) -> Vec<Diagnostic> {
    compile(src, FILES).expect_err("expected compile errors")
}

fn one(src: &str, needle: &str) {
    let e = errs(src);
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].message.contains(needle), "{:?} lacks {needle:?}", e[0]);
    assert_eq!(e[0].file, PathBuf::from("t.toml"));
}

#[test]
fn valid_config_compiles() {
    let src = listener(
        r#"[[listeners.rules]]
match = { host = "@hosts" }
then = [{ set_real_ip = "cf" }, { site = "a" }]"#,
    );
    assert!(compile(&src, FILES).is_ok());
}

/// Regression caught: compile ignores `dns_problems`, so `validate` accepts two servers
/// that disagree about one host, or a `dns_ttl` on an address.
#[test]
fn err_dns_ttl_disagreement_or_on_an_address() {
    let src = |a: &str, b: &str| {
        format!(
            "{BASE}\n[upstreams.x]\nservers = [{a}]\n[upstreams.y]\nservers = [{b}]\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n"
        )
    };
    let ttl = |addr: &str, ttl: &str| format!("{{ addr = \"{addr}\", dns_ttl = \"{ttl}\" }}");
    one(
        &src(&ttl("h.test:80", "10s"), &ttl("H.test.:81", "20s")),
        "different dns_ttl values (10s, 20s)",
    );
    one(
        &src(&ttl("10.0.0.2:80", "10s"), "\"h.test:80\""),
        "only for a hostname server",
    );
    one(
        &src(&ttl("h.test:0", "10s"), "\"10.0.0.2:80\""),
        "not host:port",
    );
    let ok = src(&ttl("h.test:80", "10s"), "\"h.test:81\"");
    assert!(compile(&ok, FILES).is_ok());
}

#[test]
fn err_unknown_upstream() {
    let src = format!(
        "{BASE}\n[sites.b]\nupstream = \"nope\"\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n"
    );
    one(&src, "unknown upstream \"nope\"");
}

#[test]
fn err_unknown_upstream_in_proxy() {
    let src = format!(
        "{BASE}\n[[sites.a.rules]]\nthen = [{{ proxy = \"nope\" }}]\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n"
    );
    one(&src, "unknown upstream \"nope\"");
}

#[test]
fn err_unknown_site() {
    let src = listener("[[listeners.rules]]\nthen = [{ site = \"nope\" }]");
    one(&src, "unknown site \"nope\"");
}

#[test]
fn err_unknown_default_site() {
    let src = format!(
        "{BASE}\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\ndefault_site = \"nope\"\n"
    );
    one(&src, "unknown default_site");
}

#[test]
fn err_unknown_map() {
    let src = listener("[[listeners.rules]]\nthen = [{ site = { from_map = \"nope\" } }]");
    one(&src, "unknown map \"nope\"");
}

#[test]
fn err_unknown_list() {
    let src =
        listener("[[listeners.rules]]\nmatch = { host = \"@nope\" }\nthen = [{ site = \"a\" }]");
    one(&src, "unknown list \"nope\"");
}

#[test]
fn err_unknown_trusted_proxy() {
    let src = listener("[[listeners.rules]]\nthen = [{ set_real_ip = \"nope\" }]");
    one(&src, "unknown trusted proxy \"nope\"");
}

#[test]
fn err_trusted_proxy_list_not_cidr() {
    let src = format!(
        "{BASE}\n[trusted_proxies.bad]\nlist = \"hosts\"\nheader = \"x-real-ip\"\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n"
    );
    one(&src, "not a cidr list");
}

#[test]
fn err_host_list_wrong_kind() {
    let src =
        listener("[[listeners.rules]]\nmatch = { host = \"@nets\" }\nthen = [{ site = \"a\" }]");
    one(&src, "not a host list");
}

#[test]
fn err_src_ip_list_wrong_kind() {
    let src =
        listener("[[listeners.rules]]\nmatch = { src_ip = \"@hosts\" }\nthen = [{ site = \"a\" }]");
    one(&src, "not a cidr list");
}

#[test]
fn err_map_value_unknown_site() {
    let src = format!(
        "{BASE}\n[maps.m]\nfile = \"m\"\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n[[listeners.rules]]\nthen = [{{ site = {{ from_map = \"m\" }} }}]\n"
    );
    let files: &[(&str, &[&str])] = &[
        ("hosts", &["a.example"]),
        ("nets", &["10.0.0.0/8"]),
        ("m", &["ok.example a", "bad.example ghost"]),
    ];
    let e = compile(&src, files).err().unwrap();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].message.contains("\"ghost\""));
    assert_eq!(e[0].file, PathBuf::from("m.txt"));
    assert_eq!(e[0].line, Some(2));
}

#[test]
fn err_proxy_at_listener_level() {
    let src = listener("[[listeners.rules]]\nthen = [{ proxy = \"up\" }]");
    one(&src, "proxy is only allowed in site rules");
}

#[test]
fn err_site_at_site_level() {
    let src = format!(
        "{BASE}\n[[sites.a.rules]]\nthen = [{{ site = \"a\" }}]\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n"
    );
    one(&src, "site is only allowed in listener rules");
}

#[test]
fn err_action_after_terminal() {
    let src = listener(
        "[[listeners.rules]]\nthen = [{ deny = 403 }, { set_var = { name = \"x\", value = \"y\" } }]",
    );
    one(&src, "action 2 follows terminal action 1");
}

#[test]
fn err_header_match_two_tests() {
    let src = listener(
        "[[listeners.rules]]\nmatch = { header = { name = \"x-a\", exact = \"1\", present = true } }\nthen = [{ deny = 403 }]",
    );
    one(&src, "exactly one");
}

#[test]
fn err_query_match_no_test() {
    let src = listener(
        "[[listeners.rules]]\nmatch = { query = { param = \"p\" } }\nthen = [{ deny = 403 }]",
    );
    one(&src, "exactly one");
}

#[test]
fn err_redirect_status() {
    let src = listener(
        "[[listeners.rules]]\nthen = [{ redirect = { status = 200, location = \"https://x/\" } }]",
    );
    one(&src, "invalid status code 200");
}

#[test]
fn err_respond_status() {
    let src = listener("[[listeners.rules]]\nthen = [{ respond = { status = 600 } }]");
    one(&src, "invalid status code 600");
}

#[test]
fn err_deny_status() {
    let src = listener("[[listeners.rules]]\nthen = [{ deny = 199 }]");
    one(&src, "invalid status code 199");
}

#[test]
fn err_bad_header_name_in_set_header() {
    let src = listener(
        "[[listeners.rules]]\nthen = [{ set_header = { name = \"bad name\", value = \"v\" } }, { site = \"a\" }]",
    );
    one(&src, "bad header name");
}

#[test]
fn err_bad_header_name_in_del_header() {
    let src =
        listener("[[listeners.rules]]\nthen = [{ del_header = \"bad name\" }, { site = \"a\" }]");
    one(&src, "bad header name");
}

#[test]
fn err_bad_header_name_in_response_op() {
    let src = listener("[[listeners.response]]\ndel_header = \"bad name\"");
    one(&src, "bad header name");
}

#[test]
fn err_template_parse() {
    let src = listener(
        "[[listeners.rules]]\nthen = [{ redirect = { status = 301, location = \"https://{nope}/\" } }]",
    );
    one(&src, "unknown placeholder");
}

#[test]
fn err_regex_compile() {
    let src = listener(
        "[[listeners.rules]]\nmatch = { path = { regex = \"(\" } }\nthen = [{ deny = 403 }]",
    );
    one(&src, "bad regex");
}

#[test]
fn err_regex_over_limit() {
    let long = "a".repeat(1025);
    let src = listener(&format!(
        "[[listeners.rules]]\nmatch = {{ path = {{ regex = \"{long}\" }} }}\nthen = [{{ deny = 403 }}]"
    ));
    one(&src, "longer than 1024");
}

#[test]
fn err_invalid_cidr_in_list() {
    let src = listener("");
    let files: &[(&str, &[&str])] = &[
        ("hosts", &["a.example"]),
        ("nets", &["10.0.0.0/8", "bogus"]),
    ];
    let e = compile(&src, files).err().unwrap();
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0].file, PathBuf::from("nets.txt"));
    assert_eq!(e[0].line, Some(2));
}

#[test]
fn err_duplicate_listener() {
    let src = format!(
        "{BASE}\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:81\"]\n"
    );
    one(&src, "used more than once");
}

#[test]
fn err_bad_bind_address() {
    let src = format!("{BASE}\n[[listeners]]\nname = \"l\"\nbind = [\"example.com:80\"]\n");
    one(&src, "not a valid socket address");
}

#[test]
fn err_unreachable_after_match_all() {
    let src = listener(
        "[[listeners.rules]]\nthen = [{ site = \"a\" }]\n[[listeners.rules]]\nmatch = { host = \"x.example\" }\nthen = [{ deny = 403 }]",
    );
    one(&src, "listener \"https\" rule 2: unreachable");
}

#[test]
fn err_unreachable_duplicate_match() {
    let src = listener(
        "[[listeners.rules]]\nmatch = { host = \"x.example\" }\nthen = [{ site = \"a\" }]\n[[listeners.rules]]\nmatch = { host = \"x.example\" }\nthen = [{ deny = 403 }]",
    );
    one(&src, "rule 2: unreachable");
}

#[test]
fn non_terminal_rule_does_not_shadow() {
    let src = listener(
        "[[listeners.rules]]\nthen = [{ set_var = { name = \"x\", value = \"y\" } }]\n[[listeners.rules]]\nthen = [{ site = \"a\" }]",
    );
    assert!(compile(&src, FILES).is_ok());
}

#[test]
fn all_errors_reported_at_once() {
    let src = format!(
        "{BASE}\n[sites.b]\nupstream = \"nope\"\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n[[listeners.rules]]\nmatch = {{ path = {{ regex = \"(\" }} }}\nthen = [{{ deny = 403 }}]\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:81\"]\n"
    );
    let e = errs(&src);
    assert_eq!(e.len(), 3, "{e:?}");
}

#[test]
fn data_and_rule_errors_are_reported_together() {
    let src = format!(
        "{BASE}\n[maps.m]\nfile = \"m\"\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n[[listeners.rules]]\nthen = [{{ redirect = {{ status = 301, location = \"{{nope}}\" }} }}]\n"
    );
    let files: &[(&str, &[&str])] = &[
        ("hosts", &["a.example"]),
        ("nets", &["10.0.0.0/8"]),
        ("m", &["bad_host!! a"]),
    ];
    let e = compile(&src, files).err().unwrap();
    assert_eq!(e.len(), 2, "{e:?}");
    assert!(
        e.iter()
            .any(|d| d.file.as_path() == Path::new("m.txt") && d.line == Some(1))
    );
    assert!(e.iter().any(|d| d.message.contains("unknown placeholder")));
}

#[test]
fn missing_data_file_does_not_cascade() {
    let src =
        listener("[[listeners.rules]]\nmatch = { host = \"@hosts\" }\nthen = [{ site = \"a\" }]");
    let files: &[(&str, &[&str])] = &[("nets", &["10.0.0.0/8"])];
    let e = compile(&src, files).err().unwrap();
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].message.contains("no loaded data file"));
    assert_eq!(e[0].file, PathBuf::from("t.toml"));
}

#[test]
fn original_spec_example_conflict_is_caught() {
    let src = format!(
        "{BASE}\n[[sites.a.rules]]\nmatch = {{ host = \"example.com\", path = {{ prefix = \"/\" }} }}\nthen = [{{ respond = {{ status = 200 }} }}]\n[[sites.a.rules]]\nmatch = {{ host = \"example.com\", path = {{ prefix = \"/\" }} }}\nthen = [{{ deny = 403 }}]\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n"
    );
    one(&src, "site \"a\" rule 2: unreachable");
}

#[test]
fn from_map_rule_does_not_shadow_later_rules() {
    let src = format!(
        "{BASE}\n[maps.m]\nfile = \"m\"\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n[[listeners.rules]]\nthen = [{{ site = {{ from_map = \"m\" }} }}]\n[[listeners.rules]]\nthen = [{{ respond = {{ status = 404 }} }}]\n"
    );
    let files: &[(&str, &[&str])] = &[
        ("hosts", &["a.example"]),
        ("nets", &["10.0.0.0/8"]),
        ("m", &["x.example a"]),
    ];
    assert!(compile(&src, files).is_ok());
}

// Item 1: a set_real_ip or set_var rule changes what src_ip and var matchers see.

#[test]
fn set_real_ip_between_identical_src_ip_rules_is_reachable() {
    let src = listener(
        r#"[[listeners.rules]]
match = { src_ip = "@nets" }
then = [{ deny = 403 }]
[[listeners.rules]]
then = [{ set_real_ip = "cf" }]
[[listeners.rules]]
match = { src_ip = "@nets" }
then = [{ deny = 403 }]"#,
    );
    let r = compile(&src, FILES);
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn set_var_between_identical_nested_var_rules_is_reachable() {
    let src = listener(
        r#"[[listeners.rules]]
match = { any = [{ var = { name = "x", equals = "1" } }] }
then = [{ deny = 403 }]
[[listeners.rules]]
then = [{ set_var = { name = "x", value = "1" } }]
[[listeners.rules]]
match = { any = [{ var = { name = "x", equals = "1" } }] }
then = [{ deny = 403 }]"#,
    );
    let r = compile(&src, FILES);
    assert!(r.is_ok(), "{:?}", r.err());
}

#[test]
fn identical_src_ip_rules_without_set_real_ip_are_unreachable() {
    let src = listener(
        r#"[[listeners.rules]]
match = { src_ip = "@nets" }
then = [{ deny = 403 }]
[[listeners.rules]]
match = { src_ip = "@nets" }
then = [{ deny = 403 }]"#,
    );
    one(&src, "listener \"https\" rule 2: unreachable");
}

#[test]
fn set_real_ip_does_not_clear_host_shadowing() {
    let src = listener(
        r#"[[listeners.rules]]
match = { host = "x.example" }
then = [{ deny = 403 }]
[[listeners.rules]]
then = [{ set_real_ip = "cf" }]
[[listeners.rules]]
match = { host = "x.example" }
then = [{ deny = 403 }]"#,
    );
    one(&src, "listener \"https\" rule 3: unreachable");
}

// Item 2: replace_header replacement strings.

fn replace_rule(regex: &str, replace: &str) -> String {
    listener(&format!(
        "[[listeners.response]]\nreplace_header = {{ name = \"Location\", regex = {regex:?}, replace = {replace:?} }}"
    ))
}

#[test]
fn err_replace_backslash_backreference() {
    one(
        &replace_rule("^http://(.*)$", "https://\\1"),
        "use \"${1}\" instead of \"\\1\"",
    );
}

#[test]
fn err_replace_unknown_numbered_group() {
    one(
        &replace_rule("^http://(.*)$", "https://$2"),
        "capture group \"2\"",
    );
    one(
        &replace_rule("^http://(.*)$", "https://${2}"),
        "capture group \"2\"",
    );
}

#[test]
fn err_replace_unknown_named_group() {
    one(
        &replace_rule("^http://(.*)$", "https://${rest}"),
        "capture group \"rest\"",
    );
    // `$1a` is the group named "1a", not group 1 followed by "a".
    one(
        &replace_rule("^http://(.*)$", "https://$1a"),
        "capture group \"1a\"",
    );
}

#[test]
fn replace_valid_group_references_compile() {
    for (regex, replace) in [
        ("^http://(.*)$", "https://${1}"),
        ("^http://(.*)$", "https://$1"),
        ("^http://(.*)$", "$0 costs $$5"),
        ("^http://(?P<rest>.*)$", "https://${rest}/$rest"),
    ] {
        let r = compile(&replace_rule(regex, replace), FILES);
        assert!(r.is_ok(), "{replace}: {:?}", r.err());
    }
}

// Item 4: matchers that could never match.

#[test]
fn err_lowercase_method() {
    one(
        &listener("[[listeners.rules]]\nmatch = { method = \"post\" }\nthen = [{ deny = 403 }]"),
        "bad method \"post\"",
    );
    one(
        &listener(
            "[[listeners.rules]]\nmatch = { method = [\"GET\", \"PO ST\"] }\nthen = [{ deny = 403 }]",
        ),
        "bad method \"PO ST\"",
    );
    one(
        &listener("[[listeners.rules]]\nmatch = { method = \"\" }\nthen = [{ deny = 403 }]"),
        "bad method \"\"",
    );
}

#[test]
fn uppercase_methods_compile() {
    let src = listener(
        "[[listeners.rules]]\nmatch = { method = [\"GET\", \"POST\", \"PATCH\"] }\nthen = [{ deny = 403 }]",
    );
    assert!(compile(&src, FILES).is_ok());
}

#[test]
fn err_relative_path_exact() {
    one(
        &listener("[[listeners.rules]]\nmatch = { path = \"admin\" }\nthen = [{ deny = 403 }]"),
        "bad path \"admin\"",
    );
}

#[test]
fn err_relative_path_prefix() {
    one(
        &listener(
            "[[listeners.rules]]\nmatch = { path = { prefix = \"admin\" } }\nthen = [{ deny = 403 }]",
        ),
        "bad path \"admin\"",
    );
}

#[test]
fn err_path_with_encoded_dot_segment() {
    one(
        &listener(
            "[[listeners.rules]]\nmatch = { path = { prefix = \"/%2e%2e/admin\" } }\nthen = [{ deny = 403 }]",
        ),
        "bad path \"/%2e%2e/admin\"",
    );
}

// Item 8: header values must be valid header values.

#[test]
fn err_crlf_in_request_set_header() {
    one(
        &listener(
            r#"[[listeners.rules]]
then = [{ set_header = { name = "X-A", value = "a\r\nX-Evil: 1" } }, { site = "a" }]"#,
        ),
        "not allowed in a header value",
    );
}

#[test]
fn err_crlf_in_response_set_header() {
    one(
        &listener(
            r#"[[listeners.response]]
set_header = { name = "X-A", value = "a\r\nX-Evil: 1" }"#,
        ),
        "not allowed in a header value",
    );
}

#[test]
fn err_newline_in_content_type() {
    one(
        &listener(
            r#"[[listeners.rules]]
then = [{ respond = { status = 200, content_type = "text/plain\nX-Evil: 1" } }]"#,
        ),
        "content_type",
    );
}

#[test]
fn err_crlf_in_redirect_location() {
    one(
        &listener(
            r#"[[listeners.rules]]
then = [{ redirect = { status = 301, location = "https://{host}/\r\nX-Evil: 1" } }]"#,
        ),
        "not allowed in a header value",
    );
}

#[test]
fn header_value_templates_with_placeholders_compile() {
    let src = listener(
        r#"[[listeners.rules]]
then = [{ set_header = { name = "X-A", value = "ip={src_ip} {{x}}" } }, { site = "a" }]"#,
    );
    assert!(compile(&src, FILES).is_ok());
}

// Item 9: a rule must do something.

#[test]
fn err_empty_then() {
    one(
        &listener("[[listeners.rules]]\nmatch = { host = \"x.example\" }\nthen = []"),
        "listener \"https\" rule 1: rule has no actions",
    );
}

// Item 12: IPv4-mapped IPv6 networks.

#[test]
fn err_ipv4_mapped_cidr_with_short_prefix() {
    let e = compile(
        &listener(""),
        &[("hosts", &[]), ("nets", &["::ffff:0.0.0.0/80"])],
    )
    .expect_err("expected compile errors");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].message.contains("prefix shorter than 96"), "{e:?}");
    one(
        &listener(
            "[[listeners.rules]]\nmatch = { src_ip = [\"::ffff:1.2.3.0/90\"] }\nthen = [{ deny = 403 }]",
        ),
        "prefix shorter than 96",
    );
}

#[test]
fn upstream_timeout_over_3600s_rejected() {
    let src = "[upstreams.up]\nservers = [\"10.0.0.1:80\"]\ntimeout = \"3601s\"\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    one(src, "upstream \"up\": timeout is over 3600s");
}

#[test]
fn zero_limits_rejected() {
    for key in [
        "max_body",
        "max_headers",
        "max_connections",
        "max_connections_per_ip",
    ] {
        let src = format!(
            "[global.limits]\n{key} = 0\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        one(&src, &format!("{key} must not be 0"));
    }
}

#[test]
fn small_max_header_bytes_rejected() {
    let src = "[global.limits]\nmax_header_bytes = 1023\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    one(src, "max_header_bytes must be at least 1024");
}

#[test]
fn bad_upstream_server_rejected() {
    for bad in ["10.0.0.1", "10.0.0.1:0", "http://x:80"] {
        let src = format!(
            "[upstreams.up]\nservers = [{bad:?}]\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        one(&src, "is not host:port with a non-zero port");
    }
}

#[test]
fn proxy_owned_headers_rejected_in_every_action() {
    for name in [
        "Content-Length",
        "transfer-encoding",
        "CONNECTION",
        "keep-alive",
        "Proxy-Connection",
        "TE",
        "trailer",
        "Upgrade",
        "expect",
    ] {
        let want = "is managed by the proxy";
        one(
            &listener(&format!(
                "[[listeners.rules]]\nthen = [{{ set_header = {{ name = {name:?}, value = \"3\" }} }}, {{ site = \"a\" }}]"
            )),
            want,
        );
        one(
            &listener(&format!(
                "[[listeners.rules]]\nthen = [{{ del_header = {name:?} }}, {{ site = \"a\" }}]"
            )),
            want,
        );
        one(
            &listener(&format!(
                "response = [{{ set_header = {{ name = {name:?}, value = \"3\" }} }}]"
            )),
            want,
        );
        one(
            &listener(&format!("response = [{{ del_header = {name:?} }}]")),
            want,
        );
        one(
            &listener(&format!(
                "response = [{{ replace_header = {{ name = {name:?}, regex = \"a\", replace = \"b\" }} }}]"
            )),
            want,
        );
    }
}

#[test]
fn proxy_owned_headers_rejected_in_site_response() {
    let src = "[upstreams.up]\nservers = [\"10.0.0.1:80\"]\n[sites.a]\nupstream = \"up\"\nresponse = [{ del_header = \"Content-Length\" }]\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    one(src, "is managed by the proxy");
}

#[test]
fn limits_upper_bounds_rejected() {
    for (limit, msg) in [
        ("max_headers = 1001", "max_headers must be at most 1000"),
        (
            "max_header_bytes = 1048577",
            "max_header_bytes must be at most 1048576",
        ),
        (
            "max_connections = 1000001",
            "max_connections must be at most 1000000",
        ),
        (
            "max_connections = 10\nmax_connections_per_ip = 11",
            "max_connections_per_ip must not exceed max_connections",
        ),
    ] {
        let src = format!(
            "[global.limits]\n{limit}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        one(&src, msg);
    }
    let ok = "[global.limits]\nmax_headers = 1000\nmax_header_bytes = 1048576\nmax_connections = 1000000\nmax_connections_per_ip = 1000000\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    assert!(compile(ok, &[]).is_ok());
}

#[test]
fn per_ip_cap_above_256_is_fine_when_max_connections_is_unset() {
    let src = |limits: &str| {
        format!(
            "[global.limits]\n{limits}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        )
    };
    let ok = compile(&src("max_connections_per_ip = 300"), &[]).unwrap();
    assert_eq!(ok.max_connections_per_peer(), 300);
    one(
        &src("max_connections = 200\nmax_connections_per_ip = 300"),
        "max_connections_per_ip must not exceed max_connections",
    );
}

#[test]
fn per_ip_cap_defaults_to_256_but_never_above_max_connections() {
    let cap = |limits: &str| {
        let src = format!(
            "[global.limits]\n{limits}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        compile(&src, &[]).unwrap().max_connections_per_peer()
    };
    assert_eq!(cap(""), 256);
    assert_eq!(cap("max_connections = 100"), 100);
    assert_eq!(cap("max_connections = 1000\nmax_connections_per_ip = 7"), 7);
    assert_eq!(
        cap("max_connections = 1000\nmax_connections_per_ip = 1000"),
        1000
    );
}

#[test]
fn trusted_proxy_peers_are_exempt_from_the_per_ip_cap() {
    let p = compile(&listener(""), FILES).unwrap();
    assert!(p.is_trusted_peer("10.1.2.3".parse().unwrap()));
    assert!(p.is_trusted_peer("::ffff:10.1.2.3".parse().unwrap()));
    assert!(!p.is_trusted_peer("192.0.2.1".parse().unwrap()));
    let none = "[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    assert!(
        !compile(none, &[])
            .unwrap()
            .is_trusted_peer("10.1.2.3".parse().unwrap())
    );
}

#[test]
fn h2_handler_room_bounds_rejected() {
    for (limit, msg) in [
        (
            "h2_handler_room_per_client = 1048575",
            "h2_handler_room_per_client must be at least 1048576",
        ),
        (
            "h2_handler_room = 4194304\nh2_handler_room_per_client = 4194305",
            "h2_handler_room_per_client must not exceed h2_handler_room",
        ),
        (
            "h2_handler_room = 536870912",
            "h2_handler_room must be at most 536870911",
        ),
    ] {
        let src = format!(
            "[global.limits]\n{limit}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        one(&src, msg);
    }
    let ok = "[global.limits]\nh2_handler_room = 536870911\nh2_handler_room_per_client = 536870911\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    assert!(compile(ok, &[]).is_ok());
}

#[test]
fn h2_connection_window_bounds_rejected() {
    for limit in [
        "h2_connection_window = 65534",
        "h2_connection_window = 16777217",
    ] {
        let src = format!(
            "[global.limits]\n{limit}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        one(&src, "h2_connection_window must be from 65535 to 16777216");
    }
    for ok in ["65535", "16777216"] {
        let src = format!(
            "[global.limits]\nh2_connection_window = {ok}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        assert!(compile(&src, &[]).is_ok(), "{ok}");
    }
}

/// The config parser already refuses `"0s"`; compile refuses a zero grace that reaches it
/// some other way. `body_min_rate = 0` (disabled) is valid.
#[test]
fn body_rate_grace_zero_rejected_and_min_rate_zero_allowed() {
    let src = "[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    let mut loaded = LoadedConfig {
        config: parse_str(src, Path::new("t.toml")).unwrap(),
        config_path: PathBuf::from("t.toml"),
        data: DataSet::default(),
    };
    loaded.config.global.limits.body_min_rate = 0;
    assert!(Policy::compile(&loaded).is_ok());
    loaded.config.global.limits.body_rate_grace = anvil_config::Duration(std::time::Duration::ZERO);
    let errs = Policy::compile(&loaded).err().unwrap();
    assert!(
        errs.iter()
            .any(|d| d.message.contains("body_rate_grace must not be 0")),
        "{errs:?}"
    );
}

#[test]
fn tls_listener_needs_tls_section() {
    let src =
        format!("{BASE}\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:443\"]\ntls = \"auto\"\n");
    one(&src, "needs a [tls] section");
    let ok = format!("{src}\n[tls]\ncert_dir = \"/certs\"\n");
    assert!(compile(&ok, FILES).is_ok());
}

#[test]
fn tls_value_must_be_auto() {
    let src = format!(
        "{BASE}\n[tls]\ncert_dir = \"/certs\"\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:443\"]\ntls = \"manual\"\n"
    );
    one(&src, "tls must be \"auto\"");
}

fn tls_src(tls: &str) -> String {
    format!(
        "[upstreams.up]\nservers = [\"10.0.0.1:443\"]\n[upstreams.up.tls]\n{tls}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
    )
}

#[test]
fn bad_ca_file_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let junk = dir.path().join("junk.pem");
    std::fs::write(&junk, "not a certificate\n").unwrap();
    let empty = dir.path().join("empty.pem");
    std::fs::write(&empty, "").unwrap();
    let missing = dir.path().join("missing.pem");
    for (p, why) in [(&junk, "junk"), (&empty, "no certificate"), (&missing, "")] {
        let src = tls_src(&format!("ca_file = {:?}", p.display().to_string()));
        let diags = compile(&src, &[]).err().unwrap_or_else(|| panic!("{why}"));
        assert!(
            diags.iter().any(|d| d.message.contains("tls.ca_file")),
            "{diags:?}"
        );
    }
}

#[test]
fn bad_sni_rejected() {
    for bad in ["has space", "a..b", "-x.test", ""] {
        let src = tls_src(&format!("sni = {bad:?}"));
        one(&src, "is not \"host\" or a valid DNS name");
    }
    for ok in ["host", "origin.example"] {
        assert!(compile(&tls_src(&format!("sni = {ok:?}")), &[]).is_ok());
    }
}

#[test]
fn upstream_max_connections_range_rejected() {
    for bad in ["0", "100001"] {
        let src = format!(
            "[upstreams.up]\nservers = [\"10.0.0.1:80\"]\nmax_connections = {bad}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        );
        one(&src, "max_connections must be from 1 to 100000");
    }
    let ok = "[upstreams.up]\nservers = [\"10.0.0.1:80\"]\nmax_connections = 100000\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n";
    assert!(compile(ok, &[]).is_ok());
}

fn up_src(extra: &str) -> String {
    format!(
        "[upstreams.up]\nservers = [\"10.0.0.1:80\"]\n{extra}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
    )
}

fn share_of(extra: &str) -> Option<usize> {
    let cfg = parse_str(&up_src(extra), Path::new("t.toml")).unwrap();
    anvil_policy::upstream_client_share(&cfg.upstreams["up"])
}

#[test]
fn upstream_client_share_unset_is_none() {
    assert_eq!(share_of(""), None);
    assert_eq!(share_of("max_connections = 4"), None);
    assert_eq!(share_of("adaptive_limit = false"), None);
}

#[test]
fn upstream_client_share_explicit_value_is_returned_as_written() {
    assert_eq!(share_of("max_requests_per_client = 5"), Some(5));
    assert_eq!(share_of("max_requests_per_client = 7"), Some(7));
    assert_eq!(
        share_of("max_connections = 64\nmax_requests_per_client = 64"),
        Some(64)
    );
}

#[test]
fn upstream_max_requests_per_client_range_rejected() {
    let msg = "max_requests_per_client must be from 1 to max_connections";
    one(&up_src("max_requests_per_client = 0"), msg);
    one(&up_src("max_requests_per_client = 1025"), msg);
    one(
        &up_src("max_connections = 10\nmax_requests_per_client = 11"),
        msg,
    );
    assert!(compile(&up_src("max_requests_per_client = 1024"), &[]).is_ok());
    assert!(
        compile(
            &up_src("max_connections = 10\nmax_requests_per_client = 10"),
            &[]
        )
        .is_ok()
    );
}

#[test]
fn ca_file_with_verify_false_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let f = dir.path().join("ca.pem");
    // Content is irrelevant: the combination is refused with its own message.
    std::fs::write(&f, "x").unwrap();
    let src = tls_src(&format!(
        "verify = false\nca_file = {:?}",
        f.display().to_string()
    ));
    let diags = compile(&src, &[]).err().unwrap();
    assert!(
        diags.iter().any(|d| d
            .message
            .contains("ca_file has no effect with verify = false")),
        "{diags:?}"
    );
}

fn health_src(health: &str) -> String {
    format!(
        "[upstreams.up]\nservers = [\"10.0.0.1:80\"]\nhealth = {{ {health} }}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
    )
}

#[test]
fn health_defaults_and_valid_forms_compile() {
    for ok in [
        r#"path = "/healthz""#,
        r#"path = "/h?x=1", interval = "10s", timeout = "9s", method = "HEAD", host = "app.internal:8080", expect_status = "200,204", rise = 1, fall = 100"#,
        r#"path = "/h", expect_status = "2xx,3xx", rise = 100, fall = 1"#,
    ] {
        assert!(compile(&health_src(ok), &[]).is_ok(), "{ok}");
    }
}

#[test]
fn health_bad_expect_status_rejected() {
    for bad in ["", "2x", "600", "099", "6xx", "200,", "abc", "2xx 3xx"] {
        let src = health_src(&format!("path = \"/h\", expect_status = {bad:?}"));
        one(&src, "expect_status");
    }
}

#[test]
fn health_rise_fall_range_rejected() {
    for field in ["rise", "fall"] {
        for bad in ["0", "101"] {
            let src = health_src(&format!("path = \"/h\", {field} = {bad}"));
            one(&src, &format!("health.{field} must be from 1 to 100"));
        }
    }
}

#[test]
fn health_timeout_must_be_less_than_interval() {
    for (i, t) in [("2s", "2s"), ("1s", "3s"), ("1s", "2s")] {
        let src = health_src(&format!("path = \"/h\", interval = {i:?}, timeout = {t:?}"));
        one(&src, "health.timeout must be less than health.interval");
    }
    // The default timeout is 2s, so a short interval alone is refused too.
    one(
        &health_src("path = \"/h\", interval = \"1s\""),
        "health.timeout must be less than health.interval",
    );
}

#[test]
fn health_path_must_be_origin_form() {
    for bad in [
        "healthz",
        "",
        "http://x/h",
        "//x",
        "/a b",
        "/a\r\nb",
        "/a#f",
        "*",
    ] {
        let src = health_src(&format!("path = {bad:?}"));
        one(&src, "health.path");
    }
}

#[test]
fn health_method_and_host_validated() {
    for bad in ["get", "GE T", "", "GET\r\nX: y"] {
        one(
            &health_src(&format!("path = \"/h\", method = {bad:?}")),
            "health.method",
        );
    }
    for bad in ["", "a b", "a\r\nb", "bad_host!", "a..b"] {
        one(
            &health_src(&format!("path = \"/h\", host = {bad:?}")),
            "health.host",
        );
    }
}

fn health_tls_src(tls: &str, health: &str) -> String {
    format!(
        "[upstreams.up]\nservers = [\"10.0.0.1:443\"]\nhealth = {{ {health} }}\n[upstreams.up.tls]\n{tls}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
    )
}

/// Regression caught: a verifying TLS upstream with sni = "host" and no health.host gets
/// probes named by the server's IP address, which fails certificates without IP SANs and
/// takes every server down.
#[test]
fn health_host_required_for_verifying_host_sni_tls() {
    one(
        &health_tls_src("", r#"path = "/h""#),
        "health.host is required",
    );
    one(
        &health_tls_src("verify = true\nsni = \"host\"", r#"path = "/h""#),
        "health.host is required",
    );
    // Not needed: host given, verify off, a fixed sni, or no TLS.
    for (tls, h) in [
        ("", r#"path = "/h", host = "app.test""#),
        ("verify = false", r#"path = "/h""#),
        ("sni = \"origin.test\"", r#"path = "/h""#),
    ] {
        assert!(compile(&health_tls_src(tls, h), &[]).is_ok(), "{tls} {h}");
    }
    assert!(compile(&health_src(r#"path = "/h""#), &[]).is_ok());
}

/// `health = { path = "/h", headers = { ... } }` with the given inline-table entries.
fn health_headers_src(entries: &str) -> String {
    health_src(&format!("path = \"/h\", headers = {{ {entries} }}"))
}

/// `s` as a TOML basic string; control characters as `\uXXXX`.
fn toml_str(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", u32::from(c))),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A secret-looking value that must never appear in a refusal.
const SECRET: &str = "s3cr3t-token";

/// Asserts exactly one error, that it names the upstream, the header and `needle`, and
/// that it holds no part of the value.
fn header_refused(src: &str, header: &str, needle: &str) {
    let e = errs(src);
    assert_eq!(e.len(), 1, "{e:?}");
    let m = &e[0].message;
    assert!(m.contains("upstream \"up\""), "{m}");
    assert!(m.contains(&format!("health.headers {header:?}")), "{m}");
    assert!(m.contains(needle), "{m} lacks {needle:?}");
    assert!(!m.contains(SECRET), "a refusal echoed the value: {m}");
}

/// Regression caught: probe headers are unbounded in number or size.
#[test]
fn health_headers_bounds() {
    let n = |count: usize| {
        (0..count)
            .map(|i| format!("\"X-H{i:02}\" = \"v\""))
            .collect::<Vec<_>>()
            .join(", ")
    };
    assert!(compile(&health_headers_src(&n(16)), &[]).is_ok());
    let e = errs(&health_headers_src(&n(17)));
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(
        e[0].message
            .contains("health.headers has 17 entries, at most 16 are allowed"),
        "{e:?}"
    );

    let at = format!("{SECRET}{}", "a".repeat(1024 - SECRET.len()));
    assert!(compile(&health_headers_src(&format!("\"X-Key\" = {at:?}")), &[]).is_ok());
    let over = format!("{at}a");
    header_refused(
        &health_headers_src(&format!("\"X-Key\" = {over:?}")),
        "X-Key",
        "at most 1024 bytes",
    );
    // Every visible ASCII byte and the space are accepted, and an empty value.
    let visible: String = (0x20u8..=0x7e).map(char::from).collect();
    assert!(
        compile(
            &health_headers_src(&format!("\"X-A\" = {visible:?}, \"X-B\" = \"\"")),
            &[]
        )
        .is_ok()
    );
}

/// Regression caught: a header value carries CR, LF or NUL into the hand-written probe
/// request (header injection), or a refusal echoes the value.
#[test]
fn health_header_value_control_characters_refused() {
    for bad in [
        "\r",
        "\n",
        "\r\nX-Injected: 1",
        "\0",
        "\t",
        "\u{7f}",
        "\u{e9}",
    ] {
        let value = toml_str(&format!("{SECRET}{bad}"));
        header_refused(
            &health_headers_src(&format!("\"X-Key\" = {value}")),
            "X-Key",
            "visible ASCII or spaces",
        );
    }
}

/// Regression caught: a health header replaces a header anvil sends itself or one that
/// frames the request.
#[test]
fn health_header_forbidden_names_refused() {
    for name in [
        "host",
        "Host",
        "HOST",
        "connection",
        "Connection",
        "content-length",
        "Content-Length",
        "transfer-encoding",
        "Transfer-Encoding",
        "upgrade",
        "UPGRADE",
        "te",
        "TE",
        "user-agent",
        "User-Agent",
        "expect",
        "Expect",
    ] {
        header_refused(
            &health_headers_src(&format!("{name:?} = {SECRET:?}")),
            name,
            "is not allowed",
        );
    }
}

/// `Expect` is refused for its own reason, not the framing one.
#[test]
fn health_header_expect_refusal_names_the_reason() {
    header_refused(
        &health_headers_src(&format!("\"Expect\" = {SECRET:?}")),
        "Expect",
        "100 Continue would fail it",
    );
}

/// Regression caught: a header name that is not an HTTP token reaches the probe request.
#[test]
fn health_header_name_must_be_a_token() {
    for name in ["", "X Key", "X:Key", "X\r\nKey", "X(Key)", "X\u{e9}"] {
        header_refused(
            &health_headers_src(&format!("{name:?} = {SECRET:?}")),
            name,
            "is not a valid header name",
        );
    }
    let long = "X".repeat(257);
    header_refused(
        &health_headers_src(&format!("{long:?} = {SECRET:?}")),
        &long,
        "is not a valid header name",
    );
    assert!(
        compile(
            &health_headers_src(&format!(
                "{:?} = \"v\", \"x-a!#$%&'*+-.^_`|~9\" = \"v\"",
                "X".repeat(256)
            )),
            &[]
        )
        .is_ok()
    );
}

/// Regression caught: the same header given twice under different case is sent twice.
#[test]
fn health_header_names_differing_only_in_case_refused() {
    header_refused(
        &health_headers_src(&format!("\"X-Key\" = {SECRET:?}, \"x-key\" = {SECRET:?}")),
        "x-key",
        "given twice",
    );
}

/// Regression caught: a TCP check is refused, or its timing is not validated as an HTTP
/// check's is.
#[test]
fn health_tcp_kind_compiles() {
    for ok in [
        r#"kind = "tcp""#,
        r#"kind = "tcp", interval = "10s", timeout = "9s", rise = 1, fall = 100"#,
        r#"kind = "http", path = "/h""#,
    ] {
        assert!(compile(&health_src(ok), &[]).is_ok(), "{ok}");
    }
    // TLS: a fixed sni or no verification gives the handshake a name to use.
    for tls in ["sni = \"origin.test\"", "verify = false"] {
        assert!(
            compile(&health_tls_src(tls, r#"kind = "tcp""#), &[]).is_ok(),
            "{tls}"
        );
    }
    one(
        &health_src(r#"kind = "tcp", rise = 0"#),
        "health.rise must be from 1 to 100",
    );
    one(
        &health_src(r#"kind = "tcp", interval = "1s""#),
        "health.timeout must be less than health.interval",
    );
    assert!(parse_str(&health_src(r#"kind = "udp""#), Path::new("t.toml")).is_err());
}

/// Regression caught: a TCP check accepts HTTP settings it never uses, so the operator
/// believes a path or status is being checked.
#[test]
fn health_tcp_refuses_http_settings() {
    for (key, value) in [
        ("path", r#""/h""#),
        ("method", r#""GET""#),
        ("host", r#""app.test""#),
        ("headers", r#"{ "X-A" = "b" }"#),
        ("expect_status", r#""2xx""#),
    ] {
        let e = errs(&health_src(&format!("kind = \"tcp\", {key} = {value}")));
        assert_eq!(e.len(), 1, "{key}: {e:?}");
        let m = &e[0].message;
        assert!(m.contains("upstream \"up\""), "{m}");
        assert!(
            m.contains(&format!("health.{key} is not allowed with kind = \"tcp\"")),
            "{m}"
        );
    }
}

/// Regression caught: `path` became optional for HTTP checks too.
#[test]
fn health_path_required_for_http_kind() {
    for src in ["", r#"kind = "http""#, r#"kind = "http", method = "GET""#] {
        one(&health_src(src), "health.path is required");
    }
}

/// Regression caught: a TCP check on a verifying TLS upstream with sni = "host" has no
/// name to check the certificate against, so it would fail on every server.
#[test]
fn health_tcp_on_verifying_host_sni_tls_refused() {
    for tls in ["", "verify = true\nsni = \"host\""] {
        one(
            &health_tls_src(tls, r#"kind = "tcp""#),
            "set tls.sni to a name on the certificate",
        );
    }
}

/// Regression caught: a tiny interval turns the check into a flood against the origin.
#[test]
fn health_interval_lower_bound() {
    for bad in ["1ms", "99ms"] {
        let src = health_src(&format!(
            "path = \"/h\", interval = {bad:?}, timeout = \"1ms\""
        ));
        let e = errs(&src);
        assert!(
            e.iter()
                .any(|d| d.message.contains("health.interval must be at least 100ms")),
            "{e:?}"
        );
    }
    let ok = health_src(r#"path = "/h", interval = "100ms", timeout = "99ms""#);
    assert!(compile(&ok, &[]).is_ok());
    // A zero timeout never parses as a Duration.
    assert!(
        parse_str(
            &health_src(r#"path = "/h", timeout = "0s""#),
            Path::new("t.toml")
        )
        .is_err()
    );
}

/// Regression caught: no cap on servers per upstream, so the server index (carried in
/// the pool key's port) can overflow a port.
#[test]
fn upstream_server_count_capped() {
    let list = |n: usize| {
        (0..n)
            .map(|i| format!("\"10.0.{}.{}:80\"", i / 250, i % 250 + 1))
            .collect::<Vec<_>>()
            .join(", ")
    };
    let src = |n| {
        format!(
            "[upstreams.up]\nservers = [{}]\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n",
            list(n)
        )
    };
    assert!(compile(&src(1000), &[]).is_ok());
    one(&src(1001), "at most 1000 servers");
}

/// An upstream whose servers are all backups would serve nothing; `all_backups` with no
/// backup server is a setting that does nothing.
#[test]
fn backup_servers_need_a_primary_and_all_backups_needs_a_backup() {
    let src = |servers: &str, extra: &str| {
        format!(
            "[upstreams.up]\nservers = [{servers}]\n{extra}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:80\"]\n"
        )
    };
    let backup = r#"{ addr = "192.0.2.2:80", backup = true }"#;
    one(
        &src(
            &format!("{backup}, {{ addr = \"192.0.2.3:80\", backup = true }}"),
            "",
        ),
        "an upstream needs at least one server that is not a backup",
    );
    one(
        &src("\"192.0.2.1:80\"", "all_backups = true"),
        "all_backups is set but no server is a backup",
    );
    assert!(
        compile(
            &src(&format!("\"192.0.2.1:80\", {backup}"), "all_backups = true"),
            &[]
        )
        .is_ok()
    );
    assert!(compile(&src("\"192.0.2.1:80\"", "all_backups = false"), &[]).is_ok());
}

// ---- x402 ----

use std::os::unix::fs::PermissionsExt;

const X402_OK: &str = "[x402]\npay_to = \"0x0000000000000000000000000000000000000001\"\nfacilitator = \"https://facilitator.invalid\"\n";
const X402_RULE: &str =
    "[[listeners.rules]]\nmatch = { bot = true }\nthen = [{ x402 = {} }, { site = \"a\" }]";

fn x402_src(section: &str, rules: &str) -> String {
    format!("{section}\n{}", listener(rules))
}

/// Writes a credentials file with the given mode into `dir`; the content is a placeholder.
fn creds(dir: &tempfile::TempDir, mode: u32) -> PathBuf {
    let p = dir.path().join("creds");
    std::fs::write(
        &p,
        "key_id 00000000-0000-0000-0000-000000000000\nkey_secret PLACEHOLDERSECRET\n",
    )
    .unwrap();
    std::fs::set_permissions(&p, std::fs::Permissions::from_mode(mode)).unwrap();
    p
}

fn price_err(price: &str) -> String {
    let src = x402_src(&format!("{X402_OK}price = \"{price}\"\n"), X402_RULE);
    let e = errs(&src);
    assert_eq!(e.len(), 1, "{price}: {e:?}");
    e[0].message.clone()
}

#[test]
fn price_to_atomic() {
    // Regression: converting with float math or rounding turns 0.0000001 into
    // 0 or 1 atomic unit, or 0.25 into 249999.
    let ok = |price: &str| {
        let src = x402_src(&format!("{X402_OK}price = \"{price}\"\n"), X402_RULE);
        compile(&src, FILES)
            .unwrap_or_else(|e| panic!("{price}: {e:?}"))
            .x402()
            .unwrap()
            .amount_atomic
    };
    assert_eq!(ok("0.25"), 250_000);
    assert_eq!(ok("1"), 1_000_000);
    assert_eq!(ok("0.000001"), 1);
    assert_eq!(ok("100"), 100_000_000);
    assert_eq!(ok("100.000000"), 100_000_000);
    for bad in [
        "0.0000001",
        "0",
        "0.000000",
        "-1",
        "100.000001",
        "101",
        "1e3",
        "0x10",
        "",
        ".5",
        "1.",
        " 1",
        "1 ",
        "+1",
        "1,5",
        "1_0",
    ] {
        let m = price_err(bad);
        assert!(m.contains("price"), "{bad}: {m}");
    }
    // The compiled default is 0.25 USD.
    let p = compile(&x402_src(X402_OK, X402_RULE), FILES).unwrap();
    let x = p.x402().unwrap();
    assert_eq!((x.amount_atomic, x.price.as_str()), (250_000, "0.25"));
}

#[test]
fn x402_without_section_rejected() {
    // Regression: letting an x402 action through with no [x402] section would
    // gate requests with nothing to offer.
    one(&listener(X402_RULE), "x402 action needs an [x402] section");
}

#[test]
fn x402_facilitator_url_with_query_or_fragment_rejected() {
    // Regression: a facilitator URL with a query or fragment compiling, then failing only
    // when the facilitator client is built (or, with a fragment, being sent as part of the
    // request path).
    for url in [
        "https://f.invalid/base?key=v",
        "https://f.invalid/base#frag",
    ] {
        let section = X402_OK.replace("https://facilitator.invalid", url);
        let e = errs(&x402_src(&section, X402_RULE));
        assert_eq!(e.len(), 1, "{url}: {e:?}");
        assert!(
            e[0].message.contains("no credentials, query or fragment"),
            "{e:?}"
        );
    }
}

/// The errors of `[x402]` with this facilitator and these lines.
fn x402_at(url: &str, lines: &str) -> Vec<String> {
    let section = X402_OK.replace("https://facilitator.invalid", url);
    match compile(&x402_src(&format!("{section}{lines}"), X402_RULE), FILES) {
        Ok(p) => {
            assert_eq!(p.x402().unwrap().facilitator, url);
            Vec::new()
        }
        Err(e) => e.into_iter().map(|d| d.message).collect(),
    }
}

#[test]
fn x402_facilitator_may_be_a_unix_socket_of_its_own() {
    for url in ["unix:/run/anvil-pay/pay.sock", "unix:/srv/pay/p"] {
        assert_eq!(x402_at(url, ""), Vec::<String>::new(), "{url}");
    }
}

/// Regression caught: a socket anvil cannot find, one that leads elsewhere than it reads, or
/// one in a directory anybody can put a socket of their own in, which would then be sent
/// every payment and believed.
#[test]
fn x402_unix_facilitator_paths_that_are_refused() {
    let home = std::env::var("HOME").unwrap();
    for url in [
        "unix:",
        "unix:pay.sock",
        "unix:run/pay/s",
        "unix:/run/pay/../s",
        "unix:/run/pay/",
        "unix:/run/pay/.",
        "unix:/",
        "unix:/pay.sock",
        "unix:/tmp/pay.sock",
        "unix://tmp/pay.sock",
        "unix:/var/tmp/pay.sock",
        "unix:/run/pay.sock",
        "unix:/var/run/pay.sock",
        "unix:/etc/pay.sock",
        &format!("unix:{home}/pay.sock"),
    ] {
        let e = x402_at(url, "");
        assert_eq!(e.len(), 1, "{url}: {e:?}");
        assert!(e[0].contains("socket"), "{url}: {e:?}");
    }
}

/// A directory under the target directory with this mode.
fn dir_with(mode: u32) -> tempfile::TempDir {
    let dir = tempfile::Builder::new()
        .prefix("")
        .rand_bytes(3)
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(mode)).unwrap();
    dir
}

/// Regression caught: a path the kernel cannot hold in a socket address, taken: anvil would
/// start and then never reach the helper.
#[test]
fn x402_unix_facilitator_path_too_long_for_a_socket() {
    let most = if cfg!(target_os = "linux") { 107 } else { 103 };
    let of = |length: usize| format!("/run/pay/{}", "s".repeat(length - "/run/pay/".len()));
    // The platform's own limit, as the standard library applies it.
    let fits = |p: &str| std::os::unix::net::SocketAddr::from_pathname(p).is_ok();
    assert!(fits(&of(most)) && !fits(&of(most + 1)));
    assert_eq!(
        x402_at(&format!("unix:{}", of(most)), ""),
        Vec::<String>::new()
    );
    let e = x402_at(&format!("unix:{}", of(most + 1)), "");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains(&format!("{most} bytes")), "{e:?}");
}

/// Regression caught: a directory anybody can write, such as `/dev/shm` or `/run/lock`,
/// where anybody can listen in the helper's place and be believed.
#[test]
fn x402_unix_facilitator_in_a_directory_anybody_can_write_is_refused() {
    let open = dir_with(0o1777);
    let e = x402_at(&format!("unix:{}/s", open.path().display()), "");
    assert_eq!(e.len(), 1, "{e:?}");
    assert!(e[0].contains("anybody can write"), "{e:?}");
    let own = dir_with(0o770);
    let url = format!("unix:{}/s", own.path().display());
    assert_eq!(x402_at(&url, ""), Vec::<String>::new());
}

/// Regression caught: a link in a directory of its own that leads to a socket anybody can
/// replace, there already or not.
#[test]
fn x402_unix_facilitator_link_is_judged_by_where_it_leads() {
    let own = dir_with(0o700);
    let open = dir_with(0o777);
    let link = own.path().join("s");
    for target in [open.path().join("s"), PathBuf::from("/tmp/anvil-no-such")] {
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&target, &link).unwrap();
        let e = x402_at(&format!("unix:{}", link.display()), "");
        assert_eq!(e.len(), 1, "{target:?}: {e:?}");
        assert!(e[0].contains("socket"), "{e:?}");
    }
}

/// Regression caught: the admin socket in or beneath the helper's directory, which anvil is
/// then let connect to as part of the helper's, and shares with another user.
#[test]
fn x402_admin_socket_beneath_the_helpers_directory_is_refused() {
    let dir = dir_with(0o700);
    let at = dir.path().display();
    std::fs::create_dir(dir.path().join("a")).unwrap();
    for admin in ["a", "a/b"] {
        let _ = std::fs::create_dir(dir.path().join(admin));
        let section = X402_OK.replace("https://facilitator.invalid", &format!("unix:{at}/s"));
        let src = format!(
            "[global]\nadmin_socket = \"{at}/{admin}/c\"\n{}",
            x402_src(&section, X402_RULE)
        );
        let e = errs(&src);
        assert_eq!(e.len(), 1, "{admin}: {e:?}");
        assert!(e[0].message.contains("admin_socket"), "{e:?}");
    }
}

/// Regression caught: a key that signs for one web host set up for a socket, and a start
/// that only then fails.
#[test]
fn x402_unix_facilitator_takes_no_auth() {
    let e = x402_at(
        "unix:/run/pay/s",
        "auth = \"cdp\"\ncredentials_file = \"/x\"\n",
    );
    assert!(e.iter().any(|m| m.contains("auth = \"none\"")), "{e:?}");
}

/// Regression caught: the helper's socket beside the admin socket, where anvil may remove
/// and rename whatever is there, and where every reload would then be refused.
#[test]
fn x402_unix_facilitator_beside_the_admin_socket_is_refused() {
    let dir = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let dir = dir.path().display();
    for socket in ["p", "q/p"] {
        let section = X402_OK.replace(
            "https://facilitator.invalid",
            &format!("unix:{dir}/{socket}"),
        );
        let src = format!(
            "[global]\nadmin_socket = \"{dir}/admin.sock\"\n{}",
            x402_src(&section, X402_RULE)
        );
        let e = errs(&src);
        assert_eq!(e.len(), 1, "{e:?}");
        assert!(e[0].message.contains("admin_socket"), "{e:?}");
    }
}

#[test]
fn x402_section_fields_validated_and_collected() {
    // Regression: skipping the address, network or URL check, or stopping at
    // the first error.
    let section = "[x402]\npay_to = \"0x12\"\nfacilitator = \"http://f.invalid\"\nnetwork = \"base\"\nasset = \"USDC\"\nprice = \"0\"\n";
    let e = errs(&x402_src(section, X402_RULE));
    let all = e
        .iter()
        .map(|d| d.message.clone())
        .collect::<Vec<_>>()
        .join("\n");
    for needle in ["pay_to", "facilitator", "network", "asset", "price"] {
        assert!(all.contains(needle), "{needle} missing from {all}");
    }
    assert_eq!(e.len(), 5, "{all}");
    // Defaults compile with just pay_to and facilitator.
    assert!(compile(&x402_src(X402_OK, ""), FILES).is_ok());
}

/// The `[x402]` section with `line` added, compiled: its errors' messages, or the policy.
fn x402_with(line: &str) -> Result<Policy, Vec<String>> {
    compile(&x402_src(&format!("{X402_OK}{line}\n"), X402_RULE), FILES)
        .map_err(|e| e.into_iter().map(|d| d.message).collect())
}

#[test]
fn max_timeout_seconds_bounded() {
    // Regression: a 0, 1 or years-long timeout compiling. Offered to clients, it sets how
    // long they sign authorizations for, so it must leave time to verify and settle and
    // must not keep authorizations (and their replay entries) alive for months.
    for ok in [10, 60, 86_400] {
        let p = x402_with(&format!("max_timeout_seconds = {ok}"))
            .unwrap_or_else(|e| panic!("{ok}: {e:?}"));
        assert_eq!(p.x402().unwrap().max_timeout_seconds, ok);
    }
    for bad in [0, 1, 9, 86_401, 4_000_000_000u32] {
        let e = x402_with(&format!("max_timeout_seconds = {bad}")).unwrap_err();
        assert_eq!(e.len(), 1, "{bad}: {e:?}");
        assert!(
            e[0].contains("max_timeout_seconds must be from 10 to 86400"),
            "{bad}: {e:?}"
        );
    }
}

#[test]
fn acceptance_window_and_replay_capacity() {
    // Regression (R8): no way to accept clients that sign for longer than the offered
    // timeout (the Go SDK signs for an hour) without offering that to everyone, no way to
    // size the replay record, or either knob compiling out of range.
    let x = |line: &str| {
        let p = x402_with(line).unwrap_or_else(|e| panic!("{line}: {e:?}"));
        let x = p.x402().unwrap().clone();
        (
            x.max_timeout_seconds,
            x.max_authorization_seconds,
            x.replay_capacity,
        )
    };
    // Defaults: the window accepted is the one offered.
    assert_eq!(x(""), (60, 60, 65_536));
    assert_eq!(x("max_timeout_seconds = 90"), (90, 90, 65_536));
    assert_eq!(x("max_authorization_seconds = 3600"), (60, 3600, 65_536));
    assert_eq!(x("max_authorization_seconds = 86400"), (60, 86_400, 65_536));
    assert_eq!(x("replay_capacity = 1024"), (60, 60, 1024));
    assert_eq!(x("replay_capacity = 4194304"), (60, 60, 4_194_304));
    for (line, want) in [
        (
            "max_authorization_seconds = 9",
            "max_authorization_seconds must be from 10 to 86400",
        ),
        (
            "max_authorization_seconds = 86401",
            "max_authorization_seconds must be from 10 to 86400",
        ),
        (
            "max_authorization_seconds = 30",
            "max_authorization_seconds (30) must be at least max_timeout_seconds (60)",
        ),
        (
            "replay_capacity = 1023",
            "replay_capacity must be from 1024 to 4194304",
        ),
        (
            "replay_capacity = 4194305",
            "replay_capacity must be from 1024 to 4194304",
        ),
    ] {
        let e = x402_with(line).unwrap_err();
        assert_eq!(e.len(), 1, "{line}: {e:?}");
        assert!(e[0].contains(want), "{line}: {e:?}");
    }
}

#[test]
fn cdp_needs_credentials_mode_600() {
    // Regression: accepting a group- or world-readable credentials file, a
    // missing one, or auth = "cdp" with no file at all.
    let dir = tempfile::tempdir().unwrap();
    let cdp = |file: Option<&PathBuf>| {
        let mut s = format!("{X402_OK}auth = \"cdp\"\n");
        if let Some(f) = file {
            s += &format!("credentials_file = \"{}\"\n", f.display());
        }
        x402_src(&s, X402_RULE)
    };
    let good = creds(&dir, 0o600);
    assert!(compile(&cdp(Some(&good)), FILES).is_ok());

    one(&cdp(None), "credentials_file");

    let loose_dir = tempfile::tempdir().unwrap();
    let loose = creds(&loose_dir, 0o644);
    let m = errs(&cdp(Some(&loose)))[0].message.clone();
    assert!(m.contains("owner only"), "{m}");
    assert!(!m.contains("PLACEHOLDERSECRET"), "{m}");

    // Regression: requiring exactly 0600 refused a read-only 0400 file, while 0640 (group
    // readable) must still be refused.
    let ro_dir = tempfile::tempdir().unwrap();
    let ro = creds(&ro_dir, 0o400);
    assert!(compile(&cdp(Some(&ro)), FILES).is_ok());
    let grp_dir = tempfile::tempdir().unwrap();
    let grp = creds(&grp_dir, 0o640);
    let m = errs(&cdp(Some(&grp)))[0].message.clone();
    assert!(m.contains("owner only"), "{m}");

    let gone = dir.path().join("nope");
    let m = errs(&cdp(Some(&gone)))[0].message.clone();
    assert!(m.contains("credentials_file"), "{m}");

    // Content: both lines required, and the secret never appears in a message.
    let bad_dir = tempfile::tempdir().unwrap();
    let bad = bad_dir.path().join("creds");
    std::fs::write(&bad, "key_id 00000000-0000-0000-0000-000000000000\n").unwrap();
    std::fs::set_permissions(&bad, std::fs::Permissions::from_mode(0o600)).unwrap();
    let m = errs(&cdp(Some(&bad)))[0].message.clone();
    assert!(m.contains("key_secret"), "{m}");

    // auth = "none" ignores the file entirely.
    assert!(
        compile(
            &x402_src(
                &format!("{X402_OK}credentials_file = \"/nonexistent\"\n"),
                X402_RULE
            ),
            FILES
        )
        .is_ok()
    );
}

#[test]
fn unreadable_bot_list_reported() {
    // Regression: a bot_list named in config but with no loaded data compiles
    // silently to the built-in list.
    let src = x402_src(&format!("{X402_OK}bot_list = \"b.list\"\n"), X402_RULE);
    one(&src, "bot_list");
}

/// A config with `[global]` lines and one listener, compiled.
fn global(lines: &str) -> Result<Policy, Vec<Diagnostic>> {
    compile(
        &format!("[global]\n{lines}\n[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n"),
        &[],
    )
}

fn global_error(lines: &str) -> String {
    let errors = match global(lines) {
        Ok(_) => panic!("{lines:?} compiled"),
        Err(e) => e,
    };
    errors
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join("\n")
}

/// A `[global] admin_socket` line naming a path under the temporary directory.
fn socket_line(file: &str) -> String {
    let dir = std::env::temp_dir().display().to_string();
    format!("admin_socket = \"{}/{file}\"", dir.trim_end_matches('/'))
}

#[test]
fn drain_cap_is_bounded() {
    for good in ["1s", "30s", "10m"] {
        assert!(global(&format!("[global.limits]\ndrain_cap = \"{good}\"")).is_ok());
    }
    for bad in ["999ms", "601s", "11m"] {
        let e = global_error(&format!("[global.limits]\ndrain_cap = \"{bad}\""));
        assert!(e.contains("drain_cap"), "{e}");
    }
}

/// Regression caught: a listener's `upgrade_idle_timeout` is unbounded (or ignored), or
/// its default is lost.
#[test]
fn upgrade_idle_timeout_is_bounded_and_defaults_to_10m() {
    let listener = |line: &str| {
        compile(
            &format!("[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n{line}\n"),
            &[],
        )
    };
    let secs = std::time::Duration::from_secs;
    assert_eq!(listener("").unwrap().upgrade_idle_timeout("a"), secs(600));
    for (good, want) in [("1s", 1), ("90s", 90), ("24h", 86_400)] {
        let p = listener(&format!("upgrade_idle_timeout = \"{good}\"")).unwrap();
        assert_eq!(p.upgrade_idle_timeout("a"), secs(want), "{good}");
    }
    for bad in ["1ms", "999ms"] {
        let errors = listener(&format!("upgrade_idle_timeout = \"{bad}\"")).err();
        let text = format!("{errors:?}");
        assert!(text.contains("upgrade_idle_timeout"), "{bad}: {text}");
    }
    // Refused while the file is read.
    for bad in ["0s", "25h", "86401s", "never"] {
        let src = format!(
            "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\nupgrade_idle_timeout = \"{bad}\"\n"
        );
        assert!(
            parse_str(&src, Path::new("t.toml")).is_err(),
            "{bad} parsed"
        );
    }
}

#[test]
fn upgrade_timeout_is_bounded() {
    for good in ["1s", "30s", "10m"] {
        assert!(global(&format!("[global.limits]\nupgrade_timeout = \"{good}\"")).is_ok());
    }
    for bad in ["999ms", "601s", "11m"] {
        let e = global_error(&format!("[global.limits]\nupgrade_timeout = \"{bad}\""));
        assert!(e.contains("upgrade_timeout"), "{e}");
    }
}

/// Security. Regression that fails it: a relative socket path (created wherever the
/// process happens to start), a missing parent or a path the OS cannot bind passes.
#[test]
fn admin_socket_path_is_validated() {
    assert!(global(&socket_line("a.sock")).is_ok());
    for bad in [
        "admin_socket = \"\"".to_string(),
        "admin_socket = \"admin.sock\"".to_string(),
        "admin_socket = \"/\"".to_string(),
        socket_line("no-such-dir-91ac/a.sock"),
        socket_line(".."),
        socket_line("a.sock/"),
        socket_line(&"s".repeat(120)),
    ] {
        let e = global_error(&bad);
        assert!(e.contains("admin_socket"), "{bad:?}: {e}");
    }
}

/// Security. Regression that fails it: an unknown group, or a group with no socket to
/// apply it to, passes.
#[test]
fn admin_group_is_resolved() {
    let sock = socket_line("a.sock");
    let out = std::process::Command::new("id")
        .arg("-gn")
        .output()
        .unwrap();
    let mine = String::from_utf8(out.stdout).unwrap();
    let mine = mine.trim();
    assert!(global(&format!("{sock}\nadmin_group = \"{mine}\"")).is_ok());
    for bad in ["anvil-no-such-group", "", "a\\u0000b"] {
        let e = global_error(&format!("{sock}\nadmin_group = \"{bad}\""));
        assert!(e.contains("admin_group"), "{e}");
    }
    let e = global_error(&format!("admin_group = \"{mine}\""));
    assert!(e.contains("admin_socket"), "{e}");
}

/// Regression caught: `{query}` ahead of a `?` let the client choose the redirect's host
/// (`https://other.example{query}` with `@evil.example/`) or scheme (a location that
/// starts with `{query}` and the query `https:evil.example`).
#[test]
fn query_before_question_mark_refused_in_locations() {
    let want = "uses {query} before a literal '?'";
    for loc in [
        "{query}",
        "/{query}",
        "https://other.example{query}",
        "https://other.example/{query}",
        "{path}{query}",
    ] {
        let redirect = listener(&format!(
            "[[listeners.rules]]\nthen = [{{ redirect = {{ status = 302, location = {loc:?} }} }}]"
        ));
        one(&redirect, want);
        one(&redirect, "location");
        for name in ["Location", "content-location"] {
            let response = listener(&format!(
                "response = [{{ set_header = {{ name = {name:?}, value = {loc:?} }} }}]"
            ));
            one(&response, want);
            one(&response, name);
        }
    }
    for loc in [
        "/x?{query}",
        "{path}?{query}",
        "https://other.example/?from={query}",
        "/a?b=1&q={query}",
    ] {
        let redirect = listener(&format!(
            "[[listeners.rules]]\nthen = [{{ redirect = {{ status = 302, location = {loc:?} }} }}]"
        ));
        assert!(compile(&redirect, FILES).is_ok(), "{loc}");
        let response = listener(&format!(
            "response = [{{ set_header = {{ name = \"Location\", value = {loc:?} }} }}]"
        ));
        assert!(compile(&response, FILES).is_ok(), "{loc}");
    }
    // Other headers may carry the query anywhere.
    let other = listener("response = [{ set_header = { name = \"X-Q\", value = \"{query}\" } }]");
    assert!(compile(&other, FILES).is_ok());
}

/// A `Refresh` header's URL is parsed loosely by browsers (`url=` optional, quotes,
/// spaces), so a response `Refresh` may not hold placeholders at all.
#[test]
fn templated_refresh_response_header_refused() {
    for v in ["0; url={path}", "5;url=/x?{query}", "{host}"] {
        let src = listener(&format!(
            "response = [{{ set_header = {{ name = \"Refresh\", value = {v:?} }} }}]"
        ));
        one(&src, "Refresh");
        one(&src, "placeholder");
    }
    let literal =
        listener("response = [{ set_header = { name = \"refresh\", value = \"5; url=/home\" } }]");
    assert!(compile(&literal, FILES).is_ok());
}

/// `{path}` is the raw request path, so a `var` fed from it misses `/admin;x`,
/// `/%61dmin` and `//admin`. Each rule that checks such a var and denies, tarpits,
/// redirects, responds, answers with a handler or gates payment gets one warning, and
/// so does each stick table keyed on such a var; other uses do not.
#[test]
fn path_var_warnings_name_access_control_checks_of_a_raw_path() {
    let src = r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.app]
upstream = "up"
[[sites.app.rules]]
match = { var = { name = "p", equals = "/admin" } }
then = [{ redirect = { status = 302, location = "/login" } }]

[[listeners]]
name = "http"
bind = ["0.0.0.0:80"]
default_site = "app"
[[listeners.rules]]
then = [
  { set_var = { name = "p", value = "{path}" } },
  { set_var = { name = "h", value = "{host}" } },
  { set_var = { name = "lit", value = "{{path}}" } },
  { set_var = { name = "q", value = "{host}{path}" } },
]
[[listeners.rules]]
match = { var = { name = "p", equals = "/admin" } }
then = [{ deny = 403 }]
[[listeners.rules]]
match = { all = [{ method = "POST" }, { not = { var = { name = "q", equals = "a.test/pub" } } }] }
then = [{ x402 = {} }, { site = "app" }]
[[listeners.rules]]
match = { var = { name = "p", equals = "/slow" } }
then = [{ tarpit = {} }]
[[listeners.rules]]
match = { var = { name = "p", equals = "/x" } }
then = [{ set_header = { name = "x-p", value = "1" } }]
[[listeners.rules]]
match = { var = { name = "h", equals = "a.test" } }
then = [{ deny = 403 }]
[[listeners.rules]]
match = { var = { name = "lit", equals = "{path}" } }
then = [{ deny = 403 }]
[[listeners.rules]]
match = { var = { name = "p", equals = "/private" } }
then = [{ respond = { status = 403 } }]
[[listeners.rules]]
match = { any = [{ var = { name = "p", equals = "/h" } }] }
then = [{ handler = "click_redirect" }]

[stick_tables.by_path]
key = { var = "p" }
store = ["http_req_rate(10s)"]
size = 100
expire = "1m"
[stick_tables.by_host]
key = { var = "h" }
store = ["http_req_rate(10s)"]
size = 100
expire = "1m"
"#;
    let config = parse_str(src, Path::new("t.toml")).unwrap();
    let w = anvil_policy::path_var_warnings(&config);
    let tail = "is set from {path}, the raw request path (`/admin;x`, `/%61dmin` and \
                `//admin` are not `/admin`); use a path matcher for access control";
    assert_eq!(
        w,
        [
            format!("listener \"http\" rule 2: var \"p\" {tail}"),
            format!("listener \"http\" rule 3: var \"q\" {tail}"),
            format!("listener \"http\" rule 4: var \"p\" {tail}"),
            format!("listener \"http\" rule 8: var \"p\" {tail}"),
            format!("listener \"http\" rule 9: var \"p\" {tail}"),
            format!("site \"app\" rule 1: var \"p\" {tail}"),
            "stick table \"by_path\": its key, var \"p\", is set from {path}, the raw request \
             path, so each spelling of a path (`/admin;x`, `/%61dmin`, `//admin`) gets its own \
             counter; key the table on src_ip or a header"
                .to_string(),
        ]
    );
}

/// A path matcher value with an encoded `;` could never match, since such a request
/// is refused: the config is refused, with the reason.
#[test]
fn a_path_value_with_an_encoded_semicolon_is_refused() {
    let src = "[[listeners]]\nname = \"w\"\nbind = [\"0.0.0.0:80\"]\n\
               [[listeners.rules]]\nmatch = { path = \"/a%3Bb\" }\nthen = [{ deny = 403 }]\n";
    let errs = compile(src, &[]).unwrap_err();
    assert!(
        errs.iter().any(|e| e
            .message
            .contains("bad path \"/a%3Bb\": path contains an encoded semicolon")),
        "{errs:?}"
    );
}

/// A trusted list with a network shorter than /8 (IPv4) or /16 (IPv6) lets a very wide
/// range set its own client address and skip the per-client caps, so each such network
/// draws one warning naming the list and the prefix. /8, /16 and longer draw none.
#[test]
fn trusted_proxy_warnings_name_a_list_with_a_very_broad_network() {
    let src = r#"
[lists.wide]
file = "wide.txt"
kind = "cidr"
[lists.narrow]
file = "narrow.txt"
kind = "cidr"
[trusted_proxies.a]
list = "wide"
header = "X-Real"
[trusted_proxies.b]
list = "wide"
header = "X-Other"
[trusted_proxies.c]
list = "narrow"
header = "X-Real"
[[listeners]]
name = "http"
bind = ["0.0.0.0:80"]
"#;
    let p = compile(
        src,
        &[
            (
                "wide",
                &["0.0.0.0/0", "10.0.0.0/7", "2001:db8::/15", "192.0.2.0/24"],
            ),
            (
                "narrow",
                &[
                    "10.0.0.0/8",
                    "2001:db8::/16",
                    "192.0.2.0/24",
                    "2001:db8::/32",
                ],
            ),
        ],
    )
    .unwrap();
    let tail = ": every address in it may set its own client address, and is exempt from \
                max_connections_per_ip and max_requests_per_client";
    assert_eq!(
        p.trusted_proxy_warnings(),
        [
            format!("trusted_proxies list \"wide\" contains 0.0.0.0/0{tail}"),
            format!("trusted_proxies list \"wide\" contains 10.0.0.0/7{tail}"),
            format!("trusted_proxies list \"wide\" contains 2001:db8::/15{tail}"),
        ]
    );
}

#[test]
fn trusted_proxy_warnings_are_empty_without_trusted_proxies() {
    let p = compile(
        "[lists.wide]\nfile = \"wide.txt\"\nkind = \"cidr\"\n\
         [[listeners]]\nname = \"http\"\nbind = [\"0.0.0.0:80\"]\n",
        &[("wide", &["0.0.0.0/0"])],
    )
    .unwrap();
    assert!(p.trusted_proxy_warnings().is_empty());
}

// --- [peers] and shared stick tables ---------------------------------------------------------

/// A config with a `[peers]` section whose files exist, plus `tables` and `extra` appended.
/// `peers_fields` replaces the default `name`/`bind` lines when it is not empty.
struct PeersCase {
    dir: tempfile::TempDir,
}

impl PeersCase {
    fn new() -> PeersCase {
        let dir = tempfile::tempdir().unwrap();
        for f in ["edge-a.crt", "edge-a.key", "ca.crt"] {
            std::fs::write(dir.path().join(f), "x").unwrap();
        }
        PeersCase { dir }
    }

    fn src(&self, head: &str, nodes: &str, tables: &str) -> String {
        let d = self.dir.path().display();
        format!(
            "{}\n[peers]\n{head}\ncert = \"{d}/edge-a.crt\"\nkey = \"{d}/edge-a.key\"\nca = \"{d}/ca.crt\"\n{nodes}\n{tables}\n",
            listener("")
        )
    }
}

const PEERS_HEAD: &str = "name = \"edge-a\"\nbind = \"192.0.2.11:7946\"";
const PEERS_NODE: &str = "[peers.nodes.edge-b]\naddr = \"192.0.2.12:7946\"";
const SHARED_TABLE: &str = "[stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\", \"conn_cur\"]\nsize = 100\nexpire = \"2m\"\nshared = true";

fn peers_err(src: &str, message: &str) {
    let e = errs(src);
    assert!(
        e.iter().any(|d| d.message == message),
        "no diagnostic equals {message:?}: {e:?}"
    );
}

/// Regression caught: a shared table with its peers section, one node, files present and a
/// 1m rate window is refused, or the flag does not reach the compiled spec.
#[test]
fn peers_valid_config_compiles_and_marks_the_table_shared() {
    let case = PeersCase::new();
    let p = compile(&case.src(PEERS_HEAD, PEERS_NODE, SHARED_TABLE), FILES).unwrap();
    assert!(p.stick_tables()["per_ip"].shared);
    let unshared = SHARED_TABLE.replace("shared = true", "");
    let p = compile(&case.src(PEERS_HEAD, PEERS_NODE, &unshared), FILES).unwrap();
    assert!(!p.stick_tables()["per_ip"].shared);
}

/// Regression caught: a table flipped between shared and unshared on reload keeps its
/// entries. Its buckets are numbered from another clock on each side of the flip, so kept
/// counts would freeze; the flip is a changed identity in both directions.
#[test]
fn flipping_shared_changes_the_table_identity() {
    let case = PeersCase::new();
    let shared = compile(&case.src(PEERS_HEAD, PEERS_NODE, SHARED_TABLE), FILES).unwrap();
    let unshared = SHARED_TABLE.replace("shared = true", "");
    let unshared = compile(&case.src(PEERS_HEAD, PEERS_NODE, &unshared), FILES).unwrap();
    let (s, u) = (
        &shared.stick_tables()["per_ip"],
        &unshared.stick_tables()["per_ip"],
    );
    assert!(s.same_identity(s));
    assert!(u.same_identity(u));
    assert!(!s.same_identity(u), "shared to unshared kept the table");
    assert!(!u.same_identity(s), "unshared to shared kept the table");
}

/// Regression caught: `shared = true` with no `[peers]` compiles and silently shares nothing.
#[test]
fn peers_shared_table_needs_a_peers_section() {
    let src = format!("{}\n{SHARED_TABLE}\n", listener(""));
    peers_err(
        &src,
        "stick table \"per_ip\" is shared but there is no [peers] section",
    );
}

/// Regression caught: more than 7 other nodes (8 with this one) is accepted.
#[test]
fn peers_lists_at_most_seven_other_nodes() {
    let case = PeersCase::new();
    let nodes = |n: usize| {
        (0..n)
            .map(|i| format!("[peers.nodes.n{i}]\naddr = \"192.0.2.{}:7946\"", 20 + i))
            .collect::<Vec<_>>()
            .join("\n")
    };
    assert!(compile(&case.src(PEERS_HEAD, &nodes(7), SHARED_TABLE), FILES).is_ok());
    peers_err(
        &case.src(PEERS_HEAD, &nodes(8), SHARED_TABLE),
        "[peers] lists at most 7 other nodes",
    );
}

/// Regression caught: this node listed as its own peer.
#[test]
fn peers_name_must_not_be_listed_under_nodes() {
    let case = PeersCase::new();
    let nodes = "[peers.nodes.edge-a]\naddr = \"192.0.2.12:7946\"";
    peers_err(
        &case.src(PEERS_HEAD, nodes, SHARED_TABLE),
        "[peers] name \"edge-a\" is also listed under nodes",
    );
}

/// Regression caught: a node or own name that cannot be a DNS SAN label is accepted.
#[test]
fn peers_names_must_be_dns_labels() {
    let case = PeersCase::new();
    for bad in ["Edge-B", "-edge", "edge-", "edge.b", "edge_b", ""] {
        let nodes = format!("[peers.nodes.\"{bad}\"]\naddr = \"192.0.2.12:7946\"");
        peers_err(
            &case.src(PEERS_HEAD, &nodes, SHARED_TABLE),
            &format!("[peers] node name \"{bad}\" must be a DNS label"),
        );
    }
    let long = "a".repeat(64);
    let nodes = format!("[peers.nodes.{long}]\naddr = \"192.0.2.12:7946\"");
    peers_err(
        &case.src(PEERS_HEAD, &nodes, SHARED_TABLE),
        &format!("[peers] node name \"{long}\" must be a DNS label"),
    );
    let ok = "a".repeat(63);
    let nodes = format!("[peers.nodes.{ok}]\naddr = \"192.0.2.12:7946\"");
    assert!(compile(&case.src(PEERS_HEAD, &nodes, SHARED_TABLE), FILES).is_ok());
    let head = "name = \"Edge_A\"\nbind = \"192.0.2.11:7946\"";
    peers_err(
        &case.src(head, PEERS_NODE, SHARED_TABLE),
        "[peers] node name \"Edge_A\" must be a DNS label",
    );
}

/// Regression caught: the peers listener shares a socket with a client listener.
#[test]
fn peers_bind_must_not_be_a_listener() {
    let case = PeersCase::new();
    let head = "name = \"edge-a\"\nbind = \"0.0.0.0:443\"";
    peers_err(
        &case.src(head, PEERS_NODE, SHARED_TABLE),
        "[peers] bind 0.0.0.0:443 is also a listener",
    );
}

/// Regression caught: a hostname (a DNS dependency) or a port-less address is accepted
/// for `bind` or a node `addr`.
#[test]
fn peers_addresses_are_ip_and_port() {
    let case = PeersCase::new();
    for bad in ["edge-b.example.com:7946", "192.0.2.12", "192.0.2.12:0x"] {
        let head = format!("name = \"edge-a\"\nbind = \"{bad}\"");
        peers_err(
            &case.src(&head, PEERS_NODE, SHARED_TABLE),
            "[peers] bind must be an IP address and port",
        );
        let nodes = format!("[peers.nodes.edge-b]\naddr = \"{bad}\"");
        peers_err(
            &case.src(PEERS_HEAD, &nodes, SHARED_TABLE),
            "[peers] nodes.edge-b.addr must be an IP address and port",
        );
    }
}

/// Regression caught (M8): a node `addr` with port 0 is accepted. Nothing listens on port
/// 0, so the dial loop would try it for ever and the node would never be linked. `bind`
/// may keep port 0: the system then picks the port.
#[test]
fn peers_node_addr_refuses_port_zero() {
    let case = PeersCase::new();
    for bad in ["192.0.2.12:0", "[2001:db8::12]:0"] {
        let nodes = format!("[peers.nodes.edge-b]\naddr = \"{bad}\"");
        peers_err(
            &case.src(PEERS_HEAD, &nodes, SHARED_TABLE),
            "[peers] nodes.edge-b.addr must not use port 0",
        );
    }
    let head = PEERS_HEAD.replace(":7946", ":0");
    assert_ne!(head, PEERS_HEAD, "the head has no port to replace");
    assert!(compile(&case.src(&head, PEERS_NODE, SHARED_TABLE), FILES).is_ok());
}

/// Regression caught: a missing certificate, key or CA file passes `validate` and fails
/// only when the link first starts.
#[test]
fn peers_files_must_exist() {
    let case = PeersCase::new();
    std::fs::remove_file(case.dir.path().join("ca.crt")).unwrap();
    let e = errs(&case.src(PEERS_HEAD, PEERS_NODE, SHARED_TABLE));
    assert!(
        e.iter()
            .any(|d| d.message.starts_with("[peers] ca ") && d.message.contains("ca.crt")),
        "{e:?}"
    );
}

/// Regression caught: a shared table that holds only `conn_cur` is accepted, though that
/// counter is never sent.
#[test]
fn peers_shared_table_must_store_a_shareable_counter() {
    let case = PeersCase::new();
    let table = SHARED_TABLE.replace("[\"http_req_rate(1m)\", \"conn_cur\"]", "[\"conn_cur\"]");
    peers_err(
        &case.src(PEERS_HEAD, PEERS_NODE, &table),
        "stick table \"per_ip\" stores only conn_cur, which is never shared",
    );
}

/// Regression caught: a shared rate window under 10 s (clock error would be a large part
/// of it) is accepted.
#[test]
fn peers_shared_table_window_is_at_least_ten_seconds() {
    let case = PeersCase::new();
    let with = |w: &str| SHARED_TABLE.replace("http_req_rate(1m)", w);
    peers_err(
        &case.src(PEERS_HEAD, PEERS_NODE, &with("http_req_rate(9s)")),
        "stick table \"per_ip\" is shared and has a window under 10 seconds",
    );
    peers_err(
        &case.src(
            PEERS_HEAD,
            PEERS_NODE,
            &with("http_req_rate(1m)\", \"http_err_rate(5s)"),
        ),
        "stick table \"per_ip\" is shared and has a window under 10 seconds",
    );
    assert!(
        compile(
            &case.src(PEERS_HEAD, PEERS_NODE, &with("http_req_rate(10s)")),
            FILES
        )
        .is_ok()
    );
    // An unshared table keeps its short window.
    let local = with("http_req_rate(1s)").replace("shared = true", "");
    assert!(compile(&case.src(PEERS_HEAD, PEERS_NODE, &local), FILES).is_ok());
}

/// Regression caught: a shared table the peer hello cannot carry compiles. A name over 64
/// bytes or with a control character fails the hello, so no link of the node ever comes
/// up; past 64 shared tables the rest are silently not shared. Unshared tables are free.
#[test]
fn peers_shared_tables_must_fit_the_hello() {
    let case = PeersCase::new();
    let table = |name: &str, shared: bool| {
        format!(
            "[stick_tables.{name}]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
             size = 100\nexpire = \"2m\"\n{}\n",
            if shared { "shared = true" } else { "" }
        )
    };
    let fits = "t".repeat(64);
    let long = "t".repeat(65);
    assert!(
        compile(
            &case.src(PEERS_HEAD, PEERS_NODE, &table(&fits, true)),
            FILES
        )
        .is_ok()
    );
    assert!(
        compile(
            &case.src(PEERS_HEAD, PEERS_NODE, &table(&long, false)),
            FILES
        )
        .is_ok()
    );
    peers_err(
        &case.src(PEERS_HEAD, PEERS_NODE, &table(&long, true)),
        &format!(
            "stick table {long:?} is shared and its name is longer than 64 bytes or holds a \
             control character"
        ),
    );
    peers_err(
        &case.src(PEERS_HEAD, PEERS_NODE, &table("\"a\\tb\"", true)),
        "stick table \"a\\tb\" is shared and its name is longer than 64 bytes or holds a \
         control character",
    );
    // An empty name is refused by the hello too, and is told what is wrong with it.
    peers_err(
        &case.src(PEERS_HEAD, PEERS_NODE, &table("\"\"", true)),
        "stick table \"\" is shared and its name is empty",
    );
    let many = |n: usize| -> String { (0..n).map(|i| table(&format!("t{i}"), true)).collect() };
    assert!(compile(&case.src(PEERS_HEAD, PEERS_NODE, &many(64)), FILES).is_ok());
    peers_err(
        &case.src(PEERS_HEAD, PEERS_NODE, &many(65)),
        "at most 64 stick tables can be shared",
    );
    // 65 tables of which 64 are shared is fine.
    let mixed = format!("{}{}", many(64), table("local", false));
    assert!(compile(&case.src(PEERS_HEAD, PEERS_NODE, &mixed), FILES).is_ok());
}

/// Regression caught: `[peers]` with no shared table is an error (it is a warning), or
/// raises no warning at all.
#[test]
fn peers_without_a_shared_table_is_only_a_warning() {
    let case = PeersCase::new();
    let unshared = SHARED_TABLE.replace("shared = true", "");
    let src = case.src(PEERS_HEAD, PEERS_NODE, &unshared);
    assert!(compile(&src, FILES).is_ok());
    let config = parse_str(&src, Path::new("t.toml")).unwrap();
    assert_eq!(
        anvil_policy::peers_warnings(&config),
        ["[peers] is set but no stick table is shared"]
    );
    let shared = parse_str(
        &case.src(PEERS_HEAD, PEERS_NODE, SHARED_TABLE),
        Path::new("t.toml"),
    )
    .unwrap();
    assert!(anvil_policy::peers_warnings(&shared).is_empty());
}

/// Site `b` with `access_log = <value>`: the messages of the compile errors, or none.
fn access_log_errors(value: &str) -> Vec<String> {
    let src = format!(
        "{BASE}\n[sites.b]\nupstream = \"up\"\naccess_log = {value}\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n"
    );
    match compile(&src, FILES) {
        Ok(_) => Vec::new(),
        Err(errs) => errs.into_iter().map(|d| d.message).collect(),
    }
}

/// `skip = [...]` of `n` distinct prefixes.
fn skip_entries(n: usize) -> String {
    let entries: Vec<String> = (0..n)
        .map(|i| format!("{{ path_prefix = \"/p{i}\" }}"))
        .collect();
    format!("skip = [{}]", entries.join(", "))
}

/// `Policy::compile` takes a site's `access_log`, and a config without the key compiles
/// as before.
#[test]
fn access_log_compiles() {
    for value in [
        r#"{ file = "/var/log/anvil/b.log", skip = [{ path_prefix = "/healthz" }] }"#,
        r#"{ file = "/var/log/anvil/b.log", skip = [] }"#,
        r#"{ file = "/var/log/anvil/b.log" }"#,
    ] {
        assert_eq!(access_log_errors(value), [""; 0], "{value}");
    }
    let src = format!("{BASE}\n[[listeners]]\nname = \"l\"\nbind = [\"0.0.0.0:80\"]\n");
    assert!(compile(&src, FILES).is_ok());
}

/// Regression caught: an `access_log` with neither a file nor a prefix loads and does
/// nothing, and the operator believes the site has a log of its own.
#[test]
fn empty_access_log_is_refused() {
    for value in ["{}", "{ skip = [] }"] {
        assert_eq!(
            access_log_errors(value),
            [
                "site \"b\": access_log: neither file nor skip is set, so the key does \
              nothing: set file, or remove access_log"
            ],
            "{value}"
        );
    }
}

/// Regression caught: `skip` on a site without `file` loads and does nothing, because
/// that site's lines go to stdout, which is never filtered; the operator would believe the
/// health checks are left out.
#[test]
fn skip_without_file_is_refused() {
    assert_eq!(
        access_log_errors(r#"{ skip = [{ path_prefix = "/healthz" }] }"#),
        [
            "site \"b\": access_log: skip needs file: without a file the line goes to stdout, \
          which is not filtered"
        ]
    );
}

/// At most `MAX_SKIP` prefixes per site: 32 compile, 33 are refused with the count.
#[test]
fn skip_at_most_32() {
    assert_eq!(anvil_policy::MAX_SKIP, 32);
    let value = |n| format!("{{ file = \"/var/log/anvil/b.log\", {} }}", skip_entries(n));
    assert_eq!(access_log_errors(&value(32)), [""; 0]);
    assert_eq!(
        access_log_errors(&value(33)),
        ["site \"b\": access_log: skip has 33 entries, at most 32"]
    );
    // Nothing of a list that is too long is looked at: 1000 bad prefixes are one error.
    let bad = vec!["{ path_prefix = \"x\" }"; 1000].join(", ");
    assert_eq!(
        access_log_errors(&format!(
            "{{ file = \"/var/log/anvil/b.log\", skip = [{bad}] }}"
        )),
        ["site \"b\": access_log: skip has 1000 entries, at most 32"]
    );
}

/// A prefix is at most `MAX_SKIP_PREFIX` bytes as written: 1024 compile, 1025 are refused
/// with the length and without repeating the prefix.
#[test]
fn skip_prefix_at_most_1024_bytes() {
    assert_eq!(anvil_policy::MAX_SKIP_PREFIX, 1024);
    let value = |len: usize| {
        let prefix = format!("/{}", "a".repeat(len - 1));
        assert_eq!(prefix.len(), len);
        format!("{{ file = \"/var/log/anvil/b.log\", skip = [{{ path_prefix = \"{prefix}\" }}] }}")
    };
    assert_eq!(access_log_errors(&value(1024)), [""; 0]);
    assert_eq!(
        access_log_errors(&value(1025)),
        ["site \"b\": access_log: skip entry 1: path_prefix is 1025 bytes, at most 1024"]
    );
}

/// Regression caught: a `skip` prefix that no request path can start with (not absolute,
/// a `..` segment, a bad escape) loads and silently never matches.
#[test]
fn skip_prefix_must_be_a_path() {
    for (prefix, why) in [
        ("healthz", "path does not start with '/'"),
        ("/a/../b", "path contains a '.' or '..' segment"),
        ("", "path does not start with '/'"),
        ("/a%2fb", "path contains an encoded slash"),
        ("/a%zz", "malformed percent escape"),
    ] {
        assert_eq!(
            access_log_errors(&format!(
                "{{ file = \"/var/log/anvil/b.log\", skip = [{{ path_prefix = \"/ok\" }}, {{ path_prefix = \"{prefix}\" }}] }}"
            )),
            [format!(
                "site \"b\": access_log: skip entry 2: bad path {prefix:?}: {why}"
            )],
            "{prefix}"
        );
    }
}

/// Regression caught: a `skip` prefix holding `;` loads and never matches. A path under
/// it holds `;` too, so it has a second view with the parameters removed, and that view
/// holds no `;`: it is never under the prefix, and `skip` needs every view.
#[test]
fn skip_prefix_with_a_semicolon_is_refused() {
    for prefix in ["/healthz;a", "/a;/b", "/x;", "/;"] {
        assert_eq!(
            access_log_errors(&format!(
                "{{ file = \"/var/log/anvil/b.log\", skip = [{{ path_prefix = \"{prefix}\" }}] }}"
            )),
            [format!(
                "site \"b\": access_log: skip entry 1: path_prefix {prefix:?} holds ';': no \
                 path matches it once parameters are removed"
            )],
            "{prefix}"
        );
    }
    // An encoded one is no path at all, as in a rule.
    assert_eq!(
        access_log_errors(
            r#"{ file = "/var/log/anvil/b.log", skip = [{ path_prefix = "/a%3Bb" }] }"#
        ),
        [
            "site \"b\": access_log: skip entry 1: bad path \"/a%3Bb\": path contains an encoded \
          semicolon"
        ]
    );
}

/// Regression: a challenge key file that others can read, or that holds no usable key,
/// accepted at `validate` and refused only when anvil starts; its text in a message; or the
/// scheme offered for a network it has no terms for.
#[test]
fn payment_auth_section() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("keys");
    let write = |text: &str, mode: u32| {
        let _ = std::fs::remove_file(&file);
        std::fs::write(&file, text).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(mode)).unwrap();
    };
    let on = format!("{X402_OK}payment_auth = true\n");
    let keyed = x402_src(&format!("{on}challenge_key_file = {file:?}\n"), X402_RULE);
    let key = format!("{}=\n", "A".repeat(43));

    let policy = compile(&x402_src(X402_OK, X402_RULE), FILES).unwrap();
    assert_eq!(policy.x402().unwrap().payment_auth, None);
    let policy = compile(&x402_src(&on, X402_RULE), FILES).unwrap();
    let auth = policy.x402().unwrap().payment_auth.clone().unwrap();
    assert_eq!(auth.key_file, None);

    write(&key, 0o400);
    let policy = compile(&keyed, FILES).unwrap();
    let auth = policy.x402().unwrap().payment_auth.clone().unwrap();
    assert_eq!(auth.key_file.as_deref(), Some(&*file));

    write(&key, 0o640);
    one(&keyed, "owner only");
    write("PLACEHOLDERSECRET!", 0o600);
    let m = errs(&keyed)[0].message.clone();
    assert!(m.contains("challenge_key_file"), "{m}");
    assert!(m.contains("line 1 is not base64"), "{m}");
    assert!(!m.contains("PLACEHOLDERSECRET"), "{m}");
    std::fs::remove_file(&file).unwrap();
    one(&keyed, "cannot read file");

    let solana = format!("{on}network = \"solana:101\"\n");
    one(&x402_src(&solana, X402_RULE), "EVM network");
}
