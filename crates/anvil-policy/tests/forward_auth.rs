//! `forward_auth`: the load-time rules, and the placeholder that keeps every gated
//! request closed until the gate exists.

use anvil_config::{DataSet, Diagnostic, LoadedConfig, parse_str};
use anvil_policy::{
    CLIENT_FORWARDING_HEADERS, DEFAULT_FORWARD_AUTH_TIMEOUT, Host, MAX_FORWARD_AUTH_NAME,
    MAX_FORWARD_AUTH_NAMES, MAX_FORWARD_AUTH_REDIRECT, MAX_FORWARD_AUTH_URI, NoCounters,
    NormalizedPath, Outcome, Policy, RequestFacts,
};
use http::{HeaderMap, Method, StatusCode};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::time::Duration;

fn loaded(src: &str) -> LoadedConfig {
    LoadedConfig {
        config: parse_str(src, Path::new("t.toml")).unwrap_or_else(|e| panic!("parse: {e:?}")),
        config_path: PathBuf::from("t.toml"),
        data: DataSet::default(),
    }
}

fn compile(src: &str) -> Result<Policy, Vec<Diagnostic>> {
    Policy::compile(&loaded(src))
}

const BASE: &str = r#"
[upstreams.app]
servers = ["127.0.0.1:1"]
[upstreams.auth]
servers = ["127.0.0.1:2"]
[sites.a]
upstream = "app"
"#;

/// The standard listener, named `https`, with `rules` as its rules.
fn listener(rules: &str) -> String {
    format!(
        "{BASE}\n[[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\ndefault_site = \"a\"\n{rules}\n"
    )
}

/// A listener whose rule 1 is `forward_auth = { <inner> }` and nothing else.
fn gate(inner: &str) -> String {
    listener(&format!(
        "[[listeners.rules]]\nthen = [{{ forward_auth = {{ {inner} }} }}]"
    ))
}

/// `inner` after the two required keys.
fn with(rest: &str) -> String {
    gate(&format!("upstream = \"auth\", uri = \"/verify\", {rest}"))
}

/// A TOML basic string holding exactly `s`.
fn q(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if c.is_control() => out.push_str(&format!("\\u{:04X}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// A TOML array of strings.
fn list<S: AsRef<str>>(names: &[S]) -> String {
    let items: Vec<String> = names.iter().map(|n| q(n.as_ref())).collect();
    format!("[{}]", items.join(", "))
}

fn errs(src: &str) -> Vec<Diagnostic> {
    compile(src).expect_err("expected compile errors")
}

/// Exactly one error, in rule 1 of the listener, holding every needle.
fn one(src: &str, needles: &[&str]) {
    let e = errs(src);
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(e[0].file, PathBuf::from("t.toml"));
    let m = &e[0].message;
    assert!(
        m.starts_with("listener \"https\" rule 1: "),
        "{m:?} does not name the listener and the rule"
    );
    for n in needles {
        assert!(m.contains(n), "{m:?} lacks {n:?}");
    }
}

fn ok(src: &str) {
    if let Err(e) = compile(src) {
        panic!("expected to compile: {e:?}");
    }
}

/// `x-forwarded-uri` becomes `X-fOrWaRdEd-uRi`: every refusal must ignore case.
fn mixed(name: &str) -> String {
    name.chars()
        .enumerate()
        .map(|(i, c)| {
            if i % 2 == 0 {
                c.to_ascii_uppercase()
            } else {
                c
            }
        })
        .collect()
}

const FRAMING: [&str; 9] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

#[test]
fn limits_have_the_planned_values() {
    assert_eq!(DEFAULT_FORWARD_AUTH_TIMEOUT, Duration::from_secs(2));
    assert_eq!(MAX_FORWARD_AUTH_NAMES, 32);
    assert_eq!(MAX_FORWARD_AUTH_NAME, 256);
    assert_eq!(MAX_FORWARD_AUTH_URI, 2048);
    assert_eq!(MAX_FORWARD_AUTH_REDIRECT, 2048);
}

#[test]
fn the_spec_example_compiles() {
    ok(&gate(
        r#"upstream = "auth", uri = "/verify", copy_request = ["Cookie", "Authorization", "X-Forwarded-For"], copy_response = ["X-User", "X-Email"], on_deny = "respond""#,
    ));
    // The two required keys alone.
    ok(&gate(r#"upstream = "auth", uri = "/verify""#));
}

#[test]
fn err_unknown_upstream() {
    one(
        &gate(r#"upstream = "nope", uri = "/verify""#),
        &["forward_auth upstream", "\"nope\""],
    );
    // An upstream is never taken from anything but the declared table.
    one(
        &gate(r#"upstream = "127.0.0.1:2", uri = "/verify""#),
        &["forward_auth upstream", "\"127.0.0.1:2\""],
    );
}

const START: &str = "must start with one \"/\"";

#[test]
fn err_uri_shape() {
    // Each value with the rule it breaks: the message names that rule and no other.
    for (uri, why) in [
        ("", START),
        ("verify", START),
        ("//x", START),
        ("http://h/x", START),
        ("/a b", "the character ' '"),
        ("/a#b", "the character '#'"),
        ("/{path}", "the character '{'"),
        ("/a}", "the character '}'"),
        ("/a\tb", "the character '\\t'"),
        ("/caf\u{e9}", "the character '\u{e9}'"),
        ("/a\\b", "the character '\\\\'"),
        ("/a\"b", "the character '\"'"),
        ("/a<b", "the character '<'"),
        ("/a|b", "the character '|'"),
        ("/a^b", "the character '^'"),
        ("/a`b", "the character '`'"),
    ] {
        let src = gate(&format!("upstream = \"auth\", uri = {}", q(uri)));
        one(&src, &["forward_auth uri", &format!("{uri:?}"), why]);
        let m = &errs(&src)[0].message;
        assert_eq!(
            m.contains(START),
            why == START,
            "{m:?} names a rule {uri:?} did not break"
        );
    }
    let long = format!("/{}", "a".repeat(MAX_FORWARD_AUTH_URI));
    assert_eq!(long.len(), 2049);
    one(
        &gate(&format!("upstream = \"auth\", uri = {}", q(&long))),
        &["forward_auth uri", "2049 bytes", "2048"],
    );
}

#[test]
fn uri_at_the_limit_compiles() {
    let uri = format!("/{}", "a".repeat(MAX_FORWARD_AUTH_URI - 1));
    assert_eq!(uri.len(), 2048);
    ok(&gate(&format!("upstream = \"auth\", uri = {}", q(&uri))));
    ok(&gate(r#"upstream = "auth", uri = "/verify?realm=a&x=1""#));
}

#[test]
fn err_timeout_range() {
    for (written, shown) in [
        ("99ms", "99ms"),
        ("31s", "31s"),
        ("30001ms", "30.001s"),
        ("1m", "60s"),
    ] {
        one(
            &with(&format!("timeout = \"{written}\"")),
            &["forward_auth timeout", shown, "100ms to 30s"],
        );
    }
    ok(&with("timeout = \"100ms\""));
    ok(&with("timeout = \"30s\""));
}

/// [S] A listed request header that frames the message, that anvil states itself or that
/// carries a payment would let a rule author hand the auth service something no client
/// sent as such.
#[test]
fn err_copy_request_names() {
    let refused = FRAMING.iter().chain(&[
        "host",
        "x-forwarded-method",
        "x-forwarded-uri",
        "x-forwarded-host",
        "payment-signature",
    ]);
    let mut n = 0;
    for name in refused {
        for written in [(*name).to_string(), mixed(name)] {
            one(
                &with(&format!("copy_request = {}", list(&[&written]))),
                &["forward_auth copy_request", &format!("{written:?}")],
            );
        }
        n += 1;
    }
    assert_eq!(n, 14);
    for bad in ["X_Token", "bad name", ""] {
        one(
            &with(&format!("copy_request = {}", list(&[bad]))),
            &["forward_auth copy_request", &format!("{bad:?}")],
        );
    }
    let long = format!("x-{}", "a".repeat(MAX_FORWARD_AUTH_NAME - 1));
    assert_eq!(long.len(), 257);
    one(
        &with(&format!("copy_request = {}", list(&["x-ok", &long]))),
        &["forward_auth copy_request", "name 2 is 257 bytes", "256"],
    );
    one(
        &with(r#"copy_request = ["Cookie", "cookie"]"#),
        &["forward_auth copy_request", "\"cookie\"", "more than once"],
    );
    let many: Vec<String> = (0..=MAX_FORWARD_AUTH_NAMES)
        .map(|i| format!("x-h{i}"))
        .collect();
    assert_eq!(many.len(), 33);
    one(
        &with(&format!("copy_request = {}", list(&many))),
        &["forward_auth copy_request", "33 names", "32"],
    );
}

/// 32 names, one of them 256 bytes long.
fn names_at_the_limit() -> Vec<String> {
    let mut names: Vec<String> = (1..MAX_FORWARD_AUTH_NAMES)
        .map(|i| format!("x-h{i}"))
        .collect();
    names.push(format!("x-{}", "a".repeat(MAX_FORWARD_AUTH_NAME - 2)));
    assert_eq!(names.len(), 32);
    assert_eq!(names[31].len(), 256);
    names
}

#[test]
fn copy_request_at_the_limit_compiles() {
    ok(&with(&format!(
        "copy_request = {}",
        list(&names_at_the_limit())
    )));
}

/// [S] A listed response header becomes a header of the proxied request: none may be one
/// that frames the message, that anvil states itself, or that a backend honors as an
/// override of the path, method, host, scheme or client.
#[test]
fn err_copy_response_names() {
    let own = FRAMING.iter().chain(&[
        "host",
        "forwarded",
        "x-forwarded-for",
        "x-forwarded-proto",
        "payment-signature",
    ]);
    let mut n = 0;
    for name in own.chain(&CLIENT_FORWARDING_HEADERS) {
        for written in [(*name).to_string(), mixed(name)] {
            one(
                &with(&format!("copy_response = {}", list(&[&written]))),
                &["forward_auth copy_response", &format!("{written:?}")],
            );
        }
        n += 1;
    }
    assert_eq!(n, 14 + 61);
    for bad in ["X_User", "bad name", ""] {
        one(
            &with(&format!("copy_response = {}", list(&[bad]))),
            &["forward_auth copy_response", &format!("{bad:?}")],
        );
    }
    let long = format!("x-{}", "a".repeat(MAX_FORWARD_AUTH_NAME - 1));
    one(
        &with(&format!("copy_response = {}", list(&["x-a", "x-b", &long]))),
        &["forward_auth copy_response", "name 3 is 257 bytes", "256"],
    );
    one(
        &with(r#"copy_response = ["X-User", "x-user"]"#),
        &["forward_auth copy_response", "\"x-user\"", "more than once"],
    );
    let many: Vec<String> = (0..=MAX_FORWARD_AUTH_NAMES)
        .map(|i| format!("x-h{i}"))
        .collect();
    one(
        &with(&format!("copy_response = {}", list(&many))),
        &["forward_auth copy_response", "33 names", "32"],
    );
}

#[test]
fn copy_response_at_the_limit_compiles() {
    ok(&with(&format!(
        "copy_response = {}",
        list(&names_at_the_limit())
    )));
}

/// R1: the auth service may be shown the forwarding values anvil states.
#[test]
fn copy_request_allows_anvil_stated_forwarding_names() {
    ok(&with(
        r#"copy_request = ["X-Forwarded-For", "X-Forwarded-Proto", "X-Real-IP"]"#,
    ));
}

/// The same name may be in both lists: they are separate allowlists.
#[test]
fn one_name_may_be_in_both_lists() {
    ok(&with(
        r#"copy_request = ["Authorization"], copy_response = ["Authorization"]"#,
    ));
}

fn redirect(target: &str) -> String {
    with(&format!("on_deny = {{ redirect = {} }}", q(target)))
}

/// [S] The redirect target is fixed text that a browser must read exactly as the
/// operator wrote it: nothing that can be read as another host, a script or a template.
#[test]
fn err_redirect_shape() {
    const FORM: &str = "must be a path that starts with one \"/\"";
    const HOST: &str =
        "needs a host after the scheme: a DNS name, an IPv4 address or a bracketed IPv6 address";
    const PORT: &str = "port";
    // Each value with the rule it breaks: the message names that rule.
    for (target, why) in [
        ("login", FORM),
        ("//evil.example.test", FORM),
        ("HTTPS://login.example.test/", FORM),
        ("ftp://login.example.test/", FORM),
        ("javascript:alert(1)", FORM),
        ("https://", HOST),
        ("https:///login", HOST),
        ("https://:443/", HOST),
        ("https://[::1/", HOST),
        ("https://a:b:1/", HOST),
        ("https://a(b)/", HOST),
        ("https://a..b/", HOST),
        ("https://[login.example.test]/", HOST),
        ("https://user@login.example.test/", "user name"),
        ("https://login.example.test:evil/", PORT),
        ("https://login.example.test:99999/", PORT),
        ("https://a.example.test:/", PORT),
        ("https://a.example.test:0/", PORT),
        ("https://[::1]:x/", PORT),
        ("https://[::1]x/", PORT),
        ("/\\evil.example.test", "the character '\\\\'"),
        ("https://a.example.test/?rd={uri}", "the character '{'"),
        ("/login}", "the character '}'"),
        ("/login\r\nSet-Cookie: a=b", "the character '\\r'"),
        ("/log in", "the character ' '"),
        ("/log\tin", "the character '\\t'"),
        ("/caf\u{e9}", "the character '\u{e9}'"),
        ("/login\u{7f}", "the character '\\u{7f}'"),
        // The path form and the URL form have one character rule.
        ("/a\"b", "the character '\"'"),
        ("https://a.example.test/a\"b", "the character '\"'"),
        ("/a<b", "the character '<'"),
        ("https://a.example.test/a<b", "the character '<'"),
        ("/a|b", "the character '|'"),
        ("/a^b", "the character '^'"),
        ("/a`b", "the character '`'"),
    ] {
        let src = redirect(target);
        one(
            &src,
            &["forward_auth on_deny redirect", &format!("{target:?}"), why],
        );
        let m = &errs(&src)[0].message;
        assert_eq!(
            m.contains(FORM),
            why == FORM,
            "{m:?} names a rule {target:?} did not break"
        );
    }
    let url = |len: usize| {
        let head = "https://login.example.test/";
        format!("{head}{}", "a".repeat(len - head.len()))
    };
    assert_eq!(url(2049).len(), 2049);
    one(
        &redirect(&url(2049)),
        &["forward_auth on_deny redirect", "2049 bytes", "2048"],
    );
    ok(&redirect(&url(MAX_FORWARD_AUTH_REDIRECT)));
    let long = format!("/{}", "a".repeat(MAX_FORWARD_AUTH_REDIRECT));
    assert_eq!(long.len(), 2049);
    one(
        &redirect(&long),
        &["forward_auth on_deny redirect", "2049 bytes", "2048"],
    );
}

/// The schema lets `redirect = ""` through; the load-time rules refuse it.
#[test]
fn err_empty_redirect() {
    one(
        &redirect(""),
        &["forward_auth on_deny redirect", "\"\"", "empty"],
    );
}

#[test]
fn redirect_forms_compile() {
    for target in [
        "/login",
        "https://login.example.test/",
        "http://127.0.0.1:9/",
        "https://[::1]:9/login?next=home#top",
        "https://[::1]/",
        "http://login.example.test:65535",
        "/a%20b?x=(1)&y=a,b;c~d!e$f'g*h+i:j@k",
    ] {
        ok(&redirect(target));
    }
    let at_limit = format!("/{}", "a".repeat(MAX_FORWARD_AUTH_REDIRECT - 1));
    assert_eq!(at_limit.len(), 2048);
    ok(&redirect(&at_limit));
}

/// `compile` reports every problem of one action, each with the rule and its own key.
#[test]
fn every_problem_is_reported() {
    let e = errs(&gate(
        r#"upstream = "nope", uri = "verify", copy_request = ["Host"], copy_response = ["X_User"], on_deny = { redirect = "login" }, timeout = "31s""#,
    ));
    let messages: Vec<&str> = e.iter().map(|d| d.message.as_str()).collect();
    assert_eq!(messages.len(), 6, "{messages:?}");
    for key in [
        "forward_auth upstream",
        "forward_auth uri",
        "forward_auth copy_request",
        "forward_auth copy_response",
        "forward_auth on_deny redirect",
        "forward_auth timeout",
    ] {
        assert_eq!(
            messages
                .iter()
                .filter(|m| m.starts_with("listener \"https\" rule 1: ") && m.contains(key))
                .count(),
            1,
            "{key}: {messages:?}"
        );
    }
}

const GATE: &str = r#"{ forward_auth = { upstream = "auth", uri = "/verify" } }"#;

#[test]
fn allowed_at_listener_and_site_level() {
    ok(&listener(&format!("[[listeners.rules]]\nthen = [{GATE}]")));
    ok(&format!(
        "{}\n[[sites.a.rules]]\nthen = [{GATE}]\n",
        listener("")
    ));
}

/// A refusal in a site rule names the site.
#[test]
fn a_site_rule_error_names_the_site() {
    let e = errs(&format!(
        "{}\n[[sites.a.rules]]\nmatch = {{ path = \"/x\" }}\nthen = [{{ deny = 403 }}]\n[[sites.a.rules]]\nthen = [{{ forward_auth = {{ upstream = \"nope\", uri = \"/verify\" }} }}]\n",
        listener("")
    ));
    assert_eq!(e.len(), 1, "{e:?}");
    let m = &e[0].message;
    assert!(m.starts_with("site \"a\" rule 2: "), "{m:?}");
    assert!(
        m.contains("forward_auth upstream") && m.contains("\"nope\""),
        "{m:?}"
    );
}

#[test]
fn an_action_may_follow_forward_auth() {
    ok(&listener(&format!(
        "[[listeners.rules]]\nthen = [{GATE}, {{ respond = {{ status = 200, body = \"in\" }} }}]"
    )));
    ok(&format!(
        "{}\n[[sites.a.rules]]\nthen = [{GATE}, {{ proxy = \"app\" }}]\n",
        listener("")
    ));
}

#[test]
fn err_forward_auth_after_terminal() {
    one(
        &listener(&format!(
            "[[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"in\" }} }}, {GATE}]"
        )),
        &["action 2 follows terminal action 1 and never runs"],
    );
}

/// R20: the one misplacement that can be proven is already a load error.
#[test]
fn err_gate_behind_a_match_all_terminal_rule() {
    let e = errs(&listener(&format!(
        "[[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"open\" }} }}]\n[[listeners.rules]]\nthen = [{GATE}]"
    )));
    assert_eq!(e.len(), 1, "{e:?}");
    assert_eq!(
        e[0].message,
        "listener \"https\" rule 2: unreachable: rule 1 always handles every request this rule matches"
    );
}

#[test]
fn a_gate_behind_a_narrower_terminal_rule_compiles() {
    ok(&listener(&format!(
        "[[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/public\" }} }}\nthen = [{{ respond = {{ status = 200, body = \"open\" }} }}]\n[[listeners.rules]]\nthen = [{GATE}]"
    )));
}

fn outcome(p: &Policy, method: Method, path: &str) -> Outcome {
    let host = Host::parse("a.example.test").unwrap();
    let path = NormalizedPath::parse(path).unwrap();
    let headers = HeaderMap::new();
    let facts = RequestFacts {
        method: &method,
        host: &host,
        path: &path,
        query: None,
        headers: &headers,
        peer_ip: "192.0.2.1".parse().unwrap(),
    };
    let d = p.evaluate("https", &facts, &NoCounters);
    assert!(d.payment.is_none(), "a refused request is not charged");
    d.outcome
}

const CLOSED: Outcome = Outcome::Deny {
    status: StatusCode::SERVICE_UNAVAILABLE,
};

/// [S] Until the gate exists (Task 4 deletes this test), a request a `forward_auth` rule
/// applies to is refused with 503 whatever would have answered it: the site's upstream, a
/// `proxy`, a `respond`, a `redirect`, a handler or a payment.
#[test]
fn placeholder_denies_until_the_gate_exists() {
    let open = |method: Method, path: &str| -> Outcome {
        let p = compile(&listener("")).unwrap();
        outcome(&p, method, path)
    };
    // Without the action the same request reaches the app: the 503s below are the gate's.
    assert_eq!(
        open(Method::GET, "/"),
        Outcome::Proxy {
            site: "a".into(),
            upstream: "app".into()
        }
    );

    // Listener rule, then the default site's upstream.
    let p = compile(&listener(&format!("[[listeners.rules]]\nthen = [{GATE}]"))).unwrap();
    for method in [Method::GET, Method::HEAD, Method::POST, Method::OPTIONS] {
        assert_eq!(outcome(&p, method, "/"), CLOSED);
    }
    assert_eq!(outcome(&p, Method::GET, "/deep/path"), CLOSED);

    // The action in one rule with each thing that could answer, and with a payment mark
    // before it and after it.
    for after in [
        format!(r#"{GATE}, {{ site = "a" }}"#),
        format!(r#"{GATE}, {{ respond = {{ status = 200, body = "protected" }} }}"#),
        format!(r#"{GATE}, {{ redirect = {{ status = 302, location = "/in" }} }}"#),
        format!(r#"{GATE}, {{ handler = "h" }}"#),
        format!(r#"{GATE}, {{ x402 = {{}} }}, {{ respond = {{ status = 200, body = "paid" }} }}"#),
        format!(r#"{{ x402 = {{}} }}, {GATE}, {{ respond = {{ status = 200, body = "paid" }} }}"#),
    ] {
        let src = format!(
            "{}\n[x402]\npay_to = \"0x{}\"\nfacilitator = \"https://facilitator.invalid\"\n",
            listener(&format!("[[listeners.rules]]\nthen = [{after}]")),
            "1".repeat(40)
        );
        let p = Policy::compile_with_handlers(&loaded(&src), &BTreeSet::from(["h".to_string()]))
            .unwrap_or_else(|e| panic!("{after}: {e:?}"));
        assert_eq!(outcome(&p, Method::GET, "/"), CLOSED, "{after}");
    }

    // The action in one rule, the answer in a later rule.
    let p = compile(&listener(&format!(
        "[[listeners.rules]]\nthen = [{GATE}]\n[[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"protected\" }} }}]"
    )))
    .unwrap();
    assert_eq!(outcome(&p, Method::GET, "/"), CLOSED);

    // Site rule, followed by `proxy`, and alone before the site's upstream.
    for then in [format!("{GATE}, {{ proxy = \"app\" }}"), GATE.to_string()] {
        let p = compile(&format!(
            "{}\n[[sites.a.rules]]\nthen = [{then}]\n",
            listener("")
        ))
        .unwrap();
        assert_eq!(outcome(&p, Method::GET, "/"), CLOSED, "{then}");
    }

    // A matcher on the rule: only matching requests are gated, and those are closed.
    let p = compile(&listener(&format!(
        "[[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/private\" }} }}\nthen = [{GATE}]"
    )))
    .unwrap();
    assert_eq!(outcome(&p, Method::GET, "/private/x"), CLOSED);
    assert_eq!(
        outcome(&p, Method::GET, "/public"),
        Outcome::Proxy {
            site: "a".into(),
            upstream: "app".into()
        }
    );
    // A `;` variant the rule also matches is closed like the path itself.
    assert_eq!(outcome(&p, Method::GET, "/private;x/y"), CLOSED);

    // A `;` variant the rule matches in one view only is refused before the action runs
    // (400), never served.
    let p = compile(&listener(&format!(
        "[[listeners.rules]]\nmatch = {{ path = \"/private\" }}\nthen = [{GATE}]"
    )))
    .unwrap();
    assert_eq!(outcome(&p, Method::GET, "/private"), CLOSED);
    assert_eq!(
        outcome(&p, Method::GET, "/private;x"),
        Outcome::Deny {
            status: StatusCode::BAD_REQUEST
        }
    );
}
