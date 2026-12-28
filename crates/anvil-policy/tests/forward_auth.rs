//! `forward_auth`: the load-time rules, and the mark evaluation leaves on the decision
//! of every request one of its rules applied to.

use anvil_config::{DataSet, Diagnostic, LoadedConfig, RawEntry, RawFile, parse_str};
use anvil_policy::{
    AuthDeny, AuthPlan, CLIENT_FORWARDING_HEADERS, Counters, DEFAULT_FORWARD_AUTH_TIMEOUT,
    Decision, ForwardAuth, Host, MAX_FORWARD_AUTH_NAME, MAX_FORWARD_AUTH_NAMES,
    MAX_FORWARD_AUTH_REDIRECT, MAX_FORWARD_AUTH_URI, NoCounters, NormalizedPath, Outcome, Policy,
    RequestFacts,
};
use anvil_stick::{Counter, Key};
use http::header::{AUTHORIZATION, COOKIE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Uri};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::Arc;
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
        "payment-authorization",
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
    assert_eq!(n, 15);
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
        "payment-authorization",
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
    assert_eq!(n, 15 + 61);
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

struct Ask<'a> {
    method: Method,
    host: &'a str,
    path: &'a str,
}

fn get(path: &str) -> Ask<'_> {
    Ask {
        method: Method::GET,
        host: "a.example.test",
        path,
    }
}

/// Every counter reads the same value.
struct Fixed(u64);

impl Counters for Fixed {
    fn read(&self, _: &str, _: &Key, _: Counter) -> u64 {
        self.0
    }
}

fn decide_with(p: &Policy, ask: &Ask, counters: &dyn Counters) -> Decision {
    let host = Host::parse(ask.host).unwrap();
    let path = NormalizedPath::parse(ask.path).unwrap();
    let headers = HeaderMap::new();
    let facts = RequestFacts {
        method: &ask.method,
        host: &host,
        path: &path,
        query: None,
        headers: &headers,
        peer_ip: "192.0.2.1".parse().unwrap(),
    };
    let d = p.evaluate("https", &facts, counters);
    // `explain` is the same walk: it must report the same mark.
    let (e, trace) = p.explain("https", &facts, counters);
    assert_eq!(e.outcome, d.outcome);
    assert_eq!(e.auth, d.auth, "explain and evaluate disagree on the mark");
    assert_eq!(
        trace.last().map(String::as_str),
        Some(format!("decision: {}", d.outcome).as_str())
    );
    // The invariant the gate's order rests on: a refusal carries no mark.
    if matches!(d.outcome, Outcome::Deny { .. } | Outcome::Tarpit { .. }) {
        assert_eq!(d.auth, None, "a refusal carries a mark: {:?}", d.outcome);
    }
    d
}

fn decide(p: &Policy, path: &str) -> Decision {
    decide_with(p, &get(path), &NoCounters)
}

/// What `{ upstream = "auth", uri = <uri> }` compiles to.
fn plain(uri: &'static str) -> ForwardAuth {
    ForwardAuth {
        upstream: "auth".into(),
        uri: Uri::from_static(uri),
        copy_request: Vec::new(),
        copy_response: Vec::new(),
        on_deny: AuthDeny::Respond,
        timeout: DEFAULT_FORWARD_AUTH_TIMEOUT,
    }
}

/// The mark `GATE` leaves.
fn gated() -> Option<AuthPlan> {
    Some(AuthPlan::Gate(Arc::new(plain("/verify"))))
}

fn to_app() -> Outcome {
    Outcome::Proxy {
        site: "a".into(),
        upstream: "app".into(),
    }
}

fn respond(status: u16, body: &str) -> Outcome {
    Outcome::Respond {
        status: StatusCode::from_u16(status).unwrap(),
        content_type: None,
        body: body.into(),
    }
}

/// `forward_auth` with another `uri`: a different action.
const OTHER: &str = r#"{ forward_auth = { upstream = "auth", uri = "/other" } }"#;

/// `rules` as listener rules, `site_rules` as the rules of site `a`.
fn both(rules: &[&str], site_rules: &[&str]) -> String {
    let l: String = rules
        .iter()
        .map(|r| format!("[[listeners.rules]]\n{r}\n"))
        .collect();
    let s: String = site_rules
        .iter()
        .map(|r| format!("[[sites.a.rules]]\n{r}\n"))
        .collect();
    format!("{}\n{s}", listener(&l))
}

/// A config with no `forward_auth` leaves no mark, whatever answers.
#[test]
fn no_action_no_mark() {
    let p = compile(&both(
        &[
            "match = { path = \"/r\" }\nthen = [{ respond = { status = 200, body = \"r\" } }]",
            "match = { path = \"/d\" }\nthen = [{ deny = 403 }]",
        ],
        &[],
    ))
    .unwrap();
    for (path, outcome) in [
        ("/", to_app()),
        ("/r", respond(200, "r")),
        (
            "/d",
            Outcome::Deny {
                status: StatusCode::FORBIDDEN,
            },
        ),
    ] {
        let d = decide(&p, path);
        assert_eq!(d.outcome, outcome);
        assert_eq!(d.auth, None, "{path}");
    }
}

#[test]
fn marks_the_decision_and_keeps_the_outcome() {
    // The plain action: the outcome is what it was without it, and the mark is there.
    let p = compile(&both(&[], &[&format!("then = [{GATE}]")])).unwrap();
    for method in [Method::GET, Method::HEAD, Method::POST, Method::OPTIONS] {
        let ask = Ask {
            method,
            host: "a.example.test",
            path: "/account",
        };
        let d = decide_with(&p, &ask, &NoCounters);
        assert_eq!(d.outcome, to_app());
        assert_eq!(d.auth, gated());
        assert_eq!(d.payment, None);
        assert_eq!(d.limited, None);
        assert!(!d.ambiguous_path);
    }

    // Every key: the mark carries the compiled values, not defaults.
    let p = compile(&both(
        &[],
        &[
            r#"then = [{ forward_auth = { upstream = "auth", uri = "/check?realm=a", copy_request = ["Cookie", "Authorization"], copy_response = ["X-User"], on_deny = { redirect = "/login" }, timeout = "750ms" } }, { proxy = "app" }]"#,
        ],
    ))
    .unwrap();
    let d = decide(&p, "/account");
    assert_eq!(d.outcome, to_app());
    assert_eq!(
        d.auth,
        Some(AuthPlan::Gate(Arc::new(ForwardAuth {
            upstream: "auth".into(),
            uri: Uri::from_static("/check?realm=a"),
            copy_request: vec![COOKIE, AUTHORIZATION],
            copy_response: vec![HeaderName::from_static("x-user")],
            on_deny: AuthDeny::Redirect(HeaderValue::from_static("/login")),
            timeout: Duration::from_millis(750),
        })))
    );

    // A matcher on the rule: only the requests it matches are marked.
    let p = compile(&both(
        &[],
        &[&format!(
            "match = {{ path = {{ prefix = \"/private\" }} }}\nthen = [{GATE}]"
        )],
    ))
    .unwrap();
    assert_eq!(decide(&p, "/private/x").auth, gated());
    assert_eq!(decide(&p, "/public").auth, None);
    assert_eq!(decide(&p, "/public").outcome, to_app());
}

#[test]
fn listener_rule_marks_every_site() {
    let src = format!(
        "{}\n[sites.b]\nupstream = \"app\"\n[sites.bare]\n",
        both(
            &[
                &format!("then = [{GATE}]"),
                "match = { host = \"b.example.test\" }\nthen = [{ site = \"b\" }]",
                "match = { host = \"bare.example.test\" }\nthen = [{ site = \"bare\" }]",
            ],
            &[],
        )
    );
    let p = compile(&src).unwrap();
    let at = |host: &str| {
        decide_with(
            &p,
            &Ask {
                method: Method::GET,
                host,
                path: "/",
            },
            &NoCounters,
        )
    };
    // The default site.
    let d = at("a.example.test");
    assert_eq!((d.outcome, d.auth), (to_app(), gated()));
    // A site a later rule chose.
    let d = at("b.example.test");
    assert_eq!(
        d.outcome,
        Outcome::Proxy {
            site: "b".into(),
            upstream: "app".into()
        }
    );
    assert_eq!(d.auth, gated());
    // A site with no upstream answers anvil's own 404: still marked (R9).
    let d = at("bare.example.test");
    assert_eq!((d.outcome, d.auth), (respond(404, ""), gated()));

    // No default site and no rule that picks one: anvil's 404, still marked.
    let p = compile(
        &listener(&format!("[[listeners.rules]]\nthen = [{GATE}]"))
            .replace("default_site = \"a\"\n", ""),
    )
    .unwrap();
    let d = decide(&p, "/");
    assert_eq!((d.outcome, d.auth), (respond(404, ""), gated()));
}

/// [S] A refused request needs no permission and must not cost a subrequest: a `deny` or
/// a `tarpit` that ends the walk drops the mark, as it drops a payment.
#[test]
fn deny_and_tarpit_drop_the_mark() {
    let deny = Outcome::Deny {
        status: StatusCode::FORBIDDEN,
    };
    let gate = format!("then = [{GATE}]");
    for (what, src, want) in [
        (
            "a later listener rule denies",
            both(&[&gate, "then = [{ deny = 403 }]"], &[]),
            Some(deny.clone()),
        ),
        (
            "the same rule denies",
            both(&[&format!("then = [{GATE}, {{ deny = 403 }}]")], &[]),
            Some(deny.clone()),
        ),
        (
            "a site rule denies",
            both(&[&gate], &["then = [{ deny = 403 }]"]),
            Some(deny.clone()),
        ),
        (
            "a later site rule denies a site gate",
            both(&[], &[&gate, "then = [{ deny = 403 }]"]),
            Some(deny.clone()),
        ),
        // A `deny` below 400 is still a refusal: the mark is dropped and the 204 stands,
        // with no body, as a payment mark is dropped.
        (
            "a later listener rule denies with 204",
            both(&[&gate, "then = [{ deny = 204 }]"], &[]),
            Some(Outcome::Deny {
                status: StatusCode::NO_CONTENT,
            }),
        ),
        (
            "the same rule denies with 204",
            both(&[&format!("then = [{GATE}, {{ deny = 204 }}]")], &[]),
            Some(Outcome::Deny {
                status: StatusCode::NO_CONTENT,
            }),
        ),
        (
            "a later listener rule tarpits",
            both(&[&gate, "then = [{ tarpit = {} }]"], &[]),
            None,
        ),
        (
            "the same rule tarpits",
            both(&[&format!("then = [{GATE}, {{ tarpit = {{}} }}]")], &[]),
            None,
        ),
        (
            "a site rule tarpits",
            both(&[&gate], &["then = [{ tarpit = {} }]"]),
            None,
        ),
        (
            "a conflict, then a deny",
            both(
                &[
                    &gate,
                    &format!("then = [{OTHER}]"),
                    "then = [{ deny = 403 }]",
                ],
                &[],
            ),
            Some(deny.clone()),
        ),
    ] {
        let p = compile(&src).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        let d = decide(&p, "/account");
        match want {
            Some(o) => assert_eq!(d.outcome, o, "{what}"),
            None => assert!(matches!(d.outcome, Outcome::Tarpit { .. }), "{what}"),
        }
        assert_eq!(d.auth, None, "{what}");
        assert_eq!(d.payment, None, "{what}");
    }
}

/// R9: whatever would answer a marked request, other than a refusal, waits for the auth
/// service: a `respond` body, a `redirect`, a handler, a `proxy`, with or without a
/// payment mark, in the same rule or a later one, in the listener or the site.
#[test]
fn respond_redirect_and_handler_keep_the_mark() {
    let x402 = format!(
        "[x402]\npay_to = \"0x{}\"\nfacilitator = \"https://facilitator.invalid\"\n",
        "1".repeat(40)
    );
    let page = respond(200, "protected");
    let moved = Outcome::Redirect {
        status: StatusCode::FOUND,
        location: "/in".into(),
    };
    let handler = Outcome::Handler { name: "h".into() };
    const RESPOND: &str = r#"{ respond = { status = 200, body = "protected" } }"#;
    const REDIRECT: &str = r#"{ redirect = { status = 302, location = "/in" } }"#;
    const HANDLER: &str = r#"{ handler = "h" }"#;
    let gate = format!("then = [{GATE}]");
    let then = |a: &str| format!("then = [{a}]");
    let with_gate = |a: &str| format!("then = [{GATE}, {a}]");
    let cases: Vec<(&str, String, Outcome, bool)> = vec![
        (
            "respond, same rule",
            both(&[&with_gate(RESPOND)], &[]),
            page.clone(),
            false,
        ),
        (
            "respond, later rule",
            both(&[&gate, &then(RESPOND)], &[]),
            page.clone(),
            false,
        ),
        (
            "respond, site rule after a listener gate",
            both(&[&gate], &[&then(RESPOND)]),
            page.clone(),
            false,
        ),
        (
            "respond, site gate",
            both(&[], &[&gate, &then(RESPOND)]),
            page.clone(),
            false,
        ),
        (
            "redirect, same rule",
            both(&[&with_gate(REDIRECT)], &[]),
            moved.clone(),
            false,
        ),
        (
            "redirect, later rule",
            both(&[&gate, &then(REDIRECT)], &[]),
            moved.clone(),
            false,
        ),
        (
            "redirect, site rule",
            both(&[&gate], &[&then(REDIRECT)]),
            moved.clone(),
            false,
        ),
        (
            "handler, same rule",
            both(&[&with_gate(HANDLER)], &[]),
            handler.clone(),
            false,
        ),
        (
            "handler, later rule",
            both(&[&gate, &then(HANDLER)], &[]),
            handler.clone(),
            false,
        ),
        (
            "handler, site rule",
            both(&[&gate], &[&then(HANDLER)]),
            handler.clone(),
            false,
        ),
        (
            "site, same rule",
            both(&[&with_gate(r#"{ site = "a" }"#)], &[]),
            to_app(),
            false,
        ),
        (
            "proxy, same site rule",
            both(&[], &[&with_gate(r#"{ proxy = "app" }"#)]),
            to_app(),
            false,
        ),
        (
            "x402 after the gate",
            both(
                &[&format!("then = [{GATE}, {{ x402 = {{}} }}, {RESPOND}]")],
                &[],
            ),
            page.clone(),
            true,
        ),
        (
            "x402 before the gate",
            both(
                &[&format!("then = [{{ x402 = {{}} }}, {GATE}, {RESPOND}]")],
                &[],
            ),
            page.clone(),
            true,
        ),
        (
            "x402 in a later rule",
            both(&[&gate, "then = [{ x402 = {} }]"], &[]),
            to_app(),
            true,
        ),
        (
            "x402 in the listener, the gate in the site",
            both(&["then = [{ x402 = {} }]"], &[&gate]),
            to_app(),
            true,
        ),
    ];
    assert_eq!(cases.len(), 16);
    for (what, src, outcome, paid) in cases {
        let src = format!("{src}\n{x402}");
        let p = Policy::compile_with_handlers(&loaded(&src), &BTreeSet::from(["h".to_string()]))
            .unwrap_or_else(|e| panic!("{what}: {e:?}"));
        let d = decide(&p, "/account");
        assert_eq!(d.outcome, outcome, "{what}");
        assert_eq!(d.auth, gated(), "{what}");
        assert_eq!(d.payment.is_some(), paid, "{what}");
    }
}

#[test]
fn same_action_twice_is_one_gate() {
    let gate = format!("then = [{GATE}]");
    // The same keys in another order, with the defaults written out: the same action.
    let spelled = r#"then = [{ forward_auth = { timeout = "2s", on_deny = "respond", uri = "/verify", upstream = "auth", copy_response = [], copy_request = [] } }]"#;
    for (what, src) in [
        ("listener and site", both(&[&gate], &[&gate])),
        ("two listener rules", both(&[&gate, &gate], &[])),
        ("two site rules", both(&[], &[&gate, &gate])),
        (
            "twice in one rule",
            both(&[&format!("then = [{GATE}, {GATE}]")], &[]),
        ),
        ("equal by value", both(&[&gate], &[spelled])),
        ("three times", both(&[&gate, spelled], &[&gate])),
    ] {
        let p = compile(&src).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        let d = decide(&p, "/account");
        assert_eq!(d.outcome, to_app(), "{what}");
        assert_eq!(d.auth, gated(), "{what}");
    }
}

/// [S] Two different `forward_auth` actions on one request are a conflict (R11): the
/// later one never replaces the earlier, in either order, and a third cannot undo it.
#[test]
fn two_different_actions_conflict() {
    let gate = format!("then = [{GATE}]");
    let other = format!("then = [{OTHER}]");
    let differs = |rest: &str| {
        format!(r#"then = [{{ forward_auth = {{ upstream = "auth", uri = "/verify", {rest} }} }}]"#)
    };
    let cases: Vec<(&str, String)> = vec![
        ("listener then site", both(&[&gate], &[&other])),
        (
            "site then listener order swapped",
            both(&[&other], &[&gate]),
        ),
        ("two listener rules", both(&[&gate, &other], &[])),
        ("two site rules", both(&[], &[&gate, &other])),
        (
            "one rule",
            both(&[&format!("then = [{GATE}, {OTHER}]")], &[]),
        ),
        // A conflict stays a conflict: neither action met again clears it.
        ("A, B, A", both(&[&gate, &other, &gate], &[])),
        ("A, B, B", both(&[&gate, &other], &[&other])),
        ("A, B, B, A", both(&[&gate, &other], &[&other, &gate])),
        // Each key alone makes a different action.
        (
            "another upstream",
            format!(
                "{}\n[upstreams.auth2]\nservers = [\"127.0.0.1:3\"]\n",
                both(
                    &[&gate],
                    &[r#"then = [{ forward_auth = { upstream = "auth2", uri = "/verify" } }]"#]
                )
            ),
        ),
        (
            "another copy_request",
            both(&[&gate], &[&differs(r#"copy_request = ["Cookie"]"#)]),
        ),
        (
            "another copy_response",
            both(&[&gate], &[&differs(r#"copy_response = ["X-User"]"#)]),
        ),
        (
            "another on_deny",
            both(
                &[&gate],
                &[&differs(r#"on_deny = { redirect = "/login" }"#)],
            ),
        ),
        (
            "another timeout",
            both(&[&gate], &[&differs(r#"timeout = "3s""#)]),
        ),
        (
            "another order of copy_request",
            both(
                &[&differs(r#"copy_request = ["Cookie", "Authorization"]"#)],
                &[&differs(r#"copy_request = ["Authorization", "Cookie"]"#)],
            ),
        ),
    ];
    assert_eq!(cases.len(), 14);
    for (what, src) in cases {
        let p = compile(&src).unwrap_or_else(|e| panic!("{what}: {e:?}"));
        let d = decide(&p, "/account");
        // The outcome is untouched: the gate refuses, not the walk.
        assert_eq!(d.outcome, to_app(), "{what}");
        assert_eq!(d.auth, Some(AuthPlan::Conflict), "{what}");
    }

    // A conflict is kept through an answer in the same rule too.
    let p = compile(&both(
        &[&format!(
            "then = [{GATE}, {OTHER}, {{ respond = {{ status = 200, body = \"protected\" }} }}]"
        )],
        &[],
    ))
    .unwrap();
    let d = decide(&p, "/account");
    assert_eq!(
        (d.outcome, d.auth),
        (respond(200, "protected"), Some(AuthPlan::Conflict))
    );
}

/// `loaded` with map `m` (declared by `src`) holding `entries`.
fn load_with_map(src: &str, entries: &[(&str, &str)]) -> LoadedConfig {
    let mut l = loaded(&format!("{src}\n[maps.m]\nfile = \"m\"\n"));
    l.data.maps.insert(
        "m".to_string(),
        RawFile {
            path: PathBuf::from("m.txt"),
            entries: entries
                .iter()
                .enumerate()
                .map(|(i, (k, v))| RawEntry {
                    line: i + 1,
                    key: (*k).to_string(),
                    value: Some((*v).to_string()),
                })
                .collect(),
        },
    );
    l
}

/// The compiled `load_with_map`.
fn with_map(src: &str, entries: &[(&str, &str)]) -> Policy {
    Policy::compile(&load_with_map(src, entries)).unwrap_or_else(|e| panic!("{e:?}"))
}

const FROM_MAP: &str = r#"{ site = { from_map = "m" } }"#;

/// [S] Regression caught: a rule that both gates and picks a site from a map loads. A
/// host the map does not list skips the whole rule, so the request goes on to the default
/// site with no gate.
#[test]
fn forward_auth_beside_site_from_map_is_refused() {
    let entries = [("known.example.test", "a")];
    for rule in [
        format!("then = [{GATE}, {FROM_MAP}]"),
        format!("then = [{{ set_var = {{ name = \"v\", value = \"1\" }} }}, {GATE}, {FROM_MAP}]"),
        format!("match = {{ path = \"/x\" }}\nthen = [{GATE}, {FROM_MAP}]"),
    ] {
        let errors =
            Policy::compile(&load_with_map(&both(&[&rule], &[]), &entries)).expect_err(&rule);
        assert_eq!(errors.len(), 1, "{rule}: {errors:?}");
        let message = errors[0].to_string();
        for part in ["forward_auth", "from_map", "a rule of its own"] {
            assert!(message.contains(part), "{rule}: {message}");
        }
    }
}

/// A gate in a rule of its own before a map lookup holds on a hit and on a miss, and a
/// gate behind a skipped rule still marks.
#[test]
fn a_gate_in_its_own_rule_holds_on_a_map_miss() {
    let gate = format!("then = [{GATE}]");
    let lookup = format!("then = [{FROM_MAP}]");
    let entries = [("known.example.test", "a")];
    for rules in [[&gate, &lookup], [&lookup, &gate]] {
        let p = with_map(&both(&[rules[0], rules[1]], &[]), &entries);
        let d = decide_with(
            &p,
            &Ask {
                method: Method::GET,
                host: "other.example.test",
                path: "/",
            },
            &NoCounters,
        );
        assert_eq!((d.outcome, d.auth), (to_app(), gated()), "{rules:?}");
    }
}

/// A `;` variant of a path cannot slip past a gate rule: when the rule matches both views
/// it is marked, and when the views disagree it is refused (400) with no mark.
#[test]
fn an_ambiguous_path_has_no_mark() {
    let bad = Outcome::Deny {
        status: StatusCode::BAD_REQUEST,
    };
    let p = compile(&both(
        &[&format!("match = {{ path = \"/admin\" }}\nthen = [{GATE}]")],
        &[],
    ))
    .unwrap();
    let d = decide(&p, "/admin");
    assert_eq!(
        (d.outcome, d.auth, d.ambiguous_path),
        (to_app(), gated(), false)
    );
    let d = decide(&p, "/admin;x");
    assert_eq!(
        (d.outcome, d.auth, d.ambiguous_path),
        (bad.clone(), None, true)
    );

    // The same in a site rule.
    let p = compile(&both(
        &[],
        &[&format!("match = {{ path = \"/admin\" }}\nthen = [{GATE}]")],
    ))
    .unwrap();
    let d = decide(&p, "/admin;x");
    assert_eq!(
        (d.outcome, d.auth, d.ambiguous_path),
        (bad.clone(), None, true)
    );

    // Both views match a prefix rule: marked like the plain path.
    let p = compile(&both(
        &[&format!(
            "match = {{ path = {{ prefix = \"/admin\" }} }}\nthen = [{GATE}]"
        )],
        &[],
    ))
    .unwrap();
    for path in ["/admin/x", "/admin;x/y", "/admin/x;y", "/admin;x"] {
        let d = decide(&p, path);
        assert_eq!(
            (d.outcome, d.auth, d.ambiguous_path),
            (to_app(), gated(), false),
            "{path}"
        );
    }

    // A mark set before a later rule's views disagree is dropped with the refusal.
    let p = compile(&both(
        &[
            &format!("then = [{GATE}]"),
            "match = { path = \"/admin\" }\nthen = [{ respond = { status = 200, body = \"in\" } }]",
        ],
        &[],
    ))
    .unwrap();
    let d = decide(&p, "/admin;x");
    assert_eq!((d.outcome, d.auth, d.ambiguous_path), (bad, None, true));
    let d = decide(&p, "/admin");
    assert_eq!((d.outcome, d.auth), (respond(200, "in"), gated()));
}

/// R20: a rule that ends the walk before the gate rule is reached answers ungated. That
/// is how a public path is written, and the mark says so.
#[test]
fn a_rule_before_the_gate_that_ends_the_walk_leaves_no_mark() {
    let p = compile(&both(
        &[
            "match = { path = { prefix = \"/public\" } }\nthen = [{ respond = { status = 200, body = \"open\" } }]",
            &format!("then = [{GATE}]"),
        ],
        &[],
    ))
    .unwrap();
    let d = decide(&p, "/public/x");
    assert_eq!((d.outcome, d.auth), (respond(200, "open"), None));
    let d = decide(&p, "/private");
    assert_eq!((d.outcome, d.auth), (to_app(), gated()));

    // A listener rule that picks the site ends the listener walk: a gate after it in the
    // listener is not reached, a gate in the site is.
    let p = compile(&both(
        &[
            "match = { path = { prefix = \"/public\" } }\nthen = [{ site = \"a\" }]",
            &format!("then = [{GATE}]"),
        ],
        &[],
    ))
    .unwrap();
    assert_eq!(decide(&p, "/public/x").auth, None);
    assert_eq!(decide(&p, "/private").auth, gated());
    let p = compile(&both(
        &["match = { path = { prefix = \"/public\" } }\nthen = [{ site = \"a\" }]"],
        &[&format!("then = [{GATE}]")],
    ))
    .unwrap();
    assert_eq!(decide(&p, "/public/x").auth, gated());
}

/// The action adds no trace line and does not change the `decision:` line.
#[test]
fn explain_trace_is_unchanged_in_shape() {
    let p = compile(&both(
        &[
            "match = { path = \"/nope\" }\nthen = [{ deny = 403 }]",
            &format!("then = [{GATE}]"),
        ],
        &[&format!("then = [{GATE}]")],
    ))
    .unwrap();
    let host = Host::parse("a.example.test").unwrap();
    let path = NormalizedPath::parse("/account").unwrap();
    let headers = HeaderMap::new();
    let facts = RequestFacts {
        method: &Method::GET,
        host: &host,
        path: &path,
        query: None,
        headers: &headers,
        peer_ip: "192.0.2.1".parse().unwrap(),
    };
    let (d, trace) = p.explain("https", &facts, &NoCounters);
    assert_eq!(d.auth, gated());
    assert_eq!(
        trace,
        [
            "listener https rule 1: no match",
            "listener https rule 2: matched",
            "site a rule 1: matched",
            "decision: proxy site=a upstream=app",
        ]
    );
}

/// A gate rule reached through a `rate` matcher is not a rate limit: the decision names
/// no limit, so the access log line of the gate's answer has no `limited`.
/// A `deny` behind the same matcher still is one.
#[test]
fn a_rate_matched_gate_is_not_a_limit() {
    const TABLE: &str = "[stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\nsize = 1000\nexpire = \"2m\"\n";
    const RATE: &str =
        r#"match = { rate = { table = "per_ip", counter = "http_req_rate", above = 3 } }"#;
    let src = |then: &str| {
        format!(
            "{}\n{TABLE}",
            both(
                &[
                    "then = [{ track = \"per_ip\" }]",
                    &format!("{RATE}\nthen = [{then}]")
                ],
                &[]
            )
        )
    };
    let p = compile(&src(GATE)).unwrap();
    // The stored 3 plus this request's own pending track is over 3.
    let d = decide_with(&p, &get("/account"), &Fixed(3));
    assert_eq!((d.outcome, d.auth), (to_app(), gated()));
    assert_eq!(d.limited, None);
    // At the limit the rule does not match: no mark.
    let d = decide_with(&p, &get("/account"), &Fixed(2));
    assert_eq!((d.outcome, d.auth), (to_app(), None));

    let p = compile(&src(&format!("{GATE}, {{ deny = 429 }}"))).unwrap();
    let d = decide_with(&p, &get("/account"), &Fixed(3));
    assert_eq!(d.auth, None);
    let l = d.limited.expect("a deny behind a rate matcher is a limit");
    assert_eq!(
        (l.table.as_str(), l.counter_label.as_str()),
        ("per_ip", "http_req_rate")
    );
}

/// `Policy::forward_auths` has one entry per `forward_auth` action, labelled as the
/// compiler labels the rule, listeners before sites and rules in order. Regression caught:
/// `validate -v` leaving a gate out, or naming the wrong rule for it.
#[test]
fn forward_auths_lists_every_action_with_its_rule_label() {
    // None in the config: nothing listed.
    let p = compile(&both(&["then = [{ deny = 403 }]"], &[])).unwrap();
    assert!(p.forward_auths().is_empty());

    let p = compile(&both(
        &[
            "match = { path = \"/x\" }\nthen = [{ set_header = { name = \"X-A\", value = \"1\" } }]",
            &format!("then = [{GATE}]"),
        ],
        &[
            &format!("match = {{ path = \"/a\" }}\nthen = [{OTHER}]"),
            // Twice in one rule: two actions, two entries.
            &format!("match = {{ path = \"/b\" }}\nthen = [{GATE}, {GATE}]"),
        ],
    ))
    .unwrap();
    let got: Vec<(String, String)> = p
        .forward_auths()
        .into_iter()
        .map(|(label, fa)| (label, fa.uri.to_string()))
        .collect();
    let want = [
        ("listener \"https\" rule 2", "/verify"),
        ("site \"a\" rule 1", "/other"),
        ("site \"a\" rule 2", "/verify"),
        ("site \"a\" rule 2", "/verify"),
    ]
    .map(|(l, u)| (l.to_owned(), u.to_owned()));
    assert_eq!(got, want);
    // The entry is the compiled action itself, the one a decision carries.
    let d = decide(&p, "/account");
    let Some(AuthPlan::Gate(marked)) = d.auth else {
        panic!("not gated");
    };
    assert!(Arc::ptr_eq(&marked, &p.forward_auths()[0].1));
}

/// M2 of the Task 5 review: several listeners, a site no listener uses, and one gate held
/// by a listener rule and by a site rule. Listeners come first, by name, then sites by
/// name, whatever order the config declares them in.
#[test]
fn forward_auths_orders_listeners_then_sites_by_name() {
    let listener = |name: &str, port: u16, rules: &str| {
        format!(
            "[[listeners]]\nname = \"{name}\"\nbind = [\"0.0.0.0:{port}\"]\n\
             default_site = \"a\"\n{rules}\n"
        )
    };
    let src = format!(
        "{BASE}\n[sites.unused]\nupstream = \"app\"\n\
         [[sites.unused.rules]]\nthen = [{OTHER}]\n\
         [[sites.a.rules]]\nmatch = {{ path = \"/a\" }}\nthen = [{GATE}]\n{}{}{}",
        listener(
            "zeta",
            8443,
            &format!("[[listeners.rules]]\nthen = [{GATE}]")
        ),
        listener("alpha", 8080, ""),
        listener(
            "mid",
            8081,
            &format!(
                "[[listeners.rules]]\nmatch = {{ path = \"/x\" }}\nthen = [{{ deny = 403 }}]\n\
                 [[listeners.rules]]\nmatch = {{ path = \"/y\" }}\nthen = [{OTHER}]"
            )
        ),
    );
    let p = compile(&src).unwrap_or_else(|e| panic!("{e:?}"));
    let all = p.forward_auths();
    let got: Vec<(&str, String)> = all
        .iter()
        .map(|(label, fa)| (label.as_str(), fa.uri.to_string()))
        .collect();
    assert_eq!(
        got,
        [
            ("listener \"mid\" rule 2", "/other".to_owned()),
            ("listener \"zeta\" rule 1", "/verify".to_owned()),
            ("site \"a\" rule 1", "/verify".to_owned()),
            ("site \"unused\" rule 1", "/other".to_owned()),
        ]
    );
    // The gate a listener rule and a site rule both hold is listed for each, and the two
    // are equal, so a request that meets both is gated once, not refused.
    assert_eq!(all[1].1, all[2].1);
}

/// `explain_with_rate_rules` names the rules the walk reached whose match holds a `rate`
/// matcher at any depth, as the trace labels them, once each and in walk order.
#[test]
fn explain_names_the_rate_rules_the_walk_reached() {
    const RATE: &str = "rate = { table = \"per_ip\", counter = \"http_req_rate\", above = 1 }";
    let table = "[stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
                 size = 1000\nexpire = \"2m\"\n";
    let src = format!(
        "{}\n{table}",
        both(
            &[
                &format!(
                    "match = {{ not = {{ {RATE} }} }}\nthen = [{{ set_var = {{ name = \"v\", value = \"1\" }} }}]"
                ),
                "match = { path = \"/nope\" }\nthen = [{ deny = 403 }]",
                &format!(
                    "match = {{ any = [{{ path = \"/stop\" }}, {{ {RATE} }}] }}\nthen = [{{ deny = 429 }}]"
                ),
                &format!("match = {{ {RATE} }}\nthen = [{{ deny = 429 }}]"),
            ],
            &[&format!(
                "match = {{ all = [{{ {RATE} }}] }}\nthen = [{{ deny = 429 }}]"
            )],
        )
    );
    let p = compile(&src).unwrap_or_else(|e| panic!("{e:?}"));
    let host = Host::parse("a.example.test").unwrap();
    let headers = HeaderMap::new();
    let rules = |path: &str| {
        let path = NormalizedPath::parse(path).unwrap();
        let facts = RequestFacts {
            method: &Method::GET,
            host: &host,
            path: &path,
            query: None,
            headers: &headers,
            peer_ip: "192.0.2.1".parse().unwrap(),
        };
        let (d, trace, rates) = p.explain_with_rate_rules("https", &facts, &NoCounters);
        // The plain form is the same walk.
        let (d2, trace2) = p.explain("https", &facts, &NoCounters);
        assert_eq!((&d.outcome, &trace), (&d2.outcome, &trace2));
        // Evaluation alone collects nothing and decides the same.
        assert_eq!(p.evaluate("https", &facts, &NoCounters).outcome, d.outcome);
        rates
    };
    // Every rule is reached: the four with a rate matcher, in walk order.
    assert_eq!(
        rules("/account"),
        [
            "listener https rule 1",
            "listener https rule 3",
            "listener https rule 4",
            "site a rule 1"
        ]
    );
    // Rule 3 answers `/stop`: the rules after it are not reached, and it is still named.
    assert_eq!(
        rules("/stop"),
        ["listener https rule 1", "listener https rule 3"]
    );
}

/// The messages of a load that must fail.
fn refusals(src: &str) -> Vec<String> {
    match compile(src) {
        Ok(_) => panic!("the config loaded:\n{src}"),
        Err(ds) => ds.into_iter().map(|d| d.message).collect(),
    }
}

const GATE_ON_AUTH: &str =
    "[[listeners.rules]]\nthen = [{ forward_auth = { upstream = \"auth\", uri = \"/verify\" } }]";

/// [S] Regression caught: an upstream that serves both application requests and
/// `forward_auth` loads. Its idle application connections then hold every slot of its
/// connection cap, a question must open a connection of its own and finds none, and
/// every gated request is refused: nobody can log in.
#[test]
fn an_auth_upstream_that_is_a_site_upstream_is_refused() {
    let src = format!(
        "[upstreams.auth]\nservers = [\"127.0.0.1:2\"]\n[sites.a]\nupstream = \"auth\"\n\
         [[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\ndefault_site = \"a\"\n\
         {GATE_ON_AUTH}\n"
    );
    assert_eq!(
        refusals(&src),
        [
            "upstream \"auth\": listener \"https\" rule 1 uses it for forward_auth and site \"a\" \
             sends application requests to it: a forward_auth upstream serves nothing else. \
             Declare a second [upstreams.<name>] with the same servers and name it in one of \
             the two places"
        ]
    );
}

/// [S] Regression caught: the same, when the application use is a `proxy` action, before
/// or after the gate rule.
#[test]
fn an_auth_upstream_that_is_proxied_to_is_refused() {
    let site_rule = format!(
        "{BASE}\n[[sites.a.rules]]\nmatch = {{ path = \"/x\" }}\nthen = [{{ proxy = \"auth\" }}]\n\
         [[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\ndefault_site = \"a\"\n\
         {GATE_ON_AUTH}\n"
    );
    assert_eq!(
        refusals(&site_rule),
        [
            "upstream \"auth\": listener \"https\" rule 1 uses it for forward_auth and site \"a\" \
             rule 1 sends application requests to it: a forward_auth upstream serves nothing \
             else. Declare a second [upstreams.<name>] with the same servers and name it in \
             one of the two places"
        ]
    );
    // Both in one site's rules, the gate first.
    let both = format!(
        "{BASE}\n[[sites.a.rules]]\nmatch = {{ path = {{ prefix = \"/x\" }} }}\n\
         then = [{{ forward_auth = {{ upstream = \"auth\", uri = \"/verify\" }} }}]\n\
         [[sites.a.rules]]\nmatch = {{ path = \"/y\" }}\nthen = [{{ proxy = \"auth\" }}]\n\
         [[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\ndefault_site = \"a\"\n"
    );
    let got = refusals(&both);
    assert_eq!(got.len(), 1, "{got:?}");
    assert!(
        got[0].starts_with(
            "upstream \"auth\": site \"a\" rule 1 uses it for forward_auth and site \"a\" rule 2 \
             sends application requests to it: "
        ),
        "{got:?}"
    );
}

/// Regression caught: the rule refuses what it must allow: several `forward_auth`
/// actions on one auth upstream, and a second upstream with the auth upstream's servers
/// that serves the site.
#[test]
fn auth_upstreams_may_be_shared_by_gates_and_twinned() {
    let two_gates = listener(&format!(
        "{GATE_ON_AUTH}\n[[listeners.rules]]\nmatch = {{ path = \"/x\" }}\n\
         then = [{{ forward_auth = {{ upstream = \"auth\", uri = \"/other\" }} }}]"
    ));
    compile(&two_gates).unwrap_or_else(|d| panic!("{d:?}"));
    let twin = format!(
        "[upstreams.app]\nservers = [\"127.0.0.1:2\"]\nmax_connections = 1\n\
         [upstreams.auth]\nservers = [\"127.0.0.1:2\"]\nmax_connections = 1\n\
         [sites.a]\nupstream = \"app\"\n\
         [[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\ndefault_site = \"a\"\n\
         {GATE_ON_AUTH}\n"
    );
    compile(&twin).unwrap_or_else(|d| panic!("{d:?}"));
}

/// `both(..)` with `extra` under `[upstreams.auth]`.
fn with_auth_keys(src: &str, extra: &str) -> String {
    let head = "[upstreams.auth]\nservers = [\"127.0.0.1:2\"]\n";
    assert!(src.contains(head), "{src}");
    src.replace(head, &format!("{head}{extra}\n"))
}

/// The gate with `timeout`.
fn timed(timeout: &str) -> String {
    format!(
        "then = [{{ forward_auth = {{ upstream = \"auth\", uri = \"/verify\", \
         timeout = \"{timeout}\" }} }}]"
    )
}

fn connect_of(src: &str, name: &str) -> Option<Duration> {
    let p = compile(src).unwrap_or_else(|e| panic!("{e:?}"));
    p.upstreams()[name].connect_timeout.map(|d| d.0)
}

/// Regression caught: an auth upstream keeps a `connect_timeout` that is not below the
/// question's own deadline (3s against 2s by default). The dial of a server that drops
/// connects is then abandoned before it fails, so the server is never marked down.
#[test]
fn an_auth_upstream_gets_a_connect_timeout_below_its_gates() {
    let ms = |n| Some(Duration::from_millis(n));
    let gate = format!("then = [{GATE}]");
    // 3/4 of the default 2s; never over 3s; 3/4 of the shortest of the gates that name it.
    assert_eq!(connect_of(&both(&[&gate], &[]), "auth"), ms(1500));
    assert_eq!(connect_of(&both(&[&timed("30s")], &[]), "auth"), ms(3000));
    assert_eq!(connect_of(&both(&[&timed("100ms")], &[]), "auth"), ms(75));
    let two = both(
        &[&format!("match = {{ path = \"/a\" }}\n{}", timed("10s"))],
        &[&format!("match = {{ path = \"/b\" }}\n{}", timed("1s"))],
    );
    assert_eq!(connect_of(&two, "auth"), ms(750));
    // The upstream's own `timeout` bounds the question too.
    let short = with_auth_keys(&both(&[&gate], &[]), "timeout = \"1s\"");
    assert_eq!(connect_of(&short, "auth"), ms(750));
    // A set value below the deadline stays.
    let set = with_auth_keys(&both(&[&gate], &[]), "connect_timeout = \"1999ms\"");
    assert_eq!(connect_of(&set, "auth"), ms(1999));
    // Other upstreams are as written.
    assert_eq!(connect_of(&both(&[&gate], &[]), "app"), None);
    assert_eq!(connect_of(&both(&[], &[]), "auth"), None);
}

#[test]
fn a_connect_timeout_not_below_the_gates_timeout_is_refused() {
    let gate = format!("then = [{GATE}]");
    let two = [
        format!("match = {{ path = \"/a\" }}\n{}", timed("10s")),
        format!("match = {{ path = \"/b\" }}\n{}", timed("1s")),
    ];
    let refused = |src: String, parts: &[&str]| {
        let errors = compile(&src).expect_err(&src);
        assert_eq!(errors.len(), 1, "{errors:?}");
        let message = errors[0].to_string();
        for part in parts {
            assert!(message.contains(part), "{part}: {message}");
        }
    };
    refused(
        with_auth_keys(&both(&[&gate], &[]), "connect_timeout = \"2s\""),
        &[
            "upstream \"auth\"",
            "connect_timeout 2s",
            "forward_auth timeout 2s",
            "listener \"https\" rule 1",
            "below",
        ],
    );
    refused(
        with_auth_keys(&both(&[&two[0], &two[1]], &[]), "connect_timeout = \"3s\""),
        &["connect_timeout 3s", "forward_auth timeout 1s", "rule 2"],
    );
    refused(
        with_auth_keys(
            &both(&[&gate], &[]),
            "timeout = \"1s\"\nconnect_timeout = \"1500ms\"",
        ),
        &["connect_timeout 1500ms", "the upstream's timeout 1s"],
    );
}

/// Regression caught: an auth upstream keeps the adaptive limit, which never gets a
/// latency sample from it (every question dials) and so can only cut: a short burst of
/// 503s from the auth service leaves one client one request at a time.
#[test]
fn an_auth_upstream_has_no_adaptive_limit_unless_asked_for() {
    let gate = format!("then = [{GATE}]");
    let adaptive = |src: &str, name: &str| {
        let p = compile(src).unwrap_or_else(|e| panic!("{e:?}"));
        p.upstreams()[name].adaptive_limit
    };
    let gated = both(&[&gate], &[]);
    assert_eq!(adaptive(&gated, "auth"), Some(false));
    for set in [true, false] {
        let src = with_auth_keys(&gated, &format!("adaptive_limit = {set}"));
        assert_eq!(adaptive(&src, "auth"), Some(set));
    }
    // Upstreams of other kinds are as written.
    assert_eq!(adaptive(&gated, "app"), None);
    assert_eq!(adaptive(&both(&[], &[]), "auth"), None);
}
