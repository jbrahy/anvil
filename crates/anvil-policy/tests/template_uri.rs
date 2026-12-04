//! The `{uri}` placeholder: the raw request path, plus `?` and the raw query when the
//! request target had a `?`. It gets every Location safety rule `{path}` and `{query}` get.

use anvil_config::{DataSet, Diagnostic, LoadedConfig, parse_str};
use anvil_policy::{
    EvalState, Host, NoCounters, NormalizedPath, Outcome, Policy, RequestFacts, Template,
};
use http::{HeaderMap, Method};
use proptest::prelude::*;
use std::path::{Path, PathBuf};

fn compile(src: &str) -> Result<Policy, Vec<Diagnostic>> {
    let loaded = LoadedConfig {
        config: parse_str(src, Path::new("t.toml")).unwrap(),
        config_path: PathBuf::from("t.toml"),
        data: DataSet::default(),
    };
    Policy::compile(&loaded)
}

fn listener(rules: &str) -> String {
    format!("[[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\n{rules}\n")
}

fn redirect_src(location: &str) -> String {
    listener(&format!(
        "[[listeners.rules]]\nthen = [{{ redirect = {{ status = 302, location = {location:?} }} }}]"
    ))
}

fn response_src(name: &str, value: &str) -> String {
    listener(&format!(
        "response = [{{ set_header = {{ name = {name:?}, value = {value:?} }} }}]"
    ))
}

/// The one compile error for `src`, which must mention every needle.
fn refused(src: &str, needles: &[&str]) {
    let e = compile(src).expect_err("expected a compile error");
    assert_eq!(e.len(), 1, "{e:?}");
    for n in needles {
        assert!(e[0].message.contains(n), "{:?} lacks {n:?}", e[0].message);
    }
}

/// Splits a request target the way the HTTP/1 and HTTP/2 front ends do: at the first `?`,
/// so `/a?` has the query `Some("")` and `/a` has `None`.
fn split(target: &str) -> (NormalizedPath, Option<&str>) {
    let (path, query) = match target.split_once('?') {
        Some((p, q)) => (p, Some(q)),
        None => (target, None),
    };
    (NormalizedPath::parse(path).unwrap(), query)
}

/// `tpl` rendered for `target` on `host`: as a plain value, then as a Location.
fn render(tpl: &str, host: &str, target: &str) -> (String, String) {
    let host = Host::parse(host).unwrap();
    let (path, query) = split(target);
    let headers = HeaderMap::new();
    let facts = RequestFacts {
        method: &Method::GET,
        host: &host,
        path: &path,
        query,
        headers: &headers,
        peer_ip: "192.0.2.9".parse().unwrap(),
    };
    let state = EvalState {
        client_ip: facts.peer_ip,
        vars: Default::default(),
    };
    let t = Template::parse(tpl).unwrap();
    (t.render(&facts, &state), t.render_location(&facts, &state))
}

/// The Location a compiled policy redirecting to `location` answers for `target`.
fn redirected(location: &str, host: &str, target: &str) -> String {
    let p = compile(&redirect_src(location)).unwrap_or_else(|e| panic!("{e:?}"));
    let host = Host::parse(host).unwrap();
    let (path, query) = split(target);
    let headers = HeaderMap::new();
    let facts = RequestFacts {
        method: &Method::GET,
        host: &host,
        path: &path,
        query,
        headers: &headers,
        peer_ip: "192.0.2.9".parse().unwrap(),
    };
    match p.evaluate("https", &facts, &NoCounters).outcome {
        Outcome::Redirect { location, .. } => location,
        other => panic!("unexpected {other}"),
    }
}

#[test]
fn uri_is_the_raw_path_and_query_as_received() {
    for (target, want) in [
        ("/a/b", "/a/b"),
        ("/a?x=1", "/a?x=1"),
        // An empty query keeps its `?`, as HAProxy's `%[url]` does.
        ("/a?", "/a?"),
        ("/", "/"),
        ("/?", "/?"),
        // Raw, not decoded or normalized.
        ("/a//b;x/%7Ec?y=%20&z", "/a//b;x/%7Ec?y=%20&z"),
        // Only the first `?` splits; the rest is query.
        ("/a?b?c", "/a?b?c"),
    ] {
        let (plain, loc) = render("{uri}", "a.example", target);
        assert_eq!(plain, want, "{target}");
        assert_eq!(loc, want, "{target} as a location");
    }
}

#[test]
fn doubled_braces_keep_uri_literal() {
    let (plain, _) = render("{{uri}}", "a.example", "/p?q");
    assert_eq!(plain, "{uri}");
    assert!(Template::parse("{URI}").is_err());
}

#[test]
fn https_redirect_with_host_and_uri() {
    assert_eq!(
        redirected("https://{host}{uri}", "Example.COM:8080", "/p?q=1"),
        "https://example.com/p?q=1"
    );
    assert_eq!(
        redirected("https://{host}{uri}", "example.com", "/p?"),
        "https://example.com/p?"
    );
    assert_eq!(
        redirected("https://{host}{uri}", "example.com", "/p"),
        "https://example.com/p"
    );
    // A path that starts with slashes stays a path after a literal authority.
    assert_eq!(
        redirected("https://{host}{uri}", "example.com", "//evil.example/x?y"),
        "https://example.com//evil.example/x?y"
    );
    assert_eq!(
        redirected("https://www.example.com{uri}", "example.com", "/p?q=1"),
        "https://www.example.com/p?q=1"
    );
}

/// `NormalizedPath::parse`, the only way to build a `RequestFacts` path, refuses a path
/// that does not start with `/`, so `{uri}` always starts with the path's own `/`. That
/// the front ends refuse absolute-form and authority-form targets with a 400 is proved
/// elsewhere (`anvil-message` and `crates/anvil/tests/proxy_e2e.rs`), not here.
#[test]
fn normalized_path_refuses_a_path_without_a_leading_slash() {
    for target in [
        "http://evil.example/p",
        "https://evil.example",
        "//evil.example/p",
        "evil.example:443",
        "evil.example",
        "*",
        "",
    ] {
        let path = target.split_once('?').map_or(target, |(p, _)| p);
        let parsed = NormalizedPath::parse(path);
        if target.starts_with("//") {
            // Origin-form with an empty first segment: a path, handled by the slash
            // collapse below.
            assert!(parsed.is_ok(), "{target}");
        } else {
            assert!(parsed.is_err(), "{target}");
        }
    }
}

/// Regression guard: `location = "{uri}"` with the path `//evil.example/x` must not be a
/// protocol-relative redirect to `evil.example`. The slash collapse that `{path}` gets
/// applies to `{uri}` too, in a redirect and in a response Location.
#[test]
fn uri_at_the_start_of_a_location_never_names_a_host() {
    for (tpl, target, want) in [
        ("{uri}", "//evil.example/x", "/evil.example/x"),
        ("{uri}", "///evil.example", "/evil.example"),
        ("{uri}", "//evil.example/x?y=1", "/evil.example/x?y=1"),
        ("{uri}", "//evil.example?", "/evil.example?"),
        ("{uri}/", "//evil.example", "/evil.example/"),
        ("/{uri}", "/evil.example/x", "/evil.example/x"),
        ("/{uri}", "//evil.example/x", "/evil.example/x"),
        ("https:{uri}", "//evil.example/x?q", "/evil.example/x?q"),
        ("https:{uri}", "/evil.example/x", "/evil.example/x"),
        ("https://{uri}", "/evil.example/x", "/evil.example/x"),
        // The query cannot start an authority: it always follows a `?`.
        ("{uri}", "/?//evil.example", "/?//evil.example"),
        ("{uri}", "/a?//evil.example", "/a?//evil.example"),
        // Nothing to collapse.
        ("{uri}", "/a//b?c", "/a//b?c"),
    ] {
        assert_eq!(
            redirected(tpl, "a.example", target),
            want,
            "{tpl} with {target}"
        );
        let (_, loc) = render(tpl, "a.example", target);
        assert_eq!(loc, want, "{tpl} with {target} as a response Location");
    }
}

/// `{uri}` carries its own `?`, so `{query}` checks treat it as `{path}`: it is no `?`
/// for a `{query}` that follows it, and anything allowed with `{path}` is allowed with it.
#[test]
fn uri_in_a_location_passes_the_query_check_as_path_does() {
    let want = "uses {query} before a literal '?'";
    let hint = "or {uri}, which already carries the query";
    for loc in ["{uri}{query}", "{query}{uri}", "https://{host}{uri}{query}"] {
        refused(&redirect_src(loc), &[want, hint, "location"]);
        for name in ["Location", "content-location"] {
            refused(&response_src(name, loc), &[want, hint, name]);
        }
    }
    for loc in [
        "{uri}",
        "https://{host}{uri}",
        "https://www.example.com{uri}",
        "/new{uri}",
        "{uri}?{query}",
        "{uri}/",
    ] {
        assert!(compile(&redirect_src(loc)).is_ok(), "{loc}");
        for name in ["Location", "content-location"] {
            assert!(compile(&response_src(name, loc)).is_ok(), "{name}: {loc}");
        }
    }
    // Other headers and request headers may carry it anywhere.
    assert!(compile(&response_src("X-U", "{uri}")).is_ok());
    let req = listener(
        "[[listeners.rules]]\nthen = [{ set_header = { name = \"x-orig\", value = \"{uri}\" } }, { set_var = { name = \"u\", value = \"{uri}\" } }, { respond = { status = 200 } }]",
    );
    assert!(compile(&req).is_ok());
}

#[test]
fn templated_refresh_with_uri_refused() {
    for v in ["0; url={uri}", "5;url=https://www.example.com{uri}"] {
        refused(&response_src("Refresh", v), &["Refresh", "placeholder"]);
    }
}

/// A var set from `{uri}` reads the raw path, as one set from `{path}` does, and gets the
/// same `validate` warning, naming `{uri}`.
#[test]
fn path_var_warning_covers_uri() {
    let src = r#"
[[listeners]]
name = "http"
bind = ["0.0.0.0:80"]
[[listeners.rules]]
then = [{ set_var = { name = "u", value = "{uri}" } }]
[[listeners.rules]]
match = { var = { name = "u", equals = "/admin" } }
then = [{ deny = 403 }]

[stick_tables.by_uri]
key = { var = "u" }
store = ["http_req_rate(10s)"]
size = 100
expire = "1m"
"#;
    let config = parse_str(src, Path::new("t.toml")).unwrap();
    assert_eq!(
        anvil_policy::path_var_warnings(&config),
        [
            "listener \"http\" rule 2: var \"u\" is set from {uri}, the raw request path \
             (`/admin;x`, `/%61dmin` and `//admin` are not `/admin`); use a path matcher for \
             access control"
                .to_string(),
            "stick table \"by_uri\": its key, var \"u\", is set from {uri}, the raw request \
             path, so each spelling of a path (`/admin;x`, `/%61dmin`, `//admin`) gets its own \
             counter; key the table on src_ip or a header"
                .to_string(),
        ]
    );
}

/// True when a browser could read `loc` as naming an authority: two or more `/` or `\`
/// (with tabs or spaces among them) at the start, or one or more right after a `scheme:`
/// (a browser on a page of another scheme reads even `https:/x` as the host `x`).
fn names_an_authority(loc: &str) -> bool {
    let slashes = |s: &str| {
        s.chars()
            .take_while(|c| matches!(c, '/' | '\\' | '\t' | ' '))
            .filter(|c| matches!(c, '/' | '\\'))
            .count()
    };
    let scheme = loc.split_once(':').filter(|(scheme, _)| {
        scheme.starts_with(|c: char| c.is_ascii_alphabetic())
            && scheme
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
    });
    match scheme {
        Some((_, rest)) => slashes(rest) >= 1,
        None => slashes(loc) >= 2,
    }
}

/// The proptest's oracle is not vacuous: it flags what a browser reads as a host.
#[test]
fn names_an_authority_flags_hosts_and_passes_paths() {
    for loc in [
        "//evil.example/x",
        "/\\evil.example",
        "\\\\evil.example",
        "/ /evil.example",
        "https://evil.example",
        "https:/evil.example",
        "HTTP:\\evil.example",
    ] {
        assert!(names_an_authority(loc), "{loc}");
    }
    for loc in [
        "/evil.example/x",
        "/a//b",
        "/a:b//c",
        "/?//x",
        "https:evil",
        "/",
    ] {
        assert!(!names_an_authority(loc), "{loc}");
    }
}

proptest! {
    /// For any path a request can carry and any query, `{uri}` is the target exactly; a
    /// Location that starts with it, or follows a literal `/` or a literal scheme, never
    /// names an authority; and one after a literal authority keeps that authority.
    #[test]
    fn uri_location_is_always_a_path_or_under_the_literal_host(
        path in "/[/a-zA-Z0-9.:@%;=_~-]{0,24}",
        query in proptest::option::of("[/a-zA-Z0-9.:@%?=&_~-]{0,16}"),
    ) {
        prop_assume!(NormalizedPath::parse(&path).is_ok());
        let target = match &query {
            Some(q) => format!("{path}?{q}"),
            None => path.clone(),
        };
        let (plain, loc) = render("{uri}", "a.example", &target);
        prop_assert_eq!(&plain, &target);
        prop_assert!(loc.starts_with('/'), "{loc}");
        prop_assert!(!loc.starts_with("//"), "{loc}");
        for tpl in ["{uri}", "/{uri}", "https:{uri}", "https://{uri}"] {
            let (_, loc) = render(tpl, "a.example", &target);
            prop_assert!(!names_an_authority(&loc), "{tpl} with {target}: {loc}");
        }
        let (_, loc) = render("https://{host}{uri}", "a.example", &target);
        prop_assert!(loc.starts_with("https://a.example/"), "{loc}");
    }
}
