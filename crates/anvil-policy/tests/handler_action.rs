//! The `handler` action: the policy knows only the name, validates it against the names
//! the runtime will register, and decides without running anything.

use anvil_config::LoadedConfig;
use anvil_policy::{
    Decision, Host, NoCounters, NormalizedPath, Outcome, Policy, RequestFacts, ResponseOp,
    cert_names,
};
use http::{HeaderMap, Method};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};

const SITE_RULE: &str = r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.s]
upstream = "up"
response = [{ set_header = { name = "x-site", value = "v" } }]
[[sites.s.rules]]
match = { path = { prefix = "/h" } }
then = [{ handler = "echo" }]
[[listeners]]
name = "l"
bind = ["127.0.0.1:0"]
[[listeners.rules]]
match = { host = "a.test" }
then = [{ site = "s" }]
"#;

const LISTENER_RULE: &str = r#"
[[listeners]]
name = "l"
bind = ["127.0.0.1:0"]
[[listeners.rules]]
then = [{ handler = "echo" }]
"#;

fn loaded(src: &str) -> LoadedConfig {
    LoadedConfig {
        config: anvil_config::parse_str(src, Path::new("t.toml")).unwrap(),
        config_path: PathBuf::from("t.toml"),
        data: Default::default(),
    }
}

fn names(names: &[&str]) -> BTreeSet<String> {
    names.iter().map(|n| (*n).to_owned()).collect()
}

fn compile(src: &str, known: &[&str]) -> Result<Policy, String> {
    Policy::compile_with_handlers(&loaded(src), &names(known)).map_err(|d| {
        d.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    })
}

fn explain(policy: &Policy, path: &str) -> (Decision, Vec<String>) {
    let host = Host::parse("a.test").unwrap();
    let path = NormalizedPath::parse(path).unwrap();
    let headers = HeaderMap::new();
    let facts = RequestFacts {
        method: &Method::GET,
        host: &host,
        path: &path,
        query: None,
        headers: &headers,
        peer_ip: "203.0.113.9".parse().unwrap(),
    };
    policy.explain("l", &facts, &NoCounters)
}

/// Regression: a config naming a handler nothing registers compiles, and the request
/// fails at run time instead.
#[test]
fn handler_action_validated_against_registered_names() {
    for src in [SITE_RULE, LISTENER_RULE] {
        for known in [&[][..], &["Echo", "other"]] {
            let err = compile(src, known).unwrap_err();
            assert!(err.contains("unknown handler \"echo\""), "{err}");
        }
        // The plain compile knows no handler at all.
        let err = Policy::compile(&loaded(src)).unwrap_err();
        assert!(err[0].to_string().contains("unknown handler"), "{err:?}");
        let policy = compile(src, &["echo"]).unwrap();
        assert_eq!(policy.handler_names(), &names(&["echo"]));
    }
}

/// Regression: the handler action forwards to the site's upstream, or the decision loses
/// the response header ops a handler's answer gets (all of them, not only `always`).
#[test]
fn handler_action_decides_the_handler_outcome() {
    let policy = compile(SITE_RULE, &["echo", "unused"]).unwrap();
    assert_eq!(policy.handler_names(), &names(&["echo"]));
    let (d, trace) = explain(&policy, "/h/x");
    assert_eq!(
        d.outcome,
        Outcome::Handler {
            name: "echo".into()
        }
    );
    assert!(
        matches!(&d.response_ops[..], [ResponseOp::Set { always: false, .. }]),
        "{:?}",
        d.response_ops
    );
    assert_eq!(trace.last().unwrap(), "decision: handler echo");
    let (d, _) = explain(&policy, "/other");
    assert!(matches!(d.outcome, Outcome::Proxy { .. }), "{}", d.outcome);

    let policy = compile(LISTENER_RULE, &["echo"]).unwrap();
    let (d, _) = explain(&policy, "/");
    assert_eq!(d.outcome.to_string(), "handler echo");
}

/// Regression: `handler` is not terminal, so a later action in the rule or a later
/// unreachable rule is accepted.
#[test]
fn handler_is_terminal() {
    let after = LISTENER_RULE.replace(
        "{ handler = \"echo\" }",
        "{ handler = \"echo\" }, { deny = 403 }",
    );
    let err = compile(&after, &["echo"]).unwrap_err();
    assert!(err.contains("follows terminal action"), "{err}");
    let shadowed = format!("{LISTENER_RULE}[[listeners.rules]]\nthen = [{{ deny = 403 }}]\n");
    let err = compile(&shadowed, &["echo"]).unwrap_err();
    assert!(err.contains("unreachable"), "{err}");
}

/// Regression: a host served only by a handler gets no certificate.
#[test]
fn a_handled_host_needs_a_certificate() {
    let src = r#"
[acme]
email = "ops@example.com"
store = "/var/lib/anvil"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"
[[listeners.rules]]
match = { host = "example.com" }
then = [{ handler = "echo" }]
"#;
    let policy = compile(src, &["echo"]).unwrap();
    let names: Vec<String> = cert_names(&policy)
        .certs
        .into_iter()
        .flat_map(|c| c.names)
        .collect();
    assert_eq!(names, ["example.com"]);
}
