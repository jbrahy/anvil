//! `servers` entries: the bare and table forms, `dns_ttl` clamping and the rules every
//! server naming one host must follow.

use anvil_config::schema::{ServerAddr, Upstream, dns_hosts, dns_problems};
use std::collections::BTreeMap;
use std::path::Path;
use std::time::Duration;

fn parse(toml: &str) -> Result<BTreeMap<String, Upstream>, String> {
    let src = format!("{toml}\n[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\n");
    anvil_config::parse_str(&src, Path::new("t.toml"))
        .map(|c| c.upstreams)
        .map_err(|d| d.message)
}

fn upstreams(toml: &str) -> BTreeMap<String, Upstream> {
    parse(toml).unwrap()
}

fn one(servers: &str) -> Upstream {
    let mut u = upstreams(&format!("[upstreams.a]\nservers = [{servers}]"));
    u.remove("a").unwrap()
}

fn secs(n: u64) -> Duration {
    Duration::from_secs(n)
}

#[test]
fn server_spec_accepts_bare_string_and_table_form() {
    let u = one(
        r#""10.0.0.1:80", "api.test:81", { addr = "[::1]:82" }, { addr = "b.test:83", dns_ttl = "30s" }"#,
    );
    let addrs: Vec<&str> = u.servers.iter().map(|s| s.addr.as_str()).collect();
    assert_eq!(
        addrs,
        ["10.0.0.1:80", "api.test:81", "[::1]:82", "b.test:83"]
    );
    let ttls: Vec<Option<Duration>> = u.servers.iter().map(|s| s.dns_ttl).collect();
    assert_eq!(ttls, [None, None, None, Some(secs(30))]);
    assert!(matches!(u.servers[0].addr, ServerAddr::Literal(_)));
    assert!(matches!(u.servers[1].addr, ServerAddr::Hostname(_)));
    assert!(matches!(u.servers[2].addr, ServerAddr::Literal(_)));
    assert!(matches!(u.servers[3].addr, ServerAddr::Hostname(_)));
    assert_eq!(u.servers[3].addr.host_port(), Some(("b.test", 83)));
}

/// Regression caught: a table form that ignores unknown keys, so a misspelled `dns_ttl`
/// silently disables re-resolution.
#[test]
fn server_table_rejects_unknown_missing_and_bad_fields() {
    for (bad, says) in [
        (r#"{ addr = "a.test:80", dnsttl = "30s" }"#, "dnsttl"),
        (r#"{ dns_ttl = "30s" }"#, "addr"),
        (r#"{ addr = "a.test:80", dns_ttl = "30" }"#, "unit"),
        (r#"{ addr = "a.test:80", dns_ttl = "soon" }"#, "digits"),
        (r#"{ addr = "a.test:80", dns_ttl = 30 }"#, "string"),
        ("80", "server"),
    ] {
        let err = parse(&format!("[upstreams.a]\nservers = [{bad}]")).unwrap_err();
        assert!(err.contains(says), "{bad}: {err}");
    }
}

#[test]
fn dns_ttl_clamped_to_bounds() {
    for (written, effective) in [
        ("1ms", 5),
        ("0s", 5),
        ("4999ms", 5),
        ("5s", 5),
        ("90s", 90),
        ("1h", 3600),
        ("3601s", 3600),
        ("30d", 3600),
        ("99999999999999999999999d", 3600),
    ] {
        let u = one(&format!(
            r#"{{ addr = "a.test:80", dns_ttl = "{written}" }}"#
        ));
        assert_eq!(u.servers[0].dns_ttl, Some(secs(effective)), "{written}");
    }
}

#[test]
fn dns_ttl_on_literal_ip_is_validation_error() {
    // The last two are forms the system resolver reads as IPv4 addresses.
    for addr in [
        "10.0.0.1:80",
        "[::1]:80",
        "[2001:db8::1]:443",
        "127.1:80",
        "0x7f000001:80",
    ] {
        let u = upstreams(&format!(
            "[upstreams.a]\nservers = [{{ addr = \"{addr}\", dns_ttl = \"30s\" }}]"
        ));
        let p = dns_problems(&u);
        assert_eq!(p.len(), 1, "{addr}: {p:?}");
        assert_eq!(p[0].0, "a");
        assert!(p[0].1.contains(addr) && p[0].1.contains("dns_ttl"), "{p:?}");
        assert!(dns_hosts(&u).is_empty(), "{addr}");
    }
    let u = upstreams("[upstreams.a]\nservers = [\"10.0.0.1:80\", \"[::1]:80\"]");
    assert!(dns_problems(&u).is_empty());
}

#[test]
fn shared_hostname_dns_ttl_agreement_enforced() {
    // Across upstreams, ports, letter case and a trailing dot it is one host.
    let u = upstreams(
        "[upstreams.a]\nservers = [{ addr = \"Api.Test:80\", dns_ttl = \"30s\" }]\n\
         [upstreams.b]\nservers = [{ addr = \"api.test.:81\", dns_ttl = \"60s\" }]",
    );
    let p = dns_problems(&u);
    assert_eq!(p.len(), 1, "{p:?}");
    for part in ["api.test", "30s", "60s"] {
        assert!(p[0].1.contains(part), "{p:?}");
    }

    // One explicit, the others omitted: fine, and they share it.
    let u = upstreams(
        "[upstreams.a]\nservers = [{ addr = \"api.test:80\", dns_ttl = \"30s\" }, \"API.test.:81\"]\n\
         [upstreams.b]\nservers = [\"api.test:82\", \"other.test:80\"]",
    );
    assert!(dns_problems(&u).is_empty());
    let hosts = dns_hosts(&u);
    assert_eq!(hosts.keys().collect::<Vec<_>>(), ["api.test"]);
    assert_eq!(hosts["api.test"].ttl, secs(30));
    // The dot is looked up only when every spelling has it.
    assert_eq!(hosts["api.test"].name, "api.test");
    let dotted = upstreams(
        "[upstreams.a]\nservers = [{ addr = \"api.test.:80\", dns_ttl = \"30s\" }, \"API.TEST.:81\"]",
    );
    assert_eq!(dns_hosts(&dotted)["api.test"].name, "api.test.");

    // Equal after clamping is equal.
    let u = upstreams(
        "[upstreams.a]\nservers = [{ addr = \"api.test:80\", dns_ttl = \"1s\" }, { addr = \"api.test:81\", dns_ttl = \"5s\" }]",
    );
    assert!(dns_problems(&u).is_empty());
}
