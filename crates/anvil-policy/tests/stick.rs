//! Stick tables in policy: compilation, key building and pure evaluation.
//!
//! Privacy: no assertion here prints a key. Keys are compared with `assert!(a == b)`.

use anvil_config::{DataSet, LoadedConfig, RawEntry, RawFile, parse_str};
use anvil_policy::{
    Counters, Decision, Host, KeyKind, NoCounters, NormalizedPath, Outcome, Policy, RequestFacts,
    StickSpec, TrackKind,
};
use anvil_stick::{Counter, CounterSpec, Key, TableSpec};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use std::net::IpAddr;
use std::path::{Path, PathBuf};

fn files_policy(
    src: &str,
    files: &[(&str, &[&str])],
) -> Result<Policy, Vec<anvil_config::Diagnostic>> {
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

/// Tables plus a listener whose rules are `rules` (TOML array-of-tables text).
fn cfg(extra: &str, rules: &str) -> String {
    format!(
        r#"
[upstreams.u]
servers = ["127.0.0.1:9"]
[sites.s]
upstream = "u"
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)", "http_err_rate(30s)", "conn_cur", "gpc(3)"]
size = 1000
expire = "2m"
[stick_tables.by_key]
key = {{ header = "X-Api-Key" }}
store = ["http_req_rate(10s)", "gpc(1)"]
size = 100
expire = "1m"
[stick_tables.by_var]
key = {{ var = "tenant" }}
store = ["http_req_rate(10s)"]
size = 100
expire = "1m"
{extra}
[[listeners]]
name = "l"
bind = ["127.0.0.1:8080"]
default_site = "s"
{rules}
"#
    )
}

fn compile(extra: &str, rules: &str) -> Policy {
    files_policy(&cfg(extra, rules), &[]).unwrap_or_else(|e| panic!("compile failed: {e:?}"))
}

fn errors(extra: &str, rules: &str) -> String {
    match files_policy(&cfg(extra, rules), &[]) {
        Ok(_) => "compiled".to_string(),
        Err(e) => e
            .iter()
            .map(|d| d.message.clone())
            .collect::<Vec<_>>()
            .join("\n"),
    }
}

struct Req {
    host: Host,
    path: NormalizedPath,
    headers: HeaderMap,
    peer: IpAddr,
}

fn req() -> Req {
    Req {
        host: Host::parse("a.example").unwrap(),
        path: NormalizedPath::parse("/").unwrap(),
        headers: HeaderMap::new(),
        peer: "9.9.9.9".parse().unwrap(),
    }
}

impl Req {
    fn header(mut self, k: &'static str, v: &[u8]) -> Self {
        self.headers.append(k, HeaderValue::from_bytes(v).unwrap());
        self
    }
    fn peer(mut self, ip: &str) -> Self {
        self.peer = ip.parse().unwrap();
        self
    }
    fn eval_with(&self, p: &Policy, c: &dyn Counters) -> Decision {
        let m = Method::GET;
        p.evaluate(
            "l",
            &RequestFacts {
                method: &m,
                host: &self.host,
                path: &self.path,
                query: None,
                headers: &self.headers,
                peer_ip: self.peer,
            },
            c,
        )
    }
    fn eval(&self, p: &Policy) -> Decision {
        self.eval_with(p, &NoCounters)
    }
}

/// Every counter reads `value`; `held` says the connection already holds a conn key.
struct Fixed {
    value: u64,
    held: bool,
}

impl Counters for Fixed {
    fn read(&self, _: &str, _: &Key, _: Counter) -> u64 {
        self.value
    }
    fn conn_key_held(&self, _: &str) -> bool {
        self.held
    }
}

fn denied(d: &Decision) -> bool {
    matches!(d.outcome, Outcome::Deny { .. })
}

const TRACK_PER_IP: &str = r#"
[[listeners.rules]]
then = [{ track = "per_ip" }]
"#;

fn rate_deny(table: &str, counter: &str, above: u64) -> String {
    format!(
        r#"
[[listeners.rules]]
match = {{ rate = {{ table = "{table}", counter = "{counter}", above = {above} }} }}
then = [{{ deny = 429 }}]
"#
    )
}

#[test]
fn unknown_table_and_counter_rejected() {
    // Regression: dropping the table/counter checks makes a typo silently never match.
    let cases: [(&str, &str); 7] = [
        (
            r#"match = { rate = { table = "nope", counter = "http_req_rate", above = 1 } }
then = [{ deny = 429 }]"#,
            "unknown stick table",
        ),
        (
            r#"match = { rate = { table = "by_var", counter = "conn_cur", above = 1 } }
then = [{ deny = 429 }]"#,
            "does not store conn_cur",
        ),
        (
            r#"match = { rate = { table = "by_key", counter = "gpc[1]", above = 1 } }
then = [{ deny = 429 }]"#,
            "does not store gpc[1]",
        ),
        (
            r#"match = { rate = { table = "per_ip", counter = "bogus", above = 1 } }
then = [{ deny = 429 }]"#,
            "is not http_req_rate",
        ),
        (r#"then = [{ track = "nope" }]"#, "unknown stick table"),
        (
            r#"then = [{ inc_gpc = { table = "nope", index = 0 } }]"#,
            "unknown stick table",
        ),
        (
            r#"then = [{ inc_gpc = { table = "per_ip", index = 3 } }]"#,
            "no general-purpose counter 3",
        ),
    ];
    for (rule, want) in cases {
        let got = errors("", &format!("[[listeners.rules]]\n{rule}\n"));
        assert!(got.contains(want), "want {want:?} in {got:?}");
    }
    // gpc(3) keeps indexes 0 to 2; index 2 is fine.
    assert_eq!(
        errors(
            "",
            "[[listeners.rules]]\nthen = [{ inc_gpc = { table = \"per_ip\", index = 2 } }]\n"
        ),
        "compiled"
    );
    // A table with gpc but no rate window is rejected.
    let bad = r#"
[stick_tables.g]
key = "src_ip"
store = ["gpc(2)", "conn_cur"]
size = 10
expire = "1m"
"#;
    assert!(errors(bad, "").contains("gpc but no http_req_rate"));
}

#[test]
fn track_then_rate_sees_own_request() {
    // Regression: not adding the request's own pending track to a rate read makes
    // `above = N` fire one request late.
    let p = compile(
        "",
        &format!(
            "{TRACK_PER_IP}{}",
            rate_deny("per_ip", "http_req_rate", 100)
        ),
    );
    let c = Fixed {
        value: 100,
        held: false,
    };
    let d = req().eval_with(&p, &c);
    assert!(denied(&d), "stored 100 plus this request is above 100");
    assert_eq!(d.tracks.len(), 1);
    assert!(d.tracks[0].kind == TrackKind::Request);

    // Without a track the same read is 100, not above 100.
    let p = compile("", &rate_deny("per_ip", "http_req_rate", 100));
    let d = req().eval_with(&p, &c);
    assert!(!denied(&d));
    assert!(d.tracks.is_empty());
}

#[test]
fn pending_adjustments_per_counter() {
    // Regression: err_rate must add nothing; conn_cur adds 1 only when the connection
    // holds no key; gpc adds the pending inc_gpc of that index.
    let c0 = Fixed {
        value: 5,
        held: false,
    };
    let held = Fixed {
        value: 5,
        held: true,
    };
    let rules = |counter: &str| {
        format!(
            "{TRACK_PER_IP}[[listeners.rules]]\nthen = [{{ inc_gpc = {{ table = \"per_ip\", index = 0 }} }}]\n{}",
            rate_deny("per_ip", counter, 5)
        )
    };
    let err = compile("", &rules("http_err_rate"));
    assert!(!denied(&req().eval_with(&err, &c0)));
    let conn = compile("", &rules("conn_cur"));
    assert!(denied(&req().eval_with(&conn, &c0)));
    assert!(!denied(&req().eval_with(&conn, &held)));
    let g0 = compile("", &rules("gpc[0]"));
    assert!(denied(&req().eval_with(&g0, &c0)));
    let g1 = compile("", &rules("gpc[1]"));
    assert!(!denied(&req().eval_with(&g1, &c0)));
    // gpc does not raise the request rate.
    let rate = compile(
        "",
        &format!(
            "[[listeners.rules]]\nthen = [{{ inc_gpc = {{ table = \"per_ip\", index = 0 }} }}]\n{}",
            rate_deny("per_ip", "http_req_rate", 5)
        ),
    );
    assert!(!denied(&req().eval_with(&rate, &c0)));
}

#[test]
fn evaluation_is_pure() {
    // Regression: a rule rolled back by a map miss must also drop its tracks; without
    // the rollback a skipped rule would still count the request. Break-and-prove: remove
    // `w.tracks.truncate(saved.4)` in eval.rs `walk` and this test fails.
    let src = cfg(
        "[maps.m]\nfile = \"m.txt\"\n",
        r#"
[[listeners.rules]]
then = [{ track = "per_ip" }, { inc_gpc = { table = "per_ip", index = 0 } }, { site = { from_map = "m" } }]
"#,
    );
    let p = files_policy(&src, &[("m", &["known.example s"])]).unwrap();
    let miss = req().eval(&p);
    assert!(miss.tracks.is_empty(), "a skipped rule leaves no track");
    let mut hit = req();
    hit.host = Host::parse("known.example").unwrap();
    let d = hit.eval(&p);
    assert_eq!(d.tracks.len(), 2);

    // The rolled-back rule's table also stays untracked for later rules: a later
    // track records afresh.
    let src = cfg(
        "[maps.m]\nfile = \"m.txt\"\n",
        r#"
[[listeners.rules]]
then = [{ track = "per_ip" }, { site = { from_map = "m" } }]
[[listeners.rules]]
then = [{ track = "per_ip" }]
"#,
    );
    let p = files_policy(&src, &[("m", &["known.example s"])]).unwrap();
    assert_eq!(req().eval(&p).tracks.len(), 1);
}

#[test]
fn track_rules_first_key_wins_and_no_dedupe_for_gpc() {
    let p = compile(
        "",
        r#"
[[listeners.rules]]
then = [{ track = "per_ip" }, { set_var = { name = "tenant", value = "x" } }, { track = "per_ip" }, { track = "by_var" }, { inc_gpc = { table = "per_ip", index = 1 } }, { inc_gpc = { table = "per_ip", index = 1 } }]
"#,
    );
    let d = req().eval(&p);
    let reqs = d
        .tracks
        .iter()
        .filter(|t| t.kind == TrackKind::Request)
        .count();
    assert_eq!(reqs, 2, "per_ip once, by_var once");
    let gpcs = d
        .tracks
        .iter()
        .filter(|t| t.kind == TrackKind::Gpc(1))
        .count();
    assert_eq!(gpcs, 2, "each inc_gpc records one track");
}

#[test]
fn ipv6_masked_and_mapped_v4() {
    // Regression: not masking IPv6 lets one /64 hold 2^64 keys (a limit dodged at no
    // cost); not unmapping makes ::ffff:a.b.c.d a different client from a.b.c.d.
    let p = compile("", TRACK_PER_IP);
    let key = |ip: &str| req().peer(ip).eval(&p).tracks.remove(0).key;
    assert!(key("2001:db8:1:2:aaaa::1") == key("2001:db8:1:2:bbbb::2"));
    assert!(key("2001:db8:1:2::1") != key("2001:db8:1:3::1"));
    assert!(key("::ffff:1.2.3.4") == key("1.2.3.4"));
    assert!(key("1.2.3.4").as_bytes() == [1, 2, 3, 4], "key mismatch");
    assert_eq!(key("2001:db8:1:2:aaaa::1").as_bytes().len(), 16);
    // A configured prefix of 48 groups two /64s of one /48.
    let p48 = compile(
        "[stick_tables.p48]\nkey = \"src_ip\"\nstore = [\"conn_cur\"]\nsize = 10\nexpire = \"1m\"\nipv6_prefix = 48\n",
        "[[listeners.rules]]\nthen = [{ track = \"p48\" }]\n",
    );
    let k48 = |ip: &str| req().peer(ip).eval(&p48).tracks.remove(0).key;
    assert!(k48("2001:db8:1:2::1") == k48("2001:db8:1:3::1"));
    assert!(k48("2001:db8:1::1") != k48("2001:db8:2::1"));
    // Non-byte-aligned prefix 65: addresses differing only in the first bit past the
    // prefix share a key; differing in the last bit inside it do not. /128 keeps all bits.
    let mk = |prefix: u8| {
        compile(
            &format!(
                "[stick_tables.pp]\nkey = \"src_ip\"\nstore = [\"conn_cur\"]\nsize = 10\nexpire = \"1m\"\nipv6_prefix = {prefix}\n"
            ),
            "[[listeners.rules]]\nthen = [{ track = \"pp\" }]\n",
        )
    };
    let p65 = mk(65);
    let k65 = |ip: &str| req().peer(ip).eval(&p65).tracks.remove(0).key;
    // Bit 65 (0-based 64) is the top bit of the 9th byte.
    assert!(k65("2001:db8:1:2:0::1") != k65("2001:db8:1:2:8000::1"));
    // Bit 66 (0-based 65) is past the prefix.
    assert!(k65("2001:db8:1:2:4000::1") == k65("2001:db8:1:2:0::1"));
    assert!(k65("2001:db8:1:2:7fff::1") == k65("2001:db8:1:2:0::9"));
    let p33 = mk(33);
    let k33 = |ip: &str| req().peer(ip).eval(&p33).tracks.remove(0).key;
    // Prefix 33 keeps the top bit of the third group and drops the rest.
    assert!(k33("2001:0:8000::1") != k33("2001:0:0::1"));
    assert!(k33("2001:0:7fff::1") == k33("2001:0:0::1"));
    assert!(k33("2001:0:4000::1") == k33("2001:0:0::9"));
    let p128 = mk(128);
    let k128 = |ip: &str| req().peer(ip).eval(&p128).tracks.remove(0).key;
    assert!(k128("2001:db8::1") != k128("2001:db8::2"));
    assert!(k128("2001:db8::1") == k128("2001:db8::1"));
    let spec = &p48.stick_tables()["p48"];
    assert_eq!(spec.ipv6_prefix, 48);
}

#[test]
fn src_ip_key_uses_ip_at_track_time() {
    // Regression: taking the key from the peer instead of the state's client_ip counts
    // the proxy, not the visitor.
    let src = format!(
        r#"{}
[lists.cf]
file = "cf.txt"
kind = "cidr"
[trusted_proxies.cf]
list = "cf"
header = "X-Real"
"#,
        cfg(
            "",
            r#"
[[listeners.rules]]
then = [{ track = "per_ip" }]
[[listeners.rules]]
match = { src_ip = "@cf" }
then = [{ set_real_ip = "cf" }, { track = "by_var" }]
"#
        ) // `cfg` ends with the listener; trusted_proxies sections go before it.
    );
    // Move the extra sections above the listener by building the document directly.
    let doc = {
        let (head, tail) = src.split_once("[[listeners]]").unwrap();
        let (tail, extra) = tail.split_once("\n[lists.cf]").unwrap();
        format!("{head}\n[lists.cf]{extra}\n[[listeners]]{tail}")
    };
    let doc = doc.replace("key = { var = \"tenant\" }", "key = \"src_ip\"");
    let p = files_policy(&doc, &[("cf", &["9.9.9.0/24"])]).unwrap();
    let d = req().header("x-real", b"5.6.7.8").eval(&p);
    assert_eq!(d.tracks.len(), 2);
    // First track ran before set_real_ip: the peer. Second after: the real IP.
    assert!(d.tracks[0].key.as_bytes() == [9, 9, 9, 9], "key mismatch");
    assert!(d.tracks[1].key.as_bytes() == [5, 6, 7, 8], "key mismatch");
}

#[test]
fn missing_header_key_makes_rate_false_and_not_true() {
    // Regression: treating an uncomputable key as an empty key would let requests with
    // no header share one counter (and match a rate rule).
    let p = compile(
        "",
        r#"
[[listeners.rules]]
match = { rate = { table = "by_key", counter = "http_req_rate", above = 0 } }
then = [{ respond = { status = 418 } }]
[[listeners.rules]]
match = { not = { rate = { table = "by_key", counter = "http_req_rate", above = 0 } } }
then = [{ respond = { status = 204 } }]
[[listeners.rules]]
then = [{ track = "by_key" }, { inc_gpc = { table = "by_key", index = 0 } }]
"#,
    );
    let c = Fixed {
        value: 50,
        held: false,
    };
    let d = req().eval_with(&p, &c);
    assert!(matches!(
        d.outcome,
        Outcome::Respond { status, .. } if status == StatusCode::NO_CONTENT
    ));
    assert!(d.tracks.is_empty());
    // With the header, the rate rule fires and a track would be recorded.
    let d = req().header("x-api-key", b"abc").eval_with(&p, &c);
    assert!(matches!(
        d.outcome,
        Outcome::Respond { status, .. } if status == StatusCode::IM_A_TEAPOT
    ));
    let p2 = compile(
        "",
        "[[listeners.rules]]\nthen = [{ track = \"by_key\" }, { inc_gpc = { table = \"by_key\", index = 0 } }]\n",
    );
    assert_eq!(req().header("x-api-key", b"abc").eval(&p2).tracks.len(), 2);
    assert!(req().eval(&p2).tracks.is_empty());
}

#[test]
fn long_key_hashed() {
    // Regression: keeping long values whole lets one client pin 8 KiB per entry;
    // truncating instead of hashing would merge values that differ only past byte 256.
    let p = compile("", "[[listeners.rules]]\nthen = [{ track = \"by_key\" }]\n");
    let key = |v: &[u8]| req().header("x-api-key", v).eval(&p).tracks.remove(0).key;
    let v256 = vec![b'a'; 256];
    assert!(key(&v256).as_bytes() == v256.as_slice(), "key mismatch");
    let mut long = vec![b'a'; 300];
    let k = key(&long);
    let want = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, &long);
    assert!(k.as_bytes() == want.as_ref(), "key mismatch");
    assert_eq!(k.as_bytes().len(), 32);
    let mut other = long.clone();
    *other.last_mut().unwrap() = b'b';
    assert!(key(&other) != k);
    long.truncate(257);
    assert_eq!(key(&long).as_bytes().len(), 32);
}

#[test]
fn retry_after_by_counter_kind() {
    // Regression: a wrong Retry-After sends clients away too long or not long enough.
    let ra = |table: &str, counter: &str| {
        let p = compile(
            "[stick_tables.long]\nkey = \"src_ip\"\nstore = [\"http_req_rate(10m)\", \"gpc(1)\"]\nsize = 10\nexpire = \"1h\"\n",
            &rate_deny(table, counter, 0),
        );
        let c = Fixed {
            value: 9,
            held: false,
        };
        req().eval_with(&p, &c).limited
    };
    let l = ra("by_key", "http_req_rate");
    assert!(l.is_none(), "no key, no match");
    let p = |table: &str, counter: &str| {
        let r = req().header("x-api-key", b"k");
        let pol = compile(
            "[stick_tables.long]\nkey = \"src_ip\"\nstore = [\"http_req_rate(10m)\", \"gpc(1)\"]\nsize = 10\nexpire = \"1h\"\n[stick_tables.errl]\nkey = \"src_ip\"\nstore = [\"http_req_rate(5s)\", \"http_err_rate(20s)\", \"gpc(1)\"]\nsize = 10\nexpire = \"1m\"\n",
            &rate_deny(table, counter, 0),
        );
        let c = Fixed {
            value: 9,
            held: false,
        };
        r.eval_with(&pol, &c).limited.expect("limited")
    };
    let a = p("by_key", "http_req_rate");
    assert_eq!(a.table, "by_key");
    assert_eq!(a.counter_label, "http_req_rate");
    assert_eq!(a.retry_after, Some(10));
    // per_ip http_err_rate(30s) -> 30; conn_cur -> 1; gpc -> table longest (1m) -> 60.
    assert_eq!(p("per_ip", "http_err_rate").retry_after, Some(30));
    assert_eq!(p("per_ip", "http_req_rate").retry_after, Some(60));
    let c = p("per_ip", "conn_cur");
    assert_eq!(c.retry_after, Some(1));
    assert_eq!(c.counter_label, "conn_cur");
    let g = p("per_ip", "gpc[2]");
    assert_eq!(g.counter_label, "gpc[2]");
    assert_eq!(g.retry_after, Some(60));
    // A window over 60 s is capped: 10m -> 60.
    assert_eq!(p("long", "http_req_rate").retry_after, Some(60));
    // gpc of a table whose longest window is the error rate (20s, not the 5s request rate).
    assert_eq!(p("errl", "gpc[0]").retry_after, Some(20));
    assert_eq!(p("errl", "http_req_rate").retry_after, Some(5));
    // gpc of by_key: longest window 10s.
    assert_eq!(p("by_key", "gpc[0]").retry_after, Some(10));
}

#[test]
fn limited_only_for_deny_or_tarpit_after_a_rate_match() {
    let c = Fixed {
        value: 9,
        held: false,
    };
    // A deny with no rate match: not limited.
    let p = compile("", "[[listeners.rules]]\nthen = [{ deny = 403 }]\n");
    assert!(req().eval_with(&p, &c).limited.is_none());
    // A rate match that continues to a proxy: not limited.
    let p = compile(
        "",
        r#"
[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }
then = [{ set_header = { name = "X-A", value = "1" } }]
"#,
    );
    let d = req().eval_with(&p, &c);
    assert!(matches!(d.outcome, Outcome::Proxy { .. }) && d.limited.is_none());
    // A rate match, then an unrelated terminal deny: the rate match is on the path.
    let p = compile(
        "",
        r#"
[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }
then = [{ set_header = { name = "X-A", value = "1" } }]
[[listeners.rules]]
then = [{ deny = 403 }]
"#,
    );
    assert!(req().eval_with(&p, &c).limited.is_some());
    // The rate match is false (value 9, above 9): not limited.
    let p = compile("", &rate_deny("per_ip", "http_req_rate", 9));
    assert!(req().eval_with(&p, &c).limited.is_none());
    // A rate that is true only inside an `any` branch that is false for the rule.
    let p = compile(
        "",
        r#"
[[listeners.rules]]
match = { all = [{ rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }, { path = "/nope" }] }
then = [{ deny = 403 }]
"#,
    );
    let d = req().eval_with(&p, &c);
    assert!(matches!(d.outcome, Outcome::Proxy { .. }) && d.limited.is_none());
}

#[test]
fn tarpit_outcome_and_bounds() {
    // Regression: unchecked status or delay lets a config hold requests forever or answer
    // with a non-error status.
    let tar = |body: &str| {
        errors(
            "",
            &format!("[[listeners.rules]]\nthen = [{{ tarpit = {body} }}]\n"),
        )
    };
    for ok in [
        "{}",
        "{ status = 400 }",
        "{ status = 599, delay = \"60s\" }",
        "{ delay = \"1s\" }",
    ] {
        assert_eq!(tar(ok), "compiled", "{ok}");
    }
    for bad in [
        "{ status = 399 }",
        "{ status = 600 }",
        "{ delay = \"500ms\" }",
        "{ delay = \"61s\" }",
    ] {
        assert_ne!(tar(bad), "compiled", "{bad}");
    }
    let p = compile("", "[[listeners.rules]]\nthen = [{ tarpit = {} }]\n");
    let d = req().eval(&p);
    assert_eq!(
        d.outcome,
        Outcome::Tarpit {
            status: StatusCode::TOO_MANY_REQUESTS,
            delay: std::time::Duration::from_secs(10)
        }
    );
    assert!(d.limited.is_none());
    // An action after tarpit never runs.
    let e = errors(
        "",
        "[[listeners.rules]]\nthen = [{ tarpit = {} }, { deny = 403 }]\n",
    );
    assert!(e.contains("follows terminal action"), "{e}");
    // Tarpit reached through a rate match is limited, with Retry-After.
    let p = compile(
        "",
        r#"
[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 1 } }
then = [{ tarpit = { status = 503, delay = "2s" } }]
"#,
    );
    let c = Fixed {
        value: 5,
        held: false,
    };
    let d = req().eval_with(&p, &c);
    assert!(matches!(d.outcome, Outcome::Tarpit { status, .. } if status == 503));
    let l = d.limited.unwrap();
    assert_eq!(l.counter_label, "http_req_rate");
    assert_eq!(l.retry_after, Some(60));
}

#[test]
fn max_tarpit_bounds() {
    for (v, ok) in [(0, true), (1024, true), (100_000, true), (100_001, false)] {
        let extra = format!("[global.limits]\nmax_tarpit = {v}\n");
        let doc = format!("{extra}{}", cfg("", ""));
        let res = files_policy(&doc, &[]);
        assert_eq!(res.is_ok(), ok, "max_tarpit {v}");
        if let Ok(p) = res {
            assert_eq!(p.limits().max_tarpit, v);
        }
    }
    assert_eq!(compile("", "").limits().max_tarpit, 1024);
}

#[test]
fn stick_spec_identity_and_exposure() {
    // Regression: Task 3 keeps a table's entries across a reload by this identity; a
    // changed key, store, prefix or size must not keep it, a changed expire must.
    let base = |key: &str, store: &str, size: u32, expire: &str, prefix: &str| {
        let p = compile(
            &format!(
                "[stick_tables.x]\nkey = {key}\nstore = {store}\nsize = {size}\nexpire = \"{expire}\"\n{prefix}\n"
            ),
            "",
        );
        p.stick_tables()["x"].clone()
    };
    let a = base("\"src_ip\"", "[\"http_req_rate(1m)\"]", 10, "2m", "");
    assert!(a.same_identity(&a));
    assert!(a.same_identity(&base("\"src_ip\"", "[\"http_req_rate(1m)\"]", 10, "5m", "")));
    assert!(!a.same_identity(&base("\"src_ip\"", "[\"http_req_rate(1m)\"]", 11, "2m", "")));
    assert!(!a.same_identity(&base("\"src_ip\"", "[\"http_req_rate(2m)\"]", 10, "2m", "")));
    assert!(!a.same_identity(&base(
        "\"src_ip\"",
        "[\"http_req_rate(1m)\", \"conn_cur\"]",
        10,
        "2m",
        ""
    )));
    assert!(!a.same_identity(&base(
        "\"src_ip\"",
        "[\"http_req_rate(1m)\"]",
        10,
        "2m",
        "ipv6_prefix = 48"
    )));
    assert!(!a.same_identity(&base(
        "{ header = \"X-A\" }",
        "[\"http_req_rate(1m)\"]",
        10,
        "2m",
        ""
    )));
    assert!(
        !base("{ header = \"X-A\" }", "[\"conn_cur\"]", 10, "2m", "").same_identity(&base(
            "{ var = \"X-A\" }",
            "[\"conn_cur\"]",
            10,
            "2m",
            ""
        ))
    );
    assert!(matches!(a.key, KeyKind::SrcIp));
    assert_eq!(a.table.expire_ms, 120_000);
    assert_eq!(compile("", "").stick_tables().len(), 3);
}

#[test]
fn decision_debug_never_shows_keys() {
    // Regression: a derived Debug on Track that printed key bytes would leak client
    // addresses and API keys into any `{:?}` log.
    let p = compile(
        "",
        "[[listeners.rules]]\nthen = [{ track = \"by_key\" }, { track = \"per_ip\" }]\n",
    );
    let secret = "zq7-secret-api-key-value";
    let d = req()
        .header("x-api-key", secret.as_bytes())
        .peer("203.0.113.77")
        .eval(&p);
    // `Decision` also carries `client_ip`, which is not a table key; check the tracks.
    let shown = format!("{:?} {:?}", d.tracks, d);
    let tracks_only = format!("{:?}", d.tracks);
    assert!(!shown.contains(secret));
    assert!(!tracks_only.contains("203.0.113.77"));
    assert!(!shown.contains("[203, 0, 113, 77]"));
    assert!(!shown.contains("122, 113, 55"));
    assert!(tracks_only.contains("bytes"));
}

#[test]
fn explain_never_applies_tracks_and_counts_nothing() {
    let p = compile("", TRACK_PER_IP);
    let m = Method::GET;
    let r = req();
    let facts = RequestFacts {
        method: &m,
        host: &r.host,
        path: &r.path,
        query: None,
        headers: &r.headers,
        peer_ip: r.peer,
    };
    let (d, trace) = p.explain("l", &facts, &NoCounters);
    assert_eq!(d.tracks.len(), 1);
    assert!(!trace.is_empty());
}

#[test]
fn estimated_bytes_is_a_conservative_fixed_per_entry_figure() {
    let p = compile("", "");
    let a = &p.stick_tables()["per_ip"];
    let b = &p.stick_tables()["by_key"];
    // per_ip: 1000 x (320 base + 16 key header + 16 key + 24 req + 24 err + 8 conn
    // + 3 x 24 gpc). Regression caught: the old 128-byte base underestimated real use
    // (about 246 allocator bytes per entry measured at 100k entries for one rate counter
    // and a 4-byte key), so the figure must stay above that.
    assert_eq!(a.estimated_bytes(1), 1000 * 480);
    assert!(a.estimated_bytes(1) / 1000 > 246);
    // by_key keys can be 256 bytes: 100 x (320 + 16 + 256 + 24 req + 24 gpc).
    assert_eq!(b.estimated_bytes(1), 100 * 640);
    // An unshared table has no origins: the count it is asked at changes nothing.
    assert_eq!(a.estimated_bytes(8), 1000 * 480);
    assert_eq!(b.estimated_bytes(16), 100 * 640);
}

/// A shared table keeps, per entry, one set of windows per origin (a running process of
/// a node). Regression caught: `validate -v` prints a shared table at the unshared
/// figure, which leaves out most of what it holds; the figure does not grow with the
/// node count; `conn_cur`, which is never shared, is costed per origin; or an origin
/// count outside 1 to 16 (what one entry can hold) gives a figure no table can reach.
#[test]
fn a_shared_table_is_costed_per_origin() {
    let spec = |shared: bool| StickSpec {
        table: TableSpec {
            size: 1000,
            expire_ms: 120_000,
            counters: vec![
                CounterSpec::ReqRate { window_ms: 60_000 },
                CounterSpec::ConnCur,
                CounterSpec::Gpc {
                    n: 2,
                    window_ms: 60_000,
                },
            ],
        },
        key: KeyKind::SrcIp,
        ipv6_prefix: 64,
        shared,
    };
    // 320 base + 16 key header + 16 key + 24 req + 8 conn + 2 x 24 gpc.
    let unshared = 1000 * 432;
    assert_eq!(spec(false).estimated_bytes(2), unshared);
    let at = |origins: usize| spec(true).estimated_bytes(origins);
    // On top, per entry: 80 for its list of origins and its place among the changed
    // entries, and per origin 80 plus 32 for each shared window (three here: the request
    // rate and two gpc; never conn_cur).
    assert_eq!(at(1), unshared + 1000 * (80 + 176));
    assert_eq!(at(2), unshared + 1000 * (80 + 2 * 176));
    assert_eq!(at(8), unshared + 1000 * (80 + 8 * 176));
    assert!(at(1) > unshared, "a shared table costs more than unshared");
    for origins in 1..anvil_stick::MAX_ORIGINS {
        assert!(at(origins + 1) > at(origins), "{origins}");
    }
    // The limit: an entry holds at least this process's origin and at most 16.
    assert_eq!(at(16), unshared + 1000 * (80 + 16 * 176));
    assert_eq!(at(17), at(16));
    assert_eq!(at(usize::MAX), at(16));
    assert_eq!(at(0), at(1));
    // The largest table at the largest count does not overflow.
    let mut big = spec(true);
    big.table.size = 10_000_000;
    assert_eq!(big.estimated_bytes(16), 10_000_000 * (432 + 80 + 16 * 176));
}

#[test]
fn limit_is_rolled_back_with_its_rule() {
    // Regression: a rate match in a rule that is then rolled back (map miss) must not
    // leave `limited` set for a later deny. Break-and-prove: delete `w.limit = saved.6`
    // in eval.rs `walk` and this test fails.
    let src = cfg(
        "[maps.m]\nfile = \"m.txt\"\n",
        r#"
[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }
then = [{ site = { from_map = "m" } }]
[[listeners.rules]]
then = [{ deny = 403 }]
"#,
    );
    let p = files_policy(&src, &[("m", &["known.example s"])]).unwrap();
    let c = Fixed {
        value: 9,
        held: false,
    };
    let d = req().eval_with(&p, &c);
    assert!(denied(&d));
    assert!(d.limited.is_none());
}

#[test]
fn limited_is_the_last_rate_match_even_in_an_earlier_non_terminal_rule() {
    // Pins today's behaviour (spec 4.7: `limited` is "the last rate match before the
    // terminal action"): a rate hit in an earlier rule that only raises a gpc still
    // labels a later, unrelated deny. Regression caught: clearing `limited` when a
    // non-terminal rule finishes (or keeping only a rate match in the terminal rule)
    // makes `limited` None here. Break-and-prove: remove `w.limit = last_hit;` in
    // eval.rs `walk` and this test fails.
    let p = compile(
        "",
        r#"
[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 0 } }
then = [{ inc_gpc = { table = "per_ip", index = 0 } }]
[[listeners.rules]]
then = [{ deny = 403 }]
"#,
    );
    let c = Fixed {
        value: 9,
        held: false,
    };
    let d = req().eval_with(&p, &c);
    assert!(denied(&d));
    let l = d.limited.expect("limited is set by the earlier rate match");
    assert_eq!(l.table, "per_ip");
    assert_eq!(l.counter_label, "http_req_rate");
}

#[test]
fn empty_and_repeated_header_and_var_keys() {
    // Pins: a present-but-empty header or var is one shared (empty) key, and a repeated
    // header uses its first value only.
    let p = compile(
        "",
        r#"
[[listeners.rules]]
then = [{ set_var = { name = "tenant", value = "" } }, { track = "by_key" }, { track = "by_var" }]
"#,
    );
    let d = req().header("x-api-key", b"").eval(&p);
    assert_eq!(d.tracks.len(), 2);
    assert!(d.tracks.iter().all(|t| t.key.as_bytes().is_empty()));
    let p = compile("", "[[listeners.rules]]\nthen = [{ track = \"by_key\" }]\n");
    let first = req()
        .header("x-api-key", b"one")
        .eval(&p)
        .tracks
        .remove(0)
        .key;
    let both = req()
        .header("x-api-key", b"one")
        .header("x-api-key", b"two")
        .eval(&p)
        .tracks
        .remove(0)
        .key;
    assert!(first == both, "key mismatch");
}

#[test]
fn gpc_index_is_plain_digits() {
    // Regression: `gpc[01]` and `gpc[+1]` must not name counter 1.
    for bad in ["gpc[01]", "gpc[+1]", "gpc[ 1]", "gpc[-0]", "gpc[]"] {
        let got = errors("", &rate_deny("per_ip", bad, 1));
        assert!(got.contains("is not http_req_rate"), "{bad}: {got}");
    }
    assert_eq!(errors("", &rate_deny("per_ip", "gpc[0]", 1)), "compiled");
    assert_eq!(errors("", &rate_deny("per_ip", "gpc[2]", 1)), "compiled");
}

#[test]
fn identity_ignores_store_order() {
    let mk = |store: &str| {
        compile(
            &format!(
                "[stick_tables.x]\nkey = \"src_ip\"\nstore = {store}\nsize = 10\nexpire = \"5m\"\n"
            ),
            "",
        )
        .stick_tables()["x"]
            .clone()
    };
    let a = mk("[\"http_req_rate(1m)\", \"conn_cur\", \"gpc(2)\"]");
    let b = mk("[\"gpc(2)\", \"http_req_rate(1m)\", \"conn_cur\"]");
    assert!(a.same_identity(&b));
    assert!(!a.same_identity(&mk("[\"gpc(2)\", \"http_req_rate(2m)\", \"conn_cur\"]")));
}

/// Counts counter reads: one per `rate` matcher evaluation.
struct Counting {
    value: u64,
    reads: std::cell::Cell<usize>,
}

impl Counters for Counting {
    fn read(&self, _: &str, _: &Key, _: Counter) -> u64 {
        self.reads.set(self.reads.get() + 1);
        self.value
    }
}

/// A path with `;` evaluates a rule that reads the path on both views; any other
/// request, or a rule that never reads the path, is evaluated once.
#[test]
fn path_views_are_evaluated_twice_only_when_needed() {
    let with_path = r#"
[[listeners.rules]]
match = { all = [{ path = { prefix = "/" } }, { rate = { table = "per_ip", counter = "http_req_rate", above = 3 } }] }
then = [{ deny = 429 }]
"#;
    let p = compile("", with_path);
    let reads = |path: &str, value: u64| {
        let mut r = req();
        r.path = NormalizedPath::parse(path).unwrap();
        let c = Counting {
            value,
            reads: Default::default(),
        };
        let d = r.eval_with(&p, &c);
        (d, c.reads.get())
    };
    let (d, n) = reads("/a/b", 0);
    assert_eq!(n, 1);
    assert!(!denied(&d));
    let (d, n) = reads("/a;x/b", 0);
    assert_eq!(n, 2);
    assert!(!denied(&d) && !d.ambiguous_path);
    // Both views hit the limit: one deny, its limit reported once, as without `;`.
    let (d, n) = reads("/a;x/b", 10);
    assert_eq!(n, 2);
    assert_eq!(
        d.outcome,
        Outcome::Deny {
            status: StatusCode::TOO_MANY_REQUESTS
        }
    );
    let limited = d.limited.expect("limited");
    assert_eq!(limited.table, "per_ip");
    assert!(!d.ambiguous_path);
    let (plain, _) = reads("/a/b", 10);
    assert_eq!(plain.limited.unwrap().retry_after, limited.retry_after);

    // No path matcher: one evaluation, `;` or not.
    let p = compile("", &rate_deny("per_ip", "http_req_rate", 3));
    for path in ["/a/b", "/a;x/b"] {
        let mut r = req();
        r.path = NormalizedPath::parse(path).unwrap();
        let c = Counting {
            value: 10,
            reads: Default::default(),
        };
        assert!(denied(&r.eval_with(&p, &c)));
        assert_eq!(c.reads.get(), 1, "{path}");
    }
}
