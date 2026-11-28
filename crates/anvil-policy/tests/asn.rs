//! The `asn` matcher, its database and its lookup cache.
//!
//! Every address here is a documentation or private one and every AS number a
//! private-use one; the database is the synthetic fixture `make_test_mmdb.rs` writes.
//! Privacy: no assertion message prints an address the matcher looked up.

#[path = "fixtures/make_test_mmdb.rs"]
mod make_test_mmdb;

use anvil_policy::Host;
use anvil_policy::{
    AsnCache, AsnLookup, AsnSource, NoCounters, NormalizedPath, Outcome, Policy, RequestFacts,
};
use anvil_stick::FakeClock;
use http::{HeaderMap, HeaderValue, Method};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

fn fixture_path() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/test-asn.mmdb")
}

fn ip(s: &str) -> IpAddr {
    s.parse().unwrap()
}

fn lookup_a() -> AsnLookup {
    AsnLookup::from_bytes(Arc::from(make_test_mmdb::fixture())).unwrap()
}

fn lookup_b() -> AsnLookup {
    AsnLookup::from_bytes(Arc::from(make_test_mmdb::fixture_b())).unwrap()
}

/// Counts the lookups that reach the database.
struct Counting<'a> {
    inner: &'a dyn AsnSource,
    calls: AtomicUsize,
}

impl<'a> Counting<'a> {
    fn new(inner: &'a dyn AsnSource) -> Self {
        Counting {
            inner,
            calls: AtomicUsize::new(0),
        }
    }
    fn calls(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl AsnSource for Counting<'_> {
    fn lookup(&self, ip: IpAddr) -> Option<u32> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.inner.lookup(ip)
    }
}

/// A config with the fixture as its database, and a listener `l` whose rules are `rules`.
/// `extra` goes before the listener.
fn config(extra: &str, rules: &str) -> String {
    format!(
        "[asn]\ndatabase = {db:?}\n{extra}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:8080\"]\n{rules}",
        db = fixture_path().display().to_string(),
    )
}

/// Load `src` from a scratch directory (with `cf.txt` holding `9.9.9.0/24`) and compile.
fn load_compile(src: &str) -> Result<Policy, String> {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, src).unwrap();
    std::fs::write(dir.path().join("cf.txt"), "9.9.9.0/24\n").unwrap();
    let text = |d: Vec<anvil_config::Diagnostic>| {
        d.iter()
            .map(ToString::to_string)
            .collect::<Vec<_>>()
            .join("\n")
    };
    let loaded = anvil_config::load(&path).map_err(text)?;
    Policy::compile(&loaded).map_err(text)
}

fn compile(src: &str) -> Policy {
    load_compile(src).unwrap_or_else(|e| panic!("compile failed: {e}"))
}

fn errors(src: &str) -> String {
    match load_compile(src) {
        Ok(_) => "compiled".to_string(),
        Err(e) => e,
    }
}

struct Req {
    headers: HeaderMap,
    peer: IpAddr,
}

fn req(peer: &str) -> Req {
    Req {
        headers: HeaderMap::new(),
        peer: ip(peer),
    }
}

impl Req {
    fn header(mut self, k: &'static str, v: &str) -> Self {
        self.headers.append(k, HeaderValue::from_str(v).unwrap());
        self
    }
    fn with<T>(&self, f: impl FnOnce(&RequestFacts) -> T) -> T {
        let m = Method::GET;
        let host = Host::parse("a.example").unwrap();
        let path = NormalizedPath::parse("/").unwrap();
        f(&RequestFacts {
            method: &m,
            host: &host,
            path: &path,
            query: None,
            headers: &self.headers,
            peer_ip: self.peer,
        })
    }
    /// The status of the respond outcome, or 0 for anything else.
    fn status(&self, p: &Policy) -> u16 {
        match self.with(|f| p.evaluate("l", f, &NoCounters)).outcome {
            Outcome::Respond { status, .. } => status.as_u16(),
            _ => 0,
        }
    }
}

/// `418` when `m` matches, `204` otherwise.
fn rule(m: &str) -> String {
    format!(
        "[[listeners.rules]]\nmatch = {m}\nthen = [{{ respond = {{ status = 418 }} }}]\n\
         [[listeners.rules]]\nthen = [{{ respond = {{ status = 204 }} }}]\n"
    )
}

// The fixture, as data.

/// Regression caught: the committed fixture drifts from the generator (edited by hand, or
/// the generator changed and the file was not written again), so the tests read a
/// database nobody can reproduce.
#[test]
fn committed_fixture_matches_generator() {
    let generated = make_test_mmdb::fixture();
    if std::env::var_os("ANVIL_WRITE_ASN_FIXTURE").is_some() {
        std::fs::write(fixture_path(), &generated).unwrap();
    }
    let committed = std::fs::read(fixture_path()).unwrap();
    assert!(
        committed == generated,
        "test-asn.mmdb differs from the generator's output"
    );
}

#[test]
fn fixture_answers_its_networks() {
    let db = lookup_a();
    assert_eq!(db.lookup(ip("192.0.2.1")), Some(64500));
    assert_eq!(db.lookup(ip("198.51.100.200")), Some(64501));
    assert_eq!(
        db.lookup(ip("203.0.113.5")),
        None,
        "a record with no AS number"
    );
    assert_eq!(db.lookup(ip("203.0.113.200")), Some(64502));
    assert_eq!(db.lookup(ip("2001:db8::1")), Some(64503));
    assert_eq!(db.lookup(ip("10.0.0.1")), None);
    assert_eq!(db.lookup(ip("2001:db9::1")), None);
}

// The matcher.

/// Regression caught: `in` compared against the wrong value (the peer, a constant) or not
/// at all.
#[test]
fn asn_in_matches_configured_as_numbers() {
    let p = compile(&config("", &rule("{ asn = { in = [64500, 64502] } }")));
    assert_eq!(req("192.0.2.9").status(&p), 418);
    assert_eq!(req("203.0.113.130").status(&p), 418);
    assert_eq!(req("198.51.100.1").status(&p), 204);
    assert_eq!(req("10.1.2.3").status(&p), 204, "no match never matches in");
    assert_eq!(
        req("203.0.113.1").status(&p),
        204,
        "no AS number never matches in"
    );
}

/// Regression caught: `not_in` treated as `in`, or an address with no ASN taken as not
/// matching `not_in` (the plan's rule is that it does).
#[test]
fn asn_not_in_matches_everything_else() {
    let p = compile(&config("", &rule("{ asn = { not_in = [64500] } }")));
    assert_eq!(req("192.0.2.9").status(&p), 204);
    assert_eq!(req("198.51.100.1").status(&p), 418);
    assert_eq!(req("2001:db8::7").status(&p), 418);
    assert_eq!(
        req("10.1.2.3").status(&p),
        418,
        "no match always matches not_in"
    );
}

/// Regression caught: the matcher reads the peer address, not the client IP that
/// `set_real_ip` resolved, so behind a trusted proxy it judges the proxy's network.
#[test]
fn asn_matcher_uses_already_resolved_client_ip() {
    let extra = "[lists.cf]\nfile = \"cf.txt\"\nkind = \"cidr\"\n\
                 [trusted_proxies.cf]\nlist = \"cf\"\nheader = \"X-Real\"\n";
    let rules = "[[listeners.rules]]\nmatch = { src_ip = \"@cf\" }\n\
                 then = [{ set_real_ip = \"cf\" }]\n"
        .to_string()
        + &rule("{ asn = { in = [64500] } }");
    let p = compile(&config(extra, &rules));
    // The proxy (9.9.9.9) is in no fixture network; the visitor it names is in AS 64500.
    assert_eq!(
        req("9.9.9.9").header("x-real", "192.0.2.50").status(&p),
        418
    );
    assert_eq!(
        req("9.9.9.9").header("x-real", "198.51.100.50").status(&p),
        204
    );
    // An untrusted peer's header is ignored: its own address is judged.
    assert_eq!(
        req("8.8.4.4").header("x-real", "192.0.2.50").status(&p),
        204
    );
}

/// Regression caught: an IPv4-mapped IPv6 client (a dual-stack socket) looked up as IPv6,
/// so it never finds its IPv4 network. The fixture has no `::ffff:0:0/96` alias, so only
/// folding to IPv4 finds it.
#[test]
fn ipv4_mapped_client_is_looked_up_as_ipv4() {
    let p = compile(&config("", &rule("{ asn = { in = [64500] } }")));
    assert_eq!(req("::ffff:192.0.2.9").status(&p), 418);
    let db = lookup_a();
    // The database folds it too, for a caller that skips the cache.
    assert_eq!(db.lookup(ip("::ffff:192.0.2.9")), Some(64500));
    let cache = AsnCache::new(10, Duration::from_secs(60), Arc::new(FakeClock::new(0)));
    let counting = Counting::new(&db);
    assert_eq!(cache.get_or_lookup(ip("192.0.2.9"), &counting), Some(64500));
    // The mapped form is the same cache entry.
    assert_eq!(
        cache.get_or_lookup(ip("::ffff:192.0.2.9"), &counting),
        Some(64500)
    );
    assert_eq!(counting.calls(), 1);
    assert_eq!(cache.len(), 1);
}

#[test]
fn asn_values_are_validated() {
    let e = errors(&config("", &rule("{ asn = { in = [1], not_in = [2] } }")));
    assert!(e.contains("exactly one of in, not_in"), "{e}");
    let e = errors(&config("", &rule("{ asn = { } }")));
    assert!(e.contains("exactly one of in, not_in"), "{e}");
    let e = errors(&config("", &rule("{ asn = { in = [] } }")));
    assert!(e.contains("must not be empty"), "{e}");
    let e = errors(&config("", &rule("{ asn = { in = [-1] } }")));
    assert!(e != "compiled", "{e}");
    let e = errors(&config("", &rule("{ asn = { in = [4294967296] } }")));
    assert!(e != "compiled", "{e}");
    let e = errors(&config("", &rule("{ asn = { in = [1], name = \"x\" } }")));
    assert!(e.contains("unknown field"), "{e}");
    let long: Vec<String> = (0..=100_000u32).map(|n| n.to_string()).collect();
    let e = errors(&config(
        "",
        &rule(&format!("{{ asn = {{ in = [{}] }} }}", long.join(","))),
    ));
    assert!(e.contains("at most 100000"), "{e}");
}

/// Regression caught: an `asn` matcher compiles with no database at all, and so never
/// matches anything, silently.
#[test]
fn asn_matcher_without_asn_block_is_validation_error() {
    let src = format!(
        "[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:8080\"]\n{}",
        rule("{ asn = { in = [64500] } }")
    );
    let e = errors(&src);
    assert!(e.contains("needs an [asn] section"), "{e}");
    // Inside `not` and `any` too.
    let src = format!(
        "[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:8080\"]\n{}",
        rule("{ not = { any = [{ asn = { not_in = [1] } }] } }")
    );
    assert!(errors(&src).contains("needs an [asn] section"));
}

// The database file.

/// Regression caught: a missing database file leaves a matcher that never matches instead
/// of failing validation, or the error does not say which file.
#[test]
fn missing_mmdb_file_is_validation_error() {
    let src = config("", &rule("{ asn = { in = [64500] } }")).replace(
        &fixture_path().display().to_string(),
        "/nonexistent/anvil-test/no.mmdb",
    );
    let e = errors(&src);
    assert!(e.contains("/nonexistent/anvil-test/no.mmdb"), "{e}");
    assert!(e.contains("cannot read"), "{e}");
}

fn with_database(bytes: &[u8]) -> String {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("db.mmdb");
    std::fs::write(&db, bytes).unwrap();
    let src = config("", &rule("{ asn = { in = [64500] } }")).replace(
        &fixture_path().display().to_string(),
        &db.display().to_string(),
    );
    errors(&src)
}

/// Regression caught: a truncated or corrupt file is accepted and every lookup then fails
/// (so every client is "no match"); or a country or city database is taken as an ASN one.
#[test]
fn a_database_that_is_not_an_asn_database_is_refused() {
    let good = make_test_mmdb::fixture();
    let e = with_database(&good[..good.len() / 2]);
    assert!(e.contains("is not a valid MaxMind DB file"), "{e}");
    let e = with_database(b"");
    assert!(e.contains("is not a valid MaxMind DB file"), "{e}");
    let city = make_test_mmdb::build("Anvil-Test-City", make_test_mmdb::NETWORKS);
    let e = with_database(&city);
    assert!(e.contains("is not an ASN database"), "{e}");
    // A tree pointer past the data section: the header parses, verification does not.
    let mut bad = good.clone();
    bad[0] = 0xff;
    bad[1] = 0xff;
    bad[2] = 0xf0;
    let e = with_database(&bad);
    assert!(e.contains("is not a valid MaxMind DB file"), "{e}");
    assert_eq!(with_database(&good), "compiled");
}

/// Regression caught: a database that calls itself ASN but whose records carry no `u32`
/// `autonomous_system_number` (another vendor's field names, or the number as text) loads
/// and answers `None` for every client, so an `in` blocklist blocks nobody and a `not_in`
/// allowlist blocks everybody, while validate says ok.
#[test]
fn a_database_whose_records_have_no_as_number_is_refused() {
    use make_test_mmdb::{DATABASE_TYPE, Record, build};
    let other = build(
        DATABASE_TYPE,
        &[
            ("192.0.2.0", 24, Record::OtherName("asn", 64500)),
            ("198.51.100.0", 24, Record::OrgOnly("Anvil Test No Number")),
            ("2001:db8::", 32, Record::OtherName("asn", 64503)),
        ],
    );
    let e = with_database(&other);
    assert!(
        e.contains("has no record with an autonomous_system_number"),
        "{e}"
    );
    assert!(e.contains("db.mmdb"), "{e}");
    let text = build(
        DATABASE_TYPE,
        &[("192.0.2.0", 24, Record::NumberAsText("AS64500"))],
    );
    let e = with_database(&text);
    assert!(
        e.contains("autonomous_system_number that is not an unsigned 32-bit number"),
        "{e}"
    );
    assert!(e.contains("db.mmdb"), "{e}");
    // A record without the number ahead of one with it is fine (the committed fixture
    // has one), and so is a wrong-shape record after a good one.
    let mixed = build(
        DATABASE_TYPE,
        &[
            ("192.0.2.0", 24, Record::OrgOnly("Anvil Test No Number")),
            (
                "198.51.100.0",
                24,
                Record::Asn(64501, "Anvil Test Network B"),
            ),
            ("203.0.113.0", 24, Record::OtherName("asn", 1)),
        ],
    );
    assert_eq!(with_database(&mixed), "compiled");
}

/// Regression caught: a database decoded lazily panics or loops on hostile bytes, at load
/// or on a lookup. Any mutation of the fixture loads and answers, or is refused.
#[test]
fn mutated_database_never_panics() {
    use proptest::prelude::*;
    let good = make_test_mmdb::fixture();
    let addrs: Vec<IpAddr> = [
        "192.0.2.1",
        "198.51.100.1",
        "203.0.113.1",
        "203.0.113.200",
        "2001:db8::1",
        "10.0.0.1",
        "::ffff:192.0.2.1",
        "::1",
    ]
    .iter()
    .map(|s| ip(s))
    .collect();
    let mut runner = proptest::test_runner::TestRunner::new(ProptestConfig {
        cases: 2000,
        ..ProptestConfig::default()
    });
    let len = good.len();
    runner
        .run(
            &proptest::collection::vec((0..len, any::<u8>()), 1..8),
            |edits| {
                let mut bytes = good.clone();
                for (at, b) in edits {
                    bytes[at] = b;
                }
                if let Ok(db) = AsnLookup::from_bytes(Arc::from(bytes)) {
                    for a in &addrs {
                        let _ = db.lookup(*a);
                    }
                }
                Ok(())
            },
        )
        .unwrap();
    // Every single byte set to each of a few values, exhaustively.
    for at in 0..len {
        for b in [0x00, 0x01, 0x1d, 0x20, 0x3f, 0x7f, 0x80, 0xe0, 0xff] {
            let mut bytes = good.clone();
            bytes[at] = b;
            if let Ok(db) = AsnLookup::from_bytes(Arc::from(bytes)) {
                for a in &addrs {
                    let _ = db.lookup(*a);
                }
            }
        }
    }
}

// The cache.

/// Regression caught: a "no match" answer is not stored (or is stored but read as a miss),
/// so a flood of addresses outside the database re-queries the reader on every request.
#[test]
fn no_match_is_cached_not_bypassed() {
    let db = lookup_a();
    let counting = Counting::new(&db);
    let clock = Arc::new(FakeClock::new(0));
    let cache = AsnCache::new(100, Duration::from_secs(600), clock.clone());
    for _ in 0..5 {
        assert_eq!(cache.get_or_lookup(ip("10.9.8.7"), &counting), None);
        clock.advance(1_000);
    }
    assert_eq!(counting.calls(), 1, "a cached no-match was looked up again");
    assert_eq!(cache.len(), 1);
    // And through the policy: no match fails `in` and matches `not_in`, every time.
    let p = compile(&config(
        "",
        &rule("{ any = [{ asn = { in = [64500] } }, { not = { asn = { not_in = [64501] } } }] }"),
    ));
    for _ in 0..3 {
        assert_eq!(req("10.9.8.7").status(&p), 204);
    }
    assert_eq!(p.asn_cache_len(), Some(1));
}

/// Regression caught: entries never expire, so a replaced answer (or a database's later
/// view) is never seen; or they expire early and the cache saves nothing.
#[test]
fn cache_entry_expires_after_ttl() {
    let (a, b) = (lookup_a(), lookup_b());
    let clock = Arc::new(FakeClock::new(5_000));
    let cache = AsnCache::new(100, Duration::from_secs(600), clock.clone());
    let addr = ip("192.0.2.77");
    assert_eq!(cache.get_or_lookup(addr, &a), Some(64500));
    clock.advance(599_999);
    let counting_b = Counting::new(&b);
    assert_eq!(
        cache.get_or_lookup(addr, &counting_b),
        Some(64500),
        "expired early"
    );
    assert_eq!(counting_b.calls(), 0);
    clock.advance(1);
    assert_eq!(
        cache.get_or_lookup(addr, &counting_b),
        Some(64510),
        "never expired"
    );
    assert_eq!(counting_b.calls(), 1);
    assert_eq!(cache.len(), 1);
}

/// Regression caught: the bound is per shard rounded up (so the total exceeds
/// `asn_cache_size`), or eviction leaves stale bookkeeping that grows without bound.
#[test]
fn cache_bounded_by_asn_cache_size() {
    let db = lookup_a();
    let clock = Arc::new(FakeClock::new(0));
    for size in [1usize, 2, 63, 64, 65, 100, 1000] {
        let cache = AsnCache::new(size, Duration::from_secs(600), clock.clone());
        assert_eq!(cache.capacity(), size);
        for i in 0..(size as u32 * 5 + 300) {
            let addr = IpAddr::from((0x0a00_0000u32 | i).to_be_bytes());
            cache.get_or_lookup(addr, &db);
            assert!(cache.len() <= size, "size {size}: {} entries", cache.len());
        }
        // Expired entries refreshed in place do not add entries either.
        clock.advance(600_000);
        for i in 0..(size as u32 * 3) {
            let addr = IpAddr::from((0x0a00_0000u32 | i).to_be_bytes());
            cache.get_or_lookup(addr, &db);
        }
        assert!(cache.len() <= size, "size {size}: {} entries", cache.len());
        assert!(!cache.is_empty());
    }
}

/// Regression caught: a panic in one lookup poisons the cache for every later request
/// (a `std::sync::Mutex` held across the lookup and unwrapped), or the bound breaks under
/// concurrent inserts.
#[test]
fn concurrent_flood_stays_bounded_and_survives_a_panicking_source() {
    struct Panics;
    impl AsnSource for Panics {
        fn lookup(&self, _: IpAddr) -> Option<u32> {
            panic!("source failed");
        }
    }
    let db = lookup_a();
    let cache = AsnCache::new(500, Duration::from_secs(600), Arc::new(FakeClock::new(0)));
    std::thread::scope(|s| {
        for t in 0..8u32 {
            let (cache, db) = (&cache, &db);
            s.spawn(move || {
                for i in 0..5_000u32 {
                    let addr = IpAddr::from((0x0a00_0000u32 | (t << 16) | i).to_be_bytes());
                    cache.get_or_lookup(addr, db);
                }
            });
        }
    });
    assert!(cache.len() <= 500);
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        cache.get_or_lookup(ip("192.0.2.1"), &Panics)
    }));
    assert!(r.is_err());
    // The cache still works afterwards.
    assert_eq!(cache.get_or_lookup(ip("192.0.2.1"), &db), Some(64500));
}

/// Regression caught: the shard lock is held while the database is read, so one slow
/// lookup stalls every other request in its shard (with size 1 there is one shard).
#[test]
fn no_lock_is_held_during_a_lookup() {
    use std::sync::mpsc;
    struct Blocking {
        entered: mpsc::SyncSender<()>,
        release: std::sync::Mutex<mpsc::Receiver<()>>,
        timed_out: std::sync::atomic::AtomicBool,
    }
    impl AsnSource for Blocking {
        fn lookup(&self, _: IpAddr) -> Option<u32> {
            let _ = self.entered.send(());
            let rx = self.release.lock().unwrap();
            if rx.recv_timeout(Duration::from_secs(5)).is_err() {
                self.timed_out.store(true, Ordering::SeqCst);
            }
            Some(1)
        }
    }
    let (entered_tx, entered_rx) = mpsc::sync_channel(1);
    let (release_tx, release_rx) = mpsc::channel();
    let slow = Blocking {
        entered: entered_tx,
        release: std::sync::Mutex::new(release_rx),
        timed_out: std::sync::atomic::AtomicBool::new(false),
    };
    let db = lookup_a();
    let cache = AsnCache::new(1, Duration::from_secs(60), Arc::new(FakeClock::new(0)));
    std::thread::scope(|s| {
        let (cache, slow) = (&cache, &slow);
        let t = s.spawn(move || cache.get_or_lookup(ip("10.0.0.1"), slow));
        entered_rx.recv().unwrap();
        // The slow lookup is in progress: another address in the same shard still answers.
        assert_eq!(cache.get_or_lookup(ip("192.0.2.1"), &db), Some(64500));
        release_tx.send(()).unwrap();
        assert_eq!(t.join().unwrap(), Some(1));
    });
    assert!(
        !slow.timed_out.load(Ordering::SeqCst),
        "the lookup held the shard lock"
    );
}

/// Regression caught: `explain` (which runs over the live policy in the server) fills or
/// refreshes the live cache, so a diagnostic changes what traffic sees.
#[test]
fn explain_does_not_touch_the_cache_and_evaluate_does() {
    let p = compile(&config("", &rule("{ asn = { in = [64500] } }")));
    assert_eq!(p.asn_cache_len(), Some(0));
    let (d, trace) = req("192.0.2.9").with(|f| p.explain("l", f, &NoCounters));
    assert!(matches!(d.outcome, Outcome::Respond { status, .. } if status.as_u16() == 418));
    assert!(
        trace.iter().any(|l| l.contains("rule 1: matched")),
        "{trace:?}"
    );
    assert_eq!(p.asn_cache_len(), Some(0), "explain wrote to the cache");
    assert_eq!(req("192.0.2.9").status(&p), 418);
    assert_eq!(p.asn_cache_len(), Some(1), "evaluate did not use the cache");
}

/// Regression caught: a cached address shows up in the `Debug` output of the cache, the
/// database or the policy that holds them.
#[test]
fn debug_output_shows_no_address() {
    let p = compile(&config("", &rule("{ asn = { in = [64500] } }")));
    assert_eq!(req("192.0.2.123").status(&p), 418);
    assert_eq!(req("2001:db8::abcd").status(&p), 204);
    let text = format!("{p:?}");
    for needle in [
        "192.0.2.123",
        "2001:db8::abcd",
        "192, 0, 2, 123",
        "[192, 0, 2",
    ] {
        assert!(
            !text.contains(needle),
            "the policy's Debug output shows a client address"
        );
    }
    let cache = AsnCache::new(10, Duration::from_secs(1), Arc::new(FakeClock::new(0)));
    cache.get_or_lookup(ip("192.0.2.123"), &lookup_a());
    let text = format!("{cache:?} {:?}", lookup_a());
    assert!(
        !text.contains("192"),
        "the cache's Debug output shows a client address"
    );
}

/// Regression caught: the digest (`show-config`) hashes only the database's path and size,
/// so a database replaced by another of the same size reports the same digest.
#[test]
fn digest_covers_the_database_bytes() {
    // One directory: the paths, and so everything but the bytes, stay the same.
    let dir = tempfile::tempdir().unwrap();
    let digest = |bytes: &[u8]| {
        std::fs::write(dir.path().join("db.mmdb"), bytes).unwrap();
        let path = dir.path().join("anvil.toml");
        std::fs::write(
            &path,
            "[asn]\ndatabase = \"db.mmdb\"\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n",
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        Policy::compile(&loaded).unwrap().digest().to_owned()
    };
    let a = make_test_mmdb::fixture();
    let renamed = make_test_mmdb::build(
        make_test_mmdb::DATABASE_TYPE,
        &[(
            "192.0.2.0",
            24,
            make_test_mmdb::Record::Asn(64599, "Anvil Test Network Z"),
        )],
    );
    let original = make_test_mmdb::build(
        make_test_mmdb::DATABASE_TYPE,
        &[(
            "192.0.2.0",
            24,
            make_test_mmdb::Record::Asn(64500, "Anvil Test Network A"),
        )],
    );
    assert_eq!(renamed.len(), original.len());
    assert_ne!(digest(&renamed), digest(&original));
    assert_eq!(digest(&a), digest(&a));
}
