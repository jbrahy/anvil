//! The order scheduler: due work, limits, fall-through, backoff, staging-first retry, ARI
//! renewal, order log lines and expiry alerts. A fake clock and a fake issuer drive every
//! test except `ari_window_respected`, which talks to Pebble on loopback. Nothing here
//! contacts a real CA.

mod common;

use anvil_acme::dns::DnsSolver;
use anvil_acme::scheduler::{
    BoxFuture, Ca, Clock, Issuer, OrderError, Renew, RenewalWindow, Scheduler, SchedulerHandle,
};
use anvil_acme::store::{ManagedStore, Meta};
use anvil_acme::{AcmeError, AcmeSettings, CertRequest, Challenge, Challenges, Issued};
use std::collections::HashSet;
use std::io::Write;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

const FAKE_ACCOUNT: &str = "fake-account.json";

fn t0() -> OffsetDateTime {
    OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap()
}

// ---------------------------------------------------------------------------------------
// Fakes

struct FakeClock(Mutex<OffsetDateTime>);

impl FakeClock {
    fn at(t: OffsetDateTime) -> Arc<FakeClock> {
        Arc::new(FakeClock(Mutex::new(t)))
    }
    fn set(&self, t: OffsetDateTime) {
        *self.0.lock().unwrap() = t;
    }
    fn advance(&self, d: Duration) {
        *self.0.lock().unwrap() += d;
    }
}

impl Clock for FakeClock {
    fn now(&self) -> OffsetDateTime {
        *self.0.lock().unwrap()
    }
}

#[derive(Debug, Clone)]
struct Call {
    at: OffsetDateTime,
    ca: Ca,
    names: Vec<String>,
    challenge: Challenge,
    replaces: bool,
}

type FailRule = Box<dyn Fn(&Call) -> Option<AcmeError> + Send + Sync>;

/// Issues self-signed certificates (valid 90 days from the fake clock) unless `fail` says
/// otherwise, and records every call.
struct FakeIssuer {
    clock: Arc<FakeClock>,
    staging: bool,
    fail: Mutex<FailRule>,
    calls: Mutex<Vec<Call>>,
    in_flight: AtomicUsize,
    max_in_flight: AtomicUsize,
    /// Names in orders now running; `overlap` is set when an order starts for one of them.
    active: Mutex<HashSet<String>>,
    overlap: std::sync::atomic::AtomicBool,
    /// When set, each order signals the first and waits for the second.
    gate: Mutex<Option<(Arc<tokio::sync::Notify>, Arc<tokio::sync::Notify>)>>,
    /// The `Retry-After` attached to every failure.
    retry_after: Mutex<Option<OffsetDateTime>>,
    /// Names issued with a key that does not match the chain.
    bad_key: Mutex<HashSet<String>>,
    /// Names whose order panics.
    panic_on: Mutex<HashSet<String>>,
    /// How long issued certificates are valid.
    validity: Mutex<Duration>,
    /// The renewal window `renewal_info` answers with; none: an error.
    window: Mutex<Option<(OffsetDateTime, OffsetDateTime)>>,
}

impl FakeIssuer {
    fn new(clock: &Arc<FakeClock>) -> Arc<FakeIssuer> {
        FakeIssuer::with(clock, false, Box::new(|_| None))
    }
    fn with(clock: &Arc<FakeClock>, staging: bool, fail: FailRule) -> Arc<FakeIssuer> {
        Arc::new(FakeIssuer {
            clock: clock.clone(),
            staging,
            fail: Mutex::new(fail),
            calls: Mutex::new(Vec::new()),
            in_flight: AtomicUsize::new(0),
            max_in_flight: AtomicUsize::new(0),
            active: Mutex::new(HashSet::new()),
            overlap: std::sync::atomic::AtomicBool::new(false),
            gate: Mutex::new(None),
            retry_after: Mutex::new(None),
            bad_key: Mutex::new(HashSet::new()),
            panic_on: Mutex::new(HashSet::new()),
            validity: Mutex::new(Duration::days(90)),
            window: Mutex::new(None),
        })
    }
    fn set_fail(&self, fail: FailRule) {
        *self.fail.lock().unwrap() = fail;
    }
    fn calls(&self) -> Vec<Call> {
        self.calls.lock().unwrap().clone()
    }
    fn calls_for(&self, name: &str) -> Vec<Call> {
        self.calls()
            .into_iter()
            .filter(|c| c.names.iter().any(|n| n == name))
            .collect()
    }
}

fn challenge_failed() -> AcmeError {
    AcmeError::Challenge {
        problem_type: Some("urn:ietf:params:acme:error:connection".into()),
    }
}

/// A self-signed pair for `names`, valid from `nb` to `na`. `issuer_cn` names the issuer.
fn pair(names: &[String], nb: OffsetDateTime, na: OffsetDateTime, issuer_cn: &str) -> Issued {
    let mut params = rcgen::CertificateParams::new(names.to_vec()).unwrap();
    params.not_before = nb;
    params.not_after = na;
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, issuer_cn);
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    Issued {
        chain_pem: cert.pem(),
        key_pem: Zeroizing::new(key.serialize_pem()),
        not_after: na,
    }
}

impl Issuer for FakeIssuer {
    fn account(&self) -> &str {
        FAKE_ACCOUNT
    }
    fn has_staging(&self) -> bool {
        self.staging
    }
    fn issue<'a>(
        &'a self,
        ca: Ca,
        names: &'a [String],
        challenge: Challenge,
        _responder: &'a dyn Challenges,
        _dns: Option<&'a anvil_acme::dns::DnsSolver>,
        replaces: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Issued, OrderError>> {
        Box::pin(async move {
            let now = self.clock.now();
            let call = Call {
                at: now,
                ca,
                names: names.to_vec(),
                challenge,
                replaces: replaces.is_some(),
            };
            self.calls.lock().unwrap().push(call.clone());
            if self.panic_on.lock().unwrap().contains(&names[0]) {
                panic!("injected panic in the fake issuer");
            }
            let gate = self.gate.lock().unwrap().clone();
            if let Some((entered, release)) = gate {
                entered.notify_one();
                release.notified().await;
            }
            let n = self.in_flight.fetch_add(1, Ordering::SeqCst) + 1;
            self.max_in_flight.fetch_max(n, Ordering::SeqCst);
            {
                let mut active = self.active.lock().unwrap();
                for name in names {
                    if !active.insert(name.clone()) {
                        self.overlap.store(true, Ordering::SeqCst);
                    }
                }
            }
            tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            {
                let mut active = self.active.lock().unwrap();
                for name in names {
                    active.remove(name);
                }
            }
            self.in_flight.fetch_sub(1, Ordering::SeqCst);
            if let Some(error) = (self.fail.lock().unwrap())(&call) {
                return Err(OrderError {
                    error,
                    retry_after: *self.retry_after.lock().unwrap(),
                });
            }
            let cn = match ca {
                Ca::Production => "fake production",
                Ca::Staging => "fake staging",
            };
            let validity = *self.validity.lock().unwrap();
            let mut issued = pair(names, now, now + validity, cn);
            if self.bad_key.lock().unwrap().contains(&names[0]) {
                issued.key_pem = pair(names, now, now + validity, cn).key_pem;
            }
            Ok(issued)
        })
    }
    fn renewal_info<'a>(
        &'a self,
        _chain_pem: &'a str,
    ) -> BoxFuture<'a, Result<RenewalWindow, AcmeError>> {
        let window = *self.window.lock().unwrap();
        Box::pin(async move {
            match window {
                Some((start, end)) => Ok(RenewalWindow {
                    start,
                    end,
                    explanation_url: None,
                }),
                None => Err(AcmeError::Protocol("no ARI in the fake")),
            }
        })
    }
}

#[derive(Clone, Default)]
struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    fn lines(&self) -> Vec<serde_json::Value> {
        String::from_utf8(self.0.lock().unwrap().clone())
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("{e}: {l}")))
            .collect()
    }
    fn orders_for(&self, cert: &str) -> Vec<serde_json::Value> {
        self.lines()
            .into_iter()
            .filter(|l| l["event"] == "acme_order" && l["cert"] == cert)
            .collect()
    }
}

/// A challenge sink nothing reads: the fake issuer never publishes.
struct NoChallenges;

impl Challenges for NoChallenges {
    fn http01_put(&self, _: &str, _: &str) -> bool {
        true
    }
    fn tls_alpn01_put(&self, _: &str, _: [u8; 32]) -> bool {
        true
    }
    fn remove_http01(&self, _: &str) {}
    fn remove_tls_alpn01(&self, _: &str, _: &[u8; 32]) {}
}

// ---------------------------------------------------------------------------------------
// Helpers

fn settings(store: &Path) -> AcmeSettings {
    AcmeSettings {
        email: "ops@example.test".into(),
        ca: "https://localhost:1/dir".into(),
        staging_ca: None,
        store: store.to_path_buf(),
        ca_roots_file: None,
        http_port: 80,
        tls_port: 443,
        orders_per_hour: 30,
        concurrent_orders: 4,
        per_domain_per_week: 40,
        alert_days: 14,
        expect_addresses: Vec::new(),
        dns_resolvers: Vec::new(),
        nameserver_port: 53,
        dns: Vec::new(),
    }
}

fn s(names: &[&str]) -> Vec<String> {
    names.iter().map(|n| n.to_string()).collect()
}

const BOTH: [Challenge; 2] = [Challenge::TlsAlpn01, Challenge::Http01];

fn req(name: &str) -> CertRequest {
    CertRequest {
        dir: name.to_string(),
        names: vec![name.to_string()],
        challenges: BOTH.to_vec(),
    }
}

struct Rig {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    settings: AcmeSettings,
    clock: Arc<FakeClock>,
    issuer: Arc<FakeIssuer>,
    log: LogBuf,
    issued: Arc<Mutex<Vec<String>>>,
    dns: Option<Arc<DnsSolver>>,
    sched: SchedulerHandle,
}

impl Rig {
    fn new(
        cfg: impl FnOnce(&mut AcmeSettings),
        issuer: impl FnOnce(&Arc<FakeClock>) -> Arc<FakeIssuer>,
    ) -> Rig {
        Rig::seeded(cfg, issuer, |_| {})
    }

    /// `seed` runs on the store before the scheduler opens it.
    fn seeded(
        cfg: impl FnOnce(&mut AcmeSettings),
        issuer: impl FnOnce(&Arc<FakeClock>) -> Arc<FakeIssuer>,
        seed: impl FnOnce(&ManagedStore),
    ) -> Rig {
        Rig::with_dns(cfg, issuer, seed, None)
    }

    /// `seeded`, with a DNS solver (`expect_addresses` comes from the settings).
    fn with_dns(
        cfg: impl FnOnce(&mut AcmeSettings),
        issuer: impl FnOnce(&Arc<FakeClock>) -> Arc<FakeIssuer>,
        seed: impl FnOnce(&ManagedStore),
        dns: Option<Arc<DnsSolver>>,
    ) -> Rig {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        let store = ManagedStore::open(&root).unwrap();
        seed(&store);
        let mut settings = settings(&root);
        cfg(&mut settings);
        let clock = FakeClock::at(t0());
        let issuer = issuer(&clock);
        let log = LogBuf::default();
        let issued = Arc::new(Mutex::new(Vec::new()));
        let seen = issued.clone();
        let sched = Scheduler::new(
            settings.clone(),
            store,
            issuer.clone(),
            Arc::new(NoChallenges),
            Box::new(move |dir: &str| seen.lock().unwrap().push(dir.to_string())),
            clock.clone(),
            Box::new(log.clone()),
            dns.clone(),
            settings.expect_addresses.clone(),
        );
        Rig {
            _tmp: tmp,
            root,
            settings,
            clock,
            issuer,
            log,
            issued,
            dns,
            sched,
        }
    }

    /// A new scheduler on the same store, clock, issuer and log, as after a restart.
    fn restart(&mut self) {
        let seen = self.issued.clone();
        self.sched = Scheduler::new(
            self.settings.clone(),
            ManagedStore::open(&self.root).unwrap(),
            self.issuer.clone(),
            Arc::new(NoChallenges),
            Box::new(move |dir: &str| seen.lock().unwrap().push(dir.to_string())),
            self.clock.clone(),
            Box::new(self.log.clone()),
            self.dns.clone(),
            self.settings.expect_addresses.clone(),
        );
    }

    /// Ticks until a tick starts no order (fall-through retries run at once).
    async fn settle(&self) {
        for _ in 0..1000 {
            if self.sched.run_once().await == 0 {
                return;
            }
        }
        panic!("the scheduler never went idle");
    }

    fn meta(&self, dir: &str) -> Option<Meta> {
        ManagedStore::open(&self.root)
            .unwrap()
            .read_meta(dir)
            .unwrap()
    }

    fn issued(&self) -> Vec<String> {
        self.issued.lock().unwrap().clone()
    }
}

struct Seed<'a> {
    dir: &'a str,
    names: &'a [&'a str],
    nb: OffsetDateTime,
    na: OffsetDateTime,
    ari: Option<(OffsetDateTime, OffsetDateTime)>,
    failures: u32,
    next_attempt: Option<OffsetDateTime>,
    account: &'a str,
    broken: bool,
}

impl Seed<'_> {
    fn new<'a>(
        dir: &'a str,
        names: &'a [&'a str],
        nb: OffsetDateTime,
        na: OffsetDateTime,
    ) -> Seed<'a> {
        Seed {
            dir,
            names,
            nb,
            na,
            ari: None,
            failures: 0,
            next_attempt: None,
            account: FAKE_ACCOUNT,
            broken: false,
        }
    }

    fn write(&self, store: &ManagedStore) {
        let names = s(self.names);
        let mut p = pair(&names, self.nb, self.na, "seed");
        if self.broken {
            // A key that does not match the chain.
            p.key_pem = pair(&names, self.nb, self.na, "other").key_pem;
        }
        let meta = Meta {
            names,
            issuer: "seed".into(),
            not_before: self.nb,
            not_after: self.na,
            ari_window: self.ari,
            ari_explanation_url: None,
            challenge: Challenge::Http01,
            account: self.account.into(),
            last_error: None,
            failures: self.failures,
            next_attempt: self.next_attempt,
            renewal: false,
        };
        store
            .write_cert(self.dir, &p.chain_pem, &p.key_pem, &meta)
            .unwrap();
    }
}

/// An unmanaged directory: a pair and no meta.toml.
fn unmanaged(root: &Path, dir: &str, names: &[&str], na: OffsetDateTime) {
    use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
    let d = root.join("certs").join(dir);
    std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    let p = pair(&s(names), na - Duration::days(90), na, "unmanaged");
    std::fs::write(d.join("fullchain.pem"), &p.chain_pem).unwrap();
    std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(d.join("privkey.pem"))
        .unwrap()
        .write_all(p.key_pem.as_bytes())
        .unwrap();
}

fn names_ordered(issuer: &FakeIssuer) -> HashSet<String> {
    issuer.calls().into_iter().flat_map(|c| c.names).collect()
}

fn ts(v: &serde_json::Value) -> OffsetDateTime {
    OffsetDateTime::parse(
        v.as_str().unwrap(),
        &time::format_description::well_known::Rfc3339,
    )
    .unwrap()
}

// ---------------------------------------------------------------------------------------
// Tests

/// Regression caught: the tick orders the wrong set: a cert whose ARI window has not opened,
/// a young cert without ARI, an unmanaged directory (served, never renewed), or a name still
/// in backoff; or it misses a new name, an opened window, two thirds of lifetime, a passed
/// next_attempt, or a managed directory whose pair no longer loads.
#[tokio::test]
async fn due_work_selection() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |c| c.concurrent_orders = 10,
        FakeIssuer::new,
        |store| {
            let mut x = Seed::new(
                "ari-open.example",
                &["ari-open.example"],
                t - d(60),
                t + d(30),
            );
            x.ari = Some((t - Duration::hours(1), t - Duration::minutes(1)));
            x.write(store);
            let mut x = Seed::new(
                "ari-closed.example",
                &["ari-closed.example"],
                t - d(60),
                t + d(30),
            );
            x.ari = Some((t + d(1), t + d(2)));
            x.write(store);
            Seed::new(
                "twothirds.example",
                &["twothirds.example"],
                t - d(61),
                t + d(29),
            )
            .write(store);
            Seed::new("young.example", &["young.example"], t - d(10), t + d(80)).write(store);
            let mut x = Seed::new("broken.example", &["broken.example"], t - d(10), t + d(80));
            x.broken = true;
            x.write(store);
            let mut x = Seed::new(
                "retry-due.example",
                &["retry-due.example"],
                t - d(61),
                t + d(29),
            );
            x.failures = 2;
            x.next_attempt = Some(t - Duration::minutes(1));
            x.write(store);
            let mut x = Seed::new(
                "retry-later.example",
                &["retry-later.example"],
                t - d(61),
                t + d(29),
            );
            x.failures = 2;
            x.next_attempt = Some(t + Duration::hours(1));
            x.write(store);
        },
    );
    unmanaged(
        &rig.root,
        "unmanaged.example",
        &["unmanaged.example"],
        t + d(5),
    );
    let all = [
        "new.example",
        "ari-open.example",
        "ari-closed.example",
        "twothirds.example",
        "young.example",
        "broken.example",
        "retry-due.example",
        "retry-later.example",
        "unmanaged.example",
    ];
    rig.sched.set_plan(all.iter().map(|n| req(n)).collect());
    rig.sched.run_once().await;
    let want: HashSet<String> = [
        "new.example",
        "ari-open.example",
        "twothirds.example",
        "broken.example",
        "retry-due.example",
    ]
    .iter()
    .map(|n| n.to_string())
    .collect();
    assert_eq!(names_ordered(&rig.issuer), want);
}

/// Regression caught: one name that always fails starves or delays the others, failures
/// are not counted against the hourly cap, more than `concurrent_orders` run at once, or
/// the failing name retries off the 1, 2, 4, 8 ... minute schedule.
#[tokio::test]
async fn failures_isolated_and_capped() {
    let fail = "a-fail.example";
    let rig = Rig::new(
        |c| {
            c.orders_per_hour = 30;
            c.concurrent_orders = 4;
            c.per_domain_per_week = 1000;
        },
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(move |c: &Call| (c.names[0] == fail).then(challenge_failed)),
            )
        },
    );
    let ok: Vec<String> = (0..50).map(|i| format!("ok{i:02}.example")).collect();
    let mut plan = vec![req(fail)];
    plan.extend(ok.iter().map(|n| req(n)));
    rig.sched.set_plan(plan);
    for _ in 0..240 {
        rig.settle().await;
        rig.clock.advance(Duration::minutes(1));
    }

    // Every good name was issued exactly once, at the first try.
    let calls = rig.issuer.calls();
    for n in &ok {
        let mine: Vec<&Call> = calls.iter().filter(|c| &c.names[0] == n).collect();
        assert_eq!(mine.len(), 1, "{n}: {mine:?}");
        assert!(rig.meta(n).is_some(), "{n} not stored");
    }
    // No rolling hour holds more than 30 orders, failures included.
    for c in &calls {
        let in_hour = calls
            .iter()
            .filter(|o| o.at >= c.at && o.at < c.at + Duration::hours(1))
            .count();
        assert!(in_hour <= 30, "{in_hour} orders in the hour from {}", c.at);
    }
    assert!(rig.issuer.max_in_flight.load(Ordering::SeqCst) <= 4);

    // The failing name: each round tries both challenges, then waits exactly 1, 2, 4 ...
    // minutes, and never starts a round before its next_attempt.
    let lines = rig.log.orders_for(fail);
    let rounds: Vec<&serde_json::Value> = lines
        .iter()
        .filter(|l| l["result"] == "failed" && l["challenge"] == "http-01")
        .collect();
    assert!(rounds.len() >= 6, "{} rounds", rounds.len());
    let mut wait = Duration::minutes(1);
    for r in &rounds {
        assert_eq!(ts(&r["next_attempt"]) - ts(&r["ts"]), wait, "{r}");
        wait = std::cmp::min(wait * 2i32, Duration::days(1));
    }
    let fail_calls = rig.issuer.calls_for(fail);
    for w in rounds.windows(2) {
        let next = ts(&w[0]["next_attempt"]);
        let after = ts(&w[0]["ts"]);
        assert!(
            !fail_calls.iter().any(|c| c.at > after && c.at < next),
            "an attempt inside the backoff after {after}"
        );
    }
}

/// Regression caught: a name over the per-registered-domain cap is recorded as a failure
/// (backoff, staging) instead of waiting, the cap counts per name instead of per
/// registered domain, or the rolling week never frees a slot.
#[tokio::test]
async fn per_domain_cap_defers_not_fails() {
    let rig = Rig::new(|c| c.per_domain_per_week = 2, FakeIssuer::new);
    rig.sched.set_plan(vec![
        req("a.example.com"),
        req("b.example.com"),
        req("c.example.com"),
        req("other.example.net"),
    ]);
    rig.settle().await;
    let got = names_ordered(&rig.issuer);
    assert!(got.contains("a.example.com") && got.contains("b.example.com"));
    assert!(got.contains("other.example.net"));
    assert!(!got.contains("c.example.com"));
    let c = rig.log.orders_for("c.example.com");
    assert_eq!(c.len(), 1, "one skipped line per deferral: {c:?}");
    assert_eq!(c[0]["result"], "skipped");
    // Still deferred, never failed, through the week.
    rig.clock.advance(Duration::days(6));
    rig.settle().await;
    assert!(!names_ordered(&rig.issuer).contains("c.example.com"));
    assert!(
        rig.log
            .orders_for("c.example.com")
            .iter()
            .all(|l| l["result"] == "skipped")
    );
    rig.clock
        .set(t0() + Duration::days(7) + Duration::seconds(1));
    rig.settle().await;
    assert!(names_ordered(&rig.issuer).contains("c.example.com"));
    assert_eq!(rig.meta("c.example.com").unwrap().failures, 0);
}

/// Regression caught: a failed TLS-ALPN-01 order backs off without trying HTTP-01, the
/// stored meta records the wrong challenge, a fully failed name is retried before its
/// backoff, or never retried after it.
#[tokio::test]
async fn fallthrough_then_backoff() {
    let rig = Rig::new(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| {
                    let fails = c.names[0] == "both.example"
                        || (c.names[0] == "alpn.example" && c.challenge == Challenge::TlsAlpn01);
                    fails.then(challenge_failed)
                }),
            )
        },
    );
    rig.sched
        .set_plan(vec![req("alpn.example"), req("both.example")]);
    rig.settle().await;

    let alpn: Vec<Challenge> = rig
        .issuer
        .calls_for("alpn.example")
        .iter()
        .map(|c| c.challenge)
        .collect();
    assert_eq!(alpn, BOTH.to_vec());
    assert_eq!(
        rig.meta("alpn.example").unwrap().challenge,
        Challenge::Http01
    );
    assert_eq!(rig.issued(), vec!["alpn.example".to_string()]);
    let lines = rig.log.orders_for("alpn.example");
    assert_eq!(lines[0]["result"], "failed");
    assert_eq!(lines[0]["challenge"], "tls-alpn-01");
    assert_eq!(lines[1]["result"], "issued");
    assert_eq!(lines[1]["challenge"], "http-01");

    assert_eq!(rig.issuer.calls_for("both.example").len(), 2);
    rig.clock.advance(Duration::seconds(59));
    rig.settle().await;
    assert_eq!(
        rig.issuer.calls_for("both.example").len(),
        2,
        "retried inside backoff"
    );
    rig.clock.advance(Duration::seconds(1));
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for("both.example").len(), 4);
}

/// Regression caught: after three failed production orders production is hammered again,
/// staging is waited for until three whole rounds failed (each round can spend two
/// production authorizations), the staging certificate is installed, production is tried
/// although staging failed, or staging is never used.
#[tokio::test]
async fn staging_first_after_three_failures() {
    let name = "flaky.example";
    let rig = Rig::new(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                true,
                Box::new(|c: &Call| (c.ca == Ca::Production).then(challenge_failed)),
            )
        },
    );
    let round = |from: usize| -> Vec<(Ca, Challenge)> {
        rig.issuer.calls()[from..]
            .iter()
            .map(|c| (c.ca, c.challenge))
            .collect()
    };
    use Ca::{Production as P, Staging as S};
    use Challenge::{Http01 as H, TlsAlpn01 as A};
    rig.sched.set_plan(vec![req(name)]);
    // Round 1: production, both challenges: two failed production orders.
    rig.settle().await;
    assert_eq!(round(0), vec![(P, A), (P, H)]);

    // Round 2: the third production failure, then staging first (succeeds, not installed)
    // and production again (fails).
    rig.clock.advance(Duration::minutes(1));
    rig.settle().await;
    assert_eq!(round(2), vec![(P, A), (S, H), (P, H)]);
    assert!(
        rig.meta(name).is_none(),
        "the staging certificate was installed"
    );
    assert!(rig.issued().is_empty());

    // Round 3: staging first from the start.
    rig.clock.advance(Duration::minutes(2));
    rig.settle().await;
    assert_eq!(round(5), vec![(S, A), (P, A), (P, H)]);

    // Round 4: staging fails both challenges, so production is not tried.
    rig.issuer.set_fail(Box::new(|_| Some(challenge_failed())));
    rig.clock.advance(Duration::minutes(4));
    rig.settle().await;
    assert_eq!(round(8), vec![(S, A), (S, H)]);

    // Round 5: staging passes, production passes; the production certificate is installed.
    rig.issuer.set_fail(Box::new(|_| None));
    rig.clock.advance(Duration::minutes(8));
    rig.settle().await;
    assert_eq!(round(10), vec![(S, A), (P, A)]);
    let meta = rig.meta(name).unwrap();
    assert!(meta.issuer.contains("fake production"), "{}", meta.issuer);
    assert_eq!(meta.failures, 0);
}

/// Regression caught: after staging passes on the second challenge, production starts
/// again with the first (which staging just showed cannot pass).
#[tokio::test]
async fn production_starts_with_the_challenge_staging_passed() {
    let name = "flaky.example";
    let rig = Rig::new(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                true,
                Box::new(|c: &Call| {
                    let fails = c.ca == Ca::Production || c.challenge == Challenge::TlsAlpn01;
                    fails.then(challenge_failed)
                }),
            )
        },
    );
    rig.sched.set_plan(vec![req(name)]);
    for wait in [0, 1, 2] {
        rig.clock.advance(Duration::minutes(wait));
        rig.settle().await;
    }
    let round3: Vec<(Ca, Challenge)> = rig.issuer.calls()[5..]
        .iter()
        .map(|c| (c.ca, c.challenge))
        .collect();
    assert_eq!(
        round3,
        vec![
            (Ca::Staging, Challenge::TlsAlpn01),
            (Ca::Staging, Challenge::Http01),
            (Ca::Production, Challenge::Http01),
        ]
    );
}

/// Regression caught: a renewal re-orders names that left the plan (an order the CA may
/// refuse, and a name anvil no longer routes), a certificate whose names all left is still
/// renewed, or `replaces` is sent for a certificate another account issued (the CA
/// refuses the order).
#[tokio::test]
async fn renewal_drops_removed_names() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| {
            Seed::new(
                "multi.example",
                &["multi.example", "gone.example"],
                t - d(61),
                t + d(29),
            )
            .write(store);
            Seed::new("orphan.example", &["orphan.example"], t - d(61), t + d(29)).write(store);
            let mut x = Seed::new(
                "imported.example",
                &["imported.example"],
                t - d(61),
                t + d(29),
            );
            x.account = "certbot.json";
            x.write(store);
        },
    );
    rig.sched
        .set_plan(vec![req("multi.example"), req("imported.example")]);
    rig.settle().await;
    let calls = rig.issuer.calls();
    let multi = calls
        .iter()
        .find(|c| c.names[0] == "multi.example")
        .unwrap();
    assert_eq!(multi.names, s(&["multi.example"]));
    assert!(multi.replaces, "same account: replaces is sent");
    let imported = calls
        .iter()
        .find(|c| c.names[0] == "imported.example")
        .unwrap();
    assert!(
        !imported.replaces,
        "another account: renewed by identifier set"
    );
    assert!(
        calls
            .iter()
            .all(|c| !c.names.contains(&"orphan.example".to_string()))
    );
    assert_eq!(
        rig.meta("multi.example").unwrap().names,
        s(&["multi.example"])
    );
    assert_eq!(rig.meta("imported.example").unwrap().account, FAKE_ACCOUNT);
}

/// Regression caught: two orders sharing a name run at once. TLS-ALPN-01 answers are keyed
/// by name, so one order's challenge would replace the other's and fail it.
#[tokio::test]
async fn no_two_orders_share_a_name() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| {
            Seed::new(
                "lineage-a",
                &["shared.example", "a.example"],
                t - d(61),
                t + d(29),
            )
            .write(store);
            Seed::new(
                "lineage-b",
                &["shared.example", "b.example"],
                t - d(61),
                t + d(29),
            )
            .write(store);
        },
    );
    rig.sched.set_plan(vec![
        req("shared.example"),
        req("a.example"),
        req("b.example"),
    ]);
    rig.settle().await;
    assert!(
        !rig.issuer.overlap.load(Ordering::SeqCst),
        "two orders shared a name"
    );
    let got = names_ordered(&rig.issuer);
    assert!(
        got.contains("a.example") && got.contains("b.example"),
        "{got:?}"
    );
}

/// Regression caught: a renewal keeps sending `replaces` after the CA refused an order
/// carrying it, so a certificate the CA will not let be replaced is never renewed.
#[tokio::test]
async fn replaces_only_on_first_order() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| {
                    c.replaces.then(|| AcmeError::Server {
                        problem_type: Some("urn:ietf:params:acme:error:alreadyReplaced".into()),
                        status: Some(409),
                    })
                }),
            )
        },
        |store| Seed::new("renew.example", &["renew.example"], t - d(61), t + d(29)).write(store),
    );
    rig.sched.set_plan(vec![req("renew.example")]);
    rig.settle().await;
    let sent: Vec<bool> = rig.issuer.calls().iter().map(|c| c.replaces).collect();
    assert_eq!(sent, vec![true, false]);
    assert_eq!(rig.issued(), vec!["renew.example".to_string()]);
}

/// Regression caught: a plan change while an order is in flight drops its result (a valid
/// certificate the CA already counted), or the certificate of a name that left the plan
/// keeps being renewed.
#[tokio::test]
async fn in_flight_order_finishes_after_plan_change() {
    let name = "leaving.example";
    let rig = Rig::new(|_| {}, FakeIssuer::new);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *rig.issuer.gate.lock().unwrap() = Some((entered.clone(), release.clone()));
    rig.sched.set_plan(vec![req(name)]);
    let (started, ()) = tokio::join!(rig.sched.run_once(), async {
        entered.notified().await;
        rig.sched.set_plan(Vec::new());
        release.notify_one();
    });
    assert_eq!(started, 1);
    assert!(
        rig.meta(name).is_some(),
        "the issued certificate was not written"
    );
    assert_eq!(rig.issued(), vec![name.to_string()]);
    *rig.issuer.gate.lock().unwrap() = None;
    rig.clock.advance(Duration::days(80));
    assert_eq!(
        rig.sched.run_once().await,
        0,
        "renewed a name that left the plan"
    );
}

/// What the admin API reports per certificate: an order in flight, failures since the last
/// issuance and when the last order started.
#[tokio::test]
async fn activity_reports_in_flight_failures_and_last_attempt() {
    let (good, bad) = ("good.example", "bad.example");
    let rig = Rig::new(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(move |c: &Call| (c.names[0] == bad).then(challenge_failed)),
            )
        },
    );
    assert!(rig.sched.activity().is_empty());
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *rig.issuer.gate.lock().unwrap() = Some((entered.clone(), release.clone()));
    rig.sched.set_plan(vec![req(good)]);
    tokio::join!(rig.sched.run_once(), async {
        entered.notified().await;
        let a = rig.sched.activity()[good];
        assert!(a.in_flight);
        assert_eq!((a.failures, a.last_attempt), (0, Some(t0())));
        release.notify_one();
    });
    *rig.issuer.gate.lock().unwrap() = None;
    let a = rig.sched.activity()[good];
    assert!(!a.in_flight);
    assert_eq!((a.failures, a.last_attempt), (0, Some(t0())));

    rig.clock.advance(Duration::minutes(1));
    rig.sched.set_plan(vec![req(good), req(bad)]);
    rig.settle().await;
    let a = rig.sched.activity()[bad];
    assert!(!a.in_flight && a.failures > 0);
    assert_eq!(a.last_attempt, Some(t0() + Duration::minutes(1)));
}

/// Regression caught: the CA issues but the store write fails, and the scheduler orders
/// again (falling through to the next challenge, or a new order each round): every round
/// spends a certificate of the CA's duplicate-certificate limit. The issued certificate is
/// kept and only its write is retried, with backoff, until it lands.
#[tokio::test]
async fn write_failure_retries_install_not_order() {
    let name = "nowrite.example";
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| store.crash_times_for_test(anvil_acme::store::CrashPoint::BeforeSwap, 3),
    );
    rig.sched.set_plan(vec![req(name)]);
    // Write attempts at 0, +1, +3 fail; the one at +7 minutes lands.
    for step in [0, 1, 2, 4] {
        rig.clock.advance(Duration::minutes(step));
        rig.settle().await;
    }
    assert_eq!(rig.issuer.calls_for(name).len(), 1, "ordered again");
    let lines = rig.log.orders_for(name);
    let results: Vec<&str> = lines
        .iter()
        .map(|l| l["result"].as_str().unwrap())
        .collect();
    assert_eq!(results, ["failed", "failed", "failed", "issued"]);
    let waits: Vec<Duration> = lines[..3]
        .iter()
        .map(|l| ts(&l["next_attempt"]) - ts(&l["ts"]))
        .collect();
    assert_eq!(waits, [1, 2, 4].map(Duration::minutes));
    assert!(rig.meta(name).is_some());
    assert_eq!(rig.issued(), vec![name.to_string()]);
}

/// Regression caught: an issued key that does not match its chain is written and handed to
/// the live reload, or is kept and its write retried forever (it can never load), so the
/// name is never ordered again.
#[tokio::test]
async fn unloadable_pair_never_installed() {
    let name = "badkey.example";
    let rig = Rig::new(|_| {}, FakeIssuer::new);
    rig.issuer.bad_key.lock().unwrap().insert(name.to_string());
    rig.sched.set_plan(vec![req(name)]);
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for(name).len(), 1);
    // The certificate was dropped: after the backoff the name is ordered afresh.
    rig.clock.advance(Duration::minutes(1));
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for(name).len(), 2, "the bad pair was kept");
    assert!(rig.meta(name).is_none(), "an unloadable pair was written");
    assert!(rig.issued().is_empty());
}

/// Regression caught: an issued certificate that expired while its write kept failing is
/// still retried (it can never serve), so the name is never ordered again.
#[tokio::test]
async fn expired_pending_write_is_dropped() {
    let name = "slowdisk.example";
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| store.crash_at_for_test(anvil_acme::store::CrashPoint::BeforeSwap),
    );
    *rig.issuer.validity.lock().unwrap() = Duration::days(2);
    rig.sched.set_plan(vec![req(name)]);
    // Write retries back off to a day; the one after expiry drops it, then a new order.
    for _ in 0..(5 * 24) {
        rig.settle().await;
        rig.clock.advance(Duration::hours(1));
    }
    assert!(
        rig.issuer.calls_for(name).len() >= 2,
        "an expired certificate's write was retried instead of a new order"
    );
}

/// Regression caught: a certificate whose write fails for 30 days is given up, but its
/// write retry keeps running at once, forever: a hot loop that logs and rewrites the state
/// file.
#[tokio::test]
async fn given_up_write_retry_stops() {
    let name = "nodisk.example";
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| store.crash_at_for_test(anvil_acme::store::CrashPoint::BeforeSwap),
    );
    rig.sched.set_plan(vec![req(name)]);
    for _ in 0..(32 * 4) {
        rig.settle().await;
        rig.clock.advance(Duration::hours(6));
    }
    let gave_up = rig
        .log
        .lines()
        .into_iter()
        .filter(|l| l["event"] == "acme_given_up")
        .count();
    assert_eq!(gave_up, 1);
    let lines = rig.log.lines().len();
    for _ in 0..5 {
        assert_eq!(
            rig.sched.run_once().await,
            0,
            "a given-up write is still retried"
        );
    }
    assert_eq!(rig.log.lines().len(), lines);
    assert_eq!(rig.issuer.calls_for(name).len(), 1);
}

/// Regression caught: when the written certificate does not load from the store, the link
/// keeps pointing at it, and the next failed write prunes the last good pair: the name
/// then has no certificate at all on the next reload.
#[tokio::test]
async fn failed_load_after_write_keeps_previous_pair() {
    let t = t0();
    let d = Duration::days;
    let name = "keep.example";
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| {
            Seed::new(name, &[name], t - d(61), t + d(29)).write(store);
            store.open_keys_for_test(2);
        },
    );
    let path = rig.root.join("certs").join(name).join("fullchain.pem");
    let original = std::fs::read_to_string(&path).unwrap();
    rig.sched.set_plan(vec![req(name)]);
    // Order at 0 (write 1 fails), write retries at +1 (fails), +3 (lands).
    for step in [0, 1] {
        rig.clock.advance(Duration::minutes(step));
        rig.settle().await;
        assert_eq!(std::fs::read_to_string(&path).unwrap(), original);
        let key = rig.root.join("certs").join(name).join("privkey.pem");
        use std::os::unix::fs::PermissionsExt;
        assert_eq!(
            std::fs::metadata(key).unwrap().permissions().mode() & 0o777,
            0o600,
            "the link was left on the unloadable pair"
        );
    }
    assert!(rig.issued().is_empty());
    rig.clock.advance(Duration::minutes(2));
    rig.settle().await;
    assert_ne!(std::fs::read_to_string(&path).unwrap(), original);
    assert_eq!(rig.issued(), vec![name.to_string()]);
    assert_eq!(rig.issuer.calls_for(name).len(), 1);
}

/// Regression caught: a job task that panics never releases its names and concurrency slot,
/// so with `concurrent_orders = 1` nothing is ever ordered again.
#[tokio::test]
async fn panicking_job_releases_its_slot() {
    let rig = Rig::new(|c| c.concurrent_orders = 1, FakeIssuer::new);
    rig.issuer
        .panic_on
        .lock()
        .unwrap()
        .insert("a-boom.example".to_string());
    rig.sched
        .set_plan(vec![req("a-boom.example"), req("b-ok.example")]);
    rig.sched.run_once().await;
    rig.sched.run_once().await;
    assert!(rig.meta("b-ok.example").is_some(), "the slot leaked");
    let boom = rig.log.orders_for("a-boom.example");
    assert_eq!(boom[0]["result"], "failed");
}

/// Regression caught: a rate limit, a CA server error or an unreachable CA falls through
/// to the next challenge (another refused order), or the CA's Retry-After is ignored.
#[tokio::test]
async fn ca_unavailable_ends_round_and_honours_retry_after() {
    let rig = Rig::new(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| match c.names[0].as_str() {
                    "limited.example" => Some(AcmeError::Server {
                        problem_type: Some("urn:ietf:params:acme:error:rateLimited".into()),
                        status: Some(429),
                    }),
                    "down.example" => Some(AcmeError::Transport("connection refused".into())),
                    "slow.example" => Some(AcmeError::Timeout),
                    "bare429.example" => Some(AcmeError::Server {
                        problem_type: None,
                        status: Some(429),
                    }),
                    "broken.example" => Some(AcmeError::Server {
                        problem_type: Some("urn:ietf:params:acme:error:serverInternal".into()),
                        status: Some(500),
                    }),
                    _ => None,
                }),
            )
        },
    );
    let after = t0() + Duration::hours(2);
    *rig.issuer.retry_after.lock().unwrap() = Some(after);
    let names = [
        "bare429.example",
        "broken.example",
        "down.example",
        "limited.example",
        "slow.example",
    ];
    rig.sched.set_plan(names.iter().map(|n| req(n)).collect());
    rig.settle().await;
    for n in names {
        let calls = rig.issuer.calls_for(n);
        assert_eq!(calls.len(), 1, "{n} fell through: {calls:?}");
        let lines = rig.log.orders_for(n);
        assert_eq!(
            ts(&lines[0]["next_attempt"]),
            after,
            "{n}: Retry-After ignored"
        );
    }
    // Without Retry-After, the normal backoff.
    *rig.issuer.retry_after.lock().unwrap() = None;
    rig.clock.set(after);
    rig.settle().await;
    let line = rig.log.orders_for("down.example").pop().unwrap();
    assert_eq!(
        ts(&line["next_attempt"]) - ts(&line["ts"]),
        Duration::minutes(2)
    );
    // A Retry-After years away waits at most a week.
    *rig.issuer.retry_after.lock().unwrap() = Some(after + Duration::days(4000));
    rig.clock.set(after + Duration::hours(1));
    rig.settle().await;
    let line = rig.log.orders_for("down.example").pop().unwrap();
    assert_eq!(
        ts(&line["next_attempt"]) - ts(&line["ts"]),
        Duration::days(7)
    );
}

fn failing_rig(per_hour: u32) -> Rig {
    Rig::new(
        |c| {
            c.orders_per_hour = per_hour;
            c.per_domain_per_week = 1000;
        },
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| c.names[0].starts_with("fail").then(challenge_failed)),
            )
        },
    )
}

/// Regression caught: a restart (the only way to change `[acme]`) resets the hourly order
/// count, so a crash loop orders a full hour's worth on every start.
#[tokio::test]
async fn restart_keeps_hourly_count() {
    let mut rig = failing_rig(3);
    rig.sched
        .set_plan(vec![req("fail.example"), req("ok1.example")]);
    rig.settle().await;
    assert_eq!(rig.issuer.calls().len(), 3);
    rig.restart();
    rig.sched.set_plan(vec![
        req("fail.example"),
        req("ok1.example"),
        req("ok2.example"),
    ]);
    rig.clock.advance(Duration::minutes(59));
    rig.settle().await;
    assert_eq!(rig.issuer.calls().len(), 3, "the hourly count was reset");
    rig.clock.advance(Duration::minutes(1));
    rig.settle().await;
    assert!(names_ordered(&rig.issuer).contains("ok2.example"));
}

/// Regression caught: a restart resets a failing name's backoff (the masked case: the
/// backoff must be longer than the hour the hourly bucket would hold it anyway).
#[tokio::test]
async fn restart_keeps_backoff() {
    let name = "fail.example";
    let mut rig = failing_rig(1000);
    rig.sched.set_plan(vec![req(name)]);
    // Nine failed rounds: the next wait is 256 minutes.
    let mut last = rig.log.orders_for(name);
    while last
        .iter()
        .filter(|l| l["result"] == "failed" && l["challenge"] == "http-01")
        .count()
        < 9
    {
        rig.settle().await;
        rig.clock.advance(Duration::minutes(1));
        last = rig.log.orders_for(name);
    }
    let round = last.pop().unwrap();
    let next = ts(&round["next_attempt"]);
    assert_eq!(next - ts(&round["ts"]), Duration::minutes(256));
    let calls = rig.issuer.calls_for(name).len();
    rig.restart();
    rig.sched.set_plan(vec![req(name)]);
    rig.clock.set(ts(&round["ts"]) + Duration::minutes(61));
    rig.settle().await;
    assert_eq!(
        rig.issuer.calls_for(name).len(),
        calls,
        "backoff reset by a restart"
    );
    rig.clock.set(next);
    rig.settle().await;
    assert!(rig.issuer.calls_for(name).len() > calls);
}

/// Regression caught: a restart loses a give-up, or restarts the 30-day clock (the give-up
/// must come 30 days after the original first failure).
#[tokio::test]
async fn restart_keeps_give_up_clock() {
    let name = "fail.example";
    let mut rig = failing_rig(1000);
    rig.sched.set_plan(vec![req(name)]);
    for _ in 0..(20 * 4) {
        rig.settle().await;
        rig.clock.advance(Duration::hours(6));
    }
    rig.restart();
    rig.sched.set_plan(vec![req(name)]);
    for _ in 0..(20 * 4) {
        rig.settle().await;
        rig.clock.advance(Duration::hours(6));
    }
    let gave_up: Vec<serde_json::Value> = rig
        .log
        .lines()
        .into_iter()
        .filter(|l| l["event"] == "acme_given_up")
        .collect();
    assert_eq!(gave_up.len(), 1, "never gave up: the clock restarted");
    assert!(ts(&gave_up[0]["ts"]) <= t0() + Duration::days(31));
    assert_eq!(ts(&gave_up[0]["failing_since"]), t0());

    // Given up, restart: still given up (the first plan restores); a reload retries.
    let calls = rig.issuer.calls_for(name).len();
    rig.restart();
    rig.sched.set_plan(vec![req(name)]);
    rig.settle().await;
    rig.clock.advance(Duration::days(2));
    rig.settle().await;
    assert_eq!(
        rig.issuer.calls_for(name).len(),
        calls,
        "give-up lost on restart"
    );
    rig.sched.set_plan(vec![req(name)]);
    rig.settle().await;
    assert!(rig.issuer.calls_for(name).len() > calls);
}

/// Regression caught: a corrupt or wrong-mode state file is ignored (or trusted), so a
/// restart could hide the last hour's orders and order a full hour's worth again.
#[tokio::test]
async fn untrusted_state_file_holds_the_hourly_bucket() {
    use std::os::unix::fs::PermissionsExt;
    for case in ["corrupt", "open"] {
        let rig = Rig::seeded(
            |c| c.orders_per_hour = 5,
            FakeIssuer::new,
            |store| {
                let path = store.root().join("scheduler-state.json");
                match case {
                    "corrupt" => {
                        store.write_state(b"{ not json").unwrap();
                    }
                    _ => {
                        store.write_state(br#"{"orders":[],"failing":{}}"#).unwrap();
                        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644))
                            .unwrap();
                    }
                }
            },
        );
        rig.sched.set_plan(vec![req("a.example")]);
        rig.clock.advance(Duration::minutes(59));
        rig.settle().await;
        assert!(
            rig.issuer.calls().is_empty(),
            "{case}: ordered inside the hour"
        );
        rig.clock.advance(Duration::minutes(1));
        rig.settle().await;
        assert_eq!(rig.issuer.calls().len(), 1, "{case}");
    }
}

/// Regression caught: a first start without a state file is treated as untrusted and waits
/// an hour.
#[tokio::test]
async fn missing_state_file_starts_empty() {
    let rig = Rig::new(|_| {}, FakeIssuer::new);
    rig.sched.set_plan(vec![req("a.example")]);
    rig.settle().await;
    assert_eq!(rig.issuer.calls().len(), 1);
}

/// Regression caught: a reload (set_plan) clears the backoff of names still failing, so
/// every SIGHUP sends a burst of retries.
#[tokio::test]
async fn set_plan_keeps_backoff() {
    let name = "fail.example";
    let rig = Rig::new(
        |_| {},
        |clock| FakeIssuer::with(clock, false, Box::new(|_| Some(challenge_failed()))),
    );
    rig.sched.set_plan(vec![req(name)]);
    rig.settle().await;
    let calls = rig.issuer.calls_for(name).len();
    rig.clock.advance(Duration::seconds(30));
    rig.sched.set_plan(vec![req(name), req("other.example")]);
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for(name).len(), calls);
}

/// Regression caught: the weekly per-domain count lives only in memory, so a restart lets
/// a domain at its cap order a full week's worth again.
#[tokio::test]
async fn domain_count_rebuilt_from_store_at_start() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |c| c.per_domain_per_week = 2,
        FakeIssuer::new,
        |store| {
            Seed::new("a.example.com", &["a.example.com"], t - d(1), t + d(89)).write(store);
            Seed::new("b.example.com", &["b.example.com"], t - d(2), t + d(88)).write(store);
            // Older than a week: does not count.
            Seed::new("old.example.org", &["old.example.org"], t - d(8), t + d(82)).write(store);
        },
    );
    rig.sched.set_plan(vec![
        req("a.example.com"),
        req("b.example.com"),
        req("c.example.com"),
        req("new.example.org"),
        req("old.example.org"),
    ]);
    rig.settle().await;
    let got = names_ordered(&rig.issuer);
    assert!(
        !got.contains("c.example.com"),
        "the cap was reset by the start"
    );
    assert!(got.contains("new.example.org"));
    rig.clock.set(t + d(5) + Duration::seconds(1));
    rig.settle().await;
    assert!(names_ordered(&rig.issuer).contains("c.example.com"));
}

/// Regression caught: a name that always fails spends its registered domain's weekly
/// budget, so its siblings cannot be issued that week.
#[tokio::test]
async fn failing_name_does_not_spend_domain_budget() {
    let rig = Rig::new(
        |c| c.per_domain_per_week = 3,
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| (c.names[0] == "a-fail.example.com").then(challenge_failed)),
            )
        },
    );
    rig.sched.set_plan(vec![req("a-fail.example.com")]);
    for _ in 0..48 {
        rig.settle().await;
        rig.clock.advance(Duration::hours(1));
    }
    assert!(rig.issuer.calls_for("a-fail.example.com").len() > 6);
    rig.sched
        .set_plan(vec![req("a-fail.example.com"), req("b.example.com")]);
    rig.settle().await;
    assert!(
        rig.meta("b.example.com").is_some(),
        "the sibling was deferred"
    );
}

/// Regression caught: staging orders use the production account (accounts are per CA
/// directory), or the staging account is never created. Two Pebbles stand in for the
/// production and staging CAs.
#[tokio::test]
async fn staging_issuer_uses_own_account() {
    use anvil_acme::scheduler::{AcmeIssuer, StagingCa};
    let prod = common::pebble::Pebble::start();
    let mut staging = common::pebble::Pebble::start();
    let responder = common::responder::TestResponder::new();
    let _server = responder.serve_http(staging.take_http_listener());
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let account = anvil_acme::account::load_or_create(
        &store,
        &prod.directory_url,
        "ops@example.test",
        &prod.api_roots(),
    )
    .await
    .unwrap();
    let issuer = AcmeIssuer::new(
        account,
        Some(StagingCa {
            url: staging.directory_url.clone(),
            email: "ops@example.test".into(),
            roots: staging.api_roots(),
            store: ManagedStore::open(&root).unwrap(),
        }),
    );
    assert!(issuer.has_staging());
    let names = vec!["staging.anvil.test".to_string()];
    for _ in 0..2 {
        issuer
            .issue(
                Ca::Staging,
                &names,
                Challenge::Http01,
                &responder,
                None,
                None,
            )
            .await
            .unwrap();
    }
    let mut files: Vec<String> = std::fs::read_dir(root.join("accounts"))
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .filter(|n| !n.starts_with('.'))
        .collect();
    files.sort();
    let mut want = vec![
        anvil_acme::store::account_file_name(&prod.directory_url),
        anvil_acme::store::account_file_name(&staging.directory_url),
    ];
    want.sort();
    assert_eq!(files, want);
    assert_ne!(
        issuer.account(),
        anvil_acme::store::account_file_name(&staging.directory_url)
    );
}

/// Regression caught: an order outcome line gains or loses a key (log consumers break), or
/// leaks free text where the CA problem type belongs.
#[tokio::test]
async fn order_log_lines_exact_keys() {
    let rig = Rig::new(
        // Two orders per registered domain: a fall-through is a second order.
        |c| c.per_domain_per_week = 2,
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| match c.names[0].as_str() {
                    "bad.example.org" => Some(challenge_failed()),
                    "down.example.net" => Some(AcmeError::Transport("connection refused".into())),
                    _ => None,
                }),
            )
        },
    );
    rig.sched.set_plan(vec![
        req("a.example.com"),
        req("b.example.com"),
        req("c.example.com"),
        req("bad.example.org"),
        req("down.example.net"),
    ]);
    rig.settle().await;
    let want: HashSet<&str> = [
        "ts",
        "event",
        "cert",
        "names",
        "challenge",
        "ca",
        "result",
        "error",
        "next_attempt",
    ]
    .into_iter()
    .collect();
    let lines: Vec<serde_json::Value> = rig
        .log
        .lines()
        .into_iter()
        .filter(|l| l["event"] == "acme_order")
        .collect();
    let mut results = HashSet::new();
    for l in &lines {
        let keys: HashSet<&str> = l.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, want, "{l}");
        ts(&l["ts"]);
        assert!(l["names"].is_array());
        assert!(["tls-alpn-01", "http-01"].contains(&l["challenge"].as_str().unwrap()));
        assert!(["production", "staging"].contains(&l["ca"].as_str().unwrap()));
        results.insert(l["result"].as_str().unwrap().to_string());
        assert!(l["next_attempt"].is_null() || l["next_attempt"].is_string());
    }
    assert_eq!(
        results,
        ["issued", "failed", "skipped"].map(String::from).into()
    );
    let issued = &rig.log.orders_for("a.example.com")[0];
    assert!(issued["error"].is_null() && issued["next_attempt"].is_null());
    let bad = rig.log.orders_for("bad.example.org");
    assert_eq!(bad[1]["error"], "urn:ietf:params:acme:error:connection");
    ts(&bad[1]["next_attempt"]);
    let down = rig.log.orders_for("down.example.net");
    assert_eq!(
        down.len(),
        1,
        "a transport failure ends the round: {down:?}"
    );
    assert!(
        down[0]["error"].is_null(),
        "no CA problem type: {}",
        down[0]
    );
    ts(&down[0]["next_attempt"]);
}

/// Regression caught: an expiring certificate (managed or not) is never reported, is
/// reported on every tick instead of once a day, is still reported after its names left the
/// plan, or is reported as expiring forever after it expired.
#[tokio::test]
async fn expiry_alert_once_per_day() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |c| c.alert_days = 14,
        FakeIssuer::new,
        |store| {
            // ARI window ahead: not due for renewal yet, so the alert is about this cert.
            let mut x = Seed::new("soon.example", &["soon.example"], t - d(80), t + d(10));
            x.ari = Some((t + d(5), t + d(6)));
            x.write(store);
            Seed::new("later.example", &["later.example"], t - d(10), t + d(20)).write(store);
            Seed::new("left.example", &["left.example"], t - d(80), t + d(10)).write(store);
        },
    );
    unmanaged(&rig.root, "manual.example", &["manual.example"], t + d(3));
    let plan = || {
        vec![
            req("soon.example"),
            req("later.example"),
            req("manual.example"),
        ]
    };
    rig.sched.set_plan(plan());
    let events = |rig: &Rig, event: &str| -> Vec<serde_json::Value> {
        rig.log
            .lines()
            .into_iter()
            .filter(|l| l["event"] == event)
            .collect()
    };
    rig.sched.run_once().await;
    let first = events(&rig, "cert_expiring");
    let certs: HashSet<String> = first
        .iter()
        .map(|l| l["cert"].as_str().unwrap().to_string())
        .collect();
    // Every managed certificate is reported, its names planned or not; an unmanaged one
    // only while it serves a planned name.
    assert_eq!(
        certs,
        ["soon.example", "manual.example", "left.example"]
            .map(String::from)
            .into(),
    );
    for l in &first {
        let keys: HashSet<&str> = l.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(keys, ["ts", "event", "cert", "names", "not_after"].into());
    }
    let soon = first.iter().find(|l| l["cert"] == "soon.example").unwrap();
    assert_eq!(soon["names"], serde_json::json!(["soon.example"]));
    assert_eq!(ts(&soon["not_after"]), t + d(10));

    rig.clock.advance(Duration::hours(23));
    rig.sched.run_once().await;
    assert_eq!(
        events(&rig, "cert_expiring").len(),
        3,
        "alerted twice inside a day"
    );
    rig.clock.advance(Duration::hours(1));
    rig.sched.run_once().await;
    assert_eq!(events(&rig, "cert_expiring").len(), 6);

    // manual.example expires: one cert_expired line, then nothing more about it.
    rig.clock.set(t + d(3) + Duration::seconds(1));
    rig.sched.run_once().await;
    rig.clock.advance(d(1));
    rig.sched.run_once().await;
    rig.clock.advance(d(1));
    rig.sched.run_once().await;
    let expired = events(&rig, "cert_expired");
    assert_eq!(expired.len(), 1, "{expired:?}");
    assert_eq!(expired[0]["cert"], "manual.example");
    assert!(
        events(&rig, "cert_expiring")
            .iter()
            .all(|l| l["cert"] != "manual.example" || ts(&l["ts"]) < t + d(3)),
        "an expired certificate was reported as expiring"
    );

    // The plan drops every name but later.example: the managed certificates are still
    // reported, the unmanaged one is not.
    rig.sched.set_plan(vec![req("later.example")]);
    let before = events(&rig, "cert_expiring").len();
    rig.clock.advance(d(1));
    rig.sched.run_once().await;
    let after: HashSet<String> = events(&rig, "cert_expiring")[before..]
        .iter()
        .map(|l| l["cert"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        after,
        ["soon.example", "left.example", "later.example"]
            .map(String::from)
            .into()
    );
}

/// Regression caught: a name given up after 30 days of failures is retried forever, or is
/// never retried after a reload.
#[tokio::test]
async fn given_up_after_30_days_until_reload() {
    let name = "dead.example";
    let rig = Rig::new(
        |_| {},
        |clock| FakeIssuer::with(clock, false, Box::new(|_| Some(challenge_failed()))),
    );
    rig.sched.set_plan(vec![req(name)]);
    for _ in 0..(40 * 24) {
        rig.settle().await;
        rig.clock.advance(Duration::hours(1));
    }
    let last = rig.issuer.calls_for(name).last().unwrap().at;
    assert!(
        last <= t0() + Duration::days(31),
        "still retrying at {last}"
    );
    assert!(
        last >= t0() + Duration::days(29),
        "gave up early, at {last}"
    );
    let final_line = rig.log.orders_for(name).pop().unwrap();
    assert!(final_line["next_attempt"].is_null(), "{final_line}");
    let gave_up: Vec<serde_json::Value> = rig
        .log
        .lines()
        .into_iter()
        .filter(|l| l["event"] == "acme_given_up")
        .collect();
    assert_eq!(gave_up.len(), 1);

    let before = rig.issuer.calls_for(name).len();
    rig.sched.set_plan(vec![req(name)]);
    rig.settle().await;
    assert!(
        rig.issuer.calls_for(name).len() > before,
        "not retried after a reload"
    );
}

/// Regression caught: the renewal ignores the CA's ARI window (renews before it opens) or
/// never renews once it has passed; the window is not stored after issuance; `replaces`
/// breaks a renewal from the same account. Real Pebble, fake clock.
#[tokio::test]
async fn ari_window_respected() {
    use anvil_acme::scheduler::AcmeIssuer;
    let mut p = common::pebble::Pebble::start();
    let responder = common::responder::TestResponder::new();
    let _server = responder.serve_http(p.take_http_listener());
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let account = anvil_acme::account::load_or_create(
        &store,
        &p.directory_url,
        "ops@example.test",
        &p.api_roots(),
    )
    .await
    .unwrap();
    let issuer = Arc::new(AcmeIssuer::new(account, None));
    let mut cfg = settings(&root);
    cfg.ca = p.directory_url.clone();
    let clock = FakeClock::at(OffsetDateTime::now_utc());
    let log = LogBuf::default();
    let sched = Scheduler::new(
        cfg,
        store,
        issuer.clone(),
        Arc::new(responder.clone()),
        Box::new(|_: &str| {}),
        clock.clone(),
        Box::new(log.clone()),
        None,
        Vec::new(),
    );
    let name = "ari.anvil.test";
    sched.set_plan(vec![CertRequest {
        dir: name.into(),
        names: vec![name.into()],
        challenges: vec![Challenge::Http01],
    }]);
    assert_eq!(sched.run_once().await, 1);
    let meta = ManagedStore::open(&root)
        .unwrap()
        .read_meta(name)
        .unwrap()
        .unwrap();
    let (start, end) = meta.ari_window.expect("window stored after issuance");
    let chain =
        std::fs::read_to_string(root.join("certs").join(name).join("fullchain.pem")).unwrap();
    let direct = issuer.renewal_info(&chain).await.unwrap();
    assert_eq!((direct.start, direct.end), (start, end));
    assert!(start < end && end <= meta.not_after);

    // The CA moves the window to two and three days from now, far from two thirds of the
    // lifetime. The daily ARI check picks it up; renewal follows the new window.
    let t = clock.now();
    let fmt = |d: OffsetDateTime| {
        d.format(&time::format_description::well_known::Rfc3339)
            .unwrap()
    };
    let (new_start, new_end) = (t + Duration::days(2), t + Duration::days(3));
    p.set_renewal_window(&chain, &fmt(new_start), &fmt(new_end))
        .await;
    clock.set(t + Duration::days(1) + Duration::seconds(1));
    assert_eq!(sched.run_once().await, 0);
    let meta = ManagedStore::open(&root)
        .unwrap()
        .read_meta(name)
        .unwrap()
        .unwrap();
    let (s2, e2) = meta.ari_window.unwrap();
    assert_eq!(
        (s2.unix_timestamp(), e2.unix_timestamp()),
        (new_start.unix_timestamp(), new_end.unix_timestamp())
    );
    // The point is strictly inside the window: not at its start, reached by its end.
    clock.set(s2);
    assert_eq!(sched.run_once().await, 0, "renewed at the window's start");
    clock.set(e2);
    assert_eq!(sched.run_once().await, 1, "not renewed by the window's end");
    let lines = log.orders_for(name);
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|l| l["result"] == "issued"), "{lines:?}");
}

const DNS01: &str = "needs DNS-01: no [acme.dns] provider";

fn unissuable(names: &[&str]) -> Vec<(String, String)> {
    names
        .iter()
        .map(|n| (n.to_string(), DNS01.to_string()))
        .collect()
}

/// Regression caught: an imported certbot lineage `[example.com, *.example.com]` is renewed
/// as `[example.com]` (the wildcard silently lost); a name routed only by a suffix matcher
/// is dropped the same way; a wildcard-only certificate expires without an alert; and
/// nothing says why such a certificate is not renewed. A wildcard whose suffix route is gone
/// left the routes, and the certificate is renewed without it.
#[tokio::test]
async fn wildcard_lineage_is_not_narrowed() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| {
            // As `anvil import certbot` writes them: no account of anvil's.
            let mut x = Seed::new(
                "example.com",
                &["example.com", "*.example.com"],
                t - d(61),
                t + d(29),
            );
            x.account = "";
            x.write(store);
            let mut x = Seed::new("only.example", &["*.only.example"], t - d(80), t + d(10));
            x.account = "";
            x.write(store);
            Seed::new("a.sub.example", &["a.sub.example"], t - d(61), t + d(29)).write(store);
            // Under the suffix too, but planned (an exact rule): renewed.
            Seed::new(
                "www.example.com",
                &["www.example.com"],
                t - d(61),
                t + d(29),
            )
            .write(store);
            Seed::new(
                "gone.example",
                &["gone.example", "*.gone.example"],
                t - d(61),
                t + d(29),
            )
            .write(store);
        },
    );
    rig.sched.set_routes(
        vec![
            req("example.com"),
            req("www.example.com"),
            req("gone.example"),
        ],
        unissuable(&["*.example.com", "*.only.example", "*.sub.example"]),
    );
    rig.settle().await;

    assert!(rig.issuer.calls_for("example.com").is_empty(), "narrowed");
    assert!(rig.issuer.calls_for("a.sub.example").is_empty(), "narrowed");
    assert_eq!(
        rig.meta("example.com").unwrap().names,
        s(&["example.com", "*.example.com"])
    );
    assert_eq!(rig.issuer.calls_for("www.example.com").len(), 1);
    let gone = rig.issuer.calls_for("gone.example");
    assert_eq!(gone.len(), 1);
    assert_eq!(gone[0].names, s(&["gone.example"]));

    let events = |event: &str| -> Vec<serde_json::Value> {
        rig.log
            .lines()
            .into_iter()
            .filter(|l| l["event"] == event)
            .collect()
    };
    let cannot = events("cannot_renew");
    let certs: Vec<&str> = cannot.iter().map(|l| l["cert"].as_str().unwrap()).collect();
    assert_eq!(
        certs,
        ["a.sub.example", "example.com", "only.example"],
        "{cannot:?}"
    );
    let l = &cannot[1];
    let keys: HashSet<&str> = l.as_object().unwrap().keys().map(String::as_str).collect();
    assert_eq!(
        keys,
        ["ts", "event", "cert", "names", "reason", "not_after"].into()
    );
    assert_eq!(
        l["names"],
        serde_json::json!(["example.com", "*.example.com"])
    );
    assert_eq!(l["reason"], format!("*.example.com: {DNS01}"));
    assert_eq!(ts(&l["not_after"]), t + d(29));

    // The wildcard-only certificate gets its expiry alert too.
    let expiring = events("cert_expiring");
    assert!(
        expiring.iter().any(|l| l["cert"] == "only.example"),
        "{expiring:?}"
    );

    // Once a day.
    rig.clock.advance(Duration::hours(23));
    rig.settle().await;
    assert_eq!(events("cannot_renew").len(), 3);
    rig.clock.advance(Duration::hours(1));
    rig.settle().await;
    assert_eq!(events("cannot_renew").len(), 6);
    assert!(rig.issuer.calls_for("example.com").is_empty());
}

/// Regression caught: names whose last round failed sort first and take every order slot
/// and hourly token, so a healthy new name waits behind them (here, 40 failing names before
/// `z.example` at the default limits).
#[tokio::test]
async fn healthy_names_go_before_retries() {
    let t = t0();
    let failing: Vec<String> = (0..40).map(|i| format!("a{i:02}.example")).collect();
    let seeded = failing.clone();
    let rig = Rig::seeded(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| (c.names[0] != "z.example").then(challenge_failed)),
            )
        },
        move |store| {
            for n in &seeded {
                let names = [n.as_str()];
                let mut x = Seed::new(n, &names, t - Duration::days(61), t + Duration::days(29));
                x.failures = 1;
                x.next_attempt = Some(t - Duration::minutes(1));
                x.write(store);
            }
        },
    );
    let mut plan: Vec<CertRequest> = failing.iter().map(|n| req(n)).collect();
    plan.push(req("z.example"));
    rig.sched.set_plan(plan);
    rig.sched.run_once().await;
    assert_eq!(
        rig.issuer.calls_for("z.example").len(),
        1,
        "z.example did not go first"
    );
    assert!(rig.meta("z.example").is_some());
    // Within the hour the retries spend at most half the hourly cap (30).
    for _ in 0..60 {
        rig.settle().await;
        rig.clock.advance(Duration::minutes(1));
    }
    let retries = rig
        .issuer
        .calls()
        .iter()
        .filter(|c| c.names[0] != "z.example" && c.at < t + Duration::hours(1))
        .count();
    assert_eq!(retries, 15);
}

/// Regression caught: with 40 new names that always fail sorting before `z.example`, their
/// fall-throughs and retries go first and `z.example` waits hours. Every name never ordered
/// gets its first order (here, z.example's issues) before any failing name's second.
#[tokio::test]
async fn new_names_go_before_fall_throughs() {
    let rig = Rig::new(
        |_| {},
        |clock| {
            FakeIssuer::with(
                clock,
                false,
                Box::new(|c: &Call| (c.names[0] != "z.example").then(challenge_failed)),
            )
        },
    );
    let mut plan: Vec<CertRequest> = (0..40).map(|i| req(&format!("a{i:02}.example"))).collect();
    plan.push(req("z.example"));
    rig.sched.set_plan(plan);
    for _ in 0..(3 * 60) {
        rig.settle().await;
        rig.clock.advance(Duration::minutes(1));
        if rig.meta("z.example").is_some() {
            break;
        }
    }
    let calls = rig.issuer.calls();
    let z = calls
        .iter()
        .position(|c| c.names[0] == "z.example")
        .expect("z.example was never ordered");
    assert_eq!(
        z, 40,
        "z.example's order came after a failing name's second"
    );
    assert!(rig.meta("z.example").is_some());
}

/// Regression caught: a renewal for the same names spends (or is refused by) its domain's
/// weekly cap, so renewals and new names compete for it; or the counts rebuilt at start
/// include such renewals.
#[tokio::test]
async fn same_names_renewal_exempt_from_domain_cap() {
    let t = t0();
    let mut rig = Rig::seeded(
        |c| c.per_domain_per_week = 1,
        FakeIssuer::new,
        |store| {
            Seed::new(
                "a.example.com",
                &["a.example.com"],
                t - Duration::days(61),
                t + Duration::days(29),
            )
            .write(store);
        },
    );
    rig.sched
        .set_plan(vec![req("a.example.com"), req("b.example.com")]);
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for("a.example.com").len(), 1);
    assert_eq!(
        rig.issuer.calls_for("b.example.com").len(),
        1,
        "the renewal took the domain's only slot"
    );
    assert!(rig.meta("a.example.com").unwrap().renewal);
    assert!(!rig.meta("b.example.com").unwrap().renewal);

    // After a restart only b.example.com counts: with a cap of two, c.example.com fits.
    rig.settings.per_domain_per_week = 2;
    rig.restart();
    rig.sched.set_plan(vec![
        req("a.example.com"),
        req("b.example.com"),
        req("c.example.com"),
    ]);
    rig.settle().await;
    assert_eq!(
        rig.issuer.calls_for("c.example.com").len(),
        1,
        "the renewal was counted at start"
    );
}

/// Regression caught: a planned name whose store directory holds no certificate (an empty
/// directory, or a link that leads nowhere) counts as present and is never issued.
#[tokio::test]
async fn empty_store_directory_is_absent() {
    use std::os::unix::fs::DirBuilderExt;
    let rig = Rig::new(|_| {}, FakeIssuer::new);
    let certs = rig.root.join("certs");
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(certs.join("empty.example"))
        .unwrap();
    std::os::unix::fs::symlink(
        "../versions/dangling.example/7",
        certs.join("dangling.example"),
    )
    .unwrap();
    rig.sched
        .set_plan(vec![req("empty.example"), req("dangling.example")]);
    rig.settle().await;
    for n in ["empty.example", "dangling.example"] {
        assert_eq!(rig.issuer.calls_for(n).len(), 1, "{n} not ordered");
        assert!(rig.meta(n).is_some(), "{n} not stored");
    }
    // A directory holding something else (another tool's file names) is not the store's
    // to replace: no order, which could never be written.
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(certs.join("other.example"))
        .unwrap();
    std::fs::write(certs.join("other.example").join("cert.crt"), "x").unwrap();
    rig.sched.set_plan(vec![req("other.example")]);
    rig.settle().await;
    assert!(rig.issuer.calls_for("other.example").is_empty());
    // An unmanaged directory with a certificate in it is not touched.
    unmanaged(
        &rig.root,
        "manual.example",
        &["manual.example"],
        t0() + Duration::days(60),
    );
    rig.sched.set_plan(vec![req("manual.example")]);
    rig.settle().await;
    assert!(rig.issuer.calls_for("manual.example").is_empty());
}

/// Regression caught: a renewal window that opens after the certificate expires is
/// followed (the certificate expires first), or a window that already closed, fetched for a
/// certificate just issued, makes it renew at once, every tick.
#[tokio::test]
async fn implausible_renewal_windows_ignored() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| {
            let mut x = Seed::new("late.example", &["late.example"], t - d(61), t + d(29));
            x.ari = Some((t + d(30), t + d(31)));
            x.write(store);
        },
    );
    rig.sched.set_plan(vec![req("late.example")]);
    rig.settle().await;
    assert_eq!(
        rig.issuer.calls_for("late.example").len(),
        1,
        "two thirds of the lifetime passed: due"
    );

    // The CA answers every renewal-window query with a window that closed yesterday.
    *rig.issuer.window.lock().unwrap() = Some((t - d(2), t - d(1)));
    rig.sched
        .set_plan(vec![req("late.example"), req("fresh.example")]);
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for("fresh.example").len(), 1);
    assert_eq!(rig.meta("fresh.example").unwrap().ari_window, None);
    for _ in 0..5 {
        rig.clock.advance(Duration::minutes(1));
        rig.settle().await;
    }
    assert_eq!(
        rig.issuer.calls_for("fresh.example").len(),
        1,
        "renewed at once after issuance"
    );
}

// ---------------------------------------------------------------------------------------
// DNS-01 and the address check

mod dns01 {
    use super::*;
    use anvil_acme::ProviderKind;
    use anvil_acme::dns::{DnsError, DnsProvider, Resolver};
    use common::fakedns::FakeDns;
    use common::memprovider::MemProvider;
    use hickory_proto::rr::RecordType;
    use std::net::IpAddr;

    const AMY: &str = "amy.ns.cloudflare.com";
    const ALL: [Challenge; 3] = [Challenge::Dns01, Challenge::TlsAlpn01, Challenge::Http01];

    /// `example.test` on a Cloudflare-named nameserver host (127.0.0.1), and a solver whose
    /// Cloudflare provider writes into the same fake.
    async fn dns_rig() -> (Arc<FakeDns>, Arc<MemProvider>, Arc<DnsSolver>) {
        let fake = Arc::new(FakeDns::start().await);
        fake.set_ns("ns.cloudflare.com", &[]);
        fake.add_nameserver("example.test", AMY).await;
        let provider = MemProvider::new(fake.clone(), ProviderKind::Cloudflare);
        let resolver = Resolver::new(vec![fake.addr()], fake.port())
            .with_query_timeout(std::time::Duration::from_millis(300));
        let providers: Vec<Arc<dyn DnsProvider>> = vec![provider.clone()];
        (
            fake,
            provider,
            Arc::new(DnsSolver::new(resolver, providers)),
        )
    }

    fn cert(dir: &str, names: &[&str], challenges: &[Challenge]) -> CertRequest {
        CertRequest {
            dir: dir.into(),
            names: s(names),
            challenges: challenges.to_vec(),
        }
    }

    /// The state file: (hourly order count, failing certificates).
    fn state(rig: &Rig) -> (usize, serde_json::Value) {
        let bytes = std::fs::read(rig.root.join("scheduler-state.json")).unwrap();
        let v: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        (v["orders"].as_array().unwrap().len(), v["failing"].clone())
    }

    /// Regression caught: a zone that no configured provider serves still costs an order
    /// (DNS-01 placed at the CA and failed, or `no_dns_provider` from the order counted as
    /// a failed order): two hourly tokens, a failure line or a backoff for a name that then
    /// issues over TLS-ALPN-01; or a renewal loses its ARI `replaces` because the skip counted
    /// as its round's first order. Also when the order itself reports `no_dns_provider` (the
    /// zone moved after the check): its token is given back.
    #[tokio::test]
    async fn unserved_zone_falls_through_free() {
        let (fake, _provider, solver) = dns_rig().await;
        // Nameservers no provider is known by.
        fake.set_ns("other.test", &["ns1.elsewhere.example"]);
        let rig = Rig::with_dns(
            |_| {},
            |c| {
                FakeIssuer::with(
                    c,
                    false,
                    Box::new(|call| {
                        (call.names == ["race.example.test"] && call.challenge == Challenge::Dns01)
                            .then(|| AcmeError::NoDnsProvider {
                                name: "race.example.test".into(),
                            })
                    }),
                )
            },
            |store| {
                let t = t0();
                // Due for renewal by anvil's own account.
                Seed::new(
                    "old.other.test",
                    &["old.other.test"],
                    t - Duration::days(61),
                    t + Duration::days(29),
                )
                .write(store);
            },
            Some(solver),
        );
        rig.sched.set_plan(vec![
            cert("www.other.test", &["www.other.test"], &ALL),
            cert("race.example.test", &["race.example.test"], &ALL),
            cert("old.other.test", &["old.other.test"], &ALL),
        ]);
        rig.settle().await;

        let calls = rig.issuer.calls_for("www.other.test");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].challenge, Challenge::TlsAlpn01);
        let race: Vec<Challenge> = rig
            .issuer
            .calls_for("race.example.test")
            .iter()
            .map(|c| c.challenge)
            .collect();
        assert_eq!(race, [Challenge::Dns01, Challenge::TlsAlpn01]);
        let renewal = rig.issuer.calls_for("old.other.test");
        assert_eq!(renewal.len(), 1, "{renewal:?}");
        assert_eq!(renewal[0].challenge, Challenge::TlsAlpn01);
        assert!(
            renewal[0].replaces,
            "the renewal after a DNS-01 skip lost `replaces`"
        );
        // One order each in the hourly bucket, no failure anywhere.
        let (orders, failing) = state(&rig);
        assert_eq!(orders, 3, "the free DNS-01 attempts took hourly tokens");
        assert_eq!(failing, serde_json::json!({}));
        for dir in ["www.other.test", "race.example.test"] {
            let lines = rig.log.orders_for(dir);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0]["result"], "issued");
            assert_eq!(lines[0]["challenge"], "tls-alpn-01");
            assert_eq!(rig.meta(dir).unwrap().failures, 0);
        }
    }

    /// Regression caught: a zone on a configured provider's nameservers but not in its
    /// account counts as served, so each round spends an hourly token and a CA order on
    /// DNS-01 that then fails at the record write (a production failure, toward
    /// staging-first) before TLS-ALPN-01 is tried; or a wildcard there is ordered at the CA,
    /// or fails without saying why (`zone_not_found`).
    #[tokio::test]
    async fn zone_outside_account_falls_through_free() {
        use anvil_acme::dns::cloudflare::Cloudflare;
        use common::fakeapis::FakeCloudflare;
        let fake = Arc::new(FakeDns::start().await);
        fake.set_ns("ns.cloudflare.com", &[]);
        fake.add_nameserver("example.test", AMY).await;
        let api = FakeCloudflare::start(&fake, "cf-token").await;
        // The token's account holds another zone only.
        api.set_zones(&["mine.test"]);
        let cf = Cloudflare::new(
            Zeroizing::new("cf-token".to_string()),
            url::Url::parse(&api.endpoint()).unwrap(),
        );
        let resolver = Resolver::new(vec![fake.addr()], fake.port())
            .with_query_timeout(std::time::Duration::from_millis(300));
        let providers: Vec<Arc<dyn DnsProvider>> = vec![Arc::new(cf)];
        let solver = Arc::new(DnsSolver::new(resolver, providers));
        let rig = Rig::with_dns(|_| {}, FakeIssuer::new, |_| {}, Some(solver));
        rig.sched.set_plan(vec![
            cert("www.example.test", &["www.example.test"], &ALL),
            cert(
                "_wildcard.example.test",
                &["*.example.test"],
                &[Challenge::Dns01],
            ),
        ]);
        rig.sched.run_once().await;

        // In the same round: no DNS-01 order, one TLS-ALPN-01 order.
        let calls = rig.issuer.calls_for("www.example.test");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].challenge, Challenge::TlsAlpn01);
        assert!(rig.issuer.calls_for("*.example.test").is_empty());
        assert!(
            !api.requests().iter().any(|r| r.starts_with("POST")),
            "{:?}",
            api.requests()
        );
        let lines = rig.log.orders_for("www.example.test");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["result"], "issued");
        let lines = rig.log.orders_for("_wildcard.example.test");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["result"], "failed");
        assert_eq!(lines[0]["error"], "zone_not_found");
        let (orders, failing) = state(&rig);
        assert_eq!(orders, 1, "the DNS-01 attempts took hourly tokens");
        assert_eq!(failing["_wildcard.example.test"]["prod_failures"], 0);
        assert!(failing.get("www.example.test").is_none(), "{failing}");
    }

    /// Regression caught: a wildcard (DNS-01 its only challenge) whose zone no provider
    /// serves, or whose zone cannot be found, is retried every tick without backoff, is
    /// silently never ordered, or is sent to the CA (spending an order) to fail there.
    #[tokio::test]
    async fn wildcard_without_zone_provider_backs_off() {
        let (fake, _provider, solver) = dns_rig().await;
        fake.set_ns("other.test", &["ns1.elsewhere.example"]);
        let rig = Rig::with_dns(|_| {}, FakeIssuer::new, |_| {}, Some(solver));
        rig.sched.set_plan(vec![
            cert(
                "_wildcard.other.test",
                &["*.other.test"],
                &[Challenge::Dns01],
            ),
            // No NS anywhere up to the root.
            cert(
                "_wildcard.nowhere.test",
                &["*.nowhere.test"],
                &[Challenge::Dns01],
            ),
        ]);
        rig.settle().await;
        rig.settle().await;
        assert!(rig.issuer.calls().is_empty(), "{:?}", rig.issuer.calls());
        let t = t0();
        for (dir, error) in [
            ("_wildcard.other.test", "no_dns_provider"),
            ("_wildcard.nowhere.test", "dns_discovery"),
        ] {
            let lines = rig.log.orders_for(dir);
            assert_eq!(lines.len(), 1, "{lines:?}");
            assert_eq!(lines[0]["result"], "failed");
            assert_eq!(lines[0]["error"], error);
            assert_eq!(lines[0]["challenge"], "dns-01");
            assert_eq!(ts(&lines[0]["next_attempt"]), t + Duration::minutes(1));
        }
        let (orders, failing) = state(&rig);
        assert_eq!(orders, 0);
        assert_eq!(failing["_wildcard.other.test"]["failures"], 1);
        assert_eq!(failing["_wildcard.other.test"]["prod_failures"], 0);

        // The backoff doubles.
        rig.clock.advance(Duration::minutes(1));
        rig.settle().await;
        let lines = rig.log.orders_for("_wildcard.other.test");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(
            ts(&lines[1]["next_attempt"]),
            t + Duration::minutes(1) + Duration::minutes(2)
        );
        assert!(rig.issuer.calls().is_empty());
    }

    /// Regression caught: with `expect_addresses` set, a name pointing elsewhere is ordered
    /// anyway (spending CA budget on an order that cannot validate), is logged on every
    /// tick, counts as a failure, or is never ordered once it points at anvil.
    #[tokio::test]
    async fn address_check_skips_then_orders() {
        let (fake, _provider, solver) = dns_rig().await;
        let elsewhere: IpAddr = "198.51.100.7".parse().unwrap();
        let mine: IpAddr = "192.0.2.10".parse().unwrap();
        fake.set_addrs("www.example.test", &[elsewhere]);
        let rig = Rig::with_dns(
            |c| c.expect_addresses = vec![mine],
            FakeIssuer::new,
            |_| {},
            Some(solver),
        );
        rig.sched.set_plan(vec![req("www.example.test")]);
        rig.settle().await;

        assert!(rig.issuer.calls().is_empty());
        let lines = rig.log.orders_for("www.example.test");
        assert_eq!(lines.len(), 1, "{lines:?}");
        let l = &lines[0];
        let keys: HashSet<&str> = l.as_object().unwrap().keys().map(String::as_str).collect();
        assert_eq!(
            keys,
            [
                "ts",
                "event",
                "cert",
                "names",
                "challenge",
                "ca",
                "result",
                "error",
                "next_attempt"
            ]
            .into()
        );
        assert_eq!(l["result"], "skipped");
        assert_eq!(l["error"], "address_mismatch");
        assert_eq!(ts(&l["next_attempt"]), t0() + Duration::days(1));
        let (orders, failing) = state(&rig);
        assert_eq!(orders, 0, "the skipped name took an hourly token");
        assert_eq!(failing, serde_json::json!({}));

        let a_queries = || {
            fake.seen()
                .iter()
                .filter(|q| {
                    !q.recursion_desired && q.qtype == RecordType::A && q.name == "www.example.test"
                })
                .count()
        };
        let asked = a_queries();
        assert!(asked > 0);
        // Not checked or logged again within the day, even once it points here.
        rig.clock.advance(Duration::hours(23));
        rig.settle().await;
        fake.set_addrs("www.example.test", &[mine]);
        rig.clock.advance(Duration::minutes(59));
        rig.settle().await;
        assert_eq!(a_queries(), asked);
        assert_eq!(rig.log.orders_for("www.example.test").len(), 1);
        assert!(rig.issuer.calls().is_empty());

        // The first tick after 24 hours checks again and orders.
        rig.clock.advance(Duration::minutes(1));
        rig.settle().await;
        assert_eq!(rig.issuer.calls_for("www.example.test").len(), 1);
        let lines = rig.log.orders_for("www.example.test");
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[1]["result"], "issued");
    }

    /// Regression caught: every due name is probed at once (hundreds of NS walks and
    /// address lookups in flight, the self-inflicted load that makes probes miss the tick's
    /// deadline), or a probe still unanswered at the deadline is stored as a failed check, so
    /// a correctly pointed name waits a day (logged as `address_mismatch`) instead of being
    /// checked again on the next tick.
    #[tokio::test]
    async fn slow_probes_are_capped_and_retried_next_tick() {
        let (fake, _provider, solver) = dns_rig().await;
        let mine: IpAddr = "192.0.2.10".parse().unwrap();
        let names: Vec<String> = (0..200).map(|i| format!("n{i:03}.example.test")).collect();
        for n in &names {
            fake.set_addrs(n, &[mine]);
        }
        // Every answer from the one nameserver host (recursive and authoritative) is slow.
        let delay = std::time::Duration::from_millis(50);
        fake.set_response_delay(AMY, delay);
        let rig = Rig::with_dns(
            |c| {
                c.expect_addresses = vec![mine];
                c.concurrent_orders = 1000;
                c.orders_per_hour = 1000;
                c.per_domain_per_week = 1000;
            },
            FakeIssuer::new,
            |_| {},
            Some(solver),
        );
        rig.sched
            .set_probe_deadline(std::time::Duration::from_secs(1));
        rig.sched.set_plan(names.iter().map(|n| req(n)).collect());
        rig.sched.run_once().await;

        // At most 16 probes at once: a probe takes at least one slow answer, so no more than
        // 16 names can be first asked about within one delay of the first.
        let seen = fake.seen();
        let mut first: Vec<std::time::Instant> = names
            .iter()
            .filter_map(|n| seen.iter().filter(|q| q.name == *n).map(|q| q.at).min())
            .collect();
        first.sort();
        let start = first[0];
        let early = first
            .iter()
            .filter(|t| t.duration_since(start) < delay * 3 / 2)
            .count();
        assert!(early <= 16, "{early} probes started at once");
        // The deadline cut the tick short: some names are not checked yet.
        let ordered = names_ordered(&rig.issuer).len();
        assert!(ordered < 200, "the deadline was never reached");

        // The rest are checked on the next ticks, without the clock moving.
        for _ in 0..30 {
            if names_ordered(&rig.issuer).len() == 200 {
                break;
            }
            rig.sched.run_once().await;
        }
        assert_eq!(names_ordered(&rig.issuer).len(), 200);
        assert_eq!(rig.issuer.calls().len(), 200);
        let skipped: Vec<_> = rig
            .log
            .lines()
            .into_iter()
            .filter(|l| l["result"] == "skipped")
            .collect();
        assert!(skipped.is_empty(), "{skipped:?}");
    }

    /// Regression caught: a zone probe still unanswered at the tick's deadline is stored as a
    /// discovery failure, so a wildcard (DNS-01 its only challenge) fails a round and backs
    /// off because the probe was slow, instead of being probed again next tick.
    #[tokio::test]
    async fn slow_zone_probe_is_not_a_failure() {
        let (fake, _provider, solver) = dns_rig().await;
        fake.set_response_delay(AMY, std::time::Duration::from_millis(500));
        let rig = Rig::with_dns(|_| {}, FakeIssuer::new, |_| {}, Some(solver));
        rig.sched
            .set_probe_deadline(std::time::Duration::from_millis(200));
        rig.sched.set_plan(vec![cert(
            "_wildcard.example.test",
            &["*.example.test"],
            &[Challenge::Dns01],
        )]);
        rig.sched.run_once().await;
        assert!(rig.issuer.calls().is_empty());
        let lines = rig.log.orders_for("_wildcard.example.test");
        assert!(lines.is_empty(), "{lines:?}");
        let (_, failing) = state(&rig);
        assert_eq!(failing, serde_json::json!({}));

        fake.set_response_delay(AMY, std::time::Duration::ZERO);
        rig.sched.run_once().await;
        let calls = rig.issuer.calls_for("*.example.test");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].challenge, Challenge::Dns01);
    }

    /// Regression caught: a DNS failure during the address check is treated as a mismatch
    /// (the name waits a day and the log blames its DNS records), or is logged on every
    /// retry, or the name is never ordered once the lookups work.
    #[tokio::test]
    async fn address_check_error_retries_after_five_minutes() {
        let (fake, _provider, solver) = dns_rig().await;
        let mine: IpAddr = "192.0.2.10".parse().unwrap();
        fake.set_addrs("www.example.test", &[mine]);
        // Authoritative answers without `aa`: every address lookup fails.
        fake.set_aa(false);
        let rig = Rig::with_dns(
            |c| c.expect_addresses = vec![mine],
            FakeIssuer::new,
            |_| {},
            Some(solver),
        );
        rig.sched.set_plan(vec![req("www.example.test")]);
        rig.settle().await;

        assert!(rig.issuer.calls().is_empty());
        let lines = rig.log.orders_for("www.example.test");
        assert_eq!(lines.len(), 1, "{lines:?}");
        assert_eq!(lines[0]["result"], "skipped");
        assert_eq!(lines[0]["error"], "address_check_failed");
        assert_eq!(ts(&lines[0]["next_attempt"]), t0() + Duration::minutes(5));
        let (orders, failing) = state(&rig);
        assert_eq!(orders, 0);
        assert_eq!(failing, serde_json::json!({}));

        let a_queries = || {
            fake.seen()
                .iter()
                .filter(|q| {
                    !q.recursion_desired && q.qtype == RecordType::A && q.name == "www.example.test"
                })
                .count()
        };
        let asked = a_queries();
        rig.clock.advance(Duration::minutes(4));
        rig.settle().await;
        assert_eq!(a_queries(), asked, "rechecked before 5 minutes");
        // Checked again at 5 minutes; still failing, and not logged again.
        rig.clock.advance(Duration::minutes(1));
        rig.settle().await;
        assert!(a_queries() > asked, "not rechecked after 5 minutes");
        assert_eq!(rig.log.orders_for("www.example.test").len(), 1);

        fake.set_aa(true);
        rig.clock.advance(Duration::minutes(5));
        rig.settle().await;
        assert_eq!(rig.issuer.calls_for("www.example.test").len(), 1);
        let lines = rig.log.orders_for("www.example.test");
        assert_eq!(lines.len(), 2, "{lines:?}");
        assert_eq!(lines[1]["result"], "issued");
    }

    /// Regression caught: names are probed while no order could start (the hourly cap is
    /// spent), so DNS checks run for names that cannot be ordered this tick.
    #[tokio::test]
    async fn probes_wait_for_a_free_order() {
        let (fake, _provider, solver) = dns_rig().await;
        let mine: IpAddr = "192.0.2.10".parse().unwrap();
        fake.set_addrs("a.example.test", &[mine]);
        fake.set_addrs("b.example.test", &[mine]);
        let rig = Rig::with_dns(
            |c| {
                c.expect_addresses = vec![mine];
                c.orders_per_hour = 1;
            },
            FakeIssuer::new,
            |_| {},
            Some(solver),
        );
        rig.sched.set_plan(vec![req("a.example.test")]);
        rig.settle().await;
        assert_eq!(rig.issuer.calls_for("a.example.test").len(), 1);

        let asked_b = || {
            fake.seen()
                .iter()
                .filter(|q| q.name == "b.example.test")
                .count()
        };
        rig.sched
            .set_plan(vec![req("a.example.test"), req("b.example.test")]);
        rig.clock.advance(Duration::minutes(1));
        rig.settle().await;
        assert_eq!(asked_b(), 0, "probed with the hourly cap spent");
        assert!(rig.issuer.calls_for("b.example.test").is_empty());

        rig.clock.advance(Duration::hours(1));
        rig.settle().await;
        assert!(asked_b() > 0);
        assert_eq!(rig.issuer.calls_for("b.example.test").len(), 1);
    }

    /// Regression caught: a stored certificate holding a wildcard is never renewed (as in
    /// 2a), a 2a certificate for an apex is not reordered with the wildcard the plan now
    /// puts beside it, or a certificate holding a wildcard falls through to TLS-ALPN-01
    /// because another of its names is planned with more challenges.
    #[tokio::test]
    async fn stored_wildcard_cert_renewed() {
        let (_fake, _provider, solver) = dns_rig().await;
        let t = t0();
        let d = Duration::days;
        let rig = Rig::with_dns(
            |_| {},
            |c| {
                FakeIssuer::with(
                    c,
                    false,
                    Box::new(|call| {
                        call.names
                            .iter()
                            .any(|n| n == "*.b.example.test")
                            .then(challenge_failed)
                    }),
                )
            },
            |store| {
                // A young 2a certificate for the apex: not due on its own.
                Seed::new("example.test", &["example.test"], t - d(1), t + d(89)).write(store);
                // An imported lineage due for renewal.
                Seed::new(
                    "b.example.test",
                    &["b.example.test", "*.b.example.test", "a.b.example.test"],
                    t - d(61),
                    t + d(29),
                )
                .write(store);
            },
            Some(solver),
        );
        rig.sched.set_plan(vec![
            cert("a.b.example.test", &["a.b.example.test"], &ALL),
            cert(
                "b.example.test",
                &["*.b.example.test", "b.example.test"],
                &[Challenge::Dns01],
            ),
            cert(
                "example.test",
                &["*.example.test", "example.test"],
                &[Challenge::Dns01],
            ),
        ]);
        rig.settle().await;

        let apex = rig.issuer.calls_for("example.test");
        assert_eq!(apex.len(), 1, "{apex:?}");
        assert_eq!(apex[0].challenge, Challenge::Dns01);
        let got: HashSet<&String> = apex[0].names.iter().collect();
        assert_eq!(got, s(&["example.test", "*.example.test"]).iter().collect());
        let stored: HashSet<String> = rig
            .meta("example.test")
            .unwrap()
            .names
            .into_iter()
            .collect();
        assert_eq!(
            stored,
            s(&["example.test", "*.example.test"]).into_iter().collect()
        );

        let lineage = rig.issuer.calls_for("*.b.example.test");
        assert_eq!(lineage.len(), 1, "{lineage:?}");
        assert_eq!(lineage[0].challenge, Challenge::Dns01);
        assert_eq!(lineage[0].names.len(), 3);
        assert!(
            !rig.log.lines().iter().any(|l| l["event"] == "cannot_renew"),
            "{:?}",
            rig.log.lines()
        );
    }

    /// Regression caught (2a parked item): a certificate that cannot be renewed (it holds a
    /// wildcard and no provider is configured) keeps its other names from being ordered
    /// even after it has expired, so they stop being served.
    #[tokio::test]
    async fn expired_stuck_cert_frees_its_names() {
        let t = t0();
        let d = Duration::days;
        let rig = Rig::seeded(
            |_| {},
            FakeIssuer::new,
            |store| {
                Seed::new(
                    "c.example",
                    &["c.example", "*.c.example"],
                    t - d(91),
                    t - d(1),
                )
                .write(store);
            },
        );
        rig.sched.set_routes(
            vec![req("c.example")],
            vec![(
                "*.c.example".to_string(),
                "needs DNS-01: no [acme.dns] provider".to_string(),
            )],
        );
        rig.settle().await;
        let calls = rig.issuer.calls_for("c.example");
        assert_eq!(calls.len(), 1, "{calls:?}");
        assert_eq!(calls[0].names, s(&["c.example"]));
    }

    /// Removes after a pause, so a removal that shutdown does not wait for is lost when the
    /// runtime goes away.
    struct SlowRemove(Arc<MemProvider>);

    impl DnsProvider for SlowRemove {
        fn kind(&self) -> ProviderKind {
            self.0.kind()
        }
        fn has_zone<'a>(&'a self, zone: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
            self.0.has_zone(zone)
        }
        fn add_txt<'a>(
            &'a self,
            zone: &'a str,
            fqdn: &'a str,
            value: &'a str,
        ) -> BoxFuture<'a, Result<(), DnsError>> {
            self.0.add_txt(zone, fqdn, value)
        }
        fn remove_txt<'a>(
            &'a self,
            zone: &'a str,
            fqdn: &'a str,
            value: &'a str,
        ) -> BoxFuture<'a, Result<(), DnsError>> {
            Box::pin(async move {
                tokio::time::sleep(std::time::Duration::from_millis(500)).await;
                self.0.remove_txt(zone, fqdn, value).await
            })
        }
    }

    /// Regression caught: shutdown while an order waits for propagation leaves its TXT
    /// record in the zone: the order task is dropped with the runtime, and the removal its
    /// cleanup spawns never runs (shutdown does not cancel orders first, or does not wait
    /// for the removals before the runtime exits); or the cancelled order is recorded as a
    /// failed one (a backoff, and toward staging-first, for every restart mid-order).
    #[test]
    fn shutdown_mid_propagation_removes_txt() {
        use anvil_acme::scheduler::{AcmeIssuer, SystemClock};
        let fqdn = "_acme-challenge.stop.example.test";
        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let tmp = tempfile::tempdir().unwrap();
        let log = LogBuf::default();
        let (fake, provider, _pebble) = rt.block_on(async {
            let fake = Arc::new(FakeDns::start().await);
            fake.set_ns("ns.cloudflare.com", &[]);
            fake.add_nameserver("example.test", AMY).await;
            // Never served: the order waits for propagation until it is cancelled.
            fake.set_txt_lag(AMY, std::time::Duration::MAX);
            let pebble = common::pebble::Pebble::start_with_dns(fake.addr());
            let root = tmp.path().join("store");
            let store = ManagedStore::open(&root).unwrap();
            let account = anvil_acme::account::load_or_create(
                &store,
                &pebble.directory_url,
                "ops@example.test",
                &pebble.api_roots(),
            )
            .await
            .unwrap();
            let provider = MemProvider::new(fake.clone(), ProviderKind::Cloudflare);
            let providers: Vec<Arc<dyn DnsProvider>> = vec![Arc::new(SlowRemove(provider.clone()))];
            let resolver = Resolver::new(vec![fake.addr()], fake.port())
                .with_query_timeout(std::time::Duration::from_millis(300));
            let solver = DnsSolver::new(resolver, providers).with_timing(
                std::time::Duration::from_secs(600),
                std::time::Duration::from_millis(100),
            );
            let mut cfg = settings(&root);
            cfg.ca = pebble.directory_url.clone();
            let mut sched = Scheduler::new(
                cfg,
                store,
                Arc::new(AcmeIssuer::new(account, None)),
                Arc::new(NoChallenges),
                Box::new(|_: &str| {}),
                Arc::new(SystemClock),
                Box::new(log.clone()),
                Some(Arc::new(solver)),
                Vec::new(),
            );
            sched.set_plan(vec![cert(
                "stop.example.test",
                &["stop.example.test"],
                &[Challenge::Dns01],
            )]);
            sched.start();
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
            while fake.txt_values(fqdn).is_empty() {
                assert!(std::time::Instant::now() < deadline, "never published");
                tokio::time::sleep(std::time::Duration::from_millis(20)).await;
            }
            sched.shutdown(std::time::Duration::from_secs(10)).await;
            (fake, provider, pebble)
        });
        drop(rt);
        assert!(
            fake.txt_values(fqdn).is_empty(),
            "the record outlived the runtime: {:?}",
            provider.calls()
        );
        let failed: Vec<_> = log
            .lines()
            .into_iter()
            .filter(|l| l["result"] == "failed")
            .collect();
        assert!(
            failed.is_empty(),
            "shutdown counted as a failure: {failed:?}"
        );
        assert!(
            !rig_state_failing(&tmp.path().join("store")),
            "shutdown persisted a failure"
        );
    }

    /// Whether the state file lists a failing certificate.
    fn rig_state_failing(root: &std::path::Path) -> bool {
        std::fs::read(root.join("scheduler-state.json"))
            .ok()
            .and_then(|b| serde_json::from_slice::<serde_json::Value>(&b).ok())
            .is_some_and(|v| v["failing"].as_object().is_some_and(|m| !m.is_empty()))
    }
}

/// `count` young (not yet due) managed certificates `young-<i>.example`, all planned.
fn young_rig(cfg: impl FnOnce(&mut AcmeSettings), count: usize) -> (Rig, Vec<String>) {
    let t = t0();
    let names: Vec<String> = (0..count).map(|i| format!("young-{i}.example")).collect();
    let seeded = names.clone();
    let rig = Rig::seeded(cfg, FakeIssuer::new, move |store| {
        for n in &seeded {
            Seed::new(
                n,
                &[n.as_str()],
                t - Duration::days(10),
                t + Duration::days(80),
            )
            .write(store);
        }
    });
    rig.sched.set_plan(names.iter().map(|n| req(n)).collect());
    (rig, names)
}

/// Regression caught: `renew` does nothing for a certificate that is not due (the
/// operator's forced renewal never orders), keeps ordering it after the attempt, or accepts
/// a directory the plan does not hold.
#[tokio::test]
async fn renew_orders_a_certificate_not_yet_due() {
    let (rig, names) = young_rig(|_| {}, 1);
    rig.settle().await;
    assert!(
        rig.issuer.calls().is_empty(),
        "a young certificate was ordered"
    );
    assert_eq!(rig.sched.renew(&names[0]), Renew::Asked);
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for(&names[0]).len(), 1);
    // One attempt per request.
    rig.clock.advance(Duration::minutes(5));
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for(&names[0]).len(), 1);
    assert_eq!(rig.sched.renew("not-planned.example"), Renew::Unknown);
    rig.settle().await;
    assert_eq!(rig.issuer.calls().len(), 1);
}

/// Security (CA rate limits). Regression caught: `renew` bypasses the hourly order limit,
/// so an operator (or a script calling the admin socket in a loop) can spend the CA's
/// rate limits; or a refused request is dropped instead of waiting for the limit.
#[tokio::test]
async fn renew_never_exceeds_the_order_limits() {
    let (rig, names) = young_rig(
        |c| {
            c.orders_per_hour = 2;
            c.per_domain_per_week = 1000;
        },
        4,
    );
    for _ in 0..3 {
        for n in &names {
            assert_eq!(rig.sched.renew(n), Renew::Asked);
        }
        rig.settle().await;
    }
    assert_eq!(rig.issuer.calls().len(), 2, "over the hourly limit");
    // The others wait for the limit, then go.
    rig.clock.advance(Duration::minutes(61));
    rig.settle().await;
    assert_eq!(rig.issuer.calls().len(), 4);
    assert_eq!(names_ordered(&rig.issuer).len(), 4);
}

/// Security (CA rate limits). Regression caught: `renew` skips a failing certificate's
/// backoff, so a certificate the CA keeps refusing is ordered again at once on request.
#[tokio::test]
async fn renew_respects_backoff() {
    let t = t0();
    let name = "backoff.example";
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| {
            let names = [name];
            let mut x = Seed::new(name, &names, t - Duration::days(10), t + Duration::days(80));
            x.failures = 2;
            x.next_attempt = Some(t + Duration::hours(1));
            x.write(store);
        },
    );
    rig.sched.set_plan(vec![req(name)]);
    assert_eq!(rig.sched.renew(name), Renew::Asked);
    rig.settle().await;
    assert!(rig.issuer.calls().is_empty(), "ordered during its backoff");
    rig.clock.advance(Duration::hours(1));
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for(name).len(), 1);
}

/// Security (CA rate limits). Regression caught: `renew` while an order for the
/// certificate is running sets the forced flag anyway, so the certificate that order
/// issues is ordered again at once (a duplicate certificate against the CA's limits).
#[tokio::test]
async fn renew_while_an_order_runs_asks_nothing() {
    let (rig, names) = young_rig(|_| {}, 1);
    let entered = Arc::new(tokio::sync::Notify::new());
    let release = Arc::new(tokio::sync::Notify::new());
    *rig.issuer.gate.lock().unwrap() = Some((entered.clone(), release.clone()));
    assert_eq!(rig.sched.renew(&names[0]), Renew::Asked);
    tokio::join!(rig.sched.run_once(), async {
        entered.notified().await;
        assert_eq!(rig.sched.renew(&names[0]), Renew::Busy);
        release.notify_one();
    });
    *rig.issuer.gate.lock().unwrap() = None;
    rig.clock.advance(Duration::minutes(1));
    rig.settle().await;
    assert_eq!(
        rig.issuer.calls().len(),
        1,
        "the fresh certificate was ordered again"
    );
}
