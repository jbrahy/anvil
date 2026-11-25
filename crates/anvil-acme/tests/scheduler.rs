//! The order scheduler: due work, limits, fall-through, backoff, staging-first retry, ARI
//! renewal, order log lines and expiry alerts. A fake clock and a fake issuer drive every
//! test except `ari_window_respected`, which talks to Pebble on loopback. Nothing here
//! contacts a real CA.

mod common;

use anvil_acme::scheduler::{
    BoxFuture, Ca, Clock, Issuer, RenewalWindow, Scheduler, SchedulerHandle,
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
        replaces: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Issued, AcmeError>> {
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
            if let Some(e) = (self.fail.lock().unwrap())(&call) {
                return Err(e);
            }
            let cn = match ca {
                Ca::Production => "fake production",
                Ca::Staging => "fake staging",
            };
            Ok(pair(names, now, now + Duration::days(90), cn))
        })
    }
    fn renewal_info<'a>(
        &'a self,
        _chain_pem: &'a str,
    ) -> BoxFuture<'a, Result<RenewalWindow, AcmeError>> {
        Box::pin(async { Err(AcmeError::Protocol("no ARI in the fake")) })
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
    clock: Arc<FakeClock>,
    issuer: Arc<FakeIssuer>,
    log: LogBuf,
    issued: Arc<Mutex<Vec<String>>>,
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
            settings,
            store,
            issuer.clone(),
            Arc::new(NoChallenges),
            Box::new(move |dir: &str| seen.lock().unwrap().push(dir.to_string())),
            clock.clone(),
            Box::new(log.clone()),
        );
        Rig {
            _tmp: tmp,
            root,
            clock,
            issuer,
            log,
            issued,
            sched,
        }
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

/// Regression caught: after three failed rounds production is hammered again, the staging
/// certificate is installed, production is tried although staging failed, or staging is
/// never used.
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
    rig.sched.set_plan(vec![req(name)]);
    // Rounds 1 to 3: production only, each round both challenges.
    for wait in [0, 1, 2] {
        rig.clock.advance(Duration::minutes(wait));
        rig.settle().await;
    }
    let cas: Vec<Ca> = rig.issuer.calls().iter().map(|c| c.ca).collect();
    assert_eq!(cas, vec![Ca::Production; 6]);

    // Round 4: staging first (succeeds, not installed), then production (fails).
    rig.clock.advance(Duration::minutes(4));
    rig.settle().await;
    assert!(
        rig.meta(name).is_none(),
        "the staging certificate was installed"
    );
    assert!(rig.issued().is_empty());
    let round4: Vec<(Ca, Challenge)> = rig.issuer.calls()[6..]
        .iter()
        .map(|c| (c.ca, c.challenge))
        .collect();
    assert_eq!(
        round4,
        vec![
            (Ca::Staging, Challenge::TlsAlpn01),
            (Ca::Production, Challenge::TlsAlpn01),
            (Ca::Production, Challenge::Http01),
        ]
    );

    // Round 5: staging fails both challenges, so production is not tried.
    rig.issuer.set_fail(Box::new(|_| Some(challenge_failed())));
    rig.clock.advance(Duration::minutes(8));
    rig.settle().await;
    let round5: Vec<Ca> = rig.issuer.calls()[9..].iter().map(|c| c.ca).collect();
    assert_eq!(round5, vec![Ca::Staging, Ca::Staging]);

    // Round 6: staging passes, production passes; the production certificate is installed.
    rig.issuer.set_fail(Box::new(|_| None));
    rig.clock.advance(Duration::minutes(16));
    rig.settle().await;
    let round6: Vec<Ca> = rig.issuer.calls()[11..].iter().map(|c| c.ca).collect();
    assert_eq!(round6, vec![Ca::Staging, Ca::Production]);
    let meta = rig.meta(name).unwrap();
    assert!(meta.issuer.contains("fake production"), "{}", meta.issuer);
    assert_eq!(meta.failures, 0);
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

/// Regression caught: the CA issues but the store write fails, and the scheduler falls
/// through to the next challenge: a second real order for a certificate it already got.
#[tokio::test]
async fn write_failure_backs_off_without_fallthrough() {
    let name = "nowrite.example";
    let rig = Rig::seeded(
        |_| {},
        FakeIssuer::new,
        |store| store.crash_at_for_test(anvil_acme::store::CrashPoint::BeforeSwap),
    );
    rig.sched.set_plan(vec![req(name)]);
    rig.settle().await;
    assert_eq!(rig.issuer.calls_for(name).len(), 1);
    let lines = rig.log.orders_for(name);
    assert_eq!(lines.len(), 1);
    assert_eq!(lines[0]["result"], "failed");
    assert_eq!(
        ts(&lines[0]["next_attempt"]) - ts(&lines[0]["ts"]),
        Duration::minutes(1)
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
            .issue(Ca::Staging, &names, Challenge::Http01, &responder, None)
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
    assert!(
        down[1]["error"].is_null(),
        "no CA problem type: {}",
        down[1]
    );
}

/// Regression caught: an expiring certificate (managed or not) is never reported, or is
/// reported on every tick instead of once a day.
#[tokio::test]
async fn expiry_alert_once_per_day() {
    let t = t0();
    let d = Duration::days;
    let rig = Rig::seeded(
        |c| c.alert_days = 14,
        FakeIssuer::new,
        |store| {
            Seed::new("soon.example", &["soon.example"], t - d(80), t + d(10)).write(store);
            Seed::new("later.example", &["later.example"], t - d(10), t + d(20)).write(store);
        },
    );
    unmanaged(&rig.root, "manual.example", &["manual.example"], t + d(3));
    rig.sched.set_plan(Vec::new());
    let alerts = |rig: &Rig| -> Vec<serde_json::Value> {
        rig.log
            .lines()
            .into_iter()
            .filter(|l| l["event"] == "cert_expiring")
            .collect()
    };
    rig.sched.run_once().await;
    let first = alerts(&rig);
    let certs: HashSet<String> = first
        .iter()
        .map(|l| l["cert"].as_str().unwrap().to_string())
        .collect();
    assert_eq!(
        certs,
        ["soon.example", "manual.example"].map(String::from).into()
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
    assert_eq!(alerts(&rig).len(), 2, "alerted twice inside a day");
    rig.clock.advance(Duration::hours(1));
    rig.sched.run_once().await;
    assert_eq!(alerts(&rig).len(), 4);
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
    clock.set(s2 - Duration::seconds(1));
    assert_eq!(
        sched.run_once().await,
        0,
        "renewed before the window opened"
    );
    clock.set(e2 + Duration::seconds(1));
    assert_eq!(sched.run_once().await, 1, "not renewed after the window");
    let lines = log.orders_for(name);
    assert_eq!(lines.len(), 2);
    assert!(lines.iter().all(|l| l["result"] == "issued"), "{lines:?}");
}
