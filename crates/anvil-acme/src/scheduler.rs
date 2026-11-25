//! The order scheduler: decides which certificates to order and when, keeps the order
//! limits, falls through challenges, backs off, retries against the staging CA first after
//! repeated failures, renews in the CA's ARI window, and reports expiring certificates.
//!
//! A tick runs once a minute, at once after `set_plan`, and at once after an order ends.
//! A tick reads the store, picks due work and starts it; orders run as their own tasks.
//!
//! Due work, per certificate:
//! - a planned certificate with no store entry;
//! - a managed certificate (its directory has `meta.toml`) whose pair is missing or does
//!   not load;
//! - a managed certificate past a point inside its ARI window (fixed per window), or past
//!   two thirds of its lifetime without ARI;
//! - a failed certificate whose `next_attempt` has passed.
//!
//! A directory without `meta.toml` is served but never renewed. A managed certificate is
//! renewed for its stored names that are still planned; with none left it is not renewed.
//! No two orders sharing a name ever run at once.

use crate::limits::{Limits, Refusal};
use crate::order;
use crate::store::{ManagedStore, Meta};
use crate::{
    Account, AcmeError, AcmeSettings, CertRequest, Challenge, Challenges, Issued, cert_info,
};
use rustls::RootCertStore;
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::io::Write;
use std::path::Path;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use time::{Duration, OffsetDateTime};
use tokio::sync::Notify;
use tokio::task::JoinHandle;

pub use crate::order::RenewalWindow;

/// How often the scheduler looks for due work when nothing wakes it.
const TICK: std::time::Duration = std::time::Duration::from_secs(60);
/// How often each certificate's ARI window is fetched again.
const ARI_EVERY: Duration = Duration::days(1);
/// Backoff after a failed round: 1 minute, doubling, at most a day.
const BACKOFF_FIRST: Duration = Duration::minutes(1);
const BACKOFF_MAX: Duration = Duration::days(1);
/// A certificate failing this long is given up until the next `set_plan`.
const GIVE_UP_AFTER: Duration = Duration::days(30);
/// From this many consecutive failed rounds, a round starts against the staging CA.
const STAGING_AFTER: u32 = 3;

pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// The scheduler's time source; tests use a fake one.
pub trait Clock: Send + Sync {
    fn now(&self) -> OffsetDateTime;
}

pub struct SystemClock;

impl Clock for SystemClock {
    fn now(&self) -> OffsetDateTime {
        OffsetDateTime::now_utc()
    }
}

/// Which CA directory an order goes to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ca {
    Production,
    Staging,
}

impl Ca {
    fn as_str(self) -> &'static str {
        match self {
            Ca::Production => "production",
            Ca::Staging => "staging",
        }
    }
}

/// Places orders and fetches ARI windows. `AcmeIssuer` talks to the CA; tests use a fake.
pub trait Issuer: Send + Sync {
    /// The production account's file name, recorded as `Meta::account`.
    fn account(&self) -> &str;
    /// Whether a staging CA is configured.
    fn has_staging(&self) -> bool;
    /// Order a certificate. `replaces` is the chain of the certificate this renews, given
    /// only for a production order by the account that issued it.
    fn issue<'a>(
        &'a self,
        ca: Ca,
        names: &'a [String],
        challenge: Challenge,
        responder: &'a dyn Challenges,
        replaces: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Issued, AcmeError>>;
    /// The production CA's renewal window for the leaf of `chain_pem`.
    fn renewal_info<'a>(
        &'a self,
        chain_pem: &'a str,
    ) -> BoxFuture<'a, Result<RenewalWindow, AcmeError>>;
}

/// The staging CA directory and what its account needs. Its account is loaded (or
/// registered) on first use, in its own file: accounts are per CA directory.
pub struct StagingCa {
    pub url: String,
    pub email: String,
    pub roots: RootCertStore,
    pub store: ManagedStore,
}

/// The real issuer: orders through `instant-acme`.
pub struct AcmeIssuer {
    production: Account,
    staging: Option<(StagingCa, tokio::sync::OnceCell<Account>)>,
}

impl AcmeIssuer {
    pub fn new(production: Account, staging: Option<StagingCa>) -> AcmeIssuer {
        AcmeIssuer {
            production,
            staging: staging.map(|s| (s, tokio::sync::OnceCell::new())),
        }
    }

    async fn staging_account(&self) -> Result<&Account, AcmeError> {
        let (ca, cell) = self
            .staging
            .as_ref()
            .ok_or(AcmeError::Protocol("no staging CA is configured"))?;
        cell.get_or_try_init(|| {
            crate::account::load_or_create(&ca.store, &ca.url, &ca.email, &ca.roots)
        })
        .await
    }
}

impl Issuer for AcmeIssuer {
    fn account(&self) -> &str {
        self.production.file_name()
    }

    fn has_staging(&self) -> bool {
        self.staging.is_some()
    }

    fn issue<'a>(
        &'a self,
        ca: Ca,
        names: &'a [String],
        challenge: Challenge,
        responder: &'a dyn Challenges,
        replaces: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Issued, AcmeError>> {
        Box::pin(async move {
            match ca {
                Ca::Production => {
                    order::issue_replacing(&self.production, names, challenge, responder, replaces)
                        .await
                }
                Ca::Staging => {
                    let account = self.staging_account().await?;
                    order::issue(account, names, challenge, responder).await
                }
            }
        })
    }

    fn renewal_info<'a>(
        &'a self,
        chain_pem: &'a str,
    ) -> BoxFuture<'a, Result<RenewalWindow, AcmeError>> {
        Box::pin(order::renewal_info(&self.production, chain_pem))
    }
}

/// Called with the store directory name after a certificate is written, on a blocking
/// thread, while store writes are held off: reload the live certificates here.
pub type OnIssued = Box<dyn Fn(&str) + Send + Sync>;

/// One certificate's order history, in memory. For a managed certificate the failure count
/// and next attempt are also kept in its `meta.toml`.
#[derive(Debug, Default)]
struct Track {
    failures: u32,
    next_attempt: Option<OffsetDateTime>,
    first_failure: Option<OffsetDateTime>,
    /// The challenge (index into the certificate's challenges) of the round's next order.
    challenge: usize,
    /// This round's staging order succeeded; the next order goes to production.
    staging_passed: bool,
    given_up: bool,
    /// A "skipped" line was logged for the current deferral.
    deferred: bool,
    /// Failure state was read from `meta.toml`.
    restored: bool,
}

struct State {
    plan: Vec<CertRequest>,
    limits: Limits,
    busy_names: HashSet<String>,
    busy_dirs: HashSet<String>,
    tracks: HashMap<String, Track>,
    alerted: HashMap<String, OffsetDateTime>,
    ari_checked: HashMap<String, OffsetDateTime>,
}

struct Shared {
    settings: AcmeSettings,
    store: ManagedStore,
    issuer: Arc<dyn Issuer>,
    challenges: Arc<dyn Challenges>,
    on_issued: OnIssued,
    clock: Arc<dyn Clock>,
    log: Mutex<Box<dyn Write + Send>>,
    state: Mutex<State>,
    /// Store writes, each with the `on_issued` reload after it, one at a time.
    writes: Mutex<()>,
    wake: Notify,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// One order to place.
struct Job {
    dir: String,
    names: Vec<String>,
    challenge: Challenge,
    challenge_count: usize,
    ca: Ca,
    replaces: Option<String>,
    managed: bool,
}

enum Outcome {
    Issued,
    StagingPassed,
    Failed(AcmeError),
    /// The CA issued but the store write failed: no other challenge is tried (that would be
    /// a second real order); the round fails and backs off.
    WriteFailed(AcmeError),
}

/// What the store holds for one directory.
struct Entry {
    dir: String,
    /// `Ok(None)`: no `meta.toml` (served, never renewed).
    meta: Result<Option<Meta>, String>,
    /// The chain, when the pair loads.
    chain: Option<String>,
}

impl Entry {
    /// Names and expiry, from the meta or else from the chain.
    fn expiry(&self) -> Option<(Vec<String>, OffsetDateTime)> {
        if let Ok(Some(m)) = &self.meta {
            return Some((m.names.clone(), m.not_after));
        }
        let info = cert_info(self.chain.as_deref()?).ok()?;
        Some((info.names, info.not_after))
    }
}

/// The chain in `dir` when the pair loads as the live resolver would load it: a private key
/// only the owner can read, that parses and matches the leaf.
fn load_pair(dir: &Path) -> Option<String> {
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use std::os::unix::fs::PermissionsExt;
    let dir = std::fs::canonicalize(dir).ok()?;
    let key_path = dir.join("privkey.pem");
    if std::fs::metadata(&key_path).ok()?.permissions().mode() & 0o077 != 0 {
        return None;
    }
    let chain_pem = std::fs::read_to_string(dir.join("fullchain.pem")).ok()?;
    let key_pem = zeroize::Zeroizing::new(std::fs::read(&key_path).ok()?);
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<_, _>>()
        .ok()?;
    if chain.is_empty() {
        return None;
    }
    let key = PrivateKeyDer::from_pem_slice(&key_pem).ok()?;
    let signer = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key).ok()?;
    rustls::sign::CertifiedKey::new(chain, signer)
        .keys_match()
        .ok()?;
    Some(chain_pem)
}

/// Every directory under `certs/`, by name.
fn scan(store: &ManagedStore) -> Vec<Entry> {
    let certs = store.certs_dir();
    let Ok(read) = std::fs::read_dir(&certs) else {
        return Vec::new();
    };
    let mut dirs: Vec<String> = read
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .collect();
    dirs.sort();
    dirs.into_iter()
        .map(|dir| Entry {
            meta: store.read_meta(&dir).map_err(|e| e.to_string()),
            chain: load_pair(&certs.join(&dir)),
            dir,
        })
        .collect()
}

/// The wait after `failures` failed rounds: 1 minute, doubling, at most a day.
fn backoff(failures: u32) -> Duration {
    let mut wait = BACKOFF_FIRST;
    for _ in 1..failures {
        wait *= 2;
        if wait >= BACKOFF_MAX {
            return BACKOFF_MAX;
        }
    }
    wait
}

/// When a managed certificate is due: a point inside its ARI window, fixed for that window
/// (derived from the directory name and the window, so a restart keeps it and certificates
/// spread across the window), or two thirds of its lifetime without ARI.
fn renew_at(dir: &str, meta: &Meta) -> OffsetDateTime {
    match meta.ari_window {
        Some((start, end)) if end > start => {
            let seed = format!("{dir}|{start}|{end}");
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, seed.as_bytes());
            let mut b = [0u8; 8];
            b.copy_from_slice(&digest.as_ref()[..8]);
            let span = (end - start).whole_seconds().max(0) as u64;
            start + Duration::seconds((u64::from_be_bytes(b) % (span + 1)) as i64)
        }
        Some((start, _)) => start,
        None => meta.not_before + (meta.not_after - meta.not_before) * 2 / 3,
    }
}

/// RFC 3339 with milliseconds, as the access log writes it.
fn rfc3339(t: OffsetDateTime) -> String {
    let t = t.to_offset(time::UtcOffset::UTC);
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

fn challenge_str(c: Challenge) -> &'static str {
    match c {
        Challenge::TlsAlpn01 => "tls-alpn-01",
        Challenge::Http01 => "http-01",
    }
}

/// The order outcome line. Exactly these keys; `error` is the CA's problem type or null.
#[allow(clippy::too_many_arguments)]
fn order_line(
    now: OffsetDateTime,
    dir: &str,
    names: &[String],
    challenge: Challenge,
    ca: Ca,
    result: &str,
    error: Option<&str>,
    next_attempt: Option<OffsetDateTime>,
) -> serde_json::Value {
    json!({
        "ts": rfc3339(now),
        "event": "acme_order",
        "cert": dir,
        "names": names,
        "challenge": challenge_str(challenge),
        "ca": ca.as_str(),
        "result": result,
        "error": error,
        "next_attempt": next_attempt.map(rfc3339),
    })
}

impl Shared {
    fn write_lines(&self, lines: &[serde_json::Value]) {
        if lines.is_empty() {
            return;
        }
        let mut out = lock(&self.log);
        for l in lines {
            let _ = writeln!(out, "{l}");
        }
        let _ = out.flush();
    }

    /// The challenges the plan offers for any of `names`.
    fn challenges_for(plan: &[CertRequest], names: &[String]) -> Vec<Challenge> {
        plan.iter()
            .find(|c| c.names.iter().any(|n| names.contains(n)))
            .map(|c| c.challenges.clone())
            .unwrap_or_default()
    }

    /// Pick due work at `now` and reserve it; log skips and expiry alerts. Returns the
    /// orders to start and the ARI checks (directory, chain, not_after) to run.
    fn select(
        &self,
        entries: Vec<Entry>,
        now: OffsetDateTime,
    ) -> (Vec<Job>, Vec<(String, String, OffsetDateTime)>) {
        let mut lines = Vec::new();
        let mut st = lock(&self.state);
        let st = &mut *st;
        let planned: HashSet<&str> = st
            .plan
            .iter()
            .flat_map(|c| c.names.iter().map(String::as_str))
            .collect();

        // (dir, names, challenges, due time (None: now), managed meta, loadable chain)
        type Candidate = (
            String,
            Vec<String>,
            Vec<Challenge>,
            Option<OffsetDateTime>,
            Option<Meta>,
            Option<String>,
        );
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut covered: HashSet<String> = HashSet::new();
        let mut in_store: HashSet<String> = HashSet::new();
        let alert_within = Duration::days(i64::from(self.settings.alert_days));

        for e in &entries {
            in_store.insert(e.dir.clone());
            if let Some((names, not_after)) = e.expiry()
                && not_after - now <= alert_within
                && st
                    .alerted
                    .get(&e.dir)
                    .is_none_or(|last| now - *last >= Duration::days(1))
            {
                st.alerted.insert(e.dir.clone(), now);
                lines.push(json!({
                    "ts": rfc3339(now),
                    "event": "cert_expiring",
                    "cert": e.dir,
                    "names": names,
                    "not_after": rfc3339(not_after),
                }));
            }
            match &e.meta {
                Ok(None) => {}
                Err(reason) => {
                    // A managed directory whose meta cannot be read: reissue it when planned.
                    if let Some(c) = st.plan.iter().find(|c| c.dir == e.dir) {
                        tracing::warn!(cert = %e.dir, %reason, "acme: unreadable meta.toml");
                        candidates.push((
                            e.dir.clone(),
                            c.names.clone(),
                            c.challenges.clone(),
                            None,
                            None,
                            None,
                        ));
                    }
                }
                Ok(Some(meta)) => {
                    let names: Vec<String> = meta
                        .names
                        .iter()
                        .filter(|n| planned.contains(n.as_str()))
                        .cloned()
                        .collect();
                    if names.is_empty() {
                        continue;
                    }
                    covered.extend(names.iter().cloned());
                    let track = st.tracks.entry(e.dir.clone()).or_default();
                    if !track.restored {
                        track.restored = true;
                        track.failures = meta.failures;
                        track.next_attempt = meta.next_attempt;
                    }
                    let due = e.chain.as_ref().map(|_| renew_at(&e.dir, meta));
                    let challenges = Shared::challenges_for(&st.plan, &names);
                    candidates.push((
                        e.dir.clone(),
                        names,
                        challenges,
                        due,
                        Some(meta.clone()),
                        e.chain.clone(),
                    ));
                }
            }
        }
        for c in &st.plan {
            if in_store.contains(&c.dir) || c.names.iter().all(|n| covered.contains(n)) {
                continue;
            }
            candidates.push((
                c.dir.clone(),
                c.names.clone(),
                c.challenges.clone(),
                None,
                None,
                None,
            ));
        }
        candidates.sort_by(|a, b| a.0.cmp(&b.0));

        let mut jobs = Vec::new();
        for (dir, names, challenges, due, meta, chain) in candidates {
            if challenges.is_empty()
                || st.busy_dirs.contains(&dir)
                || names.iter().any(|n| st.busy_names.contains(n))
            {
                continue;
            }
            let track = st.tracks.entry(dir.clone()).or_default();
            if track.given_up || track.next_attempt.is_some_and(|t| t > now) {
                continue;
            }
            if track.failures == 0 && due.is_some_and(|t| t > now) {
                continue;
            }
            if track.challenge >= challenges.len() {
                track.challenge = 0;
            }
            let challenge = challenges[track.challenge];
            let ca = if track.failures >= STAGING_AFTER
                && !track.staging_passed
                && self.issuer.has_staging()
            {
                Ca::Staging
            } else {
                Ca::Production
            };
            match st.limits.try_start(&names, now) {
                Ok(()) => {}
                Err(Refusal::Domain(_)) => {
                    if !track.deferred {
                        track.deferred = true;
                        lines.push(order_line(
                            now, &dir, &names, challenge, ca, "skipped", None, None,
                        ));
                    }
                    continue;
                }
                // Pacing, not a condition worth a line: the name waits its turn.
                Err(Refusal::Hourly | Refusal::Concurrent) => continue,
            }
            track.deferred = false;
            // `replaces` only on a renewal's first order: a CA can refuse it for good (an
            // earlier replacement it issued was never installed, or the account was
            // registered again under the same file), and every later attempt then goes by
            // identifier set.
            let first_order = track.failures == 0 && track.challenge == 0;
            let replaces = match (&meta, chain) {
                (Some(m), Some(chain))
                    if first_order
                        && ca == Ca::Production
                        && m.account == self.issuer.account() =>
                {
                    Some(chain)
                }
                _ => None,
            };
            st.busy_dirs.insert(dir.clone());
            st.busy_names.extend(names.iter().cloned());
            jobs.push(Job {
                dir,
                names,
                challenge,
                challenge_count: challenges.len(),
                ca,
                replaces,
                managed: meta.is_some(),
            });
        }

        // ARI: daily per managed certificate whose pair loads, not while it is being ordered.
        let mut ari = Vec::new();
        for e in &entries {
            if let (Ok(Some(meta)), Some(chain)) = (&e.meta, &e.chain)
                && !st.busy_dirs.contains(&e.dir)
                && st
                    .ari_checked
                    .get(&e.dir)
                    .is_none_or(|t| now - *t >= ARI_EVERY)
            {
                st.ari_checked.insert(e.dir.clone(), now);
                ari.push((e.dir.clone(), chain.clone(), meta.not_after));
            }
        }
        self.write_lines(&lines);
        (jobs, ari)
    }

    /// One tick: read the store off the async workers, pick work, start it.
    async fn tick(self: &Arc<Self>) -> (usize, Vec<JoinHandle<()>>) {
        let me = self.clone();
        let picked = tokio::task::spawn_blocking(move || {
            let now = me.clock.now();
            let entries = scan(&me.store);
            me.select(entries, now)
        })
        .await;
        let Ok((jobs, ari)) = picked else {
            return (0, Vec::new());
        };
        let started = jobs.len();
        let mut handles: Vec<JoinHandle<()>> = jobs
            .into_iter()
            .map(|job| tokio::spawn(self.clone().run_job(job)))
            .collect();
        if !ari.is_empty() {
            handles.push(tokio::spawn(self.clone().check_ari(ari)));
        }
        (started, handles)
    }

    async fn run_job(self: Arc<Self>, job: Job) {
        let result = self
            .issuer
            .issue(
                job.ca,
                &job.names,
                job.challenge,
                &*self.challenges,
                job.replaces.as_deref(),
            )
            .await;
        let outcome = match (job.ca, result) {
            (Ca::Staging, Ok(_)) => Outcome::StagingPassed,
            (Ca::Production, Ok(issued)) => {
                let window = self.issuer.renewal_info(&issued.chain_pem).await.ok();
                let me = self.clone();
                let (dir, names, challenge) = (job.dir.clone(), job.names.clone(), job.challenge);
                match tokio::task::spawn_blocking(move || {
                    me.install(&dir, names, challenge, &issued, window)
                })
                .await
                {
                    Ok(Ok(())) => Outcome::Issued,
                    Ok(Err(e)) => Outcome::WriteFailed(e),
                    Err(_) => {
                        Outcome::WriteFailed(AcmeError::Protocol("the store write task failed"))
                    }
                }
            }
            (_, Err(e)) => Outcome::Failed(e),
        };
        self.finish(job, outcome).await;
    }

    /// Write an issued certificate (with its ARI window) and reload the live certificates.
    fn install(
        &self,
        dir: &str,
        names: Vec<String>,
        challenge: Challenge,
        issued: &Issued,
        window: Option<RenewalWindow>,
    ) -> Result<(), AcmeError> {
        let info = cert_info(&issued.chain_pem)?;
        let meta = Meta {
            names,
            issuer: info.issuer,
            not_before: info.not_before,
            not_after: info.not_after,
            ari_window: window.as_ref().map(|w| (w.start, w.end)),
            ari_explanation_url: window.and_then(|w| w.explanation_url),
            challenge,
            account: self.issuer.account().to_string(),
            last_error: None,
            failures: 0,
            next_attempt: None,
        };
        let _one = lock(&self.writes);
        self.store
            .write_cert(dir, &issued.chain_pem, &issued.key_pem, &meta)?;
        (self.on_issued)(dir);
        Ok(())
    }

    /// Record an order's outcome, log it, and release its limits and names.
    async fn finish(self: Arc<Self>, job: Job, outcome: Outcome) {
        let now = self.clock.now();
        let mut lines = Vec::new();
        let mut persist = None;
        {
            let mut st = lock(&self.state);
            let st = &mut *st;
            st.limits.finish();
            st.busy_dirs.remove(&job.dir);
            for n in &job.names {
                st.busy_names.remove(n);
            }
            let track = st.tracks.entry(job.dir.clone()).or_default();
            let write_failed = matches!(outcome, Outcome::WriteFailed(_));
            let line = |result: &str, error: Option<&str>, next: Option<OffsetDateTime>| {
                order_line(
                    now,
                    &job.dir,
                    &job.names,
                    job.challenge,
                    job.ca,
                    result,
                    error,
                    next,
                )
            };
            match outcome {
                Outcome::Issued => {
                    *track = Track {
                        restored: true,
                        ..Track::default()
                    };
                    st.ari_checked.insert(job.dir.clone(), now);
                    lines.push(line("issued", None, None));
                }
                Outcome::StagingPassed => {
                    track.staging_passed = true;
                    track.challenge = 0;
                    lines.push(line("issued", None, Some(now)));
                }
                Outcome::Failed(e) | Outcome::WriteFailed(e) => {
                    tracing::warn!(cert = %job.dir, error = %e, "acme: order failed");
                    let problem = e.problem_type();
                    if !write_failed && track.challenge + 1 < job.challenge_count {
                        // Fall through to the next challenge at once.
                        track.challenge += 1;
                        lines.push(line("failed", problem, Some(now)));
                    } else {
                        track.challenge = 0;
                        track.staging_passed = false;
                        track.failures += 1;
                        let first = *track.first_failure.get_or_insert(now);
                        if now - first >= GIVE_UP_AFTER {
                            track.given_up = true;
                            track.next_attempt = None;
                            lines.push(line("failed", problem, None));
                            lines.push(json!({
                                "ts": rfc3339(now),
                                "event": "acme_given_up",
                                "cert": job.dir,
                                "names": job.names,
                                "failing_since": rfc3339(first),
                            }));
                        } else {
                            let next = now + backoff(track.failures);
                            track.next_attempt = Some(next);
                            lines.push(line("failed", problem, Some(next)));
                        }
                        if job.managed {
                            persist = Some((track.failures, track.next_attempt, e.to_string()));
                        }
                    }
                }
            }
        }
        self.write_lines(&lines);
        if let Some((failures, next_attempt, error)) = persist {
            let me = self.clone();
            let dir = job.dir.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _one = lock(&me.writes);
                if let Ok(Some(mut meta)) = me.store.read_meta(&dir) {
                    meta.failures = failures;
                    meta.next_attempt = next_attempt;
                    meta.last_error = Some(error);
                    if let Err(e) = me.store.update_meta(&dir, &meta) {
                        tracing::warn!(cert = %dir, error = %e, "acme: cannot record the failure");
                    }
                }
            })
            .await;
        }
        self.wake.notify_one();
    }

    /// Fetch and store ARI windows, one certificate at a time.
    async fn check_ari(self: Arc<Self>, list: Vec<(String, String, OffsetDateTime)>) {
        for (dir, chain, not_after) in list {
            let window = match self.issuer.renewal_info(&chain).await {
                Ok(w) => w,
                Err(e) => {
                    tracing::debug!(cert = %dir, error = %e, "acme: no renewal window");
                    continue;
                }
            };
            let me = self.clone();
            let _ = tokio::task::spawn_blocking(move || {
                let _one = lock(&me.writes);
                // Only while the meta still describes the certificate the window is for.
                if let Ok(Some(mut meta)) = me.store.read_meta(&dir)
                    && meta.not_after == not_after
                {
                    let new = Some((window.start, window.end));
                    if meta.ari_window != new || meta.ari_explanation_url != window.explanation_url
                    {
                        meta.ari_window = new;
                        meta.ari_explanation_url = window.explanation_url;
                        if let Err(e) = me.store.update_meta(&dir, &meta) {
                            tracing::warn!(cert = %dir, error = %e, "acme: cannot store the renewal window");
                        }
                    }
                }
            })
            .await;
        }
    }
}

/// Builds schedulers.
pub struct Scheduler;

impl Scheduler {
    /// Start the scheduler against the configured CA. `account` is the production
    /// account; the staging account (for staging-first retries) is loaded on first use.
    /// Order lines go to stderr. Needs a tokio runtime.
    pub fn spawn(
        cfg: AcmeSettings,
        store: ManagedStore,
        account: Account,
        challenges: Arc<dyn Challenges>,
        on_issued: OnIssued,
    ) -> SchedulerHandle {
        let staging = cfg.staging_url().and_then(|url| {
            let roots = match crate::roots_with_extra(cfg.ca_roots_file.as_deref()) {
                Ok(r) => r,
                Err(e) => {
                    tracing::warn!(error = %e, "acme: staging-first retry disabled");
                    return None;
                }
            };
            let store = ManagedStore::open(&cfg.store).ok()?;
            Some(StagingCa {
                url,
                email: cfg.email.clone(),
                roots,
                store,
            })
        });
        let issuer = Arc::new(AcmeIssuer::new(account, staging));
        let mut handle = Scheduler::new(
            cfg,
            store,
            issuer,
            challenges,
            on_issued,
            Arc::new(SystemClock),
            Box::new(std::io::stderr()),
        );
        handle.start();
        handle
    }

    /// A scheduler that does nothing until `start` (or, in tests, `run_once`), with its
    /// issuer, clock and log given. `Scheduler` only builds; the handle is the scheduler.
    #[allow(clippy::new_ret_no_self)]
    pub fn new(
        cfg: AcmeSettings,
        store: ManagedStore,
        issuer: Arc<dyn Issuer>,
        challenges: Arc<dyn Challenges>,
        on_issued: OnIssued,
        clock: Arc<dyn Clock>,
        log: Box<dyn Write + Send>,
    ) -> SchedulerHandle {
        let limits = Limits::new(
            cfg.orders_per_hour,
            cfg.concurrent_orders,
            cfg.per_domain_per_week,
        );
        SchedulerHandle {
            shared: Arc::new(Shared {
                settings: cfg,
                store,
                issuer,
                challenges,
                on_issued,
                clock,
                log: Mutex::new(log),
                state: Mutex::new(State {
                    plan: Vec::new(),
                    limits,
                    busy_names: HashSet::new(),
                    busy_dirs: HashSet::new(),
                    tracks: HashMap::new(),
                    alerted: HashMap::new(),
                    ari_checked: HashMap::new(),
                }),
                writes: Mutex::new(()),
                wake: Notify::new(),
            }),
            task: None,
        }
    }
}

/// Controls a scheduler. Dropping it stops the tick loop; orders in flight finish.
pub struct SchedulerHandle {
    shared: Arc<Shared>,
    task: Option<tokio::task::AbortHandle>,
}

impl SchedulerHandle {
    /// Run the tick loop: once a minute, and at once when woken.
    pub fn start(&mut self) {
        if self.task.is_some() {
            return;
        }
        let shared = self.shared.clone();
        let task = tokio::spawn(async move {
            loop {
                let _ = shared.tick().await;
                let _ = tokio::time::timeout(TICK, shared.wake.notified()).await;
            }
        });
        self.task = Some(task.abort_handle());
    }

    /// Replace the plan and tick at once. A name that left the plan is not ordered again,
    /// but an order in flight for it finishes and its certificate is written. Names given
    /// up after 30 days of failures are retried.
    pub fn set_plan(&self, certs: Vec<CertRequest>) {
        {
            let mut st = lock(&self.shared.state);
            st.plan = certs;
            for t in st.tracks.values_mut() {
                if t.given_up {
                    t.given_up = false;
                    t.first_failure = None;
                    t.next_attempt = None;
                }
            }
        }
        self.shared.wake.notify_one();
    }

    /// One tick, waiting for every order and ARI check it started. Returns the number of
    /// orders started. For tests and tools; `start` runs ticks by itself.
    pub async fn run_once(&self) -> usize {
        let (started, handles) = self.shared.tick().await;
        for h in handles {
            let _ = h.await;
        }
        started
    }
}

impl Drop for SchedulerHandle {
    fn drop(&mut self) {
        if let Some(t) = &self.task {
            t.abort();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression caught: the backoff doubles from the wrong start, overflows, or exceeds a
    /// day.
    #[test]
    fn backoff_schedule() {
        let m = Duration::minutes;
        assert_eq!(backoff(1), m(1));
        assert_eq!(backoff(2), m(2));
        assert_eq!(backoff(5), m(16));
        assert_eq!(backoff(11), m(1024));
        assert_eq!(backoff(12), Duration::days(1));
        assert_eq!(backoff(10_000), Duration::days(1));
    }
}
