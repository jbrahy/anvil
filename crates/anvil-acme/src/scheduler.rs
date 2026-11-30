//! The order scheduler: decides which certificates to order and when, keeps the order
//! limits, falls through challenges, backs off, retries against the staging CA first after
//! repeated failures, renews in the CA's ARI window, and reports expiring certificates.
//!
//! A tick runs once a minute, at once after `set_plan`, and at once after an order ends.
//! A tick reads the store, picks due work and starts it; orders run as their own tasks.
//! Nothing is picked before the first `set_plan`.
//!
//! Due work, per certificate:
//! - a planned certificate with no store entry;
//! - a managed certificate (its directory has `meta.toml`) whose pair is missing or does
//!   not load;
//! - a managed certificate past a point inside its ARI window (fixed per window), or past
//!   two thirds of its lifetime without ARI;
//! - a failed certificate whose `next_attempt` has passed;
//! - an issued certificate whose store write failed: the write is retried, never the order.
//!
//! A directory without `meta.toml` is served but never renewed; one that holds no
//! certificate at all (an empty directory or a dangling link) for a planned name is treated
//! as absent, and the name is issued. A managed certificate is renewed for its stored names
//! minus the names that left the routes; with none left it is not renewed. When the plan
//! puts more names in its directory (a wildcard beside its apex), it is ordered again at
//! once with them. When a name it keeps has no possible challenge (a wildcard with no
//! `[acme.dns]` provider, a name two or more labels under a suffix whose wildcard covers one
//! label only, an IP address) it is not renewed at all while it is served, so it
//! never loses that name: from its renewal point a `cannot_renew` line says so once a day.
//! Once it has expired, its other names are ordered without it. Expiry
//! alerts cover every managed certificate. No two orders sharing a name ever run at once.
//!
//! Before an order is reserved, two DNS checks run (in the tick, between two selections):
//! - DNS-01: the zone of every name must be served by a configured provider whose account
//!   holds the zone. When one is not (or its zone cannot be found), DNS-01 is skipped for
//!   the attempt at no cost (no order, no failure, no hourly token, no domain slot) and the
//!   next challenge is tried; a certificate with no other challenge (a wildcard) fails and
//!   backs off (`no_dns_provider`, `zone_not_found` or `dns_discovery`). A zone answer is
//!   reused for an hour.
//! - The address check (`expect_addresses`): every name but a wildcard must resolve, at its
//!   authoritative nameservers, to one of the expected addresses. A name that does not is
//!   logged once per daily recheck (`skipped`, `address_mismatch`), costs nothing and is
//!   checked again after a day. A DNS failure during the check is not a mismatch: the name
//!   is checked again after 5 minutes, and logged once per run of failures (`skipped`,
//!   `address_check_failed`).
//!
//! The checks run at most 16 at a time, for at most a minute per tick, and only while an
//! order could start (a free hourly token and order slot). A check not answered by then is
//! not recorded, and runs again on the next tick.
//!
//! Due work is started in this order: renewals by expiry, then names never ordered, then
//! retries of certificates whose last round failed; retries spend at most half the hourly
//! cap. A renewal for the same names takes no per-domain slot.
//!
//! The hourly order times and every failing certificate's backoff survive a restart in
//! `<store>/scheduler-state.json`; the weekly per-domain counts are rebuilt at start from the
//! certificates in the store that were not same-names renewals.

use crate::dns::{DnsError, DnsSolver, Log, PendingRemovals, ZoneProvider};
use crate::limits::{Limits, OrderKind, Refusal, Reservation};
use crate::order;
use crate::store::{ManagedStore, Meta};
use crate::{
    Account, AcmeError, AcmeSettings, CertRequest, Challenge, Challenges, Issued, cert_info,
};
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::Write;
use std::net::IpAddr;
use std::path::Path;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use time::{Duration, OffsetDateTime};
use tokio::sync::Notify;
use tokio::task::{AbortHandle, JoinHandle};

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
/// From this many failed production orders (each challenge counts), the next order goes to
/// the staging CA first.
const STAGING_AFTER: u32 = 3;
/// A renewal window fetched for a certificate issued less than this long ago that has
/// already closed is a CA error, and is ignored.
const FRESH: Duration = Duration::days(1);
/// The window of the per-domain cap.
const WEEK: Duration = Duration::days(7);
/// The longest wait a CA's `Retry-After` can impose.
const RETRY_AFTER_MAX: Duration = Duration::days(7);
/// How long a zone answer (whether a configured provider serves a name's zone) and a passed
/// address check are reused.
const DNS_VERDICT_TTL: Duration = Duration::hours(1);
/// A name that failed the address check is checked again after this long.
const ADDRESS_RECHECK: Duration = Duration::days(1);
/// A name whose address check met a DNS failure is checked again after this long.
const ADDRESS_RETRY: Duration = Duration::minutes(5);
/// The longest a tick waits for its zone and address checks; one not answered by then is
/// not recorded and runs again next tick.
const PROBE_DEADLINE: std::time::Duration = std::time::Duration::from_secs(60);
/// The most zone and address checks that run at once.
const PROBE_CONCURRENCY: usize = 16;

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

/// A failed order, and how long the CA asked to wait (`Retry-After`), if it did.
#[derive(Debug)]
pub struct OrderError {
    pub error: AcmeError,
    pub retry_after: Option<OffsetDateTime>,
}

impl From<AcmeError> for OrderError {
    fn from(error: AcmeError) -> Self {
        OrderError {
            error,
            retry_after: None,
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
    /// only for a production order by the account that issued it. `dns` answers DNS-01.
    fn issue<'a>(
        &'a self,
        ca: Ca,
        names: &'a [String],
        challenge: Challenge,
        responder: &'a dyn Challenges,
        dns: Option<&'a DnsSolver>,
        replaces: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Issued, OrderError>>;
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

/// A CA-supplied time as `OffsetDateTime`, or `None` when it is out of range.
fn to_offset(t: std::time::SystemTime) -> Option<OffsetDateTime> {
    let secs = t.duration_since(std::time::UNIX_EPOCH).ok()?.as_secs();
    OffsetDateTime::from_unix_timestamp(i64::try_from(secs).ok()?).ok()
}

/// The error, with the `Retry-After` the account's CA sent since `since`.
fn with_retry(account: &Account, since: std::time::SystemTime, error: AcmeError) -> OrderError {
    OrderError {
        error,
        retry_after: account.retry_after_since(since).and_then(to_offset),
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
        dns: Option<&'a DnsSolver>,
        replaces: Option<&'a str>,
    ) -> BoxFuture<'a, Result<Issued, OrderError>> {
        Box::pin(async move {
            let since = std::time::SystemTime::now();
            match ca {
                Ca::Production => order::issue_replacing(
                    &self.production,
                    names,
                    challenge,
                    responder,
                    dns,
                    replaces,
                )
                .await
                .map_err(|e| with_retry(&self.production, since, e)),
                Ca::Staging => {
                    let account = self.staging_account().await?;
                    order::issue(account, names, challenge, responder, dns)
                        .await
                        .map_err(|e| with_retry(account, since, e))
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

/// An issued certificate not yet in the store (its write failed). Held only in memory.
struct Pending {
    issued: Issued,
    names: Vec<String>,
    challenge: Challenge,
    window: Option<RenewalWindow>,
    /// A renewal for the same names as the certificate it replaces.
    renewal: bool,
}

/// One certificate's order history.
#[derive(Default)]
struct Track {
    failures: u32,
    /// Failed production orders since the last issuance; from `STAGING_AFTER` on, orders
    /// go to the staging CA first.
    prod_failures: u32,
    next_attempt: Option<OffsetDateTime>,
    first_failure: Option<OffsetDateTime>,
    /// The challenge (index into the certificate's challenges) of the round's next order.
    challenge: usize,
    /// This round's staging order succeeded; the next order goes to production.
    staging_passed: bool,
    given_up: bool,
    /// A "skipped" line was logged for the current deferral.
    deferred: bool,
    /// Failure state was restored (from the state file or `meta.toml`).
    restored: bool,
    /// The CA issued; the store write is retried, the order never.
    pending: Option<Arc<Pending>>,
    /// An order for it has ended since it was last issued: it is no longer a name never
    /// ordered (a fall-through to the next challenge waits behind those).
    attempted: bool,
    /// When the last order (or DNS-01 round without one) started, in this run.
    last_attempt: Option<OffsetDateTime>,
    /// This round skipped DNS-01 without an order (no provider serves a zone): the next
    /// challenge is still the round's first order.
    dns_skipped: bool,
}

/// Whether a configured DNS provider serves a name's zone.
#[derive(Debug, Clone)]
enum ZoneVerdict {
    Served,
    NoProvider,
    /// The zone is on a configured provider's nameservers but not in its account.
    ZoneNotFound,
    Discovery(DnsError),
}

/// What an address check found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum AddressCheck {
    Pass,
    /// The name resolves, to none of the expected addresses.
    Mismatch,
    /// The lookup failed.
    Error,
}

/// One address check of a name.
struct AddressVerdict {
    at: OffsetDateTime,
    check: AddressCheck,
    /// A mismatch or failure was logged (a failure stays logged while failures repeat).
    logged: bool,
}

/// Why a DNS-01 order is failed before it reaches the CA (a certificate with no other
/// challenge).
enum Preflight {
    NoProvider(String),
    ZoneNotFound(String),
    Discovery(DnsError),
}

impl Preflight {
    fn error(&self) -> AcmeError {
        match self {
            Preflight::NoProvider(name) => AcmeError::NoDnsProvider { name: name.clone() },
            Preflight::ZoneNotFound(name) => AcmeError::ZoneNotFound { name: name.clone() },
            Preflight::Discovery(e) => AcmeError::DnsDiscovery(e.clone()),
        }
    }
}

/// The DNS checks a selection is waiting for, by name.
#[derive(Default)]
struct Probes {
    zones: HashSet<String>,
    addresses: HashSet<String>,
}

impl Probes {
    fn is_empty(&self) -> bool {
        self.zones.is_empty() && self.addresses.is_empty()
    }
}

/// What `<store>/scheduler-state.json` holds.
#[derive(Debug, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Saved {
    /// Order times within the last hour, unix seconds.
    orders: Vec<i64>,
    /// The retry orders among them.
    #[serde(default)]
    retry_orders: Vec<i64>,
    /// Per failing certificate directory.
    failing: BTreeMap<String, SavedTrack>,
}

#[derive(Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct SavedTrack {
    failures: u32,
    #[serde(default)]
    prod_failures: u32,
    first_failure: Option<i64>,
    next_attempt: Option<i64>,
    given_up: bool,
}

struct State {
    plan: Vec<CertRequest>,
    /// Names the routes serve that cannot be issued, with the reason.
    unissuable: Vec<(String, String)>,
    /// No work is picked before the first plan.
    plan_set: bool,
    limits: Limits,
    busy_names: HashSet<String>,
    busy_dirs: HashSet<String>,
    tracks: HashMap<String, Track>,
    alerted: HashMap<String, OffsetDateTime>,
    /// Certificates reported expired, with the `not_after` reported.
    expired: HashMap<String, OffsetDateTime>,
    ari_checked: HashMap<String, OffsetDateTime>,
    /// When a `cannot_renew` line was last written, per certificate.
    cannot_renew: HashMap<String, OffsetDateTime>,
    /// Planned directories found holding no certificate, already logged.
    absent: HashSet<String>,
    /// Planned directories an operator asked to renew now (`renew`): due at once, until an
    /// attempt starts. Limits and backoff still apply.
    forced: HashSet<String>,
    /// Answers DNS-01 and the address check; `None` when neither is configured.
    dns: Option<Arc<DnsSolver>>,
    /// Zone answers by name, with when they were found.
    zones: HashMap<String, (OffsetDateTime, ZoneVerdict)>,
    /// Address checks by name.
    addresses: HashMap<String, AddressVerdict>,
}

struct Shared {
    settings: AcmeSettings,
    store: ManagedStore,
    issuer: Arc<dyn Issuer>,
    challenges: Arc<dyn Challenges>,
    on_issued: OnIssued,
    clock: Arc<dyn Clock>,
    /// Shared with the DNS solver, for its cleanup lines.
    log: Log,
    /// `[acme] expect_addresses`: when set, the address check runs.
    expect: Vec<IpAddr>,
    /// Challenge record removals spawned by cancelled orders, still running.
    pending: Arc<PendingRemovals>,
    /// How long a tick waits for its DNS checks, in milliseconds (`PROBE_DEADLINE`).
    probe_deadline_ms: std::sync::atomic::AtomicU64,
    /// Order and ARI tasks started by the tick loop, for `shutdown`.
    tasks: Mutex<Vec<AbortHandle>>,
    /// `shutdown` has begun: nothing new starts, and a cancelled order is not a failure.
    stopping: AtomicBool,
    state: Mutex<State>,
    /// Store writes (certificates, meta, the state file), each certificate with the
    /// `on_issued` reload after it, one at a time.
    writes: Mutex<()>,
    /// The state file's content as last written, so an unchanged state is not rewritten.
    saved: Mutex<Vec<u8>>,
    wake: Notify,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// One order to place, or one write of an issued certificate to retry.
struct Job {
    dir: String,
    names: Vec<String>,
    challenge: Challenge,
    challenge_index: usize,
    challenge_count: usize,
    ca: Ca,
    replaces: Option<String>,
    managed: bool,
    /// A renewal for the same names as the stored certificate.
    renewal: bool,
    /// Set for an order: its limits are released when it ends.
    reservation: Option<Reservation>,
    /// Set for a write retry.
    install: Option<Arc<Pending>>,
    /// Set for a DNS-01 order failed before it reaches the CA.
    preflight: Option<Preflight>,
}

/// A managed certificate's failure to write into its meta: dir, failures, next attempt,
/// error.
type Persist = Option<(String, u32, Option<OffsetDateTime>, String)>;

/// Owns a running job until `finish` takes it. Dropped with the job still inside (the task
/// panicked or was cancelled), it records the job as failed, which releases its names,
/// its concurrency slot and its domain slots.
struct JobGuard {
    shared: Arc<Shared>,
    job: Option<Job>,
}

impl Drop for JobGuard {
    fn drop(&mut self) {
        let Some(job) = self.job.take() else {
            return;
        };
        if self.shared.stopping.load(Ordering::SeqCst) {
            // Cancelled by shutdown: not the order's failure. Release it without a count.
            self.shared.release(job);
            return;
        }
        let error = AcmeError::Internal("the order task stopped before it finished");
        let persist = self.shared.record(job, Outcome::Failed(error.into()));
        if let Ok(rt) = tokio::runtime::Handle::try_current() {
            let me = self.shared.clone();
            rt.spawn_blocking(move || me.after(persist));
        }
        self.shared.wake.notify_one();
    }
}

enum Outcome {
    Issued,
    StagingPassed,
    Failed(OrderError),
    /// The CA issued but the certificate is not in the store: the write is retried after a
    /// backoff (when the certificate is kept), and no other challenge is tried (that would
    /// be a second real order). A certificate that can never be written (its key does not
    /// match, or it has expired) is dropped, so a fresh order can follow.
    WriteFailed(AcmeError, Option<Arc<Pending>>),
}

/// What the store holds for one directory.
struct Entry {
    dir: String,
    /// `Ok(None)`: no `meta.toml` (served, never renewed).
    meta: Result<Option<Meta>, String>,
    /// The chain, when the pair loads.
    chain: Option<String>,
    /// It holds no certificate: an empty directory, or a link that leads nowhere.
    empty: bool,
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

/// Whether `key_pem` parses and matches the leaf of `chain_pem`, as the live resolver would
/// load them.
fn pair_matches(chain_pem: &str, key_pem: &[u8]) -> bool {
    use rustls::pki_types::{CertificateDer, pem::PemObject};
    let Ok(chain) = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .collect::<Result<Vec<CertificateDer<'static>>, _>>()
    else {
        return false;
    };
    if chain.is_empty() {
        return false;
    }
    // Decoded as the live resolver decodes it, wiping the base64 and the DER after.
    let Ok(key) = anvil_tls::PemKey::parse(key_pem) else {
        return false;
    };
    let Ok(signer) = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key.key()) else {
        return false;
    };
    rustls::sign::CertifiedKey::new(chain, signer)
        .keys_match()
        .is_ok()
}

/// The chain in `dir` when the pair loads as the live resolver would load it: a private key
/// only the owner can read, that parses and matches the leaf.
fn load_pair(dir: &Path) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let dir = std::fs::canonicalize(dir).ok()?;
    let key_path = dir.join("privkey.pem");
    if std::fs::metadata(&key_path).ok()?.permissions().mode() & 0o077 != 0 {
        return None;
    }
    let chain_pem = std::fs::read_to_string(dir.join("fullchain.pem")).ok()?;
    let key_pem = zeroize::Zeroizing::new(std::fs::read(&key_path).ok()?);
    pair_matches(&chain_pem, &key_pem).then_some(chain_pem)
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
        .map(|dir| {
            let path = certs.join(&dir);
            Entry {
                meta: store.read_meta(&dir).map_err(|e| e.to_string()),
                chain: load_pair(&path),
                empty: crate::store::holds_no_certificate(&path),
                dir,
            }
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

/// When a managed certificate is due: a point strictly inside its ARI window, fixed for
/// that window (derived from the directory name and the window, so a restart keeps it and
/// certificates spread across the window), or two thirds of its lifetime without ARI. A
/// window that opens after the certificate expires is ignored.
fn renew_at(dir: &str, meta: &Meta) -> OffsetDateTime {
    let two_thirds = meta.not_before + (meta.not_after - meta.not_before) * 2 / 3;
    match meta.ari_window {
        Some((start, _)) if start > meta.not_after => two_thirds,
        Some((start, end)) if (end - start).whole_seconds() >= 2 => {
            let seed = format!("{dir}|{start}|{end}");
            let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, seed.as_bytes());
            let mut b = [0u8; 8];
            b.copy_from_slice(&digest.as_ref()[..8]);
            let inner = (end - start).whole_seconds() as u64 - 1;
            start + Duration::seconds(1 + (u64::from_be_bytes(b) % inner) as i64)
        }
        Some((start, _)) => start,
        None => two_thirds,
    }
}

/// Whether a renewal window the CA sent is worth keeping for a certificate valid from
/// `not_before` to `not_after`: not one that opens after the certificate expires, nor one
/// that has already closed while the certificate is fresh (issued less than a day ago).
/// Without it, renewal falls back to two thirds of the lifetime.
fn window_usable(
    (start, end): (OffsetDateTime, OffsetDateTime),
    not_before: OffsetDateTime,
    not_after: OffsetDateTime,
    now: OffsetDateTime,
) -> bool {
    start <= not_after && !(end < now && now - not_before < FRESH)
}

/// Whether `a` and `b` hold the same names.
fn same_names(a: &[String], b: &[String]) -> bool {
    let a: HashSet<&String> = a.iter().collect();
    let b: HashSet<&String> = b.iter().collect();
    a == b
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
        Challenge::Dns01 => "dns-01",
        Challenge::TlsAlpn01 => "tls-alpn-01",
        Challenge::Http01 => "http-01",
    }
}

fn unix(t: i64) -> Option<OffsetDateTime> {
    OffsetDateTime::from_unix_timestamp(t).ok()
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

impl State {
    /// The state file's content: the last hour's orders and every failing certificate.
    fn saved(&mut self, now: OffsetDateTime) -> Saved {
        Saved {
            orders: self
                .limits
                .orders(now)
                .iter()
                .map(|t| t.unix_timestamp())
                .collect(),
            retry_orders: self
                .limits
                .retry_orders(now)
                .iter()
                .map(|t| t.unix_timestamp())
                .collect(),
            failing: self
                .tracks
                .iter()
                .filter(|(_, t)| t.failures > 0 || t.prod_failures > 0 || t.given_up)
                .map(|(dir, t)| {
                    (
                        dir.clone(),
                        SavedTrack {
                            failures: t.failures,
                            prod_failures: t.prod_failures,
                            first_failure: t.first_failure.map(|t| t.unix_timestamp()),
                            next_attempt: t.next_attempt.map(|t| t.unix_timestamp()),
                            given_up: t.given_up,
                        },
                    )
                })
                .collect(),
        }
    }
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

    /// Write the state file. Blocks; call it off the async workers.
    fn save(&self) {
        let saved = {
            let mut st = lock(&self.state);
            st.saved(self.clock.now())
        };
        let Ok(bytes) = serde_json::to_vec(&saved) else {
            return;
        };
        let _one = lock(&self.writes);
        let mut last = lock(&self.saved);
        if *last == bytes {
            return;
        }
        match self.store.write_state(&bytes) {
            Ok(()) => *last = bytes,
            Err(e) => tracing::warn!(error = %e, "acme: cannot save the scheduler state"),
        }
    }

    /// The challenges the plan offers for every one of `names`, in the preference order of
    /// the first: a certificate holding a wildcard gets DNS-01 only, even when its other
    /// names are planned with more.
    fn challenges_for(plan: &[CertRequest], names: &[String]) -> Vec<Challenge> {
        let mut out: Option<Vec<Challenge>> = None;
        for n in names {
            let Some(c) = plan.iter().find(|c| c.names.contains(n)) else {
                continue;
            };
            out = Some(match out {
                None => c.challenges.clone(),
                Some(o) => o.into_iter().filter(|x| c.challenges.contains(x)).collect(),
            });
        }
        out.unwrap_or_default()
    }

    /// Release a job's names and limits without recording an outcome (shutdown).
    fn release(&self, mut job: Job) {
        let mut st = lock(&self.state);
        if let Some(r) = job.reservation.take() {
            st.limits.finish();
            st.limits.refund(r);
        }
        st.busy_dirs.remove(&job.dir);
        for n in &job.names {
            st.busy_names.remove(n);
        }
    }

    /// Pick due work at `now` and reserve it; log skips, expiry alerts and certificates that
    /// cannot be renewed. Returns the jobs to start, the ARI checks (directory, chain,
    /// not_before, not_after) to run, and the DNS checks that due work waits for.
    #[allow(clippy::type_complexity)]
    fn select(
        &self,
        entries: Vec<Entry>,
        now: OffsetDateTime,
    ) -> (
        Vec<Job>,
        Vec<(String, String, OffsetDateTime, OffsetDateTime)>,
        Probes,
    ) {
        let mut lines = Vec::new();
        let mut probes = Probes::default();
        let mut st = lock(&self.state);
        let st = &mut *st;
        if !st.plan_set {
            return (Vec::new(), Vec::new(), probes);
        }
        let planned: HashSet<&str> = st
            .plan
            .iter()
            .flat_map(|c| c.names.iter().map(String::as_str))
            .collect();

        struct Candidate {
            dir: String,
            names: Vec<String>,
            challenges: Vec<Challenge>,
            /// None: due now.
            due: Option<OffsetDateTime>,
            /// The managed certificate this renews.
            meta: Option<Meta>,
            /// Its chain, when the pair loads.
            chain: Option<String>,
        }
        let mut candidates: Vec<Candidate> = Vec::new();
        let mut covered: HashSet<String> = HashSet::new();
        let mut in_store: HashSet<String> = HashSet::new();
        // Directories whose state is kept; the rest is pruned.
        let mut relevant: HashSet<String> = st.plan.iter().map(|c| c.dir.clone()).collect();
        // Managed certificates anvil renews: their ARI windows are fetched.
        let mut renewable: HashSet<String> = HashSet::new();
        let alert_within = Duration::days(i64::from(self.settings.alert_days));

        for e in &entries {
            let managed = matches!(e.meta, Ok(Some(_)));
            // A planned directory holding no certificate at all is absent: issue it.
            if matches!(e.meta, Ok(None)) && e.empty && st.plan.iter().any(|c| c.dir == e.dir) {
                if st.absent.insert(e.dir.clone()) {
                    tracing::warn!(cert = %e.dir, "acme: the store directory holds no certificate; issuing it");
                }
                continue;
            }
            st.absent.remove(&e.dir);
            in_store.insert(e.dir.clone());
            // Alerts for every managed certificate, and for any other still serving a
            // planned name.
            if let Some((names, not_after)) = e.expiry()
                && (managed || names.iter().any(|n| planned.contains(n.as_str())))
            {
                relevant.insert(e.dir.clone());
                if not_after <= now {
                    if st.expired.get(&e.dir) != Some(&not_after) {
                        st.expired.insert(e.dir.clone(), not_after);
                        lines.push(json!({
                            "ts": rfc3339(now),
                            "event": "cert_expired",
                            "cert": e.dir,
                            "names": names,
                            "not_after": rfc3339(not_after),
                        }));
                    }
                } else if not_after - now <= alert_within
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
            }
            match &e.meta {
                Ok(None) => {}
                Err(reason) => {
                    // A managed directory whose meta cannot be read: reissue it when planned.
                    if let Some(c) = st.plan.iter().find(|c| c.dir == e.dir) {
                        tracing::warn!(cert = %e.dir, %reason, "acme: unreadable meta.toml");
                        candidates.push(Candidate {
                            dir: e.dir.clone(),
                            names: c.names.clone(),
                            challenges: c.challenges.clone(),
                            due: None,
                            meta: None,
                            chain: None,
                        });
                    }
                }
                Ok(Some(meta)) => {
                    // The stored names minus those that left the routes. A routed name with
                    // no possible challenge stops the renewal while the certificate is
                    // served: renewing without it would drop it from the certificate.
                    let mut names = Vec::new();
                    let mut stuck = Vec::new();
                    for n in &meta.names {
                        if planned.contains(n.as_str()) {
                            names.push(n.clone());
                        } else if crate::covering_wildcard(n)
                            .is_some_and(|w| planned.contains(w.as_str()))
                        {
                            // A planned wildcard serves it: left out, not stuck.
                        } else if let Some(why) = crate::unissuable_reason(n, &st.unissuable) {
                            stuck.push(format!("{n}: {why}"));
                        }
                    }
                    // Names the plan adds to this directory (a wildcard beside its apex):
                    // ordered again now, with them.
                    let mut widened = false;
                    if let Some(c) = st.plan.iter().find(|c| c.dir == e.dir) {
                        for n in &c.names {
                            if !names.contains(n) {
                                names.push(n.clone());
                                widened = true;
                            }
                        }
                    }
                    // Expired, it serves nothing: its other names are ordered without the
                    // stuck ones. (One that only fails to load, a key mode for example, may
                    // be fixed, so it stays whole.)
                    let served = meta.not_after > now;
                    if !served {
                        stuck.clear();
                    }
                    if names.is_empty() && stuck.is_empty() {
                        continue;
                    }
                    covered.extend(names.iter().cloned());
                    let due = e
                        .chain
                        .as_ref()
                        .filter(|_| !widened)
                        .map(|_| renew_at(&e.dir, meta));
                    if !stuck.is_empty() {
                        if due.is_none_or(|t| t <= now)
                            && st
                                .cannot_renew
                                .get(&e.dir)
                                .is_none_or(|last| now - *last >= Duration::days(1))
                        {
                            st.cannot_renew.insert(e.dir.clone(), now);
                            lines.push(json!({
                                "ts": rfc3339(now),
                                "event": "cannot_renew",
                                "cert": e.dir,
                                "names": meta.names,
                                "reason": stuck.join("; "),
                                "not_after": rfc3339(meta.not_after),
                            }));
                        }
                        continue;
                    }
                    let track = st.tracks.entry(e.dir.clone()).or_default();
                    if !track.restored {
                        track.restored = true;
                        track.failures = meta.failures;
                        track.next_attempt = meta.next_attempt;
                    }
                    renewable.insert(e.dir.clone());
                    let challenges = Shared::challenges_for(&st.plan, &names);
                    candidates.push(Candidate {
                        dir: e.dir.clone(),
                        names,
                        challenges,
                        due,
                        meta: Some(meta.clone()),
                        chain: e.chain.clone(),
                    });
                }
            }
        }
        for c in &st.plan {
            if in_store.contains(&c.dir) || c.names.iter().all(|n| covered.contains(n)) {
                continue;
            }
            candidates.push(Candidate {
                dir: c.dir.clone(),
                names: c.names.clone(),
                challenges: c.challenges.clone(),
                due: None,
                meta: None,
                chain: None,
            });
        }
        // Renewals by expiry, then names never ordered, then the rest (a fall-through, a
        // retry): a failing name never holds up the others.
        let attempted = |dir: &str| {
            st.tracks
                .get(dir)
                .is_some_and(|t| t.failures > 0 || t.attempted)
        };
        candidates.sort_by_cached_key(|c| {
            let class = if attempted(&c.dir) {
                2
            } else if c.meta.is_some() {
                0
            } else {
                1
            };
            let expiry = c.meta.as_ref().filter(|_| class == 0).map(|m| m.not_after);
            (class, expiry, c.dir.clone())
        });

        let mut jobs = Vec::new();
        // Issued certificates whose write failed: retry the write, never the order. A
        // name that left the plan meanwhile is still written (the certificate is valid).
        let mut retries: Vec<(String, Arc<Pending>)> = st
            .tracks
            .iter()
            .filter(|(dir, t)| {
                !t.given_up
                    && !st.busy_dirs.contains(*dir)
                    && t.next_attempt.is_none_or(|a| a <= now)
            })
            .filter_map(|(dir, t)| Some((dir.clone(), t.pending.clone()?)))
            .collect();
        retries.sort_by(|a, b| a.0.cmp(&b.0));
        for (dir, pending) in retries {
            if pending.names.iter().any(|n| st.busy_names.contains(n)) {
                continue;
            }
            st.busy_dirs.insert(dir.clone());
            st.busy_names.extend(pending.names.iter().cloned());
            let managed = matches!(self.store.read_meta(&dir), Ok(Some(_)));
            jobs.push(Job {
                dir,
                names: pending.names.clone(),
                challenge: pending.challenge,
                challenge_index: 0,
                challenge_count: 1,
                ca: Ca::Production,
                replaces: None,
                managed,
                renewal: pending.renewal,
                reservation: None,
                install: Some(pending),
                preflight: None,
            });
        }

        for c in candidates {
            let Candidate {
                dir,
                names,
                challenges,
                due,
                meta,
                chain,
            } = c;
            if challenges.is_empty()
                || st.busy_dirs.contains(&dir)
                || names.iter().any(|n| st.busy_names.contains(n))
            {
                continue;
            }
            let track = st.tracks.entry(dir.clone()).or_default();
            if track.pending.is_some()
                || track.given_up
                || track.next_attempt.is_some_and(|t| t > now)
            {
                continue;
            }
            // Not due yet, unless an operator asked for it: then only this check is skipped.
            if track.failures == 0 && due.is_some_and(|t| t > now) && !st.forced.contains(&dir) {
                continue;
            }
            if track.challenge >= challenges.len() {
                track.challenge = 0;
            }
            let ca = if track.prod_failures >= STAGING_AFTER
                && !track.staging_passed
                && self.issuer.has_staging()
            {
                Ca::Staging
            } else {
                Ca::Production
            };
            let mut wait = false;
            // DNS checks run only while an order could start: with no hourly token or order
            // slot free, the name waits unprobed.
            let may_probe = st.limits.room(now) > 0;

            // The address check: every name but a wildcard. A mismatch waits a day, a DNS
            // failure five minutes.
            if !self.expect.is_empty() {
                let checked: Vec<&String> = names.iter().filter(|n| !n.starts_with("*.")).collect();
                let mut recheck: Option<OffsetDateTime> = None;
                let mut mismatch = false;
                for n in &checked {
                    let held = |v: &AddressVerdict| match v.check {
                        AddressCheck::Pass => DNS_VERDICT_TTL,
                        AddressCheck::Mismatch => ADDRESS_RECHECK,
                        AddressCheck::Error => ADDRESS_RETRY,
                    };
                    match st.addresses.get(*n) {
                        Some(v) if now - v.at < held(v) => {
                            if v.check != AddressCheck::Pass {
                                mismatch |= v.check == AddressCheck::Mismatch;
                                let at = v.at + held(v);
                                recheck = Some(recheck.map_or(at, |r| r.min(at)));
                            }
                        }
                        _ => {
                            if may_probe {
                                probes.addresses.insert((*n).clone());
                            }
                            wait = true;
                        }
                    }
                }
                if recheck.is_some() && !wait {
                    let mut fresh = false;
                    for n in &checked {
                        if let Some(v) = st.addresses.get_mut(*n)
                            && v.check != AddressCheck::Pass
                            && !v.logged
                        {
                            v.logged = true;
                            fresh = true;
                        }
                    }
                    if fresh {
                        let error = if mismatch {
                            "address_mismatch"
                        } else {
                            "address_check_failed"
                        };
                        lines.push(order_line(
                            now,
                            &dir,
                            &names,
                            challenges[track.challenge],
                            ca,
                            "skipped",
                            Some(error),
                            recheck,
                        ));
                    }
                    continue;
                }
            }

            // DNS-01 only where a configured provider serves every name's zone; otherwise
            // the next challenge, at no cost.
            let mut index = track.challenge;
            let mut skipped = false;
            let mut preflight = None;
            while challenges[index] == Challenge::Dns01 {
                let verdict = match &st.dns {
                    None => Some(ZoneVerdict::NoProvider),
                    Some(_) => {
                        let mut found = Some(ZoneVerdict::Served);
                        let mut missing = false;
                        for n in &names {
                            match st.zones.get(n) {
                                Some((at, v)) if now - *at < DNS_VERDICT_TTL => {
                                    found = match (found, v) {
                                        (Some(ZoneVerdict::Discovery(e)), _) => {
                                            Some(ZoneVerdict::Discovery(e))
                                        }
                                        (_, ZoneVerdict::Discovery(e)) => {
                                            Some(ZoneVerdict::Discovery(e.clone()))
                                        }
                                        (_, ZoneVerdict::NoProvider) => {
                                            Some(ZoneVerdict::NoProvider)
                                        }
                                        (_, ZoneVerdict::ZoneNotFound) => {
                                            Some(ZoneVerdict::ZoneNotFound)
                                        }
                                        (f, ZoneVerdict::Served) => f,
                                    };
                                }
                                _ => {
                                    if may_probe {
                                        probes.zones.insert(n.clone());
                                    }
                                    missing = true;
                                }
                            }
                        }
                        if missing { None } else { found }
                    }
                };
                match verdict {
                    None => {
                        wait = true;
                        break;
                    }
                    Some(ZoneVerdict::Served) => break,
                    Some(_) if index + 1 < challenges.len() => {
                        index += 1;
                        skipped = true;
                    }
                    Some(ZoneVerdict::Discovery(e)) => {
                        preflight = Some(Preflight::Discovery(e));
                        break;
                    }
                    Some(_) => {
                        // The name whose zone no provider serves, for the error.
                        let name = names
                            .iter()
                            .find(|n| {
                                st.dns.is_none()
                                    || matches!(
                                        st.zones.get(*n),
                                        Some((
                                            _,
                                            ZoneVerdict::NoProvider | ZoneVerdict::ZoneNotFound
                                        ))
                                    )
                            })
                            .unwrap_or(&names[0]);
                        preflight = Some(match st.zones.get(name) {
                            Some((_, ZoneVerdict::ZoneNotFound)) if st.dns.is_some() => {
                                Preflight::ZoneNotFound(name.clone())
                            }
                            _ => Preflight::NoProvider(name.clone()),
                        });
                        break;
                    }
                }
            }
            if wait {
                continue;
            }
            track.challenge = index;
            if skipped {
                track.dns_skipped = true;
            }
            let challenge = challenges[index];
            if let Some(preflight) = preflight {
                // DNS-01 is this certificate's only challenge: a failed round, no order.
                track.last_attempt = Some(now);
                st.forced.remove(&dir);
                st.busy_dirs.insert(dir.clone());
                st.busy_names.extend(names.iter().cloned());
                jobs.push(Job {
                    dir,
                    names,
                    challenge,
                    challenge_index: index,
                    challenge_count: challenges.len(),
                    ca,
                    replaces: None,
                    managed: meta.is_some(),
                    renewal: false,
                    reservation: None,
                    install: None,
                    preflight: Some(preflight),
                });
                continue;
            }
            let kind = OrderKind {
                retry: track.failures > 0,
                renewal: meta.as_ref().is_some_and(|m| same_names(&m.names, &names)),
            };
            let reservation = match st.limits.try_start_as(&names, now, kind) {
                Ok(r) => r,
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
            };
            track.deferred = false;
            // `replaces` only on a renewal's first order: a CA can refuse it for good (an
            // earlier replacement it issued was never installed, or the account was
            // registered again under the same file), and every later attempt then goes by
            // identifier set. A DNS-01 skip placed no order.
            let first_order =
                track.failures == 0 && (index == 0 || (index == 1 && track.dns_skipped));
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
            let challenge_index = track.challenge;
            track.last_attempt = Some(now);
            st.forced.remove(&dir);
            st.busy_dirs.insert(dir.clone());
            st.busy_names.extend(names.iter().cloned());
            jobs.push(Job {
                dir,
                names,
                challenge,
                challenge_index,
                challenge_count: challenges.len(),
                ca,
                replaces,
                managed: meta.is_some(),
                renewal: kind.renewal,
                reservation: Some(reservation),
                install: None,
                preflight: None,
            });
        }

        // ARI: daily per renewable certificate whose pair loads, not while it is being
        // ordered.
        let mut ari = Vec::new();
        for e in &entries {
            if let (Ok(Some(meta)), Some(chain)) = (&e.meta, &e.chain)
                && renewable.contains(&e.dir)
                && !st.busy_dirs.contains(&e.dir)
                && st
                    .ari_checked
                    .get(&e.dir)
                    .is_none_or(|t| now - *t >= ARI_EVERY)
            {
                st.ari_checked.insert(e.dir.clone(), now);
                ari.push((
                    e.dir.clone(),
                    chain.clone(),
                    meta.not_before,
                    meta.not_after,
                ));
            }
        }

        // Forget certificates no longer planned, except work in flight or not yet written.
        let busy = &st.busy_dirs;
        st.tracks
            .retain(|d, t| relevant.contains(d) || busy.contains(d) || t.pending.is_some());
        st.alerted.retain(|d, _| relevant.contains(d));
        st.expired.retain(|d, _| relevant.contains(d));
        st.ari_checked.retain(|d, _| relevant.contains(d));
        st.cannot_renew.retain(|d, _| relevant.contains(d));
        let plan = &st.plan;
        st.forced.retain(|d| plan.iter().any(|c| &c.dir == d));
        st.zones.retain(|_, (at, _)| now - *at < DNS_VERDICT_TTL);
        st.addresses.retain(|_, v| now - v.at < ADDRESS_RECHECK);

        self.write_lines(&lines);
        (jobs, ari, probes)
    }

    /// One tick: pick work and start it; when due work waits for DNS checks, run them and
    /// pick again.
    async fn tick(self: &Arc<Self>) -> (usize, Vec<JoinHandle<()>>) {
        let (mut started, mut handles, probes) = self.pick().await;
        if !probes.is_empty() {
            self.probe(probes).await;
            let (more, more_handles, _) = self.pick().await;
            started += more;
            handles.extend(more_handles);
        }
        (started, handles)
    }

    /// Read the store off the async workers, pick work, start it.
    async fn pick(self: &Arc<Self>) -> (usize, Vec<JoinHandle<()>>, Probes) {
        let me = self.clone();
        let picked = tokio::task::spawn_blocking(move || {
            let now = me.clock.now();
            let entries = scan(&me.store);
            let picked = me.select(entries, now);
            me.save();
            picked
        })
        .await;
        let Ok((jobs, ari, probes)) = picked else {
            return (0, Vec::new(), Probes::default());
        };
        if self.stopping.load(Ordering::SeqCst) {
            for job in jobs {
                self.release(job);
            }
            return (0, Vec::new(), Probes::default());
        }
        let started = jobs.len();
        let mut handles: Vec<JoinHandle<()>> = jobs
            .into_iter()
            .map(|job| tokio::spawn(self.clone().run_job(job)))
            .collect();
        if !ari.is_empty() {
            handles.push(tokio::spawn(self.clone().check_ari(ari)));
        }
        let mut tasks = lock(&self.tasks);
        tasks.retain(|t| !t.is_finished());
        tasks.extend(handles.iter().map(JoinHandle::abort_handle));
        (started, handles, probes)
    }

    /// Run the DNS checks, at most `PROBE_CONCURRENCY` at a time and for at most the probe
    /// deadline in total, and store the answers. A check not answered in time is not
    /// recorded: it runs again on the next tick.
    async fn probe(self: &Arc<Self>, probes: Probes) {
        enum Answer {
            Zone(String, ZoneVerdict),
            Address(String, AddressCheck),
        }
        let dns = lock(&self.state).dns.clone();
        let permits = Arc::new(tokio::sync::Semaphore::new(PROBE_CONCURRENCY));
        let mut set = tokio::task::JoinSet::new();
        for name in probes.zones.iter().cloned() {
            let dns = dns.clone();
            let permits = permits.clone();
            set.spawn(async move {
                let _permit = permits.acquire_owned().await.ok()?;
                let verdict = match &dns {
                    None => ZoneVerdict::NoProvider,
                    // The record name DNS-01 publishes at, as the order looks it up.
                    Some(d) => match d.provider_for_name(&order::challenge_fqdn(&name)).await {
                        Ok(ZoneProvider::Served(..)) => ZoneVerdict::Served,
                        Ok(ZoneProvider::NoProvider) => ZoneVerdict::NoProvider,
                        Ok(ZoneProvider::ZoneNotFound) => ZoneVerdict::ZoneNotFound,
                        Err(e) => ZoneVerdict::Discovery(e),
                    },
                };
                Some(Answer::Zone(name, verdict))
            });
        }
        for name in probes.addresses.iter().cloned() {
            let dns = dns.clone();
            let expect = self.expect.clone();
            let permits = permits.clone();
            set.spawn(async move {
                let _permit = permits.acquire_owned().await.ok()?;
                let check = match &dns {
                    None => AddressCheck::Error,
                    Some(d) => match d.addresses(&name).await {
                        Ok(found) if found.iter().any(|a| expect.contains(a)) => AddressCheck::Pass,
                        Ok(_) => AddressCheck::Mismatch,
                        Err(_) => AddressCheck::Error,
                    },
                };
                Some(Answer::Address(name, check))
            });
        }
        let deadline =
            std::time::Duration::from_millis(self.probe_deadline_ms.load(Ordering::Relaxed));
        let mut answers = Vec::new();
        let _ = tokio::time::timeout(deadline, async {
            while let Some(answer) = set.join_next().await {
                if let Ok(Some(a)) = answer {
                    answers.push(a);
                }
            }
        })
        .await;
        set.abort_all();
        let now = self.clock.now();
        let mut st = lock(&self.state);
        for a in answers {
            match a {
                Answer::Zone(n, v) => {
                    st.zones.insert(n, (now, v));
                }
                Answer::Address(n, check) => {
                    // A failure after a failure already logged stays logged: once per run.
                    let logged = check == AddressCheck::Error
                        && st
                            .addresses
                            .get(&n)
                            .is_some_and(|v| v.check == AddressCheck::Error && v.logged);
                    st.addresses.insert(
                        n,
                        AddressVerdict {
                            at: now,
                            check,
                            logged,
                        },
                    );
                }
            }
        }
    }

    async fn run_job(self: Arc<Self>, job: Job) {
        // Until `finish` takes the job back, a panic (or a cancelled task) records the
        // order as failed and releases its names and limits on drop.
        let mut guard = JobGuard {
            shared: self.clone(),
            job: Some(job),
        };
        let job = guard.job.as_ref().expect("set above");
        let outcome = if let Some(preflight) = &job.preflight {
            Outcome::Failed(preflight.error().into())
        } else if let Some(pending) = job.install.clone() {
            self.install_outcome(&job.dir, pending).await
        } else {
            // The solver as of the start: a reload's new one serves later orders.
            let dns = lock(&self.state).dns.clone();
            let result = self
                .issuer
                .issue(
                    job.ca,
                    &job.names,
                    job.challenge,
                    &*self.challenges,
                    dns.as_deref(),
                    job.replaces.as_deref(),
                )
                .await;
            match (job.ca, result) {
                (Ca::Staging, Ok(_)) => Outcome::StagingPassed,
                (Ca::Production, Ok(issued)) => {
                    let window = self.issuer.renewal_info(&issued.chain_pem).await.ok();
                    let pending = Arc::new(Pending {
                        issued,
                        names: job.names.clone(),
                        challenge: job.challenge,
                        window,
                        renewal: job.renewal,
                    });
                    self.install_outcome(&job.dir, pending).await
                }
                (_, Err(e)) => Outcome::Failed(e),
            }
        };
        let job = guard.job.take().expect("taken once");
        self.finish(job, outcome).await;
    }

    async fn install_outcome(self: &Arc<Self>, dir: &str, pending: Arc<Pending>) -> Outcome {
        let me = self.clone();
        let (d, p) = (dir.to_string(), pending.clone());
        match tokio::task::spawn_blocking(move || me.install(&d, &p)).await {
            Ok(Ok(())) => Outcome::Issued,
            Ok(Err((e, keep))) => Outcome::WriteFailed(e, keep.then_some(pending)),
            Err(_) => Outcome::WriteFailed(
                AcmeError::Protocol("the store write task failed"),
                Some(pending),
            ),
        }
    }

    /// Write an issued certificate (with its ARI window), check that it loads from the
    /// store, and reload the live certificates. A pair that does not load is never handed
    /// to `on_issued`, and the store is switched back to the version it replaced. The error
    /// says whether the certificate is worth another write (false: drop it).
    fn install(&self, dir: &str, p: &Pending) -> Result<(), (AcmeError, bool)> {
        if !pair_matches(&p.issued.chain_pem, p.issued.key_pem.as_bytes()) {
            return Err((
                AcmeError::Certificate("the issued key does not match the chain"),
                false,
            ));
        }
        let info = cert_info(&p.issued.chain_pem).map_err(|e| (e, false))?;
        if info.not_after <= self.clock.now() {
            return Err((
                AcmeError::Certificate("the issued certificate has expired"),
                false,
            ));
        }
        let now = self.clock.now();
        let window = p
            .window
            .as_ref()
            .filter(|w| window_usable((w.start, w.end), info.not_before, info.not_after, now));
        let meta = Meta {
            names: p.names.clone(),
            issuer: info.issuer,
            not_before: info.not_before,
            not_after: info.not_after,
            ari_window: window.map(|w| (w.start, w.end)),
            ari_explanation_url: window.and_then(|w| w.explanation_url.clone()),
            challenge: p.challenge,
            account: self.issuer.account().to_string(),
            last_error: None,
            failures: 0,
            next_attempt: None,
            renewal: p.renewal,
        };
        let _one = lock(&self.writes);
        let previous = self
            .store
            .current_version(dir)
            .map_err(|e| (e.into(), true))?;
        self.store
            .write_cert(dir, &p.issued.chain_pem, &p.issued.key_pem, &meta)
            .map_err(|e| (e.into(), true))?;
        if load_pair(&self.store.certs_dir().join(dir)).is_none() {
            // Back to the pair this replaced, so the next write cannot prune it.
            if let Err(e) = self.store.restore_version(dir, previous) {
                tracing::warn!(cert = %dir, error = %e, "acme: cannot restore the previous certificate");
            }
            return Err((
                AcmeError::Certificate("the written certificate does not load"),
                true,
            ));
        }
        (self.on_issued)(dir);
        Ok(())
    }

    /// Record an order's outcome, log it, and release its limits and names.
    async fn finish(self: Arc<Self>, job: Job, outcome: Outcome) {
        let persist = self.record(job, outcome);
        let me = self.clone();
        let _ = tokio::task::spawn_blocking(move || me.after(persist)).await;
        self.wake.notify_one();
    }

    /// Store a failure in the certificate's meta (when managed) and save the state file.
    /// Blocks.
    fn after(&self, persist: Persist) {
        if let Some((dir, failures, next_attempt, error)) = persist {
            let _one = lock(&self.writes);
            if let Ok(Some(mut meta)) = self.store.read_meta(&dir) {
                meta.failures = failures;
                meta.next_attempt = next_attempt;
                meta.last_error = Some(error);
                if let Err(e) = self.store.update_meta(&dir, &meta) {
                    tracing::warn!(cert = %dir, error = %e, "acme: cannot record the failure");
                }
            }
        }
        self.save();
    }

    /// Record a job's outcome, log it, and release its names and limits. Never blocks on
    /// the store; returns what `after` must persist.
    fn record(&self, mut job: Job, outcome: Outcome) -> Persist {
        let now = self.clock.now();
        let mut lines = Vec::new();
        let mut persist = None;
        // No CA order was placed: DNS-01 found no provider for a zone, or no zone.
        let free = matches!(
            &outcome,
            Outcome::Failed(OrderError {
                error: AcmeError::NoDnsProvider { .. }
                    | AcmeError::ZoneNotFound { .. }
                    | AcmeError::DnsDiscovery(_),
                ..
            })
        );
        {
            let mut st = lock(&self.state);
            let st = &mut *st;
            if let Some(r) = job.reservation.take() {
                st.limits.finish();
                // Only a production certificate the CA issued keeps its weekly domain slot;
                // an issued certificate whose write failed was issued all the same.
                let issued = matches!(outcome, Outcome::Issued | Outcome::WriteFailed(..))
                    && job.ca == Ca::Production;
                if free {
                    st.limits.cancel(r);
                } else if !issued {
                    st.limits.refund(r);
                }
            }
            st.busy_dirs.remove(&job.dir);
            for n in &job.names {
                st.busy_names.remove(n);
            }
            let track = st.tracks.entry(job.dir.clone()).or_default();
            if !free {
                track.attempted = true;
            }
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
            // A round failed: count it, back off (at least until `retry_after`) or give up.
            let mut round_failed =
                |track: &mut Track,
                 problem: Option<&str>,
                 error: String,
                 retry_after: Option<OffsetDateTime>,
                 lines: &mut Vec<serde_json::Value>| {
                    track.challenge = 0;
                    track.staging_passed = false;
                    track.dns_skipped = false;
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
                        let mut next = now + backoff(track.failures);
                        // A CA's Retry-After, at most a week.
                        if let Some(after) = retry_after.map(|a| a.min(now + RETRY_AFTER_MAX))
                            && after > next
                        {
                            next = after;
                        }
                        track.next_attempt = Some(next);
                        lines.push(line("failed", problem, Some(next)));
                    }
                    if job.managed {
                        persist =
                            Some((job.dir.clone(), track.failures, track.next_attempt, error));
                    }
                };
            match outcome {
                Outcome::Issued => {
                    *track = Track {
                        restored: true,
                        last_attempt: track.last_attempt,
                        ..Track::default()
                    };
                    st.ari_checked.insert(job.dir.clone(), now);
                    lines.push(line("issued", None, None));
                }
                Outcome::StagingPassed => {
                    // Production starts with the challenge that passed on staging.
                    track.staging_passed = true;
                    track.challenge = job.challenge_index;
                    lines.push(line("issued", None, Some(now)));
                }
                Outcome::WriteFailed(e, pending) => {
                    tracing::warn!(cert = %job.dir, error = %e, "acme: issued but not stored");
                    track.pending = pending;
                    round_failed(track, None, e.to_string(), None, &mut lines);
                }
                Outcome::Failed(OrderError { error, retry_after }) => {
                    tracing::warn!(cert = %job.dir, error = %error, "acme: order failed");
                    if job.ca == Ca::Production && !free {
                        track.prod_failures += 1;
                    }
                    let problem = error.problem_type();
                    if free && job.challenge_index + 1 < job.challenge_count {
                        // DNS-01 placed no order: the next challenge, at no cost.
                        track.challenge = job.challenge_index + 1;
                        track.dns_skipped = true;
                    } else if !error.ca_unavailable()
                        && job.challenge_index + 1 < job.challenge_count
                    {
                        // Fall through to the next challenge at once.
                        track.challenge = job.challenge_index + 1;
                        lines.push(line("failed", problem, Some(now)));
                    } else {
                        round_failed(track, problem, error.to_string(), retry_after, &mut lines);
                    }
                }
            }
        }
        self.write_lines(&lines);
        persist
    }

    /// Fetch and store ARI windows, one certificate at a time.
    async fn check_ari(
        self: Arc<Self>,
        list: Vec<(String, String, OffsetDateTime, OffsetDateTime)>,
    ) {
        for (dir, chain, not_before, not_after) in list {
            let window = match self.issuer.renewal_info(&chain).await {
                Ok(w) => w,
                Err(e) => {
                    tracing::debug!(cert = %dir, error = %e, "acme: no renewal window");
                    continue;
                }
            };
            if !window_usable(
                (window.start, window.end),
                not_before,
                not_after,
                self.clock.now(),
            ) {
                tracing::warn!(cert = %dir, "acme: ignoring a renewal window outside the certificate's life");
                continue;
            }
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
    /// `dns` answers DNS-01 and the address check, which runs when `expect_addresses` is
    /// not empty. Order lines (and the solver's cleanup lines) go to stderr. Needs a tokio
    /// runtime.
    pub fn spawn(
        cfg: AcmeSettings,
        store: ManagedStore,
        account: Account,
        challenges: Arc<dyn Challenges>,
        on_issued: OnIssued,
        dns: Option<Arc<DnsSolver>>,
        expect_addresses: Vec<IpAddr>,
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
            dns,
            expect_addresses,
        );
        handle.start();
        handle
    }

    /// A scheduler that does nothing until `start` (or, in tests, `run_once`), with its
    /// issuer, clock and log given. `Scheduler` only builds; the handle is the scheduler.
    /// Restores the saved state and counts the store's certificates of the last week
    /// against their registered domains (reads the store).
    #[allow(clippy::new_ret_no_self, clippy::too_many_arguments)]
    pub fn new(
        cfg: AcmeSettings,
        store: ManagedStore,
        issuer: Arc<dyn Issuer>,
        challenges: Arc<dyn Challenges>,
        on_issued: OnIssued,
        clock: Arc<dyn Clock>,
        log: Box<dyn Write + Send>,
        dns: Option<Arc<DnsSolver>>,
        expect_addresses: Vec<IpAddr>,
    ) -> SchedulerHandle {
        let now = clock.now();
        let mut limits = Limits::new(
            cfg.orders_per_hour,
            cfg.concurrent_orders,
            cfg.per_domain_per_week,
        );
        for e in scan(&store) {
            // Same-names renewals took no domain slot.
            if let Ok(Some(meta)) = e.meta
                && !meta.renewal
                && meta.not_before > now - WEEK
            {
                limits.record_issued(&meta.names, meta.not_before);
            }
        }
        // A missing state file is a first start. One that cannot be trusted (unreadable,
        // corrupt, or open to group or other) may have hidden recent orders: the hourly
        // bucket is treated as full for an hour.
        let saved: Option<Saved> = match store.read_state() {
            Ok(None) => Some(Saved::default()),
            Ok(Some(bytes)) => serde_json::from_slice(&bytes)
                .map_err(|e| tracing::warn!(error = %e, "acme: corrupt scheduler state"))
                .ok(),
            Err(e) => {
                tracing::warn!(error = %e, "acme: unreadable scheduler state");
                None
            }
        };
        let saved = saved.unwrap_or_else(|| {
            eprintln!(
                "anvil: warning: acme scheduler state unusable; no orders for an hour (see the log)"
            );
            Saved {
                orders: vec![now.unix_timestamp(); cfg.orders_per_hour as usize],
                retry_orders: Vec::new(),
                failing: BTreeMap::new(),
            }
        });
        let orders: Vec<OffsetDateTime> = saved.orders.into_iter().filter_map(unix).collect();
        limits.record_orders(&orders);
        let retry_orders: Vec<OffsetDateTime> =
            saved.retry_orders.into_iter().filter_map(unix).collect();
        limits.record_retries(&retry_orders);
        let tracks = saved
            .failing
            .into_iter()
            .map(|(dir, s)| {
                (
                    dir,
                    Track {
                        failures: s.failures,
                        prod_failures: s.prod_failures,
                        first_failure: s.first_failure.and_then(unix),
                        next_attempt: s.next_attempt.and_then(unix),
                        given_up: s.given_up,
                        restored: true,
                        ..Track::default()
                    },
                )
            })
            .collect();
        let log: Log = Arc::new(Mutex::new(log));
        let pending = Arc::new(PendingRemovals::default());
        if let Some(d) = &dns {
            d.attach(log.clone(), pending.clone());
        }
        SchedulerHandle {
            shared: Arc::new(Shared {
                settings: cfg,
                store,
                issuer,
                challenges,
                on_issued,
                clock,
                log,
                expect: expect_addresses,
                pending,
                probe_deadline_ms: std::sync::atomic::AtomicU64::new(
                    PROBE_DEADLINE.as_millis() as u64
                ),
                tasks: Mutex::new(Vec::new()),
                stopping: AtomicBool::new(false),
                state: Mutex::new(State {
                    plan: Vec::new(),
                    unissuable: Vec::new(),
                    plan_set: false,
                    limits,
                    busy_names: HashSet::new(),
                    busy_dirs: HashSet::new(),
                    tracks,
                    alerted: HashMap::new(),
                    expired: HashMap::new(),
                    ari_checked: HashMap::new(),
                    cannot_renew: HashMap::new(),
                    absent: HashSet::new(),
                    forced: HashSet::new(),
                    dns,
                    zones: HashMap::new(),
                    addresses: HashMap::new(),
                }),
                writes: Mutex::new(()),
                saved: Mutex::new(Vec::new()),
                wake: Notify::new(),
            }),
            task: None,
        }
    }
}

/// What the scheduler is doing about one certificate directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Activity {
    /// An order (or the write of its certificate) is running now.
    pub in_flight: bool,
    /// Failed rounds since the last issuance.
    pub failures: u32,
    /// When the last order started; `None` when none has since this process started.
    pub last_attempt: Option<OffsetDateTime>,
}

/// What `SchedulerHandle::renew` did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Renew {
    /// An attempt is asked for: it starts as soon as the limits and backoff allow.
    Asked,
    /// An attempt is already running (or its certificate is being written); nothing asked.
    Busy,
    /// The plan holds no such certificate; nothing asked.
    Unknown,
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
    /// but an order in flight for it finishes and its certificate is written. On a reload
    /// (every plan after the first), certificates given up after 30 days of failures are
    /// retried; the first plan after a start keeps them given up, as restored. Others keep
    /// their backoff.
    pub fn set_plan(&self, certs: Vec<CertRequest>) {
        self.set_routes(certs, Vec::new());
    }

    /// `set_plan`, with the names the routes serve that cannot be issued (name, reason). A
    /// managed certificate holding one of them is never renewed (renewing would drop it);
    /// a `cannot_renew` line reports it daily instead.
    pub fn set_routes(&self, certs: Vec<CertRequest>, unissuable: Vec<(String, String)>) {
        {
            let mut st = lock(&self.shared.state);
            st.plan = certs;
            st.unissuable = unissuable;
            let reload = std::mem::replace(&mut st.plan_set, true);
            for t in st.tracks.values_mut().filter(|_| reload) {
                if t.given_up {
                    t.given_up = false;
                    t.first_failure = None;
                    t.next_attempt = None;
                }
            }
        }
        self.shared.wake.notify_one();
    }

    /// Ask for an attempt on planned certificate directory `dir` now, outside its renewal
    /// schedule, and tick at once. It is not a bypass: the hourly, concurrent and weekly
    /// order limits, a failing certificate's backoff and a give-up all still hold, and the
    /// attempt waits for them. Nothing is asked when `dir` is not in the plan, or when an
    /// order for it is running or its issued certificate waits to be written: a second
    /// attempt then would order the fresh certificate again.
    pub fn renew(&self, dir: &str) -> Renew {
        {
            let mut st = lock(&self.shared.state);
            if !st.plan.iter().any(|c| c.dir == dir) {
                return Renew::Unknown;
            }
            let pending = st.tracks.get(dir).is_some_and(|t| t.pending.is_some());
            if st.busy_dirs.contains(dir) || pending {
                return Renew::Busy;
            }
            st.forced.insert(dir.to_string());
        }
        self.shared.wake.notify_one();
        Renew::Asked
    }

    /// What is known of each certificate directory the scheduler has looked at.
    pub fn activity(&self) -> BTreeMap<String, Activity> {
        let st = lock(&self.shared.state);
        let known = st.tracks.keys().chain(&st.busy_dirs);
        known
            .map(|dir| {
                let t = st.tracks.get(dir);
                let activity = Activity {
                    in_flight: st.busy_dirs.contains(dir),
                    failures: t.map_or(0, |t| t.failures),
                    last_attempt: t.and_then(|t| t.last_attempt),
                };
                (dir.clone(), activity)
            })
            .collect()
    }

    /// How long a tick waits for its DNS checks (a minute by default). For tests.
    #[cfg(feature = "test-hooks")]
    pub fn set_probe_deadline(&self, deadline: std::time::Duration) {
        self.shared
            .probe_deadline_ms
            .store(deadline.as_millis() as u64, Ordering::Relaxed);
    }

    /// Replace the DNS-01 solver (a reload re-reads the provider credentials). Orders in
    /// flight keep the one they started with; zone answers are looked up again.
    pub fn set_dns(&self, dns: Option<Arc<DnsSolver>>) {
        if let Some(d) = &dns {
            d.attach(self.shared.log.clone(), self.shared.pending.clone());
        }
        {
            let mut st = lock(&self.shared.state);
            st.dns = dns;
            st.zones.clear();
        }
        self.shared.wake.notify_one();
    }

    /// Stop before the runtime shuts down: the tick loop ends, orders in flight are
    /// cancelled (released, not counted as failures), and the challenge records they
    /// published are removed; waits for those removals for at most `wait`.
    pub async fn shutdown(&mut self, wait: std::time::Duration) {
        self.shared.stopping.store(true, Ordering::SeqCst);
        let tick = self.task.take();
        let shared = self.shared.clone();
        let _ = tokio::time::timeout(wait, async move {
            let settled = |t: &AbortHandle| t.is_finished();
            // The tick loop first: a tick between spawning a job and recording it runs to
            // its next await before the abort takes.
            if let Some(t) = tick {
                t.abort();
                while !settled(&t) {
                    tokio::time::sleep(std::time::Duration::from_millis(5)).await;
                }
            }
            let tasks = std::mem::take(&mut *lock(&shared.tasks));
            for t in &tasks {
                t.abort();
            }
            // A cancelled order spawns its removals as it is dropped.
            while !tasks.iter().all(settled) {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
            shared.pending.wait_idle().await;
        })
        .await;
    }

    /// One tick, waiting for every order and ARI check it started. Returns the number of
    /// jobs started. For tests and tools; `start` runs ticks by itself.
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

    /// Regression caught: the renewal point falls on the window's edge (its start renews
    /// as soon as the window opens, so renewals cluster; its end leaves no margin).
    #[test]
    fn ari_point_strictly_inside_the_window() {
        let start = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        for span in [2i64, 3, 60, 86_400 * 2] {
            for i in 0..200 {
                let meta = Meta {
                    names: vec![],
                    issuer: String::new(),
                    not_before: start,
                    not_after: start,
                    ari_window: Some((start, start + Duration::seconds(span))),
                    ari_explanation_url: None,
                    challenge: Challenge::Http01,
                    account: String::new(),
                    last_error: None,
                    failures: 0,
                    next_attempt: None,
                    renewal: false,
                };
                let at = renew_at(&format!("d{i}.example"), &meta);
                assert!(
                    at > start && at < start + Duration::seconds(span),
                    "{span} {i}"
                );
            }
        }
    }
}
