//! The reloadable part of the server: policy, upstreams, body gaps and the x402
//! facilitator client behind an `ArcSwap`,
//! and the `ReloadHandle` that replaces them (and the certificate store) from the config
//! file. Every request loads the snapshot once and uses only it to the end.

use crate::drain::{Drain, aside, note, warn_aside};
use crate::handlers::{HandlerSetup, compile_with};
use crate::server::{ListenerSupervisor, Wiring, wait_closed};
use crate::site_log::{LogPlan, OpenedLogs, REOPEN_WAIT, SiteLogs};
use crate::stick::TableMap;
use anvil_capacity::Capacity;
use anvil_config::LoadedConfig;
use anvil_config::schema::{Limits, Listener};
use anvil_handlers::{Builder, HandlerRegistry, Runner};
use anvil_policy::{CompiledX402, Policy, X402Auth};
use anvil_proxy::{Resolve, Upstreams};
use anvil_tls::{CertStore, SniResolver};
use anvil_x402::auth_scheme::ChallengeKeys;
use anvil_x402::{Facilitator, FacilitatorAuth, FacilitatorConfig, InstanceId, ReplaySet};
use arc_swap::ArcSwap;
use rustls::RootCertStore;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{self, Write};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};
use tokio::sync::{Semaphore, watch};

/// Default upstream `timeout`, also the default gap allowed between response body frames.
pub(crate) const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

/// The longest startup and a reload wait for the first lookup of hosts with `dns_ttl`; a
/// host without an address by then has its servers down until a lookup succeeds.
pub(crate) const DNS_STARTUP_WAIT: Duration = Duration::from_secs(5);

/// One config snapshot. Dropping the last reference stops its upstreams' health checks and
/// frees the stick tables no other snapshot has.
pub struct Runtime {
    pub(crate) policy: Policy,
    /// The live stick tables `policy` was published with: everything that evaluates it,
    /// or reports on it, reads these. A table the previous snapshot had under the same
    /// identity is the same `Arc`, with the same counters.
    pub(crate) tables: Arc<TableMap>,
    /// This snapshot's handlers: every name the policy uses is registered.
    pub(crate) handlers: Arc<HandlerRegistry>,
    /// Shared with a snapshot that `reload-map` builds from this one, so its health state
    /// and connection pools carry over.
    pub(crate) upstreams: Arc<Upstreams>,
    /// Per upstream: the longest gap allowed between response body frames.
    pub(crate) body_gap: BTreeMap<String, Duration>,
    /// The facilitator client; set exactly when the config has an `[x402]` section.
    pub(crate) facilitator: Option<Arc<Facilitator>>,
    /// The payment authorizations in use, shared by every snapshot so a reload forgets
    /// none; set exactly when `facilitator` is.
    pub(crate) replay: Option<Arc<ReplaySet>>,
    /// The keys of `Payment` challenges; set exactly when `[x402] payment_auth` is.
    pub(crate) challenge_keys: Option<Arc<ChallengeKeys>>,
    /// When this snapshot was built.
    pub(crate) loaded_at: time::OffsetDateTime,
}

impl Runtime {
    /// Builds the facilitator client (reading the credentials file when `auth = "cdp"`),
    /// then the upstream clients, and starts their health checks (needs a tokio runtime).
    /// `roots` overrides the system trust roots for the facilitator; `payments` is shared by
    /// every snapshot. Nothing starts when the facilitator cannot be built or the challenge
    /// key file cannot be used. Servers that `previous` also has keep their
    /// admin state. `resolver`, only without `previous`, replaces the system resolver for
    /// hosts with `dns_ttl`; later snapshots keep it.
    fn unpublished(
        policy: Policy,
        handlers: HandlerRegistry,
        previous: Option<&Upstreams>,
        resolver: Option<Arc<dyn Resolve>>,
        roots: Option<&RootCertStore>,
        payments: &PaymentState,
    ) -> Result<Unpublished, String> {
        let facilitator = match policy.x402() {
            None => None,
            Some(x) => Some(Arc::new(
                facilitator(x, roots)?
                    .with_permits(payments.permits.clone())
                    .with_instance(payments.instance()?),
            )),
        };
        let replay = facilitator.as_ref().map(|_| payments.replay.clone());
        let challenge_keys = match policy.x402().and_then(|x| x.payment_auth.as_ref()) {
            None => None,
            Some(p) => Some(payments.challenge_keys(p.key_file.as_deref())?),
        };
        let upstreams = Arc::new(match resolver {
            Some(r) => Upstreams::with_resolver(policy.upstreams(), r),
            None => Upstreams::replacing(policy.upstreams(), previous),
        });
        let body_gap = policy
            .upstreams()
            .iter()
            .map(|(name, u)| {
                let t = u.timeout.map_or(DEFAULT_UPSTREAM_TIMEOUT, |d| d.0);
                (name.clone(), t)
            })
            .collect();
        Ok(Unpublished(Runtime {
            policy,
            tables: Arc::default(),
            handlers: Arc::new(handlers),
            upstreams,
            body_gap,
            facilitator,
            replay,
            challenge_keys,
            loaded_at: time::OffsetDateTime::now_utc(),
        }))
    }
}

/// What the payment gate keeps for the life of the process, whatever a reload changes.
struct PaymentState {
    /// The facilitator in-flight cap.
    permits: Arc<Semaphore>,
    /// The payment authorizations in use.
    replay: Arc<ReplaySet>,
    /// The key of `Payment` challenges when no file gives one: a reload leaves the
    /// challenges already sent valid.
    own_key: OnceLock<Arc<ChallengeKeys>>,
    /// What a payment helper knows this process by: a reload keeps it, so that a payment
    /// made before it can still be asked about.
    instance: OnceLock<InstanceId>,
}

impl PaymentState {
    fn new() -> Self {
        Self {
            permits: Arc::new(Semaphore::new(anvil_x402::MAX_IN_FLIGHT)),
            replay: Arc::default(),
            own_key: OnceLock::new(),
            instance: OnceLock::new(),
        }
    }

    fn instance(&self) -> Result<InstanceId, String> {
        if let Some(id) = self.instance.get() {
            return Ok(*id);
        }
        let id = InstanceId::random().map_err(|m| format!("x402 facilitator: {m}"))?;
        Ok(*self.instance.get_or_init(|| id))
    }

    /// The keys in `file`, or the process's own. Messages never hold file content.
    fn challenge_keys(&self, file: Option<&Path>) -> Result<Arc<ChallengeKeys>, String> {
        if let Some(path) = file {
            let fail = |m: String| format!("x402 challenge_key_file {}: {m}", path.display());
            let text = zeroize::Zeroizing::new(
                std::fs::read_to_string(path)
                    .map_err(|e| fail(format!("cannot read file: {}", e.kind())))?,
            );
            return ChallengeKeys::parse(&text).map(Arc::new).map_err(fail);
        }
        if let Some(keys) = self.own_key.get() {
            return Ok(keys.clone());
        }
        let keys = ChallengeKeys::random().map_err(|m| format!("x402 payment_auth: {m}"))?;
        Ok(self.own_key.get_or_init(|| Arc::new(keys)).clone())
    }
}

/// A built snapshot that has no stick tables yet, so nothing can evaluate it: a rate read
/// from a missing table is 0, which lets a client over its limit through.
struct Unpublished(Runtime);

impl Unpublished {
    /// The snapshot, with the tables of its own policy.
    fn publish(self, tables: TableMap) -> Runtime {
        Runtime {
            tables: Arc::new(tables),
            ..self.0
        }
    }
}

/// The facilitator client for `[x402]`. The CDP secret is read here, handed to the client
/// (which keeps only the signing key and zeroizes the string) and never stored or printed;
/// the file's text is zeroized when dropped.
fn facilitator(x: &CompiledX402, roots: Option<&RootCertStore>) -> Result<Facilitator, String> {
    let auth = match &x.auth {
        X402Auth::None => FacilitatorAuth::None,
        X402Auth::Cdp { credentials_file } => read_credentials(credentials_file)?,
    };
    let roots = roots.cloned().unwrap_or_else(anvil_x402::system_roots);
    let cfg = FacilitatorConfig {
        url: x.facilitator.clone(),
        auth,
    };
    Facilitator::new(cfg, roots).map_err(|e| format!("x402 facilitator: {e}"))
}

/// Reads `key_id <id>` and `key_secret <secret>` lines. Messages never hold file content.
fn read_credentials(path: &Path) -> Result<FacilitatorAuth, String> {
    let fail = |m: &str| format!("x402 credentials_file {}: {m}", path.display());
    let text = zeroize::Zeroizing::new(
        std::fs::read_to_string(path)
            .map_err(|e| fail(&format!("cannot read file: {}", e.kind())))?,
    );
    let field = |key: &str| {
        text.lines().find_map(|l| {
            let mut f = l.split_whitespace();
            (f.next() == Some(key)).then(|| f.next()).flatten()
        })
    };
    let key_id = field("key_id").ok_or_else(|| fail("has no key_id line"))?;
    let key_secret = field("key_secret").ok_or_else(|| fail("has no key_secret line"))?;
    Ok(FacilitatorAuth::Cdp {
        key_id: key_id.to_owned(),
        key_secret: key_secret.to_owned(),
    })
}

/// `[global] admin_socket` and `admin_group`.
/// The `[peers]` settings fixed for the life of the process: this node's name, the
/// listener address and the three files. They are bound and read once, before the sandbox
/// applies, so a reload that changes one is refused.
type PeersFixed = (String, String, PathBuf, PathBuf, PathBuf);

fn peers_fixed(p: &anvil_config::schema::Peers) -> PeersFixed {
    (
        p.name.clone(),
        p.bind.clone(),
        p.cert.clone(),
        p.key.clone(),
        p.ca.clone(),
    )
}

/// A file's length and modification time: enough to tell that a file read at start was
/// replaced since, without opening it (the sandbox may not let a reload read it).
#[derive(Clone, PartialEq, Eq, Debug)]
pub(crate) struct FileStamp {
    len: u64,
    modified: Option<std::time::SystemTime>,
}

impl FileStamp {
    pub(crate) fn new(meta: &std::fs::Metadata) -> FileStamp {
        FileStamp {
            len: meta.len(),
            modified: meta.modified().ok(),
        }
    }
}

/// Which of `[peers]` `cert`, `key` and `ca` no longer look like the files `open` read
/// (`stamps`, in that order): a reload does not load them again, so it says so. A file
/// that cannot be examined counts as changed. Names the settings only.
fn peers_files_warning(fixed: &PeersFixed, stamps: &[FileStamp; 3]) -> Option<String> {
    let (_, _, cert, key, ca) = fixed;
    let changed: Vec<&str> = [("cert", cert), ("key", key), ("ca", ca)]
        .into_iter()
        .zip(stamps)
        .filter(|((_, path), stamp)| {
            std::fs::metadata(path)
                .ok()
                .map(|m| FileStamp::new(&m))
                .as_ref()
                != Some(stamp)
        })
        .map(|((name, _), _)| name)
        .collect();
    (!changed.is_empty()).then(|| {
        format!(
            "[peers] {} changed on disk since anvil started; this process keeps what it \
             read then, and the new files take effect after a restart (or a binary upgrade)",
            changed.join(", ")
        )
    })
}

/// Why the peers socket, bound by `open`, could not be made a listener: the address as
/// configured and the system's reason.
fn peers_listen_error(bind: &str, e: &io::Error) -> String {
    format!("[peers] cannot listen on {bind}: {e}")
}

/// The other nodes and their peers listeners. Compiling checked each `addr`.
fn peer_nodes(p: &anvil_config::schema::Peers) -> BTreeMap<String, SocketAddr> {
    p.nodes
        .iter()
        .filter_map(|(name, n)| Some((name.clone(), n.addr.parse().ok()?)))
        .collect()
}

/// Unix milliseconds now.
pub(crate) fn unix_ms() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// What `show-peers` reports besides the peers: this node's name and this process's
/// incarnation.
pub(crate) struct PeersReport {
    pub(crate) node: String,
    pub(crate) incarnation: u64,
    pub(crate) peers: Vec<anvil_peers::PeerStatus>,
}

fn admin_settings(config: &anvil_config::Config) -> (Option<PathBuf>, Option<String>) {
    let g = &config.global;
    (g.admin_socket.clone(), g.admin_group.clone())
}

/// One bound address of a listener: its name, the `bind` entry as written and TLS on or
/// off. A reload compares these to find what to bind and what to close.
pub(crate) type ListenerKey = (String, String, bool);

fn listener_keys(listeners: &[Listener]) -> Vec<ListenerKey> {
    listeners
        .iter()
        .flat_map(|l| {
            l.bind
                .iter()
                .map(|b| (l.name.clone(), b.clone(), l.tls.is_some()))
        })
        .collect()
}

/// One listener address a reload starts or stops serving. A changed `bind` (or TLS turned
/// on or off) is the old address removed and the new one added, under the same name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "change", rename_all = "lowercase")]
pub enum ListenerChange {
    Added {
        listener: String,
        bind: String,
        tls: bool,
    },
    Removed {
        listener: String,
        bind: String,
    },
}

/// What a successful reload did: its warnings (an empty list when there were none) and
/// the listener addresses it added and removed, removals first.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReloadOutcome {
    pub diagnostics: Vec<String>,
    pub listener_changes: Vec<ListenerChange>,
}

impl ReloadOutcome {
    /// The outcome as `anvil: ...` lines, after the `anvil: reloaded` line. Warnings are
    /// not repeated: they went to stderr as they were found.
    fn change_lines(&self) -> impl Iterator<Item = String> {
        self.listener_changes.iter().map(|c| match c {
            ListenerChange::Added { listener, bind, .. } => {
                format!("anvil: listener {listener:?} on {bind}")
            }
            ListenerChange::Removed { listener, bind } => {
                format!("anvil: listener {listener:?} on {bind} closed")
            }
        })
    }
}

/// A `[maps]` or a `[lists]` entry, for `reload-map`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum DataKind {
    Map,
    List,
}

/// Why `reload-map` kept the running data.
#[derive(Debug)]
pub(crate) enum MapError {
    /// The config declares no such map or list.
    Unknown,
    /// The file did not load or compile; every problem found.
    Failed(Vec<String>),
}

/// The addresses to close (in `old`, not in `new`) then the ones to bind (in `new`, not in
/// `old`), each in config order. Pure: nothing is bound or closed here.
pub(crate) fn listener_changes(old: &[ListenerKey], new: &[ListenerKey]) -> Vec<ListenerChange> {
    let removed = old
        .iter()
        .filter(|k| !new.contains(k))
        .map(|(listener, bind, _)| ListenerChange::Removed {
            listener: listener.clone(),
            bind: bind.clone(),
        });
    let added = new
        .iter()
        .filter(|k| !old.contains(k))
        .map(|(listener, bind, tls)| ListenerChange::Added {
            listener: listener.clone(),
            bind: bind.clone(),
            tls: *tls,
        });
    removed.chain(added).collect()
}

/// Loads the certificate store. With `[acme]`, a default certificate that is absent from
/// the store and in the plan (`planned` dirs) is not an error: the store loads without a
/// default (a warning) until the scheduler issues it. Absent includes a directory that holds
/// no certificate (empty, or a link that leads nowhere), which the scheduler fills. A
/// default that is present but does not load stays an error. `previous` is what a reload of
/// the same store serves now (empty at startup): a directory other than the default that
/// fails keeps its previous entry (`CertStore::load_keeping`).
pub(crate) fn load_certs(
    dir: &Path,
    default: Option<&str>,
    planned: &[String],
    previous: &[Arc<anvil_tls::CertEntry>],
) -> Result<(CertStore, Vec<anvil_tls::LoadError>), String> {
    let pending_default = default.filter(|d| {
        planned.iter().any(|p| p == d)
            && (std::fs::symlink_metadata(dir.join(d)).is_err()
                || anvil_acme::store::holds_no_certificate(&dir.join(d)))
    });
    if let Some(d) = pending_default {
        eprintln!(
            "anvil: warning: default certificate {d:?} is not in the store yet; it is planned, \
             and until it is issued there is no default certificate"
        );
        return CertStore::load_keeping(dir, None, previous).map_err(|e| e.to_string());
    }
    CertStore::load_keeping(dir, default, previous).map_err(|e| e.to_string())
}

/// Logs each certificate directory a reload could not load, at error level. A stray entry
/// (a file such as a README, or a name starting with a dot) is not a broken certificate:
/// it is logged at warn level, as startup reports it. The reason is a file name and an I/O
/// or parse error, never key material. Writes to stderr, so it waits on one nobody reads:
/// see `drain::aside`.
pub(crate) fn report_cert_errors(errors: &[anvil_tls::LoadError]) {
    for e in errors {
        if e.stray && !e.kept {
            tracing::warn!(
                dir = %e.dir.display(),
                reason = %e.reason,
                "not a certificate directory; skipped"
            );
        } else if e.kept {
            tracing::error!(
                dir = %e.dir.display(),
                reason = %e.reason,
                "certificate directory failed to load; keeping the certificate loaded from it before"
            );
        } else {
            tracing::error!(
                dir = %e.dir.display(),
                reason = %e.reason,
                "certificate directory failed to load; not served, its names get another certificate that covers them or the default certificate"
            );
        }
    }
}

/// `errors` as a reload's diagnostic lines: `error: ...`, or `warning: ...` for a stray
/// entry.
fn cert_diagnostics(errors: &[anvil_tls::LoadError]) -> Vec<String> {
    errors
        .iter()
        .map(|e| {
            let level = if e.stray && !e.kept {
                "warning"
            } else {
                "error"
            };
            format!("{level}: {e}")
        })
        .collect()
}

/// The store directories the ACME plan of `policy` holds; empty without `[acme]`.
pub(crate) fn planned_dirs(policy: &Policy) -> Vec<String> {
    anvil_policy::cert_names(policy)
        .certs
        .into_iter()
        .map(|c| c.dir)
        .collect()
}

/// The certificate plan as the ACME scheduler takes it.
pub(crate) fn cert_requests(policy: &Policy) -> Vec<anvil_acme::CertRequest> {
    anvil_policy::cert_names(policy)
        .certs
        .into_iter()
        .map(|c| anvil_acme::CertRequest {
            dir: c.dir,
            names: c.names,
            challenges: c
                .challenges
                .into_iter()
                .map(|ch| match ch {
                    anvil_policy::Challenge::Dns01 => anvil_acme::Challenge::Dns01,
                    anvil_policy::Challenge::TlsAlpn01 => anvil_acme::Challenge::TlsAlpn01,
                    anvil_policy::Challenge::Http01 => anvil_acme::Challenge::Http01,
                })
                .collect(),
        })
        .collect()
}

/// The names the routes serve that cannot be issued, with the reason, as the ACME scheduler
/// takes them.
pub(crate) fn unissuable(policy: &Policy) -> Vec<(String, String)> {
    anvil_policy::cert_names(policy)
        .unissuable
        .into_iter()
        .map(|(n, why)| (n, why.to_string()))
        .collect()
}

/// The plan as the scheduler takes it: the certificates to keep, and the routed names that
/// cannot be issued.
pub(crate) type AcmePlan = (Vec<anvil_acme::CertRequest>, Vec<(String, String)>);

/// The plan of `policy`.
pub(crate) fn acme_plan(policy: &Policy) -> AcmePlan {
    (cert_requests(policy), unissuable(policy))
}

/// How long shutdown waits for cancelled orders to remove their DNS-01 records.
const ACME_SHUTDOWN_WAIT: Duration = Duration::from_secs(10);

/// The DNS-01 solver as the scheduler takes it.
pub(crate) type Dns = Option<Arc<anvil_acme::dns::DnsSolver>>;

/// The ACME scheduler, once its account is loaded, the latest plan and the latest DNS-01
/// solver. What is set before the scheduler exists is handed to it when it starts.
#[derive(Default)]
pub(crate) struct AcmeControl {
    slot: Mutex<(Option<anvil_acme::SchedulerHandle>, AcmePlan, Dns)>,
    /// Set (under `slot`) once shutdown began: a scheduler that starts later is stopped.
    stopped: AtomicBool,
    /// Held while shutting down, so every caller returns only once it is over.
    shutting: tokio::sync::Mutex<()>,
}

impl AcmeControl {
    pub(crate) fn set_plan(&self, plan: AcmePlan) {
        let mut slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = &slot.0 {
            h.set_routes(plan.0.clone(), plan.1.clone());
        }
        slot.1 = plan;
    }

    /// The solver built from the provider credentials as last read.
    pub(crate) fn set_dns(&self, dns: Dns) {
        let mut slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(h) = &slot.0 {
            h.set_dns(dns.clone());
        }
        slot.2 = dns;
    }

    pub(crate) fn dns(&self) -> Dns {
        let slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        slot.2.clone()
    }

    /// Stop the scheduler (cancelling its orders and removing their DNS-01 records) before
    /// the runtime shuts down.
    /// Every caller returns once it is over, a second one included.
    pub(crate) async fn shutdown(&self) {
        let _one = self.shutting.lock().await;
        let handle = {
            let mut slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
            self.stopped.store(true, Ordering::SeqCst);
            slot.0.take()
        };
        if let Some(mut h) = handle {
            h.shutdown(ACME_SHUTDOWN_WAIT).await;
        }
    }

    /// What the scheduler is doing per certificate directory; empty before it starts.
    pub(crate) fn activity(&self) -> BTreeMap<String, anvil_acme::scheduler::Activity> {
        let slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        slot.0.as_ref().map(|h| h.activity()).unwrap_or_default()
    }

    /// The store directories of the latest plan.
    pub(crate) fn planned_dirs(&self) -> Vec<String> {
        let slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        slot.1.0.iter().map(|c| c.dir.clone()).collect()
    }

    /// Asks the scheduler for an attempt on planned certificate `dir` now, within its
    /// limits and backoff.
    pub(crate) fn renew(&self, dir: &str) -> Result<(), &'static str> {
        let slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        if !slot.1.0.iter().any(|c| c.dir == dir) {
            return Err("unknown certificate");
        }
        match slot.0.as_ref().map(|h| h.renew(dir)) {
            None => Err("the ACME scheduler has not started yet (its account is not loaded)"),
            Some(anvil_acme::scheduler::Renew::Asked) => Ok(()),
            Some(anvil_acme::scheduler::Renew::Busy) => Err(
                "an attempt for this certificate is already in progress; no new attempt was asked",
            ),
            Some(anvil_acme::scheduler::Renew::Unknown) => Err("unknown certificate"),
        }
    }

    pub(crate) fn attach(&self, handle: anvil_acme::SchedulerHandle) {
        let mut slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        if self.stopped.load(Ordering::SeqCst) {
            // Its account loaded after shutdown began: it never orders.
            let mut handle = handle;
            tokio::spawn(async move { handle.shutdown(ACME_SHUTDOWN_WAIT).await });
            return;
        }
        // A reload may have replaced the solver since the scheduler was built.
        handle.set_dns(slot.2.clone());
        handle.set_routes(slot.1.0.clone(), slot.1.1.clone());
        slot.0 = Some(handle);
    }
}

struct Inner {
    path: PathBuf,
    /// The listener addresses being served, as of the last successful start or reload.
    listeners: Mutex<Vec<ListenerKey>>,
    /// The config and data files the running snapshot was compiled from; `reload-map`
    /// compiles them again with one file read anew.
    loaded: Mutex<Arc<LoadedConfig>>,
    /// The accept loops, once `serve` runs; weak, so the handle never keeps them open.
    supervisor: Mutex<Weak<ListenerSupervisor>>,
    /// The TLS config and HTTP-01 answers `prepare` gave the listeners, for listeners a
    /// reload adds.
    wiring: OnceLock<Wiring>,
    /// The last successful reload's outcome.
    last: Mutex<Option<ReloadOutcome>>,
    limits: Limits,
    /// `[acme]` as started; changing it takes a restart.
    acme_config: Option<anvil_config::schema::Acme>,
    /// `[global] admin_socket` and `admin_group` as started; the socket is bound once.
    admin: (Option<PathBuf>, Option<String>),
    /// The running ACME scheduler, fed a new plan on every reload.
    acme: OnceLock<Arc<AcmeControl>>,
    /// Where the live certificates load from, and the default certificate, as of the last
    /// successful start or reload.
    certs: Mutex<Option<(PathBuf, Option<String>)>>,
    runtime: Arc<ArcSwap<Runtime>>,
    /// The tarpit's cap and shutdown release, built once at startup.
    tarpit: Arc<crate::tarpit::Tarpit>,
    /// Builds each snapshot's handler registry from its config.
    handler_build: Builder,
    /// The handlers' in-flight cap and time limit, shared by every snapshot.
    handler_runner: Arc<Runner>,
    /// The process drain: whether it began, and the connections it waits for.
    drain: Arc<Drain>,
    /// What every table is built with: the process clock and this process's incarnation.
    seed: crate::stick::Seed,
    /// `[peers]` as started; changing it takes a restart.
    peers: Option<PeersFixed>,
    /// The `cert`, `key` and `ca` files as `open` read them, for the reload warning.
    peers_files: Option<[FileStamp; 3]>,
    /// The peer links, when `anvil run` opened a peers listener; taken out at shutdown. A
    /// reload reconfigures it under this lock, which is never held across an await and
    /// which no link task takes.
    mesh: Mutex<Option<anvil_peers::Mesh>>,
    /// The peers listener's address, for the startup line.
    peers_addr: Option<SocketAddr>,
    /// The TLS listeners' certificate resolver; `None` when no listener serves TLS.
    resolver: Option<Arc<SniResolver>>,
    /// Trust roots for the x402 facilitator; `None` means the system roots.
    facilitator_roots: Option<RootCertStore>,
    /// The payment gate's state, across every snapshot: a reload never adds a second
    /// in-flight cap and forgets no authorization in use.
    payments: PaymentState,
    /// One reload at a time; also held by `certs_written`, so a certificate store loaded
    /// before a write is never swapped in after the store loaded after it. A binary
    /// upgrade handoff holds it throughout, so the listeners do not change under it.
    lock: tokio::sync::Mutex<()>,
    /// A binary upgrade handoff is under way.
    handoff: Arc<AtomicBool>,
    /// Where a handoff that this process gave its sockets in stands.
    handed_off: watch::Sender<HandedOff>,
    /// This process's random instance id.
    instance: String,
    /// `[global.sandbox]` as started; changing it takes a restart.
    sandbox: anvil_config::schema::Sandbox,
    /// Set when `anvil run` confined the process: what reloads may still read and bind.
    guard: OnceLock<crate::sandbox::Guard>,
    /// The live admission check, read by every accept. Built from the host at startup,
    /// not from the config: a reload keeps it.
    capacity: Arc<ArcSwap<Capacity>>,
    /// Every site log file: its writer, and which site writes where.
    site_logs: Arc<SiteLogs>,
}

/// Where a new handle gets its site log files from.
enum Logs {
    /// Opened by `build` itself, from the config.
    Open,
    /// Opened already, before the process was confined (`anvil run`).
    Opened(OpenedLogs),
    /// Already running: a test's stand-in.
    Running(Arc<SiteLogs>),
}

/// The old process's side of a handoff, as `run` follows it.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum HandedOff {
    No,
    /// The new process accepts; this one stopped accepting and drains.
    Committed,
    /// The old side's last words are written and its ACME is stopped: it may exit.
    Finished,
}

/// `none`, `under_way` or `committed`. The flag is read first: a commit is stored while
/// the flag is set, and the flag cleared only after, so a cleared flag read here means a
/// commit (if any) is already visible in `handed`.
pub(crate) fn upgrade_phase(flag: &AtomicBool, handed: &watch::Sender<HandedOff>) -> &'static str {
    upgrade_phase_with(flag, handed, || {})
}

/// `upgrade_phase`, running `between` between its two reads (a test makes a commit
/// happen there).
fn upgrade_phase_with(
    flag: &AtomicBool,
    handed: &watch::Sender<HandedOff>,
    between: impl FnOnce(),
) -> &'static str {
    let under_way = flag.load(Ordering::SeqCst);
    between();
    if *handed.borrow() >= HandedOff::Committed {
        "committed"
    } else if under_way {
        "under_way"
    } else {
        "none"
    }
}

/// A random id for this process (the standard library's per-process random hash keys).
fn new_instance() -> String {
    use std::hash::{BuildHasher, Hasher};
    let mut h = std::hash::RandomState::new().build_hasher();
    h.write_u32(std::process::id());
    format!("{:016x}", h.finish())
}

/// Clears the handoff flag when dropped.
pub(crate) struct HandoffUnderWay(Arc<AtomicBool>);

impl Drop for HandoffUnderWay {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// How long shutdown waits for released tarpit holds to answer.
const TARPIT_RELEASE_WAIT: Duration = Duration::from_secs(1);

/// How long a drain waits for the connections it cut to be gone.
const CUT_WAIT: Duration = Duration::from_secs(1);

/// Why a reload is refused once a drain began.
const DRAINING: &str = "anvil is draining, which is one-way: a reload is refused (restart anvil \
                        to serve again)";

/// Reloads the config file given at startup and the certificate store.
#[derive(Clone)]
pub struct ReloadHandle {
    inner: Arc<Inner>,
}

impl ReloadHandle {
    /// The running snapshot built from `policy` (compiled from `loaded`); `resolver` is
    /// what the TLS listeners use, reloaded from the config's `[tls]`. Must run inside a
    /// tokio runtime (health checks start here). Fails when the x402 facilitator client
    /// cannot be built (for example an unreadable credentials file).
    pub fn new(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
    ) -> Result<ReloadHandle, String> {
        ReloadHandle::with_opened(loaded, policy, resolver, None, None)
    }

    /// Like `new`, with what `anvil run` opened before it confined the process.
    ///
    /// With `peers` (what `open` bound and read for `[peers]`) the peer links start here,
    /// over the shared tables. Without it a `shared` table still counts as one (wall-clock
    /// buckets, this process's origin) but is exchanged with no one.
    ///
    /// With `logs` those log files are written, and their writer threads start here;
    /// without, they are opened here. `logs` must have been opened from this same
    /// `loaded`: nothing here checks it, and with another config's files the lines would go
    /// where that config says until a reload.
    pub(crate) fn with_opened(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
        peers: Option<crate::server::PeersOpened>,
        logs: Option<OpenedLogs>,
    ) -> Result<ReloadHandle, String> {
        let handlers = HandlerSetup::default();
        ReloadHandle::build(
            loaded,
            policy,
            resolver,
            None,
            None,
            handlers,
            peers,
            logs.map_or(Logs::Open, Logs::Opened),
        )
    }

    /// Like `new`, but the lines of `site` go to `out` over a queue of `lines` lines, and
    /// no log file is opened (tests of an output that takes nothing).
    #[doc(hidden)]
    pub fn with_site_log_over(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
        site: &str,
        out: Box<dyn Write + Send>,
        lines: usize,
    ) -> Result<ReloadHandle, String> {
        let handlers = HandlerSetup::default();
        let logs = Logs::Running(SiteLogs::over(site, out, lines));
        ReloadHandle::build(loaded, policy, resolver, None, None, handlers, None, logs)
    }

    /// Like `new`, but the x402 facilitator trusts only `roots`, at startup and on every
    /// reload (tests use a throwaway CA).
    #[doc(hidden)]
    pub fn with_facilitator_roots(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
        roots: RootCertStore,
    ) -> Result<ReloadHandle, String> {
        let handlers = HandlerSetup::default();
        ReloadHandle::build(
            loaded,
            policy,
            resolver,
            Some(roots),
            None,
            handlers,
            None,
            Logs::Open,
        )
    }

    /// Like `new`, but hosts with `dns_ttl` are looked up through `dns`, at startup and
    /// on every reload (tests use a fake).
    #[doc(hidden)]
    pub fn with_dns_resolver(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
        dns: Arc<dyn Resolve>,
    ) -> Result<ReloadHandle, String> {
        let handlers = HandlerSetup::default();
        ReloadHandle::build(
            loaded,
            policy,
            resolver,
            None,
            Some(dns),
            handlers,
            None,
            Logs::Open,
        )
    }

    /// Like `new`, but with `handlers` in place of the built-in ones, their cap and time
    /// limit (tests register their own), and `facilitator_roots` when set.
    #[doc(hidden)]
    pub fn with_handlers(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
        facilitator_roots: Option<RootCertStore>,
        handlers: HandlerSetup,
    ) -> Result<ReloadHandle, String> {
        ReloadHandle::build(
            loaded,
            policy,
            resolver,
            facilitator_roots,
            None,
            handlers,
            None,
            Logs::Open,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn build(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
        facilitator_roots: Option<RootCertStore>,
        dns: Option<Arc<dyn Resolve>>,
        handlers: HandlerSetup,
        peers: Option<crate::server::PeersOpened>,
        logs: Logs,
    ) -> Result<ReloadHandle, String> {
        // Before anything is started: a log file that cannot be opened safely stops the
        // start, and the error names it.
        let logs = match logs {
            Logs::Open => {
                let opened = OpenedLogs::open(&loaded.config).map_err(|e| e.to_string())?;
                for warning in opened.warnings() {
                    tracing::warn!("access log directory: {warning}");
                }
                Logs::Opened(opened)
            }
            given => given,
        };
        let registry = (handlers.build)(&loaded.config).map_err(|e| format!("handlers: {e}"))?;
        // A policy compiled against other names must not start: its requests would fail.
        if let Some(name) = policy
            .handler_names()
            .iter()
            .find(|n| registry.get(n).is_none())
        {
            return Err(format!(
                "the policy uses handler {name:?}, which is not registered"
            ));
        }
        let limits = policy.limits().clone();
        let max_tarpit = limits.max_tarpit;
        let seed = crate::stick::Seed {
            process: Arc::new(anvil_stick::SystemClock::new()),
            // Taken once per process, by `open` when it set up `[peers]`.
            incarnation: peers.as_ref().map_or_else(unix_ms, |p| p.incarnation),
        };
        let tables = crate::stick::build(policy.stick_tables(), &seed);
        let shared = crate::stick::shared(policy.stick_tables(), &tables);
        let payments = PaymentState::new();
        let runtime = Runtime::unpublished(
            policy,
            registry,
            None,
            dns,
            facilitator_roots.as_ref(),
            &payments,
        )?
        .publish(tables);
        let certs = loaded
            .config
            .cert_store()
            .map(|(dir, default)| (dir, default.map(str::to_owned)));
        // The steps that can fail come first, the log writers' threads next and the peer
        // links last: nothing after the threads start or `Mesh::start` fails, so neither
        // is ever dropped by an error in this function.
        let peers_files = peers.as_ref().map(|p| p.files.clone());
        let mesh = match (peers, &loaded.config.peers) {
            (Some(opened), Some(p)) => {
                // `open` bound the address; what can fail here is listening on it.
                let listen = |e: io::Error| peers_listen_error(&p.bind, &e);
                // Listening starts here and not in `open`: see `listen_peers`.
                let listener = crate::server::listen_peers(opened.socket)
                    .and_then(tokio::net::TcpListener::from_std)
                    .map_err(listen)?;
                let addr = listener.local_addr().map_err(listen)?;
                let config = anvil_peers::MeshConfig::new(
                    p.name.clone(),
                    opened.incarnation,
                    opened.tls,
                    peer_nodes(p),
                    shared,
                );
                Some((listener, config, addr))
            }
            _ => None,
        };
        // With no log file this starts no thread.
        let site_logs = match logs {
            Logs::Running(running) => running,
            Logs::Opened(opened) => SiteLogs::start(opened).map_err(|e| e.to_string())?,
            Logs::Open => unreachable!("opened above"),
        };
        let (mesh, peers_addr) = match mesh {
            Some((listener, config, addr)) => {
                (Some(anvil_peers::Mesh::start(listener, config)), Some(addr))
            }
            None => (None, None),
        };
        Ok(ReloadHandle {
            inner: Arc::new(Inner {
                path: loaded.config_path.clone(),
                listeners: Mutex::new(listener_keys(&loaded.config.listeners)),
                loaded: Mutex::new(Arc::new(loaded.clone())),
                supervisor: Mutex::new(Weak::new()),
                wiring: OnceLock::new(),
                last: Mutex::new(None),
                limits,
                acme_config: loaded.config.acme.clone(),
                admin: admin_settings(&loaded.config),
                acme: OnceLock::new(),
                certs: Mutex::new(certs),
                runtime: Arc::new(ArcSwap::from_pointee(runtime)),
                tarpit: Arc::new(crate::tarpit::Tarpit::new(max_tarpit)),
                handler_build: handlers.build,
                handler_runner: Arc::new(Runner::new(handlers.max_in_flight, handlers.time_limit)),
                drain: Drain::new(),
                seed,
                peers: loaded.config.peers.as_ref().map(peers_fixed),
                peers_files,
                mesh: Mutex::new(mesh),
                peers_addr,
                resolver,
                facilitator_roots,
                payments,
                lock: tokio::sync::Mutex::new(()),
                handoff: Arc::new(AtomicBool::new(false)),
                handed_off: watch::channel(HandedOff::No).0,
                instance: new_instance(),
                sandbox: loaded.config.global.sandbox.clone(),
                guard: OnceLock::new(),
                capacity: Arc::new(ArcSwap::from_pointee(Capacity::unchecked())),
                site_logs,
            }),
        })
    }

    /// Every site log file of this process: which site writes where, and the writers.
    pub(crate) fn site_logs(&self) -> Arc<SiteLogs> {
        self.inner.site_logs.clone()
    }

    /// Site log writer threads that have not ended.
    #[doc(hidden)]
    pub fn site_log_writers_for_tests(&self) -> usize {
        self.inner.site_logs.writers_running()
    }

    /// Waits until every line queued for a site log file so far was written or failed.
    #[doc(hidden)]
    pub fn flush_site_logs_for_tests(&self) {
        self.inner.site_logs.flush_for_tests();
    }

    /// Lines of the log file of `site` that are queued or with its writer: accepted, and
    /// neither written nor failed yet. `None` when the site has no file.
    #[doc(hidden)]
    pub fn site_log_held_for_tests(&self, site: &str) -> Option<u64> {
        self.inner.site_logs.held_of(site).map(|n| n as u64)
    }

    /// (dropped, write_failed) of the log file of `site`; `None` when it has none.
    #[doc(hidden)]
    pub fn site_log_counters_for_tests(&self, site: &str) -> Option<(u64, u64)> {
        self.inner.site_logs.counters_of(site)
    }

    /// The live admission check in force.
    pub fn capacity(&self) -> Arc<Capacity> {
        self.inner.capacity.load_full()
    }

    /// Replaces the live admission check; the next accept uses it. `anvil run` installs
    /// the host's before serving; a new handle starts with `Capacity::unchecked()`.
    pub fn set_capacity(&self, capacity: Arc<Capacity>) {
        self.inner.capacity.store(capacity);
    }

    /// Every upstream's live limit state, by name. Read only; for tests.
    #[doc(hidden)]
    pub fn upstream_limiters(&self) -> Vec<(String, anvil_proxy::LimiterReport)> {
        self.inner
            .runtime
            .load()
            .upstreams
            .limiter_report()
            .map(|(name, report, _)| (name.to_owned(), report))
            .collect()
    }

    /// The slot the accept loops read the admission check from.
    pub(crate) fn capacity_slot(&self) -> Arc<ArcSwap<Capacity>> {
        self.inner.capacity.clone()
    }

    pub(crate) fn runtime(&self) -> Arc<ArcSwap<Runtime>> {
        self.inner.runtime.clone()
    }

    /// Waits (up to `bound`) for the first lookup of every host with `dns_ttl`.
    pub(crate) async fn dns_ready(&self, bound: Duration) {
        let upstreams = self.inner.runtime.load().upstreams.clone();
        upstreams.dns_ready(bound).await;
    }

    /// The address the peers listener is bound to, when there is one.
    pub(crate) fn peers_addr(&self) -> Option<SocketAddr> {
        self.inner.peers_addr
    }

    /// What `show-peers` reports: `None` without `[peers]`. Node names and numbers only.
    pub(crate) fn peers_report(&self) -> Option<PeersReport> {
        let (node, ..) = self.inner.peers.as_ref()?;
        let mesh = self.inner.mesh.lock().unwrap_or_else(|p| p.into_inner());
        Some(PeersReport {
            node: node.clone(),
            incarnation: self.inner.seed.incarnation,
            peers: mesh.as_ref().map(|m| m.status()).unwrap_or_default(),
        })
    }

    /// Ends the peer links and closes the peers listener. `run` calls it once the drain
    /// is over, so a draining process (an upgraded one too) keeps its links and its origin
    /// until it exits. Bounded: the mesh aborts what has not stopped after 5 seconds.
    pub(crate) async fn shutdown_peers(&self) {
        let mesh = self
            .inner
            .mesh
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .take();
        if let Some(mesh) = mesh {
            mesh.shutdown().await;
        }
    }

    pub(crate) fn tarpit(&self) -> Arc<crate::tarpit::Tarpit> {
        self.inner.tarpit.clone()
    }

    pub(crate) fn handler_runner(&self) -> Arc<Runner> {
        self.inner.handler_runner.clone()
    }

    pub(crate) fn drain(&self) -> Arc<Drain> {
        self.inner.drain.clone()
    }

    /// Drains the process, and returns once nothing is left or `cap` has passed. Every
    /// listening socket closes (new connects are refused), held tarpit requests answer,
    /// and each connection closes once its in-flight requests are answered (HTTP/1
    /// `Connection: close`, HTTP/2 GOAWAY; idle ones at once). What is left after `cap`
    /// is cut, waiting at most a second more. One-way: every later reload is refused. The
    /// process, the admin socket, ACME and the access log are left running. Safe to call
    /// again, or from several places at once: all see the same drain, and the earliest
    /// cap cuts it.
    pub async fn graceful_drain(&self, cap: Duration) {
        self.begin_drain();
        let drain = &self.inner.drain;
        let gone = async {
            self.listeners_closed().await;
            drain.all_gone().await;
        };
        if tokio::time::timeout(cap, gone).await.is_err() {
            let left = drain.connections();
            drain.cut();
            let _ = tokio::time::timeout(CUT_WAIT, drain.all_gone()).await;
            note(format!(
                "anvil: drain cap reached, closed the {left} connections left"
            ));
        }
        drain.end();
    }

    /// Ends a drain now (starting it if none has): every connection left is cut.
    pub fn cut_drain(&self) {
        self.begin_drain();
        self.inner.drain.cut();
    }

    /// The first step of a drain, without waiting for anything. True when this call
    /// started it.
    pub(crate) fn begin_drain(&self) -> bool {
        // A drain during a handoff may be followed by its commit: the new process then
        // accepts on these sockets, so nothing is closed for being idle.
        self.begin_drain_with(self.inner.handoff.load(Ordering::SeqCst))
    }

    /// `begin_drain`; `handed_off`: another process accepts on the sockets now, so a
    /// connection that has not sent its first request is answered too.
    fn begin_drain_with(&self, handed_off: bool) -> bool {
        let mut gate = self.inner.drain.gate();
        if gate.is_some() {
            return false;
        }
        let supervisor = self
            .inner
            .supervisor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .upgrade();
        let running = self.inner.runtime.load_full();
        *gate = Some(
            supervisor
                .map(|s| s.drain(&running, handed_off))
                .unwrap_or_default(),
        );
        self.inner.tarpit.release();
        true
    }

    /// The drain of a new process whose upgrade the old one did not commit: the old one
    /// still accepts on the same sockets.
    pub(crate) fn begin_handed_off_drain(&self) {
        self.begin_drain_with(true);
    }

    /// Marks a handoff as under way; refused when one already is, or once a drain began.
    /// It ends when the returned value is dropped.
    pub(crate) fn begin_handoff(&self) -> Result<HandoffUnderWay, &'static str> {
        if self.inner.drain.gate().is_some() {
            return Err("anvil is draining: its listeners are closed, nothing to hand over");
        }
        if self.inner.handoff.swap(true, Ordering::SeqCst) {
            return Err("another upgrade handoff is under way");
        }
        Ok(HandoffUnderWay(self.inner.handoff.clone()))
    }

    /// The reload lock: no reload commits while it is held.
    pub(crate) async fn reload_lock(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.inner.lock.lock().await
    }

    /// A duplicate of every listening socket, for a handoff. Refused once draining.
    pub(crate) fn handoff_sockets(&self) -> io::Result<Vec<crate::upgrade::Handed>> {
        let gate = self.inner.drain.gate();
        if gate.is_some() {
            return Err(io::Error::other(
                "anvil is draining: its listeners are closed, nothing to hand over",
            ));
        }
        let supervisor = self
            .inner
            .supervisor
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .upgrade();
        match supervisor {
            Some(s) => s.handoff_sockets(),
            None => Err(io::Error::other("no listener is being served")),
        }
    }

    /// The new process serves: this one stops accepting (its copies of the sockets close;
    /// the new process's stay open) and drains, and `run` exits once the drain is over.
    pub(crate) fn commit_handoff(&self) {
        if !self.begin_drain_with(true) {
            // A drain began before: what it left open gets the grace now.
            let supervisor = self
                .inner
                .supervisor
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .upgrade();
            if let Some(s) = supervisor {
                s.hand_off_drained();
            }
        }
        self.inner.handed_off.send_replace(HandedOff::Committed);
    }

    /// The old side of a committed handoff said all it had to: `run` may exit now.
    pub(crate) fn finish_handoff(&self) {
        self.inner.handed_off.send_replace(HandedOff::Finished);
    }

    /// `none`, `under_way` or `committed`: how a handoff of this process's sockets stands.
    /// `(upgrade, drain)` as one snapshot: the upgrade phase (`upgrade_phase`) is read
    /// before the drain phase, so `none` with `serving` is never seen for a handoff that
    /// committed.
    pub(crate) fn upgrade_snapshot(&self) -> (&'static str, &'static str) {
        let upgrade = upgrade_phase(&self.inner.handoff, &self.inner.handed_off);
        (upgrade, self.inner.drain.phase())
    }

    /// This process's instance id, reported in a handoff and by `show-config`.
    pub(crate) fn instance(&self) -> &str {
        &self.inner.instance
    }

    /// Completes once a handoff committed.
    pub(crate) async fn handed_off(&self) {
        let mut rx = self.inner.handed_off.subscribe();
        let _ = rx.wait_for(|h| *h >= HandedOff::Committed).await;
    }

    /// After a committed handoff, waits (up to `bound`) until its old side finished;
    /// returns at once when no handoff committed.
    pub(crate) async fn handoff_finished(&self, bound: Duration) {
        let mut rx = self.inner.handed_off.subscribe();
        let over = async {
            let _ = rx
                .wait_for(|h| matches!(h, HandedOff::No | HandedOff::Finished))
                .await;
        };
        let _ = tokio::time::timeout(bound, over).await;
    }

    /// Waits (bounded) until the sockets a drain closes are closed.
    pub(crate) async fn listeners_closed(&self) {
        let stopped = self.inner.drain.gate().clone();
        wait_closed(stopped.unwrap_or_default()).await;
    }

    /// Starts shutdown for the tarpit: every held request answers at once, and this waits
    /// at most a second for them to finish. `run` calls it first thing at shutdown.
    #[doc(hidden)]
    pub async fn shutdown_tarpits(&self) {
        self.inner.tarpit.release_all(TARPIT_RELEASE_WAIT).await;
    }

    /// Requests the tarpit holds now.
    #[doc(hidden)]
    pub fn tarpit_held_for_tests(&self) -> usize {
        self.inner.tarpit.held()
    }

    /// Entries held by live table `table` (none when it does not exist).
    #[doc(hidden)]
    pub fn stick_len_for_tests(&self, table: &str) -> Option<usize> {
        self.inner.runtime.load().tables.get(table).map(|t| t.len())
    }

    /// Live table `table` itself, held weakly: gone once no snapshot has it.
    #[doc(hidden)]
    pub fn stick_table_for_tests(&self, table: &str) -> Option<Weak<anvil_stick::Table>> {
        self.inner
            .runtime
            .load()
            .tables
            .get(table)
            .map(Arc::downgrade)
    }

    /// A counter of live table `table` for `key`, read without touching it.
    #[doc(hidden)]
    pub fn stick_read_for_tests(
        &self,
        table: &str,
        key: &anvil_stick::Key,
        counter: anvil_stick::Counter,
    ) -> u64 {
        let rt = self.inner.runtime.load();
        anvil_policy::Counters::read(
            &crate::stick::View {
                tables: &rt.tables,
                conn: None,
            },
            table,
            key,
            counter,
        )
    }

    /// `Policy::explain` over the running config with the server's read-only view of its
    /// snapshot's live tables (no connection).
    #[doc(hidden)]
    pub fn explain_for_tests(
        &self,
        listener: &str,
        facts: &anvil_policy::RequestFacts<'_>,
    ) -> (anvil_policy::Decision, Vec<String>) {
        let rt = self.inner.runtime.load_full();
        let view = crate::stick::View {
            tables: &rt.tables,
            conn: None,
        };
        rt.policy.explain(listener, facts, &view)
    }

    /// The config file given at startup.
    pub(crate) fn config_path(&self) -> &Path {
        &self.inner.path
    }

    /// The live certificates as `(directory name, expiry)`: those the TLS listeners serve
    /// or, with `[acme]` and no TLS listener, those the managed store holds.
    pub(crate) fn certificates(&self) -> Vec<(String, std::time::SystemTime)> {
        match (&self.inner.resolver, &self.inner.acme_config) {
            (Some(resolver), _) => resolver.loaded(),
            (None, Some(acme)) => anvil_acme::store::read_metas(&acme.store)
                .into_iter()
                .map(|(dir, meta)| (dir, meta.not_after.into()))
                .collect(),
            (None, None) => Vec::new(),
        }
    }

    /// What the ACME scheduler is doing per certificate directory.
    pub(crate) fn acme_activity(&self) -> BTreeMap<String, anvil_acme::scheduler::Activity> {
        let acme = self.inner.acme.get();
        acme.map(|a| a.activity()).unwrap_or_default()
    }

    /// `renew-cert`: an attempt on certificate `name` (a store directory of the ACME plan)
    /// outside its schedule, still within the order limits and backoff.
    pub(crate) fn renew(&self, name: &str) -> Result<(), &'static str> {
        match self.inner.acme.get() {
            None => Err("there is no [acme] section, so no certificate to renew"),
            Some(acme) => acme.renew(name),
        }
    }

    /// `reload-map`: reads the file of one map or list again and swaps only it in, under
    /// the reload lock. Every other part of the running config, the other files' data as
    /// last read included, is compiled again unchanged; stick tables, upstream health and
    /// connection pools and the facilitator client carry over. A file that does not load or
    /// compile keeps the running data and returns why. Returns the new entry count and the
    /// warnings (each `warning: ...`, also logged). Runs in its own task, like `reload`.
    pub(crate) async fn reload_map(
        &self,
        kind: DataKind,
        name: String,
    ) -> Result<(usize, Vec<String>), MapError> {
        let me = self.clone();
        tokio::spawn(async move { me.reload_map_now(kind, name).await })
            .await
            .unwrap_or_else(|e| Err(MapError::Failed(vec![format!("reload-map failed: {e}")])))
    }

    async fn reload_map_now(
        &self,
        kind: DataKind,
        name: String,
    ) -> Result<(usize, Vec<String>), MapError> {
        let _one = self.inner.lock.lock().await;
        let loaded = self
            .inner
            .loaded
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        // The running handlers stay, so the policy is compiled against their names.
        let handlers = self.inner.runtime.load().handlers.names();
        let guard = self.inner.guard.get().cloned();
        let (next, policy, entries) = tokio::task::spawn_blocking(move || {
            let text = |d: Vec<anvil_config::Diagnostic>| {
                MapError::Failed(d.iter().map(ToString::to_string).collect())
            };
            let files = match kind {
                DataKind::Map => &loaded.data.maps,
                DataKind::List => &loaded.data.lists,
            };
            let path = files.get(&name).ok_or(MapError::Unknown)?.path.clone();
            // Checked again each time: a link may now lead outside the sandbox.
            let what = match kind {
                DataKind::Map => format!("map {name:?} file"),
                DataKind::List => format!("list {name:?} file"),
            };
            if let Some(why) = guard.as_ref().and_then(|g| g.check_read(&what, &path)) {
                return Err(MapError::Failed(vec![why]));
            }
            let file = match kind {
                DataKind::Map => anvil_config::read_map_file(&path),
                DataKind::List => anvil_config::read_list_file(&path),
            }
            .map_err(text)?;
            let mut next = LoadedConfig::clone(&loaded);
            let files = match kind {
                DataKind::Map => &mut next.data.maps,
                DataKind::List => &mut next.data.lists,
            };
            files.insert(name.clone(), file);
            let policy = Policy::compile_with_handlers(&next, &handlers).map_err(text)?;
            let compiled = match kind {
                DataKind::Map => policy.map_files(),
                DataKind::List => policy.list_files(),
            };
            let entries = compiled
                .iter()
                .find(|f| f.name == name)
                .map_or(0, |f| f.entries);
            Ok((next, policy, entries))
        })
        .await
        .map_err(|e| MapError::Failed(vec![format!("reload-map failed: {e}")]))??;
        // A list file can widen a `[trusted_proxies]` list: the same warnings as `reload`.
        let mut diagnostics = Vec::new();
        let warnings = policy.trusted_proxy_warnings();
        diagnostics.extend(warnings.iter().map(|w| format!("warning: {w}")));
        // Aside: this is an async worker holding the reload lock.
        warn_aside(warnings);
        // Nothing fallible from here. The config is the running one, so the stick tables
        // (kept by identity) and the upstreams stay as they are.
        let old = self.inner.runtime.load_full();
        let runtime = Runtime {
            policy,
            tables: old.tables.clone(),
            handlers: old.handlers.clone(),
            upstreams: old.upstreams.clone(),
            body_gap: old.body_gap.clone(),
            facilitator: old.facilitator.clone(),
            replay: old.replay.clone(),
            challenge_keys: old.challenge_keys.clone(),
            loaded_at: time::OffsetDateTime::now_utc(),
        };
        // Maps and lists feed the certificate names.
        if let Some(acme) = self.inner.acme.get() {
            acme.set_plan(acme_plan(&runtime.policy));
        }
        self.inner.runtime.store(Arc::new(runtime));
        *self.inner.loaded.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(next);
        Ok((entries, diagnostics))
    }

    pub(crate) fn limits(&self) -> &Limits {
        &self.inner.limits
    }

    /// Feed `control` the plan and the DNS-01 solver on every successful reload.
    pub(crate) fn attach_acme(&self, control: Arc<AcmeControl>) {
        let _ = self.inner.acme.set(control);
    }

    /// Stop the ACME scheduler, if any, before the runtime shuts down: orders in flight are
    /// cancelled and the DNS-01 records they published removed (waits up to 10 seconds).
    pub(crate) async fn shutdown_acme(&self) {
        if let Some(acme) = self.inner.acme.get() {
            acme.shutdown().await;
        }
    }

    /// `certs_written` for the scheduler's `on_issued`. Holds the handle weakly, so the
    /// scheduler (owned through the handle) does not keep it alive.
    pub(crate) fn on_issued(&self) -> anvil_acme::scheduler::OnIssued {
        let weak = Arc::downgrade(&self.inner);
        Box::new(move |dir: &str| {
            if let Some(inner) = weak.upgrade() {
                ReloadHandle { inner }.certs_written(dir);
            }
        })
    }

    /// The ACME scheduler wrote certificate directory `dir`: reload the live certificates.
    /// When the store does not load, or `dir` itself does not, the running certificates
    /// stay and the reason goes to stderr. Another directory that fails keeps the
    /// certificate loaded from it before (logged at error level). Blocks (call it off the
    /// async workers); runs under the reload lock.
    #[doc(hidden)]
    pub fn certs_written(&self, dir: &str) {
        self.swap_certs(Some(dir));
    }

    /// Loads the whole certificate store again and swaps it in, for what another process
    /// wrote since it was loaded (the old process's ACME, after a binary upgrade). When it
    /// does not load, the running certificates stay and the reason goes to stderr. Blocks
    /// (call it off the async workers); runs under the reload lock.
    pub(crate) fn reload_certs(&self) {
        self.swap_certs(None);
    }

    /// `certs_written(dir)` with `written`, else `reload_certs`.
    fn swap_certs(&self, written: Option<&str>) {
        let _one = self.inner.lock.blocking_lock();
        let Some(resolver) = &self.inner.resolver else {
            return;
        };
        let source = self
            .inner
            .certs
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone();
        let Some((path, default)) = source else {
            return;
        };
        let planned = self
            .inner
            .acme
            .get()
            .map(|a| a.planned_dirs())
            .unwrap_or_default();
        let what = match written {
            Some(dir) => format!("certificate {dir} written but not loaded"),
            None => "certificate store not loaded again".to_string(),
        };
        if let Some(guard) = self.inner.guard.get() {
            // The store, and what was written in it (a link may lead outside the sandbox).
            let refused = guard
                .check_cert_dir("certificate store", &path)
                .or_else(|| {
                    written.and_then(|d| guard.check_cert_dir("certificate", &path.join(d)))
                });
            if let Some(why) = refused {
                eprintln!("anvil: {what}, keeping the running certificates: {why}");
                return;
            }
        }
        match load_certs(&path, default.as_deref(), &planned, &resolver.entries()) {
            Err(e) => eprintln!("anvil: {what}, keeping the running certificates: {e}"),
            Ok((store, skipped)) => {
                if let Some(dir) = written
                    && let Some(e) = skipped
                        .iter()
                        .find(|e| e.dir.file_name().is_some_and(|n| n == dir))
                {
                    eprintln!(
                        "anvil: certificate {dir} written but not loaded, keeping the running certificates: {}",
                        e.reason
                    );
                    return;
                }
                report_cert_errors(&skipped);
                resolver.swap(store);
            }
        }
    }

    /// Loads and compiles the config file, loads the certificate store and, with
    /// `[acme.dns]`, reads the DNS provider credentials again, then binds every listener
    /// address the config adds. Any error (a credentials file other users can read, an
    /// address that cannot be bound) keeps the running config, certificates, providers and
    /// listeners, all of them, and returns every error; a change to `[global.limits]`,
    /// `[global] admin_socket` or `admin_group`, or `[acme]` is refused (they take a
    /// restart), and so is a first TLS listener when anvil started without one. Only once
    /// nothing failed is it all committed: the new snapshot, the new listeners accepting
    /// and the removed ones closed (their connections finish on their own). Returns once
    /// the removed listening sockets are closed. A certificate directory other than the
    /// default that fails to load keeps the certificate loaded from it before (a new one,
    /// or one holding neither key nor chain, is left out); each is logged at error level
    /// and listed in the outcome. Refused once a drain began. Runs in its own task: a
    /// caller that goes away (an admin client that disconnects) does not stop it part way.
    /// One reload at a time.
    pub async fn reload(&self) -> Result<ReloadOutcome, Vec<String>> {
        let me = self.clone();
        tokio::spawn(async move { me.reload_now().await })
            .await
            .unwrap_or_else(|e| Err(vec![format!("reload task failed: {e}")]))
    }

    async fn reload_now(&self) -> Result<ReloadOutcome, Vec<String>> {
        let _one = self.inner.lock.lock().await;
        let refused = || vec![DRAINING.to_string()];
        if self.inner.drain.gate().is_some() {
            return Err(refused());
        }
        let inner = self.inner.clone();
        // Off the async workers: file reads, compiling, and the upstream and facilitator
        // clients' trust roots. The new runtime (and its health checks) exists only once
        // nothing failed.
        let (next, runtime) = tokio::task::spawn_blocking(move || {
            let (next, policy, handlers) = inner.prepare()?;
            // The running one cannot change meanwhile: this holds the reload lock.
            let running = inner.runtime.load_full();
            let runtime = Runtime::unpublished(
                policy,
                handlers,
                Some(&running.upstreams),
                None,
                inner.facilitator_roots.as_ref(),
                &inner.payments,
            )
            .map_err(|e| vec![e])?;
            Ok::<_, Vec<String>>((next, runtime))
        })
        .await
        .map_err(|e| vec![format!("reload task failed: {e}")])??;
        // New hosts get their first lookup before the commit; one that fails does not fail
        // the reload.
        runtime.0.upstreams.dns_ready(DNS_STARTUP_WAIT).await;
        let Next {
            loaded,
            store,
            source,
            dns,
            listeners,
            peer_nodes,
            diagnostics,
            logs,
        } = next;
        let (outcome, closed) = {
            let changes = listener_changes(&self.listener_keys(), &listeners);
            // Every new address is bound before anything is committed, and there is no await
            // from here to the end of the commit, so nothing stops it half way. The drain's
            // gate is held throughout: a drain starts before this (refused here) or after.
            let gate = self.inner.drain.gate();
            if gate.is_some() {
                return Err(refused());
            }
            let supervisor = self
                .inner
                .supervisor
                .lock()
                .unwrap_or_else(|p| p.into_inner())
                .upgrade();
            let mut staged = match &supervisor {
                Some(s) => Some(s.stage(&changes)?),
                None if changes.is_empty() => None,
                None => {
                    return Err(vec![
                        "listeners changed, but no listener is being served to change".to_string(),
                    ]);
                }
            };
            // Nothing fallible is left. The retired listeners first: they stop accepting, and
            // their connections keep the running snapshot for what they still serve, so no
            // request on them is ever evaluated without its listener.
            let old_runtime = self.inner.runtime.load_full();
            if let (Some(s), Some(staged)) = (&supervisor, staged.as_mut()) {
                s.retire(staged, &old_runtime);
            }
            if let (Some(resolver), Some(store)) = (&self.inner.resolver, store) {
                resolver.swap(store);
            }
            *self.inner.certs.lock().unwrap_or_else(|p| p.into_inner()) = source;
            if let Some(acme) = self.inner.acme.get() {
                acme.set_plan(acme_plan(&runtime.0.policy));
                acme.set_dns(dns);
            }
            // Here, where nothing can fail any more: it gives a kept table its new
            // `expire`. The new config and its tables are then stored as one.
            let tables = crate::stick::rebuild(
                &old_runtime.tables,
                old_runtime.policy.stick_tables(),
                runtime.0.policy.stick_tables(),
                &self.inner.seed,
            );
            let shared = crate::stick::shared(runtime.0.policy.stick_tables(), &tables);
            let runtime = runtime.publish(tables);
            // The log files before the new config is stored: a new site's first line then
            // finds its file.
            self.inner.site_logs.commit(logs);
            runtime.upstreams.commit_dns();
            self.inner.runtime.store(Arc::new(runtime));
            // The peer links follow, here in the commit and never before it: a reload that
            // failed has not touched them. They get the tables just published with the
            // policy. Tables that did not change are the same `Arc`s as before, so the
            // links stay up unless a shared table was added, removed or replaced.
            if let Some(mesh) = &*self.inner.mesh.lock().unwrap_or_else(|p| p.into_inner()) {
                mesh.reconfigure(peer_nodes, shared);
            }
            *self.inner.loaded.lock().unwrap_or_else(|p| p.into_inner()) = Arc::new(loaded);
            *self
                .inner
                .listeners
                .lock()
                .unwrap_or_else(|p| p.into_inner()) = listeners;
            let closed = match (&supervisor, staged) {
                (Some(s), Some(staged)) => Some(s.commit(staged)),
                _ => None,
            };
            let outcome = ReloadOutcome {
                diagnostics,
                listener_changes: changes,
            };
            *self.inner.last.lock().unwrap_or_else(|p| p.into_inner()) = Some(outcome.clone());
            (outcome, closed)
        };
        // Committed. This only holds the answer (and the lock, so the next reload can bind
        // these addresses again) until the removed sockets are closed.
        if let Some(closed) = closed {
            closed.await;
        }
        Ok(outcome)
    }

    /// The outcome of the last successful reload.
    #[doc(hidden)]
    pub fn last_reload_for_tests(&self) -> Option<ReloadOutcome> {
        self.inner
            .last
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The listener addresses being served, as `(name, bind as written, tls)`.
    pub(crate) fn listener_keys(&self) -> Vec<ListenerKey> {
        self.inner
            .listeners
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .clone()
    }

    /// The accept loops `serve` runs, for reloads to add and remove listeners on.
    pub(crate) fn attach_listeners(&self, supervisor: &Arc<ListenerSupervisor>) {
        let mut gate = self.inner.drain.gate();
        if let Some(stopped) = gate.as_mut() {
            // A drain began before `serve` ran: nothing is accepted.
            stopped.extend(supervisor.drain(&self.inner.runtime.load_full(), false));
        }
        *self
            .inner
            .supervisor
            .lock()
            .unwrap_or_else(|p| p.into_inner()) = Arc::downgrade(supervisor);
    }

    /// What `prepare` gave the listeners, kept for the listeners a reload adds.
    pub(crate) fn set_wiring(&self, wiring: Wiring) {
        let _ = self.inner.wiring.set(wiring);
    }

    pub(crate) fn wiring(&self) -> Option<Wiring> {
        self.inner.wiring.get().cloned()
    }

    /// From now on, a reload, `reload-map` or certificate load that needs a path or port
    /// outside `guard` is refused.
    pub(crate) fn set_guard(&self, guard: crate::sandbox::Guard) {
        let _ = self.inner.guard.set(guard);
    }
}

/// Everything a reload loaded and checked besides the policy, before any of it is
/// committed.
struct Next {
    loaded: LoadedConfig,
    /// The certificate store, when a TLS listener needs it, and where it loads from.
    store: Option<CertStore>,
    source: Option<(PathBuf, Option<String>)>,
    dns: Dns,
    listeners: Vec<ListenerKey>,
    /// `[peers.nodes]`, for the peer links.
    peer_nodes: BTreeMap<String, SocketAddr>,
    /// Warnings, already written to stderr.
    diagnostics: Vec<String>,
    /// The sites' log files, the new ones already open; dropped, their writers end.
    logs: LogPlan,
}

impl Inner {
    /// The certificates `resolver` serves, when they were loaded from `dir` (the store the
    /// running config names); empty for another directory, whose names are not these.
    fn served_from(
        &self,
        dir: &Path,
        resolver: &anvil_tls::SniResolver,
    ) -> Vec<Arc<anvil_tls::CertEntry>> {
        let running = self.certs.lock().unwrap_or_else(|p| p.into_inner());
        match &*running {
            Some((path, _)) if path == dir => resolver.entries(),
            _ => Vec::new(),
        }
    }

    /// Every fallible step of a reload, collecting all errors.
    fn prepare(&self) -> Result<(Next, Policy, HandlerRegistry), Vec<String>> {
        let text = |d: Vec<anvil_config::Diagnostic>| -> Vec<String> {
            d.iter().map(ToString::to_string).collect()
        };
        // Before any file the new config names is read: one outside the sandbox could not
        // be, and the error would not say why.
        if let Some(guard) = self.guard.get() {
            let refused = guard.check_config_file(&self.path);
            if !refused.is_empty() {
                return Err(refused);
            }
        }
        // Logged whether or not the reload applies: a skipped conf.d is often why it fails.
        let skipped_confd = anvil_config::confd::skipped_confd_warning(&self.path);
        // Aside, as every warning here: the reload lock is held.
        warn_aside(skipped_confd.iter().cloned().collect());
        let loaded = anvil_config::load(&self.path).map_err(text)?;
        let mut errors = Vec::new();
        let mut diagnostics: Vec<String> = skipped_confd
            .into_iter()
            .map(|w| format!("warning: {w}"))
            .collect();
        if loaded.config.global.sandbox != self.sandbox {
            errors.push(
                "[global.sandbox] changed; a sandbox change takes a restart (or a binary \
                 upgrade)"
                    .to_string(),
            );
        }
        let listeners = listener_keys(&loaded.config.listeners);
        let has_tls = loaded.config.listeners.iter().any(|l| l.tls.is_some());
        if self.resolver.is_none() {
            // Never served in cleartext instead: refused.
            let running = self.listeners.lock().unwrap_or_else(|p| p.into_inner());
            let mut refused: Vec<&str> = listeners
                .iter()
                .filter(|k| k.2 && !running.contains(k))
                .map(|k| k.0.as_str())
                .collect();
            refused.dedup();
            for name in refused {
                errors.push(format!(
                    "listener {name:?}: anvil started without a TLS listener, so it has no \
                     certificates to serve; adding a TLS listener takes a restart"
                ));
            }
        }
        if loaded.config.global.limits != self.limits {
            errors.push("[global.limits] changed; a limits change takes a restart".to_string());
        }
        if admin_settings(&loaded.config) != self.admin {
            errors.push(
                "[global] admin_socket or admin_group changed; an admin socket change takes a \
                 restart"
                    .to_string(),
            );
        }
        if loaded.config.acme != self.acme_config {
            errors.push("[acme] changed; an [acme] change takes a restart".to_string());
        }
        // The peers listener is bound, and the three files read, once, before the sandbox.
        let peers_change = match (&self.peers, loaded.config.peers.as_ref().map(peers_fixed)) {
            (None, None) => None,
            (Some(old), Some(new)) if *old == new => None,
            (Some(_), Some(_)) => Some("name, bind, cert, key or ca changed"),
            (None, Some(_)) => Some("was added"),
            (Some(_), None) => Some("was removed"),
        };
        if let Some(what) = peers_change {
            errors.push(format!(
                "[peers] {what}; a peers listener change takes a restart (or a binary upgrade)"
            ));
        }
        // The same paths with other files behind them (a renewed certificate): the reload
        // goes through and does not load them, so it must not look as if it had.
        let peers_files = match (&self.peers, &self.peers_files, peers_change) {
            (Some(fixed), Some(stamps), None) => peers_files_warning(fixed, stamps),
            _ => None,
        };
        let peer_nodes = loaded
            .config
            .peers
            .as_ref()
            .map(peer_nodes)
            .unwrap_or_default();
        // The same path, another directory: comparing paths (`SiteLogs::plan`) cannot see
        // it, and the files would go on into a directory nobody reads. This looks at the
        // path only, as the config load just did (it resolves the log directory), on this
        // blocking thread: it adds no place where a mount that hangs can hold a reload.
        // A config without a log file has no use for the directory held.
        if anvil_config::paths::log_files(&loaded.config).is_some()
            && let Err(e) = self.site_logs.dir_in_place()
        {
            errors.push(format!("{e}; the reload is refused"));
        }
        let source = loaded
            .config
            .cert_store()
            .map(|(dir, default)| (dir, default.map(str::to_owned)));
        // The provider credentials, read again (a rotated token takes effect on reload).
        let dns = match &loaded.config.acme {
            Some(a) => {
                match anvil_acme::dns::solver_from_settings(&crate::server::acme_settings(a)) {
                    Ok(d) => d.map(Arc::new),
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                }
            }
            None => None,
        };
        let compiled = compile_with(&loaded, &self.handler_build).map_err(text);
        // Loaded for the TLS listeners; with none left, the running store stays as it is.
        let store = match &self.resolver {
            Some(resolver) if has_tls => match loaded.config.cert_store() {
                None => {
                    errors.push("a tls listener needs a [tls] section".to_string());
                    None
                }
                Some((dir, default_cert)) => match load_certs(
                    &dir,
                    default_cert,
                    &compiled
                        .as_ref()
                        .map(|(p, _)| planned_dirs(p))
                        .unwrap_or_default(),
                    // What is served now, when it came from this same directory.
                    &self.served_from(&dir, resolver),
                ) {
                    Ok((store, skipped)) => {
                        diagnostics.extend(cert_diagnostics(&skipped));
                        // Aside, as every warning here: the reload lock is held.
                        if !skipped.is_empty() {
                            aside(move || report_cert_errors(&skipped));
                        }
                        Some(store)
                    }
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                },
            },
            _ => None,
        };
        let (policy, handlers) = match compiled {
            Ok(c) => c,
            Err(mut e) => {
                errors.append(&mut e);
                return Err(errors);
            }
        };
        let warnings: Vec<String> = policy
            .trusted_proxy_warnings()
            .into_iter()
            .chain(anvil_policy::peers_warnings(&loaded.config))
            .chain(peers_files)
            .chain(anvil_config::paths::static_root_warnings(
                &loaded.config,
                &loaded.config_path,
            ))
            .collect();
        diagnostics.extend(warnings.iter().map(|w| format!("warning: {w}")));
        warn_aside(warnings);
        if !errors.is_empty() {
            return Err(errors);
        }
        // Last, and only for a config with no other error, so that a reload that must
        // fail makes no file and waits for none. It waits (`REOPEN_WAIT` at most) for the
        // writers of the files the config adds to open them.
        let logs = self
            .site_logs
            .plan(&loaded.config, Instant::now() + REOPEN_WAIT)?;
        let next = Next {
            loaded,
            store,
            source,
            dns,
            listeners,
            peer_nodes,
            diagnostics,
            logs,
        };
        Ok((next, policy, handlers))
    }
}

/// Runs a reload each time `next` yields and writes the outcome to `out`: `anvil: reloaded`
/// and a line per listener address added or closed, or `anvil: reload failed, keeping the running config` and one line per error. Returns
/// when `next` yields `None`. `anvil run` feeds SIGHUP into it.
pub async fn reload_on<F, W>(handle: &ReloadHandle, mut next: F, out: &mut W)
where
    F: AsyncFnMut() -> Option<()>,
    W: Write,
{
    while next().await.is_some() {
        let lines: Vec<String> = match handle.reload().await {
            Ok(outcome) => std::iter::once("anvil: reloaded".to_string())
                .chain(outcome.change_lines())
                .collect(),
            Err(errors) => {
                std::iter::once("anvil: reload failed, keeping the running config".to_string())
                    .chain(errors.into_iter().map(|e| format!("anvil:   {e}")))
                    .collect()
            }
        };
        for line in lines {
            let _ = writeln!(out, "{line}");
        }
        let _ = out.flush();
    }
}

#[cfg(test)]
mod tests {

    /// N2. Regression that fails it: the upgrade phase reads the commit before the flag,
    /// so a commit and the flag's clearing between the two reads give `none` for a
    /// handoff that committed (and a new process would drain and exit too).
    #[test]
    fn a_commit_between_the_reads_is_never_none() {
        let flag = AtomicBool::new(true);
        let handed = watch::channel(HandedOff::No).0;
        let phase = upgrade_phase_with(&flag, &handed, || {
            handed.send_replace(HandedOff::Committed);
            flag.store(false, Ordering::SeqCst);
        });
        assert_eq!(phase, "committed");
        // And the ordinary readings.
        assert_eq!(upgrade_phase(&flag, &handed), "committed");
        let (flag, handed) = (AtomicBool::new(false), watch::channel(HandedOff::No).0);
        assert_eq!(upgrade_phase(&flag, &handed), "none");
        flag.store(true, Ordering::SeqCst);
        assert_eq!(upgrade_phase(&flag, &handed), "under_way");
    }
    use super::*;

    fn policy(src: &str) -> Policy {
        let config = anvil_config::parse_str(src, Path::new("t.toml")).unwrap();
        Policy::compile(&LoadedConfig {
            config,
            config_path: PathBuf::from("t.toml"),
            data: Default::default(),
        })
        .unwrap()
    }

    const ACME: &str = r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.a]
upstream = "up"
[acme]
email = "ops@example.com"
store = "/var/lib/anvil"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"
[[listeners.rules]]
match = { host = "example.com" }
then = [{ site = "a" }]
[[listeners.rules]]
match = { host = { suffix = "example.com" } }
then = [{ site = "a" }]
"#;

    /// Regression caught: the scheduler gets the certificates but not the routed names that
    /// cannot be issued, so it renews a stored `[example.com, *.example.com]` as
    /// `[example.com]`.
    #[test]
    fn acme_plan_carries_unissuable_names() {
        let (certs, unissuable) = acme_plan(&policy(ACME));
        assert_eq!(certs.len(), 1);
        assert_eq!(certs[0].names, ["example.com"]);
        assert_eq!(
            unissuable,
            [(
                "*.example.com".to_string(),
                "needs DNS-01: no [acme.dns] provider".to_string()
            )]
        );
    }

    /// Regression caught: a retired group's kept snapshot is released while a connection
    /// can still join it (its accept loop has not ended), so a connection accepted in that
    /// window is answered against a policy without its listener (404); or it is kept on
    /// once no member can send a request (tunnels alone are left).
    #[tokio::test]
    async fn a_retired_group_keeps_its_snapshot_while_a_request_can_still_come() {
        let src = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n\
                   [[listeners.rules]]\nthen = [{ respond = { status = 200 } }]\n";
        let rt = Runtime::unpublished(
            policy(src),
            HandlerRegistry::new(),
            None,
            None,
            None,
            &PaymentState::new(),
        );
        let rt = Arc::new(rt.unwrap().publish(TableMap::new()));
        let weak = Arc::downgrade(&rt);
        let group = crate::core::ConnGroup::new();
        let accepting = group.accepting();
        let mut tunnel = group.join();
        tunnel.tunnel();
        group.close_after_in_flight(Some(rt));
        // The accept loop has not stopped yet: what it accepts now still joins.
        let late = group.join();
        drop(accepting);
        assert!(weak.upgrade().is_some(), "released while a member can send");
        drop(late);
        assert!(weak.upgrade().is_none(), "kept with only a tunnel left");
        drop(tunnel);
    }

    /// Records every order and issues nothing.
    struct NoIssue(Mutex<Vec<Vec<String>>>);

    impl anvil_acme::scheduler::Issuer for NoIssue {
        fn account(&self) -> &str {
            "account.json"
        }
        fn has_staging(&self) -> bool {
            false
        }
        fn issue<'a>(
            &'a self,
            _ca: anvil_acme::scheduler::Ca,
            names: &'a [String],
            _challenge: anvil_acme::Challenge,
            _responder: &'a dyn anvil_acme::Challenges,
            _dns: Option<&'a anvil_acme::dns::DnsSolver>,
            _replaces: Option<&'a str>,
        ) -> anvil_acme::scheduler::BoxFuture<
            'a,
            Result<anvil_acme::Issued, anvil_acme::scheduler::OrderError>,
        > {
            self.0.lock().unwrap().push(names.to_vec());
            Box::pin(async { Err(anvil_acme::AcmeError::OrderInvalid.into()) })
        }
        fn renewal_info<'a>(
            &'a self,
            _chain_pem: &'a str,
        ) -> anvil_acme::scheduler::BoxFuture<
            'a,
            Result<anvil_acme::RenewalWindow, anvil_acme::AcmeError>,
        > {
            Box::pin(async { Err(anvil_acme::AcmeError::OrderInvalid) })
        }
    }

    struct NoChallenges;

    impl anvil_acme::Challenges for NoChallenges {
        fn http01_put(&self, _: &str, _: &str) -> bool {
            true
        }
        fn tls_alpn01_put(&self, _: &str, _: [u8; 32]) -> bool {
            true
        }
        fn remove_http01(&self, _: &str) {}
        fn remove_tls_alpn01(&self, _: &str, _: &[u8; 32]) {}
    }

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// Writes a due, managed certificate for `names` into `store`'s directory `dir`.
    fn seed(store: &anvil_acme::store::ManagedStore, dir: &str, names: &[&str]) {
        let now = time::OffsetDateTime::now_utc();
        let (nb, na) = (
            now - time::Duration::days(61),
            now + time::Duration::days(29),
        );
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let mut params = rcgen::CertificateParams::new(names.clone()).unwrap();
        params.not_before = nb;
        params.not_after = na;
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let meta = anvil_acme::store::Meta {
            names,
            issuer: "seed".into(),
            not_before: nb,
            not_after: na,
            ari_window: None,
            ari_explanation_url: None,
            challenge: anvil_acme::Challenge::Http01,
            account: String::new(),
            last_error: None,
            failures: 0,
            next_attempt: None,
            renewal: false,
        };
        store
            .write_cert(
                dir,
                &cert.pem(),
                &zeroize::Zeroizing::new(key.serialize_pem()),
                &meta,
            )
            .unwrap();
    }

    /// Regression caught: with `[acme.dns]` set, the plan stops reporting names two or more
    /// labels under a suffix as routed but unissuable, so an imported lineage
    /// `[*.example.com, x.y.example.com]` (route `suffix = ".example.com"`) is renewed as
    /// `[*.example.com]` at its renewal point and `x.y.example.com` silently loses its
    /// certificate. Also: a lineage whose deep name a nested suffix's wildcard covers
    /// (`*.y.example.org`) is renewed, not stuck.
    #[tokio::test]
    async fn deep_suffix_name_not_dropped_with_provider() {
        let rule = |suffix: &str| {
            format!(
                "[[listeners.rules]]\nmatch = {{ host = {{ suffix = \"{suffix}\" }} }}\n\
                 then = [{{ site = \"a\" }}]\n"
            )
        };
        let src = format!(
            "[upstreams.up]\nservers = [\"10.0.0.1:80\"]\n[sites.a]\nupstream = \"up\"\n\
             [acme]\nemail = \"ops@example.com\"\nstore = \"/var/lib/anvil\"\n\
             [acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = \"/etc/anvil/cf\"\n\
             [[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\ntls = \"auto\"\n{}{}{}",
            rule(".example.com"),
            rule(".example.org"),
            rule(".y.example.org"),
        );
        let (certs, unissuable) = acme_plan(&policy(&src));
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        let store = anvil_acme::store::ManagedStore::open(&root).unwrap();
        seed(&store, "example.com", &["*.example.com", "x.y.example.com"]);
        seed(&store, "nested", &["*.y.example.org", "x.y.example.org"]);
        let config = anvil_config::parse_str(&src, Path::new("t.toml")).unwrap();
        let mut settings = crate::server::acme_settings(config.acme.as_ref().unwrap());
        settings.store = root;
        let issuer = Arc::new(NoIssue(Mutex::new(Vec::new())));
        let log = Lines::default();
        let sched = anvil_acme::scheduler::Scheduler::new(
            settings,
            store,
            issuer.clone(),
            Arc::new(NoChallenges),
            Box::new(|_: &str| {}),
            Arc::new(anvil_acme::scheduler::SystemClock),
            Box::new(log.clone()),
            None,
            Vec::new(),
        );
        sched.set_routes(certs, unissuable);
        sched.run_once().await;

        // No solver here, so a DNS-01 attempt fails before any order; its line still
        // names what would be ordered.
        assert!(issuer.0.lock().unwrap().is_empty());
        let text = String::from_utf8(log.0.lock().unwrap().clone()).unwrap();
        let lines: Vec<serde_json::Value> = text
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect();
        let orders = |cert: &str| -> Vec<&serde_json::Value> {
            lines
                .iter()
                .filter(|l| l["event"] == "acme_order" && l["cert"] == cert)
                .collect()
        };
        assert!(orders("example.com").is_empty(), "narrowed: {text}");
        let nested = orders("nested");
        assert_eq!(
            nested.len(),
            1,
            "the nested lineage was not renewed: {text}"
        );
        assert_eq!(nested[0]["names"], serde_json::json!(["*.y.example.org"]));
        let cannot: Vec<&serde_json::Value> = lines
            .iter()
            .filter(|l| l["event"] == "cannot_renew")
            .collect();
        assert_eq!(cannot.len(), 1, "{text}");
        assert_eq!(cannot[0]["cert"], "example.com");
        assert_eq!(
            cannot[0]["reason"],
            "x.y.example.com: two or more labels under a wildcard: no wildcard covers it"
        );
    }

    /// Regression caught: `reload-map` builds a whole new runtime, so upstream health state
    /// and connection pools (and the stick tables) restart from nothing; or a file that
    /// fails swaps anything in.
    #[tokio::test]
    async fn reload_map_keeps_upstreams_and_tables() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("anvil.toml");
        let map = tmp.path().join("hosts.map");
        std::fs::write(&map, "a.test s\n").unwrap();
        std::fs::write(
            &path,
            "[maps.hosts]\nfile = \"hosts.map\"\n[upstreams.up]\nservers = [\"127.0.0.1:9\"]\n\
             [sites.s]\nupstream = \"up\"\n[stick_tables.t]\nkey = \"src_ip\"\nsize = 10\n\
             expire = \"1m\"\nstore = [\"http_req_rate(10s)\"]\n\
             [[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n\
             [[listeners.rules]]\nthen = [{ site = { from_map = \"hosts\" } }]\n",
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        let handle = ReloadHandle::new(&loaded, Policy::compile(&loaded).unwrap(), None).unwrap();
        let before = handle.runtime().load_full();
        let tables = before.tables.clone();
        // The live limit's state (here, one admitted request) carries over.
        let _admitted = before.upstreams.admit("up").unwrap();
        std::fs::write(&map, "a.test s\nb.test s\n").unwrap();
        assert_eq!(
            handle
                .reload_map(DataKind::Map, "hosts".into())
                .await
                .unwrap()
                .0,
            2
        );
        let after = handle.runtime().load_full();
        assert!(!Arc::ptr_eq(&before, &after));
        assert_eq!(after.policy.summary().map_entries, 2);
        assert!(Arc::ptr_eq(&before.upstreams, &after.upstreams));
        let (_, report, _) = after.upstreams.limiter_report().next().unwrap();
        assert_eq!(report.in_flight, 1);
        assert!(Arc::ptr_eq(&tables, &after.tables));
        assert!(Arc::ptr_eq(
            &tables["t"],
            &handle.runtime().load().tables["t"]
        ));
        // A bad file: nothing is swapped.
        std::fs::write(&map, "a.test\n").unwrap();
        assert!(matches!(
            handle.reload_map(DataKind::Map, "hosts".into()).await,
            Err(MapError::Failed(_))
        ));
        assert!(Arc::ptr_eq(&after, &handle.runtime().load_full()));
        assert!(matches!(
            handle.reload_map(DataKind::List, "hosts".into()).await,
            Err(MapError::Unknown)
        ));
    }

    /// Regression caught: `reload-map` compiles without the running handler names (and
    /// refuses a config the server runs) or builds a new registry.
    #[tokio::test]
    async fn reload_map_keeps_the_handlers() {
        struct Never;
        impl anvil_handlers::Handler for Never {
            fn handle<'a>(
                &'a self,
                _: &'a anvil_handlers::HandlerRequest,
            ) -> anvil_handlers::HandlerFuture<'a> {
                Box::pin(std::future::pending())
            }
        }
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("anvil.toml");
        let map = tmp.path().join("hosts.map");
        std::fs::write(&map, "a.test s\n").unwrap();
        std::fs::write(
            &path,
            "[maps.hosts]\nfile = \"hosts.map\"\n[sites.s]\n[[listeners]]\nname = \"l\"\n\
             bind = [\"127.0.0.1:0\"]\n[[listeners.rules]]\nmatch = { path = \"/h\" }\n\
             then = [{ handler = \"never\" }]\n[[listeners.rules]]\n\
             then = [{ site = { from_map = \"hosts\" } }]\n",
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        let build: Builder = Arc::new(|_| {
            let mut registry = HandlerRegistry::new();
            registry.register("never", Arc::new(Never))?;
            Ok(registry)
        });
        let (policy, _) = compile_with(&loaded, &build).unwrap();
        let setup = HandlerSetup {
            build,
            ..HandlerSetup::default()
        };
        let handle = ReloadHandle::with_handlers(&loaded, policy, None, None, setup).unwrap();
        let before = handle.runtime().load_full();
        std::fs::write(&map, "a.test s\nb.test s\n").unwrap();
        let reloaded = handle.reload_map(DataKind::Map, "hosts".into()).await;
        assert!(matches!(reloaded, Ok((2, _))));
        let after = handle.runtime().load_full();
        assert!(Arc::ptr_eq(&before.handlers, &after.handlers));
    }

    /// Regression caught: `reload-map` reads the `[asn]` database file again, so a file
    /// replaced or removed on disk changes (or breaks) answers without a `reload`.
    #[tokio::test]
    async fn reload_map_keeps_the_asn_database_as_last_read() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("anvil.toml");
        let db = tmp.path().join("db.mmdb");
        let list = tmp.path().join("lo.txt");
        std::fs::write(
            &db,
            include_bytes!("../../anvil-policy/tests/fixtures/test-asn.mmdb"),
        )
        .unwrap();
        std::fs::write(&list, "127.0.0.0/8\n").unwrap();
        std::fs::write(
            &path,
            "[asn]\ndatabase = \"db.mmdb\"\n[lists.lo]\nfile = \"lo.txt\"\nkind = \"cidr\"\n\
             [[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n[[listeners.rules]]\n\
             match = { asn = { in = [64500] } }\nthen = [{ respond = { status = 418 } }]\n",
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        let handle = ReloadHandle::new(&loaded, Policy::compile(&loaded).unwrap(), None).unwrap();
        let status = |policy: &Policy| {
            let (method, headers) = (http::Method::GET, http::HeaderMap::new());
            let host = anvil_policy::Host::parse("a.test").unwrap();
            let path = anvil_policy::NormalizedPath::parse("/").unwrap();
            let facts = anvil_policy::RequestFacts {
                method: &method,
                host: &host,
                path: &path,
                query: None,
                headers: &headers,
                peer_ip: "192.0.2.9".parse().unwrap(),
            };
            match policy
                .evaluate("l", &facts, &anvil_policy::NoCounters)
                .outcome
            {
                anvil_policy::Outcome::Respond { status, .. } => status.as_u16(),
                _ => 0,
            }
        };
        assert_eq!(status(&handle.runtime().load_full().policy), 418);
        std::fs::remove_file(&db).unwrap();
        std::fs::write(&list, "127.0.0.0/8\n10.0.0.0/8\n").unwrap();
        let reloaded = handle.reload_map(DataKind::List, "lo".into()).await;
        assert!(matches!(reloaded, Ok((2, _))), "{reloaded:?}");
        assert_eq!(status(&handle.runtime().load_full().policy), 418);
    }

    /// A config whose listener tracks every request and answers `action` to a client over
    /// two of them. `table` is the stick table's section, or nothing for no table.
    fn rated(action: &str, table: bool) -> String {
        let base = "[upstreams.auth]\nservers = [\"127.0.0.1:9\"]\n[[listeners]]\n\
                    name = \"l\"\nbind = [\"127.0.0.1:0\"]\n";
        if !table {
            return format!(
                "{base}[[listeners.rules]]\nthen = [{{ respond = {{ status = 200 }} }}]\n"
            );
        }
        format!(
            "{base}[[listeners.rules]]\nthen = [{{ track = \"t\" }}]\n[[listeners.rules]]\n\
             match = {{ rate = {{ table = \"t\", counter = \"http_req_rate\", above = 2 }} }}\n\
             then = [{action}]\n[stick_tables.t]\nkey = \"src_ip\"\nsize = 10\n\
             expire = \"2m\"\nstore = [\"http_req_rate(1m)\"]\n"
        )
    }

    /// Whether snapshot `rt` gates or denies the next request of one client.
    fn limited(rt: &Runtime) -> bool {
        let (method, headers) = (http::Method::GET, http::HeaderMap::new());
        let host = anvil_policy::Host::parse("a.test").unwrap();
        let path = anvil_policy::NormalizedPath::parse("/").unwrap();
        let facts = anvil_policy::RequestFacts {
            method: &method,
            host: &host,
            path: &path,
            query: None,
            headers: &headers,
            peer_ip: "192.0.2.9".parse().unwrap(),
        };
        let conn = crate::stick::ConnTables::default();
        let (d, _) = crate::core::decide(rt, &conn, "l", &facts);
        d.auth.is_some() || matches!(d.outcome, anvil_policy::Outcome::Deny { .. })
    }

    fn handle_for(path: &Path, config: &str) -> ReloadHandle {
        std::fs::write(path, config).unwrap();
        let loaded = anvil_config::load(path).unwrap();
        ReloadHandle::new(&loaded, Policy::compile(&loaded).unwrap(), None).unwrap()
    }

    /// [S] Regression caught: a request that took its snapshot before a reload reads the
    /// stick tables of the config that replaced it. The table its rate rule reads is gone,
    /// the rate is 0, and a client over the limit is not gated or denied. This is the live
    /// listener: the window is between loading the snapshot and deciding.
    #[tokio::test]
    async fn a_snapshot_decides_with_its_own_tables_across_a_reload() {
        for action in [
            "{ forward_auth = { upstream = \"auth\", uri = \"/verify\" } }",
            "{ deny = 429 }",
        ] {
            let tmp = tempfile::tempdir().unwrap();
            let path = tmp.path().join("anvil.toml");
            let handle = handle_for(&path, &rated(action, true));
            let old = handle.runtime().load_full();
            let seen: Vec<bool> = (0..3).map(|_| limited(&old)).collect();
            assert_eq!(seen, [false, false, true], "{action}");
            std::fs::write(&path, rated(action, false)).unwrap();
            handle.reload().await.unwrap();
            assert!(limited(&old), "{action}: the limit was lost");
        }
    }

    /// Regression caught: a reload, or a `reload-map`, gives a table both configs have new
    /// counters (a client over its limit starts again at 0), or keeps a removed table
    /// alive when nothing holds the snapshot that had it.
    #[tokio::test]
    async fn a_reload_keeps_live_tables_and_frees_removed_ones() {
        let action = "{ deny = 429 }";
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("anvil.toml");
        let handle = handle_for(&path, &rated(action, true));
        let table = |h: &ReloadHandle| Arc::clone(&h.runtime().load().tables["t"]);
        let first = table(&handle);
        for _ in 0..2 {
            assert!(!limited(&handle.runtime().load_full()));
        }
        // The same table with a new `expire`: the same counters.
        std::fs::write(&path, rated(action, true).replace("\"2m\"", "\"3m\"")).unwrap();
        handle.reload().await.unwrap();
        assert!(Arc::ptr_eq(&first, &table(&handle)));
        assert!(
            limited(&handle.runtime().load_full()),
            "counted again from 0"
        );
        let old = handle.runtime().load_full();
        let gone = Arc::downgrade(&first);
        drop(first);
        std::fs::write(&path, rated(action, false)).unwrap();
        handle.reload().await.unwrap();
        assert!(handle.runtime().load().tables.is_empty());
        drop(old);
        assert!(gone.upgrade().is_none(), "the removed table is still held");
    }

    /// Regression caught: a planned default certificate whose directory is empty (or a link
    /// that leads nowhere) stops startup, though the scheduler would issue into it.
    #[test]
    fn empty_planned_default_is_pending() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("example.com")).unwrap();
        std::os::unix::fs::symlink("nowhere", tmp.path().join("b.example.com")).unwrap();
        let planned = vec!["example.com".to_string(), "b.example.com".to_string()];
        let (store, _) = load_certs(tmp.path(), Some("example.com"), &planned, &[]).unwrap();
        assert!(store.default_entry().is_none());
        assert!(load_certs(tmp.path(), Some("b.example.com"), &planned, &[]).is_ok());
        // Not planned: still an error.
        assert!(load_certs(tmp.path(), Some("example.com"), &[], &[]).is_err());
    }
}
