//! The reloadable part of the server: policy, upstreams, body gaps and the x402
//! facilitator client behind an `ArcSwap`,
//! and the `ReloadHandle` that replaces them (and the certificate store) from the config
//! file. Every request loads the snapshot once and uses only it to the end.

use anvil_config::LoadedConfig;
use anvil_config::schema::{Limits, Listener};
use anvil_policy::{CompiledX402, Policy, X402Auth};
use anvil_proxy::Upstreams;
use anvil_tls::{CertStore, SniResolver};
use anvil_x402::{Facilitator, FacilitatorAuth, FacilitatorConfig};
use arc_swap::ArcSwap;
use rustls::RootCertStore;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Default upstream `timeout`, also the default gap allowed between response body frames.
pub(crate) const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

/// One config snapshot. Dropping the last reference stops its upstreams' health checks.
pub struct Runtime {
    pub(crate) policy: Policy,
    pub(crate) upstreams: Upstreams,
    /// Per upstream: the longest gap allowed between response body frames.
    pub(crate) body_gap: BTreeMap<String, Duration>,
    /// The facilitator client; set exactly when the config has an `[x402]` section.
    pub(crate) facilitator: Option<Facilitator>,
    /// When this snapshot was built.
    pub(crate) loaded_at: time::OffsetDateTime,
}

impl Runtime {
    /// Builds the facilitator client (reading the credentials file when `auth = "cdp"`),
    /// then the upstream clients, and starts their health checks (needs a tokio runtime).
    /// `roots` overrides the system trust roots for the facilitator; `permits` is the
    /// process's facilitator in-flight cap, shared by every snapshot. Nothing starts when
    /// the facilitator cannot be built.
    fn new(
        policy: Policy,
        roots: Option<&RootCertStore>,
        permits: &Arc<Semaphore>,
    ) -> Result<Runtime, String> {
        let facilitator = match policy.x402() {
            None => None,
            Some(x) => Some(facilitator(x, roots)?.with_permits(permits.clone())),
        };
        let upstreams = Upstreams::from_config(policy.upstreams());
        let body_gap = policy
            .upstreams()
            .iter()
            .map(|(name, u)| {
                let t = u.timeout.map_or(DEFAULT_UPSTREAM_TIMEOUT, |d| d.0);
                (name.clone(), t)
            })
            .collect();
        Ok(Runtime {
            policy,
            upstreams,
            body_gap,
            facilitator,
            loaded_at: time::OffsetDateTime::now_utc(),
        })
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
fn admin_settings(config: &anvil_config::Config) -> (Option<PathBuf>, Option<String>) {
    let g = &config.global;
    (g.admin_socket.clone(), g.admin_group.clone())
}

/// What a reload may not change: listener names, binds and TLS on or off, in order.
type ListenerKey = (String, Vec<String>, bool);

fn listener_keys(listeners: &[Listener]) -> Vec<ListenerKey> {
    listeners
        .iter()
        .map(|l| (l.name.clone(), l.bind.clone(), l.tls.is_some()))
        .collect()
}

/// Loads the certificate store. With `[acme]`, a default certificate that is absent from
/// the store and in the plan (`planned` dirs) is not an error: the store loads without a
/// default (a warning) until the scheduler issues it. Absent includes a directory that holds
/// no certificate (empty, or a link that leads nowhere), which the scheduler fills. A
/// default that is present but does not load stays an error.
pub(crate) fn load_certs(
    dir: &Path,
    default: Option<&str>,
    planned: &[String],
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
        return CertStore::load(dir, None).map_err(|e| e.to_string());
    }
    CertStore::load(dir, default).map_err(|e| e.to_string())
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
    pub(crate) async fn shutdown(&self) {
        let handle = {
            let mut slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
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

    pub(crate) fn attach(&self, handle: anvil_acme::SchedulerHandle) {
        let mut slot = self.slot.lock().unwrap_or_else(|p| p.into_inner());
        // A reload may have replaced the solver since the scheduler was built.
        handle.set_dns(slot.2.clone());
        handle.set_routes(slot.1.0.clone(), slot.1.1.clone());
        slot.0 = Some(handle);
    }
}

struct Inner {
    path: PathBuf,
    listeners: Vec<ListenerKey>,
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
    /// The live stick tables, rebuilt on every successful reload (kept by identity).
    tables: crate::stick::LiveTables,
    /// The tarpit's cap and shutdown release, built once at startup.
    tarpit: Arc<crate::tarpit::Tarpit>,
    /// The clock every table counts with.
    clock: Arc<dyn anvil_stick::Clock>,
    /// The TLS listeners' certificate resolver; `None` when no listener serves TLS.
    resolver: Option<Arc<SniResolver>>,
    /// Trust roots for the x402 facilitator; `None` means the system roots.
    facilitator_roots: Option<RootCertStore>,
    /// Facilitator calls in flight, across every snapshot: a reload never adds a second cap.
    facilitator_permits: Arc<Semaphore>,
    /// One reload at a time; also held by `certs_written`, so a certificate store loaded
    /// before a write is never swapped in after the store loaded after it.
    lock: tokio::sync::Mutex<()>,
}

/// How long shutdown waits for released tarpit holds to answer.
const TARPIT_RELEASE_WAIT: Duration = Duration::from_secs(1);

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
        ReloadHandle::build(loaded, policy, resolver, None)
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
        ReloadHandle::build(loaded, policy, resolver, Some(roots))
    }

    fn build(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
        facilitator_roots: Option<RootCertStore>,
    ) -> Result<ReloadHandle, String> {
        let limits = policy.limits().clone();
        let max_tarpit = limits.max_tarpit;
        let clock: Arc<dyn anvil_stick::Clock> = Arc::new(anvil_stick::SystemClock::new());
        let tables = crate::stick::build(policy.stick_tables(), &clock);
        let facilitator_permits = Arc::new(Semaphore::new(anvil_x402::MAX_IN_FLIGHT));
        let runtime = Runtime::new(policy, facilitator_roots.as_ref(), &facilitator_permits)?;
        let certs = loaded
            .config
            .cert_store()
            .map(|(dir, default)| (dir, default.map(str::to_owned)));
        Ok(ReloadHandle {
            inner: Arc::new(Inner {
                path: loaded.config_path.clone(),
                listeners: listener_keys(&loaded.config.listeners),
                limits,
                acme_config: loaded.config.acme.clone(),
                admin: admin_settings(&loaded.config),
                acme: OnceLock::new(),
                certs: Mutex::new(certs),
                runtime: Arc::new(ArcSwap::from_pointee(runtime)),
                tables: Arc::new(ArcSwap::from_pointee(tables)),
                tarpit: Arc::new(crate::tarpit::Tarpit::new(max_tarpit)),
                clock,
                resolver,
                facilitator_roots,
                facilitator_permits,
                lock: tokio::sync::Mutex::new(()),
            }),
        })
    }

    pub(crate) fn runtime(&self) -> Arc<ArcSwap<Runtime>> {
        self.inner.runtime.clone()
    }

    pub(crate) fn tables(&self) -> crate::stick::LiveTables {
        self.inner.tables.clone()
    }

    pub(crate) fn tarpit(&self) -> Arc<crate::tarpit::Tarpit> {
        self.inner.tarpit.clone()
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
        self.inner.tables.load().get(table).map(|t| t.len())
    }

    /// A counter of live table `table` for `key`, read without touching it.
    #[doc(hidden)]
    pub fn stick_read_for_tests(
        &self,
        table: &str,
        key: &anvil_stick::Key,
        counter: anvil_stick::Counter,
    ) -> u64 {
        let tables = self.inner.tables.load();
        anvil_policy::Counters::read(
            &crate::stick::View {
                tables: &tables,
                conn: None,
            },
            table,
            key,
            counter,
        )
    }

    /// `Policy::explain` over the running config with the server's read-only view of the
    /// live tables (no connection).
    #[doc(hidden)]
    pub fn explain_for_tests(
        &self,
        listener: &str,
        facts: &anvil_policy::RequestFacts<'_>,
    ) -> (anvil_policy::Decision, Vec<String>) {
        let rt = self.inner.runtime.load_full();
        let tables = self.inner.tables.load_full();
        let view = crate::stick::View {
            tables: &tables,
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
    /// stay and the reason goes to stderr. Blocks (call it off the async workers); runs
    /// under the reload lock.
    #[doc(hidden)]
    pub fn certs_written(&self, dir: &str) {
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
        match load_certs(&path, default.as_deref(), &planned) {
            Err(e) => eprintln!(
                "anvil: certificate {dir} written but not loaded, keeping the running certificates: {e}"
            ),
            Ok((store, skipped)) => {
                if let Some(e) = skipped
                    .iter()
                    .find(|e| e.dir.file_name().is_some_and(|n| n == dir))
                {
                    eprintln!(
                        "anvil: certificate {dir} written but not loaded, keeping the running certificates: {}",
                        e.reason
                    );
                    return;
                }
                for e in skipped {
                    eprintln!("anvil: warning: skipped {e}");
                }
                resolver.swap(store);
            }
        }
    }

    /// Loads and compiles the config file, loads the certificate store and, with
    /// `[acme.dns]`, reads the DNS provider credentials again. Any error (a credentials
    /// file other users can read included) keeps the running config, certificates and
    /// providers and returns every error; a change to the listeners, `[global.limits]`,
    /// `[global] admin_socket` or `admin_group`, or `[acme]` is refused (they take a
    /// restart). Certificate
    /// directories other than the default that fail to load are skipped with a warning on
    /// stderr, as at startup.
    pub async fn reload(&self) -> Result<(), Vec<String>> {
        let _one = self.inner.lock.lock().await;
        let inner = self.inner.clone();
        // Off the async workers: file reads, compiling, and the upstream and facilitator
        // clients' trust roots. The new runtime (and its health checks) exists only once
        // nothing failed.
        let (runtime, store, dns) = tokio::task::spawn_blocking(move || {
            let (policy, store, dns) = inner.prepare()?;
            let runtime = Runtime::new(
                policy,
                inner.facilitator_roots.as_ref(),
                &inner.facilitator_permits,
            )
            .map_err(|e| vec![e])?;
            Ok::<_, Vec<String>>((Arc::new(runtime), store, dns))
        })
        .await
        .map_err(|e| vec![format!("reload task failed: {e}")])??;
        // Everything fallible is done; commit both halves.
        let (store, source) = store;
        if let (Some(resolver), Some(store)) = (&self.inner.resolver, store) {
            resolver.swap(store);
        }
        *self.inner.certs.lock().unwrap_or_else(|p| p.into_inner()) = source;
        if let Some(acme) = self.inner.acme.get() {
            acme.set_plan(acme_plan(&runtime.policy));
            acme.set_dns(dns);
        }
        // The tables first: a request that loads the new config then finds its tables.
        let old_runtime = self.inner.runtime.load_full();
        let tables = crate::stick::rebuild(
            &self.inner.tables.load(),
            old_runtime.policy.stick_tables(),
            runtime.policy.stick_tables(),
            &self.inner.clock,
        );
        self.inner.tables.store(Arc::new(tables));
        self.inner.runtime.store(runtime);
        Ok(())
    }
}

impl Inner {
    /// Every fallible step of a reload, collecting all errors. Returns the policy, the
    /// loaded certificate store and where it was loaded from, and the DNS-01 solver.
    #[allow(clippy::type_complexity)]
    fn prepare(
        &self,
    ) -> Result<
        (
            Policy,
            (Option<CertStore>, Option<(PathBuf, Option<String>)>),
            Dns,
        ),
        Vec<String>,
    > {
        let text = |d: Vec<anvil_config::Diagnostic>| -> Vec<String> {
            d.iter().map(ToString::to_string).collect()
        };
        let loaded = anvil_config::load(&self.path).map_err(text)?;
        let mut errors = Vec::new();
        if listener_keys(&loaded.config.listeners) != self.listeners {
            errors.push(
                "listeners changed (names, binds or tls); a listener change takes a restart"
                    .to_string(),
            );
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
        let policy = Policy::compile(&loaded).map_err(text);
        let store = match &self.resolver {
            None => None,
            Some(_) => match loaded.config.cert_store() {
                None => {
                    errors.push("a tls listener needs a [tls] section".to_string());
                    None
                }
                Some((dir, default_cert)) => match load_certs(
                    &dir,
                    default_cert,
                    &policy.as_ref().map(planned_dirs).unwrap_or_default(),
                ) {
                    Ok((store, skipped)) => {
                        for e in skipped {
                            eprintln!("anvil: warning: skipped {e}");
                        }
                        Some(store)
                    }
                    Err(e) => {
                        errors.push(e);
                        None
                    }
                },
            },
        };
        let policy = match policy {
            Ok(p) => p,
            Err(mut e) => {
                errors.append(&mut e);
                return Err(errors);
            }
        };
        if errors.is_empty() {
            Ok((policy, (store, source), dns))
        } else {
            Err(errors)
        }
    }
}

/// Runs a reload each time `next` yields and writes the outcome to `out`: `anvil: reloaded`,
/// or `anvil: reload failed, keeping the running config` and one line per error. Returns
/// when `next` yields `None`. `anvil run` feeds SIGHUP into it.
pub async fn reload_on<F, W>(handle: &ReloadHandle, mut next: F, out: &mut W)
where
    F: AsyncFnMut() -> Option<()>,
    W: Write,
{
    while next().await.is_some() {
        let lines = match handle.reload().await {
            Ok(()) => vec!["anvil: reloaded".to_string()],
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

    /// Regression caught: a planned default certificate whose directory is empty (or a link
    /// that leads nowhere) stops startup, though the scheduler would issue into it.
    #[test]
    fn empty_planned_default_is_pending() {
        let tmp = tempfile::tempdir().unwrap();
        std::fs::create_dir(tmp.path().join("example.com")).unwrap();
        std::os::unix::fs::symlink("nowhere", tmp.path().join("b.example.com")).unwrap();
        let planned = vec!["example.com".to_string(), "b.example.com".to_string()];
        let (store, _) = load_certs(tmp.path(), Some("example.com"), &planned).unwrap();
        assert!(store.default_entry().is_none());
        assert!(load_certs(tmp.path(), Some("b.example.com"), &planned).is_ok());
        // Not planned: still an error.
        assert!(load_certs(tmp.path(), Some("example.com"), &[]).is_err());
    }
}
