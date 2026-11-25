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
use std::sync::Arc;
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

/// What a reload may not change: listener names, binds and TLS on or off, in order.
type ListenerKey = (String, Vec<String>, bool);

fn listener_keys(listeners: &[Listener]) -> Vec<ListenerKey> {
    listeners
        .iter()
        .map(|l| (l.name.clone(), l.bind.clone(), l.tls.is_some()))
        .collect()
}

struct Inner {
    path: PathBuf,
    listeners: Vec<ListenerKey>,
    limits: Limits,
    runtime: Arc<ArcSwap<Runtime>>,
    /// The TLS listeners' certificate resolver; `None` when no listener serves TLS.
    resolver: Option<Arc<SniResolver>>,
    /// Trust roots for the x402 facilitator; `None` means the system roots.
    facilitator_roots: Option<RootCertStore>,
    /// Facilitator calls in flight, across every snapshot: a reload never adds a second cap.
    facilitator_permits: Arc<Semaphore>,
    /// One reload at a time.
    lock: tokio::sync::Mutex<()>,
}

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
        let facilitator_permits = Arc::new(Semaphore::new(anvil_x402::MAX_IN_FLIGHT));
        let runtime = Runtime::new(policy, facilitator_roots.as_ref(), &facilitator_permits)?;
        Ok(ReloadHandle {
            inner: Arc::new(Inner {
                path: loaded.config_path.clone(),
                listeners: listener_keys(&loaded.config.listeners),
                limits,
                runtime: Arc::new(ArcSwap::from_pointee(runtime)),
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

    pub(crate) fn limits(&self) -> &Limits {
        &self.inner.limits
    }

    /// Loads and compiles the config file and loads the certificate store. Any error keeps
    /// the running config and certificates and returns every error; a change to the
    /// listeners or `[global.limits]` is refused (they take a restart). Certificate
    /// directories other than the default that fail to load are skipped with a warning on
    /// stderr, as at startup.
    pub async fn reload(&self) -> Result<(), Vec<String>> {
        let _one = self.inner.lock.lock().await;
        let inner = self.inner.clone();
        // Off the async workers: file reads, compiling, and the upstream and facilitator
        // clients' trust roots. The new runtime (and its health checks) exists only once
        // nothing failed.
        let (runtime, store) = tokio::task::spawn_blocking(move || {
            let (policy, store) = inner.prepare()?;
            let runtime = Runtime::new(
                policy,
                inner.facilitator_roots.as_ref(),
                &inner.facilitator_permits,
            )
            .map_err(|e| vec![e])?;
            Ok::<_, Vec<String>>((Arc::new(runtime), store))
        })
        .await
        .map_err(|e| vec![format!("reload task failed: {e}")])??;
        // Everything fallible is done; commit both halves.
        if let (Some(resolver), Some(store)) = (&self.inner.resolver, store) {
            resolver.swap(store);
        }
        self.inner.runtime.store(runtime);
        Ok(())
    }
}

impl Inner {
    /// Every fallible step of a reload, collecting all errors.
    fn prepare(&self) -> Result<(Policy, Option<CertStore>), Vec<String>> {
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
        let policy = Policy::compile(&loaded).map_err(text);
        let store = match &self.resolver {
            None => None,
            Some(_) => match &loaded.config.tls {
                None => {
                    errors.push("a tls listener needs a [tls] section".to_string());
                    None
                }
                Some(section) => {
                    match CertStore::load(&section.cert_dir, section.default_cert.as_deref()) {
                        Ok((store, skipped)) => {
                            for e in skipped {
                                eprintln!("anvil: warning: skipped {e}");
                            }
                            Some(store)
                        }
                        Err(e) => {
                            errors.push(e.to_string());
                            None
                        }
                    }
                }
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
            Ok((policy, store))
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
