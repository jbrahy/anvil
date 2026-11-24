//! The reloadable part of the server: policy, upstreams and body gaps behind an `ArcSwap`,
//! and the `ReloadHandle` that replaces them (and the certificate store) from the config
//! file. Every request loads the snapshot once and uses only it to the end.

use anvil_config::LoadedConfig;
use anvil_config::schema::{Limits, Listener};
use anvil_policy::Policy;
use anvil_proxy::Upstreams;
use anvil_tls::{CertStore, SniResolver};
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::io::Write;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;

/// Default upstream `timeout`, also the default gap allowed between response body frames.
pub(crate) const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);

/// One config snapshot. Dropping the last reference stops its upstreams' health checks.
pub struct Runtime {
    pub(crate) policy: Policy,
    pub(crate) upstreams: Upstreams,
    /// Per upstream: the longest gap allowed between response body frames.
    pub(crate) body_gap: BTreeMap<String, Duration>,
}

impl Runtime {
    /// Builds the upstream clients and starts their health checks (needs a tokio runtime).
    fn new(policy: Policy) -> Runtime {
        let upstreams = Upstreams::from_config(policy.upstreams());
        let body_gap = policy
            .upstreams()
            .iter()
            .map(|(name, u)| {
                let t = u.timeout.map_or(DEFAULT_UPSTREAM_TIMEOUT, |d| d.0);
                (name.clone(), t)
            })
            .collect();
        Runtime {
            policy,
            upstreams,
            body_gap,
        }
    }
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
    /// tokio runtime (health checks start here).
    pub fn new(
        loaded: &LoadedConfig,
        policy: Policy,
        resolver: Option<Arc<SniResolver>>,
    ) -> ReloadHandle {
        let limits = policy.limits().clone();
        ReloadHandle {
            inner: Arc::new(Inner {
                path: loaded.config_path.clone(),
                listeners: listener_keys(&loaded.config.listeners),
                limits,
                runtime: Arc::new(ArcSwap::from_pointee(Runtime::new(policy))),
                resolver,
                lock: tokio::sync::Mutex::new(()),
            }),
        }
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
        // Off the async workers: file reads, compiling, and the upstream clients' trust
        // roots. The new runtime (and its health checks) exists only once nothing failed.
        let (runtime, store) = tokio::task::spawn_blocking(move || {
            inner
                .prepare()
                .map(|(policy, store)| (Arc::new(Runtime::new(policy)), store))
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
