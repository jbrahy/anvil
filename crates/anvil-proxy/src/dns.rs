//! Addresses of the upstream hosts that set `dns_ttl`: one entry and one refresh task per
//! host, shared by every server naming it in every `Upstreams` built from another
//! (`Upstreams::replacing`). The connector and the health checks read the same value.
//!
//! The address used is the first one of the resolver's answer. With the system resolver
//! that is `getaddrinfo`'s order, which is also what decides between IPv4 and IPv6.

use anvil_config::schema::DnsHostPlan;
use arc_swap::ArcSwap;
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::pin::Pin;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{oneshot, watch};
use tokio::time::Instant;

/// How long a refresh waits for one answer.
const LOOKUP_TIMEOUT: Duration = Duration::from_secs(5);
/// A lookup still unanswered after this is forgotten and a new one may start.
const LOOKUP_ABANDON: Duration = Duration::from_secs(60);
/// While lookups fail the next one comes after this, or after the TTL if that is less.
const RETRY: Duration = Duration::from_secs(5);
/// A host whose lookups fail is down once its last success is this many TTLs old.
const STALE_TTLS: u32 = 4;

/// The answer to one lookup: the addresses in order of preference. Ports are ignored.
pub type Lookup = Pin<Box<dyn Future<Output = io::Result<Vec<SocketAddr>>> + Send>>;

/// How hostnames are looked up. `SystemResolver` unless a test says otherwise.
pub trait Resolve: Send + Sync + 'static {
    fn resolve(&self, host: &str) -> Lookup;
}

/// The operating system's resolver (`getaddrinfo`).
pub struct SystemResolver;

impl Resolve for SystemResolver {
    fn resolve(&self, host: &str) -> Lookup {
        let (tx, rx) = oneshot::channel();
        let host = host.to_string();
        // A thread of its own: `getaddrinfo` cannot be cancelled, and the runtime's
        // blocking pool would make shutdown wait for it. One runs per host at a time.
        let spawned = std::thread::Builder::new()
            .name("anvil-dns".to_string())
            .spawn(move || {
                let found = (host.as_str(), 0).to_socket_addrs();
                let _ = tx.send(found.map(|a| a.collect::<Vec<_>>()));
            });
        Box::pin(async move {
            spawned?;
            rx.await.map_err(io::Error::other)?
        })
    }
}

/// What is known about a host now.
#[derive(Clone, Copy)]
struct Known {
    /// The last address resolved, port 0. `None` until a lookup succeeds, never after.
    addr: Option<SocketAddr>,
    /// Counts address changes.
    generation: u64,
    /// When the last lookup succeeded.
    resolved_at: Instant,
    /// When the first of the failures since then was seen; `None` while lookups succeed.
    failing_since: Option<Instant>,
}

#[derive(Clone, PartialEq)]
struct Settings {
    name: String,
    ttl: Duration,
}

impl From<&DnsHostPlan> for Settings {
    fn from(plan: &DnsHostPlan) -> Settings {
        Settings {
            name: plan.name.clone(),
            // A hand-built config could say zero, which would spin.
            ttl: plan.ttl.max(Duration::from_millis(1)),
        }
    }
}

/// One host. Its refresh task stops once the last holder drops this: the closed
/// `settings` channel tells it, at once or after the lookup under way.
pub(crate) struct DnsHost {
    known: Arc<ArcSwap<Known>>,
    settings: watch::Sender<Settings>,
    /// True once the first lookup ended, either way.
    tried: watch::Receiver<bool>,
}

impl DnsHost {
    /// Needs a tokio runtime.
    fn spawn(settings: Settings, resolver: Arc<dyn Resolve>) -> DnsHost {
        let known = Arc::new(ArcSwap::from_pointee(Known {
            addr: None,
            generation: 0,
            resolved_at: Instant::now(),
            failing_since: None,
        }));
        let (settings, changes) = watch::channel(settings);
        let (done, tried) = watch::channel(false);
        tokio::spawn(refresh(known.clone(), changes, done, resolver));
        DnsHost {
            known,
            settings,
            tried,
        }
    }

    /// Uses `plan`'s name and TTL from now on, counting from the last lookup.
    pub(crate) fn apply(&self, plan: &DnsHostPlan) {
        let new = Settings::from(plan);
        self.settings.send_if_modified(|s| {
            let changed = *s != new;
            *s = new;
            changed
        });
    }

    /// The address to dial, with `port`.
    pub(crate) fn address(&self, port: u16) -> Option<SocketAddr> {
        self.known.load().addr.map(|mut a| {
            a.set_port(port);
            a
        })
    }

    /// Whether servers naming the host may take new requests: an address is known and it
    /// is not stale. Stale: the last success is `STALE_TTLS` TTLs old and lookups have
    /// been failing for at least one TTL (which only matters after a reload shortened
    /// it: one failure right after that does not take the host down).
    pub(crate) fn usable(&self) -> bool {
        let known = self.known.load();
        let ttl = self.settings.borrow().ttl;
        let stale = known.failing_since.is_some_and(|since| {
            since.elapsed() >= ttl && known.resolved_at.elapsed() >= ttl.saturating_mul(STALE_TTLS)
        });
        known.addr.is_some() && !stale
    }

    /// Changes exactly when the address does.
    pub(crate) fn generation(&self) -> u64 {
        self.known.load().generation
    }

    pub(crate) fn tried(&self) -> watch::Receiver<bool> {
        self.tried.clone()
    }
}

/// The hosts being refreshed, by `host_key`. It holds none of them alive.
pub(crate) struct ResolverCache {
    resolver: Arc<dyn Resolve>,
    hosts: Mutex<HashMap<String, Weak<DnsHost>>>,
}

impl ResolverCache {
    pub(crate) fn new(resolver: Arc<dyn Resolve>) -> ResolverCache {
        ResolverCache {
            resolver,
            hosts: Mutex::default(),
        }
    }

    /// The entry for `key`: the one something still holds, unchanged (see
    /// `DnsHost::apply`), or a new one with `plan`'s settings.
    pub(crate) fn host(&self, key: &str, plan: &DnsHostPlan) -> Arc<DnsHost> {
        let mut hosts = self.hosts.lock().unwrap_or_else(|p| p.into_inner());
        hosts.retain(|_, h| h.strong_count() > 0);
        if let Some(host) = hosts.get(key).and_then(Weak::upgrade) {
            return host;
        }
        let host = Arc::new(DnsHost::spawn(plan.into(), self.resolver.clone()));
        hosts.insert(key.to_string(), Arc::downgrade(&host));
        host
    }
}

/// The refresh loop of one host: look up at once, then every TTL (every `RETRY` while
/// failing). A failure keeps the address and logs once until a lookup succeeds again.
async fn refresh(
    known: Arc<ArcSwap<Known>>,
    mut settings: watch::Receiver<Settings>,
    tried: watch::Sender<bool>,
    resolver: Arc<dyn Resolve>,
) {
    // The unanswered lookup, with its name and start: awaited again rather than joined
    // by a second one.
    let mut pending: Option<(String, Instant, Lookup)> = None;
    loop {
        let name = settings.borrow_and_update().name.clone();
        if pending
            .as_ref()
            .is_some_and(|(n, at, _)| *n != name || at.elapsed() >= LOOKUP_ABANDON)
        {
            pending = None;
        }
        let (_, _, lookup) =
            pending.get_or_insert_with(|| (name.clone(), Instant::now(), resolver.resolve(&name)));
        let found = match tokio::time::timeout(LOOKUP_TIMEOUT, lookup).await {
            Err(_) => Err(io::Error::new(io::ErrorKind::TimedOut, "no answer in time")),
            Ok(answer) => {
                pending = None;
                answer.and_then(|all| {
                    let mut first = *all
                        .first()
                        .ok_or_else(|| io::Error::other("the answer has no address"))?;
                    first.set_port(0);
                    Ok(first)
                })
            }
        };
        let old = **known.load();
        match found {
            Ok(addr) => {
                let changed = old.addr != Some(addr);
                known.store(Arc::new(Known {
                    addr: Some(addr),
                    generation: old.generation + u64::from(changed),
                    resolved_at: Instant::now(),
                    failing_since: None,
                }));
                if old.failing_since.is_some() {
                    tracing::info!(host = %name, address = %addr.ip(), "upstream host resolves again");
                } else if changed && old.addr.is_some() {
                    tracing::info!(host = %name, address = %addr.ip(), "upstream host changed address");
                }
            }
            Err(e) => {
                if old.failing_since.is_none() {
                    known.store(Arc::new(Known {
                        failing_since: Some(Instant::now()),
                        ..old
                    }));
                    if old.addr.is_some() {
                        tracing::warn!(
                            host = %name,
                            error = %e,
                            "resolving upstream host failed, keeping the last address; its servers \
                             go down if this lasts 4 times dns_ttl"
                        );
                    } else {
                        tracing::warn!(
                            host = %name,
                            error = %e,
                            "upstream host did not resolve; its servers are down until it does"
                        );
                    }
                }
            }
        }
        tried.send_replace(true);
        let done = Instant::now();
        loop {
            let ttl = settings.borrow_and_update().ttl;
            let failing = known.load().failing_since.is_some();
            let wait = if failing { ttl.min(RETRY) } else { ttl };
            tokio::select! {
                () = tokio::time::sleep_until(done + wait) => break,
                changed = settings.changed() => if changed.is_err() { return },
            }
        }
    }
}
