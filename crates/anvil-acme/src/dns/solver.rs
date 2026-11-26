//! DNS-01: the provider interface, zone-to-provider lookup, the propagation wait and the removal
//! of every record an order published.

use super::{DnsError, Resolver, Zone, provider_for};
use crate::scheduler::BoxFuture;
use crate::{AcmeError, ProviderKind};
use std::collections::BTreeMap;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Notify;

/// The TTL of every TXT record anvil publishes, in seconds.
pub const TXT_TTL: u32 = 60;
const POLL_INTERVAL: Duration = Duration::from_secs(5);
const PROPAGATION_TIMEOUT: Duration = Duration::from_secs(600);
/// How long a provider's answer to "does the account hold this zone" is reused.
const ZONE_HELD_TTL: Duration = Duration::from_secs(3600);

/// A DNS hosting API that can publish challenge TXT records.
///
/// `add_txt` adds one value at `fqdn` and keeps any others there; `remove_txt` removes exactly
/// that value and keeps the others. Removing a value that is not there is not an error.
/// `zone` is the zone apex (lowercase, no trailing dot); `fqdn` has no trailing dot.
pub trait DnsProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;
    /// Whether the configured account holds `zone`. `Ok(false)` only when the provider
    /// answered that it does not; an auth or transport failure is an error.
    fn has_zone<'a>(&'a self, zone: &'a str) -> BoxFuture<'a, Result<bool, DnsError>>;
    fn add_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>>;
    fn remove_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>>;
}

pub(crate) type Log = Arc<Mutex<Box<dyn Write + Send>>>;

/// Counts the removal tasks that dropped cleanups spawned and that have not finished, so a
/// shutdown can wait for them before the runtime goes away.
#[derive(Default)]
pub(crate) struct PendingRemovals {
    count: AtomicUsize,
    idle: Notify,
}

impl PendingRemovals {
    /// Returns once no removal task is left.
    pub(crate) async fn wait_idle(&self) {
        loop {
            let mut notified = std::pin::pin!(self.idle.notified());
            notified.as_mut().enable();
            if self.count.load(Ordering::SeqCst) == 0 {
                return;
            }
            notified.await;
        }
    }

    fn start(self: &Arc<Self>) -> PendingGuard {
        self.count.fetch_add(1, Ordering::SeqCst);
        PendingGuard(self.clone())
    }
}

/// One removal task in flight; dropped when the task ends, finished or cancelled.
struct PendingGuard(Arc<PendingRemovals>);

impl Drop for PendingGuard {
    fn drop(&mut self) {
        if self.0.count.fetch_sub(1, Ordering::SeqCst) == 1 {
            self.0.idle.notify_waiters();
        }
    }
}

/// Where cleanup failures are logged and where spawned removals are counted.
struct Sink {
    log: Log,
    pending: Arc<PendingRemovals>,
}

/// The configured provider that can write a name's zone, as `provider_for_name` finds it.
pub enum ZoneProvider {
    Served(Zone, Arc<dyn DnsProvider>),
    /// The zone's nameservers name no configured provider.
    NoProvider,
    /// The zone is on the nameservers of a configured provider, but that provider's account
    /// does not hold it.
    ZoneNotFound,
}

/// Answers DNS-01 challenges: finds the provider for a name, waits until every authoritative
/// nameserver serves the published values, and removes them afterwards.
pub struct DnsSolver {
    resolver: Resolver,
    providers: Vec<Arc<dyn DnsProvider>>,
    timeout: Duration,
    interval: Duration,
    sink: Mutex<Sink>,
    /// `has_zone` answers by provider and zone, with when they were given.
    held: Mutex<BTreeMap<(ProviderKind, String), (std::time::Instant, bool)>>,
}

impl DnsSolver {
    pub fn new(resolver: Resolver, providers: Vec<Arc<dyn DnsProvider>>) -> DnsSolver {
        DnsSolver {
            resolver,
            providers,
            timeout: PROPAGATION_TIMEOUT,
            interval: POLL_INTERVAL,
            sink: Mutex::new(Sink {
                log: Arc::new(Mutex::new(Box::new(std::io::stderr()))),
                pending: Arc::default(),
            }),
            held: Mutex::new(BTreeMap::new()),
        }
    }

    /// Shorter propagation timing, for tests.
    pub fn with_timing(mut self, timeout: Duration, interval: Duration) -> DnsSolver {
        self.timeout = timeout;
        self.interval = interval;
        self
    }

    /// Where JSON log lines go (stderr by default).
    pub fn with_log(self, log: Box<dyn Write + Send>) -> DnsSolver {
        self.sink_lock().log = Arc::new(Mutex::new(log));
        self
    }

    fn sink_lock(&self) -> std::sync::MutexGuard<'_, Sink> {
        self.sink.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Log cleanup failures to `log` and count spawned removals in `pending` from now on
    /// (the scheduler attaches its own).
    pub(crate) fn attach(&self, log: Log, pending: Arc<PendingRemovals>) {
        let mut sink = self.sink_lock();
        sink.log = log;
        sink.pending = pending;
    }

    /// A and AAAA of `name` from the authoritative nameservers, following CNAMEs.
    pub async fn addresses(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        self.resolver.authoritative_addrs(name).await
    }

    /// The zone holding `name` (a leading `*.` is ignored) and the configured provider that
    /// can write it: the provider its nameservers name, and only when that provider's account
    /// holds the zone. Whether the account holds it is asked once an hour per zone; a failed
    /// question is an error and is asked again next time.
    pub async fn provider_for_name(&self, name: &str) -> Result<ZoneProvider, DnsError> {
        let name = name.strip_prefix("*.").unwrap_or(name);
        let zone = self.resolver.zone_of(name).await?;
        let Some(kind) = provider_for(&zone) else {
            return Ok(ZoneProvider::NoProvider);
        };
        let Some(provider) = self.providers.iter().find(|p| p.kind() == kind).cloned() else {
            return Ok(ZoneProvider::NoProvider);
        };
        let key = (kind, zone.name.clone());
        let cached = self
            .held_lock()
            .get(&key)
            .filter(|(at, _)| at.elapsed() < ZONE_HELD_TTL)
            .map(|(_, held)| *held);
        let held = match cached {
            Some(held) => held,
            None => {
                let held = provider.has_zone(&zone.name).await?;
                self.held_lock()
                    .insert(key, (std::time::Instant::now(), held));
                held
            }
        };
        Ok(if held {
            ZoneProvider::Served(zone, provider)
        } else {
            ZoneProvider::ZoneNotFound
        })
    }

    fn held_lock(
        &self,
    ) -> std::sync::MutexGuard<'_, BTreeMap<(ProviderKind, String), (std::time::Instant, bool)>>
    {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Wait until every nameserver host of each record's zone serves each record's value
    /// (`(zone, fqdn, value)`), polling with a pause between polls, for at most the propagation
    /// timeout in total.
    pub async fn wait_propagated(
        &self,
        records: &[(Zone, String, String)],
    ) -> Result<(), AcmeError> {
        // One lookup per name, wanting every value published there.
        let mut wanted: BTreeMap<&str, (&Zone, Vec<&str>)> = BTreeMap::new();
        for (zone, fqdn, value) in records {
            wanted
                .entry(fqdn.as_str())
                .or_insert_with(|| (zone, Vec::new()))
                .1
                .push(value.as_str());
        }
        let deadline = tokio::time::Instant::now() + self.timeout;
        let mut lagging: Vec<String> = Vec::new();
        let poll = async {
            loop {
                let mut behind = Vec::new();
                for (fqdn, (zone, values)) in &wanted {
                    for (host, result) in self.resolver.authoritative_txt(zone, fqdn).await {
                        let served = result
                            .is_ok_and(|have| values.iter().all(|v| have.iter().any(|h| h == v)));
                        if !served && !behind.contains(&host) {
                            behind.push(host);
                        }
                    }
                }
                if behind.is_empty() {
                    return;
                }
                // The hosts of the last complete poll are the ones reported on timeout.
                lagging = behind;
                tokio::time::sleep(self.interval).await;
            }
        };
        let done = tokio::time::timeout_at(deadline, poll).await;
        match done {
            Ok(()) => Ok(()),
            Err(_) => Err(AcmeError::Propagation { lagging }),
        }
    }

    pub(crate) fn cleanup(&self) -> TxtCleanup {
        let sink = self.sink_lock();
        TxtCleanup {
            log: Some(sink.log.clone()),
            pending: Some(sink.pending.clone()),
            records: Vec::new(),
        }
    }
}

/// One TXT value an order published (or was about to publish).
struct Published {
    provider: Arc<dyn DnsProvider>,
    zone: String,
    fqdn: String,
    value: String,
}

/// Removes every TXT value an order published. `finish` removes them in place; whatever is
/// left when the guard drops (the order future was cancelled) is removed by tasks spawned on
/// the current runtime. A failed removal is logged without the value and never panics.
#[derive(Default)]
pub(crate) struct TxtCleanup {
    log: Option<Log>,
    pending: Option<Arc<PendingRemovals>>,
    records: Vec<Published>,
}

impl TxtCleanup {
    pub(crate) fn push(
        &mut self,
        provider: Arc<dyn DnsProvider>,
        zone: &str,
        fqdn: &str,
        value: &str,
    ) {
        self.records.push(Published {
            provider,
            zone: zone.to_string(),
            fqdn: fqdn.to_string(),
            value: value.to_string(),
        });
    }

    /// Remove every record. A record leaves the list only after its removal returned, so a
    /// cancel in the middle leaves the rest to `Drop`.
    pub(crate) async fn finish(&mut self) {
        while let Some(p) = self.records.last() {
            if p.provider
                .remove_txt(&p.zone, &p.fqdn, &p.value)
                .await
                .is_err()
            {
                log_failed(self.log.as_ref(), p);
            }
            self.records.pop();
        }
    }
}

impl Drop for TxtCleanup {
    fn drop(&mut self) {
        if self.records.is_empty() {
            return;
        }
        let Ok(runtime) = tokio::runtime::Handle::try_current() else {
            for p in &self.records {
                log_failed(self.log.as_ref(), p);
            }
            return;
        };
        for p in self.records.drain(..) {
            let log = self.log.clone();
            // Counted before the spawn; a task the runtime drops unrun still uncounts.
            let guard = self.pending.as_ref().map(PendingRemovals::start);
            runtime.spawn(async move {
                let _guard = guard;
                if p.provider
                    .remove_txt(&p.zone, &p.fqdn, &p.value)
                    .await
                    .is_err()
                {
                    log_failed(log.as_ref(), &p);
                }
            });
        }
    }
}

fn kind_name(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Cloudflare => "cloudflare",
        ProviderKind::Route53 => "route53",
        ProviderKind::Oci => "oci",
    }
}

/// One JSON line naming the provider and the record, never the value.
fn log_failed(log: Option<&Log>, p: &Published) {
    let line = serde_json::json!({
        "event": "dns_cleanup_failed",
        "provider": kind_name(p.provider.kind()),
        "name": p.fqdn,
    });
    match log {
        Some(log) => {
            let mut out = log.lock().unwrap_or_else(|e| e.into_inner());
            let _ = writeln!(out, "{line}");
            let _ = out.flush();
        }
        None => tracing::warn!("{line}"),
    }
}
