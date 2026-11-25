//! DNS-01: the provider interface, zone-to-provider lookup, the propagation wait and the removal
//! of every record an order published.

use super::{DnsError, Resolver, Zone, provider_for};
use crate::scheduler::BoxFuture;
use crate::{AcmeError, ProviderKind};
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// The TTL of every TXT record anvil publishes, in seconds.
pub const TXT_TTL: u32 = 60;
const POLL_INTERVAL: Duration = Duration::from_secs(5);
const PROPAGATION_TIMEOUT: Duration = Duration::from_secs(600);

/// A DNS hosting API that can publish challenge TXT records.
///
/// `add_txt` adds one value at `fqdn` and keeps any others there; `remove_txt` removes exactly
/// that value and keeps the others. Removing a value that is not there is not an error.
/// `zone` is the zone apex (lowercase, no trailing dot); `fqdn` has no trailing dot.
pub trait DnsProvider: Send + Sync {
    fn kind(&self) -> ProviderKind;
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

type Log = Arc<Mutex<Box<dyn Write + Send>>>;

/// Answers DNS-01 challenges: finds the provider for a name, waits until every authoritative
/// nameserver serves the published values, and removes them afterwards.
pub struct DnsSolver {
    resolver: Resolver,
    providers: Vec<Arc<dyn DnsProvider>>,
    timeout: Duration,
    interval: Duration,
    log: Log,
}

impl DnsSolver {
    pub fn new(resolver: Resolver, providers: Vec<Arc<dyn DnsProvider>>) -> DnsSolver {
        DnsSolver {
            resolver,
            providers,
            timeout: PROPAGATION_TIMEOUT,
            interval: POLL_INTERVAL,
            log: Arc::new(Mutex::new(Box::new(std::io::stderr()))),
        }
    }

    /// Shorter propagation timing, for tests.
    pub fn with_timing(mut self, timeout: Duration, interval: Duration) -> DnsSolver {
        self.timeout = timeout;
        self.interval = interval;
        self
    }

    /// Where JSON log lines go (stderr by default).
    pub fn with_log(mut self, log: Box<dyn Write + Send>) -> DnsSolver {
        self.log = Arc::new(Mutex::new(log));
        self
    }

    /// The zone holding `name` (a leading `*.` is ignored) and the configured provider that
    /// serves it; `None` when no configured provider serves that zone.
    pub async fn provider_for_name(
        &self,
        name: &str,
    ) -> Result<Option<(Zone, Arc<dyn DnsProvider>)>, DnsError> {
        let name = name.strip_prefix("*.").unwrap_or(name);
        let zone = self.resolver.zone_of(name).await?;
        let Some(kind) = provider_for(&zone) else {
            return Ok(None);
        };
        let provider = self.providers.iter().find(|p| p.kind() == kind).cloned();
        Ok(provider.map(|p| (zone, p)))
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
        TxtCleanup {
            log: Some(self.log.clone()),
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
            runtime.spawn(async move {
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
