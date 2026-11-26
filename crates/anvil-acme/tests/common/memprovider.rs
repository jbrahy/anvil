//! A DNS provider for tests: it writes TXT values straight into a `FakeDns`, fails on demand,
//! and records every call.

use super::fakedns::FakeDns;
use anvil_acme::ProviderKind;
use anvil_acme::dns::{DnsError, DnsProvider};
use anvil_acme::scheduler::BoxFuture;
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Call {
    Add {
        zone: String,
        fqdn: String,
        value: String,
    },
    Remove {
        zone: String,
        fqdn: String,
        value: String,
    },
}

pub struct MemProvider {
    dns: Arc<FakeDns>,
    kind: ProviderKind,
    calls: Mutex<Vec<(Instant, Call)>>,
    /// The most values seen at one name right after an add.
    most_at_once: Mutex<HashMap<String, usize>>,
    fail_add: AtomicBool,
    fail_remove: AtomicBool,
    /// The zones the account holds; `None`: every zone.
    zones: Mutex<Option<HashSet<String>>>,
}

impl MemProvider {
    pub fn new(dns: Arc<FakeDns>, kind: ProviderKind) -> Arc<MemProvider> {
        Arc::new(MemProvider {
            dns,
            kind,
            calls: Mutex::new(Vec::new()),
            most_at_once: Mutex::new(HashMap::new()),
            fail_add: AtomicBool::new(false),
            fail_remove: AtomicBool::new(false),
            zones: Mutex::new(None),
        })
    }

    /// Hold only `zones` (by default every zone is held).
    pub fn set_zones(&self, zones: &[&str]) {
        *self.zones.lock().unwrap() = Some(zones.iter().map(|z| z.to_string()).collect());
    }

    pub fn fail_add(&self, on: bool) {
        self.fail_add.store(on, Ordering::SeqCst);
    }

    pub fn fail_remove(&self, on: bool) {
        self.fail_remove.store(on, Ordering::SeqCst);
    }

    pub fn calls(&self) -> Vec<Call> {
        self.calls
            .lock()
            .unwrap()
            .iter()
            .map(|(_, c)| c.clone())
            .collect()
    }

    pub fn timed_calls(&self) -> Vec<(Instant, Call)> {
        self.calls.lock().unwrap().clone()
    }

    /// Every value added, in order.
    pub fn added_values(&self) -> Vec<String> {
        self.calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::Add { value, .. } => Some(value),
                _ => None,
            })
            .collect()
    }

    pub fn most_at_once(&self, fqdn: &str) -> usize {
        self.most_at_once
            .lock()
            .unwrap()
            .get(fqdn)
            .copied()
            .unwrap_or(0)
    }
}

impl DnsProvider for MemProvider {
    fn kind(&self) -> ProviderKind {
        self.kind
    }

    fn has_zone<'a>(&'a self, zone: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
        let held = self
            .zones
            .lock()
            .unwrap()
            .as_ref()
            .is_none_or(|z| z.contains(zone));
        Box::pin(async move { Ok(held) })
    }

    fn add_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push((
                Instant::now(),
                Call::Add {
                    zone: zone.into(),
                    fqdn: fqdn.into(),
                    value: value.into(),
                },
            ));
            if self.fail_add.load(Ordering::SeqCst) {
                return Err(DnsError::Provider {
                    provider: self.kind,
                    status: Some(403),
                    code: None,
                });
            }
            self.dns.add_txt(fqdn, value);
            let now = self.dns.txt_values(fqdn).len();
            let mut most = self.most_at_once.lock().unwrap();
            let entry = most.entry(fqdn.to_string()).or_default();
            *entry = (*entry).max(now);
            Ok(())
        })
    }

    fn remove_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(async move {
            self.calls.lock().unwrap().push((
                Instant::now(),
                Call::Remove {
                    zone: zone.into(),
                    fqdn: fqdn.into(),
                    value: value.into(),
                },
            ));
            if self.fail_remove.load(Ordering::SeqCst) {
                return Err(DnsError::Provider {
                    provider: self.kind,
                    status: Some(500),
                    code: None,
                });
            }
            self.dns.remove_txt(fqdn, value);
            Ok(())
        })
    }
}
