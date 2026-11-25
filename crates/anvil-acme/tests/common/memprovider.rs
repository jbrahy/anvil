//! A DNS provider for tests: it writes TXT values straight into a `FakeDns`, fails on demand,
//! and records every call.

use super::fakedns::FakeDns;
use anvil_acme::ProviderKind;
use anvil_acme::dns::{DnsError, DnsProvider};
use anvil_acme::scheduler::BoxFuture;
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Instant;
use tokio::sync::Notify;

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
    added: Arc<Notify>,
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
            added: Arc::new(Notify::new()),
        })
    }

    pub fn fail_add(&self, on: bool) {
        self.fail_add.store(on, Ordering::SeqCst);
    }

    pub fn fail_remove(&self, on: bool) {
        self.fail_remove.store(on, Ordering::SeqCst);
    }

    /// Notified after each successful add.
    pub fn added(&self) -> Arc<Notify> {
        self.added.clone()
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
                return Err(DnsError::Provider { status: Some(403) });
            }
            self.dns.add_txt(fqdn, value);
            let now = self.dns.txt_values(fqdn).len();
            let mut most = self.most_at_once.lock().unwrap();
            let entry = most.entry(fqdn.to_string()).or_default();
            *entry = (*entry).max(now);
            drop(most);
            self.added.notify_one();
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
                return Err(DnsError::Provider { status: Some(500) });
            }
            self.dns.remove_txt(fqdn, value);
            Ok(())
        })
    }
}
