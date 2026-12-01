use crate::store::{CertEntry, CertStore};
use anvil_policy::Host;
use arc_swap::ArcSwap;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::SystemTime;

#[derive(Debug, Clone)]
struct Slot {
    key: Arc<CertifiedKey>,
    names: Arc<[String]>,
    not_after: SystemTime,
}

impl Slot {
    fn new(e: &CertEntry) -> Slot {
        Slot {
            key: e.key.clone(),
            names: e.dns_names.clone().into(),
            not_after: e.not_after,
        }
    }
}

#[derive(Debug, Default)]
struct Index {
    /// Every certificate claiming a name, latest `not_after` first.
    exact: HashMap<String, Vec<Slot>>,
    /// Keyed by the part after `*.`, latest `not_after` first.
    wildcard: HashMap<String, Vec<Slot>>,
    default: Option<Slot>,
    /// Every loaded certificate: directory name and expiry.
    loaded: Vec<(String, SystemTime)>,
    /// The store's entries, for a reload to keep the ones that fail to load again.
    entries: Vec<Arc<CertEntry>>,
}

/// The first slot of `slots` (latest first) that has not expired at `now`.
fn fresh(slots: Option<&Vec<Slot>>, now: SystemTime) -> Option<&Slot> {
    slots?.iter().find(|s| s.not_after > now)
}

impl Index {
    fn build(store: &CertStore) -> Index {
        let mut ix = Index::default();
        for e in store.entries() {
            let slot = Slot::new(e);
            for n in &e.dns_names {
                let (map, key) = match n.strip_prefix("*.") {
                    Some(rest) => (&mut ix.wildcard, rest),
                    None => (&mut ix.exact, n.as_str()),
                };
                map.entry(key.to_string()).or_default().push(slot.clone());
            }
        }
        // Stable: certificates expiring at the same moment keep directory-name order.
        for slots in ix.exact.values_mut().chain(ix.wildcard.values_mut()) {
            slots.sort_by_key(|s| std::cmp::Reverse(s.not_after));
        }
        ix.default = store.default_entry().map(|e| Slot::new(e));
        ix.loaded = store
            .entries()
            .iter()
            .map(|e| (e.name.clone(), e.not_after))
            .collect();
        ix.entries = store.entries().to_vec();
        ix
    }

    /// Among the certificates covering `sni`, an unexpired one with the latest `not_after`
    /// (an exact name before a one-label wildcard); an expired one only when nothing
    /// unexpired covers it; then the default.
    fn pick(&self, sni: Option<&str>) -> Option<&Slot> {
        if let Some(sni) = sni {
            let sni = sni.to_ascii_lowercase();
            let sni = sni.strip_suffix('.').unwrap_or(&sni);
            let exact = self.exact.get(sni);
            let wildcard = sni
                .split_once('.')
                .and_then(|(_, rest)| self.wildcard.get(rest));
            let now = SystemTime::now();
            if let Some(s) = fresh(exact, now)
                .or_else(|| fresh(wildcard, now))
                .or_else(|| exact.and_then(|v| v.first()))
                .or_else(|| wildcard.and_then(|v| v.first()))
            {
                return Some(s);
            }
        }
        self.default.as_ref()
    }
}

/// The ALPN protocol of TLS-ALPN-01 validation (RFC 8737).
pub const ACME_TLS_ALPN: &[u8] = b"acme-tls/1";

/// Supplies the certificate for a TLS-ALPN-01 validation handshake. Implemented by whatever
/// holds the pending challenges; this crate knows nothing of ACME orders.
pub trait AlpnChallengeSource: Send + Sync {
    /// The challenge certificate for `sni` (lowercase), or `None` when no challenge for
    /// that name is pending.
    fn alpn_cert(&self, sni: &str) -> Option<Arc<CertifiedKey>>;
}

/// Chooses a certificate by SNI. The store can be replaced while serving.
pub struct SniResolver {
    index: ArcSwap<Index>,
    alpn: RwLock<Option<Arc<dyn AlpnChallengeSource>>>,
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver").finish_non_exhaustive()
    }
}

impl SniResolver {
    pub fn new(store: &CertStore) -> SniResolver {
        SniResolver {
            index: ArcSwap::from_pointee(Index::build(store)),
            alpn: RwLock::new(None),
        }
    }

    /// Answer `acme-tls/1` handshakes from `source`. Without one they fail.
    pub fn set_alpn_source(&self, source: Arc<dyn AlpnChallengeSource>) {
        *self.alpn.write().unwrap_or_else(|p| p.into_inner()) = Some(source);
    }

    /// Replace every certificate; handshakes already in flight keep the old ones.
    pub fn swap(&self, store: CertStore) {
        self.index.store(Arc::new(Index::build(&store)));
    }

    /// The DNS names of the certificate this resolver would pick for `sni`
    /// (same lookup as the handshake, including the default).
    pub fn names_for(&self, sni: Option<&str>) -> Option<Arc<[String]>> {
        self.index.load().pick(sni).map(|s| s.names.clone())
    }

    /// The certificates being served, as loaded: what `CertStore::load_keeping` keeps for
    /// a directory that fails on the next load.
    pub fn entries(&self) -> Vec<Arc<CertEntry>> {
        self.index.load().entries.clone()
    }

    /// The loaded certificates as `(directory name, expiry)`, by name.
    pub fn loaded(&self) -> Vec<(String, SystemTime)> {
        self.index.load().loaded.clone()
    }

    /// The certificate this resolver would pick for `sni`.
    pub fn select(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        self.index.load().pick(sni).map(|s| s.key.clone())
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // A ClientHello offering exactly `acme-tls/1` is a validation: only a pending
        // challenge answers it, never a site's certificate. Anything else is a normal client.
        let acme_only = hello
            .alpn()
            .is_some_and(|mut a| a.next() == Some(ACME_TLS_ALPN) && a.next().is_none());
        if acme_only {
            let sni = hello.server_name()?.to_ascii_lowercase();
            let source = self
                .alpn
                .read()
                .unwrap_or_else(|p| p.into_inner())
                .clone()?;
            return source.alpn_cert(&sni);
        }
        self.select(hello.server_name())
    }
}

/// True when `host` is one of `dns_names`: an exact name, or a `*.` wildcard
/// matching exactly one label.
pub fn covers(dns_names: &[String], host: &Host) -> bool {
    let host = host.as_str();
    dns_names.iter().any(|n| match n.strip_prefix("*.") {
        Some(rest) => host
            .split_once('.')
            .is_some_and(|(_, tail)| tail.eq_ignore_ascii_case(rest)),
        None => n.eq_ignore_ascii_case(host),
    })
}

/// TLS 1.2 and 1.3 with the aws-lc-rs provider, ALPN `h2`, `http/1.1`, then `acme-tls/1`.
/// The server picks by its own order, so a client offering any other protocol never gets
/// `acme-tls/1`; only a ClientHello offering nothing else can complete with it (and the
/// resolver then answers only a pending challenge).
pub fn server_config(resolver: Arc<SniResolver>) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), ACME_TLS_ALPN.to_vec()];
    Arc::new(cfg)
}
