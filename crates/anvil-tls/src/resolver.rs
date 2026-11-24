use crate::store::{CertEntry, CertStore};
use anvil_policy::Host;
use arc_swap::ArcSwap;
use rustls::ServerConfig;
use rustls::crypto::aws_lc_rs;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::Arc;

#[derive(Debug, Clone)]
struct Slot {
    key: Arc<CertifiedKey>,
    names: Arc<[String]>,
}

impl Slot {
    fn new(e: &CertEntry) -> Slot {
        Slot {
            key: e.key.clone(),
            names: e.dns_names.clone().into(),
        }
    }
}

#[derive(Debug, Default)]
struct Index {
    exact: HashMap<String, Slot>,
    /// Keyed by the part after `*.`.
    wildcard: HashMap<String, Slot>,
    default: Option<Slot>,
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
                // Entries are ordered by directory name; the first claim wins.
                if map.contains_key(key) {
                    tracing::warn!(name = %n, cert = %e.name, "name already served by another certificate");
                } else {
                    map.insert(key.to_string(), slot.clone());
                }
            }
        }
        ix.default = store.default_entry().map(|e| Slot::new(e));
        ix
    }

    /// Exact name, then a one-label wildcard, then the default.
    fn pick(&self, sni: Option<&str>) -> Option<&Slot> {
        if let Some(sni) = sni {
            let sni = sni.to_ascii_lowercase();
            let sni = sni.strip_suffix('.').unwrap_or(&sni);
            if let Some(s) = self.exact.get(sni) {
                return Some(s);
            }
            if let Some((_, rest)) = sni.split_once('.')
                && let Some(s) = self.wildcard.get(rest)
            {
                return Some(s);
            }
        }
        self.default.as_ref()
    }
}

/// Chooses a certificate by SNI. The store can be replaced while serving.
#[derive(Debug)]
pub struct SniResolver {
    index: ArcSwap<Index>,
}

impl SniResolver {
    pub fn new(store: &CertStore) -> SniResolver {
        SniResolver {
            index: ArcSwap::from_pointee(Index::build(store)),
        }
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

    /// The certificate this resolver would pick for `sni`.
    pub fn select(&self, sni: Option<&str>) -> Option<Arc<CertifiedKey>> {
        self.index.load().pick(sni).map(|s| s.key.clone())
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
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

/// TLS 1.2 and 1.3 with the aws-lc-rs provider, ALPN `h2` then `http/1.1`.
pub fn server_config(resolver: Arc<SniResolver>) -> Arc<ServerConfig> {
    let mut cfg = ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("aws-lc-rs supports TLS 1.2 and 1.3")
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    cfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    Arc::new(cfg)
}
