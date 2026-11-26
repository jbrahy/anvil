//! Automatic certificates: a managed certificate store, the ACME account, and
//! single-certificate orders through `instant-acme`.
//!
//! This crate knows nothing of anvil's config or policy. It defines its own settings and
//! request types; the `anvil` crate maps its configuration onto them.

pub mod account;
mod cert;
pub mod dns;
mod error;
mod http;
pub mod import;
pub mod limits;
pub mod order;
pub mod scheduler;
pub mod store;

pub use account::Account;
pub use cert::{CertInfo, cert_info};
pub use error::AcmeError;
pub use http::{roots_with_extra, system_roots};
pub use order::{Issued, RenewalWindow};
pub use scheduler::{Scheduler, SchedulerHandle};

use serde::{Deserialize, Serialize};
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

/// The challenge types anvil can answer, in the order it prefers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Challenge {
    #[serde(rename = "dns-01")]
    Dns01,
    #[serde(rename = "tls-alpn-01")]
    TlsAlpn01,
    #[serde(rename = "http-01")]
    Http01,
}

/// Where a pending challenge's answer is published. The order code calls `*_put` before it
/// tells the CA to validate and the matching `remove_*` afterwards, on success and on failure.
///
/// A `*_put` returns false when the entry was refused (for example a full table); the order
/// then stops before the CA is asked to validate. A TLS-ALPN-01 entry is removed only while it
/// still holds the digest that was put, so one order's cleanup never removes the entry a later
/// put for the same name replaced.
pub trait Challenges: Send + Sync {
    /// Serve `key_auth` at `/.well-known/acme-challenge/<token>`.
    fn http01_put(&self, token: &str, key_auth: &str) -> bool;
    /// Answer an `acme-tls/1` handshake for `name` with a certificate carrying `digest`. A
    /// later put for the same name replaces this one.
    fn tls_alpn01_put(&self, name: &str, digest: [u8; 32]) -> bool;
    /// Stop answering an HTTP-01 token.
    fn remove_http01(&self, token: &str);
    /// Stop answering `name`, but only while its entry still carries `digest`.
    fn remove_tls_alpn01(&self, name: &str, digest: &[u8; 32]);
}

/// One certificate to keep: its store directory, its names, and the challenges that can
/// reach them (in order of preference).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertRequest {
    pub dir: String,
    pub names: Vec<String>,
    pub challenges: Vec<Challenge>,
}

/// A DNS provider anvil can publish challenge records through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ProviderKind {
    Cloudflare,
    Route53,
    Oci,
}

/// One configured DNS provider.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsProviderSettings {
    pub kind: ProviderKind,
    pub credentials_file: Option<PathBuf>,
    pub endpoint: Option<String>,
    pub compartment: Option<String>,
    pub metadata_endpoint: Option<String>,
    pub auth_endpoint: Option<String>,
}

/// Every `[acme]` field.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcmeSettings {
    pub email: String,
    /// `"letsencrypt"`, `"letsencrypt-staging"`, or an https directory URL.
    pub ca: String,
    pub staging_ca: Option<String>,
    pub store: PathBuf,
    pub ca_roots_file: Option<PathBuf>,
    pub http_port: u16,
    pub tls_port: u16,
    pub orders_per_hour: u32,
    pub concurrent_orders: u32,
    pub per_domain_per_week: u32,
    pub alert_days: u32,
    pub expect_addresses: Vec<IpAddr>,
    /// Empty means the system's resolvers.
    pub dns_resolvers: Vec<SocketAddr>,
    pub nameserver_port: u16,
    pub dns: Vec<DnsProviderSettings>,
}

impl AcmeSettings {
    /// The production CA's directory URL.
    pub fn directory_url(&self) -> String {
        match self.ca.as_str() {
            "letsencrypt" => instant_acme::LetsEncrypt::Production.url().to_string(),
            "letsencrypt-staging" => instant_acme::LetsEncrypt::Staging.url().to_string(),
            url => url.to_string(),
        }
    }

    /// The staging CA used for staging-first retries: `staging_ca`, else Let's Encrypt's
    /// staging directory when `ca` is Let's Encrypt's production directory (by name or by
    /// URL), else none.
    pub fn staging_url(&self) -> Option<String> {
        match &self.staging_ca {
            Some(url) => Some(url.clone()),
            None if is_lets_encrypt_production(&self.ca) => {
                Some(instant_acme::LetsEncrypt::Staging.url().to_string())
            }
            None => None,
        }
    }
}

/// Why `name`, a name the routes still serve, cannot be issued, given the plan's
/// unissuable names and their reasons; `None` when nothing says so. A name under a suffix
/// matcher with no wildcard possible (reported as `*.<base>`, needing DNS-01) counts as routed
/// but not issuable at any depth; one reported as `*.*.<base>` (the wildcard is planned but
/// covers one label only) counts at two labels or more under `<base>`.
pub fn unissuable_reason<'a>(name: &str, unissuable: &'a [(String, String)]) -> Option<&'a str> {
    // `head` is what `name` has before `.<base>`, when it is under it.
    let under = |base: &str| {
        name.strip_suffix(base)
            .and_then(|h| h.strip_suffix('.'))
            .filter(|h| !h.is_empty())
            .map(str::to_owned)
    };
    unissuable
        .iter()
        .find(|(n, _)| n == name)
        .or_else(|| {
            unissuable
                .iter()
                .find(|(n, _)| match n.strip_prefix("*.*.") {
                    Some(base) => under(base).is_some_and(|head| head.contains('.')),
                    None => n.strip_prefix("*.").and_then(under).is_some(),
                })
        })
        .map(|(_, why)| why.as_str())
}

/// The wildcard that covers `name` (one label replaced by `*`): `*.example.com` for
/// `a.example.com`. `None` for a name with fewer than three labels.
pub fn covering_wildcard(name: &str) -> Option<String> {
    let (_, parent) = name.split_once('.')?;
    parent.contains('.').then(|| format!("*.{parent}"))
}

/// `ca` names a directory URL the same as `url`, ignoring a trailing slash.
fn same_url(ca: &str, url: &str) -> bool {
    ca.trim_end_matches('/') == url.trim_end_matches('/')
}

/// Whether `ca` (an `[acme] ca` value) is Let's Encrypt's production directory, by name or
/// written out as its URL.
pub fn is_lets_encrypt_production(ca: &str) -> bool {
    ca == "letsencrypt" || same_url(ca, instant_acme::LetsEncrypt::Production.url())
}

/// Whether `ca` is Let's Encrypt, production or staging, by name or by URL.
pub fn is_lets_encrypt(ca: &str) -> bool {
    is_lets_encrypt_production(ca)
        || ca == "letsencrypt-staging"
        || same_url(ca, instant_acme::LetsEncrypt::Staging.url())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn with_ca(ca: &str) -> AcmeSettings {
        AcmeSettings {
            email: "ops@example.com".into(),
            ca: ca.into(),
            staging_ca: None,
            store: PathBuf::from("/var/lib/anvil"),
            ca_roots_file: None,
            http_port: 80,
            tls_port: 443,
            orders_per_hour: 30,
            concurrent_orders: 4,
            per_domain_per_week: 40,
            alert_days: 14,
            expect_addresses: Vec::new(),
            dns_resolvers: Vec::new(),
            nameserver_port: 53,
            dns: Vec::new(),
        }
    }

    /// Regression caught: `ca` written as Let's Encrypt's production URL (instead of the
    /// `letsencrypt` keyword) gets no staging CA, so staging-first retries go to production.
    #[test]
    fn staging_for_lets_encrypt_by_name_or_url() {
        let staging = Some(instant_acme::LetsEncrypt::Staging.url().to_string());
        let prod = instant_acme::LetsEncrypt::Production.url();
        assert_eq!(with_ca("letsencrypt").staging_url(), staging);
        assert_eq!(with_ca(prod).staging_url(), staging);
        assert_eq!(with_ca(&format!("{prod}/")).staging_url(), staging);
        assert_eq!(with_ca("https://ca.example/dir").staging_url(), None);
        assert_eq!(with_ca("letsencrypt-staging").staging_url(), None);
        assert!(is_lets_encrypt(instant_acme::LetsEncrypt::Staging.url()));
        assert!(is_lets_encrypt("letsencrypt-staging"));
        assert!(!is_lets_encrypt("https://ca.example/dir"));
    }

    #[test]
    fn unissuable_reason_covers_suffix_names() {
        let u = vec![
            (
                "*.example.com".to_string(),
                "needs DNS-01: no [acme.dns] provider".to_string(),
            ),
            ("10.0.0.1".to_string(), "IP address".to_string()),
        ];
        assert_eq!(
            unissuable_reason("*.example.com", &u),
            Some("needs DNS-01: no [acme.dns] provider")
        );
        assert_eq!(
            unissuable_reason("a.b.example.com", &u),
            Some("needs DNS-01: no [acme.dns] provider")
        );
        assert_eq!(unissuable_reason("10.0.0.1", &u), Some("IP address"));
        assert_eq!(unissuable_reason("example.com", &u), None);
        assert_eq!(unissuable_reason("xexample.com", &u), None);
    }

    /// Regression caught: with a provider (the wildcard planned), a name two labels under the
    /// suffix is not matched, so a renewal drops it; or a name one label down (covered by the
    /// planned wildcard) or the wildcard itself is matched, so it is never renewed.
    #[test]
    fn unissuable_reason_deep_entry_matches_two_labels_or_more() {
        let why = "two or more labels under a wildcard: no wildcard covers it";
        let u = vec![("*.*.example.com".to_string(), why.to_string())];
        assert_eq!(unissuable_reason("x.y.example.com", &u), Some(why));
        assert_eq!(unissuable_reason("a.x.y.example.com", &u), Some(why));
        assert_eq!(unissuable_reason("*.y.example.com", &u), Some(why));
        assert_eq!(unissuable_reason("y.example.com", &u), None);
        assert_eq!(unissuable_reason("*.example.com", &u), None);
        assert_eq!(unissuable_reason("example.com", &u), None);
        assert_eq!(unissuable_reason("x.yexample.com", &u), None);
    }

    #[test]
    fn covering_wildcard_replaces_the_first_label() {
        assert_eq!(
            covering_wildcard("x.y.example.com").as_deref(),
            Some("*.y.example.com")
        );
        assert_eq!(
            covering_wildcard("a.example.com").as_deref(),
            Some("*.example.com")
        );
        assert_eq!(covering_wildcard("example.com"), None);
    }
}
