//! Automatic certificates: a managed certificate store, the ACME account, and
//! single-certificate orders through `instant-acme`.
//!
//! This crate knows nothing of anvil's config or policy. It defines its own settings and
//! request types; the `anvil` crate maps its configuration onto them.

pub mod account;
mod cert;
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
use std::path::PathBuf;

/// The challenge types 2a can answer, in the order anvil prefers them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Challenge {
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
    /// staging directory when `ca = "letsencrypt"`, else none.
    pub fn staging_url(&self) -> Option<String> {
        match (&self.staging_ca, self.ca.as_str()) {
            (Some(url), _) => Some(url.clone()),
            (None, "letsencrypt") => Some(instant_acme::LetsEncrypt::Staging.url().to_string()),
            (None, _) => None,
        }
    }
}
