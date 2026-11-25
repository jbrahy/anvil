//! Automatic certificates: a managed certificate store, the ACME account, and
//! single-certificate orders through `instant-acme`.
//!
//! This crate knows nothing of anvil's config or policy. It defines its own settings and
//! request types; the `anvil` crate maps its configuration onto them.

pub mod account;
mod cert;
mod error;
mod http;
pub mod order;
pub mod store;

pub use account::Account;
pub use cert::{CertInfo, cert_info};
pub use error::AcmeError;
pub use http::{roots_with_extra, system_roots};
pub use order::Issued;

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
/// tells the CA to validate and `remove` afterwards, on success and on failure.
pub trait Challenges: Send + Sync {
    /// Serve `key_auth` at `/.well-known/acme-challenge/<token>`.
    fn http01_put(&self, token: &str, key_auth: &str);
    /// Answer an `acme-tls/1` handshake for `name` with a certificate carrying `digest`.
    fn tls_alpn01_put(&self, name: &str, digest: [u8; 32]);
    /// Stop answering: the token (HTTP-01) or the name (TLS-ALPN-01).
    fn remove(&self, token_or_name: &str);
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
