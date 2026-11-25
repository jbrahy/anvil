//! The pending ACME challenges anvil answers itself: HTTP-01 tokens (served by the
//! cleartext request loop) and TLS-ALPN-01 certificates (served by the TLS resolver).
//!
//! One `AcmeChallenges` is shared through `Arc` by the listeners and the order scheduler.
//! HTTP-01 entries are keyed by token and TLS-ALPN-01 entries by name, so concurrent orders
//! never remove each other's entries. A TLS-ALPN-01 entry is removed only while it holds the
//! digest the remover put, and a later put for the same name replaces it (the CA validates
//! the newest). Neither map ever holds more than `MAX_PENDING` entries.

use anvil_acme::Challenges;
use anvil_tls::AlpnChallengeSource;
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::PrivateKeyDer;
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};

/// The most pending entries each map holds. A put beyond it is refused (the order then
/// fails validation and backs off); existing entries are never evicted.
const MAX_PENDING: usize = 1024;

#[derive(Default)]
struct Pending {
    /// Token to key authorization.
    http: HashMap<String, String>,
    /// Lowercase name to its challenge certificate and the digest it carries.
    alpn: HashMap<String, (Arc<CertifiedKey>, [u8; 32])>,
}

#[derive(Default)]
pub struct AcmeChallenges {
    pending: Mutex<Pending>,
}

impl AcmeChallenges {
    pub fn new() -> AcmeChallenges {
        AcmeChallenges::default()
    }

    fn lock(&self) -> MutexGuard<'_, Pending> {
        self.pending.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The key authorization for a pending HTTP-01 `token`.
    pub fn http01_get(&self, token: &str) -> Option<String> {
        self.lock().http.get(token).cloned()
    }

    /// How many challenges are pending, of both kinds.
    pub fn pending(&self) -> usize {
        let p = self.lock();
        p.http.len() + p.alpn.len()
    }
}

/// The RFC 8737 challenge certificate: self-signed for `name`, with the critical
/// acmeIdentifier extension holding `digest`.
fn challenge_cert(name: &str, digest: &[u8; 32]) -> Option<Arc<CertifiedKey>> {
    let mut params = CertificateParams::new(vec![name.to_string()]).ok()?;
    params
        .custom_extensions
        .push(CustomExtension::new_acme_identifier(digest));
    let key = KeyPair::generate().ok()?;
    let cert = params.self_signed(&key).ok()?;
    let der = PrivateKeyDer::try_from(key.serialize_der()).ok()?;
    let signer = aws_lc_rs::sign::any_ecdsa_type(&der).ok()?;
    Some(Arc::new(CertifiedKey::new(
        vec![cert.der().clone()],
        signer,
    )))
}

impl Challenges for AcmeChallenges {
    fn http01_put(&self, token: &str, key_auth: &str) -> bool {
        let mut p = self.lock();
        if p.http.len() >= MAX_PENDING && !p.http.contains_key(token) {
            tracing::warn!("acme: too many pending http-01 challenges, one was refused");
            return false;
        }
        p.http.insert(token.to_string(), key_auth.to_string());
        true
    }

    fn tls_alpn01_put(&self, name: &str, digest: [u8; 32]) -> bool {
        let name = name.to_ascii_lowercase();
        // The cap is checked first, so a refused put costs no key generation.
        {
            let p = self.lock();
            if p.alpn.len() >= MAX_PENDING && !p.alpn.contains_key(&name) {
                tracing::warn!("acme: too many pending tls-alpn-01 challenges, one was refused");
                return false;
            }
        }
        // Generated here, once per challenge, not per handshake, and outside the lock.
        let Some(cert) = challenge_cert(&name, &digest) else {
            tracing::warn!(name = %name, "acme: cannot build a tls-alpn-01 certificate");
            return false;
        };
        let mut p = self.lock();
        // Re-checked: another put may have filled the table while the key was generated.
        if p.alpn.len() >= MAX_PENDING && !p.alpn.contains_key(&name) {
            tracing::warn!("acme: too many pending tls-alpn-01 challenges, one was refused");
            return false;
        }
        p.alpn.insert(name, (cert, digest));
        true
    }

    fn remove_http01(&self, token: &str) {
        self.lock().http.remove(token);
    }

    fn remove_tls_alpn01(&self, name: &str, digest: &[u8; 32]) {
        let name = name.to_ascii_lowercase();
        let mut p = self.lock();
        if p.alpn.get(&name).is_some_and(|(_, d)| d == digest) {
            p.alpn.remove(&name);
        }
    }
}

impl AlpnChallengeSource for AcmeChallenges {
    fn alpn_cert(&self, sni: &str) -> Option<Arc<CertifiedKey>> {
        self.lock()
            .alpn
            .get(&sni.to_ascii_lowercase())
            .map(|(c, _)| c.clone())
    }
}
