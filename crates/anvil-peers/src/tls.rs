//! TLS for peer links: TLS 1.3 only, a certificate on both sides, and trust
//! built from the configured `ca` alone. System roots are never consulted.
//!
//! The handshake proves a peer holds a certificate issued by `ca`. Which node
//! it is comes from its `Hello`; the link then requires that name as a DNS
//! SAN of the peer's end-entity certificate ([`dns_names`]).

use rustls::client::WebPkiServerVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::server::WebPkiClientVerifier;
use rustls::sign::{CertifiedKey, SingleCertAndKey};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use std::fmt;
use std::sync::Arc;

/// The rustls configs for both directions of a peer link, built once from the
/// certificate, key and CA bytes (read before the sandbox).
#[derive(Clone)]
pub struct PeerTls {
    pub(crate) server: Arc<ServerConfig>,
    pub(crate) client: Arc<ClientConfig>,
}

impl fmt::Debug for PeerTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PeerTls").finish_non_exhaustive()
    }
}

/// Why [`PeerTls::load`] failed. Messages name the file's role, never its bytes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerTlsError {
    /// The certificate file holds no certificate, or one that does not parse.
    Cert(String),
    /// The key file does not hold exactly one usable private key, or it does
    /// not match the certificate.
    Key(String),
    /// The CA file holds no usable certificate.
    Ca(String),
    /// This node's certificate does not carry its name as a DNS SAN.
    NotThisNode,
    /// rustls refused the configuration.
    Config(String),
}

impl fmt::Display for PeerTlsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            PeerTlsError::Cert(e) => write!(f, "peers cert: {e}"),
            PeerTlsError::Key(e) => write!(f, "peers key: {e}"),
            PeerTlsError::Ca(e) => write!(f, "peers ca: {e}"),
            PeerTlsError::NotThisNode => {
                f.write_str("peers cert: does not carry this node's name as a DNS SAN")
            }
            PeerTlsError::Config(e) => write!(f, "peers tls: {e}"),
        }
    }
}

impl std::error::Error for PeerTlsError {}

impl PeerTls {
    /// Builds both configs. `cert` is a PEM chain whose first certificate is
    /// this node's and must carry `me` as a DNS SAN; `key` its private key in
    /// PEM; `ca` one or more PEM certificates, the only issuers trusted.
    /// Validity dates are not checked here: an expired certificate loads, and
    /// peers refuse it at the handshake.
    pub fn load(cert: &[u8], key: &[u8], ca: &[u8], me: &str) -> Result<PeerTls, PeerTlsError> {
        let provider = Arc::new(aws_lc_rs::default_provider());
        let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(cert)
            .collect::<Result<_, _>>()
            .map_err(|_| PeerTlsError::Cert("not a PEM certificate chain".into()))?;
        let leaf = chain
            .first()
            .ok_or_else(|| PeerTlsError::Cert("holds no certificate".into()))?;
        if !dns_names(leaf).iter().any(|n| n == me) {
            return Err(PeerTlsError::NotThisNode);
        }
        let key = anvil_tls::PemKey::parse(key).map_err(PeerTlsError::Key)?;
        let signer = aws_lc_rs::sign::any_supported_type(&key.key())
            .map_err(|_| PeerTlsError::Key("not a supported private key".into()))?;
        let certified = CertifiedKey::new(chain, signer);
        certified
            .keys_match()
            .map_err(|_| PeerTlsError::Key("does not match the certificate".into()))?;
        let certified = Arc::new(certified);

        let mut roots = RootCertStore::empty();
        for c in CertificateDer::pem_slice_iter(ca) {
            let c = c.map_err(|_| PeerTlsError::Ca("not a PEM certificate".into()))?;
            roots
                .add(c)
                .map_err(|_| PeerTlsError::Ca("a certificate does not parse".into()))?;
        }
        if roots.is_empty() {
            return Err(PeerTlsError::Ca("holds no certificate".into()));
        }
        let roots = Arc::new(roots);

        let client_verifier =
            WebPkiClientVerifier::builder_with_provider(roots.clone(), provider.clone())
                .build()
                .map_err(|e| PeerTlsError::Config(e.to_string()))?;
        let server = ServerConfig::builder_with_provider(provider.clone())
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| PeerTlsError::Config(e.to_string()))?
            .with_client_cert_verifier(client_verifier)
            .with_cert_resolver(Arc::new(SingleCertAndKey::from(certified.clone())));

        let server_verifier = WebPkiServerVerifier::builder_with_provider(roots, provider.clone())
            .build()
            .map_err(|e| PeerTlsError::Config(e.to_string()))?;
        let client = ClientConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .map_err(|e| PeerTlsError::Config(e.to_string()))?
            .with_webpki_verifier(server_verifier)
            .with_client_cert_resolver(Arc::new(SingleCertAndKey::from(certified)));

        Ok(PeerTls {
            server: Arc::new(server),
            client: Arc::new(client),
        })
    }
}

/// The DNS SANs of a certificate, as written (no wildcard expansion). Empty if
/// it does not parse or has none.
pub(crate) fn dns_names(der: &CertificateDer<'_>) -> Vec<String> {
    use x509_parser::extensions::GeneralName;
    let Ok((_, cert)) = x509_parser::parse_x509_certificate(der.as_ref()) else {
        return Vec::new();
    };
    let Ok(Some(san)) = cert.subject_alternative_name() else {
        return Vec::new();
    };
    san.value
        .general_names
        .iter()
        .filter_map(|g| match g {
            GeneralName::DNSName(n) => Some((*n).to_string()),
            _ => None,
        })
        .collect()
}
