//! TLS for outbound calls that are not to a configured upstream (built-in handlers): the
//! upstream client's own configs and verifier, so there is one TLS client setup.

use crate::connector::Stream;
use crate::upstream::{system_roots, unverified_config, verifying_config};
use rustls::RootCertStore;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::ServerName;
use std::fmt;
use std::io;
use std::sync::Arc;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

/// A verifying TLS client (the system roots) and one that verifies nothing, for the hosts
/// a config lists as insecure. TLS 1.2 and 1.3, no ALPN (HTTP/1.1).
#[derive(Clone)]
pub struct OutboundTls {
    verified: TlsConnector,
    unverified: TlsConnector,
}

impl OutboundTls {
    /// Verification against the system roots.
    pub fn system() -> OutboundTls {
        OutboundTls::with_roots(system_roots())
    }

    /// Verification against `roots` instead of the system's. Tests only.
    #[cfg(feature = "test-seam")]
    #[doc(hidden)]
    pub fn with_test_roots(roots: Vec<rustls::pki_types::CertificateDer<'static>>) -> OutboundTls {
        let mut store = RootCertStore::empty();
        store.add_parsable_certificates(roots);
        OutboundTls::with_roots(store)
    }

    fn with_roots(roots: RootCertStore) -> OutboundTls {
        let provider = Arc::new(aws_lc_rs::default_provider());
        OutboundTls {
            verified: TlsConnector::from(Arc::new(verifying_config(&provider, roots))),
            unverified: TlsConnector::from(Arc::new(unverified_config(&provider))),
        }
    }

    /// The TLS handshake on `tcp` for `name`; `verify = false` accepts any certificate.
    pub async fn connect(
        &self,
        tcp: TcpStream,
        name: ServerName<'static>,
        verify: bool,
    ) -> io::Result<Stream> {
        let connector = if verify {
            &self.verified
        } else {
            &self.unverified
        };
        Ok(Stream::Tls(Box::new(connector.connect(name, tcp).await?)))
    }
}

impl fmt::Debug for OutboundTls {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundTls").finish_non_exhaustive()
    }
}
