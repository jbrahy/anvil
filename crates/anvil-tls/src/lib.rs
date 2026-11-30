//! Static certificate store, SNI certificate resolver and rustls server config
//! for anvil's HTTPS listeners.

mod pem;
mod resolver;
mod store;

pub use pem::PemKey;
pub use resolver::{ACME_TLS_ALPN, AlpnChallengeSource, SniResolver, covers, server_config};
pub use store::{CertEntry, CertStore, LoadError, StoreError, leaf_dns_names};
