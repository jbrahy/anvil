//! DNS access for DNS-01: zone discovery through recursive resolvers and lookups against a zone's
//! own nameservers.

mod client;
pub mod cloudflare;
pub mod credentials;
pub mod oci;
pub mod oci_sign;
pub mod route53;
pub mod sigv4;
mod solver;

pub use client::Resolver;
pub(crate) use solver::TxtCleanup;
pub use solver::{DnsProvider, DnsSolver, TXT_TTL};

use crate::ProviderKind;
use std::fmt;
use std::io;
use std::net::IpAddr;

/// One authoritative nameserver of a zone and the addresses its host name resolves to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NameServer {
    /// Lowercase, no trailing dot.
    pub host: String,
    pub addrs: Vec<IpAddr>,
}

/// A DNS zone: the name that carries the NS records and those nameservers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Zone {
    /// Lowercase, no trailing dot.
    pub name: String,
    pub nameservers: Vec<NameServer>,
}

/// A DNS failure. `Display` names the query type and the response code and never record data:
/// TXT values and key authorizations must not reach a log.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DnsError {
    Timeout {
        qtype: &'static str,
    },
    /// The server answered with a response code other than NOERROR.
    Rcode {
        qtype: &'static str,
        rcode: String,
    },
    /// An authoritative lookup was answered without the `aa` flag.
    NotAuthoritative {
        qtype: &'static str,
    },
    Malformed {
        qtype: &'static str,
    },
    Io {
        qtype: &'static str,
        kind: io::ErrorKind,
    },
    /// No name from the queried name up to the root carries NS records.
    NoZone,
    /// A nameserver host has no address to ask.
    NoAddress,
    /// More than 8 CNAMEs in a chain.
    CnameChain,
    /// A DNS provider's API refused or failed a request. Carries the HTTP status when there was
    /// one and the API's error code when it is a short identifier; never a response body or
    /// any request header.
    Provider {
        provider: ProviderKind,
        status: Option<u16>,
        code: Option<String>,
    },
}

impl fmt::Display for DnsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Timeout { qtype } => write!(f, "{qtype} query timed out"),
            Self::Rcode { qtype, rcode } => write!(f, "{qtype} query answered {rcode}"),
            Self::NotAuthoritative { qtype } => {
                write!(f, "{qtype} answer was not authoritative")
            }
            Self::Malformed { qtype } => write!(f, "{qtype} answer was malformed"),
            Self::Io { qtype, kind } => write!(f, "{qtype} query failed: {kind}"),
            Self::NoZone => write!(f, "no zone found"),
            Self::NoAddress => write!(f, "nameserver has no address"),
            Self::CnameChain => write!(f, "CNAME chain too long"),
            Self::Provider {
                provider,
                status,
                code,
            } => {
                let name = match provider {
                    ProviderKind::Cloudflare => "cloudflare",
                    ProviderKind::Route53 => "route53",
                    ProviderKind::Oci => "oci",
                };
                write!(f, "{name} request failed")?;
                match (status, code) {
                    (Some(s), Some(c)) => write!(f, " (HTTP {s}, code {c})"),
                    (Some(s), None) => write!(f, " (HTTP {s})"),
                    (None, _) => Ok(()),
                }
            }
        }
    }
}

impl std::error::Error for DnsError {}

/// The provider that serves a zone, judged by the nameserver host names. All hosts must agree;
/// mixed or unknown hosts give none.
pub fn provider_for(zone: &Zone) -> Option<ProviderKind> {
    let mut found = None;
    for ns in &zone.nameservers {
        let kind = host_provider(&ns.host)?;
        if *found.get_or_insert(kind) != kind {
            return None;
        }
    }
    found
}

fn host_provider(host: &str) -> Option<ProviderKind> {
    let host = host.to_ascii_lowercase();
    let host = host.trim_end_matches('.');
    if host.split('.').any(|label| label.starts_with("awsdns-")) {
        Some(ProviderKind::Route53)
    } else if host.ends_with(".ns.cloudflare.com") {
        Some(ProviderKind::Cloudflare)
    } else if host.ends_with(".dns.oraclecloud.net") || host.ends_with(".dns.oraclecloud.com") {
        Some(ProviderKind::Oci)
    } else {
        None
    }
}

/// An API error code kept for an error message: a short identifier, never free text.
pub(crate) fn safe_code(code: &str) -> Option<String> {
    let ok = !code.is_empty()
        && code.len() <= 64
        && code
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'));
    ok.then(|| code.to_string())
}

/// A provider-assigned id that is safe to put in a URL path.
pub(crate) fn safe_id(id: &str) -> Option<&str> {
    let ok = !id.is_empty()
        && id.len() <= 64
        && id
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    ok.then_some(id)
}

/// `endpoint` with `segments` appended to its path.
pub(crate) fn endpoint_url(endpoint: &url::Url, segments: &[&str]) -> url::Url {
    let mut url = endpoint.clone();
    if let Ok(mut path) = url.path_segments_mut() {
        path.pop_if_empty().extend(segments);
    }
    url
}
