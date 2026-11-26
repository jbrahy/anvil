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
pub use solver::{DnsProvider, DnsSolver, TXT_TTL, ZoneProvider};
pub(crate) use solver::{Log, PendingRemovals, TxtCleanup};

use crate::{AcmeSettings, DnsProviderSettings, ProviderKind};
use std::fmt;
use std::io;
use std::net::IpAddr;
use std::sync::Arc;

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
                    (None, Some(c)) => write!(f, " (code {c})"),
                    (None, None) => Ok(()),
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

/// The default instance metadata endpoint for OCI.
const OCI_METADATA: &str = "http://169.254.169.254/opc/v2";
const CLOUDFLARE_API: &str = "https://api.cloudflare.com/client/v4";
const ROUTE53_API: &str = "https://route53.amazonaws.com";

fn kind_name(kind: ProviderKind) -> &'static str {
    match kind {
        ProviderKind::Cloudflare => "cloudflare",
        ProviderKind::Route53 => "route53",
        ProviderKind::Oci => "oci",
    }
}

/// The DNS solver `[acme]` asks for: one when a DNS provider is configured or
/// `expect_addresses` is set (the address check needs the resolver), none otherwise. Reads
/// every provider's credentials file now (owner-only, held zeroizing). An error names the
/// provider and the file, never its content.
pub fn solver_from_settings(settings: &AcmeSettings) -> Result<Option<DnsSolver>, String> {
    if settings.dns.is_empty() && settings.expect_addresses.is_empty() {
        return Ok(None);
    }
    let resolver = if settings.dns_resolvers.is_empty() {
        Resolver::from_system(settings.nameserver_port)
            .map_err(|e| format!("acme: the system resolvers (/etc/resolv.conf): {e}"))?
    } else {
        Resolver::new(settings.dns_resolvers.clone(), settings.nameserver_port)
    };
    let providers = settings
        .dns
        .iter()
        .map(provider_from_settings)
        .collect::<Result<Vec<_>, _>>()?;
    Ok(Some(DnsSolver::new(resolver, providers)))
}

fn provider_from_settings(d: &DnsProviderSettings) -> Result<Arc<dyn DnsProvider>, String> {
    let ctx = format!("acme.dns ({})", kind_name(d.kind));
    let url = |what: &str, u: &str| {
        url::Url::parse(u).map_err(|_| format!("{ctx}: {what} {u:?} is not a URL"))
    };
    let credentials = || {
        let path = d
            .credentials_file
            .as_deref()
            .ok_or_else(|| format!("{ctx}: credentials_file is required"))?;
        let text = credentials::read_owner_only(path)
            .map_err(|e| format!("{ctx}: credentials_file {e}"))?;
        Ok::<_, String>((path, text))
    };
    Ok(match d.kind {
        ProviderKind::Cloudflare => {
            let (path, text) = credentials()?;
            let token = credentials::parse_token(&text, path)
                .map_err(|e| format!("{ctx}: credentials_file {e}"))?;
            let endpoint = url("endpoint", d.endpoint.as_deref().unwrap_or(CLOUDFLARE_API))?;
            Arc::new(cloudflare::Cloudflare::new(token, endpoint))
        }
        ProviderKind::Route53 => {
            let (path, text) = credentials()?;
            let (id, secret) = credentials::parse_access_keys(&text, path)
                .map_err(|e| format!("{ctx}: credentials_file {e}"))?;
            let endpoint = url("endpoint", d.endpoint.as_deref().unwrap_or(ROUTE53_API))?;
            Arc::new(route53::Route53::new(id, secret, endpoint))
        }
        ProviderKind::Oci => Arc::new(oci_from_settings(d)?),
    })
}

/// OCI with instance principal auth: the metadata endpoint (default the link-local
/// address), and the auth and DNS endpoints when overridden.
fn oci_from_settings(d: &DnsProviderSettings) -> Result<oci::Oci, String> {
    let url = |what: &str, u: &str| {
        url::Url::parse(u).map_err(|_| format!("acme.dns (oci): {what} {u:?} is not a URL"))
    };
    let metadata = url(
        "metadata_endpoint",
        d.metadata_endpoint.as_deref().unwrap_or(OCI_METADATA),
    )?;
    let auth = d
        .auth_endpoint
        .as_deref()
        .map(|u| url("auth_endpoint", u))
        .transpose()?;
    let dns = d
        .endpoint
        .as_deref()
        .map(|u| url("endpoint", u))
        .transpose()?;
    Ok(oci::Oci::new(metadata, auth, dns, d.compartment.clone()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn oci(metadata: Option<&str>) -> DnsProviderSettings {
        DnsProviderSettings {
            kind: ProviderKind::Oci,
            credentials_file: None,
            endpoint: Some("http://127.0.0.1:9/dns".into()),
            compartment: Some("ocid1.compartment.oc1..x".into()),
            metadata_endpoint: metadata.map(str::to_string),
            auth_endpoint: Some("http://127.0.0.1:9/auth".into()),
        }
    }

    /// Regression caught: the runtime drops `metadata_endpoint` (or the other OCI
    /// overrides) on the way to `Oci::new`, so a configured endpoint is ignored, or the
    /// default is not the instance metadata address. Builds only; nothing is contacted.
    #[test]
    fn oci_settings_reach_the_provider() {
        let given = format!(
            "{:?}",
            oci_from_settings(&oci(Some("http://169.254.169.254/opc/v2/"))).unwrap()
        );
        assert!(given.contains("http://169.254.169.254/opc/v2/"), "{given}");
        assert!(given.contains("http://127.0.0.1:9/auth"), "{given}");
        assert!(given.contains("http://127.0.0.1:9/dns"), "{given}");
        assert!(given.contains("ocid1.compartment.oc1..x"), "{given}");
        let custom = format!(
            "{:?}",
            oci_from_settings(&oci(Some("http://127.0.0.1:7/opc/v2"))).unwrap()
        );
        assert!(custom.contains("http://127.0.0.1:7/opc/v2"), "{custom}");
        let default = format!("{:?}", oci_from_settings(&oci(None)).unwrap());
        assert!(default.contains(OCI_METADATA), "{default}");
    }
}
