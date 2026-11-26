use crate::dns::{DnsProvider, DnsSolver, TxtCleanup, Zone, ZoneProvider};
use crate::{Account, AcmeError, Challenge, Challenges, cert_info};
use instant_acme::{
    AuthorizationStatus, CertificateIdentifier, ChallengeType, Identifier, NewOrder, OrderStatus,
    RetryPolicy,
};
use rustls::pki_types::{CertificateDer, pem::PemObject};
use std::collections::HashMap;
use std::sync::Arc;
use std::time::Duration;
use time::OffsetDateTime;
use zeroize::Zeroizing;

/// A certificate the CA issued. Debug prints no key.
pub struct Issued {
    pub chain_pem: String,
    pub key_pem: Zeroizing<String>,
    pub not_after: OffsetDateTime,
}

impl std::fmt::Debug for Issued {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Issued")
            .field("not_after", &self.not_after)
            .finish_non_exhaustive()
    }
}

/// Removes every published challenge when dropped: on success, on any error, and when the
/// future is cancelled.
struct Cleanup<'a> {
    responder: &'a dyn Challenges,
    published: Vec<Published>,
}

enum Published {
    Http01(String),
    TlsAlpn01(String, [u8; 32]),
}

impl Drop for Cleanup<'_> {
    fn drop(&mut self) {
        for p in &self.published {
            match p {
                Published::Http01(token) => self.responder.remove_http01(token),
                Published::TlsAlpn01(name, digest) => {
                    self.responder.remove_tls_alpn01(name, digest);
                }
            }
        }
    }
}

fn retry_policy() -> RetryPolicy {
    RetryPolicy::new()
        .initial_delay(Duration::from_millis(250))
        .timeout(Duration::from_secs(90))
}

/// Order one certificate for `names` and answer `challenge` through `responder` (HTTP-01,
/// TLS-ALPN-01) or `dns` (DNS-01).
pub async fn issue(
    account: &Account,
    names: &[String],
    challenge: Challenge,
    responder: &dyn Challenges,
    dns: Option<&DnsSolver>,
) -> Result<Issued, AcmeError> {
    issue_replacing(account, names, challenge, responder, dns, None).await
}

/// The ARI identifier (RFC 9773) of the leaf of `chain_pem`.
fn cert_id(chain_pem: &str) -> Result<CertificateIdentifier<'static>, AcmeError> {
    let leaf = CertificateDer::pem_slice_iter(chain_pem.as_bytes())
        .next()
        .ok_or(AcmeError::Certificate("the chain holds no certificate"))?
        .map_err(|_| AcmeError::Certificate("the chain is not valid PEM"))?;
    CertificateIdentifier::try_from(&leaf)
        .map(CertificateIdentifier::into_owned)
        .map_err(|_| AcmeError::Certificate("the leaf has no ARI identifier"))
}

/// Like `issue`, and when `replaces` holds the chain of the certificate this order renews,
/// tell the CA so (the ARI `replaces` field). Only pass a chain this account was issued.
///
/// DNS-01 records are removed once the order ends, on success and on failure; when the
/// future is dropped first, removal tasks are spawned on the current runtime.
pub async fn issue_replacing(
    account: &Account,
    names: &[String],
    challenge: Challenge,
    responder: &dyn Challenges,
    dns: Option<&DnsSolver>,
    replaces: Option<&str>,
) -> Result<Issued, AcmeError> {
    let mut txt = dns.map(DnsSolver::cleanup).unwrap_or_default();
    let result = order(
        account, names, challenge, responder, dns, replaces, &mut txt,
    )
    .await;
    txt.finish().await;
    result
}

/// The name a DNS-01 record for `name` goes at: a wildcard uses its base name.
pub(crate) fn challenge_fqdn(name: &str) -> String {
    let base = name.strip_prefix("*.").unwrap_or(name);
    format!(
        "_acme-challenge.{}",
        base.trim_end_matches('.').to_ascii_lowercase()
    )
}

/// The zone and provider for every DNS-01 record name of `names`, found before any CA order
/// is placed.
async fn dns_providers(
    dns: Option<&DnsSolver>,
    names: &[String],
) -> Result<HashMap<String, (Zone, Arc<dyn DnsProvider>)>, AcmeError> {
    let mut found = HashMap::new();
    for name in names {
        let fqdn = challenge_fqdn(name);
        if found.contains_key(&fqdn) {
            continue;
        }
        let no_provider = || AcmeError::NoDnsProvider { name: name.clone() };
        let solver = dns.ok_or_else(no_provider)?;
        let hit = match solver
            .provider_for_name(&fqdn)
            .await
            .map_err(AcmeError::DnsDiscovery)?
        {
            ZoneProvider::Served(zone, provider) => (zone, provider),
            ZoneProvider::NoProvider => return Err(no_provider()),
            ZoneProvider::ZoneNotFound => {
                return Err(AcmeError::ZoneNotFound { name: name.clone() });
            }
        };
        found.insert(fqdn, hit);
    }
    Ok(found)
}

async fn order(
    account: &Account,
    names: &[String],
    challenge: Challenge,
    responder: &dyn Challenges,
    dns: Option<&DnsSolver>,
    replaces: Option<&str>,
    txt: &mut TxtCleanup,
) -> Result<Issued, AcmeError> {
    let replaces = replaces.map(cert_id).transpose()?;
    let wanted = match challenge {
        Challenge::Dns01 => ChallengeType::Dns01,
        Challenge::Http01 => ChallengeType::Http01,
        Challenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
    };
    let providers = match challenge {
        Challenge::Dns01 => dns_providers(dns, names).await?,
        _ => HashMap::new(),
    };
    let identifiers: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut new_order = NewOrder::new(&identifiers);
    if let Some(id) = replaces {
        new_order = new_order.replaces(id);
    }
    let mut order = account.inner().new_order(&new_order).await?;
    let mut cleanup = Cleanup {
        responder,
        published: Vec::new(),
    };
    // DNS-01 records published, as (zone, name, value), for the propagation wait.
    let mut records: Vec<(Zone, String, String)> = Vec::new();

    let mut authorizations = order.authorizations();
    while let Some(result) = authorizations.next().await {
        let mut authz = result?;
        match authz.status {
            AuthorizationStatus::Valid => continue,
            AuthorizationStatus::Pending => {}
            _ => return Err(AcmeError::OrderInvalid),
        }
        let mut handle = authz
            .challenge(wanted.clone())
            .ok_or(AcmeError::ChallengeUnavailable)?;
        let key_auth = handle.key_authorization();
        let key = match challenge {
            Challenge::Dns01 => {
                // The identifier without its wildcard: `Display` would put `*.` back.
                let Identifier::Dns(base) = handle.identifier().identifier else {
                    return Err(AcmeError::Protocol(
                        "a DNS-01 identifier that is not a name",
                    ));
                };
                let fqdn = challenge_fqdn(base);
                let (zone, provider) = providers
                    .get(&fqdn)
                    .ok_or(AcmeError::Protocol("the CA asked for a name not ordered"))?;
                let value = key_auth.dns_value();
                // Registered before the add, so a cancel during it still removes the value.
                txt.push(provider.clone(), &zone.name, &fqdn, &value);
                provider
                    .add_txt(&zone.name, &fqdn, &value)
                    .await
                    .map_err(AcmeError::DnsProvider)?;
                records.push((zone.clone(), fqdn, value));
                // Validation waits until every record is on every nameserver.
                continue;
            }
            Challenge::Http01 => {
                let token = handle.token.clone();
                if !responder.http01_put(&token, key_auth.as_str()) {
                    return Err(AcmeError::ChallengeRefused);
                }
                Published::Http01(token)
            }
            Challenge::TlsAlpn01 => {
                let name = handle.identifier().to_string();
                let digest: [u8; 32] = key_auth
                    .digest()
                    .as_ref()
                    .try_into()
                    .map_err(|_| AcmeError::Protocol("unexpected key authorization digest"))?;
                if !responder.tls_alpn01_put(&name, digest) {
                    return Err(AcmeError::ChallengeRefused);
                }
                Published::TlsAlpn01(name, digest)
            }
        };
        cleanup.published.push(key);
        handle.set_ready().await?;
    }

    if challenge == Challenge::Dns01 && !records.is_empty() {
        let solver = dns.ok_or(AcmeError::Internal("DNS-01 without a solver"))?;
        solver.wait_propagated(&records).await?;
        // Every record is on every nameserver: now ask the CA to validate.
        let mut authorizations = order.authorizations();
        while let Some(result) = authorizations.next().await {
            let mut authz = result?;
            if authz.status != AuthorizationStatus::Pending {
                continue;
            }
            authz
                .challenge(ChallengeType::Dns01)
                .ok_or(AcmeError::ChallengeUnavailable)?
                .set_ready()
                .await?;
        }
    }

    let retry = retry_policy();
    if order.poll_ready(&retry).await? != OrderStatus::Ready {
        return Err(invalid_reason(&mut order).await);
    }
    let key_pem = Zeroizing::new(order.finalize().await?);
    let chain_pem = order.poll_certificate(&retry).await?;
    let info = cert_info(&chain_pem)?;
    check_names(&info.names, names)?;
    Ok(Issued {
        chain_pem,
        key_pem,
        not_after: info.not_after,
    })
}

/// The CA's suggested renewal window (ARI) for a certificate.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenewalWindow {
    pub start: OffsetDateTime,
    pub end: OffsetDateTime,
    pub explanation_url: Option<String>,
}

/// Ask the account's CA for the renewal window of the leaf of `chain_pem`. A CA without
/// ARI answers with `AcmeError::Protocol`.
pub async fn renewal_info(account: &Account, chain_pem: &str) -> Result<RenewalWindow, AcmeError> {
    let id = cert_id(chain_pem)?;
    let (info, _retry_after) = account.inner().renewal_info(&id).await?;
    if info.suggested_window.end <= info.suggested_window.start {
        return Err(AcmeError::Protocol(
            "the renewal window ends before it starts",
        ));
    }
    Ok(RenewalWindow {
        start: info.suggested_window.start,
        end: info.suggested_window.end,
        explanation_url: info.explanation_url,
    })
}

/// The leaf must cover exactly the names that were ordered, no more and no fewer.
fn check_names(issued: &[String], requested: &[String]) -> Result<(), AcmeError> {
    let norm = |names: &[String]| {
        let mut v: Vec<String> = names.iter().map(|n| n.to_ascii_lowercase()).collect();
        v.sort();
        v.dedup();
        v
    };
    if norm(issued) == norm(requested) {
        Ok(())
    } else {
        Err(AcmeError::Certificate(
            "the issued names differ from the requested names",
        ))
    }
}

/// Why an order went invalid: the problem type on the first failed challenge.
async fn invalid_reason(order: &mut instant_acme::Order) -> AcmeError {
    let mut authorizations = order.authorizations();
    while let Some(Ok(mut authz)) = authorizations.next().await {
        if let Ok(state) = authz.refresh().await {
            for c in &state.challenges {
                if let Some(problem) = &c.error {
                    return AcmeError::Challenge {
                        problem_type: problem.r#type.clone(),
                    };
                }
            }
        }
    }
    AcmeError::OrderInvalid
}

#[cfg(test)]
mod tests {
    use super::*;

    fn leaf_names(names: &[&str]) -> Vec<String> {
        let names: Vec<String> = names.iter().map(|n| n.to_string()).collect();
        let ck = rcgen::generate_simple_self_signed(names).unwrap();
        cert_info(&ck.cert.pem()).unwrap().names
    }

    fn v(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    /// Regression caught: a CA (or a bug) hands back a certificate for other names than
    /// ordered, and it is installed and served as if it covered the order.
    #[test]
    fn issued_names_must_equal_requested() {
        let issued = leaf_names(&["a.example", "b.example"]);
        assert!(check_names(&issued, &v(&["B.example", "a.example"])).is_ok());
        assert!(
            check_names(&issued, &v(&["a.example"])).is_err(),
            "extra name"
        );
        assert!(check_names(&issued, &v(&["a.example", "b.example", "c.example"])).is_err());
        assert!(check_names(&leaf_names(&["a.example"]), &v(&["x.example"])).is_err());
    }
}
