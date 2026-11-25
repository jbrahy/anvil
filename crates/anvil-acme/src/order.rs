use crate::{Account, AcmeError, Challenge, Challenges, cert_info};
use instant_acme::{
    AuthorizationStatus, ChallengeType, Identifier, NewOrder, OrderStatus, RetryPolicy,
};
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

/// Order one certificate for `names` and answer `challenge` through `responder`.
pub async fn issue(
    account: &Account,
    names: &[String],
    challenge: Challenge,
    responder: &dyn Challenges,
) -> Result<Issued, AcmeError> {
    let wanted = match challenge {
        Challenge::Http01 => ChallengeType::Http01,
        Challenge::TlsAlpn01 => ChallengeType::TlsAlpn01,
    };
    let identifiers: Vec<Identifier> = names.iter().map(|n| Identifier::Dns(n.clone())).collect();
    let mut order = account
        .inner()
        .new_order(&NewOrder::new(&identifiers))
        .await?;
    let mut cleanup = Cleanup {
        responder,
        published: Vec::new(),
    };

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
