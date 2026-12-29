use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::fmt;

/// Settings needed to construct one payment offer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferSettings {
    pub network: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    pub asset_name: String,
    pub asset_version: String,
}

/// The resource being offered, without any query string in its URL.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ResourceInfo {
    pub url: String,
}

/// One set of payment terms accepted by the resource server.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequirements {
    pub scheme: String,
    pub network: String,
    pub amount: String,
    pub asset: String,
    pub pay_to: String,
    pub max_timeout_seconds: u64,
    pub extra: Value,
}

/// An x402 v2 payment challenge.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    pub x402_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub resource: ResourceInfo,
    pub accepts: Vec<PaymentRequirements>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extensions: Option<Value>,
}

impl PaymentRequired {
    /// An offer of the one `accepted` set of terms for `url`, with no error or extensions.
    /// `url` is taken as it is: it must have no query.
    pub fn new(url: &str, accepted: PaymentRequirements) -> PaymentRequired {
        PaymentRequired {
            x402_version: 2,
            error: None,
            resource: ResourceInfo {
                url: url.to_owned(),
            },
            accepts: vec![accepted],
            extensions: None,
        }
    }
}

/// Leaves `extensions` out: it carries the ticket.
impl fmt::Debug for PaymentRequired {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("PaymentRequired")
            .field("x402_version", &self.x402_version)
            .field("error", &self.error)
            .field("resource", &self.resource)
            .field("accepts", &self.accepts)
            .finish_non_exhaustive()
    }
}

/// The extension of an offer that carries a ticket. x402 clients send it back with the
/// payment. A payment is public once it is on chain; the ticket is not.
pub const TICKET_EXTENSION: &str = "anvil-ticket";

/// A new ticket, 32 hex digits. `None` without random bytes: offer without one.
pub fn ticket() -> Option<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes).ok()?;
    Some(format!("{:032x}", u128::from_be_bytes(bytes)))
}

/// The `extensions` of an offer with `ticket`.
pub fn ticket_extension(ticket: &str) -> Value {
    serde_json::json!({
        TICKET_EXTENSION: {
            "info": {"ticket": ticket},
            "schema": {
                "type": "object",
                "properties": {"ticket": {"type": "string"}},
                "required": ["ticket"],
            },
        }
    })
}

/// A client's signed payment authorization (the decoded `PAYMENT-SIGNATURE`). Only the
/// members modeled here are read; any other top-level member is ignored by this type, not
/// refused, and stays in the parsed JSON forwarded to the facilitator (see
/// `local::decode_signature`), except anvil's ticket (`local::take_ticket`). Only the inner `payload` is held to an exact shape: the
/// EIP-3009 `signature` and `authorization` (`local::local_check`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentPayload {
    pub x402_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub resource: Option<ResourceInfo>,
    pub accepted: PaymentRequirements,
    pub payload: Value,
}

/// A facilitator verification result. Unknown fields are intentionally ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct VerifyResponse {
    pub is_valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub invalid_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
}

/// A facilitator settlement result. Unknown fields are intentionally ignored.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct SettleResponse {
    pub success: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payer: Option<String>,
    #[serde(default)]
    pub transaction: String,
    #[serde(default)]
    pub network: String,
}

/// Builds the single `exact` payment offer supported by Anvil.
pub fn offer(settings: &OfferSettings, amount_atomic: u64, url: &str) -> PaymentRequired {
    let url = url.split(['?', '#']).next().unwrap_or_default();
    let accepted = PaymentRequirements {
        scheme: "exact".to_owned(),
        network: settings.network.clone(),
        amount: amount_atomic.to_string(),
        asset: settings.asset.clone(),
        pay_to: settings.pay_to.clone(),
        max_timeout_seconds: settings.max_timeout_seconds,
        extra: serde_json::json!({
            "name": settings.asset_name,
            "version": settings.asset_version,
        }),
    };
    PaymentRequired::new(url, accepted)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression caught: an offer printed with `{:?}` showing its ticket.
    #[test]
    fn debug_leaves_the_ticket_out() {
        let settings = OfferSettings {
            network: "n".into(),
            asset: "a".into(),
            pay_to: "p".into(),
            max_timeout_seconds: 60,
            asset_name: "USDC".into(),
            asset_version: "2".into(),
        };
        let mut terms = offer(&settings, 1, "https://a.test/x");
        terms.extensions = Some(ticket_extension("0123456789abcdef0123456789abcdef"));
        let shown = format!("{terms:?}");
        assert!(shown.starts_with("PaymentRequired {"), "not the offer");
        assert!(!shown.contains("0123456789abcdef"), "the ticket is shown");
        assert!(!shown.contains("extensions"), "extensions are shown");
    }
}
