use serde::{Deserialize, Serialize};
use serde_json::Value;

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
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct PaymentRequired {
    pub x402_version: u32,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    pub resource: ResourceInfo,
    pub accepts: Vec<PaymentRequirements>,
}

/// A client's signed payment authorization (the decoded `PAYMENT-SIGNATURE`). Only the
/// members modeled here are read; any other top-level member is ignored by this type, not
/// refused, and stays in the parsed JSON forwarded to the facilitator (see
/// `local::decode_signature`). Only the inner `payload` is held to an exact shape: the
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
    PaymentRequired {
        x402_version: 2,
        error: None,
        resource: ResourceInfo {
            url: url.split(['?', '#']).next().unwrap_or_default().to_owned(),
        },
        accepts: vec![PaymentRequirements {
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
        }],
    }
}
