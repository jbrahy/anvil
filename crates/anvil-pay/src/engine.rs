//! The decision that a payment is good: [`Engine::verify`]. anvil is not trusted: what it
//! says is required is held against the helper's own config.
//!
//! Gas, fees, the day's budget, a stuck number and a blocked payer are not looked at here:
//! a returning customer must pass verify to be given the page again, so settle refuses for
//! those, before anything is signed.

use crate::chain::Chain;
use crate::config::{Config, GAS_LIMIT};
use crate::eth::{
    Address, Authorization, Domain, PayerSignature, recover_payer, transfer_call, unhex,
};
use crate::journal::State;
use anvil_x402::{PaymentPayload, PaymentRequirements, VerifyResponse, local_check};
use serde_json::Value;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, SystemTime};
use tokio::time::{Instant, timeout_at};

/// Within this a verify is answered: anvil waits 2 s.
pub const VERIFY_BUDGET: Duration = Duration::from_millis(1800);
/// The longest an authorization may still be valid for, in seconds: the longest a site's
/// config can ask. anvil holds each payment to its own site's, shorter limit.
pub const MAX_WINDOW: u64 = 86_400;

/// Why a payment is refused. Fixed text: anvil and its tests match on it.
pub mod reason {
    pub const INVALID_PAYMENT: &str = "invalid_payment";
    pub const ALREADY_USED: &str = "already_used";
    pub const INVALID_SIGNATURE: &str = "invalid_signature";
    pub const UNSUPPORTED_SIGNATURE: &str = "unsupported_signature";
    pub const PAYMENT_WOULD_FAIL: &str = "payment_would_fail";
    pub const CHAIN_UNAVAILABLE: &str = "chain_unavailable";
}

/// A refusal, and its payer once the signature has proven one.
struct Refusal {
    reason: &'static str,
    payer: Option<Address>,
}

/// A refusal before the signature is proven names nobody.
fn unproven(reason: &'static str) -> Refusal {
    Refusal {
        reason,
        payer: None,
    }
}

pub struct Engine {
    config: Config,
    domain: Domain,
    chain: Chain,
    /// Never held across an await.
    state: Arc<Mutex<State>>,
    /// The gas wallet, which sends what is simulated here.
    wallet: Address,
}

impl Engine {
    pub fn new(config: Config, chain: Chain, state: State, wallet: Address) -> Engine {
        let domain = Domain {
            name: config.asset_name.clone(),
            version: config.asset_version.clone(),
            chain_id: config.chain_id,
            token: config.asset,
        };
        Engine {
            config,
            domain,
            chain,
            state: Arc::new(Mutex::new(state)),
            wallet,
        }
    }

    /// Whether `payment` pays `required` and would be collected if sent now.
    pub async fn verify(
        &self,
        payment: &PaymentPayload,
        required: &PaymentRequirements,
    ) -> VerifyResponse {
        match self.judge(payment, required).await {
            Ok(payer) => VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                payer: Some(payer.to_string()),
            },
            Err(refusal) => VerifyResponse {
                is_valid: false,
                invalid_reason: Some(refusal.reason.to_owned()),
                payer: refusal.payer.map(|payer| payer.to_string()),
            },
        }
    }

    /// The payer of a good payment. Only the last step asks the providers, so a payment
    /// that is forged or already sent costs no call.
    async fn judge(
        &self,
        payment: &PaymentPayload,
        required: &PaymentRequirements,
    ) -> Result<Address, Refusal> {
        let deadline = Instant::now() + VERIFY_BUDGET;
        let invalid = || unproven(reason::INVALID_PAYMENT);
        if !self.ours(required) {
            return Err(invalid());
        }
        local_check(payment, required, SystemTime::now(), MAX_WINDOW).map_err(|_| invalid())?;
        let (authorization, signature) = read(&payment.payload).ok_or_else(invalid)?;

        // By the address the payment claims: there is no proven one yet, and it says no
        // more than the chain does.
        let used = self
            .state
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .find(authorization.from, &authorization.nonce)
            .is_some();
        if used {
            return Err(unproven(reason::ALREADY_USED));
        }

        // A smart wallet's signature has another length.
        if signature.len() != 2 + 2 * 65 {
            return Err(unproven(reason::UNSUPPORTED_SIGNATURE));
        }
        let invalid_signature = || unproven(reason::INVALID_SIGNATURE);
        let signature = PayerSignature::parse(signature).ok_or_else(invalid_signature)?;
        let payer = recover_payer(&authorization, &signature, &self.domain)
            .filter(|payer| *payer == authorization.from)
            .ok_or_else(invalid_signature)?;

        let call = transfer_call(&authorization, &signature);
        let simulated = self
            .chain
            .simulate(self.wallet, self.config.asset, &call, GAS_LIMIT);
        let refusal = |reason| Refusal {
            reason,
            payer: Some(payer),
        };
        match timeout_at(deadline, simulated).await {
            Ok(Ok(true)) => Ok(payer),
            Ok(Ok(false)) => Err(refusal(reason::PAYMENT_WOULD_FAIL)),
            Ok(Err(_)) | Err(_) => Err(refusal(reason::CHAIN_UNAVAILABLE)),
        }
    }

    /// Whether what anvil requires is something this helper collects. The amount is
    /// anvil's to choose, above zero.
    fn ours(&self, required: &PaymentRequirements) -> bool {
        let amount = &required.amount;
        required.scheme == "exact"
            && required.network == format!("eip155:{}", self.config.chain_id)
            && Address::parse(&required.asset) == Some(self.config.asset)
            && required.extra["name"] == self.config.asset_name.as_str()
            && required.extra["version"] == self.config.asset_version.as_str()
            && Address::parse(&required.pay_to).is_some_and(|to| self.config.pay_to.contains(&to))
            && amount.bytes().all(|b| b.is_ascii_digit())
            && amount.parse::<u128>().is_ok_and(|amount| amount > 0)
    }
}

/// The authorization and the signature's text, from a payload `local_check` has passed.
fn read(payload: &Value) -> Option<(Authorization, &str)> {
    let field = |name: &str| payload["authorization"][name].as_str();
    let mut nonce = [0; 32];
    if !unhex(field("nonce")?.strip_prefix("0x")?.as_bytes(), &mut nonce) {
        return None;
    }
    let authorization = Authorization {
        from: Address::parse(field("from")?)?,
        to: Address::parse(field("to")?)?,
        value: field("value")?.parse().ok()?,
        valid_after: field("validAfter")?.parse().ok()?,
        valid_before: field("validBefore")?.parse().ok()?,
        nonce,
    };
    let signature = payload["signature"].as_str()?;
    let digits = signature.strip_prefix("0x")?;
    let hex = digits.len() % 2 == 0 && digits.bytes().all(|b| b.is_ascii_hexdigit());
    hex.then_some((authorization, signature))
}
