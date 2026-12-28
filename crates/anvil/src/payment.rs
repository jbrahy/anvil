//! The x402 payment gate, shared by the HTTP/1 and HTTP/2 drivers.
//!
//! `gate` runs right after the decision and before anything goes upstream: a request the
//! `x402` action marked must carry a payment that passes the local checks and the
//! facilitator's verify, or it gets a 402 with the offer. A verified request runs as usual;
//! the driver calls `settle` once the response status is known and before the response head
//! is written. Only a 2xx or 3xx is settled, and a failed settle replaces the response with
//! a 402, so the resource is never sent unpaid. Payloads and signatures are never logged.
//!
//! Each authorization (payer and nonce) is recorded in the runtime's replay set before verify,
//! so of two requests carrying it only one reaches the facilitator. The entry is released
//! whenever nothing was charged (verify failed, the response was not settled, the
//! facilitator answered that settle failed and named no transaction, or settle was never
//! called) and kept until the authorization's `validBefore` plus the clock skew once it
//! was, or may have been: settle succeeded, it failed naming a transaction, or its call
//! failed or was cut short with the outcome unknown.

use crate::access_log::{OutcomeKind, X402Log};
use crate::core::{LocalParts, error_parts};
use crate::runtime::Runtime;
use anvil_policy::{CompiledX402, Decision, Outcome, RequestFacts};
use anvil_x402::{
    Claim, FacError, OfferSettings, PaymentRequirements, ReplayRefusal, SettleResponse,
    decode_signature, encode_header, local_check, offer, replay_key,
};
use bytes::Bytes;
use http::header::{ALLOW, CACHE_CONTROL, CONTENT_TYPE};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde_json::Value;
use std::time::SystemTime;

pub(crate) const PAYMENT_REQUIRED: HeaderName = HeaderName::from_static("payment-required");
pub(crate) const PAYMENT_RESPONSE: HeaderName = HeaderName::from_static("payment-response");
pub(crate) const PAYMENT_SIGNATURE: HeaderName = HeaderName::from_static("payment-signature");

/// A payment the facilitator verified, waiting for the response status.
pub(crate) struct Verified {
    /// The client's payment JSON as parsed (one value per key), sent to settle as verify
    /// was sent it: its inner `payload` is exactly EIP-3009, its other top-level members
    /// are forwarded unchecked.
    payload: Value,
    /// The terms anvil offered for this request (never the client's copy).
    offered: PaymentRequirements,
    /// The payer address verify reported.
    pub payer: Option<String>,
    /// The authorization's entry in the replay set; dropped unsettled, it is released.
    claim: Claim,
}

/// What the gate decided for one request.
pub(crate) enum Gate {
    /// No payment requirement.
    Free,
    /// An answer instead of the resource (a 402 with `PAYMENT-REQUIRED`, a 405 for a method
    /// that cannot be charged, or a 500), and the log value.
    Challenge(LocalParts, X402Log),
    Verified(Verified),
}

/// The access log's outcome for the decided outcome, kept on a 402 the gate writes.
fn decided(outcome: &Outcome) -> OutcomeKind {
    match outcome {
        Outcome::Proxy { .. } => OutcomeKind::Proxy,
        Outcome::Redirect { .. } => OutcomeKind::Redirect,
        Outcome::Respond { .. } => OutcomeKind::Respond,
        Outcome::Deny { .. } | Outcome::Tarpit { .. } => OutcomeKind::Deny,
        Outcome::Handler { .. } => OutcomeKind::Handler,
    }
}

fn settings(x: &CompiledX402) -> OfferSettings {
    OfferSettings {
        network: x.network.clone(),
        asset: x.asset.clone(),
        pay_to: x.pay_to.clone(),
        max_timeout_seconds: u64::from(x.max_timeout_seconds),
        asset_name: x.asset_name.clone(),
        asset_version: x.asset_version.clone(),
    }
}

/// A 402 built like any anvil-generated answer (`Date`, only the `always` set-header ops),
/// plus `name: value`, a JSON content type and `{"error": note}`. Never the resource.
fn payment_parts(
    decision: &Decision,
    facts: &RequestFacts<'_>,
    name: HeaderName,
    value: HeaderValue,
    note: &str,
) -> LocalParts {
    let mut parts = error_parts(StatusCode::PAYMENT_REQUIRED, Some(decision), Some(facts));
    parts.headers.insert(name, value);
    parts
        .headers
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    parts
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    parts.body = Bytes::from(serde_json::json!({ "error": note }).to_string());
    parts.outcome = decided(&decision.outcome);
    parts
}

/// The port in a validated Host value (`name:port` or `[v6]:port`), if any.
fn port(host_header: &HeaderValue) -> Option<&str> {
    let raw = host_header.to_str().ok()?;
    let (_, port) = raw.rsplit_once(':')?;
    (!port.is_empty() && port.bytes().all(|b| b.is_ascii_digit())).then_some(port)
}

/// `scheme://host[:port]/path`: the port only when it is not the scheme's default.
fn resource_url(scheme: &str, facts: &RequestFacts<'_>, host_header: &HeaderValue) -> String {
    let default = if scheme == "https" { "443" } else { "80" };
    let host = facts.host.as_str();
    let path = facts.path.raw();
    match port(host_header) {
        Some(p) if p != default => format!("{scheme}://{host}:{p}{path}"),
        _ => format!("{scheme}://{host}{path}"),
    }
}

/// Drops payment headers an upstream set on a gated request's response; only anvil writes
/// them.
pub(crate) fn strip_upstream(headers: &mut HeaderMap) {
    headers.remove(PAYMENT_REQUIRED);
    headers.remove(PAYMENT_RESPONSE);
}

/// Finishes a paid response: `receipt` as `PAYMENT-RESPONSE`, and `private` added to its
/// `Cache-Control`, so no shared cache stores it and serves it unpaid. `private` wins over
/// a `public` beside it (RFC 9111 section 3), so the origin's directives stay. Headers that
/// tell a CDN to ignore `Cache-Control` are dropped.
pub(crate) fn mark_paid(headers: &mut HeaderMap, receipt: HeaderValue) {
    headers.insert(PAYMENT_RESPONSE, receipt);
    headers.remove("cdn-cache-control");
    headers.remove("surrogate-control");
    let mut value = Vec::new();
    for v in headers.get_all(CACHE_CONTROL) {
        value.extend_from_slice(v.as_bytes());
        value.extend_from_slice(b", ");
    }
    value.extend_from_slice(b"private");
    let private = HeaderValue::from_static("private");
    let value = HeaderValue::from_bytes(&value).unwrap_or(private);
    headers.insert(CACHE_CONTROL, value);
}

/// Checks the request's payment. `scheme` is the client-facing `http` or `https` and
/// `host_header` the request's validated Host (or `:authority`); the offer is for
/// `scheme://host[:port]/path`, with no query. Only GET and HEAD can be charged: any other
/// method on a request the decision marked for payment gets 405 with `Allow: GET, HEAD`,
/// never the resource. `Deny` never reaches here with a payment.
pub(crate) async fn gate(
    rt: &Runtime,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    scheme: &str,
    host_header: &HeaderValue,
) -> Gate {
    let Some(payment) = &decision.payment else {
        return Gate::Free;
    };
    if facts.method != Method::GET && facts.method != Method::HEAD {
        let mut parts = error_parts(StatusCode::METHOD_NOT_ALLOWED, Some(decision), Some(facts));
        parts
            .headers
            .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
        parts.outcome = decided(&decision.outcome);
        return Gate::Challenge(parts, X402Log::MethodNotAllowed);
    }
    let (Some(x), Some(facilitator), Some(replay)) = (
        rt.policy.x402(),
        rt.facilitator.as_ref(),
        rt.replay.as_ref(),
    ) else {
        // A payment is only ever set with an `[x402]` section, which always builds a
        // facilitator and the replay set. Fail closed rather than serve the resource.
        let mut parts = error_parts(
            StatusCode::INTERNAL_SERVER_ERROR,
            Some(decision),
            Some(facts),
        );
        parts.outcome = decided(&decision.outcome);
        return Gate::Challenge(parts, X402Log::FacilitatorError);
    };
    let url = resource_url(scheme, facts, host_header);
    let mut terms = offer(&settings(x), payment.amount_atomic, &url);
    let offered = terms.accepts[0].clone();
    let mut challenge = |error: Option<String>, log: X402Log| {
        let note = error
            .clone()
            .unwrap_or_else(|| "payment required".to_owned());
        terms.error = error;
        let value = encode_header(&terms);
        Gate::Challenge(
            payment_parts(decision, facts, PAYMENT_REQUIRED, value, &note),
            log,
        )
    };
    let Some(header) = facts.headers.get(PAYMENT_SIGNATURE) else {
        return challenge(None, X402Log::Challenged);
    };
    // Checked here: `x402Version`, the `accepted` terms against the offer, and the inner
    // `payload` (exactly EIP-3009). Other top-level members are not checked; they reach the
    // facilitator in `raw`, the parsed JSON.
    let (payload, raw) = match decode_signature(header) {
        Ok(p) => p,
        Err(r) => return challenge(Some(r.to_string()), X402Log::Invalid),
    };
    let now = SystemTime::now();
    let window = u64::from(x.max_authorization_seconds);
    if let Err(r) = local_check(&payload, &offered, now, window) {
        return challenge(Some(r.to_string()), X402Log::Invalid);
    }
    let (key, valid_before) = match replay_key(&payload) {
        Ok(k) => k,
        Err(r) => return challenge(Some(r.to_string()), X402Log::Invalid),
    };
    // Before verify, so a duplicate in flight is refused here and never reaches the
    // facilitator. Every return below that is not `Verified` drops the claim: released.
    let claim = match replay.claim(key, valid_before, now, x.replay_capacity) {
        Ok(c) => c,
        Err(r) => {
            let log = match r {
                ReplayRefusal::InUse => X402Log::Replayed,
                ReplayRefusal::Full => X402Log::ReplayFull,
            };
            return challenge(Some(r.to_string()), log);
        }
    };
    match facilitator.verify(&raw, &offered).await {
        Err(e) => challenge(Some(e.to_string()), X402Log::FacilitatorError),
        Ok(v) if !v.is_valid => {
            let reason = v
                .invalid_reason
                .unwrap_or_else(|| "payment invalid".to_owned());
            challenge(Some(reason), X402Log::Invalid)
        }
        Ok(v) => Gate::Verified(Verified {
            payload: raw,
            offered,
            payer: v.payer,
            claim,
        }),
    }
}

/// The result of settling a verified payment once the response status is known.
pub(crate) enum Settled {
    /// Send the response with this `PAYMENT-RESPONSE`.
    Paid {
        header: HeaderValue,
        payer: Option<String>,
    },
    /// Discard the response and send this 402 instead.
    Failed {
        parts: LocalParts,
        payer: Option<String>,
    },
    /// Not a 2xx or 3xx: sent as is, nothing charged.
    Skipped,
}

impl Settled {
    pub(crate) fn log(&self) -> X402Log {
        match self {
            Settled::Paid { .. } => X402Log::Paid,
            Settled::Failed { .. } => X402Log::SettleFailed,
            Settled::Skipped => X402Log::NotSettled,
        }
    }

    /// The payer to log: settle's, else verify's.
    pub(crate) fn payer(&self) -> Option<&str> {
        match self {
            Settled::Paid { payer, .. } | Settled::Failed { payer, .. } => payer.as_deref(),
            Settled::Skipped => None,
        }
    }
}

/// Settles `paid` for a response with `status`. Call before the response head is written.
pub(crate) async fn settle(
    rt: &Runtime,
    paid: &Verified,
    status: StatusCode,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> Settled {
    if !(status.is_success() || status.is_redirection()) {
        // Nothing charged: the same authorization may be tried again.
        paid.claim.release();
        return Settled::Skipped;
    }
    let result = match rt.facilitator.as_ref() {
        Some(f) => {
            // From here the authorization may be charged, even if this future is dropped
            // during the call: its entry stays until it expires.
            paid.claim.keep();
            f.settle(&paid.payload, &paid.offered).await
        }
        None => Err(FacError::Transport),
    };
    let mut answer = match result {
        Ok(s) if s.success => {
            let payer = s.payer.clone().or_else(|| paid.payer.clone());
            return Settled::Paid {
                header: encode_header(&s),
                payer,
            };
        }
        Ok(s) => {
            // The facilitator answered that it did not settle. Released only when it names no
            // transaction: one it did send may still land on chain, so that entry is kept.
            if s.transaction.is_empty() {
                paid.claim.release();
            }
            s
        }
        Err(e) => {
            // `Busy` made no call. Any other error may have settled on chain: kept. That
            // includes a `Bad` from a local failure before any I/O (building the request or
            // its auth header): nothing was sent then, but keeping the entry errs safe, since
            // the cost is only that the payer signs a new authorization.
            if e == FacError::Busy {
                paid.claim.release();
            }
            unanswered(e, &paid.offered.network)
        }
    };
    let reason = answer
        .error_reason
        .get_or_insert_with(|| "settle failed".to_owned())
        .clone();
    let payer = answer.payer.clone().or_else(|| paid.payer.clone());
    let parts = payment_parts(
        decision,
        facts,
        PAYMENT_RESPONSE,
        encode_header(&answer),
        &reason,
    );
    Settled::Failed { parts, payer }
}

/// The failed settlement to report when the facilitator gave no answer. Only `Busy` is known
/// not to have settled, because no call was made; for any other error the facilitator may
/// have settled on chain before failing to answer.
fn unanswered(error: FacError, network: &str) -> SettleResponse {
    let reason = match error {
        FacError::Busy => "facilitator_busy",
        _ => "settle_outcome_unknown",
    };
    SettleResponse {
        success: false,
        error_reason: Some(reason.to_owned()),
        payer: None,
        transaction: String::new(),
        network: network.to_owned(),
    }
}

/// `settle` for a locally generated answer: the parts to send, the log value and the payer.
pub(crate) async fn settle_local(
    rt: &Runtime,
    paid: &Verified,
    mut parts: LocalParts,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> (LocalParts, X402Log, Option<String>) {
    let settled = settle(rt, paid, parts.status, decision, facts).await;
    let log = settled.log();
    let payer = settled.payer().map(str::to_owned);
    match settled {
        Settled::Paid { header, .. } => {
            mark_paid(&mut parts.headers, header);
        }
        Settled::Failed { parts: p, .. } => parts = p,
        Settled::Skipped => {}
    }
    (parts, log, payer)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression caught: a settle refused for the in-flight cap is reported as
    /// `settle_outcome_unknown`, telling the payer a payment may have gone through when no
    /// call was made; or a real transport failure is reported as safe.
    #[test]
    fn unanswered_reasons() {
        let busy = unanswered(FacError::Busy, "eip155:8453");
        assert!(!busy.success);
        assert_eq!(busy.error_reason.as_deref(), Some("facilitator_busy"));
        assert_eq!(busy.network, "eip155:8453");
        for e in [FacError::Timeout, FacError::Transport, FacError::Bad] {
            assert_eq!(
                unanswered(e, "n").error_reason.as_deref(),
                Some("settle_outcome_unknown")
            );
        }
    }
}
