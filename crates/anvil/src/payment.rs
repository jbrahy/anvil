//! The x402 payment gate, shared by the HTTP/1 and HTTP/2 drivers.
//!
//! `gate` runs right after the decision and before anything goes upstream: a request the
//! `x402` action marked must carry a payment that passes the local checks and the
//! facilitator's verify, or it gets a 402 with the offer. A verified request runs as usual;
//! the driver calls `settle` once the response status is known and before the response head
//! is written. Only a 2xx or 3xx is settled, and a failed settle replaces the response with
//! a 402, so the resource is never sent unpaid. Payloads and signatures are never logged.
//!
//! With `[x402] payment_auth` an https request is offered, and may use, the IETF `Payment`
//! authentication scheme too. A credential of that scheme is turned into the x402 payment
//! it stands for, and from there on the two take one path; only the answers differ.
//!
//! Each authorization (payer and nonce) is recorded in the runtime's replay set before verify,
//! so of two requests carrying it only one reaches the facilitator. The entry is released
//! whenever nothing was charged (verify failed, the response was not settled, the
//! facilitator answered that settle failed and named no transaction, or settle was never
//! called) and kept until the authorization's `validBefore` plus the clock skew once it
//! was, or may have been: settle succeeded, it failed naming a transaction, or its call
//! failed or was cut short with the outcome unknown.

use crate::access_log::{OutcomeKind, PaymentProtocol, X402Log};
use crate::core::{LocalParts, error_parts};
use crate::runtime::Runtime;
use anvil_policy::{CompiledX402, Decision, Outcome, RequestFacts};
use anvil_x402::auth_scheme::{self, AuthReject, PAYMENT_AUTHORIZATION, PAYMENT_RECEIPT, Terms};
use anvil_x402::{
    Claim, FacError, LocalReject, OfferSettings, PaymentPayload, PaymentRequirements,
    ReplayRefusal, SettleResponse, decode_signature, encode_header, local_check, offer, replay_key,
    take_ticket, ticket, ticket_extension,
};
use bytes::Bytes;
use http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde_json::Value;
use std::time::{Duration, SystemTime};

pub(crate) const PAYMENT_REQUIRED: HeaderName = HeaderName::from_static("payment-required");
pub(crate) const PAYMENT_RESPONSE: HeaderName = HeaderName::from_static("payment-response");
pub(crate) const PAYMENT_SIGNATURE: HeaderName = HeaderName::from_static("payment-signature");

/// When a client may try again after a fault that was not its own.
const RETRY_SECONDS: HeaderValue = HeaderValue::from_static("5");

/// How a payment came in, and so how it is answered.
pub(crate) enum Via {
    X402,
    /// With the id of the challenge it answered.
    Payment(String),
}

impl Via {
    pub(crate) fn protocol(&self) -> PaymentProtocol {
        match self {
            Via::X402 => PaymentProtocol::X402,
            Via::Payment(_) => PaymentProtocol::Payment,
        }
    }
}

/// A payment the facilitator verified, waiting for the response status.
pub(crate) struct Verified {
    /// The client's payment JSON as parsed (one value per key), sent to settle as verify
    /// was sent it: its inner `payload` is exactly EIP-3009, its other top-level members
    /// are forwarded unchecked.
    payload: Value,
    /// The terms anvil offered for this request (never the client's copy).
    offered: PaymentRequirements,
    /// The URL it was offered for.
    url: String,
    pub via: Via,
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
    /// that cannot be charged, a 400 for two payments, or a 500), the log value, and the
    /// protocol of the payment it refuses.
    Challenge(LocalParts, X402Log, Option<PaymentProtocol>),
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

/// A refusal built like any anvil-generated answer (`Date`, only the `always` set-header
/// ops), plus `headers` and a JSON body: with `problem` (the last part of a problem type of
/// the `Payment` scheme) an RFC 9457 one, else `{"error": note}`. Never the resource.
fn payment_parts(
    status: StatusCode,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    headers: impl IntoIterator<Item = (HeaderName, HeaderValue)>,
    note: &str,
    problem: Option<&str>,
) -> LocalParts {
    let mut parts = error_parts(status, Some(decision), Some(facts));
    let (kind, body) = match problem {
        None => ("application/json", serde_json::json!({ "error": note })),
        Some(problem) => (
            "application/problem+json",
            serde_json::json!({
                "type": format!("https://paymentauth.org/problems/{problem}"),
                "title": status.canonical_reason(),
                "status": status.as_u16(),
                "detail": note,
            }),
        ),
    };
    for (name, value) in headers {
        parts.headers.insert(name, value);
    }
    parts
        .headers
        .insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    parts
        .headers
        .insert(CONTENT_TYPE, HeaderValue::from_static(kind));
    parts.body = Bytes::from(body.to_string());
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

/// The terms as the `Payment` scheme states them. `None` when it is not offered: without
/// `payment_auth`, and on plain http, where the scheme may not be used.
fn auth_terms<'a>(
    rt: &Runtime,
    offered: &'a PaymentRequirements,
    url: &'a str,
) -> Option<Terms<'a>> {
    rt.challenge_keys.as_ref()?;
    let realm = url.strip_prefix("https://")?.split('/').next()?;
    Some(Terms {
        offered,
        decimals: rt.policy.x402()?.asset_decimals,
        url,
        realm,
    })
}

/// A fresh `WWW-Authenticate: Payment` for every 402 of a request the scheme is offered on.
/// It asks for the credential in `Payment-Authorization` when the request has a login in
/// `Authorization`, so paying does not cost the client its login.
fn challenge_header(
    rt: &Runtime,
    terms: Option<&Terms<'_>>,
    facts: &RequestFacts<'_>,
) -> Option<(HeaderName, HeaderValue)> {
    let mut sent = facts.headers.get_all(AUTHORIZATION).iter();
    let login = sent.any(|v| !auth_scheme::is_payment(v));
    let terms = terms?;
    let open = Duration::from_secs(terms.offered.max_timeout_seconds);
    let expires = SystemTime::now() + open;
    let value = auth_scheme::challenge(rt.challenge_keys.as_ref()?, terms, expires, login)?;
    Some((WWW_AUTHENTICATE, value))
}

/// Drops the payment from a gated request's headers: it is a bearer instrument, so no
/// upstream, handler or auth service (nor its logs) sees it. A login beside it stays.
pub(crate) fn strip_request(headers: &mut HeaderMap, decision: &Decision) {
    if let Some(payment) = &decision.payment {
        headers.remove(PAYMENT_SIGNATURE);
        if payment.auth_scheme {
            auth_scheme::strip_credentials(headers);
        }
    }
}

/// Drops payment headers an upstream set on a gated request's response; only anvil writes
/// them.
pub(crate) fn strip_upstream(headers: &mut HeaderMap, decision: &Decision) {
    if let Some(payment) = &decision.payment {
        headers.remove(PAYMENT_REQUIRED);
        headers.remove(PAYMENT_RESPONSE);
        if payment.auth_scheme {
            headers.remove(PAYMENT_RECEIPT);
        }
    }
}

/// Finishes a paid response: its `receipt` header, and [`keep_private`], so that no shared
/// cache serves it unpaid.
pub(crate) fn mark_paid(headers: &mut HeaderMap, receipt: (HeaderName, HeaderValue)) {
    headers.insert(receipt.0, receipt.1);
    keep_private(headers);
}

/// [`keep_private`] for any answer to a gated request that carried a payment in
/// `Payment-Authorization`. The scheme asks for it: caches keep answers to `Authorization`
/// to themselves, but do not know this field.
pub(crate) fn guard_alternate(
    headers: &mut HeaderMap,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) {
    let on = decision.payment.as_ref().is_some_and(|p| p.auth_scheme);
    if on && facts.headers.contains_key(PAYMENT_AUTHORIZATION) {
        keep_private(headers);
    }
}

/// Adds `private` to `Cache-Control`. It wins over a `public` beside it (RFC 9111 section
/// 3), so the origin's directives stay. Headers that tell one shared cache to ignore
/// `Cache-Control` are dropped: RFC 9213's `CDN-Cache-Control` and its vendor forms, and
/// the older `Surrogate-Control`, `Edge-Control` and nginx's `X-Accel-Expires`.
fn keep_private(headers: &mut HeaderMap) {
    let overrides = |n: &HeaderName| {
        let n = n.as_str();
        n.ends_with("cdn-cache-control")
            || ["surrogate-control", "edge-control", "x-accel-expires"].contains(&n)
    };
    let found: Vec<_> = headers.keys().filter(|n| overrides(n)).cloned().collect();
    for name in found {
        headers.remove(name);
    }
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

/// The problem type of a payment the local checks refuse.
fn problem(reject: LocalReject) -> &'static str {
    match reject {
        LocalReject::Expired => "payment-expired",
        LocalReject::MalformedAuthorization => "invalid-payload",
        _ => "verification-failed",
    }
}

/// A `Payment` credential as the x402 payment it stands for, checked against the challenge
/// it answers, or why not: the note and the problem type. `auth` is `None` on plain http.
fn read_credential(
    rt: &Runtime,
    value: &HeaderValue,
    alternate: bool,
    auth: Option<&Terms<'_>>,
) -> Result<(PaymentPayload, Value, Via), (String, &'static str)> {
    let refused = |r: AuthReject| (r.to_string(), r.problem());
    let (Some(keys), Some(auth)) = (&rt.challenge_keys, auth) else {
        let note = "payment credentials are accepted over https only";
        return Err((note.to_owned(), "invalid-challenge"));
    };
    let credential = auth_scheme::decode(value, alternate).map_err(refused)?;
    let (payload, raw) =
        auth_scheme::check(keys, &credential, auth, SystemTime::now()).map_err(refused)?;
    Ok((payload, raw, Via::Payment(credential.id().to_owned())))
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
        return Gate::Challenge(parts, X402Log::MethodNotAllowed, None);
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
        return Gate::Challenge(parts, X402Log::FacilitatorError, None);
    };
    let url = resource_url(scheme, facts, host_header);
    let mut terms = offer(&settings(x), payment.amount_atomic, &url);
    let offered = terms.accepts[0].clone();
    let auth = auth_terms(rt, &offered, &url);
    // A 402: `error` is null when no payment came. `problem` is used unless the client pays
    // by x402, whose answers are the same with and without the `Payment` scheme.
    let mut refuse = |sent: Option<PaymentProtocol>, error: Option<String>, problem, log| {
        let note = error
            .clone()
            .unwrap_or_else(|| "payment required".to_owned());
        terms.error = error;
        terms.extensions = ticket().map(|t| ticket_extension(&t));
        let own_fault = !matches!(log, X402Log::FacilitatorError | X402Log::ReplayFull);
        let problem = (auth.is_some() && sent != Some(PaymentProtocol::X402)).then_some(problem);
        let headers = [
            Some((PAYMENT_REQUIRED, encode_header(&terms))),
            challenge_header(rt, auth.as_ref(), facts),
            (problem.is_some() && !own_fault).then_some((RETRY_AFTER, RETRY_SECONDS)),
        ];
        let status = StatusCode::PAYMENT_REQUIRED;
        let headers = headers.into_iter().flatten();
        let parts = payment_parts(status, decision, facts, headers, &note, problem);
        Gate::Challenge(parts, log, sent)
    };
    // Without `payment_auth` a `Payment` credential is no concern of anvil's.
    let on = rt.challenge_keys.is_some();
    let mut credentials = auth_scheme::credentials(facts.headers).filter(|_| on);
    let credential = credentials.next();
    let signature = facts.headers.get(PAYMENT_SIGNATURE);
    // Never guess which of two payments to charge.
    let signatures = facts.headers.get_all(PAYMENT_SIGNATURE).iter().count();
    if credentials.next().is_some()
        || (credential.is_some() && signature.is_some())
        || (on && signatures > 1)
    {
        let note = "more than one payment in the request";
        let status = StatusCode::BAD_REQUEST;
        let parts = payment_parts(status, decision, facts, [], note, Some("bad-request"));
        return Gate::Challenge(parts, X402Log::Invalid, None);
    }
    let read = match (credential, signature) {
        (None, None) => return refuse(None, None, "payment-required", X402Log::Challenged),
        (Some((value, alternate)), _) => read_credential(rt, value, alternate, auth.as_ref())
            .map_err(|(note, problem)| (PaymentProtocol::Payment, note, problem)),
        // Checked here: `x402Version`, the `accepted` terms against the offer, and the inner
        // `payload` (exactly EIP-3009). Other top-level members are not checked; they reach
        // the facilitator in `raw`, the parsed JSON, all but anvil's ticket.
        (None, Some(header)) => decode_signature(header)
            .map(|(payload, mut raw)| {
                take_ticket(&mut raw);
                (payload, raw, Via::X402)
            })
            .map_err(|r| (PaymentProtocol::X402, r.to_string(), "malformed-credential")),
    };
    let (payload, raw, via) = match read {
        Ok(p) => p,
        Err((sent, note, problem)) => {
            return refuse(Some(sent), Some(note), problem, X402Log::Invalid);
        }
    };
    let sent = Some(via.protocol());
    let now = SystemTime::now();
    let window = u64::from(x.max_authorization_seconds);
    if let Err(r) = local_check(&payload, &offered, now, window) {
        return refuse(sent, Some(r.to_string()), problem(r), X402Log::Invalid);
    }
    let (key, valid_before) = match replay_key(&payload) {
        Ok(k) => k,
        Err(r) => return refuse(sent, Some(r.to_string()), problem(r), X402Log::Invalid),
    };
    // Before verify, so a duplicate in flight is refused here and never reaches the
    // facilitator. Every return below that is not `Verified` drops the claim: released.
    let claim = match replay.claim(key, valid_before, now, x.replay_capacity) {
        Ok(c) => c,
        Err(r) => {
            let (problem, log) = match r {
                ReplayRefusal::InUse => ("invalid-challenge", X402Log::Replayed),
                ReplayRefusal::Full => ("verification-failed", X402Log::ReplayFull),
            };
            return refuse(sent, Some(r.to_string()), problem, log);
        }
    };
    match facilitator.verify(&raw, &offered).await {
        Err(e) => {
            let log = X402Log::FacilitatorError;
            refuse(sent, Some(e.to_string()), "verification-failed", log)
        }
        Ok(v) if !v.is_valid => {
            let reason = v
                .invalid_reason
                .unwrap_or_else(|| "payment invalid".to_owned());
            refuse(sent, Some(reason), "verification-failed", X402Log::Invalid)
        }
        Ok(v) => Gate::Verified(Verified {
            payload: raw,
            offered,
            url,
            via,
            payer: v.payer,
            claim,
        }),
    }
}

/// The result of settling a verified payment once the response status is known.
pub(crate) enum Settled {
    /// Send the response with this header.
    Paid {
        receipt: (HeaderName, HeaderValue),
        payer: Option<String>,
    },
    /// Discard the response and send this instead: a 402, or a 500 to a `Payment` client
    /// whose payment may have gone through.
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
            let receipt = match &paid.via {
                Via::X402 => (PAYMENT_RESPONSE, encode_header(&s)),
                Via::Payment(id) => {
                    let (network, now) = (&paid.offered.network, SystemTime::now());
                    let value = auth_scheme::receipt(id, network, &s.transaction, now);
                    (PAYMENT_RECEIPT, value)
                }
            };
            return Settled::Paid { receipt, payer };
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
    let mut reason = answer
        .error_reason
        .get_or_insert_with(|| "settle failed".to_owned())
        .clone();
    let payer = answer.payer.clone().or_else(|| paid.payer.clone());
    let Via::Payment(_) = &paid.via else {
        // As without `payment_auth`: a challenge here would be one more way to pay again.
        let value = (PAYMENT_RESPONSE, encode_header(&answer));
        let status = StatusCode::PAYMENT_REQUIRED;
        let parts = payment_parts(status, decision, facts, [value], &reason, None);
        return Settled::Failed { parts, payer };
    };
    let parts = if reason == UNKNOWN || !answer.transaction.is_empty() {
        // A 402 has to carry a fresh challenge, and client libraries pay that at once, by
        // themselves: up to three charges for one call. So a 500, with nothing to pay.
        if !answer.transaction.is_empty() {
            reason = format!("{reason}: {}", answer.transaction);
        }
        reason.push_str(": this payment may have gone through, check before paying again");
        let status = StatusCode::INTERNAL_SERVER_ERROR;
        let problem = Some("internal-payment-error");
        payment_parts(status, decision, facts, [], &reason, problem)
    } else {
        let auth = auth_terms(rt, &paid.offered, &paid.url);
        let fresh = challenge_header(rt, auth.as_ref(), facts);
        let retry = (reason == BUSY).then_some((RETRY_AFTER, RETRY_SECONDS));
        let headers = fresh.into_iter().chain(retry);
        let status = StatusCode::PAYMENT_REQUIRED;
        let problem = Some("verification-failed");
        payment_parts(status, decision, facts, headers, &reason, problem)
    };
    Settled::Failed { parts, payer }
}

const BUSY: &str = "facilitator_busy";
const UNKNOWN: &str = "settle_outcome_unknown";

/// The failed settlement to report when the facilitator gave no answer. Only `Busy` is known
/// not to have settled, because no call was made; for any other error the facilitator may
/// have settled on chain before failing to answer.
fn unanswered(error: FacError, network: &str) -> SettleResponse {
    let reason = match error {
        FacError::Busy => BUSY,
        _ => UNKNOWN,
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
        Settled::Paid { receipt, .. } => {
            mark_paid(&mut parts.headers, receipt);
        }
        Settled::Failed { parts: p, .. } => parts = p,
        Settled::Skipped => guard_alternate(&mut parts.headers, decision, facts),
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
