//! The x402 payment gate, shared by the HTTP/1 and HTTP/2 drivers.
//!
//! `gate` runs right after the decision and before anything goes upstream: a request the
//! `x402` action marked must carry a payment that passes the local checks and the
//! facilitator's verify, or it gets a 402 with the offer. A verified request runs as usual;
//! the driver calls `settle` once the response status is known and before the response head
//! is written. Only a 2xx or 3xx is settled, and a settle without success replaces the
//! response, so the resource is never sent unpaid. One exception to the order: asking again
//! about an unresolved payment (below) is a settle call the gate makes itself, so it can
//! collect before the site is contacted and whatever the site then answers. Payloads and
//! signatures are never logged.
//!
//! With `[x402] payment_auth` an https request is offered, and may use, the IETF `Payment`
//! authentication scheme too. A credential of that scheme is turned into the x402 payment
//! it stands for, and from there on the two take one path; only the answers differ.
//!
//! Each authorization (payer and nonce) is recorded in the runtime's replay set before verify,
//! so of two requests carrying it only one reaches the facilitator. The entry is released
//! whenever nothing was charged (verify failed, the response was not settled, the
//! facilitator refused to settle for certain, or settle was never called) and kept once it
//! was, or may have been.
//!
//! The settle call runs in a task of its own, so its end is recorded even when the request
//! is dropped; if nobody is waiting for the answer then, a paid or unresolved end is written
//! to stderr with the payer and the transaction. The record also says which payer paid for
//! what: a second authorization from that payer for the same page is not settled while the
//! first is unresolved (the client is told it is pending) or once it was paid (the page
//! again, at no charge).
//!
//! So a paid page can be had again for 10 minutes, two ways: the same payment with its
//! ticket or challenge id, before any check of it, and a new payment from the same wallet,
//! once verify says it is valid. While the first is unresolved, either asks the facilitator
//! about it again, with the payment sent then and never with anything the client sent since.
//! The request that learns it is paid is logged `paid`, whatever becomes of it after; later
//! ones are `repeat`.

use crate::access_log::{OutcomeKind, PaymentProtocol, X402Log};
use crate::core::{LocalParts, error_parts};
use crate::drain::{Drain, note};
use crate::runtime::Runtime;
use anvil_policy::{CompiledX402, Decision, Outcome, RequestFacts};
use anvil_x402::auth_scheme::{
    self, AuthReject, Credential, PAYMENT_AUTHORIZATION, PAYMENT_RECEIPT, Terms,
};
use anvil_x402::{
    Begin, Claim, End, FacError, Kept, LocalReject, OfferSettings, PaymentPayload, PaymentRequired,
    PaymentRequirements, Purchase, Reask, ReplayKey, ReplayRefusal, Secret, SettleResponse,
    Settling, Standing, decode_signature, encode_header, local_check, offer, replay_key,
    take_ticket, ticket, ticket_extension,
};
use bytes::Bytes;
use http::header::{
    ALLOW, AUTHORIZATION, CACHE_CONTROL, CONTENT_TYPE, RETRY_AFTER, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};
use serde_json::Value;
use std::future::Future;
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use tokio::sync::oneshot;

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
    /// What is being paid for.
    buy: Purchase,
    /// The hash of the ticket or challenge id the payment carried.
    secret: Option<Secret>,
    /// The authorization's entry in the replay set; dropped unsettled, it is released.
    /// `None` only beside `prior`.
    claim: Option<Claim>,
    /// The answer of a payment already made for this page: there is nothing to settle.
    prior: Option<SettleResponse>,
    /// This request asked and learned `prior`: it is the sale, and is logged `paid`.
    late: bool,
    /// Held by the settle task, so that a drain waits for it.
    drain: Arc<Drain>,
}

/// What the gate decided for one request.
pub(crate) enum Gate {
    /// No payment requirement.
    Free,
    /// An answer instead of the resource (a 402 with `PAYMENT-REQUIRED`, a 405 for a method
    /// that cannot be charged, a 400 for two payments, or a 500), what the log says of it,
    /// and the protocol of the payment it refuses.
    Challenge(LocalParts, Box<SettleNote>, Option<PaymentProtocol>),
    Verified(Box<Verified>),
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

/// A `Payment` credential as decoded, nothing checked, or why not: the note and the
/// problem type. `auth` is `None` on plain http.
fn read_credential(
    rt: &Runtime,
    value: &HeaderValue,
    alternate: bool,
    auth: Option<&Terms<'_>>,
) -> Result<Credential, (String, &'static str)> {
    if rt.challenge_keys.is_none() || auth.is_none() {
        let note = "payment credentials are accepted over https only";
        return Err((note.to_owned(), "invalid-challenge"));
    }
    auth_scheme::decode(value, alternate).map_err(|r| (r.to_string(), r.problem()))
}

/// The x402 payment `credential` stands for, checked against the challenge it answers.
fn check_credential(
    rt: &Runtime,
    credential: &Credential,
    auth: Option<&Terms<'_>>,
) -> Result<(PaymentPayload, Value), (String, &'static str)> {
    let (Some(keys), Some(auth)) = (&rt.challenge_keys, auth) else {
        // `read_credential` let none through without these.
        let r = AuthReject::UnknownChallenge;
        return Err((r.to_string(), r.problem()));
    };
    auth_scheme::check(keys, credential, auth, SystemTime::now())
        .map_err(|r| (r.to_string(), r.problem()))
}

/// A payment as read from the request, not yet checked.
enum Read {
    /// With the hash of its ticket, if it carries one.
    X402(PaymentPayload, Value, Option<Secret>),
    Payment(Credential),
}

impl Read {
    /// What names its own record: the authorization, the hash of its ticket or challenge
    /// id, and how it came in.
    fn named(&self) -> Option<(ReplayKey, Secret, Via)> {
        match self {
            Read::X402(payment, _, ticket) => {
                let (key, _) = replay_key(payment).ok()?;
                Some((key, (*ticket)?, Via::X402))
            }
            Read::Payment(c) => {
                let via = Via::Payment(c.id().to_owned());
                Some((c.replay_key()?, Secret::of(c.id()), via))
            }
        }
    }
}

/// Why a 402 with an offer is sent.
struct Refusal<'a> {
    /// The protocol of the refused payment, if one came.
    sent: Option<PaymentProtocol>,
    /// Null when no payment came.
    error: Option<String>,
    /// Used unless the client pays by x402, whose answers are the same with and without the
    /// `Payment` scheme.
    problem: &'a str,
    log: X402Log,
}

/// A 402 with a fresh offer.
fn refusal(
    rt: &Runtime,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    auth: Option<&Terms<'_>>,
    terms: &mut PaymentRequired,
    why: Refusal<'_>,
) -> LocalParts {
    let Refusal {
        sent,
        error,
        problem,
        log,
    } = why;
    let note = error
        .clone()
        .unwrap_or_else(|| "payment required".to_owned());
    terms.error = error;
    terms.extensions = ticket().map(|t| ticket_extension(&t));
    let own_fault = !matches!(log, X402Log::FacilitatorError | X402Log::ReplayFull);
    let problem = (auth.is_some() && sent != Some(PaymentProtocol::X402)).then_some(problem);
    let headers = [
        Some((PAYMENT_REQUIRED, encode_header(terms))),
        challenge_header(rt, auth, facts),
        (problem.is_some() && !own_fault).then_some((RETRY_AFTER, RETRY_SECONDS)),
    ];
    let status = StatusCode::PAYMENT_REQUIRED;
    let headers = headers.into_iter().flatten();
    payment_parts(status, decision, facts, headers, &note, problem)
}

/// Checks the request's payment. `scheme` is the client-facing `http` or `https` and
/// `host_header` the request's validated Host (or `:authority`); the offer is for
/// `scheme://host[:port]/path`, with no query. Only GET and HEAD can be charged: any other
/// method on a request the decision marked for payment gets 405 with `Allow: GET, HEAD`,
/// never the resource. `Deny` never reaches here with a payment. `drain` is the process's,
/// for [`settle`].
pub(crate) async fn gate(
    rt: &Runtime,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    scheme: &str,
    host_header: &HeaderValue,
    drain: &Arc<Drain>,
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
        return Gate::Challenge(parts, Box::new(X402Log::MethodNotAllowed.into()), None);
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
        return Gate::Challenge(parts, Box::new(X402Log::FacilitatorError.into()), None);
    };
    let url = resource_url(scheme, facts, host_header);
    let buy = Purchase::new(facts.method.as_str(), &url, facts.query);
    let mut terms = offer(&settings(x), payment.amount_atomic, &url);
    let offered = terms.accepts[0].clone();
    let auth = auth_terms(rt, &offered, &url);
    let mut refuse = |sent, error, problem, log| {
        let why = Refusal {
            sent,
            error,
            problem,
            log,
        };
        let parts = refusal(rt, decision, facts, auth.as_ref(), &mut terms, why);
        Gate::Challenge(parts, Box::new(log.into()), sent)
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
        return Gate::Challenge(parts, Box::new(X402Log::Invalid.into()), None);
    }
    let read = match (credential, signature) {
        (None, None) => return refuse(None, None, "payment-required", X402Log::Challenged),
        (Some((value, alternate)), _) => read_credential(rt, value, alternate, auth.as_ref())
            .map(Read::Payment)
            .map_err(|(note, problem)| (PaymentProtocol::Payment, note, problem)),
        // Checked below: `x402Version`, the `accepted` terms against the offer, and the
        // inner `payload` (exactly EIP-3009). Other top-level members are not checked; they
        // reach the facilitator in `raw`, the parsed JSON, all but anvil's ticket.
        (None, Some(header)) => decode_signature(header)
            .map(|(payload, mut raw)| {
                let ticket = take_ticket(&mut raw);
                Read::X402(payload, raw, ticket)
            })
            .map_err(|r| (PaymentProtocol::X402, r.to_string(), "malformed-credential")),
    };
    let read = match read {
        Ok(r) => r,
        Err((sent, note, problem)) => {
            return refuse(Some(sent), Some(note), problem, X402Log::Invalid);
        }
    };
    // The same payment again, before any check of it: its own window is over long before
    // its record is. Anything that does not match goes on as if there were no record.
    if let Some((key, secret, via)) = read.named()
        && let Some(standing) = replay.same_payment(&key, &buy, &secret, SystemTime::now())
    {
        let look = || replay.same_payment(&key, &buy, &secret, SystemTime::now());
        let ask = || replay.reask(&key, &buy, SystemTime::now());
        return match resolve(rt, drain, standing, look, ask).await {
            Ok(Found { prior, learned }) => Gate::Verified(Box::new(Verified {
                payload: Value::Null,
                offered,
                url,
                via,
                late: learned,
                // The record's secret proves this authorization's `from`.
                payer: Some(key.payer_address()),
                buy,
                secret: Some(secret),
                claim: None,
                prior: Some(prior),
                drain: drain.clone(),
            })),
            Err(last) => {
                let payer = Some(key.payer_address());
                still_pending(&via, last.as_ref(), payer, &offered, decision, facts)
            }
        };
    }
    let (payload, raw, via, secret) = match read {
        Read::X402(payload, raw, ticket) => (payload, raw, Via::X402, ticket),
        Read::Payment(c) => match check_credential(rt, &c, auth.as_ref()) {
            Ok((payload, raw)) => {
                let secret = Some(Secret::of(c.id()));
                (payload, raw, Via::Payment(c.id().to_owned()), secret)
            }
            Err((note, problem)) => {
                let sent = Some(PaymentProtocol::Payment);
                return refuse(sent, Some(note), problem, X402Log::Invalid);
            }
        },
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
        Ok(v) => {
            // A new payment from a wallet that has a record for this page, now that the
            // wallet is proven (the record is the authorization's payer's, never the
            // facilitator's text): it is not settled, and its claim is dropped.
            let (claim, prior, late) = match replay.earlier(&key, &buy, SystemTime::now()) {
                None => (Some(claim), None, false),
                Some(standing) => {
                    drop(claim);
                    let look = || replay.earlier(&key, &buy, SystemTime::now());
                    let ask = || replay.reask(&key, &buy, SystemTime::now());
                    match resolve(rt, drain, standing, look, ask).await {
                        Ok(found) => (None, Some(found.prior), found.learned),
                        Err(last) => {
                            // Verify proves the `from`, should it name no payer.
                            let payer = v.payer.or_else(|| Some(key.payer_address()));
                            let last = last.as_ref();
                            return still_pending(&via, last, payer, &offered, decision, facts);
                        }
                    }
                }
            };
            Gate::Verified(Box::new(Verified {
                buy,
                payload: raw,
                offered,
                url,
                via,
                payer: v.payer,
                secret,
                claim,
                prior,
                late,
                drain: drain.clone(),
            }))
        }
    }
}

/// The gate's answer while a payment made before is unresolved. `payer` is logged if the
/// facilitator's last answer about the payment names none.
fn still_pending(
    via: &Via,
    last: Option<&SettleResponse>,
    payer: Option<String>,
    offered: &PaymentRequirements,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> Gate {
    let parts = pending_parts(via, last, &offered.network, decision, facts);
    let note = SettleNote {
        x402: X402Log::Pending,
        payer: last.and_then(|l| l.payer.clone()).or(payer),
        transaction: last.and_then(|l| loggable(&l.transaction)),
    };
    Gate::Challenge(parts, Box::new(note), Some(via.protocol()))
}

/// A record that came out paid.
struct Found {
    prior: SettleResponse,
    /// This request's own asking learned it.
    learned: bool,
}

impl Found {
    /// Paid before this request asked.
    fn known(prior: SettleResponse) -> Found {
        Found {
            prior,
            learned: false,
        }
    }
}

/// How a record found for this request comes out: `Ok` once paid, else `Err` with what was
/// last said of the payment. An unresolved one is asked about again if `ask` allows it now;
/// `look` reads the record afresh, since another request may have settled the matter.
async fn resolve(
    rt: &Runtime,
    drain: &Arc<Drain>,
    standing: Standing,
    look: impl Fn() -> Option<Standing>,
    ask: impl FnOnce() -> Option<Reask>,
) -> Result<Found, Option<SettleResponse>> {
    let last = match standing {
        Standing::Paid(prior) => return Ok(Found::known(prior)),
        Standing::Settling => return Err(None),
        Standing::Unresolved(last) => last,
    };
    if let Some(reask) = ask() {
        let facilitator = rt.facilitator.clone();
        let settle = |payload: Value, offered: PaymentRequirements| async move {
            match facilitator {
                Some(f) => f.settle(&payload, &offered).await,
                None => Err(FacError::Transport),
            }
        };
        if let Some(prior) = ask_again(settle, drain.hold(), reask, note).await {
            let learned = true;
            return Ok(Found { prior, learned });
        }
    }
    match look() {
        Some(Standing::Paid(prior)) => Ok(Found::known(prior)),
        Some(Standing::Unresolved(newer)) => Err(newer),
        Some(Standing::Settling) | None => Err(last),
    }
}

/// Settles the first payment again with `settle`, in a task of its own: the answer if it is
/// now paid. Nothing the client sent since goes into the call.
async fn ask_again<C: Future<Output = Result<SettleResponse, FacError>> + Send + 'static>(
    settle: impl FnOnce(Value, PaymentRequirements) -> C,
    hold: impl Send + 'static,
    reask: Reask,
    report: impl FnOnce(String) + Send + 'static,
) -> Option<SettleResponse> {
    let payload = reask.kept().payload();
    // Text that did not parse: there is nothing to send. Dropping `reask` gives it back.
    if payload.is_null() {
        return None;
    }
    let offered = reask.kept().offered().clone();
    // The wallet the money comes from, for the line if the client leaves.
    let from = payload["payload"]["authorization"]["from"].as_str();
    let payer = from.map(str::to_owned);
    let call = settle(payload, offered);
    let result = settle_in_task(hold, reask, payer, call, report).await;
    match ending_again(&result) {
        End::Paid(s) => Some(s),
        _ => None,
    }
}

/// The result of settling a verified payment once the response status is known.
pub(crate) enum Settled {
    /// Send the response with this header.
    Paid {
        receipt: (HeaderName, HeaderValue),
        payer: Option<String>,
        transaction: Option<String>,
    },
    /// Paid for before: send the response with that payment's receipt.
    Repeat {
        receipt: (HeaderName, HeaderValue),
        payer: Option<String>,
        transaction: Option<String>,
    },
    /// The payment may have gone through: discard the response and send this instead,
    /// which offers nothing to pay.
    Pending {
        parts: LocalParts,
        payer: Option<String>,
        transaction: Option<String>,
    },
    /// Nothing was charged: discard the response and send this 402 instead.
    Failed {
        parts: LocalParts,
        payer: Option<String>,
        log: X402Log,
    },
    /// Not a 2xx or 3xx: sent as is, nothing charged now. The note is the gate's.
    Skipped(SettleNote),
}

/// What the access log says of a settle result, or of the gate's own answer.
#[derive(Clone)]
pub(crate) struct SettleNote {
    pub x402: X402Log,
    /// Settle's, else verify's.
    pub payer: Option<String>,
    pub transaction: Option<String>,
}

impl From<X402Log> for SettleNote {
    fn from(x402: X402Log) -> SettleNote {
        SettleNote {
            x402,
            payer: None,
            transaction: None,
        }
    }
}

impl Settled {
    pub(crate) fn note(&self) -> SettleNote {
        let (x402, payer, transaction) = match self {
            Settled::Paid {
                payer, transaction, ..
            } => (X402Log::Paid, payer, transaction.clone()),
            Settled::Repeat {
                payer, transaction, ..
            } => (X402Log::Repeat, payer, transaction.clone()),
            Settled::Pending {
                payer, transaction, ..
            } => (X402Log::Pending, payer, transaction.clone()),
            Settled::Failed { payer, log, .. } => (*log, payer, None),
            Settled::Skipped(note) => return note.clone(),
        };
        SettleNote {
            x402,
            payer: payer.clone(),
            transaction,
        }
    }
}

/// The transaction to log: `0x` and 64 hex digits, so that nothing else a facilitator puts
/// there reaches the log.
fn loggable(transaction: &str) -> Option<String> {
    let digits = transaction.strip_prefix("0x")?;
    let hash = digits.len() == 64 && digits.bytes().all(|b| b.is_ascii_hexdigit());
    hash.then(|| transaction.to_owned())
}

impl Verified {
    /// What the access log says of the request before, or without, any settling: an error
    /// answer and every other early end keeps it. A payment this request learned was paid
    /// is already `paid` here, as the money is collected however the request ends.
    pub(crate) fn note(&self) -> SettleNote {
        let prior = self.prior.as_ref().filter(|_| self.late);
        let payer = prior.and_then(|p| p.payer.clone());
        SettleNote {
            x402: match prior {
                Some(_) => X402Log::Paid,
                None => X402Log::NotSettled,
            },
            payer: payer.or_else(|| self.payer.clone()),
            transaction: prior.and_then(|p| loggable(&p.transaction)),
        }
    }
}

/// The receipt header of the successful settlement `s`.
fn receipt(paid: &Verified, s: &SettleResponse) -> (HeaderName, HeaderValue) {
    match &paid.via {
        Via::X402 => (PAYMENT_RESPONSE, encode_header(s)),
        Via::Payment(id) => {
            let (network, now) = (&paid.offered.network, SystemTime::now());
            let value = auth_scheme::receipt(id, network, &s.transaction, now);
            (PAYMENT_RECEIPT, value)
        }
    }
}

/// The page on a payment already made: `Paid` for the request that learned of it, else
/// `Repeat`.
fn served(paid: &Verified, prior: &SettleResponse, late: bool) -> Settled {
    let receipt = receipt(paid, prior);
    let payer = prior.payer.clone().or_else(|| paid.payer.clone());
    let transaction = loggable(&prior.transaction);
    if late {
        Settled::Paid {
            receipt,
            payer,
            transaction,
        }
    } else {
        Settled::Repeat {
            receipt,
            payer,
            transaction,
        }
    }
}

/// The answer while a payment is unresolved; `last` is what the facilitator last said of it.
/// Neither client gets an offer or a challenge: its library could pay again at once.
fn pending_parts(
    via: &Via,
    last: Option<&SettleResponse>,
    network: &str,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> LocalParts {
    let transaction = last.map_or("", |l| l.transaction.as_str());
    let retry = (RETRY_AFTER, RETRY_SECONDS);
    let Via::Payment(_) = via else {
        let reason = if transaction.is_empty() {
            UNKNOWN
        } else {
            PENDING
        };
        let answer = SettleResponse {
            success: false,
            error_reason: Some(reason.to_owned()),
            payer: last.and_then(|l| l.payer.clone()),
            transaction: transaction.to_owned(),
            network: network.to_owned(),
        };
        let value = (PAYMENT_RESPONSE, encode_header(&answer));
        let status = StatusCode::PAYMENT_REQUIRED;
        return payment_parts(status, decision, facts, [value, retry], reason, None);
    };
    // A 402 has to carry a fresh challenge, and client libraries pay that at once, by
    // themselves: up to three charges for one call. So a 500, with nothing to pay.
    let reason = last.and_then(|l| l.error_reason.as_deref());
    let mut detail = reason.unwrap_or(UNKNOWN).to_owned();
    if !transaction.is_empty() {
        detail = format!("{detail}: {transaction}");
    }
    detail.push_str(": this payment may have gone through, check before paying again");
    let status = StatusCode::INTERNAL_SERVER_ERROR;
    let problem = Some("internal-payment-error");
    payment_parts(status, decision, facts, [retry], &detail, problem)
}

fn pending(
    paid: &Verified,
    last: Option<&SettleResponse>,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> Settled {
    let network = &paid.offered.network;
    let payer = last.and_then(|l| l.payer.clone());
    Settled::Pending {
        parts: pending_parts(&paid.via, last, network, decision, facts),
        payer: payer.or_else(|| paid.payer.clone()),
        transaction: last.and_then(|l| loggable(&l.transaction)),
    }
}

/// The 402 when there is no room to record another unresolved payment: nothing was sent.
fn no_room(
    rt: &Runtime,
    paid: &Verified,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> Settled {
    let mut terms = PaymentRequired::new(&paid.url, paid.offered.clone());
    let auth = auth_terms(rt, &paid.offered, &paid.url);
    let log = X402Log::ReplayFull;
    let why = Refusal {
        sent: Some(paid.via.protocol()),
        error: Some(ReplayRefusal::Full.to_string()),
        problem: "verification-failed",
        log,
    };
    let parts = refusal(rt, decision, facts, auth.as_ref(), &mut terms, why);
    let payer = paid.payer.clone();
    Settled::Failed { parts, payer, log }
}

/// How a first settle call ended. `NotSent` only when nothing can have been collected: no
/// call was made, or it was refused naming no transaction, neither as pending, nor as of
/// unknown outcome, nor for a nonce already used (the money may have been taken). A transport
/// error, a timeout or a bad answer may follow a settlement on chain. That includes a `Bad` from a local failure before any I/O (building the request or
/// its auth header): nothing was sent then, but keeping the record errs safe.
fn ending(result: &Result<SettleResponse, FacError>) -> End {
    match result {
        Ok(s) if s.success => End::Paid(s.clone()),
        Ok(s)
            if s.transaction.is_empty()
                && !s.error_reason.as_deref().is_some_and(may_have_collected) =>
        {
            End::NotSent
        }
        Ok(s) => End::Unresolved(Some(s.clone())),
        Err(FacError::Busy) => End::NotSent,
        Err(_) => End::Unresolved(None),
    }
}

/// A refusal with this reason does not say that nothing was collected.
fn may_have_collected(reason: &str) -> bool {
    matches!(reason, PENDING | UNKNOWN) || reason.ends_with("nonce_already_used")
}

/// How asking again ended. Only success says anything certain: a refusal, "nonce already
/// used" among them, or no call at all leaves open what became of the first one.
fn ending_again(result: &Result<SettleResponse, FacError>) -> End {
    match result {
        Ok(s) if s.success => End::Paid(s.clone()),
        Ok(s) => End::Unresolved(Some(s.clone())),
        Err(_) => End::Unresolved(None),
    }
}

/// What one settle call records its end in.
trait Ask: Send + 'static {
    const ENDING: fn(&Result<SettleResponse, FacError>) -> End;
    fn record(self, end: End);
}

impl Ask for Settling {
    const ENDING: fn(&Result<SettleResponse, FacError>) -> End = ending;
    fn record(self, end: End) {
        self.finish(end, SystemTime::now());
    }
}

impl Ask for Reask {
    const ENDING: fn(&Result<SettleResponse, FacError>) -> End = ending_again;
    fn record(self, end: End) {
        self.finish(end, SystemTime::now());
    }
}

/// `0x` and 40 hex digits.
fn is_address(text: &str) -> bool {
    let digits = text.strip_prefix("0x");
    digits.is_some_and(|d| d.len() == 40 && d.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// The line for a settle that ended with nobody waiting, so the owner can find the payment
/// to refund it; `None` when nothing was collected. `verified` is verify's payer. Only an
/// address and a transaction hash get in, whatever the facilitator said.
fn left_line(end: End, verified: Option<&str>) -> Option<String> {
    let (how, answer) = match end {
        End::Paid(s) => ("paid", Some(s)),
        End::Unresolved(s) => ("pending", s),
        End::NotSent => return None,
    };
    let settled = answer.as_ref().and_then(|s| s.payer.as_deref());
    let payer = [settled, verified]
        .into_iter()
        .flatten()
        .find(|p| is_address(p));
    let transaction = answer.as_ref().and_then(|s| loggable(&s.transaction));
    Some(format!(
        "anvil: x402 payment {how} after the client left: payer {}, transaction {}",
        payer.unwrap_or("unknown"),
        transaction.as_deref().unwrap_or("unknown"),
    ))
}

/// A settle result on its way to its request. Dropped with the result not taken, nobody is
/// waiting for it (the send failed, or the request was dropped before reading it), and the
/// line is reported.
struct Delivery<R: FnOnce(String)> {
    result: Result<SettleResponse, FacError>,
    ending: fn(&Result<SettleResponse, FacError>) -> End,
    /// Verify's payer, or when asking again the kept payment's.
    payer: Option<String>,
    report: Option<R>,
}

impl<R: FnOnce(String)> Delivery<R> {
    fn take(mut self) -> Result<SettleResponse, FacError> {
        self.report = None;
        std::mem::replace(&mut self.result, Err(FacError::Transport))
    }
}

impl<R: FnOnce(String)> Drop for Delivery<R> {
    fn drop(&mut self) {
        if let Some(report) = self.report.take()
            && let Some(line) = left_line((self.ending)(&self.result), self.payer.as_deref())
        {
            report(line);
        }
    }
}

/// Runs the settle `call` in a task of its own, which records how it ended even when this
/// future is dropped, and then `report`s the line of [`left_line`]. The task keeps `hold`
/// until both are done: a drain waits for it, up to its own limit. A task that panics or is
/// cancelled drops `settling`, which leaves the record unresolved, and is answered the same
/// way. A first call records through its `Settling`, asking again through its `Reask`.
async fn settle_in_task<A: Ask, R: FnOnce(String) + Send + 'static>(
    hold: impl Send + 'static,
    settling: A,
    payer: Option<String>,
    call: impl Future<Output = Result<SettleResponse, FacError>> + Send + 'static,
    report: R,
) -> Result<SettleResponse, FacError> {
    let (send, receive) = oneshot::channel();
    tokio::spawn(async move {
        let result = call.await;
        settling.record((A::ENDING)(&result));
        let report = Some(report);
        // A failed send hands the delivery back, and dropping it reports.
        drop(send.send(Delivery {
            result,
            ending: A::ENDING,
            payer,
            report,
        }));
        drop(hold);
    });
    match receive.await {
        Ok(delivery) => delivery.take(),
        Err(_) => Err(FacError::Transport),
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
        if let Some(claim) = &paid.claim {
            claim.release();
        }
        return Settled::Skipped(paid.note());
    }
    if let Some(prior) = &paid.prior {
        return served(paid, prior, paid.late);
    }
    let Some(claim) = &paid.claim else {
        // Neither a claim nor a prior payment: nothing builds this. Serve nothing.
        return pending(paid, None, decision, facts);
    };
    let kept = Kept::new(&paid.payload, paid.offered.clone());
    let settling = match claim.begin(paid.buy, paid.secret, kept, SystemTime::now()) {
        Begin::Started(settling) => settling,
        // Nothing is sent for this authorization, so its nonce is free again.
        Begin::Earlier(standing) => {
            claim.release();
            return match standing {
                Standing::Paid(prior) => served(paid, &prior, false),
                Standing::Unresolved(last) => pending(paid, last.as_ref(), decision, facts),
                Standing::Settling => pending(paid, None, decision, facts),
            };
        }
        Begin::Full => {
            claim.release();
            return no_room(rt, paid, decision, facts);
        }
    };
    let facilitator = rt.facilitator.clone();
    let (payload, offered) = (paid.payload.clone(), paid.offered.clone());
    let call = async move {
        match facilitator {
            Some(f) => f.settle(&payload, &offered).await,
            None => Err(FacError::Transport),
        }
    };
    let hold = paid.drain.hold();
    let result = settle_in_task(hold, settling, paid.payer.clone(), call, note).await;
    let mut answer = match (ending(&result), result) {
        (End::Paid(s), _) => {
            return Settled::Paid {
                receipt: receipt(paid, &s),
                payer: s.payer.clone().or_else(|| paid.payer.clone()),
                transaction: loggable(&s.transaction),
            };
        }
        (End::Unresolved(last), _) => return pending(paid, last.as_ref(), decision, facts),
        (End::NotSent, Ok(s)) => s,
        (End::NotSent, Err(e)) => unanswered(e, &paid.offered.network),
    };
    let reason = answer
        .error_reason
        .get_or_insert_with(|| "settle failed".to_owned())
        .clone();
    let payer = answer.payer.clone().or_else(|| paid.payer.clone());
    let log = X402Log::SettleFailed;
    let parts = if !matches!(paid.via, Via::Payment(_)) {
        // As without `payment_auth`: a challenge here would be one more way to pay again.
        let value = (PAYMENT_RESPONSE, encode_header(&answer));
        let status = StatusCode::PAYMENT_REQUIRED;
        payment_parts(status, decision, facts, [value], &reason, None)
    } else {
        let auth = auth_terms(rt, &paid.offered, &paid.url);
        let fresh = challenge_header(rt, auth.as_ref(), facts);
        let retry = (reason == BUSY).then_some((RETRY_AFTER, RETRY_SECONDS));
        let headers = fresh.into_iter().chain(retry);
        let status = StatusCode::PAYMENT_REQUIRED;
        let problem = Some("verification-failed");
        payment_parts(status, decision, facts, headers, &reason, problem)
    };
    Settled::Failed { parts, payer, log }
}

const BUSY: &str = "facilitator_busy";
const UNKNOWN: &str = "settle_outcome_unknown";
const PENDING: &str = "settlement_pending";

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

/// `settle` for a locally generated answer: the parts to send and what to log.
pub(crate) async fn settle_local(
    rt: &Runtime,
    paid: &Verified,
    mut parts: LocalParts,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> (LocalParts, SettleNote) {
    let settled = settle(rt, paid, parts.status, decision, facts).await;
    let note = settled.note();
    match settled {
        Settled::Paid { receipt, .. } | Settled::Repeat { receipt, .. } => {
            mark_paid(&mut parts.headers, receipt);
        }
        Settled::Pending { parts: p, .. } | Settled::Failed { parts: p, .. } => parts = p,
        Settled::Skipped(_) => guard_alternate(&mut parts.headers, decision, facts),
    }
    (parts, note)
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

    fn answered(success: bool, reason: Option<&str>, transaction: &str) -> SettleResponse {
        SettleResponse {
            success,
            error_reason: reason.map(Into::into),
            payer: None,
            transaction: transaction.into(),
            network: "n".into(),
        }
    }

    /// Regression caught: an end that may have collected taken for a refusal, so the record
    /// is dropped and the customer is asked to pay again; or anything but success as paid.
    #[test]
    fn how_a_settle_ends() {
        let kind = |result| match ending(&result) {
            End::Paid(_) => "paid",
            End::Unresolved(_) => "unresolved",
            End::NotSent => "not sent",
        };
        assert_eq!(kind(Ok(answered(true, None, ""))), "paid");
        assert_eq!(kind(Ok(answered(false, Some("no_funds"), ""))), "not sent");
        assert_eq!(kind(Ok(answered(false, None, ""))), "not sent");
        assert_eq!(kind(Ok(answered(false, Some(PENDING), ""))), "unresolved");
        assert_eq!(kind(Ok(answered(false, Some(UNKNOWN), ""))), "unresolved");
        assert_eq!(kind(Ok(answered(false, Some("late"), "0x1"))), "unresolved");
        // The money may already have been taken, whoever's words name the nonce as used.
        for used in ["invalid_exact_evm_nonce_already_used", "nonce_already_used"] {
            assert_eq!(kind(Ok(answered(false, Some(used), ""))), "unresolved");
        }
        assert_eq!(
            kind(Ok(answered(false, Some("nonce_too_old"), ""))),
            "not sent"
        );
        assert_eq!(kind(Err(FacError::Busy)), "not sent");
        for e in [FacError::Timeout, FacError::Transport, FacError::Bad] {
            assert_eq!(kind(Err(e)), "unresolved", "{e:?}");
        }
    }

    /// Regression caught: a reason of the payment helper read the wrong way round: a refusal
    /// that signed nothing kept as if money had moved, so a customer cannot try again; or one
    /// that may have been collected taken for a refusal, and the customer asked to pay twice.
    #[test]
    fn every_reason_of_the_payment_helper() {
        use anvil_pay::engine::reason::*;
        let hash = format!("0x{}", "cd".repeat(32));
        let kind = |reason: &str, transaction: &str| match ending(&Ok(answered(
            false,
            Some(reason),
            transaction,
        ))) {
            End::Paid(_) => "paid",
            End::Unresolved(_) => "unresolved",
            End::NotSent => "not sent",
        };
        for reason in NOTHING_SIGNED {
            assert_eq!(kind(reason, ""), "not sent", "{reason}");
        }
        // As the helper sends them: a failed transaction is always named, the others are not
        // always.
        for (reason, transaction) in [
            (PENDING, ""),
            (PENDING, &hash),
            (NONCE_USED, ""),
            (NONCE_USED, &hash),
            (TRANSACTION_FAILED, &hash),
        ] {
            assert_eq!(kind(reason, transaction), "unresolved", "{reason}");
        }
        // Every reason there is, read from the helper's own list, so that a new one cannot be
        // added without a line here. `already_used` is of verify alone: settle answers
        // `NONCE_USED` in its place, so `ending` never meets it.
        let engine = include_str!("../../anvil-pay/src/engine.rs");
        let module = engine.split_once("pub mod reason {").map(|m| m.1);
        let module = module.and_then(|m| m.split_once("\n}\n")).map(|m| m.0);
        // By declaration, not by line: a long one is written over two.
        let written: std::collections::BTreeSet<&str> = module
            .expect("the reasons")
            .split("pub const ")
            .skip(1)
            .map(|one| one.split_once(';').expect("a whole declaration").0)
            .filter(|one| !one.starts_with("NOTHING_SIGNED"))
            .map(|one| {
                assert!(one.contains(": &str ="), "not a reason: {one}");
                one.split('"').nth(1).expect("its text")
            })
            .collect();
        let listed = [PENDING, NONCE_USED, TRANSACTION_FAILED, ALREADY_USED];
        let listed = NOTHING_SIGNED.into_iter().chain(listed).collect();
        assert_eq!(written, listed);
    }

    /// Regression caught: the line for a client that left carrying a facilitator's text, or
    /// written when nothing was collected.
    #[test]
    fn the_left_line_names_only_a_payer_and_a_hash() {
        let hash = format!("0x{}", "cd".repeat(32));
        let settle_payer = format!("0x{}", "Ab".repeat(20));
        let verify_payer = format!("0x{}", "12".repeat(20));
        let line = |result, verified: Option<&str>| left_line(ending(&result), verified);
        let mut paid = answered(true, None, &hash);
        paid.payer = Some(settle_payer.clone());
        assert_eq!(
            line(Ok(paid), Some(&verify_payer)),
            Some(format!(
                "anvil: x402 payment paid after the client left: payer {settle_payer}, \
                 transaction {hash}"
            ))
        );
        let mut hostile = answered(false, Some(PENDING), "0x1\nanvil: forged");
        hostile.payer = Some(format!("{settle_payer}\nanvil: forged"));
        assert_eq!(
            line(Ok(hostile.clone()), Some(&verify_payer)),
            Some(format!(
                "anvil: x402 payment pending after the client left: payer {verify_payer}, \
                 transaction unknown"
            ))
        );
        let neither = "anvil: x402 payment pending after the client left: payer unknown, \
                       transaction unknown";
        assert_eq!(line(Ok(hostile), Some("nobody")), Some(neither.to_owned()));
        assert_eq!(line(Err(FacError::Timeout), None), Some(neither.to_owned()));
        assert_eq!(line(Ok(answered(false, Some("no_funds"), "")), None), None);
        assert_eq!(line(Err(FacError::Busy), None), None);
    }

    /// A sink for the line, and what reached it.
    fn sink() -> (
        impl FnOnce(String) + Send + 'static,
        std::sync::mpsc::Receiver<String>,
    ) {
        let (tx, rx) = std::sync::mpsc::channel();
        (move |line| drop(tx.send(line)), rx)
    }

    async fn slow_success() -> Result<SettleResponse, FacError> {
        tokio::time::sleep(Duration::from_millis(100)).await;
        Ok(answered(true, None, "0xabc"))
    }

    /// Regression caught: a client that left during settle and no line naming the payment,
    /// or a line for a request that did get its answer (the access log has that one).
    #[tokio::test]
    async fn a_line_only_when_nobody_takes_the_result() {
        let replay = std::sync::Arc::new(anvil_x402::ReplaySet::default());
        let (report, lines) = sink();
        let request = settle_in_task((), started(&replay).1, None, slow_success(), report);
        assert!(request.await.is_ok());
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            lines.try_recv().is_err(),
            "written for a client that stayed"
        );

        // Gone during the call, and gone after the answer arrived but before it was taken.
        for wait_first in [false, true] {
            let replay = std::sync::Arc::new(anvil_x402::ReplaySet::default());
            let (report, lines) = sink();
            let settling = started(&replay).1;
            let mut request = Box::pin(settle_in_task((), settling, None, slow_success(), report));
            let early = tokio::time::timeout(Duration::from_millis(10), &mut request).await;
            assert!(early.is_err(), "answered before the call ended");
            if wait_first {
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            drop(request);
            tokio::time::sleep(Duration::from_millis(300)).await;
            let line = lines.try_recv().expect("no line");
            assert!(line.contains(" paid after the client left"), "{line}");
            assert!(lines.try_recv().is_err(), "written twice");
        }
    }

    /// Regression caught: a facilitator's text of another shape, a secret among them,
    /// written to the access log as a transaction.
    #[test]
    fn only_a_hash_is_logged() {
        let hash = format!("0x{}", "aB".repeat(32));
        assert_eq!(loggable(&hash), Some(hash.clone()));
        for other in [
            "",
            "0xfeed",
            &hash[2..],
            &format!("{hash}0"),
            &format!("0x{}", "zz".repeat(32)),
        ] {
            assert_eq!(loggable(other), None, "{other}");
        }
    }

    /// The replay key of an authorization with nonce `n`.
    fn key(n: u8) -> (anvil_x402::ReplayKey, u64) {
        let now = SystemTime::now().duration_since(std::time::UNIX_EPOCH);
        let valid_before = now.unwrap().as_secs() + 60;
        let payment = serde_json::json!({
            "x402Version": 2,
            "accepted": {
                "scheme": "exact", "network": "n", "amount": "1", "asset": "a",
                "payTo": "p", "maxTimeoutSeconds": 60, "extra": null,
            },
            "payload": {"authorization": {
                "from": format!("0x{}", "11".repeat(20)),
                "nonce": format!("0x{}", format!("{n:02x}").repeat(32)),
                "validBefore": valid_before.to_string(),
            }},
        });
        replay_key(&serde_json::from_value(payment).unwrap()).unwrap()
    }

    fn started(replay: &std::sync::Arc<anvil_x402::ReplaySet>) -> (Purchase, Settling) {
        let at = SystemTime::now();
        let (key, valid_before) = key(1);
        let claim = replay.claim(key, valid_before, at, 8).unwrap();
        let buy = Purchase::new("GET", "https://a.test/a", None);
        let offered = offer(
            &OfferSettings {
                network: "n".into(),
                asset: "a".into(),
                pay_to: "p".into(),
                max_timeout_seconds: 60,
                asset_name: "USDC".into(),
                asset_version: "2".into(),
            },
            1,
            "https://a.test/a",
        );
        let kept = Kept::new(&Value::Null, offered.accepts[0].clone());
        match claim.begin(buy, None, kept, at) {
            Begin::Started(settling) => (buy, settling),
            other => panic!("not started: {other:?}"),
        }
    }

    fn standing(replay: &anvil_x402::ReplaySet, buy: &Purchase) -> Option<Standing> {
        replay.earlier(&key(2).0, buy, SystemTime::now())
    }

    /// Regression caught: the settle call dropped with its request (a client that left), so
    /// the money may be collected and the record never says so.
    #[tokio::test]
    async fn the_settle_task_outlives_its_request() {
        let replay = std::sync::Arc::new(anvil_x402::ReplaySet::default());
        let (buy, settling) = started(&replay);
        let paid = answered(true, None, "0xabc");
        let answer = paid.clone();
        let call = async move {
            tokio::time::sleep(Duration::from_millis(100)).await;
            Ok(answer)
        };
        let request = settle_in_task((), settling, None, call, drop);
        let left = tokio::time::timeout(Duration::from_millis(10), request).await;
        assert!(left.is_err(), "the request was not dropped during the call");
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert_eq!(standing(&replay, &buy), Some(Standing::Paid(paid)));
    }

    /// Regression caught: a settle task that died answered as "not charged", or its record
    /// left `Settling` or dropped.
    #[tokio::test]
    async fn a_settle_that_panics_is_unresolved() {
        let replay = std::sync::Arc::new(anvil_x402::ReplaySet::default());
        let (buy, settling) = started(&replay);
        let call = async { panic!("no answer") };
        let result = settle_in_task((), settling, None, call, drop).await;
        assert!(
            matches!(ending(&result), End::Unresolved(None)),
            "{result:?}"
        );
        assert_eq!(standing(&replay, &buy), Some(Standing::Unresolved(None)));
    }

    /// Regression caught: a refusal on asking again taken as "nothing was collected", which
    /// drops the record; or anything but success as paid.
    #[test]
    fn how_asking_again_ends() {
        let kind = |result| match ending_again(&result) {
            End::Paid(_) => "paid",
            End::Unresolved(_) => "unresolved",
            End::NotSent => "not sent",
        };
        assert_eq!(kind(Ok(answered(true, None, ""))), "paid");
        let used = "invalid_exact_evm_nonce_already_used";
        for reason in [Some(used), Some("no_funds"), Some(PENDING), None] {
            assert_eq!(kind(Ok(answered(false, reason, ""))), "unresolved");
        }
        for e in [
            FacError::Busy,
            FacError::Timeout,
            FacError::Transport,
            FacError::Bad,
        ] {
            assert_eq!(kind(Err(e)), "unresolved", "{e:?}");
        }
    }

    /// A record left unresolved, and the right to ask about it.
    fn unresolved(replay: &std::sync::Arc<anvil_x402::ReplaySet>) -> (Purchase, Reask) {
        let (buy, settling) = started(replay);
        drop(settling);
        let reask = replay.reask(&key(2).0, &buy, SystemTime::now());
        (buy, reask.expect("no ask"))
    }

    /// Regression caught: asking again dropped with its request, so a success is lost and no
    /// line names it.
    #[tokio::test]
    async fn asking_again_outlives_its_request() {
        let replay = std::sync::Arc::new(anvil_x402::ReplaySet::default());
        let (buy, reask) = unresolved(&replay);
        let (report, lines) = sink();
        let request = settle_in_task((), reask, None, slow_success(), report);
        let left = tokio::time::timeout(Duration::from_millis(10), request).await;
        assert!(left.is_err(), "the request was not dropped during the call");
        tokio::time::sleep(Duration::from_millis(300)).await;
        let paid = answered(true, None, "0xabc");
        assert_eq!(standing(&replay, &buy), Some(Standing::Paid(paid)));
        let line = lines.try_recv().expect("no line");
        assert!(line.contains(" paid after the client left"), "{line}");
    }

    /// Regression caught: a kept payment that no longer parses sent to the facilitator as
    /// null, or the right to ask kept by an ask never made.
    #[tokio::test]
    async fn nothing_is_asked_with_no_payment() {
        let replay = std::sync::Arc::new(anvil_x402::ReplaySet::default());
        // `started` keeps a null payload, what unreadable text reads back as.
        let (buy, reask) = unresolved(&replay);
        let mut calls = 0;
        let settle = |_, _| {
            calls += 1;
            slow_success()
        };
        assert_eq!(ask_again(settle, (), reask, drop).await, None);
        assert_eq!(calls, 0, "a call with no payment");
        assert_eq!(standing(&replay, &buy), Some(Standing::Unresolved(None)));
        let later = SystemTime::now() + Duration::from_secs(anvil_x402::REASK_SECONDS + 1);
        assert!(
            replay.reask(&key(2).0, &buy, later).is_some(),
            "not given back"
        );
    }
}
