use crate::replay::Secret;
use crate::types::{PaymentPayload, PaymentRequirements, TICKET_EXTENSION};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::HeaderValue;
use serde::Serialize;
use serde_json::{Map, Value};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

pub const MAX_SIGNATURE_HEADER_BYTES: usize = 8192;

/// How far an authorization's `validBefore` may lie beyond now plus the longest window
/// accepted: room for a client clock running ahead of anvil's and for the time the request
/// takes to arrive. A client that follows the spec signs `validBefore = now +
/// maxTimeoutSeconds`.
pub const CLOCK_SKEW_SECONDS: u64 = 60;

/// The least time an authorization must have left (`validBefore` beyond now). This is the
/// facilitator's floor, not enough time to settle in every case (verify and settle may take
/// up to 2 and 5 seconds): the reference facilitator refuses one with less than 6 seconds
/// left, so anything shorter would only cost a verify call.
pub const MIN_REMAINING_SECONDS: u64 = 6;

/// The members of the `payload` of an exact-scheme EIP-3009 payment, the only kind anvil
/// accepts, and of its `authorization`, as the x402 exact EVM scheme names them.
const PAYLOAD_MEMBERS: [&str; 2] = ["signature", "authorization"];
const AUTHORIZATION_MEMBERS: [&str; 6] =
    ["from", "to", "value", "validAfter", "validBefore", "nonce"];

/// A fixed, non-sensitive reason for rejecting a payment locally.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LocalReject {
    HeaderTooLarge,
    InvalidBase64,
    InvalidJson,
    WrongVersion,
    SchemeMismatch,
    NetworkMismatch,
    AmountMismatch,
    AssetMismatch,
    PayToMismatch,
    PayloadShape,
    MalformedAuthorization,
    ValueMismatch,
    ToMismatch,
    InvalidTime,
    NotYetValid,
    Expired,
    ExpiresTooSoon,
    WindowTooLong,
}

impl fmt::Display for LocalReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let reason = match self {
            Self::HeaderTooLarge => "payment header too large",
            Self::InvalidBase64 => "invalid payment base64",
            Self::InvalidJson => "invalid payment JSON",
            Self::WrongVersion => "unsupported x402 version",
            Self::SchemeMismatch => "payment scheme differs from offer",
            Self::NetworkMismatch => "payment network differs from offer",
            Self::AmountMismatch => "payment amount differs from offer",
            Self::AssetMismatch => "payment asset differs from offer",
            Self::PayToMismatch => "payment recipient differs from offer",
            Self::PayloadShape => "payment payload is not an EIP-3009 authorization",
            Self::MalformedAuthorization => "malformed payment authorization",
            Self::ValueMismatch => "authorization value differs from offer",
            Self::ToMismatch => "authorization recipient differs from offer",
            Self::InvalidTime => "local time is before the Unix epoch",
            Self::NotYetValid => "payment authorization is not yet valid",
            Self::Expired => "payment authorization has expired",
            Self::ExpiresTooSoon => "payment authorization expires too soon",
            Self::WindowTooLong => "payment authorization outlives the offered timeout",
        };
        f.write_str(reason)
    }
}

impl std::error::Error for LocalReject {}

/// Encodes a protocol value as base64 JSON for an x402 HTTP header.
pub fn encode_header<T: Serialize>(value: &T) -> HeaderValue {
    let json = serde_json::to_vec(value).expect("x402 header JSON serialization failed");
    let encoded = STANDARD.encode(json);
    HeaderValue::from_bytes(encoded.as_bytes()).expect("base64 is always a valid header value")
}

/// Decodes a `PAYMENT-SIGNATURE` header with an 8 KiB encoded-size limit.
///
/// Returns the typed payment and the parsed JSON (a `Value`, one value per key), which is
/// what the facilitator is sent, re-serialized, never the client's bytes. Top-level members
/// this crate does not model are kept in it and forwarded unchecked; only the inner
/// `payload` is held to an exact shape, by [`local_check`].
pub fn decode_signature(header: &HeaderValue) -> Result<(PaymentPayload, Value), LocalReject> {
    if header.as_bytes().len() > MAX_SIGNATURE_HEADER_BYTES {
        return Err(LocalReject::HeaderTooLarge);
    }
    let decoded = STANDARD
        .decode(header.as_bytes())
        .map_err(|_| LocalReject::InvalidBase64)?;
    let raw: Value = serde_json::from_slice(&decoded).map_err(|_| LocalReject::InvalidJson)?;
    let payment: PaymentPayload =
        serde_json::from_value(raw.clone()).map_err(|_| LocalReject::InvalidJson)?;
    if payment.x402_version != 2 {
        return Err(LocalReject::WrongVersion);
    }
    Ok((payment, raw))
}

/// Takes the ticket out of a parsed payment, so it is never sent on. The ticket extension is
/// removed whatever it holds, and `extensions` with it if nothing else is left. `None` unless
/// `info.ticket` is 32 hex digits; other members a client added are ignored. A payment
/// without a ticket is not refused for it.
pub fn take_ticket(raw: &mut Value) -> Option<Secret> {
    let members = raw.as_object_mut()?;
    let extensions = members.get_mut("extensions")?.as_object_mut()?;
    let extension = extensions.remove(TICKET_EXTENSION)?;
    if extensions.is_empty() {
        members.remove("extensions");
    }
    let ticket = extension.get("info")?.get("ticket")?.as_str()?;
    let good = ticket.len() == 32 && ticket.bytes().all(|b| b.is_ascii_hexdigit());
    good.then(|| Secret::of(ticket))
}

/// Checks the payment against the offer, field by field: `x402Version` is 2; the
/// client's `accepted` copy has the offer's `scheme`, `network` and `amount` exactly and
/// its `asset` and `payTo` ignoring ASCII case (its `maxTimeoutSeconds` and `extra` are not
/// compared, nor is `resource`). The `payload` must be exactly an EIP-3009 `signature` and
/// `authorization` (see `eip3009_shape`), whose `value` is the offered amount exactly and
/// whose `to` is the offered `payTo` ignoring ASCII case. Its `validAfter` must not be in
/// the future, its `validBefore` must be more than `MIN_REMAINING_SECONDS` away, and
/// `validBefore - now` at most `max_authorization_seconds` (the longest window accepted,
/// by default the offered `maxTimeoutSeconds`) plus `CLOCK_SKEW_SECONDS`.
pub fn local_check(
    payment: &PaymentPayload,
    offered: &PaymentRequirements,
    now: SystemTime,
    max_authorization_seconds: u64,
) -> Result<(), LocalReject> {
    if payment.x402_version != 2 {
        return Err(LocalReject::WrongVersion);
    }
    let accepted = &payment.accepted;
    if accepted.scheme != offered.scheme {
        return Err(LocalReject::SchemeMismatch);
    }
    if accepted.network != offered.network {
        return Err(LocalReject::NetworkMismatch);
    }
    if accepted.amount != offered.amount {
        return Err(LocalReject::AmountMismatch);
    }
    if !accepted.asset.eq_ignore_ascii_case(&offered.asset) {
        return Err(LocalReject::AssetMismatch);
    }
    if !accepted.pay_to.eq_ignore_ascii_case(&offered.pay_to) {
        return Err(LocalReject::PayToMismatch);
    }

    eip3009_shape(&payment.payload)?;
    let authorization = Authorization::parse(&payment.payload)?;
    if authorization.value != offered.amount {
        return Err(LocalReject::ValueMismatch);
    }
    if !authorization.to.eq_ignore_ascii_case(&offered.pay_to) {
        return Err(LocalReject::ToMismatch);
    }

    let now = now
        .duration_since(UNIX_EPOCH)
        .map_err(|_| LocalReject::InvalidTime)?
        .as_secs();
    if authorization.valid_after > now {
        return Err(LocalReject::NotYetValid);
    }
    if authorization.valid_before <= now {
        return Err(LocalReject::Expired);
    }
    if authorization.valid_before <= now.saturating_add(MIN_REMAINING_SECONDS) {
        return Err(LocalReject::ExpiresTooSoon);
    }
    let longest = max_authorization_seconds.saturating_add(CLOCK_SKEW_SECONDS);
    if authorization.valid_before - now > longest {
        return Err(LocalReject::WindowTooLong);
    }
    Ok(())
}

/// `payload` is exactly an EIP-3009 `signature` and `authorization`, and `authorization`
/// exactly its six fields, every one a string. Anything else (a Permit2
/// `permit2Authorization`, an extra or missing member) is refused: the facilitator is sent
/// the whole payload, while the replay key and the window are read from `authorization`
/// alone, so no member may sit beside them unchecked.
fn eip3009_shape(payload: &Value) -> Result<(), LocalReject> {
    let exactly = |object: &Map<String, Value>, names: &[&str]| {
        object.len() == names.len() && names.iter().all(|n| object.contains_key(*n))
    };
    let outer = payload.as_object().ok_or(LocalReject::PayloadShape)?;
    if !exactly(outer, &PAYLOAD_MEMBERS) {
        return Err(LocalReject::PayloadShape);
    }
    let Some(inner) = outer["authorization"].as_object() else {
        return Err(LocalReject::MalformedAuthorization);
    };
    if !exactly(inner, &AUTHORIZATION_MEMBERS) {
        return Err(LocalReject::PayloadShape);
    }
    if !outer["signature"].is_string() || !inner.values().all(Value::is_string) {
        return Err(LocalReject::MalformedAuthorization);
    }
    Ok(())
}

struct Authorization<'a> {
    valid_after: u64,
    valid_before: u64,
    value: &'a str,
    to: &'a str,
}

impl<'a> Authorization<'a> {
    fn parse(payload: &'a Value) -> Result<Self, LocalReject> {
        let object = payload
            .get("authorization")
            .and_then(Value::as_object)
            .ok_or(LocalReject::MalformedAuthorization)?;
        Ok(Self {
            valid_after: timestamp(object, "validAfter")?,
            valid_before: timestamp(object, "validBefore")?,
            value: string(object, "value")?,
            to: string(object, "to")?,
        })
    }
}

fn string<'a>(object: &'a Map<String, Value>, key: &str) -> Result<&'a str, LocalReject> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or(LocalReject::MalformedAuthorization)
}

fn timestamp(object: &Map<String, Value>, key: &str) -> Result<u64, LocalReject> {
    string(object, key)?
        .parse()
        .map_err(|_| LocalReject::MalformedAuthorization)
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    const GOOD: &str = "00112233445566778899aabbccddeeff";

    fn echoing(info: Value) -> Value {
        json!({"x402Version": 2, "extensions": {"anvil-ticket": {"info": info}}})
    }

    /// Regression: a ticket left in what the facilitator is sent, another extension lost
    /// with it, or a member a client appended making the ticket unreadable.
    #[test]
    fn take_ticket_removes_it() {
        let bare = json!({"x402Version": 2});
        let mut raw = echoing(json!({"ticket": GOOD, "appended": true}));
        let secret = take_ticket(&mut raw).expect("no ticket taken");
        assert!(secret.matches(&Secret::of(GOOD)));
        assert_eq!(raw, bare);

        for info in [
            json!({"ticket": &GOOD[1..]}),
            json!({"ticket": format!("{GOOD}0")}),
            json!({"ticket": "g".repeat(32)}),
            json!({"ticket": 7}),
            json!({}),
            json!(GOOD),
        ] {
            let mut raw = echoing(info);
            assert!(take_ticket(&mut raw).is_none());
            assert!(raw == bare, "left in");
        }

        let other = json!({"x402Version": 2, "extensions": {"other": {"info": {}}}});
        let mut raw = other.clone();
        raw["extensions"]["anvil-ticket"] = json!({"info": {"ticket": GOOD}});
        assert!(take_ticket(&mut raw).is_some());
        assert_eq!(raw, other);

        for unchanged in [bare, other, json!({"extensions": "?"}), json!(null)] {
            let mut raw = unchanged.clone();
            assert!(take_ticket(&mut raw).is_none());
            assert_eq!(raw, unchanged);
        }
    }
}
