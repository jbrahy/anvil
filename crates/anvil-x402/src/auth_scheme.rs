//! The IETF `Payment` HTTP authentication scheme (`draft-httpauth-payment-01`) with the
//! `evm` method and `charge` intent (`draft-evm-charge-00`), `authorization` credentials
//! only: an EIP-3009 authorization, the same signed message x402's exact scheme carries.
//!
//! Challenges are stateless. `id` is an HMAC over every other parameter, and `opaque` holds
//! the resource URL, so [`check`] can tell that anvil issued the challenge a credential
//! echoes, for these terms and this resource, without having stored it. A credential that
//! passes becomes the x402 payment the facilitator is sent; nothing the client wrote beside
//! the checked fields goes along.

use crate::local::MAX_SIGNATURE_HEADER_BYTES;
use crate::replay::{ReplayKey, key_of};
use crate::types::{PaymentPayload, PaymentRequirements, ResourceInfo};
use aws_lc_rs::hmac;
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD as B64};
use http::header::AUTHORIZATION;
use http::{HeaderMap, HeaderName, HeaderValue};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

pub const PAYMENT_AUTHORIZATION: HeaderName = HeaderName::from_static("payment-authorization");
pub const PAYMENT_RECEIPT: HeaderName = HeaderName::from_static("payment-receipt");

const METHOD: &str = "evm";
const INTENT: &str = "charge";
const ALTERNATE: &str = "Payment-Authorization";
/// The canonical Permit2 contract. The method requires the field although no credential
/// type offered here uses it.
const PERMIT2: &str = "0x000000000022D473030F116dDEE9F6B43aC78BA3";

/// Bounds of a challenge key: at least as long as the HMAC's output.
const KEY_BYTES: std::ops::RangeInclusive<usize> = 32..=64;
const MAX_KEYS: usize = 4;

/// Why a credential was refused. Fixed text only, never the credential's.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AuthReject {
    TooLarge,
    Malformed,
    WrongPayload,
    UnknownChallenge,
    WrongField,
    WrongTerms,
    WrongResource,
    Expired,
    WrongNonce,
}

impl AuthReject {
    /// The draft's problem type, the last part of its URI.
    pub fn problem(self) -> &'static str {
        match self {
            Self::TooLarge | Self::Malformed => "malformed-credential",
            Self::WrongPayload => "invalid-payload",
            Self::UnknownChallenge | Self::WrongField | Self::WrongTerms | Self::WrongResource => {
                "invalid-challenge"
            }
            Self::Expired => "payment-expired",
            Self::WrongNonce => "verification-failed",
        }
    }
}

impl fmt::Display for AuthReject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooLarge => "payment credential too large",
            Self::Malformed => "malformed payment credential",
            Self::WrongPayload => "payment payload is not an EIP-3009 authorization",
            Self::UnknownChallenge => "payment challenge was not issued here",
            Self::WrongField => "payment credential sent in the wrong header",
            Self::WrongTerms => "payment challenge has other terms",
            Self::WrongResource => "payment challenge is for another resource",
            Self::Expired => "payment challenge has expired",
            Self::WrongNonce => "authorization nonce does not match the challenge",
        })
    }
}

impl std::error::Error for AuthReject {}

/// The keys challenge ids are made with. The first signs; every one verifies.
pub struct ChallengeKeys(Vec<hmac::Key>);

impl fmt::Debug for ChallengeKeys {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "ChallengeKeys({})", self.0.len())
    }
}

impl ChallengeKeys {
    /// One key of this process alone.
    pub fn random() -> Result<Self, String> {
        let mut key = Zeroizing::new([0u8; 32]);
        getrandom::fill(key.as_mut()).map_err(|_| "no random bytes".to_owned())?;
        Ok(Self(vec![hmac::Key::new(hmac::HMAC_SHA256, key.as_ref())]))
    }

    /// One key a line, standard base64 of 32 to 64 bytes. Errors name a line, never its text.
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut keys = Vec::new();
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() {
                continue;
            }
            let key = base64::engine::general_purpose::STANDARD
                .decode(line)
                .map(Zeroizing::new)
                .map_err(|_| format!("line {} is not base64", n + 1))?;
            if !KEY_BYTES.contains(&key.len()) {
                return Err(format!("line {} is not 32 to 64 bytes", n + 1));
            }
            keys.push(hmac::Key::new(hmac::HMAC_SHA256, &key));
        }
        match keys.len() {
            0 => Err("holds no key".to_owned()),
            1..=MAX_KEYS => Ok(Self(keys)),
            _ => Err(format!("holds more than {MAX_KEYS} keys")),
        }
    }
}

/// The `chainId` of a CAIP-2 `eip155:<number>` network.
pub fn chain_id(network: &str) -> Option<u64> {
    let digits = network.strip_prefix("eip155:")?;
    let id = digits.parse().ok()?;
    // Exact in a JSON number everywhere (JCS), and written one way only.
    (id > 0 && id < 1 << 53 && digits == u64::to_string(&id)).then_some(id)
}

/// What one request is offered: the terms, the resource and its host.
pub struct Terms<'a> {
    pub offered: &'a PaymentRequirements,
    pub decimals: u8,
    /// `https://host[:port]/path`, no query.
    pub url: &'a str,
    /// `host[:port]`.
    pub realm: &'a str,
}

// Members in the order JCS sorts them; every value is a string or a small integer, which
// serde_json writes as JCS does.
#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ChargeRequest<'a> {
    amount: &'a str,
    currency: String,
    method_details: MethodDetails,
    recipient: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct MethodDetails {
    chain_id: u64,
    credential_types: [&'static str; 1],
    decimals: u8,
    permit2_address: &'static str,
}

fn encoded(value: &impl Serialize) -> String {
    B64.encode(serde_json::to_vec(value).expect("payment JSON serialization failed"))
}

impl Terms<'_> {
    /// `None` for a network that is not an EVM chain; the config check refuses those.
    fn request(&self) -> Option<String> {
        Some(encoded(&ChargeRequest {
            amount: &self.offered.amount,
            currency: checksummed(&self.offered.asset),
            method_details: MethodDetails {
                chain_id: chain_id(&self.offered.network)?,
                credential_types: ["authorization"],
                decimals: self.decimals,
                permit2_address: PERMIT2,
            },
            recipient: checksummed(&self.offered.pay_to),
        }))
    }
}

/// What `opaque` holds: a flat map of strings, as the draft asks.
#[derive(Serialize, Deserialize)]
struct Opaque {
    /// The URL the challenge was issued for.
    resource: String,
    /// Random, so no two challenges share an id (and with it an authorization nonce).
    salt: String,
}

impl Opaque {
    fn encode(url: &str) -> Option<String> {
        let mut salt = [0u8; 16];
        getrandom::fill(&mut salt).ok()?;
        Some(encoded(&Self {
            resource: url.to_owned(),
            salt: hex(&salt),
        }))
    }

    fn decode(opaque: &str) -> Option<String> {
        let json = B64.decode(opaque).ok()?;
        serde_json::from_slice::<Self>(&json)
            .ok()
            .map(|o| o.resource)
    }
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// `address` (`0x` and 40 hex digits) in EIP-55 mixed case.
fn checksummed(address: &str) -> String {
    let lower = address[2..].to_ascii_lowercase();
    let hash = hex(&Keccak256::digest(lower.as_bytes()));
    let cased = lower
        .chars()
        .zip(hash.chars())
        .map(|(c, h)| if h >= '8' { c.to_ascii_uppercase() } else { c });
    "0x".chars().chain(cased).collect()
}

/// `time` as `YYYY-MM-DDTHH:MM:SSZ`. Fixed width, so two compare as text.
fn rfc3339(time: SystemTime) -> String {
    let secs = time.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
    let (days, rest) = (secs / 86_400, secs % 86_400);
    // Days to a civil date (Howard Hinnant's algorithm), for dates from 1970 on.
    let z = days + 719_468;
    let (era, doe) = (z / 146_097, z % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    let (h, m, s) = (rest / 3600, rest / 60 % 60, rest % 60);
    format!("{year:04}-{month:02}-{day:02}T{h:02}:{m:02}:{s:02}Z")
}

/// The echoed challenge of a credential. `digest` and `description` are never sent by
/// anvil: a `digest` breaks the id, a `description` is not bound and not used.
#[derive(Deserialize)]
struct Challenge {
    id: String,
    realm: String,
    method: String,
    intent: String,
    request: String,
    #[serde(default)]
    expires: String,
    #[serde(default)]
    digest: String,
    header: Option<String>,
    #[serde(default)]
    opaque: String,
}

impl Challenge {
    /// The HMAC input: `header` has a slot only when it is present.
    fn bound(&self) -> String {
        let mut slots = vec![
            &*self.realm,
            &self.method,
            &self.intent,
            &self.request,
            &self.expires,
            &self.digest,
        ];
        slots.extend(self.header.as_deref());
        slots.push(&self.opaque);
        slots.join("|")
    }
}

#[derive(Deserialize)]
struct Payload {
    r#type: String,
    from: String,
    to: String,
    value: String,
    #[serde(rename = "validAfter")]
    valid_after: String,
    #[serde(rename = "validBefore")]
    valid_before: String,
    nonce: String,
    signature: String,
}

/// A decoded credential, nothing in it checked yet. No `Debug`: it is a bearer instrument.
pub struct Credential {
    challenge: Challenge,
    payload: Value,
    alternate: bool,
}

impl Credential {
    /// The id of the challenge it answers.
    pub fn id(&self) -> &str {
        &self.challenge.id
    }

    /// The authorization it names, before any check of it.
    pub fn replay_key(&self) -> Option<ReplayKey> {
        key_of(&self.payload).map(|(key, _)| key)
    }
}

/// Whether an `Authorization` value is of the `Payment` scheme.
pub fn is_payment(value: &HeaderValue) -> bool {
    let b = value.as_bytes();
    b.len() >= 7
        && b[..7].eq_ignore_ascii_case(b"payment")
        && matches!(b.get(7), None | Some(b' ' | b'\t'))
}

/// The Payment credentials a request carries, each with whether it came in
/// `Payment-Authorization`.
pub fn credentials(headers: &HeaderMap) -> impl Iterator<Item = (&HeaderValue, bool)> {
    let usual = headers.get_all(AUTHORIZATION).iter();
    let usual = usual.filter(|v| is_payment(v)).map(|v| (v, false));
    let alternate = headers.get_all(PAYMENT_AUTHORIZATION).iter();
    usual.chain(alternate.map(|v| (v, true)))
}

/// Removes every Payment credential; another scheme in `Authorization` stays.
pub fn strip_credentials(headers: &mut HeaderMap) {
    headers.remove(PAYMENT_AUTHORIZATION);
    if headers.get_all(AUTHORIZATION).iter().any(is_payment) {
        let all = headers.get_all(AUTHORIZATION).iter();
        let kept: Vec<_> = all.filter(|v| !is_payment(v)).cloned().collect();
        headers.remove(AUTHORIZATION);
        for v in kept {
            headers.append(AUTHORIZATION, v);
        }
    }
}

/// Decodes one of [`credentials`].
pub fn decode(value: &HeaderValue, alternate: bool) -> Result<Credential, AuthReject> {
    #[derive(Deserialize)]
    struct Raw {
        challenge: Challenge,
        payload: Value,
    }
    if value.len() > MAX_SIGNATURE_HEADER_BYTES {
        return Err(AuthReject::TooLarge);
    }
    if !is_payment(value) {
        return Err(AuthReject::Malformed);
    }
    let token = value.as_bytes()[7..].trim_ascii();
    let json = B64.decode(token).map_err(|_| AuthReject::Malformed)?;
    let raw: Raw = serde_json::from_slice(&json).map_err(|_| AuthReject::Malformed)?;
    Ok(Credential {
        challenge: raw.challenge,
        payload: raw.payload,
        alternate,
    })
}

/// The `WWW-Authenticate` value offering `terms` until `expires`. `alternate` asks for the
/// credential in `Payment-Authorization`. `None` when the terms cannot be stated or there
/// are no random bytes.
pub fn challenge(
    keys: &ChallengeKeys,
    terms: &Terms<'_>,
    expires: SystemTime,
    alternate: bool,
) -> Option<HeaderValue> {
    let mut c = Challenge {
        id: String::new(),
        realm: terms.realm.to_owned(),
        method: METHOD.to_owned(),
        intent: INTENT.to_owned(),
        request: terms.request()?,
        expires: rfc3339(expires),
        digest: String::new(),
        header: alternate.then(|| ALTERNATE.to_owned()),
        opaque: Opaque::encode(terms.url)?,
    };
    c.id = B64.encode(hmac::sign(keys.0.first()?, c.bound().as_bytes()));
    let header = if alternate {
        format!(", header=\"{ALTERNATE}\"")
    } else {
        String::new()
    };
    // Every value is base64url, a date or a validated host: none needs quoting inside.
    let value = format!(
        "Payment id=\"{}\", realm=\"{}\", method=\"{METHOD}\", intent=\"{INTENT}\", \
         request=\"{}\", expires=\"{}\"{header}, opaque=\"{}\"",
        c.id, c.realm, c.request, c.expires, c.opaque
    );
    HeaderValue::from_str(&value).ok()
}

/// The nonces that bind an authorization to a challenge: the method draft's
/// `keccak256(id realm)`, and `keccak256(["id","realm"])`, which the draft authors' own
/// TypeScript and Python libraries sign instead. Each names this one challenge.
pub fn nonces(id: &str, realm: &str) -> [String; 2] {
    let listed = json!([id, realm]).to_string();
    [format!("{id}{realm}"), listed]
        .map(|text| format!("0x{}", hex(&Keccak256::digest(text.as_bytes()))))
}

/// Checks that `credential` answers a challenge anvil issued for `terms`, still open, and
/// that its authorization was signed for that challenge. Returns it as an x402 payment and
/// the JSON the facilitator is sent. The amount, recipient and time window in the
/// authorization are left to `local_check`, which both protocols go through.
pub fn check(
    keys: &ChallengeKeys,
    credential: &Credential,
    terms: &Terms<'_>,
    now: SystemTime,
) -> Result<(PaymentPayload, Value), AuthReject> {
    let c = &credential.challenge;
    let id = B64
        .decode(&c.id)
        .map_err(|_| AuthReject::UnknownChallenge)?;
    let bound = c.bound();
    let known = |k: &hmac::Key| hmac::verify(k, bound.as_bytes(), &id).is_ok();
    // anvil sends no `digest`. One that holds a `|` could stand in for the slot after it.
    if !c.digest.is_empty() || !keys.0.iter().any(known) {
        return Err(AuthReject::UnknownChallenge);
    }
    // From here the challenge is one anvil wrote, so its fields have anvil's own form.
    if c.header.is_some() != credential.alternate {
        return Err(AuthReject::WrongField);
    }
    if c.expires <= rfc3339(now) {
        return Err(AuthReject::Expired);
    }
    if Opaque::decode(&c.opaque).as_deref() != Some(terms.url) || c.realm != terms.realm {
        return Err(AuthReject::WrongResource);
    }
    if terms.request().as_ref() != Some(&c.request) || c.method != METHOD || c.intent != INTENT {
        return Err(AuthReject::WrongTerms);
    }
    let p: Payload =
        Payload::deserialize(&credential.payload).map_err(|_| AuthReject::WrongPayload)?;
    if p.r#type != "authorization" {
        return Err(AuthReject::WrongPayload);
    }
    if !nonces(&c.id, &c.realm)
        .iter()
        .any(|n| n.eq_ignore_ascii_case(&p.nonce))
    {
        return Err(AuthReject::WrongNonce);
    }
    let payment = PaymentPayload {
        x402_version: 2,
        resource: Some(ResourceInfo {
            url: terms.url.to_owned(),
        }),
        accepted: terms.offered.clone(),
        payload: json!({
            "signature": p.signature,
            "authorization": {
                "from": p.from,
                "to": p.to,
                "value": p.value,
                "validAfter": p.valid_after,
                "validBefore": p.valid_before,
                "nonce": p.nonce,
            },
        }),
    };
    let raw = serde_json::to_value(&payment).map_err(|_| AuthReject::Malformed)?;
    Ok((payment, raw))
}

/// The `Payment-Receipt` value for a settled payment.
pub fn receipt(id: &str, network: &str, transaction: &str, now: SystemTime) -> HeaderValue {
    let value = encoded(&json!({
        "status": "success",
        "method": METHOD,
        "timestamp": rfc3339(now),
        "reference": transaction,
        "challengeId": id,
        "chainId": chain_id(network),
    }));
    HeaderValue::from_str(&value).expect("base64url is always a valid header value")
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const URL: &str = "https://a.test/article";
    const PAYER: &str = "0x0000000000000000000000000000000000000002";

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn offered(amount: &str) -> PaymentRequirements {
        PaymentRequirements {
            scheme: "exact".into(),
            network: "eip155:8453".into(),
            amount: amount.into(),
            asset: "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913".into(),
            pay_to: "0x0000000000000000000000000000000000000001".into(),
            max_timeout_seconds: 60,
            extra: Value::Null,
        }
    }

    fn terms<'a>(offered: &'a PaymentRequirements, url: &'a str) -> Terms<'a> {
        Terms {
            offered,
            decimals: 6,
            url,
            realm: "a.test",
        }
    }

    /// The parameters of a challenge, as a client's JSON echo of them.
    fn params(value: &HeaderValue) -> Value {
        let text = value.to_str().unwrap().strip_prefix("Payment ").unwrap();
        let pairs = text.split(", ").map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (k.to_owned(), json!(v.trim_matches('"')))
        });
        Value::Object(pairs.collect())
    }

    /// A credential JSON a client would send for `challenge`.
    fn answer(challenge: &Value) -> Value {
        let text = |k: &str| challenge[k].as_str().unwrap();
        json!({
            "challenge": challenge,
            "source": "did:pkh:eip155:8453:0x02",
            "payload": {
                "type": "authorization",
                "from": PAYER,
                "to": "0x0000000000000000000000000000000000000001",
                "value": "250000",
                "validAfter": "0",
                "validBefore": "1060",
                "nonce": nonces(text("id"), text("realm"))[0],
                "signature": "0x01",
            },
        })
    }

    fn header(credential: &Value) -> HeaderValue {
        let token = B64.encode(credential.to_string());
        HeaderValue::from_str(&format!("Payment {token}")).unwrap()
    }

    /// Regression: an id other servers of the same key would not recognize. The three
    /// vectors of the draft (editor's copy, "HMAC-SHA256 Test Vectors").
    #[test]
    fn challenge_ids_match_the_drafts_vectors() {
        let key = hmac::Key::new(hmac::HMAC_SHA256, b"test-vector-secret");
        let vectors = [
            (None, "", "X6v1eo7fJ76gAxqY0xN9Jd__4lUyDDYmriryOM-5FO4"),
            (
                Some(ALTERNATE),
                "",
                "S91xi-OFGZPMs-j7GsX0FDpIkmCcZT1P9XyV58WNy_U",
            ),
            (
                Some(ALTERNATE),
                "eyJwaSI6InBpXzEyMyJ9",
                "CJ4X1O4aTDmS59hfdhnhBtxIQjWDOf0bcrhsswwMOW8",
            ),
        ];
        for (alternate, opaque, id) in vectors {
            let c = Challenge {
                id: String::new(),
                realm: "api.example.com".into(),
                method: "tempo".into(),
                intent: "charge".into(),
                request: "eyJhbW91bnQiOiIxMDAwMDAwIn0".into(),
                expires: String::new(),
                digest: String::new(),
                header: alternate.map(str::to_owned),
                opaque: opaque.into(),
            };
            assert_eq!(B64.encode(hmac::sign(&key, c.bound().as_bytes())), id);
        }
    }

    /// Regression: SHA3-256 in place of Keccak-256, or a nonce no real client signs. The
    /// Keccak-256 of nothing, EIP-55's own examples, and the vector of the draft authors'
    /// TypeScript library.
    #[test]
    fn keccak_addresses_and_nonces_match_published_values() {
        assert_eq!(
            hex(&Keccak256::digest(b"")),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
        );
        for address in [
            "0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
            "0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
            "0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
            "0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
        ] {
            assert_eq!(checksummed(&address.to_ascii_uppercase()), address);
        }
        assert_eq!(
            nonces("challenge", "example.com")[1],
            "0xaf46a6d4bdf4f9796c81e5d99101e1393b95168c0273f9387b3e45526b09614c"
        );
        assert_eq!(
            nonces("challenge", "example.com")[0],
            format!("0x{}", hex(&Keccak256::digest(b"challengeexample.com")))
        );
    }

    #[test]
    fn dates() {
        for (secs, text) in [
            (0, "1970-01-01T00:00:00Z"),
            (951_782_399, "2000-02-28T23:59:59Z"),
            (951_782_400, "2000-02-29T00:00:00Z"),
            (951_868_800, "2000-03-01T00:00:00Z"),
            (1_798_761_599, "2026-12-31T23:59:59Z"),
            (4_107_542_400, "2100-03-01T00:00:00Z"),
        ] {
            assert_eq!(rfc3339(at(secs)), text);
        }
    }

    /// Regression: terms a client cannot read, or JSON not in canonical (JCS) form.
    #[test]
    fn challenge_states_the_terms() {
        let (o, keys) = (offered("250000"), ChallengeKeys::random().unwrap());
        let c = params(&challenge(&keys, &terms(&o, URL), at(1060), false).unwrap());
        assert_eq!(c["realm"], "a.test");
        assert_eq!(c["method"], "evm");
        assert_eq!(c["intent"], "charge");
        assert_eq!(c["expires"], "1970-01-01T00:17:40Z");
        assert!(c.get("header").is_none());
        let text = |k: &str| String::from_utf8(B64.decode(c[k].as_str().unwrap()).unwrap());
        assert_eq!(
            text("request").unwrap(),
            "{\"amount\":\"250000\",\
             \"currency\":\"0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913\",\
             \"methodDetails\":{\"chainId\":8453,\"credentialTypes\":[\"authorization\"],\
             \"decimals\":6,\"permit2Address\":\"0x000000000022D473030F116dDEE9F6B43aC78BA3\"},\
             \"recipient\":\"0x0000000000000000000000000000000000000001\"}"
        );
        let opaque = text("opaque").unwrap();
        let start = "{\"resource\":\"https://a.test/article\",\"salt\":\"";
        assert!(opaque.starts_with(start), "{opaque}");
        // Regression: two challenges of one second sharing an id, so that a client paying
        // both signs one nonce twice and has the second refused as used.
        let again = params(&challenge(&keys, &terms(&o, URL), at(1060), false).unwrap());
        assert_ne!(again["id"], c["id"]);
    }

    /// The payment handed on is the x402 one: the offered terms, and of the client's JSON
    /// only the EIP-3009 fields. Both nonce forms are taken, in either hex case.
    #[test]
    fn a_good_credential_becomes_an_x402_payment() {
        let (o, keys) = (offered("250000"), ChallengeKeys::random().unwrap());
        for alternate in [false, true] {
            let c = params(&challenge(&keys, &terms(&o, URL), at(1060), alternate).unwrap());
            for form in [0, 1] {
                let mut a = answer(&c);
                let nonce = nonces(c["id"].as_str().unwrap(), "a.test")[form].clone();
                a["payload"]["nonce"] = json!(nonce.to_ascii_uppercase().replace("0X", "0x"));
                a["payload"]["extra"] = json!("dropped");
                a["challenge"]["unknown"] = json!("ignored");
                let cred = decode(&header(&a), alternate).unwrap();
                let (payment, raw) = check(&keys, &cred, &terms(&o, URL), at(1000)).unwrap();
                assert_eq!(payment.accepted, o);
                assert!(!raw.to_string().contains("dropped"), "{raw}");
                assert_eq!(raw["payload"]["authorization"]["from"], PAYER);
                assert_eq!(raw["payload"]["signature"], "0x01");
                assert_eq!(raw["x402Version"], 2);
                crate::local_check(&payment, &o, at(1000), 60).unwrap();
            }
        }
    }

    /// Regression: any one binding not checked. Each case breaks one thing.
    #[test]
    fn each_broken_binding_is_refused() {
        let (o, keys) = (offered("250000"), ChallengeKeys::random().unwrap());
        let c = params(&challenge(&keys, &terms(&o, URL), at(1060), false).unwrap());
        let good = answer(&c);
        let run = |cred: &Value, alternate: bool, t: &Terms<'_>, now: u64| {
            decode(&header(cred), alternate)
                .and_then(|cred| check(&keys, &cred, t, at(now)))
                .map(|_| ())
        };
        let t = terms(&o, URL);
        assert_eq!(run(&good, false, &t, 1000), Ok(()));

        // Anything echoed otherwise than issued breaks the id.
        for (field, value) in [
            ("id", "AAAA"),
            ("id", "!"),
            ("realm", "b.test"),
            ("method", "tempo"),
            ("intent", "session"),
            ("request", "e30"),
            ("expires", "2999-01-01T00:00:00Z"),
            ("digest", "sha-256=:x:"),
            ("header", ALTERNATE),
            ("opaque", "e30"),
        ] {
            let mut a = good.clone();
            a["challenge"][field] = json!(value);
            let alternate = field == "header";
            let got = run(&a, alternate, &t, 1000);
            assert_eq!(got, Err(AuthReject::UnknownChallenge), "{field}");
        }
        // Moved between slots, so that the text the id is made from is the same.
        let c = params(&challenge(&keys, &terms(&o, URL), at(1060), true).unwrap());
        let mut a = answer(&c);
        let moved = a["challenge"].as_object_mut().unwrap();
        moved.remove("header");
        moved.insert("digest".into(), json!("|Payment-Authorization"));
        let got = run(&a, false, &t, 1000);
        assert_eq!(got, Err(AuthReject::UnknownChallenge));
        let other = ChallengeKeys::random().unwrap();
        let cred = decode(&header(&good), false).unwrap();
        let got = check(&other, &cred, &t, at(1000)).map(|_| ());
        assert_eq!(got, Err(AuthReject::UnknownChallenge));

        // Issued by anvil, but not for this request.
        assert_eq!(run(&good, true, &t, 1000), Err(AuthReject::WrongField));
        assert_eq!(run(&good, false, &t, 1060), Err(AuthReject::Expired));
        let dear = offered("9000000");
        let got = run(&good, false, &terms(&dear, URL), 1000);
        assert_eq!(got, Err(AuthReject::WrongTerms));
        let got = run(&good, false, &terms(&o, "https://a.test/other"), 1000);
        assert_eq!(got, Err(AuthReject::WrongResource));

        // Not signed for this challenge, or not an authorization.
        let mut a = good.clone();
        a["payload"]["nonce"] = json!(format!("0x{}", "ab".repeat(32)));
        assert_eq!(run(&a, false, &t, 1000), Err(AuthReject::WrongNonce));
        for (field, value) in [("type", json!("hash")), ("value", json!(250000))] {
            let mut a = good.clone();
            a["payload"][field] = value;
            let got = run(&a, false, &t, 1000);
            assert_eq!(got, Err(AuthReject::WrongPayload), "{field}");
        }
    }

    #[test]
    fn undecodable_credentials_are_refused() {
        let refused = |text: &str| decode(&HeaderValue::from_str(text).unwrap(), false).err();
        for text in [
            "Payment",
            "Payment ",
            "Payment !!!",
            "Payment e30",
            "Payment e30=",
            "Bearer e30",
        ] {
            assert_eq!(refused(text), Some(AuthReject::Malformed), "{text}");
        }
        let long = format!("Payment {}", "A".repeat(MAX_SIGNATURE_HEADER_BYTES));
        assert_eq!(refused(&long), Some(AuthReject::TooLarge));
    }

    /// Regression: a login dropped with the payment, or the payment left in place.
    #[test]
    fn credentials_are_found_and_stripped() {
        let mut h = HeaderMap::new();
        for v in ["Bearer login", "payment abc", "PaymentX no"] {
            h.append(AUTHORIZATION, HeaderValue::from_static(v));
        }
        h.append(PAYMENT_AUTHORIZATION, HeaderValue::from_static("x"));
        let found: Vec<_> = credentials(&h).map(|(v, alt)| (v.clone(), alt)).collect();
        assert_eq!(
            found,
            [
                (HeaderValue::from_static("payment abc"), false),
                (HeaderValue::from_static("x"), true)
            ]
        );
        strip_credentials(&mut h);
        assert_eq!(credentials(&h).count(), 0);
        let left: Vec<_> = h.get_all(AUTHORIZATION).iter().collect();
        assert_eq!(left, ["Bearer login", "PaymentX no"]);
    }

    /// Regression: a replaced key that refuses the challenges still open under the old one,
    /// a weak key taken, or a key printed.
    #[test]
    fn key_files() {
        use base64::engine::general_purpose::STANDARD;
        let (old, new) = (STANDARD.encode([1u8; 32]), STANDARD.encode([2u8; 64]));
        let o = offered("250000");
        let t = terms(&o, URL);
        let before = ChallengeKeys::parse(&old).unwrap();
        let after = ChallengeKeys::parse(&format!("{new}\n\n{old}\n")).unwrap();
        let sent = |keys: &ChallengeKeys| {
            let c = params(&challenge(keys, &t, at(1060), false).unwrap());
            decode(&header(&answer(&c)), false).unwrap()
        };
        assert!(check(&after, &sent(&before), &t, at(1000)).is_ok());
        assert!(check(&before, &sent(&after), &t, at(1000)).is_err());

        let short = STANDARD.encode([1u8; 31]);
        for (text, error) in [
            ("", "holds no key"),
            (&*short, "line 1 is not 32 to 64 bytes"),
            ("not base64!", "line 1 is not base64"),
            (&*format!("{old}\n").repeat(5), "holds more than 4 keys"),
        ] {
            assert_eq!(ChallengeKeys::parse(text).unwrap_err(), error);
        }
        assert_eq!(format!("{after:?}"), "ChallengeKeys(2)");
    }

    #[test]
    fn chain_ids() {
        assert_eq!(chain_id("eip155:8453"), Some(8453));
        for bad in [
            "eip155:",
            "eip155:0",
            "eip155:08453",
            "eip155:+1",
            "solana:1",
            "eip155:9007199254740992",
        ] {
            assert_eq!(chain_id(bad), None, "{bad}");
        }
    }

    #[test]
    fn receipts() {
        let r = receipt("abc", "eip155:8453", "0xaa", at(0));
        let v: Value = serde_json::from_slice(&B64.decode(r.as_bytes()).unwrap()).unwrap();
        assert_eq!(
            v,
            json!({"status": "success", "method": "evm", "timestamp": "1970-01-01T00:00:00Z",
                   "reference": "0xaa", "challengeId": "abc", "chainId": 8453})
        );
    }
}
