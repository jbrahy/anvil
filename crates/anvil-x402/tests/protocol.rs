use anvil_x402::{
    CLOCK_SKEW_SECONDS, LocalReject, MIN_REMAINING_SECONDS, OfferSettings, PaymentPayload,
    PaymentRequirements, SettleResponse, VerifyResponse, decode_signature, encode_header,
    local_check, offer,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use http::HeaderValue;
use serde_json::json;
use std::time::{Duration, SystemTime};

const NOW_SECONDS: u64 = 1_700_000_100;
/// The longest authorization window accepted: the offered `maxTimeoutSeconds`, as by default.
const WINDOW: u64 = 60;
const ASSET: &str = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const PAY_TO: &str = "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd";

fn settings() -> OfferSettings {
    OfferSettings {
        network: "eip155:8453".to_owned(),
        asset: ASSET.to_owned(),
        pay_to: PAY_TO.to_owned(),
        max_timeout_seconds: 60,
        asset_name: "USD Coin".to_owned(),
        asset_version: "2".to_owned(),
    }
}

fn requirements() -> PaymentRequirements {
    PaymentRequirements {
        scheme: "exact".to_owned(),
        network: "eip155:8453".to_owned(),
        amount: "250000".to_owned(),
        asset: ASSET.to_owned(),
        pay_to: PAY_TO.to_owned(),
        max_timeout_seconds: 60,
        extra: json!({"name": "USD Coin", "version": "2"}),
    }
}

fn payment() -> PaymentPayload {
    PaymentPayload {
        x402_version: 2,
        resource: None,
        accepted: requirements(),
        payload: json!({
            "authorization": {
                "from": "0x1111111111111111111111111111111111111111",
                "to": PAY_TO,
                "value": "250000",
                "validAfter": (NOW_SECONDS - 10).to_string(),
                "validBefore": (NOW_SECONDS + 10).to_string(),
                "nonce": format!("0x{}", "01".repeat(32))
            },
            "signature": "0x02"
        }),
    }
}

fn now() -> SystemTime {
    SystemTime::UNIX_EPOCH + Duration::from_secs(NOW_SECONDS)
}

/// Regression caught: Rust field names or an incorrect offer layout leak onto the x402 wire.
#[test]
fn offer_shape_matches_spec() {
    let offered = offer(&settings(), 250_000, "https://example.test/resources/item");
    assert_eq!(
        serde_json::to_value(offered).unwrap(),
        json!({
            "x402Version": 2,
            "resource": {"url": "https://example.test/resources/item"},
            "accepts": [{
                "scheme": "exact",
                "network": "eip155:8453",
                "amount": "250000",
                "asset": ASSET,
                "payTo": PAY_TO,
                "maxTimeoutSeconds": 60,
                "extra": {"name": "USD Coin", "version": "2"}
            }]
        })
    );
}

/// Regression caught: a valid payment cannot make the base64 JSON header round trip.
#[test]
fn header_roundtrip() {
    let payment = payment();
    let encoded = encode_header(&payment);
    let decoded_json = STANDARD.decode(encoded.as_bytes()).unwrap();
    let wire: serde_json::Value = serde_json::from_slice(&decoded_json).unwrap();
    assert_eq!(wire["x402Version"], 2);
    assert_eq!(wire["accepted"]["payTo"], PAY_TO);
    let (typed, raw) = decode_signature(&encoded).unwrap();
    assert_eq!(typed, payment);
    assert_eq!(raw, wire);
}

/// Regression caught: an attacker sends an unbounded header into base64 and JSON parsing.
#[test]
fn oversized_signature_rejected() {
    let oversized = HeaderValue::from_bytes(&vec![b'A'; 8193]).unwrap();
    assert_eq!(
        decode_signature(&oversized),
        Err(LocalReject::HeaderTooLarge)
    );

    let at_cap = HeaderValue::from_bytes(&vec![b'A'; 8192]).unwrap();
    assert_eq!(decode_signature(&at_cap), Err(LocalReject::InvalidJson));
}

/// Regression caught: malformed base64 is treated as a payment instead of rejected locally.
#[test]
fn bad_base64_rejected() {
    let header = HeaderValue::from_static("not!base64");
    assert_eq!(decode_signature(&header), Err(LocalReject::InvalidBase64));
}

/// Regression caught: decoded garbage reaches the facilitator instead of failing closed locally.
#[test]
fn bad_json_rejected() {
    let header = HeaderValue::from_str(&STANDARD.encode(b"{not-json")).unwrap();
    assert_eq!(decode_signature(&header), Err(LocalReject::InvalidJson));
}

/// Regression caught: a v1 or future-version payload bypasses the v2 validation rules.
#[test]
fn wrong_version_rejected() {
    let mut payment = payment();
    payment.x402_version = 1;
    assert_eq!(
        decode_signature(&encode_header(&payment)),
        Err(LocalReject::WrongVersion)
    );
    assert_eq!(
        local_check(&payment, &requirements(), now(), WINDOW),
        Err(LocalReject::WrongVersion)
    );
}

/// Regression caught: a client changes the offered terms and gets a different payment verified.
#[test]
fn accepted_must_equal_offer() {
    for (field, expected) in [
        ("scheme", LocalReject::SchemeMismatch),
        ("network", LocalReject::NetworkMismatch),
        ("amount", LocalReject::AmountMismatch),
        ("asset", LocalReject::AssetMismatch),
        ("payTo", LocalReject::PayToMismatch),
    ] {
        let mut payment = payment();
        match field {
            "scheme" => payment.accepted.scheme = "upto".to_owned(),
            "network" => payment.accepted.network = "eip155:1".to_owned(),
            "amount" => payment.accepted.amount = "1".to_owned(),
            "asset" => {
                payment.accepted.asset = "0x0000000000000000000000000000000000000000".to_owned();
            }
            "payTo" => {
                payment.accepted.pay_to = "0x0000000000000000000000000000000000000000".to_owned();
            }
            _ => unreachable!(),
        }
        assert_eq!(
            local_check(&payment, &requirements(), now(), WINDOW),
            Err(expected),
            "changed field: {field}"
        );
    }
}

/// Regression caught: future, expired, or malformed authorizations pass the cheap local gate.
#[test]
fn time_window_enforced() {
    let offered = requirements();
    let mut payment = payment();
    let valid_after = NOW_SECONDS - 10;
    let valid_before = NOW_SECONDS + 10;

    assert_eq!(
        local_check(
            &payment,
            &offered,
            SystemTime::UNIX_EPOCH + Duration::from_secs(valid_after - 1),
            WINDOW
        ),
        Err(LocalReject::NotYetValid)
    );
    assert!(
        local_check(
            &payment,
            &offered,
            SystemTime::UNIX_EPOCH + Duration::from_secs(valid_after),
            WINDOW
        )
        .is_ok()
    );
    assert!(local_check(&payment, &offered, now(), WINDOW).is_ok());
    assert_eq!(
        local_check(
            &payment,
            &offered,
            SystemTime::UNIX_EPOCH + Duration::from_secs(valid_before),
            WINDOW
        ),
        Err(LocalReject::Expired)
    );

    payment.payload["authorization"]["validAfter"] = json!("not-a-number");
    assert_eq!(
        local_check(&payment, &offered, now(), WINDOW),
        Err(LocalReject::MalformedAuthorization)
    );
}

/// Regression caught (B11): an authorization valid for ten years (or any window longer than
/// the offered `maxTimeoutSeconds` plus clock skew) accepted, or one that expires before
/// verify and settle can finish sent to the facilitator.
#[test]
fn validity_window_bounded() {
    assert_eq!((CLOCK_SKEW_SECONDS, MIN_REMAINING_SECONDS), (60, 6));
    let offered = requirements();
    let check = |valid_before: u64| {
        let mut p = payment();
        p.payload["authorization"]["validBefore"] = json!(valid_before.to_string());
        local_check(&p, &offered, now(), WINDOW)
    };
    // What a client following the spec signs: now plus maxTimeoutSeconds.
    assert_eq!(check(NOW_SECONDS + 60), Ok(()));
    // Up to the offered timeout plus the skew allowance.
    assert_eq!(check(NOW_SECONDS + 60 + 60), Ok(()));
    assert_eq!(
        check(NOW_SECONDS + 60 + 61),
        Err(LocalReject::WindowTooLong)
    );
    assert_eq!(check(NOW_SECONDS + 3600), Err(LocalReject::WindowTooLong));
    assert_eq!(
        check(NOW_SECONDS + 10 * 365 * 24 * 3600),
        Err(LocalReject::WindowTooLong)
    );
    assert_eq!(check(u64::MAX), Err(LocalReject::WindowTooLong));
    // A longer accepted window (`max_authorization_seconds`) allows a longer authorization
    // than offered, as the Go SDK signs (now plus an hour), and no longer.
    let hour = |valid_before: u64| {
        let mut p = payment();
        p.payload["authorization"]["validBefore"] = json!(valid_before.to_string());
        local_check(&p, &offered, now(), 3600)
    };
    assert_eq!(hour(NOW_SECONDS + 3600), Ok(()));
    assert_eq!(hour(NOW_SECONDS + 3600 + 60), Ok(()));
    assert_eq!(
        hour(NOW_SECONDS + 3600 + 61),
        Err(LocalReject::WindowTooLong)
    );
    // At least the minimum remaining time.
    assert_eq!(check(NOW_SECONDS + 7), Ok(()));
    assert_eq!(check(NOW_SECONDS + 6), Err(LocalReject::ExpiresTooSoon));
    assert_eq!(check(NOW_SECONDS + 1), Err(LocalReject::ExpiresTooSoon));
    assert_eq!(check(NOW_SECONDS), Err(LocalReject::Expired));
}

/// Regression caught: matching metadata hides an authorization that underpays or pays another wallet.
#[test]
fn value_and_to_checked() {
    let offered = requirements();
    let mut underpaid = payment();
    underpaid.payload["authorization"]["value"] = json!("249999");
    assert_eq!(
        local_check(&underpaid, &offered, now(), WINDOW),
        Err(LocalReject::ValueMismatch)
    );

    let mut wrong_recipient = payment();
    wrong_recipient.payload["authorization"]["to"] =
        json!("0x0000000000000000000000000000000000000000");
    assert_eq!(
        local_check(&wrong_recipient, &offered, now(), WINDOW),
        Err(LocalReject::ToMismatch)
    );

    let mut case_insensitive = payment();
    case_insensitive.payload["authorization"]["to"] = json!(PAY_TO.to_uppercase());
    assert!(local_check(&case_insensitive, &offered, now(), WINDOW).is_ok());
}

/// Regression caught: missing or wrongly typed authorization fields cause a panic or accidental acceptance.
#[test]
fn malformed_authorization_rejected() {
    let edits: [fn(&mut serde_json::Value); 4] = [
        |p| p["authorization"] = json!("not an object"),
        |p| p["authorization"]["value"] = json!(250000),
        |p| p["authorization"]["validAfter"] = json!(null),
        |p| p["signature"] = json!(["0x02"]),
    ];
    for edit in edits {
        let mut payment = payment();
        edit(&mut payment.payload);
        assert_eq!(
            local_check(&payment, &requirements(), now(), WINDOW),
            Err(LocalReject::MalformedAuthorization),
            "{}",
            payment.payload
        );
    }
}

/// Regression caught (round 2): a payload that is not exactly an EIP-3009 `signature` and
/// `authorization` (a Permit2 `permit2Authorization` beside them, an extra authorization
/// field, or a missing member) passes the local check and reaches the facilitator, though
/// the replay key and the window are read from `authorization` alone. Members are matched
/// by exact name: a different casing is a different member.
#[test]
fn payload_must_be_exactly_eip3009() {
    let edits: [fn(&mut serde_json::Value); 9] = [
        |p| p["permit2Authorization"] = json!({"from": "0x11"}),
        |p| p["extra"] = json!("x"),
        |p| p["authorization"]["spender"] = json!(PAY_TO),
        |p| {
            p.as_object_mut().unwrap().remove("signature");
        },
        |p| {
            p.as_object_mut().unwrap().remove("authorization");
        },
        |p| {
            p["authorization"].as_object_mut().unwrap().remove("nonce");
        },
        |p| {
            let a = p["authorization"].as_object_mut().unwrap();
            let v = a.remove("validBefore").unwrap();
            a.insert("validbefore".to_owned(), v);
        },
        |p| *p = json!({}),
        |p| *p = json!("0x02"),
    ];
    for edit in edits {
        let mut payment = payment();
        edit(&mut payment.payload);
        assert_eq!(
            local_check(&payment, &requirements(), now(), WINDOW),
            Err(LocalReject::PayloadShape),
            "{}",
            payment.payload
        );
    }
    assert_eq!(
        LocalReject::PayloadShape.to_string(),
        "payment payload is not an EIP-3009 authorization"
    );
    // The exact shape passes; members outside `payload` (x402 `extensions`) are not checked.
    assert_eq!(
        local_check(&payment(), &requirements(), now(), WINDOW),
        Ok(())
    );
}

/// Regression caught: a facilitator's forward-compatible response extension breaks deserialization.
#[test]
fn unknown_response_fields_ignored() {
    let verify: VerifyResponse = serde_json::from_value(json!({
        "isValid": true,
        "invalidReason": null,
        "payer": "0x1111111111111111111111111111111111111111",
        "futureField": {"anything": [1, 2, 3]}
    }))
    .unwrap();
    assert!(verify.is_valid);
    assert_eq!(verify.invalid_reason, None);

    let settle: SettleResponse = serde_json::from_value(json!({
        "success": true,
        "errorReason": null,
        "payer": "0x1111111111111111111111111111111111111111",
        "transaction": "0xabc",
        "network": "eip155:8453",
        "anotherFutureField": true
    }))
    .unwrap();
    assert!(settle.success);
    assert_eq!(settle.transaction, "0xabc");
}

/// Regression caught: an address that differs only in hex case is wrongly rejected (checksummed
/// versus lowercase), while a different address must still be rejected.
#[test]
fn asset_and_pay_to_compare_case_insensitively() {
    let mut p = payment();
    p.accepted.asset = ASSET.to_ascii_lowercase();
    assert_eq!(local_check(&p, &requirements(), now(), WINDOW), Ok(()));
    p.accepted.asset = ASSET.to_ascii_uppercase().replace("0X", "0x");
    assert_eq!(local_check(&p, &requirements(), now(), WINDOW), Ok(()));

    let mut p = payment();
    p.accepted.pay_to = PAY_TO.to_ascii_uppercase().replace("0X", "0x");
    assert_eq!(local_check(&p, &requirements(), now(), WINDOW), Ok(()));

    let mut p = payment();
    p.accepted.asset = "0x0000000000000000000000000000000000000001".to_owned();
    assert_eq!(
        local_check(&p, &requirements(), now(), WINDOW),
        Err(LocalReject::AssetMismatch)
    );
}

/// Regression caught: a query string (which may carry secrets or tracking ids) or a fragment is
/// published in the resource URL of the 402 offer.
#[test]
fn offer_strips_query_and_fragment() {
    for url in [
        "https://example.test/a/b?token=secret&x=1",
        "https://example.test/a/b#frag",
        "https://example.test/a/b?q=1#frag",
        "https://example.test/a/b",
    ] {
        let offered = offer(&settings(), 1, url);
        assert_eq!(offered.resource.url, "https://example.test/a/b", "{url}");
    }
}

/// Regression caught: unset optional fields are sent as explicit nulls on the wire.
#[test]
fn absent_optionals_are_omitted() {
    let offered = serde_json::to_value(offer(&settings(), 1, "https://e.test/")).unwrap();
    assert!(offered.get("error").is_none());
    let payment = serde_json::to_value(payment()).unwrap();
    assert!(payment.get("resource").is_none());
}

/// Regression caught: decode_signature returns only a re-serializable typed view, so fields this
/// crate does not model (extensions) are lost before the facilitator sees them.
#[test]
fn decode_returns_raw_value_with_unknown_fields() {
    let mut wire = serde_json::to_value(payment()).unwrap();
    wire["extensions"] = json!({"future": {"a": [1, 2]}});
    let header =
        HeaderValue::from_str(&STANDARD.encode(serde_json::to_vec(&wire).unwrap())).unwrap();
    let (_typed, raw) = decode_signature(&header).unwrap();
    assert_eq!(raw, wire);
}
