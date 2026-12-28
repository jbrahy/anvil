//! The x402 payment gate end to end, on HTTP/1 (cleartext) and HTTP/2 (TLS). A fake
//! facilitator on loopback, behind a throwaway test CA, answers verify and settle as each test
//! scripts. Nothing here contacts a real facilitator, chain, wallet or API, and every address
//! is a placeholder.

mod common;

use common::x402::*;
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;

// ---- tests ----

/// Regression: gating every request (or every bot request whatever the method) would charge
/// people and API clients. A browser, a request with no User-Agent, curl and a bot's POST
/// all get the page, and the facilitator is never called.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn people_and_apis_never_challenged() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let cases: [(&str, &[(&str, &str)]); 4] = [
            ("GET", &[("user-agent", BROWSER)]),
            ("GET", &[]),
            ("GET", &[("user-agent", CURL)]),
            ("POST", &[("user-agent", BOT)]),
        ];
        for (method, headers) in cases {
            let r = t.send(method, "/a", headers).await;
            assert_eq!(r.status, 200, "{proto:?} {method} {headers:?}: {r:?}");
            assert_eq!(r.text(), UPSTREAM_BODY, "{proto:?}");
            assert!(r.header("payment-required").is_none(), "{proto:?}");
        }
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
    }
}

/// Regression: a bot served without payment, an offer with the wrong amount, or an offer URL
/// that leaks the query string. The bot gets 402 with a decodable offer for the default
/// price, no upstream contact and no facilitator call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_gets_402_with_offer() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t
            .send("GET", "/article?utm=secret", &[("user-agent", BOT)])
            .await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(r.header("content-type"), Some("application/json"));
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body, json!({"error": "payment required"}), "{proto:?}");
        let required = r.decoded("payment-required");
        assert_eq!(required["x402Version"], 2);
        assert!(required.get("error").is_none(), "{required}");
        assert_eq!(
            required["resource"]["url"],
            format!("{}://a.test/article", scheme(proto)),
            "{proto:?}"
        );
        let offer = &required["accepts"][0];
        assert_eq!(offer["amount"], "250000");
        assert_eq!(offer["scheme"], "exact");
        assert_eq!(offer["payTo"], PAY_TO);
        assert_eq!(offer["network"], "eip155:8453");
        assert!(t.up.seen().is_empty(), "{proto:?}");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        // Regression: the challenge logged as if the upstream had been contacted.
        let line = t.line(1).await;
        assert_eq!(line["outcome"], "proxy", "{line}");
        assert!(line["upstream"].is_null(), "{proto:?}: {line}");
        assert!(line["upstream_ms"].is_null(), "{line}");
    }
}

/// Regression: a verified payment that never settles (resource given away) or a paid response
/// with no receipt. The paid bot gets the page with a `PAYMENT-RESPONSE` holding the settle
/// result; verify and settle each run once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paid_bot_gets_page_and_payment_response() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.pay("/a").await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), UPSTREAM_BODY);
        let receipt = r.decoded("payment-response");
        assert_eq!(receipt["success"], true, "{receipt}");
        assert_eq!(receipt["payer"], PAYER);
        assert_eq!(receipt["network"], "eip155:8453");
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");
        // Regression: the bearer payment authorization forwarded upstream, where the
        // upstream (or its logs) could submit it first and make anvil's settle fail.
        let seen = &t.up.seen()[0];
        assert!(
            seen.header("payment-signature").is_none(),
            "{proto:?}: {seen:?}"
        );
        // An ungated request keeps the header (nothing to protect).
        let r = t
            .send(
                "GET",
                "/a",
                &[("user-agent", BROWSER), ("payment-signature", "kept")],
            )
            .await;
        assert_eq!(r.status, 200);
        let seen = &t.up.seen()[1];
        assert_eq!(seen.header("payment-signature").as_deref(), Some("kept"));
        // A paid local answer is settled the same way.
        let r = t.pay("/local").await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), LOCAL_BODY);
        assert_eq!(r.decoded("payment-response")["success"], true);
        assert_eq!(t.fake.settles(), 2, "{proto:?}");
    }
}

/// Regression: any path that lets the resource out without a settled payment. A bad header,
/// a verify that says invalid, a facilitator that is down, and a settle that fails (for a
/// proxied and a local answer) each get a 402 and never the body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_body_without_settled_payment() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a").await;
        let sig = signature(&required);

        // A header that is not base64: 402 with the reason, no facilitator call.
        let r = t.paid_get("/a", "!!!not-base64").await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY));
        let again = r.decoded("payment-required");
        assert_eq!(again["error"], "invalid payment base64", "{again}");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");

        // Verify says invalid.
        t.fake.script(vec![invalid()], vec![settled()]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY));
        assert_eq!(
            r.decoded("payment-required")["error"],
            "invalid_exact_evm_payload_signature"
        );
        assert_eq!(t.fake.settles(), 0);

        // The facilitator drops the connection.
        t.fake.script(vec![Answer::Drop], vec![settled()]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY));
        assert!(r.decoded("payment-required")["error"].is_string());
        assert_eq!(t.fake.settles(), 0);
        assert!(
            t.up.seen().is_empty(),
            "{proto:?}: unpaid requests reached the upstream"
        );

        // Settle fails on a proxied answer: the upstream body is discarded.
        t.fake
            .script(vec![valid()], vec![settle_refused("insufficient_funds")]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}: {r:?}");
        assert!(r.header("payment-required").is_none());
        let receipt = r.decoded("payment-response");
        assert_eq!(receipt["success"], false);
        assert_eq!(receipt["errorReason"], "insufficient_funds");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");

        // Settle fails on a local answer.
        let required = t.challenge("/local").await;
        let r = t.paid_get("/local", &signature(&required)).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(LOCAL_BODY), "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-response")["errorReason"],
            "insufficient_funds"
        );

        // Every earlier request logged first: a line is written after its response (on
        // HTTP/2 after the stream ends), so line 8 could otherwise be the one before.
        t.line(7).await;
        // Settle itself fails (the facilitator drops the connection): the outcome on chain
        // is unknown, and the body is still withheld.
        t.fake.script(vec![valid()], vec![Answer::Drop]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}: {r:?}");
        let receipt = r.decoded("payment-response");
        assert_eq!(receipt["success"], false);
        assert_eq!(
            receipt["errorReason"], "settle_outcome_unknown",
            "{receipt}"
        );
        let line = t.line(8).await;
        assert_eq!(line["x402"], "pending", "{proto:?}: {line}");
        assert_eq!(line["status"], 402);
    }
}

/// The error a local refusal puts in the 402's `PAYMENT-REQUIRED`.
const REPLAYED: &str = "payment authorization already used";

/// `sig` with its authorization's `from` and `nonce` replaced.
fn with_ids(sig: &str, from: &str, nonce: &str) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut p: Value = serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
    p["payload"]["authorization"]["from"] = json!(from);
    p["payload"]["authorization"]["nonce"] = json!(nonce);
    STANDARD.encode(p.to_string())
}

/// Regression (B10): one signed authorization accepted again after it settled (anvil relied
/// on the facilitator alone, so each replay cost an upstream fetch plus verify and settle).
/// The replay gets a 402 offer with an error and never reaches the facilitator or the
/// upstream, also when it differs only in the hex case of the payer or the nonce. Logged
/// `replayed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replayed_payment_refused_after_settle() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/a").await);
        let sig = with_ids(
            &sig,
            "0x00000000000000000000000000000000000000aa",
            &format!("0x{}", "ab".repeat(32)),
        );
        let first = t.paid_get("/a", &sig).await;
        assert_eq!(first.status, 200, "{proto:?}: {first:?}");
        assert_eq!(first.text(), UPSTREAM_BODY);
        let recased = with_ids(
            &sig,
            "0x00000000000000000000000000000000000000AA",
            &format!("0x{}", "AB".repeat(32)),
        );
        for (n, replay) in [&sig, &recased].into_iter().enumerate() {
            let r = t.paid_get("/a", replay).await;
            assert_eq!(r.status, 402, "{proto:?}: {r:?}");
            assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
            assert_eq!(
                r.decoded("payment-required")["error"],
                REPLAYED,
                "{proto:?}"
            );
            assert!(r.header("payment-response").is_none(), "{proto:?}");
            let line = t.line(3 + n).await;
            assert_eq!(line["x402"], "replayed", "{proto:?}: {line}");
            assert_eq!(line["status"], 402, "{proto:?}: {line}");
        }
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");
        // A new authorization from the same payer is not a replay.
        assert_eq!(t.pay("/a").await.status, 200, "{proto:?}");
    }
}

/// `sig` with `edit` applied to its decoded payment JSON.
fn edited(sig: &str, edit: &dyn Fn(&mut Value)) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let mut p: Value = serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
    edit(&mut p);
    STANDARD.encode(p.to_string())
}

/// Regression (round 2): a payment payload with members beyond the EIP-3009 `signature` and
/// `authorization` (a Permit2 `permit2Authorization` beside them, say) or missing one passing
/// the local checks and reaching the facilitator, though the replay key and the validity
/// window come from `authorization` alone. Each is refused with a 402 before any facilitator
/// call (log `invalid`) and leaves no replay entry: the unedited signature then goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn payload_must_be_exactly_eip3009() {
    const SHAPE: &str = "payment payload is not an EIP-3009 authorization";
    const MALFORMED: &str = "malformed payment authorization";
    type Edit = (&'static str, &'static str, fn(&mut Value));
    let cases: [Edit; 6] = [
        ("extra outer member", SHAPE, |p| {
            p["payload"]["permit2Authorization"] = json!({"from": PAYER});
        }),
        ("extra inner member", SHAPE, |p| {
            p["payload"]["authorization"]["spender"] = json!(PAY_TO);
        }),
        ("missing outer member", SHAPE, |p| {
            p["payload"].as_object_mut().unwrap().remove("signature");
        }),
        ("missing inner member", SHAPE, |p| {
            let auth = p["payload"]["authorization"].as_object_mut().unwrap();
            auth.remove("validAfter");
        }),
        ("signature not a string", MALFORMED, |p| {
            p["payload"]["signature"] = json!(65);
        }),
        ("inner member not a string", MALFORMED, |p| {
            p["payload"]["authorization"]["value"] = json!(250000);
        }),
    ];
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/a").await);
        for (n, (what, error, edit)) in cases.iter().enumerate() {
            let r = t.paid_get("/a", &edited(&sig, edit)).await;
            assert_eq!(r.status, 402, "{proto:?} {what}: {r:?}");
            assert_eq!(
                r.decoded("payment-required")["error"],
                *error,
                "{proto:?} {what}"
            );
            let line = t.line(2 + n).await;
            assert_eq!(line["x402"], "invalid", "{proto:?} {what}: {line}");
        }
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        assert!(t.up.seen().is_empty(), "{proto:?}");
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
    }
}

/// `sig` with its authorization's `validBefore` set to now plus `secs`.
fn valid_for(sig: &str, secs: u64) -> String {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut p: Value = serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
    p["payload"]["authorization"]["validBefore"] = json!((now + secs).to_string());
    STANDARD.encode(p.to_string())
}

/// Regression (R8): the only way to accept a client that signs for an hour whatever the offer
/// says (the Go SDK's exact EVM client) was to offer an hour to every client. By default
/// such an authorization is refused before any call; with `max_authorization_seconds = 3600`
/// it is accepted while the offer still says 60 seconds, and one longer is still refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn max_authorization_seconds_accepts_longer_signatures() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = valid_for(&signature(&t.challenge("/a").await), 3600);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            "payment authorization outlives the offered timeout"
        );
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");

        let t = setup_with(proto, |cfg, _| {
            cfg.replace("[x402]\n", "[x402]\nmax_authorization_seconds = 3600\n")
        })
        .await;
        let required = t.challenge("/a").await;
        assert_eq!(required["accepts"][0]["maxTimeoutSeconds"], 60, "{proto:?}");
        let r = t
            .paid_get("/a", &valid_for(&signature(&required), 3600))
            .await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        let r = t
            .paid_get("/a", &valid_for(&signature(&required), 3600 + 61 + 5))
            .await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
    }
}

/// Regression (B10): two requests carrying the same payment at the same time both verified
/// (and both fetched upstream). With verify slow, exactly one verify call reaches the
/// facilitator: one request is served and the other refused at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn concurrent_duplicate_payment_verified_once() {
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let sig = signature(&t.challenge("/a").await);
        t.fake.script(
            vec![Answer::Slow(
                std::time::Duration::from_millis(500),
                json!({"isValid": true, "payer": PAYER}),
            )],
            vec![settled()],
        );
        let tasks: Vec<_> = (0..2)
            .map(|_| {
                let (t, sig) = (t.clone(), sig.clone());
                tokio::spawn(async move { t.paid_get("/a", &sig).await })
            })
            .collect();
        let mut statuses = Vec::new();
        for task in tasks {
            let r = task.await.unwrap();
            if r.status == 402 {
                assert_eq!(
                    r.decoded("payment-required")["error"],
                    REPLAYED,
                    "{proto:?}"
                );
            }
            statuses.push(r.status);
        }
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 402], "{proto:?}");
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");
    }
}

/// Regression (B10): the replay record kept for a payment that charged nothing, so an honest
/// retry of the same signature is refused; or dropped for one whose settle may have gone
/// through on chain, so it is verified and settled again. Verify invalid, a verify the
/// facilitator never answered, an upstream 500 (not settled) and a settle the facilitator
/// refused each let the same signature through to verify again; a settle whose outcome is
/// unknown (the facilitator dropped the connection) keeps it refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_entry_released_only_when_nothing_charged() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/a").await);

        t.fake.script(vec![invalid()], vec![settled()]);
        assert_eq!(t.paid_get("/a", &sig).await.status, 402, "{proto:?}");
        t.fake.script(vec![Answer::Drop], vec![settled()]);
        assert_eq!(t.paid_get("/a", &sig).await.status, 402, "{proto:?}");
        t.fake
            .script(vec![valid()], vec![settle_refused("insufficient_funds")]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-response")["errorReason"],
            "insufficient_funds"
        );
        assert_eq!(t.fake.verifies(), 3, "{proto:?}: a retry was refused");
        t.fake.script(vec![valid()], vec![settled()]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(t.fake.verifies(), 4, "{proto:?}");

        // Not settled: an upstream error is sent as is and the signature stays usable.
        let sig = signature(&t.challenge("/broken").await);
        for n in 1..=2 {
            let r = t.paid_get("/broken", &sig).await;
            assert_eq!(r.status, 500, "{proto:?} try {n}: {r:?}");
        }
        assert_eq!(t.fake.verifies(), 6, "{proto:?}");
        assert_eq!(t.fake.settles(), 2, "{proto:?}");

        // Settle outcome unknown: the authorization may be spent, so it stays refused.
        // Another path: `/a` is paid for.
        let sig = signature(&t.challenge("/c").await);
        t.fake.script(vec![valid()], vec![Answer::Drop]);
        let r = t.paid_get("/c", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-response")["errorReason"],
            "settle_outcome_unknown"
        );
        t.fake.script(vec![valid()], vec![settled()]);
        let r = t.paid_get("/c", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            REPLAYED,
            "{proto:?}"
        );
        assert_eq!(t.fake.verifies(), 7, "{proto:?}");
        assert_eq!(t.fake.settles(), 3, "{proto:?}");
    }
}

/// `sig` as signed by payer number `n`.
fn of_payer(sig: &str, n: usize) -> String {
    edited(sig, &|p| {
        p["payload"]["authorization"]["from"] = json!(format!("0x{:040x}", 0x100 + n));
    })
}

/// Regression (B10, round 1): the replay record growing past `replay_capacity`, skipping the
/// check once full (fail open), or counting requests still in flight against it. With
/// `replay_capacity = 1024`, 1024 paid requests fill it; the next payment gets a 402 with
/// `too many payments in progress` (logged `replay_full`) and never reaches the facilitator,
/// while a replay of a recorded one is still refused as used.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn replay_full_refuses_new_payments() {
    const CAPACITY: usize = 1024;
    for proto in PROTOS {
        let t = Arc::new(
            setup_with(proto, |cfg, _| {
                cfg.replace(
                    "[x402]\n",
                    &format!("[x402]\nreplay_capacity = {CAPACITY}\n"),
                )
            })
            .await,
        );
        let required = t.challenge("/a").await;
        let first = signature(&required);
        assert_eq!(t.paid_get("/a", &first).await.status, 200, "{proto:?}");
        for batch in 0..(CAPACITY - 1).div_ceil(32) {
            let n = 32.min(CAPACITY - 1 - batch * 32);
            let tasks: Vec<_> = (0..n)
                .map(|n_th| {
                    // A payer each: one payer's page is charged once, and only so many
                    // of its payments may be settling at once.
                    let sig = of_payer(&signature(&required), batch * 32 + n_th);
                    let t = t.clone();
                    tokio::spawn(async move { t.paid_get("/a", &sig).await.status })
                })
                .collect();
            for task in tasks {
                assert_eq!(task.await.unwrap(), 200, "{proto:?}");
            }
        }
        assert_eq!(t.fake.settles(), CAPACITY, "{proto:?}");
        let r = t.paid_get("/a", &signature(&required)).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            "too many payments in progress",
            "{proto:?}"
        );
        let r = t.paid_get("/a", &first).await;
        assert_eq!(
            r.decoded("payment-required")["error"],
            REPLAYED,
            "{proto:?}"
        );
        assert_eq!(t.fake.verifies(), CAPACITY, "{proto:?}");
        let lines = t.anvil.log.lines(CAPACITY + 4).await;
        let full = lines.iter().filter(|l| l["x402"] == "replay_full").count();
        assert_eq!(full, 1, "{proto:?}");
    }
}

/// Regression (B10, round 1): a settle answered `success: false` but naming a transaction
/// released the entry, though a transaction may have gone on chain, so the same signature was
/// verified and settled again. Kept: the retry is refused as used. With no transaction named,
/// it is released and the retry goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settle_failure_naming_a_transaction_keeps_entry() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a").await;
        let failed_with_tx = Answer::Json(json!({
            "success": false,
            "errorReason": "transaction_failed",
            "payer": PAYER,
            "transaction": format!("0x{}", "cd".repeat(32)),
            "network": "eip155:8453",
        }));
        let sig = signature(&required);
        t.fake.script(vec![valid()], vec![failed_with_tx]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        t.fake.script(vec![valid()], vec![settled()]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            REPLAYED,
            "{proto:?}"
        );
        assert_eq!((t.fake.verifies(), t.fake.settles()), (1, 1), "{proto:?}");

        // Another path: the payment for `/a` is unresolved.
        let sig = signature(&required);
        t.fake
            .script(vec![valid()], vec![settle_refused("insufficient_funds")]);
        assert_eq!(t.paid_get("/b", &sig).await.status, 402, "{proto:?}");
        t.fake.script(vec![valid()], vec![settled()]);
        assert_eq!(t.paid_get("/b", &sig).await.status, 200, "{proto:?}");
        assert_eq!((t.fake.verifies(), t.fake.settles()), (3, 3), "{proto:?}");
    }
}

/// Polls `done` until it holds, failing after `WAIT`.
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(std::time::Duration::from_millis(10)).await;
    }
}

/// Regression (B10, round 1): a settle refused for the facilitator's in-flight cap (`Busy`,
/// no call made) keeping the entry, so the payer's honest retry of the same signature is
/// refused although nothing was charged. 64 paid requests settle at once and the
/// facilitator takes 2.5 s to answer them, so they hold every facilitator permit; the next
/// paid request gets 402 `facilitator_busy` and its settle never reaches the facilitator.
/// Once the holders are done, the same signature goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn settle_busy_releases_entry() {
    let holders = anvil_x402::MAX_IN_FLIGHT;
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let last = signature(&t.challenge("/held-1").await);
        let target = {
            let (t, sig) = (t.clone(), last.clone());
            tokio::spawn(async move { t.paid_get("/held-1", &sig).await })
        };
        until("the target upstream", || t.up.seen().len() == 1).await;
        // Verified in batches under the verify cap, then held at the upstream.
        let required = t.challenge("/held-0").await;
        let mut held = Vec::new();
        for batch in 0..holders / 32 {
            for n in 0..32 {
                // A payer each: one payer's page is settled once.
                let sig = of_payer(&signature(&required), batch * 32 + n);
                let t = t.clone();
                held.push(tokio::spawn(async move {
                    t.paid_get("/held-0", &sig).await.status
                }));
            }
            let want = 1 + 32 * (batch + 1);
            until("the holders upstream", || t.up.seen().len() == want).await;
        }
        let slow = std::time::Duration::from_millis(2500);
        let paid = json!({
            "success": true,
            "payer": PAYER,
            "transaction": format!("0x{}", "ab".repeat(32)),
            "network": "eip155:8453",
        });
        t.fake.script(vec![valid()], vec![Answer::Slow(slow, paid)]);
        t.held[0].send_replace(true);
        until("the holders settling", || t.fake.settles() == holders).await;
        t.held[1].send_replace(true);
        let r = target.await.unwrap();
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(
            r.decoded("payment-response")["errorReason"],
            "facilitator_busy",
            "{proto:?}"
        );
        assert_eq!(t.fake.settles(), holders, "{proto:?}: Busy made a call");
        for h in held {
            assert_eq!(h.await.unwrap(), 200, "{proto:?}");
        }
        t.fake.script(vec![valid()], vec![settled()]);
        let r = t.paid_get("/held-1", &last).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), UPSTREAM_BODY, "{proto:?}");
        assert_eq!(t.fake.verifies(), 1 + holders + 1, "{proto:?}");
        assert_eq!(t.fake.settles(), holders + 1, "{proto:?}");
    }
}

/// A bot's paid GET for `path` on a new HTTP/2 connection, left unanswered: the open
/// connection, the response and the stream, so the caller can reset it.
async fn h2_paid_pending(
    t: &T,
    path: &str,
    sig: &str,
) -> (
    h2::client::SendRequest<bytes::Bytes>,
    h2::client::ResponseFuture,
    h2::SendStream<bytes::Bytes>,
) {
    let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (sr, conn) = h2::client::handshake(c.stream).await.unwrap();
    tokio::spawn(conn);
    let req = http::Request::get(format!("https://a.test{path}"))
        .header("user-agent", BOT)
        .header("payment-signature", sig)
        .body(())
        .unwrap();
    let (resp, stream) = sr
        .clone()
        .ready()
        .await
        .unwrap()
        .send_request(req, true)
        .unwrap();
    (sr, resp, stream)
}

/// Regression (B10, round 1): a request the client abandons while its payment is being
/// verified keeping the entry (an honest retry refused as used until `validBefore` plus the
/// 60 s skew). The HTTP/2 stream is reset with verify still unanswered: the stream is logged
/// with no status (cancelled, not answered at verify's timeout) and the same signature then
/// goes through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_during_verify_releases_entry() {
    let t = setup(Proto::H2).await;
    let sig = signature(&t.challenge("/a").await);
    t.fake.script(vec![Answer::Hang], vec![settled()]);
    let (_sr, resp, mut stream) = h2_paid_pending(&t, "/a", &sig).await;
    until("verify called", || t.fake.verifies() == 1).await;
    stream.send_reset(h2::Reason::CANCEL);
    drop(resp);
    let line = t.line(2).await;
    assert!(line["status"].is_null(), "{line}");
    assert_eq!(line["term"], "client_abort", "{line}");
    t.fake.script(vec![valid()], vec![settled()]);
    let r = t.paid_get("/a", &sig).await;
    assert_eq!(r.status, 200, "{r:?}");
    assert_eq!((t.fake.verifies(), t.fake.settles()), (2, 1));
    assert_eq!(t.up.seen().len(), 1);
}

/// Regression (B10, round 1): a request the client abandons while its payment is being
/// settled releasing the entry, though the settle may still go through on chain, so the
/// same signature would be verified and settled again. The HTTP/2 stream is reset with
/// settle still unanswered: the stream is logged with no status and the same signature is
/// then refused as used, never reaching the facilitator again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cancelled_during_settle_keeps_entry() {
    let t = setup(Proto::H2).await;
    let sig = signature(&t.challenge("/a").await);
    t.fake.script(vec![valid()], vec![Answer::Hang]);
    let (_sr, resp, mut stream) = h2_paid_pending(&t, "/a", &sig).await;
    until("settle called", || t.fake.settles() == 1).await;
    stream.send_reset(h2::Reason::CANCEL);
    drop(resp);
    let line = t.line(2).await;
    assert!(line["status"].is_null(), "{line}");
    assert_eq!(line["term"], "client_abort", "{line}");
    t.fake.script(vec![valid()], vec![settled()]);
    let r = t.paid_get("/a", &sig).await;
    assert_eq!(r.status, 402, "{r:?}");
    assert!(!r.text().contains(UPSTREAM_BODY));
    assert_eq!(r.decoded("payment-required")["error"], REPLAYED);
    assert_eq!((t.fake.verifies(), t.fake.settles()), (1, 1));
}

/// Regression (B10): the replay record kept per config snapshot, so a reload forgets every
/// settled payment and they can all be replayed. After a reload to another facilitator, a
/// payment settled before it is still refused and the new facilitator never sees it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_record_survives_reload() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/a").await);
        assert_eq!(t.paid_get("/a", &sig).await.status, 200, "{proto:?}");
        let second = fake(&t.ca).await;
        let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
        std::fs::write(&t.anvil.config_path, text.replace(&t.fake.url, &second.url)).unwrap();
        t.anvil.reload.reload().await.unwrap();
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            REPLAYED,
            "{proto:?}"
        );
        assert!(second.calls.lock().unwrap().is_empty(), "{proto:?}");
        // Another path: paying for `/a` again would not reach a facilitator.
        assert_eq!(t.pay("/b").await.status, 200, "{proto:?}");
    }
}

/// Regression: charging for an error. A verified request whose upstream answers 500 gets
/// the 500 with no settle call and no receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_error_not_settled() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.pay("/broken").await;
        assert_eq!(r.status, 500, "{proto:?}: {r:?}");
        assert_eq!(r.text(), "oops");
        assert!(r.header("payment-response").is_none());
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert_eq!(t.fake.settles(), 0, "{proto:?}");
    }
}

/// Regression: gating `deny`. A denied bot is denied (403), with or without a payment, and
/// is never offered a price or sent to the facilitator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_not_charged() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.send("GET", "/denied", &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 403, "{proto:?}: {r:?}");
        assert!(r.header("payment-required").is_none());
        let sig = signature(&t.challenge("/a").await);
        let r = t.paid_get("/denied", &sig).await;
        assert_eq!(r.status, 403, "{proto:?}: {r:?}");
        assert!(r.header("payment-response").is_none());
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
    }
}

/// Regression: the site rule's price ignored (the listener's default offered), or a payment
/// for the default price accepted where the site asks for another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_price_override_in_offer() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let cheap = t.challenge("/cheap/x").await;
        assert_eq!(cheap["accepts"][0]["amount"], "50000", "{proto:?}");
        // A payment built for the default price fails the local amount check.
        let full = signature(&t.challenge("/a").await);
        let r = t.paid_get("/cheap/x", &full).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            "payment amount differs from offer"
        );
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        let r = t.paid_get("/cheap/x", &signature(&cheap)).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
    }
}

/// Regression: the access log missing the gate's result or the payer, on either driver
/// (HTTP/2 writes its line from a separate struct).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_fields_x402_and_payer() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let check = async |n: usize, x402: Value, payer: Value| {
            let line = t.line(n).await;
            assert_eq!(line["x402"], x402, "{proto:?} line {n}: {line}");
            assert_eq!(line["payer"], payer, "{proto:?} line {n}: {line}");
            assert!(!line.to_string().contains("authorization"), "{line}");
        };
        t.send("GET", "/a", &[("user-agent", BROWSER)]).await;
        check(1, Value::Null, Value::Null).await;
        let sig = signature(&t.challenge("/a").await);
        check(2, json!("challenged"), Value::Null).await;
        assert!(t.line(2).await["upstream"].is_null());
        t.paid_get("/a", "!!!not-base64").await;
        check(3, json!("invalid"), Value::Null).await;
        t.paid_get("/a", &sig).await;
        check(4, json!("paid"), json!(PAYER)).await;
        assert_eq!(t.line(4).await["upstream"], "app");
        // Another path: `/a` is paid for.
        let required = t.challenge("/b").await;
        check(5, json!("challenged"), Value::Null).await;
        t.fake.script(vec![Answer::Drop], vec![settled()]);
        t.paid_get("/b", &signature(&required)).await;
        check(6, json!("facilitator_error"), Value::Null).await;
        t.fake
            .script(vec![valid()], vec![settle_refused("insufficient_funds")]);
        t.paid_get("/b", &signature(&required)).await;
        check(7, json!("settle_failed"), json!(PAYER)).await;
        t.paid_get("/a", &sig).await;
        check(8, json!("replayed"), Value::Null).await;
        let sig = signature(&t.challenge("/broken").await);
        // Logged before the next request, which line 10 must be (a line is written after
        // its response).
        check(9, json!("challenged"), Value::Null).await;
        t.paid_get("/broken", &sig).await;
        check(10, json!("not_settled"), json!(PAYER)).await;
        let line = t.line(10).await;
        assert_eq!(line["status"], 500);
    }
}

/// Regression: the facilitator client built once at startup and kept across reloads, or a
/// reload whose credentials cannot be used replacing the running config anyway (or printing
/// the secret).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_rebuilds_facilitator() {
    for proto in PROTOS {
        let t = setup(proto).await;
        assert_eq!(t.pay("/a").await.status, 200, "{proto:?}");
        assert_eq!(t.fake.verifies(), 1);

        let second = fake(&t.ca).await;
        let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
        let moved = text.replace(&t.fake.url, &second.url);
        std::fs::write(&t.anvil.config_path, &moved).unwrap();
        t.anvil.reload.reload().await.unwrap();
        // Another path each time: a page paid for is not settled again.
        assert_eq!(t.pay("/b").await.status, 200, "{proto:?}");
        assert_eq!(
            second.verifies(),
            1,
            "{proto:?}: the reload did not move the client"
        );
        assert_eq!(second.settles(), 1);
        assert_eq!(t.fake.verifies(), 1);

        // A CDP secret that compiles (the file is mode 600 with both lines) but cannot be
        // used: the reload fails without echoing it and the running facilitator stays.
        let third = fake(&t.ca).await;
        let secret = "NOT-BASE64-PLACEHOLDER-SECRET";
        let creds = t.anvil.config_path.with_file_name("creds");
        std::fs::write(
            &creds,
            format!("key_id 00000000-0000-0000-0000-000000000000\nkey_secret {secret}\n"),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cdp = moved.replace(
            &format!("facilitator = \"{}\"", second.url),
            &format!(
                "facilitator = \"{}\"\nauth = \"cdp\"\ncredentials_file = \"creds\"",
                third.url
            ),
        );
        std::fs::write(&t.anvil.config_path, &cdp).unwrap();
        let errors = t.anvil.reload.reload().await.unwrap_err();
        assert!(!errors.is_empty());
        assert!(
            errors.iter().all(|e| !e.contains(secret)),
            "secret in {errors:?}"
        );
        assert_eq!(t.pay("/c").await.status, 200, "{proto:?}");
        assert_eq!(
            second.verifies(),
            2,
            "{proto:?}: the old runtime was not kept"
        );
        assert!(third.calls.lock().unwrap().is_empty());
    }
}

/// Regression: a startup whose CDP secret cannot be used serving anyway (with no working
/// facilitator) or naming the secret in its error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_fails_on_unusable_credentials() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let secret = "NOT-BASE64-PLACEHOLDER-SECRET";
    let creds = dir.path().join("creds");
    std::fs::write(
        &creds,
        format!("key_id 00000000-0000-0000-0000-000000000000\nkey_secret {secret}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    let up = closed_port().await;
    let cfg = config_text(Proto::H1, up, "https://127.0.0.1:9/base", "").replace(
        "facilitator = \"https://127.0.0.1:9/base\"",
        "facilitator = \"https://127.0.0.1:9/base\"\nauth = \"cdp\"\ncredentials_file = \"creds\"",
    );
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, cfg).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    let policy = anvil_policy::Policy::compile(&loaded).unwrap();
    let err = anvil::ReloadHandle::new(&loaded, policy, None)
        .err()
        .expect("startup must fail");
    assert!(err.starts_with("x402 facilitator"), "{err}");
    assert!(!err.contains(secret), "{err}");
}

/// Regression (B9): a rule that marks every method letting a bot's POST, PUT, OPTIONS or
/// DELETE through for free (only GET and HEAD can be charged, so any other method of a
/// payment-marked request must never get the resource). The `/any` rule matches bots with no
/// method test: each other method gets 405 with `Allow: GET, HEAD`, never the body, never
/// reaches the upstream or the facilitator (even with a payment header), and is logged
/// `method_not_allowed`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paid_route_refuses_other_methods() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/any/x").await;
        assert_eq!(required["accepts"][0]["amount"], "250000");
        let sig = signature(&required);
        let mut lines = 1;
        for method in ["POST", "PUT", "OPTIONS", "DELETE", "PATCH"] {
            for paid in [false, true] {
                let mut headers = vec![("user-agent", BOT)];
                if paid {
                    headers.push(("payment-signature", sig.as_str()));
                }
                let r = t.send(method, "/any/x", &headers).await;
                assert_eq!(r.status, 405, "{proto:?} {method} paid={paid}: {r:?}");
                assert_eq!(r.header("allow"), Some("GET, HEAD"), "{proto:?} {method}");
                assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?} {method}");
                assert!(r.header("payment-required").is_none(), "{proto:?} {method}");
                lines += 1;
                let line = t.line(lines).await;
                assert_eq!(line["x402"], "method_not_allowed", "{proto:?}: {line}");
                assert_eq!(line["status"], 405, "{proto:?}: {line}");
                assert!(line["upstream"].is_null(), "{proto:?}: {line}");
            }
        }
        assert!(t.up.seen().is_empty(), "{proto:?}: reached the upstream");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        // A request the rule does not mark (a person's POST) is served as usual.
        let r = t.send("POST", "/any/x", &[("user-agent", BROWSER)]).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
    }
}

/// Regression: HEAD left ungated (a free peek at the paid headers) or settled with a body,
/// or (B10, round 1) its charged authorization then accepted for the GET. An unpaid HEAD
/// gets 402; a paid one gets 200 with a receipt, no body, and is settled; a GET with the
/// same signature is refused as used and never reaches the facilitator or the upstream.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_is_gated_and_settled() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.send("HEAD", "/a", &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(r.body.is_empty());
        let required = r.decoded("payment-required");
        let sig = signature(&required);
        let r = t
            .send(
                "HEAD",
                "/a",
                &[("user-agent", BOT), ("payment-signature", &sig)],
            )
            .await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert!(r.body.is_empty(), "{proto:?}: {r:?}");
        assert_eq!(r.decoded("payment-response")["success"], true);
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            REPLAYED,
            "{proto:?}"
        );
        assert_eq!((t.fake.verifies(), t.fake.settles()), (1, 1), "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");
    }
}

/// Regression (B9, round 1): a method spelled other than GET or HEAD (lowercase, mixed
/// case or an extension method) taken for GET, or let past the gate, and served unpaid.
/// Methods are case-sensitive and anvil only accepts GET, HEAD, POST, PUT, DELETE, OPTIONS
/// and PATCH: each such request gets 501 before any rule runs, with or without a payment,
/// on `/any` (a bot rule with no method test) and on `/a` (the `GET`/`HEAD` rule, which a
/// lowercase `get` would otherwise not match), and never reaches the upstream or the
/// facilitator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn odd_methods_on_paid_route_not_served() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/any/x").await);
        for path in ["/any/x", "/a"] {
            for method in ["get", "Get", "head", "FOO", "PURGE", "PROPFIND"] {
                for paid in [false, true] {
                    let mut headers = vec![("user-agent", BOT)];
                    if paid {
                        headers.push(("payment-signature", sig.as_str()));
                    }
                    let r = t.send(method, path, &headers).await;
                    let what = format!("{proto:?} {method} {path} paid={paid}");
                    assert_eq!(r.status, 501, "{what}: {r:?}");
                    assert!(!r.text().contains(UPSTREAM_BODY), "{what}");
                    assert!(r.header("payment-response").is_none(), "{what}");
                }
            }
        }
        assert!(t.up.seen().is_empty(), "{proto:?}: reached the upstream");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
    }
}

/// Regression: the offer's resource URL dropping a non-default port (the client then pays
/// for a different resource), or naming the default one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offer_url_keeps_non_default_port() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let (other, default) = match proto {
            Proto::H1 => ("8080", "80"),
            Proto::H2 => ("8443", "443"),
        };
        let s = scheme(proto);
        for (port, want) in [
            (other, format!("{s}://a.test:{other}/p")),
            (default, format!("{s}://a.test/p")),
        ] {
            let host = format!("a.test:{port}");
            let r = t
                .send_to(&host, "GET", "/p?q=1", &[("user-agent", BOT)])
                .await;
            assert_eq!(r.status, 402, "{proto:?} {host}: {r:?}");
            assert_eq!(
                r.decoded("payment-required")["resource"]["url"],
                want.as_str()
            );
        }
    }
}

/// Regression: an upstream's own `PAYMENT-RESPONSE` or `PAYMENT-REQUIRED` reaching the client
/// of a gated request (a forged receipt), whether anvil settled or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_payment_headers_stripped() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.pay("/forged").await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.headers.get_all("payment-response").iter().count(), 1);
        assert_eq!(r.decoded("payment-response")["success"], true, "{r:?}");
        assert!(r.header("payment-required").is_none(), "{proto:?}: {r:?}");
        let r = t.pay("/forged-500").await;
        assert_eq!(r.status, 500, "{proto:?}: {r:?}");
        assert!(r.header("payment-response").is_none(), "{proto:?}: {r:?}");
        assert!(r.header("payment-required").is_none(), "{proto:?}: {r:?}");
    }
}

/// Regression (issue 25): a paid answer that a shared cache in front of anvil may store and
/// serve to clients that did not pay, or a 402 that a cache may keep. The origin's own
/// directives stay; an unpaid answer to a browser is left alone.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paid_answers_kept_out_of_shared_caches() {
    let all = |r: &Resp, name: &str| -> Vec<String> {
        let values = r.headers.get_all(name).iter();
        values.map(|v| v.to_str().unwrap().to_owned()).collect()
    };
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.pay("/cached").await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        let paid = ["public, max-age=600, private"];
        assert_eq!(all(&r, "cache-control"), paid, "{proto:?}");
        assert!(r.header("cdn-cache-control").is_none(), "{proto:?}");
        for name in [
            "surrogate-control",
            "x-accel-expires",
            "vendor-cdn-cache-control",
        ] {
            assert!(r.header(name).is_none(), "{proto:?} {name}");
        }
        for path in ["/a", "/local"] {
            let r = t.pay(path).await;
            assert_eq!(r.status, 200, "{proto:?}: {r:?}");
            assert_eq!(all(&r, "cache-control"), ["private"], "{proto:?} {path}");
        }

        let r = t.send("GET", "/a", &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(all(&r, "cache-control"), ["no-store"], "{proto:?}");
        // Another query, so another purchase: `/cached` is paid for.
        let sig = signature(&t.challenge("/cached?again").await);
        t.fake.script(vec![valid()], vec![settle_refused("no")]);
        let r = t.paid_get("/cached?again", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(all(&r, "cache-control"), ["no-store"], "{proto:?}");

        let r = t.send("GET", "/cached", &[("user-agent", BROWSER)]).await;
        let free = ["public, max-age=600"];
        assert_eq!(all(&r, "cache-control"), free, "{proto:?}");
        assert!(r.header("cdn-cache-control").is_some(), "{proto:?}");
    }
}

/// Regression: the facilitator in-flight cap kept per config snapshot, so a reload opens a
/// second set of calls on top of the old snapshot's. With the verify cap (56) of calls hanging on the old
/// facilitator, a paid request after a reload gets 402 at once and never reaches the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_cap_spans_reloads() {
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let required = t.challenge("/a").await;
        t.fake.script(vec![Answer::Hang], vec![settled()]);
        let mut held = Vec::new();
        for _ in 0..VERIFY_CAP {
            let (t, sig) = (t.clone(), signature(&required));
            held.push(tokio::spawn(
                async move { t.paid_get("/a", &sig).await.status },
            ));
        }
        let deadline = tokio::time::Instant::now() + WAIT;
        while t.fake.verifies() < VERIFY_CAP {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{proto:?}: calls never in flight"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let second = fake(&t.ca).await;
        let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
        std::fs::write(&t.anvil.config_path, text.replace(&t.fake.url, &second.url)).unwrap();
        t.anvil.reload.reload().await.unwrap();
        let r = t.paid_get("/a", &signature(&required)).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            "facilitator calls in flight limit reached"
        );
        assert!(second.calls.lock().unwrap().is_empty(), "{proto:?}");
        for h in held {
            assert_eq!(h.await.unwrap(), 402);
        }
    }
}

/// The ticket of the offer in `required`. Never put it in a failure message.
fn ticket_of(required: &Value) -> String {
    let ticket = required["extensions"]["anvil-ticket"]["info"]["ticket"].as_str();
    let ticket = ticket.expect("no ticket in the offer").to_owned();
    assert_eq!(ticket.len(), 32);
    assert!(ticket.bytes().all(|b| b.is_ascii_hexdigit()));
    ticket
}

/// Regression: a ticket shared between offers would let whoever saw one offer pass for the
/// customer of another. The first 402 and a refusal's 402 each carry their own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn every_offer_has_its_own_ticket() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let first = t.challenge("/a").await;
        let second = t.challenge("/a").await;
        t.fake.script(vec![invalid()], vec![settled()]);
        let r = t.paid_get("/a", &signature(&first)).await;
        assert_eq!(r.status, 402, "{proto:?}");
        let refused = r.decoded("payment-required");
        let tickets = [&first, &second, &refused].map(ticket_of);
        assert!(tickets[0] != tickets[1], "{proto:?}: shared");
        assert!(tickets[2] != tickets[0], "{proto:?}: shared");
        assert!(tickets[2] != tickets[1], "{proto:?}: shared");
        let extension = &first["extensions"]["anvil-ticket"];
        assert_eq!(
            extension["schema"],
            json!({
                "type": "object",
                "properties": {"ticket": {"type": "string"}},
                "required": ["ticket"],
            }),
        );
    }
}

/// Regression: the ticket, which proves who was offered the payment, handed to the
/// facilitator. A client that drops it can still pay.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_facilitator_never_sees_a_ticket() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a").await;
        let ticket = ticket_of(&required);
        let r = t.paid_get("/a", &signature(&required)).await;
        assert_eq!(r.status, 200, "{proto:?}");
        let bodies = t.fake.bodies.lock().unwrap().clone();
        assert_eq!(bodies.len(), 2, "{proto:?}: verify and settle");
        for (n, body) in bodies.iter().enumerate() {
            let body = body.to_string();
            assert!(!body.contains("anvil-ticket"), "{proto:?} call {n}: key");
            assert!(!body.contains("extensions"), "{proto:?} call {n}: empty");
            assert!(!body.contains(&ticket), "{proto:?} call {n}: value");
        }
        // Another path: `/a` is paid for.
        let required = t.challenge("/b").await;
        let r = t
            .paid_get("/b", &without_ticket(&signature(&required)))
            .await;
        assert_eq!(r.status, 200, "{proto:?}: without a ticket");
    }
}

/// Regression: the ticket written to the access log, where a reader could use it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ticket_is_not_logged() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a").await;
        let ticket = ticket_of(&required);
        t.line(1).await;
        let r = t.paid_get("/a", &signature(&required)).await;
        assert_eq!(r.status, 200, "{proto:?}");
        t.line(2).await;
        assert!(!t.anvil.log.text().contains(&ticket), "{proto:?}: logged");
    }
}
