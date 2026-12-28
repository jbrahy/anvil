//! A settle that has no clear end, on HTTP/1 and HTTP/2: the pending answer, and the record
//! that stops a second collection. The same fake facilitator as `x402_e2e.rs`: nothing here
//! contacts a real facilitator, chain, wallet or API, and every address is a placeholder.

mod common;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use common::x402::*;
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;

const FULL: &str = "too many payments in progress";

fn hash() -> String {
    format!("0x{}", "cd".repeat(32))
}

/// A settle answer that is not success.
fn unsettled(reason: &str, transaction: &str) -> Answer {
    Answer::Json(json!({
        "success": false,
        "errorReason": reason,
        "payer": PAYER,
        "transaction": transaction,
        "network": "eip155:8453",
    }))
}

fn pending() -> Answer {
    unsettled("settlement_pending", &hash())
}

/// Polls `done` until it holds, failing after `WAIT`.
async fn until(what: &str, done: impl Fn() -> bool) {
    let deadline = tokio::time::Instant::now() + WAIT;
    while !done() {
        assert!(tokio::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// What an x402 client gets while a payment is unresolved. No message here prints a whole
/// answer: a refusal's offer has a ticket.
fn assert_pending_x402(r: &Resp, reason: &str, transaction: &str) {
    assert_eq!(r.status, 402, "status {}", r.status);
    let answer = r.decoded("payment-response");
    assert_eq!(answer["success"], false, "{answer}");
    assert_eq!(answer["errorReason"], reason, "{answer}");
    assert_eq!(answer["transaction"], transaction, "{answer}");
    assert_eq!(r.header("retry-after"), Some("5"), "status {}", r.status);
    assert!(
        r.header("payment-required").is_none(),
        "status {}",
        r.status
    );
    assert!(
        r.header("www-authenticate").is_none(),
        "status {}",
        r.status
    );
    let body: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(body, json!({ "error": reason }));
}

/// The `Payment` credential for the challenge in `r`, as `Authorization` sends it.
fn credential(r: &Resp) -> String {
    let header = r.header("www-authenticate").unwrap();
    let params = header.strip_prefix("Payment ").unwrap();
    let challenge: serde_json::Map<String, Value> = params
        .split(", ")
        .map(|p| {
            let (k, v) = p.split_once('=').unwrap();
            (k.to_owned(), json!(v.trim_matches('"')))
        })
        .collect();
    let text = |k: &str| challenge[k].as_str().unwrap();
    let request = URL_SAFE_NO_PAD.decode(text("request")).unwrap();
    let request: Value = serde_json::from_slice(&request).unwrap();
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let nonce = &anvil_x402::auth_scheme::nonces(text("id"), text("realm"))[1];
    let credential = json!({
        "challenge": challenge,
        "payload": {
            "type": "authorization",
            "from": PAYER,
            "to": request["recipient"],
            "value": request["amount"],
            "validAfter": "0",
            "validBefore": (now + 60).to_string(),
            "nonce": nonce,
            "signature": format!("0x{}", "00".repeat(65)),
        }
    });
    format!("Payment {}", URL_SAFE_NO_PAD.encode(credential.to_string()))
}

/// Regression: a customer whose payment is still on its way told it failed, or offered a new
/// payment that a client library signs at once; or the page sent before the money is there.
/// A failure that names a transaction may have collected, so it is pending too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_pending_payment_is_answered_at_once() {
    for proto in PROTOS {
        for reason in ["settlement_pending", "transaction_failed"] {
            let t = setup(proto).await;
            t.fake
                .script(vec![valid()], vec![unsettled(reason, &hash())]);
            let r = t.pay("/a").await;
            assert_pending_x402(&r, "settlement_pending", &hash());
            assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
            assert_eq!(t.fake.settles(), 1, "{proto:?}");
            let line = t.line(2).await;
            assert_eq!(line["x402"], "pending", "{proto:?}: {line}");
            assert_eq!(line["payment_transaction"], hash(), "{line}");
            assert_eq!(line["payer"], PAYER, "{line}");
            // A local answer is withheld the same way.
            let r = t.pay("/local").await;
            assert_pending_x402(&r, "settlement_pending", &hash());
            assert!(!r.text().contains(LOCAL_BODY), "{proto:?}");
        }

        let t = setup_tls(proto, |cfg, _| {
            cfg.replace("[x402]\n", "[x402]\npayment_auth = true\n")
        })
        .await;
        t.fake.script(vec![valid()], vec![pending()]);
        let first = t.send("GET", "/a", &[("user-agent", BOT)]).await;
        let pay = credential(&first);
        let headers = [("user-agent", BOT), ("authorization", pay.as_str())];
        let r = t.send("GET", "/a", &headers).await;
        assert_eq!(r.status, 500, "{proto:?}: status {}", r.status);
        assert_eq!(r.header("retry-after"), Some("5"), "status {}", r.status);
        assert_eq!(
            r.header("cache-control"),
            Some("no-store"),
            "status {}",
            r.status
        );
        assert!(
            r.header("www-authenticate").is_none(),
            "status {}",
            r.status
        );
        assert!(
            r.header("payment-required").is_none(),
            "status {}",
            r.status
        );
        assert!(
            r.header("payment-response").is_none(),
            "status {}",
            r.status
        );
        assert!(r.header("payment-receipt").is_none(), "status {}", r.status);
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(
            body["type"],
            "https://paymentauth.org/problems/internal-payment-error"
        );
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        let line = t.line(2).await;
        assert_eq!(line["x402"], "pending", "{proto:?}: {line}");
        assert_eq!(line["payment_transaction"], hash(), "{line}");
    }
}

/// Regression: `settlement_pending` with no hash taken for a plain refusal, so the record is
/// dropped and the same payment is sent to the facilitator again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn pending_without_a_hash_is_kept() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let none = unsettled("settlement_pending", "");
        t.fake.script(vec![valid()], vec![none, settled()]);
        let sig = signature(&t.challenge("/a").await);
        let r = t.paid_get("/a", &sig).await;
        assert_pending_x402(&r, "settle_outcome_unknown", "");
        let line = t.line(2).await;
        assert_eq!(line["x402"], "pending", "{proto:?}: {line}");
        assert!(line.get("payment_transaction").is_none(), "{line}");
        let r = t.paid_get("/a", &without_ticket(&sig)).await;
        assert_eq!(r.status, 402, "{proto:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}: settled twice");
    }
}

/// Sends a paid GET for `path`, waits for its settle call, and leaves: the HTTP/1 connection
/// is closed, the HTTP/2 stream reset.
async fn pay_and_leave(t: &T, path: &str, sig: &str) {
    let settling = t.fake.settles() + 1;
    match t.proto {
        Proto::H1 => {
            let mut c = t.anvil.connect().await;
            let request = format!(
                "GET {path} HTTP/1.1\r\nHost: a.test\r\nUser-Agent: {BOT}\r\n\
                 Payment-Signature: {sig}\r\n\r\n"
            );
            c.stream.write_all(request.as_bytes()).await.unwrap();
            until("settle called", || t.fake.settles() == settling).await;
        }
        Proto::H2 => {
            let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
                .await
                .unwrap();
            let (sr, conn) = h2::client::handshake(c.stream).await.unwrap();
            tokio::spawn(conn);
            let request = http::Request::get(format!("https://a.test{path}"))
                .header("user-agent", BOT)
                .header("payment-signature", sig)
                .body(())
                .unwrap();
            let mut sr = sr.ready().await.unwrap();
            let (response, mut stream) = sr.send_request(request, true).unwrap();
            until("settle called", || t.fake.settles() == settling).await;
            stream.send_reset(h2::Reason::CANCEL);
            drop(response);
            // The reset is read while the connection is still open.
            let line = t.line(2).await;
            assert!(
                line["status"].is_null(),
                "not reset before the answer: {line}"
            );
        }
    }
}

/// Regression: a customer who leaves while the settle call is out loses the call with their
/// request, so the money may be collected and nothing says so. Their next payment for the
/// page finds the record paid: the page, and no second settle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_who_left_is_still_recorded() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let paid = json!({
            "success": true,
            "payer": PAYER,
            "transaction": hash(),
            "network": "eip155:8453",
        });
        let slow = Duration::from_millis(500);
        t.fake.script(vec![valid()], vec![Answer::Slow(slow, paid)]);
        let required = t.challenge("/a").await;
        pay_and_leave(&t, "/a", &signature(&required)).await;
        tokio::time::sleep(slow * 3).await;
        let r = t.paid_get("/a", &signature(&required)).await;
        assert_eq!(r.status, 200, "{proto:?}: status {}", r.status);
        assert_eq!(r.text(), UPSTREAM_BODY, "{proto:?}");
        assert_eq!(
            r.header("cache-control"),
            Some("private"),
            "status {}",
            r.status
        );
        assert_eq!(r.decoded("payment-response")["transaction"], hash());
        assert_eq!(t.fake.settles(), 1, "{proto:?}: charged twice");
        let line = t.line(3).await;
        assert_eq!(line["x402"], "repeat", "{proto:?}: {line}");
        assert_eq!(line["payment_transaction"], hash(), "{line}");
        assert_eq!(line["payer"], PAYER, "{line}");
    }
}

/// Regression: two payments from one wallet for one page, both verified before either
/// settles, both collected.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_second_of_two_payments_is_not_settled() {
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let required = t.challenge("/held-0").await;
        let sigs = [signature(&required), signature(&required)];
        let slow = json!({
            "success": true,
            "payer": PAYER,
            "transaction": hash(),
            "network": "eip155:8453",
        });
        let wait = Duration::from_millis(500);
        t.fake.script(vec![valid()], vec![Answer::Slow(wait, slow)]);
        let both = sigs.clone().map(|sig| {
            let t = t.clone();
            tokio::spawn(async move { t.paid_get("/held-0", &sig).await })
        });
        until("both past verify, upstream", || t.up.seen().len() == 2).await;
        t.held[0].send_replace(true);
        let mut answers = Vec::new();
        for task in both {
            answers.push(task.await.unwrap());
        }
        assert_eq!(t.fake.settles(), 1, "{proto:?}: collected twice");
        assert!(
            answers.iter().any(|r| r.status == 200),
            "{proto:?}: nobody got the page"
        );
        for (r, sig) in answers.iter().zip(&sigs) {
            if r.status != 200 {
                assert_pending_x402(r, "settle_outcome_unknown", "");
                assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
                // Its authorization was not spent: it may be sent again.
                let again = t.paid_get("/held-0", sig).await;
                assert_eq!(again.status, 200, "{proto:?}: status {}", again.status);
            }
        }
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
    }
}

/// Regression: a payment settled with no room to record it, so a repeat of it is collected
/// again; or one refused for room that leaves its authorization used up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_room_means_no_charge() {
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake.script(vec![valid()], vec![pending()]);
        for n in 0..anvil_x402::MAX_UNRESOLVED_PER_PAYER {
            let r = t.pay(&format!("/p{n}")).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
        }
        let settles = anvil_x402::MAX_UNRESOLVED_PER_PAYER;
        t.fake.script(vec![valid()], vec![settled()]);
        let sig = signature(&t.challenge("/more").await);
        for n in 0..2 {
            let r = t.paid_get("/more", &sig).await;
            assert_eq!(r.status, 402, "{proto:?} try {n}");
            assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
            assert_eq!(r.decoded("payment-required")["error"], FULL, "try {n}");
            assert!(r.header("payment-response").is_none(), "{proto:?}");
            assert_eq!(t.fake.settles(), settles, "{proto:?}: charged");
        }
        let line = t.line(2 * settles + 2).await;
        assert_eq!(line["x402"], "replay_full", "{proto:?}: {line}");
    }
}

/// Regression: a facilitator that says it does not know how the settle ended taken for a
/// refusal, so the record is dropped and the wallet's next payment is collected too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_outcome_is_kept() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let unknown = unsettled("settle_outcome_unknown", "");
        t.fake.script(vec![valid()], vec![unknown, settled()]);
        let required = t.challenge("/a").await;
        let first = t.paid_get("/a", &signature(&required)).await;
        let second = t.paid_get("/a", &signature(&required)).await;
        assert_eq!(t.fake.settles(), 1, "{proto:?}: the second was settled");
        for r in [&first, &second] {
            assert_pending_x402(r, "settle_outcome_unknown", "");
            assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        }
        let line = t.line(3).await;
        assert_eq!(line["x402"], "pending", "{proto:?}: {line}");
    }
}
