//! A settle that has no clear end, on HTTP/1 and HTTP/2: the pending answer, and the record
//! that stops a second collection. The same fake facilitator as `x402_e2e.rs`: nothing here
//! contacts a real facilitator, chain, wallet or API, and every address is a placeholder.

mod common;

use common::x402::*;
use common::*;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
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
            let line = t.one(2, &[("x402", json!("pending"))]).await;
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
        let pay = sent(&credential(&challenge(&first)));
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
        let line = t.one(2, &[("x402", json!("pending"))]).await;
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
        let line = t.one(2, &[("x402", json!("pending"))]).await;
        assert!(line.get("payment_transaction").is_none(), "{line}");
        let r = t.paid_get("/a", &without_ticket(&sig)).await;
        assert_eq!(r.status, 402, "{proto:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}: settled twice");
    }
}

/// Sends a paid GET for `path`, waits for its settle call, and leaves: the HTTP/1 connection
/// is closed, the HTTP/2 stream reset.
async fn pay_and_leave(t: &T, path: &str, sig: &str, line_no: usize) {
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
            // Only a request reset before its answer has no status.
            t.one(line_no, &[("path", json!(path)), ("status", Value::Null)])
                .await;
        }
    }
}

/// Regression: a customer who leaves while the settle call is out loses the call with their
/// request, so the money may be collected and nothing says so. Their next payment for the
/// page finds the record paid: the page, and no second settle.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_customer_who_left_gets_the_page() {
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
        let left = signature(&required);
        pay_and_leave(&t, "/a", &left, 2).await;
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
        let line = t.one(3, &[("x402", json!("repeat"))]).await;
        assert_eq!(line["payment_transaction"], hash(), "{line}");
        assert_eq!(line["payer"], PAYER, "{line}");
        // The payment they left with does too.
        let r = t.paid_get("/a", &left).await;
        assert_eq!(r.status, 200, "{proto:?}: status {}", r.status);
        assert_eq!(t.fake.settles(), 1, "{proto:?}: charged twice");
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
        // Both tries: the offer to each page, the sixteen payments, and these three.
        let full = [("path", json!("/more")), ("x402", json!("replay_full"))];
        t.found(2 * settles + 3, 2, &full).await;
    }
}

/// Regression: a facilitator that says it does not know how the settle ended taken for a
/// refusal, so the record is dropped and the wallet's next payment is collected too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unknown_outcome_is_kept() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let unknown = unsettled("settle_outcome_unknown", "");
        t.fake.script(vec![valid()], vec![unknown]);
        let required = t.challenge("/a").await;
        let sig = signature(&required);
        let first = t.paid_get("/a", &sig).await;
        let second = t.paid_get("/a", &signature(&required)).await;
        // The second asks about the first; its own authorization is never sent.
        assert!(t.fake.settled_only(&sig, 2), "{proto:?}: another was sent");
        for r in [&first, &second] {
            assert_pending_x402(r, "settle_outcome_unknown", "");
            assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        }
        t.found(3, 2, &[("x402", json!("pending"))]).await;
    }
}

/// Regression: the per-wallet cap on unresolved payments counting the ones still settling,
/// so an agent that buys many pages at once is refused past 16.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_wallet_may_settle_many_pages_at_once() {
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let paid = json!({
            "success": true,
            "payer": PAYER,
            "transaction": settled_hash(),
            "network": "eip155:8453",
        });
        let slow = Answer::Slow(Duration::from_secs(2), paid);
        t.fake.script(vec![valid()], vec![slow]);
        let pages = anvil_x402::MAX_UNRESOLVED_PER_PAYER + 4;
        let mut bought = Vec::new();
        for n in 0..pages {
            let path = format!("/p{n}");
            let sig = signature(&t.challenge(&path).await);
            bought.push((path, sig));
        }
        let all: Vec<_> = bought
            .into_iter()
            .map(|(path, sig)| {
                let t = t.clone();
                tokio::spawn(async move { t.paid_get(&path, &sig).await })
            })
            .collect();
        let mut statuses = Vec::new();
        for task in all {
            statuses.push(task.await.unwrap().status);
        }
        assert_eq!(statuses, vec![200; pages], "{proto:?}");
        assert_eq!(t.fake.settles(), pages, "{proto:?}");
    }
}

/// Regression [money]: a first settle refused as "nonce already used" taken for "nothing
/// charged", so the wallet is offered the page again and pays a second time.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_used_nonce_on_the_first_settle_is_kept() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let used = unsettled("invalid_exact_evm_nonce_already_used", "");
        t.fake.script(vec![valid()], vec![used, settled()]);
        let required = t.challenge("/a").await;
        let first = signature(&required);
        let r = t.paid_get("/a", &first).await;
        assert_pending_x402(&r, "settle_outcome_unknown", "");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        t.one(2, &[("x402", json!("pending"))]).await;
        // The next signature asks about the first; its own is never sent.
        assert_page(&t.paid_get("/a", &signature(&required)).await);
        assert!(t.fake.settled_only(&first, 2), "{proto:?}: a second charge");
    }
}

/// Regression: a facilitator's very long transaction in the response header and the record,
/// or a payment it names taken for one it does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_very_long_transaction_is_cut() {
    for proto in PROTOS {
        let long = "a".repeat(60_000);
        let paid = json!({
            "success": true,
            "payer": PAYER,
            "transaction": long,
            "network": "eip155:8453",
        });
        let t = setup(proto).await;
        let failed = unsettled("transaction_failed", &long);
        t.fake
            .script(vec![valid()], vec![failed, Answer::Json(paid)]);
        let sig = signature(&t.challenge("/a").await);
        // Pending, then paid on asking again, then a repeat from the record.
        for (status, success) in [(402, false), (200, true), (200, true)] {
            let r = t.paid_get("/a", &sig).await;
            assert_eq!(r.status, status, "{proto:?}");
            let header = r.header("payment-response").expect("a receipt");
            assert!(header.len() < 2048, "{proto:?}: {} bytes", header.len());
            let answer = r.decoded("payment-response");
            assert_eq!(answer["success"], success, "{proto:?}");
            let named = answer["transaction"].as_str().unwrap().len();
            assert_eq!(named, anvil_x402::MAX_FIELD_BYTES, "{proto:?}");
        }
    }
}

// ---- the two ways back ----

const REPLAYED: &str = "payment authorization already used";

/// A server offering the `Payment` scheme too.
async fn setup_auth(proto: Proto) -> T {
    setup_tls(proto, |cfg, _| {
        cfg.replace("[x402]\n", "[x402]\npayment_auth = true\n")
    })
    .await
}

/// A `Payment` credential for `path`, as `Authorization` sends it.
async fn new_credential(t: &T, path: &str) -> String {
    let r = t.send("GET", path, &[("user-agent", BOT)]).await;
    sent(&credential(&challenge(&r)))
}

async fn pay_auth(t: &T, path: &str, pay: &str) -> Resp {
    let headers = [("user-agent", BOT), ("authorization", pay)];
    t.send("GET", path, &headers).await
}

/// The page, with the receipt of an x402 client.
fn assert_page(r: &Resp) {
    assert_eq!(r.status, 200, "status {}", r.status);
    assert_eq!(r.text(), UPSTREAM_BODY);
    assert_eq!(r.header("cache-control"), Some("private"));
    assert_eq!(r.decoded("payment-response")["success"], true);
}

/// The page, with the receipt of a `Payment` client.
fn assert_page_auth(r: &Resp) {
    assert_eq!(r.status, 200, "status {}", r.status);
    assert_eq!(r.text(), UPSTREAM_BODY);
    assert_eq!(r.header("cache-control"), Some("private"));
    assert!(r.header("payment-receipt").is_some(), "no receipt");
    assert!(r.header("payment-response").is_none(), "an x402 header");
}

/// A 402 with an offer and this error, and nothing about any payment.
fn assert_offered(r: &Resp, error: &str) {
    assert_eq!(r.status, 402, "status {}", r.status);
    assert_eq!(r.decoded("payment-required")["error"], error);
    assert!(
        r.header("payment-response").is_none(),
        "status {}",
        r.status
    );
    assert!(r.header("payment-receipt").is_none(), "status {}", r.status);
    assert!(!r.text().contains(UPSTREAM_BODY), "the page");
}

/// Regression: a customer who resends the payment that was pending is refused it as a
/// replay, so they have paid and get nothing.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_same_payment_gets_its_page() {
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake.script(vec![valid()], vec![pending(), settled()]);
        let sig = signature(&t.challenge("/a").await);
        let r = t.paid_get("/a", &sig).await;
        assert_pending_x402(&r, "settlement_pending", &hash());
        assert_page(&t.paid_get("/a", &sig).await);
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert!(t.fake.settled_only(&sig, 2), "{proto:?}");
        // The request that learned it was paid is the sale; the next one is a repeat.
        let line = t.one(3, &[("x402", json!("paid"))]).await;
        assert_eq!(line["payer"], PAYER, "{line}");
        assert_eq!(line["payment_transaction"], settled_hash(), "{line}");
        t.found(3, 0, &[("x402", json!("repeat"))]).await;
        assert_page(&t.paid_get("/a", &sig).await);
        t.one(4, &[("x402", json!("paid"))]).await;
        t.one(4, &[("x402", json!("repeat"))]).await;

        let t = setup_auth(proto).await;
        t.fake.script(vec![valid()], vec![pending(), settled()]);
        let pay = new_credential(&t, "/a").await;
        assert_eq!(pay_auth(&t, "/a", &pay).await.status, 500, "{proto:?}");
        assert_page_auth(&pay_auth(&t, "/a", &pay).await);
        assert_eq!((t.fake.verifies(), t.fake.settles()), (1, 2), "{proto:?}");
        let line = t.one(3, &[("x402", json!("paid"))]).await;
        assert_eq!(line["payment_transaction"], settled_hash(), "{line}");
        assert_eq!(line["payment_protocol"], "payment", "{line}");
        t.found(3, 0, &[("x402", json!("repeat"))]).await;
        assert_page_auth(&pay_auth(&t, "/a", &pay).await);
        t.one(4, &[("x402", json!("paid"))]).await;
        t.one(4, &[("x402", json!("repeat"))]).await;
    }
}

/// Regression [money]: a new payment from a wallet whose last one is pending is collected
/// too, or the first is never asked about and the customer never gets the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_payment_finds_the_old_one() {
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake.script(vec![valid()], vec![pending(), settled()]);
        let required = t.challenge("/a").await;
        let first = signature(&required);
        let r = t.paid_get("/a", &first).await;
        assert_pending_x402(&r, "settlement_pending", &hash());
        assert_page(&t.paid_get("/a", &signature(&required)).await);
        assert!(
            t.fake.settled_only(&first, 2),
            "{proto:?}: not the first payment"
        );
        assert_eq!(t.fake.verifies(), 2, "{proto:?}");
        let line = t.one(3, &[("x402", json!("paid"))]).await;
        assert_eq!(line["payment_transaction"], settled_hash(), "{line}");
    }
}

/// Regression [money]: "nonce already used" on asking again taken for "not collected", so
/// the record is dropped and the next payment is collected too.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_used_nonce_answer_does_not_open_a_second_charge() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let used = unsettled("invalid_exact_evm_nonce_already_used", "");
        t.fake
            .script(vec![valid()], vec![pending(), used, settled()]);
        let required = t.challenge("/a").await;
        let first = signature(&required);
        let r = t.paid_get("/a", &first).await;
        assert_pending_x402(&r, "settlement_pending", &hash());
        // The hash named first is still told.
        let r = t.paid_get("/a", &signature(&required)).await;
        assert_pending_x402(&r, "settlement_pending", &hash());
        assert!(t.fake.settled_only(&first, 2), "{proto:?}");
        for line in t.found(3, 2, &[("x402", json!("pending"))]).await {
            assert_eq!(line["payer"], PAYER, "{line}");
            assert_eq!(line["payment_transaction"], hash(), "{line}");
        }
        // Asked again later: still only the first.
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_page(&t.paid_get("/a", &signature(&required)).await);
        assert!(t.fake.settled_only(&first, 3), "{proto:?}: a second charge");
    }
}

/// Regression: a customer whose page was lost after paying is refused, or charged again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_lost_page_is_free_again() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a").await;
        let sig = signature(&required);
        assert_page(&t.paid_get("/a", &sig).await);
        assert_page(&t.paid_get("/a", &sig).await);
        assert_page(&t.paid_get("/a", &signature(&required)).await);
        assert_eq!(t.fake.settles(), 1, "{proto:?}: charged twice");
        t.found(4, 2, &[("x402", json!("repeat"))]).await;
        t.one(4, &[("x402", json!("paid"))]).await;

        let t = setup_auth(proto).await;
        let pay = new_credential(&t, "/a").await;
        assert_page_auth(&pay_auth(&t, "/a", &pay).await);
        assert_page_auth(&pay_auth(&t, "/a", &pay).await);
        let other = new_credential(&t, "/a").await;
        assert_page_auth(&pay_auth(&t, "/a", &other).await);
        assert_eq!(t.fake.settles(), 1, "{proto:?}: charged twice");
    }
}

/// Regression [money]: a payment the facilitator refuses, naming a customer's wallet, gets
/// their page or is told about their payment.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_forged_payment_gets_nothing() {
    const BAD: &str = "invalid_exact_evm_payload_signature";
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake.script(vec![valid()], vec![settled(), pending()]);
        let paid = t.challenge("/a").await;
        assert_page(&t.paid_get("/a", &signature(&paid)).await);
        let waiting = t.challenge("/b").await;
        let r = t.paid_get("/b", &signature(&waiting)).await;
        assert_pending_x402(&r, "settlement_pending", &hash());

        t.fake.script(vec![invalid()], vec![settled()]);
        for (path, required) in [("/a", &paid), ("/b", &waiting)] {
            let r = t.paid_get(path, &signature(required)).await;
            assert_offered(&r, BAD);
            assert!(r.header("retry-after").is_none(), "status {}", r.status);
        }
        assert_eq!(t.fake.settles(), 2, "{proto:?}: asked for a forger");
    }
}

/// Regression [money]: the payment alone, which anyone can read from the chain, or with a
/// ticket that is not its own, gets the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_copied_payment_gets_nothing() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/a").await);
        assert_page(&t.paid_get("/a", &sig).await);
        let other = edited(&sig, |p| {
            p["extensions"]["anvil-ticket"]["info"]["ticket"] = json!("f".repeat(32));
        });
        for copy in [without_ticket(&sig), other] {
            assert_offered(&t.paid_get("/a", &copy).await, REPLAYED);
        }
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");

        // The signed message of a `Payment` credential, with another challenge's id.
        let t = setup_auth(proto).await;
        let first = t.send("GET", "/a", &[("user-agent", BOT)]).await;
        let mut cred = credential(&challenge(&first));
        assert_page_auth(&pay_auth(&t, "/a", &sent(&cred)).await);
        let second = t.send("GET", "/a", &[("user-agent", BOT)]).await;
        cred["challenge"] = challenge(&second);
        let r = pay_auth(&t, "/a", &sent(&cred)).await;
        assert_eq!(r.status, 402, "{proto:?}: status {}", r.status);
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");
    }
}

/// Regression [money]: one payment opens every query, host or method of a path.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_query_host_or_method_is_another_purchase() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a?id=1").await;
        let sig = signature(&required);
        assert_page(&t.paid_get("/a?id=1", &sig).await);
        // The same payment buys nothing else.
        let paying = [("user-agent", BOT), ("payment-signature", sig.as_str())];
        for (host, method, path) in [
            ("a.test", "GET", "/a?id=2"),
            ("a.test", "GET", "/a"),
            ("a.test:8443", "GET", "/a?id=1"),
            ("a.test", "HEAD", "/a?id=1"),
        ] {
            let r = t.send_to(host, method, path, &paying).await;
            assert_eq!(r.status, 402, "{proto:?} {host} {method} {path}");
            assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?} {path}");
            assert!(r.header("payment-response").is_none(), "{proto:?} {path}");
        }
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        // A new payment for each is charged.
        for (n, (host, method, path)) in [
            ("a.test", "GET", "/a?id=2"),
            ("a.test:8443", "GET", "/a?id=1"),
            ("a.test", "HEAD", "/a?id=1"),
        ]
        .into_iter()
        .enumerate()
        {
            let sig = signature(&required);
            let paying = [("user-agent", BOT), ("payment-signature", sig.as_str())];
            let r = t.send_to(host, method, path, &paying).await;
            assert_eq!(r.status, 200, "{proto:?} {host} {method} {path}");
            assert_eq!(t.fake.settles(), n + 2, "{proto:?} {host} {method} {path}");
        }

        // A `Payment` challenge names no query.
        let t = setup_auth(proto).await;
        let pay = new_credential(&t, "/a?id=1").await;
        assert_page_auth(&pay_auth(&t, "/a?id=1", &pay).await);
        let r = pay_auth(&t, "/a?id=2", &pay).await;
        assert_eq!(r.status, 402, "{proto:?}: status {}", r.status);
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
    }
}

/// Regression: a resend after the payment's own window, or its challenge's, is refused as
/// expired, though the page may be fetched for 10 minutes. HTTP/1 only: it waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_resend_after_the_window() {
    let t = setup_tls(Proto::H1, |cfg, _| {
        cfg.replace(
            "[x402]\n",
            "[x402]\npayment_auth = true\nmax_timeout_seconds = 16\n",
        )
    })
    .await;
    // 10 s, well over the 6 that must remain; the challenges are open for 16.
    let valid_before = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        + 10;
    let required = t.challenge("/a").await;
    let sig = edited(&signature(&required), |p| {
        p["payload"]["authorization"]["validBefore"] = json!(valid_before.to_string());
    });
    assert_page(&t.paid_get("/a", &sig).await);
    let r = t.send("GET", "/b", &[("user-agent", BOT)]).await;
    let mut cred = credential(&challenge(&r));
    cred["payload"]["validBefore"] = json!(valid_before.to_string());
    let pay = sent(&cred);
    assert_page_auth(&pay_auth(&t, "/b", &pay).await);

    // The authorizations are over, the challenge is not.
    tokio::time::sleep(Duration::from_secs(12)).await;
    assert_page(&t.paid_get("/a", &sig).await);
    assert_page_auth(&pay_auth(&t, "/b", &pay).await);
    // The challenge has expired too.
    tokio::time::sleep(Duration::from_secs(7)).await;
    assert_page_auth(&pay_auth(&t, "/b", &pay).await);
    assert_eq!(t.fake.settles(), 2);
}

/// Regression: an error from the site spends the customer's repeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_site_failing_does_not_use_it_up() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/flaky").await);
        assert_page(&t.paid_get("/flaky", &sig).await);
        let r = t.paid_get("/flaky", &sig).await;
        assert_eq!(r.status, 500, "{proto:?}: status {}", r.status);
        assert!(r.header("payment-response").is_none(), "{proto:?}");
        assert_page(&t.paid_get("/flaky", &sig).await);
        assert_eq!(t.fake.settles(), 1, "{proto:?}: charged twice");
    }
}

/// Regression: a reload forgets who paid, or the payment in a repeat.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_record_survives_reload() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let sig = signature(&t.challenge("/a").await);
        assert_page(&t.paid_get("/a", &sig).await);
        let second = fake(&t.ca).await;
        let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
        std::fs::write(&t.anvil.config_path, text.replace(&t.fake.url, &second.url)).unwrap();
        t.anvil.reload.reload().await.unwrap();
        assert_page(&t.paid_get("/a", &sig).await);
        assert!(second.calls.lock().unwrap().is_empty(), "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
    }
}

/// Regression: a `Payment` client's repeat without its receipt, or a refusal for want of
/// room that looks like a charge (a 500), or charges.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_client_gets_a_repeat_and_no_room() {
    for proto in PROTOS {
        let t = setup_auth(proto).await;
        let paid = new_credential(&t, "/a").await;
        assert_page_auth(&pay_auth(&t, "/a", &paid).await);
        t.fake.script(vec![valid()], vec![pending()]);
        for n in 0..anvil_x402::MAX_UNRESOLVED_PER_PAYER {
            let r = t.pay(&format!("/p{n}")).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
        }
        let settles = t.fake.settles();
        assert_page_auth(&pay_auth(&t, "/a", &paid).await);
        t.fake.script(vec![valid()], vec![settled()]);
        let pay = new_credential(&t, "/more").await;
        let r = pay_auth(&t, "/more", &pay).await;
        challenge(&r);
        assert_eq!(r.header("retry-after"), Some("5"), "status {}", r.status);
        assert!(r.header("payment-receipt").is_none(), "status {}", r.status);
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body["detail"], FULL, "{proto:?}");
        assert_eq!(
            body["type"],
            "https://paymentauth.org/problems/verification-failed"
        );
        assert_eq!(t.fake.settles(), settles, "{proto:?}: charged");
    }
}

/// Regression: another extension a client sends beside the ticket is lost on the way to
/// the facilitator, or the ticket goes with it, also when the payment is asked about again.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn another_extension_still_reaches_the_facilitator() {
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake.script(vec![valid()], vec![pending(), settled()]);
        let mut required = t.challenge("/a").await;
        required["extensions"]["other"] = json!({"info": {"kept": true}});
        let sig = signature(&required);
        let r = t.paid_get("/a", &sig).await;
        assert_pending_x402(&r, "settlement_pending", &hash());
        assert_page(&t.paid_get("/a", &sig).await);
        let mut bodies = t.fake.sent_to("/verify");
        bodies.extend(t.fake.sent_to("/settle"));
        assert_eq!(bodies.len(), 3, "{proto:?}");
        for body in bodies {
            let sent = &body["paymentPayload"]["extensions"];
            // No `assert_eq!`: it would print a ticket that was sent on.
            let other = json!({"other": {"info": {"kept": true}}});
            assert!(*sent == other, "{proto:?}: wrong extensions");
        }
    }
}

/// The hash `settled()` names.
fn settled_hash() -> String {
    format!("0x{}", "ab".repeat(32))
}

/// The one line that says `paid`, among the first `n`.
async fn the_sale(t: &T, n: usize) -> Value {
    let lines = t.anvil.log.lines(n).await;
    let paid: Vec<_> = lines.iter().filter(|l| l["x402"] == "paid").collect();
    assert_eq!(paid.len(), 1, "{:?}: {lines:?}", t.proto);
    assert_eq!(
        paid[0]["payment_transaction"],
        settled_hash(),
        "{}",
        paid[0]
    );
    assert_eq!(paid[0]["payer"], PAYER, "{}", paid[0]);
    paid[0].clone()
}

/// Regression: money collected by asking again, on a request the site fails, with no line
/// that says so or names it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_payment_is_logged_when_the_site_fails() {
    for proto in PROTOS {
        for new_payment in [false, true] {
            let t = setup(proto).await;
            // `/flaky` answers 500 to its second request: the one that asks again.
            t.fake.script(vec![valid()], vec![pending(), settled()]);
            let required = t.challenge("/flaky").await;
            let first = signature(&required);
            let r = t.paid_get("/flaky", &first).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
            let again = if new_payment {
                signature(&required)
            } else {
                first.clone()
            };
            let r = t.paid_get("/flaky", &again).await;
            assert_eq!(r.status, 500, "{proto:?}: status {}", r.status);
            t.one(3, &[("status", json!(500))]).await;
            assert_page(&t.paid_get("/flaky", &again).await);
            t.one(4, &[("x402", json!("repeat"))]).await;
            assert_eq!(the_sale(&t, 4).await["status"], 500, "{proto:?}");
            assert!(t.fake.settled_only(&first, 2), "{proto:?}");
        }
    }
}

/// Regression: the same, when the site cannot be reached and so nothing after the gate ever
/// settles. The facilitator names no payer: the line still does.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_payment_is_logged_when_the_site_is_down() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let nameless = Answer::Json(json!({
            "success": true,
            "transaction": settled_hash(),
            "network": "eip155:8453",
        }));
        t.fake.script(vec![valid()], vec![pending(), nameless]);
        let sig = signature(&t.challenge("/a").await);
        let r = t.paid_get("/a", &sig).await;
        assert_pending_x402(&r, "settlement_pending", &hash());

        let path = &t.anvil.config_path;
        let up = std::fs::read_to_string(path).unwrap();
        let dead = closed_port().await.to_string();
        let down = up.replace(&t.up.addr.to_string(), &dead);
        std::fs::write(path, down).unwrap();
        t.anvil.reload.reload().await.unwrap();
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 502, "{proto:?}: status {}", r.status);
        t.one(3, &[("status", json!(502))]).await;

        std::fs::write(path, up).unwrap();
        t.anvil.reload.reload().await.unwrap();
        assert_page(&t.paid_get("/a", &sig).await);
        let line = t.one(4, &[("x402", json!("repeat"))]).await;
        assert_eq!(line["payer"], PAYER, "{line}");
        assert_eq!(the_sale(&t, 4).await["status"], 502, "{proto:?}");
        assert_eq!(t.fake.settles(), 2, "{proto:?}");
    }
}

/// Regression: a customer who leaves while the payment is asked about gets the sale named
/// twice, in the access log and on stderr. HTTP/1 runs on and logs it; an HTTP/2 reset
/// drops the request, and the line on stderr is the one (see the unit tests).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_payment_for_a_customer_who_left_is_named_once() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let slow = Duration::from_millis(500);
        let paid = json!({
            "success": true,
            "payer": PAYER,
            "transaction": settled_hash(),
            "network": "eip155:8453",
        });
        t.fake
            .script(vec![valid()], vec![pending(), Answer::Slow(slow, paid)]);
        let sig = signature(&t.challenge("/a").await);
        let r = t.paid_get("/a", &sig).await;
        assert_pending_x402(&r, "settlement_pending", &hash());
        pay_and_leave(&t, "/a", &sig, 3).await;
        tokio::time::sleep(slow * 3).await;
        assert_page(&t.paid_get("/a", &sig).await);
        t.one(4, &[("x402", json!("repeat"))]).await;
        let sales = match proto {
            Proto::H1 => 1,
            Proto::H2 => 0,
        };
        t.found(4, sales, &[("x402", json!("paid"))]).await;
    }
}

/// A settle answer that names no payer.
fn nameless(success: bool, reason: &str, transaction: &str) -> Answer {
    Answer::Json(json!({
        "success": success,
        "errorReason": reason,
        "transaction": transaction,
        "network": "eip155:8453",
    }))
}

/// A `pending` line with the payer and the hash.
fn assert_pending_line(line: &Value) {
    assert_eq!(line["x402"], "pending", "{line}");
    assert_eq!(line["payer"], PAYER, "{line}");
    assert_eq!(line["payment_transaction"], hash(), "{line}");
}

/// Regression: a hash first named when the payment is asked about again is on no line, so
/// a refund by hand has nothing to go on. The payer is named also when the facilitator
/// does not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_hash_named_only_on_asking_again_is_logged() {
    for proto in PROTOS {
        for new_payment in [false, true] {
            let t = setup(proto).await;
            let late = nameless(false, "settlement_pending", &hash());
            t.fake.script(vec![valid()], vec![Answer::Drop, late]);
            let required = t.challenge("/a").await;
            let first = signature(&required);
            let r = t.paid_get("/a", &first).await;
            assert_pending_x402(&r, "settle_outcome_unknown", "");
            let line = t.one(2, &[("x402", json!("pending"))]).await;
            assert!(line.get("payment_transaction").is_none(), "{line}");
            let again = if new_payment {
                signature(&required)
            } else {
                first.clone()
            };
            let r = t.paid_get("/a", &again).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
            t.found(3, 2, &[("x402", json!("pending"))]).await;
            let named = [("payment_transaction", json!(hash()))];
            assert_pending_line(&t.one(3, &named).await);
        }

        let t = setup_auth(proto).await;
        let late = nameless(false, "settlement_pending", &hash());
        t.fake.script(vec![valid()], vec![Answer::Drop, late]);
        let pay = new_credential(&t, "/a").await;
        assert_eq!(pay_auth(&t, "/a", &pay).await.status, 500, "{proto:?}");
        assert_eq!(pay_auth(&t, "/a", &pay).await.status, 500, "{proto:?}");
        t.found(3, 2, &[("x402", json!("pending"))]).await;
        let named = [("payment_transaction", json!(hash()))];
        let line = t.one(3, &named).await;
        assert_pending_line(&line);
        assert_eq!(line["payment_protocol"], "payment", "{line}");
    }
}

/// Regression: requests that come while the payment is being asked about each ask too, or
/// one of them has its own authorization settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn one_ask_while_others_wait() {
    for proto in PROTOS {
        for new_payment in [false, true] {
            let t = Arc::new(setup(proto).await);
            let slow = Duration::from_secs(1);
            let paid = json!({
                "success": true,
                "payer": PAYER,
                "transaction": settled_hash(),
                "network": "eip155:8453",
            });
            t.fake
                .script(vec![valid()], vec![pending(), Answer::Slow(slow, paid)]);
            let required = t.challenge("/a").await;
            let first = signature(&required);
            let r = t.paid_get("/a", &first).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
            let other = if new_payment {
                signature(&required)
            } else {
                first.clone()
            };
            let both = [first.clone(), other].map(|sig| {
                let t = t.clone();
                tokio::spawn(async move { t.paid_get("/a", &sig).await })
            });
            let mut pages = 0;
            for task in both {
                let r = task.await.unwrap();
                if r.status == 200 {
                    pages += 1;
                } else {
                    assert_pending_x402(&r, "settlement_pending", &hash());
                }
            }
            assert_eq!(pages, 1, "{proto:?} new payment: {new_payment}");
            assert!(t.fake.settled_only(&first, 2), "{proto:?}: asked twice");
        }
    }
}

/// Regression: a reload while a payment is unresolved loses it, or what was sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_unresolved_payment_survives_reload() {
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake.script(vec![valid()], vec![pending()]);
        let sig = signature(&t.challenge("/a").await);
        let r = t.paid_get("/a", &sig).await;
        assert_pending_x402(&r, "settlement_pending", &hash());
        let second = fake(&t.ca).await;
        let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
        std::fs::write(&t.anvil.config_path, text.replace(&t.fake.url, &second.url)).unwrap();
        t.anvil.reload.reload().await.unwrap();
        assert_page(&t.paid_get("/a", &sig).await);
        assert!(second.settled_only(&sig, 1), "{proto:?}");
        // A lost record makes it a new payment, which would be verified.
        assert_eq!(second.verifies(), 0, "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
    }
}

/// Regression: a new payment answered pending keeps its authorization used up, though
/// nothing was sent for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_answered_pending_stays_usable() {
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake
            .script(vec![valid()], vec![pending(), pending(), settled()]);
        let required = t.challenge("/a").await;
        let first = signature(&required);
        let second = signature(&required);
        for sig in [&first, &second] {
            let r = t.paid_get("/a", sig).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
        }
        tokio::time::sleep(Duration::from_millis(1100)).await;
        assert_page(&t.paid_get("/a", &first).await);
        let verified = t.fake.verifies();
        assert_page(&t.paid_get("/a", &second).await);
        assert_eq!(t.fake.verifies(), verified + 1, "{proto:?}: not checked");
        assert!(t.fake.settled_only(&first, 3), "{proto:?}");
    }
}

/// **[money]** Regression: an authorization settled a second time while anvil still waits for
/// an answer about it, or freed by an answer to a later call. The payment helper relies on
/// this: of two calls for one authorization, one may be told that nothing was signed while the
/// other signs. Calls can overlap: after anvil's timeout or a cut connection the helper may
/// still be at the first when a returning customer makes anvil ask. Only the first call can
/// release the claim. Held while the first is out, while it is pending and asked about again,
/// and across a reload in the middle of either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn one_settle_at_a_time_for_an_authorization() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let held = |answer: Answer| {
            let Answer::Json(body) = answer else {
                unreachable!("a JSON answer");
            };
            Answer::Slow(Duration::from_secs(3), body)
        };
        let nothing_signed = settle_refused("busy");
        t.fake
            .script(vec![valid()], vec![held(pending()), held(nothing_signed)]);
        let sig = signature(&t.challenge("/a").await);
        let bare = without_ticket(&sig);
        // The same payment as its client resends it, and as a copy without its ticket.
        let duplicates = async {
            let r = t.paid_get("/a", &sig).await;
            assert_pending_x402(&r, "settle_outcome_unknown", "");
            assert_offered(&t.paid_get("/a", &bare).await, REPLAYED);
        };
        let during_the_first = async {
            until("the first settle", || t.fake.settles() == 1).await;
            duplicates.await;
            t.anvil.reload.reload().await.unwrap();
            let r = t.paid_get("/a", &sig).await;
            assert_pending_x402(&r, "settle_outcome_unknown", "");
            assert_offered(&t.paid_get("/a", &bare).await, REPLAYED);
            assert_eq!(t.fake.settles(), 1, "{proto:?}: a second settle");
        };
        let (first, ()) = tokio::join!(t.paid_get("/a", &sig), during_the_first);
        assert_pending_x402(&first, "settlement_pending", &hash());

        // Pending now: of customers who come back together, one asks.
        let during_the_ask = async {
            until("the ask", || t.fake.settles() == 2).await;
            // Past the second between two asks: only the ask still out holds the next back.
            tokio::time::sleep(Duration::from_millis(1100)).await;
            let r = t.paid_get("/a", &sig).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
            t.anvil.reload.reload().await.unwrap();
            let r = t.paid_get("/a", &sig).await;
            assert_pending_x402(&r, "settlement_pending", &hash());
            assert_offered(&t.paid_get("/a", &bare).await, REPLAYED);
            assert_eq!(t.fake.settles(), 2, "{proto:?}: two asks at once");
        };
        let (asked, ()) = tokio::join!(t.paid_get("/a", &sig), during_the_ask);
        // "Nothing signed" speaks of the call that asked, not of the first: the
        // authorization stays used, so it never gets a first settle again.
        assert_eq!(asked.status, 402, "{proto:?}");
        assert!(asked.header("payment-required").is_none(), "{proto:?}");
        assert_offered(&t.paid_get("/a", &bare).await, REPLAYED);
        assert_eq!(t.fake.settles(), 2, "{proto:?}");
    }
}
