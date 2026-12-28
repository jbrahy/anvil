//! The IETF `Payment` authentication scheme beside x402, end to end on HTTP/1 and HTTP/2,
//! both over TLS. The same fake facilitator as `x402_e2e.rs`: nothing here contacts a real
//! facilitator, chain, wallet or API, and every address is a placeholder.

mod common;

use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use common::x402::*;
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

const LOGIN: &str = "Bearer login-token";

async fn setup_auth(proto: Proto) -> T {
    setup_tls(proto, |cfg, _| on(&cfg)).await
}

fn on(cfg: &str) -> String {
    cfg.replace("[x402]\n", "[x402]\npayment_auth = true\n")
}

/// The one `WWW-Authenticate: Payment` challenge of a 402, as a client echoes it.
fn challenge(r: &Resp) -> Value {
    assert_eq!(r.status, 402, "{r:?}");
    assert_eq!(r.header("cache-control"), Some("no-store"), "{r:?}");
    let all: Vec<_> = r.headers.get_all("www-authenticate").iter().collect();
    let [one] = all[..] else {
        panic!("not one challenge: {r:?}")
    };
    let params = one.to_str().unwrap().strip_prefix("Payment ").unwrap();
    let pairs = params.split(", ").map(|p| {
        let (k, v) = p.split_once('=').unwrap();
        let v = v.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
        (k.to_owned(), json!(v))
    });
    Value::Object(pairs.collect())
}

fn problem(r: &Resp) -> String {
    let kind = r.header("content-type");
    assert_eq!(kind, Some("application/problem+json"), "{r:?}");
    let v: Value = serde_json::from_slice(&r.body).unwrap();
    assert_eq!(v["status"], r.status, "{v}");
    let base = "https://paymentauth.org/problems/";
    v["type"].as_str().unwrap().replace(base, "")
}

fn now() -> u64 {
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    now.as_secs()
}

/// What a client signs for `challenge`: its own amount and recipient, for a minute.
fn credential(challenge: &Value) -> Value {
    let request = challenge["request"].as_str().unwrap();
    let request: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(request).unwrap()).unwrap();
    let text = |k: &str| challenge[k].as_str().unwrap();
    let nonce = &anvil_x402::auth_scheme::nonces(text("id"), text("realm"))[1];
    json!({
        "challenge": challenge,
        "payload": {
            "type": "authorization",
            "from": PAYER,
            "to": request["recipient"],
            "value": request["amount"],
            "validAfter": "0",
            "validBefore": (now() + 60).to_string(),
            "nonce": nonce,
            "signature": format!("0x{}", "00".repeat(65)),
        }
    })
}

fn sent(credential: &Value) -> String {
    let token = URL_SAFE_NO_PAD.encode(credential.to_string());
    format!("Payment {token}")
}

/// A bot's GET with `headers`.
async fn bot(t: &T, path: &str, headers: &[(&str, &str)]) -> Resp {
    let mut all = vec![("user-agent", BOT)];
    all.extend_from_slice(headers);
    t.send("GET", path, &all).await
}

/// The whole exchange. Regression: a client that knows only the `Payment` scheme cannot
/// pay, is charged other terms than x402 clients are, gets no receipt, or its credential
/// reaches the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_payment_client_pays() {
    for proto in PROTOS {
        let t = setup_auth(proto).await;
        let r = bot(&t, "/a", &[]).await;
        assert_eq!(problem(&r), "payment-required", "{proto:?}");
        let c = challenge(&r);
        // The x402 offer stands beside it.
        let offer = &r.decoded("payment-required")["accepts"][0];
        let request = URL_SAFE_NO_PAD.decode(c["request"].as_str().unwrap());
        let request: Value = serde_json::from_slice(&request.unwrap()).unwrap();
        assert_eq!(request["amount"], offer["amount"]);
        assert_eq!(c["realm"], "a.test");
        assert!(c.get("header").is_none(), "{c}");

        let r = bot(&t, "/a", &[("authorization", &sent(&credential(&c)))]).await;
        assert_eq!((r.status, r.text().as_str()), (200, UPSTREAM_BODY), "{r:?}");
        assert_eq!(r.header("cache-control"), Some("private"));
        assert!(r.header("payment-response").is_none(), "{r:?}");
        let receipt = r.header("payment-receipt").unwrap();
        let receipt: Value =
            serde_json::from_slice(&URL_SAFE_NO_PAD.decode(receipt).unwrap()).unwrap();
        assert_eq!(receipt["status"], "success");
        assert_eq!(receipt["challengeId"], c["id"]);
        assert_eq!(receipt["reference"], format!("0x{}", "ab".repeat(32)));
        assert_eq!((t.fake.verifies(), t.fake.settles()), (1, 1), "{proto:?}");
        let seen = t.up.seen();
        assert_eq!(seen.len(), 1);
        assert!(!seen[0].head.to_ascii_lowercase().contains("authorization"));

        let line = t.line(2).await;
        assert_eq!(line["x402"], "paid", "{line}");
        assert_eq!(line["payment_protocol"], "payment", "{line}");
        assert_eq!(line["payer"], PAYER, "{line}");
        assert!(t.line(1).await.get("payment_protocol").is_none());

        // An x402 client on the same route: as without the option, a challenge apart.
        let r = t.pay("/b").await;
        assert_eq!(r.status, 200, "{r:?}");
        assert_eq!(r.decoded("payment-response")["success"], true);
        assert!(r.header("payment-receipt").is_none(), "{r:?}");
        assert_eq!(t.line(4).await["payment_protocol"], "x402");
    }
}

/// Regression: paying costs a client its login, or the login is dropped before the origin.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_login_is_kept_beside_a_payment() {
    for proto in PROTOS {
        let t = setup_auth(proto).await;
        let c = challenge(&bot(&t, "/a", &[("authorization", LOGIN)]).await);
        assert_eq!(c["header"], "Payment-Authorization", "{proto:?}");
        let pay = sent(&credential(&c));
        // In the field the challenge did not name: refused, nothing verified.
        let r = bot(&t, "/a", &[("authorization", &pay)]).await;
        assert_eq!((r.status, problem(&r).as_str()), (402, "invalid-challenge"));
        let both = [("authorization", LOGIN), ("payment-authorization", &*pay)];
        let r = bot(&t, "/a", &both).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        let seen = t.up.seen();
        assert!(seen[0].head.contains(LOGIN), "{seen:?}");
        assert!(
            !seen[0].head.to_ascii_lowercase().contains("payment"),
            "{seen:?}"
        );
    }
}

/// Regression: any local check skipped, or made only after the facilitator was asked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bad_credentials_never_reach_the_facilitator() {
    for proto in PROTOS {
        let t = setup_auth(proto).await;
        let good = credential(&challenge(&bot(&t, "/a", &[]).await));
        let cheap = credential(&challenge(&bot(&t, "/cheap", &[]).await));
        let local = credential(&challenge(&bot(&t, "/local", &[]).await));
        let edit = |key: &str, value: Value| {
            let mut c = good.clone();
            c["payload"][key] = value;
            c
        };
        let mut forged = good.clone();
        forged["challenge"]["expires"] = json!("2999-01-01T00:00:00Z");
        let other = "0x0000000000000000000000000000000000000009";
        for (what, cred, want) in [
            ("a cheaper page's", cheap, "invalid-challenge"),
            ("another page's", local, "invalid-challenge"),
            ("forged", forged, "invalid-challenge"),
            ("type", edit("type", json!("hash")), "invalid-payload"),
            (
                "nonce",
                edit("nonce", json!(format!("0x{}", "11".repeat(32)))),
                "verification-failed",
            ),
            ("value", edit("value", json!("1")), "verification-failed"),
            ("to", edit("to", json!(other)), "verification-failed"),
            ("over", edit("validBefore", json!("1")), "payment-expired"),
            (
                "long",
                edit("validBefore", json!((now() + 9000).to_string())),
                "verification-failed",
            ),
        ] {
            let r = bot(&t, "/a", &[("authorization", &sent(&cred))]).await;
            assert_eq!(problem(&r), want, "{proto:?} {what}: {r:?}");
            challenge(&r);
        }
        let r = bot(&t, "/a", &[("authorization", "Payment !!!")]).await;
        assert_eq!(problem(&r), "malformed-credential", "{proto:?}");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        assert!(t.up.seen().is_empty(), "{proto:?}");
        // None of it used the good one up.
        let r = bot(&t, "/a", &[("authorization", &sent(&good))]).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
    }
}

/// Regression: anvil picking one of two payments, so a client is charged for one it did
/// not mean.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn two_payments_in_a_request_are_refused() {
    for proto in PROTOS {
        let t = setup_auth(proto).await;
        let first = bot(&t, "/a", &[]).await;
        let pay = sent(&credential(&challenge(&first)));
        let sig = signature(&first.decoded("payment-required"));
        for second in [
            ("payment-signature", &*sig),
            ("payment-authorization", &*pay),
            ("authorization", &*pay),
        ] {
            let r = bot(&t, "/a", &[("authorization", &pay), second]).await;
            assert_eq!(r.status, 400, "{proto:?} {}: {r:?}", second.0);
            assert_eq!(problem(&r), "bad-request");
        }
        let two = [("payment-signature", &*sig), ("payment-signature", &*sig)];
        assert_eq!(bot(&t, "/a", &two).await.status, 400, "{proto:?}");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
    }
}

/// Regression: a shared cache may keep an unpaid answer to a request that carried its
/// credential in `Payment-Authorization`, which caches do not know to be a login.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn answers_to_the_other_field_are_private() {
    for proto in PROTOS {
        let t = setup_auth(proto).await;
        let login = ("authorization", LOGIN);
        let first = bot(&t, "/forged-500", &[login]).await;
        let pay = sent(&credential(&challenge(&first)));
        let r = bot(&t, "/forged-500", &[login, ("payment-authorization", &pay)]).await;
        assert_eq!(r.status, 500, "{r:?}");
        let cache = r.header("cache-control");
        assert_eq!(cache, Some("public, max-age=600, private"), "{proto:?}");
        // anvil's own refusal.
        let headers = [("user-agent", BOT), ("payment-authorization", &pay)];
        let r = t.send("POST", "/any", &headers).await;
        assert_eq!(r.status, 405, "{r:?}");
        assert_eq!(r.header("cache-control"), Some("private"), "{proto:?}");
        // Without the field, the origin's word stands.
        let pay = sent(&credential(&challenge(&bot(&t, "/forged-500", &[]).await)));
        let r = bot(&t, "/forged-500", &[("authorization", &pay)]).await;
        assert_eq!(r.header("cache-control"), Some("public, max-age=600"));
    }
}

/// Regression: one authorization charged twice: sent twice at once, again later, or once
/// through each protocol.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_authorization_is_charged_once() {
    for proto in PROTOS {
        let t = Arc::new(setup_auth(proto).await);
        let first = bot(&t, "/a", &[]).await;
        let cred = credential(&challenge(&first));
        let pay = sent(&cred);
        let slow = json!({"isValid": true, "payer": PAYER});
        let wait = std::time::Duration::from_millis(500);
        t.fake
            .script(vec![Answer::Slow(wait, slow)], vec![settled()]);
        let tasks = [0, 1].map(|_| {
            let (t, pay) = (t.clone(), pay.clone());
            tokio::spawn(async move { bot(&t, "/a", &[("authorization", &pay)]).await.status })
        });
        let mut statuses = Vec::new();
        for task in tasks {
            statuses.push(task.await.unwrap());
        }
        statuses.sort_unstable();
        assert_eq!(statuses, [200, 402], "{proto:?}");
        let r = bot(&t, "/a", &[("authorization", &pay)]).await;
        assert_eq!(problem(&r), "invalid-challenge", "{proto:?}");

        // The same signed message as an x402 payment.
        let required = first.decoded("payment-required");
        let mut auth = cred["payload"].clone();
        let signed = auth.as_object_mut().unwrap();
        signed.remove("type");
        let signature = signed.remove("signature");
        let x402 = json!({
            "x402Version": 2,
            "accepted": required["accepts"][0],
            "payload": {"signature": signature, "authorization": auth},
        });
        let x402 = base64::engine::general_purpose::STANDARD.encode(x402.to_string());
        assert_eq!(t.paid_get("/a", &x402).await.status, 402, "{proto:?}");
        assert_eq!((t.fake.verifies(), t.fake.settles()), (1, 1), "{proto:?}");
    }
}

/// Regression: a refusal by the facilitator that serves the page or sends a receipt; or an
/// answer a client library pays again by itself (a 402 with a challenge) although the first
/// payment may have gone through: one call would be charged several times.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn facilitator_failures() {
    let signature = "invalid_exact_evm_payload_signature";
    for proto in PROTOS {
        let t = setup_auth(proto).await;
        let on_chain = Answer::Json(json!({
            "success": false, "errorReason": "late", "transaction": "0xfeed", "network": "n",
        }));
        let maybe = "may have gone through";
        // Each row its own path: an unresolved payment holds its path.
        for (path, verify, settle, status, detail, retry) in [
            ("/a", invalid(), settled(), 402, signature, false),
            ("/b", Answer::Drop, settled(), 402, "", true),
            (
                "/c",
                valid(),
                settle_refused("no_funds"),
                402,
                "no_funds",
                false,
            ),
            ("/d", valid(), Answer::Drop, 500, maybe, true),
            (
                "/e",
                valid(),
                on_chain,
                500,
                "0xfeed: this payment may have gone through",
                true,
            ),
        ] {
            t.fake.script(vec![verify], vec![settle]);
            let first = bot(&t, path, &[]).await;
            let pay = sent(&credential(&challenge(&first)));
            let r = bot(&t, path, &[("authorization", &pay)]).await;
            assert_eq!(r.status, status, "{proto:?}: {r:?}");
            if status == 402 {
                assert_eq!(problem(&r), "verification-failed", "{proto:?}");
                challenge(&r);
            } else {
                assert_eq!(problem(&r), "internal-payment-error", "{proto:?}");
                assert_eq!(r.header("cache-control"), Some("no-store"));
                assert!(r.header("www-authenticate").is_none(), "{r:?}");
                assert!(r.header("payment-required").is_none(), "{r:?}");
            }
            assert!(r.text().contains(detail), "{proto:?}: {r:?}");
            assert_eq!(r.header("retry-after").is_some(), retry, "{r:?}");
            assert!(r.header("payment-receipt").is_none(), "{r:?}");
            assert!(!r.text().contains(UPSTREAM_BODY));

            // The same by x402: as without the option, so no challenge to pay by instead.
            if t.fake.settles() > 0 {
                let sig = common::x402::signature(&first.decoded("payment-required"));
                let r = t.paid_get(&format!("{path}-x402"), &sig).await;
                assert_eq!(r.status, 402, "{r:?}");
                assert_eq!(r.decoded("payment-response")["success"], false);
                assert!(r.header("www-authenticate").is_none(), "{r:?}");
            }
        }
        // Not charged, so no receipt; and one the origin made up is dropped.
        t.fake.script(vec![valid()], vec![settled()]);
        for (path, status, receipts) in [("/forged-500", 500, 0), ("/forged", 200, 1)] {
            let pay = sent(&credential(&challenge(&bot(&t, path, &[]).await)));
            let r = bot(&t, path, &[("authorization", &pay)]).await;
            assert_eq!(r.status, status, "{r:?}");
            let all = r.headers.get_all("payment-receipt").iter();
            assert_eq!(all.filter(|v| *v != "forged").count(), receipts, "{r:?}");
            assert!(!format!("{r:?}").contains("forged"), "{r:?}");
        }
    }
}

/// Regression: the scheme offered or accepted in cleartext, where the draft forbids it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn never_on_plain_http() {
    let t = setup_with(Proto::H1, |cfg, _| on(&cfg)).await;
    let r = bot(&t, "/a", &[]).await;
    assert_eq!(r.status, 402);
    assert!(r.header("www-authenticate").is_none(), "{r:?}");
    assert_eq!(r.header("content-type"), Some("application/json"));
    let r = bot(&t, "/a", &[("authorization", "Payment e30")]).await;
    assert_eq!(r.status, 402, "{r:?}");
    assert!(r.text().contains("https only"), "{r:?}");
    assert_eq!(t.pay("/a").await.status, 200);
}

/// Regression: an upgrade that changes answers for those who did not ask for the scheme.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn off_by_default() {
    for proto in PROTOS {
        let t = setup_tls(proto, |cfg, _| cfg).await;
        for headers in [&[][..], &[("authorization", "Payment e30")]] {
            let r = bot(&t, "/a", headers).await;
            assert_eq!(r.status, 402, "{proto:?}");
            assert!(r.header("www-authenticate").is_none(), "{r:?}");
            assert_eq!(r.header("content-type"), Some("application/json"));
            assert_eq!(r.text(), "{\"error\":\"payment required\"}");
        }
    }
}

/// Regression: a reload that voids the challenges already sent, or a key file replaced with
/// a new first line that does; and a key printed in an error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn challenges_outlive_a_reload() {
    use std::os::unix::fs::PermissionsExt;
    let line = |b: u8| base64::engine::general_purpose::STANDARD.encode([b; 32]);
    let write = |path: &std::path::Path, text: &str| {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    };
    for file in [false, true] {
        let t = setup_tls(Proto::H1, |cfg, dir| {
            write(&dir.join("keys"), &line(1));
            let keys = dir.join("keys");
            let key = format!("payment_auth = true\nchallenge_key_file = {keys:?}\n");
            let cfg = on(&cfg);
            if file {
                cfg.replace("payment_auth = true\n", &key)
            } else {
                cfg
            }
        })
        .await;
        let keys = t.dir.path().join("keys");
        let paid = async |cred: &Value| bot(&t, "/a", &[("authorization", &sent(cred))]).await;
        let cred = credential(&challenge(&bot(&t, "/a", &[]).await));
        write(&keys, &format!("{}\n{}\n", line(2), line(1)));
        t.anvil.reload.reload().await.unwrap();
        assert_eq!(paid(&cred).await.status, 200, "file: {file}");
        if !file {
            continue;
        }
        let cred = credential(&challenge(&bot(&t, "/a", &[]).await));
        write(&keys, &line(3));
        t.anvil.reload.reload().await.unwrap();
        assert_eq!(problem(&paid(&cred).await), "invalid-challenge");

        write(&keys, "NOT-A-KEY");
        let errors = t.anvil.reload.reload().await.unwrap_err();
        assert!(errors[0].contains("challenge_key_file"), "{errors:?}");
        assert!(!format!("{errors:?}").contains("NOT-A-KEY"), "{errors:?}");
    }
}

/// Regression: an auth service that is copied `Authorization` is handed the payment in it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_auth_service_never_sees_a_payment() {
    for proto in PROTOS {
        let auth = common::upstream(|_| common::ok("")).await;
        let addr = auth.addr;
        let t = setup_tls(proto, |cfg, _| {
            format!(
                "{}\n[[listeners.rules]]\nthen = [{{ forward_auth = {{ upstream = \"auth\", \
                 uri = \"/verify\", copy_request = [\"Authorization\"] }} }}]\n\n\
                 [upstreams.auth]\nservers = [\"{addr}\"]\n",
                on(&cfg)
            )
        })
        .await;
        let pay = sent(&credential(&challenge(&bot(&t, "/a", &[]).await)));
        let r = bot(&t, "/a", &[("authorization", &pay)]).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        let login = [("authorization", LOGIN)];
        bot(&t, "/a", &login).await;
        let asked = auth.seen();
        assert_eq!(asked.len(), 3, "{proto:?}");
        assert!(!asked[1].head.contains("Payment "), "{asked:?}");
        assert!(asked[2].head.contains(LOGIN), "{asked:?}");
    }
}
