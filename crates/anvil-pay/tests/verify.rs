//! Verify: whether a payment is good, against the stand-in chain.

mod common {
    pub mod chain;
    pub mod wallet;
}

use anvil_pay::chain::Chain;
use anvil_pay::engine::{Engine, MAX_WINDOW, VERIFY_BUDGET, reason};
use anvil_pay::eth::{Address, Authorization, PayerSignature, transfer_call};
use anvil_pay::journal::{Entry, Event, Outcome, State};
use anvil_x402::{OfferSettings, PaymentPayload, PaymentRequirements, VerifyResponse, offer};
use common::chain::{Payer, SHOP, Say, StandIn, TOKEN, domain, hex, now};
use common::wallet::{dir, journal, key};
use serde_json::{Value, json};
use std::time::Instant;
use tempfile::TempDir;

const PRICE: u128 = 10_000;
const OTHER: Address = Address([0x99; 20]);

/// What anvil sends for a page of [`PRICE`] at [`SHOP`].
fn required() -> PaymentRequirements {
    let settings = OfferSettings {
        network: "eip155:84532".to_owned(),
        asset: TOKEN.to_string(),
        pay_to: SHOP.to_string(),
        max_timeout_seconds: 60,
        asset_name: "USDC".to_owned(),
        asset_version: "2".to_owned(),
    };
    let mut offered = offer(&settings, PRICE as u64, "https://a.test/page");
    offered.accepts.remove(0)
}

fn signature_hex(s: &PayerSignature) -> String {
    let mut bytes = [s.r, s.s].concat();
    bytes.push(s.v);
    hex(&bytes)
}

/// The payment a client sends for `required`, with this authorization and signature.
fn payment(
    required: &PaymentRequirements,
    auth: &Authorization,
    signature: &str,
) -> PaymentPayload {
    PaymentPayload {
        x402_version: 2,
        resource: None,
        accepted: required.clone(),
        payload: json!({
            "signature": signature,
            "authorization": {
                "from": auth.from.to_string(),
                "to": auth.to.to_string(),
                "value": auth.value.to_string(),
                "validAfter": auth.valid_after.to_string(),
                "validBefore": auth.valid_before.to_string(),
                "nonce": hex(&auth.nonce),
            },
        }),
    }
}

fn signed(required: &PaymentRequirements, payer: &Payer, auth: &Authorization) -> PaymentPayload {
    payment(required, auth, &signature_hex(&payer.sign(auth)))
}

/// A stand-in with two providers and a payer who holds the token, and a good payment.
struct Shop {
    stand: StandIn,
    payer: Payer,
    auth: Authorization,
    required: PaymentRequirements,
    /// The journal's directory and the key's.
    dir: TempDir,
}

async fn shop() -> Shop {
    let stand = StandIn::start(2).await;
    let payer = Payer::new(7);
    stand.state().tokens.insert(payer.address, 3 * PRICE);
    let (auth, _) = payer.pay(PRICE, 1);
    Shop {
        stand,
        payer,
        auth,
        required: required(),
        dir: dir(),
    }
}

impl Shop {
    fn engine(&self, state: State) -> Engine {
        let chain = Chain::new(&self.stand.rpc(), self.stand.roots.clone()).unwrap();
        let (journal, _) = journal(self.dir.path(), &key(self.dir.path()));
        let key = key(self.dir.path());
        Engine::unfollowed(self.stand.config(), chain, key, journal, state)
    }

    fn good(&self) -> PaymentPayload {
        signed(&self.required, &self.payer, &self.auth)
    }
}

fn refused(why: &str, payer: Option<Address>) -> VerifyResponse {
    VerifyResponse {
        is_valid: false,
        invalid_reason: Some(why.to_owned()),
        payer: payer.map(|a| a.to_string()),
    }
}

fn valid(payer: Address) -> VerifyResponse {
    VerifyResponse {
        is_valid: true,
        invalid_reason: None,
        payer: Some(payer.to_string()),
    }
}

/// Regression caught: a signature nobody checked against `from`, so anyone could make the
/// helper ask the providers, or name a payer, with another's address.
#[tokio::test]
async fn forged_payments_cost_no_call() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let good = shop.payer.sign(&shop.auth);

    // Signed by someone else, in this payer's name.
    let other = Payer::new(8);
    let mut forged = vec![signed(&shop.required, &other, &shop.auth)];
    // A field changed after signing.
    let mut changed = shop.auth.clone();
    changed.valid_before += 1;
    forged.push(payment(&shop.required, &changed, &signature_hex(&good)));
    // A `v` the token refuses, and no signature at all.
    let mut bytes = [good.r, good.s].concat();
    bytes.push(good.v - 27);
    forged.push(payment(&shop.required, &shop.auth, &hex(&bytes)));
    forged.push(payment(&shop.required, &shop.auth, &hex(&[0; 65])));

    for (i, forged) in forged.iter().enumerate() {
        let answer = engine.verify(forged, &shop.required).await;
        assert_eq!(answer, refused(reason::INVALID_SIGNATURE, None), "{i}");
    }
    assert_eq!(shop.stand.calls(), 0);
}

/// Regression caught: the helper taking anvil's word for where the money goes, which token,
/// which network or which signing domain. Each payment here agrees with its requirements and
/// is signed, so only the check against the config can refuse it.
#[tokio::test]
async fn another_pay_to_token_network_or_amount_is_refused() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let changed = |change: &dyn Fn(&mut PaymentRequirements)| {
        let mut required = shop.required.clone();
        change(&mut required);
        required
    };
    let mut cases = Vec::new();

    let required = changed(&|r| r.pay_to = OTHER.to_string());
    let mut auth = shop.auth.clone();
    auth.to = OTHER;
    cases.push(("pay_to", signed(&required, &shop.payer, &auth), required));

    for (name, required) in [
        ("asset", changed(&|r| r.asset = OTHER.to_string())),
        (
            "network",
            changed(&|r| r.network = "eip155:8453".to_owned()),
        ),
        ("scheme", changed(&|r| r.scheme = "upto".to_owned())),
        ("name", changed(&|r| r.extra["name"] = json!("Other"))),
        ("version", changed(&|r| r.extra["version"] = json!("1"))),
        ("no extra", changed(&|r| r.extra = Value::Null)),
    ] {
        cases.push((name, signed(&required, &shop.payer, &shop.auth), required));
    }
    for (name, amount, value) in [("zero", "0", 0), ("signed amount", "+10000", PRICE)] {
        let required = changed(&|r| r.amount = amount.to_owned());
        let mut auth = shop.auth.clone();
        auth.value = value;
        let mut paid = signed(&required, &shop.payer, &auth);
        paid.payload["authorization"]["value"] = json!(amount);
        cases.push((name, paid, required));
    }
    // And a payment that is not for what is required: less money, or another receiver.
    let mut less = shop.auth.clone();
    less.value = PRICE - 1;
    let paid = signed(&shop.required, &shop.payer, &less);
    cases.push(("less", paid, shop.required.clone()));
    let mut elsewhere = shop.auth.clone();
    elsewhere.to = OTHER;
    let paid = signed(&shop.required, &shop.payer, &elsewhere);
    cases.push(("to another", paid, shop.required.clone()));

    for (name, paid, required) in cases {
        let answer = engine.verify(&paid, &required).await;
        assert_eq!(answer, refused(reason::INVALID_PAYMENT, None), "{name}");
    }
    assert_eq!(shop.stand.calls(), 0);
}

/// Regression caught: a payment that cannot be read reaching the signature check or the
/// providers, or a time window nobody looked at.
#[tokio::test]
async fn a_payment_of_the_wrong_shape_is_invalid() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let mut cases = Vec::new();
    for (field, value) in [
        ("from", json!("0x1234")),
        ("nonce", json!("0x1234")),
        ("nonce", json!(hex(&[1; 33]))),
        ("validBefore", json!("soon")),
    ] {
        let mut paid = shop.good();
        paid.payload["authorization"][field] = value;
        cases.push(paid);
    }
    for signature in [json!("not hex"), json!("0xzz"), json!("0x123"), json!(7)] {
        let mut paid = shop.good();
        paid.payload["signature"] = signature;
        cases.push(paid);
    }
    let mut paid = shop.good();
    paid.x402_version = 1;
    cases.push(paid);
    // Expired, and valid for longer than any site may ask.
    for valid_before in [now() - 1, now() + MAX_WINDOW + 120] {
        let mut auth = shop.auth.clone();
        auth.valid_before = valid_before;
        cases.push(signed(&shop.required, &shop.payer, &auth));
    }

    for (i, paid) in cases.iter().enumerate() {
        let answer = engine.verify(paid, &shop.required).await;
        assert_eq!(answer, refused(reason::INVALID_PAYMENT, None), "{i}");
    }
    assert_eq!(shop.stand.calls(), 0);
}

fn entry(number: u64, auth: &Authorization) -> Event {
    Event::Signed(Entry {
        number,
        auth: auth.clone(),
        instance: [1; 32],
        raw: vec![2],
        hash: [number as u8; 32],
        reserved: 1_000_000_000_000_000,
        time: now(),
    })
}

/// Regression caught: an authorization the helper already sent, which the chain does not yet
/// show as used, passing verify and buying a second page.
#[tokio::test]
async fn an_authorization_in_the_journal_is_refused() {
    let shop = shop().await;
    let mut ended = State::default();
    let mut open = State::default();
    for state in [&mut ended, &mut open] {
        state.apply(&entry(0, &shop.auth), now());
    }
    ended.apply(
        &Event::Ended {
            number: 0,
            hash: [0; 32],
            how: Outcome::Paid,
            cost: 1,
        },
        now(),
    );
    assert_eq!(ended.open().count(), 0);

    for state in [open.clone(), ended] {
        let engine = shop.engine(state);
        let answer = engine.verify(&shop.good(), &shop.required).await;
        assert_eq!(answer, refused(reason::ALREADY_USED, None));
        // Asked before the signature is looked at, and so names no payer.
        let forged = payment(&shop.required, &shop.auth, &hex(&[0; 65]));
        let answer = engine.verify(&forged, &shop.required).await;
        assert_eq!(answer, refused(reason::ALREADY_USED, None));
    }
    assert_eq!(shop.stand.calls(), 0);

    // The same nonce of another payer is another authorization.
    let engine = shop.engine(open);
    let other = Payer::new(8);
    shop.stand.state().tokens.insert(other.address, PRICE);
    let (auth, _) = other.pay(PRICE, 1);
    let answer = engine
        .verify(&signed(&shop.required, &other, &auth), &shop.required)
        .await;
    assert_eq!(answer, valid(other.address));
}

/// Regression caught: a payment the token would refuse passing verify, so the page is made
/// for money that cannot be collected.
#[tokio::test]
async fn a_used_or_unfunded_payment_would_fail() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let fails = refused(reason::PAYMENT_WOULD_FAIL, Some(shop.payer.address));

    shop.stand
        .state()
        .used
        .insert((shop.payer.address, shop.auth.nonce));
    let answer = engine.verify(&shop.good(), &shop.required).await;
    assert_eq!(answer, fails);
    assert_eq!(shop.stand.calls(), 4);

    shop.stand.state().used.clear();
    shop.stand.state().tokens.clear();
    let answer = engine.verify(&shop.good(), &shop.required).await;
    assert_eq!(answer, fails);
    assert_eq!(shop.stand.calls(), 8);
}

/// Regression caught: another call being simulated than the one that would be sent.
#[tokio::test]
async fn the_payment_itself_is_simulated_from_the_gas_wallet() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let answer = engine.verify(&shop.good(), &shop.required).await;
    assert_eq!(answer, valid(shop.payer.address));
    assert_eq!(shop.stand.calls(), 4);

    let call = transfer_call(&shop.auth, &shop.payer.sign(&shop.auth));
    let mut asked = shop.stand.asked(0);
    let at = asked.iter().position(|m| m == "eth_call").unwrap();
    let sent = &shop.stand.params(0)[at][0];
    asked.sort();
    assert_eq!(asked, ["eth_call", "eth_getCode"]);
    let wallet = key(shop.dir.path()).address();
    assert_eq!(sent["from"], json!(wallet.to_string()));
    assert_eq!(sent["to"], json!(domain().token.to_string()));
    // Not assert_eq: the call holds the payer's signature.
    assert!(sent["data"] == json!(hex(&call)), "call data");
    assert_eq!(sent["gas"], json!("0x249f0"));
}

/// Regression caught: verify refusing for what only settle may refuse (D8), which would take
/// the free page from a returning customer.
#[tokio::test]
async fn no_gas_no_budget_or_a_blocked_payer_still_verifies() {
    let shop = shop().await;
    let mut state = State::default();
    let mut earlier = shop.auth.clone();
    earlier.nonce = [2; 32];
    state.apply(&entry(0, &earlier), now());
    state.apply(
        &Event::Ended {
            number: 0,
            hash: [0; 32],
            how: Outcome::Failed,
            cost: 1,
        },
        now(),
    );
    // An open one reserving more than the day's budget.
    earlier.nonce = [3; 32];
    state.apply(&entry(1, &earlier), now());
    assert!(state.blocked(shop.payer.address, now()));
    assert!(state.spent_today(now()) > shop.stand.config().max_gas_per_day);
    assert!(shop.stand.state().eth.is_empty());
    shop.stand.state().base_fee = u128::from(u64::MAX);

    let answer = shop
        .engine(state)
        .verify(&shop.good(), &shop.required)
        .await;
    assert_eq!(answer, valid(shop.payer.address));
    assert_eq!(shop.stand.calls(), 4);
}

/// Regression caught: the offer's window used as the limit, refusing the Go client, which
/// always signs for an hour.
#[tokio::test]
async fn a_one_hour_authorization_passes() {
    let shop = shop().await;
    assert_eq!(shop.required.max_timeout_seconds, 60);
    assert!(shop.auth.valid_before >= now() + 3590);
    let answer = shop
        .engine(State::default())
        .verify(&shop.good(), &shop.required)
        .await;
    assert_eq!(answer, valid(shop.payer.address));
    assert_eq!(shop.stand.calls(), 4);
}

/// Regression caught: a smart wallet told its signature is wrong, when it is only of a kind
/// this helper cannot send.
#[tokio::test]
async fn a_contract_wallet_is_told_so() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    for length in [64, 66, 224] {
        let paid = payment(&shop.required, &shop.auth, &hex(&vec![7; length]));
        let answer = engine.verify(&paid, &shop.required).await;
        assert_eq!(
            answer,
            refused(reason::UNSUPPORTED_SIGNATURE, None),
            "{length}"
        );
    }
    assert_eq!(shop.stand.calls(), 0);
}

/// Regression caught: one provider's word taken for a payment being good, or a disagreement
/// reported as the payment's fault.
#[tokio::test]
async fn no_agreement_refuses() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    shop.stand.fault(1, |f| {
        let reverted = Say::Error(3, "execution reverted".to_owned());
        f.says.insert("eth_call".to_owned(), reverted);
    });
    let answer = engine.verify(&shop.good(), &shop.required).await;
    let unavailable = refused(reason::CHAIN_UNAVAILABLE, Some(shop.payer.address));
    assert_eq!(answer, unavailable);
    assert_eq!(shop.stand.calls(), 4);
}

/// Regression caught: a provider's own trouble read as the payment being one that fails.
#[tokio::test]
async fn an_error_that_is_no_revert_is_not_the_payments_fault() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    shop.stand.fault(1, |f| {
        let trouble = Say::Error(-32000, "rate limited".to_owned());
        f.says.insert("eth_call".to_owned(), trouble);
    });
    let answer = engine.verify(&shop.good(), &shop.required).await;
    let unavailable = refused(reason::CHAIN_UNAVAILABLE, Some(shop.payer.address));
    assert_eq!(answer, unavailable);
    assert_eq!(shop.stand.calls(), 4);
}

/// Regression caught: a payment that cannot be collected yet, or no longer by the time it is
/// sent, passing verify.
#[tokio::test]
async fn a_payment_not_yet_valid_or_nearly_expired_is_invalid() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let mut early = shop.auth.clone();
    early.valid_after = now() + 600;
    let mut late = shop.auth.clone();
    late.valid_before = now() + 5;
    for (name, auth) in [("not yet valid", early), ("under 6 s left", late)] {
        let paid = signed(&shop.required, &shop.payer, &auth);
        let answer = engine.verify(&paid, &shop.required).await;
        assert_eq!(answer, refused(reason::INVALID_PAYMENT, None), "{name}");
    }
    assert_eq!(shop.stand.calls(), 0);
}

/// Regression caught: a provider that hangs holding the answer past anvil's two seconds.
#[tokio::test]
async fn verify_answers_within_its_budget() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    for provider in [0, 1] {
        shop.stand.fault(provider, |f| f.hang = true);
    }
    let start = Instant::now();
    let answer = engine.verify(&shop.good(), &shop.required).await;
    let took = start.elapsed();
    let unavailable = refused(reason::CHAIN_UNAVAILABLE, Some(shop.payer.address));
    assert_eq!(answer, unavailable);
    assert_eq!(shop.stand.calls(), 4);
    // anvil waits 2 s; the budget is 1.8.
    assert!(took < VERIFY_BUDGET + (VERIFY_BUDGET / 18), "{took:?}");
}

/// A key account that EIP-7702 has given code: `0xef0100` and the delegate.
fn delegation() -> Vec<u8> {
    let mut code = vec![0xef, 0x01, 0x00];
    code.extend([0xde; 20]);
    code
}

fn code_of(shop: &Shop, code: Option<Vec<u8>>) {
    let mut chain = shop.stand.state();
    match code {
        Some(code) => chain.code.insert(shop.payer.address, code),
        None => chain.code.remove(&shop.payer.address),
    };
}

/// Regression caught: a payer whose own code says yes to our simulation and no to the
/// transaction, and so burns the gas wallet at no cost.
#[tokio::test]
async fn a_payer_with_code_is_refused() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let told = refused(reason::UNSUPPORTED_SIGNATURE, Some(shop.payer.address));
    for code in [delegation(), vec![0x60, 0x00]] {
        code_of(&shop, Some(code));
        assert_eq!(engine.verify(&shop.good(), &shop.required).await, told);
    }
    code_of(&shop, None);
    let answer = engine.verify(&shop.good(), &shop.required).await;
    assert_eq!(answer, valid(shop.payer.address), "`0x` is no code");
    let asked = shop.stand.asked(0);
    let at = asked.iter().position(|m| m == "eth_getCode").unwrap();
    let account = shop.payer.address.to_string();
    assert_eq!(shop.stand.params(0)[at], json!([account, "latest"]));
}

/// Regression caught: one provider's word taken for a payer having no code, or one liar of
/// three stopping or making a sale.
#[tokio::test]
async fn one_provider_does_not_say_whether_a_payer_has_code() {
    let unavailable = |shop: &Shop| refused(reason::CHAIN_UNAVAILABLE, Some(shop.payer.address));
    for (providers, has) in [(2, true), (2, false), (3, true), (3, false)] {
        let mut shop = shop().await;
        shop.stand = StandIn::start(providers).await;
        shop.stand.state().tokens.insert(shop.payer.address, PRICE);
        code_of(&shop, has.then(delegation));
        let lie = if has { "0x" } else { "0x6000" };
        shop.stand.fault(0, |f| f.say("eth_getCode", json!(lie)));
        let answer = shop
            .engine(State::default())
            .verify(&shop.good(), &shop.required)
            .await;
        let truth = match has {
            true => refused(reason::UNSUPPORTED_SIGNATURE, Some(shop.payer.address)),
            false => valid(shop.payer.address),
        };
        let expected = if providers == 2 {
            unavailable(&shop)
        } else {
            truth
        };
        assert_eq!(answer, expected, "{providers} providers, code {has}");
    }
}

/// Regression caught: an answer about code that cannot be read taken for "no code".
#[tokio::test]
async fn no_answer_about_code_refuses() {
    let shop = shop().await;
    let engine = shop.engine(State::default());
    let unavailable = refused(reason::CHAIN_UNAVAILABLE, Some(shop.payer.address));
    for wrong in [Value::Null, json!("0x6"), json!(""), json!(0)] {
        shop.stand.fault(1, |f| f.say("eth_getCode", wrong.clone()));
        let answer = engine.verify(&shop.good(), &shop.required).await;
        assert_eq!(answer, unavailable, "{wrong}");
    }
    shop.stand.heal();
    shop.stand.fault(1, |f| {
        f.slow.insert("eth_getCode".to_owned(), 2 * VERIFY_BUDGET);
    });
    let start = Instant::now();
    let answer = engine.verify(&shop.good(), &shop.required).await;
    assert_eq!(answer, unavailable);
    let took = start.elapsed();
    assert!(took < VERIFY_BUDGET + (VERIFY_BUDGET / 18), "{took:?}");
}
