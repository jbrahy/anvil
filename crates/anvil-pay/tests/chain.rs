//! Providers and their agreement, against the stand-in chain.

mod common {
    pub mod chain;
}

use anvil_pay::chain::{Chain, ChainError, Receipt, Transfer};
use anvil_pay::eth::{Address, Domain, Hash, Signed, Transaction, transfer_call};
use anvil_pay::key::GasKey;
use common::chain::{
    CHAIN_ID, Faults, Payer, SHOP, Say, StandIn, TOKEN, TRANSFER_GAS, domain, hex, now,
    transfer_log,
};
use serde_json::{Value, json};
use std::time::{Duration, Instant};

const PRICE: u128 = 10_000;
const ETH: u128 = 10_000_000_000_000_000;

fn gas_key() -> GasKey {
    let dir = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    let path = dir.path().join("gas.key");
    GasKey::create(&path).unwrap();
    GasKey::read(&path).unwrap()
}

/// A stand-in with a funded gas wallet and a payer who holds the token.
struct Shop {
    stand: StandIn,
    chain: Chain,
    key: GasKey,
    payer: Payer,
}

async fn shop(providers: usize) -> Shop {
    let stand = StandIn::start(providers).await;
    let chain = stand.chain();
    let key = gas_key();
    let payer = Payer::new(7);
    {
        let mut state = stand.state();
        state.eth.insert(key.address(), ETH);
        state.tokens.insert(payer.address, 3 * PRICE);
    }
    Shop {
        stand,
        chain,
        key,
        payer,
    }
}

impl Shop {
    fn payment(&self, number: u64, nonce: u8) -> (Signed, Vec<u8>) {
        let (auth, signature) = self.payer.pay(PRICE, nonce);
        let data = transfer_call(&auth, &signature);
        let signed = self.key.sign(&Transaction {
            chain_id: CHAIN_ID,
            number,
            tip: 1_000_000,
            max_fee: 11_000_000,
            gas: 150_000,
            to: TOKEN,
            data: data.clone(),
        });
        (signed, data)
    }

    /// Sends and mines one payment.
    async fn pay(&self) -> Hash {
        let (signed, _) = self.payment(0, 1);
        assert!(self.chain.send(&signed.raw).await > 0);
        self.stand.mine();
        signed.hash
    }

    fn transfer(&self) -> Transfer {
        Transfer {
            token: TOKEN,
            from: self.payer.address,
            to: SHOP,
            value: PRICE,
        }
    }

    async fn simulate(&self, data: &[u8]) -> Result<bool, ChainError> {
        self.chain
            .simulate(self.key.address(), TOKEN, data, 150_000)
            .await
    }
}

/// A receipt that says `shop.payer` paid in `hash`, though the chain holds no such thing.
fn forged(shop: &Shop, hash: &Hash) -> Value {
    json!({
        "transactionHash": hex(hash),
        "status": "0x1",
        "blockNumber": "0x65",
        "gasUsed": "0x14ed8",
        "effectiveGasPrice": "0x5b8d80",
        "logs": [transfer_log(TOKEN, shop.payer.address, SHOP, PRICE)],
    })
}

fn mined(receipt: Receipt) -> (bool, u64, u128, Vec<Transfer>) {
    match receipt {
        Receipt::Mined {
            ok,
            block,
            cost,
            transfers,
        } => (ok, block, cost, transfers),
        Receipt::Unknown => panic!("not mined"),
    }
}

/// Regression caught: a payment believed on one provider's word while there are two.
#[tokio::test]
async fn two_must_agree_that_it_is_paid() {
    let shop = shop(2).await;
    let hash = shop.pay().await;
    let (ok, block, _, transfers) = mined(shop.chain.receipt(&hash).await.unwrap());
    assert!(ok);
    assert_eq!(block, 101);
    assert_eq!(transfers, [shop.transfer()]);

    let other = |f: &mut Faults| f.say("eth_getTransactionReceipt", Value::Null);
    shop.stand.fault(1, other);
    assert_eq!(
        shop.chain.receipt(&hash).await,
        Err(ChainError::NoAgreement)
    );
    shop.stand.heal();
    shop.stand.fault(0, other);
    assert_eq!(
        shop.chain.receipt(&hash).await,
        Err(ChainError::NoAgreement)
    );
}

/// Two honest providers outvote one liar; one honest provider can only disagree with it.
fn outvoted<T>(providers: usize, truth: T) -> Result<T, ChainError> {
    if providers == 3 {
        Ok(truth)
    } else {
        Err(ChainError::NoAgreement)
    }
}

/// Regression caught: one provider of several making a payment appear, be it by a receipt, a
/// simulation or a transaction number.
#[tokio::test]
async fn one_liar_cannot_make_a_payment() {
    for providers in [2, 3] {
        let shop = shop(providers).await;
        // A receipt for a transaction that was never sent.
        let hash = [9; 32];
        let lie = forged(&shop, &hash);
        shop.stand
            .fault(0, |f| f.say("eth_getTransactionReceipt", lie));
        let receipt = shop.chain.receipt(&hash).await;
        assert_eq!(
            receipt,
            outvoted(providers, Receipt::Unknown),
            "{providers}"
        );

        // A simulation that succeeds for a payer who has spent everything.
        shop.stand.heal();
        shop.stand.state().tokens.insert(shop.payer.address, 0);
        let (_, data) = shop.payment(0, 1);
        shop.stand.fault(0, |f| f.say("eth_call", json!("0x")));
        assert_eq!(
            shop.simulate(&data).await,
            outvoted(providers, false),
            "{providers}"
        );

        // A transaction number that is not the wallet's.
        shop.stand.heal();
        shop.stand
            .fault(0, |f| f.say("eth_getTransactionCount", json!("0x7")));
        assert_eq!(
            shop.chain.number(shop.key.address()).await,
            outvoted(providers, 0),
            "{providers}"
        );
    }
}

/// Every answering method, so none is forgotten: the text of each result.
async fn every_method(shop: &Shop) -> Vec<(&'static str, String)> {
    let wallet = shop.key.address();
    let (_, data) = shop.payment(0, 1);
    let chain = &shop.chain;
    let show = |r: Result<String, ChainError>| match r {
        Ok(ok) => ok,
        Err(e) => format!("{e} / {e:?}"),
    };
    vec![
        (
            "check",
            show(chain.check(&domain()).await.map(|()| "ok".to_owned())),
        ),
        (
            "view",
            show(chain.view(wallet).await.map(|v| format!("{v:?}"))),
        ),
        (
            "simulate",
            show(shop.simulate(&data).await.map(|b| b.to_string())),
        ),
        (
            "token_balance",
            show(
                chain
                    .token_balance(TOKEN, shop.payer.address)
                    .await
                    .map(|n| n.to_string()),
            ),
        ),
        (
            "used",
            show(
                chain
                    .used(TOKEN, shop.payer.address, &[1; 32])
                    .await
                    .map(|b| b.to_string()),
            ),
        ),
        (
            "has_code",
            show(
                chain
                    .has_code(shop.payer.address)
                    .await
                    .map(|b| b.to_string()),
            ),
        ),
        (
            "extra_fees",
            show(chain.extra_fees(400, 150_000).await.map(|n| n.to_string())),
        ),
        (
            "number",
            show(chain.number(wallet).await.map(|n| n.to_string())),
        ),
        (
            "receipt",
            show(chain.receipt(&[1; 32]).await.map(|r| format!("{r:?}"))),
        ),
        (
            "finalized",
            show(chain.finalized().await.map(|(n, _)| n.to_string())),
        ),
    ]
}

fn failed_with(results: &[(&'static str, String)], error: ChainError) {
    let expected = format!("{error} / {error:?}");
    for (method, result) in results {
        assert_eq!(result, &expected, "{method}");
    }
}

/// Regression caught: one broken provider of three stopping sales.
#[tokio::test]
async fn one_of_three_may_be_down() {
    let shop = shop(3).await;
    let healthy = every_method(&shop).await;
    for broken in 0..3 {
        shop.stand.fault(broken, |f| f.garbage = true);
        assert_eq!(every_method(&shop).await, healthy, "{broken}");
        let (signed, _) = shop.payment(0, 1);
        assert!(shop.chain.send(&signed.raw).await >= 1);
        shop.stand.state().pool.clear();
        shop.stand.heal();
    }
}

/// Regression caught: falling back to one provider's word when the other is gone.
#[tokio::test]
async fn one_of_two_down_is_no_answer() {
    let shop = shop(2).await;
    shop.stand.fault(1, |f| f.garbage = true);
    failed_with(&every_method(&shop).await, ChainError::NoAnswer);
    // With one provider configured, its word is taken.
    let alone = Chain::new(&shop.stand.rpc()[..1], shop.stand.roots.clone()).unwrap();
    assert_eq!(alone.number(shop.key.address()).await, Ok(0));
    assert!(alone.view(shop.key.address()).await.is_ok());
    assert_eq!(alone.check(&domain()).await, Ok(()));
}

/// Regression caught: a provider that stopped following the chain being believed, so fees and
/// balances of the past are used.
#[tokio::test]
async fn a_stale_or_distant_head_does_not_count() {
    let shop = shop(2).await;
    let wallet = shop.key.address();
    shop.stand.fault(1, |f| f.lag = 5);
    let view = shop.chain.view(wallet).await.unwrap();
    assert_eq!(
        view.head, 95,
        "five behind still agrees, and the lower is taken"
    );
    shop.stand.fault(1, |f| f.lag = 6);
    assert_eq!(shop.chain.view(wallet).await, Err(ChainError::NoAgreement));
    shop.stand.heal();
    for i in 0..2 {
        shop.stand.fault(i, |f| f.stale = 31);
    }
    // Both say the same, and both are behind the clock.
    assert_eq!(shop.chain.view(wallet).await, Err(ChainError::NoAgreement));
    for i in 0..2 {
        shop.stand.fault(i, |f| f.stale = 25);
    }
    assert!(shop.chain.view(wallet).await.is_ok());

    let one = self::shop(1).await;
    one.stand.fault(0, |f| f.stale = 31);
    let view = one.chain.view(one.key.address()).await;
    assert_eq!(
        view,
        Err(ChainError::NoAgreement),
        "one provider must be fresh too"
    );
}

/// Regression caught: the lower fee or the higher balance taken, so a transaction is signed
/// that does not get mined or cannot be paid for.
#[tokio::test]
async fn the_highest_fee_is_taken() {
    let shop = shop(2).await;
    let wallet = shop.key.address();
    for high in 0..2 {
        shop.stand.heal();
        shop.stand.fault(high, |f| {
            f.base_fee = Some(9_000_000);
            f.tip = Some(2_000_000);
            f.say("eth_getBalance", json!("0x3e8"));
            f.say("0x70a08231", json!(format!("0x{:064x}", 77)));
            f.say("0xf1c7a58b", json!(format!("0x{:064x}", 1_000_000)));
            f.say("0x275aedd2", json!(format!("0x{:064x}", 50)));
        });
        let view = shop.chain.view(wallet).await.unwrap();
        assert_eq!(view.base_fee, 9_000_000);
        assert_eq!(view.tip, 2_000_000);
        assert_eq!(view.balance, 1000, "the lowest balance");
        let tokens = shop.chain.token_balance(TOKEN, shop.payer.address).await;
        assert_eq!(tokens, Ok(77), "the lowest balance");
        let extra = shop.chain.extra_fees(400, 150_000).await;
        assert_eq!(extra, Ok(2 * 1_000_050), "twice the higher of both fees");
    }
    shop.stand.heal();
    let extra = shop.chain.extra_fees(400, 150_000).await;
    assert_eq!(extra, Ok(2 * 141_313));
}

/// Regression caught: a finality that one provider alone moves forward, or that never
/// advances because two providers are a block apart.
#[tokio::test]
async fn the_lower_finalized_block_is_taken() {
    let shop = shop(2).await;
    shop.stand.state().finalized = 90;
    assert_eq!(shop.chain.finalized().await.map(|b| b.0), Ok(90));
    for behind in 0..2 {
        shop.stand.heal();
        shop.stand.fault(behind, |f| f.lag = 20);
        assert_eq!(shop.chain.finalized().await.map(|b| b.0), Ok(80));
    }
}

/// Regression caught: a provider filling the helper's memory.
#[tokio::test]
async fn an_oversized_answer_is_cut_off() {
    let shop = shop(2).await;
    shop.stand.fault(1, |f| f.padding = 200 * 1024);
    assert_eq!(shop.chain.number(shop.key.address()).await, Ok(0));
    shop.stand.fault(1, |f| f.padding = 256 * 1024);
    failed_with(&every_method(&shop).await, ChainError::NoAnswer);
}

/// Regression caught: every call waiting for the slowest provider, past what anvil waits.
#[tokio::test]
async fn a_slow_provider_does_not_hold_the_others() {
    let shop = shop(3).await;
    shop.stand.fault(2, |f| f.hang = true);
    let start = Instant::now();
    let results = every_method(&shop).await;
    let (signed, _) = shop.payment(0, 1);
    assert_eq!(shop.chain.send(&signed.raw).await, 2);
    assert!(start.elapsed() < Duration::from_secs(1), "{results:?}");

    // With nobody left to agree with, it gives up at its own limit.
    shop.stand.fault(1, |f| f.hang = true);
    let start = Instant::now();
    let view = shop.chain.view(shop.key.address()).await;
    assert_eq!(view, Err(ChainError::NoAnswer));
    let number = shop.chain.number(shop.key.address()).await;
    assert_eq!(number, Err(ChainError::NoAnswer));
    let took = start.elapsed();
    assert!(took >= Duration::from_secs(3), "{took:?}");
    // One more limit's wait, from calls made in turn or a retry past it, would be 4.5 s.
    assert!(took < Duration::from_millis(4400), "{took:?}");
}

/// Regression caught: the helper starting on another chain or for another token, where every
/// signature it checks means something else.
#[tokio::test]
async fn a_wrong_chain_or_token_is_named() {
    let shop = shop(2).await;
    assert_eq!(shop.chain.check(&domain()).await, Ok(()));
    let separator = format!("0x{}", "11".repeat(32));
    for wrong in 0..2 {
        shop.stand.heal();
        shop.stand
            .fault(wrong, |f| f.say("eth_chainId", json!("0x2105")));
        assert_eq!(
            shop.chain.check(&domain()).await,
            Err(ChainError::WrongChain)
        );
        shop.stand.heal();
        shop.stand
            .fault(wrong, |f| f.say("0x3644e515", json!(separator)));
        assert_eq!(
            shop.chain.check(&domain()).await,
            Err(ChainError::WrongToken)
        );
    }
    // An address with no contract answers with nothing.
    shop.stand.heal();
    let nothing = Domain {
        token: Address([0x99; 20]),
        ..domain()
    };
    assert_eq!(
        shop.chain.check(&nothing).await,
        Err(ChainError::WrongToken)
    );
    let other_name = Domain {
        name: "USD Coin".to_owned(),
        ..domain()
    };
    assert_eq!(
        shop.chain.check(&other_name).await,
        Err(ChainError::WrongToken)
    );
}

/// Regression caught: a provider's text reaching a log through an error.
#[tokio::test]
async fn nothing_a_provider_says_reaches_an_error() {
    let shop = shop(2).await;
    let said = "\u{1b}[2Jexecution failed\r\nSECRET-TEXT";
    for i in 0..2 {
        shop.stand.fault(i, |f| {
            for method in [
                "eth_chainId",
                "eth_call",
                "eth_getBlockByNumber",
                "eth_getTransactionCount",
                "eth_getTransactionReceipt",
                "eth_getBalance",
                "eth_getCode",
                "eth_sendRawTransaction",
            ] {
                f.says
                    .insert(method.to_owned(), Say::Error(-32000, said.to_owned()));
            }
        });
    }
    failed_with(&every_method(&shop).await, ChainError::NoAnswer);
    for error in [
        ChainError::NoAgreement,
        ChainError::NoAnswer,
        ChainError::WrongChain,
        ChainError::WrongToken,
    ] {
        let text = format!("{error} {error:?}");
        assert!(text.chars().all(|c| !c.is_control()), "{text}");
    }
    let (signed, _) = shop.payment(0, 1);
    assert_eq!(shop.chain.send(&signed.raw).await, 0);
}

/// Regression caught: only a revert means the payment fails; a provider's trouble taken for
/// one would refuse good payments as bad ones.
#[tokio::test]
async fn only_a_revert_means_it_would_fail() {
    let shop = shop(2).await;
    let (_, data) = shop.payment(0, 1);
    assert_eq!(shop.simulate(&data).await, Ok(true));
    shop.stand.state().tokens.insert(shop.payer.address, 0);
    assert_eq!(shop.simulate(&data).await, Ok(false));
    for i in 0..2 {
        shop.stand.fault(i, |f| {
            f.says.insert(
                "eth_call".to_owned(),
                Say::Error(-32000, "header not found".to_owned()),
            );
        });
    }
    assert_eq!(shop.simulate(&data).await, Err(ChainError::NoAnswer));
    // A node's answer for a revert without code 3.
    for i in 0..2 {
        shop.stand.fault(i, |f| {
            f.says.insert(
                "eth_call".to_owned(),
                Say::Error(-32000, "execution reverted".to_owned()),
            );
        });
    }
    assert_eq!(shop.simulate(&data).await, Ok(false));
}

/// Regression caught: a delegation, or any code, not seen, or `0x` taken for some.
#[tokio::test]
async fn code_at_an_account_is_seen() {
    let shop = shop(2).await;
    let from = shop.payer.address;
    assert_eq!(shop.chain.has_code(from).await, Ok(false));
    let delegation = [vec![0xef, 0x01, 0x00], vec![0xde; 20]].concat();
    shop.stand.state().code.insert(from, delegation);
    assert_eq!(shop.chain.has_code(from).await, Ok(true));
    shop.stand.fault(1, |f| f.say("eth_getCode", json!("0x")));
    let one_says_none = shop.chain.has_code(from).await;
    assert_eq!(one_says_none, Err(ChainError::NoAgreement));
}

/// Regression caught: an authorization the token has used up taken for a free one.
#[tokio::test]
async fn a_used_authorization_is_seen() {
    let shop = shop(2).await;
    let from = shop.payer.address;
    assert_eq!(shop.chain.used(TOKEN, from, &[1; 32]).await, Ok(false));
    shop.pay().await;
    assert_eq!(shop.chain.used(TOKEN, from, &[1; 32]).await, Ok(true));
    assert_eq!(shop.chain.token_balance(TOKEN, from).await, Ok(2 * PRICE));
    assert_eq!(shop.chain.token_balance(TOKEN, SHOP).await, Ok(PRICE));
    for i in 0..2 {
        shop.stand
            .fault(i, |f| f.say("eth_call", json!(format!("0x{:064x}", 2))));
    }
    let used = shop.chain.used(TOKEN, from, &[1; 32]).await;
    assert_eq!(used, Err(ChainError::NoAnswer), "2 is not a yes or a no");
}

/// Regression caught: a number that is already taken in the pool being used again, and two
/// providers a moment apart being taken for disagreement.
#[tokio::test]
async fn the_number_counts_pending_ones_and_is_asked_again() {
    let shop = shop(2).await;
    let wallet = shop.key.address();
    let (signed, _) = shop.payment(0, 1);
    assert_eq!(shop.chain.send(&signed.raw).await, 2);
    assert_eq!(shop.chain.number(wallet).await, Ok(1));

    shop.stand.heal();
    shop.stand
        .fault(1, |f| f.say("eth_getTransactionCount", json!("0x0")));
    let chain = &shop.chain;
    let later = async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        shop.stand.heal();
    };
    let (number, ()) = tokio::join!(chain.number(wallet), later);
    assert_eq!(number, Ok(1));
}

/// Regression caught: a send counted that nobody holds, or one that a node already holds
/// taken as lost.
#[tokio::test]
async fn send_counts_who_holds_it() {
    let shop = shop(2).await;
    let (signed, _) = shop.payment(0, 1);
    assert_eq!(shop.chain.send(&signed.raw).await, 2);
    assert_eq!(shop.chain.send(&signed.raw).await, 2, "already known");
    for known in [
        "AlreadyKnown",
        "known transaction: 0x12",
        "Transaction already imported.",
    ] {
        for i in 0..2 {
            shop.stand.fault(i, |f| {
                f.says.insert(
                    "eth_sendRawTransaction".to_owned(),
                    Say::Error(-32000, known.to_owned()),
                );
            });
        }
        assert_eq!(shop.chain.send(&signed.raw).await, 2, "{known}");
    }
    for refused in ["nonce too low", "unknown transaction type"] {
        for i in 0..2 {
            shop.stand.fault(i, |f| {
                f.says.insert(
                    "eth_sendRawTransaction".to_owned(),
                    Say::Error(-32000, refused.to_owned()),
                );
            });
        }
        assert_eq!(shop.chain.send(&signed.raw).await, 0, "{refused}");
    }
    shop.stand.heal();
    shop.stand.state().pool.clear();
    shop.stand.fault(0, |f| f.refuse_sends = true);
    assert_eq!(shop.chain.send(&signed.raw).await, 1);
    assert_eq!(shop.stand.state().pool.len(), 1);
}

/// Regression caught: a provider that is slow to take a transaction being cut off when
/// `send` returns, so that it never gets it.
#[tokio::test]
async fn a_send_reaches_every_provider() {
    let shop = shop(3).await;
    let delay = Duration::from_millis(600);
    shop.stand.fault(2, |f| f.delay = delay);
    let (signed, _) = shop.payment(0, 1);
    let start = Instant::now();
    assert_eq!(shop.chain.send(&signed.raw).await, 2);
    assert!(start.elapsed() < delay, "it did not wait for the slow one");
    let has_it = || {
        let asked = shop.stand.asked(2);
        asked.contains(&"eth_sendRawTransaction".to_owned())
    };
    assert!(!has_it());
    while !has_it() {
        assert!(start.elapsed() < Duration::from_secs(3), "never arrived");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// Regression caught: the day's budget counting less than the wallet paid, or a reverted
/// payment counted as paid.
#[tokio::test]
async fn a_receipt_tells_all_it_cost() {
    let shop = shop(2).await;
    let hash = shop.pay().await;
    let gas = u128::from(TRANSFER_GAS) * 6_000_000;
    let (_, _, cost, _) = mined(shop.chain.receipt(&hash).await.unwrap());
    assert_eq!(cost, gas + 141_313);
    let before = ETH - shop.stand.state().eth[&shop.key.address()];
    assert_eq!(cost, before, "what left the wallet");

    {
        let mut state = shop.stand.state();
        state.operator_scalar = 3;
        state.operator_constant = 11;
    }
    let (signed, _) = shop.payment(1, 2);
    shop.chain.send(&signed.raw).await;
    shop.stand.mine();
    let (_, _, cost, _) = mined(shop.chain.receipt(&signed.hash).await.unwrap());
    assert_eq!(
        cost,
        gas + 141_313 + u128::from(TRANSFER_GAS) * 3 * 100 + 11
    );

    // The same payment again reverts, and still costs.
    let (auth, signature) = shop.payer.pay(PRICE, 2);
    let again = shop.key.sign(&Transaction {
        chain_id: CHAIN_ID,
        number: 2,
        tip: 1_000_000,
        max_fee: 11_000_000,
        gas: 150_000,
        to: TOKEN,
        data: transfer_call(&auth, &signature),
    });
    shop.chain.send(&again.raw).await;
    shop.stand.mine();
    let (ok, _, cost, transfers) = mined(shop.chain.receipt(&again.hash).await.unwrap());
    assert!(!ok);
    assert!(cost > 0);
    assert_eq!(transfers, []);

    // The higher cost of two that otherwise agree.
    let lie = forged(&shop, &[9; 32]);
    let mut dearer = lie.clone();
    dearer["l1Fee"] = json!("0x1000");
    shop.stand
        .fault(0, |f| f.say("eth_getTransactionReceipt", lie));
    shop.stand
        .fault(1, |f| f.say("eth_getTransactionReceipt", dearer));
    let (_, _, cost, _) = mined(shop.chain.receipt(&[9; 32]).await.unwrap());
    assert_eq!(cost, 0x14ed8 * 0x5b8d80 + 0x1000);
}

/// Regression caught: a receipt that differs in what it moved, or one that is not of the
/// asked transaction, taken as the same.
#[tokio::test]
async fn a_receipt_must_match_in_what_counts() {
    let shop = shop(2).await;
    let hash = [9; 32];
    let good = forged(&shop, &hash);
    type Change = fn(&mut Value);
    let changes: [(&str, Change, ChainError); 7] = [
        (
            "status",
            |r| r["status"] = json!("0x0"),
            ChainError::NoAgreement,
        ),
        (
            "block",
            |r| r["blockNumber"] = json!("0x66"),
            ChainError::NoAgreement,
        ),
        (
            "value",
            |r| r["logs"][0]["data"] = json!(format!("0x{:064x}", 1)),
            ChainError::NoAgreement,
        ),
        (
            "token",
            |r| r["logs"][0]["address"] = json!(format!("0x{}", "22".repeat(20))),
            ChainError::NoAgreement,
        ),
        (
            "one more",
            |r| {
                let log = r["logs"][0].clone();
                r["logs"].as_array_mut().unwrap().push(log);
            },
            ChainError::NoAgreement,
        ),
        (
            "another transaction",
            |r| r["transactionHash"] = json!(format!("0x{}", "08".repeat(32))),
            ChainError::NoAnswer,
        ),
        (
            "unreadable transfer",
            |r| r["logs"][0]["data"] = json!(format!("0x{}", "f".repeat(64))),
            ChainError::NoAnswer,
        ),
    ];
    for (name, change, error) in changes {
        let mut other = good.clone();
        change(&mut other);
        let first = good.clone();
        shop.stand
            .fault(0, |f| f.say("eth_getTransactionReceipt", first));
        shop.stand
            .fault(1, |f| f.say("eth_getTransactionReceipt", other));
        assert_eq!(shop.chain.receipt(&hash).await, Err(error), "{name}");
    }
}

/// Regression caught: a provider named by an IPv6 address never being reached.
#[tokio::test]
async fn every_loopback_name_is_reached() {
    let stand = StandIn::start(3).await;
    for (i, url) in stand.rpc().chunks(1).enumerate() {
        let chain = Chain::new(url, stand.roots.clone()).unwrap();
        assert_eq!(chain.check(&domain()).await, Ok(()), "{i}");
    }
}

/// Regression caught: the stand-in itself letting through what a chain would not, which would
/// make every later test worth less.
#[tokio::test]
async fn the_stand_in_keeps_the_rules() {
    let shop = shop(1).await;
    let wallet = shop.key.address();
    // A forged signature, and a fee below the block's.
    let (auth, _) = shop.payer.pay(PRICE, 1);
    let (_, other) = Payer::new(8).pay(PRICE, 1);
    assert_eq!(
        shop.simulate(&transfer_call(&auth, &other)).await,
        Ok(false)
    );
    shop.stand.state().base_fee = 20_000_000;
    let (signed, _) = shop.payment(0, 1);
    assert_eq!(shop.chain.send(&signed.raw).await, 1);
    shop.stand.mine();
    assert_eq!(shop.chain.receipt(&signed.hash).await, Ok(Receipt::Unknown));
    shop.stand.state().base_fee = 5_000_000;
    shop.stand.mine_every(Duration::from_millis(20));
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(shop.chain.receipt(&signed.hash).await != Ok(Receipt::Unknown));
    assert_eq!(shop.chain.number(wallet).await, Ok(1));
    assert_eq!(shop.chain.send(&signed.raw).await, 0, "nonce too low");
}

/// Regression caught: a number a provider chose overflowing the helper's arithmetic, which
/// panics with overflow checks on.
#[tokio::test]
async fn the_largest_numbers_are_no_panic() {
    let shop = shop(2).await;
    let max = "0xffffffffffffffff";
    for i in 0..2 {
        shop.stand.fault(i, |f| {
            f.say(
                "eth_getBlockByNumber",
                json!({"number": max, "timestamp": max, "baseFeePerGas": "0x1"}),
            );
            let word = format!("0x{}{}", "0".repeat(32), "f".repeat(32));
            f.say("0xf1c7a58b", json!(word));
        });
    }
    let view = shop.chain.view(shop.key.address()).await;
    assert_eq!(view.map(|v| v.head), Ok(u64::MAX));
    let extra = shop.chain.extra_fees(400, 150_000).await;
    assert_eq!(extra, Err(ChainError::NoAnswer));
}

/// Regression caught: an honest provider that is slow never being heard, so that one fast
/// liar stops all sales although two agree.
#[tokio::test]
async fn a_slow_honest_provider_is_still_heard() {
    let shop = shop(3).await;
    shop.stand
        .fault(0, |f| f.say("eth_getTransactionCount", json!("0x7")));
    shop.stand
        .fault(2, |f| f.delay = Duration::from_millis(500));
    assert_eq!(shop.chain.number(shop.key.address()).await, Ok(0));
}

/// Regression caught: one provider of several making an authorization look used.
#[tokio::test]
async fn one_liar_cannot_mark_it_used() {
    for providers in [2, 3] {
        let shop = shop(providers).await;
        let yes = format!("0x{:064x}", 1);
        shop.stand.fault(0, |f| f.say("0xe94a0102", json!(yes)));
        let used = shop.chain.used(TOKEN, shop.payer.address, &[1; 32]).await;
        assert_eq!(used, outvoted(providers, false), "{providers}");
    }
}

/// Regression caught: a contract that is no such token, and says so by reverting, taken for
/// providers that are down.
#[tokio::test]
async fn a_token_that_reverts_is_the_wrong_token() {
    let shop = shop(2).await;
    let revert = |f: &mut Faults| {
        let reverted = Say::Error(3, "execution reverted".to_owned());
        f.says.insert("0x3644e515".to_owned(), reverted);
    };
    shop.stand.fault(0, revert);
    // One provider's word is not enough for this.
    assert_eq!(shop.chain.check(&domain()).await, Err(ChainError::NoAnswer));
    shop.stand.fault(1, revert);
    assert_eq!(
        shop.chain.check(&domain()).await,
        Err(ChainError::WrongToken)
    );
}

/// Regression caught: the stand-in accepting what the wallet cannot pay for, or taking less
/// from it than the receipt says, so later budget tests compare with a wrong balance.
#[tokio::test]
async fn the_stand_in_charges_every_fee() {
    let shop = shop(1).await;
    let wallet = shop.key.address();
    {
        let mut state = shop.stand.state();
        state.operator_scalar = 3;
        state.operator_constant = 11;
    }
    let (signed, _) = shop.payment(0, 1);
    let gas = 150_000 * 11_000_000;
    let all = gas + 141_313 + 150_000 * 3 * 100 + 11;
    shop.stand.state().eth.insert(wallet, all - 1);
    assert_eq!(shop.chain.send(&signed.raw).await, 0, "one wei short");
    shop.stand.state().eth.insert(wallet, all);
    assert_eq!(shop.chain.send(&signed.raw).await, 1);
    shop.stand.mine();
    let (_, _, cost, _) = mined(shop.chain.receipt(&signed.hash).await.unwrap());
    assert_eq!(all - shop.stand.state().eth[&wallet], cost);
}

/// Regression caught: a gas limit too small for the transfer passing the simulation.
#[tokio::test]
async fn the_stand_in_runs_out_of_gas() {
    let shop = shop(1).await;
    let (_, data) = shop.payment(0, 1);
    let call = |gas| shop.chain.simulate(shop.key.address(), TOKEN, &data, gas);
    assert_eq!(call(TRANSFER_GAS).await, Ok(true));
    assert_eq!(call(TRANSFER_GAS - 1).await, Err(ChainError::NoAnswer));
}

/// Regression caught: a call encoded with stray bytes above an address, a number or `v`
/// passing here and reverting on the real token.
#[tokio::test]
async fn the_stand_in_refuses_dirty_words() {
    let shop = shop(1).await;
    let (_, data) = shop.payment(0, 1);
    assert_eq!(shop.simulate(&data).await, Ok(true));
    // from, to, value, validAfter, validBefore and v.
    for word in [0, 1, 2, 3, 4, 6] {
        let mut dirty = data.clone();
        dirty[4 + 32 * word] ^= 1;
        assert_eq!(shop.simulate(&dirty).await, Ok(false), "{word}");
    }
}

/// Regression caught: the time window judged by the test machine's clock and not by the
/// block's, which is what the token sees.
#[tokio::test]
async fn the_stand_in_judges_time_by_the_block() {
    let shop = shop(1).await;
    let call = |after: u64, before: u64| {
        let (mut auth, _) = shop.payer.pay(PRICE, 1);
        auth.valid_after = after;
        auth.valid_before = before;
        transfer_call(&auth, &shop.payer.sign(&auth))
    };
    // The head is 20 seconds old.
    shop.stand.fault(0, |f| f.stale = 20);
    let expired_since = call(0, now() - 10);
    assert_eq!(shop.simulate(&expired_since).await, Ok(true));
    let valid_since = call(now() - 10, now() + 3600);
    assert_eq!(shop.simulate(&valid_since).await, Ok(false));
}
