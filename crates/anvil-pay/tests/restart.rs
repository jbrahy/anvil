//! Following up what was sent, and picking it up after a restart, against the stand-in chain.
//! Above all a payer is never charged twice and no payment is forgotten; one slow payment
//! stops sales only until its number is free.
//!
//! A restart here is a dropped engine and a new one on the same journal. Waits are for a
//! state, never for a time to have been short.

mod common {
    pub mod chain;
    pub mod wallet;
}

use anvil_pay::chain::Chain;
use anvil_pay::config::Config;
use anvil_pay::engine::{Engine, Timing, reason};
use anvil_pay::eth::{Address, Authorization, Hash, PayerSignature};
use anvil_pay::journal::{self, Journal, Outcome, Payment, Sabotage, State};
use anvil_x402::{OfferSettings, PaymentPayload, PaymentRequirements, SettleResponse, offer};
use common::chain::{CHAIN_ID, Payer, SHOP, StandIn, TOKEN, Tx, hex, now};
use common::wallet::{dir, key};
use serde_json::json;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio::time::sleep;

const PRICE: u128 = 10_000;
const ANVIL: Hash = [1; 32];
const ANOTHER: Hash = [2; 32];
/// What the stand-in's fees make of a first transaction: twice the base fee and the tip.
const FIRST_FEE: u128 = 11_000_000;
/// What goes beside the gas: twice the L1 fee.
const EXTRA: u128 = 2 * 141_313;
const NEVER: Duration = Duration::from_secs(3600);

/// Short waits. Replacing and cancelling are off unless a test asks for them. A test that
/// raises the fees replaces after 3 s: a fee reading is used again while under 2 s old.
fn quick() -> Timing {
    Timing {
        replace_after: NEVER,
        cancel_after: NEVER,
        tick: Duration::from_millis(100),
        young: Duration::ZERO,
        final_every: Duration::from_millis(200),
        retry: Duration::from_millis(100),
    }
}

fn replacing(replace_after: u64, cancel_after: u64) -> Timing {
    Timing {
        replace_after: Duration::from_secs(replace_after),
        cancel_after: Duration::from_secs(cancel_after),
        ..quick()
    }
}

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

fn payment(auth: &Authorization, s: &PayerSignature) -> PaymentPayload {
    let mut signature = [s.r, s.s].concat();
    signature.push(s.v);
    PaymentPayload {
        x402_version: 2,
        resource: None,
        accepted: required(),
        payload: json!({
            "signature": hex(&signature),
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

fn pay(payer: &Payer, nonce: u8) -> PaymentPayload {
    let (auth, signature) = payer.pay(PRICE, nonce);
    payment(&auth, &signature)
}

/// A payment valid for `seconds` only; at least 7, or verify has too little time left.
fn brief(payer: &Payer, nonce: u8, seconds: u64) -> (PaymentPayload, u64) {
    let (mut auth, _) = payer.pay(PRICE, nonce);
    auth.valid_before = now() + seconds;
    (payment(&auth, &payer.sign(&auth)), auth.valid_before)
}

struct Shop {
    stand: StandIn,
    payer: Payer,
    dir: TempDir,
}

async fn shop() -> Shop {
    let stand = StandIn::start(2).await;
    let payer = Payer::new(7);
    let dir = dir();
    stand.state().tokens.insert(payer.address, 100 * PRICE);
    let wallet = key(dir.path()).address();
    stand.state().eth.insert(wallet, 1_000_000_000_000_000);
    Shop { stand, payer, dir }
}

impl Shop {
    fn wallet(&self) -> Address {
        key(self.dir.path()).address()
    }

    /// The journal, once the engine before has let go of it.
    async fn open(&self) -> (Journal, State) {
        let by = Instant::now() + Duration::from_secs(10);
        loop {
            match Journal::open(self.dir.path(), self.wallet(), CHAIN_ID, now()) {
                Ok(opened) => return opened,
                Err(e) => assert!(Instant::now() < by, "{e}"),
            }
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn engine_with(
        &self,
        timing: Timing,
        config: impl FnOnce(&mut Config),
        before: impl FnOnce(&mut Journal),
    ) -> Arc<Engine> {
        let chain = Chain::new(&self.stand.rpc(), self.stand.roots.clone()).unwrap();
        let mut checked = self.stand.config();
        config(&mut checked);
        let (mut journal, state) = self.open().await;
        before(&mut journal);
        let key = key(self.dir.path());
        Arc::new(Engine::with_timing(
            checked, chain, key, journal, state, timing,
        ))
    }

    /// An engine that has started.
    async fn engine(&self, timing: Timing) -> Arc<Engine> {
        let engine = self.engine_with(timing, |_| {}, |_| {}).await;
        engine.started().await.unwrap();
        engine
    }

    fn journal(&self) -> State {
        journal::read(self.dir.path(), now()).unwrap().unwrap().2
    }

    fn kept(&self, nonce: u8) -> Payment {
        let state = self.journal();
        state
            .find(self.payer.address, &[nonce; 32])
            .unwrap()
            .clone()
    }

    fn sent(&self, nonce: u8) -> usize {
        let state = self.journal();
        let found = state.find(self.payer.address, &[nonce; 32]);
        found.map_or(0, |p| p.sent.len())
    }

    fn pool(&self) -> Vec<Tx> {
        self.stand.state().pool.clone()
    }

    /// Waits for the empty transaction to ourselves.
    async fn cancel_sent(&self) -> Tx {
        until("a cancel", || self.pool().iter().any(|t| t.data.is_empty())).await;
        let tx = self.pool().into_iter().find(|t| t.data.is_empty()).unwrap();
        assert_eq!((tx.to, tx.gas), (self.wallet(), 21_000));
        tx
    }

    async fn ended(&self, nonce: u8, how: Outcome) -> Payment {
        until("the end", || {
            let state = self.journal();
            let found = state.find(self.payer.address, &[nonce; 32]);
            found.is_some_and(|p| p.end.is_some())
        })
        .await;
        let payment = self.kept(nonce);
        assert_eq!(payment.end.unwrap().how, how);
        payment
    }

    fn holds(&self, holder: Address) -> u128 {
        self.stand.state().tokens.get(&holder).copied().unwrap_or(0)
    }

    fn mined(&self) -> u64 {
        let wallet = self.wallet();
        let numbers = &self.stand.state().numbers;
        numbers.get(&wallet).copied().unwrap_or(0)
    }

    /// Settles a new payment with blocks being made: sales go on.
    async fn sells(&self, engine: &Arc<Engine>, nonce: u8) {
        let call = start(engine, pay(&self.payer, nonce), ANVIL);
        until("sent", || self.sent(nonce) > 0).await;
        until("mined", || {
            self.stand.mine();
            call.is_finished()
        })
        .await;
        named(&call.await.unwrap(), None);
    }
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let by = Instant::now() + Duration::from_secs(20);
    while !done() {
        assert!(Instant::now() < by, "never: {what}");
        sleep(Duration::from_millis(20)).await;
    }
}

fn start(
    engine: &Arc<Engine>,
    payment: PaymentPayload,
    instance: Hash,
) -> JoinHandle<SettleResponse> {
    let engine = engine.clone();
    tokio::spawn(async move { engine.settle(&payment, &required(), &instance).await })
}

async fn ask(engine: &Engine, paid: &PaymentPayload) -> SettleResponse {
    engine.settle(paid, &required(), &ANVIL).await
}

#[track_caller]
fn named(answer: &SettleResponse, why: Option<&str>) -> String {
    assert_eq!(answer.error_reason.as_deref(), why, "{answer:?}");
    assert_eq!(answer.success, why.is_none(), "{answer:?}");
    assert_eq!(answer.transaction.len(), 66, "{answer:?}");
    answer.transaction.clone()
}

/// An answer about a payment that ended unpaid, naming the transaction that ended it. The
/// reason is one of two: by whether the engine had the end when asked, or learned it then.
#[track_caller]
fn unpaid(answer: &SettleResponse) -> String {
    let why = answer.error_reason.as_deref();
    let known = [reason::NONCE_USED, reason::TRANSACTION_FAILED];
    assert!(why.is_some_and(|w| known.contains(&w)), "{answer:?}");
    assert!(
        !answer.success && answer.transaction.len() == 66,
        "{answer:?}"
    );
    answer.transaction.clone()
}

#[track_caller]
fn unsigned(answer: &SettleResponse, why: &str) {
    assert_eq!(answer.error_reason.as_deref(), Some(why), "{answer:?}");
    assert!(answer.transaction.is_empty(), "{answer:?}");
}

/// Regression caught: a slow payment that stops sales for good, is sent under a second
/// number, or is answered by the hash that was never mined. The day's budget does not hold
/// back what frees the number.
#[tokio::test]
async fn a_stuck_payment_is_replaced_and_paid_once() {
    let shop = shop().await;
    let first_reserve = 150_000 * FIRST_FEE + EXTRA;
    let engine = shop
        .engine_with(
            replacing(3, 3600),
            |c| c.max_gas_per_day = 2 * first_reserve,
            |_| {},
        )
        .await;
    engine.started().await.unwrap();
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let first = shop.pool()[0].clone();
    // Above what was offered, so it is not mined; within the cap.
    shop.stand.state().base_fee = 12_000_000;
    shop.stand.mine();
    until("replaced", || shop.pool()[0].hash != first.hash).await;
    let second = shop.pool()[0].clone();
    assert_eq!((second.number, &second.data), (first.number, &first.data));
    assert!(second.max_fee >= first.max_fee * 5 / 4 && second.tip >= first.tip * 5 / 4);
    let reserve = 150_000 * second.max_fee + EXTRA;
    assert!(reserve <= shop.stand.config().max_fee_per_payment);
    assert!(reserve > 2 * first_reserve, "within the day: {reserve}");
    // What freed the number is counted in the day, which it has used up.
    unsigned(
        &ask(&engine, &pay(&shop.payer, 2)).await,
        reason::DAILY_LIMIT,
    );
    shop.stand.mine();
    let kept = shop.ended(1, Outcome::Paid).await;
    assert!(kept.sent.len() >= 2 && kept.end.unwrap().hash != first.hash);
    call.await.unwrap();
    let answer = named(&ask(&engine, &paid).await, None);
    assert_eq!(answer, hex(&kept.end.unwrap().hash));
    assert_eq!((shop.holds(SHOP), shop.mined()), (PRICE, 1));
    let other = engine.settle(&paid, &required(), &ANOTHER).await;
    named(&other, Some(reason::NONCE_USED));
    // Sales resume by themselves, once the reading of the high fees is too old to be used.
    shop.stand.state().base_fee = 5_000_000;
    sleep(Duration::from_millis(2100)).await;
    shop.sells(&engine, 3).await;
    assert_eq!(shop.holds(SHOP), 2 * PRICE);
}

/// Regression caught: only the newest hash watched, so that a payment mined by an older one
/// stays open, or is sent again.
#[tokio::test]
async fn the_first_hash_may_still_be_the_one_mined() {
    let shop = shop().await;
    let engine = shop.engine(replacing(1, 3600)).await;
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let first = shop.pool()[0].hash;
    until("replaced", || shop.sent(1) >= 2).await;
    until("in the pool", || shop.pool()[0].hash != first).await;
    // Replaced and not mined: nothing new behind it.
    unsigned(&ask(&engine, &pay(&shop.payer, 2)).await, reason::BUSY);
    {
        let mut chain = shop.stand.state();
        chain.restore(first);
        chain.mine();
    }
    let kept = shop.ended(1, Outcome::Paid).await;
    assert_eq!(kept.end.unwrap().hash, first);
    call.await.unwrap();
    assert_eq!(named(&ask(&engine, &paid).await, None), hex(&first));
    assert_eq!((shop.holds(SHOP), shop.mined()), (PRICE, 1));
}

/// Regression caught: a payment mined after its cancel went out taken for cancelled, and
/// the customer told to pay again.
#[tokio::test]
async fn a_payment_mined_after_the_cancel_went_out_is_paid() {
    let shop = shop().await;
    let engine = shop.engine(replacing(3, 1)).await;
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let first = shop.pool()[0].hash;
    shop.stand.state().base_fee = 40_000_000;
    shop.cancel_sent().await;
    // While pending, the answer names the payment's own transaction, not the cancel.
    assert_eq!(
        named(&call.await.unwrap(), Some(reason::PENDING)),
        hex(&first)
    );
    assert_eq!(
        named(&ask(&engine, &paid).await, Some(reason::PENDING)),
        hex(&first)
    );
    {
        let mut chain = shop.stand.state();
        chain.base_fee = 5_000_000;
        chain.restore(first);
        chain.mine();
    }
    shop.ended(1, Outcome::Paid).await;
    assert_eq!(named(&ask(&engine, &paid).await, None), hex(&first));
}

/// Regression caught: a fee above the cap paid to get a payment mined; and a number that is
/// never freed when the going fee is above the cap.
#[tokio::test]
async fn no_replacement_above_the_cap() {
    let shop = shop().await;
    let engine = shop.engine(replacing(3, 2)).await;
    let cap = shop.stand.config().max_fee_per_payment;
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    shop.stand.state().base_fee = 40_000_000;
    let cancel = shop.cancel_sent().await;
    assert!(
        21_000 * cancel.max_fee + EXTRA <= 2 * cap,
        "{}",
        cancel.max_fee
    );
    // No second transfer was ever offered: none would have fitted.
    let state = shop.kept(1);
    assert_eq!(state.sent.iter().filter(|s| !s.cancel).count(), 1);
    shop.stand.mine();
    let kept = shop.ended(1, Outcome::Cancelled).await;
    assert!(
        !shop.journal().blocked(shop.payer.address, now()),
        "blocked"
    );
    call.await.unwrap();
    let after = unpaid(&ask(&engine, &paid).await);
    assert_eq!(after, hex(&kept.end.unwrap().hash));
    assert_eq!((shop.holds(SHOP), shop.mined()), (0, 1));
    shop.stand.state().base_fee = 5_000_000;
    // Until the reading of the high fees is too old to be used again.
    sleep(Duration::from_millis(2100)).await;
    shop.sells(&engine, 2).await;
}

/// Regression caught: replacements that climb past the cap, or a cancel past twice the cap.
#[tokio::test]
async fn replacements_stop_at_the_cap() {
    let shop = shop().await;
    let engine = shop.engine(replacing(0, 1)).await;
    let cap = shop.stand.config().max_fee_per_payment;
    let call = start(&engine, pay(&shop.payer, 1), ANVIL);
    shop.cancel_sent().await;
    let mut all = shop.stand.state().displaced.clone();
    all.extend(shop.pool());
    let (cancels, payments): (Vec<Tx>, Vec<Tx>) = all.into_iter().partition(|t| t.data.is_empty());
    assert!(payments.len() >= 4, "{}", payments.len());
    for tx in &payments {
        assert!(150_000 * tx.max_fee + EXTRA <= cap, "{}", tx.max_fee);
    }
    for tx in &cancels {
        assert!(21_000 * tx.max_fee + EXTRA <= 2 * cap, "{}", tx.max_fee);
    }
    call.await.unwrap();
}

/// Regression caught: an authorization that expired in the queue blocking every later sale.
/// Sales stop when it expires, and resume when the cancel is mined.
#[tokio::test]
async fn an_expired_one_is_cancelled_and_sales_resume() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    let (paid, valid_before) = brief(&shop.payer, 1, 8);
    let call = start(&engine, paid.clone(), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    // Still in its time: nothing is cancelled.
    until("close to expiry", || now() + 2 >= valid_before).await;
    assert_eq!(shop.sent(1), 1);
    let cancel = shop.cancel_sent().await;
    assert!(now() >= valid_before);
    assert_eq!(cancel.number, 0);
    unsigned(&ask(&engine, &pay(&shop.payer, 2)).await, reason::BUSY);
    shop.stand.mine();
    shop.ended(1, Outcome::Cancelled).await;
    assert!(!shop.journal().blocked(shop.payer.address, now()));
    call.await.unwrap();
    unpaid(&ask(&engine, &paid).await);
    shop.sells(&engine, 3).await;
    assert_eq!(shop.holds(SHOP), PRICE);
    // Every outcome is looked at once final.
    {
        let mut chain = shop.stand.state();
        chain.mine();
        let head = chain.head;
        chain.finalized = head;
        chain.times.insert(head, now() + 120);
    }
    until("looked at", || shop.journal().unchecked().count() == 0).await;
    assert_eq!(shop.kept(1).there, Some(true));
    assert_eq!(shop.kept(3).there, Some(true));
}

/// Regression caught: a cancel or replacement sent while a provider says an earlier
/// transaction of the number is mined.
#[tokio::test]
async fn nothing_is_signed_while_one_may_be_mined() {
    let shop = shop().await;
    let engine = shop.engine(replacing(2, 3600)).await;
    let call = start(&engine, pay(&shop.payer, 1), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let receipt = json!({
        "transactionHash": hex(&shop.pool()[0].hash), "status": "0x1", "blockNumber": "0x65",
        "gasUsed": "0x1", "effectiveGasPrice": "0x1", "logs": [],
    });
    shop.stand
        .fault(1, |f| f.say("eth_getTransactionReceipt", receipt));
    let asked = || {
        let methods = shop.stand.asked(1);
        let of_fees = methods.iter().filter(|m| *m == "eth_maxPriorityFeePerGas");
        of_fees.count()
    };
    let before = asked();
    // It is due: the fees are asked for, again and again.
    until("tried", || asked() >= before + 2).await;
    assert_eq!(shop.sent(1), 1);
    shop.stand.heal();
    until("replaced", || shop.sent(1) == 2).await;
    call.await.unwrap();
}

/// Regression caught: later numbers replaced because the first is stuck.
#[tokio::test]
async fn later_numbers_wait_for_the_first() {
    let shop = shop().await;
    let engine = shop.engine(replacing(3, 3600)).await;
    let first = start(&engine, pay(&shop.payer, 1), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let second = start(&engine, pay(&shop.payer, 2), ANVIL);
    until("sent", || shop.pool().len() == 2).await;
    until("replaced twice", || shop.sent(1) >= 3).await;
    assert_eq!(shop.sent(2), 1);
    shop.stand.mine();
    shop.ended(1, Outcome::Paid).await;
    shop.ended(2, Outcome::Paid).await;
    for call in [first, second] {
        call.await.unwrap();
    }
    assert_eq!((shop.holds(SHOP), shop.mined()), (2 * PRICE, 2));
}

/// Regression caught: a revert inside the window, seen only after it, recorded as too late,
/// so that the payer who caused it is not blocked.
#[tokio::test]
async fn a_revert_is_judged_by_when_it_was_mined() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    let (paid, valid_before) = brief(&shop.payer, 1, 8);
    for provider in [0, 1] {
        shop.stand.fault(provider, |f| {
            f.say("eth_getTransactionReceipt", json!("none"));
        });
    }
    let call = start(&engine, paid, ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    shop.stand.state().tokens.insert(shop.payer.address, 0);
    shop.stand.mine();
    call.await.unwrap();
    until("expired", || now() > valid_before).await;
    shop.stand.heal();
    shop.ended(1, Outcome::Failed).await;
    assert!(shop.journal().blocked(shop.payer.address, now()));
}

/// Regression caught: with nothing to do, providers asked all the same; with 16 open, a
/// receipt asked for each at every round.
#[tokio::test]
async fn following_up_asks_little() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    let before = shop.stand.calls();
    sleep(Duration::from_millis(500)).await;
    assert_eq!(shop.stand.calls(), before, "idle");
    let calls: Vec<_> = (1..=16)
        .map(|n| start(&engine, pay(&shop.payer, n), ANVIL))
        .collect();
    for call in calls {
        named(&call.await.unwrap(), Some(reason::PENDING));
    }
    let asked = shop.stand.asked(0).len();
    until("some rounds", || shop.stand.asked(0).len() >= asked + 5).await;
    let since = shop.stand.asked(0).split_off(asked);
    assert!(
        since.iter().all(|m| m == "eth_getTransactionCount"),
        "{since:?}"
    );
}

/// Regression caught: a block dropped after the page was served that nobody hears of, or a
/// payment looked at before its block is final.
#[tokio::test]
async fn a_payment_gone_after_finality_is_reported() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    shop.sells(&engine, 1).await;
    shop.sells(&engine, 2).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(shop.journal().unchecked().count(), 2, "not final yet");
    let hash = shop.kept(1).end.unwrap().hash;
    {
        let mut chain = shop.stand.state();
        chain.forget(hash);
        chain.mine();
        let head = chain.head;
        chain.finalized = head;
        chain.times.insert(head, now() + 120);
    }
    until("looked at", || shop.journal().unchecked().count() == 0).await;
    assert_eq!(shop.kept(1).there, Some(false));
    assert_eq!(shop.kept(2).there, Some(true));
}

/// Regression caught: two programs signing with one key, each taking the other's numbers.
#[tokio::test]
async fn another_user_of_the_key_stops_the_start() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    shop.sells(&engine, 1).await;
    drop(engine);
    shop.stand.state().numbers.insert(shop.wallet(), 5);
    let engine = shop.engine_with(quick(), |_| {}, |_| {}).await;
    let why = engine.started().await.unwrap_err();
    assert!(
        why.contains("another program uses this key")
            && why.contains("line of the journal was lost")
            && why.contains("docs/anvil-pay.md"),
        "{why}"
    );
    unsigned(
        &ask(&engine, &pay(&shop.payer, 2)).await,
        reason::UNAVAILABLE,
    );
    assert!(shop.pool().is_empty());
}

/// Regression caught: a wallet that sent transactions before this journal began, refused for
/// ever.
#[tokio::test]
async fn a_used_wallet_starts_a_new_journal() {
    let shop = shop().await;
    shop.stand.state().numbers.insert(shop.wallet(), 5);
    let engine = shop.engine(quick()).await;
    shop.sells(&engine, 1).await;
    assert_eq!(shop.kept(1).number, 5);
}

/// Regression caught: a start that gives up, or takes money, while the providers are down.
#[tokio::test]
async fn providers_down_at_the_start_are_waited_for() {
    let shop = shop().await;
    for provider in [0, 1] {
        shop.stand.fault(provider, |f| f.garbage = true);
    }
    let engine = shop.engine_with(quick(), |_| {}, |_| {}).await;
    unsigned(
        &ask(&engine, &pay(&shop.payer, 1)).await,
        reason::CHAIN_UNAVAILABLE,
    );
    assert!(shop.stand.calls() > 4, "not tried again");
    shop.stand.heal();
    engine.started().await.unwrap();
    shop.sells(&engine, 2).await;
}

/// Regression caught: a token or chain that is not as configured, waited for for ever.
#[tokio::test]
async fn a_wrong_token_stops_the_start() {
    let shop = shop().await;
    let engine = shop
        .engine_with(quick(), |c| c.asset_name = "Other".to_owned(), |_| {})
        .await;
    assert!(engine.started().await.is_err());
}

/// Regression caught: a payment taken before the open ones have been looked at.
#[tokio::test]
async fn nothing_is_signed_before_the_open_ones_are_looked_at() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    let call = start(&engine, pay(&shop.payer, 1), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    call.await.unwrap();
    drop(engine);
    for provider in [0, 1] {
        shop.stand.fault(provider, |f| {
            f.say("eth_getTransactionReceipt", json!("none"));
        });
    }
    let engine = shop.engine_with(quick(), |_| {}, |_| {}).await;
    unsigned(
        &ask(&engine, &pay(&shop.payer, 2)).await,
        reason::UNAVAILABLE,
    );
    assert_eq!(shop.journal().open().count(), 1);
    shop.stand.heal();
    engine.started().await.unwrap();
    shop.sells(&engine, 3).await;
}

/// Regression caught: what was mined while the helper was down forgotten, or sent again.
#[tokio::test]
async fn what_was_mined_while_down_is_recorded_at_the_start() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    drop(engine);
    call.await.unwrap();
    shop.stand.mine();
    let engine = shop.engine(quick()).await;
    named(&ask(&engine, &paid).await, None);
    assert_eq!((shop.holds(SHOP), shop.mined()), (PRICE, 1));
}

/// Regression caught: an authorization that expired while the helper was down sent again,
/// or left holding its number.
#[tokio::test]
async fn what_expired_while_down_is_cancelled_at_the_start() {
    let shop = shop().await;
    for provider in [0, 1] {
        shop.stand.fault(provider, |f| f.refuse_sends = true);
    }
    let engine = shop.engine(quick()).await;
    let (paid, valid_before) = brief(&shop.payer, 1, 8);
    named(&ask(&engine, &paid).await, Some(reason::PENDING));
    drop(engine);
    until("expired", || now() > valid_before).await;
    shop.stand.heal();
    let engine = shop.engine(quick()).await;
    shop.cancel_sent().await;
    assert!(shop.pool().iter().all(|t| t.data.is_empty()));
    shop.stand.mine();
    shop.ended(1, Outcome::Cancelled).await;
    shop.sells(&engine, 2).await;
}

/// Regression caught: a write reported failed whose line is on the disk: sent at once all
/// the same, forgotten after the restart, or charged twice.
#[tokio::test]
async fn a_line_that_survived_a_failed_write_is_charged_once() {
    let shop = shop().await;
    let engine = shop
        .engine_with(
            replacing(0, 0),
            |_| {},
            |journal| journal.sabotage(0, Sabotage::FailOnceWritten),
        )
        .await;
    engine.started().await.unwrap();
    let paid = pay(&shop.payer, 1);
    // Named, so anvil does not let the customer pay again.
    let hash = named(&ask(&engine, &paid).await, Some(reason::PENDING));
    unsigned(
        &ask(&engine, &pay(&shop.payer, 2)).await,
        reason::UNAVAILABLE,
    );
    // The follow-up runs, round after round, and sends nothing that may not be on the disk.
    let rounds = || {
        let methods = shop.stand.asked(0);
        let counts = methods.iter().filter(|m| *m == "eth_getTransactionCount");
        counts.count()
    };
    let before = rounds();
    until("some rounds", || rounds() >= before + 5).await;
    assert!(shop.pool().is_empty());
    assert_eq!(shop.sent(1), 1);
    drop(engine);

    let engine = shop.engine(quick()).await;
    until("sent again", || shop.pool().len() == 1).await;
    assert_eq!(hex(&shop.pool()[0].hash), hash);
    shop.stand.mine();
    shop.ended(1, Outcome::Paid).await;
    assert_eq!(named(&ask(&engine, &paid).await, None), hash);
    let other = engine.settle(&paid, &required(), &ANOTHER).await;
    named(&other, Some(reason::NONCE_USED));
    assert_eq!((shop.holds(SHOP), shop.mined()), (PRICE, 1));
    shop.sells(&engine, 3).await;
    assert_eq!(shop.kept(3).number, 1);
}

/// Regression caught: a replacement sent that is not on disk; anything new signed once the
/// journal has failed; or the watching stopped with it.
#[tokio::test]
async fn a_failed_journal_signs_nothing_more_and_still_learns() {
    let shop = shop().await;
    // The payment's line is written; the replacement's is not.
    let engine = shop
        .engine_with(
            replacing(1, 3600),
            |_| {},
            |journal| journal.sabotage(1, Sabotage::Fail),
        )
        .await;
    engine.started().await.unwrap();
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let first = shop.pool()[0].hash;
    named(&call.await.unwrap(), Some(reason::PENDING));
    assert_eq!(shop.pool()[0].hash, first);
    assert!(shop.stand.state().displaced.is_empty());
    unsigned(
        &ask(&engine, &pay(&shop.payer, 2)).await,
        reason::UNAVAILABLE,
    );
    shop.stand.mine();
    let mut answer = ask(&engine, &paid).await;
    while !answer.success {
        answer = ask(&engine, &paid).await;
    }
    assert_eq!(named(&answer, None), hex(&first));
}

/// Regression caught: sales going on with nothing following them up.
#[tokio::test]
async fn a_follow_up_that_panics_stops_new_payments() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    engine.crash_follower();
    sleep(Duration::from_millis(500)).await;
    unsigned(
        &ask(&engine, &pay(&shop.payer, 1)).await,
        reason::UNAVAILABLE,
    );
}

/// Regression caught: a panic in a write that nothing tries again going unnoticed, and more
/// signed into a journal left in doubt.
#[tokio::test]
async fn a_panic_in_a_follow_up_write_stops_new_payments() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    shop.sells(&engine, 1).await;
    drop(engine);
    {
        let mut chain = shop.stand.state();
        chain.mine();
        let head = chain.head;
        chain.finalized = head;
        chain.times.insert(head, now() + 120);
    }
    // The one write left is the look once final, and it panics; it is made once an hour.
    let once = Timing {
        final_every: NEVER,
        ..quick()
    };
    let engine = shop
        .engine_with(once, |_| {}, |journal| journal.sabotage(0, Sabotage::Panic))
        .await;
    engine.started().await.unwrap();
    until("looked", || {
        let methods = shop.stand.asked(0);
        methods.iter().any(|m| m == "eth_getBlockByNumber")
            && shop.stand.params(0).iter().any(|p| p[0] == "finalized")
    })
    .await;
    sleep(Duration::from_secs(1)).await;
    unsigned(
        &ask(&engine, &pay(&shop.payer, 2)).await,
        reason::UNAVAILABLE,
    );
}

/// Regression caught: a start that goes on because one provider lags behind another that has
/// the wallet ahead of the journal, and signs a number already used.
#[tokio::test]
async fn providers_that_differ_on_the_number_hold_the_start() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    shop.sells(&engine, 1).await;
    drop(engine);
    shop.stand
        .fault(1, |f| f.say("eth_getTransactionCount", json!("0x5")));
    let engine = shop.engine_with(quick(), |_| {}, |_| {}).await;
    let held = tokio::time::timeout(Duration::from_secs(1), engine.started()).await;
    assert!(held.is_err(), "{held:?}");
    unsigned(
        &ask(&engine, &pay(&shop.payer, 2)).await,
        reason::UNAVAILABLE,
    );
    assert!(shop.pool().is_empty());
    shop.stand
        .fault(0, |f| f.say("eth_getTransactionCount", json!("0x5")));
    let why = engine.started().await.unwrap_err();
    assert!(why.contains("another program uses this key"), "{why}");
}

/// Regression caught: a payment recorded as cancelled, then collected after all when the
/// block is dropped, and recorded as if nothing had changed.
#[tokio::test]
async fn a_cancelled_payment_collected_after_all_is_noticed() {
    let shop = shop().await;
    let engine = shop.engine(replacing(3, 1)).await;
    let call = start(&engine, pay(&shop.payer, 1), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let first = shop.pool()[0].hash;
    shop.stand.state().base_fee = 40_000_000;
    let cancel = shop.cancel_sent().await;
    shop.stand.mine();
    shop.ended(1, Outcome::Cancelled).await;
    call.await.unwrap();
    {
        let mut chain = shop.stand.state();
        chain.reorg(cancel.hash, shop.wallet());
        chain.base_fee = 5_000_000;
        chain.restore(first);
        chain.mine();
        let head = chain.head;
        chain.finalized = head;
        chain.times.insert(head, now() + 120);
    }
    assert_eq!(shop.holds(SHOP), PRICE);
    until("looked at", || shop.journal().unchecked().count() == 0).await;
    assert_eq!(shop.kept(1).there, Some(false));
}

/// Regression caught: an ended transaction dropped with its block, so that every later number
/// waits behind it for good, and is replaced to no purpose.
#[tokio::test]
async fn a_dropped_block_is_filled_again() {
    let shop = shop().await;
    let engine = shop.engine(replacing(1, 3600)).await;
    shop.sells(&engine, 1).await;
    let first = shop.kept(1).end.unwrap().hash;
    let call = start(&engine, pay(&shop.payer, 2), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    shop.stand.state().reorg(first, shop.wallet());
    until("sent again", || shop.pool().iter().any(|t| t.hash == first)).await;
    assert_eq!(shop.sent(2), 1, "replaced behind a gap");
    shop.stand.mine();
    shop.ended(2, Outcome::Paid).await;
    named(&call.await.unwrap(), None);
    assert_eq!((shop.holds(SHOP), shop.mined()), (2 * PRICE, 2));
}

/// Regression caught: a revert recorded as failed, then collected after all when its block
/// is dropped, taken for unchanged because the hash still has a receipt.
#[tokio::test]
async fn a_failed_payment_collected_after_all_is_noticed() {
    let shop = shop().await;
    let engine = shop.engine(quick()).await;
    let call = start(&engine, pay(&shop.payer, 1), ANVIL);
    until("sent", || shop.pool().len() == 1).await;
    let first = shop.pool()[0].hash;
    shop.stand.state().tokens.insert(shop.payer.address, 0);
    shop.stand.mine();
    shop.ended(1, Outcome::Failed).await;
    call.await.unwrap();
    {
        let mut chain = shop.stand.state();
        chain.reorg(first, shop.wallet());
        chain.tokens.insert(shop.payer.address, PRICE);
        chain.restore(first);
        chain.mine();
        let head = chain.head;
        chain.finalized = head;
        chain.times.insert(head, now() + 120);
    }
    assert_eq!(shop.holds(SHOP), PRICE);
    until("looked at", || shop.journal().unchecked().count() == 0).await;
    assert_eq!(shop.kept(1).there, Some(false));
}
