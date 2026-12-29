//! Settle: a payment collected once, against the stand-in chain. Above all a payer is never
//! charged twice, and once something is signed every answer names its transaction.

mod common {
    pub mod chain;
    pub mod wallet;
}

use anvil_pay::chain::Chain;
use anvil_pay::config::Config;
use anvil_pay::engine::{ANSWER_BY, Engine, MAX_OPEN, SEND_BY, reason};
use anvil_pay::eth::{Address, Authorization, Hash, PayerSignature};
use anvil_pay::journal::{self, Entry, Event, Journal, KEEP, Outcome, Sabotage, State};
use anvil_x402::{OfferSettings, PaymentPayload, PaymentRequirements, SettleResponse, offer};
use common::chain::{Payer, SHOP, StandIn, TOKEN, hex, now, transfer_log};
use common::wallet::{dir, journal, key};
use serde_json::{Value, json};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::task::JoinHandle;
use tokio::time::{sleep, timeout};

const PRICE: u128 = 10_000;
/// The ids of two anvil processes.
const ANVIL: Hash = [1; 32];
const ANOTHER: Hash = [2; 32];
const L1_FEE: &str = "0xf1c7a58b";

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

/// A payment of [`PRICE`] by `payer`, valid for an hour.
fn pay(payer: &Payer, nonce: u8) -> PaymentPayload {
    let (auth, signature) = payer.pay(PRICE, nonce);
    payment(&auth, &signature)
}

/// Two providers, a funded gas wallet and a payer with money for ten pages.
struct Shop {
    stand: StandIn,
    payer: Payer,
    dir: TempDir,
}

async fn shop() -> Shop {
    let stand = StandIn::start(2).await;
    let payer = Payer::new(7);
    let dir = dir();
    stand.state().tokens.insert(payer.address, 10 * PRICE);
    let wallet = key(dir.path()).address();
    stand.state().eth.insert(wallet, 1_000_000_000_000_000);
    Shop { stand, payer, dir }
}

impl Shop {
    fn wallet(&self) -> Address {
        key(self.dir.path()).address()
    }

    fn engine(&self) -> Arc<Engine> {
        self.engine_with(|_| {}, |_, _| {})
    }

    fn engine_with(
        &self,
        config: impl FnOnce(&mut Config),
        before: impl FnOnce(&mut Journal, &mut State),
    ) -> Arc<Engine> {
        let chain = Chain::new(&self.stand.rpc(), self.stand.roots.clone()).unwrap();
        let mut checked = self.stand.config();
        config(&mut checked);
        let key = key(self.dir.path());
        let (mut journal, mut state) = journal(self.dir.path(), &key);
        before(&mut journal, &mut state);
        Arc::new(Engine::unfollowed(checked, chain, key, journal, state))
    }

    fn journal(&self) -> State {
        journal::read(self.dir.path(), now()).unwrap().unwrap().2
    }

    /// Transactions sent and not mined.
    fn pool(&self) -> usize {
        self.stand.state().pool.len()
    }

    /// Transactions mined from the gas wallet.
    fn mined(&self) -> u64 {
        let wallet = self.wallet();
        self.stand
            .state()
            .numbers
            .get(&wallet)
            .copied()
            .unwrap_or(0)
    }

    fn holds(&self, holder: Address) -> u128 {
        self.stand.state().tokens.get(&holder).copied().unwrap_or(0)
    }

    async fn sent(&self, count: usize) {
        let by = Instant::now() + Duration::from_secs(5);
        while self.pool() < count {
            assert!(Instant::now() < by, "not sent: {}", self.pool());
            sleep(Duration::from_millis(5)).await;
        }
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

async fn all(calls: Vec<JoinHandle<SettleResponse>>) -> Vec<SettleResponse> {
    let mut answers = Vec::new();
    for call in calls {
        answers.push(call.await.unwrap());
    }
    answers
}

/// A refusal that signed nothing: it names no transaction.
#[track_caller]
fn unsigned(answer: &SettleResponse, why: &str) {
    assert_eq!(answer.error_reason.as_deref(), Some(why), "{answer:?}");
    assert!(
        !answer.success && answer.transaction.is_empty(),
        "{answer:?}"
    );
    assert!(reason::NOTHING_SIGNED.contains(&why), "{why}");
}

/// An answer about what was signed: it names the transaction, and is no success unless asked.
#[track_caller]
fn named(answer: &SettleResponse, why: Option<&str>) -> String {
    assert_eq!(answer.error_reason.as_deref(), why, "{answer:?}");
    assert_eq!(answer.success, why.is_none(), "{answer:?}");
    assert_eq!(answer.transaction.len(), 66, "{answer:?}");
    answer.transaction.clone()
}

/// An open payment of another payer, written and in the state.
fn open_entry(journal: &mut Journal, state: &mut State, number: u64, valid_before: u64) {
    open_of(journal, state, Address([0xaa; 20]), number, valid_before);
}

/// An open payment of [`PRICE`] by `from`, which nothing ends.
fn open_of(
    journal: &mut Journal,
    state: &mut State,
    from: Address,
    number: u64,
    valid_before: u64,
) {
    let event = Event::Signed(Entry {
        number,
        auth: Authorization {
            from,
            to: SHOP,
            value: PRICE,
            valid_after: 0,
            valid_before,
            nonce: [number as u8 + 100; 32],
        },
        instance: ANVIL,
        raw: vec![2],
        hash: [number as u8 + 100; 32],
        reserved: 1_000_000_000_000,
        time: now(),
    });
    journal.write(&event, now()).unwrap();
    state.apply(&event, now());
}

/// Regression caught: a payment answered as paid that moved nothing, or more than once.
#[tokio::test]
async fn a_payment_is_collected_once_and_answered() {
    let shop = shop().await;
    shop.stand.mine_every(Duration::from_millis(100));
    let engine = shop.engine();
    let answer = engine
        .settle(&pay(&shop.payer, 1), &required(), &ANVIL)
        .await;
    named(&answer, None);
    assert_eq!(answer.payer, Some(shop.payer.address.to_string()));
    assert_eq!(answer.network, "eip155:84532");
    assert_eq!((shop.holds(SHOP), shop.mined(), shop.pool()), (PRICE, 1, 0));
    let state = shop.journal();
    let kept = state.find(shop.payer.address, &[1; 32]).unwrap();
    let end = kept.end.unwrap();
    assert_eq!(end.how, Outcome::Paid);
    assert_eq!(hex(&end.hash), answer.transaction);
    assert!(end.cost > 0 && end.cost <= kept.reserved());
}

/// Regression caught: a lost answer, after which the customer has paid and never gets the
/// page, or pays again.
#[tokio::test]
async fn asked_again_the_same_anvil_gets_success_again() {
    let shop = shop().await;
    shop.stand.mine_every(Duration::from_millis(100));
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    let first = engine.settle(&paid, &required(), &ANVIL).await;
    named(&first, None);
    let calls = shop.stand.calls();
    for _ in 0..3 {
        let again = engine.settle(&paid, &required(), &ANVIL).await;
        assert_eq!(again, first);
    }
    // And with what is in the journal alone, after a restart.
    drop(engine);
    let again = shop.engine().settle(&paid, &required(), &ANVIL).await;
    assert_eq!(again, first);
    assert_eq!(shop.stand.calls(), calls);
    assert_eq!((shop.holds(SHOP), shop.mined(), shop.pool()), (PRICE, 1, 0));
}

/// Regression caught: a payment read off the chain and replayed by another buying the page.
#[tokio::test]
async fn another_anvil_is_refused() {
    let shop = shop().await;
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    let first = start(&engine, paid.clone(), ANVIL);
    shop.sent(1).await;
    // While it is open.
    let other = engine.settle(&paid, &required(), &ANOTHER).await;
    let transaction = named(&other, Some(reason::NONCE_USED));
    shop.stand.mine();
    assert_eq!(named(&first.await.unwrap(), None), transaction);
    // And when it is paid.
    let other = engine.settle(&paid, &required(), &ANOTHER).await;
    assert_eq!(named(&other, Some(reason::NONCE_USED)), transaction);
    assert_eq!((shop.holds(SHOP), shop.mined(), shop.pool()), (PRICE, 1, 0));
}

/// Regression caught: two calls for one authorization both reaching the signing.
#[tokio::test]
async fn ten_calls_at_once_send_one_transaction() {
    let shop = shop().await;
    shop.stand.mine_every(Duration::from_millis(100));
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    let calls = (0..10)
        .map(|_| start(&engine, paid.clone(), ANVIL))
        .collect();
    let answers = all(calls).await;
    let transaction = named(&answers[0], None);
    for answer in &answers {
        assert_eq!(named(answer, None), transaction);
    }
    assert_eq!((shop.holds(SHOP), shop.mined(), shop.pool()), (PRICE, 1, 0));

    // Two processes at once: one of them has it.
    let paid = pay(&shop.payer, 2);
    let instance = |i| if i % 2 == 0 { ANVIL } else { ANOTHER };
    let calls = (0..10)
        .map(|i| start(&engine, paid.clone(), instance(i)))
        .collect();
    let answers = all(calls).await;
    let winners: Vec<Hash> = (0..10)
        .filter(|&i| answers[i].success)
        .map(instance)
        .collect();
    assert_eq!(winners.len(), 5, "{answers:?}");
    assert!(winners.iter().all(|w| *w == winners[0]));
    for answer in answers.iter().filter(|a| !a.success) {
        named(answer, Some(reason::NONCE_USED));
    }
    assert_eq!((shop.holds(SHOP), shop.mined()), (2 * PRICE, 2));
}

/// Regression caught: the journal looked up by payer and nonce alone, so that the payment of
/// a cheap authorization answers for a dear one of the same nonce.
#[tokio::test]
async fn other_terms_under_one_nonce_are_not_success() {
    let shop = shop().await;
    shop.stand.mine_every(Duration::from_millis(100));
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    named(&engine.settle(&paid, &required(), &ANVIL).await, None);

    let mut dear = required();
    dear.amount = (2 * PRICE).to_string();
    let (auth, signature) = shop.payer.pay(2 * PRICE, 1);
    let mut other = payment(&auth, &signature);
    other.accepted = dear.clone();
    let answer = engine.settle(&other, &dear, &ANVIL).await;
    named(&answer, Some(reason::NONCE_USED));
    // The same payment, held against other terms.
    let answer = engine.settle(&paid, &dear, &ANVIL).await;
    named(&answer, Some(reason::NONCE_USED));
    assert_eq!((shop.holds(SHOP), shop.mined()), (PRICE, 1));
}

/// Regression caught: a payment not yet mined forgotten, sent again or called failed.
#[tokio::test]
async fn slow_is_pending_then_paid() {
    let shop = shop().await;
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    let begun = Instant::now();
    let first = engine.settle(&paid, &required(), &ANVIL).await;
    let took = begun.elapsed();
    let transaction = named(&first, Some(reason::PENDING));
    assert!(
        took > Duration::from_millis(3500) && took < Duration::from_secs(5),
        "{took:?}"
    );
    shop.stand.mine();
    let again = engine.settle(&paid, &required(), &ANVIL).await;
    assert_eq!(named(&again, None), transaction);
    assert_eq!((shop.holds(SHOP), shop.mined(), shop.pool()), (PRICE, 1, 0));
}

/// Regression caught: a pending payment asked again held to the time window it was sent in.
#[tokio::test]
async fn pending_asked_after_valid_before_still_answers() {
    let shop = shop().await;
    let engine = shop.engine();
    let (mut auth, _) = shop.payer.pay(PRICE, 1);
    auth.valid_before = now() + 8;
    let paid = payment(&auth, &shop.payer.sign(&auth));
    let first = engine.settle(&paid, &required(), &ANVIL).await;
    let transaction = named(&first, Some(reason::PENDING));
    shop.stand.mine();
    while now() <= auth.valid_before {
        sleep(Duration::from_millis(100)).await;
    }
    let again = engine.settle(&paid, &required(), &ANVIL).await;
    assert_eq!(named(&again, None), transaction);
}

/// Regression caught: ten payments signed against money for one.
#[tokio::test]
async fn money_for_one_buys_one() {
    let shop = shop().await;
    shop.stand.state().tokens.insert(shop.payer.address, PRICE);
    let engine = shop.engine();
    let calls = (1..=10)
        .map(|n| start(&engine, pay(&shop.payer, n), ANVIL))
        .collect();
    shop.sent(1).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(shop.pool(), 1);
    shop.stand.mine();
    let answers = all(calls).await;
    assert_eq!(
        answers.iter().filter(|a| a.success).count(),
        1,
        "{answers:?}"
    );
    for answer in answers.iter().filter(|a| !a.success) {
        // Some are told by the simulation, which sees the money gone.
        let why = answer.error_reason.as_deref().unwrap();
        assert!(
            why == reason::INSUFFICIENT_FUNDS || why == reason::PAYMENT_WOULD_FAIL,
            "{answer:?}"
        );
        unsigned(answer, why);
    }
    assert_eq!((shop.holds(SHOP), shop.mined(), shop.pool()), (PRICE, 1, 0));
}

/// Regression caught: a payer's balance read while an earlier payment of theirs was open,
/// used after it was mined, so that the same money is counted twice.
#[tokio::test]
async fn a_balance_read_before_an_earlier_payment_was_mined_buys_nothing() {
    let shop = shop().await;
    shop.stand.state().tokens.insert(shop.payer.address, PRICE);
    let engine = shop.engine();
    let first = start(&engine, pay(&shop.payer, 1), ANVIL);
    shop.sent(1).await;
    // Until the first job's fee reading is too old to share.
    sleep(Duration::from_millis(2100)).await;
    for provider in [0, 1] {
        shop.stand.fault(provider, |f| {
            f.slow
                .insert(L1_FEE.to_owned(), Duration::from_millis(1100));
        });
    }
    // Its balance is answered at once, its fee a second later.
    let second = start(&engine, pay(&shop.payer, 2), ANVIL);
    sleep(Duration::from_millis(400)).await;
    shop.stand.mine();
    named(&first.await.unwrap(), None);
    unsigned(&second.await.unwrap(), reason::INSUFFICIENT_FUNDS);
    assert_eq!((shop.holds(SHOP), shop.mined(), shop.pool()), (PRICE, 1, 0));
    // The second job did wait on a fee reading of its own.
    let asked = shop.stand.params(0);
    let l1 = |p: &&Value| p[0]["data"].as_str().is_some_and(|d| d.starts_with(L1_FEE));
    assert_eq!(asked.iter().filter(l1).count(), 2);
}

/// Regression caught: the slow reads made one job after another, or a place freed and not
/// taken, so that the last of many pages bought at once is refused.
#[tokio::test]
async fn seventeen_pages_at_once_are_all_paid() {
    let shop = shop().await;
    shop.stand
        .state()
        .tokens
        .insert(shop.payer.address, 17 * PRICE);
    // A real delay, so that calls have time to overlap: half the 200 ms of the ruling it
    // tests, since the last one has to wait for a place, and at 200 ms signed with under a
    // second to spare, too little on a loaded machine. At this delay 17 reads one after
    // another would still be in time, so their overlap is counted below.
    for provider in [0, 1] {
        shop.stand
            .fault(provider, |f| f.delay = Duration::from_millis(100));
    }
    shop.stand.mine_every(Duration::from_millis(100));
    let engine = shop.engine();
    let calls = (1..=17)
        .map(|n| start(&engine, pay(&shop.payer, n), ANVIL))
        .collect();
    for answer in all(calls).await {
        named(&answer, None);
    }
    assert_eq!(
        (shop.holds(SHOP), shop.mined(), shop.pool()),
        (17 * PRICE, 17, 0)
    );
    // Each sale reads the payer's balance itself; read one at a time, this would be 1.
    for provider in [0, 1] {
        let most = shop.stand.balances_at_once(provider);
        assert!(most >= 8, "{most} balance calls at once");
    }
}

/// Regression caught: a job that waited for a place signing with the fees of before.
#[tokio::test]
async fn fees_older_than_two_seconds_are_read_again() {
    let shop = shop().await;
    let other = Payer::new(8);
    shop.stand.state().tokens.insert(other.address, PRICE);
    shop.stand.state().numbers.insert(shop.wallet(), 15);
    let engine = shop.engine_with(
        |_| {},
        |journal, state| {
            for number in 0..15 {
                open_entry(journal, state, number, now() + 3600);
            }
        },
    );
    let first = start(&engine, pay(&shop.payer, 1), ANVIL);
    shop.sent(1).await;
    // It shares the first job's reading, which is 2 s old a second after it starts, and it
    // has until 3.5 s: mined at 2.6 s, there is over half a second to each side.
    sleep(Duration::from_millis(1000)).await;
    let waiting = start(&engine, pay(&other, 1), ANVIL);
    sleep(Duration::from_millis(500)).await;
    assert_eq!(shop.pool(), 1);
    shop.stand.state().base_fee = 9_000_000;
    sleep(Duration::from_millis(1100)).await;
    // The first paid the old base fee, so it is mined at it.
    {
        let mut chain = shop.stand.state();
        chain.base_fee = 5_000_000;
        chain.mine();
        chain.base_fee = 9_000_000;
    }
    named(&first.await.unwrap(), None);
    shop.sent(1).await;
    assert_eq!(shop.stand.state().pool[0].max_fee, 19_000_000);
    named(&waiting.await.unwrap(), Some(reason::PENDING));
}

/// Regression caught: a transaction sent without its line on disk, which a restart would not
/// know of; and new payments taken by a helper that cannot write.
#[tokio::test]
async fn nothing_is_sent_when_the_journal_cannot_be_written() {
    let shop = shop().await;
    let engine = shop.engine_with(|_| {}, |journal, _| journal.sabotage(0, Sabotage::Fail));
    let answer = engine
        .settle(&pay(&shop.payer, 1), &required(), &ANVIL)
        .await;
    named(&answer, Some(reason::PENDING));
    let next = engine
        .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
        .await;
    unsigned(&next, reason::UNAVAILABLE);
    sleep(Duration::from_millis(300)).await;
    let asked = shop.stand.asked(0);
    assert!(
        !asked.iter().any(|m| m == "eth_sendRawTransaction"),
        "{asked:?}"
    );
    assert_eq!(shop.pool(), 0);
}

/// Regression caught: a payment whose line may be on the disk, and so be sent at the next
/// start, answered without a transaction: anvil would let it be paid again.
#[tokio::test]
async fn a_failed_write_still_names_the_hash() {
    for how in [Sabotage::Fail, Sabotage::Panic] {
        let shop = shop().await;
        let engine = shop.engine_with(|_| {}, |journal, _| journal.sabotage(0, how));
        let paid = pay(&shop.payer, 1);
        let first = engine.settle(&paid, &required(), &ANVIL).await;
        let transaction = named(&first, Some(reason::PENDING));
        let again = engine.settle(&paid, &required(), &ANVIL).await;
        assert_eq!(named(&again, Some(reason::PENDING)), transaction);
        let other = engine.settle(&paid, &required(), &ANOTHER).await;
        assert_eq!(named(&other, Some(reason::NONCE_USED)), transaction);
        let next = engine
            .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
            .await;
        unsigned(&next, reason::UNAVAILABLE);
        let verified = engine.verify(&paid, &required()).await;
        let used = verified.invalid_reason.as_deref();
        assert_eq!(used, Some(reason::ALREADY_USED));
        assert_eq!(shop.pool(), 0);
    }
}

/// Regression caught: a job signed after its caller was told that nothing would be.
#[tokio::test]
async fn a_job_past_its_deadline_is_never_signed() {
    let shop = shop().await;
    let slow = Sabotage::Slow(Duration::from_millis(3800));
    let engine = shop.engine_with(|_| {}, |journal, _| journal.sabotage(0, slow));
    let paid = pay(&shop.payer, 1);
    let first = start(&engine, paid.clone(), ANVIL);
    // Until it is signed, and so holds the journal: the second is then due 1.3 s before the
    // write ends.
    signed(&engine, &paid).await;
    let begun = Instant::now();
    let second = engine
        .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
        .await;
    unsigned(&second, reason::BUSY);
    assert!(begun.elapsed() < SEND_BY + Duration::from_secs(1));
    named(&first.await.unwrap(), Some(reason::PENDING));
    // The first is sent once written; then nothing more is.
    shop.sent(1).await;
    sleep(Duration::from_millis(500)).await;
    assert_eq!(shop.pool(), 1);
}

/// Waits until something is signed for `paid`, sent or not.
async fn signed(engine: &Engine, paid: &PaymentPayload) {
    let by = Instant::now() + Duration::from_secs(5);
    loop {
        let verified = engine.verify(paid, &required()).await;
        if verified.invalid_reason.as_deref() == Some(reason::ALREADY_USED) {
            return;
        }
        assert!(Instant::now() < by, "not signed");
        sleep(Duration::from_millis(5)).await;
    }
}

/// Regression caught: a disk that holds a write holding the answer past anvil's 5 s, or the
/// answer given then naming nothing.
#[tokio::test]
async fn a_held_write_is_answered_in_time_and_names_the_hash() {
    let shop = shop().await;
    let slow = Sabotage::Slow(Duration::from_secs(6));
    let engine = shop.engine_with(|_| {}, |journal, _| journal.sabotage(0, slow));
    let begun = Instant::now();
    let answer = engine
        .settle(&pay(&shop.payer, 1), &required(), &ANVIL)
        .await;
    let took = begun.elapsed();
    assert!(took >= ANSWER_BY, "{took:?}");
    assert!(took < Duration::from_secs(5), "{took:?}");
    let transaction = named(&answer, Some(reason::PENDING));
    assert_eq!(shop.pool(), 0);
    // Written at last, it is sent, and is the one that was named.
    shop.sent(1).await;
    assert_eq!(hex(&shop.stand.state().pool[0].hash), transaction);
}

/// Regression caught: a reason given after signing put among those that say nothing was
/// signed, so anvil lets a payment be tried again that may be collected.
#[test]
fn no_reason_for_nothing_signed_is_one_used_after_signing() {
    // anvil's own for an outcome it does not know.
    let after = [
        reason::PENDING,
        reason::TRANSACTION_FAILED,
        reason::NONCE_USED,
        "settle_outcome_unknown",
    ];
    for why in reason::NOTHING_SIGNED {
        assert!(!after.contains(&why), "{why}");
        assert!(!why.ends_with("nonce_already_used"), "{why}");
    }
}

/// How many of `calls` are not yet answered.
fn unanswered(calls: &[JoinHandle<SettleResponse>]) -> usize {
    calls.iter().filter(|c| !c.is_finished()).count()
}

/// Waits until `count` jobs of `payer` are counted as waiting.
async fn waits(engine: &Engine, payer: Address, count: usize) {
    let by = Instant::now() + Duration::from_secs(5);
    while engine.waiting(payer) != count {
        let now = engine.waiting(payer);
        assert!(Instant::now() < by, "waiting: {now}, not {count}");
        sleep(Duration::from_millis(5)).await;
    }
}

/// Regression caught: a payer with money for two pages keeping every call that is let in
/// waiting for money they cannot have, with as many nonces as they like, over and over.
#[tokio::test]
async fn one_payer_cannot_hold_every_call() {
    let shop = shop().await;
    let from = shop.payer.address;
    let other = Payer::new(8);
    shop.stand.state().tokens.insert(from, 2 * PRICE);
    shop.stand.state().tokens.insert(other.address, PRICE);
    let engine = shop.engine();
    let calls: Vec<_> = (1..=8)
        .map(|n| start(&engine, pay(&shop.payer, n), ANVIL))
        .collect();
    shop.sent(2).await;
    // Until each of the six others is answered or waiting; the two signed are neither.
    let by = Instant::now() + Duration::from_secs(5);
    while unanswered(&calls) != engine.waiting(from) + 2 {
        assert!(Instant::now() < by, "{}", unanswered(&calls));
        sleep(Duration::from_millis(5)).await;
    }
    assert_eq!((engine.waiting(from), unanswered(&calls)), (2, 4));

    // Another payer's call is signed and sent while those two still wait.
    let beside = start(&engine, pay(&other, 1), ANVIL);
    shop.sent(3).await;
    assert_eq!(engine.waiting(from), 2);
    shop.stand.mine();
    named(&beside.await.unwrap(), None);

    let answers = all(calls).await;
    assert_eq!(answers.iter().filter(|a| a.success).count(), 2);
    for answer in answers.iter().filter(|a| !a.success) {
        unsigned(answer, reason::INSUFFICIENT_FUNDS);
    }
    assert_eq!(shop.holds(SHOP), 3 * PRICE);
}

/// Regression caught: a place among the waiting kept by a job that is gone, so that the
/// payer is refused for good.
#[tokio::test]
async fn a_place_among_the_waiting_is_given_back() {
    let shop = shop().await;
    let from = shop.payer.address;
    shop.stand.state().tokens.insert(from, 2 * PRICE);
    let engine = shop.engine();
    let signing: Vec<_> = (1..=2)
        .map(|n| start(&engine, pay(&shop.payer, n), ANVIL))
        .collect();
    shop.sent(2).await;
    for round in [3, 5] {
        let calls: Vec<_> = (round..round + 2)
            .map(|n| start(&engine, pay(&shop.payer, n), ANVIL))
            .collect();
        waits(&engine, from, 2).await;
        for answer in all(calls).await {
            unsigned(&answer, reason::INSUFFICIENT_FUNDS);
        }
        assert_eq!(engine.waiting(from), 0, "{round}");
    }
    drop(signing);
}

/// Regression caught: every waiting job of a payer reading the same balance again at each
/// end.
#[tokio::test]
async fn the_waiting_of_one_payer_share_one_reread() {
    let shop = shop().await;
    shop.stand
        .state()
        .tokens
        .insert(shop.payer.address, 2 * PRICE);
    shop.stand.state().numbers.insert(shop.wallet(), 1);
    let from = shop.payer.address;
    let engine = shop.engine_with(
        |_| {},
        |journal, state| open_of(journal, state, from, 0, now() + 3600),
    );
    let signing = start(&engine, pay(&shop.payer, 1), ANVIL);
    shop.sent(1).await;
    let waiting: Vec<_> = (2..=3)
        .map(|n| start(&engine, pay(&shop.payer, n), ANVIL))
        .collect();
    waits(&engine, from, 2).await;
    let balances = || {
        let balance = |p: &&Value| {
            p[0]["data"]
                .as_str()
                .is_some_and(|d| d.starts_with("0x70a08231"))
        };
        shop.stand.params(0).iter().filter(balance).count()
    };
    let before = balances();
    shop.stand.mine();
    named(&signing.await.unwrap(), None);
    for answer in all(waiting).await {
        unsigned(&answer, reason::INSUFFICIENT_FUNDS);
    }
    assert_eq!(balances(), before + 1);
}

async fn settled_as(shop: &Shop) -> SettleResponse {
    let engine = shop.engine();
    shop.stand.mine_every(Duration::from_millis(100));
    engine
        .settle(&pay(&shop.payer, 1), &required(), &ANVIL)
        .await
}

/// Regression caught: a success receipt taken as payment whatever it moved, and to whom.
#[tokio::test]
async fn a_transfer_to_someone_else_is_not_success() {
    fn elsewhere(logs: &mut Vec<Value>) {
        let from = Payer::new(7).address;
        *logs = vec![transfer_log(TOKEN, from, Address([0x99; 20]), PRICE)];
    }
    fn less(logs: &mut Vec<Value>) {
        let from = Payer::new(7).address;
        *logs = vec![transfer_log(TOKEN, from, SHOP, PRICE - 1)];
    }
    fn another_token(logs: &mut Vec<Value>) {
        let from = Payer::new(7).address;
        *logs = vec![transfer_log(Address([0x99; 20]), from, SHOP, PRICE)];
    }
    fn another_payer(logs: &mut Vec<Value>) {
        *logs = vec![transfer_log(TOKEN, Address([0x99; 20]), SHOP, PRICE)];
    }
    for tamper in [elsewhere, less, another_token, another_payer] {
        let shop = shop().await;
        shop.stand.state().tamper = Some(tamper);
        let answer = settled_as(&shop).await;
        named(&answer, Some(reason::NONCE_USED));
    }
}

/// Regression caught: the first matching transfer taken, with whatever else was moved.
#[tokio::test]
async fn two_transfers_are_not_success() {
    fn twice(logs: &mut Vec<Value>) {
        logs.push(logs[0].clone());
    }
    let shop = shop().await;
    shop.stand.state().tamper = Some(twice);
    named(&settled_as(&shop).await, Some(reason::NONCE_USED));
}

/// Regression caught: a payer blocked because another sent their authorization first.
#[tokio::test]
async fn used_elsewhere_is_refused_and_does_not_block() {
    let shop = shop().await;
    let engine = shop.engine();
    let call = start(&engine, pay(&shop.payer, 1), ANVIL);
    shop.sent(1).await;
    shop.stand
        .state()
        .used
        .insert((shop.payer.address, [1; 32]));
    shop.stand.mine();
    named(&call.await.unwrap(), Some(reason::NONCE_USED));
    assert!(!shop.journal().blocked(shop.payer.address, now()));
    shop.stand.mine_every(Duration::from_millis(100));
    named(
        &engine
            .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
            .await,
        None,
    );
}

/// Regression caught: a wallet that empties itself after the check, costing gas again and
/// again.
#[tokio::test]
async fn a_failed_payment_blocks_the_payer_for_an_hour() {
    let shop = shop().await;
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    shop.sent(1).await;
    shop.stand.state().tokens.clear();
    shop.stand.mine();
    named(&call.await.unwrap(), Some(reason::TRANSACTION_FAILED));
    let again = engine.settle(&paid, &required(), &ANVIL).await;
    named(&again, Some(reason::NONCE_USED));

    let state = shop.journal();
    let end = state
        .find(shop.payer.address, &[1; 32])
        .unwrap()
        .end
        .unwrap();
    assert_eq!(end.how, Outcome::Failed);
    assert!(state.blocked(shop.payer.address, end.time + 3599));
    assert!(!state.blocked(shop.payer.address, end.time + 3600));

    shop.stand.state().tokens.insert(shop.payer.address, PRICE);
    let next = engine
        .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
        .await;
    unsigned(&next, reason::PAYER_BLOCKED);
    assert_eq!(shop.pool(), 0);
}

/// Regression caught: a payer blocked for a transaction that was mined too late.
#[tokio::test]
async fn a_revert_past_valid_before_blocks_nobody() {
    let shop = shop().await;
    let engine = shop.engine();
    let (mut auth, _) = shop.payer.pay(PRICE, 1);
    auth.valid_before = now() + 8;
    let paid = payment(&auth, &shop.payer.sign(&auth));
    named(
        &engine.settle(&paid, &required(), &ANVIL).await,
        Some(reason::PENDING),
    );
    while now() <= auth.valid_before {
        sleep(Duration::from_millis(100)).await;
    }
    shop.stand.mine();
    let again = engine.settle(&paid, &required(), &ANVIL).await;
    named(&again, Some(reason::TRANSACTION_FAILED));
    let state = shop.journal();
    let end = state
        .find(shop.payer.address, &[1; 32])
        .unwrap()
        .end
        .unwrap();
    assert_eq!(end.how, Outcome::Cancelled);
    assert!(!state.blocked(shop.payer.address, now()));
}

/// Regression caught: any way out after signing that names no transaction, which anvil reads
/// as free to pay again.
#[tokio::test]
async fn every_answer_after_signing_names_the_transaction() {
    type Fault = fn(&Shop);
    let cases: [(&str, Fault); 4] = [
        ("not mined", |_| {}),
        ("no provider takes it", |shop| {
            for provider in [0, 1] {
                shop.stand.fault(provider, |f| f.refuse_sends = true);
            }
        }),
        ("sends hang", |shop| {
            for provider in [0, 1] {
                shop.stand.fault(provider, |f| {
                    let long = Duration::from_secs(60);
                    f.slow.insert("eth_sendRawTransaction".to_owned(), long);
                });
            }
        }),
        ("receipts hang", |shop| {
            for provider in [0, 1] {
                shop.stand.fault(provider, |f| {
                    let long = Duration::from_secs(60);
                    f.slow.insert("eth_getTransactionReceipt".to_owned(), long);
                });
            }
        }),
    ];
    let mut calls = Vec::new();
    for (name, fault) in cases {
        let shop = shop().await;
        fault(&shop);
        let engine = shop.engine();
        calls.push((
            name,
            shop,
            start(&engine, pay(&Payer::new(7), 1), ANVIL),
            engine,
        ));
    }
    for (name, shop, call, engine) in calls {
        let answer = call.await.unwrap();
        let transaction = named(&answer, Some(reason::PENDING));
        let signed = shop.journal();
        let signed = signed.find(shop.payer.address, &[1; 32]).unwrap();
        assert_eq!(hex(&signed.sent[0].hash), transaction, "{name}");
        drop(engine);
    }
}

/// Regression caught: a payment that was made answered as not made because the line saying
/// so could not be written.
#[tokio::test]
async fn a_failed_last_write_does_not_take_back_success() {
    let shop = shop().await;
    shop.stand.mine_every(Duration::from_millis(100));
    let engine = shop.engine_with(|_| {}, |journal, _| journal.sabotage(1, Sabotage::Fail));
    let paid = pay(&shop.payer, 1);
    let answer = engine.settle(&paid, &required(), &ANVIL).await;
    let transaction = named(&answer, None);
    let again = engine.settle(&paid, &required(), &ANVIL).await;
    assert_eq!(named(&again, None), transaction);
    let next = engine
        .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
        .await;
    unsigned(&next, reason::UNAVAILABLE);
}

/// Regression caught: a payment the journal still holds past its time, because it was not
/// yet looked at once final, answered with success long after anvil's record ended.
#[tokio::test]
async fn past_the_keep_time_success_is_not_answered_again() {
    let shop = shop().await;
    let (mut auth, _) = shop.payer.pay(PRICE, 1);
    let engine = shop.engine_with(
        |_| {},
        |journal, state| {
            auth.valid_before = now() - KEEP - 2;
            let signed = Event::Signed(Entry {
                number: 0,
                auth: auth.clone(),
                instance: ANVIL,
                raw: vec![2],
                hash: [9; 32],
                reserved: 1,
                time: now(),
            });
            let ended = Event::Ended {
                number: 0,
                hash: [9; 32],
                how: Outcome::Paid,
                cost: 1,
            };
            for event in [signed, ended] {
                journal.write(&event, now()).unwrap();
                state.apply(&event, now());
            }
        },
    );
    let paid = payment(&auth, &shop.payer.sign(&auth));
    let answer = engine.settle(&paid, &required(), &ANVIL).await;
    assert_eq!(named(&answer, Some(reason::NONCE_USED)), hex(&[9; 32]));
    assert_eq!(shop.stand.calls(), 0);
}

/// Regression caught: a refusal of verify's reaching anvil as something else, or naming a
/// transaction.
#[tokio::test]
async fn what_verify_refuses_settle_refuses_unsigned() {
    let shop = shop().await;
    let engine = shop.engine();
    let mut unreadable = pay(&shop.payer, 1);
    unreadable.payload["authorization"]["nonce"] = json!("0x12");
    let answer = engine.settle(&unreadable, &required(), &ANVIL).await;
    unsigned(&answer, reason::INVALID_PAYMENT);
    let (auth, _) = shop.payer.pay(PRICE, 1);
    let forged = payment(&auth, &Payer::new(8).sign(&auth));
    let answer = engine.settle(&forged, &required(), &ANVIL).await;
    unsigned(&answer, reason::INVALID_SIGNATURE);
    shop.stand.state().tokens.clear();
    let answer = engine
        .settle(&pay(&shop.payer, 1), &required(), &ANVIL)
        .await;
    unsigned(&answer, reason::PAYMENT_WOULD_FAIL);
    for provider in [0, 1] {
        shop.stand.fault(provider, |f| f.garbage = true);
    }
    let answer = engine
        .settle(&pay(&shop.payer, 1), &required(), &ANVIL)
        .await;
    unsigned(&answer, reason::CHAIN_UNAVAILABLE);
    assert_eq!(shop.pool(), 0);
}

async fn refused(shop: &Shop, engine: &Engine, why: &str) {
    let answer = engine
        .settle(&pay(&shop.payer, 1), &required(), &ANVIL)
        .await;
    unsigned(&answer, why);
    assert_eq!(shop.pool(), 0);
}

/// Regression caught: a fee above the owner's cap paid.
#[tokio::test]
async fn a_fee_above_the_cap_is_refused() {
    let shop = shop().await;
    // 150,000 gas at this is above 0.000005 ETH.
    shop.stand.state().base_fee = 34_000_000;
    refused(&shop, &shop.engine(), reason::FEE_TOO_HIGH).await;
}

/// Regression caught: a transaction signed that the wallet cannot pay for, the open ones
/// left out.
#[tokio::test]
async fn too_little_gas_money_is_refused() {
    let shop = shop().await;
    // Enough for one transaction, not for one beside the open one.
    let wallet = shop.wallet();
    shop.stand.state().eth.insert(wallet, 2_000_000_000_000);
    let engine = shop.engine_with(
        |_| {},
        |journal, state| open_entry(journal, state, 0, now() + 3600),
    );
    refused(&shop, &engine, reason::OUT_OF_GAS).await;
}

/// Regression caught: the day's budget looked at without what is open.
#[tokio::test]
async fn a_spent_day_is_refused() {
    let shop = shop().await;
    let engine = shop.engine_with(
        |config| config.max_gas_per_day = 2_000_000_000_000,
        |journal, state| open_entry(journal, state, 0, now() + 3600),
    );
    refused(&shop, &engine, reason::DAILY_LIMIT).await;
}

/// Regression caught: more transactions open than can be followed.
#[tokio::test]
async fn no_free_place_is_busy() {
    let shop = shop().await;
    let engine = shop.engine_with(
        |_| {},
        |journal, state| {
            for number in 0..MAX_OPEN as u64 {
                open_entry(journal, state, number, now() + 3600);
            }
        },
    );
    let begun = Instant::now();
    refused(&shop, &engine, reason::BUSY).await;
    let took = begun.elapsed();
    assert!(
        took >= SEND_BY && took < SEND_BY + Duration::from_millis(500),
        "{took:?}"
    );
}

/// Regression caught: more signed behind a number that can no longer pay.
#[tokio::test]
async fn a_stuck_number_is_busy() {
    let shop = shop().await;
    let engine = shop.engine_with(
        |_| {},
        |journal, state| open_entry(journal, state, 0, now() - 1),
    );
    refused(&shop, &engine, reason::BUSY).await;
}

/// Regression caught: the reservation, or the day's sum, going past the owner's limits.
#[tokio::test]
async fn the_reserve_stays_under_the_cap_and_the_day() {
    let shop = shop().await;
    // Room for the base fee to double would be above the cap; the going fee is not.
    shop.stand.state().base_fee = 20_000_000;
    let engine = shop.engine_with(
        |config| config.max_gas_per_day = config.max_fee_per_payment * 3 / 2,
        |_, _| {},
    );
    let cap = shop.stand.config().max_fee_per_payment;
    let first = start(&engine, pay(&shop.payer, 1), ANVIL);
    shop.sent(1).await;
    let l1 = 2 * 141_313;
    let (gas, max_fee) = {
        let chain = shop.stand.state();
        (chain.pool[0].gas, chain.pool[0].max_fee)
    };
    let reserved = u128::from(gas) * max_fee + l1;
    assert!(
        reserved <= cap && reserved > cap - u128::from(gas),
        "{reserved}"
    );
    let state = shop.journal();
    assert_eq!(state.spent_today(now()), reserved);
    let second = engine
        .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
        .await;
    unsigned(&second, reason::DAILY_LIMIT);
    assert_eq!(shop.pool(), 1);
    named(&first.await.unwrap(), Some(reason::PENDING));
}

/// Regression caught: the work tied to the caller, so that one who leaves stops it half way.
#[tokio::test]
async fn a_caller_that_leaves_changes_nothing() {
    let shop = shop().await;
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    let terms = required();
    let gone = engine.settle(&paid, &terms, &ANVIL);
    assert!(timeout(Duration::from_millis(1), gone).await.is_err());
    shop.sent(1).await;
    shop.stand.mine();
    sleep(Duration::from_millis(600)).await;
    let state = shop.journal();
    let kept = state.find(shop.payer.address, &[1; 32]).unwrap();
    assert_eq!(kept.end.unwrap().how, Outcome::Paid);
    named(&engine.settle(&paid, &required(), &ANVIL).await, None);
    assert_eq!((shop.holds(SHOP), shop.mined()), (PRICE, 1));
}

/// Regression caught: a yes, or a second signature, from a helper that a panic has left in
/// doubt about what it has signed.
#[tokio::test]
async fn a_poisoned_lock_refuses_and_never_says_yes() {
    let shop = shop().await;
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    let call = start(&engine, paid.clone(), ANVIL);
    shop.sent(1).await;
    engine.poison();
    shop.stand.mine();
    let transaction = named(&call.await.unwrap(), Some(reason::PENDING));
    let again = engine.settle(&paid, &required(), &ANVIL).await;
    assert_eq!(named(&again, Some(reason::PENDING)), transaction);
    let next = engine
        .settle(&pay(&shop.payer, 2), &required(), &ANVIL)
        .await;
    unsigned(&next, reason::UNAVAILABLE);
    let verified = engine.verify(&pay(&shop.payer, 2), &required()).await;
    assert!(!verified.is_valid);
    assert_eq!(shop.pool(), 0);
}

/// Regression caught: a call that waited before it got here given its whole time again, so
/// that it signs after anvil has given up on it, or an arrival long past that panics.
#[tokio::test]
async fn a_call_that_arrived_too_long_ago_signs_nothing() {
    let shop = shop().await;
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    for ago in [
        SEND_BY,
        ANSWER_BY + Duration::from_secs(1),
        Duration::from_secs(3600),
    ] {
        let now = tokio::time::Instant::now();
        let arrived = now.checked_sub(ago).unwrap_or(now - SEND_BY);
        let answer = engine.settle_at(&paid, &required(), &ANVIL, arrived).await;
        unsigned(&answer, reason::BUSY);
        // Nothing checked the signature, so nobody is named.
        assert_eq!(answer.payer, None);
    }
    assert_eq!((shop.stand.calls(), shop.pool()), (0, 0));
    assert_eq!(shop.journal().open().count(), 0);
}

/// Regression caught: code given to the payer's account after verify, and before signing,
/// that nobody looks for.
#[tokio::test]
async fn code_that_appears_after_verify_is_not_signed_for() {
    let shop = shop().await;
    let engine = shop.engine();
    let paid = pay(&shop.payer, 1);
    assert!(engine.verify(&paid, &required()).await.is_valid);
    let code = [vec![0xef, 0x01, 0x00], vec![0xde; 20]].concat();
    shop.stand.state().code.insert(shop.payer.address, code);
    let answer = engine.settle(&paid, &required(), &ANVIL).await;
    unsigned(&answer, reason::UNSUPPORTED_SIGNATURE);
    assert_eq!(answer.payer, Some(shop.payer.address.to_string()));
    assert_eq!((shop.pool(), shop.journal().open().count()), (0, 0));
}

/// Regression caught: a helper that can sign nothing more still saying yes to verify, so the
/// site's origin does the work of a sale that cannot be settled.
#[tokio::test]
async fn a_halted_helper_refuses_verify_too() {
    let shop = shop().await;
    let engine = shop.engine_with(|_| {}, |journal, _| journal.sabotage(0, Sabotage::Fail));
    let paid = pay(&shop.payer, 1);
    engine.settle(&paid, &required(), &ANVIL).await;
    assert!(engine.halted());
    let calls = shop.stand.calls();
    let fresh = engine.verify(&pay(&shop.payer, 2), &required()).await;
    assert_eq!(fresh.invalid_reason.as_deref(), Some(reason::UNAVAILABLE));
    assert!(!fresh.is_valid && fresh.payer.is_none(), "{fresh:?}");
    // What was signed before is still said to be used, not unavailable.
    let held = engine.verify(&paid, &required()).await;
    assert_eq!(held.invalid_reason.as_deref(), Some(reason::ALREADY_USED));
    assert_eq!(shop.stand.calls(), calls);
}
