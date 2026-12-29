//! The decision that a payment is good, [`Engine::verify`], and its collection,
//! [`Engine::settle`]. anvil is not trusted: what it says is required is held against the
//! helper's own config.
//!
//! A payer is never charged twice, and once something is signed every answer names its
//! transaction. What is signed and not yet mined is followed up in `follow.rs`.
//!
//! In verify, gas, fees, the day's budget, a stuck number and a blocked payer are not looked at here:
//! a returning customer must pass verify to be given the page again, so settle refuses for
//! those, before anything is signed. A helper that signs nothing until a restart does refuse
//! verify, returning customers with a new authorization too.

use crate::chain::{Chain, Receipt, Transfer};
use crate::config::{Config, GAS_LIMIT};
use crate::eth::{
    Address, Authorization, Domain, Hash, PayerSignature, recover_payer, transfer_call, unhex,
};
pub use crate::follow::{CANCEL_AFTER, REPLACE_AFTER, Timing};
use crate::journal::{End, Journal, KEEP, Outcome, Sent, State};
use crate::key::GasKey;
pub use crate::sender::MAX_OPEN;
use crate::sender::{Balance, FEES_GOOD, Fees, Job, Sender, Step, Waiter, now};
use anvil_x402::{
    PaymentPayload, PaymentRequirements, SettleResponse, VerifyResponse, local_check,
};
use serde_json::Value;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, SystemTime};
use tokio::sync::watch;
use tokio::task::AbortHandle;
use tokio::time::{Instant, sleep, timeout_at};

/// In the reason of the one failed start that no restart cures.
pub(crate) const WALLET_AHEAD: &str = "another program uses this key";
const STOPPED_ON_FAULT: &str = "the start stopped on a fault";
pub(crate) const IN_DOUBT: &str = "the state is in doubt";

/// Within this a verify is answered: anvil waits 2 s.
pub const VERIFY_BUDGET: Duration = Duration::from_millis(1800);
/// Within this of a settle call's arrival a transaction is signed, or it never is.
pub const SEND_BY: Duration = Duration::from_millis(2500);
/// Within this of its arrival a settle call is answered: anvil waits 5 s.
pub const ANSWER_BY: Duration = Duration::from_secs(4);
/// How often the providers are asked for a receipt.
const POLL: Duration = Duration::from_millis(250);
/// More than a signed payment transaction is long: the L1 fee goes by its length, and is
/// asked before there is one to measure.
const TX_BYTES: usize = 450;
/// The longest an authorization may still be valid for, in seconds: the longest a site's
/// config can ask. anvil holds each payment to its own site's, shorter limit.
pub const MAX_WINDOW: u64 = 86_400;

/// Why a payment is refused. Fixed text: anvil and its tests match on it.
pub mod reason {
    pub const INVALID_PAYMENT: &str = "invalid_payment";
    pub const ALREADY_USED: &str = "already_used";
    pub const INVALID_SIGNATURE: &str = "invalid_signature";
    pub const UNSUPPORTED_SIGNATURE: &str = "unsupported_signature";
    pub const PAYMENT_WOULD_FAIL: &str = "payment_would_fail";
    pub const CHAIN_UNAVAILABLE: &str = "chain_unavailable";
    pub const PAYER_BLOCKED: &str = "payer_blocked";
    pub const INSUFFICIENT_FUNDS: &str = "insufficient_funds";
    pub const FEE_TOO_HIGH: &str = "fee_too_high";
    pub const OUT_OF_GAS: &str = "out_of_gas";
    pub const DAILY_LIMIT: &str = "daily_limit";
    pub const BUSY: &str = "busy";
    /// The helper itself cannot take payments until it is restarted.
    pub const UNAVAILABLE: &str = "helper_unavailable";
    /// Signed and sent, or perhaps sent, and not yet known.
    pub const PENDING: &str = "settlement_pending";
    pub const TRANSACTION_FAILED: &str = "transaction_failed";
    pub const NONCE_USED: &str = "invalid_transaction_nonce_already_used";

    /// Every reason of a settle that signed nothing: it names no transaction, and anvil
    /// lets the payment be tried again.
    pub const NOTHING_SIGNED: [&str; 12] = [
        INVALID_PAYMENT,
        INVALID_SIGNATURE,
        UNSUPPORTED_SIGNATURE,
        PAYMENT_WOULD_FAIL,
        CHAIN_UNAVAILABLE,
        PAYER_BLOCKED,
        INSUFFICIENT_FUNDS,
        FEE_TOO_HIGH,
        OUT_OF_GAS,
        DAILY_LIMIT,
        BUSY,
        UNAVAILABLE,
    ];
}

/// A refusal, and its payer once the signature has proven one.
struct Refusal {
    reason: &'static str,
    payer: Option<Address>,
}

/// A refusal before the signature is proven names nobody.
fn unproven(reason: &'static str) -> Refusal {
    Refusal {
        reason,
        payer: None,
    }
}

/// A payment that passed verify.
struct Good {
    auth: Authorization,
    call: Vec<u8>,
}

/// A settle call: what it asks about, and by when.
struct Call {
    auth: Authorization,
    instance: Hash,
    /// Whether what is required is ours, and is what the authorization pays.
    fits: bool,
    send_by: Instant,
    answer_by: Instant,
}

/// What the journal says to a settle call of an authorization it holds.
enum Held {
    Answer(SettleResponse),
    /// Sent, or being sent, for this anvil: its transaction is to be followed.
    Open(Hash),
}

enum Collected {
    Refused(&'static str),
    /// Another call signed it first.
    Held,
    /// Signed, and not sent because it could not be written.
    Unwritten(Hash),
    Sent(Hash),
}

pub struct Engine {
    inner: Arc<Inner>,
    /// The task that follows up what was sent; it ends with the engine.
    follower: Option<AbortHandle>,
    /// How the start ended, once it has.
    started: watch::Receiver<Option<Result<(), String>>>,
}

impl Drop for Engine {
    fn drop(&mut self) {
        if let Some(follower) = &self.follower {
            follower.abort();
        }
    }
}

pub(crate) struct Inner {
    pub(crate) config: Config,
    pub(crate) domain: Domain,
    pub(crate) chain: Chain,
    pub(crate) sender: Arc<Sender>,
    /// For the tests: the follow-up is to panic.
    pub(crate) crash: AtomicBool,
    /// The last fee reading, which jobs share while it is good: each asking for its own is
    /// more calls at once than a provider takes.
    fees: tokio::sync::Mutex<Option<Fees>>,
}

impl Engine {
    /// `state` is what `journal` was opened with, and `key` the wallet it is of. Starts the
    /// follow-up, in the runtime it is called in: it checks chain, token and the wallet's
    /// number, looks at what is open, and only then are new payments signed. [`started`]
    /// says how that went.
    ///
    /// [`started`]: Engine::started
    pub fn start(
        config: Config,
        chain: Chain,
        key: GasKey,
        journal: Journal,
        state: State,
    ) -> Engine {
        Engine::followed(config, chain, key, journal, state, Timing::default())
    }

    /// Waits for the start. `Err` when the helper cannot run as it is configured: the
    /// program is to stop. Providers that do not answer are asked again for as long as it
    /// takes, and this waits with them.
    pub async fn started(&self) -> Result<(), String> {
        let mut started = self.started.clone();
        let stopped = || STOPPED_ON_FAULT.to_owned();
        let done = started.wait_for(Option::is_some).await;
        done.map_or_else(
            |_| Err(stopped()),
            |d| d.clone().unwrap_or_else(|| Err(stopped())),
        )
    }

    fn followed(
        config: Config,
        chain: Chain,
        key: GasKey,
        journal: Journal,
        state: State,
        timing: Timing,
    ) -> Engine {
        let mut engine = Engine::build(config, chain, key, journal, state, false, timing);
        let (started, watched) = watch::channel(None);
        let follower = tokio::spawn(engine.inner.clone().run(timing, started));
        engine.follower = Some(follower.abort_handle());
        engine.started = watched;
        engine
    }

    /// For the tests: [`Engine::start`] with other waits.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn with_timing(
        config: Config,
        chain: Chain,
        key: GasKey,
        journal: Journal,
        state: State,
        timing: Timing,
    ) -> Engine {
        Engine::followed(config, chain, key, journal, state, timing)
    }

    /// For the tests of verify and settle alone: no start and no follow-up.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn unfollowed(
        config: Config,
        chain: Chain,
        key: GasKey,
        journal: Journal,
        state: State,
    ) -> Engine {
        let timing = Timing::default();
        Engine::build(config, chain, key, journal, state, true, timing)
    }

    /// For the tests: whether nothing more is signed until a restart.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn halted(&self) -> bool {
        self.inner.sender.book().0.halted
    }

    /// For the tests: the follow-up panics at its next round.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn crash_follower(&self) {
        let order = std::sync::atomic::Ordering::Relaxed;
        self.inner.crash.store(true, order);
    }

    fn build(
        config: Config,
        chain: Chain,
        key: GasKey,
        journal: Journal,
        state: State,
        ready: bool,
        timing: Timing,
    ) -> Engine {
        let domain = config.domain();
        let replace_after = timing.replace_after;
        let sender = Sender::new(&config, key, journal, state, ready, replace_after);
        Engine {
            inner: Arc::new(Inner {
                config,
                domain,
                chain,
                sender: Arc::new(sender),
                crash: AtomicBool::new(false),
                fees: tokio::sync::Mutex::new(None),
            }),
            follower: None,
            started: watch::channel(None).1,
        }
    }

    /// For the tests: leaves the lock as a panic while holding it would.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn poison(&self) {
        let sender = self.inner.sender.clone();
        let panicked = std::thread::spawn(move || {
            let _book = sender.book();
            panic!("poisoned for a test");
        });
        assert!(panicked.join().is_err());
    }

    /// For the tests: the jobs of `payer` that wait now, for money or for a place.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn waiting(&self, payer: Address) -> usize {
        self.inner.sender.waiting(payer)
    }

    /// Whether something was signed for this payment, or is being signed now: the journal
    /// file does not have it until the write is done.
    pub(crate) fn holds(&self, payment: &PaymentPayload) -> bool {
        read(&payment.payload).is_some_and(|(auth, _)| {
            let (book, _) = self.inner.sender.book();
            book.holds(auth.from, &auth.nonce)
        })
    }

    /// Collects the payment, at most once however often and by however many it is asked. A
    /// caller that goes away changes nothing.
    pub async fn settle(
        &self,
        payment: &PaymentPayload,
        required: &PaymentRequirements,
        instance: &Hash,
    ) -> SettleResponse {
        self.settle_at(payment, required, instance, Instant::now())
            .await
    }

    /// [`Engine::settle`] of a call that `arrived` before now: what it waited on the way
    /// counts against its time, and one already too old is not signed for.
    pub async fn settle_at(
        &self,
        payment: &PaymentPayload,
        required: &PaymentRequirements,
        instance: &Hash,
        arrived: Instant,
    ) -> SettleResponse {
        let inner = self.inner.clone();
        let call = read(&payment.payload).map(|(auth, _)| {
            Arc::new(Call {
                fits: inner.ours(required)
                    && required.amount.parse() == Ok(auth.value)
                    && Address::parse(&required.pay_to) == Some(auth.to),
                auth,
                instance: *instance,
                send_by: arrived + SEND_BY,
                answer_by: arrived + ANSWER_BY,
            })
        });
        let (payment, required) = (payment.clone(), required.clone());
        let task = tokio::spawn({
            let (inner, call) = (inner.clone(), call.clone());
            async move { inner.settle(&payment, &required, call).await }
        });
        // The task answers by itself in time, unless the disk holds it or it panicked.
        let backstop = arrived + ANSWER_BY + Duration::from_millis(100);
        match timeout_at(backstop, task).await {
            Ok(Ok(answer)) => answer,
            _ => match call.as_ref().and_then(|c| inner.held(c)) {
                Some(Held::Answer(answer)) => answer,
                Some(Held::Open(hash)) => inner.pending(call.as_deref(), hash),
                // Past `SEND_BY` with nothing to be found: it is never signed.
                None => inner.refused(reason::BUSY, None, None),
            },
        }
    }

    /// Whether `payment` pays `required` and would be collected if sent now.
    pub async fn verify(
        &self,
        payment: &PaymentPayload,
        required: &PaymentRequirements,
    ) -> VerifyResponse {
        let deadline = Instant::now() + VERIFY_BUDGET;
        match self.inner.judge(payment, required, deadline).await {
            Ok(good) => VerifyResponse {
                is_valid: true,
                invalid_reason: None,
                payer: Some(good.auth.from.to_string()),
            },
            Err(refusal) => VerifyResponse {
                is_valid: false,
                invalid_reason: Some(refusal.reason.to_owned()),
                payer: refusal.payer.map(|payer| payer.to_string()),
            },
        }
    }
}

impl Inner {
    /// A good payment. Only the last step asks the providers, so a payment that is forged
    /// or already sent costs no call.
    async fn judge(
        &self,
        payment: &PaymentPayload,
        required: &PaymentRequirements,
        deadline: Instant,
    ) -> Result<Good, Refusal> {
        let invalid = || unproven(reason::INVALID_PAYMENT);
        if !self.ours(required) {
            return Err(invalid());
        }
        local_check(payment, required, SystemTime::now(), MAX_WINDOW).map_err(|_| invalid())?;
        let (authorization, signature) = read(&payment.payload).ok_or_else(invalid)?;

        // By the address the payment claims: there is no proven one yet, and it says no
        // more than the chain does.
        let (used, halted) = {
            let (book, poisoned) = self.sender.book();
            if poisoned {
                return Err(unproven(reason::UNAVAILABLE));
            }
            let used = book.holds(authorization.from, &authorization.nonce);
            (used, book.halted)
        };
        if used {
            return Err(unproven(reason::ALREADY_USED));
        }
        // Settle would sign nothing: a yes would have the page made for a sale that cannot be.
        if halted {
            return Err(unproven(reason::UNAVAILABLE));
        }

        // A smart wallet's signature has another length. One of this length from an account
        // with code is refused below.
        if signature.len() != 2 + 2 * 65 {
            return Err(unproven(reason::UNSUPPORTED_SIGNATURE));
        }
        let invalid_signature = || unproven(reason::INVALID_SIGNATURE);
        let signature = PayerSignature::parse(signature).ok_or_else(invalid_signature)?;
        let payer = recover_payer(&authorization, &signature, &self.domain)
            .filter(|payer| *payer == authorization.from)
            .ok_or_else(invalid_signature)?;

        let call = transfer_call(&authorization, &signature);
        let simulated =
            self.chain
                .simulate(self.sender.wallet(), self.config.asset, &call, GAS_LIMIT);
        let refusal = |reason| Refusal {
            reason,
            payer: Some(payer),
        };
        // Side by side, so that neither makes the answer later.
        let both = async { tokio::join!(self.chain.has_code(payer), simulated) };
        match timeout_at(deadline, both).await {
            // The token would ask that code, which can accept here and refuse on the chain.
            Ok((Ok(true), _)) => Err(refusal(reason::UNSUPPORTED_SIGNATURE)),
            Ok((Ok(false), Ok(true))) => Ok(Good {
                auth: authorization,
                call,
            }),
            Ok((Ok(false), Ok(false))) => Err(refusal(reason::PAYMENT_WOULD_FAIL)),
            _ => Err(refusal(reason::CHAIN_UNAVAILABLE)),
        }
    }

    async fn settle(
        &self,
        payment: &PaymentPayload,
        required: &PaymentRequirements,
        call: Option<Arc<Call>>,
    ) -> SettleResponse {
        // What cannot be read is not in the journal either, and verify would refuse it so.
        let Some(call) = call else {
            return self.refused(reason::INVALID_PAYMENT, None, None);
        };
        // Asked first: a payment already sent is past verify and, perhaps, its time window.
        match self.held(&call) {
            Some(Held::Answer(answer)) => return answer,
            Some(Held::Open(hash)) => return self.follow(&call, hash).await,
            None => {}
        }
        if Instant::now() >= call.send_by {
            // The signature has not been checked: nobody is named.
            return self.refused(reason::BUSY, None, None);
        }
        let (reason, payer) = match self.judge(payment, required, call.send_by).await {
            Ok(good) => match self.collect(&call, good).await {
                Collected::Sent(hash) => return self.follow(&call, hash).await,
                Collected::Unwritten(hash) => return self.pending(Some(&call), hash),
                // `held` below has it.
                Collected::Held => (reason::UNAVAILABLE, None),
                Collected::Refused(reason) => (reason, Some(call.auth.from)),
            },
            Err(refusal) => (refusal.reason, refusal.payer),
        };
        // No refusal without looking again: another call may have signed it meanwhile.
        match self.held(&call) {
            Some(Held::Answer(answer)) => answer,
            Some(Held::Open(hash)) => self.follow(&call, hash).await,
            // Held a moment ago and forgotten since: nothing to name.
            None if reason == reason::ALREADY_USED => self.refused(reason::NONCE_USED, payer, None),
            None => self.refused(reason, payer, None),
        }
    }

    /// What is known of this authorization, when something was signed for it.
    fn held(&self, call: &Call) -> Option<Held> {
        let (book, poisoned) = self.sender.book();
        let (from, nonce) = (call.auth.from, &call.auth.nonce);
        let signing = book.signing.as_ref();
        let signing = signing.filter(|s| s.auth.from == from && s.auth.nonce == *nonce);
        let (auth, instance, hash, end) = match (signing, book.state.find(from, nonce)) {
            (Some(s), _) => (&s.auth, s.instance, s.hash, None),
            (None, Some(p)) => {
                // The payment's own newest: a cancel moves nothing of the payer's.
                let last = p.sent.iter().rev().find(|s| !s.cancel);
                let last = last.map(|s| s.hash).unwrap_or_default();
                let hash = p.end.map_or(last, |end| end.hash);
                (&p.auth, p.instance, hash, p.end)
            }
            (None, None) => return None,
        };
        // Another anvil, or other terms under the same payer and nonce: the payment that is
        // here is not the one asked about.
        let theirs = *auth != call.auth || !call.fits || instance != call.instance;
        let answer = if theirs || now() > auth.valid_before.saturating_add(KEEP) {
            self.refused(reason::NONCE_USED, Some(from), Some(hash))
        } else if poisoned {
            self.pending(Some(call), hash)
        } else {
            match end {
                Some(end) if end.how == Outcome::Paid => self.ended(from, end),
                Some(_) => self.refused(reason::NONCE_USED, Some(from), Some(hash)),
                None => return Some(Held::Open(hash)),
            }
        };
        Some(Held::Answer(answer))
    }

    /// Reads what the signing needs and hands the job to the sender until it is signed,
    /// refused or out of time.
    async fn collect(&self, call: &Call, good: Good) -> Collected {
        let job = Arc::new(Job {
            auth: good.auth,
            instance: call.instance,
            call: good.call,
            send_by: call.send_by,
        });
        let mut ends = self.sender.changes();
        let (mut balance, mut fees) = (None, None);
        let mut waiting = None;
        let mut waiter: Option<Waiter> = None;
        loop {
            if Instant::now() >= call.send_by {
                return Collected::Refused(waiting.unwrap_or(reason::BUSY));
            }
            let read = async {
                tokio::join!(
                    async {
                        match balance {
                            Some(balance) => Some(balance),
                            None => match &waiter {
                                Some(waiter) => self.shared_balance(job.auth.from, waiter).await,
                                None => self.balance(job.auth.from).await,
                            },
                        }
                    },
                    async {
                        match fees.take() {
                            Some(fees) => Some(fees),
                            None => self.fees().await,
                        }
                    },
                )
            };
            let Ok((Some(token), Some(fee))) = timeout_at(call.send_by, read).await else {
                return Collected::Refused(waiting.unwrap_or(reason::CHAIN_UNAVAILABLE));
            };
            (balance, fees) = (Some(token), Some(fee.clone()));
            ends.borrow_and_update();
            match self.sender.sign(job.clone(), token, fee).await {
                Step::Signed { hash, raw: None } => return Collected::Unwritten(hash),
                Step::Signed {
                    hash,
                    raw: Some(raw),
                } => {
                    self.send(raw);
                    return Collected::Sent(hash);
                }
                Step::Held => return Collected::Held,
                Step::Refused(reason) => return Collected::Refused(reason),
                Step::Stale {
                    balance: old_balance,
                    fees: old_fees,
                } => {
                    balance = balance.filter(|_| !old_balance);
                    fees = fees.filter(|_| !old_fees);
                }
                Step::Wait(reason) => {
                    if waiter.is_none() {
                        let (payer, value) = (job.auth.from, job.auth.value);
                        waiter = self.sender.wait(payer, value, token.amount);
                        if waiter.is_none() {
                            return Collected::Refused(reason::INSUFFICIENT_FUNDS);
                        }
                    }
                    waiting = Some(reason);
                    if timeout_at(call.send_by, ends.changed()).await.is_err() {
                        return Collected::Refused(reason);
                    }
                }
            }
        }
    }

    pub(crate) fn send(&self, raw: Vec<u8>) {
        let chain = self.chain.clone();
        // Nobody waits for it: only a receipt says anything.
        tokio::spawn(async move { chain.send(&raw).await });
    }

    async fn balance(&self, payer: Address) -> Option<Balance> {
        // Counted before the asking: an end during it must show.
        let ends = self.sender.ends();
        let amount = self
            .chain
            .token_balance(self.config.asset, payer)
            .await
            .ok()?;
        Some(Balance { amount, ends })
    }

    /// The reading the waiting jobs of a payer share.
    async fn shared_balance(&self, payer: Address, waiter: &Waiter) -> Option<Balance> {
        let mut last = waiter.balance.lock().await;
        if let Some(balance) = *last
            && self.sender.current(payer, &balance)
        {
            return Some(balance);
        }
        let balance = self.balance(payer).await?;
        *last = Some(balance);
        Some(balance)
    }

    pub(crate) async fn fees(&self) -> Option<Fees> {
        let mut last = self.fees.lock().await;
        let first = self.sender.book().0.state.next_number().is_none();
        if let Some(fees) = &*last
            && fees.asked.elapsed() <= FEES_GOOD
            && (!first || fees.number.is_some())
        {
            return Some(fees.clone());
        }
        let (asked, released) = (Instant::now(), self.sender.released());
        let wallet = self.sender.wallet();
        let (view, extra, number) = tokio::join!(
            self.chain.view(wallet),
            self.chain.extra_fees(TX_BYTES, GAS_LIMIT),
            async {
                match first {
                    true => self.chain.number(wallet).await.map(Some),
                    false => Ok(None),
                }
            },
        );
        let fees = Fees {
            view: view.ok()?,
            extra: extra.ok()?,
            number: number.ok()?,
            released,
            asked,
        };
        *last = Some(fees.clone());
        Some(fees)
    }

    /// Asks for the receipt until the end is recorded or the time to answer is up. `named`
    /// is the transaction a pending answer names.
    async fn follow(&self, call: &Call, named: Hash) -> SettleResponse {
        loop {
            let (end, sent): (Option<End>, Vec<Sent>) = {
                let (book, poisoned) = self.sender.book();
                if poisoned {
                    break;
                }
                // Not there while it is being written.
                match book.state.find(call.auth.from, &call.auth.nonce) {
                    Some(p) => (p.end, p.sent.clone()),
                    None => (None, Vec::new()),
                }
            };
            if let Some(end) = end {
                return self.ended(call.auth.from, end);
            }
            for sent in &sent {
                if let Some(end) = self.conclude(&call.auth, sent, call.answer_by).await {
                    return self.ended(call.auth.from, end);
                }
            }
            if Instant::now() + POLL >= call.answer_by {
                break;
            }
            sleep(POLL).await;
        }
        self.pending(Some(call), named)
    }

    /// Records the end of the payment, when the providers agree on what `sent`, one of its
    /// transactions, did.
    pub(crate) async fn conclude(
        &self,
        auth: &Authorization,
        sent: &Sent,
        by: Instant,
    ) -> Option<End> {
        let hash = sent.hash;
        let receipt = timeout_at(by, self.chain.receipt(&hash)).await;
        let Receipt::Mined {
            ok,
            block,
            cost,
            transfers,
        } = receipt.ok()?.ok()?
        else {
            return None;
        };
        let paid = ok && self.pays(auth, &transfers);
        let how = if paid && !sent.cancel {
            Outcome::Paid
        } else {
            let used = self.chain.used(self.config.asset, auth.from, &auth.nonce);
            match (timeout_at(by, used).await.ok()?.ok()?, ok) {
                (true, _) => Outcome::UsedElsewhere,
                // Our own empty transaction has the number: nothing was moved.
                _ if sent.cancel => Outcome::Cancelled,
                (false, false) => {
                    // By when it was mined, not by when we look.
                    let mined = timeout_at(by, self.chain.block_time(block)).await;
                    match mined.ok()?.ok()? < auth.valid_before {
                        true => Outcome::Failed,
                        // Too late to be collected: nothing the payer did.
                        false => Outcome::Cancelled,
                    }
                }
                // It succeeded and shows no such payment, yet the authorization is unused:
                // nothing here can be believed.
                (false, true) => return None,
            }
        };
        if ok && !sent.cancel && how != Outcome::Paid {
            eprintln!(
                "anvil-pay: ERROR a transaction of payer {} succeeded without the payment, \
                 check it: {}",
                auth.from,
                hex(hash)
            );
        }
        self.sender.end(auth.clone(), hash, how, cost).await
    }

    /// Whether `transfers` hold exactly one of the token, and that one the payment.
    pub(crate) fn pays(&self, auth: &Authorization, transfers: &[Transfer]) -> bool {
        let paid = Transfer {
            token: self.config.asset,
            from: auth.from,
            to: auth.to,
            value: auth.value,
        };
        let ours = transfers.iter().filter(|t| t.token == self.config.asset);
        ours.eq([&paid])
    }

    fn ended(&self, payer: Address, end: End) -> SettleResponse {
        let reason = match end.how {
            Outcome::Paid => None,
            Outcome::Failed | Outcome::Cancelled => Some(reason::TRANSACTION_FAILED),
            Outcome::UsedElsewhere => Some(reason::NONCE_USED),
        };
        self.answer(reason, Some(payer), Some(end.hash))
    }

    fn pending(&self, call: Option<&Call>, hash: Hash) -> SettleResponse {
        let payer = call.map(|c| c.auth.from);
        self.refused(reason::PENDING, payer, Some(hash))
    }

    fn refused(&self, reason: &str, payer: Option<Address>, hash: Option<Hash>) -> SettleResponse {
        self.answer(Some(reason), payer, hash)
    }

    fn answer(
        &self,
        reason: Option<&str>,
        payer: Option<Address>,
        hash: Option<Hash>,
    ) -> SettleResponse {
        SettleResponse {
            success: reason.is_none(),
            error_reason: reason.map(str::to_owned),
            payer: payer.map(|payer| payer.to_string()),
            transaction: hash.map(hex).unwrap_or_default(),
            network: format!("eip155:{}", self.config.chain_id),
        }
    }

    /// Whether what anvil requires is something this helper collects. The amount is
    /// anvil's to choose, above zero.
    fn ours(&self, required: &PaymentRequirements) -> bool {
        let amount = &required.amount;
        required.scheme == "exact"
            && required.network == format!("eip155:{}", self.config.chain_id)
            && Address::parse(&required.asset) == Some(self.config.asset)
            && required.extra["name"] == self.config.asset_name.as_str()
            && required.extra["version"] == self.config.asset_version.as_str()
            && Address::parse(&required.pay_to).is_some_and(|to| self.config.pay_to.contains(&to))
            && amount.bytes().all(|b| b.is_ascii_digit())
            && amount.parse::<u128>().is_ok_and(|amount| amount > 0)
    }
}

pub(crate) fn hex(hash: Hash) -> String {
    let digits: String = hash.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

/// The authorization and the signature's text, from a payload `local_check` has passed.
fn read(payload: &Value) -> Option<(Authorization, &str)> {
    let field = |name: &str| payload["authorization"][name].as_str();
    let mut nonce = [0; 32];
    if !unhex(field("nonce")?.strip_prefix("0x")?.as_bytes(), &mut nonce) {
        return None;
    }
    let authorization = Authorization {
        from: Address::parse(field("from")?)?,
        to: Address::parse(field("to")?)?,
        value: field("value")?.parse().ok()?,
        valid_after: field("validAfter")?.parse().ok()?,
        valid_before: field("validBefore")?.parse().ok()?,
        nonce,
    };
    let signature = payload["signature"].as_str()?;
    let digits = signature.strip_prefix("0x")?;
    let hex = digits.len() % 2 == 0 && digits.bytes().all(|b| b.is_ascii_hexdigit());
    hex.then_some((authorization, signature))
}
