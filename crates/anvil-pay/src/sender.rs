//! The one place that signs. One job at a time holds the journal, and what may refuse it is
//! decided under the same lock as the signing, with no provider asked in between: the slow
//! reads are made before, by each job on its own.

use crate::chain::View;
use crate::config::{Config, GAS_LIMIT};
use crate::engine::{hex, reason};
use crate::eth::{Address, Authorization, Hash, Transaction};
use crate::journal::{End, Entry, Event, Journal, Outcome, Payment, State};
use crate::key::GasKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::sync::watch;
use tokio::time::{Instant, timeout_at};

/// Transactions sent and not settled.
pub const MAX_OPEN: usize = 16;
/// A fee reading older than this is made again before it is signed with.
pub(crate) const FEES_GOOD: Duration = Duration::from_secs(2);
/// The gas of the empty transaction that only takes a number.
const PLAIN_GAS: u64 = 21_000;

/// What is remembered beside the journal's file. Never held across an await or a disk write.
pub(crate) struct Book {
    pub(crate) state: State,
    /// Signed and not yet applied to `state`. One that stays, after a panic, is still found,
    /// and nothing else is signed.
    pub(crate) signing: Option<Signing>,
    /// A write failed, or the follow-up stopped: nothing more is signed until a restart.
    pub(crate) halted: bool,
    /// The start has looked at the open payments; no new one is signed before.
    ready: bool,
    /// When the lowest open number last ended: from then on the next one blocks.
    pub(crate) freed: u64,
    /// Payments ended since the start, and the count at each payer's latest.
    ends: u64,
    last_end: HashMap<[u8; 20], u64>,
    /// What the ended ones had reserved, all together.
    released: u128,
    /// The jobs that wait, by payer.
    waiting: HashMap<[u8; 20], Waiting>,
}

#[derive(Default)]
struct Waiting {
    jobs: usize,
    /// What they are to pay, all together.
    amount: u128,
    /// Their last balance reading: one of them reads again after an end, for all.
    balance: SharedBalance,
}

pub(crate) type SharedBalance = Arc<tokio::sync::Mutex<Option<Balance>>>;

/// A job's place among those of its payer that wait, given back when dropped.
pub(crate) struct Waiter {
    sender: Arc<Sender>,
    payer: Address,
    value: u128,
    pub(crate) balance: SharedBalance,
}

impl Drop for Waiter {
    fn drop(&mut self) {
        let (mut book, _) = self.sender.book();
        if let Some(waiting) = book.waiting.get_mut(&self.payer.0) {
            waiting.jobs -= 1;
            waiting.amount -= self.value;
            if waiting.jobs == 0 {
                book.waiting.remove(&self.payer.0);
            }
        }
    }
}

impl Book {
    fn current(&self, payer: Address, balance: &Balance) -> bool {
        let last = self.last_end.get(&payer.0);
        last.is_none_or(|&e| e <= balance.ends)
    }

    /// Whether something was signed for this authorization, applied yet or not.
    pub(crate) fn holds(&self, payer: Address, nonce: &Hash) -> bool {
        let signing = self.signing.as_ref();
        signing.is_some_and(|s| s.auth.from == payer && s.auth.nonce == *nonce)
            || self.state.find(payer, nonce).is_some()
    }
}

pub(crate) struct Signing {
    pub(crate) auth: Authorization,
    pub(crate) instance: Hash,
    pub(crate) hash: Hash,
}

/// What one job brings to be signed.
pub(crate) struct Job {
    pub(crate) auth: Authorization,
    pub(crate) instance: Hash,
    /// The call data of `transferWithAuthorization`.
    pub(crate) call: Vec<u8>,
    pub(crate) send_by: Instant,
}

/// A payer's token balance, and how many payments had ended before it was asked for.
#[derive(Clone, Copy)]
pub(crate) struct Balance {
    pub(crate) amount: u128,
    pub(crate) ends: u64,
}

#[derive(Clone)]
pub(crate) struct Fees {
    pub(crate) view: View,
    /// The most the L1 and operator fees may come to.
    pub(crate) extra: u128,
    /// The providers' next number, asked only while the journal has none.
    pub(crate) number: Option<u64>,
    /// What ended payments had reserved before the balance in `view` was asked for.
    pub(crate) released: u128,
    pub(crate) asked: Instant,
}

pub(crate) enum Step {
    /// Signed. `raw` is there only when it is on disk, and so may be sent.
    Signed {
        hash: Hash,
        raw: Option<Vec<u8>>,
    },
    /// The journal holds this authorization already.
    Held,
    Refused(&'static str),
    /// Not now: to be asked again when a payment has ended.
    Wait(&'static str),
    Stale {
        balance: bool,
        fees: bool,
    },
}

pub(crate) struct Sender {
    key: GasKey,
    chain_id: u64,
    token: Address,
    max_fee: u128,
    max_day: u128,
    /// Held by whoever writes, through the write.
    journal: Arc<tokio::sync::Mutex<Journal>>,
    book: Mutex<Book>,
    /// Told when a payment ends, and when the start is done.
    ended: watch::Sender<()>,
    /// A payment not mined this long after it blocks the later ones stops new sales.
    replace_after: Duration,
}

impl Sender {
    pub(crate) fn new(
        config: &Config,
        key: GasKey,
        journal: Journal,
        state: State,
        ready: bool,
        replace_after: Duration,
    ) -> Sender {
        Sender {
            key,
            chain_id: config.chain_id,
            token: config.asset,
            max_fee: config.max_fee_per_payment,
            max_day: config.max_gas_per_day,
            journal: Arc::new(tokio::sync::Mutex::new(journal)),
            book: Mutex::new(Book {
                state,
                signing: None,
                halted: false,
                ready,
                freed: 0,
                ends: 0,
                last_end: HashMap::new(),
                released: 0,
                waiting: HashMap::new(),
            }),
            ended: watch::Sender::new(()),
            replace_after,
        }
    }

    pub(crate) fn ready(&self) {
        self.book().0.ready = true;
        self.ended.send_replace(());
    }

    /// Nothing more is signed until a restart.
    pub(crate) fn halt(&self) {
        self.book().0.halted = true;
    }

    pub(crate) fn wallet(&self) -> Address {
        self.key.address()
    }

    /// The book, and whether a panic has left it in doubt. One in doubt may be read for the
    /// hash of what was signed, and for nothing that says yes.
    pub(crate) fn book(&self) -> (MutexGuard<'_, Book>, bool) {
        match self.book.lock() {
            Ok(book) => (book, false),
            Err(poisoned) => (poisoned.into_inner(), true),
        }
    }

    pub(crate) fn ends(&self) -> u64 {
        self.book().0.ends
    }

    pub(crate) fn released(&self) -> u128 {
        self.book().0.released
    }

    pub(crate) fn changes(&self) -> watch::Receiver<()> {
        self.ended.subscribe()
    }

    /// Lets a job wait when `balance` pays for it beside those of its payer that wait
    /// already: more could never all be signed, and each holds one of anvil's calls.
    pub(crate) fn wait(
        self: &Arc<Self>,
        payer: Address,
        value: u128,
        balance: u128,
    ) -> Option<Waiter> {
        let (mut book, _) = self.book();
        let waiting = book.waiting.entry(payer.0).or_default();
        let amount = waiting.amount.checked_add(value).filter(|&a| a <= balance);
        let Some(amount) = amount else {
            if waiting.jobs == 0 {
                book.waiting.remove(&payer.0);
            }
            return None;
        };
        waiting.amount = amount;
        waiting.jobs += 1;
        let shared = waiting.balance.clone();
        drop(book);
        Some(Waiter {
            sender: self.clone(),
            payer,
            value,
            balance: shared,
        })
    }

    /// For the tests: the jobs of `payer` that wait now.
    #[cfg(debug_assertions)]
    pub(crate) fn waiting(&self, payer: Address) -> usize {
        let (book, _) = self.book();
        book.waiting.get(&payer.0).map_or(0, |waiting| waiting.jobs)
    }

    /// Whether no payment of `payer` has ended since `balance` was asked for.
    pub(crate) fn current(&self, payer: Address, balance: &Balance) -> bool {
        self.book().0.current(payer, balance)
    }

    /// The stuck number every later one waits behind: one that can no longer pay, or the
    /// lowest when it has been replaced or is long not mined.
    fn blocking<'a>(&self, book: &'a Book, now: u64) -> Option<&'a Payment> {
        let expired = book.state.open().find(|p| p.auth.valid_before <= now);
        let slow = book.state.open().next().filter(|p| {
            let waited = now.saturating_sub(p.time.max(book.freed));
            p.sent.len() > 1 || waited >= self.replace_after.as_secs()
        });
        expired.or(slow)
    }

    /// The number that stops new sales now, its payer and its newest transaction.
    pub(crate) fn stuck(&self) -> Option<(u64, Address, Hash)> {
        let (book, _) = self.book();
        let payment = self.blocking(&book, now())?;
        let newest = payment.sent.last()?.hash;
        Some((payment.number, payment.auth.from, newest))
    }

    /// The signing step, once it is this job's turn.
    pub(crate) async fn sign(
        self: &Arc<Self>,
        job: Arc<Job>,
        balance: Balance,
        fees: Fees,
    ) -> Step {
        let journal = self.journal.clone().lock_owned();
        let Ok(mut journal) = timeout_at(job.send_by, journal).await else {
            return Step::Refused(reason::BUSY);
        };
        let sender = self.clone();
        // Off the runtime: the write waits for the disk.
        let step = move || sender.sign_now(&mut journal, &job, balance, &fees);
        // A panic: whether something was signed is for the caller to look up.
        tokio::task::spawn_blocking(step)
            .await
            .unwrap_or(Step::Refused(reason::UNAVAILABLE))
    }

    fn sign_now(&self, journal: &mut Journal, job: &Job, balance: Balance, fees: &Fees) -> Step {
        let now = now();
        let auth = &job.auth;
        let (mut book, poisoned) = self.book();
        if poisoned {
            return Step::Refused(reason::UNAVAILABLE);
        }
        if book.holds(auth.from, &auth.nonce) {
            return Step::Held;
        }
        if book.halted || book.signing.is_some() {
            return Step::Refused(reason::UNAVAILABLE);
        }
        // Under the lock a caller that gave up looks under: after this time, what it did not
        // find is never signed.
        if Instant::now() >= job.send_by {
            return Step::Refused(reason::BUSY);
        }
        if book.state.blocked(auth.from, now) {
            return Step::Refused(reason::PAYER_BLOCKED);
        }
        // A payment that ended after the balance was asked for is in neither the balance nor
        // the open ones.
        let stale = Step::Stale {
            balance: !book.current(auth.from, &balance),
            fees: fees.asked.elapsed() > FEES_GOOD,
        };
        if !matches!(
            stale,
            Step::Stale {
                balance: false,
                fees: false
            }
        ) {
            return stale;
        }

        let theirs = book.state.open().filter(|p| p.auth.from == auth.from);
        let open = theirs.fold(0, |sum: u128, p| sum.saturating_add(p.auth.value));
        if open
            .checked_add(auth.value)
            .is_none_or(|n| n > balance.amount)
        {
            // Several may have been mined and not yet recorded, and so be counted twice.
            return if open > 0 && auth.value <= balance.amount {
                Step::Wait(reason::INSUFFICIENT_FUNDS)
            } else {
                Step::Refused(reason::INSUFFICIENT_FUNDS)
            };
        }

        let Some((max_fee, reserved)) = price(fees, self.max_fee) else {
            return Step::Refused(reason::FEE_TOO_HIGH);
        };
        let reservations = book.state.open().map(|p| p.reserved());
        let gas = reservations
            .fold(book.released - fees.released, u128::saturating_add)
            .checked_add(reserved);
        if gas.is_none_or(|gas| gas > fees.view.balance) {
            return Step::Refused(reason::OUT_OF_GAS);
        }
        let day = book.state.spent_today(now).checked_add(reserved);
        if day.is_none_or(|day| day > self.max_day) {
            return Step::Refused(reason::DAILY_LIMIT);
        }
        if !book.ready {
            return Step::Wait(reason::UNAVAILABLE);
        }
        if self.blocking(&book, now).is_some() || book.state.open().count() >= MAX_OPEN {
            return Step::Wait(reason::BUSY);
        }
        let Some(number) = book.state.next_number().or(fees.number) else {
            return Step::Stale {
                balance: false,
                fees: true,
            };
        };

        let signed = self.key.sign(&Transaction {
            chain_id: self.chain_id,
            number,
            tip: fees.view.tip,
            max_fee,
            gas: GAS_LIMIT,
            to: self.token,
            data: job.call.clone(),
        });
        book.signing = Some(Signing {
            auth: auth.clone(),
            instance: job.instance,
            hash: signed.hash,
        });
        drop(book);
        let event = Event::Signed(Entry {
            number,
            auth: auth.clone(),
            instance: job.instance,
            raw: signed.raw.clone(),
            hash: signed.hash,
            reserved,
            time: now,
        });
        let written = self.record(journal, &event, now);
        self.book().0.signing = None;
        Step::Signed {
            hash: signed.hash,
            raw: written.then_some(signed.raw),
        }
    }

    /// The fees of a new transaction for the number of `old`, or `None` when none that is
    /// higher by enough fits the cap.
    fn above(&self, old: &[u8], cancel: bool, fees: &Fees) -> Option<Bid> {
        let old = Transaction::read(old)?;
        let (gas, cap) = match cancel {
            true => (PLAIN_GAS, self.max_fee.checked_mul(2)?),
            false => (GAS_LIMIT, self.max_fee),
        };
        let room = cap.checked_sub(fees.extra)? / u128::from(gas);
        let (mut tip, mut max_fee) = (bumped(old.tip)?, bumped(old.max_fee)?);
        let going = fees.view.base_fee.checked_add(fees.view.tip)?;
        // What a transaction signed now would offer, when the going fee fits.
        if going <= room {
            tip = tip.max(fees.view.tip);
            max_fee = max_fee.max(room.min(going.saturating_add(fees.view.base_fee)));
        } else if !cancel {
            // Higher than before and still not enough to be mined: no use.
            return None;
        }
        max_fee = max_fee.max(tip);
        let reserved = u128::from(gas)
            .checked_mul(max_fee)?
            .checked_add(fees.extra)?;
        (max_fee <= room).then_some(Bid {
            gas,
            tip,
            max_fee,
            reserved,
            data: old.data,
        })
    }

    /// Whether [`Sender::reprice`] has a fee to offer.
    pub(crate) fn fits(&self, old: &[u8], cancel: bool, fees: &Fees) -> bool {
        self.above(old, cancel, fees).is_some()
    }

    /// Signs the number of an open payment again, at higher fees: the same call, or with
    /// `cancel` an empty transaction to ourselves. `seen` is how many transactions the
    /// caller knows of the number. Gives the bytes to send only when they are on disk. The
    /// day's budget is not asked: a stuck number stops all sales.
    pub(crate) async fn reprice(
        self: &Arc<Self>,
        number: u64,
        seen: usize,
        cancel: bool,
        fees: Fees,
    ) -> Option<Vec<u8>> {
        let mut journal = self.journal.clone().lock_owned().await;
        let sender = self.clone();
        let step = move || sender.reprice_now(&mut journal, number, seen, cancel, &fees);
        tokio::task::spawn_blocking(step)
            .await
            .unwrap_or_else(|_| self.fault())
    }

    fn reprice_now(
        &self,
        journal: &mut Journal,
        number: u64,
        seen: usize,
        cancel: bool,
        fees: &Fees,
    ) -> Option<Vec<u8>> {
        let now = now();
        let (auth, signed, reserved) = {
            let (book, poisoned) = self.book();
            if poisoned || book.halted || book.signing.is_some() || fees.asked.elapsed() > FEES_GOOD
            {
                return None;
            }
            let payment = book.state.open().find(|p| p.number == number)?;
            let last = payment.sent.last()?;
            // A cancel is never turned back into a payment.
            if payment.sent.len() != seen || (last.cancel && !cancel) {
                return None;
            }
            let bid = self.above(&last.raw, cancel, fees)?;
            let (to, data) = match cancel {
                true => (self.wallet(), Vec::new()),
                false => (self.token, bid.data),
            };
            let signed = self.key.sign(&Transaction {
                chain_id: self.chain_id,
                number,
                tip: bid.tip,
                max_fee: bid.max_fee,
                gas: bid.gas,
                to,
                data,
            });
            (payment.auth.from, signed, bid.reserved)
        };
        let (raw, hash) = (signed.raw.clone(), signed.hash);
        let event = match cancel {
            true => Event::Cancelled {
                number,
                raw,
                hash,
                reserved,
            },
            false => Event::Replaced {
                number,
                raw,
                hash,
                reserved,
            },
        };
        let written = self.record(journal, &event, now);
        let what = if cancel { "cancelled" } else { "replaced" };
        eprintln!(
            "anvil-pay: the transaction of payer {auth} is being {what} by {}",
            hex(hash)
        );
        written.then_some(signed.raw)
    }

    /// Writes `event` and takes it in, also when the write failed: the line may be on the
    /// disk. Whether it is there for certain.
    fn record(&self, journal: &mut Journal, event: &Event, now: u64) -> bool {
        let written = journal.write(event, now);
        let (mut book, poisoned) = self.book();
        book.state.apply(event, now);
        if let Err(e) = &written
            && !book.halted
        {
            eprintln!("anvil-pay: ERROR the journal could not be written, restart: {e}");
            book.halted = true;
        }
        written.is_ok() && !poisoned
    }

    /// Records what a look once final found.
    pub(crate) async fn checked(self: &Arc<Self>, number: u64, there: bool) {
        let mut journal = self.journal.clone().lock_owned().await;
        let sender = self.clone();
        let step = move || {
            sender.record(&mut journal, &Event::Final { number, there }, now());
        };
        tokio::task::spawn_blocking(step)
            .await
            .unwrap_or_else(|_| self.fault());
    }

    /// A panic where something is written: what is on the disk is unknown.
    fn fault<T: Default>(&self) -> T {
        eprintln!("anvil-pay: ERROR a fault in writing the journal, restart");
        self.halt();
        T::default()
    }

    /// Records how `auth`'s payment ended and gives what is recorded, which is the first word
    /// on it. `None` when it cannot be said.
    pub(crate) async fn end(
        self: &Arc<Self>,
        auth: Authorization,
        hash: Hash,
        how: Outcome,
        cost: u128,
    ) -> Option<End> {
        let mut journal = self.journal.clone().lock_owned().await;
        let sender = self.clone();
        let end = move || sender.end_now(&mut journal, &auth, hash, how, cost);
        tokio::task::spawn_blocking(end)
            .await
            .unwrap_or_else(|_| self.fault())
    }

    fn end_now(
        &self,
        journal: &mut Journal,
        auth: &Authorization,
        hash: Hash,
        how: Outcome,
        cost: u128,
    ) -> Option<End> {
        let now = now();
        let (number, reserved) = {
            let (book, poisoned) = self.book();
            let payment = book.state.find(auth.from, &auth.nonce)?;
            if poisoned {
                return None;
            }
            if let Some(end) = payment.end {
                return Some(end);
            }
            (payment.number, payment.reserved())
        };
        let event = Event::Ended {
            number,
            hash,
            how,
            cost,
        };
        let lowest = self.book().0.state.open().next().map(|p| p.number);
        self.record(journal, &event, now);
        if how == Outcome::UsedElsewhere {
            eprintln!(
                "anvil-pay: authorization of payer {} was used elsewhere, not by {}",
                auth.from,
                hex(hash)
            );
        }
        let (mut book, _) = self.book();
        if lowest == Some(number) {
            book.freed = now;
        }
        book.released = book.released.saturating_add(reserved);
        book.ends += 1;
        let ends = book.ends;
        book.last_end.insert(auth.from.0, ends);
        let end = book.state.find(auth.from, &auth.nonce).and_then(|p| p.end);
        drop(book);
        self.ended.send_replace(());
        end
    }
}

/// What [`Sender::reprice`] would sign with.
struct Bid {
    gas: u64,
    tip: u128,
    max_fee: u128,
    reserved: u128,
    /// The call data of the transaction before.
    data: Vec<u8>,
}

/// A quarter higher, rounded up: nodes want at least a tenth more on both fees.
fn bumped(fee: u128) -> Option<u128> {
    fee.checked_add(fee.div_ceil(4).max(1))
}

/// The fee a gas and the most the transaction may cost, within `cap`; `None` when the going
/// fee does not fit. Room for the base fee to double, where the cap leaves it.
fn price(fees: &Fees, cap: u128) -> Option<(u128, u128)> {
    let gas = u128::from(GAS_LIMIT);
    let least = fees.view.base_fee.checked_add(fees.view.tip)?;
    let room = cap.checked_sub(fees.extra)? / gas;
    if room < least {
        return None;
    }
    let max_fee = room.min(least.saturating_add(fees.view.base_fee));
    let reserved = gas.checked_mul(max_fee)?.checked_add(fees.extra)?;
    Some((max_fee, reserved))
}

pub(crate) fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(u64::MAX, |d| d.as_secs())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::os::unix::fs::PermissionsExt;

    /// Regression caught: a job signed past its deadline, after its caller was told `busy`.
    /// Fresh fees and a free journal, so nothing else stands in the way.
    #[test]
    fn the_signing_step_signs_nothing_past_the_deadline() {
        // Beside the test binary: the sources may be read-only, and nothing goes to the
        // system's temporary directory.
        let base = std::env::current_exe().unwrap().with_file_name("scratch");
        fs::create_dir_all(&base).unwrap();
        let dir = tempfile::Builder::new().tempdir_in(base).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let file = dir.path().join("gas.key");
        GasKey::create(&file).unwrap();
        let key = GasKey::read(&file).unwrap();
        let (journal, state) = Journal::open(dir.path(), key.address(), 84532, now()).unwrap();
        let config = Config {
            chain_id: 84532,
            pay_to: Vec::new(),
            asset: Address([1; 20]),
            asset_name: String::new(),
            asset_version: String::new(),
            rpc: Vec::new(),
            key_file: file,
            state_dir: dir.path().to_owned(),
            socket: dir.path().join("pay.sock"),
            client_user: String::new(),
            max_fee_per_payment: 1_000_000_000_000,
            max_gas_per_day: 1_000_000_000_000_000,
            low_gas: 0,
        };
        let slow = Duration::from_secs(30);
        let sender = Sender::new(&config, key, journal, state, true, slow);
        let sign = |send_by| {
            let job = Job {
                auth: Authorization {
                    from: Address([2; 20]),
                    to: Address([3; 20]),
                    value: 1,
                    valid_after: 0,
                    valid_before: now() + 3600,
                    nonce: [4; 32],
                },
                instance: [5; 32],
                call: Vec::new(),
                send_by,
            };
            let fees = Fees {
                view: View {
                    head: 1,
                    balance: 1_000_000_000_000_000,
                    base_fee: 1,
                    tip: 1,
                },
                extra: 0,
                number: Some(0),
                released: 0,
                asked: Instant::now(),
            };
            let balance = Balance { amount: 1, ends: 0 };
            let mut journal = sender.journal.try_lock().unwrap();
            sender.sign_now(&mut journal, &job, balance, &fees)
        };

        assert!(matches!(sign(Instant::now()), Step::Refused(reason::BUSY)));
        let (book, _) = sender.book();
        assert!(book.signing.is_none());
        assert_eq!(book.state.next_number(), None);
        drop(book);
        // The same job in time is signed.
        let later = Instant::now() + Duration::from_secs(1);
        assert!(matches!(sign(later), Step::Signed { raw: Some(_), .. }));
    }
}
