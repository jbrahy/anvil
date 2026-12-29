//! What happens to a signed transaction after the call that sent it has answered: the
//! start's look at what is open, replacing and cancelling what is not mined, and the one
//! look once final.
//!
//! One task does all of it. It signs nothing when the journal has failed, and sends only
//! bytes that are known to be on disk; watching goes on.

use crate::chain::{ChainError, Receipt};
use crate::engine::{ANSWER_BY, Inner, hex};
use crate::eth::Hash;
use crate::journal::{End, Outcome, Payment, Sent};
use crate::sender::{Sender, now};
use std::collections::{HashMap, HashSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::sync::watch;
use tokio::time::{Instant, sleep, timeout_at};

/// A transaction not mined this long after it was sent is sent again at a higher fee, and
/// while it is the lowest, no new payment is signed.
pub const REPLACE_AFTER: Duration = Duration::from_secs(30);
/// This long with no higher fee that fits, and the number is taken by an empty transaction.
pub const CANCEL_AFTER: Duration = Duration::from_secs(60);
/// How often the open payments are looked at.
const TICK: Duration = Duration::from_secs(2);
/// How often the providers are asked for the final block while something waits for it.
const FINAL_EVERY: Duration = Duration::from_secs(60);
/// The pause before the start is tried again.
const RETRY: Duration = Duration::from_secs(5);
const WARN_EVERY: Duration = Duration::from_secs(60);
/// A final block this much younger than the end of a payment would hold its transaction.
const GONE_AFTER: u64 = 60;
/// Payments looked at once final in one round: a backlog is not asked for at once.
const FINAL_ROUND: usize = 16;

/// The waits of the follow-up. Only the tests use others than the default.
#[derive(Clone, Copy)]
pub struct Timing {
    pub replace_after: Duration,
    pub cancel_after: Duration,
    pub tick: Duration,
    /// A payment younger than this is left to the call that sent it.
    pub young: Duration,
    pub final_every: Duration,
    pub retry: Duration,
}

impl Default for Timing {
    fn default() -> Timing {
        Timing {
            replace_after: REPLACE_AFTER,
            cancel_after: CANCEL_AFTER,
            tick: TICK,
            young: ANSWER_BY,
            final_every: FINAL_EVERY,
            retry: RETRY,
        }
    }
}

enum Stop {
    /// The helper cannot run as it is.
    Fatal(String),
    Again(String),
}

/// What the providers say about the transactions of one number.
enum Look {
    Mined,
    /// Enough of them agree that none is mined.
    Unknown,
    NoWord,
}

/// Whether what was recorded of a payment still stands.
enum Standing {
    Holds,
    Gone,
    /// Recorded as not made, and this transaction made it.
    Collected(Hash),
}

/// What is kept between rounds. All of it may be lost in a restart.
#[derive(Default)]
struct Memory {
    /// Since when no higher fee has fitted, by number.
    no_room: HashMap<u64, Instant>,
    /// Since when a number has been used with none of its transactions known.
    taken: HashMap<u64, Instant>,
    resent: HashMap<u64, Instant>,
    /// When no fee was found to fit: the providers are not asked again at once.
    priced: HashMap<u64, (Instant, bool)>,
    /// Where the next looks once final begin.
    final_from: u64,
    /// Whether it has been logged that sales are stopped.
    stopped: bool,
    /// The numbers of dropped payments that have been logged as sent again.
    dropped: HashSet<u64>,
    /// Since when a number below the open ones has been free.
    gap: Option<Instant>,
    warned: Option<Instant>,
    alarmed: Option<Instant>,
    looked_final: Option<Instant>,
}

impl Memory {
    fn warn(&mut self, line: &str) {
        if self.warned.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
            self.warned = Some(Instant::now());
            eprintln!("anvil-pay: WARN {line}");
        }
    }

    /// What the owner must look at, throttled apart from the warnings.
    fn alarm(&mut self, line: &str) {
        if self.alarmed.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
            self.alarmed = Some(Instant::now());
            eprintln!("anvil-pay: ERROR {line}");
        }
    }
}

/// A follow-up that panics must not go unnoticed, nor be done without.
struct Watch(Arc<Sender>);

impl Drop for Watch {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "anvil-pay: ERROR the follow-up stopped on a fault: no new payment is taken \
                 until a restart"
            );
            self.0.halt();
        }
    }
}

impl Inner {
    pub(crate) async fn run(
        self: Arc<Self>,
        timing: Timing,
        started: watch::Sender<Option<Result<(), String>>>,
    ) {
        let _watch = Watch(self.sender.clone());
        let mut memory = Memory::default();
        loop {
            match self.begin(&timing, &mut memory).await {
                Ok(()) => break,
                Err(Stop::Fatal(why)) => {
                    eprintln!("anvil-pay: ERROR {why}");
                    started.send_replace(Some(Err(why)));
                    return;
                }
                Err(Stop::Again(why)) => {
                    memory.warn(&format!("not started, trying again: {why}"));
                    sleep(timing.retry).await;
                }
            }
        }
        self.sender.ready();
        started.send_replace(Some(Ok(())));
        loop {
            sleep(timing.tick).await;
            assert!(!self.crash.load(Ordering::Relaxed), "crashed for a test");
            self.round(&timing, &mut memory).await;
            self.note_stuck(&mut memory);
            self.look_final(&timing, &mut memory).await;
        }
    }

    /// The open payments, lowest number first, when the lowest last ended, and whether
    /// anything may still be signed. `None` when a panic has left that in doubt.
    fn open(&self) -> Option<(Vec<Payment>, u64, bool)> {
        let (book, poisoned) = self.sender.book();
        let open = book.state.open().cloned().collect();
        (!poisoned).then_some((open, book.freed, book.halted))
    }

    /// Chain and token, the wallet's number against the journal's, then what is open: mined
    /// is recorded, too late is cancelled, and the rest is sent again.
    async fn begin(&self, timing: &Timing, memory: &mut Memory) -> Result<(), Stop> {
        self.chain.check(&self.domain).await.map_err(|e| match e {
            ChainError::WrongChain | ChainError::WrongToken => Stop::Fatal(e.to_string()),
            _ => Stop::Again("too few providers answer alike".to_owned()),
        })?;
        let wallet = self.sender.wallet();
        let next = self.sender.book().0.state.next_number();
        // With none, this journal is new: a wallet may have been used before it.
        if let Some(next) = next {
            let counts = self.chain.counts(wallet).await;
            let counts =
                counts.map_err(|_| Stop::Again("too few providers give a count".to_owned()))?;
            let low = counts.iter().map(|c| c.1).min().unwrap_or(next);
            let high = counts.iter().map(|c| c.1).max().unwrap_or(next);
            if low > next {
                return Err(Stop::Fatal(format!(
                    "the gas wallet {wallet} is at transaction {low} and the journal at {next}: \
                     another program uses this key, or a line of the journal was lost; see \
                     docs/anvil-pay.md"
                )));
            }
            if high > next {
                let each = counts.iter().map(|(host, n)| format!("{host} has {n}"));
                return Err(Stop::Again(format!(
                    "a provider has the gas wallet ahead of the journal, which is at {next}, \
                     and another does not: {}",
                    each.collect::<Vec<_>>().join(", ")
                )));
            }
        }
        let Some((open, ..)) = self.open() else {
            return Err(Stop::Fatal("the state is in doubt".to_owned()));
        };
        for payment in &open {
            match self.look(&payment.sent).await {
                Look::NoWord => {
                    return Err(Stop::Again("no word on an open payment".to_owned()));
                }
                Look::Mined => {
                    self.record_mined(payment).await;
                }
                Look::Unknown => {
                    let Some(last) = payment.sent.last() else {
                        continue;
                    };
                    if payment.auth.valid_before <= now() && !last.cancel {
                        self.act(payment, false, 0, timing, memory).await;
                    } else if !self.sender.book().0.halted {
                        // The same bytes: a node that has them says so, and no more.
                        self.send(last.raw.clone());
                    }
                }
            }
        }
        Ok(())
    }

    async fn look(&self, sent: &[Sent]) -> Look {
        let mut unknown = true;
        for sent in sent {
            match self.chain.receipt(&sent.hash).await {
                Ok(Receipt::Mined { .. }) => return Look::Mined,
                Ok(Receipt::Unknown) => {}
                Err(_) => unknown = false,
            }
        }
        match unknown {
            true => Look::Unknown,
            false => Look::NoWord,
        }
    }

    /// Records the end by whichever transaction of the number was mined.
    async fn record_mined(&self, payment: &Payment) -> bool {
        for sent in &payment.sent {
            let by = Instant::now() + ANSWER_BY;
            if self.conclude(&payment.auth, sent, by).await.is_some() {
                return true;
            }
        }
        false
    }

    /// One look at the open payments. A single count says which of them can be mined, so
    /// that receipts are asked for only then, however many are open.
    async fn round(&self, timing: &Timing, memory: &mut Memory) {
        let Some((open, freed, _)) = self.open() else {
            return;
        };
        let numbers = |n: &u64| open.iter().any(|p| p.number == *n);
        memory.no_room.retain(|n, _| numbers(n));
        memory.taken.retain(|n, _| numbers(n));
        memory.resent.retain(|n, _| numbers(n));
        memory.priced.retain(|n, _| numbers(n));
        if open.is_empty() {
            memory.gap = None;
        }
        let now = now();
        let due = |p: &&Payment| {
            p.auth.valid_before <= now || now.saturating_sub(p.time) >= timing.young.as_secs()
        };
        if !open.iter().any(|p| due(&p)) {
            return;
        }
        let Ok(count) = self.chain.mined(self.sender.wallet()).await else {
            return;
        };
        let mut recorded = false;
        for payment in open.iter().filter(|p| p.number < count) {
            if self.record_mined(payment).await || self.give_up(payment).await {
                recorded = true;
            } else if matches!(self.look(&payment.sent).await, Look::Unknown) {
                let since = *memory
                    .taken
                    .entry(payment.number)
                    .or_insert_with(Instant::now);
                if since.elapsed() >= WARN_EVERY {
                    memory.alarm(&format!(
                        "the number of payer {}'s transaction {} has been used and none of \
                         its transactions is known: another program uses this key, or the \
                         providers are behind",
                        payment.auth.from,
                        payment.sent.last().map(|s| hex(s.hash)).unwrap_or_default(),
                    ));
                }
            }
        }
        // What is lowest now has only just become so: it is looked at next time.
        if recorded {
            return;
        }
        match open.iter().map(|p| p.number).find(|&n| n >= count) {
            // A number below the open ones is free again: its block was dropped.
            Some(lowest) if lowest > count => self.fill(count, timing, memory).await,
            _ => memory.gap = None,
        }
        // Only the one that is next can be helped by a higher fee.
        for payment in open.iter().filter(|p| p.number >= count && due(p)) {
            self.act(payment, payment.number == count, freed, timing, memory)
                .await;
        }
    }

    /// Sends the ended transaction of `number` again, the same bytes, once the gap has lasted.
    async fn fill(&self, number: u64, timing: &Timing, memory: &mut Memory) {
        let since = *memory.gap.get_or_insert_with(Instant::now);
        if since.elapsed() < timing.replace_after {
            return;
        }
        // Again after as long, if it is still there.
        memory.gap = Some(Instant::now());
        let ended = {
            let (book, _) = self.sender.book();
            book.state.unchecked().find(|p| p.number == number).cloned()
        };
        memory.alarm(&format!(
            "transaction number {number} of the gas wallet is missing from the chain and later \
             ones wait behind it"
        ));
        if let Some(payment) = ended {
            self.send_ended(&payment, memory);
        }
    }

    /// Sends the transaction an ended payment was recorded with, the same bytes, unless the
    /// journal has failed: what is in memory may then not be on the disk.
    fn send_ended(&self, payment: &Payment, memory: &mut Memory) {
        let (halted, poisoned) = {
            let (book, poisoned) = self.sender.book();
            (book.halted, poisoned)
        };
        let Some(end) = payment.end.filter(|_| !halted && !poisoned) else {
            return;
        };
        let sent = payment.sent.iter().find(|s| s.hash == end.hash);
        let Some(sent) = sent else {
            return;
        };
        // Once for each: it is sent every minute until it is mined.
        if end.how == Outcome::Paid && memory.dropped.insert(payment.number) {
            eprintln!(
                "anvil-pay: WARN payer {}'s payment of {} was dropped from the chain: \
                 transaction {} is sent again",
                payment.auth.from,
                payment.auth.value,
                hex(end.hash)
            );
        }
        self.send(sent.raw.clone());
    }

    /// Ends as unpaid an open payment whose number another program used: none of its
    /// transactions can be mined any more. Only once it has expired, the number is used in a
    /// final block, and enough providers know none of its transactions.
    async fn give_up(&self, payment: &Payment) -> bool {
        let auth = &payment.auth;
        if now() < auth.valid_before {
            return false;
        }
        // Asked before the receipts: what was final then is in them now.
        let taken = self.chain.mined_finally(self.sender.wallet()).await;
        if !taken.is_ok_and(|count| count > payment.number)
            || !matches!(self.look(&payment.sent).await, Look::Unknown)
        {
            return false;
        }
        let used = self.chain.used(self.config.asset, auth.from, &auth.nonce);
        let Ok(used) = used.await else {
            return false;
        };
        let how = match used {
            true => Outcome::UsedElsewhere,
            false => Outcome::Cancelled,
        };
        let Some(sent) = payment.sent.iter().rev().find(|s| !s.cancel) else {
            return false;
        };
        let ended = self.sender.end(auth.clone(), sent.hash, how, 0).await;
        if ended.is_some() {
            let ours: Vec<String> = payment.sent.iter().map(|s| hex(s.hash)).collect();
            let ours = ours.join(", ");
            let which = format!(
                "payer {} of {}, nonce {}, our transactions {ours}",
                auth.from,
                auth.value,
                hex(auth.nonce)
            );
            let number = payment.number;
            match used {
                true => eprintln!(
                    "anvil-pay: ERROR transaction number {number} of the gas wallet is used and \
                     the providers know none of ours; the authorization is marked used \
                     (collected by another transaction, by one of ours the providers no longer \
                     know, or cancelled by the payer); check before refunding or asking again: \
                     {which}"
                ),
                false => eprintln!(
                    "anvil-pay: ERROR another program used the key: transaction number \
                     {number} of the gas wallet is not ours, so this was not made with it: \
                     {which}. Stop that program or change the key; see docs/anvil-pay.md"
                ),
            }
        }
        ended.is_some()
    }

    /// Logs once when a stuck number stops new sales, and once when they go on.
    fn note_stuck(&self, memory: &mut Memory) {
        match self.sender.stuck() {
            Some((number, payer, hash)) if !memory.stopped => {
                memory.stopped = true;
                eprintln!(
                    "anvil-pay: WARN new payments are refused since unix time {}: transaction \
                     number {number}, {} of payer {payer}, is not mined",
                    now(),
                    hex(hash)
                );
            }
            None if memory.stopped => {
                memory.stopped = false;
                eprintln!("anvil-pay: new payments are taken again");
            }
            _ => {}
        }
    }

    /// Sends a transaction that waits once more, at most every `replace_after`.
    fn send_again(&self, number: u64, raw: &[u8], timing: &Timing, memory: &mut Memory) {
        let again = memory.resent.get(&number);
        if again.is_none_or(|at| at.elapsed() >= timing.replace_after) {
            memory.resent.insert(number, Instant::now());
            self.send(raw.to_vec());
        }
    }

    /// Replaces or cancels one that is not mined, when it is time for that. `next` says
    /// whether its number is the one the chain takes next.
    async fn act(
        &self,
        payment: &Payment,
        next: bool,
        freed: u64,
        timing: &Timing,
        memory: &mut Memory,
    ) {
        if self.sender.book().0.halted {
            return;
        }
        let Some(last) = payment.sent.last() else {
            return;
        };
        let now = now();
        let first_cancel = payment.auth.valid_before <= now && !last.cancel;
        // A later number waits for the ones before, not for a higher fee.
        let waited = now.saturating_sub(last.time.max(freed)) >= timing.replace_after.as_secs();
        if !first_cancel && !(next && waited) {
            return;
        }
        let number = payment.number;
        // Five rounds apart while nothing fits, which may last: free providers limit calls.
        let pause = timing.tick * 5;
        // A first cancel does not wait for what was asked about a replacement.
        let asked = memory.priced.get(&number);
        if asked.is_some_and(|&(at, cancel)| at.elapsed() < pause && (cancel || !first_cancel)) {
            return;
        }
        let Some(fees) = self.fees().await else {
            return;
        };
        let cancel = if first_cancel || last.cancel {
            true
        } else if self.sender.fits(&last.raw, false, &fees) {
            memory.no_room.remove(&number);
            false
        } else {
            memory.priced.insert(number, (Instant::now(), false));
            let since = *memory.no_room.entry(number).or_insert_with(Instant::now);
            if since.elapsed() < timing.cancel_after {
                // It may have fallen out of the pools meanwhile.
                self.send_again(number, &last.raw, timing, memory);
                return;
            }
            true
        };
        if !self.sender.fits(&last.raw, cancel, &fees) {
            memory.priced.insert(number, (Instant::now(), true));
            memory.warn(&format!(
                "no fee within the limit frees the number of transaction {}: new payments \
                 wait until it is mined",
                hex(last.hash)
            ));
            if next {
                self.send_again(number, &last.raw, timing, memory);
            }
            return;
        }
        // Never while one of them is known to be mined, or may be.
        match self.look(&payment.sent).await {
            Look::Unknown => {}
            // The count is behind: the receipts say it all the same.
            Look::Mined => {
                self.record_mined(payment).await;
                return;
            }
            Look::NoWord => return,
        }
        let Some(fees) = self.fees().await else {
            return;
        };
        let seen = payment.sent.len();
        if let Some(raw) = self.sender.reprice(number, seen, cancel, fees).await {
            self.send(raw);
        }
    }

    /// Looks once at each ended payment whose block can no longer change.
    async fn look_final(&self, timing: &Timing, memory: &mut Memory) {
        let last = memory.looked_final;
        if last.is_some_and(|at| at.elapsed() < timing.final_every) {
            return;
        }
        let unchecked: Vec<Payment> = {
            let (book, _) = self.sender.book();
            book.state.unchecked().cloned().collect()
        };
        if unchecked.is_empty() {
            return;
        }
        memory.looked_final = Some(Instant::now());
        let by = Instant::now() + ANSWER_BY;
        let Ok(Ok((block, time))) = timeout_at(by, self.chain.finalized()).await else {
            return;
        };
        let mut due: Vec<(Payment, End)> = unchecked
            .into_iter()
            .filter_map(|p| p.end.map(|end| (p, end)))
            .filter(|(_, end)| end.time <= time)
            .collect();
        // From where the last round stopped, so that those left undecided come round again
        // and do not stand before the rest.
        due.sort_by_key(|(p, _)| (p.number < memory.final_from, p.number));
        due.truncate(FINAL_ROUND);
        if let Some((last, _)) = due.last() {
            memory.final_from = last.number + 1;
        }
        for (payment, end) in &due {
            let (from, value) = (payment.auth.from, payment.auth.value);
            let there = match self.standing(payment, block).await {
                Some(Standing::Holds) => {
                    if memory.dropped.remove(&payment.number) {
                        eprintln!(
                            "anvil-pay: the dropped transaction {} of payer {from} is mined \
                             again",
                            hex(end.hash)
                        );
                    }
                    true
                }
                Some(Standing::Collected(hash)) => {
                    eprintln!(
                        "anvil-pay: ERROR a payment recorded as not made was collected after \
                         all: payer {from}, amount {value}, transaction {}",
                        hex(hash)
                    );
                    false
                }
                Some(Standing::Gone) => {
                    let count = self.chain.mined_finally(self.sender.wallet()).await;
                    let Ok(count) = count else {
                        continue;
                    };
                    // While its number is free the transaction can still be mined, and every
                    // later one waits for it: it is kept, and sent again.
                    if count <= payment.number {
                        self.send_ended(payment, memory);
                        continue;
                    }
                    if time < end.time.saturating_add(GONE_AFTER) {
                        continue;
                    }
                    // A cancel or a revert that is gone took nothing from anybody.
                    if end.how == Outcome::Paid {
                        eprintln!(
                            "anvil-pay: ERROR a payment is gone from the chain: payer {from}, \
                             amount {value}, transaction {}",
                            hex(end.hash)
                        );
                    }
                    false
                }
                None => continue,
            };
            self.sender.checked(payment.number, there).await;
        }
    }

    /// What the chain up to `block` says of an ended payment; `None` when that cannot be said
    /// yet. Any transaction of the number may be the one there, whatever was recorded.
    async fn standing(&self, payment: &Payment, block: u64) -> Option<Standing> {
        let end = payment.end?;
        let paid = end.how == Outcome::Paid;
        let recorded = payment.sent.iter().filter(|s| s.hash == end.hash);
        let others = payment.sent.iter().filter(|s| s.hash != end.hash);
        for sent in recorded.chain(others) {
            let (ok, at, transfers) = match self.chain.receipt(&sent.hash).await.ok()? {
                Receipt::Unknown => continue,
                Receipt::Mined {
                    ok,
                    block,
                    transfers,
                    ..
                } => (ok, block, transfers),
            };
            if at > block {
                return None;
            }
            // A number is mined once: this is the one.
            let pays = !sent.cancel && ok && self.pays(&payment.auth, &transfers);
            return Some(match (paid, pays) {
                (true, true) | (false, false) => Standing::Holds,
                (true, false) => Standing::Gone,
                (false, true) => Standing::Collected(sent.hash),
            });
        }
        Some(Standing::Gone)
    }
}
