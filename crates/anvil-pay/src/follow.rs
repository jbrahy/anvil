//! What happens to a signed transaction after the call that sent it has answered: the
//! start's look at what is open, replacing and cancelling what is not mined, and the one
//! look once final.
//!
//! One task does all of it. It signs nothing when the journal has failed, and sends only
//! bytes that are known to be on disk; watching goes on.

use crate::chain::{ChainError, Receipt};
use crate::engine::{ANSWER_BY, Inner, hex};
use crate::journal::{Outcome, Payment, Sent};
use crate::sender::{Sender, now};
use std::collections::HashMap;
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
    Again(&'static str),
}

/// What the providers say about the transactions of one number.
enum Look {
    Mined,
    /// Enough of them agree that none is mined.
    Unknown,
    NoWord,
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
    priced: HashMap<u64, Instant>,
    warned: Option<Instant>,
    looked_final: Option<Instant>,
}

impl Memory {
    fn warn(&mut self, line: &str) {
        if self.warned.is_none_or(|at| at.elapsed() >= WARN_EVERY) {
            self.warned = Some(Instant::now());
            eprintln!("anvil-pay: WARN {line}");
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
            _ => Stop::Again("too few providers answer alike"),
        })?;
        let wallet = self.sender.wallet();
        let next = self.sender.book().0.state.next_number();
        // With none, this journal is new: a wallet may have been used before it.
        if let Some(next) = next {
            let reached = self.chain.reached(wallet, "pending").await;
            let reached = reached.map_err(|_| Stop::Again("too few providers give a count"))?;
            if reached > next {
                return Err(Stop::Fatal(format!(
                    "the gas wallet {wallet} is at transaction {reached} and the journal at \
                     {next}: another program uses this key, or a line of the journal was lost; \
                     see docs/anvil-pay.md"
                )));
            }
        }
        let Some((open, ..)) = self.open() else {
            return Err(Stop::Fatal("the state is in doubt".to_owned()));
        };
        for payment in &open {
            match self.look(&payment.sent).await {
                Look::NoWord => return Err(Stop::Again("no word on an open payment")),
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
        let now = now();
        let due = |p: &&Payment| {
            p.auth.valid_before <= now || now.saturating_sub(p.time) >= timing.young.as_secs()
        };
        if !open.iter().any(|p| due(&p)) {
            return;
        }
        let Ok(count) = self.chain.reached(self.sender.wallet(), "latest").await else {
            return;
        };
        let mut recorded = false;
        for payment in open.iter().filter(|p| p.number < count) {
            if self.record_mined(payment).await {
                recorded = true;
            } else if matches!(self.look(&payment.sent).await, Look::Unknown) {
                let since = *memory
                    .taken
                    .entry(payment.number)
                    .or_insert_with(Instant::now);
                if since.elapsed() >= WARN_EVERY {
                    memory.warn(&format!(
                        "ERROR: the number of payer {}'s transaction {} has been used and \
                         none of its transactions is known: another program uses this key, \
                         or the providers are behind",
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
        let lowest = open.iter().map(|p| p.number).find(|&n| n >= count);
        for payment in open.iter().filter(|p| p.number >= count && due(p)) {
            let is_lowest = lowest == Some(payment.number);
            self.act(payment, is_lowest, freed, timing, memory).await;
        }
    }

    /// Replaces or cancels one that is not mined, when it is time for that.
    async fn act(
        &self,
        payment: &Payment,
        lowest: bool,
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
        // A later number waits for the lowest, not for a higher fee.
        let waited = now.saturating_sub(last.time.max(freed)) >= timing.replace_after.as_secs();
        if !first_cancel && !(lowest && waited) {
            return;
        }
        let number = payment.number;
        // Five rounds apart while nothing fits, which may last: free providers limit calls.
        let pause = timing.tick * 5;
        let asked = memory.priced.get(&number);
        if !first_cancel && asked.is_some_and(|at| at.elapsed() < pause) {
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
            memory.priced.insert(number, Instant::now());
            let since = *memory.no_room.entry(number).or_insert_with(Instant::now);
            if since.elapsed() < timing.cancel_after {
                return;
            }
            true
        };
        if !self.sender.fits(&last.raw, cancel, &fees) {
            memory.priced.insert(number, Instant::now());
            memory.warn(&format!(
                "no fee within the limit frees the number of transaction {}: new payments \
                 wait until it is mined",
                hex(last.hash)
            ));
            let again = memory.resent.get(&number);
            if lowest && again.is_none_or(|at| at.elapsed() >= timing.replace_after) {
                memory.resent.insert(number, Instant::now());
                self.send(last.raw.clone());
            }
            return;
        }
        // Never while one of them is known to be mined, or may be.
        if !matches!(self.look(&payment.sent).await, Look::Unknown) {
            return;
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
        let due = unchecked
            .iter()
            .filter_map(|p| Some((p, p.end?)))
            .filter(|(_, end)| end.time <= time)
            .take(FINAL_ROUND);
        for (payment, end) in due {
            let there = self.still_there(payment, block).await;
            match there {
                Some(true) => {}
                Some(false) if time >= end.time.saturating_add(GONE_AFTER) => eprintln!(
                    "anvil-pay: ERROR a payment is gone from the chain: payer {}, amount {}, \
                     transaction {}",
                    payment.auth.from,
                    payment.auth.value,
                    hex(end.hash)
                ),
                _ => continue,
            }
            let there = there == Some(true);
            self.sender.checked(payment.number, there).await;
        }
    }

    /// Whether what was recorded still stands in a block up to `block`; `None` when that
    /// cannot be said yet.
    async fn still_there(&self, payment: &Payment, block: u64) -> Option<bool> {
        let end = payment.end?;
        let paid = end.how == Outcome::Paid;
        let ended_by = payment.sent.iter().filter(|s| s.hash == end.hash);
        // Another of the number's may have been mined in its place, and paid just as well.
        let others = payment
            .sent
            .iter()
            .filter(|s| s.hash != end.hash && !s.cancel);
        for sent in ended_by.chain(others.filter(|_| paid)) {
            match self.chain.receipt(&sent.hash).await.ok()? {
                Receipt::Unknown => {}
                Receipt::Mined { block: at, .. } if at > block => return None,
                Receipt::Mined { ok, transfers, .. } => {
                    return Some(!paid || ok && self.pays(&payment.auth, &transfers));
                }
            }
        }
        Some(false)
    }
}
