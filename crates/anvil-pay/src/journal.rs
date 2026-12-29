//! The journal: what was signed, and what became of it, one checksummed line per event in a
//! file for each month. A transaction is sent only after its line is on disk, so "charged
//! once" survives a crash.
//!
//! A line is `{"body":<JSON>,"sum":"<16 hex>"}` and a newline, the sum being the start of
//! the Keccak-256 of the body's bytes. A file's first line holds everything still
//! remembered, so a start reads the newest file only.
//!
//! Torn or damaged: a write returns only once its newline is on disk, so a last line with no
//! newline and no whole record in it was never reported as written, and is cut off. A whole
//! record that lacks only its newline is kept. Anything else that does not read, the last
//! line included, stops the start.

use crate::eth::{Address, Authorization, Hash, unhex};
use crate::key::open_private;
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use std::collections::BTreeMap;
use std::fs::{self, File, OpenOptions, TryLockError};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// How long after its authorization expires a payment is still found by payer and nonce.
pub const KEEP: u64 = 600;
/// How long a payer whose payment failed on chain is refused.
pub const BLOCK_PAYER: u64 = 3600;
const DAY: u64 = 86_400;
/// Days of spending kept: a clock that steps over midnight and back must find yesterday's.
const DAYS_KEPT: usize = 7;
const VERSION: u64 = 1;
const OPEN: &[u8] = br#"{"body":"#;
const SUM: &[u8] = br#","sum":""#;
/// What goes with every refusal for damage: the owner's first idea, removing the file, is
/// the harmful one.
const DAMAGED: &str = "do not delete or move any journal file, which would forget open \
    payments, the day's spending and blocked payers: keep a copy, compare the last payments \
    with the wallet's transactions on the chain, and see docs/anvil-pay.md, \"A damaged \
    journal\"";

/// A payment as first signed. No `Debug`: `raw` holds the payer's signature.
pub struct Entry {
    pub number: u64,
    pub auth: Authorization,
    /// A hash of the id of the anvil process that asked.
    pub instance: Hash,
    pub raw: Vec<u8>,
    pub hash: Hash,
    pub reserved: u128,
    pub time: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    Paid,
    Failed,
    UsedElsewhere,
    Cancelled,
}

pub enum Event {
    Signed(Entry),
    Replaced {
        number: u64,
        raw: Vec<u8>,
        hash: Hash,
        reserved: u128,
    },
    Cancelled {
        number: u64,
        raw: Vec<u8>,
        hash: Hash,
        reserved: u128,
    },
    Ended {
        number: u64,
        hash: Hash,
        how: Outcome,
        cost: u128,
    },
    Final {
        number: u64,
        there: bool,
    },
}

/// One transaction sent for a number.
#[derive(Clone)]
pub struct Sent {
    pub raw: Vec<u8>,
    pub hash: Hash,
    pub reserved: u128,
    /// The empty transaction that only takes the number.
    pub cancel: bool,
    pub time: u64,
}

#[derive(Clone, Copy)]
pub struct End {
    /// The transaction that was mined.
    pub hash: Hash,
    pub how: Outcome,
    pub cost: u128,
    pub time: u64,
}

#[derive(Clone)]
pub struct Payment {
    pub number: u64,
    pub auth: Authorization,
    pub instance: Hash,
    pub time: u64,
    /// Oldest first, never empty. Any of them may be the one mined.
    pub sent: Vec<Sent>,
    pub end: Option<End>,
    /// Whether it was still there once final; `None` until that was looked at.
    pub there: Option<bool>,
}

impl Payment {
    /// What the transaction of `hash` may cost; `None` when it is none of this number's.
    fn reserved_for(&self, hash: &Hash) -> Option<u128> {
        let of_it = self.sent.iter().filter(|s| s.hash == *hash);
        of_it.map(|s| s.reserved).max()
    }

    /// The most that any transaction of this number may cost.
    pub fn reserved(&self) -> u128 {
        self.sent.iter().map(|s| s.reserved).max().unwrap_or(0)
    }
}

/// What the lines so far add up to.
#[derive(Clone, Default)]
pub struct State {
    /// One past the highest number ever signed.
    next: Option<u64>,
    payments: BTreeMap<u64, Payment>,
    /// Gas really paid, by UTC day. Kept apart: it outlives the payments.
    days: BTreeMap<u64, u128>,
    /// Until when each blocked payer is refused. It outlives the payment too.
    blocked: BTreeMap<[u8; 20], u64>,
}

impl State {
    /// Whether `event` follows from what is here. One that does not is never written, and in
    /// a file it is damage.
    fn fits(&self, event: &Event) -> bool {
        let open = |n| self.payments.get(n).is_some_and(|p| p.end.is_none());
        match event {
            // Never a number again, also one whose payment is forgotten.
            Event::Signed(e) => e.number >= self.next.unwrap_or(0) && e.number < u64::MAX,
            Event::Replaced { number, .. } | Event::Cancelled { number, .. } => open(number),
            // Only by a transaction of this number: what it reserved bounds the cost.
            Event::Ended { number, hash, .. } => {
                open(number)
                    && self
                        .payments
                        .get(number)
                        .is_some_and(|p| p.reserved_for(hash).is_some())
            }
            Event::Final { number, .. } => {
                self.payments.get(number).is_some_and(|p| p.end.is_some())
            }
        }
    }

    /// Takes `event` in. Separate from [`Journal::write`]: a caller applies what it did also
    /// when the write failed. What does not fit changes nothing.
    pub fn apply(&mut self, event: &Event, now: u64) {
        if self.fits(event) {
            self.take(event, now);
        }
        self.prune(now);
    }

    fn take(&mut self, event: &Event, now: u64) {
        match event {
            Event::Signed(e) => {
                self.next = Some(e.number + 1);
                let first = Sent {
                    raw: e.raw.clone(),
                    hash: e.hash,
                    reserved: e.reserved,
                    cancel: false,
                    time: e.time,
                };
                let payment = Payment {
                    number: e.number,
                    auth: e.auth.clone(),
                    instance: e.instance,
                    time: e.time,
                    sent: vec![first],
                    end: None,
                    there: None,
                };
                self.payments.insert(e.number, payment);
            }
            Event::Replaced {
                number,
                raw,
                hash,
                reserved,
            }
            | Event::Cancelled {
                number,
                raw,
                hash,
                reserved,
            } => {
                if let Some(payment) = self.payments.get_mut(number) {
                    payment.sent.push(Sent {
                        raw: raw.clone(),
                        hash: *hash,
                        reserved: *reserved,
                        cancel: matches!(event, Event::Cancelled { .. }),
                        time: now,
                    });
                }
            }
            Event::Ended {
                number,
                hash,
                how,
                cost,
            } => {
                if let Some(payment) = self.payments.get_mut(number) {
                    // A provider names the cost, and may lie: never above what was reserved
                    // for the transaction it names.
                    let cost = (*cost).min(payment.reserved_for(hash).unwrap_or(0));
                    payment.end = Some(End {
                        hash: *hash,
                        how: *how,
                        cost,
                        time: now,
                    });
                    let day = self.days.entry(now / DAY).or_default();
                    *day = day.saturating_add(cost);
                    if *how == Outcome::Failed {
                        let until = self.blocked.entry(payment.auth.from.0).or_default();
                        *until = (*until).max(now.saturating_add(BLOCK_PAYER));
                    }
                }
            }
            Event::Final { number, there } => {
                if let Some(payment) = self.payments.get_mut(number) {
                    payment.there = Some(*there);
                }
            }
        }
    }

    /// Forgets what ended, was looked at once final, and expired more than [`KEEP`] ago.
    fn prune(&mut self, now: u64) {
        self.payments.retain(|_, p| {
            p.end.is_none() || p.there.is_none() || now <= p.auth.valid_before.saturating_add(KEEP)
        });
        self.blocked.retain(|_, until| now < *until);
        // The farthest from today goes, not the oldest: after a clock steps back, today is
        // the oldest.
        let today = now / DAY;
        while self.days.len() > DAYS_KEPT {
            let far = self.days.keys().copied().max_by_key(|d| d.abs_diff(today));
            far.and_then(|day| self.days.remove(&day));
        }
    }

    /// The payment of this authorization, for as long as it is remembered: at least until
    /// [`KEEP`] after `valid_before`, and while it is open or not yet looked at.
    pub fn find(&self, payer: Address, nonce: &Hash) -> Option<&Payment> {
        self.payments
            .values()
            .rev()
            .find(|p| p.auth.from == payer && p.auth.nonce == *nonce)
    }

    /// Sent and not yet seen mined.
    pub fn open(&self) -> impl Iterator<Item = &Payment> {
        self.payments.values().filter(|p| p.end.is_none())
    }

    /// The open payment whose stuck number every later one waits behind, for the sender and
    /// for `status`: one that can no longer pay, or the lowest when it has been replaced or
    /// has waited `replace_after` since it was signed or, at `freed`, became the lowest.
    pub(crate) fn blocking(
        &self,
        now: u64,
        freed: u64,
        replace_after: Duration,
    ) -> Option<&Payment> {
        let expired = self.open().find(|p| p.auth.valid_before <= now);
        let slow = self.open().next().filter(|p| {
            let waited = now.saturating_sub(p.time.max(freed));
            p.sent.len() > 1 || waited >= replace_after.as_secs()
        });
        expired.or(slow)
    }

    /// Ended and not yet looked at once final.
    pub fn unchecked(&self) -> impl Iterator<Item = &Payment> {
        self.payments
            .values()
            .filter(|p| p.end.is_some() && p.there.is_none())
    }

    /// `None` when nothing was ever signed.
    pub fn next_number(&self) -> Option<u64> {
        self.next
    }

    /// What this UTC day's gas budget has gone to. An open payment counts whole on whatever
    /// day is asked about, since it may be mined then.
    pub fn spent_today(&self, now: u64) -> u128 {
        let paid = self.days.get(&(now / DAY)).copied().unwrap_or(0);
        self.open()
            .fold(paid, |sum, p| sum.saturating_add(p.reserved()))
    }

    pub fn blocked(&self, payer: Address, now: u64) -> bool {
        self.blocked.get(&payer.0).is_some_and(|&until| now < until)
    }
}

/// Where lines go: a file, or in tests a disk that fails.
trait Sink: Send {
    /// Returns once `line` is on disk.
    fn append(&mut self, line: &[u8]) -> io::Result<()>;
}

impl Sink for File {
    fn append(&mut self, line: &[u8]) -> io::Result<()> {
        self.write_all(line)?;
        self.sync_data()
    }
}

/// How a sabotaged journal misbehaves: for the tests of what comes after.
#[cfg(debug_assertions)]
#[doc(hidden)]
#[derive(Clone, Copy)]
pub enum Sabotage {
    Fail,
    /// The line is written, and the write reports a failure.
    FailOnceWritten,
    Panic,
    /// Writes, this much later.
    Slow(std::time::Duration),
}

/// Holds the place of the sink while it is wrapped.
#[cfg(debug_assertions)]
struct NoSink;

#[cfg(debug_assertions)]
impl Sink for NoSink {
    fn append(&mut self, _: &[u8]) -> io::Result<()> {
        Err(io::Error::other("no sink"))
    }
}

#[cfg(debug_assertions)]
struct Sabotaged {
    out: Box<dyn Sink>,
    after: usize,
    how: Sabotage,
}

#[cfg(debug_assertions)]
impl Sink for Sabotaged {
    fn append(&mut self, line: &[u8]) -> io::Result<()> {
        if self.after > 0 {
            self.after -= 1;
        } else {
            match self.how {
                Sabotage::Fail => return Err(io::Error::other("sabotaged")),
                Sabotage::FailOnceWritten => {
                    self.out.append(line)?;
                    return Err(io::Error::other("sabotaged"));
                }
                Sabotage::Panic => panic!("sabotaged"),
                Sabotage::Slow(by) => std::thread::sleep(by),
            }
        }
        self.out.append(line)
    }
}

/// The journal of one helper, open for writing. It holds the directory's lock.
pub struct Journal {
    path: PathBuf,
    /// Open since before the sandbox, for syncing new names.
    dir: File,
    _lock: File,
    out: Box<dyn Sink>,
    month: u32,
    wallet: Address,
    chain: u64,
    /// What the file says: what a new month's first line is made of.
    state: State,
    /// Set by a failed write. Whether its bytes are in the file is unknown, and a line after
    /// half a line would be damage.
    broken: bool,
}

/// Whether what [`Journal::open`] said stays so however often it is asked: a damaged
/// file, another wallet's or chain's, or a directory open to others. A lock that is held
/// and a disk that fails may pass.
pub(crate) fn lasting(why: &str) -> bool {
    [DAMAGED, OF_ANOTHER, OWNER_ALONE]
        .iter()
        .any(|mark| why.contains(mark))
}

const OF_ANOTHER: &str = "it is of another ";
const OWNER_ALONE: &str = "must be a directory of its owner alone";

impl Journal {
    /// Locks `dir`, reads the newest file, cuts off a torn last line and syncs. All of this
    /// is done before the sandbox, which lets none of the locking or cutting happen.
    pub fn open(
        dir: &Path,
        wallet: Address,
        chain: u64,
        now: u64,
    ) -> Result<(Journal, State), String> {
        let at = |path: &Path, e: io::Error| format!("journal {}: {e}", path.display());
        let meta = fs::metadata(dir).map_err(|e| at(dir, e))?;
        if !meta.is_dir() || meta.permissions().mode() & 0o077 != 0 {
            return Err(format!(
                "journal {}: {OWNER_ALONE}: chmod 700 it",
                dir.display()
            ));
        }
        let lock_path = dir.join("lock");
        let lock = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&lock_path)
            .map_err(|e| at(&lock_path, e))?;
        lock.try_lock().map_err(|e| match e {
            TryLockError::WouldBlock => {
                format!("journal {}: another anvil-pay is using it", dir.display())
            }
            TryLockError::Error(e) => at(&lock_path, e),
        })?;

        let found = find_newest(dir, &mut read_file)?;
        let mut state = match found.loaded {
            Some(loaded) => {
                if loaded.wallet != wallet {
                    return Err(format!(
                        "journal {}: {OF_ANOTHER}wallet, {}",
                        dir.display(),
                        loaded.wallet
                    ));
                }
                if loaded.chain != chain {
                    return Err(format!(
                        "journal {}: {OF_ANOTHER}chain, {}",
                        dir.display(),
                        loaded.chain
                    ));
                }
                loaded.state
            }
            None => State::default(),
        };
        state.prune(now);

        let (month, path) = match found.newest {
            Some(newest) => (newest.month, newest.path),
            None => {
                let month = month_of(now);
                (month, dir.join(file_name(month)))
            }
        };
        let file = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(&path)
            .map_err(|e| at(&path, e))?;
        let repair = || -> io::Result<()> {
            let mut file = &file;
            match found.newest_keep {
                Some((keep, unended)) => {
                    if keep < file.metadata()?.len() {
                        // A file open for appending can be cut; appends go to the new end.
                        file.set_len(keep)?;
                    }
                    if unended {
                        file.write_all(b"\n")?;
                    }
                }
                // New, or a turn of the month that did not finish its first line.
                None => {
                    file.set_len(0)?;
                    file.write_all(&header(wallet, chain, &state))?;
                }
            }
            // Also with nothing to repair: a line read may be in memory only, after a kill
            // between its write and its sync.
            file.sync_all()
        };
        repair().map_err(|e| at(&path, e))?;
        let dir_file = File::open(dir).map_err(|e| at(dir, e))?;
        dir_file.sync_all().map_err(|e| at(dir, e))?;

        let journal = Journal {
            path: dir.to_owned(),
            dir: dir_file,
            _lock: lock,
            out: Box::new(file),
            month,
            wallet,
            chain,
            state: state.clone(),
            broken: false,
        };
        Ok((journal, state))
    }

    /// For the tests: every write after the next `after` misbehaves, until the month turns.
    #[cfg(debug_assertions)]
    #[doc(hidden)]
    pub fn sabotage(&mut self, after: usize, how: Sabotage) {
        let out = std::mem::replace(&mut self.out, Box::new(NoSink));
        self.out = Box::new(Sabotaged { out, after, how });
    }

    /// Returns once `event` is synced to disk. After a failure every write is refused until
    /// a restart. An event that does not follow from the ones before is refused as
    /// `InvalidInput`.
    pub fn write(&mut self, event: &Event, now: u64) -> io::Result<()> {
        if self.broken {
            return Err(io::Error::other(
                "an earlier write of the journal failed: restart anvil-pay",
            ));
        }
        if !self.state.fits(event) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "the event does not follow from the journal",
            ));
        }
        // Until it is known to have worked, also through a panic.
        self.broken = true;
        // Only forward: a clock that steps back keeps writing to the newest file.
        if month_of(now) > self.month {
            self.turn(month_of(now))?;
        }
        self.out.append(&frame(&event_body(event, now)))?;
        self.broken = false;
        self.state.apply(event, now);
        Ok(())
    }

    /// Starts the file of `month` with everything remembered, on disk with its name before
    /// anything follows it.
    fn turn(&mut self, month: u32) -> io::Result<()> {
        let mut file = OpenOptions::new()
            .append(true)
            .create_new(true)
            .mode(0o600)
            .open(self.path.join(file_name(month)))?;
        file.append(&header(self.wallet, self.chain, &self.state))?;
        self.dir.sync_all()?;
        self.out = Box::new(file);
        self.month = month;
        Ok(())
    }
}

/// Wallet, chain and state of the journal in `dir` as it stands, without the lock and
/// changing nothing: for `status`. `None` when there is no journal.
pub fn read(dir: &Path, now: u64) -> Result<Option<(Address, u64, State)>, String> {
    read_through(dir, now, read_file)
}

/// [`read`], with the reading of a file passed in, for tests to change it under its feet.
fn read_through(
    dir: &Path,
    now: u64,
    mut file: impl FnMut(&Path) -> Result<Vec<u8>, String>,
) -> Result<Option<(Address, u64, State)>, String> {
    // Once more before calling it damage: a helper that is starting may cut a torn last
    // line between two reads of one file.
    let found = find_newest(dir, &mut file).or_else(|_| find_newest(dir, &mut file))?;
    Ok(found.loaded.map(|mut loaded| {
        loaded.state.prune(now);
        (loaded.wallet, loaded.chain, loaded.state)
    }))
}

fn read_file(path: &Path) -> Result<Vec<u8>, String> {
    let mut bytes = Vec::new();
    open_private(path)?
        .read_to_end(&mut bytes)
        .map_err(|e| e.to_string())?;
    Ok(bytes)
}

/// What one file says.
struct Loaded {
    wallet: Address,
    chain: u64,
    state: State,
    /// The length without a torn last line.
    keep: u64,
    /// The last record lacks its newline.
    unended: bool,
}

/// `Ok(None)` for a file whose first line was never whole. The error is the number of the
/// damaged line.
fn parse(bytes: &[u8]) -> Result<Option<Loaded>, usize> {
    let mut lines: Vec<&[u8]> = bytes.split(|&b| b == b'\n').collect();
    // What follows the last newline.
    let tail = lines.pop().unwrap_or_default();
    let mut keep = bytes.len() - tail.len();
    let mut unended = false;
    if unframe(tail).is_some() {
        lines.push(tail);
        keep = bytes.len();
        unended = true;
    } else if shaped(tail) {
        // A torn line is the start of a right one: it cannot be whole in shape and wrong.
        return Err(lines.len() + 1);
    } else if tail
        .windows(SUM.len())
        .enumerate()
        .filter(|(_, w)| *w == SUM)
        // A whole record with more after it: its newline is damaged, not missing.
        .any(|(i, _)| {
            tail.get(..i + SUM.len() + 18)
                .is_some_and(|record| unframe(record).is_some())
        })
    {
        return Err(lines.len() + 1);
    }

    let mut lines = lines.into_iter().enumerate();
    let Some((_, first)) = lines.next() else {
        return Ok(None);
    };
    let (wallet, chain, mut state) = unframe(first).and_then(parse_header).ok_or(1_usize)?;
    for (i, line) in lines {
        let (now, event) = unframe(line).and_then(parse_event).ok_or(i + 1)?;
        if !state.fits(&event) {
            return Err(i + 1);
        }
        state.apply(&event, now);
    }
    Ok(Some(Loaded {
        wallet,
        chain,
        state,
        keep: keep as u64,
        unended,
    }))
}

struct Newest {
    month: u32,
    path: PathBuf,
}

struct Found {
    newest: Option<Newest>,
    /// How much of the newest file to keep and whether it lacks its newline; `None` when its
    /// first line is not whole.
    newest_keep: Option<(u64, bool)>,
    /// From the newest file, or from the one before when the newest holds nothing.
    loaded: Option<Loaded>,
}

fn find_newest(
    dir: &Path,
    file: &mut impl FnMut(&Path) -> Result<Vec<u8>, String>,
) -> Result<Found, String> {
    let fail = |path: &Path, why: String| format!("journal {}: {why}", path.display());
    let mut months = Vec::new();
    for entry in fs::read_dir(dir).map_err(|e| fail(dir, e.to_string()))? {
        let name = entry.map_err(|e| fail(dir, e.to_string()))?.file_name();
        months.extend(name.to_str().and_then(month_named));
    }
    months.sort_unstable();
    let mut load = |month: u32| -> Result<Option<Loaded>, String> {
        let path = dir.join(file_name(month));
        let bytes = file(&path).map_err(|why| fail(&path, why))?;
        parse(&bytes).map_err(|line| fail(&path, format!("line {line} is damaged; {DAMAGED}")))
    };

    let Some(month) = months.pop() else {
        return Ok(Found {
            newest: None,
            newest_keep: None,
            loaded: None,
        });
    };
    let path = dir.join(file_name(month));
    let mut loaded = load(month)?;
    let newest_keep = loaded.as_ref().map(|l| (l.keep, l.unended));
    if loaded.is_none()
        && let Some(before) = months.pop()
    {
        loaded = load(before)?;
        if loaded.is_none() {
            let why = format!("neither it nor the newer file has a first line; {DAMAGED}");
            return Err(fail(&dir.join(file_name(before)), why));
        }
    }
    Ok(Found {
        newest: Some(Newest { month, path }),
        newest_keep,
        loaded,
    })
}

/// The UTC month of `now`, as `year * 12 + month - 1`. Years stop at 9999, so that the name
/// stays four digits.
fn month_of(now: u64) -> u32 {
    let days = (now / DAY).min(2_932_896) as u32 + 719_468;
    let (era, doe) = (days / 146_097, days % 146_097);
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    // Counted from March.
    let mp = (5 * doy + 2) / 153;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u32::from(month <= 2);
    year * 12 + month - 1
}

fn file_name(month: u32) -> String {
    format!("payments-{:04}-{:02}.jsonl", month / 12, month % 12 + 1)
}

fn month_named(name: &str) -> Option<u32> {
    let date = name.strip_prefix("payments-")?.strip_suffix(".jsonl")?;
    let (year, month) = date.split_once('-')?;
    let (year, month) = (year.parse::<u32>().ok()?, month.parse::<u32>().ok()?);
    let month = year.checked_mul(12)?.checked_add(month.checked_sub(1)?)?;
    (file_name(month) == name).then_some(month)
}

fn sum(body: &[u8]) -> String {
    hex(&Keccak256::digest(body)[..8])
}

/// The line of `body`, newline included.
#[doc(hidden)]
pub fn frame(body: &[u8]) -> Vec<u8> {
    [OPEN, body, SUM, sum(body).as_bytes(), b"\"}\n"].concat()
}

/// Whether `line` has both ends of a record, whatever its sum says.
fn shaped(line: &[u8]) -> bool {
    line.strip_prefix(OPEN)
        .and_then(|rest| rest.strip_suffix(br#""}"#))
        .and_then(|rest| rest.get(..rest.len().checked_sub(16)?))
        .is_some_and(|rest| rest.ends_with(SUM))
}

/// The body of a line, without its newline, whose checksum is right.
fn unframe(line: &[u8]) -> Option<&[u8]> {
    let rest = line.strip_prefix(OPEN)?.strip_suffix(br#""}"#)?;
    let (rest, written) = rest.split_at_checked(rest.len().checked_sub(16)?)?;
    let body = rest.strip_suffix(SUM)?;
    (written == sum(body).as_bytes()).then_some(body)
}

/// For the fuzz target: what `file` says, as `open` reads it.
#[doc(hidden)]
pub fn replay(file: &[u8], now: u64) -> Result<Option<(Address, u64, State)>, usize> {
    Ok(parse(file)?.map(|mut loaded| {
        loaded.state.prune(now);
        (loaded.wallet, loaded.chain, loaded.state)
    }))
}

/// A file's first line.
#[doc(hidden)]
pub fn header(wallet: Address, chain: u64, state: &State) -> Vec<u8> {
    let days: Vec<Value> = state
        .days
        .iter()
        .map(|(day, spent)| json!([day, spent.to_string()]))
        .collect();
    let blocked: Vec<Value> = state
        .blocked
        .iter()
        .map(|(payer, until)| json!([data(payer), until]))
        .collect();
    let payments: Vec<Value> = state.payments.values().map(payment_value).collect();
    let body = json!({
        "v": VERSION,
        "wallet": data(&wallet.0),
        "chain": chain,
        "next": state.next,
        "days": days,
        "blocked": blocked,
        "payments": payments,
    });
    frame(body.to_string().as_bytes())
}

fn parse_header(body: &[u8]) -> Option<(Address, u64, State)> {
    let value: Value = serde_json::from_slice(body).ok()?;
    if value["v"].as_u64()? != VERSION {
        return None;
    }
    let mut state = State {
        next: match &value["next"] {
            Value::Null => None,
            next => Some(next.as_u64()?),
        },
        ..State::default()
    };
    for day in value["days"].as_array()? {
        state.days.insert(day[0].as_u64()?, amount(&day[1])?);
    }
    for blocked in value["blocked"].as_array()? {
        state
            .blocked
            .insert(fixed(&blocked[0])?, blocked[1].as_u64()?);
    }
    for payment in value["payments"].as_array()? {
        let payment = parse_payment(payment)?;
        // A number the next one could take again, or twice the same.
        if payment.number >= state.next? || state.payments.contains_key(&payment.number) {
            return None;
        }
        state.payments.insert(payment.number, payment);
    }
    Some((
        Address(fixed(&value["wallet"])?),
        value["chain"].as_u64()?,
        state,
    ))
}

fn event_body(event: &Event, now: u64) -> Vec<u8> {
    let sent = |kind: &str, number: &u64, raw: &[u8], hash: &Hash, reserved: &u128| {
        json!({"t": now, "e": kind, "number": number, "raw": data(raw), "hash": data(hash),
               "reserved": reserved.to_string()})
    };
    let value = match event {
        Event::Signed(e) => json!({
            "t": now, "e": "signed", "number": e.number, "auth": auth_value(&e.auth),
            "instance": data(&e.instance), "raw": data(&e.raw), "hash": data(&e.hash),
            "reserved": e.reserved.to_string(), "time": e.time,
        }),
        Event::Replaced {
            number,
            raw,
            hash,
            reserved,
        } => sent("replaced", number, raw, hash, reserved),
        Event::Cancelled {
            number,
            raw,
            hash,
            reserved,
        } => sent("cancelled", number, raw, hash, reserved),
        Event::Ended {
            number,
            hash,
            how,
            cost,
        } => json!({"t": now, "e": "ended", "number": number, "hash": data(hash),
                    "how": how_name(*how), "cost": cost.to_string()}),
        Event::Final { number, there } => {
            json!({"t": now, "e": "final", "number": number, "there": there})
        }
    };
    value.to_string().into_bytes()
}

fn parse_event(body: &[u8]) -> Option<(u64, Event)> {
    let v: Value = serde_json::from_slice(body).ok()?;
    let number = v["number"].as_u64()?;
    let event = match v["e"].as_str()? {
        "signed" => Event::Signed(Entry {
            number,
            auth: parse_auth(&v["auth"])?,
            instance: fixed(&v["instance"])?,
            raw: bytes(&v["raw"])?,
            hash: fixed(&v["hash"])?,
            reserved: amount(&v["reserved"])?,
            time: v["time"].as_u64()?,
        }),
        "replaced" => Event::Replaced {
            number,
            raw: bytes(&v["raw"])?,
            hash: fixed(&v["hash"])?,
            reserved: amount(&v["reserved"])?,
        },
        "cancelled" => Event::Cancelled {
            number,
            raw: bytes(&v["raw"])?,
            hash: fixed(&v["hash"])?,
            reserved: amount(&v["reserved"])?,
        },
        "ended" => Event::Ended {
            number,
            hash: fixed(&v["hash"])?,
            how: parse_how(&v["how"])?,
            cost: amount(&v["cost"])?,
        },
        "final" => Event::Final {
            number,
            there: v["there"].as_bool()?,
        },
        _ => return None,
    };
    Some((v["t"].as_u64()?, event))
}

fn auth_value(a: &Authorization) -> Value {
    json!({"from": data(&a.from.0), "to": data(&a.to.0), "value": a.value.to_string(),
           "after": a.valid_after, "before": a.valid_before, "nonce": data(&a.nonce)})
}

fn parse_auth(v: &Value) -> Option<Authorization> {
    Some(Authorization {
        from: Address(fixed(&v["from"])?),
        to: Address(fixed(&v["to"])?),
        value: amount(&v["value"])?,
        valid_after: v["after"].as_u64()?,
        valid_before: v["before"].as_u64()?,
        nonce: fixed(&v["nonce"])?,
    })
}

fn payment_value(p: &Payment) -> Value {
    let sent: Vec<Value> = p
        .sent
        .iter()
        .map(|s| {
            json!({"raw": data(&s.raw), "hash": data(&s.hash),
                   "reserved": s.reserved.to_string(), "cancel": s.cancel, "time": s.time})
        })
        .collect();
    let end = p.end.map(|e| {
        json!({"hash": data(&e.hash), "how": how_name(e.how), "cost": e.cost.to_string(),
               "time": e.time})
    });
    json!({"number": p.number, "auth": auth_value(&p.auth), "instance": data(&p.instance),
           "time": p.time, "sent": sent, "end": end, "there": p.there})
}

fn parse_payment(v: &Value) -> Option<Payment> {
    let sent = v["sent"]
        .as_array()?
        .iter()
        .map(|s| {
            Some(Sent {
                raw: bytes(&s["raw"])?,
                hash: fixed(&s["hash"])?,
                reserved: amount(&s["reserved"])?,
                cancel: s["cancel"].as_bool()?,
                time: s["time"].as_u64()?,
            })
        })
        .collect::<Option<Vec<_>>>()?;
    let end = match &v["end"] {
        Value::Null => None,
        e => Some(End {
            hash: fixed(&e["hash"])?,
            how: parse_how(&e["how"])?,
            cost: amount(&e["cost"])?,
            time: e["time"].as_u64()?,
        }),
    };
    let there = match &v["there"] {
        Value::Null => None,
        there => Some(there.as_bool()?),
    };
    Some(Payment {
        number: v["number"].as_u64()?,
        auth: parse_auth(&v["auth"])?,
        instance: fixed(&v["instance"])?,
        time: v["time"].as_u64()?,
        sent: (!sent.is_empty()).then_some(sent)?,
        end,
        there,
    })
}

const OUTCOMES: [(Outcome, &str); 4] = [
    (Outcome::Paid, "paid"),
    (Outcome::Failed, "failed"),
    (Outcome::UsedElsewhere, "used_elsewhere"),
    (Outcome::Cancelled, "cancelled"),
];

fn how_name(how: Outcome) -> &'static str {
    OUTCOMES
        .iter()
        .find(|(o, _)| *o == how)
        .map_or("", |(_, name)| name)
}

fn parse_how(v: &Value) -> Option<Outcome> {
    let written = v.as_str()?;
    OUTCOMES
        .iter()
        .find(|(_, name)| *name == written)
        .map(|(how, _)| *how)
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|byte| format!("{byte:02x}")).collect()
}

fn data(bytes: &[u8]) -> String {
    format!("0x{}", hex(bytes))
}

fn bytes(v: &Value) -> Option<Vec<u8>> {
    let hex = v.as_str()?.strip_prefix("0x")?;
    let mut out = vec![0; hex.len() / 2];
    unhex(hex.as_bytes(), &mut out).then_some(out)
}

fn fixed<const N: usize>(v: &Value) -> Option<[u8; N]> {
    bytes(v)?.try_into().ok()
}

/// A number of wei or units: a string of digits, so that it never passes through a float.
fn amount(v: &Value) -> Option<u128> {
    let written = v.as_str()?;
    // `parse` alone takes a leading `+`.
    written
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| written.parse().ok())?
}

/// The failing disk, which only the private seam can stand in for.
#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    /// 2026-12-28 00:00 UTC.
    const NOW: u64 = 1_798_416_000;
    const WALLET: Address = Address([0x11; 20]);

    /// Puts the first `written` bytes of a line in the file, all of it when that is larger,
    /// and then fails.
    struct Full {
        file: File,
        written: usize,
    }

    impl Sink for Full {
        fn append(&mut self, line: &[u8]) -> io::Result<()> {
            self.file.write_all(&line[..self.written.min(line.len())])?;
            Err(io::Error::from(io::ErrorKind::StorageFull))
        }
    }

    /// Beside the test binary: the sources may be read-only, and nothing goes to the
    /// system's temporary directory.
    fn dir() -> TempDir {
        let base = std::env::current_exe().unwrap().with_file_name("scratch");
        fs::create_dir_all(&base).unwrap();
        let dir = tempfile::Builder::new().tempdir_in(base).unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    fn signed(number: u64) -> Event {
        Event::Signed(Entry {
            number,
            auth: Authorization {
                from: Address([1; 20]),
                to: Address([2; 20]),
                value: 3,
                valid_after: 0,
                valid_before: NOW + 60,
                nonce: [number as u8; 32],
            },
            instance: [4; 32],
            raw: vec![2, 3],
            hash: [5; 32],
            reserved: 6,
            time: NOW,
        })
    }

    fn open(dir: &Path) -> (Journal, State) {
        Journal::open(dir, WALLET, 84532, NOW).unwrap()
    }

    /// The disk fills after `written` bytes of the line of payment 2.
    fn fail_at(dir: &Path, written: usize) -> Journal {
        let (mut journal, _) = open(dir);
        journal.write(&signed(1), NOW).unwrap();
        let file = OpenOptions::new()
            .append(true)
            .open(dir.join(file_name(journal.month)))
            .unwrap();
        journal.out = Box::new(Full { file, written });
        let error = journal.write(&signed(2), NOW).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::StorageFull);
        journal
    }

    fn numbers(state: &State) -> Vec<u64> {
        state.open().map(|p| p.number).collect()
    }

    /// Regression caught: half a line, left by a full disk, that stops the next start; or a
    /// line that did arrive, forgotten.
    #[test]
    fn a_full_disk_is_an_error_and_the_next_start_works() {
        let whole = frame(&event_body(&signed(2), NOW)).len();
        // Nothing, part of the line, all but its newline, and all of it with the sync lost.
        for (written, there) in [
            (0, false),
            (1, false),
            (40, false),
            (whole - 2, false),
            (whole - 1, true),
            (usize::MAX, true),
        ] {
            let dir = dir();
            drop(fail_at(dir.path(), written));
            let expected: &[u64] = if there { &[1, 2] } else { &[1] };
            let (mut journal, state) = open(dir.path());
            assert_eq!(numbers(&state), expected, "{written}");
            journal.write(&signed(3), NOW).unwrap();
            drop(journal);
            assert_eq!(numbers(&open(dir.path()).1).last(), Some(&3), "{written}");
        }
    }

    /// Regression caught: a line written after half a line, which damages the file in its
    /// middle and stops every later start.
    #[test]
    fn a_failed_write_refuses_all_later_ones() {
        let dir = dir();
        let mut journal = fail_at(dir.path(), 40);
        // The disk has room again.
        let file = OpenOptions::new()
            .append(true)
            .open(dir.path().join(file_name(journal.month)))
            .unwrap();
        journal.out = Box::new(file);
        for event in [
            signed(3),
            Event::Ended {
                number: 1,
                hash: [5; 32],
                how: Outcome::Paid,
                cost: 1,
            },
        ] {
            assert!(journal.write(&event, NOW).is_err());
        }
        // Nor does a new month start: it would be made without what failed.
        assert!(journal.write(&signed(3), NOW + 10 * DAY).is_err());
        drop(journal);
        assert!(!dir.path().join(file_name(month_of(NOW) + 1)).exists());
        assert_eq!(numbers(&open(dir.path()).1), [1]);
    }

    /// Regression caught: going on in the old month's file after the new one could not be
    /// made, though the next start reads only the newest.
    #[test]
    fn a_failed_turn_of_the_month_refuses_all_later_writes() {
        let dir = dir();
        let (mut journal, _) = open(dir.path());
        let taken = dir.path().join(file_name(month_of(NOW) + 1));
        fs::create_dir(&taken).unwrap();
        assert!(journal.write(&signed(1), NOW + 10 * DAY).is_err());
        assert!(journal.write(&signed(1), NOW).is_err());
    }

    /// Regression caught: `status` calling damage what it read while a restarting helper cut
    /// a torn tail between two of its reads.
    #[test]
    fn what_reads_wrong_once_is_read_again() {
        let dir = dir();
        open(dir.path()).0.write(&signed(1), NOW).unwrap();
        for (wrong, expected) in [(1, true), (usize::MAX, false)] {
            let mut reads = 0;
            let read = read_through(dir.path(), NOW, |path| {
                reads += 1;
                let mut bytes = read_file(path)?;
                if reads <= wrong {
                    bytes[20] = b'!';
                }
                Ok(bytes)
            });
            assert_eq!(read.is_ok(), expected, "wrong {wrong} times");
            assert_eq!(reads, 2);
        }
    }

    #[test]
    fn months_and_their_names() {
        for (now, name) in [
            (0, "payments-1970-01.jsonl"),
            (951_782_399, "payments-2000-02.jsonl"),
            (NOW, "payments-2026-12.jsonl"),
            (1_798_761_599, "payments-2026-12.jsonl"),
            (1_798_761_600, "payments-2027-01.jsonl"),
            (u64::MAX, "payments-9999-12.jsonl"),
        ] {
            assert_eq!(file_name(month_of(now)), name, "{now}");
            assert_eq!(month_named(name), Some(month_of(now)));
        }
        for other in [
            "lock",
            "payments-2026-13.jsonl",
            "payments-2026-1.jsonl",
            "payments-1-4294967295.jsonl",
        ] {
            assert_eq!(month_named(other), None, "{other}");
        }
    }
}
