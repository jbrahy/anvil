//! A bounded, in-memory record of the payment authorizations in use, so one signed
//! authorization is verified and settled at most once at a time, and never served again
//! after it may have been charged.
//!
//! An entry is keyed by the payer address and the EIP-3009 nonce (as bytes, so hex case does
//! not matter) and lives until the authorization's `validBefore` plus `CLOCK_SKEW_SECONDS`, or
//! until its record ends if that is later (the chain refuses it after `validBefore` anyway;
//! the skew covers a wall clock stepped forward). The holder of a [`Claim`] decides when its entry goes: released when
//! nothing was charged (so an honest retry of the same signature works), kept when it was or
//! may have been. When the record is full, even after dropping expired entries, new payments
//! are refused: the check is never skipped. Nothing here prints a key.
//!
//! Two limits apply. Entries in flight (claimed, not yet kept: being verified, or verified
//! and waiting for the response) are capped at [`MAX_IN_FLIGHT_CLAIMS`], since anyone with a
//! funded wallet can sign as many authorizations as they like and hold their requests open
//! without ever paying. Kept entries are capped by the capacity each claim passes, and only
//! they count against it: a kept entry is never refused room, so the record holds at most
//! the capacity plus the in-flight cap.
//!
//! An entry is kept by opening its record of who paid for what ([`Claim::begin`]): one per
//! payer and [`Purchase`], `Settling`, then `Unresolved` (it may have been collected) or
//! `Paid`, so the customer can come back for the page without paying twice. An unresolved
//! record holds the payment sent to the facilitator and lasts until [`REPEAT_SECONDS`] after
//! `validBefore`; a paid one lasts [`REPEAT_SECONDS`] from when success was learned. The
//! entry never goes before `validBefore` plus the skew, so it can outlive its record.

use crate::local::{CLOCK_SKEW_SECONDS, LocalReject};
use crate::types::{PaymentPayload, PaymentRequirements, SettleResponse};
use aws_lc_rs::{constant_time, digest};
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Claims in flight at once, per process: authorizations being verified, or verified and
/// waiting for their response to settle. Each costs nothing to make (signing is free for a
/// funded wallet), so they are capped apart from kept entries and never take their room.
///
/// Every claim that lasts needs a facilitator verify, and at most 56 verify calls
/// (`MAX_IN_FLIGHT - SETTLE_RESERVE`) run at once: with a facilitator answering in 200 ms
/// that admits about 280 payments a second, and 8192 lets each stay in flight about 29
/// seconds at that rate, more than a paid response should take to start. Over HTTP/1 each
/// claim in flight needs a connection of its own, so only a host that admits more than 8192
/// connections, or HTTP/2 streams (100 per connection), can reach it. Full, it refuses new
/// payments until requests finish, as the facilitator cap does. At the cap it costs about
/// 3 MiB (measured: about 340 bytes of heap for each claim).
pub const MAX_IN_FLIGHT_CLAIMS: usize = 8192;

/// How long a paid record lasts, and how long past `validBefore` an unresolved one does.
pub const REPEAT_SECONDS: u64 = 600;

/// Records `Settling` or `Unresolved` at once. Each keeps a payment as JSON text: from an
/// 8 KiB header about 6 KiB, or 23 KiB if its numbers grow when written again (`1e15`), so
/// 23 MiB at the very worst.
pub const MAX_UNRESOLVED: usize = 1024;

/// Records `Unresolved` for one payer, so one wallet cannot fill them; at this many it starts
/// no new one. Its records `Settling` are not counted, since a wallet may buy many pages at
/// once, and each of those that ends unresolved is kept: it can pass this.
pub const MAX_UNRESOLVED_PER_PAYER: usize = 16;

/// The time between two asks about one record.
pub const REASK_SECONDS: u64 = 1;

/// One authorization: the payer address and the EIP-3009 nonce. `Debug` shows neither.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReplayKey {
    payer: [u8; 20],
    nonce: [u8; 32],
}

impl ReplayKey {
    /// The payer's address, `0x` and lowercase hex. An address may be logged.
    pub fn payer_address(&self) -> String {
        let hex: String = self.payer.iter().map(|b| format!("{b:02x}")).collect();
        format!("0x{hex}")
    }
}

impl fmt::Debug for ReplayKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplayKey { .. }")
    }
}

/// `0x` then exactly `N` bytes of hex, either case.
fn hex_bytes<const N: usize>(s: &str) -> Option<[u8; N]> {
    let digits = s.strip_prefix("0x")?.as_bytes();
    if digits.len() != 2 * N {
        return None;
    }
    let nibble = |c: u8| (c as char).to_digit(16).map(|d| d as u8);
    let mut out = [0u8; N];
    for (o, [hi, lo]) in out.iter_mut().zip(digits.as_chunks::<2>().0) {
        *o = nibble(*hi)? << 4 | nibble(*lo)?;
    }
    Some(out)
}

/// The payment's replay key and its `validBefore` (Unix seconds). A `from` that is not `0x`
/// plus 40 hex digits, or a `nonce` that is not `0x` plus 64, is malformed.
pub fn replay_key(payment: &PaymentPayload) -> Result<(ReplayKey, u64), LocalReject> {
    let auth = payment.payload.get("authorization");
    auth.and_then(key_of)
        .ok_or(LocalReject::MalformedAuthorization)
}

/// [`replay_key`] of the authorization object itself.
pub(crate) fn key_of(authorization: &Value) -> Option<(ReplayKey, u64)> {
    let field = |k: &str| authorization.get(k).and_then(Value::as_str);
    let payer = field("from").and_then(hex_bytes::<20>)?;
    let nonce = field("nonce").and_then(hex_bytes::<32>)?;
    let valid_before = field("validBefore").and_then(|v| v.parse::<u64>().ok())?;
    Some((ReplayKey { payer, nonce }, valid_before))
}

/// Why a payment was refused before verify. Fixed text only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReplayRefusal {
    /// The authorization is being verified or settled, or may already have been charged.
    InUse,
    /// The record is full of live entries; new payments are refused until some expire.
    Full,
}

impl fmt::Display for ReplayRefusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::InUse => "payment authorization already used",
            Self::Full => "too many payments in progress",
        })
    }
}

impl std::error::Error for ReplayRefusal {}

/// What was paid for: the method, the URL without its query, and the raw query.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub struct Purchase([u8; 32]);

impl Purchase {
    pub fn new(method: &str, url: &str, query: Option<&str>) -> Purchase {
        let mut hash = digest::Context::new(&digest::SHA256);
        // Each part after its length, so no two purchases hash the same bytes.
        let mut part = |text: &str| {
            hash.update(&(text.len() as u64).to_be_bytes());
            hash.update(text.as_bytes());
        };
        part(method);
        part(url);
        // No query is not an empty one: the first adds nothing more.
        if let Some(query) = query {
            part(query);
        }
        Purchase(sha256(hash.finish()))
    }
}

impl fmt::Debug for Purchase {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Purchase { .. }")
    }
}

fn sha256(hash: digest::Digest) -> [u8; 32] {
    let mut out = [0; 32];
    out.copy_from_slice(hash.as_ref());
    out
}

/// The SHA-256 of a ticket or a challenge id. Compared only in constant time.
#[derive(Clone, Copy)]
pub struct Secret([u8; 32]);

impl Secret {
    pub fn of(text: &str) -> Secret {
        Secret(sha256(digest::digest(&digest::SHA256, text.as_bytes())))
    }

    pub(crate) fn matches(&self, other: &Secret) -> bool {
        constant_time::verify_slices_are_equal(&self.0, &other.0).is_ok()
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret { .. }")
    }
}

/// What `/settle` was sent, kept to ask again with.
pub struct Kept {
    /// As JSON text: parsed, many small objects take many times the header's size.
    payload: Box<str>,
    offered: PaymentRequirements,
}

impl Kept {
    pub fn new(payload: &Value, offered: PaymentRequirements) -> Kept {
        // Writing a `Value` cannot fail. Were it to, the empty text reads back as null.
        let payload = serde_json::to_string(payload).unwrap_or_default().into();
        Kept { payload, offered }
    }

    /// The payload, parsed again. Null if the text does not parse, which text written from a
    /// `Value` does: null carries no authorization, so a settle of it can collect nothing.
    pub fn payload(&self) -> Value {
        serde_json::from_str(&self.payload).unwrap_or_default()
    }

    pub fn offered(&self) -> &PaymentRequirements {
        &self.offered
    }
}

impl fmt::Debug for Kept {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Kept { .. }")
    }
}

/// How a record stands. `Unresolved` carries the last answer worth keeping.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Standing {
    Settling,
    Unresolved(Option<SettleResponse>),
    Paid(SettleResponse),
}

/// How a settle call ended.
#[derive(Debug, Clone)]
pub enum End {
    Paid(SettleResponse),
    /// The payment may have been collected.
    Unresolved(Option<SettleResponse>),
    /// Nothing can have been collected: nothing was sent, or the first settle was refused for
    /// certain, naming no transaction. From a [`Reask`] this is `Unresolved`: only the first
    /// call can say so.
    NotSent,
}

/// What [`Claim::begin`] found.
#[derive(Debug)]
pub enum Begin {
    /// This claim is kept and its record opened: settle it.
    Started(Settling),
    /// The payer has a record for this purchase: do not settle.
    Earlier(Standing),
    /// No room for another payment in progress (the total, or this payer's unresolved ones),
    /// or the claim is no longer recorded: do not settle.
    Full,
}

enum State {
    Settling(Arc<Kept>),
    Unresolved {
        kept: Arc<Kept>,
        last: Option<SettleResponse>,
        /// A [`Reask`] is held.
        asking: bool,
        next_ask: SystemTime,
    },
    Paid(SettleResponse),
}

struct Record {
    buy: Purchase,
    secret: Option<Secret>,
    /// When the record ends; at or before the entry's expiry.
    until: u64,
    state: State,
}

impl Record {
    fn standing(&self) -> Standing {
        match &self.state {
            State::Settling(_) => Standing::Settling,
            State::Unresolved { last, .. } => Standing::Unresolved(last.clone()),
            State::Paid(response) => Standing::Paid(response.clone()),
        }
    }
}

fn seconds(now: SystemTime) -> u64 {
    now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

fn after_reask(now: SystemTime) -> SystemTime {
    now.checked_add(Duration::from_secs(REASK_SECONDS))
        .unwrap_or(now)
}

struct Entry {
    /// When the entry may go: the authorization's `validBefore` plus `CLOCK_SKEW_SECONDS`,
    /// or its record's end if later.
    expiry: u64,
    valid_before: u64,
    /// The claim that recorded it.
    id: u64,
    /// Kept (charged or possibly charged), else in flight.
    kept: bool,
    /// Boxed: most entries have none.
    record: Option<Box<Record>>,
}

#[derive(Default)]
struct Entries {
    map: HashMap<ReplayKey, Entry>,
    /// The same entries, oldest expiry first.
    order: BTreeSet<(u64, ReplayKey)>,
    /// Entries not kept, and kept.
    in_flight: usize,
    kept: usize,
    /// The next claim's id.
    next_id: u64,
    /// The entry holding each payer's record for a purchase.
    index: HashMap<([u8; 20], Purchase), ReplayKey>,
    /// Records `Settling` or `Unresolved`.
    unresolved: usize,
    /// Records `Unresolved`, per payer.
    per_payer: HashMap<[u8; 20], usize>,
}

impl Entries {
    /// Takes `key`'s entry out of the map, the index and the counts (the caller fixes
    /// `order`).
    fn take(&mut self, key: &ReplayKey) -> Option<Entry> {
        self.detach(key);
        let entry = self.map.remove(key)?;
        if entry.kept {
            self.kept -= 1;
        } else {
            self.in_flight -= 1;
        }
        Some(entry)
    }

    /// Drops every entry whose expiry is at or before `now`.
    fn prune(&mut self, now: u64) {
        while let Some(&(at, key)) = self.order.first() {
            if at > now {
                break;
            }
            self.order.pop_first();
            self.take(&key);
        }
    }

    /// Removes `key`'s record, if any, leaving its entry.
    fn detach(&mut self, key: &ReplayKey) {
        let Some(record) = self.map.get_mut(key).and_then(|e| e.record.take()) else {
            return;
        };
        self.index.remove(&(key.payer, record.buy));
        match record.state {
            State::Settling(_) => self.unresolved -= 1,
            State::Unresolved { .. } => {
                self.unresolved -= 1;
                self.uncount(key.payer);
            }
            State::Paid(_) => {}
        }
    }

    /// One fewer record `Unresolved` for `payer`.
    fn uncount(&mut self, payer: [u8; 20]) {
        if let Some(count) = self.per_payer.get_mut(&payer) {
            *count -= 1;
            if *count == 0 {
                self.per_payer.remove(&payer);
            }
        }
    }

    /// The payer's record for `buy` that has not ended at `now`, and its entry's key.
    fn find(&self, payer: [u8; 20], buy: &Purchase, now: u64) -> Option<(ReplayKey, &Record)> {
        let key = *self.index.get(&(payer, *buy))?;
        let record = self.map.get(&key)?.record.as_ref()?;
        (now < record.until).then_some((key, record))
    }

    /// Records how the settle call for claim `id`'s record ended. Nothing to do if the
    /// record ended meanwhile.
    fn conclude(&mut self, key: &ReplayKey, id: u64, end: End, now: SystemTime) {
        let Some(entry) = self.map.get_mut(key).filter(|e| e.id == id) else {
            return;
        };
        let Some(record) = entry.record.as_mut() else {
            return;
        };
        let (kept, last, counted) = match &record.state {
            State::Settling(kept) => (kept.clone(), None, false),
            State::Unresolved { kept, last, .. } => (kept.clone(), last.clone(), true),
            State::Paid(_) => return,
        };
        match end {
            End::NotSent => {
                let expiry = entry.expiry;
                self.order.remove(&(expiry, *key));
                self.take(key);
            }
            End::Unresolved(new) => {
                // A transaction once named is what a refund by hand needs: keep it.
                let names = |r: &Option<SettleResponse>| {
                    r.as_ref().is_some_and(|r| !r.transaction.is_empty())
                };
                let last = if new.is_none() || (names(&last) && !names(&new)) {
                    last
                } else {
                    new
                };
                record.state = State::Unresolved {
                    kept,
                    last,
                    asking: false,
                    // The first settle is not an ask: the first may follow at once.
                    next_ask: if counted {
                        after_reask(now)
                    } else {
                        UNIX_EPOCH
                    },
                };
                if !counted {
                    // Recorded even past the cap: the money may have moved.
                    *self.per_payer.entry(key.payer).or_default() += 1;
                }
            }
            End::Paid(response) => {
                record.state = State::Paid(response);
                record.until = seconds(now).saturating_add(REPEAT_SECONDS);
                let expiry = record
                    .until
                    .max(entry.valid_before.saturating_add(CLOCK_SKEW_SECONDS));
                self.order.remove(&(entry.expiry, *key));
                self.order.insert((expiry, *key));
                entry.expiry = expiry;
                self.unresolved -= 1;
                if counted {
                    self.uncount(key.payer);
                }
            }
        }
    }
}

/// The record. Share it with `Arc`; every config snapshot uses the same one.
pub struct ReplaySet {
    entries: Mutex<Entries>,
    in_flight_cap: usize,
}

impl Default for ReplaySet {
    fn default() -> Self {
        ReplaySet::new(MAX_IN_FLIGHT_CLAIMS)
    }
}

impl fmt::Debug for ReplaySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplaySet { .. }")
    }
}

impl ReplaySet {
    /// An empty record allowing `in_flight_cap` claims in flight at once.
    pub fn new(in_flight_cap: usize) -> ReplaySet {
        ReplaySet {
            entries: Mutex::default(),
            in_flight_cap,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        // Nothing done while it is held panics short of a bug in the counts, so a
        // poisoned lock is still usable.
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Records `key` in flight until `valid_before` plus the skew, if fewer than the in-flight cap are in
    /// flight and fewer than `capacity` are kept. Call before verify: of two requests with
    /// the same authorization, only the first gets a claim. Expired entries are dropped
    /// first.
    pub fn claim(
        self: &Arc<Self>,
        key: ReplayKey,
        valid_before: u64,
        now: SystemTime,
        capacity: usize,
    ) -> Result<Claim, ReplayRefusal> {
        let now = seconds(now);
        // Kept past `validBefore` by the skew, so a wall clock stepped forward by up to the
        // skew cannot drop an entry while its authorization is still live. Dropped at
        // reading `r >= validBefore + skew` with the clock `d <= skew` ahead, the true time
        // is `r - d >= validBefore`: the authorization has expired, and `local_check`
        // refuses it once the clock is set back. Sooner, the replay would pass locally.
        let expiry = valid_before.saturating_add(CLOCK_SKEW_SECONDS);
        let mut entries = self.lock();
        entries.prune(now);
        if entries.map.contains_key(&key) {
            return Err(ReplayRefusal::InUse);
        }
        if entries.in_flight >= self.in_flight_cap || entries.kept >= capacity {
            return Err(ReplayRefusal::Full);
        }
        let id = entries.next_id;
        entries.next_id += 1;
        entries.map.insert(
            key,
            Entry {
                expiry,
                valid_before,
                id,
                kept: false,
                record: None,
            },
        );
        entries.order.insert((expiry, key));
        entries.in_flight += 1;
        drop(entries);
        Ok(Claim {
            set: self.clone(),
            key,
            id,
            state: AtomicU8::new(ARMED),
        })
    }

    /// How the record of this very authorization stands, if `buy` and `secret` are its own.
    pub fn same_payment(
        &self,
        key: &ReplayKey,
        buy: &Purchase,
        secret: &Secret,
        now: SystemTime,
    ) -> Option<Standing> {
        let entries = self.lock();
        let (found, record) = entries.find(key.payer, buy, seconds(now))?;
        let own = found == *key && record.secret.is_some_and(|s| s.matches(secret));
        own.then(|| record.standing())
    }

    /// How the payer's record for this purchase stands, whichever authorization opened it.
    /// Only the payer of `key` is used: call only after verify said the payment is valid.
    pub fn earlier(&self, key: &ReplayKey, buy: &Purchase, now: SystemTime) -> Option<Standing> {
        let entries = self.lock();
        let (_, record) = entries.find(key.payer, buy, seconds(now))?;
        Some(record.standing())
    }

    /// The right to ask again about the payer's unresolved record for this purchase: one at
    /// a time, [`REASK_SECONDS`] apart. Dropping it gives it back.
    pub fn reask(
        self: &Arc<Self>,
        key: &ReplayKey,
        buy: &Purchase,
        now: SystemTime,
    ) -> Option<Reask> {
        let mut entries = self.lock();
        let (found, _) = entries.find(key.payer, buy, seconds(now))?;
        let entry = entries.map.get_mut(&found)?;
        let id = entry.id;
        let State::Unresolved {
            kept,
            asking,
            next_ask,
            ..
        } = &mut entry.record.as_mut()?.state
        else {
            return None;
        };
        // Further ahead than any ask sets it, the clock has been stepped back: due.
        let spaced = now < *next_ask && *next_ask <= after_reask(now);
        if *asking || spaced {
            return None;
        }
        *asking = true;
        // Spaced from now if dropped, since `drop` is given no clock and reading one there
        // would not follow the caller's; from the answer if finished.
        *next_ask = after_reask(now);
        let kept = kept.clone();
        drop(entries);
        Some(Reask {
            set: self.clone(),
            key: found,
            id,
            kept,
            done: false,
        })
    }

    /// Entries recorded, expired ones included until the next claim drops them.
    pub fn len(&self) -> usize {
        self.lock().map.len()
    }

    /// Entries in flight (claimed, not kept).
    pub fn in_flight(&self) -> usize {
        self.lock().in_flight
    }

    /// Entries kept until they expire.
    pub fn kept(&self) -> usize {
        self.lock().kept
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes `key` if claim `id` recorded it (not if it expired and another claim took
    /// the key since).
    fn remove(&self, key: &ReplayKey, id: u64) {
        let mut entries = self.lock();
        if entries.map.get(key).is_some_and(|e| e.id == id)
            && let Some(entry) = entries.take(key)
        {
            entries.order.remove(&(entry.expiry, *key));
        }
    }
}

const ARMED: u8 = 0;
const RELEASED: u8 = 1;
/// Kept, with a record: only the settle call's end may remove the entry.
const BEGUN: u8 = 2;

/// A recorded authorization. Dropped while still armed (verify failed, the request ended
/// before settle, or it was never settled), the entry is removed: nothing was charged.
pub struct Claim {
    set: Arc<ReplaySet>,
    key: ReplayKey,
    id: u64,
    state: AtomicU8,
}

impl fmt::Debug for Claim {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Claim { .. }")
    }
}

impl Claim {
    /// Moves an armed claim to `state`; false if it was released or has begun.
    fn leave(&self, state: u8) -> bool {
        self.state
            .compare_exchange(ARMED, state, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
    }

    /// Removes the entry now: nothing was charged, so the same authorization may be retried.
    /// Does nothing once [`Claim::begin`] has started.
    pub fn release(&self) {
        if self.leave(RELEASED) {
            self.set.remove(&self.key, self.id);
        }
    }

    /// Under one lock: keeps the claim and opens the record, unless the payer already has
    /// one for this purchase. Call right before settle. Unless it says `Started`, the claim
    /// is as it was.
    pub fn begin(
        &self,
        buy: Purchase,
        secret: Option<Secret>,
        kept: Kept,
        now: SystemTime,
    ) -> Begin {
        let now = seconds(now);
        let payer = self.key.payer;
        let kept = Arc::new(kept);
        let mut guard = self.set.lock();
        let entries = &mut *guard;
        entries.prune(now);
        if let Some((_, record)) = entries.find(payer, &buy, now) {
            return Begin::Earlier(record.standing());
        }
        if entries.unresolved >= MAX_UNRESOLVED
            || entries.per_payer.get(&payer).copied().unwrap_or(0) >= MAX_UNRESOLVED_PER_PAYER
        {
            return Begin::Full;
        }
        // A record found above has ended, though its entry has not: drop it first, or
        // pruning that entry later would take the new record's place in the index.
        if let Some(&stale) = entries.index.get(&(payer, buy)) {
            entries.detach(&stale);
        }
        let Some(entry) = entries.map.get_mut(&self.key).filter(|e| e.id == self.id) else {
            return Begin::Full;
        };
        // Released, or begun already: one authorization opens one record.
        if !self.leave(BEGUN) {
            return Begin::Full;
        }
        // It was armed until now, so in flight.
        entry.kept = true;
        entries.in_flight -= 1;
        entries.kept += 1;
        let until = entry.valid_before.saturating_add(REPEAT_SECONDS);
        let expiry = until.max(entry.expiry);
        entries.order.remove(&(entry.expiry, self.key));
        entries.order.insert((expiry, self.key));
        entry.expiry = expiry;
        entry.record = Some(Box::new(Record {
            buy,
            secret,
            until,
            state: State::Settling(kept),
        }));
        entries.index.insert((payer, buy), self.key);
        entries.unresolved += 1;
        drop(guard);
        Begin::Started(Settling {
            set: self.set.clone(),
            key: self.key,
            id: self.id,
            done: false,
        })
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if *self.state.get_mut() == ARMED {
            self.set.remove(&self.key, self.id);
        }
    }
}

/// A settle call under way. Dropped unfinished, its record is `Unresolved`.
pub struct Settling {
    set: Arc<ReplaySet>,
    key: ReplayKey,
    id: u64,
    done: bool,
}

impl fmt::Debug for Settling {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Settling { .. }")
    }
}

impl Settling {
    pub fn finish(mut self, end: End, now: SystemTime) {
        self.done = true;
        self.set.lock().conclude(&self.key, self.id, end, now);
    }
}

impl Drop for Settling {
    fn drop(&mut self) {
        if !self.done {
            let end = End::Unresolved(None);
            self.set
                .lock()
                .conclude(&self.key, self.id, end, UNIX_EPOCH);
        }
    }
}

/// The one ask about an unresolved record that may run now.
pub struct Reask {
    set: Arc<ReplaySet>,
    key: ReplayKey,
    id: u64,
    kept: Arc<Kept>,
    done: bool,
}

impl fmt::Debug for Reask {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Reask { .. }")
    }
}

impl Reask {
    /// The payment to send again.
    pub fn kept(&self) -> &Kept {
        &self.kept
    }

    pub fn finish(mut self, end: End, now: SystemTime) {
        self.done = true;
        let end = match end {
            End::NotSent => End::Unresolved(None),
            end => end,
        };
        self.set.lock().conclude(&self.key, self.id, end, now);
    }
}

impl Drop for Reask {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut entries = self.set.lock();
        let record = entries.map.get_mut(&self.key).filter(|e| e.id == self.id);
        if let Some(State::Unresolved { asking, .. }) =
            record.and_then(|e| e.record.as_mut()).map(|r| &mut r.state)
        {
            *asking = false;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    const NOW: u64 = 1_700_000_000;

    fn at(secs: u64) -> SystemTime {
        UNIX_EPOCH + Duration::from_secs(secs)
    }

    fn key(n: u8) -> ReplayKey {
        ReplayKey {
            payer: [n; 20],
            nonce: [n; 32],
        }
    }

    /// Opens `claim`'s record, under a purchase no other test payment has.
    fn settling(claim: &Claim, now: u64) -> Settling {
        match begin(claim, buy("kept"), now) {
            Begin::Started(settling) => settling,
            other => panic!("not started: {other:?}"),
        }
    }

    fn paid() -> End {
        End::Paid(answer(true, None, "0xabc"))
    }

    /// Keeps `claim`'s entry to its `validBefore` plus the skew: collected, as learned so
    /// long ago that its record has already ended.
    fn keep(claim: &Claim, now: u64) {
        settling(claim, now).finish(paid(), UNIX_EPOCH);
    }

    /// Regression caught: a second claim on the same authorization succeeding while the
    /// first is in flight or kept, or a released one staying refused.
    #[test]
    fn claim_is_exclusive_until_released() {
        let set = Arc::new(ReplaySet::default());
        let c = set.claim(key(1), NOW + 60, at(NOW), 8).unwrap();
        assert_eq!(
            set.claim(key(1), NOW + 60, at(NOW), 8).err(),
            Some(ReplayRefusal::InUse)
        );
        assert!(set.claim(key(2), NOW + 60, at(NOW), 8).is_ok());
        c.release();
        assert_eq!(set.len(), 0, "key 2's claim was dropped, key 1 released");
        let c = set.claim(key(1), NOW + 60, at(NOW), 8).unwrap();
        keep(&c, NOW);
        drop(c);
        assert_eq!(
            set.claim(key(1), NOW + 60, at(NOW), 8).err(),
            Some(ReplayRefusal::InUse),
            "a kept entry outlives its claim"
        );
        // An armed claim dropped (the request ended before settle) is removed.
        drop(set.claim(key(3), NOW + 60, at(NOW), 8).unwrap());
        assert_eq!(set.len(), 1);
    }

    /// Regression caught: a settle that sent nothing leaving the entry, or the claim that
    /// began it removing it a second time.
    #[test]
    fn a_settle_not_sent_removes() {
        let set = Arc::new(ReplaySet::default());
        let c = set.claim(key(1), NOW + 60, at(NOW), 8).unwrap();
        settling(&c, NOW).finish(End::NotSent, at(NOW));
        c.release();
        drop(c);
        assert!(set.is_empty());
        assert!(set.claim(key(1), NOW + 60, at(NOW), 8).is_ok());
    }

    /// Regression caught: the record growing past its bound, or skipping the check when
    /// full (fail open). At capacity a new key is refused, a known key still reads as in
    /// use, and room comes back once an entry expires or is released.
    #[test]
    fn full_record_refuses_new_payments() {
        let set = Arc::new(ReplaySet::new(8));
        let mut held = Vec::new();
        for (n, expiry) in [(1, NOW + 10), (2, NOW + 60), (3, NOW + 60)] {
            let c = set.claim(key(n), expiry, at(NOW), 3).unwrap();
            keep(&c, NOW);
            held.push(c);
        }
        assert_eq!(set.len(), 3);
        assert_eq!(
            set.claim(key(4), NOW + 60, at(NOW), 3).err(),
            Some(ReplayRefusal::Full)
        );
        assert_eq!(
            set.claim(key(2), NOW + 60, at(NOW), 3).err(),
            Some(ReplayRefusal::InUse)
        );
        assert_eq!(set.len(), 3);
        // Key 1 expires at NOW + 10 plus the skew: the next claim prunes it and fits.
        let later = at(NOW + 10 + CLOCK_SKEW_SECONDS);
        let c = set.claim(key(4), NOW + 60, later, 3).unwrap();
        let sent = settling(&c, NOW + 10 + CLOCK_SKEW_SECONDS);
        assert_eq!(set.len(), 3);
        assert_eq!(
            set.claim(key(5), NOW + 60, later, 3).err(),
            Some(ReplayRefusal::Full)
        );
        sent.finish(End::NotSent, later);
        assert!(set.claim(key(5), NOW + 60, later, 3).is_ok());
    }

    /// Regression caught (in-flight entries filling the record): a payer who never pays
    /// (requests verified and then held open before settle, or never verified) filling the
    /// record so that every real payment is refused. In-flight claims have their own cap and
    /// do not count against the capacity; kept ones always have room, even past it, so the
    /// record holds at most capacity plus the in-flight cap.
    #[test]
    fn in_flight_claims_have_their_own_cap() {
        let set = Arc::new(ReplaySet::new(3));
        let capacity = 2;
        let held: Vec<_> = (1..=3)
            .map(|n| set.claim(key(n), NOW + 60, at(NOW), capacity).unwrap())
            .collect();
        assert_eq!(set.in_flight(), 3);
        assert_eq!(
            set.claim(key(4), NOW + 60, at(NOW), capacity).err(),
            Some(ReplayRefusal::Full),
            "in-flight cap"
        );
        assert_eq!(
            set.claim(key(1), NOW + 60, at(NOW), capacity).err(),
            Some(ReplayRefusal::InUse)
        );
        // Each may be charged: all three are kept, one past the capacity.
        let mut sent: Vec<_> = held.iter().map(|c| settling(c, NOW)).collect();
        assert_eq!((set.in_flight(), set.kept(), set.len()), (0, 3, 3));
        assert_eq!(
            set.claim(key(4), NOW + 60, at(NOW), capacity).err(),
            Some(ReplayRefusal::Full),
            "kept capacity"
        );
        sent.remove(0).finish(End::NotSent, at(NOW));
        assert_eq!(
            set.claim(key(4), NOW + 60, at(NOW), capacity).err(),
            Some(ReplayRefusal::Full),
            "still two kept"
        );
        sent.remove(0).finish(End::NotSent, at(NOW));
        let c = set.claim(key(4), NOW + 60, at(NOW), capacity).unwrap();
        assert_eq!((set.in_flight(), set.kept()), (1, 1));
        drop(c);
        assert_eq!((set.in_flight(), set.kept()), (0, 1));
        // The third was collected: kept, until its `validBefore` plus the skew.
        sent.remove(0).finish(paid(), UNIX_EPOCH);
        // Expired entries leave both counts.
        let _armed = set.claim(key(5), NOW + 30, at(NOW), capacity).unwrap();
        let later = at(NOW + 60 + CLOCK_SKEW_SECONDS);
        assert!(set.claim(key(6), NOW + 150, later, capacity).is_ok());
        assert_eq!((set.in_flight(), set.kept(), set.len()), (0, 0, 0));
        assert_eq!(MAX_IN_FLIGHT_CLAIMS, 8192);
    }

    /// Regression caught: an entry living past its `validBefore` plus the skew (the record
    /// fills with dead authorizations) or dropped before it (a replay inside the window
    /// succeeds); or a slow request whose entry expired removing the entry a later claim
    /// made for the key.
    #[test]
    fn entries_expire_after_the_skew() {
        let s = CLOCK_SKEW_SECONDS;
        let set = Arc::new(ReplaySet::default());
        keep(&set.claim(key(1), NOW + 30, at(NOW), 8).unwrap(), NOW);
        assert_eq!(
            set.claim(key(1), NOW + 30, at(NOW + 29 + s), 8).err(),
            Some(ReplayRefusal::InUse)
        );
        let late = set.claim(key(1), NOW + 150, at(NOW + 30 + s), 8).unwrap();
        assert_eq!(set.len(), 1);

        let old = set.claim(key(2), NOW + 5, at(NOW), 8).unwrap();
        let new = set.claim(key(2), NOW + 150, at(NOW + 5 + s), 8).unwrap();
        drop(old);
        assert_eq!(
            set.len(),
            2,
            "the expired claim removed its successor's entry"
        );
        assert_eq!(
            set.claim(key(2), NOW + 150, at(NOW + 6 + s), 8).err(),
            Some(ReplayRefusal::InUse)
        );
        new.release();
        late.release();
        assert!(set.is_empty());
    }

    /// Regression (round 2): a forward step of the wall clock pruning kept entries at once,
    /// so after the clock is set back a replay inside the authorization's real window is
    /// accepted. An entry lives until `validBefore` plus the clock skew: a claim the second
    /// before still reads as in use, one at that second finds it gone (as `local_check`
    /// treats an authorization as expired at its `validBefore`).
    #[test]
    fn entries_outlive_valid_before_by_the_skew() {
        let skew = crate::local::CLOCK_SKEW_SECONDS;
        let set = Arc::new(ReplaySet::default());
        let vb = NOW + 30;
        keep(&set.claim(key(1), vb, at(NOW), 8).unwrap(), NOW);
        let _armed = set.claim(key(2), vb, at(NOW), 8).unwrap();
        for t in [vb, vb + 1, vb + skew - 1] {
            assert_eq!(
                set.claim(key(1), vb, at(t), 8).err(),
                Some(ReplayRefusal::InUse),
                "kept, clock at validBefore + {}",
                t - vb
            );
            assert_eq!(
                set.claim(key(2), vb, at(t), 8).err(),
                Some(ReplayRefusal::InUse),
                "in flight, clock at validBefore + {}",
                t - vb
            );
        }
        assert_eq!((set.kept(), set.in_flight()), (1, 1));
        let _c = set.claim(key(1), vb, at(vb + skew), 8).unwrap();
        assert_eq!(
            (set.kept(), set.in_flight()),
            (0, 1),
            "both pruned, one new claim"
        );
    }

    /// Regression caught: the payer or nonce compared as text, so a replay in other hex case
    /// is a new authorization; or a short, long or non-hex value accepted.
    #[test]
    fn keys_ignore_hex_case_and_reject_malformed() {
        let payment = |from: &str, nonce: &str| PaymentPayload {
            x402_version: 2,
            resource: None,
            accepted: crate::types::PaymentRequirements {
                scheme: "exact".into(),
                network: "n".into(),
                amount: "1".into(),
                asset: "a".into(),
                pay_to: "p".into(),
                max_timeout_seconds: 60,
                extra: Value::Null,
            },
            payload: serde_json::json!({"authorization": {
                "from": from, "nonce": nonce, "validBefore": "123",
            }}),
        };
        let from = format!("0x{}", "aB".repeat(20));
        let nonce = format!("0x{}", "cD".repeat(32));
        let (a, vb) = replay_key(&payment(&from, &nonce)).unwrap();
        assert_eq!(vb, 123);
        let (b, _) = replay_key(&payment(
            &from.to_lowercase(),
            &nonce.to_uppercase().replace("0X", "0x"),
        ))
        .unwrap();
        assert_eq!(a, b);
        let (c, _) = replay_key(&payment(&from, &format!("0x{}", "cd".repeat(31) + "ce"))).unwrap();
        assert_ne!(a, c);
        for (f, n) in [
            (from.as_str(), "0x01"),
            (from.as_str(), &format!("0x{}", "cd".repeat(33))[..]),
            (from.as_str(), &"cd".repeat(32)[..]),
            (from.as_str(), &format!("0x{}", "zz".repeat(32))[..]),
            ("0x1234", nonce.as_str()),
            (&format!("0X{}", "ab".repeat(20))[..], nonce.as_str()),
        ] {
            assert_eq!(
                replay_key(&payment(f, n)).err(),
                Some(LocalReject::MalformedAuthorization),
                "{f} {n}"
            );
        }
        assert_eq!(format!("{a:?}"), "ReplayKey { .. }");
    }

    fn auth(payer: u16, n: u16) -> ReplayKey {
        let mut key = key(0);
        key.payer[..2].copy_from_slice(&payer.to_be_bytes());
        key.nonce[..2].copy_from_slice(&n.to_be_bytes());
        key
    }

    fn buy(query: &str) -> Purchase {
        Purchase::new("GET", "https://site.example/a", Some(query))
    }

    fn kept_payment() -> Kept {
        Kept::new(
            &serde_json::json!({"signature": "SIGNATURE-TEXT"}),
            crate::types::PaymentRequirements {
                scheme: "exact".into(),
                network: "n".into(),
                amount: "1".into(),
                asset: "a".into(),
                pay_to: "p".into(),
                max_timeout_seconds: 60,
                extra: Value::Null,
            },
        )
    }

    fn answer(success: bool, reason: Option<&str>, transaction: &str) -> SettleResponse {
        SettleResponse {
            success,
            error_reason: reason.map(Into::into),
            payer: None,
            transaction: transaction.into(),
            network: "n".into(),
        }
    }

    fn claimed(set: &Arc<ReplaySet>, key: ReplayKey, vb: u64, now: u64) -> Claim {
        set.claim(key, vb, at(now), 100_000).unwrap()
    }

    fn begin(claim: &Claim, buy: Purchase, now: u64) -> Begin {
        claim.begin(buy, Some(Secret::of("ticket")), kept_payment(), at(now))
    }

    /// A claim whose authorization is valid for 60 seconds, and its opened record.
    fn started(set: &Arc<ReplaySet>, key: ReplayKey, buy: Purchase, now: u64) -> (Claim, Settling) {
        let claim = claimed(set, key, now + 60, now);
        match begin(&claim, buy, now) {
            Begin::Started(settling) => (claim, settling),
            other => panic!("not started: {other:?}"),
        }
    }

    fn unresolved(set: &Arc<ReplaySet>, key: ReplayKey, buy: Purchase, now: u64) {
        let (_, settling) = started(set, key, buy, now);
        settling.finish(End::Unresolved(None), at(now));
    }

    /// The order, the index and every count agree with the entries themselves.
    fn consistent(set: &ReplaySet) {
        let e = set.lock();
        assert_eq!(e.order.len(), e.map.len());
        // `unresolved` is Settling and Unresolved; `per_payer` is Unresolved only.
        let (mut kept, mut records, mut unresolved) = (0, 0, 0);
        let mut per_payer: HashMap<[u8; 20], usize> = HashMap::new();
        for (key, entry) in &e.map {
            assert!(e.order.contains(&(entry.expiry, *key)));
            assert!(entry.expiry >= entry.valid_before + CLOCK_SKEW_SECONDS);
            kept += usize::from(entry.kept);
            if let Some(record) = &entry.record {
                records += 1;
                assert!(entry.kept);
                assert_eq!(e.index.get(&(key.payer, record.buy)), Some(key));
                if !matches!(record.state, State::Paid(_)) {
                    unresolved += 1;
                }
                if matches!(record.state, State::Unresolved { .. }) {
                    *per_payer.entry(key.payer).or_default() += 1;
                }
            }
        }
        assert_eq!((e.kept, e.in_flight), (kept, e.map.len() - kept));
        assert_eq!((e.index.len(), e.unresolved), (records, unresolved));
        assert_eq!(e.per_payer, per_payer);
    }

    /// Regression caught: a second authorization from the payer for the same page settled
    /// while the first is, so the customer pays twice.
    #[test]
    fn one_record_per_payer_and_purchase() {
        let set = Arc::new(ReplaySet::default());
        let (_first, _settling) = started(&set, auth(1, 1), buy("x"), NOW);
        let second = claimed(&set, auth(1, 2), NOW + 60, NOW);
        assert!(matches!(
            begin(&second, buy("x"), NOW),
            Begin::Earlier(Standing::Settling)
        ));
        consistent(&set);
        second.release();
        assert_eq!(set.len(), 1, "the second claim is still the caller's");
        // Another purchase, and another payer, are charged as usual.
        let _a = started(&set, auth(1, 3), buy("y"), NOW);
        let _b = started(&set, auth(2, 1), buy("x"), NOW);
        consistent(&set);
    }

    /// Regression caught: looking for a record and opening one under two locks, so two
    /// payments that arrive together are both settled.
    #[test]
    fn begin_races_to_one_winner() {
        for _ in 0..200 {
            let set = Arc::new(ReplaySet::default());
            let claims: Vec<_> = (0..32)
                .map(|n| claimed(&set, auth(1, n), NOW + 60, NOW))
                .collect();
            let gate = std::sync::Barrier::new(claims.len());
            let results: Vec<Begin> = std::thread::scope(|s| {
                let threads: Vec<_> = claims
                    .iter()
                    .map(|c| {
                        let gate = &gate;
                        s.spawn(move || {
                            gate.wait();
                            begin(c, buy("x"), NOW)
                        })
                    })
                    .collect();
                threads.into_iter().map(|t| t.join().unwrap()).collect()
            });
            let won = results
                .iter()
                .filter(|r| matches!(r, Begin::Started(_)))
                .count();
            assert_eq!(won, 1);
            consistent(&set);
        }
    }

    /// Regression caught: a re-ask that failed forgetting the first payment, which may have
    /// been collected, so the customer is charged again.
    #[test]
    fn a_failed_reask_stays_unresolved() {
        let set = Arc::new(ReplaySet::default());
        unresolved(&set, auth(1, 1), buy("x"), NOW);
        let used = answer(false, Some("nonce_already_used"), "");
        for (now, end) in [
            (NOW + 2, End::Unresolved(Some(used.clone()))),
            (NOW + 4, End::NotSent),
        ] {
            let reask = set.reask(&auth(1, 9), &buy("x"), at(now)).unwrap();
            reask.finish(end, at(now));
            assert_eq!(
                set.earlier(&auth(1, 9), &buy("x"), at(now)),
                Some(Standing::Unresolved(Some(used.clone())))
            );
            assert_eq!(
                set.claim(auth(1, 1), NOW + 60, at(now), 8).err(),
                Some(ReplayRefusal::InUse)
            );
            consistent(&set);
        }
    }

    /// Regression caught: a later answer that names no transaction erasing the hash of one,
    /// which a refund by hand needs.
    #[test]
    fn a_known_transaction_is_not_forgotten() {
        let set = Arc::new(ReplaySet::default());
        let (_, settling) = started(&set, auth(1, 1), buy("x"), NOW);
        let pending = answer(false, Some("settlement_pending"), "0xabc");
        settling.finish(End::Unresolved(Some(pending.clone())), at(NOW));
        for (now, end) in [
            (NOW + 2, End::Unresolved(None)),
            (
                NOW + 4,
                End::Unresolved(Some(answer(false, Some("used"), ""))),
            ),
            (NOW + 6, End::NotSent),
        ] {
            set.reask(&auth(1, 1), &buy("x"), at(now))
                .unwrap()
                .finish(end, at(now));
            assert_eq!(
                set.earlier(&auth(1, 1), &buy("x"), at(now)),
                Some(Standing::Unresolved(Some(pending.clone())))
            );
        }
    }

    /// Regression caught: the page given to someone who has only part of what the payer
    /// sent, or for another page than the one paid for.
    #[test]
    fn secret_and_purchase_must_match() {
        let set = Arc::new(ReplaySet::default());
        let url = "https://site.example/a";
        let paid = Purchase::new("GET", url, Some("x"));
        let ticket = Secret::of("ticket");
        let _a = started(&set, auth(1, 1), paid, NOW);
        let same =
            |key, buy: &Purchase, secret: &Secret| set.same_payment(&key, buy, secret, at(NOW));
        assert_eq!(same(auth(1, 1), &paid, &ticket), Some(Standing::Settling));
        assert_eq!(same(auth(1, 1), &paid, &Secret::of("other")), None);
        assert_eq!(same(auth(1, 2), &paid, &ticket), None, "another nonce");
        for other in [
            Purchase::new("GET", url, Some("y")),
            Purchase::new("GET", url, Some("")),
            Purchase::new("GET", url, None),
            Purchase::new("HEAD", url, Some("x")),
            Purchase::new("GET", "https://other.example/a", Some("x")),
            Purchase::new("GETh", "ttps://site.example/a", Some("x")),
            Purchase::new("GET", "https://site.example/ax", Some("")),
        ] {
            assert_eq!(same(auth(1, 1), &other, &ticket), None);
            assert_eq!(set.earlier(&auth(1, 1), &other, at(NOW)), None);
        }
        assert_ne!(
            Purchase::new("GET", url, None),
            Purchase::new("GET", url, Some(""))
        );
        assert_eq!(set.earlier(&auth(2, 1), &paid, at(NOW)), None);

        let bare = claimed(&set, auth(2, 1), NOW + 60, NOW);
        let _b = bare.begin(paid, None, kept_payment(), at(NOW));
        assert_eq!(same(auth(2, 1), &paid, &ticket), None, "no secret");
        assert_eq!(
            set.earlier(&auth(2, 2), &paid, at(NOW)),
            Some(Standing::Settling)
        );
    }

    /// Regression caught: a paid record going early (the customer pays again for a lost
    /// page) or staying on (one payment for a page for ever).
    #[test]
    fn paid_lasts_ten_minutes() {
        let set = Arc::new(ReplaySet::default());
        let receipt = answer(true, None, "0xabc");
        unresolved(&set, auth(1, 1), buy("x"), NOW);
        // Paid long after `validBefore` (NOW + 60).
        let paid_at = NOW + 500;
        set.reask(&auth(1, 1), &buy("x"), at(paid_at))
            .unwrap()
            .finish(End::Paid(receipt.clone()), at(paid_at));
        consistent(&set);
        assert_eq!(
            set.earlier(&auth(1, 1), &buy("x"), at(paid_at + REPEAT_SECONDS - 1)),
            Some(Standing::Paid(receipt))
        );
        assert_eq!(
            set.claim(auth(1, 1), NOW + 60, at(paid_at + 599), 8).err(),
            Some(ReplayRefusal::InUse)
        );
        assert_eq!(
            set.earlier(&auth(1, 1), &buy("x"), at(paid_at + REPEAT_SECONDS)),
            None
        );
        assert!(set.reask(&auth(1, 1), &buy("x"), at(paid_at)).is_none());
    }

    /// Regression caught: the nonce accepted again because its record ended first; and a
    /// stale record's later expiry taking the index entry of the one that replaced it, so a
    /// third payment is settled.
    #[test]
    fn a_stale_paid_record_is_replaced() {
        let set = Arc::new(ReplaySet::default());
        let vb = NOW + 5000;
        let old = claimed(&set, auth(1, 1), vb, NOW);
        let Begin::Started(settling) = begin(&old, buy("x"), NOW) else {
            panic!("not started");
        };
        settling.finish(End::Paid(answer(true, None, "0xabc")), at(NOW));
        consistent(&set);
        let late = NOW + REPEAT_SECONDS;
        assert_eq!(set.earlier(&auth(1, 2), &buy("x"), at(late)), None);
        assert_eq!(
            set.claim(auth(1, 1), vb, at(vb + CLOCK_SKEW_SECONDS - 1), 8)
                .err(),
            Some(ReplayRefusal::InUse)
        );
        let new = claimed(&set, auth(1, 2), vb + 5000, late);
        let Begin::Started(_settling) = begin(&new, buy("x"), late) else {
            panic!("not started");
        };
        consistent(&set);
        // The old entry is pruned; the new record stays findable.
        let pruned = vb + CLOCK_SKEW_SECONDS;
        drop(claimed(&set, auth(2, 1), pruned + 60, pruned));
        consistent(&set);
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.earlier(&auth(1, 3), &buy("x"), at(pruned)),
            Some(Standing::Settling)
        );
    }

    /// Regression caught: an unresolved payment forgotten while a facilitator could still
    /// collect it, or kept past that.
    #[test]
    fn unresolved_lasts_past_the_window() {
        let set = Arc::new(ReplaySet::default());
        unresolved(&set, auth(1, 1), buy("x"), NOW);
        consistent(&set);
        let vb = NOW + 60;
        let last = vb + REPEAT_SECONDS - 1;
        assert_eq!(
            set.earlier(&auth(1, 2), &buy("x"), at(last)),
            Some(Standing::Unresolved(None))
        );
        assert_eq!(
            set.claim(auth(1, 1), vb, at(last), 8).err(),
            Some(ReplayRefusal::InUse)
        );
        assert_eq!(set.earlier(&auth(1, 2), &buy("x"), at(last + 1)), None);
        assert!(set.reask(&auth(1, 2), &buy("x"), at(last + 1)).is_none());
        drop(claimed(&set, auth(1, 1), vb, last + 1));
        assert!(set.is_empty());
        consistent(&set);
    }

    /// Regression caught: unresolved records without a bound, or a payment that may have
    /// been collected dropped because its wallet already had 16.
    #[test]
    fn unresolved_is_bounded() {
        let set = Arc::new(ReplaySet::default());
        let full = |payer: u16, n: u16| {
            let claim = claimed(&set, auth(payer, n), NOW + 60, NOW);
            matches!(begin(&claim, buy(&n.to_string()), NOW), Begin::Full)
        };
        // 20 of one payer settling at once: each had room, so each is kept.
        let many: Vec<_> = (0..20)
            .map(|n| started(&set, auth(0, n), buy(&n.to_string()), NOW))
            .collect();
        consistent(&set);
        for (_, settling) in many {
            settling.finish(End::Unresolved(None), at(NOW));
        }
        consistent(&set);
        assert_eq!((set.len(), set.lock().unresolved), (20, 20));
        assert!(full(0, 20), "one more for that payer");
        assert_eq!(set.len(), 20, "its claim was dropped: nothing to keep");
        // A paid record counts in neither bound: room returns below 16.
        let pay = |n: u16| {
            set.reask(&auth(0, 999), &buy(&n.to_string()), at(NOW))
                .unwrap()
                .finish(End::Paid(answer(true, None, "0xabc")), at(NOW));
        };
        (0..4).for_each(pay);
        assert!(full(0, 20), "16 unresolved");
        pay(4);
        assert!(!full(0, 20));
        consistent(&set);
        // 16 unresolved for payer 0 again. 63 more payers make 1024.
        for payer in 1..64 {
            for n in 0..16 {
                unresolved(&set, auth(payer, n), buy(&n.to_string()), NOW);
            }
        }
        assert!(full(64, 0), "the 1025th in all");
        assert_eq!(set.lock().unresolved, MAX_UNRESOLVED);
        consistent(&set);
        // Expiry gives the room back.
        let later = NOW + 60 + REPEAT_SECONDS;
        let _a = started(&set, auth(64, 0), buy("0"), later);
        assert_eq!(set.lock().unresolved, 1);
        consistent(&set);
    }

    /// Regression caught: the per-payer count moved by a record it does not count, one
    /// still `Settling`, so a wallet's unresolved ones are miscounted.
    #[test]
    fn settling_is_not_counted_per_payer() {
        let set = Arc::new(ReplaySet::default());
        let go = |n: u16| started(&set, auth(1, n), buy(&n.to_string()), NOW);
        let of_payer = || {
            let counts = set.lock().per_payer.values().copied().collect::<Vec<_>>();
            (counts.iter().sum::<usize>(), set.lock().unresolved)
        };
        let settling: Vec<_> = (0..3).map(go).collect();
        assert_eq!(of_payer(), (0, 3), "settling");
        for n in 10..26 {
            unresolved(&set, auth(1, n), buy(&n.to_string()), NOW);
        }
        assert_eq!(of_payer(), (16, 19));
        let mut settling = settling.into_iter();
        let mut next = |end: End| settling.next().unwrap().1.finish(end, at(NOW));
        next(End::Paid(answer(true, None, "0xabc")));
        assert_eq!(of_payer(), (16, 18), "settling to paid");
        consistent(&set);
        next(End::NotSent);
        assert_eq!(of_payer(), (16, 17), "not sent");
        consistent(&set);
        next(End::Unresolved(None));
        assert_eq!(of_payer(), (17, 17), "recorded even past 16");
        consistent(&set);
        set.reask(&auth(1, 999), &buy("2"), at(NOW))
            .unwrap()
            .finish(End::Paid(answer(true, None, "0xabc")), at(NOW));
        assert_eq!(of_payer(), (16, 16), "unresolved to paid");
        consistent(&set);
        // Expiry, also of one still settling.
        let _late = started(&set, auth(2, 0), buy("late"), NOW);
        let later = NOW + 60 + REPEAT_SECONDS;
        let _a = started(&set, auth(3, 0), buy("0"), later);
        assert_eq!(of_payer(), (0, 1));
        consistent(&set);
    }

    /// Regression caught: a wall clock stepped back leaving a record that cannot be asked
    /// about until the clock has caught up again.
    #[test]
    fn a_clock_stepped_back_does_not_stop_asking() {
        let set = Arc::new(ReplaySet::default());
        unresolved(&set, auth(1, 1), buy("x"), NOW);
        let ask = |now: SystemTime| set.reask(&auth(1, 2), &buy("x"), now);
        ask(at(NOW + 100))
            .unwrap()
            .finish(End::Unresolved(None), at(NOW + 100));
        // A second ahead or less is the spacing; more means the clock went back.
        assert!(ask(at(NOW + 100)).is_none());
        let held = ask(at(NOW)).expect("due: the clock went back");
        assert!(ask(at(NOW - 50)).is_none(), "still one at a time");
        held.finish(End::Unresolved(None), at(NOW));
        assert!(ask(at(NOW)).is_none(), "spaced from the new time");
        assert!(ask(at(NOW + 1)).is_some());
    }

    /// Regression caught: several asks for one record at once, or one straight after
    /// another, each a facilitator call a customer can make for free.
    #[test]
    fn reask_is_spaced() {
        let set = Arc::new(ReplaySet::default());
        let (_, settling) = started(&set, auth(1, 1), buy("x"), NOW);
        let ask = |ms: u64| set.reask(&auth(1, 2), &buy("x"), at(NOW) + Duration::from_millis(ms));
        assert!(ask(0).is_none(), "still settling");
        settling.finish(End::Unresolved(None), at(NOW));
        let held = ask(0).unwrap();
        assert_eq!(held.kept().payload()["signature"], "SIGNATURE-TEXT");
        assert!(ask(5000).is_none(), "one at a time");
        held.finish(End::Unresolved(None), at(NOW + 10));
        assert!(ask(10_999).is_none());
        let held = ask(11_000).unwrap();
        // Dropped without an answer: given back, spaced from when it was taken.
        drop(held);
        assert!(ask(11_999).is_none());
        assert!(ask(12_000).is_some());
        consistent(&set);
    }

    /// Regression caught: a settle cut short (a panic, a runtime shutting down) leaving the
    /// record `Settling` for good, or gone.
    #[test]
    fn a_dropped_settle_is_unresolved() {
        let set = Arc::new(ReplaySet::default());
        let (claim, settling) = started(&set, auth(1, 1), buy("x"), NOW);
        drop(settling);
        drop(claim);
        assert_eq!(
            set.earlier(&auth(1, 2), &buy("x"), at(NOW)),
            Some(Standing::Unresolved(None))
        );
        assert!(set.reask(&auth(1, 2), &buy("x"), at(NOW)).is_some());
        consistent(&set);
    }

    /// Regression caught: a claim, released or dropped after it began, removing the record
    /// of a payment that may be collected.
    #[test]
    fn a_begun_claim_cannot_be_released() {
        let set = Arc::new(ReplaySet::default());
        let (claim, _settling) = started(&set, auth(1, 1), buy("x"), NOW);
        claim.release();
        assert!(
            matches!(begin(&claim, buy("y"), NOW), Begin::Full),
            "one authorization, one record"
        );
        drop(claim);
        assert_eq!(set.len(), 1);
        assert_eq!(
            set.earlier(&auth(1, 2), &buy("x"), at(NOW)),
            Some(Standing::Settling)
        );
        consistent(&set);
    }

    /// Regression caught: a settle started for an authorization no longer recorded, so
    /// nothing stops it being sent twice.
    #[test]
    fn a_claim_without_an_entry_does_not_begin() {
        let set = Arc::new(ReplaySet::default());
        let released = claimed(&set, auth(1, 1), NOW + 60, NOW);
        released.release();
        assert!(matches!(begin(&released, buy("x"), NOW), Begin::Full));
        let expired = claimed(&set, auth(1, 2), NOW + 60, NOW);
        let later = NOW + 60 + CLOCK_SKEW_SECONDS;
        assert!(matches!(begin(&expired, buy("x"), later), Begin::Full));
        assert!(set.is_empty());
        consistent(&set);
    }

    /// Regression caught: a payment never sent still holding the nonce, the purchase or a
    /// place in the counts.
    #[test]
    fn not_sent_frees_everything() {
        let set = Arc::new(ReplaySet::default());
        let (_, settling) = started(&set, auth(1, 1), buy("x"), NOW);
        settling.finish(End::NotSent, at(NOW));
        assert!(set.is_empty());
        consistent(&set);
        let _a = started(&set, auth(1, 1), buy("x"), NOW);
    }

    /// Regression caught: the signed payment held after it is known to be collected.
    #[test]
    fn paid_drops_the_payment() {
        let set = Arc::new(ReplaySet::default());
        let (_, settling) = started(&set, auth(1, 1), buy("x"), NOW);
        let weak = match &set.lock().map[&auth(1, 1)].record.as_ref().unwrap().state {
            State::Settling(kept) => Arc::downgrade(kept),
            _ => panic!("not settling"),
        };
        assert!(weak.upgrade().is_some());
        settling.finish(End::Paid(answer(true, None, "0xabc")), at(NOW));
        assert!(weak.upgrade().is_none());
    }

    /// Regression caught: the payment kept as a parsed tree, many times its text for one of
    /// many small objects, so the bound on unresolved records does not bound memory.
    #[test]
    fn the_payment_is_kept_as_its_text() {
        let tiny: Vec<Value> = (0..1000).map(|_| serde_json::json!({"a": {}})).collect();
        let payload = serde_json::json!({"signature": "S\u{e9}\"", "n": 1.5, "tiny": tiny});
        let kept = Kept::new(&payload, kept_payment().offered().clone());
        assert_eq!(kept.payload(), payload);
        let text: &str = &kept.payload;
        assert_eq!(text.len(), serde_json::to_string(&payload).unwrap().len());
        assert_eq!(kept.offered().amount, "1");
    }

    /// A record opened by a second claim on the same nonce, after the first one expired.
    fn reopened(set: &Arc<ReplaySet>) -> (u64, Settling) {
        let later = NOW + 60 + REPEAT_SECONDS;
        let (_, settling) = started(set, auth(1, 1), buy("x"), later);
        (later, settling)
    }

    /// Regression caught: a settle or re-ask that outlived its entry writing on the record
    /// of a later claim for the same nonce.
    #[test]
    fn an_old_handle_leaves_a_new_record_alone() {
        for finish in [true, false] {
            // An old `Settling`.
            let set = Arc::new(ReplaySet::default());
            let (_, old) = started(&set, auth(1, 1), buy("x"), NOW);
            let (later, _new) = reopened(&set);
            if finish {
                old.finish(paid(), at(later));
            } else {
                drop(old);
            }
            assert_eq!(
                set.earlier(&auth(1, 1), &buy("x"), at(later)),
                Some(Standing::Settling),
                "finish: {finish}"
            );
            consistent(&set);

            // An old `Reask`, while the new record has its own held.
            let set = Arc::new(ReplaySet::default());
            unresolved(&set, auth(1, 1), buy("x"), NOW);
            let old = set.reask(&auth(1, 1), &buy("x"), at(NOW)).unwrap();
            let (later, new) = reopened(&set);
            new.finish(End::Unresolved(None), at(later));
            let _held = set.reask(&auth(1, 1), &buy("x"), at(later)).unwrap();
            if finish {
                old.finish(paid(), at(later));
            } else {
                drop(old);
            }
            assert_eq!(
                set.earlier(&auth(1, 1), &buy("x"), at(later)),
                Some(Standing::Unresolved(None)),
                "finish: {finish}"
            );
            assert!(
                set.reask(&auth(1, 1), &buy("x"), at(later + 5)).is_none(),
                "the new ask is still held, finish: {finish}"
            );
            consistent(&set);
        }
    }

    /// Regression caught: a ticket, payment or nonce reaching a log through `Debug`.
    #[test]
    fn debug_shows_nothing() {
        fn crosses_tasks<T: Send + 'static>() {}
        crosses_tasks::<Claim>();
        crosses_tasks::<Settling>();
        crosses_tasks::<Reask>();

        assert_eq!(format!("{:?}", buy("x")), "Purchase { .. }");
        assert_eq!(format!("{:?}", Secret::of("ticket")), "Secret { .. }");
        assert_eq!(format!("{:?}", kept_payment()), "Kept { .. }");
        let set = Arc::new(ReplaySet::default());
        let claim = claimed(&set, auth(1, 1), NOW + 60, NOW);
        let began = begin(&claim, buy("x"), NOW);
        assert_eq!(format!("{began:?}"), "Started(Settling { .. })");
        drop(began);
        let reask = set.reask(&auth(1, 1), &buy("x"), at(NOW)).unwrap();
        assert_eq!(format!("{reask:?}"), "Reask { .. }");
    }

    /// Regression: the wrong bytes, or the nonce, logged as the payer.
    #[test]
    fn payer_address_is_the_from() {
        let auth = serde_json::json!({
            "from": "0x00112233445566778899AAbbCCddEEff00112233",
            "nonce": format!("0x{}", "9f".repeat(32)),
            "validBefore": "1",
        });
        let (key, _) = key_of(&auth).unwrap();
        assert_eq!(
            key.payer_address(),
            "0x00112233445566778899aabbccddeeff00112233"
        );
    }
}
