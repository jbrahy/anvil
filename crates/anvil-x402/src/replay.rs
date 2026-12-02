//! A bounded, in-memory record of the payment authorizations in use, so one signed
//! authorization is verified and settled at most once at a time, and never served again
//! after it may have been charged.
//!
//! An entry is keyed by the payer address and the EIP-3009 nonce (as bytes, so hex case does
//! not matter) and lives until the authorization's `validBefore` plus `CLOCK_SKEW_SECONDS`
//! (the chain refuses it after `validBefore` anyway; the skew covers a wall clock stepped
//! forward). The holder of a [`Claim`] decides when its entry goes: released when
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

use crate::local::{CLOCK_SKEW_SECONDS, LocalReject};
use crate::types::PaymentPayload;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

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
/// payments until requests finish, as the facilitator cap does. It costs at most about
/// 2 MiB.
pub const MAX_IN_FLIGHT_CLAIMS: usize = 8192;

/// One authorization: the payer address and the EIP-3009 nonce. `Debug` shows neither.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct ReplayKey {
    payer: [u8; 20],
    nonce: [u8; 32],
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
    let auth = payment
        .payload
        .get("authorization")
        .and_then(Value::as_object)
        .ok_or(LocalReject::MalformedAuthorization)?;
    let field = |k: &str| auth.get(k).and_then(Value::as_str);
    let payer = field("from").and_then(hex_bytes::<20>);
    let nonce = field("nonce").and_then(hex_bytes::<32>);
    let valid_before = field("validBefore").and_then(|v| v.parse::<u64>().ok());
    match (payer, nonce, valid_before) {
        (Some(payer), Some(nonce), Some(vb)) => Ok((ReplayKey { payer, nonce }, vb)),
        _ => Err(LocalReject::MalformedAuthorization),
    }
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

struct Entry {
    /// When the entry may go: the authorization's `validBefore` plus `CLOCK_SKEW_SECONDS`.
    expiry: u64,
    /// The claim that recorded it.
    id: u64,
    /// Kept (charged or possibly charged), else in flight.
    kept: bool,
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
}

impl Entries {
    /// Takes `key`'s entry out of the map and the counts (the caller fixes `order`).
    fn take(&mut self, key: &ReplayKey) -> Option<Entry> {
        let entry = self.map.remove(key)?;
        if entry.kept {
            self.kept -= 1;
        } else {
            self.in_flight -= 1;
        }
        Some(entry)
    }

    /// Drops every entry whose expiry (`validBefore` plus the skew) is at or before `now`.
    fn prune(&mut self, now: u64) {
        while let Some(&(at, key)) = self.order.first() {
            if at > now {
                break;
            }
            self.order.pop_first();
            self.take(&key);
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
        // A panic while held cannot leave the two maps out of step (each change is
        // complete before the next statement), so a poisoned lock is still usable.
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
        let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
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
                id,
                kept: false,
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

    /// Moves `key` from in flight to kept if claim `id` recorded it (not if it expired
    /// meanwhile). Never refused: a payment that may be charged always has room.
    fn mark_kept(&self, key: &ReplayKey, id: u64) {
        let mut entries = self.lock();
        let Some(entry) = entries.map.get_mut(key) else {
            return;
        };
        if entry.id != id || entry.kept {
            return;
        }
        entry.kept = true;
        entries.in_flight -= 1;
        entries.kept += 1;
    }
}

const ARMED: u8 = 0;
const KEPT: u8 = 1;
const RELEASED: u8 = 2;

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
    /// Keeps the entry until it expires, whatever happens to the claim. Call right before
    /// settle: from then on the authorization may be charged, even if the call is cut short.
    pub fn keep(&self) {
        if self
            .state
            .compare_exchange(ARMED, KEPT, Ordering::SeqCst, Ordering::SeqCst)
            .is_ok()
        {
            self.set.mark_kept(&self.key, self.id);
        }
    }

    /// Removes the entry now: nothing was charged, so the same authorization may be retried.
    pub fn release(&self) {
        if self.state.swap(RELEASED, Ordering::SeqCst) != RELEASED {
            self.set.remove(&self.key, self.id);
        }
    }
}

impl Drop for Claim {
    fn drop(&mut self) {
        if *self.state.get_mut() == ARMED {
            self.set.remove(&self.key, self.id);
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
        c.keep();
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

    /// Regression caught: keep then release (a settle that answered "failed") leaving the
    /// entry, or release then drop removing it twice.
    #[test]
    fn release_after_keep_removes() {
        let set = Arc::new(ReplaySet::default());
        let c = set.claim(key(1), NOW + 60, at(NOW), 8).unwrap();
        c.keep();
        c.release();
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
            c.keep();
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
        c.keep();
        assert_eq!(set.len(), 3);
        assert_eq!(
            set.claim(key(5), NOW + 60, later, 3).err(),
            Some(ReplayRefusal::Full)
        );
        c.release();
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
        for c in &held {
            c.keep();
        }
        assert_eq!((set.in_flight(), set.kept(), set.len()), (0, 3, 3));
        assert_eq!(
            set.claim(key(4), NOW + 60, at(NOW), capacity).err(),
            Some(ReplayRefusal::Full),
            "kept capacity"
        );
        held[0].release();
        assert_eq!(
            set.claim(key(4), NOW + 60, at(NOW), capacity).err(),
            Some(ReplayRefusal::Full),
            "still two kept"
        );
        held[1].release();
        let c = set.claim(key(4), NOW + 60, at(NOW), capacity).unwrap();
        assert_eq!((set.in_flight(), set.kept()), (1, 1));
        drop(c);
        assert_eq!((set.in_flight(), set.kept()), (0, 1));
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
        set.claim(key(1), NOW + 30, at(NOW), 8).unwrap().keep();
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
        set.claim(key(1), vb, at(NOW), 8).unwrap().keep();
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
}
