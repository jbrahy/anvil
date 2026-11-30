//! A bounded, in-memory record of the payment authorizations in use, so one signed
//! authorization is verified and settled at most once at a time, and never served again
//! after it may have been charged.
//!
//! An entry is keyed by the payer address and the EIP-3009 nonce (as bytes, so hex case does
//! not matter) and lives until the authorization's `validBefore`, after which the chain
//! refuses it anyway. The holder of a [`Claim`] decides when its entry goes: released when
//! nothing was charged (so an honest retry of the same signature works), kept when it was or
//! may have been. When the record is full, even after dropping expired entries, new payments
//! are refused: the check is never skipped. Nothing here prints a key.

use crate::local::LocalReject;
use crate::types::PaymentPayload;
use serde_json::Value;
use std::collections::{BTreeSet, HashMap};
use std::fmt;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};

/// Authorizations recorded at most, per process. An entry costs about 100 bytes, so a full
/// record is a few MiB. Only payments the facilitator verified stay past their request (and
/// only those that were, or may have been, charged), so filling it takes that many paid
/// requests within one authorization window.
pub const MAX_REPLAY_ENTRIES: usize = 65_536;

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

#[derive(Default)]
struct Entries {
    /// Each key's expiry (its `validBefore`) and the id of the claim that recorded it.
    expiry: HashMap<ReplayKey, (u64, u64)>,
    /// The same entries, oldest expiry first.
    order: BTreeSet<(u64, ReplayKey)>,
    /// The next claim's id.
    next_id: u64,
}

impl Entries {
    /// Drops every entry whose `validBefore` is at or before `now`.
    fn prune(&mut self, now: u64) {
        while let Some(&(at, key)) = self.order.first() {
            if at > now {
                break;
            }
            self.order.pop_first();
            self.expiry.remove(&key);
        }
    }
}

/// The record. Share it with `Arc`; every config snapshot uses the same one.
pub struct ReplaySet {
    entries: Mutex<Entries>,
    capacity: usize,
}

impl fmt::Debug for ReplaySet {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ReplaySet { .. }")
    }
}

impl Default for ReplaySet {
    fn default() -> Self {
        ReplaySet::new(MAX_REPLAY_ENTRIES)
    }
}

impl ReplaySet {
    /// A record of at most `capacity` entries.
    pub fn new(capacity: usize) -> ReplaySet {
        ReplaySet {
            entries: Mutex::default(),
            capacity,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Entries> {
        // A panic while held cannot leave the two maps out of step (each change is
        // complete before the next statement), so a poisoned lock is still usable.
        self.entries.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Records `key` until `valid_before`. Call before verify: of two requests with the same
    /// authorization, only the first gets a claim. Expired entries are dropped first.
    pub fn claim(
        self: &Arc<Self>,
        key: ReplayKey,
        valid_before: u64,
        now: SystemTime,
    ) -> Result<Claim, ReplayRefusal> {
        let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut entries = self.lock();
        entries.prune(now);
        if entries.expiry.contains_key(&key) {
            return Err(ReplayRefusal::InUse);
        }
        if entries.expiry.len() >= self.capacity {
            return Err(ReplayRefusal::Full);
        }
        let id = entries.next_id;
        entries.next_id += 1;
        entries.expiry.insert(key, (valid_before, id));
        entries.order.insert((valid_before, key));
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
        self.lock().expiry.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Removes `key` if claim `id` recorded it (not if it expired and another claim took
    /// the key since).
    fn remove(&self, key: &ReplayKey, id: u64) {
        let mut entries = self.lock();
        if let Some(&(at, owner)) = entries.expiry.get(key)
            && owner == id
        {
            entries.expiry.remove(key);
            entries.order.remove(&(at, *key));
        }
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
        let _ = self
            .state
            .compare_exchange(ARMED, KEPT, Ordering::SeqCst, Ordering::SeqCst);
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
        let set = Arc::new(ReplaySet::new(8));
        let c = set.claim(key(1), NOW + 60, at(NOW)).unwrap();
        assert_eq!(
            set.claim(key(1), NOW + 60, at(NOW)).err(),
            Some(ReplayRefusal::InUse)
        );
        assert!(set.claim(key(2), NOW + 60, at(NOW)).is_ok());
        c.release();
        assert_eq!(set.len(), 0, "key 2's claim was dropped, key 1 released");
        let c = set.claim(key(1), NOW + 60, at(NOW)).unwrap();
        c.keep();
        drop(c);
        assert_eq!(
            set.claim(key(1), NOW + 60, at(NOW)).err(),
            Some(ReplayRefusal::InUse),
            "a kept entry outlives its claim"
        );
        // An armed claim dropped (the request ended before settle) is removed.
        drop(set.claim(key(3), NOW + 60, at(NOW)).unwrap());
        assert_eq!(set.len(), 1);
    }

    /// Regression caught: keep then release (a settle that answered "failed") leaving the
    /// entry, or release then drop removing it twice.
    #[test]
    fn release_after_keep_removes() {
        let set = Arc::new(ReplaySet::new(8));
        let c = set.claim(key(1), NOW + 60, at(NOW)).unwrap();
        c.keep();
        c.release();
        c.release();
        drop(c);
        assert!(set.is_empty());
        assert!(set.claim(key(1), NOW + 60, at(NOW)).is_ok());
    }

    /// Regression caught: the record growing past its bound, or skipping the check when
    /// full (fail open). At capacity a new key is refused, a known key still reads as in
    /// use, and room comes back once an entry expires or is released.
    #[test]
    fn full_record_refuses_new_payments() {
        let set = Arc::new(ReplaySet::new(3));
        let mut held = Vec::new();
        for (n, expiry) in [(1, NOW + 10), (2, NOW + 60), (3, NOW + 60)] {
            let c = set.claim(key(n), expiry, at(NOW)).unwrap();
            c.keep();
            held.push(c);
        }
        assert_eq!(set.len(), 3);
        assert_eq!(
            set.claim(key(4), NOW + 60, at(NOW)).err(),
            Some(ReplayRefusal::Full)
        );
        assert_eq!(
            set.claim(key(2), NOW + 60, at(NOW)).err(),
            Some(ReplayRefusal::InUse)
        );
        assert_eq!(set.len(), 3);
        // Key 1 expires at NOW + 10: the next claim prunes it and fits.
        let c = set.claim(key(4), NOW + 60, at(NOW + 10)).unwrap();
        assert_eq!(set.len(), 3);
        assert_eq!(
            set.claim(key(5), NOW + 60, at(NOW + 10)).err(),
            Some(ReplayRefusal::Full)
        );
        c.release();
        assert!(set.claim(key(5), NOW + 60, at(NOW + 10)).is_ok());
    }

    /// Regression caught: an entry living past its `validBefore` (the record fills with
    /// dead authorizations) or dropped before it (a replay inside the window succeeds); or
    /// a slow request whose entry expired removing the entry a later claim made for the key.
    #[test]
    fn entries_expire_at_valid_before() {
        let set = Arc::new(ReplaySet::new(8));
        set.claim(key(1), NOW + 30, at(NOW)).unwrap().keep();
        assert_eq!(
            set.claim(key(1), NOW + 30, at(NOW + 29)).err(),
            Some(ReplayRefusal::InUse)
        );
        let late = set.claim(key(1), NOW + 90, at(NOW + 30)).unwrap();
        assert_eq!(set.len(), 1);

        let old = set.claim(key(2), NOW + 5, at(NOW)).unwrap();
        let new = set.claim(key(2), NOW + 90, at(NOW + 5)).unwrap();
        drop(old);
        assert_eq!(
            set.len(),
            2,
            "the expired claim removed its successor's entry"
        );
        assert_eq!(
            set.claim(key(2), NOW + 90, at(NOW + 6)).err(),
            Some(ReplayRefusal::InUse)
        );
        new.release();
        late.release();
        assert!(set.is_empty());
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
