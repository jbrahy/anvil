//! Admission, tickets and counters for one upstream.
//!
//! The request path touches atomics only. In-flight is taken with a CAS loop
//! against the live limit, so admission is lock-free. The window rule (a later
//! task) adds its own state behind a `try_lock` and publishes the limit it
//! computes through `rule_limit`; nothing here changes shape when it does.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};

use crate::tuning;

/// Connection cap when neither a ceiling nor the adaptive rule sets one.
const DEFAULT_CONNECTION_CAP: usize = 1024;
/// The adaptive connection cap is at least this many times the live limit.
const CAP_LIMIT_FACTOR: usize = 4;
/// A client's default share is one part in this many of the limit (or cap).
const CLIENT_SHARE_DIVISOR: usize = 8;
/// Refusal summaries are at most this far apart.
const REFUSAL_REPORT_INTERVAL_MS: u64 = 1_000;

/// 0 means unset, so a set ceiling of 0 is stored as 1 (at least one request).
fn encode_ceiling(ceiling: Option<usize>) -> usize {
    ceiling.map_or(0, |c| c.max(1))
}

/// Per-upstream settings that can change on reload.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Settings {
    /// Whether the live limit is in force.
    pub adaptive: bool,
    /// `max_connections`: a ceiling on the live limit and the connection cap.
    pub ceiling: Option<usize>,
}

/// An admission was refused: the live limit is full.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Overload;

/// How a request ended, as far as the limiter is concerned.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    /// The response head arrived; `ready_ms` is when the request was ready on
    /// an upstream connection.
    Answered { ready_ms: u64 },
    /// The upstream signalled overload (503, 429) or anvil timed it out.
    Overload,
    /// Anything that gives neither a sample nor a signal.
    Neither,
}

/// A snapshot for the status output.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LimiterReport {
    pub limit: usize,
    pub in_flight: usize,
    pub connection_cap: usize,
    pub ceiling: Option<usize>,
    pub client_share: usize,
    pub baseline_us: Option<u64>,
    pub last_p50_us: Option<u64>,
    pub state: &'static str,
    pub refused_overload: u64,
    pub overload_signals: u64,
    pub probes: u64,
}

/// The limiter for one upstream.
pub struct Limiter {
    adaptive: AtomicBool,
    /// 0 means unset.
    ceiling: AtomicUsize,
    /// The limit the rule asks for, before the ceiling is applied.
    rule_limit: AtomicUsize,
    /// The live limit: `rule_limit` bounded by the ceiling.
    limit: AtomicUsize,
    in_flight: AtomicUsize,
    /// Bumped by `note_dial`; a ticket that sees a different value gives no sample.
    dial_epoch: AtomicU64,
    refused_total: AtomicU64,
    refused_pending: AtomicU64,
    /// Time of the last refusal report plus one; 0 means none yet.
    last_report_plus_one: AtomicU64,
}

impl Limiter {
    pub fn new(settings: Settings) -> Limiter {
        let l = Limiter {
            adaptive: AtomicBool::new(settings.adaptive),
            ceiling: AtomicUsize::new(encode_ceiling(settings.ceiling)),
            rule_limit: AtomicUsize::new(tuning::START_LIMIT),
            limit: AtomicUsize::new(tuning::START_LIMIT),
            in_flight: AtomicUsize::new(0),
            dial_epoch: AtomicU64::new(0),
            refused_total: AtomicU64::new(0),
            refused_pending: AtomicU64::new(0),
            last_report_plus_one: AtomicU64::new(0),
        };
        l.recompute_limit();
        l
    }

    /// Apply new settings from a reload. State is kept; the new limit holds
    /// for the next request.
    pub fn configure(&self, settings: Settings) {
        self.adaptive.store(settings.adaptive, Ordering::Relaxed);
        self.ceiling
            .store(encode_ceiling(settings.ceiling), Ordering::Relaxed);
        self.recompute_limit();
    }

    fn ceiling(&self) -> Option<usize> {
        match self.ceiling.load(Ordering::Relaxed) {
            0 => None,
            c => Some(c),
        }
    }

    /// `rule_limit` clamped to `[min(FLOOR, ceiling), ceiling]`. Written with
    /// min and max, not `clamp`, so a ceiling below the floor cannot panic.
    fn recompute_limit(&self) {
        let rule = self.rule_limit.load(Ordering::Relaxed);
        let live = match self.ceiling() {
            Some(c) => rule.max(tuning::FLOOR.min(c)).min(c),
            None => rule.max(tuning::FLOOR),
        };
        self.limit.store(live, Ordering::Relaxed);
    }

    /// Admit one request or refuse it. With `adaptive` off it never refuses.
    pub fn admit(self: &Arc<Self>, _now_ms: u64) -> Result<Ticket, Overload> {
        if self.adaptive.load(Ordering::Relaxed) {
            let limit = self.limit.load(Ordering::Relaxed);
            let mut cur = self.in_flight.load(Ordering::Relaxed);
            loop {
                if cur >= limit {
                    self.refused_total.fetch_add(1, Ordering::Relaxed);
                    self.refused_pending.fetch_add(1, Ordering::Relaxed);
                    return Err(Overload);
                }
                match self.in_flight.compare_exchange_weak(
                    cur,
                    cur + 1,
                    Ordering::AcqRel,
                    Ordering::Relaxed,
                ) {
                    Ok(_) => break,
                    Err(seen) => cur = seen,
                }
            }
        } else {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
        }
        Ok(Ticket {
            limiter: Arc::clone(self),
            epoch: self.dial_epoch.load(Ordering::Acquire),
            outcome: Outcome::Neither,
            now_ms: 0,
        })
    }

    /// Called by the connector at the start and at the end of every dial.
    pub fn note_dial(&self) {
        self.dial_epoch.fetch_add(1, Ordering::AcqRel);
    }

    /// The live limit; with `adaptive` off, the connection cap.
    pub fn limit(&self) -> usize {
        if self.adaptive.load(Ordering::Relaxed) {
            self.limit.load(Ordering::Relaxed)
        } else {
            self.connection_cap()
        }
    }

    /// `ceiling` if set, else `max(1024, 4 x limit)` when adaptive, else 1024.
    pub fn connection_cap(&self) -> usize {
        match self.ceiling() {
            Some(c) => c,
            None if self.adaptive.load(Ordering::Relaxed) => DEFAULT_CONNECTION_CAP
                .max(CAP_LIMIT_FACTOR.saturating_mul(self.limit.load(Ordering::Relaxed))),
            None => DEFAULT_CONNECTION_CAP,
        }
    }

    /// The per-client share when `max_requests_per_client` is unset.
    pub fn default_client_share(&self) -> usize {
        let base = if self.adaptive.load(Ordering::Relaxed) {
            self.limit.load(Ordering::Relaxed)
        } else {
            self.connection_cap()
        };
        (base / CLIENT_SHARE_DIVISOR).max(1)
    }

    pub fn in_flight(&self) -> usize {
        self.in_flight.load(Ordering::Acquire)
    }

    /// Refusals since the last report, at most once a second; `None` when
    /// there is nothing to say or it is too soon.
    pub fn take_refused_report(&self, now_ms: u64) -> Option<u64> {
        if self.refused_pending.load(Ordering::Relaxed) == 0 {
            return None;
        }
        let last = self.last_report_plus_one.load(Ordering::Acquire);
        if last != 0 && now_ms < (last - 1).saturating_add(REFUSAL_REPORT_INTERVAL_MS) {
            return None;
        }
        // One caller wins the right to report this interval.
        self.last_report_plus_one
            .compare_exchange(
                last,
                now_ms.saturating_add(1),
                Ordering::AcqRel,
                Ordering::Relaxed,
            )
            .ok()?;
        match self.refused_pending.swap(0, Ordering::AcqRel) {
            0 => None,
            n => Some(n),
        }
    }

    pub fn report(&self) -> LimiterReport {
        LimiterReport {
            limit: self.limit(),
            in_flight: self.in_flight(),
            connection_cap: self.connection_cap(),
            ceiling: self.ceiling(),
            client_share: self.default_client_share(),
            baseline_us: None,
            last_p50_us: None,
            state: "warmup",
            refused_overload: self.refused_total.load(Ordering::Relaxed),
            overload_signals: 0,
            probes: 0,
        }
    }
}

/// One admitted request. Dropping it without `finish` is `Outcome::Neither`.
pub struct Ticket {
    limiter: Arc<Limiter>,
    /// The dial epoch seen at admission.
    epoch: u64,
    outcome: Outcome,
    now_ms: u64,
}

impl Ticket {
    /// End the request. The window rule (a later task) records from here.
    pub fn finish(mut self, now_ms: u64, outcome: Outcome) {
        self.now_ms = now_ms;
        self.outcome = outcome;
        // A sample only counts if no dial happened since admission.
        let _clean = self.epoch == self.limiter.dial_epoch.load(Ordering::Acquire);
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.limiter.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}
