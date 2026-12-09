//! Admission, tickets and counters for one upstream.
//!
//! The request path touches atomics only. In-flight is taken with a CAS loop
//! against the live limit, so admission is lock-free. A finish records into
//! the current window; the request that finds the window ready to close (or
//! old enough to drop) runs the rule under a `try_lock`, and one that loses
//! the lock skips. The rule publishes its limit through `rule_limit`, and the
//! values `report()` shows through atomics.

use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, TryLockError};

use crate::rule::{Phase, State};
use crate::tuning;
use crate::window::{Window, min_age_for};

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
    /// The response head arrived `latency_us` microseconds after the request
    /// was ready on an upstream connection. Microseconds, so an upstream that
    /// answers in under 2 ms is measured, not rounded to 0 or 1 ms.
    Answered { latency_us: u64 },
    /// The upstream answered 503, or anvil timed it out.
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
    /// Answers that gave a latency sample, since start.
    pub samples: u64,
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
    window: Window,
    state: Mutex<State>,
    /// Published by the rule for `report()`: a `Phase`, and 0 for `None`.
    phase: AtomicU8,
    baseline_us: AtomicU64,
    last_p50_us: AtomicU64,
    overload_signals: AtomicU64,
    probes: AtomicU64,
    samples: AtomicU64,
    /// The running probe's deadline; 0 means no probe.
    probe_deadline_ms: AtomicU64,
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
            window: Window::new(),
            state: Mutex::new(State::new()),
            phase: AtomicU8::new(Phase::Warmup as u8),
            baseline_us: AtomicU64::new(0),
            last_p50_us: AtomicU64::new(0),
            overload_signals: AtomicU64::new(0),
            probes: AtomicU64::new(0),
            samples: AtomicU64::new(0),
            probe_deadline_ms: AtomicU64::new(0),
        };
        l.recompute_limit();
        l
    }

    /// Apply new settings from a reload. State is kept; the new limit holds
    /// for the next request. It takes the rule's lock (blocking: reloads are
    /// rare), so a window closing at the same time cannot store a live limit
    /// computed with the old ceiling after this one.
    pub fn configure(&self, settings: Settings) {
        // A panic in the rule must not stop a reload.
        let _state = self
            .state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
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
    pub fn admit(self: &Arc<Self>, now_ms: u64) -> Result<Ticket, Overload> {
        if self.adaptive.load(Ordering::Relaxed) {
            self.window.start_if_unset(now_ms);
            let limit = self.limit.load(Ordering::Relaxed);
            let mut cur = self.in_flight.load(Ordering::Relaxed);
            loop {
                if cur >= limit {
                    self.refused_total.fetch_add(1, Ordering::Relaxed);
                    self.refused_pending.fetch_add(1, Ordering::Relaxed);
                    self.window.note_refused();
                    // No finish may come to drop an old window: check here too.
                    self.run_window(now_ms);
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
            self.window.note_in_flight(cur + 1);
        } else {
            self.in_flight.fetch_add(1, Ordering::AcqRel);
        }
        Ok(Ticket {
            limiter: Arc::clone(self),
            epoch: self.dial_epoch.load(Ordering::Acquire),
        })
    }

    /// Close the window if it is ready, or drop it if it is too old, and end
    /// a probe past its deadline. Cheap checks first; the rule runs under
    /// `try_lock`, re-checked there, so a window closes once. A request that
    /// loses the lock skips.
    fn run_window(&self, now_ms: u64) {
        let deadline = self.probe_deadline_ms.load(Ordering::Relaxed);
        let probe_due = deadline != 0 && now_ms >= deadline;
        if !probe_due && !self.window.ready(now_ms) && !self.window.expired(now_ms) {
            return;
        }
        let mut state = match self.state.try_lock() {
            Ok(guard) => guard,
            // A panic in the rule must not freeze the limiter for good.
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            Err(TryLockError::WouldBlock) => return,
        };
        let limit = self.limit.load(Ordering::Relaxed);
        let rule_limit = self.rule_limit.load(Ordering::Relaxed);
        let mut next = if self.window.ready(now_ms) {
            let closed = self.window.take(now_ms, self.in_flight());
            let next = state.on_close(now_ms, limit, rule_limit, &closed);
            if let Some(p50) = state.last_p50_us() {
                self.window.set_min_age_ms(min_age_for(p50));
            }
            next
        } else if self.window.expired(now_ms) {
            let dropped = self.window.take(now_ms, self.in_flight());
            state.on_drop(now_ms, limit, &dropped)
        } else {
            None
        };
        // The window first: one that ends the probe learns from it.
        if let Some(n) = state.end_probe_if_due(now_ms) {
            next = Some(n);
        }
        if let Some(n) = next {
            self.rule_limit.store(n, Ordering::Relaxed);
            self.recompute_limit();
        }
        self.phase.store(state.phase() as u8, Ordering::Relaxed);
        self.baseline_us
            .store(state.baseline_us().unwrap_or(0), Ordering::Relaxed);
        self.last_p50_us
            .store(state.last_p50_us().unwrap_or(0), Ordering::Relaxed);
        self.probes.store(state.probes(), Ordering::Relaxed);
        self.probe_deadline_ms
            .store(state.probe_deadline_ms().unwrap_or(0), Ordering::Relaxed);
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
            baseline_us: nonzero(self.baseline_us.load(Ordering::Relaxed)),
            last_p50_us: nonzero(self.last_p50_us.load(Ordering::Relaxed)),
            state: Phase::name(self.phase.load(Ordering::Relaxed)),
            refused_overload: self.refused_total.load(Ordering::Relaxed),
            overload_signals: self.overload_signals.load(Ordering::Relaxed),
            probes: self.probes.load(Ordering::Relaxed),
            samples: self.samples.load(Ordering::Relaxed),
        }
    }
}

fn nonzero(v: u64) -> Option<u64> {
    (v != 0).then_some(v)
}

/// One admitted request. Dropping it without `finish` is `Outcome::Neither`.
pub struct Ticket {
    limiter: Arc<Limiter>,
    /// The dial epoch seen at admission.
    epoch: u64,
}

impl Ticket {
    /// End the request: record its sample or overload signal in the current
    /// window, then close or drop the window if it is due. A request in
    /// flight across a dial gives no sample; its overload signal still counts.
    pub fn finish(self, now_ms: u64, outcome: Outcome) {
        let l = &self.limiter;
        if !l.adaptive.load(Ordering::Relaxed) {
            return;
        }
        l.window.start_if_unset(now_ms);
        let dialed = self.epoch != l.dial_epoch.load(Ordering::Acquire);
        match outcome {
            Outcome::Answered { latency_us } if !dialed => {
                l.window.record_sample(latency_us);
                l.samples.fetch_add(1, Ordering::Relaxed);
            }
            Outcome::Overload => {
                l.window.record_overload();
                l.overload_signals.fetch_add(1, Ordering::Relaxed);
            }
            _ => {}
        }
        l.run_window(now_ms);
    }
}

impl Drop for Ticket {
    fn drop(&mut self) {
        self.limiter.in_flight.fetch_sub(1, Ordering::AcqRel);
    }
}
