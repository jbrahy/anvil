//! The current window: atomics only, written on the request path.
//!
//! A window records its samples in a histogram (with a separate count, so the
//! close check does not walk the buckets), its overload signals, the requests
//! refused for the limit and its peak in-flight. It knows its start and its
//! minimum age; the rule sets the minimum age when a window closes.
//!
//! The first window starts at the first admit or finish, so the clock may
//! start anywhere (process time or epoch time).

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

use crate::histogram::Histogram;
use crate::tuning;

/// `start_ms` before the first admit or finish.
const NOT_STARTED: u64 = u64::MAX;

/// What a closed or dropped window held.
pub(crate) struct Closed {
    pub p50_us: Option<u64>,
    pub overloads: u64,
    pub refused: u64,
    pub peak: usize,
}

pub(crate) struct Window {
    hist: Histogram,
    samples: AtomicUsize,
    overloads: AtomicU64,
    refused: AtomicU64,
    peak: AtomicUsize,
    start_ms: AtomicU64,
    min_age_ms: AtomicU64,
}

/// `max(100 ms, 2 x p50)`, at most 10 s.
pub(crate) fn min_age_for(p50_us: u64) -> u64 {
    // Constant bounds, so `clamp` cannot panic.
    (p50_us.saturating_mul(tuning::WINDOW_MIN_AGE_P50_FACTOR) / 1_000).clamp(
        tuning::WINDOW_MIN_AGE_FLOOR_MS,
        tuning::WINDOW_MIN_AGE_MAX_MS,
    )
}

impl Window {
    pub fn new() -> Window {
        Window {
            hist: Histogram::new(),
            samples: AtomicUsize::new(0),
            overloads: AtomicU64::new(0),
            refused: AtomicU64::new(0),
            peak: AtomicUsize::new(0),
            start_ms: AtomicU64::new(NOT_STARTED),
            min_age_ms: AtomicU64::new(tuning::WINDOW_MIN_AGE_FLOOR_MS),
        }
    }

    pub fn record_sample(&self, micros: u64) {
        self.hist.record(micros.max(1));
        self.samples.fetch_add(1, Ordering::Relaxed);
    }

    pub fn record_overload(&self) {
        self.overloads.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_refused(&self) {
        self.refused.fetch_add(1, Ordering::Relaxed);
    }

    pub fn note_in_flight(&self, in_flight: usize) {
        // A load first: most admissions do not raise the peak.
        if in_flight > self.peak.load(Ordering::Relaxed) {
            self.peak.fetch_max(in_flight, Ordering::Relaxed);
        }
    }

    /// Start the first window at `now_ms`; a no-op (one load) once started.
    pub fn start_if_unset(&self, now_ms: u64) {
        if self.start_ms.load(Ordering::Relaxed) == NOT_STARTED {
            let _ = self.start_ms.compare_exchange(
                NOT_STARTED,
                now_ms,
                Ordering::AcqRel,
                Ordering::Relaxed,
            );
        }
    }

    fn age(&self, now_ms: u64) -> u64 {
        match self.start_ms.load(Ordering::Acquire) {
            NOT_STARTED => 0,
            start => now_ms.saturating_sub(start),
        }
    }

    /// Old enough, and with 50 samples or an overload signal.
    pub fn ready(&self, now_ms: u64) -> bool {
        self.age(now_ms) >= self.min_age_ms.load(Ordering::Relaxed)
            && (self.samples.load(Ordering::Relaxed) >= tuning::WINDOW_MIN_SAMPLES
                || self.overloads.load(Ordering::Relaxed) > 0)
    }

    /// Reached `max(1 s, 2 x minimum age)`.
    pub fn expired(&self, now_ms: u64) -> bool {
        let min_age = self.min_age_ms.load(Ordering::Relaxed);
        let drop_at = tuning::WINDOW_DROP_FLOOR_MS
            .max(min_age.saturating_mul(tuning::WINDOW_DROP_AGE_FACTOR));
        self.age(now_ms) >= drop_at
    }

    /// Take what the window holds and start the next one at `now_ms`. Requests
    /// still in flight count towards the next window's peak.
    pub fn take(&self, now_ms: u64, in_flight: usize) -> Closed {
        let closed = Closed {
            p50_us: self.hist.p50(),
            overloads: self.overloads.swap(0, Ordering::Relaxed),
            refused: self.refused.swap(0, Ordering::Relaxed),
            peak: self.peak.swap(in_flight, Ordering::Relaxed),
        };
        self.hist.clear();
        self.samples.store(0, Ordering::Relaxed);
        self.start_ms.store(now_ms, Ordering::Release);
        closed
    }

    pub fn set_min_age_ms(&self, ms: u64) {
        self.min_age_ms.store(ms, Ordering::Relaxed);
    }
}
