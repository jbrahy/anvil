//! The rule on each closed window, and on a dropped one. Runs under the
//! limiter's `try_lock`, once per window; nothing here is on the request path.
//!
//! Limits are computed in `f64` from the tuning constants and truncated, so a
//! cut always lowers the limit by at least one. Computed bounds use `max` then
//! `min`, never `clamp`, so a bound below another cannot panic.

use std::collections::VecDeque;

use crate::tuning;
use crate::window::Closed;

/// What `report().state` shows.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Phase {
    Warmup = 0,
    SlowStart = 1,
    Steady = 2,
}

impl Phase {
    pub fn name(code: u8) -> &'static str {
        match code {
            0 => "warmup",
            1 => "slow_start",
            _ => "steady",
        }
    }
}

/// Closed-window state, behind the limiter's mutex.
pub(crate) struct State {
    /// The first window after a start only sizes the next one.
    warmup: bool,
    /// Until the first cut, growth is at least doubling.
    slow_start: bool,
    /// Baseline candidates: (closed at, p50 in us), oldest first.
    candidates: VecDeque<(u64, u64)>,
    /// The last closed window's p50; sizes the next window.
    prev_p50_us: Option<u64>,
    /// Cut windows in a row (the probe reads it).
    cut_streak: usize,
    /// Highest window peak in-flight seen. An interim for the cap's
    /// "peak in-flight of the last 60 s", which needs a per-window history.
    peak_max: usize,
}

/// Truncate a computed limit to a count. `as` saturates, and a NaN (not
/// reachable: every divisor is at least 1) would give 0, which the floor lifts.
fn to_count(x: f64) -> usize {
    // A product that should be whole (100 x 0.9) may land a hair under it.
    (x + 1e-6) as usize
}

impl State {
    pub fn new() -> State {
        State {
            warmup: true,
            slow_start: true,
            candidates: VecDeque::new(),
            prev_p50_us: None,
            cut_streak: 0,
            peak_max: 0,
        }
    }

    pub fn phase(&self) -> Phase {
        if self.warmup {
            Phase::Warmup
        } else if self.slow_start {
            Phase::SlowStart
        } else {
            Phase::Steady
        }
    }

    pub fn last_p50_us(&self) -> Option<u64> {
        self.prev_p50_us
    }

    /// Median of the candidates, `None` with none.
    pub fn baseline_us(&self) -> Option<u64> {
        let mut v: Vec<u64> = self.candidates.iter().map(|&(_, p)| p).collect();
        if v.is_empty() {
            return None;
        }
        v.sort_unstable();
        let hi = v[v.len() / 2];
        if v.len() % 2 == 1 {
            Some(hi)
        } else {
            let lo = v[v.len() / 2 - 1];
            Some(lo + (hi - lo) / 2)
        }
    }

    /// The limit a closed window asks for, or `None` to hold. `limit` is the
    /// live limit (already bounded by the ceiling).
    pub fn on_close(&mut self, now_ms: u64, limit: usize, w: &Closed) -> Option<usize> {
        self.peak_max = self.peak_max.max(w.peak);
        while let Some(&(t, _)) = self.candidates.front() {
            if now_ms.saturating_sub(t) > tuning::BASELINE_AGE_MS {
                self.candidates.pop_front();
            } else {
                break;
            }
        }
        // A window closed on a signal alone has no p50; keep the last one.
        if w.p50_us.is_some() {
            self.prev_p50_us = w.p50_us;
        }
        if self.warmup {
            self.warmup = false;
            return None;
        }
        // An overload signal cuts even when the peak was low: it is explicit,
        // and a window can close on one signal with no samples at all.
        if w.overloads > 0 {
            self.slow_start = false;
            self.cut_streak = self.cut_streak.saturating_add(1);
            return Some(self.bound(to_count(limit as f64 * tuning::OVERLOAD_CUT)));
        }
        let p50 = w.p50_us?.max(1);
        if (w.peak as f64) < limit as f64 * tuning::CLEAN_PEAK_FRACTION {
            self.candidates.push_back((now_ms, p50));
            self.cut_streak = 0;
            return None;
        }
        let baseline = match self.baseline_us() {
            Some(b) => b,
            None => {
                // No candidate: this window's p50 is a provisional one.
                self.candidates.push_back((now_ms, p50));
                p50
            }
        };
        // Constant bounds, so `clamp` cannot panic; p50 is at least 1.
        let g = (tuning::TOLERANCE * baseline.max(1) as f64 / p50 as f64)
            .clamp(tuning::G_MIN, tuning::G_MAX);
        let (next, cut) = self.step(limit, g);
        self.cut_streak = if cut {
            self.cut_streak.saturating_add(1)
        } else {
            0
        };
        Some(next)
    }

    /// A window dropped for age: with refusals for the limit it grows as a
    /// loaded window within tolerance would; otherwise nothing changes.
    pub fn on_drop(&mut self, limit: usize, w: &Closed) -> Option<usize> {
        self.peak_max = self.peak_max.max(w.peak);
        if w.refused == 0 {
            return None;
        }
        Some(self.step(limit, tuning::G_MAX).0)
    }

    /// `new = limit x g + sqrt(limit)`: a smoothed cut below `limit`, growth
    /// (at least doubling in slow start) otherwise. Returns the bounded limit
    /// and whether it was a cut.
    fn step(&mut self, limit: usize, g: f64) -> (usize, bool) {
        let l = limit as f64;
        let new = l * g + l.sqrt();
        if new < l {
            self.slow_start = false;
            let smoothed = tuning::CUT_KEEP * l + tuning::CUT_NEW * new;
            (self.bound(to_count(smoothed)), true)
        } else {
            let grown = if self.slow_start {
                new.max(tuning::SLOW_START_FACTOR * l)
            } else {
                new
            };
            (self.bound(to_count(grown)), false)
        }
    }

    /// `[FLOOR, cap]`, cap = `max(64, 2 x peak)`. The cap is at least 64, so
    /// the bounds never cross; the ceiling is applied by the limiter.
    fn bound(&self, x: usize) -> usize {
        let cap = tuning::CAP_MIN.max(tuning::CAP_PEAK_FACTOR.saturating_mul(self.peak_max));
        x.max(tuning::FLOOR).min(cap)
    }
}
