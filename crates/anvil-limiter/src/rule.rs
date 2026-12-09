//! The rule on each closed window, and on a dropped one, with the probe and
//! the recent-peak cap. Runs under the limiter's `try_lock`, once per window;
//! nothing here is on the request path.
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
    Probing = 3,
}

impl Phase {
    pub fn name(code: u8) -> &'static str {
        match code {
            0 => "warmup",
            1 => "slow_start",
            2 => "steady",
            3 => "probing",
            // Not published; a code is always one of the above.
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
    /// Closed windows in a row that were cuts or, loaded, had a p50 above
    /// tolerance (spec, "Probe": 10 cut windows in a row). At a small limit
    /// the `sqrt(limit)` growth can offset a cut, so latency above tolerance
    /// counts too: either way latency did not come back, and the baseline
    /// may be stale. Unless `confirmed`: under steady overload the p50 sits
    /// near 1.7 x baseline by construction, and a probe that just found the
    /// baseline right must not repeat every 10 windows.
    cut_streak: usize,
    /// Closed windows in a row that ran with the limit at the floor.
    floor_streak: usize,
    /// Every candidate aged out while windows kept closing. Cleared by a new
    /// candidate (a probe that learns sets one), by 30 s without a closed
    /// window and by a probe's deadline.
    aged_out: bool,
    /// The last probe re-measured a p50 within tolerance of the baseline it
    /// replaced: the baseline is not stale, so latency above tolerance alone
    /// no longer counts toward `cut_streak` (only real cuts do). Cleared by a
    /// clean window.
    confirmed: bool,
    /// When the last window closed.
    last_close_ms: Option<u64>,
    /// Peak in-flight of each closed or dropped window: (ended at, peak),
    /// oldest first, at most 60 s old.
    peaks: VecDeque<(u64, usize)>,
    probe: Option<Probe>,
    /// Probes started.
    probes: u64,
}

/// A probe in progress.
struct Probe {
    /// The limit before the probe; it returns when the probe ends.
    old: usize,
    /// `max(8, old / 2)`.
    limit: usize,
    deadline_ms: u64,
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
            floor_streak: 0,
            aged_out: false,
            confirmed: false,
            last_close_ms: None,
            peaks: VecDeque::new(),
            probe: None,
            probes: 0,
        }
    }

    pub fn phase(&self) -> Phase {
        if self.warmup {
            Phase::Warmup
        } else if self.probe.is_some() {
            Phase::Probing
        } else if self.slow_start {
            Phase::SlowStart
        } else {
            Phase::Steady
        }
    }

    pub fn last_p50_us(&self) -> Option<u64> {
        self.prev_p50_us
    }

    pub fn probes(&self) -> u64 {
        self.probes
    }

    /// The running probe's deadline.
    pub fn probe_deadline_ms(&self) -> Option<u64> {
        self.probe.as_ref().map(|p| p.deadline_ms)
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
    /// live limit (already bounded by the ceiling); `rule_limit` is the one
    /// the rule set last, before the ceiling.
    pub fn on_close(
        &mut self,
        now_ms: u64,
        limit: usize,
        rule_limit: usize,
        w: &Closed,
    ) -> Option<usize> {
        self.note_peak(now_ms, w.peak);
        let had_candidates = !self.candidates.is_empty();
        while let Some(&(t, _)) = self.candidates.front() {
            if now_ms.saturating_sub(t) > tuning::BASELINE_AGE_MS {
                self.candidates.pop_front();
            } else {
                break;
            }
        }
        // 30 s without a closed window is "no candidate ever", not aged out.
        let idle = self
            .last_close_ms
            .is_none_or(|t| now_ms.saturating_sub(t) > tuning::BASELINE_AGE_MS);
        self.last_close_ms = Some(now_ms);
        self.aged_out = !idle && (self.aged_out || (had_candidates && self.candidates.is_empty()));
        // A window closed on a signal alone has no p50; keep the last one.
        if w.p50_us.is_some() {
            self.prev_p50_us = w.p50_us;
        }
        if self.warmup {
            self.warmup = false;
            return None;
        }
        if let Some(probe) = &self.probe {
            // The first window whose peak stayed at or under the probe limit
            // ends it, and its p50 (if it has one) replaces every candidate.
            if w.peak > probe.limit {
                return None;
            }
            if let Some(p50) = w.p50_us {
                self.confirmed = self
                    .baseline_us()
                    .is_some_and(|b| p50 as f64 <= tuning::TOLERANCE * b as f64);
                self.candidates.clear();
                self.candidates.push_back((now_ms, p50.max(1)));
                self.aged_out = false;
            }
            return Some(self.end_probe());
        }
        let at_floor = limit == tuning::FLOOR && rule_limit == tuning::FLOOR;
        self.floor_streak = if at_floor {
            self.floor_streak.saturating_add(1)
        } else {
            0
        };
        if self.cut_streak >= tuning::PROBE_AFTER_CUTS
            || self.floor_streak >= tuning::PROBE_AFTER_FLOOR_WINDOWS
        {
            return Some(self.start_probe(now_ms, limit));
        }
        // Clean first: a clean window with samples holds even if it also saw
        // an overload signal (step 1 comes before step 3).
        let clean = (w.peak as f64) < limit as f64 * tuning::CLEAN_PEAK_FRACTION;
        if clean {
            self.confirmed = false;
        }
        if let (true, Some(p50)) = (clean, w.p50_us) {
            self.candidates.push_back((now_ms, p50.max(1)));
            self.aged_out = false;
            self.cut_streak = 0;
            // A hold is clamped too: the cap may have fallen since.
            let cap = self.cap();
            return (rule_limit > cap).then_some(cap);
        }
        // A window can close on one signal with no samples at all.
        if w.overloads > 0 {
            self.slow_start = false;
            self.cut_streak = self.cut_streak.saturating_add(1);
            return Some(self.bound(to_count(limit as f64 * tuning::OVERLOAD_CUT)));
        }
        let p50 = w.p50_us?.max(1);
        let baseline = match self.baseline_us() {
            Some(b) => b,
            // Candidates aged out while windows kept closing: the baseline is
            // stale, so re-measure it.
            None if self.aged_out => return Some(self.start_probe(now_ms, limit)),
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
        // g < 1 means p50 above TOLERANCE x baseline.
        self.cut_streak = if cut || (g < tuning::G_MAX && !self.confirmed) {
            self.cut_streak.saturating_add(1)
        } else {
            0
        };
        Some(next)
    }

    /// A window dropped for age: with refusals for the limit it grows by
    /// `sqrt(limit)`; otherwise nothing changes. It never doubles, and it
    /// neither ends nor resumes slow start: a dropped window learned nothing,
    /// and dials that void samples drop windows exactly when demand outruns
    /// the limit, so doubling here ran the limit away before any cut. A
    /// probe refuses by design, so during one a drop changes nothing.
    pub fn on_drop(&mut self, now_ms: u64, limit: usize, w: &Closed) -> Option<usize> {
        self.note_peak(now_ms, w.peak);
        if w.refused == 0 || self.probe.is_some() {
            return None;
        }
        let l = limit as f64;
        Some(self.bound(to_count(l + l.sqrt())))
    }

    /// End a probe that reached its deadline, without learning. Returns the
    /// limit to restore. It clears `aged_out` (the candidates stay as they
    /// are), so once they have aged out the next loaded window's p50 is a
    /// provisional candidate that ages out like the others: a probe that
    /// cannot drain in time repeats at most once per 30 s, not at every
    /// loaded window.
    pub fn end_probe_if_due(&mut self, now_ms: u64) -> Option<usize> {
        let due = self.probe.as_ref()?.deadline_ms <= now_ms;
        due.then(|| {
            self.aged_out = false;
            self.end_probe()
        })
    }

    /// Halve the limit (at least 8) until a window's peak stays under it, for
    /// at most `max(2 s, 4 x last p50)`. Returns the probe limit.
    fn start_probe(&mut self, now_ms: u64, limit: usize) -> usize {
        let probe_limit = tuning::PROBE_LIMIT_MIN.max(limit / tuning::PROBE_LIMIT_DIVISOR);
        let p50_ms = self
            .prev_p50_us
            .unwrap_or(0)
            .saturating_mul(tuning::PROBE_DEADLINE_P50_FACTOR)
            / 1_000;
        self.probe = Some(Probe {
            old: limit,
            limit: probe_limit,
            deadline_ms: now_ms.saturating_add(tuning::PROBE_DEADLINE_FLOOR_MS.max(p50_ms)),
        });
        self.probes = self.probes.saturating_add(1);
        self.cut_streak = 0;
        self.floor_streak = 0;
        probe_limit
    }

    /// Return the limit from before the probe, bounded by today's cap. The
    /// streaks start counting again.
    fn end_probe(&mut self) -> usize {
        let old = self.probe.take().map_or(tuning::START_LIMIT, |p| p.old);
        self.cut_streak = 0;
        self.floor_streak = 0;
        self.bound(old)
    }

    /// Remember a window's peak; forget those older than 60 s.
    fn note_peak(&mut self, now_ms: u64, peak: usize) {
        self.peaks.push_back((now_ms, peak));
        while let Some(&(t, _)) = self.peaks.front() {
            if now_ms.saturating_sub(t) > tuning::CAP_PEAK_WINDOW_MS {
                self.peaks.pop_front();
            } else {
                break;
            }
        }
    }

    /// `max(64, 2 x peak in-flight of the last 60 s)`.
    fn cap(&self) -> usize {
        let peak = self.peaks.iter().map(|&(_, p)| p).max().unwrap_or(0);
        tuning::CAP_MIN.max(tuning::CAP_PEAK_FACTOR.saturating_mul(peak))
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

    /// `[FLOOR, cap]`. The cap is at least 64, so the bounds never cross; the
    /// ceiling is applied by the limiter.
    fn bound(&self, x: usize) -> usize {
        x.max(tuning::FLOOR).min(self.cap())
    }
}
