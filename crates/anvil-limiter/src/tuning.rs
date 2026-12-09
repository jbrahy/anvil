// Starting points from a simulation, not production
//
// Durations are milliseconds (`u64`), ratios are `f64`, counts are `usize`.

/// Start limit, before any window has completed (spec: "The rule", start).
pub const START_LIMIT: usize = 64;
/// The live limit never goes below this (spec: floor).
pub const FLOOR: usize = 8;
/// Cap is `max(CAP_MIN, CAP_PEAK_FACTOR x peak in-flight of the last CAP_PEAK_WINDOW_MS)`.
pub const CAP_MIN: usize = 64;
/// Multiplier on the recent peak in-flight in the cap rule.
pub const CAP_PEAK_FACTOR: usize = 2;
/// How far back the peak in-flight for the cap is taken (60 s).
pub const CAP_PEAK_WINDOW_MS: u64 = 60_000;

/// A window closes once it holds this many samples (or one overload signal).
pub const WINDOW_MIN_SAMPLES: usize = 50;
/// Window minimum age is `max(WINDOW_MIN_AGE_FLOOR_MS, WINDOW_MIN_AGE_P50_FACTOR x previous p50)`.
pub const WINDOW_MIN_AGE_FLOOR_MS: u64 = 100;
/// Multiplier on the previous p50 in the window minimum age.
pub const WINDOW_MIN_AGE_P50_FACTOR: u64 = 2;
/// The window minimum age is at most this (10 s).
pub const WINDOW_MIN_AGE_MAX_MS: u64 = 10_000;
/// A window is dropped at `max(WINDOW_DROP_FLOOR_MS, WINDOW_DROP_AGE_FACTOR x minimum age)`.
pub const WINDOW_DROP_FLOOR_MS: u64 = 1_000;
/// Multiplier on the minimum age in the drop rule.
pub const WINDOW_DROP_AGE_FACTOR: u64 = 2;

/// Tolerance: queueing is judged against `TOLERANCE x baseline`.
pub const TOLERANCE: f64 = 1.5;
/// Lower clamp of the gradient `g = clamp(TOLERANCE x baseline / p50, G_MIN, G_MAX)`.
pub const G_MIN: f64 = 0.5;
/// Upper clamp of the gradient.
pub const G_MAX: f64 = 1.0;
/// Cut smoothing: `limit = CUT_KEEP x limit + CUT_NEW x new`.
pub const CUT_KEEP: f64 = 0.8;
/// Weight of the new value in the cut smoothing (`1 - CUT_KEEP`).
pub const CUT_NEW: f64 = 0.2;
/// An overload signal cuts the limit to `limit x OVERLOAD_CUT`.
pub const OVERLOAD_CUT: f64 = 0.9;
/// Slow start until the first cut: `new = max(new, SLOW_START_FACTOR x limit)`.
pub const SLOW_START_FACTOR: f64 = 2.0;

/// A clean window has peak in-flight under this fraction of the limit.
pub const CLEAN_PEAK_FRACTION: f64 = 0.5;
/// The baseline is the median of clean-window p50s from the last 30 s.
pub const BASELINE_AGE_MS: u64 = 30_000;

/// Probe after this many cut windows in a row.
pub const PROBE_AFTER_CUTS: usize = 10;
/// Probe after this many windows at the floor.
pub const PROBE_AFTER_FLOOR_WINDOWS: usize = 5;
/// Probe limit is `max(PROBE_LIMIT_MIN, limit / PROBE_LIMIT_DIVISOR)`.
pub const PROBE_LIMIT_MIN: usize = 8;
/// Divisor of the limit in the probe limit.
pub const PROBE_LIMIT_DIVISOR: usize = 2;
/// Probe deadline is `max(PROBE_DEADLINE_FLOOR_MS, PROBE_DEADLINE_P50_FACTOR x last p50)`.
pub const PROBE_DEADLINE_FLOOR_MS: u64 = 2_000;
/// Multiplier on the last p50 in the probe deadline.
pub const PROBE_DEADLINE_P50_FACTOR: u64 = 4;
