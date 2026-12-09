//! The probe and the recent-peak cap, driven by a virtual millisecond clock.
//!
//! Observed through `report()` and `limit()` only. A test that needs a window
//! to close drives exactly the answers that close it, so no answer spills
//! into the next window.

use std::collections::VecDeque;
use std::sync::Arc;

use anvil_limiter::{Limiter, Outcome, Settings, Ticket};

fn adaptive() -> Arc<Limiter> {
    Arc::new(Limiter::new(Settings {
        adaptive: true,
        ceiling: None,
    }))
}

/// Keep `concurrent` tickets open and finish them `answer_ms` after their
/// admission, until `answers` have finished. It admits exactly `answers`
/// tickets, so nothing is left open at the end.
fn drive(l: &Arc<Limiter>, now: &mut u64, concurrent: usize, answer_ms: u64, answers: usize) {
    let mut open: VecDeque<(Ticket, u64)> = VecDeque::new();
    let mut admitted = 0;
    let mut finished = 0;
    while finished < answers {
        while open.len() < concurrent && admitted < answers {
            match l.admit(*now) {
                Ok(t) => {
                    open.push_back((t, *now));
                    admitted += 1;
                }
                Err(_) => break,
            }
        }
        let (t, admitted_ms) = open.pop_front().expect("a ticket is open");
        *now = (*now).max(admitted_ms + answer_ms);
        t.finish(
            *now,
            Outcome::Answered {
                latency_us: (*now - admitted_ms) * 1_000,
            },
        );
        finished += 1;
    }
}

/// Drive the answers that close a window 100 ms old needing 50 samples:
/// `concurrent` answers every `answer_ms`, the closing one last.
fn close_window(l: &Arc<Limiter>, now: &mut u64, concurrent: usize, answer_ms: u64) {
    let rounds = 100u64.div_ceil(answer_ms) as usize;
    let answers = ((rounds - 1) * concurrent + 1).max(50);
    drive(l, now, concurrent, answer_ms, answers);
}

/// A window that closes on one overload signal 100 ms in, with no samples.
fn overload_window(l: &Arc<Limiter>, now: &mut u64) {
    let t = l.admit(*now).unwrap();
    *now += 100;
    t.finish(*now, Outcome::Overload);
}

/// Bucket midpoint the histogram reports for 10 ms.
const P50_10MS: u64 = 9_728;

/// Warm-up then one clean window at 10 ms: baseline 10 ms, limit 64.
fn learned_10ms(l: &Arc<Limiter>, now: &mut u64) {
    close_window(l, now, 10, 10);
    close_window(l, now, 10, 10);
    assert_eq!(l.report().baseline_us, Some(P50_10MS));
    assert_eq!(l.limit(), 64);
}

/// Ten loaded windows at 3 x the baseline: ten cuts in a row, no probe yet.
fn ten_cuts(l: &Arc<Limiter>, now: &mut u64) {
    for _ in 0..10 {
        let before = l.limit();
        close_window(l, now, before, 30);
        assert!(l.limit() < before, "a cut");
        assert_ne!(l.report().state, "probing");
    }
}

#[test]
fn ten_cut_windows_in_a_row_start_a_probe() {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    ten_cuts(&l, &mut now);
    let previous = l.limit();
    assert_eq!(previous, 28);
    assert_eq!(l.report().probes, 0);
    close_window(&l, &mut now, previous, 30);
    let r = l.report();
    assert_eq!(r.state, "probing");
    assert_eq!(r.limit, 8usize.max(previous / 2));
    assert_eq!(r.probes, 1);
    // While probing, admission uses the probe limit.
    let held: Vec<_> = (0..14).map(|_| l.admit(now).unwrap()).collect();
    assert!(l.admit(now).is_err());
    drop(held);
}

#[test]
fn five_windows_at_the_floor_start_a_probe() {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    // Overload cuts down to the floor, with a clean window every 9 cuts so
    // the cut streak never reaches 10.
    let mut cuts = 0;
    while l.limit() > 8 {
        overload_window(&l, &mut now);
        cuts += 1;
        if cuts % 9 == 0 {
            close_window(&l, &mut now, 3, 10);
        }
        assert_eq!(l.report().probes, 0);
    }
    // Clean windows at the floor: the fifth starts a probe.
    for _ in 0..4 {
        close_window(&l, &mut now, 3, 10);
        assert_eq!(l.report().state, "steady");
        assert_eq!(l.limit(), 8);
    }
    close_window(&l, &mut now, 3, 10);
    let r = l.report();
    assert_eq!(r.state, "probing");
    assert_eq!(r.probes, 1);
    assert_eq!(r.limit, 8);
}

#[test]
fn all_candidates_aged_out_starts_a_probe() {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    let last_clean = now;
    // Loaded windows (peak 32, half of 64) keep closing and hold the limit
    // at the cap, 2 x 32. The only candidate ages out 30 s after it came.
    loop {
        close_window(&l, &mut now, 32, 10);
        if now - last_clean <= 30_000 {
            assert_eq!(l.report().probes, 0, "at {now}");
            assert_eq!(l.limit(), 64);
        } else {
            break;
        }
    }
    assert!(now - last_clean < 31_000);
    let r = l.report();
    assert_eq!(r.state, "probing");
    assert_eq!(r.probes, 1);
    assert_eq!(r.limit, 32);
}

/// An aged-out probe that misses its deadline (held requests keep its
/// windows above the probe limit), then one loaded window at 10 ms. Returns
/// when that window closed.
fn miss_a_probe_deadline(l: &Arc<Limiter>, now: &mut u64) -> u64 {
    learned_10ms(l, now);
    let last_clean = *now;
    while *now - last_clean < 30_000 {
        close_window(l, now, 32, 10);
    }
    assert_eq!(l.report().probes, 0);
    // Thirty-three requests stay in flight, above the coming probe limit of
    // 32; the next loaded window finds the candidate aged out.
    let mut held: VecDeque<_> = (0..33).map(|_| l.admit(*now).unwrap()).collect();
    close_window(l, now, 31, 10);
    let start = *now;
    assert_eq!(l.report().probes, 1);
    assert_eq!(l.report().state, "probing");
    assert_eq!(l.limit(), 32);
    // The deadline ends it without learning: the old limit returns.
    held.pop_front()
        .unwrap()
        .finish(start + 2_000, Outcome::Neither);
    *now = start + 2_000;
    let r = l.report();
    assert_ne!(r.state, "probing");
    assert_eq!(r.limit, 64);
    assert_eq!(r.baseline_us, None);
    drop(held);
    close_window(l, now, 32, 10);
    *now
}

#[test]
fn a_probe_that_misses_its_deadline_does_not_probe_again_at_once() {
    let l = adaptive();
    let mut now = 0;
    miss_a_probe_deadline(&l, &mut now);
    // The loaded window's own p50 is a provisional candidate; g = 1 against
    // itself, so slow start doubles (the cap is 2 x the 64 peak).
    let r = l.report();
    assert_eq!(r.probes, 1);
    assert_eq!(r.state, "slow_start");
    assert_eq!(r.baseline_us, Some(P50_10MS));
    assert_eq!(r.limit, 128);
}

#[test]
fn a_provisional_candidate_that_ages_out_can_start_a_probe_again() {
    let l = adaptive();
    let mut now = 0;
    let provisional = miss_a_probe_deadline(&l, &mut now);
    // Loaded windows (peak 64, half of 128) hold the limit at the cap.
    loop {
        close_window(&l, &mut now, 64, 10);
        if now - provisional <= 30_000 {
            assert_eq!(l.report().probes, 1, "at {now}");
            assert_eq!(l.limit(), 128);
        } else {
            break;
        }
    }
    let r = l.report();
    assert_eq!(r.probes, 2);
    assert_eq!(r.state, "probing");
    assert_eq!(r.limit, 64);
}

#[test]
fn a_loaded_window_after_30_s_without_closed_windows_is_provisional() {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    // 31 s with no closed window: "no candidate ever", not "aged out".
    now += 31_000;
    // This finish drops the stale window (and would lose its own sample).
    l.admit(now).unwrap().finish(now, Outcome::Neither);
    close_window(&l, &mut now, 64, 20);
    let r = l.report();
    assert_eq!(r.probes, 0);
    assert_eq!(r.state, "slow_start");
    assert_eq!(r.baseline_us, Some(2 * P50_10MS));
    // g = 1 against itself: slow start doubles.
    assert_eq!(r.limit, 128);
}

#[test]
fn probe_ends_with_a_window_whose_peak_stayed_under_the_probe_limit() {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    ten_cuts(&l, &mut now);
    let old = l.limit();
    close_window(&l, &mut now, old, 30);
    assert_eq!(l.report().state, "probing");
    assert_eq!(l.limit(), 14);
    // A window at 20 ms with peak 14 (at the probe limit) ends it.
    close_window(&l, &mut now, 14, 20);
    let r = l.report();
    assert_eq!(r.state, "steady");
    assert_eq!(r.limit, old);
    // Its p50 replaces every candidate.
    assert_eq!(r.baseline_us, Some(2 * P50_10MS));
    assert_eq!(r.probes, 1);
}

#[test]
fn probe_deadline_ends_it_without_learning() {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    ten_cuts(&l, &mut now);
    let old = l.limit();
    // Twenty requests stay in flight, above the probe limit of 14.
    let mut held: VecDeque<_> = (0..20).map(|_| l.admit(now).unwrap()).collect();
    overload_window(&l, &mut now);
    let start = now;
    let r = l.report();
    assert_eq!(r.state, "probing");
    assert_eq!(r.limit, 14);
    // Deadline max(2 s, 4 x ~29 ms) = 2 s. A window closed on a signal with
    // peak 20 does not end the probe.
    now = start + 500;
    held.pop_front().unwrap().finish(now, Outcome::Overload);
    assert_eq!(l.report().state, "probing");
    held.pop_front()
        .unwrap()
        .finish(start + 1_999, Outcome::Neither);
    assert_eq!(l.report().state, "probing");
    held.pop_front()
        .unwrap()
        .finish(start + 2_000, Outcome::Neither);
    let r = l.report();
    assert_eq!(r.state, "steady");
    assert_eq!(r.limit, old);
    // Candidates unchanged.
    assert_eq!(r.baseline_us, Some(P50_10MS));
    assert_eq!(r.probes, 1);
}

/// Step the clock by `step_ms`, then answer 50 requests there, each taking
/// `latency_ms` (the clock does not need to wait for it), with at most `peak`
/// in flight. The 50th answer is the last one, and it closes the window.
fn window_at(l: &Arc<Limiter>, now: &mut u64, step_ms: u64, peak: usize, latency_ms: u64) {
    *now += step_ms;
    let mut answered = 0;
    while answered < 50 {
        let held: Vec<_> = (0..peak).map(|_| l.admit(*now).unwrap()).collect();
        // Only the last `need` give samples, so the closing one comes last.
        let need = (50 - answered).min(peak);
        for (i, t) in held.into_iter().enumerate() {
            if i < peak - need {
                t.finish(*now, Outcome::Neither);
            } else {
                t.finish(
                    *now,
                    Outcome::Answered {
                        latency_us: latency_ms * 1_000,
                    },
                );
                answered += 1;
            }
        }
    }
}

#[test]
fn probe_deadline_follows_a_slow_p50() {
    // Baseline 300 ms, then ten cuts at 3 x (inside the baseline's 30 s):
    // deadline 4 x p50, about 3.6 s.
    let l = adaptive();
    // The clock starts past one answer's latency.
    let mut now = 1_000;
    // The first window starts with the first request.
    l.admit(now).unwrap().finish(now, Outcome::Neither);
    window_at(&l, &mut now, 200, 10, 300);
    window_at(&l, &mut now, 700, 10, 300);
    let base = l.report().baseline_us.expect("a baseline");
    assert_eq!(l.limit(), 64);
    // Each window is past its minimum age (2 x p50) and short of its drop age.
    let mut step = 700;
    for _ in 0..10 {
        let before = l.limit();
        window_at(&l, &mut now, step, before, 900);
        step = 1_900;
        assert!(l.limit() < before, "a cut");
    }
    let old = l.limit();
    let mut held: VecDeque<_> = (0..old).map(|_| l.admit(now).unwrap()).collect();
    now += 1_900;
    held.pop_front().unwrap().finish(now, Outcome::Overload);
    let start = now;
    let r = l.report();
    assert_eq!(r.state, "probing");
    let deadline = 2_000u64.max(4 * r.last_p50_us.unwrap() / 1_000);
    assert!(deadline > 3_000, "deadline {deadline}");
    held.pop_front()
        .unwrap()
        .finish(start + deadline - 1, Outcome::Neither);
    assert_eq!(l.report().state, "probing");
    held.pop_front()
        .unwrap()
        .finish(start + deadline, Outcome::Neither);
    let r = l.report();
    assert_eq!(r.state, "steady");
    assert_eq!(r.limit, old);
    assert_eq!(r.baseline_us, Some(base));
}

#[test]
fn steady_clean_traffic_never_probes() {
    let l = adaptive();
    let mut now = 0;
    for _ in 0..200 {
        close_window(&l, &mut now, 10, 10);
    }
    let r = l.report();
    assert_eq!(r.probes, 0);
    assert_eq!(r.limit, 64);
    assert_eq!(r.baseline_us, Some(P50_10MS));
}

/// Slow start to 256 with a 128 peak, then `silence_ms` with nothing at all,
/// then a window closed on an overload signal. Returns the limit after it.
fn cut_after_silence(silence_ms: u64) -> usize {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    close_window(&l, &mut now, 64, 10);
    assert_eq!(l.limit(), 128);
    close_window(&l, &mut now, 128, 10);
    assert_eq!(l.limit(), 256);
    now += silence_ms;
    // This finish drops the stale window (and would lose its own signal).
    l.admit(now).unwrap().finish(now, Outcome::Neither);
    overload_window(&l, &mut now);
    l.limit()
}

#[test]
fn idle_time_does_not_inflate_the_cap() {
    // Within 60 s the 128 peak still caps at 256: 256 x 0.9 = 230.
    assert_eq!(cut_after_silence(0), 230);
    assert_eq!(cut_after_silence(59_000), 230);
    // After 60 s it is forgotten: the cap is max(64, 2 x 1) = 64.
    assert_eq!(cut_after_silence(61_000), 64);
}

#[test]
fn a_clean_window_holds_no_higher_than_the_recent_cap() {
    let l = adaptive();
    let mut now = 0;
    learned_10ms(&l, &mut now);
    close_window(&l, &mut now, 64, 10);
    close_window(&l, &mut now, 128, 10);
    assert_eq!(l.limit(), 256);
    // Light clean traffic (peak 10) for over 60 s: once the 128 peak is
    // forgotten, a clean window clamps the held limit to the cap, 64.
    let start = now;
    while now - start < 59_000 {
        close_window(&l, &mut now, 10, 10);
        assert_eq!(l.limit(), 256);
    }
    while now - start < 61_000 {
        close_window(&l, &mut now, 10, 10);
    }
    assert_eq!(l.limit(), 64);
    assert_eq!(l.report().probes, 0);
}

/// A limiter held at 16 by a ceiling, with a 10 ms baseline learned from
/// clean windows (5 in flight, under half of 16).
fn at_16_learned_10ms(now: &mut u64) -> Arc<Limiter> {
    let l = Arc::new(Limiter::new(Settings {
        adaptive: true,
        ceiling: Some(16),
    }));
    close_window(&l, now, 5, 10);
    close_window(&l, now, 5, 10);
    assert_eq!(l.report().baseline_us, Some(P50_10MS));
    assert_eq!(l.limit(), 16);
    l
}

/// A loaded window at limit 16 with p50 at 2 x the baseline: g = 0.75, so
/// `new = 16 x 0.75 + sqrt(16) = 16`, not a cut, yet latency is above
/// tolerance.
fn above_tolerance_not_a_cut(l: &Arc<Limiter>, now: &mut u64) {
    close_window(l, now, 16, 20);
    assert_eq!(l.limit(), 16);
}

#[test]
fn ten_loaded_windows_above_tolerance_at_a_small_limit_start_a_probe() {
    let mut now = 0;
    let l = at_16_learned_10ms(&mut now);
    for _ in 0..10 {
        above_tolerance_not_a_cut(&l, &mut now);
        assert_ne!(l.report().state, "probing");
    }
    close_window(&l, &mut now, 16, 20);
    let r = l.report();
    assert_eq!(r.state, "probing");
    assert_eq!(r.limit, 8);
    assert_eq!(r.probes, 1);
}

#[test]
fn a_window_within_tolerance_resets_the_streak() {
    let mut now = 0;
    let l = at_16_learned_10ms(&mut now);
    for _ in 0..9 {
        above_tolerance_not_a_cut(&l, &mut now);
    }
    // Loaded (16 in flight) at the baseline latency.
    close_window(&l, &mut now, 16, 10);
    for _ in 0..9 {
        above_tolerance_not_a_cut(&l, &mut now);
        assert_eq!(l.report().probes, 0);
    }
    close_window(&l, &mut now, 16, 20);
    assert_eq!(l.report().probes, 0);
    close_window(&l, &mut now, 16, 20);
    assert_eq!(l.report().probes, 1);
}

#[test]
fn a_clean_window_resets_the_streak() {
    let mut now = 0;
    let l = at_16_learned_10ms(&mut now);
    for _ in 0..9 {
        above_tolerance_not_a_cut(&l, &mut now);
    }
    close_window(&l, &mut now, 5, 10);
    for _ in 0..10 {
        above_tolerance_not_a_cut(&l, &mut now);
        assert_eq!(l.report().probes, 0);
    }
    close_window(&l, &mut now, 16, 20);
    assert_eq!(l.report().probes, 1);
}

/// Ten windows above tolerance, then the one that starts a probe, then a
/// window at the baseline latency under the probe limit that ends it by
/// learning a p50 within tolerance: the baseline is confirmed.
fn confirmed_by_a_probe(l: &Arc<Limiter>, now: &mut u64) {
    for _ in 0..10 {
        above_tolerance_not_a_cut(l, now);
    }
    close_window(l, now, 16, 20);
    assert_eq!(l.report().state, "probing");
    close_window(l, now, 5, 10);
    let r = l.report();
    assert_eq!(r.state, "slow_start");
    assert_eq!(r.baseline_us, Some(P50_10MS));
    assert_eq!(r.limit, 16);
    assert_eq!(r.probes, 1);
}

#[test]
fn a_confirmed_baseline_stops_latency_only_probes() {
    let mut now = 0;
    let l = at_16_learned_10ms(&mut now);
    confirmed_by_a_probe(&l, &mut now);
    for _ in 0..15 {
        above_tolerance_not_a_cut(&l, &mut now);
        assert_eq!(l.report().probes, 1);
        assert_ne!(l.report().state, "probing");
    }
}

#[test]
fn a_clean_window_clears_the_confirmation() {
    let mut now = 0;
    let l = at_16_learned_10ms(&mut now);
    confirmed_by_a_probe(&l, &mut now);
    for _ in 0..3 {
        above_tolerance_not_a_cut(&l, &mut now);
    }
    close_window(&l, &mut now, 5, 10);
    for _ in 0..10 {
        above_tolerance_not_a_cut(&l, &mut now);
        assert_eq!(l.report().probes, 1);
    }
    close_window(&l, &mut now, 16, 20);
    assert_eq!(l.report().probes, 2);
}
