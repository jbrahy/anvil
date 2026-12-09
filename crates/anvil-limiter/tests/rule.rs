//! The window rule, driven by a virtual millisecond clock.
//!
//! Windows are observed through `report()` and `limit()` only. A test that
//! needs a window to close drives exactly the answers that close it, so no
//! answer spills into the next window.

use std::collections::VecDeque;
use std::sync::Arc;

use anvil_limiter::{Limiter, Outcome, Settings, Ticket};

fn adaptive(ceiling: Option<usize>) -> Arc<Limiter> {
    Arc::new(Limiter::new(Settings {
        adaptive: true,
        ceiling,
    }))
}

/// Keep `concurrent` tickets open and finish them `answer_us` after their
/// admission (the clock is in ms), until `answers` have finished. It admits
/// exactly `answers` tickets, so nothing is left open at the end. A refused
/// admission leaves its slot empty until the next finish.
fn drive(l: &Arc<Limiter>, now: &mut u64, concurrent: usize, answer_us: u64, answers: usize) {
    let answer_ms = answer_us / 1_000;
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

/// Drive the answers that close the current window and no more: `concurrent`
/// answers every `answer_ms`, a window `min_age_ms` old needing 50 samples.
fn close_window(
    l: &Arc<Limiter>,
    now: &mut u64,
    concurrent: usize,
    answer_ms: u64,
    min_age_ms: u64,
) {
    let rounds = min_age_ms.div_ceil(answer_ms) as usize;
    let answers = ((rounds - 1) * concurrent + 1).max(50);
    drive(l, now, concurrent, answer_ms * 1_000, answers);
}

/// Answer `n` requests admitted at `admitted_ms`, all finishing at `at_ms`.
fn answer_at(l: &Arc<Limiter>, n: usize, admitted_ms: u64, at_ms: u64) {
    let held: Vec<_> = (0..n).map(|_| l.admit(admitted_ms).unwrap()).collect();
    for t in held {
        t.finish(
            at_ms,
            Outcome::Answered {
                latency_us: (at_ms - admitted_ms) * 1_000,
            },
        );
    }
}

/// Bucket midpoint the histogram reports for 10 ms.
const P50_10MS: u64 = 9_728;

/// Warm-up then one clean window at 10 ms: baseline 10 ms, limit 64, slow start.
fn learned_10ms(l: &Arc<Limiter>, now: &mut u64) {
    close_window(l, now, 10, 10, 100);
    assert_eq!(l.report().state, "slow_start");
    close_window(l, now, 10, 10, 100);
    assert_eq!(l.report().baseline_us, Some(P50_10MS));
}

#[test]
fn first_window_only_sizes_the_next() {
    let l = adaptive(None);
    let mut now = 0;
    assert_eq!(l.report().state, "warmup");
    // Ten in flight, 100 ms each: the 50th answer arrives at 500 ms.
    drive(&l, &mut now, 10, 100_000, 49);
    assert_eq!(l.report().state, "warmup");
    drive(&l, &mut now, 10, 100_000, 1);
    let r = l.report();
    assert_eq!(r.state, "slow_start");
    assert_eq!(l.limit(), 64);
    assert_eq!(r.baseline_us, None);
    assert!(r.last_p50_us.is_some());
    // The next window is at least 2 x ~100 ms old: 50 instant answers at
    // 150 ms in do not close it, the next finish at 210 ms does.
    let start = now;
    answer_at(&l, 50, start + 150, start + 150);
    assert_eq!(l.report().baseline_us, None);
    answer_at(&l, 1, start + 210, start + 210);
    assert!(l.report().baseline_us.is_some());
}

#[test]
fn clean_window_holds_the_limit_and_becomes_a_baseline() {
    let l = adaptive(None);
    let mut now = 0;
    close_window(&l, &mut now, 10, 10, 100);
    close_window(&l, &mut now, 10, 10, 100);
    let r = l.report();
    let baseline = r.baseline_us.expect("a baseline");
    assert!(baseline.abs_diff(10_000) <= 1_000, "baseline {baseline}");
    assert_eq!(r.last_p50_us, Some(baseline));
    assert_eq!(l.limit(), 64);
    assert_eq!(r.state, "slow_start");
}

#[test]
fn baseline_is_the_median_of_clean_candidates() {
    let l = adaptive(None);
    let mut now = 0;
    close_window(&l, &mut now, 10, 10, 100);
    close_window(&l, &mut now, 10, 10, 100);
    close_window(&l, &mut now, 10, 10, 100);
    close_window(&l, &mut now, 10, 90, 100);
    let r = l.report();
    assert_eq!(r.baseline_us, Some(P50_10MS));
    assert!(r.last_p50_us.unwrap() > 80_000);
    assert_eq!(l.limit(), 64);
}

#[test]
fn loaded_window_within_tolerance_grows_by_sqrt() {
    // Slow start: max(64 + 8, 2 x 64) = 128.
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    close_window(&l, &mut now, 64, 10, 100);
    assert_eq!(l.limit(), 128);
    assert_eq!(l.report().state, "slow_start");

    // After a cut: 64 -> 57 (overload), then 57 + 7 = 64, then 64 + 8 = 72.
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    // 64 in flight, one overload signal closes the window.
    let mut held: Vec<_> = (0..64).map(|_| l.admit(now).unwrap()).collect();
    now += 100;
    let last = held.pop().unwrap();
    for t in held {
        t.finish(now, Outcome::Neither);
    }
    last.finish(now, Outcome::Overload);
    assert_eq!(l.limit(), 57);
    assert_eq!(l.report().state, "steady");
    close_window(&l, &mut now, 57, 10, 100);
    assert_eq!(l.limit(), 64);
    close_window(&l, &mut now, 64, 10, 100);
    assert_eq!(l.limit(), 72);
}

#[test]
fn loaded_window_at_twice_baseline_cuts_smoothed() {
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    // p50 = 2 x baseline: g = 0.75, new = 48 + 8 = 56, limit 0.8 x 64 + 0.2 x 56 = 62.
    close_window(&l, &mut now, 64, 20, 100);
    assert_eq!(l.report().last_p50_us, Some(2 * P50_10MS));
    assert_eq!(l.limit(), 62);
    assert_eq!(l.report().state, "steady");
}

#[test]
fn overload_signal_cuts_ten_percent_and_ends_slow_start() {
    let l = adaptive(Some(100));
    let mut now = 0;
    learned_10ms(&l, &mut now);
    // Slow start to 128, bounded to 100 by the ceiling.
    close_window(&l, &mut now, 64, 10, 100);
    assert_eq!(l.limit(), 100);
    assert_eq!(l.report().state, "slow_start");
    let t = l.admit(now).unwrap();
    now += 100;
    t.finish(now, Outcome::Overload);
    let r = l.report();
    assert_eq!(l.limit(), 90);
    assert_eq!(r.state, "steady");
    assert_eq!(r.overload_signals, 1);
    // Growth is now 90 + sqrt(90) = 99, not doubling (which the ceiling would make 100).
    close_window(&l, &mut now, 90, 10, 100);
    assert_eq!(l.limit(), 99);
}

#[test]
fn limit_never_leaves_floor_and_cap() {
    // Growth stops at max(64, 2 x peak): a peak of 40 caps slow start at 80.
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    close_window(&l, &mut now, 40, 10, 100);
    assert_eq!(l.limit(), 80);

    // Repeated overload cuts stop at the floor.
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    for _ in 0..40 {
        let t = l.admit(now).unwrap();
        now += 100;
        t.finish(now, Outcome::Overload);
        assert!(l.limit() >= 8);
    }
    assert_eq!(l.limit(), 8);
}

#[test]
fn ceiling_below_floor_gives_the_ceiling() {
    for ceiling in [2usize, 5] {
        let l = adaptive(Some(ceiling));
        let mut now = 0;
        assert_eq!(l.limit(), ceiling);
        close_window(&l, &mut now, ceiling, 10, 100);
        assert_eq!(l.limit(), ceiling);
        close_window(&l, &mut now, ceiling, 10, 100);
        assert_eq!(l.limit(), ceiling);
        // Loaded at twice the baseline: at limits this small sqrt growth outweighs
        // g = 0.75, so the rule grows and the ceiling bounds it; no cut.
        for _ in 0..5 {
            close_window(&l, &mut now, ceiling, 20, 100);
            assert_eq!(l.limit(), ceiling);
        }
        for _ in 0..20 {
            let t = l.admit(now).unwrap();
            now += 1_000;
            t.finish(now, Outcome::Overload);
            assert_eq!(l.limit(), ceiling);
        }
        // Loaded and fast: grows.
        for _ in 0..5 {
            close_window(&l, &mut now, ceiling, 10, 100);
            assert_eq!(l.limit(), ceiling);
        }
    }
}

#[test]
fn sub_microsecond_answers_do_not_divide_by_zero() {
    let l = adaptive(None);
    let mut now = 0;
    // Answers recorded as 0 us; the clock is advanced by hand to the minimum age.
    drive(&l, &mut now, 10, 0, 50);
    now += 100;
    drive(&l, &mut now, 10, 0, 1);
    assert_eq!(l.report().state, "slow_start");
    drive(&l, &mut now, 10, 0, 50);
    now += 100;
    drive(&l, &mut now, 10, 0, 1);
    let r = l.report();
    assert_eq!(r.baseline_us, Some(1));
    assert_eq!(r.last_p50_us, Some(1));
    // A loaded window at the same latency grows.
    drive(&l, &mut now, 64, 0, 64);
    now += 100;
    drive(&l, &mut now, 64, 0, 1);
    assert_eq!(l.report().last_p50_us, Some(1));
    assert_eq!(l.limit(), 128);
}

#[test]
fn window_needs_50_samples_or_a_signal() {
    let l = adaptive(None);
    answer_at(&l, 49, 0, 200);
    assert_eq!(l.report().state, "warmup");
    answer_at(&l, 1, 0, 200);
    assert_eq!(l.report().state, "slow_start");

    // One overload signal closes a window on its own.
    let l = adaptive(None);
    answer_at(&l, 10, 0, 200);
    let t = l.admit(200).unwrap();
    t.finish(300, Outcome::Overload);
    let r = l.report();
    assert_eq!(r.state, "slow_start");
    assert_eq!(r.overload_signals, 1);
    // The warm-up only sizes the next window: no cut.
    assert_eq!(l.limit(), 64);
}

#[test]
fn window_waits_for_its_minimum_age() {
    let l = adaptive(None);
    answer_at(&l, 50, 0, 0);
    assert_eq!(l.report().state, "warmup");
    answer_at(&l, 1, 99, 99);
    assert_eq!(l.report().state, "warmup");
    answer_at(&l, 1, 100, 100);
    assert_eq!(l.report().state, "slow_start");
}

#[test]
fn a_dropped_window_with_refusals_grows_the_limit() {
    let l = adaptive(None);
    // 64 slow requests fill the limit; a few answer, far fewer than 50.
    let mut held: Vec<_> = (0..64).map(|_| l.admit(0).unwrap()).collect();
    for t in held.drain(..5) {
        t.finish(
            400,
            Outcome::Answered {
                latency_us: 400_000,
            },
        );
    }
    let refill: Vec<_> = (0..5).map(|_| l.admit(400).unwrap()).collect();
    assert!(l.admit(500).is_err());
    assert_eq!(l.limit(), 64);
    // max(1 s, 2 x 100 ms): the refusal at 1 s drops the window and grows the
    // limit by sqrt only, never doubling: 64 + 8 = 72.
    assert!(l.admit(1_000).is_err());
    assert_eq!(l.limit(), 72);
    assert_eq!(l.report().state, "warmup");
    drop(held);
    drop(refill);
}

/// Regression caught (C1): in slow start a dropped window doubled the limit,
/// so dials that void samples ran the limit away; or a drop ended slow start.
#[test]
fn a_dropped_window_in_slow_start_grows_by_sqrt_and_keeps_slow_start() {
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    let held: Vec<_> = (0..64).map(|_| l.admit(now).unwrap()).collect();
    assert!(l.admit(now + 999).is_err());
    assert_eq!(l.limit(), 64);
    now += 1_000;
    assert!(l.admit(now).is_err());
    assert_eq!(l.limit(), 72);
    assert_eq!(l.report().state, "slow_start");
    for t in held {
        t.finish(now, Outcome::Neither);
    }
    // Slow start still holds for a closed loaded window: 2 x 72.
    close_window(&l, &mut now, 72, 10, 100);
    assert_eq!(l.limit(), 144);
}

/// A window is dropped at `max(1 s, 2 x its minimum age)`: past 1 s when the
/// last p50 makes the minimum age over 500 ms.
#[test]
fn a_window_drops_at_twice_a_long_minimum_age() {
    let l = adaptive(None);
    // Warm-up: 50 answers of 600 ms, so the next minimum age is about 1.2 s.
    answer_at(&l, 50, 0, 600);
    let min_age = 2 * l.report().last_p50_us.unwrap() / 1_000;
    let drop_at = 600 + 2 * min_age;
    assert!(drop_at > 2_000, "drop at {drop_at}");
    let held: Vec<_> = (0..64).map(|_| l.admit(600).unwrap()).collect();
    assert!(l.admit(1_600).is_err());
    assert!(l.admit(drop_at - 1).is_err());
    assert_eq!(l.limit(), 64);
    assert!(l.admit(drop_at).is_err());
    assert_eq!(l.limit(), 72);
    drop(held);
}

#[test]
fn a_dropped_window_without_refusals_changes_nothing() {
    let l = adaptive(None);
    answer_at(&l, 5, 0, 1_000);
    assert_eq!(l.limit(), 64);
    assert_eq!(l.report().state, "warmup");
    // The first answer at 1 s dropped the window; the other 4 start the next.
    // 45 more make 49 there (50 had the window not been dropped).
    answer_at(&l, 45, 1_000, 1_200);
    assert_eq!(l.report().state, "warmup");
    answer_at(&l, 5, 1_200, 1_200);
    assert_eq!(l.report().state, "slow_start");
    assert_eq!(l.limit(), 64);
}

#[test]
fn loaded_window_with_no_baseline_uses_its_own_p50_as_provisional() {
    let l = adaptive(None);
    let mut now = 0;
    close_window(&l, &mut now, 10, 10, 100);
    assert_eq!(l.report().baseline_us, None);
    close_window(&l, &mut now, 64, 20, 100);
    let r = l.report();
    assert_eq!(r.baseline_us, Some(2 * P50_10MS));
    assert_eq!(r.last_p50_us, Some(2 * P50_10MS));
    // g = 1 against itself: slow start doubles.
    assert_eq!(l.limit(), 128);
}

#[test]
fn request_that_dialed_gives_no_sample() {
    let l = adaptive(None);
    answer_at(&l, 49, 0, 200);
    let t = l.admit(0).unwrap();
    l.note_dial();
    t.finish(
        200,
        Outcome::Answered {
            latency_us: 200_000,
        },
    );
    let r = l.report();
    assert_eq!(r.state, "warmup");
    assert_eq!(r.samples, 49);
    // A dial before admission does not taint the ticket.
    answer_at(&l, 1, 0, 200);
    assert_eq!(l.report().state, "slow_start");
}

/// Regression caught (I3): a dial voided overload signals as well as
/// samples, so an upstream shedding load while the pool grew was never cut.
#[test]
fn a_dial_does_not_void_an_overload_signal() {
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    let t = l.admit(now).unwrap();
    l.note_dial();
    now += 100;
    t.finish(now, Outcome::Overload);
    let r = l.report();
    assert_eq!(r.overload_signals, 1);
    // The signal closed the window and cut 10%.
    assert_eq!(l.limit(), 57);
    assert_eq!(r.state, "steady");
}

/// What a window close can change.
fn closed_view(l: &Arc<Limiter>) -> (usize, Option<u64>, Option<u64>, &'static str) {
    let r = l.report();
    (r.limit, r.last_p50_us, r.baseline_us, r.state)
}

/// `concurrent` answers of `latency_us` every 10 ms until a window closes
/// (what it can change changed).
fn sub_ms_window(l: &Arc<Limiter>, now: &mut u64, concurrent: usize, latency_us: u64) {
    let before = closed_view(l);
    for _ in 0..1_000 {
        let held: Vec<_> = (0..concurrent).map(|_| l.admit(*now).unwrap()).collect();
        for t in held {
            t.finish(*now, Outcome::Answered { latency_us });
        }
        *now += 10;
        if closed_view(l) != before {
            return;
        }
    }
    panic!("no window closed");
}

/// Regression caught (I1): samples in whole milliseconds. A 0.4 ms upstream
/// learned a baseline of 1 us (0 ms), then 1.25 x read as 1 ms and was cut.
#[test]
fn a_sub_millisecond_upstream_is_measured_in_microseconds() {
    let l = adaptive(None);
    let mut now = 0;
    sub_ms_window(&l, &mut now, 10, 400);
    sub_ms_window(&l, &mut now, 10, 400);
    let baseline = l.report().baseline_us.expect("a baseline");
    assert!(baseline.abs_diff(400) <= 40, "baseline {baseline} us");
    assert_eq!(l.limit(), 64);
    // Loaded at 0.5 ms (1.25 x): within tolerance, slow start doubles.
    sub_ms_window(&l, &mut now, 64, 500);
    assert_eq!(l.limit(), 128);
    assert_eq!(l.report().state, "slow_start");
    // Loaded at 0.9 ms (2.25 x): a cut.
    sub_ms_window(&l, &mut now, 64, 900);
    assert!(l.limit() < 128, "limit {}", l.limit());
    assert_eq!(l.report().state, "steady");
}

#[test]
fn other_outcomes_give_nothing() {
    let l = adaptive(None);
    answer_at(&l, 49, 0, 200);
    for _ in 0..10 {
        l.admit(0).unwrap().finish(200, Outcome::Neither);
        drop(l.admit(0).unwrap());
    }
    let r = l.report();
    assert_eq!(r.state, "warmup");
    assert_eq!(r.overload_signals, 0);
    assert_eq!(l.limit(), 64);
    answer_at(&l, 1, 0, 200);
    assert_eq!(l.report().state, "slow_start");
}

#[test]
fn clean_window_with_a_503_still_holds() {
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    // Eleven in flight (under half of 64): ten answer in 50 ms, then a 503.
    let mut held: Vec<_> = (0..11).map(|_| l.admit(now).unwrap()).collect();
    let last = held.pop().unwrap();
    for t in held {
        t.finish(now + 50, Outcome::Answered { latency_us: 50_000 });
    }
    now += 100;
    last.finish(now, Outcome::Overload);
    let r = l.report();
    assert_eq!(r.overload_signals, 1);
    // Clean first: the limit holds and the p50 becomes a candidate.
    assert_eq!(l.limit(), 64);
    // 51_200 is the bucket midpoint for 50 ms; the baseline is the mean of
    // the middle two candidates, 9_728 and 51_200.
    assert_eq!(r.last_p50_us, Some(51_200));
    assert_eq!(r.baseline_us, Some(30_464));
    assert_eq!(r.state, "slow_start");
}

/// Warm-up, slow start, a sqrt step and an overload cut, from a clock that
/// starts at `origin`. Returns (limit, state) after each window.
fn run_from(origin: u64) -> Vec<(usize, &'static str)> {
    let l = adaptive(None);
    let mut now = origin;
    let mut seen = Vec::new();
    for concurrent in [10, 10, 64] {
        close_window(&l, &mut now, concurrent, 10, 100);
        seen.push((l.limit(), l.report().state));
    }
    let t = l.admit(now).unwrap();
    now += 100;
    t.finish(now, Outcome::Overload);
    seen.push((l.limit(), l.report().state));
    close_window(&l, &mut now, 115, 10, 100);
    seen.push((l.limit(), l.report().state));
    seen
}

#[test]
fn clock_origin_does_not_matter() {
    let from_zero = run_from(0);
    assert_eq!(
        from_zero,
        vec![
            (64, "slow_start"),
            (64, "slow_start"),
            (128, "slow_start"),
            (115, "steady"),
            (125, "steady"),
        ]
    );
    assert_eq!(run_from(1_700_000_000_000), from_zero);
}

/// A reload's new ceiling applies at once, also right after a window that held
/// the limit (M1: `configure` recomputes the live limit under the rule's lock,
/// so a window closing at the same time cannot overwrite it with the old
/// ceiling; that interleaving is not reproducible from a test).
#[test]
fn a_configure_after_a_hold_window_applies_at_once() {
    let l = adaptive(None);
    let mut now = 0;
    learned_10ms(&l, &mut now);
    close_window(&l, &mut now, 64, 10, 100);
    assert_eq!(l.limit(), 128);
    // A clean window holds the limit.
    close_window(&l, &mut now, 10, 10, 100);
    assert_eq!(l.limit(), 128);
    l.configure(Settings {
        adaptive: true,
        ceiling: Some(100),
    });
    assert_eq!(l.limit(), 100);
    close_window(&l, &mut now, 10, 10, 100);
    assert_eq!(l.limit(), 100);
    // Lifting the ceiling gives back the rule's limit.
    l.configure(Settings {
        adaptive: true,
        ceiling: None,
    });
    assert_eq!(l.limit(), 128);
}
