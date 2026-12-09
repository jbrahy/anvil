//! The spec's simulation scenarios on a virtual clock (see `common`).
//!
//! Parameters follow the phase 2 design model: 50 workers, 20 ms mean service,
//! Poisson arrivals, 2,000 client addresses and the client share at the live
//! limit / 8. Every scenario runs on five seeds. Bounds are loose enough to
//! hold on any of them and tight enough to fail on the rejected designs.
//!
//! "Refuses nothing" is read as: under 0.2% of arrivals refused, and none
//! after the first 5 s of the load in question. With the spec's start limit
//! of 64, an 80 to 90% load can pass 64 in flight before any window closes,
//! so a cold or idle start may refuse a handful (controller ruling R2).
//!
//! Run with `--nocapture` for the numbers.

mod common;

use common::{CAPACITY, Change, Dials, Run, SVC_S, Scenario, WORKERS, run};

const SEEDS: [u64; 5] = [7, 1, 2, 3, 11];

fn show(name: &str, seed: u64, r: &Run) {
    println!(
        "{name} [seed {seed}]: arrivals {}, refused {} (limit {}, client {}), share {:.4}, overload signals {}, final limit {}, probes {}",
        r.arrivals.len(),
        r.refused(),
        r.refused_overload.len(),
        r.refused_client.len(),
        r.refused_share(),
        r.overloads,
        r.final_limit,
        r.probes,
    );
}

/// Run a scenario on every seed.
fn each_seed(make: impl Fn() -> Scenario) -> Vec<(u64, Run)> {
    SEEDS
        .iter()
        .map(|&seed| (seed, run(Scenario { seed, ..make() })))
        .collect()
}

/// Under 0.2% refused, and none for arrivals from `quiet_from` on.
fn refuses_almost_nothing(name: &str, seed: u64, r: &Run, quiet_from: f64) {
    assert!(
        r.refused_share() < 0.002,
        "{name} seed {seed}: refused share {:.4}",
        r.refused_share()
    );
    let late = r.refused_in(quiet_from, f64::INFINITY);
    assert_eq!(
        late, 0,
        "{name} seed {seed}: {late} refused after {quiet_from} s"
    );
}

fn steady(rate: f64) -> Box<dyn Fn(f64) -> f64> {
    Box::new(move |_| rate)
}

fn overload_between(a: f64, b: f64) -> Box<dyn Fn(f64) -> f64> {
    Box::new(move |t| {
        if (a..b).contains(&t) {
            1.5 * CAPACITY
        } else {
            0.8 * CAPACITY
        }
    })
}

/// 1,000 workers in front of a 60 s endpoint at `rate` requests/s.
fn slow_low_rate(rate: f64) -> Scenario {
    Scenario {
        workers: 1_000,
        timeout_s: 600.0,
        request: Box::new(|rng, _| (rng.below(5_000), 60.0)),
        ..Scenario::deep(300.0, steady(rate))
    }
}

/// A 200 ms upstream with 600 workers at 80%: about 480 in flight from t = 0.
fn restart_under_load() -> Scenario {
    Scenario {
        workers: 600,
        request: Box::new(|rng, _| (rng.below(5_000), 0.2)),
        ..Scenario::deep(30.0, steady(0.8 * 600.0 / 0.2))
    }
}

#[test]
fn steady_80_percent_refuses_nothing() {
    for (seed, r) in each_seed(|| Scenario::deep(40.0, steady(0.8 * CAPACITY))) {
        show("steady 80%", seed, &r);
        println!("  p50 {:.1} ms", r.p50_ms(10.0, 40.0));
        refuses_almost_nothing("steady", seed, &r, 5.0);
        assert_eq!(r.probes, 0, "seed {seed}: steady traffic never probes");
    }
}

#[test]
fn overload_150_percent_keeps_p50_near_baseline() {
    for (seed, r) in each_seed(|| Scenario::deep(60.0, overload_between(10.0, 30.0))) {
        show("overload 150% for 20 s", seed, &r);
        let normal = r.p50_ms(0.0, 10.0);
        let over = r.p50_ms(10.0, 30.0);
        let (mean, cv) = r.limit_mean_cv(10.0, 30.0);
        println!(
            "  p50 normal {normal:.1} ms, overload {over:.1} ms, whole run {:.1} ms, limit mean {mean:.0} cv {cv:.3}, refused during {}",
            r.p50_ms(0.0, 60.0),
            r.refused_in(10.0, 30.0)
        );
        // At equilibrium under overload g = 1 - 1/sqrt(limit), so the p50
        // sits near 1.7 to 1.8 x the baseline by construction. 2.2 x still
        // fails a fixed 1024 (p50 about 400 ms) by a factor of about 15.
        assert!(
            over < 2.2 * normal,
            "seed {seed}: p50 {over:.1} ms against {normal:.1}"
        );
        assert!(cv < 0.25, "seed {seed}: limit cv {cv:.3}");
    }
}

#[test]
fn overload_120s_does_not_drift() {
    for (seed, r) in each_seed(|| Scenario::deep(150.0, overload_between(10.0, 130.0))) {
        show("overload 150% for 120 s", seed, &r);
        let early = r.p50_ms(10.0, 40.0);
        let late = r.p50_ms(100.0, 130.0);
        let (mean, cv) = r.limit_mean_cv(10.0, 130.0);
        println!(
            "  p50 early {early:.1} ms, late {late:.1} ms, limit mean {mean:.0} cv {cv:.3}, answers {}",
            r.answers.len()
        );
        assert!(
            late < 2.0 * early,
            "seed {seed}: p50 late {late:.1} ms, early {early:.1}"
        );
        assert!(cv < 0.25, "seed {seed}: limit cv {cv:.3}");
    }
}

#[test]
fn service_3x_slower_for_20s_recovers() {
    for (seed, r) in each_seed(|| Scenario {
        changes: vec![(10.0, Change::Slowdown(3.0)), (30.0, Change::Slowdown(1.0))],
        ..Scenario::deep(60.0, steady(0.8 * CAPACITY))
    }) {
        show("service 3x slower for 20 s", seed, &r);
        println!(
            "  refused during {}, first 10 s after {}, settled {}; p50 during {:.1} ms; last refusal {:?}",
            r.refused_in(10.0, 30.0),
            r.refused_in(30.0, 40.0),
            r.refused_in(40.0, 60.0),
            r.p50_ms(10.0, 30.0),
            r.last_refusal()
        );
        assert_eq!(r.refused_in(40.0, 60.0), 0, "seed {seed}");
    }
}

#[test]
fn service_2x_slower_for_good_refuses_under_1_percent() {
    for (seed, r) in each_seed(|| Scenario {
        changes: vec![(20.0, Change::Slowdown(2.0))],
        ..Scenario::deep(80.0, steady(0.4 * CAPACITY))
    }) {
        show("service 2x slower for good at 40%", seed, &r);
        assert!(
            r.refused_share() < 0.01,
            "seed {seed}: {}",
            r.refused_share()
        );
    }
}

#[test]
fn one_percent_of_requests_50x_slower_refuses_nothing() {
    for (seed, r) in each_seed(|| Scenario {
        request: Box::new(|rng, _| {
            let c = rng.below(common::CLIENTS);
            if rng.unit() < 0.01 {
                (c, 1.0)
            } else {
                (c, SVC_S)
            }
        }),
        ..Scenario::deep(60.0, steady(0.5 * CAPACITY))
    }) {
        show("1% of requests 50x slower", seed, &r);
        refuses_almost_nothing("1% slow", seed, &r, 5.0);
    }
}

#[test]
fn two_requests_per_second_then_burst_refuses_nothing() {
    for (seed, r) in each_seed(|| {
        Scenario::deep(
            75.0,
            Box::new(|t| if t < 60.0 { 2.0 } else { 0.9 * CAPACITY }),
        )
    }) {
        show("2 requests/s, then a burst to 90%", seed, &r);
        println!(
            "  p50 burst {:.1} ms, last refusal {:?}",
            r.p50_ms(60.0, 75.0),
            r.last_refusal()
        );
        assert_eq!(r.refused_in(0.0, 60.0), 0, "seed {seed}: light traffic");
        // The load in question starts at 60 s.
        refuses_almost_nothing("burst", seed, &r, 65.0);
    }
}

#[test]
fn one_client_hammering_a_slow_endpoint_refuses_no_other_client() {
    const ATTACKER: usize = common::CLIENTS;
    for (seed, r) in each_seed(|| Scenario {
        request: Box::new(|rng, _| {
            if rng.unit() < 0.05 {
                (ATTACKER, 2.0)
            } else {
                (rng.below(common::CLIENTS), SVC_S)
            }
        }),
        ..Scenario::deep(60.0, steady(0.6 * CAPACITY))
    }) {
        show("one client hammering a 2 s endpoint", seed, &r);
        let others: Vec<f64> = r
            .refused_overload
            .iter()
            .chain(&r.refused_client)
            .filter(|&&(_, c)| c != ATTACKER)
            .map(|&(t, _)| t)
            .collect();
        println!(
            "  normal clients refused {}, attacker refused {}",
            others.len(),
            r.refused() - others.len()
        );
        // Normal arrivals are about 95% of all.
        let share = others.len() as f64 / (r.arrivals.len() as f64 * 0.95);
        assert!(
            share < 0.002,
            "seed {seed}: normal refused share {share:.4}"
        );
        assert!(
            others.iter().all(|&t| t < 5.0),
            "seed {seed}: a normal client refused after 5 s"
        );
    }
}

#[test]
fn outage_10s_refuses_nothing_after() {
    for (seed, r) in each_seed(|| Scenario {
        changes: vec![(10.0, Change::Down(true)), (20.0, Change::Down(false))],
        ..Scenario::deep(45.0, steady(0.8 * CAPACITY))
    }) {
        show("upstream refusing connections for 10 s", seed, &r);
        let (before, _) = r.limit_mean_cv(5.0, 10.0);
        let (after, _) = r.limit_mean_cv(20.0, 25.0);
        println!(
            "  refused during {}, after {}; limit mean before {before:.0}, first 5 s after {after:.0}",
            r.refused_in(10.0, 20.0),
            r.refused_in(20.0, 45.0)
        );
        refuses_almost_nothing("outage", seed, &r, 5.0);
    }
}

#[test]
fn shallow_backlog_503s_cut_and_recover() {
    // The upstream answers 503 past 20 waiting. The sim's shallow backlog
    // was 200, but under this limiter in-flight stays near 1.6 x the 50
    // workers, so 200 waiting is never reached and no 503 is ever sent.
    for (seed, r) in each_seed(|| Scenario {
        backlog: 20,
        ..Scenario::deep(60.0, overload_between(10.0, 30.0))
    }) {
        show("overload 150% for 20 s, shallow backlog", seed, &r);
        let (before, _) = r.limit_mean_cv(5.0, 10.0);
        let (during, _) = r.limit_mean_cv(15.0, 30.0);
        let tail = r.refused_in(50.0, 60.0) as f64 / r.arrivals_in(50.0, 60.0).max(1) as f64;
        println!(
            "  limit mean before {before:.0}, during {during:.0}; refused share last 10 s {tail:.4}; p50 during {:.1} ms",
            r.p50_ms(10.0, 30.0)
        );
        assert!(r.overloads > 0, "seed {seed}: no overload signal counted");
        // The first window that closed after a 503 was cut to 0.9 x: a
        // latency cut is smoothed to more than 0.9 x, so this is the signal.
        let first = r
            .limit_changes
            .iter()
            .find(|c| c.signals > 0)
            .expect("a window closed after a signal");
        println!(
            "  first close after a signal at {:.3} s: limit {} -> {}",
            first.t, first.before, first.after
        );
        assert!(
            first.after * 10 <= first.before * 9,
            "seed {seed}: limit {} -> {} after a 503",
            first.before,
            first.after
        );
        assert!(
            during < before,
            "seed {seed}: limit {during:.0} during, {before:.0} before"
        );
        assert!(
            tail < 0.01,
            "seed {seed}: refused share {tail:.4} at the end"
        );
    }
}

#[test]
fn three_per_second_to_a_60s_endpoint_refuses_under_10_percent() {
    for (seed, r) in each_seed(|| slow_low_rate(3.0)) {
        show("3 requests/s to a 60 s endpoint", seed, &r);
        assert!(
            r.refused_share() < 0.10,
            "seed {seed}: {}",
            r.refused_share()
        );
    }
}

#[test]
fn two_per_second_to_a_60s_endpoint_refuses_under_10_percent() {
    for (seed, r) in each_seed(|| slow_low_rate(2.0)) {
        show("2 requests/s to a 60 s endpoint", seed, &r);
        assert!(
            r.refused_share() < 0.10,
            "seed {seed}: {}",
            r.refused_share()
        );
    }
}

#[test]
fn restart_under_load_refuses_under_5_percent_and_only_early() {
    for (seed, r) in each_seed(restart_under_load) {
        show("restart under load, 480 in flight", seed, &r);
        let last = r.last_refusal().unwrap_or(0.0);
        println!(
            "  refused first 2 s {}, 2-10 s {}, after 10 s {}; last refusal at {last:.3} s",
            r.refused_in(0.0, 2.0),
            r.refused_in(2.0, 10.0),
            r.refused_in(10.0, 30.0)
        );
        assert!(
            r.refused_share() < 0.05,
            "seed {seed}: {}",
            r.refused_share()
        );
        assert!(last < 2.0, "seed {seed}: last refusal at {last:.3} s");
    }
}

/// A 200 ms upstream with 50 workers (250 requests/s) at 150% from `from`
/// s, and at 50% before.
fn overload_at_200ms(from: f64) -> Scenario {
    let capacity = WORKERS as f64 / 0.2;
    Scenario {
        request: Box::new(|rng, _| (rng.below(common::CLIENTS), 0.2)),
        ..Scenario::deep(
            60.0,
            Box::new(move |t| if t < from { 0.5 } else { 1.5 } * capacity),
        )
    }
}

/// Median of an exponential 200 ms service time: the p50 of the model with
/// no queueing.
const NORMAL_P50_200MS: f64 = 200.0 * std::f64::consts::LN_2;

/// Regression caught (C1): with no cut yet, every dial voids the samples of
/// everything in flight, windows drop with refusals, and a dropped window
/// doubled the limit in slow start: 64 ran to 8,192 and the p50 to 10 s.
fn does_not_run_away(name: &str, from: f64) {
    for (seed, r) in each_seed(|| overload_at_200ms(from)) {
        show(name, seed, &r);
        let max = r
            .trace
            .iter()
            .map(|p| p.limit)
            .chain(r.limit_changes.iter().map(|c| c.after))
            .max()
            .unwrap_or(0);
        let late = r.p50_ms(40.0, 60.0);
        println!("  max limit {max}, p50 last third {late:.1} ms");
        assert!(max < 400, "{name} seed {seed}: limit reached {max}");
        assert!(
            late < 3.0 * NORMAL_P50_200MS,
            "{name} seed {seed}: p50 {late:.1} ms in the last third"
        );
    }
}

#[test]
fn cold_start_at_200ms_service_does_not_run_away() {
    does_not_run_away("cold start at 150%, 200 ms service", 0.0);
}

#[test]
fn warm_then_overload_at_200ms_service_does_not_run_away() {
    does_not_run_away("10 s at 50%, then 150%, 200 ms service", 10.0);
}

#[test]
fn report_the_share_of_answers_that_gave_a_sample_during_a_ramp() {
    // Load rising from nothing to 90% of capacity over 10 s: the pool grows
    // as it goes, so some answers come on fresh connections.
    for (seed, r) in each_seed(|| {
        Scenario::deep(
            20.0,
            Box::new(|t: f64| 0.9 * CAPACITY * (t / 10.0).min(1.0)),
        )
    }) {
        let share = r.sample_yield(0.0, 10.0);
        println!("sample yield [seed {seed}]: 10 s ramp to 90% {share:.3}");
        assert!(share >= 0.5, "seed {seed}: ramp yield {share:.3}");
    }
    // A cold start into 480 in flight dials hundreds of connections at once:
    // the dial rules compared (printed, not asserted; a known risk).
    for dials in [Dials::Global, Dials::PerTicket, Dials::Off] {
        let r = run(Scenario {
            dials,
            ..restart_under_load()
        });
        println!(
            "  restart under load, dials {dials:?}: first 2 s {:.3}, 2-30 s {:.3}, refused share {:.4}",
            r.sample_yield(0.0, 2.0),
            r.sample_yield(2.0, 30.0),
            r.refused_share()
        );
    }
}
