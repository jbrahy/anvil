use std::sync::Arc;

use anvil_limiter::{Limiter, Outcome, Settings};

fn adaptive(ceiling: Option<usize>) -> Arc<Limiter> {
    Arc::new(Limiter::new(Settings {
        adaptive: true,
        ceiling,
    }))
}

#[test]
fn admits_up_to_the_limit_then_refuses() {
    let l = adaptive(None);
    let held: Vec<_> = (0..64).map(|_| l.admit(0).unwrap()).collect();
    assert!(l.admit(0).is_err());
    assert_eq!(l.in_flight(), 64);
    drop(held);
}

#[test]
fn dropping_a_ticket_frees_its_slot() {
    let l = adaptive(Some(1));
    let t = l.admit(0).unwrap();
    assert!(l.admit(0).is_err());
    drop(t);
    let t = l.admit(0).unwrap();
    t.finish(1, Outcome::Neither);
    assert!(l.admit(2).is_ok());
}

#[test]
fn in_flight_returns_to_zero_after_finish_and_drop() {
    let l = adaptive(None);
    let a = l.admit(0).unwrap();
    let b = l.admit(0).unwrap();
    let c = l.admit(0).unwrap();
    assert_eq!(l.in_flight(), 3);
    a.finish(5, Outcome::Answered { latency_us: 3_000 });
    b.finish(5, Outcome::Overload);
    drop(c);
    assert_eq!(l.in_flight(), 0);
}

#[test]
fn adaptive_off_never_refuses_and_cap_is_1024() {
    let l = Arc::new(Limiter::new(Settings {
        adaptive: false,
        ceiling: None,
    }));
    let held: Vec<_> = (0..2_000).map(|_| l.admit(0).unwrap()).collect();
    assert_eq!(l.connection_cap(), 1024);
    assert_eq!(l.limit(), 1024);
    assert_eq!(l.default_client_share(), 128);
    drop(held);
    assert_eq!(l.in_flight(), 0);
}

#[test]
fn ceiling_sets_connection_cap_and_bounds_the_limit() {
    let l = adaptive(Some(2));
    assert_eq!(l.limit(), 2);
    let _a = l.admit(0).unwrap();
    let _b = l.admit(0).unwrap();
    assert!(l.admit(0).is_err());
    assert_eq!(l.connection_cap(), 2);
}

#[test]
fn ceiling_below_floor_does_not_panic() {
    let l = adaptive(Some(3));
    assert_eq!(l.limit(), 3);
    let l = adaptive(Some(20));
    assert_eq!(l.limit(), 20);
    let l = adaptive(Some(0));
    assert_eq!(l.limit(), 1);
}

#[test]
fn unset_ceiling_connection_cap_is_max_1024_4x_limit() {
    let l = adaptive(None);
    assert_eq!(l.limit(), 64);
    assert_eq!(l.connection_cap(), 1024);
}

#[test]
fn default_client_share_follows_limit() {
    let l = adaptive(None);
    assert_eq!(l.default_client_share(), 8);
}

#[test]
fn configure_lowering_ceiling_refuses_new_without_underflow() {
    let l = adaptive(None);
    let held: Vec<_> = (0..40).map(|_| l.admit(0).unwrap()).collect();
    l.configure(Settings {
        adaptive: true,
        ceiling: Some(10),
    });
    assert!(l.admit(0).is_err());
    for t in held {
        t.finish(1, Outcome::Neither);
    }
    assert_eq!(l.in_flight(), 0);
    assert!(l.admit(2).is_ok());
}

#[test]
fn dial_after_admission_is_remembered_by_the_ticket() {
    let l = adaptive(None);
    // 49 samples, then one from a request that dialed after admission: the
    // warm-up window still lacks its 50th sample.
    for _ in 0..49 {
        l.admit(0).unwrap().finish(
            200,
            Outcome::Answered {
                latency_us: 200_000,
            },
        );
    }
    let t = l.admit(0).unwrap();
    l.note_dial();
    t.finish(
        200,
        Outcome::Answered {
            latency_us: 200_000,
        },
    );
    assert_eq!(l.in_flight(), 0);
    assert_eq!(l.report().state, "warmup");
    // A ticket admitted after the dial is clean and gives the 50th.
    l.admit(0).unwrap().finish(
        200,
        Outcome::Answered {
            latency_us: 200_000,
        },
    );
    assert_eq!(l.report().state, "slow_start");
}

#[test]
fn refusal_report_is_once_per_second() {
    let l = adaptive(Some(1));
    let _held = l.admit(0).unwrap();
    assert_eq!(l.take_refused_report(0), None);
    for i in 0..1000u64 {
        assert!(l.admit(i * 900 / 1000).is_err());
    }
    assert_eq!(l.take_refused_report(900), Some(1000));
    assert!(l.admit(950).is_err());
    assert_eq!(l.take_refused_report(999), None);
    assert_eq!(l.take_refused_report(1000), None);
    assert!(l.admit(1000).is_err());
    assert_eq!(l.take_refused_report(1899), None);
    assert_eq!(l.take_refused_report(1900), Some(2));
    assert_eq!(l.take_refused_report(5000), None);
    assert_eq!(l.report().refused_overload, 1002);
}

#[test]
fn samples_counts_answers_that_gave_a_sample() {
    let l = adaptive(None);
    l.admit(0)
        .unwrap()
        .finish(5, Outcome::Answered { latency_us: 5_000 });
    assert_eq!(l.report().samples, 1);
    let dialed = l.admit(5).unwrap();
    l.note_dial();
    dialed.finish(9, Outcome::Answered { latency_us: 3_000 });
    l.admit(9).unwrap().finish(10, Outcome::Overload);
    l.admit(10).unwrap().finish(11, Outcome::Neither);
    assert_eq!(l.report().samples, 1);
}
