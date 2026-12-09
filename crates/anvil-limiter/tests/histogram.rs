use anvil_limiter::Histogram;

#[test]
fn empty_has_no_p50() {
    let h = Histogram::new();
    assert_eq!(h.count(), 0);
    assert_eq!(h.p50(), None);
}

#[test]
fn p50_of_1000_equal_samples_is_within_10_percent() {
    let h = Histogram::new();
    for _ in 0..1000 {
        h.record(10_000);
    }
    let p = h.p50().unwrap();
    assert!((9_000..=11_000).contains(&p), "p50 {p}");
}

#[test]
fn p50_is_the_median_not_the_mean() {
    let h = Histogram::new();
    for _ in 0..51 {
        h.record(1_000);
    }
    for _ in 0..49 {
        h.record(1_000_000);
    }
    let p = h.p50().unwrap();
    assert!((900..=1_100).contains(&p), "p50 {p}");
}

#[test]
fn zero_micros_reads_as_one() {
    let h = Histogram::new();
    h.record(0);
    assert_eq!(h.p50(), Some(1));
}

#[test]
fn huge_values_do_not_panic() {
    let h = Histogram::new();
    h.record(u64::MAX);
    assert_eq!(h.count(), 1);
    assert!(h.p50().unwrap() > 0);
}

#[test]
fn clear_resets_count() {
    let h = Histogram::new();
    h.record(5);
    h.record(7);
    assert_eq!(h.count(), 2);
    h.clear();
    assert_eq!(h.count(), 0);
    assert_eq!(h.p50(), None);
}
