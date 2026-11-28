//! Table behaviour. Per the key-secrecy ruling, assertions are on booleans and
//! counts, never on keys.
use anvil_stick::{Counter, CounterSpec, FakeClock, Key, Table, TableSpec};
use std::sync::Arc;

const MIN: u64 = 60_000;

fn spec(size: usize, expire_ms: u64) -> TableSpec {
    TableSpec {
        size,
        expire_ms,
        counters: vec![
            CounterSpec::ReqRate { window_ms: MIN },
            CounterSpec::ErrRate { window_ms: MIN },
            CounterSpec::ConnCur,
            CounterSpec::Gpc {
                n: 2,
                window_ms: MIN,
            },
        ],
    }
}

fn key(n: u64) -> Key {
    Key::from(n.to_be_bytes().to_vec())
}

fn table(size: usize, expire_ms: u64) -> (Table, Arc<FakeClock>) {
    let clock = Arc::new(FakeClock::new(1_000_000 * MIN));
    (Table::new(spec(size, expire_ms), clock.clone()), clock)
}

#[test]
fn sliding_window_estimate() {
    let (t, c) = table(100, 10 * MIN);
    let k = key(1);
    for _ in 0..100 {
        t.track(&k);
    }
    let mut got = vec![t.read(&k, Counter::ReqRate)];
    for step in [30_000, 30_000, 30_000, 30_000] {
        c.advance(step);
        got.push(t.read(&k, Counter::ReqRate));
    }
    assert!(got == vec![100, 100, 100, 50, 0], "estimates were {got:?}");
}

#[test]
fn err_rate_and_gpc_separate() {
    let (t, _c) = table(100, 10 * MIN);
    let k = key(1);
    t.track(&k);
    t.err(&k);
    t.err(&k);
    t.inc_gpc(&k, 1);
    assert!(t.read(&k, Counter::ReqRate) == 1);
    assert!(t.read(&k, Counter::ErrRate) == 2);
    assert!(t.read(&k, Counter::Gpc(0)) == 0);
    assert!(t.read(&k, Counter::Gpc(1)) == 1);
    t.inc_gpc(&k, 9); // out of range: no-op
    assert!(t.read(&k, Counter::Gpc(9)) == 0);
}

// Regression that fails it: read() creating or touching entries.
#[test]
fn read_never_creates() {
    let (t, c) = table(100, MIN);
    assert!(t.read(&key(1), Counter::ReqRate) == 0);
    assert!(t.read(&key(1), Counter::ConnCur) == 0);
    assert!(t.is_empty());
    // A read does not refresh expiry: the 1 hour window would still show the
    // request at 70 s unless the entry expired (expire is 1 minute).
    let long = TableSpec {
        size: 100,
        expire_ms: MIN,
        counters: vec![CounterSpec::ReqRate {
            window_ms: 60 * MIN,
        }],
    };
    let t2 = Table::new(long, c.clone());
    let k = key(2);
    t2.track(&k);
    c.advance(40_000);
    assert!(t2.read(&k, Counter::ReqRate) == 1);
    c.advance(30_000);
    assert!(t2.read(&k, Counter::ReqRate) == 0);
    assert!(t2.len() <= 1);
}

// Regression that fails it: no size bound, or eviction that is not LRU.
#[test]
fn size_bound_holds_under_flood() {
    let (t, _c) = table(1_000, 10 * MIN);
    let hot = key(u64::MAX);
    t.track(&hot);
    let mut last = key(0);
    for i in 0..100_000u64 {
        last = key(i);
        t.track(&last);
        if i % 10 == 0 {
            t.track(&hot);
        }
        assert!(t.len() <= 1_000);
    }
    assert!(t.read(&last, Counter::ReqRate) == 1, "newest key missing");
    // All tracks share one instant and one window: 1 initial + 10,000 more.
    // Any eviction of the hot key resets its count.
    assert!(
        t.read(&hot, Counter::ReqRate) == 10_001,
        "hot key was evicted"
    );
}

#[test]
fn small_and_odd_sizes_respect_bound() {
    for size in [1usize, 5, 63, 64, 65, 100, 130] {
        let (t, _c) = table(size, 10 * MIN);
        for i in 0..5_000u64 {
            t.track(&key(i));
            assert!(t.len() <= size);
        }
        assert!(!t.is_empty());
    }
}

// Regression that fails it: Shard::sweep removed or never run.
#[test]
fn expire_drops_untouched() {
    let (t, c) = table(100_000, 10_000);
    for i in 0..10 {
        t.track(&key(i));
    }
    assert!(t.len() == 10);
    c.advance(20_000);
    // Touch every shard with new keys; each sweeps its expired entries.
    for i in 100..3_100 {
        t.track(&key(i));
    }
    assert!(t.len() == 3_000, "expired entries were not swept");
}

#[test]
fn set_expire_applies_to_kept_entries() {
    let (t, c) = table(100, 10 * MIN);
    let k = key(1);
    t.inc_gpc(&k, 0);
    c.advance(30_000);
    assert!(t.read(&k, Counter::Gpc(0)) > 0);
    t.set_expire(10_000);
    assert!(t.read(&k, Counter::Gpc(0)) == 0);
}

// Regression that fails it: an entry with conn_cur > 0 being evicted or expired.
#[test]
fn open_connection_not_evicted() {
    let (t, c) = table(64, MIN);
    let open = key(u64::MAX);
    assert!(t.conn_open(&open));
    for i in 0..10_000u64 {
        t.track(&key(i));
    }
    assert!(t.read(&open, Counter::ConnCur) == 1, "open entry evicted");
    c.advance(5 * MIN);
    for i in 0..10_000u64 {
        t.track(&key(i));
    }
    assert!(t.read(&open, Counter::ConnCur) == 1, "open entry expired");
    t.conn_close(&open);
    assert!(t.read(&open, Counter::ConnCur) == 0);
    t.conn_close(&open); // saturates
    assert!(t.read(&open, Counter::ConnCur) == 0);
}

#[test]
fn full_of_open_connections_is_a_no_op() {
    let (t, _c) = table(4, MIN);
    let mut opened = 0;
    let mut rejected = Vec::new();
    for i in 0..200u64 {
        if t.conn_open(&key(i)) {
            opened += 1;
        } else {
            rejected.push(key(i));
        }
    }
    assert!((1..=4).contains(&opened));
    assert!(!rejected.is_empty());
    assert!(t.len() == opened);
    for extra in &rejected {
        t.track(extra);
        t.err(extra);
        t.inc_gpc(extra, 0);
        t.conn_close(extra); // absent: no-op, no underflow
        assert!(t.read(extra, Counter::ReqRate) == 0);
        assert!(t.read(extra, Counter::ConnCur) == 0);
    }
    assert!(t.len() == opened);
}

#[test]
fn key_debug_hides_bytes() {
    let k = Key::from(b"secret-value".to_vec());
    let shown = format!("{k:?}");
    assert!(shown == "Key(<12 bytes>)");
    let (t, _c) = table(10, MIN);
    t.track(&k);
    assert!(!format!("{t:?}").contains("secret"));
}

// Regression that fails it: updates that are not atomic per shard (lost increments).
#[test]
fn concurrent_tracks_are_counted() {
    let (t, _c) = table(100, 10 * MIN);
    let t = Arc::new(t);
    let k = Arc::new(key(7));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let (t, k) = (t.clone(), k.clone());
            std::thread::spawn(move || {
                for _ in 0..10_000 {
                    t.track(&k);
                }
            })
        })
        .collect();
    for h in handles {
        h.join().unwrap();
    }
    assert!(t.read(&k, Counter::ReqRate) == 80_000);
}

#[test]
fn stats_count_events_and_evictions() {
    let (t, c) = table(1, 10 * MIN);
    let (a, b) = (key(1), key(2));
    t.track(&a);
    t.err(&a);
    t.inc_gpc(&a, 1);
    t.inc_gpc(&a, 9);
    t.track(&b);
    assert!(t.conn_open(&b));
    // The only slot holds an open connection: nothing is stored or counted.
    t.track(&a);
    let s = t.stats();
    assert_eq!((s.capacity, s.entries, s.evictions), (1, 1, 1));
    assert_eq!((s.req, s.err, s.conn_cur), (Some(2), Some(1), Some(1)));
    assert_eq!(s.gpc, vec![0, 1]);
    t.conn_close(&b);
    t.conn_close(&b);
    // Expiry is not an eviction, and the event totals stay.
    c.advance(20 * MIN);
    t.track(&a);
    let s = t.stats();
    assert_eq!((s.entries, s.evictions), (1, 1));
    assert_eq!((s.req, s.conn_cur), (Some(3), Some(0)));
}
