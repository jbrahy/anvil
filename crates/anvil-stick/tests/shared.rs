//! Shared tables converge. Per the key-secrecy ruling, assertions are on
//! counts, never on keys.
use anvil_stick::{
    Clock, Counter, CounterSpec, FakeClock, Key, Merge, NodeId, Origin, SnapshotCursor, Table,
    TableSpec, Update,
};
use std::sync::Arc;

const MIN: u64 = 60_000;
const KEYS: u64 = 20;
const COUNTERS: [Counter; 4] = [
    Counter::ReqRate,
    Counter::ErrRate,
    Counter::Gpc(0),
    Counter::Gpc(1),
];

/// A small xorshift: deterministic, no dependency.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }

    fn below(&mut self, n: u64) -> u64 {
        self.next() % n
    }
}

fn spec() -> TableSpec {
    TableSpec {
        size: 10_000,
        expire_ms: 10 * MIN,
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

/// What the Mesh does between two nodes: each numbers itself 0 and the
/// other 1, so an origin's node is swapped on the way across.
fn remap(mut u: Update) -> Update {
    u.origin.node = NodeId(1 - u.origin.node.0);
    u
}

fn drain_snapshot(from: &Table, to: &Table) -> usize {
    let mut cur = SnapshotCursor::default();
    let mut out = Vec::new();
    let mut n = 0;
    loop {
        out.clear();
        let done = from.snapshot(NodeId(1), &mut cur, 7, &mut out);
        for u in out.drain(..) {
            to.merge(&remap(u));
            n += 1;
        }
        if done {
            return n;
        }
    }
}

#[test]
fn two_tables_converge_after_random_exchange_and_a_snapshot() {
    let clock = Arc::new(FakeClock::new(1_000_000 * MIN));
    let me = |incarnation| Origin {
        node: NodeId(0),
        incarnation,
    };
    let sides = [
        Table::new_shared(spec(), clock.clone(), me(100)),
        Table::new_shared(spec(), clock.clone(), me(200)),
    ];
    // In flight, per direction: updates from side 0 to 1 and from 1 to 0.
    let mut wire: [Vec<Update>; 2] = [Vec::new(), Vec::new()];
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let (mut stored, mut dropped, mut duplicated) = (0, 0, 0);
    // Every event counted on either side: (key, counter index, time).
    let mut events: Vec<(u64, usize, u64)> = Vec::new();
    for _ in 0..1_000 {
        let side = usize::try_from(rng.below(2)).unwrap();
        let t = &sides[side];
        match rng.below(10) {
            0..=3 => {
                let n = rng.below(KEYS);
                let k = key(n);
                let c = match rng.below(4) {
                    0 | 1 => {
                        t.track(&k);
                        0
                    }
                    2 => {
                        t.err(&k);
                        1
                    }
                    _ => {
                        let g = usize::try_from(rng.below(2)).unwrap();
                        t.inc_gpc(&k, g);
                        2 + g
                    }
                };
                events.push((n, c, clock.now_ms()));
            }
            4 | 5 => {
                let mut out = Vec::new();
                t.take_changed(usize::try_from(1 + rng.below(8)).unwrap(), &mut out);
                wire[side].extend(out.into_iter().map(remap));
            }
            6..=8 => {
                let q = &mut wire[side];
                if q.is_empty() {
                    continue;
                }
                let i = usize::try_from(rng.below(q.len() as u64)).unwrap();
                match rng.below(6) {
                    0 => {
                        q.swap_remove(i);
                        dropped += 1;
                    }
                    1 => {
                        duplicated += 1;
                        if sides[1 - side].merge(&q[i]) == Merge::Stored {
                            stored += 1;
                        }
                    }
                    _ => {
                        if sides[1 - side].merge(&q.swap_remove(i)) == Merge::Stored {
                            stored += 1;
                        }
                    }
                }
            }
            _ => clock.advance(rng.below(5_000)),
        }
    }
    assert!(
        stored > 20 && dropped > 10 && duplicated > 10,
        "stored {stored}, dropped {dropped}, duplicated {duplicated}"
    );
    // Whatever is still in flight is lost; the resync carries the rest.
    let sent = drain_snapshot(&sides[0], &sides[1]) + drain_snapshot(&sides[1], &sides[0]);
    assert!(sent > 0);
    let now = clock.now_ms();
    let nb = now / MIN;
    let mut nonzero = 0;
    for k in 0..KEYS {
        for (ci, c) in COUNTERS.into_iter().enumerate() {
            let (a, b) = (sides[0].read(&key(k), c), sides[1].read(&key(k), c));
            assert_eq!(a, b, "key #{k} counter {c:?} differs");
            // And both equal the two-bucket estimate over every event on both sides.
            let in_bucket = |bucket: u64| {
                let n = events
                    .iter()
                    .filter(|&&(ek, ec, t)| ek == k && ec == ci && t / MIN == bucket)
                    .count();
                u64::try_from(n).unwrap()
            };
            let (cur, prev) = (in_bucket(nb), in_bucket(nb - 1));
            let want = cur + prev * (MIN - now % MIN) / MIN;
            assert_eq!(
                a, want,
                "key #{k} counter {c:?} is not the sum of both sides"
            );
            nonzero += usize::from(a > 0);
        }
    }
    assert!(
        nonzero > 5,
        "the final reads are mostly zero ({nonzero}, sent {sent}, elapsed {}): the test checks nothing",
        clock.now_ms() - 1_000_000 * MIN
    );
}

/// Every update `runs` real processes of one node sent while counting, in
/// the order sent, with the origin as another node holds it (node 1).
fn updates_of_runs(rng: &mut Rng, clock: &Arc<FakeClock>, runs: u64) -> Vec<Update> {
    let tables: Vec<Table> = (0..runs)
        .map(|i| {
            let me = Origin {
                node: NodeId(0),
                incarnation: 100 + i,
            };
            Table::new_shared(spec(), clock.clone(), me)
        })
        .collect();
    let mut sent = Vec::new();
    let mut take = |t: &Table, max: usize| {
        let mut out = Vec::new();
        t.take_changed(max, &mut out);
        sent.extend(out.into_iter().map(remap));
    };
    for _ in 0..400 {
        let t = &tables[usize::try_from(rng.below(runs)).unwrap()];
        match rng.below(10) {
            0..=5 => {
                let k = key(rng.below(4));
                match rng.below(3) {
                    0 => t.track(&k),
                    1 => t.err(&k),
                    _ => t.inc_gpc(&k, usize::try_from(rng.below(2)).unwrap()),
                }
            }
            6..=8 => take(t, usize::try_from(1 + rng.below(8)).unwrap()),
            // About 100 s in all: the counts span two or three buckets.
            _ => clock.advance(rng.below(5_000)),
        }
    }
    for t in &tables {
        take(t, 512);
    }
    sent
}

/// A fresh receiver that merged `updates` in this order. Its own origin
/// counts nothing.
fn received<'a>(clock: &Arc<FakeClock>, updates: impl Iterator<Item = &'a Update>) -> Table {
    let me = Origin {
        node: NodeId(0),
        incarnation: 1,
    };
    let t = Table::new_shared(spec(), clock.clone(), me);
    for u in updates {
        t.merge(u);
    }
    t
}

/// The per-node quota: more incarnations of one node than an entry keeps
/// apart. Whatever order their updates arrive in, and however often, every
/// receiver reads the same; never less than the largest incarnation alone
/// and never more than their sum. Up to the quota it is the sum exactly.
#[test]
fn incarnations_of_one_node_read_the_same_in_any_order() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let (mut folded, mut below_sum) = (0, 0);
    for round in 0..40 {
        let runs = 1 + rng.below(5);
        let clock = Arc::new(FakeClock::new(1_000_000 * MIN + rng.below(MIN)));
        let sent = updates_of_runs(&mut rng, &clock, runs);
        assert!(sent.len() > 20, "round {round}: {} updates", sent.len());
        // Each incarnation alone, and all of them in the order sent.
        let alone: Vec<Table> = (0..runs)
            .map(|i| {
                received(
                    &clock,
                    sent.iter().filter(|u| u.origin.incarnation == 100 + i),
                )
            })
            .collect();
        let in_order = received(&clock, sent.iter());
        // Shuffled, with about one in three sent twice.
        let shuffled: Vec<Table> = (0..4)
            .map(|_| {
                let mut order: Vec<&Update> = sent.iter().collect();
                for u in &sent {
                    if rng.below(3) == 0 {
                        order.push(u);
                    }
                }
                for i in (1..order.len()).rev() {
                    let j = usize::try_from(rng.below(i as u64 + 1)).unwrap();
                    order.swap(i, j);
                }
                received(&clock, order.into_iter())
            })
            .collect();
        folded += in_order.shared_stats().folds;
        for k in 0..4 {
            for c in COUNTERS {
                let want = in_order.read(&key(k), c);
                for (n, t) in shuffled.iter().enumerate() {
                    assert_eq!(
                        t.read(&key(k), c),
                        want,
                        "round {round} key #{k} {c:?} shuffle {n}"
                    );
                }
                let parts: Vec<u64> = alone.iter().map(|t| t.read(&key(k), c)).collect();
                let (largest, sum) = (parts.iter().copied().max().unwrap(), parts.iter().sum());
                assert!(
                    want >= largest,
                    "round {round} key #{k} {c:?}: under a part"
                );
                // Each part rounds its own share of the bucket before down.
                assert!(
                    want <= sum + runs,
                    "round {round} key #{k} {c:?}: {want} over the sum {sum}"
                );
                if runs <= 2 {
                    assert!(want >= sum, "round {round} key #{k} {c:?}: not the sum");
                } else {
                    below_sum += u64::from(want < sum);
                }
            }
        }
    }
    assert!(
        folded > 50 && below_sum > 50,
        "folded {folded}, below the sum {below_sum}: the test checks nothing"
    );
}
