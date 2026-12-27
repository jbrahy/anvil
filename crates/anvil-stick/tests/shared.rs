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
/// apart, each sending its own counts and passing on the one place it
/// holds for the runs before it. Whatever order all of that arrives in, and
/// however often, every receiver reads the same; never less than the
/// largest incarnation alone and never more than their sum. Up to the quota
/// it is the sum exactly.
#[test]
fn incarnations_of_one_node_read_the_same_in_any_order() {
    let mut rng = Rng(0x2545_F491_4F6C_DD1D);
    let (mut folded, mut below_sum, mut passed_on) = (0, 0, 0);
    for round in 0..40 {
        let runs = 1 + rng.below(5);
        let clock = Arc::new(FakeClock::new(1_000_000 * MIN + rng.below(MIN)));
        let mut sent = updates_of_runs(&mut rng, &clock, runs);
        assert!(sent.len() > 20, "round {round}: {} updates", sent.len());
        // Each incarnation alone.
        let alone: Vec<Table> = (0..runs)
            .map(|i| {
                received(
                    &clock,
                    sent.iter().filter(|u| u.origin.incarnation == 100 + i),
                )
            })
            .collect();
        // What each later run passes on of the runs before it: it got them
        // back from a peer, holds them in one place (the larger count per
        // bucket, named for the latest of them), and its resync sends that.
        for i in 1..runs {
            let me = Origin {
                node: NodeId(0),
                incarnation: 100 + i,
            };
            let holder = Table::new_shared(spec(), clock.clone(), me);
            for u in sent.iter().filter(|u| u.origin.incarnation < 100 + i) {
                holder.merge(&remap(u.clone()));
            }
            let (mut cur, mut out) = (SnapshotCursor::default(), Vec::new());
            while !holder.snapshot(NodeId(1), &mut cur, 64, &mut out) {}
            passed_on += out.len();
            sent.extend(out.into_iter().map(|u| Update {
                aggregate: true,
                ..remap(u)
            }));
        }
        // All of them in the order sent.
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
        folded > 50 && below_sum > 50 && passed_on > 500,
        "folded {folded}, below the sum {below_sum}, passed on {passed_on}: the test checks nothing"
    );
}

/// Node `g` of `n` as node `x` numbers it: itself 0, the others 1 and up.
fn local(n: usize, x: usize, g: usize) -> NodeId {
    NodeId(u8::try_from((g + n - x) % n).unwrap())
}

/// One end of a link: its node of `n`, and its process's incarnation (the
/// one in its hello).
#[derive(Clone, Copy)]
struct End {
    node: usize,
    incarnation: u64,
}

/// What a peer link does with an update on its way from `from` to `to`,
/// among `n` nodes (`anvil-peers`, `link.rs`: `send_updates` on the sending
/// side, `apply` on the receiving one):
/// - only origins of the two ends cross, renumbered for the receiver; a
///   third node's origin is never relayed;
/// - a folded place named for the receiving process, or a later one, is
///   not sent;
/// - an origin naming the sender below its own incarnation is taken as a
///   passed-on place of earlier runs (`aggregate`), and one above it is
///   refused; an origin naming the receiver above its own is refused.
fn across(n: usize, from: End, to: End, mut u: Update) -> Option<Update> {
    let g = (from.node + usize::from(u.origin.node.0)) % n;
    if g == from.node {
        if u.origin.incarnation > from.incarnation {
            return None;
        }
        u.aggregate = u.origin.incarnation < from.incarnation;
    } else if g == to.node {
        if u.aggregate && u.origin.incarnation >= to.incarnation {
            return None;
        }
        if u.origin.incarnation > to.incarnation {
            return None;
        }
        u.aggregate = false;
    } else {
        return None;
    }
    u.origin.node = local(n, to.node, g);
    Some(u)
}

/// A whole resync from `from` to `to`, as on a link that just connected.
/// Returns what was merged, as the receiver got it.
fn resync(n: usize, (from, ft): (End, &Table), (to, tt): (End, &Table)) -> Vec<Update> {
    let mut cur = SnapshotCursor::default();
    let (mut out, mut merged) = (Vec::new(), Vec::new());
    loop {
        out.clear();
        let done = ft.snapshot(local(n, from.node, to.node), &mut cur, 7, &mut out);
        for u in out.drain(..) {
            if let Some(u) = across(n, from, to, u) {
                tt.merge(&u);
                merged.push(u);
            }
        }
        if done {
            return merged;
        }
    }
}

/// Three nodes in a full mesh: random counting, batches that are delayed,
/// reordered, duplicated and lost, and a rolling restart of two of them
/// inside the window. After a resync on every link, all three read the same
/// for every key and counter, and that is the two-bucket estimate over
/// every event counted anywhere: nothing lost to a restart, nothing counted
/// twice, no node relaying another's counts.
#[test]
fn three_tables_converge_through_loss_and_a_rolling_restart() {
    // From 20 s into a bucket, for about 70 s: the run ends in the next
    // bucket, where what the first processes counted still weighs.
    let start = 1_000_000 * MIN + 20_000;
    let clock = Arc::new(FakeClock::new(start));
    let new = |incarnation| {
        let me = Origin {
            node: NodeId(0),
            incarnation,
        };
        Table::new_shared(spec(), clock.clone(), me)
    };
    let mut tables = [new(100), new(200), new(300)];
    let mut runs = [100u64, 200, 300];
    let end = |runs: &[u64; 3], node: usize| End {
        node,
        incarnation: runs[node],
    };
    // In flight from node i to node j: `wire[i][j]`.
    let mut wire: [[Vec<Update>; 3]; 3] = Default::default();
    let mut rng = Rng(0xD1B5_4A32_D192_ED03);
    let (mut stored, mut dropped, mut duplicated) = (0, 0, 0);
    let mut events: Vec<(u64, usize, u64)> = Vec::new();
    for step in 0..2_400 {
        // Node 0 restarts a third of the way in, node 1 at two thirds.
        if step == 800 || step == 1_600 {
            let x = step / 800 - 1;
            // Its last counts reach both peers before it exits (a process
            // that exits mid-batch loses them, which is documented).
            for to in (0..3).filter(|&to| to != x) {
                resync(
                    3,
                    (end(&runs, x), &tables[x]),
                    (end(&runs, to), &tables[to]),
                );
            }
            runs[x] = 1_000 + step as u64;
            tables[x] = new(runs[x]);
            // Its links come up: a resync each way, on each.
            for o in (0..3).filter(|&o| o != x) {
                resync(3, (end(&runs, o), &tables[o]), (end(&runs, x), &tables[x]));
                resync(3, (end(&runs, x), &tables[x]), (end(&runs, o), &tables[o]));
            }
        }
        let side = usize::try_from(rng.below(3)).unwrap();
        let t = &tables[side];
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
                // One batch, fanned out to both links.
                let mut out = Vec::new();
                t.take_changed(usize::try_from(1 + rng.below(8)).unwrap(), &mut out);
                for to in (0..3).filter(|&to| to != side) {
                    let ends = (end(&runs, side), end(&runs, to));
                    let sent = out
                        .iter()
                        .cloned()
                        .filter_map(|u| across(3, ends.0, ends.1, u));
                    wire[side][to].extend(sent);
                }
            }
            6..=8 => {
                let to = (side + 1 + usize::try_from(rng.below(2)).unwrap()) % 3;
                let q = &mut wire[side][to];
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
                        stored += usize::from(tables[to].merge(&q[i]) == Merge::Stored);
                    }
                    _ => {
                        stored += usize::from(tables[to].merge(&q.swap_remove(i)) == Merge::Stored);
                    }
                }
            }
            _ => clock.advance(rng.below(600)),
        }
    }
    assert!(
        stored > 100 && dropped > 30 && duplicated > 30,
        "stored {stored}, dropped {dropped}, duplicated {duplicated}"
    );
    assert_eq!(
        clock.now_ms() / MIN,
        start / MIN + 1,
        "the run must end in the bucket after the one it began in"
    );
    // Whatever is still in flight is lost; one resync on every link.
    for from in 0..3 {
        for to in (0..3).filter(|&to| to != from) {
            let (f, t) = (end(&runs, from), end(&runs, to));
            resync(3, (f, &tables[from]), (t, &tables[to]));
        }
    }
    let now = clock.now_ms();
    let nb = now / MIN;
    let mut nonzero = 0;
    for k in 0..KEYS {
        for (ci, c) in COUNTERS.into_iter().enumerate() {
            let in_bucket = |bucket: u64| {
                let n = events
                    .iter()
                    .filter(|&&(ek, ec, t)| ek == k && ec == ci && t / MIN == bucket)
                    .count();
                u64::try_from(n).unwrap()
            };
            let (cur, prev) = (in_bucket(nb), in_bucket(nb - 1));
            let want = cur + prev * (MIN - now % MIN) / MIN;
            for (n, t) in tables.iter().enumerate() {
                assert_eq!(
                    t.read(&key(k), c),
                    want,
                    "key #{k} counter {c:?} on node {n} is not the sum of all three"
                );
            }
            nonzero += usize::from(want > 0);
        }
    }
    assert!(nonzero > 20, "the final reads are mostly zero ({nonzero})");
    for t in &tables {
        let s = t.shared_stats();
        assert_eq!((s.folds, s.origins_full, s.resets), (0, 0, 0));
    }
}

/// One running process in the model below.
struct Process {
    end: End,
    table: Table,
    /// When it started, as a count of processes started before it.
    started: u64,
}

/// One run of a node: what it counted, and when it began and ended.
#[derive(Default)]
struct Run {
    node: usize,
    /// The number of processes started when it exited; `None` while it runs.
    exited: Option<u64>,
    /// A newer process of its node started beside it (a binary upgrade), so
    /// it went on counting after that process had linked.
    drained: bool,
    /// Events per (key, counter index, bucket).
    counted: std::collections::HashMap<(u64, usize, u64), u64>,
}

/// The two-bucket estimate over events counted per bucket.
fn estimate_of(
    counted: &std::collections::HashMap<(u64, usize, u64), u64>,
    k: u64,
    ci: usize,
    now: u64,
) -> u64 {
    let nb = now / MIN;
    let at = |b: u64| counted.get(&(k, ci, b)).copied().unwrap_or(0);
    at(nb) + at(nb - 1) * (MIN - now % MIN) / MIN
}

const MODEL_KEYS: u64 = 3;

/// `n` honest nodes: counting, batches, restarts, binary upgrades with the
/// old process draining beside the new one, resyncs between any two
/// processes at any time, old deliveries arriving again, and time passing
/// through many windows. The invariant (N1):
///
/// - **Never above the truth.** After every step, on every process, every
///   read is at most the estimate over every event counted anywhere.
/// - **Never under a run.** With every batch delivered, every read is at
///   least the estimate over the events of any single run the process can
///   know all of: its own; a run of another node that is running or exited
///   while this process ran; and a run that exited before this process
///   started, unless it drained beside a newer process of its node.
///
/// The exception is the documented cost of a binary upgrade: the new
/// process never learns what the old one counts after it linked, no node
/// relays, so a process started after the drain learns only what the new
/// one held of it. The upper bound has no exception.
fn honest_nodes_stay_within_the_bounds(n: usize, seed: u64) {
    let mut rng = Rng(seed);
    let clock = Arc::new(FakeClock::new(1_000_000 * MIN + rng.below(MIN)));
    let mut runs: Vec<Run> = Vec::new();
    let mut total = Run::default();
    let start = |node: usize, runs: &mut Vec<Run>| -> Process {
        let incarnation = 100 + runs.len() as u64;
        let next_run = runs.len() as u64 + 1;
        runs.push(Run {
            node,
            ..Run::default()
        });
        let me = Origin {
            node: NodeId(0),
            incarnation,
        };
        Process {
            end: End { node, incarnation },
            table: Table::new_shared(spec(), clock.clone(), me),
            started: next_run,
        }
    };
    let mut live: Vec<Process> = (0..n).map(|node| start(node, &mut runs)).collect();
    // Deliveries made, to arrive again later: (receiver incarnation, update).
    let mut delivered: Vec<(u64, Update)> = Vec::new();
    let (mut restarts, mut upgrades, mut folds, mut replays) = (0, 0, 0u64, 0);

    // Every change `live[p]` has not sent yet, to every process of another node.
    let flush = |live: &[Process], p: usize, delivered: &mut Vec<(u64, Update)>| {
        let mut out = Vec::new();
        loop {
            out.clear();
            live[p].table.take_changed(64, &mut out);
            if out.is_empty() {
                return;
            }
            for q in live.iter().filter(|q| q.end.node != live[p].end.node) {
                for u in out.iter().cloned() {
                    if let Some(u) = across(n, live[p].end, q.end, u) {
                        q.table.merge(&u);
                        delivered.push((q.end.incarnation, u));
                    }
                }
            }
        }
    };
    let sync = |live: &[Process], p: usize, q: usize, delivered: &mut Vec<(u64, Update)>| {
        let got = resync(
            n,
            (live[p].end, &live[p].table),
            (live[q].end, &live[q].table),
        );
        delivered.extend(got.into_iter().map(|u| (live[q].end.incarnation, u)));
    };
    // A new process's links come up: a resync each way with every process
    // of the other nodes, in either order (the two race on a real link).
    let link = |live: &[Process], rng: &mut Rng, delivered: &mut Vec<(u64, Update)>| {
        let new = live.len() - 1;
        for q in (0..new).filter(|&q| live[q].end.node != live[new].end.node) {
            if rng.below(2) == 0 {
                sync(live, q, new, delivered);
                sync(live, new, q, delivered);
            } else {
                sync(live, new, q, delivered);
                sync(live, q, new, delivered);
            }
        }
    };

    for step in 0..5_000u64 {
        let p = usize::try_from(rng.below(live.len() as u64)).unwrap();
        let node = live[p].end.node;
        let of_node = live.iter().filter(|q| q.end.node == node).count();
        match rng.below(100) {
            0..=49 => {
                let (k, t) = (rng.below(MODEL_KEYS), &live[p].table);
                let ci = match rng.below(3) {
                    0 => {
                        t.track(&key(k));
                        0
                    }
                    1 => {
                        t.err(&key(k));
                        1
                    }
                    _ => {
                        let g = usize::try_from(rng.below(2)).unwrap();
                        t.inc_gpc(&key(k), g);
                        2 + g
                    }
                };
                let at = (k, ci, clock.now_ms() / MIN);
                let run = usize::try_from(live[p].end.incarnation - 100).unwrap();
                *runs[run].counted.entry(at).or_default() += 1;
                *total.counted.entry(at).or_default() += 1;
            }
            50..=64 => flush(&live, p, &mut delivered),
            65..=72 => {
                let q = usize::try_from(rng.below(live.len() as u64)).unwrap();
                if live[q].end.node != node {
                    sync(&live, p, q, &mut delivered);
                }
            }
            73..=82 => clock.advance(rng.below(4_000)),
            83..=90 => {
                // Something delivered before arrives again.
                if delivered.is_empty() {
                    continue;
                }
                let i = usize::try_from(rng.below(delivered.len() as u64)).unwrap();
                let (to, u) = &delivered[i];
                if let Some(q) = live.iter().find(|q| q.end.incarnation == *to) {
                    q.table.merge(u);
                    replays += 1;
                }
            }
            91..=92 if of_node == 1 => {
                // A restart: the process exits, a new one starts and links.
                flush(&live, p, &mut delivered);
                let old = live.remove(p);
                runs[usize::try_from(old.end.incarnation - 100).unwrap()].exited =
                    Some(runs.len() as u64);
                live.push(start(node, &mut runs));
                link(&live, &mut rng, &mut delivered);
                restarts += 1;
            }
            93..=94 if of_node == 1 => {
                // A binary upgrade: the new process links beside the old one.
                runs[usize::try_from(live[p].end.incarnation - 100).unwrap()].drained = true;
                live.push(start(node, &mut runs));
                link(&live, &mut rng, &mut delivered);
                upgrades += 1;
            }
            95..=99 if of_node == 2 => {
                // The older process of an upgrade ends its drain.
                let old = (0..live.len())
                    .filter(|&q| live[q].end.node == node)
                    .min_by_key(|&q| live[q].end.incarnation)
                    .unwrap();
                flush(&live, old, &mut delivered);
                let old = live.remove(old);
                runs[usize::try_from(old.end.incarnation - 100).unwrap()].exited =
                    Some(runs.len() as u64);
            }
            _ => {}
        }
        if delivered.len() > 4_000 {
            delivered.drain(..2_000);
        }
        let now = clock.now_ms();
        for q in &live {
            for k in 0..MODEL_KEYS {
                for (ci, c) in COUNTERS.into_iter().enumerate() {
                    let (read, truth) = (
                        q.table.read(&key(k), c),
                        estimate_of(&total.counted, k, ci, now),
                    );
                    assert!(
                        read <= truth,
                        "{n} nodes, seed {seed:#x}, step {step}: node {} run {} reads {read} \
                         for key #{k} {c:?}, above the true {truth}",
                        q.end.node,
                        q.end.incarnation
                    );
                }
            }
        }
        if step % 40 != 39 {
            continue;
        }
        // With every batch delivered: never under a run it can know of.
        for p in 0..live.len() {
            flush(&live, p, &mut delivered);
        }
        for q in &live {
            for (r, run) in runs.iter().enumerate() {
                let r = 100 + r as u64;
                let other = run.node != q.end.node;
                let known = r == q.end.incarnation
                    // Still running, or it exited while `q` ran: `q` had
                    // its last batch from the process itself.
                    || other && run.exited.is_none_or(|at| at >= q.started)
                    // It exited before `q` started and no newer process
                    // of its node ran beside it: its successor got all of
                    // it back and passes it on.
                    || !run.drained && run.exited.is_some_and(|at| at < q.started);
                if !known {
                    continue;
                }
                for k in 0..MODEL_KEYS {
                    for (ci, c) in COUNTERS.into_iter().enumerate() {
                        let (read, least) = (
                            q.table.read(&key(k), c),
                            estimate_of(&run.counted, k, ci, now),
                        );
                        assert!(
                            read >= least,
                            "{n} nodes, seed {seed:#x}, step {step}: node {} run {} reads {read} \
                             for key #{k} {c:?}, under the {least} of node {} run {r}",
                            q.end.node,
                            q.end.incarnation,
                            run.node
                        );
                    }
                }
            }
            folds += q.table.shared_stats().folds;
            assert_eq!(q.table.shared_stats().origins_full, 0);
        }
    }
    assert!(
        restarts > 20 && upgrades > 20 && folds > 100 && replays > 50,
        "{n} nodes, seed {seed:#x}: {restarts} restarts, {upgrades} upgrades, {folds} folds, \
         {replays} replays: the test checks nothing"
    );
}

#[test]
fn two_honest_nodes_never_read_above_the_truth_or_under_a_run() {
    for seed in [
        0x9E37_79B9_7F4A_7C15,
        0xBF58_476D_1CE4_E5B9,
        0x94D0_49BB_1331_11EB,
    ] {
        honest_nodes_stay_within_the_bounds(2, seed);
    }
}

#[test]
fn three_honest_nodes_never_read_above_the_truth_or_under_a_run() {
    for seed in [
        0x2545_F491_4F6C_DD1D,
        0xD6E8_FEB8_6659_FD93,
        0xA076_1D64_78BD_642F,
    ] {
        honest_nodes_stay_within_the_bounds(3, seed);
    }
}
