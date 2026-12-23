//! Shared tables: one window per counter per origin, merged from peers.
//!
//! An origin is one running process (a node plus an incarnation). This
//! process only raises its own origin; a peer's update is stored for its
//! origin when it is newer, per bucket the larger count, so duplicates and
//! reordering change nothing and nothing received lowers a read. The one
//! exception is a stored window found more than one bucket ahead of local
//! time (a backwards clock step), which is reset and counted.
//!
//! An entry holds at most [`ORIGINS_PER_NODE`] origins of one node, so no
//! node can take another's room. When a node's next incarnation arrives at
//! that quota, an aged one goes first; otherwise the node's two lowest
//! incarnations are folded into one place, per bucket the larger count. That
//! place reads at least what the larger of its parts read, and at most their
//! sum: a node restarted more often than its quota inside one window is
//! undercounted by the smaller part, and only that node's counts are touched.
//!
//! A process holds its own node's earlier incarnations in one such folded
//! place and passes it on in a resync. A receiver must know it for what it
//! is ([`Update::aggregate`]) and fold every place it covers into it: taken
//! as one run's own count it would stand beside the runs it already holds,
//! and a read would be above what was counted. With that, for honest nodes
//! no read is above the sum of what every process counted.
//!
//! The table never sees node names: the caller assigns each node a
//! [`NodeId`], and `NodeId(0)` is this node.
use crate::Clock;
use crate::table::{Counter, Key, Table, TableSpec};
use crate::window::{SharedWindow, estimate};
use std::collections::VecDeque;
use std::sync::Arc;
use std::sync::atomic::Ordering;

/// Most origins one entry holds, this process's own included: 8 nodes with
/// [`ORIGINS_PER_NODE`] each.
pub const MAX_ORIGINS: usize = 16;

/// Most origins of one node in one entry: two processes of it during a
/// binary upgrade, or the running one and the one before a restart. For this
/// node that is this process's own origin, which nothing replaces, and one
/// earlier incarnation.
pub const ORIGINS_PER_NODE: usize = 2;

/// A node, as an index into the caller's node list; `NodeId(0)` is this node.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct NodeId(pub u8);

/// One running process: its node and the Unix milliseconds it started at.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub struct Origin {
    pub node: NodeId,
    pub incarnation: u64,
}

/// A counter that is shared: rates and gpcs, never conn_cur.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum SharedCounter {
    Req,
    Err,
    Gpc(u8),
}

/// One origin's window for one counter of one key, as sent on the wire.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct Update {
    pub key: Key,
    pub origin: Origin,
    pub counter: SharedCounter,
    pub bucket: u64,
    pub cur: u64,
    pub prev: u64,
    /// The window may hold several incarnations of the origin's node, every
    /// one at or below the origin's own, per bucket the larger count. It is
    /// not one process's own count.
    ///
    /// Out of [`Table::snapshot`]: the place is a folded one. Into
    /// [`Table::merge`]: the caller's judgment (the wire does not carry
    /// it); a link sets it for an update that names the sending node with
    /// an incarnation below the sending process's own, which that process
    /// can only hold as the one place of its node's earlier runs.
    pub aggregate: bool,
}

/// What [`Table::merge`] did with an update.
#[derive(Debug, PartialEq, Eq)]
pub enum Merge {
    /// Stored: something rose (or the window moved to a newer bucket).
    Stored,
    /// Not stored and nothing changed: older or equal to what is held, empty,
    /// nothing a read at local time or later could see, or a shard full of
    /// open connections had no room.
    Stale,
    /// More than one bucket ahead of local time; ignored and counted.
    TooFarAhead,
    /// The entry already holds [`MAX_ORIGINS`] origins and none has aged out;
    /// refused and counted. Not reachable while at most 8 node ids are
    /// alive in an entry, because each holds at most [`ORIGINS_PER_NODE`].
    OriginsFull,
    /// The table does not store this counter, or is not shared.
    UnknownCounter,
}

/// Where a [`Table::snapshot`] continues. Start from `SnapshotCursor::default()`.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct SnapshotCursor {
    shard: usize,
    slot: usize,
    /// Updates of the entry at `slot` already returned.
    skip: usize,
}

/// Shared-table events since the table was made. Numbers only.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SharedStats {
    /// Updates refused because an entry held [`MAX_ORIGINS`] live origins
    /// (more than 8 node ids alive in one entry; a node's own quota folds
    /// instead of refusing).
    pub origins_full: u64,
    /// Updates ignored for being more than one bucket ahead of local time.
    pub too_far_ahead: u64,
    /// Stored windows reset for being more than one bucket ahead of local time.
    pub resets: u64,
    /// Times an origin lost its own place to its node's quota and was
    /// folded into another incarnation's, by the larger count per bucket.
    pub folds: u64,
    /// Entries changed by this process and not yet taken by `take_changed`.
    pub changed_pending: usize,
}

/// Which window index each shared counter uses, fixed at construction.
pub(crate) struct SharedLayout {
    /// Window length per window index.
    wms: Box<[u64]>,
    req: Option<usize>,
    err: Option<usize>,
    gpc0: usize,
    gpc_n: usize,
}

impl SharedLayout {
    fn index(&self, c: SharedCounter) -> Option<usize> {
        match c {
            SharedCounter::Req => self.req,
            SharedCounter::Err => self.err,
            SharedCounter::Gpc(g) => {
                let g = usize::from(g);
                (g < self.gpc_n).then_some(self.gpc0 + g)
            }
        }
    }

    fn counter(&self, idx: usize) -> SharedCounter {
        if Some(idx) == self.req {
            SharedCounter::Req
        } else if Some(idx) == self.err {
            SharedCounter::Err
        } else {
            SharedCounter::Gpc(u8::try_from(idx - self.gpc0).unwrap_or(u8::MAX))
        }
    }
}

/// One origin's windows for one entry.
struct Contribution {
    node: NodeId,
    /// Holds more than one incarnation of `node`: every one seen at or
    /// below `incarnation` since the fold, per bucket the larger count.
    folded: bool,
    incarnation: u64,
    w: Box<[SharedWindow]>,
}

impl Contribution {
    fn new(origin: Origin, n: usize) -> Self {
        Contribution {
            node: origin.node,
            folded: false,
            incarnation: origin.incarnation,
            w: vec![SharedWindow::default(); n].into_boxed_slice(),
        }
    }

    fn origin(&self) -> Origin {
        Origin {
            node: self.node,
            incarnation: self.incarnation,
        }
    }

    fn aged(&self, now: u64, wms: &[u64]) -> bool {
        self.w.iter().zip(wms).all(|(w, &ms)| w.aged(now, ms))
    }
}

/// Where an update's origin lives in its entry.
enum Place {
    /// A place of its own: its window takes the update when it is newer.
    Own(usize),
    /// A place shared with other incarnations of its node: per bucket, the
    /// larger count.
    Folded(usize),
    /// The entry holds [`MAX_ORIGINS`] live origins.
    Full,
}

/// Finds or makes the place for `o` in an entry's origins (never empty:
/// index 0 is this process's own, and is never folded, replaced or moved).
///
/// A node holds at most [`ORIGINS_PER_NODE`] places; index 0 counts as one
/// of this node's. Past that, an aged place of the node is reused, and
/// otherwise the node's two lowest incarnations (the new one included)
/// share one place. A folded place holds every incarnation at or below its
/// own, so a lower one always goes there and is never counted twice.
///
/// An `aggregate` update is such a folded place, passed on by a later
/// process of the node: it may hold any incarnation at or below `o`'s. So
/// every place of the node at or below `o` joins it in one folded place
/// first. Kept beside them it would count a run twice; kept as one run's own
/// count it would stand beside the runs it already holds. An unfolded place
/// therefore only ever holds what its own process sent of itself.
fn place(
    origins: &mut Vec<Contribution>,
    o: Origin,
    aggregate: bool,
    windows: usize,
    now: u64,
    wms: &[u64],
    tally: &mut SharedTally,
) -> Place {
    if origins.first().is_some_and(|c| c.origin() == o) {
        return Place::Own(0);
    }
    // This node's earlier incarnations have one place whatever they are.
    let this_node = origins.first().is_some_and(|c| c.node == o.node);
    if !aggregate || this_node {
        return place_one(origins, o, windows, now, wms, tally);
    }
    let covers = |c: &Contribution| c.node == o.node && c.folded && c.incarnation >= o.incarnation;
    if let Some(j) = origins.iter().skip(1).position(covers) {
        return Place::Folded(j + 1);
    }
    let below = |c: &Contribution| c.node == o.node && c.incarnation <= o.incarnation;
    let Some(first) = origins.iter().skip(1).position(below).map(|j| j + 1) else {
        // Every place of the node is above it and holds one process: the
        // usual rules find or make the place, which is a fold from the start.
        return match place_one(origins, o, windows, now, wms, tally) {
            Place::Own(j) if j != 0 => {
                origins[j].folded = true;
                Place::Folded(j)
            }
            other => other,
        };
    };
    // From the back, so `first` keeps its index.
    for j in (first + 1..origins.len()).rev() {
        if !below(&origins[j]) {
            continue;
        }
        let moved = origins.remove(j);
        fold_into(&mut origins[first], &moved, now, wms, tally);
        tally.folds = tally.folds.saturating_add(1);
    }
    let into = &mut origins[first];
    into.incarnation = o.incarnation;
    into.folded = true;
    Place::Folded(first)
}

/// Folds `from`'s windows into `into`'s, per bucket the larger count.
fn fold_into(
    into: &mut Contribution,
    from: &Contribution,
    now: u64,
    wms: &[u64],
    tally: &mut SharedTally,
) {
    for ((w, m), &ms) in into.w.iter_mut().zip(from.w.iter()).zip(wms) {
        let mut m = *m;
        // A window a backwards clock step left far ahead would carry the
        // other's counts out of sight with it.
        for x in [&mut *w, &mut m] {
            if x.normalize(now, ms) {
                tally.resets = tally.resets.saturating_add(1);
            }
        }
        w.fold(&m);
    }
}

/// [`place`] for an update that is one process's own count, or names this
/// node.
fn place_one(
    origins: &mut Vec<Contribution>,
    o: Origin,
    windows: usize,
    now: u64,
    wms: &[u64],
    tally: &mut SharedTally,
) -> Place {
    let mut held = [0usize; ORIGINS_PER_NODE];
    let mut n = 0;
    for (j, c) in origins.iter().enumerate().skip(1) {
        if c.node != o.node {
            continue;
        }
        if c.incarnation == o.incarnation {
            return if c.folded {
                Place::Folded(j)
            } else {
                Place::Own(j)
            };
        }
        if c.folded && o.incarnation < c.incarnation {
            return Place::Folded(j);
        }
        if n < held.len() {
            held[n] = j;
            n += 1;
        }
    }
    let own = usize::from(origins.first().is_some_and(|c| c.node == o.node));
    if n + own < ORIGINS_PER_NODE {
        if origins.len() < MAX_ORIGINS {
            origins.push(Contribution::new(o, windows));
            return Place::Own(origins.len() - 1);
        }
        // More than 8 node ids alive in one entry. Never this process's own.
        let aged = origins.iter().skip(1).position(|c| c.aged(now, wms));
        let Some(j) = aged.map(|j| j + 1) else {
            tally.origins_full = tally.origins_full.saturating_add(1);
            return Place::Full;
        };
        origins[j] = Contribution::new(o, windows);
        return Place::Own(j);
    }
    let held = &held[..n];
    if let Some(&j) = held.iter().find(|&&j| origins[j].aged(now, wms)) {
        origins[j] = Contribution::new(o, windows);
        return Place::Own(j);
    }
    let Some(&low) = held.iter().min_by_key(|&&j| origins[j].incarnation) else {
        // Not reachable: the quota is at least one place beside index 0.
        tally.origins_full = tally.origins_full.saturating_add(1);
        return Place::Full;
    };
    tally.folds = tally.folds.saturating_add(1);
    let high = held.iter().copied().find(|&j| j != low);
    match high {
        // Above both: the two held share the lower one's place, and the
        // new incarnation takes the other.
        Some(high) if o.incarnation > origins[high].incarnation => {
            let moved = std::mem::replace(&mut origins[high], Contribution::new(o, windows));
            let into = &mut origins[low];
            fold_into(into, &moved, now, wms, tally);
            into.incarnation = moved.incarnation;
            into.folded = true;
            Place::Own(high)
        }
        // Otherwise the new one shares the lowest place, named for the
        // higher of the two.
        _ => {
            let into = &mut origins[low];
            into.incarnation = into.incarnation.max(o.incarnation);
            into.folded = true;
            Place::Folded(low)
        }
    }
}

/// One entry's origins. `origins[0]` is this process; empty when the slot is free.
#[derive(Default)]
struct Slot {
    origins: Vec<Contribution>,
    /// In the shard's changed list (at most once).
    in_list: bool,
    /// Changed by this process since last taken; cleared when the entry goes.
    dirty: bool,
}

#[derive(Default)]
struct SharedTally {
    origins_full: u64,
    too_far_ahead: u64,
    resets: u64,
    folds: u64,
    pending: usize,
}

/// A shard's shared state, by node index, under the shard's lock.
pub(crate) struct SideShard {
    me: Origin,
    windows: usize,
    slots: Vec<Slot>,
    /// Node indexes changed by this process; each at most once.
    changed: VecDeque<usize>,
    tally: SharedTally,
}

impl SideShard {
    fn new(me: Origin, windows: usize) -> Self {
        SideShard {
            me,
            windows,
            slots: Vec::new(),
            changed: VecDeque::new(),
            tally: SharedTally::default(),
        }
    }

    /// A new entry at node index `i`: only this process's origin, empty.
    pub(crate) fn init(&mut self, i: usize) {
        if self.slots.len() <= i {
            self.slots.resize_with(i + 1, Slot::default);
        }
        let slot = &mut self.slots[i];
        slot.origins = vec![Contribution::new(self.me, self.windows)];
        slot.dirty = false;
    }

    /// The entry at `i` is gone, with all its origins. It stays in the
    /// changed list if it is there (so the list never holds an index twice)
    /// but is no longer dirty, so it is skipped.
    pub(crate) fn clear(&mut self, i: usize) {
        if let Some(slot) = self.slots.get_mut(i) {
            slot.origins = Vec::new();
            if slot.dirty {
                slot.dirty = false;
                self.tally.pending = self.tally.pending.saturating_sub(1);
            }
        }
    }
}

impl Table {
    /// A table whose rates and gpcs are shared with peers. `clock` should be
    /// a [`crate::WallClock`] so nodes agree on bucket numbers; `me` is this
    /// process's origin.
    pub fn new_shared(spec: TableSpec, clock: Arc<dyn Clock>, me: Origin) -> Table {
        let mut t = Table::new(spec, clock);
        let l = t.layout;
        let mut wms = Vec::new();
        let mut slot = |w: u64| {
            wms.push(w);
            wms.len() - 1
        };
        let req = l.req.map(&mut slot);
        let err = l.err.map(&mut slot);
        let gpc0 = wms.len();
        wms.extend(std::iter::repeat_n(l.gpc_w, l.gpc_n));
        let windows = wms.len();
        for shard in &mut t.shards {
            shard.get_mut().side = Some(Box::new(SideShard::new(me, windows)));
        }
        t.shared = Some(SharedLayout {
            wms: wms.into_boxed_slice(),
            req,
            err,
            gpc0,
            gpc_n: l.gpc_n,
        });
        t
    }

    pub fn is_shared(&self) -> bool {
        self.shared.is_some()
    }

    /// Applies a received update. Never lowers what a read returns, except the reset in `view_shared`
    /// and a fold.
    ///
    /// A fold (see [`ORIGINS_PER_NODE`]) replaces the sum of two incarnations
    /// of the update's own node by the larger count per bucket. It happens
    /// only when that node's own update names an incarnation above both it
    /// holds, or is an [`Update::aggregate`] at or above both, so a node can
    /// make only its own counts read less, and never less than the largest
    /// of them. This node's earlier incarnations have
    /// one place from the start, so nothing received lowers them.
    ///
    /// The table cannot tell who sent an update: that a peer sends only its
    /// own origins and this node's is the caller's rule to enforce.
    pub fn merge(&self, u: &Update) -> Merge {
        let Some(sl) = &self.shared else {
            return Merge::UnknownCounter;
        };
        let Some(idx) = sl.index(u.counter) else {
            return Merge::UnknownCounter;
        };
        let wms = sl.wms[idx];
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let nb = now / wms;
        let mut s = self.shard(&u.key).lock();
        let shard = &mut *s;
        let Some(side) = shard.side.as_deref_mut() else {
            return Merge::UnknownCounter;
        };
        if u.bucket > nb.saturating_add(1) {
            side.tally.too_far_ahead = side.tally.too_far_ahead.saturating_add(1);
            return Merge::TooFarAhead;
        }
        // Judged by the read path's own rules, so the two cannot disagree.
        let sent = SharedWindow::received(u.bucket, u.cur, u.prev);
        // Nothing a read at `now` or later could see: never worth an entry.
        if sent.aged(now, wms) {
            return Merge::Stale;
        }
        s.sweep(now, expire);
        let Some(i) = s.find_or_insert(&u.key, now, expire, &self.layout) else {
            return Merge::Stale;
        };
        let shard = &mut *s;
        let Some(side) = shard.side.as_deref_mut() else {
            return Merge::UnknownCounter;
        };
        let origins = &mut side.slots[i].origins;
        let (j, folded) = match place(
            origins,
            u.origin,
            u.aggregate,
            side.windows,
            now,
            &sl.wms,
            &mut side.tally,
        ) {
            Place::Own(j) => (j, false),
            Place::Folded(j) => (j, true),
            Place::Full => return Merge::OriginsFull,
        };
        let w = &mut origins[j].w[idx];
        if w.normalize(now, wms) {
            side.tally.resets = side.tally.resets.saturating_add(1);
        }
        let rose = if folded {
            // Several incarnations' windows move apart, so an older bucket
            // is not stale here as it is for one origin.
            w.fold(&sent)
        } else {
            w.merge(u.bucket, u.cur, u.prev)
        };
        if !rose {
            return Merge::Stale;
        }
        s.touch(i, now);
        Merge::Stored
    }

    /// Up to `max` updates for entries this process changed since the last call (its own origin only).
    ///
    /// An entry's updates (one per shared counter it has counted) are never
    /// split: an entry that does not fit waits for the next call, so `max`
    /// must be at least the table's number of shared counters for every entry
    /// to be taken. Locks one shard at a time and looks at no more than `max`
    /// entries of the changed lists.
    pub fn take_changed(&self, max: usize, out: &mut Vec<Update>) {
        let Some(sl) = &self.shared else {
            return;
        };
        let now = self.clock.now_ms();
        let n = self.shards.len();
        let start = self.take_from.fetch_add(1, Ordering::Relaxed) % n;
        let (limit, mut budget) = (out.len().saturating_add(max), max);
        for k in 0..n {
            let mut s = self.shards[(start + k) % n].lock();
            let shard = &mut *s;
            let Some(side) = shard.side.as_deref_mut() else {
                return;
            };
            while let Some(&i) = side.changed.front() {
                if budget == 0 {
                    return;
                }
                let slot = &mut side.slots[i];
                if !slot.dirty {
                    // The entry went after it changed.
                    side.changed.pop_front();
                    slot.in_list = false;
                    budget -= 1;
                    continue;
                }
                let mine = &mut slot.origins[0];
                for (w, &ms) in mine.w.iter_mut().zip(sl.wms.iter()) {
                    if w.normalize(now, ms) {
                        side.tally.resets = side.tally.resets.saturating_add(1);
                    }
                }
                let live = |w: &SharedWindow, ms: u64| !w.is_empty() && !w.aged(now, ms);
                let count = mine
                    .w
                    .iter()
                    .zip(sl.wms.iter())
                    .filter(|&(w, &ms)| live(w, ms))
                    .count();
                if out.len() + count > limit {
                    return;
                }
                side.changed.pop_front();
                slot.in_list = false;
                slot.dirty = false;
                side.tally.pending = side.tally.pending.saturating_sub(1);
                budget -= 1;
                let key = Key::from(&*shard.nodes[i].key);
                for (idx, (w, &ms)) in mine.w.iter().zip(sl.wms.iter()).enumerate() {
                    if live(w, ms) {
                        out.push(update(sl, &key, (mine.origin(), false), idx, w));
                    }
                }
            }
        }
    }

    /// Full contents for a resync, from `cursor`: this process's origin, this node's earlier
    /// incarnations, and every origin of `for_node`.
    ///
    /// The earlier incarnations are what this node counted before a restart,
    /// which it only holds because a peer returned them. A node that
    /// restarted since can learn them from nobody else: no node relays
    /// another's counts.
    ///
    /// Returns true when the walk is done, false while more remains. Adds at
    /// most `max` updates and looks at no more than `max` entries (at least
    /// one) per call, locking one shard at a time; an entry larger than `max`
    /// is continued on the next call. Entries made or removed during the walk
    /// may be missed or sent twice; both are harmless. So is an entry whose
    /// origins are folded together between two calls: one window can be skipped
    /// or repeated in that pass.
    pub fn snapshot(
        &self,
        for_node: NodeId,
        cursor: &mut SnapshotCursor,
        max: usize,
        out: &mut Vec<Update>,
    ) -> bool {
        let Some(sl) = &self.shared else {
            return true;
        };
        let now = self.clock.now_ms();
        let limit = out.len().saturating_add(max);
        let mut visits = max.max(1);
        while cursor.shard < self.shards.len() {
            let mut s = self.shards[cursor.shard].lock();
            let shard = &mut *s;
            let Some(side) = shard.side.as_deref_mut() else {
                return true;
            };
            while cursor.slot < side.slots.len() {
                if visits == 0 {
                    return false;
                }
                visits -= 1;
                let slot = &mut side.slots[cursor.slot];
                let mut key = None;
                let mut n = 0;
                for (j, c) in slot.origins.iter_mut().enumerate() {
                    let mine = c.node == side.me.node && c.incarnation < side.me.incarnation;
                    if j != 0 && c.node != for_node && !mine {
                        continue;
                    }
                    let origin = (c.origin(), c.folded);
                    for (idx, (w, &ms)) in c.w.iter_mut().zip(sl.wms.iter()).enumerate() {
                        // Positions count every window looked at, sent or
                        // not, so one emptying between calls shifts nothing.
                        n += 1;
                        if n <= cursor.skip {
                            continue;
                        }
                        if w.normalize(now, ms) {
                            side.tally.resets = side.tally.resets.saturating_add(1);
                        }
                        if w.is_empty() || w.aged(now, ms) {
                            continue;
                        }
                        if out.len() >= limit {
                            cursor.skip = n - 1;
                            return false;
                        }
                        let key =
                            key.get_or_insert_with(|| Key::from(&*shard.nodes[cursor.slot].key));
                        out.push(update(sl, key, origin, idx, w));
                    }
                }
                cursor.slot += 1;
                cursor.skip = 0;
            }
            drop(s);
            cursor.shard += 1;
            cursor.slot = 0;
        }
        true
    }

    pub fn shared_stats(&self) -> SharedStats {
        let mut out = SharedStats::default();
        for shard in &self.shards {
            let s = shard.lock();
            if let Some(side) = s.side.as_deref() {
                let t = &side.tally;
                out.origins_full = out.origins_full.saturating_add(t.origins_full);
                out.too_far_ahead = out.too_far_ahead.saturating_add(t.too_far_ahead);
                out.resets = out.resets.saturating_add(t.resets);
                out.folds = out.folds.saturating_add(t.folds);
                out.changed_pending += t.pending;
            }
        }
        out
    }

    /// Counts one event for this process's origin.
    pub(crate) fn add_own(&self, key: &Key, c: SharedCounter) {
        let Some(sl) = &self.shared else {
            return;
        };
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let mut s = self.shard(key).lock();
        s.sweep(now, expire);
        let Some(i) = s.find_or_insert(key, now, expire, &self.layout) else {
            return;
        };
        if let Some(idx) = sl.index(c) {
            let shard = &mut *s;
            let Some(side) = shard.side.as_deref_mut() else {
                return;
            };
            let slot = &mut side.slots[i];
            let (w, ms) = (&mut slot.origins[0].w[idx], sl.wms[idx]);
            if w.normalize(now, ms) {
                side.tally.resets = side.tally.resets.saturating_add(1);
            }
            w.add(now, ms);
            if !slot.dirty {
                slot.dirty = true;
                side.tally.pending += 1;
                if !slot.in_list {
                    slot.in_list = true;
                    side.changed.push_back(i);
                }
            }
            let t = &mut shard.tally;
            match c {
                SharedCounter::Req => t.req = t.req.saturating_add(1),
                SharedCounter::Err => t.err = t.err.saturating_add(1),
                SharedCounter::Gpc(g) => {
                    let g = usize::from(g);
                    if t.gpc.len() <= g {
                        t.gpc.resize(g + 1, 0);
                    }
                    t.gpc[g] = t.gpc[g].saturating_add(1);
                }
            }
        }
        s.touch(i, now);
    }

    /// Reads a counter: the sum over every origin, then the two-bucket estimate.
    pub(crate) fn read_shared(&self, key: &Key, counter: Counter) -> u64 {
        let Some(sl) = &self.shared else {
            return 0;
        };
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let mut s = self.shard(key).lock();
        let Some(&i) = s.map.get(key.as_bytes()) else {
            return 0;
        };
        if s.expired(i, now, expire) {
            return 0;
        }
        let idx = match counter {
            Counter::ConnCur => return s.nodes[i].entry.conn,
            Counter::ReqRate => sl.req,
            Counter::ErrRate => sl.err,
            Counter::Gpc(n) => u8::try_from(n)
                .ok()
                .and_then(|g| sl.index(SharedCounter::Gpc(g))),
        };
        let Some(idx) = idx else {
            return 0;
        };
        let ms = sl.wms[idx];
        let Some(side) = s.side.as_deref_mut() else {
            return 0;
        };
        let (mut cur, mut prev) = (0u64, 0u64);
        for c in &mut side.slots[i].origins {
            let w = &mut c.w[idx];
            if w.normalize(now, ms) {
                side.tally.resets = side.tally.resets.saturating_add(1);
            }
            let (c, p) = w.view_shared(now, ms);
            cur = cur.saturating_add(c);
            prev = prev.saturating_add(p);
        }
        estimate(cur, prev, now, ms)
    }
}

fn update(
    sl: &SharedLayout,
    key: &Key,
    (origin, aggregate): (Origin, bool),
    idx: usize,
    w: &SharedWindow,
) -> Update {
    Update {
        key: key.clone(),
        origin,
        aggregate,
        counter: sl.counter(idx),
        bucket: w.bucket,
        cur: w.cur,
        prev: w.prev,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{CounterSpec, FakeClock};

    const MIN: u64 = 60_000;
    /// The start of a bucket, so reads at it weigh `prev` fully.
    const T0: u64 = 1_000_000 * MIN;
    const B0: u64 = T0 / MIN;
    const ME: Origin = Origin {
        node: NodeId(0),
        incarnation: 2,
    };
    const EDGE_B: NodeId = NodeId(1);
    const EDGE_C: NodeId = NodeId(2);

    /// The sizes `validate -v` costs a shared entry from (`anvil_policy`'s
    /// `SHARED_ENTRY_BYTES`, `ORIGIN_BYTES` and `SHARED_WINDOW_BYTES`).
    /// Regression caught: a field added to one of these makes that estimate
    /// too low with nothing to show for it.
    #[test]
    fn the_layout_the_memory_estimate_assumes() {
        use std::mem::size_of;
        assert_eq!(size_of::<SharedWindow>(), 32);
        assert_eq!(size_of::<Contribution>(), 32);
        assert_eq!(size_of::<Slot>(), 32);
    }

    fn b(incarnation: u64) -> Origin {
        Origin {
            node: EDGE_B,
            incarnation,
        }
    }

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

    fn shared(size: usize) -> (Table, Arc<FakeClock>) {
        let clock = Arc::new(FakeClock::new(T0));
        (
            Table::new_shared(spec(size, 10 * MIN), clock.clone(), ME),
            clock,
        )
    }

    /// Entries for a table that must never evict in a test: every shard
    /// holds more keys than any test here uses. Keys land in shards by a
    /// per-table random hash, so in a smaller table two keys can meet in a
    /// shard with room for one and the second evicts the first.
    const ROOMY: usize = 64 * 64;
    /// Most keys one test may put in a roomy table.
    const ROOMY_KEYS: usize = 64;

    fn roomy_spec(expire_ms: u64) -> TableSpec {
        spec(ROOMY, expire_ms)
    }

    /// A shared table none of whose shards can fill, for every test that is
    /// not about eviction.
    fn roomy() -> (Table, Arc<FakeClock>) {
        let (t, clock) = shared(ROOMY);
        assert!(
            t.stats().capacity / t.shards.len() >= ROOMY_KEYS,
            "a shard could fill and evict a test key"
        );
        (t, clock)
    }

    fn key(n: u64) -> Key {
        Key::from(n.to_be_bytes().to_vec())
    }

    fn up(k: u64, origin: Origin, bucket: u64, cur: u64, prev: u64) -> Update {
        Update {
            key: key(k),
            origin,
            aggregate: false,
            counter: SharedCounter::Req,
            bucket,
            cur,
            prev,
        }
    }

    fn req(t: &Table, k: u64) -> u64 {
        t.read(&key(k), Counter::ReqRate)
    }

    #[test]
    fn read_sums_every_origin() {
        let (t, _) = roomy();
        assert!(t.is_shared());
        for _ in 0..30 {
            t.track(&key(1));
        }
        assert_eq!(t.merge(&up(1, b(5), B0, 50, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(1, b(4), B0, 20, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 100);
        // An unshared table is not shared and refuses merges.
        let plain = Table::new(spec(10, MIN), Arc::new(FakeClock::new(T0)));
        assert!(!plain.is_shared());
        assert_eq!(plain.merge(&up(1, b(5), B0, 1, 0)), Merge::UnknownCounter);
    }

    #[test]
    fn merge_keeps_the_newer_window() {
        let (t, c) = roomy();
        assert_eq!(t.merge(&up(1, b(1), B0, 10, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 10);
        // Same bucket, higher cur wins.
        assert_eq!(t.merge(&up(1, b(1), B0, 12, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 12);
        // Higher bucket wins.
        c.set(T0 + MIN);
        assert_eq!(t.merge(&up(1, b(1), B0 + 1, 3, 12)), Merge::Stored);
        assert_eq!(req(&t, 1), 15);
    }

    #[test]
    fn duplicate_and_reordered_updates_change_nothing() {
        let ups = [
            up(1, b(1), B0, 5, 0),
            up(1, b(1), B0, 8, 0),
            up(1, b(1), B0 + 1, 2, 8),
        ];
        let (fwd, c1) = roomy();
        let (rev, c2) = roomy();
        c1.set(T0 + MIN);
        c2.set(T0 + MIN);
        for u in &ups {
            fwd.merge(u);
        }
        for u in ups.iter().rev().chain(ups.iter()).chain(ups.iter().rev()) {
            rev.merge(u);
        }
        assert_eq!(req(&fwd, 1), 10);
        assert_eq!(req(&rev, 1), 10);
        for u in &ups {
            assert_eq!(fwd.merge(u), Merge::Stale);
            assert_eq!(rev.merge(u), Merge::Stale);
        }
        assert_eq!(req(&fwd, 1), 10);
    }

    #[test]
    fn a_peer_cannot_lower_a_count() {
        let (t, _) = roomy();
        assert_eq!(t.merge(&up(1, b(1), B0, 10, 4)), Merge::Stored);
        assert_eq!(req(&t, 1), 14);
        assert_eq!(t.merge(&up(1, b(1), B0, 7, 4)), Merge::Stale);
        assert_eq!(t.merge(&up(1, b(1), B0, 10, 0)), Merge::Stale);
        assert_eq!(t.merge(&up(1, b(1), B0 - 1, 100, 0)), Merge::Stale);
        assert_eq!(req(&t, 1), 14);
        // A newer bucket carrying a smaller prev keeps the larger count.
        assert_eq!(t.merge(&up(1, b(1), B0 + 1, 0, 3)), Merge::Stored);
        assert_eq!(req(&t, 1), 14);
    }

    #[test]
    fn update_two_buckets_ahead_is_ignored() {
        let (t, _) = roomy();
        assert_eq!(t.merge(&up(1, b(1), B0 + 2, 9, 0)), Merge::TooFarAhead);
        assert_eq!(req(&t, 1), 0);
        assert!(t.is_empty(), "a refused update made an entry");
        assert_eq!(t.shared_stats().too_far_ahead, 1);
    }

    #[test]
    fn update_one_bucket_ahead_is_stored() {
        let (t, c) = roomy();
        // Halfway through bucket B0: prev weighs one half.
        c.set(T0 + MIN / 2);
        assert_eq!(t.merge(&up(1, b(1), B0, 100, 50)), Merge::Stored);
        assert_eq!(req(&t, 1), 125);
        // The sender's clock is a little ahead: its window is at B0 + 1.
        assert_eq!(t.merge(&up(1, b(1), B0 + 1, 1, 100)), Merge::Stored);
        assert_eq!(req(&t, 1), 125, "a merge one bucket ahead lowered the read");
        c.set(T0 + MIN);
        assert_eq!(req(&t, 1), 101);
        assert_eq!(t.shared_stats().too_far_ahead, 0);
    }

    #[test]
    fn window_found_two_buckets_ahead_of_local_time_is_reset() {
        let (t, c) = roomy();
        for _ in 0..5 {
            t.track(&key(1));
        }
        assert_eq!(t.merge(&up(1, b(1), B0, 40, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 45);
        // One bucket back is not a reset: the counts come back with the clock.
        c.set(T0 - MIN);
        assert_eq!(req(&t, 1), 0);
        c.set(T0);
        assert_eq!(req(&t, 1), 45);
        assert_eq!(t.shared_stats().resets, 0);
        // Two buckets back: both windows (mine and edge-b's) are reset.
        c.set(T0 - 2 * MIN);
        assert_eq!(req(&t, 1), 0);
        assert_eq!(t.shared_stats().resets, 2);
        // A reset window takes an update for the bucket before local time.
        assert_eq!(t.merge(&up(1, b(1), B0 - 3, 5, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 5);
        c.set(T0);
        assert_eq!(req(&t, 1), 0, "a reset window came back");
        // And counting starts again.
        t.track(&key(1));
        assert_eq!(req(&t, 1), 1);
    }

    /// The `n`th of the 16 origins that fill an entry beside nothing else:
    /// two incarnations each of nodes 1 to 8.
    fn nth(n: u64) -> Origin {
        Origin {
            node: NodeId(1 + u8::try_from(n / 2).unwrap()),
            incarnation: 1 + n % 2,
        }
    }

    // The entry-wide bound is a backstop: a mesh of 8 nodes cannot reach it
    // (8 nodes x 2 origins), but node ids are never reused across reloads,
    // so more than 8 can be alive in one entry for a window.
    #[test]
    fn seventeenth_origin_evicts_a_fully_aged_one_first() {
        let (t, c) = roomy();
        // Mine is one of the sixteen; fourteen of other nodes at B0, one at B0 + 1.
        for n in 0..14 {
            assert_eq!(t.merge(&up(1, nth(n), B0, 1, 0)), Merge::Stored);
        }
        c.set(T0 + MIN);
        assert_eq!(t.merge(&up(1, nth(14), B0 + 1, 1, 0)), Merge::Stored);
        // At B0 + 2 the fourteen have aged out; the fifteenth has not.
        c.set(T0 + 2 * MIN);
        let ninth = |incarnation| Origin {
            node: NodeId(9),
            incarnation,
        };
        assert_eq!(t.merge(&up(1, ninth(1), B0 + 2, 1, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(1, ninth(2), B0 + 2, 1, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 3);
        // The live one is still held: a duplicate of it is Stale.
        assert_eq!(t.merge(&up(1, nth(14), B0 + 1, 1, 0)), Merge::Stale);
        assert_eq!(t.shared_stats().origins_full, 0);
    }

    #[test]
    fn seventeenth_origin_is_refused_when_none_has_aged() {
        let (t, _) = roomy();
        for n in 0..15 {
            assert_eq!(t.merge(&up(1, nth(n), B0, 1, 0)), Merge::Stored);
        }
        // Node 8 is under its quota, but the entry is full.
        assert_eq!(t.merge(&up(1, nth(15), B0, 1, 0)), Merge::OriginsFull);
        assert_eq!(req(&t, 1), 15);
        assert_eq!(t.shared_stats().origins_full, 1);
        // My own origin always has its place.
        t.track(&key(1));
        assert_eq!(req(&t, 1), 16);
    }

    fn of(node: u8, incarnation: u64) -> Origin {
        Origin {
            node: NodeId(node),
            incarnation,
        }
    }

    /// Security (AT1): a node with a valid certificate mints incarnations of
    /// itself and of this node. Break-and-prove: without the per-node quota
    /// in `place`, the sixteenth origin fills the entry and edge-c's real
    /// count is refused (`OriginsFull`, the read stays 15).
    #[test]
    fn minted_incarnations_cannot_crowd_out_another_node() {
        let (t, _) = roomy();
        // Edge-b sends thirteen incarnations of itself and two of this node.
        for inc in 1..=13 {
            t.merge(&up(1, b(inc), B0, 1, 0));
        }
        for inc in 0..=1 {
            t.merge(&up(1, of(0, inc), B0, 1, 0));
        }
        // Edge-c's real count has room and is counted in full.
        assert_eq!(t.merge(&up(1, of(2, 1), B0, 500, 0)), Merge::Stored);
        assert_eq!(t.shared_stats().origins_full, 0);
        // Edge-b's thirteen read as two origins (1 + 1), this node's two as one.
        assert_eq!(req(&t, 1), 500 + 2 + 1);
        // Minting more changes nothing for edge-c.
        for inc in 14..=40 {
            t.merge(&up(1, b(inc), B0, 1, 0));
        }
        assert_eq!(req(&t, 1), 500 + 2 + 1);
    }

    #[test]
    fn eight_nodes_with_two_origins_each_fit() {
        let (t, _) = roomy();
        t.track(&key(1));
        // An earlier run of this node, then two processes of each other node.
        assert_eq!(t.merge(&up(1, of(0, 1), B0, 10, 0)), Merge::Stored);
        for node in 1..=7 {
            for inc in 1..=2 {
                assert_eq!(t.merge(&up(1, of(node, inc), B0, 10, 0)), Merge::Stored);
            }
        }
        assert_eq!(req(&t, 1), 1 + 15 * 10, "sixteen origins, each counted");
        let s = t.shared_stats();
        assert_eq!((s.origins_full, s.folds), (0, 0));
    }

    #[test]
    fn an_upgrades_two_processes_count_separately() {
        let (t, _) = roomy();
        // The old process (7) and the new one (8) both count, in turns.
        for n in 1..=20 {
            assert_eq!(t.merge(&up(1, b(7), B0, n, 0)), Merge::Stored);
            assert_eq!(t.merge(&up(1, b(8), B0, 2 * n, 0)), Merge::Stored);
            assert_eq!(req(&t, 1), 3 * n, "the sum, never the larger");
        }
        assert_eq!(t.shared_stats().folds, 0);
    }

    #[test]
    fn a_third_incarnation_folds_the_two_lowest_by_the_larger_count() {
        // A node restarted twice inside one window: 30, then 50, then 7.
        let ups = [
            up(1, b(1), B0, 30, 0),
            up(1, b(2), B0, 50, 0),
            up(1, b(3), B0, 7, 0),
        ];
        for order in [
            [0, 1, 2],
            [0, 2, 1],
            [1, 0, 2],
            [1, 2, 0],
            [2, 0, 1],
            [2, 1, 0],
        ] {
            let (t, _) = roomy();
            t.track(&key(1));
            for (n, &i) in order.iter().enumerate() {
                let before = req(&t, 1);
                let did = t.merge(&ups[i]);
                // Two are held apart; the third folds, and a fold that
                // raises nothing (30 into 50) is stale.
                if n < 2 {
                    assert_eq!(did, Merge::Stored, "{order:?}");
                    assert_eq!(req(&t, 1), before + ups[i].cur, "{order:?}");
                }
                // The fold may read less than the sum did (80, then 57),
                // never less than the largest part alone.
                let largest = order[..=n].iter().map(|&i| ups[i].cur).max();
                assert!(req(&t, 1) > largest.unwrap_or(0), "{order:?}");
            }
            // The newest alone, the two before it as the larger of the two.
            assert_eq!(req(&t, 1), 1 + 50 + 7, "{order:?}");
            assert_eq!(t.shared_stats().folds, 1, "{order:?}");
            // Idempotent: everything again, in any order, changes nothing.
            for &i in order.iter().rev().chain(order.iter()) {
                assert_eq!(t.merge(&ups[i]), Merge::Stale, "{order:?}");
            }
            assert_eq!(req(&t, 1), 1 + 50 + 7, "{order:?}");
            // A fourth run: the three before it read as the largest of them.
            assert_eq!(t.merge(&up(1, b(4), B0, 2, 0)), Merge::Stored);
            assert_eq!(req(&t, 1), 1 + 50 + 2, "{order:?}");
            assert_eq!(t.merge(&up(1, b(1), B0, 60, 0)), Merge::Stored);
            assert_eq!(req(&t, 1), 1 + 60 + 2, "{order:?}");
            assert_eq!(t.shared_stats().origins_full, 0);
        }
    }

    #[test]
    fn a_third_incarnation_takes_an_aged_ones_place_before_any_fold() {
        let (t, c) = roomy();
        assert_eq!(t.merge(&up(1, b(1), B0, 30, 0)), Merge::Stored);
        c.set(T0 + MIN);
        assert_eq!(t.merge(&up(1, b(2), B0 + 1, 50, 0)), Merge::Stored);
        // At B0 + 2 the first run has aged out; the second has not.
        c.set(T0 + 2 * MIN);
        assert_eq!(t.merge(&up(1, b(3), B0 + 2, 7, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 57, "the two live runs are summed");
        assert_eq!(t.shared_stats().folds, 0);
    }

    #[test]
    fn a_fold_keeps_each_bucket_whatever_arrives_first() {
        // Two earlier runs, one that counted in B0 and one in B0 + 1, and
        // the current one. Read at the start of B0 + 1: `prev` weighs fully.
        let ups = [
            up(1, b(1), B0, 40, 0),
            up(1, b(2), B0 + 1, 5, 9),
            up(1, b(3), B0 + 1, 1, 0),
        ];
        for order in [[0, 1, 2], [1, 0, 2], [2, 1, 0], [2, 0, 1], [1, 2, 0]] {
            let (t, c) = roomy();
            c.set(T0 + MIN);
            for &i in &order {
                t.merge(&ups[i]);
            }
            // B0: the larger of 40 and 9. B0 + 1: 5, and the newest run's 1.
            assert_eq!(req(&t, 1), 40 + 5 + 1, "{order:?}");
            for &i in &order {
                assert_eq!(t.merge(&ups[i]), Merge::Stale, "{order:?}");
            }
        }
    }

    #[test]
    fn a_run_already_folded_is_not_counted_again_in_a_place_of_its_own() {
        let (t, c) = roomy();
        for (inc, cur) in [(1, 5), (2, 9), (3, 1)] {
            assert_eq!(t.merge(&up(1, b(inc), B0, cur, 0)), Merge::Stored);
        }
        c.set(T0 + MIN);
        // Runs 1 and 2 (folded) both count on; run 3 does not.
        assert_eq!(t.merge(&up(1, b(2), B0 + 1, 2, 9)), Merge::Stored);
        assert_eq!(t.merge(&up(1, b(1), B0 + 1, 4, 5)), Merge::Stored);
        // At B0 + 2 run 3 has aged out, and run 1's update comes again.
        c.set(T0 + 2 * MIN);
        assert_eq!(req(&t, 1), 4);
        assert_eq!(t.merge(&up(1, b(1), B0 + 1, 4, 5)), Merge::Stale);
        assert_eq!(req(&t, 1), 4, "run 1 was counted twice");
    }

    /// An update as a later process of the node passes it on: its one
    /// place for the node's earlier runs.
    fn passed_on(u: Update) -> Update {
        Update {
            aggregate: true,
            ..u
        }
    }

    /// Regression (N1): a node restarted twice. Its third process passes on
    /// one place for runs 1 and 2 (the larger of them, labelled 2) to a
    /// peer that stayed up and holds the two apart. Stored as run 2's own
    /// count it stood beside run 1: 180 where the truth was 93.
    #[test]
    fn a_passed_on_place_of_earlier_runs_is_not_counted_beside_them() {
        let (t, _) = roomy();
        assert_eq!(t.merge(&up(1, b(1), B0, 90, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(1, b(2), B0, 3, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 93);
        // Run 3 links and resyncs before it has counted anything.
        t.merge(&passed_on(up(1, b(2), B0, 90, 0)));
        assert_eq!(req(&t, 1), 90, "never above the true 93, never under 90");
        assert_eq!(t.shared_stats().folds, 1);
        // Run 3 counts the key once: a place of its own.
        assert_eq!(t.merge(&up(1, b(3), B0, 1, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 91);
        // Everything again changes nothing.
        for u in [
            up(1, b(1), B0, 90, 0),
            up(1, b(2), B0, 3, 0),
            passed_on(up(1, b(2), B0, 90, 0)),
            passed_on(up(1, b(1), B0, 90, 0)),
            up(1, b(3), B0, 1, 0),
        ] {
            assert_eq!(t.merge(&u), Merge::Stale);
        }
        assert_eq!(req(&t, 1), 91);
        let s = t.shared_stats();
        assert_eq!((s.folds, s.origins_full), (1, 0));
    }

    /// The same four updates in every order, each also a second time: no
    /// read on the way is above the truth, and the end is the same.
    #[test]
    fn passed_on_and_direct_updates_agree_in_every_order() {
        let ups = [
            up(1, b(1), B0, 90, 0),
            up(1, b(2), B0, 3, 0),
            passed_on(up(1, b(2), B0, 90, 0)),
            up(1, b(3), B0, 1, 0),
        ];
        let mut orders = Vec::new();
        for a in 0..4 {
            for b in (0..4).filter(|&b| b != a) {
                for c in (0..4).filter(|&c| c != a && c != b) {
                    orders.push([a, b, c, 6 - a - b - c]);
                }
            }
        }
        assert_eq!(orders.len(), 24);
        for order in orders {
            let (t, _) = roomy();
            let mut largest = 0;
            for &i in order.iter().chain(order.iter().rev()) {
                t.merge(&ups[i]);
                largest = largest.max(ups[i].cur);
                let read = req(&t, 1);
                assert!(read <= 94, "{order:?}: {read} is above the true sum");
                assert!(read >= largest, "{order:?}: {read} is under a run");
            }
            assert_eq!(req(&t, 1), 91, "{order:?}");
        }
    }

    #[test]
    fn a_passed_on_place_first_takes_the_direct_counts_of_the_runs_it_holds() {
        let (t, _) = roomy();
        // No place of edge-b yet: the passed-on one is made, as a fold.
        assert_eq!(t.merge(&passed_on(up(1, b(2), B0, 90, 0))), Merge::Stored);
        // Run 1's and run 2's own counts are already in it.
        assert_eq!(t.merge(&up(1, b(1), B0, 90, 0)), Merge::Stale);
        assert_eq!(t.merge(&up(1, b(2), B0, 3, 0)), Merge::Stale);
        assert_eq!(req(&t, 1), 90);
        // A run above its label is another process: counted beside it.
        assert_eq!(t.merge(&up(1, b(3), B0, 4, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 94);
        // At the quota, a passed-on place below both joins the lower one.
        let (t, _) = roomy();
        for (inc, cur) in [(7, 30), (8, 40)] {
            assert_eq!(t.merge(&up(1, b(inc), B0, cur, 0)), Merge::Stored);
        }
        assert_eq!(t.merge(&passed_on(up(1, b(5), B0, 50, 0))), Merge::Stored);
        assert_eq!(req(&t, 1), 50 + 40);
        assert_eq!(t.merge(&up(1, b(6), B0, 60, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 60 + 40, "run 6 is below the folded 7");
    }

    /// A binary upgrade: the old process (7) is still counting on its own
    /// link when the new one (8) passes on what it holds of it.
    #[test]
    fn a_passed_on_copy_of_a_live_process_is_not_counted_beside_it() {
        let (t, _) = roomy();
        assert_eq!(t.merge(&up(1, b(7), B0, 30, 0)), Merge::Stored);
        // Stale, as the new process got it from a peer a while ago.
        assert_eq!(t.merge(&passed_on(up(1, b(7), B0, 25, 0))), Merge::Stale);
        assert_eq!(req(&t, 1), 30);
        assert_eq!(t.merge(&up(1, b(8), B0, 40, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(1, b(7), B0, 31, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 71, "the two processes, summed");
        assert_eq!(t.merge(&passed_on(up(1, b(7), B0, 31, 0))), Merge::Stale);
        assert_eq!(req(&t, 1), 71);
        assert_eq!(t.shared_stats().folds, 0, "no run lost a place");
    }

    #[test]
    fn this_processs_origin_is_never_folded_or_replaced() {
        let (t, c) = roomy();
        for _ in 0..3 {
            t.track(&key(1));
        }
        // Earlier runs of this node: one place for all of them.
        assert_eq!(t.merge(&up(1, of(0, 1), B0, 7, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 10);
        for (inc, cur) in [(0, 9), (1, 8)] {
            t.merge(&up(1, of(0, inc), B0, cur, 0));
        }
        assert_eq!(req(&t, 1), 3 + 9, "mine, plus the largest earlier run");
        // A count a peer returns for this process still lands on it.
        assert_eq!(t.merge(&up(1, ME, B0, 3, 0)), Merge::Stale);
        t.track(&key(1));
        assert_eq!(req(&t, 1), 4 + 9);
        let mut out = Vec::new();
        t.take_changed(512, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!((out[0].origin, out[0].cur), (ME, 4));
        // Later runs fold into that one place too; mine is untouched.
        c.set(T0 + MIN);
        for inc in 3..=9 {
            t.merge(&up(1, of(0, inc), B0 + 1, 1, 0));
        }
        assert_eq!(req(&t, 1), 4 + 9 + 1);
        t.track(&key(1));
        out.clear();
        t.take_changed(512, &mut out);
        assert_eq!((out[0].origin, out[0].cur, out[0].prev), (ME, 1, 4));
    }

    #[test]
    fn restart_is_a_new_origin_beside_the_old() {
        let (t, _) = roomy();
        for _ in 0..3 {
            t.track(&key(1));
        }
        let older_me = Origin {
            node: NodeId(0),
            incarnation: 1,
        };
        assert_eq!(t.merge(&up(1, older_me, B0, 7, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 10, "read is the sum, not the max");
    }

    #[test]
    fn conn_cur_is_local_only() {
        // `SharedCounter` has no conn_cur variant: a merge cannot name it.
        let (t, _) = roomy();
        assert!(t.conn_open(&key(1)));
        let mut out = Vec::new();
        t.take_changed(512, &mut out);
        assert!(out.is_empty());
        let mut cur = SnapshotCursor::default();
        assert!(t.snapshot(EDGE_B, &mut cur, 512, &mut out));
        assert!(out.is_empty());
        assert_eq!(t.read(&key(1), Counter::ConnCur), 1);
        assert_eq!(t.shared_stats().changed_pending, 0);
    }

    #[test]
    fn unknown_counter_is_refused() {
        let (t, _) = roomy();
        let mut u = up(1, b(1), B0, 1, 0);
        u.counter = SharedCounter::Gpc(2);
        assert_eq!(t.merge(&u), Merge::UnknownCounter);
        u.counter = SharedCounter::Gpc(1);
        assert_eq!(t.merge(&u), Merge::Stored);
        assert_eq!(t.read(&key(1), Counter::Gpc(1)), 1);
        assert_eq!(t.read(&key(1), Counter::ReqRate), 0);
    }

    #[test]
    fn a_merged_entry_counts_toward_size_and_can_evict() {
        let (t, _) = shared(1);
        t.track(&key(1));
        assert_eq!(t.merge(&up(2, b(1), B0, 9, 0)), Merge::Stored);
        assert_eq!(t.len(), 1);
        assert_eq!(t.stats().evictions, 1);
        assert_eq!(req(&t, 1), 0);
        assert_eq!(req(&t, 2), 9);
        // The evicted entry's change is not sent.
        let mut out = Vec::new();
        t.take_changed(512, &mut out);
        assert!(out.is_empty());
        assert_eq!(t.shared_stats().changed_pending, 0);
    }

    #[test]
    fn an_update_no_read_can_see_never_creates_or_evicts_an_entry() {
        let (t, c) = shared(1);
        c.set(T0 + MIN / 2);
        for _ in 0..3 {
            t.track(&key(1));
        }
        let invisible = [
            // Only a count for the bucket two before local time.
            up(2, b(1), B0 - 1, 0, 7),
            up(2, b(1), B0 - 1, 0, u64::MAX),
            up(2, b(1), B0 - 2, u64::MAX, u64::MAX),
            // Nothing at all.
            up(2, b(1), B0, 0, 0),
            up(2, b(1), B0 + 1, 0, 0),
        ];
        for u in &invisible {
            assert_eq!(
                t.merge(u),
                Merge::Stale,
                "{} {} {}",
                u.bucket,
                u.cur,
                u.prev
            );
            assert_eq!(t.len(), 1);
            assert_eq!(t.stats().evictions, 0, "an unseen update evicted an entry");
            assert_eq!(req(&t, 1), 3);
            assert_eq!(req(&t, 2), 0);
        }
        // No later read sees them either.
        c.set(T0 + MIN);
        assert_eq!(req(&t, 2), 0);
        assert_eq!(req(&t, 1), 3);
    }

    /// The count an update holds for bucket `k`.
    fn held(u: &Update, k: u64) -> u64 {
        if u.bucket == k {
            u.cur
        } else if u.bucket == k + 1 {
            u.prev
        } else {
            0
        }
    }

    #[test]
    fn an_update_makes_an_entry_exactly_when_a_read_can_see_it() {
        for elapsed in [0, 1, MIN / 2, MIN - 1] {
            for bucket in B0 - 2..=B0 + 2 {
                for cur in [0, 1, 10] {
                    for prev in [0, 1, 10] {
                        let (t, c) = roomy();
                        let now = T0 + elapsed;
                        c.set(now);
                        let u = up(1, b(1), bucket, cur, prev);
                        let what = format!(
                            "elapsed {elapsed} bucket B0{:+} cur {cur} prev {prev}",
                            bucket as i64 - B0 as i64
                        );
                        let got = t.merge(&u);
                        if bucket == B0 + 2 {
                            assert_eq!(got, Merge::TooFarAhead, "{what}");
                            assert!(t.is_empty(), "{what}");
                            continue;
                        }
                        // What the read path returns now, and at the start of
                        // the next bucket (the most any later read returns).
                        let read_now = held(&u, B0) + held(&u, B0 - 1) * (MIN - elapsed) / MIN;
                        let read_next = held(&u, B0 + 1) + held(&u, B0);
                        // Seen alone or in a sum across origins: any count
                        // held for a bucket a read still weighs.
                        let seen = (B0 - 1..=B0 + 1).any(|k| held(&u, k) > 0);
                        let want = if seen { Merge::Stored } else { Merge::Stale };
                        assert_eq!(got, want, "{what}");
                        assert_eq!(t.is_empty(), !seen, "{what}");
                        assert_eq!(req(&t, 1), read_now, "{what}");
                        c.set(T0 + MIN);
                        assert_eq!(req(&t, 1), read_next, "{what}");
                    }
                }
            }
        }
    }

    #[test]
    fn update_shapes_at_each_bucket_boundary() {
        use Merge::{Stale, Stored, TooFarAhead};
        // Halfway through bucket B0, counts of 10: (bucket, cur, prev) to
        // (outcome, read now, read at the start of bucket B0 + 1).
        let rows = [
            (B0 + 2, 10, 0, TooFarAhead, 0, 0),
            (B0 + 2, 0, 10, TooFarAhead, 0, 0),
            (B0 + 2, 10, 10, TooFarAhead, 0, 0),
            (B0 + 2, 0, 0, TooFarAhead, 0, 0),
            (B0 + 1, 10, 0, Stored, 0, 10),
            (B0 + 1, 0, 10, Stored, 10, 10),
            (B0 + 1, 10, 10, Stored, 10, 20),
            (B0 + 1, 0, 0, Stale, 0, 0),
            (B0, 10, 0, Stored, 10, 10),
            (B0, 0, 10, Stored, 5, 0),
            (B0, 10, 10, Stored, 15, 10),
            (B0, 0, 0, Stale, 0, 0),
            (B0 - 1, 10, 0, Stored, 5, 0),
            (B0 - 1, 0, 10, Stale, 0, 0),
            (B0 - 1, 10, 10, Stored, 5, 0),
            (B0 - 1, 0, 0, Stale, 0, 0),
            (B0 - 2, 10, 0, Stale, 0, 0),
            (B0 - 2, 0, 10, Stale, 0, 0),
            (B0 - 2, 10, 10, Stale, 0, 0),
            (B0 - 2, 0, 0, Stale, 0, 0),
        ];
        for (bucket, cur, prev, want, now_read, next_read) in rows {
            let (t, c) = roomy();
            c.set(T0 + MIN / 2);
            let what = format!(
                "bucket B0{:+} cur {cur} prev {prev}",
                bucket as i64 - B0 as i64
            );
            assert_eq!(t.merge(&up(1, b(1), bucket, cur, prev)), want, "{what}");
            assert_eq!(t.len(), usize::from(want == Stored), "{what}");
            assert_eq!(req(&t, 1), now_read, "{what}");
            c.set(T0 + MIN);
            assert_eq!(req(&t, 1), next_read, "{what}");
        }
    }

    #[test]
    fn a_count_seen_only_in_a_sum_is_kept_for_an_entry_that_exists() {
        let (t, c) = roomy();
        c.set(T0 + MIN / 2);
        t.track(&key(1));
        assert_eq!(req(&t, 1), 1);
        // Each is half an event now: nothing alone, one event together.
        assert_eq!(t.merge(&up(1, b(1), B0 - 1, 1, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 1);
        assert_eq!(t.merge(&up(1, b(2), B0, 0, 1)), Merge::Stored);
        assert_eq!(req(&t, 1), 2);
        // An update no read can see is stale for an entry that exists too.
        assert_eq!(t.merge(&up(1, b(3), B0 - 1, 0, 99)), Merge::Stale);
        assert_eq!(t.merge(&up(1, b(1), B0 - 1, 0, 99)), Merge::Stale);
        assert_eq!(req(&t, 1), 2);
        // An expired entry is replaced, and its counts do not come back.
        let clock = Arc::new(FakeClock::new(T0));
        let t = Table::new_shared(roomy_spec(MIN / 4), clock.clone(), ME);
        t.track(&key(1));
        clock.set(T0 + MIN / 2);
        assert_eq!(t.merge(&up(1, b(1), B0, 0, 1)), Merge::Stored);
        assert_eq!(req(&t, 1), 0);
        assert_eq!(t.merge(&up(1, b(2), B0, 0, 1)), Merge::Stored);
        assert_eq!(req(&t, 1), 1);
    }

    #[test]
    fn counts_below_one_event_alone_add_up_in_any_order() {
        // 54 s into a 60 s bucket, a count for the bucket before weighs one
        // tenth: 9 events read as 0 alone, 15 origins' 135 read as 13.
        let ups: Vec<Update> = (0..15).map(|n| up(1, nth(n), B0 - 1, 9, 0)).collect();
        let fwd: Vec<&Update> = ups.iter().collect();
        let rev: Vec<&Update> = ups.iter().rev().collect();
        // A resync sends everything again after the first pass.
        let resync: Vec<&Update> = ups.iter().chain(ups.iter().rev()).collect();
        let odd_first: Vec<&Update> = ups
            .iter()
            .skip(1)
            .step_by(2)
            .chain(ups.iter().step_by(2))
            .collect();
        for (name, order) in [
            ("forward", &fwd),
            ("reverse", &rev),
            ("resync", &resync),
            ("odd first", &odd_first),
        ] {
            // No entry for the key when the first update arrives.
            let (t, c) = roomy();
            c.set(T0 + 54_000);
            for u in order {
                t.merge(u);
            }
            assert_eq!(req(&t, 1), 13, "{name}, remote only");
            // The same with one local request, before, between and after.
            for local_at in [0, 7, order.len()] {
                let (t, c) = roomy();
                c.set(T0 + 54_000);
                for (n, u) in order.iter().enumerate() {
                    if n == local_at {
                        t.track(&key(1));
                    }
                    t.merge(u);
                }
                if local_at == order.len() {
                    t.track(&key(1));
                }
                assert_eq!(req(&t, 1), 14, "{name}, local request at {local_at}");
            }
        }
        // Three origins are enough: 4 events each, 12 together, one tenth is 1.
        let (t, c) = roomy();
        c.set(T0 + 54_000);
        for n in 0..3 {
            assert_eq!(req(&t, 1), 0);
            assert_eq!(t.merge(&up(1, nth(n), B0 - 1, 4, 0)), Merge::Stored);
        }
        assert_eq!(req(&t, 1), 1);
        // The other shape that holds a count for the bucket before.
        let (t, c) = roomy();
        c.set(T0 + 54_000);
        for n in 0..3 {
            assert_eq!(t.merge(&up(1, nth(n), B0, 0, 4)), Merge::Stored);
        }
        assert_eq!(req(&t, 1), 1);
    }

    #[test]
    fn no_update_shape_lowers_a_read_of_an_existing_entry() {
        for elapsed in [0, MIN / 2, MIN - 1] {
            for held_bucket in [B0 - 1, B0, B0 + 1] {
                for bucket in B0 - 2..=B0 + 2 {
                    for cur in [0, 1, 10, 1_000] {
                        for prev in [0, 1, 10, 1_000] {
                            let (t, c) = roomy();
                            c.set(T0 + elapsed);
                            t.track(&key(1));
                            t.merge(&up(1, b(1), held_bucket, 10, 4));
                            t.merge(&up(1, b(2), B0, 3, 2));
                            let before = req(&t, 1);
                            c.set(T0 + MIN);
                            let before_next = req(&t, 1);
                            c.set(T0 + elapsed);
                            t.merge(&up(1, b(1), bucket, cur, prev));
                            let what = format!(
                                "elapsed {elapsed} held B0{:+} bucket B0{:+} cur {cur} prev {prev}",
                                held_bucket as i64 - B0 as i64,
                                bucket as i64 - B0 as i64
                            );
                            assert!(req(&t, 1) >= before, "{what}");
                            c.set(T0 + MIN);
                            assert!(req(&t, 1) >= before_next, "{what}");
                            assert_eq!(t.shared_stats().resets, 0, "{what}");
                        }
                    }
                }
            }
        }
    }

    #[test]
    fn take_changed_returns_each_change_once_and_only_my_origin() {
        let (t, _) = roomy();
        for _ in 0..3 {
            t.track(&key(1));
        }
        t.err(&key(1));
        t.track(&key(2));
        t.inc_gpc(&key(2), 1);
        assert_eq!(t.merge(&up(1, b(1), B0, 50, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(3, b(1), B0, 50, 0)), Merge::Stored);
        assert_eq!(t.shared_stats().changed_pending, 2);
        let mut out = Vec::new();
        t.take_changed(512, &mut out);
        assert_eq!(out.len(), 4);
        assert!(out.iter().all(|u| u.origin == ME && u.bucket == B0));
        let find = |k: u64, c: SharedCounter| {
            out.iter()
                .find(|u| u.key == key(k) && u.counter == c)
                .map(|u| u.cur)
        };
        assert_eq!(find(1, SharedCounter::Req), Some(3));
        assert_eq!(find(1, SharedCounter::Err), Some(1));
        assert_eq!(find(2, SharedCounter::Req), Some(1));
        assert_eq!(find(2, SharedCounter::Gpc(1)), Some(1));
        assert_eq!(t.shared_stats().changed_pending, 0);
        out.clear();
        t.take_changed(512, &mut out);
        assert!(out.is_empty(), "a change was returned twice");
        t.track(&key(1));
        t.take_changed(512, &mut out);
        assert_eq!(out.len(), 2);
        assert_eq!(find_cur(&out, SharedCounter::Req), Some(4));
        // `max` is never exceeded; what does not fit waits for the next call.
        for k in 10..13 {
            t.track(&key(k));
        }
        out.clear();
        t.take_changed(1, &mut out);
        assert_eq!(out.len(), 1);
        assert_eq!(t.shared_stats().changed_pending, 2);
        t.take_changed(512, &mut out);
        assert_eq!(out.len(), 3);
    }

    fn find_cur(out: &[Update], c: SharedCounter) -> Option<u64> {
        out.iter().find(|u| u.counter == c).map(|u| u.cur)
    }

    #[test]
    fn snapshot_returns_my_origin_and_the_asking_nodes_origins_only() {
        let (t, _) = roomy();
        t.track(&key(1));
        let c = Origin {
            node: EDGE_C,
            incarnation: 1,
        };
        assert_eq!(t.merge(&up(1, b(1), B0, 5, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(1, c, B0, 7, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(2, c, B0, 7, 0)), Merge::Stored);
        // One update per call: `false` while more remains, `true` when done.
        let mut cur = SnapshotCursor::default();
        let mut out = Vec::new();
        let mut calls = 0;
        loop {
            let before = out.len();
            let done = t.snapshot(EDGE_B, &mut cur, 1, &mut out);
            assert!(out.len() - before <= 1);
            calls += 1;
            assert!(calls < 1_000);
            if done {
                break;
            }
        }
        assert!(calls > 2);
        let mut origins: Vec<Origin> = out.iter().map(|u| u.origin).collect();
        origins.sort_by_key(|o| o.node.0);
        assert_eq!(origins, vec![ME, b(1)]);
        assert!(out.iter().all(|u| u.key == key(1)));
        // A finished cursor stays finished.
        assert!(t.snapshot(EDGE_B, &mut cur, 512, &mut out));
        // Edge-c sees its own origins and mine, never edge-b's.
        out.clear();
        let mut cur = SnapshotCursor::default();
        assert!(t.snapshot(EDGE_C, &mut cur, 512, &mut out));
        assert_eq!(out.len(), 3);
        assert!(out.iter().all(|u| u.origin == ME || u.origin == c));
    }

    /// Regression (I1): only this process's origin was sent, so a node that
    /// restarted after this one never learned what this node counted before
    /// its own restart.
    #[test]
    fn snapshot_returns_this_nodes_earlier_incarnations_to_every_node() {
        let (t, _) = roomy();
        t.track(&key(1));
        // What this node counted before its restart, back from a peer.
        let earlier = of(0, ME.incarnation - 1);
        assert_eq!(t.merge(&up(1, earlier, B0, 90, 0)), Merge::Stored);
        assert_eq!(t.merge(&up(1, b(1), B0, 5, 0)), Merge::Stored);
        for (node, others) in [(EDGE_B, vec![b(1)]), (EDGE_C, vec![])] {
            let mut out = Vec::new();
            let mut cur = SnapshotCursor::default();
            assert!(t.snapshot(node, &mut cur, 512, &mut out));
            let mut got: Vec<(Origin, u64)> = out.iter().map(|u| (u.origin, u.cur)).collect();
            got.sort_by_key(|(o, _)| (o.node.0, o.incarnation));
            let mut want = vec![(earlier, 90), (ME, 1)];
            want.extend(others.into_iter().map(|o| (o, 5)));
            assert_eq!(got, want, "for node {node:?}");
        }
        // Never a later incarnation of this node: no link accepts one, and
        // a table that somehow holds one does not pass it on.
        let (t, _) = roomy();
        t.track(&key(1));
        let later = of(0, ME.incarnation + 1);
        assert_eq!(t.merge(&up(1, later, B0, 90, 0)), Merge::Stored);
        let mut out = Vec::new();
        assert!(t.snapshot(EDGE_B, &mut SnapshotCursor::default(), 512, &mut out));
        assert_eq!(out.len(), 1);
        assert_eq!(out[0].origin, ME);
    }

    #[test]
    fn expiry_drops_an_entry_with_all_its_origins() {
        let clock = Arc::new(FakeClock::new(T0));
        let t = Table::new_shared(roomy_spec(MIN / 2), clock.clone(), ME);
        for _ in 0..5 {
            t.track(&key(1));
        }
        assert_eq!(t.merge(&up(1, b(1), B0, 40, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 45);
        // Still inside bucket B0, but past expiry.
        clock.advance(MIN / 2 + 1);
        assert_eq!(req(&t, 1), 0);
        let c = Origin {
            node: EDGE_C,
            incarnation: 1,
        };
        assert_eq!(t.merge(&up(1, c, B0, 1, 0)), Merge::Stored);
        assert_eq!(req(&t, 1), 1, "an expired entry kept an origin");
        let mut out = Vec::new();
        let mut cur = SnapshotCursor::default();
        assert!(t.snapshot(EDGE_B, &mut cur, 512, &mut out));
        assert!(out.is_empty());
    }
}
