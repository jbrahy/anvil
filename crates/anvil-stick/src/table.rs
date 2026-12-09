//! The sharded table: a mutex over an LRU map per shard.
use crate::clock::Clock;
use crate::shared::{SharedCounter, SharedLayout, SideShard};
use crate::window::Window;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};

const MAX_SHARDS: usize = 64;
const SWEEP_EVERY_MS: u64 = 1_000;
/// Nodes one sweep (or one eviction) inspects at most.
const SWEEP_BUDGET: usize = 64;
const NIL: usize = usize::MAX;

/// An owned byte string chosen by the caller. Its `Debug` never shows bytes.
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Key(Box<[u8]>);

impl Key {
    pub fn as_bytes(&self) -> &[u8] {
        &self.0
    }
}

impl From<Vec<u8>> for Key {
    fn from(v: Vec<u8>) -> Self {
        Key(v.into_boxed_slice())
    }
}

impl From<&[u8]> for Key {
    fn from(v: &[u8]) -> Self {
        Key(v.into())
    }
}

impl fmt::Debug for Key {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Key(<{} bytes>)", self.0.len())
    }
}

/// One counter a table stores.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CounterSpec {
    ReqRate {
        window_ms: u64,
    },
    ErrRate {
        window_ms: u64,
    },
    ConnCur,
    /// `n` general purpose counters sharing the table's longest window.
    Gpc {
        n: usize,
        window_ms: u64,
    },
}

/// What a table stores. If a kind is listed twice the first entry wins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableSpec {
    pub size: usize,
    pub expire_ms: u64,
    pub counters: Vec<CounterSpec>,
}

/// Selects a counter to read.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Counter {
    ReqRate,
    ErrRate,
    ConnCur,
    Gpc(usize),
}

/// One key's counters. In a shared table only `last_touch` and `conn` are
/// used here; the windows live per origin in the shard's [`SideShard`].
#[derive(Default)]
pub(crate) struct Entry {
    pub(crate) last_touch: u64,
    req: Window,
    err: Window,
    pub(crate) conn: u64,
    gpc: Box<[Window]>,
}

pub(crate) struct Node {
    pub(crate) key: Arc<[u8]>,
    pub(crate) entry: Entry,
    prev: usize,
    next: usize,
    /// In the LRU list. Entries with an open connection are kept off it, so
    /// eviction and sweeps never walk past them.
    linked: bool,
}

/// Events counted since the table was made, kept per shard under its lock.
#[derive(Default)]
pub(crate) struct Tally {
    evicted: u64,
    pub(crate) req: u64,
    pub(crate) err: u64,
    /// Connections open now: the sum of every entry's `conn`.
    conn: u64,
    pub(crate) gpc: Vec<u64>,
}

/// What a table holds and has counted. Numbers only: nothing here can hold a key.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TableStats {
    /// Most entries.
    pub capacity: usize,
    /// Entries held now.
    pub entries: usize,
    /// Entries dropped to make room for another (expiry is not counted).
    pub evictions: u64,
    /// Requests counted since the table was made; `None` when not stored.
    pub req: Option<u64>,
    /// Errors counted since the table was made; `None` when not stored.
    pub err: Option<u64>,
    /// Connections open now; `None` when not stored.
    pub conn_cur: Option<u64>,
    /// Per general purpose counter, increments since the table was made.
    pub gpc: Vec<u64>,
}

/// Window lengths and presence of each counter, fixed at construction.
#[derive(Clone, Copy)]
pub(crate) struct Layout {
    pub(crate) req: Option<u64>,
    pub(crate) err: Option<u64>,
    conn: bool,
    pub(crate) gpc_n: usize,
    pub(crate) gpc_w: u64,
}

pub(crate) struct Shard {
    cap: usize,
    pub(crate) map: HashMap<Arc<[u8]>, usize>,
    pub(crate) nodes: Vec<Node>,
    free: Vec<usize>,
    head: usize, // most recently touched
    tail: usize, // least recently touched
    last_sweep: u64,
    pub(crate) tally: Tally,
    /// Per-origin windows of a shared table, by node index; None when unshared.
    pub(crate) side: Option<Box<SideShard>>,
}

impl Shard {
    fn new(cap: usize) -> Self {
        Shard {
            cap,
            map: HashMap::new(),
            nodes: Vec::new(),
            free: Vec::new(),
            head: NIL,
            tail: NIL,
            last_sweep: 0,
            tally: Tally::default(),
            side: None,
        }
    }

    fn unlink(&mut self, i: usize) {
        self.nodes[i].linked = false;
        let (p, n) = (self.nodes[i].prev, self.nodes[i].next);
        if p == NIL {
            self.head = n;
        } else {
            self.nodes[p].next = n;
        }
        if n == NIL {
            self.tail = p;
        } else {
            self.nodes[n].prev = p;
        }
    }

    fn push_front(&mut self, i: usize) {
        self.nodes[i].linked = true;
        self.nodes[i].prev = NIL;
        self.nodes[i].next = self.head;
        if self.head != NIL {
            let h = self.head;
            self.nodes[h].prev = i;
        } else {
            self.tail = i;
        }
        self.head = i;
    }

    fn remove(&mut self, i: usize) {
        if self.nodes[i].linked {
            self.unlink(i);
        }
        let key = std::mem::replace(&mut self.nodes[i].key, Arc::from(&[][..]));
        self.map.remove(&key);
        self.nodes[i].entry = Entry::default();
        if let Some(side) = &mut self.side {
            side.clear(i);
        }
        self.free.push(i);
    }

    pub(crate) fn expired(&self, i: usize, now: u64, expire: u64) -> bool {
        let e = &self.nodes[i].entry;
        e.conn == 0 && now.saturating_sub(e.last_touch) >= expire
    }

    /// Drops expired entries from the cold end, at most once a second.
    pub(crate) fn sweep(&mut self, now: u64, expire: u64) {
        if now.saturating_sub(self.last_sweep) < SWEEP_EVERY_MS {
            return;
        }
        self.last_sweep = now;
        let mut i = self.tail;
        for _ in 0..SWEEP_BUDGET {
            if i == NIL {
                break;
            }
            // Only closed entries are listed, in touch order, coldest last.
            let prev = self.nodes[i].prev;
            if !self.expired(i, now, expire) {
                break; // the rest are newer
            }
            self.remove(i);
            i = prev;
        }
    }

    /// The live node for `key`, or None. An expired node is dropped.
    pub(crate) fn find(&mut self, key: &[u8], now: u64, expire: u64) -> Option<usize> {
        let i = *self.map.get(key)?;
        if self.expired(i, now, expire) {
            self.remove(i);
            return None;
        }
        Some(i)
    }

    /// The live node for `key`, inserting (and evicting the coldest closed
    /// entry) when absent. None when the shard is full of open connections.
    pub(crate) fn find_or_insert(
        &mut self,
        key: &Key,
        now: u64,
        expire: u64,
        lay: &Layout,
    ) -> Option<usize> {
        if let Some(i) = self.find(key.as_bytes(), now, expire) {
            return Some(i);
        }
        if self.cap == 0 {
            return None;
        }
        if self.map.len() >= self.cap {
            // The coldest closed entry; none means the shard is full of open
            // connections and the key is not stored.
            if self.tail == NIL {
                return None;
            }
            self.remove(self.tail);
            self.tally.evicted = self.tally.evicted.saturating_add(1);
        }
        let k: Arc<[u8]> = Arc::from(key.as_bytes());
        // A shared entry keeps its gpc windows per origin, not here.
        let gpc_n = if self.side.is_some() { 0 } else { lay.gpc_n };
        let entry = Entry {
            last_touch: now,
            gpc: vec![Window::default(); gpc_n].into_boxed_slice(),
            ..Entry::default()
        };
        let node = Node {
            key: k.clone(),
            entry,
            prev: NIL,
            next: NIL,
            linked: false,
        };
        let i = if let Some(i) = self.free.pop() {
            self.nodes[i] = node;
            i
        } else {
            self.nodes.push(node);
            self.nodes.len() - 1
        };
        self.map.insert(k, i);
        if let Some(side) = &mut self.side {
            side.init(i);
        }
        Some(i)
    }

    /// Records a touch and puts the node where its state says: at the head
    /// of the list when closed, off the list while a connection is open.
    pub(crate) fn touch(&mut self, i: usize, now: u64) {
        self.nodes[i].entry.last_touch = now;
        if self.nodes[i].linked && (self.head != i || self.nodes[i].entry.conn > 0) {
            self.unlink(i);
        }
        if !self.nodes[i].linked && self.nodes[i].entry.conn == 0 {
            self.push_front(i);
        }
    }
}

/// A sharded table of per-key counters, bounded to `spec.size` entries.
pub struct Table {
    pub(crate) shards: Vec<Mutex<Shard>>,
    hasher: RandomState,
    pub(crate) layout: Layout,
    expire_ms: AtomicU64,
    pub(crate) clock: Arc<dyn Clock>,
    /// Set by `new_shared`; None for `new`.
    pub(crate) shared: Option<SharedLayout>,
    /// Shard where the next `take_changed` starts, so no shard starves.
    pub(crate) take_from: AtomicUsize,
}

impl fmt::Debug for Table {
    /// Shows shape only, never keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Table")
            .field("shards", &self.shards.len())
            .finish_non_exhaustive()
    }
}

impl Table {
    pub fn new(spec: TableSpec, clock: Arc<dyn Clock>) -> Table {
        let mut layout = Layout {
            req: None,
            err: None,
            conn: false,
            gpc_n: 0,
            gpc_w: 1,
        };
        let mut have_gpc = false;
        for c in &spec.counters {
            match *c {
                CounterSpec::ReqRate { window_ms } if layout.req.is_none() => {
                    layout.req = Some(window_ms.max(1));
                }
                CounterSpec::ErrRate { window_ms } if layout.err.is_none() => {
                    layout.err = Some(window_ms.max(1));
                }
                CounterSpec::ConnCur => layout.conn = true,
                CounterSpec::Gpc { n, window_ms } if !have_gpc => {
                    have_gpc = true;
                    layout.gpc_n = n;
                    layout.gpc_w = window_ms.max(1);
                }
                _ => {}
            }
        }
        let n = spec.size.clamp(1, MAX_SHARDS);
        let (base, rem) = (spec.size / n, spec.size % n);
        let shards = (0..n)
            .map(|i| Mutex::new(Shard::new(base + usize::from(i < rem))))
            .collect();
        Table {
            shards,
            hasher: RandomState::new(),
            layout,
            expire_ms: AtomicU64::new(spec.expire_ms),
            clock,
            shared: None,
            take_from: AtomicUsize::new(0),
        }
    }

    pub(crate) fn shard(&self, key: &Key) -> &Mutex<Shard> {
        let h = self.hasher.hash_one(key.as_bytes());
        let n = u64::try_from(self.shards.len()).unwrap_or(1);
        &self.shards[usize::try_from(h % n).unwrap_or(0)]
    }

    pub(crate) fn expire(&self) -> u64 {
        self.expire_ms.load(Ordering::Relaxed)
    }

    /// Applies `f` to the entry for `key`, creating it if needed and
    /// touching it. A no-op (false) when the shard cannot take the key.
    fn update(&self, key: &Key, f: impl FnOnce(&mut Entry, &mut Tally, u64, &Layout)) -> bool {
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let mut s = self.shard(key).lock();
        s.sweep(now, expire);
        let Some(i) = s.find_or_insert(key, now, expire, &self.layout) else {
            return false;
        };
        let shard = &mut *s;
        f(
            &mut shard.nodes[i].entry,
            &mut shard.tally,
            now,
            &self.layout,
        );
        s.touch(i, now);
        true
    }

    /// Raises the request rate, creating the entry.
    pub fn track(&self, key: &Key) {
        if self.shared.is_some() {
            return self.add_own(key, SharedCounter::Req);
        }
        self.update(key, |e, t, now, l| {
            if let Some(w) = l.req {
                e.req.add(now, w);
                t.req = t.req.saturating_add(1);
            }
        });
    }

    /// Raises the error rate, creating the entry.
    pub fn err(&self, key: &Key) {
        if self.shared.is_some() {
            return self.add_own(key, SharedCounter::Err);
        }
        self.update(key, |e, t, now, l| {
            if let Some(w) = l.err {
                e.err.add(now, w);
                t.err = t.err.saturating_add(1);
            }
        });
    }

    /// Raises `conn_cur`. False (and a no-op) when the key cannot be stored.
    pub fn conn_open(&self, key: &Key) -> bool {
        if !self.layout.conn {
            return false;
        }
        self.update(key, |e, t, _, _| {
            e.conn = e.conn.saturating_add(1);
            t.conn = t.conn.saturating_add(1);
        })
    }

    /// Lowers `conn_cur`; a no-op on an absent key, saturating at zero.
    pub fn conn_close(&self, key: &Key) {
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let mut s = self.shard(key).lock();
        s.sweep(now, expire);
        if let Some(i) = s.find(key.as_bytes(), now, expire) {
            if s.nodes[i].entry.conn > 0 {
                s.nodes[i].entry.conn -= 1;
                s.tally.conn = s.tally.conn.saturating_sub(1);
            }
            s.touch(i, now);
        }
    }

    /// Raises general purpose counter `i`, creating the entry. Out of range is a no-op.
    pub fn inc_gpc(&self, key: &Key, i: usize) {
        if i >= self.layout.gpc_n {
            return;
        }
        if self.shared.is_some() {
            if let Ok(g) = u8::try_from(i) {
                self.add_own(key, SharedCounter::Gpc(g));
            }
            return;
        }
        self.update(key, |e, t, now, l| {
            e.gpc[i].add(now, l.gpc_w);
            if t.gpc.len() <= i {
                t.gpc.resize(i + 1, 0);
            }
            t.gpc[i] = t.gpc[i].saturating_add(1);
        });
    }

    /// Reads a counter. Never creates an entry and never touches one.
    pub fn read(&self, key: &Key, counter: Counter) -> u64 {
        if self.shared.is_some() {
            return self.read_shared(key, counter);
        }
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let s = self.shard(key).lock();
        let Some(&i) = s.map.get(key.as_bytes()) else {
            return 0;
        };
        if s.expired(i, now, expire) {
            return 0;
        }
        let (e, l) = (&s.nodes[i].entry, &self.layout);
        match counter {
            Counter::ReqRate => l.req.map_or(0, |w| e.req.rate(now, w)),
            Counter::ErrRate => l.err.map_or(0, |w| e.err.rate(now, w)),
            Counter::ConnCur => e.conn,
            Counter::Gpc(n) => e.gpc.get(n).map_or(0, |w| w.rate(now, l.gpc_w)),
        }
    }

    /// Entries held (including any expired but not yet swept).
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().map.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Totals over every shard, each locked in turn; never walks the entries.
    pub fn stats(&self) -> TableStats {
        let l = &self.layout;
        let mut out = TableStats {
            capacity: 0,
            entries: 0,
            evictions: 0,
            req: l.req.map(|_| 0),
            err: l.err.map(|_| 0),
            conn_cur: l.conn.then_some(0),
            gpc: vec![0; l.gpc_n],
        };
        let add = |sum: &mut Option<u64>, n: u64| {
            if let Some(s) = sum {
                *s = s.saturating_add(n);
            }
        };
        for shard in &self.shards {
            let s = shard.lock();
            out.capacity += s.cap;
            out.entries += s.map.len();
            out.evictions = out.evictions.saturating_add(s.tally.evicted);
            add(&mut out.req, s.tally.req);
            add(&mut out.err, s.tally.err);
            add(&mut out.conn_cur, s.tally.conn);
            for (sum, n) in out.gpc.iter_mut().zip(&s.tally.gpc) {
                *sum = sum.saturating_add(*n);
            }
        }
        out
    }

    /// Changes the expiry; applies to entries already held.
    pub fn set_expire(&self, ms: u64) {
        self.expire_ms.store(ms, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn layout() -> Layout {
        Layout {
            req: Some(60_000),
            err: None,
            conn: true,
            gpc_n: 0,
            gpc_w: 1,
        }
    }

    fn key(n: u64) -> Key {
        Key::from(n.to_be_bytes().to_vec())
    }

    // Regression that fails it: open entries left on the LRU list, so that
    // eviction and sweeps must walk past them (unbounded work under the lock).
    #[test]
    fn open_entries_are_off_the_list() {
        let l = layout();
        let mut s = Shard::new(1_000);
        for n in 0..500 {
            let i = s.find_or_insert(&key(n), 0, 10_000, &l).unwrap();
            s.nodes[i].entry.conn = 1;
            s.touch(i, 0);
        }
        assert!(s.tail == NIL && s.head == NIL, "open entries are listed");
        // Closing puts one back at the head.
        let i = s.find(key(3).as_bytes(), 0, 10_000).unwrap();
        s.nodes[i].entry.conn = 0;
        s.touch(i, 1);
        assert!(s.head == i && s.tail == i);
    }

    // Regression that fails it: a full shard of open entries scanned or evicted.
    #[test]
    fn full_of_open_is_refused_without_a_walk() {
        let l = layout();
        let mut s = Shard::new(50);
        for n in 0..50 {
            let i = s.find_or_insert(&key(n), 0, 10_000, &l).unwrap();
            s.nodes[i].entry.conn = 1;
            s.touch(i, 0);
        }
        assert!(s.find_or_insert(&key(999), 0, 10_000, &l).is_none());
        assert!(s.map.len() == 50);
    }

    // Regression that fails it: a sweep without a work bound.
    #[test]
    fn one_sweep_removes_at_most_the_budget() {
        let l = layout();
        let mut s = Shard::new(1_000);
        for n in 0..200 {
            let i = s.find_or_insert(&key(n), 0, 10_000, &l).unwrap();
            s.touch(i, 0);
        }
        s.sweep(20_000, 10_000);
        assert!(s.map.len() == 200 - SWEEP_BUDGET);
        // Not again within a second.
        s.sweep(20_500, 10_000);
        assert!(s.map.len() == 200 - SWEEP_BUDGET);
        s.sweep(21_000, 10_000);
        assert!(s.map.len() == 200 - 2 * SWEEP_BUDGET);
    }

    // Regression that fails it: shared tables growing the unshared entry. Their
    // per-origin windows live beside the shard, never in `Entry` or `Node`.
    #[test]
    fn unshared_entry_does_not_grow() {
        assert_eq!(std::mem::size_of::<Entry>(), 80);
        assert_eq!(std::mem::size_of::<Node>(), 120);
    }

    // Regression that fails it: conn_close leaving the entry off the list, so
    // it could never be evicted or expired again.
    #[test]
    fn closed_entry_rejoins_the_list() {
        let clock = Arc::new(crate::FakeClock::new(1_000));
        let spec = TableSpec {
            size: 10,
            expire_ms: 10_000,
            counters: vec![CounterSpec::ConnCur],
        };
        let t = Table::new(spec, clock);
        let k = key(1);
        assert!(t.conn_open(&k));
        assert!(t.shard(&k).lock().head == NIL);
        t.conn_close(&k);
        let s = t.shard(&k).lock();
        assert!(s.head != NIL && s.head == s.tail);
    }
}
