//! The sharded table: a mutex over an LRU map per shard.
use crate::clock::Clock;
use crate::window::Window;
use parking_lot::Mutex;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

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

#[derive(Default)]
struct Entry {
    last_touch: u64,
    req: Window,
    err: Window,
    conn: u64,
    gpc: Box<[Window]>,
}

struct Node {
    key: Arc<[u8]>,
    entry: Entry,
    prev: usize,
    next: usize,
}

/// Window lengths and presence of each counter, fixed at construction.
#[derive(Clone, Copy)]
struct Layout {
    req: Option<u64>,
    err: Option<u64>,
    conn: bool,
    gpc_n: usize,
    gpc_w: u64,
}

struct Shard {
    cap: usize,
    map: HashMap<Arc<[u8]>, usize>,
    nodes: Vec<Node>,
    free: Vec<usize>,
    head: usize, // most recently touched
    tail: usize, // least recently touched
    last_sweep: u64,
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
        }
    }

    fn unlink(&mut self, i: usize) {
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
        self.unlink(i);
        let key = self.nodes[i].key.clone();
        self.map.remove(&key);
        self.nodes[i].entry = Entry::default();
        self.free.push(i);
    }

    fn expired(&self, i: usize, now: u64, expire: u64) -> bool {
        let e = &self.nodes[i].entry;
        e.conn == 0 && now.saturating_sub(e.last_touch) >= expire
    }

    /// Drops expired entries from the cold end, at most once a second.
    fn sweep(&mut self, now: u64, expire: u64) {
        if now.saturating_sub(self.last_sweep) < SWEEP_EVERY_MS {
            return;
        }
        self.last_sweep = now;
        let mut i = self.tail;
        for _ in 0..SWEEP_BUDGET {
            if i == NIL {
                break;
            }
            let prev = self.nodes[i].prev;
            if self.nodes[i].entry.conn == 0 {
                if self.expired(i, now, expire) {
                    self.remove(i);
                } else {
                    break; // list is in touch order: the rest are newer
                }
            }
            i = prev;
        }
    }

    /// The live node for `key`, or None. An expired node is dropped.
    fn find(&mut self, key: &[u8], now: u64, expire: u64) -> Option<usize> {
        let i = *self.map.get(key)?;
        if self.expired(i, now, expire) {
            self.remove(i);
            return None;
        }
        Some(i)
    }

    /// The live node for `key`, inserting (and evicting the coldest closed
    /// entry) when absent. None when the shard is full of open connections.
    fn find_or_insert(&mut self, key: &Key, now: u64, expire: u64, lay: &Layout) -> Option<usize> {
        if let Some(i) = self.find(key.as_bytes(), now, expire) {
            return Some(i);
        }
        if self.cap == 0 {
            return None;
        }
        if self.map.len() >= self.cap {
            let mut victim = self.tail;
            while victim != NIL && self.nodes[victim].entry.conn > 0 {
                victim = self.nodes[victim].prev;
            }
            if victim == NIL {
                return None;
            }
            self.remove(victim);
        }
        let k: Arc<[u8]> = Arc::from(key.as_bytes());
        let entry = Entry {
            last_touch: now,
            gpc: vec![Window::default(); lay.gpc_n].into_boxed_slice(),
            ..Entry::default()
        };
        let node = Node {
            key: k.clone(),
            entry,
            prev: NIL,
            next: NIL,
        };
        let i = if let Some(i) = self.free.pop() {
            self.nodes[i] = node;
            i
        } else {
            self.nodes.push(node);
            self.nodes.len() - 1
        };
        self.map.insert(k, i);
        self.push_front(i);
        Some(i)
    }

    fn touch(&mut self, i: usize, now: u64) {
        self.nodes[i].entry.last_touch = now;
        if self.head != i {
            self.unlink(i);
            self.push_front(i);
        }
    }
}

/// A sharded table of per-key counters, bounded to `spec.size` entries.
pub struct Table {
    shards: Vec<Mutex<Shard>>,
    hasher: RandomState,
    layout: Layout,
    expire_ms: AtomicU64,
    clock: Arc<dyn Clock>,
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
        }
    }

    fn shard(&self, key: &Key) -> &Mutex<Shard> {
        let h = self.hasher.hash_one(key.as_bytes());
        let n = u64::try_from(self.shards.len()).unwrap_or(1);
        &self.shards[usize::try_from(h % n).unwrap_or(0)]
    }

    fn expire(&self) -> u64 {
        self.expire_ms.load(Ordering::Relaxed)
    }

    /// Applies `f` to the entry for `key`, creating it if needed and
    /// touching it. A no-op (false) when the shard cannot take the key.
    fn update(&self, key: &Key, f: impl FnOnce(&mut Entry, u64, &Layout)) -> bool {
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let mut s = self.shard(key).lock();
        s.sweep(now, expire);
        let Some(i) = s.find_or_insert(key, now, expire, &self.layout) else {
            return false;
        };
        s.touch(i, now);
        f(&mut s.nodes[i].entry, now, &self.layout);
        true
    }

    /// Raises the request rate, creating the entry.
    pub fn track(&self, key: &Key) {
        self.update(key, |e, now, l| {
            if let Some(w) = l.req {
                e.req.add(now, w);
            }
        });
    }

    /// Raises the error rate, creating the entry.
    pub fn err(&self, key: &Key) {
        self.update(key, |e, now, l| {
            if let Some(w) = l.err {
                e.err.add(now, w);
            }
        });
    }

    /// Raises `conn_cur`. False (and a no-op) when the key cannot be stored.
    pub fn conn_open(&self, key: &Key) -> bool {
        if !self.layout.conn {
            return false;
        }
        self.update(key, |e, _, _| e.conn = e.conn.saturating_add(1))
    }

    /// Lowers `conn_cur`; a no-op on an absent key, saturating at zero.
    pub fn conn_close(&self, key: &Key) {
        let (now, expire) = (self.clock.now_ms(), self.expire());
        let mut s = self.shard(key).lock();
        s.sweep(now, expire);
        if let Some(i) = s.find(key.as_bytes(), now, expire) {
            s.touch(i, now);
            let e = &mut s.nodes[i].entry;
            e.conn = e.conn.saturating_sub(1);
        }
    }

    /// Raises general purpose counter `i`, creating the entry. Out of range is a no-op.
    pub fn inc_gpc(&self, key: &Key, i: usize) {
        if i >= self.layout.gpc_n {
            return;
        }
        self.update(key, |e, now, l| e.gpc[i].add(now, l.gpc_w));
    }

    /// Reads a counter. Never creates an entry and never touches one.
    pub fn read(&self, key: &Key, counter: Counter) -> u64 {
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

    /// Changes the expiry; applies to entries already held.
    pub fn set_expire(&self, ms: u64) {
        self.expire_ms.store(ms, Ordering::Relaxed);
    }
}
