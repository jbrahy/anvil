//! Stick tables as policy sees them: compiled specs, key building, the
//! counter-reading view, and the pending tracks a decision carries.
//!
//! No key (an address, a header value, a variable) is ever put in a message or a
//! `Debug` output here: `anvil_stick::Key`'s `Debug` shows only a length.

use crate::matcher::EvalState;
use anvil_config::schema::{StickKey, StickTable, StoreItem};
use anvil_stick::{Counter, CounterSpec, Key, TableSpec};
use http::{HeaderMap, HeaderName};
use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv6Addr};

/// Longest string key kept as is; a longer value is replaced by its SHA-256.
pub(crate) const MAX_KEY_BYTES: usize = 256;

/// Most stick tables one config can share with its peers: what one peer hello carries
/// (`anvil_peers::MAX_TABLES`, which a test there holds equal to this).
pub const MAX_SHARED_TABLES: usize = 64;
/// Longest name of a shared stick table, in bytes: what a peer hello carries per table.
pub const MAX_SHARED_TABLE_NAME: usize = 64;

/// Fixed per-entry memory estimate used by `validate -v`: a conservative upper
/// estimate from `anvil_stick`'s layout (crates/anvil-stick/src/table.rs), not a
/// measurement. The base covers what every entry costs whatever it stores:
/// - a `Node` of 120 bytes (an `Arc<[u8]>` key pointer 16, an `Entry` of 80 that always
///   carries the `req` and `err` windows, `conn` and the `gpc` box pointer, the LRU links
///   16, a flag and padding), in a `Vec` that grows by doubling, so up to 240;
/// - the shard's hash map slot (`Arc<[u8]>` 16 + index 8 + a control byte), at most
///   about 57 bytes once the 7/8 load factor and power-of-two growth are counted;
/// - the free list, up to 16 bytes.
///
/// That sum (about 313) is rounded up to 320. The key is stored once, as an `Arc<[u8]>` shared by the map and the
/// node, so it adds its bytes plus the `Arc` header. Counters are added on top: the
/// `req`/`err` windows are already in the base (counting them again is slack), and `gpc`
/// windows are a separate allocation.
const ENTRY_BASE_BYTES: u64 = 320;
/// The `Arc` header (strong and weak counts) in front of each stored key.
const KEY_HEADER_BYTES: u64 = 16;
const WINDOW_BYTES: u64 = 24;
const CONN_BYTES: u64 = 8;
/// What a `shared` table's entry costs on top, whatever it holds, from
/// `anvil_stick`'s layout (crates/anvil-stick/src/shared.rs, where a test holds the
/// three sizes): its slot of 32 bytes (the list of its origins and two flags) in a
/// `Vec` that grows by doubling, so up to 64, and its place in the list of changed
/// entries, up to 16.
const SHARED_ENTRY_BYTES: u64 = 80;
/// What each origin of a shared entry costs before its windows: 32 bytes (the origin
/// and the pointer to its windows) in a `Vec` that grows by doubling, so up to 64, and
/// the allocation header of the windows, 16.
const ORIGIN_BYTES: u64 = 80;
/// One shared window: the bucket number and three counts.
const SHARED_WINDOW_BYTES: u64 = 32;

/// A read-only view of live counters. `anvil explain` and `validate` use
/// [`NoCounters`]; the server supplies a view over its tables.
pub trait Counters {
    /// The stored value of one counter; 0 when the table or key is unknown.
    fn read(&self, table: &str, key: &Key, counter: Counter) -> u64;

    /// True when the connection that carries this request already holds a
    /// `conn_cur` key for `table`, so a new track would not raise `conn_cur`.
    fn conn_key_held(&self, _table: &str) -> bool {
        false
    }
}

/// Every counter reads 0 and no connection holds a key.
#[derive(Debug, Clone, Copy, Default)]
pub struct NoCounters;

impl Counters for NoCounters {
    fn read(&self, _table: &str, _key: &Key, _counter: Counter) -> u64 {
        0
    }
}

/// How a pending track counts when the server applies it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrackKind {
    /// `track`: one request, also registered for `http_err_rate` and `conn_cur`.
    Request,
    /// `inc_gpc`: general-purpose counter `i` (0-based).
    Gpc(u8),
}

/// One pending table update recorded by evaluation. `Debug` shows the key's length only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Track {
    pub table: String,
    pub key: Key,
    pub kind: TrackKind,
}

/// The `rate` match that led to a terminal deny or tarpit.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Limited {
    pub table: String,
    /// `http_req_rate`, `http_err_rate`, `conn_cur` or `gpc[<i>]`.
    pub counter_label: String,
    /// Seconds for `Retry-After`; the server adds the header only for a 429 answer.
    pub retry_after: Option<u32>,
}

/// A counter named by a `rate` matcher.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RateCounter {
    ReqRate,
    ErrRate,
    ConnCur,
    Gpc(u8),
}

impl RateCounter {
    pub(crate) fn parse(s: &str) -> Option<RateCounter> {
        match s {
            "http_req_rate" => Some(RateCounter::ReqRate),
            "http_err_rate" => Some(RateCounter::ErrRate),
            "conn_cur" => Some(RateCounter::ConnCur),
            _ => {
                let i = s.strip_prefix("gpc[")?.strip_suffix(']')?;
                let plain = !i.is_empty()
                    && i.bytes().all(|b| b.is_ascii_digit())
                    && (i == "0" || !i.starts_with('0'));
                if !plain {
                    return None;
                }
                i.parse::<u8>().ok().map(RateCounter::Gpc)
            }
        }
    }

    pub(crate) fn label(self) -> String {
        match self {
            RateCounter::ReqRate => "http_req_rate".to_string(),
            RateCounter::ErrRate => "http_err_rate".to_string(),
            RateCounter::ConnCur => "conn_cur".to_string(),
            RateCounter::Gpc(i) => format!("gpc[{i}]"),
        }
    }

    pub(crate) fn selector(self) -> Counter {
        match self {
            RateCounter::ReqRate => Counter::ReqRate,
            RateCounter::ErrRate => Counter::ErrRate,
            RateCounter::ConnCur => Counter::ConnCur,
            RateCounter::Gpc(i) => Counter::Gpc(usize::from(i)),
        }
    }
}

/// What a table's entries are keyed by, compiled.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeyKind {
    SrcIp,
    Header(HeaderName),
    Var(String),
}

/// A compiled `[stick_tables.<name>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StickSpec {
    pub table: TableSpec,
    pub key: KeyKind,
    /// Applies to `src_ip` keys; 64 unless configured.
    pub ipv6_prefix: u8,
    /// Counters are shared with the `[peers]` nodes.
    pub shared: bool,
}

impl StickSpec {
    /// Build from a config table that passed `StickTable::problems` (a header
    /// name that is not valid gives `None`).
    pub(crate) fn from_config(t: &StickTable) -> Option<StickSpec> {
        let longest = t
            .longest_window()
            .map_or(1000, |w| u64::try_from(w.as_millis()).unwrap_or(u64::MAX));
        let ms = |w: std::time::Duration| u64::try_from(w.as_millis()).unwrap_or(u64::MAX);
        let counters = t
            .store
            .iter()
            .map(|i| match *i {
                StoreItem::ReqRate(w) => CounterSpec::ReqRate { window_ms: ms(w) },
                StoreItem::ErrRate(w) => CounterSpec::ErrRate { window_ms: ms(w) },
                StoreItem::ConnCur => CounterSpec::ConnCur,
                StoreItem::Gpc(n) => CounterSpec::Gpc {
                    n: usize::from(n),
                    window_ms: longest,
                },
            })
            .collect();
        let key = match &t.key {
            StickKey::SrcIp => KeyKind::SrcIp,
            StickKey::Header(h) => KeyKind::Header(HeaderName::from_bytes(h.as_bytes()).ok()?),
            StickKey::Var(v) => KeyKind::Var(v.clone()),
        };
        Some(StickSpec {
            table: TableSpec {
                size: t.size,
                expire_ms: ms(t.expire.0),
                counters,
            },
            key,
            ipv6_prefix: t.ipv6_prefix.unwrap_or(64),
            shared: t.shared(),
        })
    }

    /// True when a reload may keep this table's entries for `other`: the key, store,
    /// `ipv6_prefix`, size and `shared` match. `expire` is not part of identity (a kept
    /// table takes the new one). A shared table numbers its buckets from the wall clock
    /// and an unshared one from the process clock, so entries kept across a flip would
    /// freeze: a flipped table starts empty. The table name is compared by the caller.
    pub fn same_identity(&self, other: &StickSpec) -> bool {
        self.key == other.key
            && self.shared == other.shared
            && self.ipv6_prefix == other.ipv6_prefix
            && self.table.size == other.table.size
            && same_counters(&self.table.counters, &other.table.counters)
    }

    /// The longest window among the stored rates, in milliseconds.
    pub(crate) fn longest_window_ms(&self) -> u64 {
        self.table
            .counters
            .iter()
            .filter_map(|c| match c {
                CounterSpec::ReqRate { window_ms } | CounterSpec::ErrRate { window_ms } => {
                    Some(*window_ms)
                }
                _ => None,
            })
            .max()
            .unwrap_or(1000)
    }

    pub(crate) fn window_ms(&self, c: RateCounter) -> u64 {
        let find = |want_req: bool| {
            self.table
                .counters
                .iter()
                .find_map(|s| match (*s, want_req) {
                    (CounterSpec::ReqRate { window_ms }, true)
                    | (CounterSpec::ErrRate { window_ms }, false) => Some(window_ms),
                    _ => None,
                })
        };
        match c {
            RateCounter::ReqRate => find(true).unwrap_or(1000),
            RateCounter::ErrRate => find(false).unwrap_or(1000),
            RateCounter::ConnCur => 1000,
            RateCounter::Gpc(_) => self.longest_window_ms(),
        }
    }

    /// Whether the table stores this counter (a gpc index must be below `n`).
    pub(crate) fn stores(&self, c: RateCounter) -> bool {
        self.table.counters.iter().any(|s| match (*s, c) {
            (CounterSpec::ReqRate { .. }, RateCounter::ReqRate)
            | (CounterSpec::ErrRate { .. }, RateCounter::ErrRate)
            | (CounterSpec::ConnCur, RateCounter::ConnCur) => true,
            (CounterSpec::Gpc { n, .. }, RateCounter::Gpc(i)) => usize::from(i) < n,
            _ => false,
        })
    }

    /// Estimated memory of the full table from a fixed, conservative per-entry figure
    /// (see `ENTRY_BASE_BYTES`); an estimate, not a measurement.
    ///
    /// A `shared` table keeps one set of windows per origin (a running process of a
    /// node) in every entry, so it is costed with `origins` of them, taken as at least 1
    /// and at most `anvil_stick::MAX_ORIGINS`, which is all one entry holds. The
    /// configured node count gives the steady figure; a restart or a binary upgrade adds
    /// an origin until the old one's windows have aged out. `conn_cur` is never shared
    /// and has no window per origin. An unshared table ignores `origins`.
    pub fn estimated_bytes(&self, origins: usize) -> u64 {
        let key = KEY_HEADER_BYTES
            + match self.key {
                KeyKind::SrcIp => 16,
                _ => MAX_KEY_BYTES as u64,
            };
        let counters: u64 = self
            .table
            .counters
            .iter()
            .map(|c| match *c {
                CounterSpec::ReqRate { .. } | CounterSpec::ErrRate { .. } => WINDOW_BYTES,
                CounterSpec::ConnCur => CONN_BYTES,
                CounterSpec::Gpc { n, .. } => n as u64 * WINDOW_BYTES,
            })
            .sum();
        let shared = if self.shared {
            let windows: u64 = self
                .table
                .counters
                .iter()
                .map(|c| match *c {
                    CounterSpec::ReqRate { .. } | CounterSpec::ErrRate { .. } => 1,
                    CounterSpec::ConnCur => 0,
                    CounterSpec::Gpc { n, .. } => n as u64,
                })
                .sum();
            let origins = origins.clamp(1, anvil_stick::MAX_ORIGINS) as u64;
            SHARED_ENTRY_BYTES + origins * (ORIGIN_BYTES + windows * SHARED_WINDOW_BYTES)
        } else {
            0
        };
        (self.table.size as u64).saturating_mul(ENTRY_BASE_BYTES + key + counters + shared)
    }

    /// This request's key, or `None` when it cannot be computed (missing header,
    /// unset variable). `src_ip` uses the state's client IP now.
    pub(crate) fn build_key(&self, headers: &HeaderMap, state: &EvalState) -> Option<Key> {
        match &self.key {
            KeyKind::SrcIp => Some(ip_key(state.client_ip, self.ipv6_prefix)),
            KeyKind::Header(name) => headers.get(name).map(|v| string_key(v.as_bytes())),
            KeyKind::Var(name) => state.vars.get(name).map(|v| string_key(v.as_bytes())),
        }
    }
}

/// Counters compared as a set: store order does not matter, windows and sizes do.
fn same_counters(a: &[CounterSpec], b: &[CounterSpec]) -> bool {
    a.len() == b.len() && a.iter().all(|c| b.contains(c)) && b.iter().all(|c| a.contains(c))
}

/// IPv4 (including IPv4-mapped IPv6) as 4 bytes; IPv6 masked to `prefix` bits as 16.
pub(crate) fn ip_key(ip: IpAddr, prefix: u8) -> Key {
    match ip.to_canonical() {
        IpAddr::V4(v4) => Key::from(v4.octets().to_vec()),
        IpAddr::V6(v6) => {
            let bits = u128::from(v6);
            let mask = match prefix {
                0 => 0,
                p if p >= 128 => u128::MAX,
                p => u128::MAX << (128 - u32::from(p)),
            };
            Key::from(Ipv6Addr::from(bits & mask).octets().to_vec())
        }
    }
}

/// The value bytes, or their SHA-256 when longer than [`MAX_KEY_BYTES`].
pub(crate) fn string_key(v: &[u8]) -> Key {
    if v.len() > MAX_KEY_BYTES {
        let d = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, v);
        Key::from(d.as_ref().to_vec())
    } else {
        Key::from(v)
    }
}

/// How `rate` matchers read counters during one evaluation.
pub(crate) trait RateEnv {
    /// The counter's value for this request's key, or `None` when the key cannot
    /// be computed or the table is unknown.
    fn rate(&self, table: &str, counter: RateCounter) -> Option<u64>;
    /// A `rate` matcher evaluated true.
    fn hit(&self, table: &str, counter: RateCounter);
    /// Number of recorded hits, and a way to drop hits made after that point.
    fn mark(&self) -> usize;
    fn reset(&self, mark: usize);
}

/// The environment of `Matcher::matches`: no tables, so a `rate` matcher is false.
pub(crate) struct NoRate;

impl RateEnv for NoRate {
    fn rate(&self, _: &str, _: RateCounter) -> Option<u64> {
        None
    }
    fn hit(&self, _: &str, _: RateCounter) {}
    fn mark(&self) -> usize {
        0
    }
    fn reset(&self, _: usize) {}
}

/// Reads counters plus this request's pending tracks.
pub(crate) struct LiveRate<'a> {
    pub(crate) tables: &'a BTreeMap<String, StickSpec>,
    pub(crate) counters: &'a dyn Counters,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) state: &'a EvalState,
    pub(crate) tracks: &'a [Track],
    pub(crate) tracked: &'a BTreeMap<String, Key>,
    pub(crate) hits: RefCell<Vec<(String, RateCounter)>>,
    /// A rate condition was true. Unlike `hits` it stays whatever became of its branch.
    pub(crate) any_true: Cell<bool>,
}

impl RateEnv for LiveRate<'_> {
    fn rate(&self, table: &str, counter: RateCounter) -> Option<u64> {
        let spec = self.tables.get(table)?;
        let key = match self.tracked.get(table) {
            Some(k) => k.clone(),
            None => spec.build_key(self.headers, self.state)?,
        };
        let stored = self.counters.read(table, &key, counter.selector());
        let own = |kind: TrackKind| -> u64 {
            self.tracks
                .iter()
                .filter(|t| t.table == table && t.kind == kind && t.key == key)
                .count() as u64
        };
        let pending = match counter {
            RateCounter::ReqRate => own(TrackKind::Request),
            RateCounter::ErrRate => 0,
            RateCounter::ConnCur => {
                u64::from(own(TrackKind::Request) > 0 && !self.counters.conn_key_held(table))
            }
            RateCounter::Gpc(i) => own(TrackKind::Gpc(i)),
        };
        Some(stored.saturating_add(pending))
    }

    fn hit(&self, table: &str, counter: RateCounter) {
        self.any_true.set(true);
        self.hits.borrow_mut().push((table.to_owned(), counter));
    }

    fn mark(&self) -> usize {
        self.hits.borrow().len()
    }

    fn reset(&self, mark: usize) {
        self.hits.borrow_mut().truncate(mark);
    }
}

/// `Retry-After` seconds for a matched counter: its window capped at 60 s, 1 for
/// `conn_cur`, the table's longest window capped at 60 s for `gpc`.
pub(crate) fn retry_after(spec: &StickSpec, c: RateCounter) -> u32 {
    let secs = spec.window_ms(c).div_ceil(1000).clamp(1, 60);
    u32::try_from(secs).unwrap_or(60)
}
