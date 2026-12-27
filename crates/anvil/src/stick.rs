//! The live stick tables: kept across reloads by identity, read by policy through a
//! read-only view, updated after evaluation from the decision's tracks, and the
//! per-connection guard that holds `conn_cur` keys until the connection closes.
//!
//! No key (an address, a header value, a variable) is ever put in a log line, an error
//! or a `Debug` output here.

use anvil_peers::SharedTable;
use anvil_policy::{Counters, Decision, Outcome, Policy, StickSpec, TrackKind};
use anvil_stick::{Clock, Counter, CounterSpec, Key, NodeId, Origin, Table, WallClock};
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

/// The tables of one generation, by name.
pub(crate) type TableMap = BTreeMap<String, Arc<Table>>;

/// The live tables, swapped whole on reload. Requests and connections keep the
/// `Arc<Table>` they used until they finish.
pub(crate) type LiveTables = Arc<ArcSwap<TableMap>>;

/// What every table of this process is built with, fixed at process start.
#[derive(Clone)]
pub(crate) struct Seed {
    /// The clock unshared tables count with.
    pub(crate) process: Arc<dyn Clock>,
    /// This process's incarnation, its origin in every shared table: Unix milliseconds at
    /// process start. A reload never changes it.
    pub(crate) incarnation: u64,
}

/// An empty table for `spec`. A shared one numbers its buckets from the wall clock, so
/// every node agrees on which bucket is which, and counts under this process's origin; an
/// unshared one is exactly what it was before peers existed.
fn new_table(spec: &StickSpec, seed: &Seed) -> Table {
    if spec.shared {
        let me = Origin {
            node: NodeId(0),
            incarnation: seed.incarnation,
        };
        Table::new_shared(spec.table.clone(), Arc::new(WallClock), me)
    } else {
        Table::new(spec.table.clone(), Arc::clone(&seed.process))
    }
}

/// Fresh tables for `specs`.
pub(crate) fn build(specs: &BTreeMap<String, StickSpec>, seed: &Seed) -> TableMap {
    specs
        .iter()
        .map(|(name, spec)| (name.clone(), Arc::new(new_table(spec, seed))))
        .collect()
}

/// The tables after a reload from `old_specs` (what `old` was built from) to `new_specs`:
/// a table whose name and identity are unchanged keeps its `Arc` (and entries) and takes
/// the new `expire`; a changed or new table starts empty; a removed one is dropped.
/// `shared` is part of the identity, so a table flipped either way starts empty.
pub(crate) fn rebuild(
    old: &TableMap,
    old_specs: &BTreeMap<String, StickSpec>,
    new_specs: &BTreeMap<String, StickSpec>,
    seed: &Seed,
) -> TableMap {
    new_specs
        .iter()
        .map(|(name, spec)| {
            let kept = old_specs
                .get(name)
                .filter(|o| o.same_identity(spec))
                .and_then(|o| old.get(name).map(|t| (o, t)));
            let table = match kept {
                Some((o, t)) => {
                    if o.table.expire_ms != spec.table.expire_ms {
                        t.set_expire(spec.table.expire_ms);
                    }
                    Arc::clone(t)
                }
                None => Arc::new(new_table(spec, seed)),
            };
            (name.clone(), table)
        })
        .collect()
}

/// The shortest window among the counters a shared table exchanges, in milliseconds: what
/// the mesh's clock offset warning is measured against.
fn shortest_window_ms(spec: &StickSpec) -> u64 {
    spec.table
        .counters
        .iter()
        .filter_map(|c| match *c {
            CounterSpec::ReqRate { window_ms }
            | CounterSpec::ErrRate { window_ms }
            | CounterSpec::Gpc { window_ms, .. } => Some(window_ms),
            CounterSpec::ConnCur => None,
        })
        .min()
        .unwrap_or(u64::MAX)
}

/// The shared tables among `tables` (built from `specs`), as the mesh takes them. Each
/// carries the very `Arc` requests count in: the mesh restarts every link when a table it
/// is given is another one than before, and keeps them when all are the same.
pub(crate) fn shared(
    specs: &BTreeMap<String, StickSpec>,
    tables: &TableMap,
) -> BTreeMap<String, SharedTable> {
    specs
        .iter()
        .filter(|(_, spec)| spec.shared)
        .filter_map(|(name, spec)| {
            let table = tables.get(name)?;
            let shared = SharedTable {
                table: Arc::clone(table),
                digest: anvil_peers::table_digest(spec),
                shortest_window_ms: shortest_window_ms(spec),
            };
            Some((name.clone(), shared))
        })
        .collect()
}

/// One `conn_cur` key held by a connection. The table is held weakly: a reload that
/// changes or removes it must free it (up to `size` entries) even while long-lived
/// connections still hold keys in it; closing on a freed table is a no-op.
struct Held {
    name: String,
    table: Weak<Table>,
    key: Key,
}

impl Held {
    /// True when this key was opened on the very table `table` (not an older generation).
    fn on(&self, table: &Arc<Table>) -> bool {
        Weak::ptr_eq(&self.table, &Arc::downgrade(table))
    }

    /// Lowers `conn_cur` for the key if its table is still alive.
    fn close(&self) {
        if let Some(t) = self.table.upgrade() {
            t.conn_close(&self.key);
        }
    }
}

/// The `conn_cur` keys one connection holds: at most one per table name, the first one
/// tracked. Dropping it (when the connection closes) closes every held key on the table
/// it was opened on, even after a reload replaced that table, as long as that table is
/// still alive (a table no one else uses is freed, not kept by the guard). The mutex is never held
/// across an await.
#[derive(Default)]
pub(crate) struct ConnTables {
    held: Mutex<Vec<Held>>,
}

impl fmt::Debug for ConnTables {
    /// Shows how many keys are held, never the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let n = self.lock().len();
        f.debug_struct("ConnTables").field("held", &n).finish()
    }
}

impl ConnTables {
    fn lock(&self) -> std::sync::MutexGuard<'_, Vec<Held>> {
        self.held.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// True when this connection holds a key in `table` (the very table, not an older
    /// generation of the same name).
    fn holds(&self, name: &str, table: &Arc<Table>) -> bool {
        self.lock().iter().any(|h| h.name == name && h.on(table))
    }

    /// Opens `conn_cur` for `key` unless this connection already holds a key in `table`.
    /// A key held in an older generation of the table (replaced by a reload) is closed
    /// there and the new one opened, so the bound stays one key per name.
    fn open(&self, name: &str, table: &Arc<Table>, key: &Key) {
        let mut held = self.lock();
        if let Some(i) = held.iter().position(|h| h.name == name) {
            if held[i].on(table) {
                return;
            }
            held.swap_remove(i).close();
        }
        // Only a key whose open succeeded is recorded.
        if table.conn_open(key) {
            held.push(Held {
                name: name.to_owned(),
                table: Arc::downgrade(table),
                key: key.clone(),
            });
        }
    }
}

impl Drop for ConnTables {
    fn drop(&mut self) {
        let held = std::mem::take(&mut *self.lock());
        for h in held {
            h.close();
        }
    }
}

/// The read-only view policy evaluates with: it reads counters and never creates, raises
/// or touches an entry. `conn` is the connection's guard (none for `explain`).
pub(crate) struct View<'a> {
    pub(crate) tables: &'a TableMap,
    pub(crate) conn: Option<&'a ConnTables>,
}

impl Counters for View<'_> {
    fn read(&self, table: &str, key: &Key, counter: Counter) -> u64 {
        self.tables.get(table).map_or(0, |t| t.read(key, counter))
    }

    fn conn_key_held(&self, table: &str) -> bool {
        match (self.conn, self.tables.get(table)) {
            (Some(c), Some(t)) => c.holds(table, t),
            _ => false,
        }
    }
}

/// What a request still owes its tables once its final status is known: the
/// `http_err_rate` updates for its `track`ed tables.
#[derive(Default)]
pub(crate) struct Applied {
    err: Vec<(Arc<Table>, Key)>,
}

impl fmt::Debug for Applied {
    /// Shows how many tables are owed, never the keys.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Applied")
            .field("err", &self.err.len())
            .finish()
    }
}

impl Applied {
    /// The final status is known: a 4xx or 5xx raises `http_err_rate` in every tracked
    /// table that stores it. Runs at most once per request.
    pub(crate) fn answered(&mut self, status: u16) {
        let owed = std::mem::take(&mut self.err);
        if (400..600).contains(&status) {
            for (t, k) in owed {
                t.err(&k);
            }
        }
    }
}

/// True when the spec stores `http_err_rate`.
fn stores_err(spec: &StickSpec) -> bool {
    spec.table
        .counters
        .iter()
        .any(|c| matches!(c, CounterSpec::ErrRate { .. }))
}

/// Applies the decision's tracks: `track` raises the request rate, registers the key for
/// `http_err_rate` and opens `conn_cur` on the connection guard; `inc_gpc` only raises
/// its counter. A limit's own deny or tarpit never feeds `http_err_rate`.
pub(crate) fn apply(
    tables: &TableMap,
    policy: &Policy,
    decision: &Decision,
    conn: &ConnTables,
) -> Applied {
    let own_limit = decision.limited.is_some()
        && matches!(
            decision.outcome,
            Outcome::Deny { .. } | Outcome::Tarpit { .. }
        );
    let mut applied = Applied::default();
    for track in &decision.tracks {
        let Some(table) = tables.get(&track.table) else {
            continue;
        };
        match track.kind {
            TrackKind::Request => {
                table.track(&track.key);
                conn.open(&track.table, table, &track.key);
                let err = policy
                    .stick_tables()
                    .get(&track.table)
                    .is_some_and(stores_err);
                if err && !own_limit {
                    applied.err.push((Arc::clone(table), track.key.clone()));
                }
            }
            TrackKind::Gpc(i) => table.inc_gpc(&track.key, usize::from(i)),
        }
    }
    applied
}

/// `"<table>.<counter>"` for the access log's `limited`: names only, never the key.
pub(crate) fn limited_label(decision: &Decision) -> Option<String> {
    decision
        .limited
        .as_ref()
        .map(|l| format!("{}.{}", l.table, l.counter_label))
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_stick::{FakeClock, TableSpec};

    fn table() -> Arc<Table> {
        let spec = TableSpec {
            size: 16,
            expire_ms: 60_000,
            counters: vec![CounterSpec::ConnCur],
        };
        Arc::new(Table::new(spec, Arc::new(FakeClock::new(0))))
    }

    fn spec(shared: bool, expire_ms: u64) -> StickSpec {
        StickSpec {
            table: TableSpec {
                size: 16,
                expire_ms,
                counters: vec![
                    CounterSpec::ReqRate { window_ms: 60_000 },
                    CounterSpec::ErrRate { window_ms: 20_000 },
                    CounterSpec::ConnCur,
                ],
            },
            key: anvil_policy::KeyKind::SrcIp,
            ipv6_prefix: 64,
            shared,
        }
    }

    fn seed() -> Seed {
        Seed {
            process: Arc::new(FakeClock::new(0)),
            incarnation: 7,
        }
    }

    fn specs(shared: bool, expire_ms: u64) -> BTreeMap<String, StickSpec> {
        BTreeMap::from([("t".to_string(), spec(shared, expire_ms))])
    }

    /// Regression caught: a `shared` spec builds an unshared table (nothing is exchanged),
    /// or an unshared spec a shared one (it would count on the wall clock and pay for
    /// origins it never has).
    #[test]
    fn only_a_shared_spec_builds_a_shared_table() {
        assert!(build(&specs(true, 1000), &seed())["t"].is_shared());
        assert!(!build(&specs(false, 1000), &seed())["t"].is_shared());
    }

    /// Regression caught: a table whose `shared` flips on reload keeps its `Arc` and its
    /// entries (the buckets are numbered from another clock on each side of the flip, so
    /// they would freeze), in either direction.
    #[test]
    fn a_flipped_table_starts_empty() {
        let k = Key::from(&b"k"[..]);
        for from in [true, false] {
            let old = build(&specs(from, 1000), &seed());
            old["t"].track(&k);
            assert_eq!(old["t"].len(), 1);
            let new = rebuild(&old, &specs(from, 1000), &specs(!from, 1000), &seed());
            assert!(!Arc::ptr_eq(&old["t"], &new["t"]), "from shared = {from}");
            assert_eq!(new["t"].is_shared(), !from);
            assert_eq!(new["t"].len(), 0);
        }
    }

    /// Regression caught: a reload that leaves a shared table as it is (or changes only
    /// its `expire`) hands the mesh another `Arc`, which restarts every link and resyncs
    /// every table on every reload.
    #[test]
    fn an_unchanged_shared_table_is_given_to_the_mesh_as_the_same_arc() {
        let old = build(&specs(true, 1000), &seed());
        let before = shared(&specs(true, 1000), &old);
        let new = rebuild(&old, &specs(true, 1000), &specs(true, 2000), &seed());
        let after = shared(&specs(true, 2000), &new);
        assert!(Arc::ptr_eq(&before["t"].table, &after["t"].table));
        assert!(Arc::ptr_eq(&after["t"].table, &new["t"]));
        assert_eq!(before["t"].digest, after["t"].digest);
        // The shortest shared window, never `conn_cur`'s (it has none).
        assert_eq!(after["t"].shortest_window_ms, 20_000);
        // An unshared table is never given to the mesh.
        let local = build(&specs(false, 1000), &seed());
        assert!(shared(&specs(false, 1000), &local).is_empty());
    }

    /// Regression caught: a guard `Debug` that prints its keys puts client addresses in
    /// any log line or panic message that formats runtime state.
    #[test]
    fn guard_debug_hides_keys() {
        let t = table();
        let g = ConnTables::default();
        let secret = b"203.0.113.77-secret".to_vec();
        g.open("t", &t, &Key::from(secret));
        let text = format!("{g:?} {:?}", Applied::default());
        assert!(
            !text.contains("203.0.113.77"),
            "a key appears in a Debug output"
        );
        assert!(!text.contains("secret"), "a key appears in a Debug output");
    }

    /// Regression caught: a guard that records a second key per table (or forgets to
    /// close on drop) leaks `conn_cur` forever.
    #[test]
    fn guard_holds_one_key_per_table_and_closes_on_drop() {
        let t = table();
        let (a, b) = (Key::from(&b"a"[..]), Key::from(&b"b"[..]));
        {
            let g = ConnTables::default();
            g.open("t", &t, &a);
            g.open("t", &t, &a);
            g.open("t", &t, &b);
            assert_eq!(t.read(&a, Counter::ConnCur), 1);
            assert_eq!(t.read(&b, Counter::ConnCur), 0);
        }
        assert_eq!(t.read(&a, Counter::ConnCur), 0);
    }

    /// Regression caught: after a reload replaced a table, the guard closes on the new
    /// table (a no-op) and the old table's count never drops; or it keeps the old
    /// generation and the new table never sees the connection.
    #[test]
    fn guard_moves_to_a_replaced_table() {
        let (old, new) = (table(), table());
        let k = Key::from(&b"k"[..]);
        let g = ConnTables::default();
        g.open("t", &old, &k);
        g.open("t", &new, &k);
        assert_eq!(old.read(&k, Counter::ConnCur), 0);
        assert_eq!(new.read(&k, Counter::ConnCur), 1);
        drop(g);
        assert_eq!(new.read(&k, Counter::ConnCur), 0);
    }

    /// Regression caught: a guard that holds its tables strongly (`Arc<Table>` in `Held`)
    /// keeps every table a reload replaced or removed alive, with all its entries, until
    /// the connection closes; on a long-lived connection across N reloads that is N
    /// generations, breaking the fixed memory per table.
    #[test]
    fn guard_does_not_keep_a_dropped_table_alive() {
        let t = table();
        let k = Key::from(&b"k"[..]);
        let g = ConnTables::default();
        g.open("t", &t, &k);
        assert_eq!(t.read(&k, Counter::ConnCur), 1);
        let weak = Arc::downgrade(&t);
        drop(t);
        assert!(
            weak.upgrade().is_none(),
            "the guard kept a dropped table alive"
        );
        // Closing on a freed table is a no-op.
        drop(g);
        assert!(weak.upgrade().is_none());
    }

    /// Regression caught: holding the table weakly must not stop a live table's
    /// `conn_cur` from being lowered, nor let a second key into it.
    #[test]
    fn guard_still_closes_on_a_live_table() {
        let t = table();
        let (a, b) = (Key::from(&b"a"[..]), Key::from(&b"b"[..]));
        let g = ConnTables::default();
        g.open("t", &t, &a);
        assert!(g.holds("t", &t));
        g.open("t", &t, &b);
        assert_eq!(t.read(&b, Counter::ConnCur), 0);
        assert_eq!(Arc::strong_count(&t), 1);
        drop(g);
        assert_eq!(t.read(&a, Counter::ConnCur), 0);
    }
}
