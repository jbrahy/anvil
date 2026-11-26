//! The live stick tables: kept across reloads by identity, read by policy through a
//! read-only view, updated after evaluation from the decision's tracks, and the
//! per-connection guard that holds `conn_cur` keys until the connection closes.
//!
//! No key (an address, a header value, a variable) is ever put in a log line, an error
//! or a `Debug` output here.

use anvil_policy::{Counters, Decision, Outcome, Policy, StickSpec, TrackKind};
use anvil_stick::{Clock, Counter, CounterSpec, Key, Table};
use arc_swap::ArcSwap;
use std::collections::BTreeMap;
use std::fmt;
use std::sync::{Arc, Mutex, Weak};

/// The tables of one generation, by name.
pub(crate) type TableMap = BTreeMap<String, Arc<Table>>;

/// The live tables, swapped whole on reload. Requests and connections keep the
/// `Arc<Table>` they used until they finish.
pub(crate) type LiveTables = Arc<ArcSwap<TableMap>>;

/// Fresh tables for `specs`.
pub(crate) fn build(specs: &BTreeMap<String, StickSpec>, clock: &Arc<dyn Clock>) -> TableMap {
    specs
        .iter()
        .map(|(name, spec)| {
            let table = Table::new(spec.table.clone(), Arc::clone(clock));
            (name.clone(), Arc::new(table))
        })
        .collect()
}

/// The tables after a reload from `old_specs` (what `old` was built from) to `new_specs`:
/// a table whose name and identity are unchanged keeps its `Arc` (and entries) and takes
/// the new `expire`; a changed or new table starts empty; a removed one is dropped.
pub(crate) fn rebuild(
    old: &TableMap,
    old_specs: &BTreeMap<String, StickSpec>,
    new_specs: &BTreeMap<String, StickSpec>,
    clock: &Arc<dyn Clock>,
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
                None => Arc::new(Table::new(spec.table.clone(), Arc::clone(clock))),
            };
            (name.clone(), table)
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
