//! Sharded, size-bounded tables of per-key sliding-window counters.
//!
//! This crate knows nothing of configuration or policy: callers build
//! [`Key`]s and a [`TableSpec`], and the [`Table`] keeps the counters.
//! No key is ever printed: `Key`'s `Debug` shows only its length.

mod clock;
mod shared;
mod table;
mod window;

pub use clock::{Clock, FakeClock, SystemClock, WallClock};
pub use shared::{
    MAX_ORIGINS, Merge, NodeId, ORIGINS_PER_NODE, Origin, SharedCounter, SharedStats,
    SnapshotCursor, Update,
};
pub use table::{Counter, CounterSpec, Key, Table, TableSpec, TableStats};
