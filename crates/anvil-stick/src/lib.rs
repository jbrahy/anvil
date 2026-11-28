//! Sharded, size-bounded tables of per-key sliding-window counters.
//!
//! This crate knows nothing of configuration or policy: callers build
//! [`Key`]s and a [`TableSpec`], and the [`Table`] keeps the counters.
//! No key is ever printed: `Key`'s `Debug` shows only its length.

mod clock;
mod table;
mod window;

pub use clock::{Clock, FakeClock, SystemClock};
pub use table::{Counter, CounterSpec, Key, Table, TableSpec, TableStats};
