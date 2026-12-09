//! Stick-table peers: the wire format shared between nodes.
//!
//! No key bytes appear in any `Debug` output or error here.

pub mod wire;

pub use wire::{
    Frame, MAX_FRAME, MAX_KEY, MAX_TABLES, MAX_UPDATES, TableOffer, VERSION, WireError, WireUpdate,
    counter_from_wire, counter_to_wire, decode, encode, table_digest,
};
