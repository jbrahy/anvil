//! Stick-table peers: the wire format, authenticated links between nodes, and
//! the mesh that owns them.
//!
//! No key bytes appear in any `Debug` output, error or log line here.

mod link;
mod mesh;
mod tls;
pub mod wire;

pub use mesh::{LinkState, Mesh, MeshConfig, PeerStatus, SharedTable};
pub use tls::{PeerTls, PeerTlsError};
pub use wire::{
    Frame, MAX_FRAME, MAX_KEY, MAX_TABLES, MAX_UPDATES, MAX_WIRE, TableOffer, UPDATES_BUDGET,
    UPDATES_OVERHEAD, VERSION, WireError, WireUpdate, check, counter_from_wire, counter_to_wire,
    decode, encode, table_digest,
};
