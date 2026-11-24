//! The anvil server: accept loop, per-request dispatch and the JSON access log.
//!
//! `server` owns accepting and connection limits; `dispatch` owns per-request policy
//! evaluation and outcome handling.

mod access_log;
mod dispatch;
mod server;

pub use access_log::AccessLog;
pub use server::{run, serve, spawn_conn};
