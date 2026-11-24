//! The anvil server: accept loop, per-request dispatch and the JSON access log.
//!
//! `server` owns accepting and connection limits; `core` holds the protocol-neutral request rules;
//! `dispatch` is the HTTP/1 driver.

mod access_log;
mod core;
mod dispatch;
mod server;

pub use access_log::AccessLog;
pub use server::{ListenerSpec, run, serve, spawn_conn};
