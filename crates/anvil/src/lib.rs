//! The anvil server: accept loop, per-request dispatch and the JSON access log.
//!
//! `server` owns accepting and connection limits; `core` holds the protocol-neutral request rules;
//! `dispatch` is the HTTP/1 driver and `h2` the HTTP/2 driver.

mod access_log;
mod acme_challenges;
mod core;
mod dispatch;
mod h2;
mod payment;
mod runtime;
mod server;
mod stick;
mod tarpit;

pub use access_log::AccessLog;
pub use acme_challenges::AcmeChallenges;
pub use runtime::{ReloadHandle, reload_on};
pub use server::{Http01, ListenerSpec, Prepared, prepare, run, serve, spawn_conn};
