//! The anvil server: accept loop, per-request dispatch and the JSON access log.
//!
//! `server` owns accepting and connection limits; `core` holds the protocol-neutral request rules;
//! `dispatch` is the HTTP/1 driver and `h2` the HTTP/2 driver. `admin` is the Unix socket
//! admin API.

mod access_log;
mod acme_challenges;
mod admin;
mod core;
mod dispatch;
mod drain;
mod h2;
mod payment;
mod runtime;
mod server;
mod stick;
mod tarpit;

pub use access_log::AccessLog;
pub use acme_challenges::AcmeChallenges;
pub use admin::{
    AdminRequest, AdminResponse, DEFAULT_ADMIN_SOCKET, admin_listen, admin_send, parse_admin_args,
};
pub use runtime::{ListenerChange, ReloadHandle, ReloadOutcome, reload_on};
pub use server::{Http01, ListenerSpec, Prepared, prepare, run, serve, spawn_conn};
