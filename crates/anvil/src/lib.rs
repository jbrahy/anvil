//! The anvil server: accept loop, per-request dispatch and the JSON access log.
//!
//! `server` owns accepting and connection limits; `core` holds the protocol-neutral request rules;
//! `dispatch` is the HTTP/1 driver and `h2` the HTTP/2 driver. `admin` is the Unix socket
//! admin API.

mod access_log;
mod acme_challenges;
mod admin;
mod body_room;
mod core;
mod dispatch;
mod drain;
mod h2;
mod handlers;
mod payment;
mod runtime;
mod sandbox;
mod server;
#[cfg_attr(not(test), expect(dead_code, reason = "wired in the routing task"))]
#[cfg_attr(test, allow(dead_code))]
mod site_log;
mod stick;
mod systemd;
mod tarpit;
mod upgrade;

pub use access_log::AccessLog;
pub use acme_challenges::AcmeChallenges;
pub use admin::{
    AdminRequest, AdminResponse, DEFAULT_ADMIN_SOCKET, admin_listen, admin_send, parse_admin_args,
};
pub use handlers::{HandlerSetup, compile_policy};
pub use runtime::{ListenerChange, ReloadHandle, ReloadOutcome, reload_on};
pub use sandbox::{build_envelope, confine, sandbox_preview};
pub use server::{
    Http01, ListenerSpec, Listeners, Opened, Prepared, block_hangups, open, prepare, run,
    run_opened, run_with, serve, spawn_conn,
};
pub use systemd::systemd_listeners;
