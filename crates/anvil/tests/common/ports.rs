//! Test ports and child processes.
//!
//! macOS has no atomic close-on-exec: a new socket exists for a moment before it is marked.
//! A child spawned by another test thread in that moment keeps the socket for its whole
//! life, so the port stays bound (or the connection open) after the test has closed it.
//! So every child spawn, and every creation of a socket that a test later expects to be
//! closed, refused or bindable again, happens under one lock. The lock is not re-entrant:
//! nothing here may be called while it is held.

use std::net::{TcpListener, ToSocketAddrs};
use std::process::{Child, Command, ExitStatus, Output, Stdio};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard};

static LOCK: Mutex<()> = Mutex::new(());

/// No child is spawned while the guard is held.
pub fn lock() -> MutexGuard<'static, ()> {
    LOCK.lock().unwrap_or_else(|p| p.into_inner())
}

/// Runs `f` while no child is spawned.
pub fn locked<T>(f: impl FnOnce() -> T) -> T {
    let _one = lock();
    f()
}

/// A port free now, below the ephemeral ranges (Linux from 32768, macOS from 49152), so
/// that no client connection takes it as its own port between the pick and the bind (or
/// the check that nothing listens on it).
pub fn free_port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seed = u64::from(std::process::id()) * 7919;
    loop {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let port = 20000 + ((seed + n) % 12000) as u16;
        if locked(|| TcpListener::bind(("127.0.0.1", port)).is_ok()) {
            return port;
        }
    }
}

/// A listener for a server run in the test process, on the current tokio runtime.
pub fn listener(addr: impl ToSocketAddrs) -> tokio::net::TcpListener {
    let l = locked(|| TcpListener::bind(addr)).unwrap();
    l.set_nonblocking(true).unwrap();
    tokio::net::TcpListener::from_std(l).unwrap()
}

/// `Command::spawn`. The lock is held for the spawn only, not for the child's life.
pub fn spawn(c: &mut Command) -> std::io::Result<Child> {
    locked(|| c.spawn())
}

/// `Command::output`.
pub fn output(c: &mut Command) -> std::io::Result<Output> {
    c.stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    spawn(c)?.wait_with_output()
}

/// `Command::status`.
pub fn status(c: &mut Command) -> std::io::Result<ExitStatus> {
    spawn(c)?.wait()
}
