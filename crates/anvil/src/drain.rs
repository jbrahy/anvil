//! Process-wide graceful drain: the listeners close, the connections are told to close
//! once their in-flight requests are answered, and what is left when the cap passes is
//! cut. One-way: nothing accepts again. `ReloadHandle::graceful_drain` runs it.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use tokio::sync::watch;

/// The listeners a drain stopped, by `(name, bind)`, each with a receiver that closes
/// once its socket is closed.
pub(crate) type Stopped = Vec<((String, String), watch::Receiver<()>)>;

/// Writes `line` to stderr from its own thread: a drain and a shutdown never wait on a
/// stderr nothing reads.
pub(crate) fn note(line: String) {
    std::thread::spawn(move || eprintln!("{line}"));
}

pub(crate) struct Drain {
    /// `Some` once draining. A reload holds this lock while it commits, so it commits
    /// entirely before the drain starts (which then closes its listeners) or is refused.
    gate: Mutex<Option<Stopped>>,
    /// `true` cuts every connection. Each connection and each HTTP/2 stream holds a
    /// receiver while it runs, so `closed()` resolves once all are gone.
    cut: watch::Sender<bool>,
    /// Client connections running now.
    connections: Arc<AtomicUsize>,
    /// The drain has ended.
    drained: AtomicBool,
}

impl Drain {
    pub(crate) fn new() -> Arc<Drain> {
        Arc::new(Drain {
            gate: Mutex::new(None),
            cut: watch::channel(false).0,
            connections: Arc::new(AtomicUsize::new(0)),
            drained: AtomicBool::new(false),
        })
    }

    pub(crate) fn gate(&self) -> MutexGuard<'_, Option<Stopped>> {
        self.gate.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// `serving`, `draining` or `drained`.
    pub(crate) fn phase(&self) -> &'static str {
        if self.drained.load(Ordering::SeqCst) {
            "drained"
        } else if self.gate().is_some() {
            "draining"
        } else {
            "serving"
        }
    }

    /// Records one client connection until the returned value is dropped.
    pub(crate) fn join(&self) -> Live {
        self.connections.fetch_add(1, Ordering::SeqCst);
        Live {
            cut: self.cut.subscribe(),
            connections: self.connections.clone(),
        }
    }

    /// Makes the drain also wait for work that outlives its connection's future, until
    /// the returned value is dropped.
    pub(crate) fn hold(&self) -> watch::Receiver<bool> {
        self.cut.subscribe()
    }

    pub(crate) fn connections(&self) -> usize {
        self.connections.load(Ordering::SeqCst)
    }

    /// Cuts every connection, now and from here on.
    pub(crate) fn cut(&self) {
        self.cut.send_replace(true);
    }

    /// Resolves once no connection or stream is left.
    pub(crate) async fn all_gone(&self) {
        self.cut.closed().await;
    }

    /// Marks the drain as ended.
    pub(crate) fn end(&self) {
        self.drained.store(true, Ordering::SeqCst);
    }
}

/// One client connection's membership of the drain.
pub(crate) struct Live {
    cut: watch::Receiver<bool>,
    connections: Arc<AtomicUsize>,
}

impl Live {
    /// Completes once the connection is to be cut. Cancel-safe.
    pub(crate) async fn cut(&mut self) {
        // The sender lives in the `Drain`, which outlives every connection.
        let _ = self.cut.wait_for(|cut| *cut).await;
    }
}

impl Drop for Live {
    fn drop(&mut self) {
        self.connections.fetch_sub(1, Ordering::SeqCst);
    }
}
