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

/// The most `warn_aside` threads there may be at once: one that cannot write to stderr
/// stays for as long as stderr stays full.
const MAX_WARNING_THREADS: usize = 4;
static WARNING_THREADS: AtomicUsize = AtomicUsize::new(0);

/// Logs each line of `warnings` with `tracing::warn!` on one thread of its own, without
/// waiting: for a warning from a place that may not block on a stderr nobody reads (under
/// the reload lock, on an async worker). While [`MAX_WARNING_THREADS`] such threads have
/// not finished, or when none can be started, the lines are not logged.
pub(crate) fn warn_aside(warnings: Vec<String>) {
    aside(&WARNING_THREADS, warnings, |w| tracing::warn!("{w}"));
}

fn aside(running: &'static AtomicUsize, lines: Vec<String>, write: impl Fn(&str) + Send + 'static) {
    if lines.is_empty() {
        return;
    }
    if running.fetch_add(1, Ordering::SeqCst) >= MAX_WARNING_THREADS {
        running.fetch_sub(1, Ordering::SeqCst);
        return;
    }
    // Given back when the thread ends, by a panic too (a closed stderr), and when the
    // closure is dropped because no thread could be started.
    struct Slot(&'static AtomicUsize);
    impl Drop for Slot {
        fn drop(&mut self) {
            self.0.fetch_sub(1, Ordering::SeqCst);
        }
    }
    let slot = Slot(running);
    let _ = std::thread::Builder::new().spawn(move || {
        let _slot = slot;
        lines.iter().for_each(|line| write(line));
    });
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::mpsc::channel;
    use std::time::Duration;

    /// Regression: a thread for every reload while stderr is full, without end.
    #[test]
    fn warnings_stuck_on_stderr_hold_a_bounded_number_of_threads() {
        static RUNNING: AtomicUsize = AtomicUsize::new(0);
        let (started, starts) = channel();
        let gate = Arc::new(Mutex::new(()));
        let shut = gate.lock().unwrap();
        for _ in 0..MAX_WARNING_THREADS + 3 {
            let (started, gate) = (started.clone(), gate.clone());
            aside(&RUNNING, vec!["w".to_string()], move |_| {
                let _ = started.send(());
                drop(gate.lock());
            });
        }
        for _ in 0..MAX_WARNING_THREADS {
            starts.recv_timeout(Duration::from_secs(10)).unwrap();
        }
        assert_eq!(RUNNING.load(Ordering::SeqCst), MAX_WARNING_THREADS);
        drop(started);
        drop(shut);
        // No further thread was started: the channel closes with nothing more on it.
        assert!(starts.recv_timeout(Duration::from_secs(10)).is_err());
    }
}
