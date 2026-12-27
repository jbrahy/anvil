//! Process-wide graceful drain: the listeners close, the connections are told to close
//! once their in-flight requests are answered, and what is left when the cap passes is
//! cut. One-way: nothing accepts again. `ReloadHandle::graceful_drain` runs it.

use std::collections::VecDeque;
use std::io::{self, Write};
use std::panic::AssertUnwindSafe;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::time::Duration;
use tokio::sync::watch;

/// The listeners a drain stopped, by `(name, bind)`, each with a receiver that closes
/// once its socket is closed.
pub(crate) type Stopped = Vec<((String, String), watch::Receiver<()>)>;

/// Writes `line` to stderr from its own thread: a drain and a shutdown never wait on a
/// stderr nothing reads.
pub(crate) fn note(line: String) {
    std::thread::spawn(move || eprintln!("{line}"));
}

/// The most warnings (each a batch of lines) that may wait for stderr, the one being
/// written included.
const MAX_WAITING_WARNINGS: usize = 4;
/// The same for the outcomes of SIGHUP reloads, which have room of their own.
const MAX_WAITING_OUTCOMES: usize = 8;
/// The most bytes of one outcome.
const MAX_OUTCOME_BYTES: usize = 1 << 20;

/// What a job writes: each kind has room of its own.
#[derive(Clone, Copy)]
enum Kind {
    Warning,
    Outcome,
}

impl Kind {
    fn room(self) -> usize {
        match self {
            Kind::Warning => MAX_WAITING_WARNINGS,
            Kind::Outcome => MAX_WAITING_OUTCOMES,
        }
    }
}

type Job = Box<dyn FnOnce() + Send>;

/// What waits to be written to stderr, in the order it was posted.
struct Aside {
    queue: Mutex<Queue>,
    /// Told when the writer ends, with nothing left.
    idle: Condvar,
}

struct Queue {
    jobs: VecDeque<(Kind, Job)>,
    /// Of each `Kind`, the jobs not yet ended: those in `jobs` and the one being written.
    held: [usize; 2],
    /// A writer thread runs. It ends once `jobs` is empty.
    writing: bool,
}

static ASIDE: Aside = Aside::new();

impl Aside {
    const fn new() -> Aside {
        Aside {
            queue: Mutex::new(Queue {
                jobs: VecDeque::new(),
                held: [0; 2],
                writing: false,
            }),
            idle: Condvar::new(),
        }
    }

    fn queue(&self) -> MutexGuard<'_, Queue> {
        self.queue.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Has `job` run after those already posted, on the one writer thread there is while
    /// any wait, and never waits. While as many jobs of `kind` have not ended as it has
    /// room for, or when no thread can be started, `job` is dropped.
    fn post(&'static self, kind: Kind, job: impl FnOnce() + Send + 'static) {
        let mut queue = self.queue();
        if queue.held[kind as usize] >= kind.room() {
            return;
        }
        queue.held[kind as usize] += 1;
        queue.jobs.push_back((kind, Box::new(job)));
        if !queue.writing {
            queue.writing = std::thread::Builder::new()
                .spawn(|| self.write_all())
                .is_ok();
            if !queue.writing {
                queue.jobs.clear();
                queue.held = [0; 2];
            }
        }
    }

    fn write_all(&self) {
        loop {
            let (kind, job) = {
                let mut queue = self.queue();
                let Some(next) = queue.jobs.pop_front() else {
                    queue.writing = false;
                    self.idle.notify_all();
                    return;
                };
                next
            };
            // A closed stderr panics inside `tracing`: the jobs behind it still run.
            let _ = std::panic::catch_unwind(AssertUnwindSafe(job));
            self.queue().held[kind as usize] -= 1;
        }
    }

    /// Waits until nothing is left to write, at most `limit`.
    fn flush(&self, limit: Duration) {
        let queue = self.queue();
        drop(self.idle.wait_timeout_while(queue, limit, |q| q.writing));
    }
}

/// Logs each line of `warnings` with `tracing::warn!`, without waiting (`aside`).
pub(crate) fn warn_aside(warnings: Vec<String>) {
    if !warnings.is_empty() {
        aside(move || warnings.iter().for_each(|w| tracing::warn!("{w}")));
    }
}

/// Runs `report`, which writes to stderr, without waiting: for a report from a place that
/// may not block on a stderr nobody reads (under the reload lock, on an async worker).
/// Reports are written one at a time, in the order asked for, and at most
/// [`MAX_WAITING_WARNINGS`] of them wait; further ones are not written.
pub(crate) fn aside(report: impl FnOnce() + Send + 'static) {
    ASIDE.post(Kind::Warning, report);
}

/// Waits, at most `limit`, for what was posted to be written: for the way out, so that
/// an exit does not cut off what a stderr that is read would have taken.
pub(crate) fn flush_aside(limit: Duration) {
    ASIDE.flush(limit);
}

/// A writer to stderr that never waits, for the outcome of a SIGHUP reload: what is
/// written is kept (at most [`MAX_OUTCOME_BYTES`]) and `flush` posts it as one report,
/// after what `aside` was asked before. While [`MAX_WAITING_OUTCOMES`] outcomes wait, one
/// more is not written. A closed stderr is ignored.
#[derive(Default)]
pub(crate) struct OutcomeWriter(Vec<u8>);

impl Write for OutcomeWriter {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        let room = MAX_OUTCOME_BYTES - self.0.len();
        self.0.extend_from_slice(&buf[..buf.len().min(room)]);
        if buf.len() > room {
            // Cut there, and still ended: the next report starts on a line of its own.
            self.0[MAX_OUTCOME_BYTES - 1] = b'\n';
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let text = std::mem::take(&mut self.0);
        if !text.is_empty() {
            ASIDE.post(Kind::Outcome, move || {
                let _ = io::stderr().write_all(&text);
            });
        }
        Ok(())
    }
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

    const WAIT: Duration = Duration::from_secs(10);

    /// Regression: a thread for every reload while stderr is full, without end; or what
    /// waits growing with each reload.
    #[test]
    fn warnings_stuck_on_stderr_hold_a_bounded_number_of_threads() {
        static QUEUE: Aside = Aside::new();
        let (ran, runs) = channel();
        let gate = Arc::new(Mutex::new(()));
        let shut = gate.lock().unwrap();
        for n in 0..MAX_WAITING_WARNINGS + 3 {
            let (ran, gate) = (ran.clone(), gate.clone());
            QUEUE.post(Kind::Warning, move || {
                let _ = ran.send((n, std::thread::current().id()));
                drop(gate.lock());
            });
        }
        let (first, writer) = runs.recv_timeout(WAIT).unwrap();
        assert_eq!(first, 0);
        {
            let queue = QUEUE.queue();
            assert_eq!(queue.held, [MAX_WAITING_WARNINGS, 0]);
            assert_eq!(queue.jobs.len(), MAX_WAITING_WARNINGS - 1);
        }
        drop(ran);
        drop(shut);
        // The rest in order, all on the first one's thread, and no more than that: the
        // channel closes with nothing more on it.
        for n in 1..MAX_WAITING_WARNINGS {
            assert_eq!(runs.recv_timeout(WAIT).unwrap(), (n, writer));
        }
        assert_eq!(
            runs.recv_timeout(WAIT),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected)
        );
    }

    /// Regression: a report that panics (a closed stderr) ending the writer, so that
    /// nothing posted afterwards is ever written.
    #[test]
    fn a_report_that_panics_does_not_stop_the_ones_behind_it() {
        static QUEUE: Aside = Aside::new();
        let (ran, runs) = channel();
        QUEUE.post(Kind::Warning, || {
            panic!("a report panics (a test of the writer)")
        });
        for n in 0..2 * MAX_WAITING_WARNINGS {
            let ran = ran.clone();
            QUEUE.post(Kind::Warning, move || {
                let _ = ran.send(n);
            });
            assert_eq!(runs.recv_timeout(WAIT), Ok(n));
        }
    }

    /// Regression: stuck warnings using up the room of the SIGHUP outcomes, or what
    /// waits growing with the number of SIGHUPs.
    #[test]
    fn outcomes_have_room_of_their_own_and_it_is_bounded() {
        static QUEUE: Aside = Aside::new();
        let (ran, runs) = channel();
        let gate = Arc::new(Mutex::new(()));
        let shut = gate.lock().unwrap();
        for _ in 0..MAX_WAITING_WARNINGS + 3 {
            let gate = gate.clone();
            QUEUE.post(Kind::Warning, move || drop(gate.lock()));
        }
        for n in 0..MAX_WAITING_OUTCOMES + 3 {
            let ran = ran.clone();
            QUEUE.post(Kind::Outcome, move || {
                let _ = ran.send(n);
            });
        }
        assert_eq!(
            QUEUE.queue().held,
            [MAX_WAITING_WARNINGS, MAX_WAITING_OUTCOMES]
        );
        drop(ran);
        drop(shut);
        assert_eq!(
            runs.iter().collect::<Vec<_>>(),
            (0..MAX_WAITING_OUTCOMES).collect::<Vec<_>>()
        );
    }

    /// Regression: the exit not waiting for what is being written, or waiting without
    /// end for a stderr nobody reads.
    #[test]
    fn a_flush_waits_for_the_writer_and_no_longer_than_its_limit() {
        static QUEUE: Aside = Aside::new();
        const LIMIT: Duration = Duration::from_millis(100);
        let gate = Arc::new(Mutex::new(()));
        let shut = gate.lock().unwrap();
        let written = Arc::new(AtomicBool::new(false));
        {
            let (gate, written) = (gate.clone(), written.clone());
            QUEUE.post(Kind::Outcome, move || {
                drop(gate.lock());
                written.store(true, Ordering::SeqCst);
            });
        }
        let start = std::time::Instant::now();
        QUEUE.flush(LIMIT);
        assert!(start.elapsed() >= LIMIT, "{:?}", start.elapsed());
        assert!(!written.load(Ordering::SeqCst));
        drop(shut);
        QUEUE.flush(WAIT);
        assert!(written.load(Ordering::SeqCst));
    }

    /// Regression: an outcome kept whole however long it is.
    #[test]
    fn an_outcome_is_kept_up_to_its_limit() {
        let mut out = OutcomeWriter::default();
        let chunk = vec![b'e'; MAX_OUTCOME_BYTES - 1];
        assert_eq!(out.write(&chunk).unwrap(), chunk.len());
        for _ in 0..2 {
            assert_eq!(out.write(b"more").unwrap(), 4);
            assert_eq!(out.0.len(), MAX_OUTCOME_BYTES);
            assert_eq!(out.0.last(), Some(&b'\n'));
        }
    }
}
