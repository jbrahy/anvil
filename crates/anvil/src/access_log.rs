//! The access log: one JSON object per line, for requests and for state-changing admin
//! commands. It never holds a query string, a request
//! header or a body.

use serde::Serialize;
use std::io::{self, Write};
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Lines the queue holds before further lines are dropped.
pub(crate) const QUEUE_LINES: usize = 8192;
/// Dropped lines are reported at most this often.
pub(crate) const DROP_REPORT_EVERY: Duration = Duration::from_secs(10);
/// How often the writer thread checks for a shutdown request while idle.
const STOP_POLL: Duration = Duration::from_millis(50);

#[cfg(test)]
thread_local! {
    static FAIL_NEXT_SPAWN: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

/// The next `try_with_out` on this thread fails as a thread that cannot be started does.
#[cfg(test)]
pub(crate) fn fail_next_spawn_for_tests() {
    FAIL_NEXT_SPAWN.set(true);
}

/// Where the reporter sends the count of lines dropped since its last report.
pub(crate) type DropSink = Box<dyn Fn(u64) + Send>;

/// Where the writer thread puts lines. Called only on that thread.
pub(crate) trait LineOut: Send {
    /// Writes one whole line (it ends with `\n`). False when it was not written whole.
    fn line(&mut self, line: &[u8]) -> bool;
    /// Called before each line, and each time the queue stayed empty for `STOP_POLL` (50 ms).
    fn idle(&mut self) {}
}

/// What bounds one queue and who reports its losses.
pub(crate) struct QueueSpec {
    /// The name of the writer thread.
    pub name: &'static str,
    /// Lines the queue holds, the one being written not counted.
    pub lines: usize,
    /// Bytes the lines queued or being written may hold, counted as each buffer's
    /// capacity (the memory it holds), not its length; `usize::MAX` for no bound.
    pub bytes: usize,
    /// How often dropped lines are reported and where to; `None` starts no reporter.
    pub reporter: Option<(Duration, DropSink)>,
    /// Whether a line pushed after the writer ended counts as dropped. True for a file,
    /// whose reporter then speaks up; false for stdout, which stays as it always was.
    pub count_late: bool,
}

/// A plain writer as a [`LineOut`]: what `new`, `with_queue` and `with_reporter` take.
/// A failed write is not counted (stdout behaves as it always did).
struct WriteOut(Box<dyn Write + Send>);

impl LineOut for WriteOut {
    fn line(&mut self, line: &[u8]) -> bool {
        let _ = self.0.write_all(line).and_then(|()| self.0.flush());
        true
    }
}

/// What is queued or being written, under one lock.
#[derive(Default)]
struct Queued {
    lines: usize,
    bytes: usize,
}

/// How far the writer thread has come, under one lock.
#[derive(Default)]
struct WriterEnd {
    /// It was asked to stop, or every handle went away, and it wrote all it was given.
    finished: bool,
    /// Its thread is done with the log, by a return or by a panic.
    ended: bool,
}

/// Owned by the writer thread: marks the writer ended when the thread lets go of it,
/// whether it returns or unwinds from a panic, so that nobody waits for a writer that is
/// no longer there.
struct Ended(Arc<State>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0
            .writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ended = true;
        self.0.writer_cv.notify_all();
        // Every handle is gone, shutdown ran or the writer died: let the reporter finish too.
        self.0.request_stop();
    }
}

/// The writer thread's end of the queue. When the thread lets go of it, by a return or
/// by a panic, a log that counts late lines counts what is still queued as dropped. A
/// line pushed between that and the queue's closing, microseconds, is not counted. For
/// stdout the lines stay counted as queued, which says it was not fully written.
struct Unread {
    rx: Receiver<Vec<u8>>,
    state: Arc<State>,
}

impl Drop for Unread {
    fn drop(&mut self) {
        if !self.state.count_late {
            return;
        }
        while let Ok(line) = self.rx.try_recv() {
            self.state.note_drop();
            done_one(&self.state, line.capacity());
        }
    }
}

/// The line the writer has in hand, holding `held` bytes: released when it is dropped,
/// and counted as dropped when a panic is what drops it.
struct InHand<'a> {
    state: &'a State,
    held: usize,
}

impl Drop for InHand<'_> {
    fn drop(&mut self) {
        if std::thread::panicking() {
            if !self.state.count_late {
                return;
            }
            self.state.note_drop();
        }
        done_one(self.state, self.held);
    }
}

/// Counters shared by every handle, the writer thread and the reporter thread.
struct State {
    /// Lines dropped because the queue was full, not yet reported.
    unreported: AtomicU64,
    /// Lines dropped since the start, at the line limit or the byte limit.
    dropped_total: AtomicU64,
    /// Dropped lines already reported, for tests.
    reported_total: AtomicU64,
    /// Lines the output did not write whole, since the start.
    write_failed: AtomicU64,
    /// The most bytes of capacity `pending` may count (`QueueSpec::bytes`).
    max_bytes: usize,
    /// `QueueSpec::count_late`.
    count_late: bool,
    /// Lines queued or being written, and their bytes.
    pending: Mutex<Queued>,
    idle: Condvar,
    /// Set by `shutdown` (or when the writer exits): the writer drains the queue and exits,
    /// the reporter makes a last report and exits. Only ever set under `wake`.
    stop: AtomicBool,
    wake: Mutex<()>,
    wake_cv: Condvar,
    writer: Mutex<WriterEnd>,
    writer_cv: Condvar,
    reporter_finished: Mutex<bool>,
    reporter_finished_cv: Condvar,
}

impl State {
    /// Called by `push_line` when it drops a line. Only counts: the request path does no
    /// logging and no I/O, because the warning's sink (stderr, shared with a stalled
    /// journald under systemd) may block.
    fn note_drop(&self) {
        self.unreported.fetch_add(1, Ordering::Relaxed);
        self.dropped_total.fetch_add(1, Ordering::Relaxed);
    }

    /// Hands the dropped lines not yet reported to `sink`.
    fn report_drops(&self, sink: &DropSink) {
        let n = self.unreported.swap(0, Ordering::Relaxed);
        if n > 0 {
            self.reported_total.fetch_add(n, Ordering::Relaxed);
            sink(n);
        }
    }

    /// Asks the writer and the reporter to finish.
    fn request_stop(&self) {
        let _g = self.wake.lock().unwrap_or_else(|p| p.into_inner());
        self.stop.store(true, Ordering::Relaxed);
        self.wake_cv.notify_all();
    }
}

fn warn_dropped(n: u64) {
    tracing::warn!(dropped = n, "access log queue full, lines dropped");
}

/// Body of the reporter thread, separate from the writer so a blocked warning sink never
/// delays log writing: reports dropped lines every `every`, and once more at stop.
fn report_loop(state: &State, every: Duration, sink: &DropSink) {
    loop {
        let guard = state.wake.lock().unwrap_or_else(|p| p.into_inner());
        let _ = state
            .wake_cv
            .wait_timeout_while(guard, every, |_| !state.stop.load(Ordering::Relaxed))
            .unwrap_or_else(|p| p.into_inner());
        state.report_drops(sink);
        if state.stop.load(Ordering::Relaxed) {
            return;
        }
    }
}

/// What can be asked of a log without holding an end of its queue (`AccessLog::watch`).
#[derive(Clone)]
pub(crate) struct LogWatch(Arc<State>);

impl LogWatch {
    /// (dropped, write_failed) since the start.
    pub(crate) fn counters(&self) -> (u64, u64) {
        (
            self.0.dropped_total.load(Ordering::Relaxed),
            self.0.write_failed.load(Ordering::Relaxed),
        )
    }

    /// Whether the writer's thread is done with the log, by a return or by a panic.
    pub(crate) fn ended(&self) -> bool {
        self.0
            .writer
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .ended
    }

    /// `AccessLog::stop`.
    pub(crate) fn stop(&self) {
        self.0.request_stop();
    }

    /// Waits until the writer has ended, at most until `until`. True when it ended having
    /// written all it was given: false when it is still busy at `until`, false at once
    /// when it ended by a panic, and false when a line is still counted after it ended
    /// (one taken into the queue after the writer's last look at it).
    pub(crate) fn written_by(&self, until: Instant) -> bool {
        let guard = self.0.writer.lock().unwrap_or_else(|p| p.into_inner());
        let (guard, _) = self
            .0
            .writer_cv
            .wait_timeout_while(
                guard,
                until.saturating_duration_since(Instant::now()),
                |writer| !writer.ended,
            )
            .unwrap_or_else(|p| p.into_inner());
        let finished = guard.finished;
        drop(guard);
        let left = self
            .0
            .pending
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .lines;
        finished && left == 0
    }
}

/// Cloneable handle to the access log. A dedicated OS thread owns the writer, so a stalled
/// reader at the other end never blocks request handling: a full queue drops lines.
#[derive(Clone)]
pub struct AccessLog {
    tx: SyncSender<Vec<u8>>,
    state: Arc<State>,
}

impl AccessLog {
    pub fn new(out: Box<dyn Write + Send>) -> AccessLog {
        AccessLog::with_queue(out, QUEUE_LINES)
    }

    /// Like `new` with a chosen queue length.
    #[doc(hidden)]
    pub fn with_queue(out: Box<dyn Write + Send>, lines: usize) -> AccessLog {
        AccessLog::with_reporter(out, lines, DROP_REPORT_EVERY, Box::new(warn_dropped))
    }

    /// Like `with_queue` with a chosen report interval and report sink.
    #[doc(hidden)]
    pub fn with_reporter(
        out: Box<dyn Write + Send>,
        lines: usize,
        report_every: Duration,
        sink: Box<dyn Fn(u64) + Send>,
    ) -> AccessLog {
        AccessLog::with_out(
            Box::new(WriteOut(out)),
            QueueSpec {
                name: "anvil-access-log",
                lines,
                bytes: usize::MAX,
                reporter: Some((report_every, sink)),
                count_late: false,
            },
        )
    }

    /// `try_with_out` for a log made at startup, where a thread that cannot be started
    /// ends the start.
    pub(crate) fn with_out(out: Box<dyn LineOut>, spec: QueueSpec) -> AccessLog {
        AccessLog::try_with_out(out, spec).expect("spawn the access log thread")
    }

    /// A log that hands its lines to `out` on a thread of its own, bounded by `spec`.
    /// Err, with nothing left running, when the writer thread cannot be started.
    pub(crate) fn try_with_out(out: Box<dyn LineOut>, spec: QueueSpec) -> io::Result<AccessLog> {
        #[cfg(test)]
        if FAIL_NEXT_SPAWN.replace(false) {
            return Err(io::Error::other("a test refuses this thread"));
        }
        let (tx, rx) = sync_channel(spec.lines);
        let state = Arc::new(State {
            unreported: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            reported_total: AtomicU64::new(0),
            write_failed: AtomicU64::new(0),
            max_bytes: spec.bytes,
            count_late: spec.count_late,
            pending: Mutex::new(Queued::default()),
            idle: Condvar::new(),
            stop: AtomicBool::new(false),
            wake: Mutex::new(()),
            wake_cv: Condvar::new(),
            writer: Mutex::new(WriterEnd::default()),
            writer_cv: Condvar::new(),
            // Without a reporter there is none to wait for.
            reporter_finished: Mutex::new(spec.reporter.is_none()),
            reporter_finished_cv: Condvar::new(),
        });
        let thread_state = state.clone();
        std::thread::Builder::new()
            .name(spec.name.into())
            .spawn(move || {
                let ended = Ended(thread_state);
                // Declared after `ended`, so that what is left is counted before anyone
                // is told the writer is gone.
                let left = Unread {
                    rx,
                    state: ended.0.clone(),
                };
                write_lines(out, &left.rx, &ended.0);
                // Not reached when `out` panics: the writer then ends without this.
                ended
                    .0
                    .writer
                    .lock()
                    .unwrap_or_else(|p| p.into_inner())
                    .finished = true;
            })?;
        if let Some((report_every, sink)) = spec.reporter {
            let reporter_state = state.clone();
            std::thread::Builder::new()
                .name("anvil-access-log-report".into())
                .spawn(move || {
                    report_loop(&reporter_state, report_every, &sink);
                    *reporter_state
                        .reporter_finished
                        .lock()
                        .unwrap_or_else(|p| p.into_inner()) = true;
                    reporter_state.reporter_finished_cv.notify_all();
                })
                .expect("spawn the access log reporter thread");
        }
        Ok(AccessLog { tx, state })
    }

    /// A handle on this log that holds no end of its queue: it keeps the writer from
    /// nothing, so the writer ends once every `AccessLog` is gone and the queue is empty.
    pub(crate) fn watch(&self) -> LogWatch {
        LogWatch(self.state.clone())
    }

    /// Stamps `ts` and `dur_ms` (from `start`) and queues the entry as one line.
    /// A full queue or a failed write drops the line: logging never ends a connection.
    pub(crate) fn record(&self, entry: Entry<'_>, start: Instant) {
        if let Some(line) = encode(entry, start) {
            self.push_line(line);
        }
    }

    /// Queues the line of one state-changing admin command: its name and outcome only,
    /// never an argument.
    pub(crate) fn admin(&self, command: &'static str, ok: bool) {
        self.admin_line(command, ok, None);
    }

    /// The line of one `reload`, with the number of diagnostics it returned.
    pub(crate) fn admin_reload(&self, ok: bool, diagnostics: usize) {
        self.admin_line("reload", ok, Some(diagnostics));
    }

    fn admin_line(&self, command: &'static str, ok: bool, diagnostics: Option<usize>) {
        let line = AdminLine {
            ts: rfc3339_millis(time::OffsetDateTime::now_utc()),
            event: "admin",
            command,
            outcome: if ok { "ok" } else { "error" },
            diagnostics,
        };
        if let Ok(mut line) = serde_json::to_vec(&line) {
            line.push(b'\n');
            self.push_line(line);
        }
    }

    /// Queues bytes that are already one whole line. Never waits: a line that would pass
    /// the byte limit or the line limit is dropped and counted. A single line whose buffer
    /// holds more than the byte limit is always dropped. A line counts, as one line and
    /// the capacity of its buffer, from here until its one `done_one`: after it was
    /// written or failed to be, or right here when it could not be queued. With
    /// `count_late`, a line pushed after the writer ended is counted as dropped too.
    pub(crate) fn push_line(&self, line: Vec<u8>) {
        // What the line holds, not how long it is: the bound is on memory. The buffer is
        // moved, never copied, so the writer releases the same number.
        let held = line.capacity();
        {
            let mut q = self.state.pending.lock().unwrap_or_else(|p| p.into_inner());
            match q.bytes.checked_add(held) {
                Some(bytes) if bytes <= self.state.max_bytes => {
                    q.lines += 1;
                    q.bytes = bytes;
                }
                _ => {
                    self.state.note_drop();
                    return;
                }
            }
        }
        match self.tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.state.note_drop();
                done_one(&self.state, held);
            }
            Err(TrySendError::Disconnected(_)) => {
                if self.state.count_late {
                    self.state.note_drop();
                }
                done_one(&self.state, held);
            }
        }
    }

    /// (dropped, write_failed) since the start. The two `*_for_tests` accessors read it.
    pub(crate) fn counters(&self) -> (u64, u64) {
        self.watch().counters()
    }

    /// Asks the writer to write everything queued and exit, and the reporter to report any
    /// dropped lines not yet reported, waiting at most `wait` for both (stdout or stderr may
    /// be stuck). True when the writer finished in time and left no line behind. Handles
    /// live in connection tasks, so this does not rely on every sender being dropped.
    pub fn shutdown(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        self.stop();
        let writer_done = self.written_by(deadline);
        let guard = self
            .state
            .reporter_finished
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let _ = self
            .state
            .reporter_finished_cv
            .wait_timeout_while(
                guard,
                deadline.saturating_duration_since(Instant::now()),
                |d| !*d,
            )
            .unwrap_or_else(|p| p.into_inner());
        writer_done
    }

    /// Asks the writer to write everything queued and exit, and the reporter to make its
    /// last report. Never waits.
    pub(crate) fn stop(&self) {
        self.state.request_stop();
    }

    /// [`LogWatch::written_by`].
    pub(crate) fn written_by(&self, until: Instant) -> bool {
        self.watch().written_by(until)
    }

    /// Waits (at most 5s) until every queued line has been handed to the writer.
    #[doc(hidden)]
    pub fn flush_for_tests(&self) {
        let guard = self.state.pending.lock().unwrap_or_else(|p| p.into_inner());
        let _ = self
            .state
            .idle
            .wait_timeout_while(guard, Duration::from_secs(5), |q| q.lines > 0);
    }

    /// Lines dropped because the queue was full.
    #[doc(hidden)]
    pub fn dropped_for_tests(&self) -> u64 {
        self.counters().0
    }

    /// Lines the output did not write whole.
    #[doc(hidden)]
    pub fn write_failed_for_tests(&self) -> u64 {
        self.counters().1
    }

    /// (lines, bytes of capacity) queued or being written.
    pub(crate) fn queued(&self) -> (usize, usize) {
        let q = self.state.pending.lock().unwrap_or_else(|p| p.into_inner());
        (q.lines, q.bytes)
    }

    /// Whether the writer was asked to stop (or has ended).
    #[cfg(test)]
    pub(crate) fn stopping_for_tests(&self) -> bool {
        self.state.stop.load(Ordering::Relaxed)
    }

    /// Dropped lines that a warning has already covered.
    #[doc(hidden)]
    pub fn reported_for_tests(&self) -> u64 {
        self.state.reported_total.load(Ordering::Relaxed)
    }
}

/// One line whose buffer holds `held` bytes is no longer queued or being written. The
/// only place a line and its bytes are released, once per line `push_line` counted and
/// with the number it was counted with.
fn done_one(state: &State, held: usize) {
    let mut q = state.pending.lock().unwrap_or_else(|p| p.into_inner());
    q.lines = q.lines.saturating_sub(1);
    q.bytes = q.bytes.saturating_sub(held);
    if q.lines == 0 {
        state.idle.notify_all();
    }
}

/// Body of the writer thread: hands each line to `out` and counts the ones it did not
/// write whole; exits when every handle is gone, or when `shutdown` was asked for and the
/// queue is empty.
fn write_lines(mut out: Box<dyn LineOut>, rx: &Receiver<Vec<u8>>, state: &State) {
    loop {
        match rx.recv_timeout(STOP_POLL) {
            Ok(line) => write_one(out.as_mut(), &line, state),
            Err(RecvTimeoutError::Timeout) => {
                out.idle();
                if state.stop.load(Ordering::Relaxed) {
                    // `idle` may have taken long (a file opened again on a slow mount):
                    // what was queued meanwhile is written before the writer says it
                    // finished.
                    while let Ok(line) = rx.try_recv() {
                        write_one(out.as_mut(), &line, state);
                    }
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
}

/// Hands one line to `out`, counts it when it was not written whole, and releases it.
fn write_one(out: &mut dyn LineOut, line: &Vec<u8>, state: &State) {
    let _in_hand = InHand {
        state,
        held: line.capacity(),
    };
    out.idle();
    if !out.line(line) {
        state.write_failed.fetch_add(1, Ordering::Relaxed);
    }
}

/// Stamps `ts` and `dur_ms` (from `start`) and gives the entry as one line, its newline
/// included; `None` when it cannot be written as JSON. The same line whichever output it
/// goes to.
pub(crate) fn encode(mut entry: Entry<'_>, start: Instant) -> Option<Vec<u8>> {
    entry.ts = rfc3339_millis(time::OffsetDateTime::now_utc());
    entry.dur_ms = millis(start.elapsed());
    let mut line = serde_json::to_vec(&entry).ok()?;
    line.push(b'\n');
    Some(line)
}

pub(crate) fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`.
pub(crate) fn rfc3339_millis(t: time::OffsetDateTime) -> String {
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.year(),
        u8::from(t.month()),
        t.day(),
        t.hour(),
        t.minute(),
        t.second(),
        t.millisecond()
    )
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum OutcomeKind {
    Proxy,
    Redirect,
    Respond,
    Deny,
    Error,
    /// An ACME HTTP-01 challenge answered by anvil itself.
    Acme,
    /// A `tarpit` action's answer.
    Tarpit,
    /// A 101 from the upstream, then the tunnel: logged when the tunnel ends.
    Upgrade,
    /// A `handler` action's answer (`handler` names it).
    Handler,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum Term {
    Ok,
    BadRequest,
    Internal,
    Timeout,
    ClientAbort,
    UpstreamConnect,
    UpstreamLimit,
    /// The client already holds its share of the upstream's requests
    /// (`max_requests_per_client`): 503, nothing dialed.
    UpstreamClientLimit,
    /// The upstream's live limit was full: 503, nothing dialed.
    UpstreamOverload,
    UpstreamTimeout,
    UpstreamAbort,
    NoServer,
    /// Too many handler requests were in flight: 503.
    HandlerLimit,
    /// The handler passed its time limit: 504.
    HandlerTimeout,
    /// A rule gave different answers for the path with and without its `;` parameters: 400.
    AmbiguousPath,
    /// The auth service's answer was not one anvil accepts: 503.
    AuthAnswer,
}

/// What the `forward_auth` gate did with a request (absent from the log when it was not
/// gated). No header name or value of the exchange is ever logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuthLog {
    /// The auth service answered 2xx: the request went on.
    Allowed,
    /// The auth service answered 401 or 403, which the client was sent.
    Denied,
    /// The auth service answered 401 or 403 and the client was sent the fixed redirect.
    Redirected,
    /// No answer anvil accepts as a verdict: 503. `term` says why.
    Error,
    /// Two different `forward_auth` actions marked the request: 503, no auth service asked.
    Conflict,
}

/// What the x402 payment gate did with a request (null in the log when it was not gated).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum X402Log {
    /// No payment header: 402 with the offer.
    Challenged,
    /// Marked for payment, but the method is neither GET nor HEAD: 405, never the resource.
    MethodNotAllowed,
    /// The payment failed the local checks or verify said it is invalid: 402.
    Invalid,
    /// The payment's authorization is already being verified or settled, or may have been
    /// charged: 402, no facilitator call.
    Replayed,
    /// The record of authorizations in use, or of unresolved payments, is full: 402, no
    /// settle call.
    ReplayFull,
    /// The facilitator failed, timed out or was at its in-flight cap: 402.
    FacilitatorError,
    /// The money was collected, once per payment: verified, the response was 2xx or 3xx and
    /// settle succeeded; or asking again about an earlier payment learned that it had,
    /// however this request then ended.
    Paid,
    /// Verified, the settle was refused with no sign that anything was collected: 402, the
    /// response was discarded. This request charged nothing; the money may have been taken
    /// earlier.
    SettleFailed,
    /// Verified, this or an earlier payment for the page may have gone through but is not
    /// known to have: the response was discarded.
    Pending,
    /// Verified, the payer had already paid for the page: sent without settling.
    Repeat,
    /// Verified, the response was not 2xx or 3xx: sent without settling.
    NotSettled,
}

/// The protocol a payment came in.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum PaymentProtocol {
    /// `PAYMENT-SIGNATURE`.
    X402,
    /// The IETF `Payment` authentication scheme.
    Payment,
}

/// One state-changing admin command.
#[derive(Serialize)]
struct AdminLine {
    ts: String,
    event: &'static str,
    command: &'static str,
    outcome: &'static str,
    /// `reload` only: how many diagnostics it returned (warnings or errors).
    #[serde(skip_serializing_if = "Option::is_none")]
    diagnostics: Option<usize>,
}

/// One request. `status` is null when no response was written; `method`, `host` and
/// `path` are null when the request was rejected before they were parsed.
#[derive(Debug, Serialize)]
pub(crate) struct Entry<'a> {
    pub ts: String,
    pub listener: &'a str,
    pub peer_ip: IpAddr,
    /// `http/1.0`, `http/1.1` or `h2`.
    pub proto: &'static str,
    pub client_ip: IpAddr,
    /// Reading a trusted proxy's client-address header stopped at an entry that is not
    /// an address, so `client_ip` is the last proxy named, or the peer. Absent on every
    /// other line.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub real_ip_unusable: bool,
    pub method: Option<&'a str>,
    pub host: Option<&'a str>,
    pub path: Option<&'a str>,
    pub status: Option<u16>,
    pub bytes: u64,
    pub outcome: OutcomeKind,
    pub upstream: Option<&'a str>,
    pub term: Term,
    pub dur_ms: u64,
    pub upstream_ms: Option<u64>,
    /// The payment gate's result; null when the request was not payment-gated.
    pub x402: Option<X402Log>,
    /// The payer address the facilitator reported (verify or settle), or the
    /// authorization's `from` when a payment sent again is answered without a verify call;
    /// null otherwise.
    pub payer: Option<String>,
    /// The protocol of the payment the request carried; absent when it carried none.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_protocol: Option<PaymentProtocol>,
    /// The hash of the transaction the facilitator named, on `paid`, `repeat` and
    /// `pending` lines; absent otherwise.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub payment_transaction: Option<String>,
    /// `"<table>.<counter>"` of the `rate` match that led to a deny or tarpit; null
    /// otherwise. Names only: never a key.
    pub limited: Option<String>,
    /// The name of the handler the request was given to; absent on every other line.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handler: Option<&'a str>,
    /// The three keys of an `upgrade` line (absent on every other): the bytes delivered
    /// each way through the tunnel, and how long it ran. Counts only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_client_to_upstream: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bytes_upstream_to_client: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub tunnel_ms: Option<u64>,
    /// The three keys of a request a `forward_auth` rule gated (absent on every other):
    /// what the gate did, the auth upstream's name (absent on a conflict, which asks
    /// none) and how long the gate took. Names and counts only. A client that leaves
    /// while the question is out got no verdict: its line has the name alone.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthLog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_upstream: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_ms: Option<u64>,
    /// The site the request was routed to. Never written: it only picks the output
    /// (`RequestLog`), and the line is the same wherever it goes.
    #[serde(skip)]
    pub site: Option<&'a str>,
    /// The site's `access_log.skip` covers the path and the request was not denied. Never
    /// written. Whether the line is left out is decided once it is complete.
    #[serde(skip)]
    pub skip: bool,
}

impl<'a> Entry<'a> {
    pub(crate) fn new(listener: &'a str, peer_ip: IpAddr) -> Self {
        Entry {
            ts: String::new(),
            listener,
            peer_ip,
            proto: "http/1.1",
            client_ip: peer_ip,
            real_ip_unusable: false,
            method: None,
            host: None,
            path: None,
            status: None,
            bytes: 0,
            outcome: OutcomeKind::Error,
            upstream: None,
            term: Term::Ok,
            dur_ms: 0,
            upstream_ms: None,
            x402: None,
            payer: None,
            payment_protocol: None,
            payment_transaction: None,
            limited: None,
            handler: None,
            bytes_client_to_upstream: None,
            bytes_upstream_to_client: None,
            tunnel_ms: None,
            auth: None,
            auth_upstream: None,
            auth_ms: None,
            site: None,
            skip: false,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn timestamp_has_milliseconds_and_z() {
        let t = time::OffsetDateTime::from_unix_timestamp_nanos(1_795_000_000_007_000_000).unwrap();
        assert_eq!(rfc3339_millis(t), "2026-11-18T11:06:40.007Z");
    }

    /// Regression caught: a request no `forward_auth` rule gated logs an `auth` key, so
    /// every existing log line changes shape.
    #[test]
    fn auth_keys_are_absent_when_unset() {
        let entry = Entry::new("l", "203.0.113.9".parse().unwrap());
        let line = serde_json::to_value(&entry).unwrap();
        let keys = line.as_object().unwrap();
        for key in ["auth", "auth_upstream", "auth_ms"] {
            assert!(!keys.contains_key(key), "{key} in {line}");
        }
    }

    /// Regression caught: the `auth` values or the new term are logged in another case
    /// than every other key's values.
    #[test]
    fn auth_keys_serialize_snake_case() {
        let mut entry = Entry::new("l", "203.0.113.9".parse().unwrap());
        entry.auth = Some(AuthLog::Redirected);
        entry.auth_upstream = Some("auth");
        entry.auth_ms = Some(7);
        entry.term = Term::AuthAnswer;
        let line = serde_json::to_string(&entry).unwrap();
        assert!(line.contains(r#""auth":"redirected""#), "{line}");
        assert!(line.contains(r#""term":"auth_answer""#), "{line}");
        assert!(line.contains(r#""auth_upstream":"auth""#), "{line}");
        assert!(line.contains(r#""auth_ms":7"#), "{line}");
        assert_eq!(serde_json::to_value(AuthLog::Error).unwrap(), "error");
        assert_eq!(serde_json::to_value(AuthLog::Conflict).unwrap(), "conflict");
    }

    /// Regression caught: a `payment_transaction` key on every line, or the pending and
    /// repeat values logged in another case than every other.
    #[test]
    fn pending_and_repeat_values_and_the_transaction_key() {
        let mut entry = Entry::new("l", "203.0.113.9".parse().unwrap());
        let line = serde_json::to_value(&entry).unwrap();
        assert!(line.get("payment_transaction").is_none(), "{line}");
        entry.payment_transaction = Some("0xabc".into());
        let line = serde_json::to_value(&entry).unwrap();
        assert_eq!(line["payment_transaction"], "0xabc");
        assert_eq!(serde_json::to_value(X402Log::Pending).unwrap(), "pending");
        assert_eq!(serde_json::to_value(X402Log::Repeat).unwrap(), "repeat");
    }

    use std::sync::mpsc::{Receiver, Sender, channel};

    /// How long a test waits for something that must happen.
    const SOON: Duration = Duration::from_secs(5);

    type Lines = Arc<Mutex<Vec<Vec<u8>>>>;

    /// Keeps every line; `ok` is what `line` answers.
    struct Keep {
        lines: Lines,
        ok: bool,
    }

    impl LineOut for Keep {
        fn line(&mut self, line: &[u8]) -> bool {
            self.lines.lock().unwrap().push(line.to_vec());
            self.ok
        }
    }

    /// Says when it enters `line`, then stays there until the test lets go (drops its
    /// sender); every later line passes at once.
    struct Held {
        lines: Lines,
        entered: Sender<()>,
        release: Receiver<()>,
    }

    impl LineOut for Held {
        fn line(&mut self, line: &[u8]) -> bool {
            let _ = self.entered.send(());
            let _ = self.release.recv();
            self.lines.lock().unwrap().push(line.to_vec());
            true
        }
    }

    fn spec(lines: usize, bytes: usize) -> QueueSpec {
        QueueSpec {
            name: "anvil-access-log",
            lines,
            bytes,
            reporter: None,
            count_late: false,
        }
    }

    /// A log over a `Held` output: the lines written, the signal that the writer is inside
    /// `line`, and the sender to drop to let it go.
    fn held(lines: usize, bytes: usize) -> (AccessLog, Lines, Receiver<()>, Sender<()>) {
        let written = Lines::default();
        let (entered_tx, entered) = channel();
        let (release, release_rx) = channel();
        let out = Held {
            lines: written.clone(),
            entered: entered_tx,
            release: release_rx,
        };
        let log = AccessLog::with_out(Box::new(out), spec(lines, bytes));
        (log, written, entered, release)
    }

    fn kept(ok: bool, lines: usize, bytes: usize) -> (AccessLog, Lines) {
        let written = Lines::default();
        let out = Keep {
            lines: written.clone(),
            ok,
        };
        (
            AccessLog::with_out(Box::new(out), spec(lines, bytes)),
            written,
        )
    }

    /// One whole line of `len` bytes, the newline included, in a buffer of exactly that
    /// size: what it holds is what it is long.
    fn line_of(len: usize) -> Vec<u8> {
        let mut line = vec![b'x'; len];
        line[len - 1] = b'\n';
        assert_eq!(line.capacity(), len);
        line
    }

    /// A line of 2 bytes in a buffer that holds 1000 or more.
    fn roomy() -> Vec<u8> {
        let mut line = Vec::with_capacity(1000);
        line.extend_from_slice(b"x\n");
        line
    }

    fn lens(lines: &Lines) -> Vec<usize> {
        lines.lock().unwrap().iter().map(Vec::len).collect()
    }

    /// Waits until the queue is empty and says whether it is.
    fn drained(log: &AccessLog) -> bool {
        log.flush_for_tests();
        log.queued() == (0, 0)
    }

    /// Regression: a client value closing the JSON string or carrying a line break, and
    /// so writing a second line (or a second `status`) into the log.
    #[test]
    fn client_values_cannot_forge_a_line() {
        const EVIL: &str = "a\nb\rc\"d\\e\u{2028}f\",\"status\":200,\"x\":\"";
        let (log, written) = kept(true, 8, usize::MAX);
        let mut entry = Entry::new("web", "192.0.2.1".parse().unwrap());
        entry.method = Some(EVIL);
        entry.host = Some(EVIL);
        entry.path = Some(EVIL);
        entry.upstream = Some(EVIL);
        entry.handler = Some(EVIL);
        entry.payer = Some(EVIL.to_string());
        entry.limited = Some(EVIL.to_string());
        entry.status = Some(404);
        log.record(entry, Instant::now());
        assert!(drained(&log));
        let lines = written.lock().unwrap();
        assert_eq!(lines.len(), 1);
        let line = &lines[0];
        let breaks = line.iter().filter(|b| **b == b'\n').count();
        assert_eq!(breaks, 1, "{:?}", String::from_utf8_lossy(line));
        assert_eq!(line.last(), Some(&b'\n'));
        assert!(!line.contains(&b'\r'));
        let v: serde_json::Value = serde_json::from_slice(line).expect("one JSON object");
        let object = v.as_object().expect("an object");
        for key in [
            "method", "host", "path", "upstream", "handler", "payer", "limited",
        ] {
            assert_eq!(object[key], EVIL, "{key}");
        }
        assert_eq!(object["status"], 404);
        assert!(!object.contains_key("x"));
    }

    #[test]
    fn write_failure_is_counted() {
        let (log, written) = kept(false, 8, usize::MAX);
        for _ in 0..3 {
            log.push_line(line_of(10));
        }
        assert!(drained(&log));
        assert_eq!(written.lock().unwrap().len(), 3);
        assert_eq!(log.write_failed_for_tests(), 3);
        assert_eq!(log.dropped_for_tests(), 0);
        // A line that is written is not counted.
        let (log, _written) = kept(true, 8, usize::MAX);
        log.push_line(line_of(10));
        assert!(drained(&log));
        assert_eq!(log.counters(), (0, 0));
    }

    /// The stdout path: a `Write` that fails is not counted (Ruling 12).
    #[test]
    fn a_plain_writer_that_fails_is_not_counted() {
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                Err(std::io::ErrorKind::BrokenPipe.into())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let log = AccessLog::with_queue(Box::new(Broken), 8);
        for _ in 0..3 {
            log.admin("drain", true);
        }
        assert!(drained(&log));
        assert_eq!(log.counters(), (0, 0));
        assert!(log.shutdown(SOON));
    }

    #[test]
    fn queue_full_drops_at_the_line_limit() {
        let (log, written, entered, release) = held(4, usize::MAX);
        log.push_line(line_of(10));
        entered.recv_timeout(SOON).expect("the writer takes line 1");
        // Exactly 4 queue behind the one being written.
        for _ in 0..4 {
            log.push_line(line_of(10));
        }
        assert_eq!(log.dropped_for_tests(), 0);
        assert_eq!(log.queued(), (5, 50));
        // The next is dropped, at once. A push that waited for the output would never
        // return here; the fastest of three is taken so a busy machine cannot fail it.
        let mut fastest = Duration::MAX;
        for n in 1..=3 {
            let t = Instant::now();
            log.push_line(line_of(10));
            fastest = fastest.min(t.elapsed());
            assert_eq!(log.dropped_for_tests(), n);
            assert_eq!(log.queued(), (5, 50));
        }
        assert!(fastest < Duration::from_millis(50), "{fastest:?}");
        drop(release);
        assert!(drained(&log));
        assert_eq!(lens(&written), [10; 5]);
        assert_eq!(log.counters(), (3, 0));
        assert!(log.shutdown(SOON));
    }

    #[test]
    fn queue_drops_at_the_byte_limit() {
        let (log, written, entered, release) = held(16, 100);
        // Taken by the writer and still counted until it is written.
        log.push_line(line_of(40));
        entered.recv_timeout(SOON).expect("the writer takes line 1");
        assert_eq!(log.queued(), (1, 40));
        log.push_line(line_of(40));
        assert_eq!(log.queued(), (2, 80));
        // 120 is over.
        log.push_line(line_of(40));
        assert_eq!(log.dropped_for_tests(), 1);
        assert_eq!(log.queued(), (2, 80));
        // Exactly 100 is not.
        log.push_line(line_of(20));
        assert_eq!(log.dropped_for_tests(), 1);
        assert_eq!(log.queued(), (3, 100));
        // One more byte is.
        log.push_line(line_of(1));
        assert_eq!(log.dropped_for_tests(), 2);
        drop(release);
        assert!(drained(&log));
        log.push_line(line_of(100));
        assert_eq!(log.dropped_for_tests(), 2);
        assert!(drained(&log));
        assert_eq!(lens(&written), [40, 40, 20, 100]);
    }

    #[test]
    fn a_line_dropped_at_the_line_limit_releases_its_bytes() {
        let (log, written, entered, release) = held(1, 1000);
        log.push_line(line_of(300));
        entered.recv_timeout(SOON).expect("the writer takes line 1");
        log.push_line(line_of(300));
        log.push_line(line_of(300));
        assert_eq!(log.dropped_for_tests(), 1);
        assert_eq!(log.queued(), (2, 600));
        drop(release);
        assert!(drained(&log));
        assert_eq!(lens(&written), [300, 300]);
    }

    #[test]
    fn a_failed_write_releases_its_bytes() {
        let (log, _written) = kept(false, 8, 1000);
        for _ in 0..3 {
            log.push_line(line_of(300));
        }
        assert!(drained(&log));
        assert_eq!(log.counters(), (0, 3));
        // The whole bound is free again.
        log.push_line(line_of(1000));
        assert_eq!(log.dropped_for_tests(), 0);
    }

    #[test]
    fn a_line_over_the_byte_limit_is_dropped() {
        let (log, written) = kept(true, 8, 64);
        log.push_line(line_of(65));
        assert_eq!(log.counters(), (1, 0));
        assert_eq!(log.queued(), (0, 0));
        // One of exactly the bound is taken.
        log.push_line(line_of(64));
        assert!(drained(&log));
        assert_eq!(log.counters(), (1, 0));
        assert_eq!(lens(&written), [64]);
    }

    /// A line pushed once the writer is gone is released again: nothing more is counted.
    #[test]
    fn a_push_after_the_writer_stopped_releases_its_bytes() {
        let (log, written) = kept(true, 8192, usize::MAX);
        assert!(log.shutdown(SOON));
        // The writer has said it finished; its end of the queue closes as its thread
        // ends, a moment later. Until then a line still goes into the queue.
        let until = Instant::now() + SOON;
        loop {
            let before = log.queued();
            log.push_line(line_of(60));
            // The queue holds 8192 and each turn sleeps at least a millisecond, so at most
            // 5000 lines are pushed before the 5 s run out: it cannot fill. Were it to,
            // say so: a line dropped at the limit also leaves the counts as they were.
            assert_eq!(
                log.dropped_for_tests(),
                0,
                "the queue filled while the writer's thread was ending"
            );
            if log.queued() == before {
                break;
            }
            assert!(Instant::now() < until, "{:?}", log.queued());
            std::thread::sleep(Duration::from_millis(1));
        }
        let before = log.queued();
        for _ in 0..5 {
            log.push_line(line_of(60));
            assert_eq!(log.queued(), before);
        }
        // Not a drop at either limit, and nothing was written.
        assert_eq!(log.counters(), (0, 0));
        assert!(written.lock().unwrap().is_empty());
    }

    #[test]
    fn idle_is_called_before_lines_and_when_idle() {
        #[derive(Debug, PartialEq, Clone, Copy)]
        enum Seen {
            Idle,
            Line,
        }
        struct Tells(Sender<Seen>);
        impl LineOut for Tells {
            fn line(&mut self, _: &[u8]) -> bool {
                let _ = self.0.send(Seen::Line);
                true
            }
            fn idle(&mut self) {
                let _ = self.0.send(Seen::Idle);
            }
        }
        let (tx, seen) = channel();
        let log = AccessLog::with_out(Box::new(Tells(tx)), spec(8, usize::MAX));
        // With nothing queued, `idle` is still called, again and again.
        for _ in 0..2 {
            assert_eq!(seen.recv_timeout(SOON), Ok(Seen::Idle));
        }
        // And before each line: whatever came between, the call before a line is `idle`.
        for _ in 0..3 {
            log.push_line(line_of(10));
            let mut last = None;
            loop {
                let now = seen.recv_timeout(SOON).expect("the line is written");
                if now == Seen::Line {
                    break;
                }
                last = Some(now);
            }
            assert_eq!(last, Some(Seen::Idle));
        }
        // Three lines queued at once: each still has its own call.
        let (tx, seen) = channel();
        let (gate_tx, gate) = channel::<()>();
        struct Gated(Tells, Receiver<()>);
        impl LineOut for Gated {
            fn line(&mut self, line: &[u8]) -> bool {
                let _ = self.1.recv();
                self.0.line(line)
            }
            fn idle(&mut self) {
                self.0.idle();
            }
        }
        let log = AccessLog::with_out(Box::new(Gated(Tells(tx), gate)), spec(8, usize::MAX));
        for _ in 0..3 {
            log.push_line(line_of(10));
        }
        drop(gate_tx);
        assert!(drained(&log));
        assert!(log.shutdown(SOON));
        let all: Vec<Seen> = seen.try_iter().collect();
        let lines: Vec<usize> = (0..all.len()).filter(|i| all[*i] == Seen::Line).collect();
        assert_eq!(lines.len(), 3);
        for i in lines {
            assert_eq!(all[i - 1], Seen::Idle, "{all:?}");
        }
    }

    /// The writer thread carries the name its `QueueSpec` gives; the stdout log's is
    /// `anvil-access-log`, as it always was.
    #[test]
    fn the_writer_thread_has_the_name_it_was_given() {
        struct Named(Sender<Option<String>>);
        impl LineOut for Named {
            fn line(&mut self, _: &[u8]) -> bool {
                let _ = self
                    .0
                    .send(std::thread::current().name().map(str::to_string));
                true
            }
        }
        impl Write for Named {
            fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
                self.line(buf);
                Ok(buf.len())
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        let (tx, name) = channel();
        let mut given = spec(8, usize::MAX);
        given.name = "anvil-site-log";
        let log = AccessLog::with_out(Box::new(Named(tx)), given);
        log.push_line(line_of(10));
        assert_eq!(
            name.recv_timeout(SOON).unwrap().as_deref(),
            Some("anvil-site-log")
        );
        let (tx, name) = channel();
        let log = AccessLog::with_queue(Box::new(Named(tx)), 8);
        log.admin("drain", true);
        assert_eq!(
            name.recv_timeout(SOON).unwrap().as_deref(),
            Some("anvil-access-log")
        );
    }

    /// A writer that ends by a panic is seen as ended: `shutdown` neither waits out its
    /// limit nor says that everything was written, and the reporter stops too.
    #[test]
    fn a_writer_that_panics_is_seen_as_ended() {
        struct Panics;
        impl Write for Panics {
            fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
                panic!("the output panics (this test asks for it)");
            }
            fn flush(&mut self) -> std::io::Result<()> {
                Ok(())
            }
        }
        // A limit far beyond what the test allows, so that waiting it out cannot pass.
        const LIMIT: Duration = Duration::from_secs(20);
        let log = AccessLog::with_queue(Box::new(Panics), 8);
        log.admin("drain", true);
        let t = Instant::now();
        assert!(!log.shutdown(LIMIT), "nothing was written");
        assert!(t.elapsed() < LIMIT / 2, "{:?}", t.elapsed());
        assert!(*log.state.reporter_finished.lock().unwrap());
        // The same before any stop was asked for: the wait ends when the writer does.
        let log = AccessLog::with_queue(Box::new(Panics), 8);
        log.admin("drain", true);
        let t = Instant::now();
        assert!(!log.written_by(t + LIMIT));
        assert!(t.elapsed() < LIMIT / 2, "{:?}", t.elapsed());
        // A writer that ends in the ordinary way has written everything.
        let (log, written) = kept(true, 8, usize::MAX);
        log.push_line(line_of(10));
        log.stop();
        assert!(log.written_by(Instant::now() + SOON));
        assert_eq!(lens(&written), [10]);
    }

    /// The byte bound is on the memory the lines hold (each buffer's capacity), not on
    /// their length, and a line is released by the number it was counted with on every
    /// path: written, dropped at the line limit, pushed after the writer ended.
    #[test]
    fn a_line_is_counted_by_the_memory_it_holds() {
        let cap = roomy().capacity();
        assert!(cap >= 1000);
        // Written. The bound holds one such line and not two, though two are 4 bytes long.
        let (log, written, entered, release) = held(4, cap + cap / 2);
        log.push_line(roomy());
        entered.recv_timeout(SOON).expect("the writer takes line 1");
        assert_eq!(log.queued(), (1, cap));
        log.push_line(roomy());
        assert_eq!(log.counters(), (1, 0));
        assert_eq!(log.queued(), (1, cap));
        drop(release);
        assert!(drained(&log));
        assert_eq!(lens(&written), [2]);
        // The whole bound is free again.
        log.push_line(line_of(cap + cap / 2));
        assert_eq!(log.counters(), (1, 0));

        // Dropped at the line limit.
        let (log, _written, entered, release) = held(1, usize::MAX);
        log.push_line(line_of(10));
        entered.recv_timeout(SOON).expect("the writer takes line 1");
        log.push_line(line_of(10));
        log.push_line(roomy());
        assert_eq!(log.counters(), (1, 0));
        assert_eq!(log.queued(), (2, 20));
        drop(release);
        assert!(drained(&log));

        // Pushed after the writer ended (its end of the queue closes a moment later).
        let (log, _written) = kept(true, 8192, usize::MAX);
        assert!(log.shutdown(SOON));
        let until = Instant::now() + SOON;
        loop {
            let before = log.queued();
            log.push_line(roomy());
            if log.queued() == before {
                break;
            }
            assert!(Instant::now() < until, "{:?}", log.queued());
            std::thread::sleep(Duration::from_millis(1));
        }
        let before = log.queued();
        log.push_line(roomy());
        assert_eq!(log.queued(), before);
    }

    /// Regression: the lines queued in a writer that panicked, and the one it was
    /// writing, neither written nor counted.
    #[test]
    fn a_writer_that_panics_counts_what_it_held() {
        struct Panics {
            entered: Sender<()>,
            release: Receiver<()>,
        }
        impl LineOut for Panics {
            fn line(&mut self, _: &[u8]) -> bool {
                let _ = self.entered.send(());
                let _ = self.release.recv();
                panic!("a test panics the writer");
            }
        }
        let (entered_tx, entered) = channel();
        let (release, release_rx) = channel();
        let out = Panics {
            entered: entered_tx,
            release: release_rx,
        };
        let log = AccessLog::with_out(
            Box::new(out),
            QueueSpec {
                count_late: true,
                ..spec(8, usize::MAX)
            },
        );
        log.push_line(line_of(10));
        entered.recv_timeout(SOON).expect("the writer has the line");
        for _ in 0..3 {
            log.push_line(line_of(10));
        }
        drop(release);
        assert!(!log.written_by(Instant::now() + SOON));
        assert_eq!(log.counters(), (4, 0));
        assert_eq!(log.queued(), (0, 0));
    }

    /// Regression: a line taken into the queue after the writer's last look at it,
    /// neither written nor counted, for a log that counts late lines.
    #[test]
    fn a_line_pushed_after_the_last_look_is_counted() {
        /// Pushes one line as the writer lets go of it, on its way out.
        struct PushesAtEnd(Arc<Mutex<Option<AccessLog>>>);
        impl LineOut for PushesAtEnd {
            fn line(&mut self, _: &[u8]) -> bool {
                true
            }
        }
        impl Drop for PushesAtEnd {
            fn drop(&mut self) {
                if let Some(log) = self.0.lock().unwrap().take() {
                    log.push_line(line_of(10));
                }
            }
        }
        let own = Arc::new(Mutex::new(None));
        let log = AccessLog::with_out(
            Box::new(PushesAtEnd(own.clone())),
            QueueSpec {
                count_late: true,
                ..spec(8, usize::MAX)
            },
        );
        *own.lock().unwrap() = Some(log.clone());
        log.stop();
        assert!(log.written_by(Instant::now() + SOON));
        assert_eq!(log.counters(), (1, 0));
        assert_eq!(log.queued(), (0, 0));
    }

    /// Regression: a line taken into the queue after the writer's last look at it (its
    /// thread was still ending) was never written, and `shutdown` answered true.
    #[test]
    fn a_line_the_writer_left_behind_is_not_called_written() {
        /// Says when the writer lets go of it, on its way out, and holds it there.
        struct SlowEnd {
            leaving: Sender<()>,
            release: Receiver<()>,
        }
        impl LineOut for SlowEnd {
            fn line(&mut self, _: &[u8]) -> bool {
                true
            }
        }
        impl Drop for SlowEnd {
            fn drop(&mut self) {
                let _ = self.leaving.send(());
                let _ = self.release.recv();
            }
        }
        let slow_end = || {
            let (leaving_tx, leaving) = channel();
            let (release, release_rx) = channel();
            let out = SlowEnd {
                leaving: leaving_tx,
                release: release_rx,
            };
            let log = AccessLog::with_out(Box::new(out), spec(8, usize::MAX));
            (log, leaving, release)
        };
        let (log, leaving, release) = slow_end();
        log.stop();
        leaving.recv_timeout(SOON).expect("the writer is leaving");
        log.push_line(line_of(10));
        assert_eq!(log.queued(), (1, 10));
        drop(release);
        assert!(!log.shutdown(SOON), "one line was never written");
        assert!(!log.written_by(Instant::now() + SOON));
        // With nothing left behind the same writer has written everything.
        let (log, leaving, release) = slow_end();
        log.stop();
        leaving.recv_timeout(SOON).expect("the writer is leaving");
        drop(release);
        assert!(log.shutdown(SOON));
    }

    /// For a file (`count_late`), a line pushed after the writer ended is a dropped line.
    /// Stdout's log does not count it: `a_push_after_the_writer_stopped_releases_its_bytes`.
    #[test]
    fn a_push_after_a_file_writer_ended_is_counted_as_dropped() {
        let written = Lines::default();
        let out = Keep {
            lines: written.clone(),
            ok: true,
        };
        let mut file = spec(8192, usize::MAX);
        file.count_late = true;
        let log = AccessLog::with_out(Box::new(out), file);
        assert!(log.shutdown(SOON));
        // Until the writer's end of the queue closes, a line still goes into the queue
        // (at most 5000 of them in the 5 s, so the queue of 8192 cannot fill).
        let until = Instant::now() + SOON;
        loop {
            let before = log.queued();
            log.push_line(line_of(60));
            if log.queued() == before {
                break;
            }
            assert_eq!(log.counters(), (0, 0));
            assert!(Instant::now() < until, "{:?}", log.queued());
            std::thread::sleep(Duration::from_millis(1));
        }
        // That one was not queued, and is counted.
        assert_eq!(log.counters(), (1, 0));
        let before = log.queued();
        for n in 2..=6 {
            log.push_line(line_of(60));
            assert_eq!(log.counters(), (n, 0));
            assert_eq!(log.queued(), before);
        }
        assert!(written.lock().unwrap().is_empty());
    }

    /// Regression: `idle` took long on an empty queue (a file opened again on a slow
    /// mount), lines were queued meanwhile, and a writer already asked to stop left
    /// without writing them and still said it had finished.
    #[test]
    fn lines_queued_during_a_slow_idle_are_written_before_the_writer_stops() {
        struct SlowIdle {
            lines: Lines,
            entered: Sender<()>,
            release: Receiver<()>,
        }
        impl LineOut for SlowIdle {
            fn line(&mut self, line: &[u8]) -> bool {
                self.lines.lock().unwrap().push(line.to_vec());
                true
            }
            fn idle(&mut self) {
                let _ = self.entered.send(());
                let _ = self.release.recv();
            }
        }
        let written = Lines::default();
        let (entered_tx, entered) = channel();
        let (release, release_rx) = channel();
        let out = SlowIdle {
            lines: written.clone(),
            entered: entered_tx,
            release: release_rx,
        };
        let log = AccessLog::with_out(Box::new(out), spec(8, usize::MAX));
        // Nothing is queued, so the writer is in the `idle` of an empty queue.
        entered.recv_timeout(SOON).expect("the writer is idle");
        for _ in 0..3 {
            log.push_line(line_of(10));
        }
        log.stop();
        drop(release);
        assert!(log.written_by(Instant::now() + SOON));
        assert_eq!(lens(&written), [10; 3]);
        assert_eq!(log.queued(), (0, 0));
    }

    /// Without a reporter no thread is started for one and `shutdown` has none to wait for.
    #[test]
    fn no_reporter_is_finished_from_the_start() {
        let (log, written) = kept(true, 8, usize::MAX);
        assert!(*log.state.reporter_finished.lock().unwrap());
        log.push_line(line_of(10));
        assert!(log.shutdown(SOON));
        assert_eq!(lens(&written), [10]);
        // With one, it is finished only once it has stopped.
        let with = AccessLog::with_queue(Box::new(std::io::sink()), 8);
        assert!(!*with.state.reporter_finished.lock().unwrap());
        assert!(with.shutdown(SOON));
        assert!(*with.state.reporter_finished.lock().unwrap());
    }

    /// The keys the "Log fields" section of docs/running.md documents, from both tables.
    fn documented_keys() -> std::collections::BTreeSet<String> {
        let doc = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../../docs/running.md"
        ));
        let section = doc
            .split_once("\n## Log fields\n")
            .expect("the Log fields section")
            .1;
        let section = section.split_once("\n## ").map_or(section, |(s, _)| s);
        let mut keys = std::collections::BTreeSet::new();
        for row in section.lines().filter(|l| l.starts_with("| `")) {
            let cell = row[1..].split('|').next().unwrap();
            // Every second piece between backticks is a name.
            for name in cell.split('`').skip(1).step_by(2) {
                keys.insert(name.to_string());
            }
        }
        keys
    }

    /// An entry with every key a line can have, as a request to a site would fill it.
    fn full_entry<'a>() -> Entry<'a> {
        let mut entry = Entry::new("http", "192.0.2.1".parse().unwrap());
        entry.ts = "2026-11-18T11:06:40.007Z".to_string();
        entry.method = Some("GET");
        entry.host = Some("a.test");
        entry.path = Some("/p");
        entry.status = Some(200);
        entry.upstream = Some("app");
        entry.payment_protocol = Some(PaymentProtocol::X402);
        entry.payment_transaction = Some(format!("0x{}", "ab".repeat(32)));
        entry.real_ip_unusable = true;
        entry.handler = Some("h");
        entry.bytes_client_to_upstream = Some(1);
        entry.bytes_upstream_to_client = Some(2);
        entry.tunnel_ms = Some(3);
        entry.auth = Some(AuthLog::Allowed);
        entry.auth_upstream = Some("auth");
        entry.auth_ms = Some(4);
        entry
    }

    /// "The line format is the existing JSON line, unchanged." Regression that fails it:
    /// the site a line belongs to, or whether it could be skipped, is written into the
    /// line, or a key is added, lost or moved.
    #[test]
    fn line_format_is_unchanged() {
        let plain = serde_json::to_vec(&full_entry()).unwrap();
        let mut routed = full_entry();
        routed.site = Some("a");
        routed.skip = true;
        assert_eq!(serde_json::to_vec(&routed).unwrap(), plain);
        assert_eq!(
            String::from_utf8(plain.clone()).unwrap(),
            "{\"ts\":\"2026-11-18T11:06:40.007Z\",\"listener\":\"http\",\
             \"peer_ip\":\"192.0.2.1\",\"proto\":\"http/1.1\",\"client_ip\":\"192.0.2.1\",\
             \"real_ip_unusable\":true,\"method\":\"GET\",\"host\":\"a.test\",\"path\":\"/p\",\"status\":200,\"bytes\":0,\
             \"outcome\":\"error\",\"upstream\":\"app\",\"term\":\"ok\",\"dur_ms\":0,\
             \"upstream_ms\":null,\"x402\":null,\"payer\":null,\"payment_protocol\":\"x402\",\
             \"payment_transaction\":\"0xabababababababababababababababababababababababababababababababab\",\
             \"limited\":null,\
             \"handler\":\"h\",\"bytes_client_to_upstream\":1,\
             \"bytes_upstream_to_client\":2,\"tunnel_ms\":3,\
             \"auth\":\"allowed\",\"auth_upstream\":\"auth\",\"auth_ms\":4}"
        );
        let line: serde_json::Value = serde_json::from_slice(&plain).unwrap();
        let keys: std::collections::BTreeSet<String> =
            line.as_object().unwrap().keys().cloned().collect();
        assert_eq!(keys, documented_keys());
        assert!(!keys.contains("site") && !keys.contains("skip"));
    }

    /// `encode` is what `record` queues: the stamped entry as one line.
    #[test]
    fn encode_is_the_line_record_queues() {
        let (log, written) = kept(true, 8, usize::MAX);
        let start = Instant::now();
        let mut entry = full_entry();
        entry.site = Some("a");
        entry.skip = true;
        let line = encode(entry, start).expect("a line");
        assert_eq!(line.last(), Some(&b'\n'));
        assert_eq!(line.iter().filter(|b| **b == b'\n').count(), 1);
        log.record(full_entry(), start);
        assert!(log.shutdown(SOON));
        let recorded = written.lock().unwrap().remove(0);
        // Only the two stamps can differ between the two.
        let stamped = |bytes: &[u8]| {
            let mut v: serde_json::Value = serde_json::from_slice(bytes).unwrap();
            let line = v.as_object_mut().unwrap();
            assert_ne!(line["ts"], "2026-11-18T11:06:40.007Z", "ts was not stamped");
            line.remove("ts");
            line.remove("dur_ms");
            v
        };
        assert_eq!(stamped(&line), stamped(&recorded));
    }
}
