//! The access log: one JSON object per line, for requests and for state-changing admin
//! commands. It never holds a query string, a request
//! header or a body.

use serde::Serialize;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Lines the queue holds before further lines are dropped.
const QUEUE_LINES: usize = 8192;
/// Dropped lines are reported at most this often.
const DROP_REPORT_EVERY: Duration = Duration::from_secs(10);
/// How often the writer thread checks for a shutdown request while idle.
const STOP_POLL: Duration = Duration::from_millis(50);

/// Where the reporter sends the count of lines dropped since its last report.
type DropSink = Box<dyn Fn(u64) + Send>;

/// Counters shared by every handle, the writer thread and the reporter thread.
struct State {
    /// Lines dropped because the queue was full, not yet reported.
    unreported: AtomicU64,
    /// Lines dropped since the start, for tests.
    dropped_total: AtomicU64,
    /// Dropped lines already reported, for tests.
    reported_total: AtomicU64,
    /// Lines queued or being written.
    pending: Mutex<usize>,
    idle: Condvar,
    /// Set by `shutdown` (or when the writer exits): the writer drains the queue and exits,
    /// the reporter makes a last report and exits. Only ever set under `wake`.
    stop: AtomicBool,
    wake: Mutex<()>,
    wake_cv: Condvar,
    finished: Mutex<bool>,
    finished_cv: Condvar,
    reporter_finished: Mutex<bool>,
    reporter_finished_cv: Condvar,
}

impl State {
    /// Called by `record` when it drops a line. Only counts: the request path does no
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
        let (tx, rx) = sync_channel(lines);
        let state = Arc::new(State {
            unreported: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            reported_total: AtomicU64::new(0),
            pending: Mutex::new(0),
            idle: Condvar::new(),
            stop: AtomicBool::new(false),
            wake: Mutex::new(()),
            wake_cv: Condvar::new(),
            finished: Mutex::new(false),
            finished_cv: Condvar::new(),
            reporter_finished: Mutex::new(false),
            reporter_finished_cv: Condvar::new(),
        });
        let thread_state = state.clone();
        std::thread::Builder::new()
            .name("anvil-access-log".into())
            .spawn(move || {
                write_lines(out, &rx, &thread_state);
                *thread_state
                    .finished
                    .lock()
                    .unwrap_or_else(|p| p.into_inner()) = true;
                thread_state.finished_cv.notify_all();
                // Every handle is gone or shutdown ran: let the reporter finish too.
                thread_state.request_stop();
            })
            .expect("spawn the access log thread");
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
        AccessLog { tx, state }
    }

    /// Stamps `ts` and `dur_ms` (from `start`) and queues the entry as one line.
    /// A full queue or a failed write drops the line: logging never ends a connection.
    pub(crate) fn record(&self, mut entry: Entry<'_>, start: Instant) {
        entry.ts = rfc3339_millis(time::OffsetDateTime::now_utc());
        entry.dur_ms = millis(start.elapsed());
        let Ok(mut line) = serde_json::to_vec(&entry) else {
            return;
        };
        line.push(b'\n');
        self.push(line);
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
            self.push(line);
        }
    }

    /// Queues one whole line.
    fn push(&self, line: Vec<u8>) {
        *self.state.pending.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        match self.tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.state.note_drop();
                done_one(&self.state);
            }
            Err(TrySendError::Disconnected(_)) => done_one(&self.state),
        }
    }

    /// Asks the writer to write everything queued and exit, and the reporter to report any
    /// dropped lines not yet reported, waiting at most `wait` for both (stdout or stderr may
    /// be stuck). True when the writer finished in time. Handles live in connection tasks,
    /// so this does not rely on every sender being dropped.
    pub fn shutdown(&self, wait: Duration) -> bool {
        let deadline = Instant::now() + wait;
        self.state.request_stop();
        let guard = self
            .state
            .finished
            .lock()
            .unwrap_or_else(|p| p.into_inner());
        let (guard, _) = self
            .state
            .finished_cv
            .wait_timeout_while(guard, wait, |done| !*done)
            .unwrap_or_else(|p| p.into_inner());
        let writer_done = *guard;
        drop(guard);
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

    /// Waits (at most 5s) until every queued line has been handed to the writer.
    #[doc(hidden)]
    pub fn flush_for_tests(&self) {
        let guard = self.state.pending.lock().unwrap_or_else(|p| p.into_inner());
        let _ = self
            .state
            .idle
            .wait_timeout_while(guard, Duration::from_secs(5), |n| *n > 0);
    }

    /// Lines dropped because the queue was full.
    #[doc(hidden)]
    pub fn dropped_for_tests(&self) -> u64 {
        self.state.dropped_total.load(Ordering::Relaxed)
    }

    /// Dropped lines that a warning has already covered.
    #[doc(hidden)]
    pub fn reported_for_tests(&self) -> u64 {
        self.state.reported_total.load(Ordering::Relaxed)
    }
}

fn done_one(state: &State) {
    let mut n = state.pending.lock().unwrap_or_else(|p| p.into_inner());
    *n = n.saturating_sub(1);
    if *n == 0 {
        state.idle.notify_all();
    }
}

/// Body of the writer thread: writes each line; exits when every handle is gone, or when
/// `shutdown` was asked for and the queue is empty.
fn write_lines(mut out: Box<dyn Write + Send>, rx: &Receiver<Vec<u8>>, state: &State) {
    loop {
        match rx.recv_timeout(STOP_POLL) {
            Ok(line) => {
                let _ = out.write_all(&line).and_then(|()| out.flush());
                done_one(state);
            }
            Err(RecvTimeoutError::Timeout) => {
                if state.stop.load(Ordering::Relaxed) {
                    return;
                }
            }
            Err(RecvTimeoutError::Disconnected) => return,
        }
    }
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
    #[cfg_attr(not(test), expect(dead_code, reason = "constructed by Task 8"))]
    AuthAnswer,
}

/// What the `forward_auth` gate did with a request (absent from the log when it was not
/// gated). No header name or value of the exchange is ever logged.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum AuthLog {
    /// The auth service answered 2xx: the request went on.
    #[expect(dead_code, reason = "constructed by Task 8")]
    Allowed,
    /// The auth service answered 401 or 403, which the client was sent.
    #[cfg_attr(not(test), expect(dead_code, reason = "constructed by Task 8"))]
    Denied,
    /// The auth service answered 401 or 403 and the client was sent the fixed redirect.
    #[cfg_attr(not(test), expect(dead_code, reason = "constructed by Task 8"))]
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
    /// The record of authorizations in use is full: 402, no facilitator call.
    ReplayFull,
    /// The facilitator failed, timed out or was at its in-flight cap: 402.
    FacilitatorError,
    /// Verified, the response was 2xx or 3xx, and settle succeeded.
    Paid,
    /// Verified, settle failed: 402, the response was discarded.
    SettleFailed,
    /// Verified, the response was not 2xx or 3xx: sent without settling.
    NotSettled,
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
    /// The payer address the facilitator reported (verify or settle); null otherwise.
    pub payer: Option<String>,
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
    /// none) and how long the gate took. Names and counts only.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth: Option<AuthLog>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_upstream: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub auth_ms: Option<u64>,
}

impl<'a> Entry<'a> {
    pub(crate) fn new(listener: &'a str, peer_ip: IpAddr) -> Self {
        Entry {
            ts: String::new(),
            listener,
            peer_ip,
            proto: "http/1.1",
            client_ip: peer_ip,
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
            limited: None,
            handler: None,
            bytes_client_to_upstream: None,
            bytes_upstream_to_client: None,
            tunnel_ms: None,
            auth: None,
            auth_upstream: None,
            auth_ms: None,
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
}
