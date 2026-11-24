//! The access log: one JSON object per line. It never holds a query string, a request
//! header or a body.

use serde::Serialize;
use std::io::Write;
use std::net::IpAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, SyncSender, TrySendError, sync_channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

/// Lines the queue holds before further lines are dropped.
const QUEUE_LINES: usize = 8192;
/// The writer thread reports dropped lines at most this often.
const DROP_REPORT_EVERY: Duration = Duration::from_secs(10);

/// Counters shared by every handle and the writer thread.
struct State {
    /// Lines dropped because the queue was full, not yet reported.
    dropped: AtomicU64,
    /// Lines dropped since the start, for tests.
    dropped_total: AtomicU64,
    /// Lines queued or being written.
    pending: Mutex<usize>,
    idle: Condvar,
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
        let (tx, rx) = sync_channel(lines);
        let state = Arc::new(State {
            dropped: AtomicU64::new(0),
            dropped_total: AtomicU64::new(0),
            pending: Mutex::new(0),
            idle: Condvar::new(),
        });
        let thread_state = state.clone();
        std::thread::Builder::new()
            .name("anvil-access-log".into())
            .spawn(move || write_lines(out, &rx, &thread_state))
            .expect("spawn the access log thread");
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
        *self.state.pending.lock().unwrap_or_else(|p| p.into_inner()) += 1;
        match self.tx.try_send(line) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                self.state.dropped.fetch_add(1, Ordering::Relaxed);
                self.state.dropped_total.fetch_add(1, Ordering::Relaxed);
                self.done_one();
            }
            Err(TrySendError::Disconnected(_)) => self.done_one(),
        }
    }

    fn done_one(&self) {
        done_one(&self.state);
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
}

fn done_one(state: &State) {
    let mut n = state.pending.lock().unwrap_or_else(|p| p.into_inner());
    *n = n.saturating_sub(1);
    if *n == 0 {
        state.idle.notify_all();
    }
}

/// Body of the writer thread: writes each line, reports drops, exits when every handle is gone.
fn write_lines(mut out: Box<dyn Write + Send>, rx: &Receiver<Vec<u8>>, state: &State) {
    let mut last_report = Instant::now();
    loop {
        let next = rx.recv_timeout(DROP_REPORT_EVERY);
        if let Ok(line) = &next {
            let _ = out.write_all(line).and_then(|()| out.flush());
            done_one(state);
        }
        if last_report.elapsed() >= DROP_REPORT_EVERY {
            let dropped = state.dropped.swap(0, Ordering::Relaxed);
            if dropped > 0 {
                tracing::warn!(dropped, "access log queue full, lines dropped");
            }
            last_report = Instant::now();
        }
        if matches!(next, Err(RecvTimeoutError::Disconnected)) {
            return;
        }
    }
}

pub(crate) fn millis(d: std::time::Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

/// `YYYY-MM-DDTHH:MM:SS.mmmZ`.
fn rfc3339_millis(t: time::OffsetDateTime) -> String {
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
    UpstreamTimeout,
    UpstreamAbort,
}

/// One request. `status` is null when no response was written; `method`, `host` and
/// `path` are null when the request was rejected before they were parsed.
#[derive(Debug, Serialize)]
pub(crate) struct Entry<'a> {
    pub ts: String,
    pub listener: &'a str,
    pub peer_ip: IpAddr,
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
}

impl<'a> Entry<'a> {
    pub(crate) fn new(listener: &'a str, peer_ip: IpAddr) -> Self {
        Entry {
            ts: String::new(),
            listener,
            peer_ip,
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
}
