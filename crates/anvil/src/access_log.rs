//! The access log: one JSON object per line. It never holds a query string, a request
//! header or a body.

use serde::Serialize;
use std::io::Write;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Instant;

/// Cloneable handle to a shared line writer.
#[derive(Clone)]
pub struct AccessLog {
    out: Arc<Mutex<Box<dyn Write + Send>>>,
}

impl AccessLog {
    pub fn new(out: Box<dyn Write + Send>) -> AccessLog {
        AccessLog {
            out: Arc::new(Mutex::new(out)),
        }
    }

    /// Stamps `ts` and `dur_ms` (from `start`) and writes the entry as one line.
    /// A failed write is dropped: logging never ends a connection.
    pub(crate) fn record(&self, mut entry: Entry<'_>, start: Instant) {
        entry.ts = rfc3339_millis(time::OffsetDateTime::now_utc());
        entry.dur_ms = millis(start.elapsed());
        let Ok(mut line) = serde_json::to_vec(&entry) else {
            return;
        };
        line.push(b'\n');
        let mut out = self.out.lock().unwrap_or_else(|p| p.into_inner());
        let _ = out.write_all(&line).and_then(|()| out.flush());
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
