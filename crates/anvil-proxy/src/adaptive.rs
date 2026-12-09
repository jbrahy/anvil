//! The request side of the adaptive upstream limit: a ticket per admitted request and
//! the millisecond clock the limiters run on. The limiters themselves live in the pools
//! (`upstream.rs`), one per upstream name, kept across reloads.

use anvil_limiter::{Outcome, Ticket};
use std::sync::OnceLock;
use std::sync::atomic::AtomicU64;
use std::time::Instant;

/// The process-wide origin of the limiters' millisecond clock. Its value does not matter
/// (a limiter's first window starts at its first request), only that it is shared.
static EPOCH: OnceLock<Instant> = OnceLock::new();

fn epoch() -> Instant {
    *EPOCH.get_or_init(Instant::now)
}

/// Milliseconds from the epoch to `t`; an instant before it is 0.
fn ms_at(t: Instant) -> u64 {
    let since = t.saturating_duration_since(epoch());
    u64::try_from(since.as_millis()).unwrap_or(u64::MAX)
}

/// Milliseconds since the epoch, now.
pub(crate) fn now_ms() -> u64 {
    // The epoch first, so `now` is never before it.
    epoch();
    ms_at(Instant::now())
}

/// Refusals counted per upstream, beside the limiter's own.
#[derive(Default)]
pub(crate) struct Refused {
    pub(crate) client: AtomicU64,
    pub(crate) connections: AtomicU64,
}

/// One upstream's counters, as `Upstreams::limiter_report` gives them.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UpstreamCounters {
    /// Connections open to it now, pooled idle ones included.
    pub connections: usize,
    /// Requests refused for `max_requests_per_client` (`ClientLimit`), since start.
    pub refused_client: u64,
    /// Requests refused at the connection cap (`Limit`), since start.
    pub refused_connections: u64,
}

/// One request the upstream's live limit admitted, counted in flight until it is
/// finished or dropped. Dropping it is the same as `finish_neither`.
pub struct UpstreamTicket {
    ticket: Ticket,
}

impl UpstreamTicket {
    pub(crate) fn new(ticket: Ticket) -> UpstreamTicket {
        UpstreamTicket { ticket }
    }

    /// The response head arrived. `ready` is when the request was ready on an upstream
    /// connection (after the request body's last frame, if any). The sample is taken in
    /// microseconds; only the window clock is in milliseconds.
    pub fn finish_answered(self, ready: Instant) {
        let latency = Instant::now().saturating_duration_since(ready);
        let latency_us = u64::try_from(latency.as_micros()).unwrap_or(u64::MAX);
        self.ticket
            .finish(now_ms(), Outcome::Answered { latency_us });
    }

    /// The upstream answered 503, or anvil timed it out.
    pub fn finish_overload(self) {
        self.ticket.finish(now_ms(), Outcome::Overload);
    }

    /// Anything that gives neither a latency sample nor an overload signal.
    pub fn finish_neither(self) {
        self.ticket.finish(now_ms(), Outcome::Neither);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::upstream::{ProxyError, Upstreams};
    use anvil_config::schema::Upstream;
    use anvil_limiter::Limiter;
    use std::collections::{BTreeMap, VecDeque};
    use std::sync::Arc;

    fn upstream(share: Option<u32>) -> Upstream {
        Upstream {
            servers: vec!["127.0.0.1:1".into()],
            health: None,
            connect_timeout: None,
            timeout: None,
            tls: None,
            max_connections: None,
            max_requests_per_client: share,
            adaptive_limit: None,
            all_backups: None,
        }
    }

    fn config(names: &[&str], share: Option<u32>) -> BTreeMap<String, Upstream> {
        names
            .iter()
            .map(|n| (n.to_string(), upstream(share)))
            .collect()
    }

    /// `answers` requests, `concurrent` at a time, each answered `answer_ms` after its
    /// admission, on a virtual clock.
    fn drive(l: &Arc<Limiter>, now: &mut u64, concurrent: usize, answer_ms: u64, answers: usize) {
        let mut open: VecDeque<(Ticket, u64)> = VecDeque::new();
        let (mut admitted, mut finished) = (0, 0);
        while finished < answers {
            while open.len() < concurrent && admitted < answers {
                match l.admit(*now) {
                    Ok(t) => {
                        open.push_back((t, *now));
                        admitted += 1;
                    }
                    Err(_) => break,
                }
            }
            let (t, at) = open.pop_front().expect("a ticket is open");
            *now = (*now).max(at + answer_ms);
            t.finish(
                *now,
                Outcome::Answered {
                    latency_us: (*now - at) * 1_000,
                },
            );
            finished += 1;
        }
    }

    /// The answers that close one window of at least 100 ms and no more.
    fn close_window(l: &Arc<Limiter>, now: &mut u64, concurrent: usize, answer_ms: u64) {
        let rounds = 100u64.div_ceil(answer_ms) as usize;
        drive(
            l,
            now,
            concurrent,
            answer_ms,
            ((rounds - 1) * concurrent + 1).max(50),
        );
    }

    /// Learn a 10 ms baseline, then a loaded window: slow start to 128.
    fn to_128(l: &Arc<Limiter>) {
        let mut now = 0;
        close_window(l, &mut now, 10, 10);
        close_window(l, &mut now, 10, 10);
        close_window(l, &mut now, 64, 10);
        assert_eq!(l.limit(), 128);
    }

    fn limit_of(ups: &Upstreams, name: &str) -> usize {
        let (_, report, _) = ups
            .limiter_report()
            .find(|(n, _, _)| *n == name)
            .expect("the upstream is reported");
        report.limit
    }

    /// Regression caught: a reload builds a fresh limiter, so every reload restarts the
    /// live limit at 64; or a removed then re-added upstream inherits the old state.
    #[test]
    fn reload_keeps_limiter_state() {
        let first = Upstreams::from_config(&config(&["a", "b"], None));
        to_128(&first.limiter("a"));
        let second = Upstreams::replacing(&config(&["a"], None), Some(&first));
        assert!(Arc::ptr_eq(&first.limiter("a"), &second.limiter("a")));
        assert_eq!(limit_of(&second, "a"), 128);
        // `b` was removed, then comes back: it starts fresh.
        to_128(&first.limiter("b"));
        let third = Upstreams::replacing(&config(&["a", "b"], None), Some(&second));
        assert_eq!(limit_of(&third, "a"), 128);
        assert_eq!(limit_of(&third, "b"), 64);
        // A reload that sets a ceiling applies it to the kept state.
        let mut capped = config(&["a"], None);
        capped.get_mut("a").unwrap().max_connections = Some(100);
        let fourth = Upstreams::replacing(&capped, Some(&third));
        assert_eq!(limit_of(&fourth, "a"), 100);
    }

    /// Regression caught: a set `max_requests_per_client` follows the live limit.
    #[test]
    fn set_client_share_stays_fixed() {
        let ups = Upstreams::from_config(&config(&["a"], Some(3)));
        to_128(&ups.limiter("a"));
        let c: std::net::IpAddr = "192.0.2.1".parse().unwrap();
        let held: Vec<_> = (0..3).map(|_| ups.client_slot("a", c).unwrap()).collect();
        assert!(matches!(
            ups.client_slot("a", c),
            Err(ProxyError::ClientLimit)
        ));
        drop(held);
        // Unset, the share is the limit / 8: 128 / 8 = 16.
        let unset = Upstreams::replacing(&config(&["a"], None), Some(&ups));
        let held: Vec<_> = (0..16)
            .map(|_| unset.client_slot("a", c).unwrap())
            .collect();
        assert!(matches!(
            unset.client_slot("a", c),
            Err(ProxyError::ClientLimit)
        ));
        drop(held);
    }

    /// Regression caught: the clock goes back for an instant before the epoch, or a
    /// ticket finished as answered gives no sample.
    #[test]
    fn answered_ticket_gives_a_sample() {
        let ups = Upstreams::from_config(&config(&["a"], None));
        let ready = Instant::now();
        ups.admit("a").unwrap().finish_answered(ready);
        let (_, report, _) = ups.limiter_report().next().unwrap();
        assert_eq!((report.samples, report.in_flight), (1, 0));
        ups.admit("a").unwrap().finish_overload();
        ups.admit("a").unwrap().finish_neither();
        drop(ups.admit("a").unwrap());
        let (_, report, _) = ups.limiter_report().next().unwrap();
        assert_eq!((report.samples, report.overload_signals), (1, 1));
        assert_eq!(report.in_flight, 0);
        assert!(ms_at(ready) <= now_ms());
    }

    /// Regression caught (I1): a sample truncated to whole milliseconds, so a 0.4 ms
    /// answer reads as 0 or 1 ms and a sub-2 ms upstream is cut for nothing.
    #[test]
    fn a_sample_is_measured_in_microseconds() {
        let ups = Upstreams::from_config(&config(&["a"], None));
        let answer = |ups: &Upstreams| {
            let ready = Instant::now() - std::time::Duration::from_micros(400);
            ups.admit("a").unwrap().finish_answered(ready);
        };
        for _ in 0..50 {
            answer(&ups);
        }
        // The warm-up window closes at the first answer past 100 ms.
        std::thread::sleep(std::time::Duration::from_millis(110));
        answer(&ups);
        let (_, report, _) = ups.limiter_report().next().unwrap();
        let p50 = report.last_p50_us.expect("the warm-up window closed");
        // At least 400 us; the bucket and the time to finish add a little.
        assert!((400..800).contains(&p50), "p50 {p50} us");
    }
}
