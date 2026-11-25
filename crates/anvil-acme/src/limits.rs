//! The order limits: orders per hour, orders in flight, and certificates per registered
//! domain per rolling week. Every order sent to a CA counts against the hourly cap, a failed
//! one and a fall-through to the next challenge included. A weekly domain slot is reserved
//! when an order starts and refunded unless the order issued a production certificate.

use std::collections::{HashMap, VecDeque};
use time::{Duration, OffsetDateTime};

const HOUR: Duration = Duration::hours(1);
const WEEK: Duration = Duration::days(7);

/// The registered domain of `name` (the Public Suffix List's "eTLD+1"), or the name itself
/// when it has none (it is a public suffix, or not a domain name).
pub fn registered_domain(name: &str) -> String {
    let name = name.strip_prefix("*.").unwrap_or(name);
    psl::domain_str(name).unwrap_or(name).to_ascii_lowercase()
}

/// Which limit refused an order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Concurrent,
    Hourly,
    /// The registered domain that is at its weekly cap.
    Domain(String),
}

/// The domain slots an order holds until it ends: refunded unless it issued. Refunding
/// consumes it, so it cannot be refunded twice:
///
/// ```
/// # use anvil_acme::limits::Limits;
/// # let now = time::OffsetDateTime::UNIX_EPOCH;
/// let mut l = Limits::new(10, 10, 10);
/// let r = l.try_start(&["a.example.com".to_string()], now).unwrap();
/// l.refund(r);
/// ```
///
/// ```compile_fail
/// # use anvil_acme::limits::Limits;
/// # let now = time::OffsetDateTime::UNIX_EPOCH;
/// let mut l = Limits::new(10, 10, 10);
/// let r = l.try_start(&["a.example.com".to_string()], now).unwrap();
/// l.refund(r);
/// l.refund(r);
/// ```
#[derive(Debug, PartialEq, Eq)]
pub struct Reservation {
    at: OffsetDateTime,
    domains: Vec<String>,
}

/// The three limits, checked together: an order starts only when all of them allow it, and
/// nothing is counted for an order that does not start.
#[derive(Debug)]
pub struct Limits {
    per_hour: usize,
    concurrent: usize,
    per_domain: usize,
    running: usize,
    /// A token bucket of `per_hour` tokens, each returned one hour after it was spent. Unlike
    /// a refill-rate bucket, this holds the cap over every rolling hour, a burst included.
    spent: VecDeque<OffsetDateTime>,
    /// Order times per registered domain, within the last week.
    domains: HashMap<String, VecDeque<OffsetDateTime>>,
}

impl Limits {
    pub fn new(per_hour: u32, concurrent: u32, per_domain_per_week: u32) -> Limits {
        Limits {
            per_hour: per_hour as usize,
            concurrent: concurrent as usize,
            per_domain: per_domain_per_week as usize,
            running: 0,
            spent: VecDeque::new(),
            domains: HashMap::new(),
        }
    }

    fn prune(&mut self, now: OffsetDateTime) {
        while self.spent.front().is_some_and(|t| *t <= now - HOUR) {
            self.spent.pop_front();
        }
        self.domains.retain(|_, times| {
            while times.front().is_some_and(|t| *t <= now - WEEK) {
                times.pop_front();
            }
            !times.is_empty()
        });
    }

    /// The distinct registered domains of `names`.
    fn domains_of(names: &[String]) -> Vec<String> {
        let mut out: Vec<String> = names.iter().map(|n| registered_domain(n)).collect();
        out.sort();
        out.dedup();
        out
    }

    /// Start an order for `names` at `now` if every limit allows it; on success it counts
    /// against all three until `finish` (the in-flight count), `refund` (its domain slots)
    /// or until it ages out.
    pub fn try_start(
        &mut self,
        names: &[String],
        now: OffsetDateTime,
    ) -> Result<Reservation, Refusal> {
        self.prune(now);
        if self.running >= self.concurrent {
            return Err(Refusal::Concurrent);
        }
        if self.spent.len() >= self.per_hour {
            return Err(Refusal::Hourly);
        }
        let domains = Limits::domains_of(names);
        for d in &domains {
            if self.domains.get(d).map_or(0, VecDeque::len) >= self.per_domain {
                return Err(Refusal::Domain(d.clone()));
            }
        }
        self.running += 1;
        self.spent.push_back(now);
        for d in &domains {
            self.domains.entry(d.clone()).or_default().push_back(now);
        }
        Ok(Reservation { at: now, domains })
    }

    /// Give back the domain slots of an order that issued no production certificate.
    pub fn refund(&mut self, r: Reservation) {
        for d in &r.domains {
            if let Some(times) = self.domains.get_mut(d)
                && let Some(i) = times.iter().position(|t| *t == r.at)
            {
                times.remove(i);
            }
        }
    }

    /// Count a certificate issued at `at` (found in the store at start) against its domains.
    pub fn record_issued(&mut self, names: &[String], at: OffsetDateTime) {
        for d in Limits::domains_of(names) {
            let times = self.domains.entry(d).or_default();
            let i = times.partition_point(|t| *t <= at);
            times.insert(i, at);
        }
    }

    /// Count orders placed at `times` (restored at start) against the hourly cap.
    pub fn record_orders(&mut self, times: &[OffsetDateTime]) {
        let mut all: Vec<OffsetDateTime> = self
            .spent
            .iter()
            .copied()
            .chain(times.iter().copied())
            .collect();
        all.sort();
        self.spent = all.into();
    }

    /// The order times still inside the last hour.
    pub fn orders(&mut self, now: OffsetDateTime) -> Vec<OffsetDateTime> {
        self.prune(now);
        self.spent.iter().copied().collect()
    }

    /// An order started by `try_start` has ended.
    pub fn finish(&mut self) {
        self.running = self.running.saturating_sub(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v(n: &[&str]) -> Vec<String> {
        n.iter().map(|s| s.to_string()).collect()
    }

    /// Regression caught: the per-domain cap is keyed by the full name (so it never binds),
    /// by the last two labels (so `co.uk` sites share one cap), or panics on a name the
    /// list does not know.
    #[test]
    fn registered_domain_uses_the_public_suffix_list() {
        assert_eq!(registered_domain("a.b.example.com"), "example.com");
        assert_eq!(registered_domain("www.example.co.uk"), "example.co.uk");
        assert_eq!(registered_domain("*.shop.example.co.uk"), "example.co.uk");
        assert_eq!(registered_domain("WWW.Example.COM"), "example.com");
        // A public suffix itself has no registered domain: the name stands for itself.
        assert_eq!(registered_domain("co.uk"), "co.uk");
    }

    /// Regression caught: a refused order still spends an hourly token or a domain slot, or
    /// the hourly bucket lets a burst exceed the cap within one rolling hour.
    #[test]
    fn limits_checked_together_and_rolling() {
        let t = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let mut l = Limits::new(2, 10, 1);
        assert!(l.try_start(&v(&["a.example.com"]), t).is_ok());
        assert_eq!(
            l.try_start(&v(&["b.example.com"]), t),
            Err(Refusal::Domain("example.com".into()))
        );
        // The refusal spent nothing: one hourly token is left.
        assert!(l.try_start(&v(&["a.example.net"]), t).is_ok());
        assert_eq!(l.try_start(&v(&["a.example.org"]), t), Err(Refusal::Hourly));
        assert_eq!(
            l.try_start(&v(&["a.example.org"]), t + Duration::minutes(59)),
            Err(Refusal::Hourly)
        );
        assert!(l.try_start(&v(&["a.example.org"]), t + HOUR).is_ok());
        let mut c = Limits::new(10, 1, 10);
        assert!(c.try_start(&v(&["a.test"]), t).is_ok());
        assert_eq!(c.try_start(&v(&["b.test"]), t), Err(Refusal::Concurrent));
        c.finish();
        assert!(c.try_start(&v(&["b.test"]), t).is_ok());
    }

    /// Regression caught: a refunded order keeps its weekly domain slot, so failures spend
    /// the budget of the domain's other names.
    #[test]
    fn refund_frees_the_domain_slot() {
        let t = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let mut l = Limits::new(100, 10, 1);
        let r = l.try_start(&v(&["a.example.com"]), t).unwrap();
        l.finish();
        l.refund(r);
        assert!(l.try_start(&v(&["b.example.com"]), t).is_ok());
        assert_eq!(
            l.try_start(&v(&["c.example.com"]), t),
            Err(Refusal::Domain("example.com".into()))
        );
    }
}
