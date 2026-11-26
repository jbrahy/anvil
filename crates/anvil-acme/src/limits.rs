//! The order limits: orders per hour, orders in flight, and certificates per registered
//! domain per rolling week. Every order sent to a CA counts against the hourly cap, a failed
//! one and a fall-through to the next challenge included; retries (orders for a certificate
//! whose last round failed) may spend at most half of it. A weekly domain slot is reserved
//! when an order starts and refunded unless the order issued a production certificate. A
//! renewal for the same names as the certificate it replaces takes no domain slot.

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

/// Whether `name`'s suffix is in the Public Suffix List. A public CA issues only for such
/// names; `.internal`, `.lan`, `.local` and the like are not in it.
pub fn public_suffix_known(name: &str) -> bool {
    let name = name.strip_prefix("*.").unwrap_or(name).to_ascii_lowercase();
    psl::suffix(name.as_bytes()).is_some_and(|s| s.is_known())
}

/// Which limit refused an order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Refusal {
    Concurrent,
    Hourly,
    /// The registered domain that is at its weekly cap.
    Domain(String),
}

/// What kind of order asks to start.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OrderKind {
    /// The certificate's last round failed: limited to half the hourly cap.
    pub retry: bool,
    /// A renewal for exactly the names of the certificate it replaces: no domain slot is
    /// checked or taken.
    pub renewal: bool,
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
    retry: bool,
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
    /// The retry orders among `spent`.
    retries: VecDeque<OffsetDateTime>,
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
            retries: VecDeque::new(),
            domains: HashMap::new(),
        }
    }

    fn prune(&mut self, now: OffsetDateTime) {
        while self.spent.front().is_some_and(|t| *t <= now - HOUR) {
            self.spent.pop_front();
        }
        while self.retries.front().is_some_and(|t| *t <= now - HOUR) {
            self.retries.pop_front();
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

    /// The most retry orders in any hour: half the hourly cap, at least one.
    fn retry_cap(&self) -> usize {
        (self.per_hour / 2).max(1)
    }

    /// Start a new order for `names` at `now` if every limit allows it; on success it counts
    /// against all three until `finish` (the in-flight count), `refund` (its domain slots)
    /// or until it ages out.
    pub fn try_start(
        &mut self,
        names: &[String],
        now: OffsetDateTime,
    ) -> Result<Reservation, Refusal> {
        self.try_start_as(names, now, OrderKind::default())
    }

    /// `try_start` for an order of the given kind.
    pub fn try_start_as(
        &mut self,
        names: &[String],
        now: OffsetDateTime,
        kind: OrderKind,
    ) -> Result<Reservation, Refusal> {
        self.prune(now);
        if self.running >= self.concurrent {
            return Err(Refusal::Concurrent);
        }
        if self.spent.len() >= self.per_hour
            || (kind.retry && self.retries.len() >= self.retry_cap())
        {
            return Err(Refusal::Hourly);
        }
        let domains = if kind.renewal {
            Vec::new()
        } else {
            Limits::domains_of(names)
        };
        for d in &domains {
            if self.domains.get(d).map_or(0, VecDeque::len) >= self.per_domain {
                return Err(Refusal::Domain(d.clone()));
            }
        }
        self.running += 1;
        self.spent.push_back(now);
        if kind.retry {
            self.retries.push_back(now);
        }
        for d in &domains {
            self.domains.entry(d.clone()).or_default().push_back(now);
        }
        Ok(Reservation {
            at: now,
            domains,
            retry: kind.retry,
        })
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

    /// Undo an order that never reached the CA: give back its hourly token (and its retry
    /// share) as well as its domain slots. Call `finish` for it as usual.
    pub fn cancel(&mut self, r: Reservation) {
        if let Some(i) = self.spent.iter().position(|t| *t == r.at) {
            self.spent.remove(i);
        }
        if r.retry
            && let Some(i) = self.retries.iter().position(|t| *t == r.at)
        {
            self.retries.remove(i);
        }
        self.refund(r);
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

    /// Count retry orders placed at `times` (restored at start, also given to
    /// `record_orders`) against the retry share.
    pub fn record_retries(&mut self, times: &[OffsetDateTime]) {
        let mut all: Vec<OffsetDateTime> = self
            .retries
            .iter()
            .copied()
            .chain(times.iter().copied())
            .collect();
        all.sort();
        self.retries = all.into();
    }

    /// The retry order times still inside the last hour.
    pub fn retry_orders(&mut self, now: OffsetDateTime) -> Vec<OffsetDateTime> {
        self.prune(now);
        self.retries.iter().copied().collect()
    }

    /// The order times still inside the last hour.
    pub fn orders(&mut self, now: OffsetDateTime) -> Vec<OffsetDateTime> {
        self.prune(now);
        self.spent.iter().copied().collect()
    }

    /// How many more orders could start at `now` by the hourly cap and the order slots
    /// (the retry share and the per-domain cap aside).
    pub fn room(&mut self, now: OffsetDateTime) -> usize {
        self.prune(now);
        self.concurrent
            .saturating_sub(self.running)
            .min(self.per_hour.saturating_sub(self.spent.len()))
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

    /// Regression caught: names a public CA refuses (a suffix outside the list) pass.
    #[test]
    fn public_suffix_known_rejects_private_suffixes() {
        for n in ["www.example.com", "a.example.co.uk", "*.example.org"] {
            assert!(public_suffix_known(n), "{n}");
        }
        for n in [
            "db.internal",
            "nas.lan",
            "printer.local",
            "app.test",
            "x.invalid",
        ] {
            assert!(!public_suffix_known(n), "{n}");
        }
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

    /// Regression caught: retries spend the whole hourly cap (new names wait behind failing
    /// ones), or a same-names renewal is refused by (or spends) its domain's weekly cap.
    #[test]
    fn retry_share_and_renewal_exemption() {
        let t = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let retry = OrderKind {
            retry: true,
            renewal: false,
        };
        let mut l = Limits::new(4, 10, 1);
        assert!(l.try_start_as(&v(&["a.test"]), t, retry).is_ok());
        assert!(l.try_start_as(&v(&["b.test"]), t, retry).is_ok());
        assert_eq!(
            l.try_start_as(&v(&["c.test"]), t, retry),
            Err(Refusal::Hourly)
        );
        assert!(l.try_start(&v(&["c.test"]), t).is_ok());
        let renewal = OrderKind {
            retry: false,
            renewal: true,
        };
        // c.test holds its domain's one slot; a renewal of it passes and takes none.
        assert!(l.try_start_as(&v(&["c.test"]), t, renewal).is_ok());
        assert_eq!(
            l.try_start(&v(&["d.test"]), t),
            Err(Refusal::Hourly),
            "the hourly cap still applies"
        );
        let mut w = Limits::new(100, 10, 1);
        assert!(w.try_start(&v(&["a.example.com"]), t).is_ok());
        assert!(
            w.try_start_as(&v(&["b.example.com"]), t, renewal).is_ok(),
            "a renewal is not refused by the domain cap"
        );
        assert_eq!(
            w.try_start(&v(&["c.example.com"]), t),
            Err(Refusal::Domain("example.com".into()))
        );
        // One retry an hour even when the cap is one.
        let mut one = Limits::new(1, 10, 10);
        assert!(one.try_start_as(&v(&["a.test"]), t, retry).is_ok());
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

    /// Regression caught: an order that never reached the CA (DNS-01 with no provider for
    /// the zone) keeps its hourly token, its retry share or its domain slot.
    #[test]
    fn cancel_gives_back_every_limit() {
        let t = OffsetDateTime::from_unix_timestamp(1_800_000_000).unwrap();
        let retry = OrderKind {
            retry: true,
            renewal: false,
        };
        let mut l = Limits::new(2, 10, 1);
        let r = l.try_start_as(&v(&["a.example.com"]), t, retry).unwrap();
        l.finish();
        l.cancel(r);
        assert!(l.orders(t).is_empty());
        assert!(l.retry_orders(t).is_empty());
        assert!(l.try_start_as(&v(&["b.example.com"]), t, retry).is_ok());
        assert!(l.try_start(&v(&["a.example.net"]), t).is_ok());
    }
}
