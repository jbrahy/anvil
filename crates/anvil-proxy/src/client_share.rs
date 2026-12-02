//! Per-client request slots for an upstream: one client address may hold only so many
//! requests of an upstream at a time, so it cannot take every connection.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex};

/// The address a client's share is kept for: canonical form, and an IPv6 host has a
/// whole /64. The one implementation of this rule.
pub fn client_share(ip: IpAddr) -> IpAddr {
    match ip.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).into()
        }
        v4 => v4,
    }
}

type Counts = Mutex<HashMap<IpAddr, usize>>;

/// The requests each client holds of one upstream. Cloning shares the counts (a reload
/// carries them over); the share limit is passed to `take`, so a reload's value applies
/// at once.
#[derive(Clone, Default)]
pub(crate) struct ClientCounts(Arc<Counts>);

impl ClientCounts {
    /// A slot for `client`, or `None` when it already holds `share` of them.
    pub(crate) fn take(&self, client: IpAddr, share: usize) -> Option<ClientSlot> {
        let key = client_share(client);
        let mut map = self.0.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(key).or_insert(0);
        if *n >= share {
            // Do not leave an entry behind for a client holding nothing.
            if *n == 0 {
                map.remove(&key);
            }
            return None;
        }
        *n += 1;
        Some(ClientSlot {
            counts: self.0.clone(),
            key,
        })
    }

    #[cfg(test)]
    pub(crate) fn entries(&self) -> usize {
        self.0.lock().unwrap_or_else(|p| p.into_inner()).len()
    }
}

/// One request's slot of a client's share. Gives it back on drop.
pub struct ClientSlot {
    counts: Arc<Counts>,
    key: IpAddr,
}

// A slot is held across awaits and moved into response bodies and tunnels.
const _: () = {
    const fn assert<T: Send + Sync + 'static>() {}
    assert::<ClientSlot>();
};

impl std::fmt::Debug for ClientSlot {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClientSlot")
            .field("key", &self.key)
            .finish()
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        let mut map = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = map.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                map.remove(&self.key);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn share_is_enforced_per_client() {
        let c = ClientCounts::default();
        let a = ip("192.0.2.1");
        let _s1 = c.take(a, 2).unwrap();
        let _s2 = c.take(a, 2).unwrap();
        assert!(c.take(a, 2).is_none());
        assert!(c.take(ip("192.0.2.2"), 2).is_some());
    }

    #[test]
    fn share_is_per_upstream() {
        let (x, y) = (ClientCounts::default(), ClientCounts::default());
        let a = ip("192.0.2.1");
        let _s = x.take(a, 1).unwrap();
        assert!(x.take(a, 1).is_none());
        assert!(y.take(a, 1).is_some());
    }

    #[test]
    fn a_dropped_slot_can_be_taken_again() {
        let c = ClientCounts::default();
        let a = ip("192.0.2.1");
        let s = c.take(a, 1).unwrap();
        assert!(c.take(a, 1).is_none());
        drop(s);
        assert!(c.take(a, 1).is_some());
    }

    #[test]
    fn the_entry_goes_at_zero() {
        let c = ClientCounts::default();
        let s1 = c.take(ip("192.0.2.1"), 2).unwrap();
        let s2 = c.take(ip("192.0.2.1"), 2).unwrap();
        let s3 = c.take(ip("192.0.2.2"), 2).unwrap();
        assert_eq!(c.entries(), 2);
        drop(s1);
        assert_eq!(c.entries(), 2);
        drop(s2);
        assert_eq!(c.entries(), 1);
        drop(s3);
        assert_eq!(c.entries(), 0);
        // A refusal leaves nothing behind either (a share of 0 refuses everyone).
        assert!(c.take(ip("192.0.2.3"), 0).is_none());
        assert_eq!(c.entries(), 0);
    }

    #[test]
    fn an_ipv6_host_shares_its_64() {
        let c = ClientCounts::default();
        let _s = c.take(ip("2001:db8:0:1::1"), 1).unwrap();
        assert!(c.take(ip("2001:db8:0:1:ffff::2"), 1).is_none());
        assert!(c.take(ip("2001:db8:0:2::1"), 1).is_some());
    }

    #[test]
    fn a_mapped_ipv4_is_the_ipv4() {
        let c = ClientCounts::default();
        let _s = c.take(ip("::ffff:192.0.2.1"), 1).unwrap();
        assert!(c.take(ip("192.0.2.1"), 1).is_none());
    }

    #[test]
    fn threads_never_exceed_the_share() {
        const SHARE: usize = 4;
        let c = ClientCounts::default();
        let held = Arc::new(AtomicUsize::new(0));
        let high = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..16)
            .map(|_| {
                let (c, held, high) = (c.clone(), held.clone(), high.clone());
                std::thread::spawn(move || {
                    for _ in 0..2000 {
                        if let Some(slot) = c.take(ip("192.0.2.1"), SHARE) {
                            let now = held.fetch_add(1, Ordering::SeqCst) + 1;
                            high.fetch_max(now, Ordering::SeqCst);
                            std::thread::yield_now();
                            held.fetch_sub(1, Ordering::SeqCst);
                            drop(slot);
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        assert!(high.load(Ordering::SeqCst) <= SHARE);
        assert!(high.load(Ordering::SeqCst) >= 1);
        assert_eq!(c.entries(), 0);
    }
}
