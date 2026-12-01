//! How much handler response data HTTP/2 clients may hold. A handler's answer is whole in
//! memory until the client takes it, and one connection carries many streams, so room for
//! the handler's largest answer is reserved before it runs and cut down to the answer's
//! size after. A connection over its share waits for its own streams. A client address over
//! its share, or any client once the total is gone, waits up to a limit and is refused.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Handler response bytes one connection may hold.
const PER_CONNECTION: usize = 16 << 20;
/// Handler response bytes all connections of one client address may hold.
const PER_CLIENT: usize = 32 << 20;
/// Handler response bytes all HTTP/2 connections together may hold.
const TOTAL: usize = 256 << 20;

/// The process-wide room.
pub(crate) struct Room {
    total: Arc<Semaphore>,
    /// The shares of the clients with a connection.
    clients: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}

impl Default for Room {
    fn default() -> Self {
        Room {
            total: Arc::new(Semaphore::new(TOTAL)),
            clients: Mutex::default(),
        }
    }
}

/// The address a client's share is kept for: an IPv6 host has a whole /64.
fn client(peer: IpAddr) -> IpAddr {
    match peer.to_canonical() {
        IpAddr::V6(a) => {
            let s = a.segments();
            Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0).into()
        }
        v4 => v4,
    }
}

impl Room {
    /// The room of a new connection from `peer`.
    pub fn connection(&self, peer: IpAddr) -> ConnRoom {
        let mut clients = self.clients.lock().unwrap_or_else(|p| p.into_inner());
        // Amortized: the gone are swept when the map would grow.
        if clients.len() == clients.capacity() {
            clients.retain(|_, c| c.strong_count() > 0);
        }
        let slot = clients.entry(client(peer)).or_default();
        let client = slot.upgrade().unwrap_or_else(|| {
            let new = Arc::new(Semaphore::new(PER_CLIENT));
            *slot = Arc::downgrade(&new);
            new
        });
        ConnRoom {
            own: Arc::new(Semaphore::new(PER_CONNECTION)),
            client,
            total: self.total.clone(),
        }
    }
}

/// One connection's share, its client's and the total.
pub(crate) struct ConnRoom {
    own: Arc<Semaphore>,
    client: Arc<Semaphore>,
    total: Arc<Semaphore>,
}

impl ConnRoom {
    /// Room for an answer of up to `len` bytes (at most `MAX_RESPONSE_BODY`). Waits for this
    /// connection's own answers to be taken; `None` once the client's share or the total has
    /// been short for `limit`. Narrowest first, so a client waiting for its own share holds
    /// none of what others wait for.
    pub async fn reserve(&self, len: usize, limit: Duration) -> Option<Held> {
        let len = len.min(anvil_handlers::MAX_RESPONSE_BODY);
        let n = u32::try_from(len).expect("1 MiB fits");
        let own = self.own.clone().acquire_many_owned(n).await.ok()?;
        let rest = async {
            let client = self.client.clone().acquire_many_owned(n).await.ok()?;
            let total = self.total.clone().acquire_many_owned(n).await.ok()?;
            Some([own, client, total])
        };
        let permits = tokio::time::timeout(limit, rest).await.ok()??;
        Some(Held { permits })
    }
}

/// Reserved room, given back when dropped.
pub(crate) struct Held {
    permits: [OwnedSemaphorePermit; 3],
}

impl Held {
    /// Gives back what an answer of `len` bytes does not need.
    pub fn shrink(&mut self, len: usize) {
        for p in &mut self.permits {
            drop(p.split(p.num_permits().saturating_sub(len)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(50);
    const MIB: usize = 1 << 20;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Takes all the room `peer` may have.
    async fn fill(room: &Room, peer: IpAddr) -> Vec<Held> {
        let mut held = Vec::new();
        for _ in 0..PER_CLIENT / PER_CONNECTION {
            let conn = room.connection(peer);
            for _ in 0..PER_CONNECTION / MIB {
                held.push(conn.reserve(MIB, SOON).await.expect("within its share"));
            }
        }
        held
    }

    /// Regression caught: one client takes the room of others, by opening connections or by
    /// using more of its /64; or a refusal keeps the connection's share.
    #[tokio::test]
    async fn a_client_exhausts_only_its_own_share() {
        for (peer, same, other) in [
            ("192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2"),
            ("2001:db8::1", "2001:db8::ffff:1", "2001:db8:0:1::1"),
        ] {
            let room = Room::default();
            let held = fill(&room, ip(peer)).await;
            let late = room.connection(ip(same));
            assert!(late.reserve(1, SOON).await.is_none(), "{same}");
            assert_eq!(late.own.available_permits(), PER_CONNECTION);
            let others = room.connection(ip(other));
            assert!(others.reserve(MIB, SOON).await.is_some(), "{other}");
            drop(held);
            assert!(late.reserve(1, SOON).await.is_some());
        }
    }

    /// Regression caught: clients together hold more than the process total.
    #[tokio::test]
    async fn total_is_shared() {
        let room = Room::default();
        let mut held = Vec::new();
        for i in 0..TOTAL / PER_CLIENT {
            held.extend(fill(&room, ip(&format!("192.0.2.{i}"))).await);
        }
        let late = room.connection(ip("198.51.100.1"));
        assert!(late.reserve(1, SOON).await.is_none());
        assert_eq!(late.client.available_permits(), PER_CLIENT);
        held.pop();
        assert!(late.reserve(MIB, SOON).await.is_some());
    }

    /// Regression caught: a small answer keeps room for the largest one, an empty one keeps
    /// any, or a handler declaring too much breaks the count.
    #[tokio::test]
    async fn shrink_gives_back_the_rest() {
        let room = Room::default();
        let conn = room.connection(ip("192.0.2.1"));
        let mut held = conn.reserve(usize::MAX, SOON).await.unwrap();
        held.shrink(10);
        assert_eq!(conn.own.available_permits(), PER_CONNECTION - 10);
        assert_eq!(conn.client.available_permits(), PER_CLIENT - 10);
        assert_eq!(room.total.available_permits(), TOTAL - 10);
        held.shrink(0);
        assert_eq!(room.total.available_permits(), TOTAL);
    }

    /// Regression caught: clients that came and went stay in the map.
    #[test]
    fn gone_clients_are_forgotten() {
        let room = Room::default();
        for i in 0..100_000u32 {
            room.connection(IpAddr::V4(i.into()));
        }
        assert!(room.clients.lock().unwrap().len() < 100);
    }
}
