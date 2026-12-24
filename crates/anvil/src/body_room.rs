//! How much handler response data HTTP/2 clients may hold. A handler's answer is whole in
//! memory until the client takes it, and one connection carries many streams, so room for
//! the handler's largest answer is reserved before it runs and cut down to the answer's
//! size after. A connection over its share waits for its own streams. A client address over
//! its share, or any client once the total is gone, waits up to a limit and is refused.
//! A refusal page, which is whole in memory before it asks, takes room without waiting.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::{Arc, Mutex, Weak};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Handler response bytes one connection may hold, or its client's share if that is less.
const PER_CONNECTION: usize = 16 << 20;

/// The process-wide room.
pub(crate) struct Room {
    total: Arc<Semaphore>,
    /// Handler response bytes all connections of one client address may hold.
    per_client: usize,
    /// The shares of the clients that hold or wait for room.
    clients: Mutex<HashMap<IpAddr, Weak<Semaphore>>>,
}

impl Room {
    /// A room of `total` handler response bytes for all HTTP/2 connections together, of
    /// which one client address may hold `per_client`.
    pub fn new(total: usize, per_client: usize) -> Self {
        Room {
            total: Arc::new(Semaphore::new(total)),
            per_client,
            clients: Mutex::default(),
        }
    }

    /// A new connection's share of the room, for the client at `peer`.
    pub fn conn_room(&self, peer: IpAddr) -> ConnRoom {
        ConnRoom::new(peer, self.per_client.min(PER_CONNECTION))
    }
}

impl Room {
    fn client(&self, client: IpAddr) -> Arc<Semaphore> {
        let client = anvil_proxy::client_share(client);
        let mut clients = self.clients.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(live) = clients.get(&client).and_then(Weak::upgrade) {
            return live;
        }
        // Amortized: the gone are swept when the map would grow.
        if clients.len() == clients.capacity() {
            clients.retain(|_, c| c.strong_count() > 0);
        }
        let new = Arc::new(Semaphore::new(self.per_client));
        clients.insert(client, Arc::downgrade(&new));
        new
    }

    /// Room on `conn` for an answer of up to `len` bytes (at most `MAX_RESPONSE_BODY`) to
    /// `client`, the request's resolved client IP. A client connected directly waits for its
    /// connection's answers to be taken; `None` once the client's share or the total has been short for `limit`. An
    /// answer without a body needs no room and never waits. Narrowest first, so a client
    /// waiting for its own share holds none of what others wait for.
    pub async fn reserve(
        &self,
        conn: &ConnRoom,
        client: IpAddr,
        len: usize,
        limit: Duration,
    ) -> Option<Held> {
        let len = len.min(anvil_handlers::MAX_RESPONSE_BODY);
        if len == 0 {
            return Some(Held {
                permits: None,
                _client: None,
            });
        }
        let n = u32::try_from(len).expect("1 MiB fits");
        // A proxy's connection carries many clients: one must not keep the others waiting.
        let own = if anvil_proxy::client_share(conn.peer) == anvil_proxy::client_share(client) {
            Some(conn.own.clone().acquire_many_owned(n).await.ok()?)
        } else {
            None
        };
        let client = self.client(client);
        let rest = async {
            let mine = client.clone().acquire_many_owned(n).await.ok()?;
            let total = self.total.clone().acquire_many_owned(n).await.ok()?;
            Some([own, Some(mine), Some(total)])
        };
        let permits = tokio::time::timeout(limit, rest).await.ok()??;
        Some(Held {
            permits: Some(permits),
            _client: Some(client),
        })
    }

    /// Like `reserve`, without waiting: `None` at once when the connection's share, the
    /// client's share or the total is short. Whatever it took before the short one is
    /// given back. For an answer that is already whole in memory: waiting for room would
    /// hold it uncounted.
    pub fn try_reserve(&self, conn: &ConnRoom, client: IpAddr, len: usize) -> Option<Held> {
        let len = len.min(anvil_handlers::MAX_RESPONSE_BODY);
        if len == 0 {
            return Some(Held {
                permits: None,
                _client: None,
            });
        }
        let n = u32::try_from(len).expect("1 MiB fits");
        // As `reserve`: a proxy's connection carries many clients.
        let own = if anvil_proxy::client_share(conn.peer) == anvil_proxy::client_share(client) {
            Some(conn.own.clone().try_acquire_many_owned(n).ok()?)
        } else {
            None
        };
        let client = self.client(client);
        // A `?` below drops the permits taken above it, which gives them back.
        let mine = client.clone().try_acquire_many_owned(n).ok()?;
        let total = self.total.clone().try_acquire_many_owned(n).ok()?;
        Some(Held {
            permits: Some([own, Some(mine), Some(total)]),
            _client: Some(client),
        })
    }
}

/// One connection's share, for the client at its other end.
pub(crate) struct ConnRoom {
    peer: IpAddr,
    own: Arc<Semaphore>,
}

impl ConnRoom {
    pub fn new(peer: IpAddr, share: usize) -> Self {
        ConnRoom {
            peer,
            own: Arc::new(Semaphore::new(share)),
        }
    }
}

/// Reserved room, given back when dropped.
pub(crate) struct Held {
    /// `None` for an answer without a body.
    permits: Option<[Option<OwnedSemaphorePermit>; 3]>,
    /// Keeps the client's share known while any of it is held.
    _client: Option<Arc<Semaphore>>,
}

impl Held {
    /// Gives back what an answer of `len` bytes does not need.
    pub fn shrink(&mut self, len: usize) {
        for p in self.permits.iter_mut().flatten().flatten() {
            drop(p.split(p.num_permits().saturating_sub(len)));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(50);
    const MIB: usize = 1 << 20;
    /// The defaults of `[global.limits]`.
    const PER_CLIENT: usize = 32 << 20;
    const TOTAL: usize = 256 << 20;

    fn default_room() -> Room {
        Room::new(TOTAL, PER_CLIENT)
    }

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    /// Takes all the room `client` may have.
    async fn fill(room: &Room, client: IpAddr) -> Vec<Held> {
        let mut held = Vec::new();
        for _ in 0..PER_CLIENT / PER_CONNECTION {
            let conn = ConnRoom::new(client, PER_CONNECTION);
            for _ in 0..PER_CONNECTION / MIB {
                held.push(
                    room.reserve(&conn, client, MIB, SOON)
                        .await
                        .expect("its share"),
                );
            }
        }
        held
    }

    /// Regression caught: one client takes the room of others, by opening connections or by
    /// using more of its /64; a refusal keeps the connection's share; or a connection many
    /// clients share is refused for one of them.
    #[tokio::test]
    async fn a_client_exhausts_only_its_own_share() {
        for (client, same, other) in [
            ("192.0.2.1", "::ffff:192.0.2.1", "192.0.2.2"),
            ("2001:db8::1", "2001:db8::ffff:1", "2001:db8:0:1::1"),
        ] {
            let room = default_room();
            let held = fill(&room, ip(client)).await;
            let conn = ConnRoom::new(ip(same), PER_CONNECTION);
            assert!(
                room.reserve(&conn, ip(same), 1, SOON).await.is_none(),
                "{same}"
            );
            assert_eq!(conn.own.available_permits(), PER_CONNECTION);
            assert!(
                room.reserve(&conn, ip(other), MIB, SOON).await.is_some(),
                "{other}"
            );
            drop(held);
            assert!(room.reserve(&conn, ip(same), 1, SOON).await.is_some());
        }
    }

    /// Regression caught: clients together hold more than the process total, or an answer
    /// without a body waits for room it does not need.
    #[tokio::test]
    async fn total_is_shared() {
        let room = default_room();
        let mut held = Vec::new();
        for i in 0..TOTAL / PER_CLIENT {
            held.extend(fill(&room, ip(&format!("192.0.2.{i}"))).await);
        }
        let conn = ConnRoom::new(ip("198.51.100.1"), PER_CONNECTION);
        assert!(
            room.reserve(&conn, ip("198.51.100.1"), 1, SOON)
                .await
                .is_none()
        );
        assert!(
            room.reserve(&conn, ip("192.0.2.1"), 0, SOON)
                .await
                .is_some()
        );
        held.pop();
        assert!(
            room.reserve(&conn, ip("198.51.100.1"), MIB, SOON)
                .await
                .is_some()
        );
    }

    /// Regression caught: the configured sizes are not the ones enforced: a client over its
    /// share, or all clients over the total, are let in, or the connection share exceeds
    /// the client's.
    #[tokio::test]
    async fn sizes_are_configurable() {
        let room = Room::new(4 * MIB, 2 * MIB);
        let a = ip("192.0.2.1");
        let conn = ConnRoom::new(a, 2 * MIB);
        let _one = room.reserve(&conn, a, MIB, SOON).await.unwrap();
        let _two = room.reserve(&conn, a, MIB, SOON).await.unwrap();
        // Another connection of the same client: its own share is free, the client's is not.
        let again = room.conn_room(a);
        assert!(room.reserve(&again, a, MIB, SOON).await.is_none());
        let b = ip("192.0.2.2");
        let conn_b = ConnRoom::new(b, 2 * MIB);
        let _three = room.reserve(&conn_b, b, MIB, SOON).await.unwrap();
        let _four = room.reserve(&conn_b, b, MIB, SOON).await.unwrap();
        let c = ip("192.0.2.3");
        let conn_c = ConnRoom::new(c, 2 * MIB);
        assert!(room.reserve(&conn_c, c, MIB, SOON).await.is_none());
        // A connection never holds more than its client may, nor more than 16 MiB.
        assert_eq!(room.conn_room(a).own.available_permits(), 2 * MIB);
        assert_eq!(
            default_room().conn_room(a).own.available_permits(),
            PER_CONNECTION
        );
        let big = Room::new(512 * MIB, 64 * MIB);
        assert_eq!(big.conn_room(a).own.available_permits(), PER_CONNECTION);
    }

    /// Regression caught: a small answer keeps room for the largest one, an empty one keeps
    /// any, or a handler declaring too much breaks the count.
    #[tokio::test]
    async fn shrink_gives_back_the_rest() {
        let room = default_room();
        let client = ip("192.0.2.1");
        let conn = ConnRoom::new(client, PER_CONNECTION);
        let mut held = room.reserve(&conn, client, usize::MAX, SOON).await.unwrap();
        held.shrink(10);
        assert_eq!(conn.own.available_permits(), PER_CONNECTION - 10);
        assert_eq!(room.client(client).available_permits(), PER_CLIENT - 10);
        assert_eq!(room.total.available_permits(), TOTAL - 10);
        held.shrink(0);
        assert_eq!(room.total.available_permits(), TOTAL);
    }

    /// The largest refusal page `try_reserve` is asked for.
    const PAGE: usize = 65536;

    /// Regression caught: more is handed out without waiting than the room has, or room
    /// given back is not handed out again. No runtime: a call that waited would panic.
    #[test]
    fn try_reserve_at_the_limit() {
        let room = Room::new(2 * PAGE, 2 * PAGE);
        let client = ip("192.0.2.1");
        let conn = room.conn_room(client);
        let one = room.try_reserve(&conn, client, PAGE).expect("the first");
        let _two = room.try_reserve(&conn, client, PAGE).expect("the second");
        assert_eq!(room.total.available_permits(), 0);
        assert!(room.try_reserve(&conn, client, PAGE).is_none());
        assert!(room.try_reserve(&conn, client, 1).is_none());
        drop(one);
        assert!(room.try_reserve(&conn, client, PAGE).is_some());
    }

    /// [S] Regression caught: a refused reservation keeps what it took before the step
    /// that was short, so every refusal shrinks the connection's or the client's share
    /// until nothing is left of it.
    #[test]
    fn try_reserve_gives_back_what_it_took_when_a_later_step_is_short() {
        // Short on the total: the connection's and the client's share come back.
        let room = Room::new(PAGE, 2 * PAGE);
        let client = ip("192.0.2.1");
        let conn = room.conn_room(client);
        let _held = room.try_reserve(&conn, client, PAGE).expect("the first");
        for _ in 0..3 {
            assert!(room.try_reserve(&conn, client, PAGE).is_none());
            assert_eq!(conn.own.available_permits(), 2 * PAGE - PAGE);
            assert_eq!(room.client(client).available_permits(), 2 * PAGE - PAGE);
            assert_eq!(room.total.available_permits(), 0);
        }
        // Short on the client's share: the second connection's own share comes back.
        let room = Room::new(MIB, PAGE);
        let first = room.conn_room(client);
        let second = room.conn_room(client);
        let _held = room.try_reserve(&first, client, PAGE).expect("the first");
        for _ in 0..3 {
            assert!(room.try_reserve(&second, client, PAGE).is_none());
            assert_eq!(second.own.available_permits(), PAGE);
            assert_eq!(room.client(client).available_permits(), 0);
            assert_eq!(room.total.available_permits(), MIB - PAGE);
        }
    }

    /// Regression caught: a page that asks without waiting takes room a waiting answer is
    /// queued for, so a client can keep a handler's answer waiting for as long as it sends
    /// refused requests; or room a waiter that gave up had gathered never comes back.
    #[tokio::test]
    async fn try_reserve_never_overtakes_a_waiter_on_the_total() {
        let room = Room::new(PAGE, MIB);
        let (a, b, c) = (ip("192.0.2.1"), ip("192.0.2.2"), ip("192.0.2.3"));
        let (conn_a, conn_b, conn_c) = (room.conn_room(a), room.conn_room(b), room.conn_room(c));
        let half = PAGE / 2;
        let one = room.try_reserve(&conn_a, a, half).expect("the first half");
        let _two = room.try_reserve(&conn_a, a, half).expect("the second");
        // `b` waits for a whole page: it has its own shares and is queued on the total.
        let mut waiter = Box::pin(room.reserve(&conn_b, b, PAGE, Duration::from_secs(60)));
        let queued = std::future::poll_fn(|cx| {
            std::task::Poll::Ready(std::future::Future::poll(waiter.as_mut(), cx).is_pending())
        })
        .await;
        assert!(queued, "the waiter got room that is not there");
        // Half the total is given back: it goes to the waiter, which still lacks a half.
        drop(one);
        assert_eq!(room.total.available_permits(), 0);
        assert!(room.try_reserve(&conn_c, c, 1).is_none());
        assert!(room.try_reserve(&conn_c, c, half).is_none());
        assert_eq!(conn_c.own.available_permits(), MIB);
        // The waiter goes away: what it had gathered is there for the next page.
        drop(waiter);
        assert_eq!(room.total.available_permits(), half);
        assert!(room.try_reserve(&conn_c, c, half).is_some());
    }

    /// Regression caught: an answer without a body is refused when the room is full.
    #[test]
    fn try_reserve_of_nothing_needs_no_room() {
        let room = Room::new(PAGE, PAGE);
        let client = ip("192.0.2.1");
        let conn = room.conn_room(client);
        let _held = room.try_reserve(&conn, client, PAGE).expect("all of it");
        assert!(room.try_reserve(&conn, client, 1).is_none());
        assert!(room.try_reserve(&conn, client, 0).is_some());
        assert_eq!(conn.own.available_permits(), 0);
    }

    /// Regression caught: a client behind a proxy uses up the proxy connection's own
    /// share, so the proxy's other clients are refused; or its own share is not counted.
    #[test]
    fn try_reserve_skips_the_connection_share_for_another_client() {
        let room = Room::new(MIB, 2 * PAGE);
        let (proxy, client) = (ip("198.51.100.1"), ip("192.0.2.1"));
        let conn = room.conn_room(proxy);
        let _one = room.try_reserve(&conn, client, PAGE).expect("the first");
        let _two = room.try_reserve(&conn, client, PAGE).expect("the second");
        assert_eq!(conn.own.available_permits(), 2 * PAGE);
        assert_eq!(room.client(client).available_permits(), 0);
        assert_eq!(room.total.available_permits(), MIB - 2 * PAGE);
        assert!(room.try_reserve(&conn, client, PAGE).is_none());
        assert_eq!(conn.own.available_permits(), 2 * PAGE);
        // The proxy's next client is not kept out by the first.
        assert!(room.try_reserve(&conn, ip("192.0.2.2"), PAGE).is_some());
    }

    /// Regression caught: a length over the largest answer breaks the count.
    #[test]
    fn try_reserve_caps_the_length_as_reserve_does() {
        let room = default_room();
        let client = ip("192.0.2.1");
        let conn = room.conn_room(client);
        let _held = room.try_reserve(&conn, client, usize::MAX).expect("room");
        assert_eq!(
            room.total.available_permits(),
            TOTAL - anvil_handlers::MAX_RESPONSE_BODY
        );
    }

    /// Regression caught: clients that came and went stay in the map.
    #[test]
    fn gone_clients_are_forgotten() {
        let room = default_room();
        for i in 0..100_000u32 {
            room.client(IpAddr::V4(i.into()));
        }
        assert!(room.clients.lock().unwrap().len() < 100);
    }
}
