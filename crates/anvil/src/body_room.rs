//! How much handler response data HTTP/2 connections may hold. A handler's answer is whole
//! in memory until the client takes it, and one connection carries many streams, so room
//! for the handler's largest answer is reserved before it runs and cut down to the answer's
//! size after. A connection over its share waits for its own streams. When the process
//! total is short, the connection holding the most without taking any is closed.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard, Weak};
use std::time::Duration;
use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};
use tokio::time::Instant;

/// Handler response bytes one connection may hold.
const PER_CONNECTION: usize = 16 << 20;
/// Handler response bytes all HTTP/2 connections together may hold.
const TOTAL: usize = 256 << 20;
/// A connection that took less than [`TAKING`] bytes in this time may be closed for room.
const STALE: Duration = Duration::from_secs(1);
const TAKING: usize = 16 << 10;
/// How often a stream waiting for the process total asks for another to be closed.
const RETRY: Duration = Duration::from_millis(100);

/// The process-wide room.
pub(crate) struct Room {
    total: Arc<Semaphore>,
    conns: Mutex<Vec<Weak<ConnRoom>>>,
}

impl Default for Room {
    fn default() -> Self {
        Room {
            total: Arc::new(Semaphore::new(TOTAL)),
            conns: Mutex::default(),
        }
    }
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

impl Room {
    /// A new connection's share.
    pub fn connection(&self) -> Arc<ConnRoom> {
        let conn = Arc::new(ConnRoom {
            own: Arc::new(Semaphore::new(PER_CONNECTION)),
            held: AtomicUsize::new(0),
            taking: Mutex::new((Instant::now(), 0)),
            evicted: Notify::new(),
        });
        let mut conns = lock(&self.conns);
        // Amortized: the dead are swept when the list would grow.
        if conns.len() == conns.capacity() {
            conns.retain(|c| c.strong_count() > 0);
        }
        conns.push(Arc::downgrade(&conn));
        conn
    }

    /// Room for an answer of up to `len` bytes on `conn`. Waits for that connection's own
    /// answers to be taken; `None` once the process total has been short for `limit`.
    pub async fn reserve(&self, conn: &Arc<ConnRoom>, len: usize, limit: Duration) -> Option<Held> {
        let n = u32::try_from(len.min(PER_CONNECTION)).expect("a share fits");
        let own = conn.own.clone().acquire_many_owned(n).await.ok()?;
        let wait = self.total.clone().acquire_many_owned(n);
        tokio::pin!(wait);
        let until = Instant::now() + limit;
        let total = loop {
            tokio::select! {
                biased;
                got = &mut wait => break got.ok()?,
                () = tokio::time::sleep_until(until) => return None,
                () = tokio::time::sleep(RETRY) => self.evict(),
            }
        };
        if conn.held.fetch_add(len, Ordering::SeqCst) == 0 {
            *lock(&conn.taking) = (Instant::now(), 0);
        }
        Some(Held {
            own,
            total,
            conn: conn.clone(),
            len,
        })
    }

    /// Closes the connection that holds the most, of those taking nothing.
    fn evict(&self) {
        let conns: Vec<_> = lock(&self.conns).iter().filter_map(Weak::upgrade).collect();
        let stale = conns
            .iter()
            .filter(|c| c.held() > 0 && lock(&c.taking).0.elapsed() >= STALE);
        if let Some(most) = stale.max_by_key(|c| c.held()) {
            most.evicted.notify_one();
        }
    }
}

/// One connection's share.
pub(crate) struct ConnRoom {
    own: Arc<Semaphore>,
    held: AtomicUsize,
    /// When the client last took [`TAKING`] bytes, or began to hold any, and what it took
    /// since.
    taking: Mutex<(Instant, usize)>,
    evicted: Notify,
}

impl ConnRoom {
    fn held(&self) -> usize {
        self.held.load(Ordering::SeqCst)
    }

    /// The client took `n` bytes of response data.
    pub fn took(&self, n: usize) {
        let mut t = lock(&self.taking);
        t.1 += n;
        if t.1 >= TAKING {
            *t = (Instant::now(), 0);
        }
    }

    /// Returns once the connection is to be closed for the room it holds.
    pub async fn evicted(&self) {
        self.evicted.notified().await;
    }
}

/// Reserved room, given back when dropped.
pub(crate) struct Held {
    own: OwnedSemaphorePermit,
    total: OwnedSemaphorePermit,
    conn: Arc<ConnRoom>,
    len: usize,
}

impl Held {
    /// Gives back what an answer of `len` bytes does not need.
    pub fn shrink(&mut self, len: usize) {
        let extra = self.len.saturating_sub(len);
        drop(self.own.split(extra));
        drop(self.total.split(extra));
        self.conn.held.fetch_sub(extra, Ordering::SeqCst);
        self.len -= extra;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.conn.held.fetch_sub(self.len, Ordering::SeqCst);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(250);
    const MIB: usize = 1 << 20;

    async fn fill(room: &Room) -> (Vec<Arc<ConnRoom>>, Vec<Held>) {
        let conns: Vec<_> = (0..TOTAL / PER_CONNECTION)
            .map(|_| room.connection())
            .collect();
        let mut held = Vec::new();
        for c in &conns {
            for _ in 0..PER_CONNECTION / MIB {
                held.push(room.reserve(c, MIB, SOON).await.expect("within both"));
            }
        }
        (conns, held)
    }

    /// Regression caught: connections together hold more than the process total, a refused
    /// answer keeps its connection's share, or a connection that takes data is closed.
    #[tokio::test]
    async fn total_is_shared_and_refuses_when_full() {
        let room = Room::default();
        let (conns, mut held) = fill(&room).await;
        let late = room.connection();
        assert!(room.reserve(&late, MIB, SOON).await.is_none());
        assert_eq!(late.own.available_permits(), PER_CONNECTION);
        assert_eq!(late.held(), 0);
        for c in &conns {
            assert!(
                tokio::time::timeout(Duration::ZERO, c.evicted())
                    .await
                    .is_err()
            );
        }
        held.pop();
        assert!(room.reserve(&late, MIB, SOON).await.is_some());
    }

    /// Regression caught: under pressure nothing is closed, or one that takes data is, or a
    /// trickle counts as taking.
    #[tokio::test]
    async fn the_stale_connection_holding_most_is_closed() {
        let room = Room::default();
        let (conns, mut held) = fill(&room).await;
        held[0].shrink(MIB / 2);
        let late = room.connection();
        // Fills the half given back, so the total is short again.
        let _rest = room.reserve(&late, MIB / 2, SOON).await.unwrap();
        tokio::time::sleep(STALE).await;
        conns[2].took(TAKING - 1);
        for c in conns
            .iter()
            .filter(|c| !Arc::ptr_eq(c, &conns[0]) && !Arc::ptr_eq(c, &conns[2]))
        {
            c.took(TAKING);
        }
        late.took(TAKING);
        assert!(room.reserve(&late, MIB, SOON).await.is_none());
        assert!(
            tokio::time::timeout(Duration::ZERO, conns[2].evicted())
                .await
                .is_ok()
        );
        for c in conns.iter().filter(|c| !Arc::ptr_eq(c, &conns[2])) {
            assert!(
                tokio::time::timeout(Duration::ZERO, c.evicted())
                    .await
                    .is_err()
            );
        }
    }

    /// Regression caught: a small answer keeps room for the largest one, an empty one keeps
    /// any, or a connection's count drifts.
    #[tokio::test]
    async fn shrink_gives_back_the_rest() {
        let room = Room::default();
        let conn = room.connection();
        let mut held = room.reserve(&conn, MIB, SOON).await.unwrap();
        held.shrink(10);
        assert_eq!(conn.own.available_permits(), PER_CONNECTION - 10);
        assert_eq!(room.total.available_permits(), TOTAL - 10);
        assert_eq!(conn.held(), 10);
        drop(held);
        assert_eq!(room.total.available_permits(), TOTAL);
        assert_eq!(conn.held(), 0);
    }
}
