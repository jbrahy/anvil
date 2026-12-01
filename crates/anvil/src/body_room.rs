//! How much handler response data HTTP/2 connections may hold. A handler's answer is whole
//! in memory until the client takes it, and one connection carries many streams, so room
//! for the largest answer is reserved before the handler runs and cut down to the answer's
//! size after. A connection over its share waits for its own streams; past the process
//! total a stream waits up to a limit and is then refused.

use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

/// Handler response bytes one connection may hold.
const PER_CONNECTION: usize = 16 << 20;
/// Handler response bytes all HTTP/2 connections together may hold.
const TOTAL: usize = 256 << 20;
/// Reserved per answer until its size is known.
const LARGEST: usize = anvil_handlers::MAX_RESPONSE_BODY;

/// The process-wide room.
pub(crate) struct Room(Arc<Semaphore>);

impl Default for Room {
    fn default() -> Self {
        Room(Arc::new(Semaphore::new(TOTAL)))
    }
}

impl Room {
    /// A new connection's share.
    pub fn connection(&self) -> ConnRoom {
        ConnRoom {
            own: Arc::new(Semaphore::new(PER_CONNECTION)),
            total: self.0.clone(),
        }
    }
}

pub(crate) struct ConnRoom {
    own: Arc<Semaphore>,
    total: Arc<Semaphore>,
}

impl ConnRoom {
    /// Room for one answer. Waits for this connection's own answers to be taken (or cut by
    /// the write watchdog); `None` once the process total has been short for `limit`.
    pub async fn reserve(&self, limit: Duration) -> Option<Held> {
        let n = u32::try_from(LARGEST).expect("1 MiB fits");
        let own = self.own.clone().acquire_many_owned(n).await.ok()?;
        let total = tokio::time::timeout(limit, self.total.clone().acquire_many_owned(n))
            .await
            .ok()?
            .ok()?;
        Some(Held { own, total })
    }
}

/// Reserved room, given back when dropped.
pub(crate) struct Held {
    own: OwnedSemaphorePermit,
    total: OwnedSemaphorePermit,
}

impl Held {
    /// Gives back what an answer of `len` bytes does not need.
    pub fn shrink(&mut self, len: usize) {
        drop(self.own.split(self.own.num_permits().saturating_sub(len)));
        drop(
            self.total
                .split(self.total.num_permits().saturating_sub(len)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SOON: Duration = Duration::from_millis(50);

    /// Regression caught: connections together hold more than the process total, or a
    /// refused answer keeps its connection's share.
    #[tokio::test]
    async fn total_is_shared_and_refuses_when_full() {
        let room = Room::default();
        let conns: Vec<_> = (0..TOTAL / PER_CONNECTION)
            .map(|_| room.connection())
            .collect();
        let mut held = Vec::new();
        for c in &conns {
            for _ in 0..PER_CONNECTION / LARGEST {
                held.push(c.reserve(SOON).await.expect("within both limits"));
            }
        }
        let late = room.connection();
        assert!(late.reserve(SOON).await.is_none());
        assert_eq!(late.own.available_permits(), PER_CONNECTION);
        held.pop();
        assert!(late.reserve(SOON).await.is_some());
    }

    /// Regression caught: a small answer keeps room for the largest one, or an empty one
    /// keeps any.
    #[tokio::test]
    async fn shrink_gives_back_the_rest() {
        let room = Room::default();
        let conn = room.connection();
        let mut held = conn.reserve(SOON).await.unwrap();
        held.shrink(10);
        assert_eq!(conn.own.available_permits(), PER_CONNECTION - 10);
        assert_eq!(room.0.available_permits(), TOTAL - 10);
        held.shrink(0);
        assert_eq!(room.0.available_permits(), TOTAL);
    }
}
