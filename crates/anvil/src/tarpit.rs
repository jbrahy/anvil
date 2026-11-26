//! The tarpit's hold: a global cap on held requests, ended by the delay, by shutdown or
//! by the client going away. Shared by HTTP/1 and HTTP/2.

use std::future::Future;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::{Semaphore, watch};

/// How a hold ended. Either way the request's outcome is logged as `tarpit`.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Held {
    /// Answer now: the delay passed, shutdown began, or no permit was free.
    Answer,
    /// The client left; nothing is written.
    Gone,
}

/// One per process (not per config snapshot): `max_tarpit` takes a restart to change, so
/// reloads keep this as it is.
pub(crate) struct Tarpit {
    permits: Arc<Semaphore>,
    max: usize,
    /// Set once when shutdown begins; every hold ends and later ones do not start.
    release: watch::Sender<bool>,
}

impl Tarpit {
    pub fn new(max: usize) -> Self {
        Tarpit {
            permits: Arc::new(Semaphore::new(max)),
            max,
            release: watch::channel(false).0,
        }
    }

    /// Holds the request for `delay` unless a permit is not free (never waits for one),
    /// shutdown begins, or `gone` completes. The permit is released on every way out,
    /// including this future being dropped (an HTTP/2 stream reset).
    pub async fn hold(&self, delay: Duration, gone: impl Future<Output = ()>) -> Held {
        let Ok(_permit) = self.permits.try_acquire() else {
            return Held::Answer;
        };
        let mut released = self.release.subscribe();
        tokio::select! {
            () = tokio::time::sleep(delay) => Held::Answer,
            () = async { let _ = released.wait_for(|r| *r).await; } => Held::Answer,
            () = gone => Held::Gone,
        }
    }

    /// Ends every hold now, then waits at most `wait` for them to finish answering (all
    /// permits back).
    pub async fn release_all(&self, wait: Duration) {
        self.release.send_replace(true);
        // `max` is at most 100,000, so it fits `u32`.
        let all = u32::try_from(self.max).unwrap_or(u32::MAX);
        let _ = tokio::time::timeout(wait, self.permits.acquire_many(all)).await;
    }

    /// Requests held now.
    pub fn held(&self) -> usize {
        self.max - self.permits.available_permits()
    }
}
