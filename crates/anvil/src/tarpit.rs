//! The tarpit's hold: a global cap on held requests, ended by the delay, by shutdown or
//! by the client going away. Shared by HTTP/1 and HTTP/2.

use std::future::Future;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::{OwnedSemaphorePermit, Semaphore, watch};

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
    /// Requests holding a [`Guard`] (from the start of the hold until answered and logged).
    held: Arc<AtomicUsize>,
}

/// A permit kept from the start of a hold until the request has been answered and logged:
/// the caller drops it last, so shutdown waits for the answer, not just the end of the hold.
pub(crate) struct Guard {
    _permit: OwnedSemaphorePermit,
    held: Arc<AtomicUsize>,
}

impl Drop for Guard {
    fn drop(&mut self) {
        self.held.fetch_sub(1, Ordering::Relaxed);
    }
}

impl Tarpit {
    pub fn new(max: usize) -> Self {
        Tarpit {
            permits: Arc::new(Semaphore::new(max)),
            max,
            release: watch::channel(false).0,
            held: Arc::new(AtomicUsize::new(0)),
        }
    }

    /// Holds the request for `delay` unless a permit is not free (never waits for one),
    /// shutdown begins, or `gone` completes. The returned guard (none without a permit) is
    /// the permit: the caller keeps it until the answer is written and logged. It is
    /// released on every way out, including this future being dropped (an HTTP/2 stream
    /// reset).
    pub async fn hold(
        &self,
        delay: Duration,
        gone: impl Future<Output = ()>,
    ) -> (Held, Option<Guard>) {
        let Ok(permit) = self.permits.clone().try_acquire_owned() else {
            return (Held::Answer, None);
        };
        self.held.fetch_add(1, Ordering::Relaxed);
        let guard = Guard {
            _permit: permit,
            held: self.held.clone(),
        };
        let mut released = self.release.subscribe();
        let how = tokio::select! {
            () = tokio::time::sleep(delay) => Held::Answer,
            () = async { let _ = released.wait_for(|r| *r).await; } => Held::Answer,
            () = gone => Held::Gone,
        };
        (how, Some(guard))
    }

    /// Ends every hold now, and later ones do not start.
    pub fn release(&self) {
        self.release.send_replace(true);
    }

    /// Ends every hold now, then waits at most `wait` for them to finish answering and
    /// logging (all guards dropped, so all permits back).
    pub async fn release_all(&self, wait: Duration) {
        self.release();
        // `max` is at most 100,000, so it fits `u32`.
        let all = u32::try_from(self.max).unwrap_or(u32::MAX);
        let _ = tokio::time::timeout(wait, self.permits.acquire_many(all)).await;
    }

    /// Requests holding a guard now (held, or answering and logging).
    pub fn held(&self) -> usize {
        self.held.load(Ordering::Relaxed)
    }
}
