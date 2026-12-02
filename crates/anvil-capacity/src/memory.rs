//! Memory sources and the cached sample every source is read through.

use std::sync::atomic::{
    AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Instant;

use crate::MemoryReading;

/// A sample older than this is refreshed by the next reader.
const MAX_AGE_MS: u64 = 100;

/// A test source whose available memory can be changed while running.
#[derive(Debug)]
pub struct FixedMemory {
    limit: u64,
    available: AtomicU64,
}

impl FixedMemory {
    pub fn set_available(&self, available: u64) {
        self.available.store(available, Relaxed);
    }

    fn read(&self) -> Option<MemoryReading> {
        Some(MemoryReading {
            limit: self.limit,
            available: self.available.load(Relaxed),
        })
    }
}

#[derive(Debug)]
enum Kind {
    None,
    Fixed(Arc<FixedMemory>),
}

/// Where memory headroom is read from. Reads go through a sample cached for
/// at most 100 ms; one reader refreshes it and the others use the last value.
#[derive(Debug)]
pub struct MemorySource {
    kind: Kind,
    origin: Instant,
    /// Milliseconds since `origin` of the last sample, plus one; 0 means never.
    stamp: AtomicU64,
    limit: AtomicU64,
    available: AtomicU64,
    samples: AtomicU64,
    refresh: Mutex<()>,
}

impl MemorySource {
    fn with(kind: Kind) -> MemorySource {
        MemorySource {
            kind,
            origin: Instant::now(),
            stamp: AtomicU64::new(0),
            limit: AtomicU64::new(0),
            available: AtomicU64::new(0),
            samples: AtomicU64::new(0),
            refresh: Mutex::new(()),
        }
    }

    /// No memory check.
    pub fn none() -> MemorySource {
        MemorySource::with(Kind::None)
    }

    /// A fixed reading for tests, and the handle that changes it.
    pub fn fixed(limit: u64, available: u64) -> (MemorySource, Arc<FixedMemory>) {
        let fixed = Arc::new(FixedMemory {
            limit,
            available: AtomicU64::new(available),
        });
        (MemorySource::with(Kind::Fixed(fixed.clone())), fixed)
    }

    pub(crate) fn name(&self) -> &'static str {
        match self.kind {
            Kind::None => "none",
            Kind::Fixed(_) => "fixed",
        }
    }

    fn read(&self) -> Option<MemoryReading> {
        match &self.kind {
            Kind::None => None,
            Kind::Fixed(f) => f.read(),
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn cached(&self) -> Option<MemoryReading> {
        if self.stamp.load(Acquire) == 0 {
            return None;
        }
        Some(MemoryReading {
            limit: self.limit.load(Relaxed),
            available: self.available.load(Relaxed),
        })
    }

    /// The current reading, refreshed when the cached one is stale.
    pub(crate) fn reading(&self) -> Option<MemoryReading> {
        if matches!(self.kind, Kind::None) {
            return None;
        }
        let stamp = self.stamp.load(Acquire);
        if stamp != 0 && self.now_ms().saturating_sub(stamp - 1) < MAX_AGE_MS {
            return self.cached();
        }
        let _guard = match self.refresh.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            // Another accept is refreshing. Use the last value; if there is
            // none yet, wait for that refresh rather than admit blind.
            Err(TryLockError::WouldBlock) if stamp != 0 => return self.cached(),
            Err(TryLockError::WouldBlock) => {
                drop(self.refresh.lock().unwrap_or_else(|p| p.into_inner()));
                return self.cached();
            }
        };
        let reading = self.read()?;
        self.limit.store(reading.limit, Relaxed);
        self.available.store(reading.available, Relaxed);
        self.samples.fetch_add(1, Relaxed);
        self.stamp.store(self.now_ms() + 1, Release);
        Some(reading)
    }

    /// Age of the cached sample in milliseconds, if one exists.
    pub(crate) fn sample_age_ms(&self) -> Option<u64> {
        let stamp = self.stamp.load(Acquire);
        (stamp != 0).then(|| self.now_ms().saturating_sub(stamp - 1))
    }

    pub(crate) fn samples(&self) -> u64 {
        self.samples.load(Relaxed)
    }

    pub(crate) fn last(&self) -> Option<MemoryReading> {
        self.cached()
    }
}
