//! A fixed-size latency histogram with atomic counters.
//!
//! Buckets are 8 per power of two (about 9% wide). Values are recorded in microseconds; 0 reads
//! as 1. The top bucket absorbs anything larger.

use std::sync::atomic::{AtomicU32, Ordering};

const SUB_BITS: u32 = 3;
const SUB: usize = 1 << SUB_BITS;
/// Powers of two covered: 2^0 up to 2^39 us (about 6 days); larger values clamp to the top bucket.
const POWERS: usize = 40;
const BUCKETS: usize = POWERS * SUB;

pub struct Histogram {
    buckets: [AtomicU32; BUCKETS],
}

impl Default for Histogram {
    fn default() -> Self {
        Self::new()
    }
}

fn index(micros: u64) -> usize {
    let v = micros.max(1);
    let exp = 63 - v.leading_zeros();
    let idx = if exp < SUB_BITS {
        // Small values: exact buckets within the first powers of two.
        (exp as usize) * SUB + (((v - (1 << exp)) << (SUB_BITS - exp)) as usize)
    } else {
        let sub = ((v >> (exp - SUB_BITS)) as usize) & (SUB - 1);
        (exp as usize) * SUB + sub
    };
    idx.min(BUCKETS - 1)
}

/// Midpoint of a bucket in microseconds, never 0.
fn midpoint(idx: usize) -> u64 {
    let exp = (idx / SUB) as u32;
    let sub = (idx % SUB) as u64;
    let low = if exp < SUB_BITS {
        (1u64 << exp) + (sub >> (SUB_BITS - exp))
    } else {
        (1u64 << exp) + (sub << (exp - SUB_BITS))
    };
    let width = if exp < SUB_BITS {
        1
    } else {
        1u64 << (exp - SUB_BITS)
    };
    (low + width / 2).max(1)
}

impl Histogram {
    pub fn new() -> Self {
        Self {
            buckets: std::array::from_fn(|_| AtomicU32::new(0)),
        }
    }

    pub fn record(&self, micros: u64) {
        let slot = &self.buckets[index(micros)];
        // Saturate rather than wrap; a window never gets near this many samples.
        let _ = slot.try_update(Ordering::Relaxed, Ordering::Relaxed, |n| n.checked_add(1));
    }

    pub fn count(&self) -> u64 {
        self.buckets
            .iter()
            .map(|b| u64::from(b.load(Ordering::Relaxed)))
            .sum()
    }

    /// Median in microseconds, `None` when empty. Never 0.
    pub fn p50(&self) -> Option<u64> {
        let counts: Vec<u64> = self
            .buckets
            .iter()
            .map(|b| u64::from(b.load(Ordering::Relaxed)))
            .collect();
        let total: u64 = counts.iter().sum();
        if total == 0 {
            return None;
        }
        let target = total.div_ceil(2);
        let mut seen = 0;
        for (i, c) in counts.iter().enumerate() {
            seen += c;
            if seen >= target {
                return Some(midpoint(i));
            }
        }
        None
    }

    pub fn clear(&self) {
        for b in &self.buckets {
            b.store(0, Ordering::Relaxed);
        }
    }
}
