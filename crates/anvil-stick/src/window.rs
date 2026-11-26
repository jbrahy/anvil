//! Two-bucket sliding window counter.
//!
//! The bucket length equals the window and buckets align on absolute time
//! (`now / window`). The rate is `current + floor(previous * (window -
//! elapsed) / window)`; a bucket older than two windows reads as zero.

#[derive(Debug, Default, Clone, Copy)]
pub(crate) struct Window {
    bucket: u64,
    cur: u64,
    prev: u64,
}

impl Window {
    /// The window's `(cur, prev)` as seen at `now`, without changing it.
    fn view(&self, now: u64, window_ms: u64) -> (u64, u64) {
        let b = now / window_ms;
        if b == self.bucket {
            (self.cur, self.prev)
        } else if b == self.bucket.wrapping_add(1) && b > self.bucket {
            (0, self.cur)
        } else if b < self.bucket {
            // Clock went backwards: keep what we have.
            (self.cur, self.prev)
        } else {
            (0, 0)
        }
    }

    pub(crate) fn add(&mut self, now: u64, window_ms: u64) {
        let (cur, prev) = self.view(now, window_ms);
        self.bucket = self.bucket.max(now / window_ms);
        self.cur = cur.saturating_add(1);
        self.prev = prev;
    }

    pub(crate) fn rate(&self, now: u64, window_ms: u64) -> u64 {
        let (cur, prev) = self.view(now, window_ms);
        let elapsed = (now % window_ms).min(window_ms);
        let weighted = u128::from(prev) * u128::from(window_ms - elapsed) / u128::from(window_ms);
        cur.saturating_add(u64::try_from(weighted).unwrap_or(u64::MAX))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const W: u64 = 60_000;

    #[test]
    fn estimate_decays_across_buckets() {
        let mut w = Window::default();
        for _ in 0..100 {
            w.add(0, W);
        }
        assert_eq!(w.rate(0, W), 100);
        assert_eq!(w.rate(W, W), 100);
        assert_eq!(w.rate(W + 30_000, W), 50);
        assert_eq!(w.rate(2 * W, W), 0);
        assert_eq!(w.rate(10 * W, W), 0);
    }

    #[test]
    fn rounds_down() {
        let mut w = Window::default();
        for _ in 0..3 {
            w.add(0, W);
        }
        // 3 * 40000 / 60000 = 2
        assert_eq!(w.rate(W + 20_000, W), 2);
    }

    #[test]
    fn add_after_gap_starts_fresh() {
        let mut w = Window::default();
        w.add(0, W);
        w.add(5 * W, W);
        assert_eq!(w.rate(5 * W, W), 1);
    }

    #[test]
    fn add_in_next_bucket_keeps_previous() {
        let mut w = Window::default();
        for _ in 0..10 {
            w.add(0, W);
        }
        w.add(W + 30_000, W);
        assert_eq!(w.rate(W + 30_000, W), 6);
    }
}
