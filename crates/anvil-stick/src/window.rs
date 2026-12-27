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
        estimate(cur, prev, now, window_ms)
    }
}

/// The two-bucket estimate: `cur` plus the share of `prev` still inside the window.
pub(crate) fn estimate(cur: u64, prev: u64, now: u64, window_ms: u64) -> u64 {
    let elapsed = now % window_ms;
    let weighted = u128::from(prev) * u128::from(window_ms - elapsed) / u128::from(window_ms);
    cur.saturating_add(u64::try_from(weighted).unwrap_or(u64::MAX))
}

/// One origin's window in a shared table, on wall-clock buckets.
///
/// It holds the counts of three consecutive buckets: `cur` for `bucket`,
/// `prev` for `bucket - 1` and `older` for `bucket - 2`. `older` never crosses
/// the wire; it lets a window that a peer moved one bucket ahead of local time
/// still read what it read before, so a merge never lowers a read.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SharedWindow {
    pub(crate) bucket: u64,
    pub(crate) cur: u64,
    pub(crate) prev: u64,
    older: u64,
}

impl SharedWindow {
    /// A window as a peer sent it: `cur` for `bucket`, `prev` for the one before.
    pub(crate) fn received(bucket: u64, cur: u64, prev: u64) -> Self {
        SharedWindow {
            bucket,
            cur,
            prev,
            older: 0,
        }
    }

    /// The count this window holds for bucket `k`.
    fn count_at(&self, k: u64) -> u64 {
        match self.bucket.checked_sub(k) {
            Some(0) => self.cur,
            Some(1) => self.prev,
            Some(2) => self.older,
            _ => 0,
        }
    }

    /// More than one bucket ahead of local time: a backwards clock step.
    fn far_ahead(&self, nb: u64) -> bool {
        self.bucket > nb.saturating_add(1)
    }

    /// The wall-clock rules beside [`Window::view`]: `(cur, prev)` for the
    /// buckets `now` falls in and the one before. A window more than one
    /// bucket ahead of `now` reads empty; [`SharedWindow::normalize`] resets it.
    pub(crate) fn view_shared(&self, now: u64, window_ms: u64) -> (u64, u64) {
        let nb = now / window_ms;
        if self.far_ahead(nb) {
            return (0, 0);
        }
        (
            self.count_at(nb),
            nb.checked_sub(1).map_or(0, |k| self.count_at(k)),
        )
    }

    /// Resets a window found more than one bucket ahead of local time. True
    /// when it did: the one case where a count goes down.
    pub(crate) fn normalize(&mut self, now: u64, window_ms: u64) -> bool {
        let nb = now / window_ms;
        if !self.far_ahead(nb) {
            return false;
        }
        // Empty everywhere, so any update a read could still see is taken.
        *self = SharedWindow::default();
        true
    }

    /// Moves to bucket `b` (not behind the current one), keeping the counts
    /// of the two buckets before it.
    fn advance_to(&mut self, b: u64) {
        if b > self.bucket {
            *self = SharedWindow {
                bucket: b,
                cur: self.count_at(b),
                prev: b.checked_sub(1).map_or(0, |k| self.count_at(k)),
                older: b.checked_sub(2).map_or(0, |k| self.count_at(k)),
            };
        }
    }

    /// Counts one event at `now`. Call [`SharedWindow::normalize`] first.
    pub(crate) fn add(&mut self, now: u64, window_ms: u64) {
        let nb = now / window_ms;
        if nb.saturating_add(1) == self.bucket {
            // Local time is one bucket behind the window: the event belongs to `prev`.
            self.prev = self.prev.saturating_add(1);
        } else {
            self.advance_to(nb);
            self.cur = self.cur.saturating_add(1);
        }
    }

    /// Merges another copy of this origin's window: per bucket, the larger
    /// count. An older bucket is ignored. True when anything rose.
    pub(crate) fn merge(&mut self, bucket: u64, cur: u64, prev: u64) -> bool {
        if bucket < self.bucket {
            return false;
        }
        let before = *self;
        self.advance_to(bucket);
        self.cur = self.cur.max(cur);
        self.prev = self.prev.max(prev);
        *self != before
    }

    /// Folds in another incarnation's window: per bucket, the larger count,
    /// whichever of the two is at the newer bucket. True when anything
    /// changed. Neither may be far ahead: call [`SharedWindow::normalize`]
    /// on both first.
    pub(crate) fn fold(&mut self, other: &SharedWindow) -> bool {
        let before = *self;
        let b = self.bucket.max(other.bucket);
        let at = |k: Option<u64>| k.map_or(0, |k| before.count_at(k).max(other.count_at(k)));
        *self = SharedWindow {
            bucket: b,
            cur: at(Some(b)),
            prev: at(b.checked_sub(1)),
            older: at(b.checked_sub(2)),
        };
        *self != before
    }

    /// Nothing left that a read at `now` or later could see. A window more
    /// than one bucket ahead counts as aged: it is reset when next found.
    pub(crate) fn aged(&self, now: u64, window_ms: u64) -> bool {
        let nb = now / window_ms;
        if self.far_ahead(nb) {
            return true;
        }
        (nb.saturating_sub(1)..=self.bucket).all(|k| self.count_at(k) == 0)
    }

    /// Nothing worth sending.
    pub(crate) fn is_empty(&self) -> bool {
        self.cur == 0 && self.prev == 0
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
