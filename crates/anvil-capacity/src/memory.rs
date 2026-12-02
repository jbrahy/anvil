//! Memory sources and the cached sample every source is read through.
//!
//! After `confine`, only `/proc/self` is readable, so every file a source
//! reads is opened when the source is built and re-read with `read_at` on the
//! held descriptor. No path is opened after construction.

use std::fs::File;
use std::io;
use std::os::unix::fs::FileExt;
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{
    AtomicBool, AtomicU64,
    Ordering::{Acquire, Relaxed, Release},
    fence,
};
use std::sync::{Arc, Mutex, TryLockError};
use std::time::Instant;

use crate::MemoryReading;

/// A sample older than this is refreshed by the next reader.
const MAX_AGE_MS: u64 = 100;

/// While reads fail, a warning is logged at most this often.
const FAILED_READ_LOG_MS: u64 = 60_000;

/// Whether a line gated by `last` (milliseconds of the last line, plus one; 0 means never)
/// may be logged at `now`, claiming the turn if so. Only the caller that wins the exchange
/// logs.
fn take_turn(last: &AtomicU64, now: u64, interval_ms: u64) -> bool {
    let prev = last.load(Relaxed);
    if prev != 0 && now.saturating_sub(prev - 1) < interval_ms {
        return false;
    }
    last.compare_exchange(prev, now.saturating_add(1), Relaxed, Relaxed)
        .is_ok()
}

/// A test source whose reading can be changed while running.
#[derive(Debug)]
pub struct FixedMemory {
    reading: Mutex<MemoryReading>,
}

impl FixedMemory {
    pub fn set_available(&self, available: u64) {
        self.lock().available = available;
    }

    /// Change limit and available together.
    pub fn set(&self, limit: u64, available: u64) {
        *self.lock() = MemoryReading { limit, available };
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, MemoryReading> {
        self.reading.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn read(&self) -> Option<MemoryReading> {
        Some(*self.lock())
    }
}

/// One limited cgroup level and its held files.
#[derive(Debug)]
struct Level {
    max: File,
    current: File,
    stat: File,
}

impl Level {
    fn open(dir: &Path) -> Result<Level, String> {
        Ok(Level {
            max: open(&dir.join("memory.max"))?,
            current: open(&dir.join("memory.current"))?,
            stat: open(&dir.join("memory.stat"))?,
        })
    }

    /// `Some(None)` when this level no longer limits (`max`); `None` on a failed read.
    fn read(&self) -> Option<Option<MemoryReading>> {
        let max = read_all(&self.max)?;
        let max = max.trim();
        if max == "max" {
            return Some(None);
        }
        let max: u64 = max.parse().ok()?;
        let current: u64 = read_all(&self.current)?.trim().parse().ok()?;
        let inactive = parse_inactive_file(&read_all(&self.stat)?)?;
        let used = current.saturating_sub(inactive);
        Some(Some(MemoryReading {
            limit: max,
            available: max.saturating_sub(used),
        }))
    }
}

#[derive(Debug)]
enum Kind {
    None,
    Fixed(Arc<FixedMemory>),
    /// Every cgroup v2 level, anvil's own or an ancestor, that set a limit at
    /// detect time.
    Cgroup(Vec<Level>),
    /// `/proc/meminfo`.
    Host {
        meminfo: File,
    },
}

/// Where memory headroom is read from. Reads go through a sample cached for
/// at most 100 ms; one reader refreshes it and the others use the last value.
///
/// The sample (`valid`, `limit`, `available`) is published under a seqlock:
/// the one writer (the refresher, holding `refresh`) makes `seq` odd, stores,
/// then makes it even; readers retry while `seq` is odd or moved during their
/// loads. Readers never lock, so the common path stays a timestamp compare
/// plus a few atomic loads, and never sees a limit and an available value from
/// two different samples.
#[derive(Debug)]
pub struct MemorySource {
    kind: Kind,
    origin: Instant,
    /// Milliseconds since `origin` of the last read attempt, plus one; 0 means never.
    stamp: AtomicU64,
    seq: AtomicU64,
    /// False when the last read failed: "no reading".
    valid: AtomicBool,
    limit: AtomicU64,
    available: AtomicU64,
    /// Read attempts, failed ones included.
    samples: AtomicU64,
    refresh: Mutex<()>,
    /// Milliseconds since `origin` of the last failed-read warning, plus one; 0 means never.
    failed_log: AtomicU64,
}

impl MemorySource {
    /// Build a source and take its first sample now, so `check()` never waits.
    fn with(kind: Kind) -> MemorySource {
        let src = MemorySource {
            kind,
            origin: Instant::now(),
            stamp: AtomicU64::new(0),
            seq: AtomicU64::new(0),
            valid: AtomicBool::new(false),
            limit: AtomicU64::new(0),
            available: AtomicU64::new(0),
            samples: AtomicU64::new(0),
            refresh: Mutex::new(()),
            failed_log: AtomicU64::new(0),
        };
        if !matches!(src.kind, Kind::None) {
            src.refresh();
        }
        src
    }

    /// No memory check.
    pub fn none() -> MemorySource {
        MemorySource::with(Kind::None)
    }

    /// A fixed reading for tests, and the handle that changes it.
    pub fn fixed(limit: u64, available: u64) -> (MemorySource, Arc<FixedMemory>) {
        let fixed = Arc::new(FixedMemory {
            reading: Mutex::new(MemoryReading { limit, available }),
        });
        (MemorySource::with(Kind::Fixed(fixed.clone())), fixed)
    }

    /// The memory source of this host: the tightest cgroup v2 limit, else
    /// `/proc/meminfo`. Linux only; elsewhere there is no memory check. Opens
    /// the files now, so call it before `confine`. The string is the warning
    /// to log when memory cannot be read.
    pub fn detect() -> (MemorySource, Option<String>) {
        #[cfg(target_os = "linux")]
        {
            let cgroup = std::fs::read_to_string("/proc/self/cgroup").unwrap_or_default();
            MemorySource::detect_at(
                &cgroup,
                Path::new("/sys/fs/cgroup"),
                Path::new("/proc/meminfo"),
            )
        }
        #[cfg(not(target_os = "linux"))]
        {
            (MemorySource::none(), None)
        }
    }

    /// `detect` with the paths given, for tests.
    pub fn detect_at(
        proc_self_cgroup: &str,
        cgroup_root: &Path,
        meminfo: &Path,
    ) -> (MemorySource, Option<String>) {
        let limited = limited_cgroups(proc_self_cgroup, cgroup_root);
        if !limited.is_empty() {
            let levels: Result<Vec<Level>, String> =
                limited.iter().map(|(dir, _)| Level::open(dir)).collect();
            return match levels {
                Ok(levels) => checked(Kind::Cgroup(levels), || {
                    format!(
                        "cannot parse the cgroup memory files of {}",
                        limited[0].0.display()
                    )
                }),
                Err(e) => off(e),
            };
        }
        match open(meminfo) {
            Ok(f) => checked(Kind::Host { meminfo: f }, || {
                format!("no MemTotal or MemAvailable in {}", meminfo.display())
            }),
            Err(e) => off(e),
        }
    }

    pub(crate) fn name(&self) -> &'static str {
        match self.kind {
            Kind::None => "none",
            Kind::Fixed(_) => "fixed",
            Kind::Cgroup(_) => "cgroup",
            Kind::Host { .. } => "host",
        }
    }

    fn read(&self) -> Option<MemoryReading> {
        match &self.kind {
            Kind::None => None,
            Kind::Fixed(f) => f.read(),
            // The level with the least headroom; a failed level fails the read.
            Kind::Cgroup(levels) => {
                let mut tightest: Option<MemoryReading> = None;
                for level in levels {
                    if let Some(r) = level.read()?
                        && tightest.is_none_or(|t| r.available < t.available)
                    {
                        tightest = Some(r);
                    }
                }
                tightest
            }
            Kind::Host { meminfo } => {
                let (limit, available) = parse_meminfo(&read_all(meminfo)?)?;
                Some(MemoryReading { limit, available })
            }
        }
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn fresh(&self) -> bool {
        let stamp = self.stamp.load(Acquire);
        stamp != 0 && self.now_ms().saturating_sub(stamp - 1) < MAX_AGE_MS
    }

    /// Read the source and publish the result, a failure as "no reading".
    /// Only the holder of `refresh` (or the constructor) calls this.
    fn refresh(&self) -> Option<MemoryReading> {
        let reading = self.read();
        self.samples.fetch_add(1, Relaxed);
        let s = self.seq.load(Relaxed);
        self.seq.store(s.wrapping_add(1), Relaxed);
        fence(Release);
        self.valid.store(reading.is_some(), Relaxed);
        if let Some(r) = reading {
            self.limit.store(r.limit, Relaxed);
            self.available.store(r.available, Relaxed);
        }
        self.seq.store(s.wrapping_add(2), Release);
        self.stamp.store(self.now_ms() + 1, Release);
        reading
    }

    /// The last published sample, read consistently.
    fn cached(&self) -> Option<MemoryReading> {
        loop {
            let s = self.seq.load(Acquire);
            if s & 1 == 1 {
                std::hint::spin_loop();
                continue;
            }
            let valid = self.valid.load(Relaxed);
            let limit = self.limit.load(Relaxed);
            let available = self.available.load(Relaxed);
            fence(Acquire);
            if self.seq.load(Relaxed) == s {
                return valid.then_some(MemoryReading { limit, available });
            }
        }
    }

    /// The current reading, refreshed when the cached one is stale.
    pub(crate) fn reading(&self) -> Option<MemoryReading> {
        if matches!(self.kind, Kind::None) {
            return None;
        }
        if self.fresh() {
            return self.cached();
        }
        let _guard = match self.refresh.try_lock() {
            Ok(g) => g,
            Err(TryLockError::Poisoned(p)) => p.into_inner(),
            // Another accept is refreshing: use the last value.
            Err(TryLockError::WouldBlock) => return self.cached(),
        };
        // Another refresher may have finished between the check and the lock.
        if self.fresh() {
            return self.cached();
        }
        let reading = self.refresh();
        // Not in `refresh`: the constructor's failed first read is the startup warning.
        if reading.is_none() && take_turn(&self.failed_log, self.now_ms(), FAILED_READ_LOG_MS) {
            tracing::warn!("memory check: reading failed, admitting without a memory check");
        }
        reading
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

fn open(path: &Path) -> Result<File, String> {
    File::open(path).map_err(|e| format!("cannot open {}: {e}", path.display()))
}

fn off(reason: String) -> (MemorySource, Option<String>) {
    (
        MemorySource::none(),
        Some(format!("memory check off: {reason}")),
    )
}

/// Keep a source only if its first read succeeds.
fn checked(kind: Kind, reason: impl FnOnce() -> String) -> (MemorySource, Option<String>) {
    let src = MemorySource::with(kind);
    if src.cached().is_none() {
        return off(reason());
    }
    (src, None)
}

/// Read a held file from offset 0.
fn read_all(f: &File) -> Option<String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        match f.read_at(&mut chunk, buf.len() as u64) {
            Ok(0) => break,
            Ok(n) => buf.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => {}
            Err(_) => return None,
        }
    }
    String::from_utf8(buf).ok()
}

/// `MemTotal` and `MemAvailable` from `/proc/meminfo`, in bytes.
pub fn parse_meminfo(text: &str) -> Option<(u64, u64)> {
    let field = |name: &str| -> Option<u64> {
        text.lines().find_map(|line| {
            let rest = line.strip_prefix(name)?.strip_prefix(':')?;
            let kb: u64 = rest.trim().strip_suffix("kB")?.trim().parse().ok()?;
            kb.checked_mul(1024)
        })
    };
    Some((field("MemTotal")?, field("MemAvailable")?))
}

/// `inactive_file` from a cgroup v2 `memory.stat`, in bytes.
pub fn parse_inactive_file(memory_stat: &str) -> Option<u64> {
    memory_stat.lines().find_map(|line| {
        let mut parts = line.split_whitespace();
        (parts.next()? == "inactive_file")
            .then(|| parts.next()?.parse().ok())
            .flatten()
    })
}

/// The directory and `memory.max` of the smallest cgroup v2 limit on the
/// process's cgroup (the `0::` line of `/proc/self/cgroup`) or any ancestor.
/// `None` when no limit is set or there is no v2 line.
pub fn tightest_cgroup(proc_self_cgroup: &str, cgroup_root: &Path) -> Option<(PathBuf, u64)> {
    limited_cgroups(proc_self_cgroup, cgroup_root)
        .into_iter()
        .min_by_key(|(_, max)| *max)
}

/// Every level from the process's cgroup up to the root whose `memory.max`
/// is a number, innermost first, with that number.
fn limited_cgroups(proc_self_cgroup: &str, cgroup_root: &Path) -> Vec<(PathBuf, u64)> {
    let Some(path) = proc_self_cgroup
        .lines()
        .find_map(|line| line.strip_prefix("0::"))
    else {
        return Vec::new();
    };
    // The path is absolute; joining it as is would replace the root.
    let rel = Path::new(path.trim().trim_start_matches('/'));
    if rel.components().any(|c| !matches!(c, Component::Normal(_))) {
        return Vec::new();
    }
    let mut limited = Vec::new();
    for dir in rel.ancestors() {
        let dir = if dir.as_os_str().is_empty() {
            cgroup_root.to_path_buf()
        } else {
            cgroup_root.join(dir)
        };
        let Ok(text) = std::fs::read_to_string(dir.join("memory.max")) else {
            continue;
        };
        let Ok(max) = text.trim().parse::<u64>() else {
            continue;
        };
        limited.push((dir, max));
    }
    limited
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_failed_read_warning_is_due_once_per_minute() {
        let last = AtomicU64::new(0);
        // The first failure warns at once, even at time 0.
        assert!(take_turn(&last, 0, FAILED_READ_LOG_MS));
        assert!(!take_turn(&last, 100, FAILED_READ_LOG_MS));
        assert!(!take_turn(&last, 59_999, FAILED_READ_LOG_MS));
        assert!(take_turn(&last, 60_000, FAILED_READ_LOG_MS));
        assert!(!take_turn(&last, 60_001, FAILED_READ_LOG_MS));
        assert!(take_turn(&last, 200_000, FAILED_READ_LOG_MS));
    }
}
