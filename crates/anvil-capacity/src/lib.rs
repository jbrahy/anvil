//! Live connection admission: count held sockets and refuse a new client
//! connection when the host lacks descriptor or memory headroom.

mod limit;
mod memory;

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::time::Instant;

pub use limit::{hard_fd_limit, raise_fd_limit, soft_fd_limit};
pub use memory::{FixedMemory, MemorySource, parse_inactive_file, parse_meminfo, tightest_cgroup};

static HELD: AtomicUsize = AtomicUsize::new(0);

/// One descriptor held by the process that admission counts: a socket, or a site log
/// file or the log directory. Create it when the descriptor opens; dropping it releases
/// the count.
#[derive(Debug)]
pub struct Held;

impl Held {
    #[must_use]
    pub fn new() -> Held {
        HELD.fetch_add(1, Relaxed);
        Held
    }
}

impl Default for Held {
    fn default() -> Held {
        Held::new()
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        HELD.fetch_sub(1, Relaxed);
    }
}

/// Sockets currently held by the process.
pub fn sockets_held() -> usize {
    HELD.load(Relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Refusal {
    Ceiling,
    Descriptors,
    Memory,
}

impl Refusal {
    pub fn as_str(self) -> &'static str {
        match self {
            Refusal::Ceiling => "ceiling",
            Refusal::Descriptors => "descriptors",
            Refusal::Memory => "memory",
        }
    }

    fn index(self) -> usize {
        match self {
            Refusal::Ceiling => 0,
            Refusal::Descriptors => 1,
            Refusal::Memory => 2,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct MemoryReading {
    pub limit: u64,
    pub available: u64,
}

/// Descriptors kept back for the process itself: `max(64, fd_limit / 10)`.
pub fn fd_reserve(fd_limit: usize) -> usize {
    (fd_limit / 10).max(64)
}

/// Memory that must stay available: `max(5% of limit, 64 MiB)`.
pub fn memory_floor(limit: u64) -> u64 {
    (limit / 20).max(64 << 20)
}

/// Connections the descriptor limit leaves room for. Each takes about two
/// descriptors (client and upstream).
pub fn room_for(fd_limit: usize) -> usize {
    fd_limit.saturating_sub(fd_reserve(fd_limit)) / 2
}

/// Startup text when `max_connections` is unset and the HTTP/2 windows of every connection
/// the descriptor limit leaves room for could buffer more than the memory limit. The memory
/// check gates admission only, not what an admitted connection buffers later.
pub fn h2_window_warning(fd_limit: usize, window: u64, memory_limit: u64) -> Option<String> {
    let room = room_for(fd_limit);
    let buffered = room as u128 * u128::from(window);
    (buffered > u128::from(memory_limit)).then(|| {
        format!(
            "max_connections is unset: about {room} connections fit the open-file limit, and their HTTP/2 windows could buffer {} GiB, more than the {} GiB memory limit; set max_connections or lower h2_connection_window",
            buffered >> 30,
            memory_limit >> 30
        )
    })
}

/// Whether one more connection fits. Descriptors are checked before memory.
pub fn admit(
    held: usize,
    fd_limit: Option<usize>,
    memory: Option<MemoryReading>,
) -> Result<(), Refusal> {
    if let Some(limit) = fd_limit
        && held.saturating_add(2) > limit.saturating_sub(fd_reserve(limit))
    {
        return Err(Refusal::Descriptors);
    }
    if let Some(m) = memory
        && m.available < memory_floor(m.limit)
    {
        return Err(Refusal::Memory);
    }
    Ok(())
}

/// A snapshot of capacity state for the admin layer.
#[derive(Clone, Debug, PartialEq)]
pub struct CapacityReport {
    pub fd_limit: Option<usize>,
    pub fd_reserve: Option<usize>,
    pub sockets_held: usize,
    pub memory_source: &'static str,
    pub memory_limit: Option<u64>,
    pub memory_available: Option<u64>,
    pub memory_sample_age_ms: Option<u64>,
    pub memory_samples: u64,
    pub refused_ceiling: u64,
    pub refused_descriptors: u64,
    pub refused_memory: u64,
}

#[derive(Debug, Default)]
struct Gate {
    total: AtomicU64,
    /// Refusals not yet written to a log line.
    pending: AtomicU64,
    /// Milliseconds since `Capacity::origin` of the last line, plus one; 0 means never.
    last_log: AtomicU64,
}

#[derive(Debug)]
pub struct Capacity {
    fd_limit: Option<usize>,
    memory: MemorySource,
    origin: Instant,
    gates: [Gate; 3],
}

impl Capacity {
    pub fn new(fd_limit: Option<usize>, memory: MemorySource) -> Capacity {
        Capacity {
            fd_limit,
            memory,
            origin: Instant::now(),
            gates: Default::default(),
        }
    }

    /// No descriptor and no memory check.
    pub fn unchecked() -> Capacity {
        Capacity::new(None, MemorySource::none())
    }

    /// Whether one more connection is admitted right now.
    pub fn check(&self) -> Result<(), Refusal> {
        admit(sockets_held(), self.fd_limit, self.memory.reading())
    }

    /// Count a refusal and log it at most once per second per reason.
    pub fn refused(&self, why: Refusal) {
        let gate = &self.gates[why.index()];
        gate.total.fetch_add(1, Relaxed);
        gate.pending.fetch_add(1, Relaxed);
        let now = u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX);
        let last = gate.last_log.load(Relaxed);
        if last != 0 && now.saturating_sub(last - 1) < 1000 {
            return;
        }
        // Only the caller that wins the exchange logs.
        if gate
            .last_log
            .compare_exchange(last, now + 1, Relaxed, Relaxed)
            .is_ok()
        {
            let n = gate.pending.swap(0, Relaxed);
            tracing::warn!(
                "connections refused: {n} since the last report ({})",
                why.as_str()
            );
        }
    }

    pub fn report(&self) -> CapacityReport {
        let last = self.memory.last();
        CapacityReport {
            fd_limit: self.fd_limit,
            fd_reserve: self.fd_limit.map(fd_reserve),
            sockets_held: sockets_held(),
            memory_source: self.memory.name(),
            memory_limit: last.map(|m| m.limit),
            memory_available: last.map(|m| m.available),
            memory_sample_age_ms: self.memory.sample_age_ms(),
            memory_samples: self.memory.samples(),
            refused_ceiling: self.gates[0].total.load(Relaxed),
            refused_descriptors: self.gates[1].total.load(Relaxed),
            refused_memory: self.gates[2].total.load(Relaxed),
        }
    }

    /// Startup text when `max_connections` is above what the descriptor limit allows.
    pub fn ceiling_warning(&self, max_connections: usize) -> Option<String> {
        let limit = self.fd_limit?;
        let room = room_for(limit);
        (max_connections > room).then(|| {
            format!(
                "max_connections {max_connections} cannot be reached: the open-file limit {limit} leaves room for about {room} connections"
            )
        })
    }
}
