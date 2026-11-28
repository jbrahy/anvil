//! The raw relay of an upgraded connection: bytes both ways until a side closes or the
//! tunnel goes idle. One fixed buffer per direction, and nothing is read while that
//! buffer waits to be written, so a slow side slows its peer instead of filling memory.
//! Bytes are counted, never looked at.

use std::sync::OnceLock;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf, split};
use tokio::sync::Notify;
use tokio::time::{Instant, sleep_until, timeout};

/// After one side closes or fails, how long the other direction may still be relayed.
pub const CLOSE_DRAIN: Duration = Duration::from_secs(5);
const BUFFER: usize = 16 * 1024;
/// How long the final close of both sides may take.
const SHUTDOWN_WAIT: Duration = Duration::from_secs(1);

/// The bytes delivered so far in each direction. The caller owns it, so the counts can be
/// read even when the tunnel is dropped before it ends.
#[derive(Debug, Default)]
pub struct Meter {
    up: AtomicU64,
    down: AtomicU64,
}

impl Meter {
    pub fn client_to_upstream(&self) -> u64 {
        self.up.load(Ordering::Relaxed)
    }

    pub fn upstream_to_client(&self) -> u64 {
        self.down.load(Ordering::Relaxed)
    }
}

/// Why a tunnel ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TunnelEnd {
    /// A side closed its stream.
    Closed,
    /// No bytes crossed for the idle timeout, or a side took none for that long.
    Idle,
    /// Reading from or writing to the client failed first.
    ClientError,
    /// Reading from or writing to the upstream failed first.
    UpstreamError,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TunnelStats {
    pub bytes_client_to_upstream: u64,
    pub bytes_upstream_to_client: u64,
    pub duration: Duration,
    pub end: TunnelEnd,
}

/// What both directions share.
struct State {
    start: Instant,
    /// When a byte last crossed, in nanoseconds after `start`.
    last: AtomicU64,
    /// Why the first direction to end did so.
    first: OnceLock<TunnelEnd>,
    /// Signalled when `first` is set.
    ending: Notify,
}

impl State {
    fn touch(&self) {
        let since = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        self.last.store(since, Ordering::Relaxed);
    }

    fn last(&self) -> Instant {
        self.start + Duration::from_nanos(self.last.load(Ordering::Relaxed))
    }

    fn end(&self, why: TunnelEnd) {
        if self.first.set(why).is_ok() {
            self.ending.notify_one();
        }
    }
}

/// A side took no bytes for the idle timeout: the whole tunnel ends.
struct Stalled;

/// Relays `from` to `to` until `from` ends (then `to`'s write side is closed) or `to`
/// fails (then what `from` still sends is discarded, so its close is seen and it is not
/// reset with bytes unread). The caller bounds both.
async fn relay<R: AsyncRead, W: AsyncWrite>(
    from: &mut ReadHalf<R>,
    to: &mut WriteHalf<W>,
    count: &AtomicU64,
    state: &State,
    idle: Duration,
    (from_failed, to_failed): (TunnelEnd, TunnelEnd),
) -> Result<(), Stalled> {
    let mut buf = vec![0; BUFFER];
    let why = loop {
        let n = match from.read(&mut buf).await {
            Ok(0) => break TunnelEnd::Closed,
            Ok(n) => n,
            Err(_) => break from_failed,
        };
        state.touch();
        let mut sent = 0;
        let mut failed = false;
        while sent < n && !failed {
            match timeout(idle, to.write(&buf[sent..n])).await {
                Err(_) => return Err(Stalled),
                Ok(Ok(0) | Err(_)) => failed = true,
                Ok(Ok(written)) => {
                    sent += written;
                    count.fetch_add(written as u64, Ordering::Relaxed);
                    state.touch();
                }
            }
        }
        if !failed {
            match timeout(idle, to.flush()).await {
                Err(_) => return Err(Stalled),
                Ok(r) => failed = r.is_err(),
            }
        }
        if failed {
            state.end(to_failed);
            while from.read(&mut buf).await.is_ok_and(|n| n > 0) {}
            return Ok(());
        }
    };
    state.end(why);
    // Everything read has been written: pass the close on.
    let _ = timeout(idle, to.shutdown()).await;
    Ok(())
}

/// Relays between `client` and `upstream`, counting into `meter`.
///
/// It ends when both directions have ended; `CLOSE_DRAIN` after the first one did
/// (a close on one side is passed on, and the other direction has that long to finish);
/// when no byte has crossed either way for `idle_timeout`; or when a side has taken no
/// byte of what waits for it for `idle_timeout`, however busy the other direction is.
/// Both write sides are closed before it returns.
pub async fn run<C, U>(client: C, upstream: U, idle_timeout: Duration, meter: &Meter) -> TunnelStats
where
    C: AsyncRead + AsyncWrite,
    U: AsyncRead + AsyncWrite,
{
    let (mut client_read, mut client_write) = split(client);
    let (mut upstream_read, mut upstream_write) = split(upstream);
    let state = State {
        start: Instant::now(),
        last: AtomicU64::new(0),
        first: OnceLock::new(),
        ending: Notify::new(),
    };
    let idle = {
        let up = relay(
            &mut client_read,
            &mut upstream_write,
            &meter.up,
            &state,
            idle_timeout,
            (TunnelEnd::ClientError, TunnelEnd::UpstreamError),
        );
        let down = relay(
            &mut upstream_read,
            &mut client_write,
            &meter.down,
            &state,
            idle_timeout,
            (TunnelEnd::UpstreamError, TunnelEnd::ClientError),
        );
        tokio::pin!(up, down);
        let (mut up_done, mut down_done) = (false, false);
        let mut drain_until = None;
        loop {
            if up_done && down_done {
                break false;
            }
            let idle_at = state.last() + idle_timeout;
            let wake = drain_until.map_or(idle_at, |d: Instant| d.min(idle_at));
            tokio::select! {
                // The timer first: a busy direction cannot starve it.
                biased;
                () = sleep_until(wake) => {
                    let now = Instant::now();
                    if drain_until.is_some_and(|d| now >= d) {
                        break false;
                    }
                    if now >= state.last() + idle_timeout {
                        break true;
                    }
                }
                () = state.ending.notified(), if drain_until.is_none() => {
                    drain_until = Some(Instant::now() + CLOSE_DRAIN);
                }
                r = &mut up, if !up_done => match r {
                    Ok(()) => up_done = true,
                    Err(Stalled) => break true,
                },
                r = &mut down, if !down_done => match r {
                    Ok(()) => down_done = true,
                    Err(Stalled) => break true,
                },
            }
        }
    };
    // Why it began to end; `Idle` only when nothing closed or failed before.
    let end = match state.first.get() {
        Some(&first) => first,
        None if idle => TunnelEnd::Idle,
        None => TunnelEnd::Closed,
    };
    let _ = timeout(SHUTDOWN_WAIT, async {
        tokio::join!(client_write.shutdown(), upstream_write.shutdown())
    })
    .await;
    TunnelStats {
        bytes_client_to_upstream: meter.client_to_upstream(),
        bytes_upstream_to_client: meter.upstream_to_client(),
        duration: state.start.elapsed(),
        end,
    }
}
