//! One peer connection: the TLS handshake, the hello exchange, then a reader
//! and a writer until the link ends.
//!
//! Both run as futures of one task, so when either ends the other is dropped
//! with the connection. Neither holds a lock across an `.await`: table methods
//! are synchronous and every mutex here is taken and released between awaits.

use crate::mesh::{Inner, Kind, LinkCtl, PeerStats, Tables};
use crate::wire::{
    self, Frame, MAX_KEY, MAX_TABLES, MAX_UPDATES, MAX_WIRE, TableOffer, UPDATES_BUDGET, VERSION,
    WireError, WireUpdate,
};
use anvil_stick::{Key, Merge, NodeId, Origin, SnapshotCursor, Update};
use rustls::pki_types::ServerName;
use std::collections::BTreeSet;
use std::fmt;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;
use tokio_rustls::{TlsAcceptor, TlsConnector, TlsStream};

/// TLS handshake plus hello exchange, on either side.
pub(crate) const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);
/// A ping is sent this often.
const KEEPALIVE: Duration = Duration::from_secs(1);
/// A link that hears nothing for this long is dead.
const SILENCE: Duration = Duration::from_secs(5);
/// A write that cannot finish in this long means the peer stopped reading.
const WRITE_TIMEOUT: Duration = Duration::from_secs(5);
/// Most frames accepted from one peer per second (a token bucket of this
/// size, refilled at this rate).
const MAX_FRAMES_PER_SEC: u32 = 200;
/// Least time between two `Updates` or `ResyncDone` frames this node sends:
/// at most 100 such frames a second, half the peer's limit, which leaves room
/// for pings, pongs and frames bunched up by the network.
const FRAME_GAP: Duration = Duration::from_millis(10);
/// Updates asked of `snapshot` per call: one frame's worth.
const SNAPSHOT_CHUNK: usize = 512;

/// Why a link could not be set up or why it ended. Carries no peer bytes.
#[derive(Debug)]
pub(crate) enum LinkError {
    Io,
    Closed,
    Tls,
    Timeout,
    Wire(WireError),
    /// A frame that is not valid at this point of the exchange.
    Unexpected,
    Version,
    /// The peer's certificate does not carry the name it claims.
    CertName,
    /// The claimed name is not a configured node other than this one.
    NotConfigured,
    /// The dialed node answered with another name.
    WrongNode,
    /// The same table offered twice.
    DuplicateTable,
    Silent,
    Flood,
    UnknownTable,
    WriteStalled,
    /// Closed by this node (reconfigure, a newer link, shutdown).
    ClosedHere,
}

impl fmt::Display for LinkError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            LinkError::Io => "connection error",
            LinkError::Closed => "closed by the peer",
            LinkError::Tls => "tls handshake failed",
            LinkError::Timeout => "handshake timed out",
            LinkError::Wire(e) => return write!(f, "bad frame: {e}"),
            LinkError::Unexpected => "unexpected frame",
            LinkError::Version => "protocol version differs",
            LinkError::CertName => "certificate does not carry the claimed name",
            LinkError::NotConfigured => "not a configured node",
            LinkError::WrongNode => "answered with another node's name",
            LinkError::DuplicateTable => "a table offered twice",
            LinkError::Silent => "silent for 5 s",
            LinkError::Flood => "more than 200 frames a second",
            LinkError::UnknownTable => "a table index outside the agreed list",
            LinkError::WriteStalled => "peer stopped reading",
            LinkError::ClosedHere => "closed by this node",
        };
        f.write_str(s)
    }
}

impl From<std::io::Error> for LinkError {
    fn from(_: std::io::Error) -> Self {
        LinkError::Io
    }
}

/// Reads whole frames into a buffer of one maximum frame; never holds more.
pub(crate) struct FrameReader {
    buf: Box<[u8]>,
    start: usize,
    end: usize,
}

impl FrameReader {
    pub(crate) fn new() -> FrameReader {
        FrameReader {
            buf: vec![0; MAX_WIRE].into_boxed_slice(),
            start: 0,
            end: 0,
        }
    }

    pub(crate) async fn next<R: AsyncRead + Unpin>(
        &mut self,
        rd: &mut R,
    ) -> Result<Frame, LinkError> {
        loop {
            let pending = self.buf.get(self.start..self.end).unwrap_or_default();
            match wire::decode(pending) {
                Ok(Some((frame, used))) => {
                    self.start = self.start.saturating_add(used).min(self.end);
                    if self.start == self.end {
                        self.start = 0;
                        self.end = 0;
                    }
                    return Ok(frame);
                }
                Ok(None) => {}
                Err(e) => return Err(LinkError::Wire(e)),
            }
            if self.end == self.buf.len() {
                if self.start == 0 {
                    // Cannot happen: a frame is at most MAX_WIRE bytes.
                    return Err(LinkError::Wire(WireError::FrameTooLarge));
                }
                self.buf.copy_within(self.start..self.end, 0);
                self.end -= self.start;
                self.start = 0;
            }
            let free = self.buf.get_mut(self.end..).unwrap_or_default();
            let n = rd.read(free).await?;
            if n == 0 {
                return Err(LinkError::Closed);
            }
            self.end = self.end.saturating_add(n).min(self.buf.len());
        }
    }
}

/// A link after a successful hello, not yet registered.
pub(crate) struct Established {
    stream: TlsStream<TcpStream>,
    reader: FrameReader,
    pub(crate) peer: Arc<str>,
    pub(crate) peer_incarnation: u64,
    pub(crate) peer_id: NodeId,
    pub(crate) stats: Arc<PeerStats>,
    /// Index is the wire table index.
    pub(crate) agreed: Vec<(Arc<str>, crate::SharedTable)>,
    pub(crate) refused: usize,
    pub(crate) offset_ms: i64,
    pub(crate) generation: u64,
    /// This side dialed.
    pub(crate) dialed_here: bool,
}

/// What the hello must name.
enum Expect<'a> {
    /// The node this side dialed.
    Dialed(&'a str),
    /// Any configured node other than this one (the lower name dials first,
    /// and a higher-named process with no link dials as a fallback).
    Configured,
}

pub(crate) async fn dial(
    inner: &Arc<Inner>,
    name: &str,
    addr: SocketAddr,
) -> Result<Established, LinkError> {
    let tcp = TcpStream::connect(addr).await?;
    let _ = tcp.set_nodelay(true);
    let server = ServerName::try_from(name.to_string()).map_err(|_| LinkError::Tls)?;
    let tls = TlsConnector::from(inner.tls.client.clone())
        .connect(server, tcp)
        .await
        .map_err(|_| LinkError::Tls)?;
    hello(inner, TlsStream::Client(tls), Expect::Dialed(name)).await
}

pub(crate) async fn accept(inner: &Arc<Inner>, tcp: TcpStream) -> Result<Established, LinkError> {
    let _ = tcp.set_nodelay(true);
    let tls = TlsAcceptor::from(inner.tls.server.clone())
        .accept(tcp)
        .await
        .map_err(|_| LinkError::Tls)?;
    hello(inner, TlsStream::Server(tls), Expect::Configured).await
}

async fn send<W: AsyncWrite + Unpin>(w: &mut W, frame: &Frame) -> Result<(), LinkError> {
    wire::check(frame).map_err(LinkError::Wire)?;
    let mut buf = Vec::new();
    wire::encode(frame, &mut buf);
    match tokio::time::timeout(WRITE_TIMEOUT, async {
        w.write_all(&buf).await?;
        w.flush().await
    })
    .await
    {
        Ok(Ok(())) => Ok(()),
        Ok(Err(_)) => Err(LinkError::Io),
        Err(_) => Err(LinkError::WriteStalled),
    }
}

/// The dialer sends `Hello` first. The acceptor reads and checks it before
/// sending anything, so a certificate for an unconfigured node learns
/// nothing (not the tables, not the incarnation). Each side answers the
/// other's `Hello` with `HelloAck` and takes the clock offset from the
/// `HelloAck` it gets back, timed from its own `Hello`.
async fn hello(
    inner: &Arc<Inner>,
    mut s: TlsStream<TcpStream>,
    expect: Expect<'_>,
) -> Result<Established, LinkError> {
    let sans = {
        let (_, conn) = s.get_ref();
        conn.peer_certificates()
            .and_then(|c| c.first())
            .map(crate::tls::dns_names)
            .unwrap_or_default()
    };
    let tables = inner.tables();
    let my_hello = |t0: u64| Frame::Hello {
        version: VERSION,
        node: inner.me.to_string(),
        incarnation: inner.incarnation,
        unix_ms: t0,
        tables: tables
            .list
            .iter()
            .take(MAX_TABLES)
            .map(|(name, t)| TableOffer {
                name: name.to_string(),
                digest: t.digest,
            })
            .collect(),
    };
    let dialer = matches!(expect, Expect::Dialed(_));
    let mut t0 = inner.clock.now_ms();
    if dialer {
        send(&mut s, &my_hello(t0)).await?;
    }

    let mut reader = FrameReader::new();
    let Frame::Hello {
        version,
        node,
        incarnation,
        tables: theirs,
        ..
    } = reader.next(&mut s).await?
    else {
        return Err(LinkError::Unexpected);
    };
    // Authenticate the claim before anything else depends on it.
    if !sans.contains(&node) {
        return Err(LinkError::CertName);
    }
    match expect {
        Expect::Dialed(want) if node != want => return Err(LinkError::WrongNode),
        Expect::Configured if node == *inner.me => return Err(LinkError::NotConfigured),
        _ => {}
    }
    let Some((peer, peer_id, stats)) = inner.node(&node) else {
        return Err(LinkError::NotConfigured);
    };
    if version != VERSION {
        return Err(LinkError::Version);
    }
    let mut names = BTreeSet::new();
    if !theirs.iter().all(|t| names.insert(t.name.as_str())) {
        return Err(LinkError::DuplicateTable);
    }
    if !dialer {
        t0 = inner.clock.now_ms();
        send(&mut s, &my_hello(t0)).await?;
    }
    send(
        &mut s,
        &Frame::HelloAck {
            unix_ms: inner.clock.now_ms(),
        },
    )
    .await?;
    let Frame::HelloAck { unix_ms: theirs_ms } = reader.next(&mut s).await? else {
        return Err(LinkError::Unexpected);
    };
    let t1 = inner.clock.now_ms();
    let mid = (i128::from(t0) + i128::from(t1)) / 2;
    let offset_ms = i64::try_from(i128::from(theirs_ms) - mid).unwrap_or(if theirs_ms > t1 {
        i64::MAX
    } else {
        i64::MIN
    });

    let (agreed, refused) = agree(&tables, &theirs);
    Ok(Established {
        stream: s,
        reader,
        peer,
        peer_incarnation: incarnation,
        peer_id,
        stats,
        agreed,
        refused,
        offset_ms,
        generation: tables.generation,
        dialed_here: dialer,
    })
}

/// The tables both sides offered with equal digests, in name order (the same
/// list on both sides), and how many both named with different digests.
fn agree(mine: &Tables, theirs: &[TableOffer]) -> (Vec<(Arc<str>, crate::SharedTable)>, usize) {
    let mut agreed = Vec::new();
    let mut refused = 0;
    for (name, t) in mine.list.iter().take(MAX_TABLES) {
        match theirs.iter().find(|o| *o.name == **name) {
            Some(o) if o.digest == t.digest => agreed.push((name.clone(), t.clone())),
            Some(_) => refused += 1,
            None => {}
        }
    }
    (agreed, refused)
}

/// Runs a registered link until it ends. Returns why it ended.
pub(crate) async fn run(inner: &Arc<Inner>, est: Established, ctl: Arc<LinkCtl>) -> LinkError {
    let Established {
        stream,
        reader,
        peer,
        peer_id,
        peer_incarnation,
        stats,
        agreed,
        ..
    } = est;
    let link = Link {
        inner,
        peer,
        peer_id,
        peer_incarnation,
        stats,
        agreed,
        ctl,
    };
    let (rd, wr) = tokio::io::split(stream);
    tokio::select! {
        e = link.read_loop(rd, reader) => e,
        e = link.write_loop(wr) => e,
        () = link.ctl.close.notified() => LinkError::ClosedHere,
        () = async {
            link.ctl.retire.notified().await;
            tokio::time::sleep(crate::mesh::TIE_BREAK_GRACE).await;
        } => LinkError::ClosedHere,
    }
}

struct Link<'a> {
    inner: &'a Arc<Inner>,
    peer: Arc<str>,
    peer_id: NodeId,
    /// The incarnation in the peer's `Hello`.
    peer_incarnation: u64,
    stats: Arc<PeerStats>,
    agreed: Vec<(Arc<str>, crate::SharedTable)>,
    ctl: Arc<LinkCtl>,
}

/// Frames received in the last second: at most [`MAX_FRAMES_PER_SEC`] in any
/// one-second window, never more (a sliding window over the arrival times of
/// the last 200 frames accepted).
pub(crate) struct FrameBudget {
    times: std::collections::VecDeque<Instant>,
}

impl FrameBudget {
    pub(crate) fn new() -> FrameBudget {
        FrameBudget {
            times: std::collections::VecDeque::with_capacity(MAX_FRAMES_PER_SEC as usize),
        }
    }

    /// Accepts a frame arriving at `now` unless 200 were accepted in the
    /// second before it. `now` never goes backwards (tokio's clock).
    pub(crate) fn take(&mut self, now: Instant) -> bool {
        let max = MAX_FRAMES_PER_SEC as usize;
        if self.times.len() >= max {
            match self.times.front() {
                Some(&oldest) if now.saturating_duration_since(oldest) < Duration::from_secs(1) => {
                    return false;
                }
                _ => {
                    self.times.pop_front();
                }
            }
        }
        self.times.push_back(now);
        true
    }
}

impl Link<'_> {
    async fn read_loop<R: AsyncRead + Unpin>(
        &self,
        mut rd: R,
        mut reader: FrameReader,
    ) -> LinkError {
        let mut budget = FrameBudget::new();
        let mut last = Instant::now();
        loop {
            let frame = match tokio::time::timeout_at(last + SILENCE, reader.next(&mut rd)).await {
                Err(_) => return LinkError::Silent,
                Ok(Err(e)) => return e,
                Ok(Ok(f)) => f,
            };
            last = Instant::now();
            // A retired link is counted and logged nowhere: the status
            // reflects the winning link alone.
            let retired = self.ctl.is_superseded();
            if !retired {
                self.stats.heard(self.inner.since_epoch_ms());
            }
            if !budget.take(last) {
                if !retired && self.inner.logs.allow(&self.peer, Kind::Flood) {
                    tracing::warn!(
                        node = %self.inner.me,
                        peer = %self.peer,
                        "peer flood: more than 200 frames a second, link closed"
                    );
                }
                return LinkError::Flood;
            }
            match frame {
                Frame::Ping => {
                    self.ctl.pong.store(true, Ordering::Relaxed);
                    self.ctl.wake.notify_one();
                }
                Frame::Pong => {}
                Frame::Updates { table, updates } => {
                    let Some((_, t)) = self.agreed.get(usize::from(table)) else {
                        return LinkError::UnknownTable;
                    };
                    // A retired link's updates are dropped: the winning
                    // link carries the same data.
                    if !self.ctl.is_superseded() {
                        self.apply(&t.table, updates);
                    }
                }
                Frame::ResyncDone { table } => {
                    if usize::from(table) >= self.agreed.len() {
                        return LinkError::UnknownTable;
                    }
                }
                Frame::Hello { .. } | Frame::HelloAck { .. } => return LinkError::Unexpected,
            }
        }
    }

    /// Merges a peer's updates. Only origins naming the peer or this node are
    /// taken; anything else is ignored and counted. An origin naming the peer
    /// must not be newer than the process on this link: a peer never holds
    /// counts for a later run of itself. An origin naming this node must not
    /// be newer than this process, for the same reason seen from here: no
    /// later run of this node gave the peer counts while this one links as
    /// the newest. The one honest case is a binary upgrade, where the old
    /// process is sent the new one's counts; it ignores them, and enforces
    /// on its own count and the other nodes' until it exits.
    fn apply(&self, table: &anvil_stick::Table, updates: Vec<WireUpdate>) {
        let mut ignored = 0u64;
        for u in updates {
            let mut aggregate = false;
            let node = if *u.origin_node == *self.peer {
                if u.incarnation > self.peer_incarnation {
                    ignored += 1;
                    continue;
                }
                // Its own count comes under its own incarnation. Anything
                // lower is the one place it keeps for its node's earlier
                // runs, which may hold several of them.
                aggregate = u.incarnation < self.peer_incarnation;
                self.peer_id
            } else if *u.origin_node == *self.inner.me {
                if u.incarnation > self.inner.incarnation {
                    ignored += 1;
                    continue;
                }
                NodeId(0)
            } else {
                ignored += 1;
                continue;
            };
            let Some(counter) = wire::counter_from_wire(u.counter) else {
                ignored += 1;
                continue;
            };
            let update = Update {
                key: Key::from(u.key),
                origin: Origin {
                    node,
                    incarnation: u.incarnation,
                },
                aggregate,
                counter,
                bucket: u.bucket,
                cur: u.cur,
                prev: u.prev,
            };
            match table.merge(&update) {
                Merge::Stored | Merge::Stale => {}
                Merge::TooFarAhead | Merge::OriginsFull | Merge::UnknownCounter => ignored += 1,
            }
        }
        if ignored > 0 {
            self.stats
                .updates_ignored
                .fetch_add(ignored, Ordering::Relaxed);
        }
    }

    async fn write_loop<W: AsyncWrite + Unpin>(&self, mut wr: W) -> LinkError {
        let mut w = Writer {
            next_frame: Instant::now(),
            next_ping: Instant::now() + KEEPALIVE,
        };
        // Every (re)connect starts with a full resync. A link retired by the
        // tie-break sends no table data at all: it only keeps alive until it
        // is closed; the winning link carries the data.
        let mut resync = true;
        loop {
            if self.ctl.resync.swap(false, Ordering::AcqRel) {
                resync = true;
            }
            if self.ctl.is_superseded() {
                resync = false;
                while self.ctl.pop().is_some() {}
            }
            if resync {
                resync = false;
                self.stats.resyncs.fetch_add(1, Ordering::Relaxed);
                if let Err(e) = self.resync(&mut w, &mut wr).await {
                    return e;
                }
            }
            if let Err(e) = self.send_queued(&mut w, &mut wr).await {
                return e;
            }
            if let Err(e) = self.keepalive(&mut w, &mut wr).await {
                return e;
            }
            if self.ctl.resync.load(Ordering::Acquire) {
                continue;
            }
            tokio::select! {
                () = self.ctl.wake.notified() => {}
                () = tokio::time::sleep_until(w.next_ping) => {}
            }
        }
    }

    /// Sends what is queued, through the same pacing as everything else,
    /// until the queue is empty or was dropped for a resync.
    async fn send_queued<W: AsyncWrite + Unpin>(
        &self,
        w: &mut Writer,
        wr: &mut W,
    ) -> Result<(), LinkError> {
        while let Some(chunk) = self.ctl.pop() {
            let Some(idx) = self.agreed.iter().position(|(n, _)| *n == chunk.table) else {
                continue;
            };
            self.send_updates(w, wr, idx, &chunk.updates).await?;
            if self.ctl.resync.load(Ordering::Acquire) {
                break;
            }
        }
        Ok(())
    }

    /// Streams every agreed table: this node's origins (this process's and
    /// its earlier incarnations) and every origin of the peer, 512 updates a
    /// frame, at most one frame per 10 ms, then `ResyncDone`.
    ///
    /// What is queued meanwhile goes out between the snapshot's frames. Left
    /// to wait, a resync longer than the queue's bound would overflow it and
    /// be started over when it ended, and so would the next one, for ever.
    /// Under changes slower than the link, the queue is emptied each time
    /// and the resync still moves on by a frame each time.
    async fn resync<W: AsyncWrite + Unpin>(
        &self,
        w: &mut Writer,
        wr: &mut W,
    ) -> Result<(), LinkError> {
        let mut out = Vec::with_capacity(SNAPSHOT_CHUNK);
        for (idx, (_, t)) in self.agreed.iter().enumerate() {
            let mut cursor = SnapshotCursor::default();
            loop {
                if self.ctl.is_superseded() {
                    // Retired mid-resync: stop; the winner resyncs.
                    return Ok(());
                }
                out.clear();
                let done = t
                    .table
                    .snapshot(self.peer_id, &mut cursor, SNAPSHOT_CHUNK, &mut out);
                let sent = self.send_updates(w, wr, idx, &out).await?;
                self.send_queued(w, wr).await?;
                self.keepalive(w, wr).await?;
                if done {
                    break;
                }
                if !sent {
                    // A chunk that sent no frame (empty, or only long keys)
                    // still yields 10 ms; one that sent a frame was paced by
                    // `flush`.
                    w.pace().await;
                }
            }
            let table = u16::try_from(idx).unwrap_or(u16::MAX);
            w.pace().await;
            send(wr, &Frame::ResyncDone { table }).await?;
        }
        Ok(())
    }

    /// Sends a ping when one is due and a pong when the peer asked.
    async fn keepalive<W: AsyncWrite + Unpin>(
        &self,
        w: &mut Writer,
        wr: &mut W,
    ) -> Result<(), LinkError> {
        if self.ctl.pong.swap(false, Ordering::Relaxed) {
            send(wr, &Frame::Pong).await?;
        }
        if Instant::now() >= w.next_ping {
            send(wr, &Frame::Ping).await?;
            w.next_ping = Instant::now() + KEEPALIVE;
        }
        Ok(())
    }

    /// Packs updates into frames of at most `MAX_UPDATES` and
    /// `UPDATES_BUDGET` bytes, skipping (and counting) keys over `MAX_KEY`.
    async fn send_updates<W: AsyncWrite + Unpin>(
        &self,
        w: &mut Writer,
        wr: &mut W,
        idx: usize,
        updates: &[Update],
    ) -> Result<bool, LinkError> {
        let table = u16::try_from(idx).unwrap_or(u16::MAX);
        let mut sent = false;
        let mut batch: Vec<WireUpdate> = Vec::new();
        let mut bytes = 0usize;
        for u in updates {
            if u.key.as_bytes().len() > MAX_KEY {
                self.inner.long_key_skipped();
                continue;
            }
            let origin_node = if u.origin.node == NodeId(0) {
                self.inner.me.to_string()
            } else if u.origin.node == self.peer_id {
                // A folded place of the peer's node holds its incarnations
                // at or below the label. Named for the process on this
                // link, that process would take it as its own count, beside
                // the earlier runs it holds apart. A later process of the
                // node takes it as an earlier run, which it is.
                if u.aggregate && u.origin.incarnation >= self.peer_incarnation {
                    continue;
                }
                self.peer.to_string()
            } else {
                // Never relay a third node's numbers.
                continue;
            };
            let wu = WireUpdate {
                key: u.key.as_bytes().to_vec(),
                origin_node,
                incarnation: u.origin.incarnation,
                counter: wire::counter_to_wire(u.counter),
                bucket: u.bucket,
                cur: u.cur,
                prev: u.prev,
            };
            let n = wu.encoded_len();
            if batch.len() == MAX_UPDATES || bytes.saturating_add(n) > UPDATES_BUDGET {
                sent |= self.flush(w, wr, table, &mut batch).await?;
                bytes = 0;
            }
            bytes = bytes.saturating_add(n);
            batch.push(wu);
        }
        sent |= self.flush(w, wr, table, &mut batch).await?;
        Ok(sent)
    }

    async fn flush<W: AsyncWrite + Unpin>(
        &self,
        w: &mut Writer,
        wr: &mut W,
        table: u16,
        batch: &mut Vec<WireUpdate>,
    ) -> Result<bool, LinkError> {
        if batch.is_empty() {
            return Ok(false);
        }
        let frame = Frame::Updates {
            table,
            updates: std::mem::take(batch),
        };
        if let Err(e) = wire::check(&frame) {
            // Not reachable with the bounds applied above; never send it.
            if self.inner.logs.allow(&self.peer, Kind::Frame) {
                tracing::warn!(node = %self.inner.me, peer = %self.peer, error = %e,
                    "peer frame not sent: it breaks a wire bound");
            }
            return Ok(false);
        }
        self.keepalive(w, wr).await?;
        w.pace().await;
        send(wr, &frame).await?;
        Ok(true)
    }
}

/// The writer's clocks: frame pacing and the next ping.
struct Writer {
    next_frame: Instant,
    next_ping: Instant,
}

impl Writer {
    async fn pace(&mut self) {
        tokio::time::sleep_until(self.next_frame).await;
        self.next_frame = Instant::now() + FRAME_GAP;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Accepted frames in every one-second window starting at an accepted frame.
    fn most_in_any_second(accepted: &[Instant]) -> usize {
        accepted
            .iter()
            .enumerate()
            .map(|(i, &t)| {
                accepted[i..]
                    .iter()
                    .take_while(|&&u| u.saturating_duration_since(t) < Duration::from_secs(1))
                    .count()
            })
            .max()
            .unwrap_or(0)
    }

    #[test]
    fn a_burst_after_quiet_gets_exactly_200() {
        let base = Instant::now();
        let mut b = FrameBudget::new();
        // A quiet minute, then 400 frames at once.
        let at = base + Duration::from_secs(60);
        let n = (0..400).filter(|_| b.take(at)).count();
        assert_eq!(n, 200);
        // One second after the burst, room again.
        assert!(!b.take(at + Duration::from_millis(999)));
        assert!(b.take(at + Duration::from_secs(1)));
    }

    #[test]
    fn no_one_second_window_passes_200() {
        let base = Instant::now();
        let mut b = FrameBudget::new();
        let mut accepted = Vec::new();
        let mut t = base;
        let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
        for _ in 0..20_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Gaps of 0 to 9 ms, with an occasional quiet stretch of up to 2 s.
            let gap = if x.is_multiple_of(97) {
                x % 2_000
            } else {
                x % 10
            };
            t += Duration::from_millis(gap);
            if b.take(t) {
                accepted.push(t);
            }
        }
        assert!(accepted.len() > 1_000, "the test must accept many frames");
        assert_eq!(most_in_any_second(&accepted), 200);
    }
}
