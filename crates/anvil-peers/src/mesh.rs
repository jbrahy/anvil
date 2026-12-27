//! The mesh: every link of this node, the batcher that feeds them, and the
//! status the admin socket reads.
//!
//! Tasks (all in one `JoinSet`, stopped by `shutdown`, aborted on drop):
//! - the accept loop, and one task per accepted connection. Connections in
//!   their handshake are capped by source: [`PENDING_PER_NODE_IP`] for each
//!   configured node's IP, and [`PENDING_OTHERS`] shared by every other
//!   source, so a stranger can never take a configured node's slots;
//! - one dial loop per node. The lower name dials first; a higher-named
//!   process that has had no link to a node for [`FALLBACK_DIAL_AFTER`]
//!   dials too (the new process during a binary upgrade of the higher node,
//!   while the lower node is still linked to the old one). Once a link it
//!   dialed itself has ended, a higher-named process does not wait that
//!   long again: it redials with the redial delay, as the lower name does.
//!   A loop dials only while this node has no link to that node;
//! - the pump, which every 100 ms takes each table's changes once and fans
//!   them out to every Up link's bounded queue.
//!
//! Locks are std mutexes, never held across an `.await`. Order: `state`, then
//! `tasks` or a link's `queue`; nothing takes `state` while holding another.

use crate::link::{self, Established, HANDSHAKE_TIMEOUT, LinkError};
use crate::tls::PeerTls;
use crate::wire::MAX_KEY;
use anvil_stick::{Clock, NodeId, Table, Update, WallClock};
use std::collections::{BTreeMap, HashMap, VecDeque};
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicI64, AtomicU8, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Notify, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;

/// How often changed entries are taken and queued.
const BATCH_INTERVAL: Duration = Duration::from_millis(100);
/// Most updates queued for one link; past it the queue is dropped and the
/// link resyncs.
const QUEUE_MAX: usize = 65_536;
/// Updates taken from a table per `take_changed` call: one frame's worth.
const TAKE_MAX: usize = 512;
/// Most `take_changed` calls per table per batch (65,536 updates).
const TAKES_PER_BATCH: usize = 128;
/// Connections from one configured node's IP allowed in their handshake at
/// once. Honest, it has at most one (two during a binary upgrade).
const PENDING_PER_NODE_IP: usize = 2;
/// Connections from every other source allowed in their handshake at once,
/// together. Kept for a node reached through NAT, whose source is not its
/// configured address.
const PENDING_OTHERS: usize = 4;
/// Live links from one node: two processes of it during a binary upgrade.
const LINKS_PER_NODE: usize = 2;
/// Most node ids handed out in this process (`NodeId` is a `u8`; 0 is this node).
const MAX_NODE_ID: u8 = u8::MAX;
/// A higher-named process with no link to a node for this long dials it. The
/// wait is not repeated after a link this process dialed itself has ended.
const FALLBACK_DIAL_AFTER: Duration = Duration::from_secs(3);
/// How often a dial loop checks whether it is needed.
const DIAL_POLL: Duration = Duration::from_millis(100);
/// How long a link that lost the tie-break stays open before this side
/// closes it, so that both sides have retired it before either closes it.
pub(crate) const TIE_BREAK_GRACE: Duration = Duration::from_secs(2);
/// Most retired links (losers of the tie-break, in their grace period) per
/// node. A loser that arrives while one is retired is closed at once.
const MAX_RETIRED_PER_NODE: usize = 1;
/// A dialed link that stayed up this long resets the dial backoff; one that
/// ends sooner (a peer that completes the hello and closes) does not.
const STABLE_LINK: Duration = Duration::from_secs(10);
const BACKOFF_FIRST: Duration = Duration::from_millis(250);
const BACKOFF_CAP: Duration = Duration::from_secs(10);
/// One log line per peer per kind in this long.
const LOG_EVERY: Duration = Duration::from_secs(10);
/// How long `shutdown` waits for tasks before aborting them.
const SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// What the mesh is started with.
pub struct MeshConfig {
    /// This node's name.
    pub me: String,
    /// Unix milliseconds at process start; never changes on reload.
    pub incarnation: u64,
    pub tls: PeerTls,
    /// The other nodes and their peers listeners. `me`, if listed, is skipped.
    pub nodes: BTreeMap<String, SocketAddr>,
    pub tables: BTreeMap<String, SharedTable>,
    /// The clock for the hello's time and the offset; [`WallClock`] from
    /// [`MeshConfig::new`]. Tests inject another.
    pub clock: Arc<dyn Clock>,
    /// Most updates queued per link; 65,536 from [`MeshConfig::new`]. Tests
    /// lower it; production keeps the default. `Mesh::start` clamps it to
    /// 65,536, so it can never be raised.
    pub queue_max: usize,
    /// How long a higher-named process waits without a link before it dials;
    /// 3 s from [`MeshConfig::new`]. Not waited again after a link it dialed
    /// itself has ended. Tests shorten it; production keeps the default.
    pub fallback_dial_after: Duration,
    /// TLS handshake plus hello, either side; 5 s from [`MeshConfig::new`].
    /// Tests lengthen it; production keeps the default.
    pub handshake_timeout: Duration,
}

impl MeshConfig {
    /// A config with the wall clock.
    pub fn new(
        me: String,
        incarnation: u64,
        tls: PeerTls,
        nodes: BTreeMap<String, SocketAddr>,
        tables: BTreeMap<String, SharedTable>,
    ) -> MeshConfig {
        MeshConfig {
            me,
            incarnation,
            tls,
            nodes,
            tables,
            clock: Arc::new(WallClock),
            queue_max: QUEUE_MAX,
            fallback_dial_after: FALLBACK_DIAL_AFTER,
            handshake_timeout: HANDSHAKE_TIMEOUT,
        }
    }
}

/// A shared table as the mesh sees it.
#[derive(Clone)]
pub struct SharedTable {
    pub table: Arc<Table>,
    /// `table_digest` of the table's definition; peers exchange the table
    /// only when theirs is equal.
    pub digest: [u8; 32],
    /// The table's shortest rate window, for the clock offset warning.
    pub shortest_window_ms: u64,
}

impl SharedTable {
    fn same(&self, other: &SharedTable) -> bool {
        Arc::ptr_eq(&self.table, &other.table)
            && self.digest == other.digest
            && self.shortest_window_ms == other.shortest_window_ms
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LinkState {
    /// Dialing or in the handshake.
    Connecting,
    Up,
    /// Not connected: waiting to redial, or (toward a lower-named node,
    /// which dials first) waiting to be dialed or for the fallback dial.
    Down,
}

/// One peer, for `show-peers`. Numbers and node names only.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerStatus {
    pub node: String,
    pub state: LinkState,
    /// Since any frame was last received from the node; `None` if never.
    pub since_last_message_ms: Option<u64>,
    /// The node's clock minus this one's, measured at the last hello.
    pub clock_offset_ms: Option<i64>,
    /// Updates queued for the node.
    pub queue: usize,
    /// Full resyncs this node started toward the node (every connect, and
    /// every queue overflow).
    pub resyncs: u64,
    /// Tables exchanged, as agreed at the last hello.
    pub tables_agreed: usize,
    /// Tables both name with different definitions, at the last hello.
    pub tables_refused: usize,
    /// Updates received and not applied: a third node's origin, a later
    /// incarnation of the sender than the one on the link or of this node
    /// than this process, an unknown counter, too far ahead, or no room for
    /// another origin.
    pub updates_ignored: u64,
    /// Links to the node that ended.
    pub disconnects: u64,
}

/// Owns every task of the peer links. Dropping it aborts them; `shutdown`
/// stops them and waits.
pub struct Mesh {
    inner: Arc<Inner>,
}

/// Log kinds, each rate-limited per peer.
#[derive(Clone, Copy, PartialEq, Eq, Hash, Debug)]
pub(crate) enum Kind {
    Refused,
    Dial,
    Lost,
    Flood,
    Clock,
    Overflow,
    Tables,
    KeyTooLong,
    Frame,
    Ids,
}

/// At most one log line per (peer, kind) per [`LOG_EVERY`]. Peers are
/// configured node names or "unknown", so the map stays small.
pub(crate) struct LogLimiter(Mutex<HashMap<(Arc<str>, Kind), Instant>>);

impl LogLimiter {
    pub(crate) fn allow(&self, peer: &str, kind: Kind) -> bool {
        let now = Instant::now();
        let mut m = lock(&self.0);
        match m.get_mut(&(Arc::from(peer), kind)) {
            Some(at) if now.saturating_duration_since(*at) < LOG_EVERY => false,
            Some(at) => {
                *at = now;
                true
            }
            None => {
                m.insert((Arc::from(peer), kind), now);
                true
            }
        }
    }
}

/// Per-node counters. They outlive links and only ever rise.
#[derive(Default)]
pub(crate) struct PeerStats {
    /// The dial loop's state while no link is up: 0 Down, 1 Connecting.
    dialing: AtomicU8,
    /// Milliseconds since the mesh's epoch, plus one; 0 means never.
    last_heard: AtomicU64,
    has_offset: AtomicBool,
    offset: AtomicI64,
    pub(crate) resyncs: AtomicU64,
    pub(crate) updates_ignored: AtomicU64,
    disconnects: AtomicU64,
    agreed: AtomicUsize,
    refused: AtomicUsize,
}

impl PeerStats {
    pub(crate) fn heard(&self, since_epoch_ms: u64) {
        self.last_heard
            .store(since_epoch_ms.saturating_add(1), Ordering::Relaxed);
    }

    fn set_dialing(&self, on: bool) {
        self.dialing.store(u8::from(on), Ordering::Relaxed);
    }
}

/// A chunk of one table's changes, shared by every link it is queued for.
pub(crate) struct Chunk {
    pub(crate) table: Arc<str>,
    /// The tables generation it was taken under; a link of another
    /// generation never gets it, so a replaced table's changes cannot be sent
    /// as the new table's.
    generation: u64,
    pub(crate) updates: Arc<[Update]>,
}

#[derive(Default)]
struct Queue {
    chunks: VecDeque<Chunk>,
    len: usize,
}

/// The handle the mesh keeps for a live link.
pub(crate) struct LinkCtl {
    peer: Arc<str>,
    /// Names of the agreed tables.
    agreed: Vec<Arc<str>>,
    /// The tables generation the link agreed under.
    generation: u64,
    queue: Mutex<Queue>,
    /// Wakes the writer: a chunk was queued, a pong is due, or a resync.
    pub(crate) wake: Notify,
    /// Asks the link to end.
    pub(crate) close: Notify,
    pub(crate) resync: AtomicBool,
    pub(crate) pong: AtomicBool,
    /// Lost the tie-break: no longer in the node's links, closed after
    /// [`TIE_BREAK_GRACE`] (or by the peer), counted and logged nowhere.
    superseded: AtomicBool,
    /// Starts the grace period of a superseded link.
    pub(crate) retire: Notify,
}

impl LinkCtl {
    fn supersede(&self) {
        self.superseded.store(true, Ordering::Release);
        self.retire.notify_one();
    }

    pub(crate) fn is_superseded(&self) -> bool {
        self.superseded.load(Ordering::Acquire)
    }
}

impl LinkCtl {
    fn agrees(&self, chunk: &Chunk) -> bool {
        chunk.generation == self.generation && self.agreed.contains(&chunk.table)
    }

    /// Queues a chunk. Past `max` updates (the mesh's `queue_max`) the queue
    /// is dropped and the link marked for a full resync; returns true then.
    fn push(&self, chunk: Chunk, max: usize) -> bool {
        let mut q = lock(&self.queue);
        let n = chunk.updates.len();
        if q.len.saturating_add(n) > max {
            q.chunks.clear();
            q.len = 0;
            self.resync.store(true, Ordering::Release);
            return true;
        }
        q.len += n;
        q.chunks.push_back(chunk);
        false
    }

    pub(crate) fn pop(&self) -> Option<Chunk> {
        let mut q = lock(&self.queue);
        let c = q.chunks.pop_front()?;
        q.len = q.len.saturating_sub(c.updates.len());
        Some(c)
    }

    fn len(&self) -> usize {
        lock(&self.queue).len
    }
}

/// The tables, replaced whole on reconfigure. A link agrees on a list at its
/// hello and is restarted when the generation changes.
pub(crate) struct Tables {
    pub(crate) generation: u64,
    pub(crate) list: Vec<(Arc<str>, SharedTable)>,
}

struct LinkReg {
    serial: u64,
    incarnation: u64,
    /// Dialed by the lower name of the pair (the normal direction).
    lower_dialed: bool,
    ctl: Arc<LinkCtl>,
    agreed: usize,
    refused: usize,
    offset_ms: i64,
}

struct NodeEntry {
    name: Arc<str>,
    id: NodeId,
    addr: SocketAddr,
    stats: Arc<PeerStats>,
    /// Stops this node's dial loop (every node has one; see the module doc).
    dialer: Option<Arc<Notify>>,
    links: Vec<LinkReg>,
    /// Links retired by the tie-break, still in their grace period: at most
    /// [`MAX_RETIRED_PER_NODE`]; each leaves when its guard drops.
    retired: Vec<(u64, Arc<LinkCtl>)>,
}

impl NodeEntry {
    /// Retires `ctl` (serial `serial`); past the bound the oldest retired
    /// link is closed at once (still quietly: it is superseded).
    fn retire(&mut self, serial: u64, ctl: Arc<LinkCtl>) {
        ctl.supersede();
        self.retired.push((serial, ctl));
        while self.retired.len() > MAX_RETIRED_PER_NODE {
            let (_, old) = self.retired.remove(0);
            old.close.notify_one();
        }
    }
}

struct State {
    stopped: bool,
    nodes: BTreeMap<Arc<str>, NodeEntry>,
    /// Every name ever given an id; ids are never reused in this process, so
    /// an origin a table still holds always means the node it was given for.
    ids: HashMap<Arc<str>, NodeId>,
    next_id: u8,
    tables: Arc<Tables>,
}

pub(crate) struct Inner {
    pub(crate) me: Arc<str>,
    pub(crate) incarnation: u64,
    pub(crate) clock: Arc<dyn Clock>,
    queue_max: usize,
    fallback_dial_after: Duration,
    handshake_timeout: Duration,
    pub(crate) tls: PeerTls,
    pub(crate) logs: LogLimiter,
    state: Mutex<State>,
    tasks: Mutex<Option<JoinSet<()>>>,
    handle: tokio::runtime::Handle,
    shutdown: watch::Sender<bool>,
    epoch: Instant,
    serial: AtomicU64,
    long_key_skips: AtomicU64,
    pending: Mutex<Pending>,
}

fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

fn tables_from(generation: u64, map: BTreeMap<String, SharedTable>) -> Arc<Tables> {
    Arc::new(Tables {
        generation,
        list: map.into_iter().map(|(n, t)| (Arc::from(n), t)).collect(),
    })
}

impl Inner {
    pub(crate) fn tables(&self) -> Arc<Tables> {
        lock(&self.state).tables.clone()
    }

    /// A configured node other than this one: its name, id and counters.
    pub(crate) fn node(&self, name: &str) -> Option<(Arc<str>, NodeId, Arc<PeerStats>)> {
        let st = lock(&self.state);
        let n = st.nodes.get(name)?;
        Some((n.name.clone(), n.id, n.stats.clone()))
    }

    pub(crate) fn since_epoch_ms(&self) -> u64 {
        u64::try_from(self.epoch.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    /// One update skipped for a key over 256 bytes.
    pub(crate) fn long_key_skipped(&self) {
        let n = self.long_key_skips.fetch_add(1, Ordering::Relaxed);
        if self.logs.allow("all", Kind::KeyTooLong) {
            tracing::warn!(node = %self.me, count = n.saturating_add(1),
                "peer update not sent: key longer than 256 bytes");
        }
    }

    fn stop_rx(&self) -> watch::Receiver<bool> {
        self.shutdown.subscribe()
    }

    /// Spawns onto the mesh's runtime, unless the mesh has stopped.
    fn spawn(&self, fut: impl std::future::Future<Output = ()> + Send + 'static) {
        let mut tasks = lock(&self.tasks);
        if let Some(set) = tasks.as_mut() {
            while set.try_join_next().is_some() {}
            set.spawn_on(fut, &self.handle);
        }
    }

    /// Spawns the dial loop for `name`; returns its stop signal.
    fn spawn_dialer(self: &Arc<Self>, name: Arc<str>, addr: SocketAddr) -> Arc<Notify> {
        let stop = Arc::new(Notify::new());
        let inner = self.clone();
        let s = stop.clone();
        self.spawn(async move { inner.dial_loop(name, addr, s).await });
        stop
    }

    /// Adds `name` with a fresh entry; `None` (logged) when ids ran out.
    fn add_node(self: &Arc<Self>, st: &mut State, name: &str, addr: SocketAddr) {
        if *name == *self.me {
            return;
        }
        let name: Arc<str> = Arc::from(name);
        let id = match st.ids.get(&name) {
            Some(id) => *id,
            None => {
                if st.next_id == MAX_NODE_ID {
                    if self.logs.allow("all", Kind::Ids) {
                        tracing::warn!(node = %self.me, peer = %name,
                            "peer not added: 255 node names used in this process; restart to reuse");
                    }
                    return;
                }
                st.next_id += 1;
                let id = NodeId(st.next_id);
                st.ids.insert(name.clone(), id);
                id
            }
        };
        let dialer = Some(self.spawn_dialer(name.clone(), addr));
        st.nodes.insert(
            name.clone(),
            NodeEntry {
                name,
                id,
                addr,
                stats: Arc::new(PeerStats::default()),
                dialer,
                links: Vec::new(),
                retired: Vec::new(),
            },
        );
    }

    /// Registers a link that finished its hello, so the pump queues for it
    /// before its first snapshot. `None` if the node went or the tables
    /// changed meanwhile, or the mesh stopped.
    fn register(self: &Arc<Self>, est: &Established) -> Option<(Arc<LinkCtl>, LinkGuard)> {
        let mut st = lock(&self.state);
        if st.stopped || st.tables.generation != est.generation {
            return None;
        }
        let node = st.nodes.get_mut(&*est.peer)?;
        let ctl = Arc::new(LinkCtl {
            peer: est.peer.clone(),
            agreed: est.agreed.iter().map(|(n, _)| n.clone()).collect(),
            generation: est.generation,
            queue: Mutex::new(Queue::default()),
            wake: Notify::new(),
            close: Notify::new(),
            resync: AtomicBool::new(false),
            pong: AtomicBool::new(false),
            superseded: AtomicBool::new(false),
            retire: Notify::new(),
        });
        // Two links between the same two processes (same peer incarnation):
        // - Same direction: the process reconnected; the old link is stale
        //   and closes now.
        // - Opposite directions (both dialed, e.g. a slow first dial and the
        //   higher name's fallback): the link dialed by the lower name wins on
        //   both sides. Each side decides alone from facts both sides hold
        //   after the hello (who dialed, both incarnations), and each retires
        //   only the higher-dialed link, only once a lower-dialed link of the
        //   same pair is registered there. The retired link leaves `links`
        //   at once and is closed after `TIE_BREAK_GRACE`, so the other side
        //   has retired it too before it sees the close; neither side counts
        //   or logs it. The winner is never retired, so the pair is never
        //   left without a link by the tie-break.
        // - At most `MAX_RETIRED_PER_NODE` retired links per node: a loser
        //   that arrives while one is retired is closed at once, quietly. A
        //   retired link sends no table data and merges nothing it receives.
        let lower_dialed = if est.dialed_here {
            *self.me < *est.peer
        } else {
            *est.peer < *self.me
        };
        let mut loses = false;
        let mut beaten = Vec::new();
        node.links.retain(|l| {
            if l.incarnation != est.peer_incarnation {
                return true;
            }
            if l.lower_dialed == lower_dialed {
                l.ctl.close.notify_one();
                false
            } else if lower_dialed {
                beaten.push((l.serial, l.ctl.clone()));
                false
            } else {
                loses = true;
                true
            }
        });
        for (serial, c) in beaten {
            node.retire(serial, c);
        }
        if loses && node.retired.len() >= MAX_RETIRED_PER_NODE {
            // A loser while one is already retired: closed at once, quietly.
            return None;
        }
        let serial = self.serial.fetch_add(1, Ordering::Relaxed);
        let guard = LinkGuard {
            inner: self.clone(),
            peer: est.peer.clone(),
            serial,
        };
        if loses {
            node.retire(serial, ctl.clone());
            return Some((ctl, guard));
        }
        // A third process of one node replaces the oldest.
        while node.links.len() >= LINKS_PER_NODE {
            let Some(oldest) = node
                .links
                .iter()
                .enumerate()
                .min_by_key(|(_, l)| l.incarnation)
                .map(|(i, _)| i)
            else {
                break;
            };
            node.links.remove(oldest).ctl.close.notify_one();
        }
        node.links.push(LinkReg {
            serial,
            incarnation: est.peer_incarnation,
            lower_dialed,
            ctl: ctl.clone(),
            agreed: est.agreed.len(),
            refused: est.refused,
            offset_ms: est.offset_ms,
        });
        let s = &est.stats;
        s.agreed.store(est.agreed.len(), Ordering::Relaxed);
        s.refused.store(est.refused, Ordering::Relaxed);
        s.offset.store(est.offset_ms, Ordering::Relaxed);
        s.has_offset.store(true, Ordering::Relaxed);
        s.heard(self.since_epoch_ms());
        Some((ctl, guard))
    }

    /// Whether any link to `name` is registered (superseded ones are not).
    fn has_links(&self, name: &str) -> bool {
        lock(&self.state)
            .nodes
            .get(name)
            .is_some_and(|n| !n.links.is_empty())
    }

    /// Registers and runs an established link until it ends.
    async fn run_link(self: &Arc<Self>, est: Established) {
        let Some((ctl, guard)) = self.register(&est) else {
            return;
        };
        let peer = est.peer.clone();
        let stats = est.stats.clone();
        if !ctl.superseded.load(Ordering::Acquire) {
            self.after_hello(&est);
        }
        let why = link::run(self, est, ctl.clone()).await;
        drop(guard);
        if ctl.superseded.load(Ordering::Acquire) {
            // Lost the tie-break: a quiet close, not a disconnect.
            return;
        }
        stats.disconnects.fetch_add(1, Ordering::Relaxed);
        if !matches!(why, LinkError::ClosedHere | LinkError::Flood)
            && self.logs.allow(&peer, Kind::Lost)
        {
            tracing::warn!(node = %self.me, peer = %peer, reason = %why, "peer link lost");
        }
    }

    /// The offset warning and the table mismatch line, once per link.
    fn after_hello(&self, est: &Established) {
        let shortest = est
            .agreed
            .iter()
            .map(|(_, t)| t.shortest_window_ms)
            .min()
            .or_else(|| {
                self.tables()
                    .list
                    .iter()
                    .map(|(_, t)| t.shortest_window_ms)
                    .min()
            });
        if let Some(w) = shortest {
            let limit = w / 10;
            if est.offset_ms.unsigned_abs() > limit && self.logs.allow(&est.peer, Kind::Clock) {
                tracing::warn!(node = %self.me, peer = %est.peer, offset_ms = est.offset_ms,
                    limit_ms = limit,
                    "peer clock offset above a tenth of the shortest shared window; synchronize the clocks");
            }
        }
        if est.refused > 0 && self.logs.allow(&est.peer, Kind::Tables) {
            tracing::warn!(node = %self.me, peer = %est.peer, refused = est.refused,
                "peer tables not exchanged: definitions differ");
        }
    }

    async fn dial_loop(self: Arc<Self>, name: Arc<str>, addr: SocketAddr, stop: Arc<Notify>) {
        let mut shutdown = self.stop_rx();
        let Some((_, _, stats)) = self.node(&name) else {
            return;
        };
        // The lower name dials first; a higher-named process only after
        // FALLBACK_DIAL_AFTER with no link. Either dials only while there is
        // no link to the node.
        //
        // `lonely_since` is cleared only here, while this loop polls and sees
        // a link. During a link this loop dialed itself it waits in
        // `run_link`, so when that link ends the old time is still set and
        // the fallback wait is already over: a higher-named process then
        // redials after the redial delay alone. That is deliberate. The wait
        // exists to give the lower name the first dial; a fallback dial that
        // became the link shows the lower name's dial does not get here (its
        // address for this node is wrong or filtered, or it is still linked
        // to this node's old process), so waiting again would only leave the
        // pair without counts for that long at every reconnect. If the lower
        // name dials at the same moment after all, the tie-break keeps one
        // connection. Pinned by `a_higher_name_redials_its_own_link_at_once`.
        let first = *self.me < *name;
        let mut backoff = BACKOFF_FIRST;
        let mut lonely_since: Option<Instant> = None;
        loop {
            loop {
                if self.has_links(&name) {
                    lonely_since = None;
                    backoff = BACKOFF_FIRST;
                } else {
                    let since = *lonely_since.get_or_insert_with(Instant::now);
                    if first || since.elapsed() >= self.fallback_dial_after {
                        break;
                    }
                }
                tokio::select! {
                    () = tokio::time::sleep(DIAL_POLL) => {}
                    () = stop.notified() => return,
                    _ = shutdown.wait_for(|s| *s) => return,
                }
            }
            stats.set_dialing(true);
            let attempt =
                tokio::time::timeout(self.handshake_timeout, link::dial(&self, &name, addr));
            let res = tokio::select! {
                r = attempt => r.unwrap_or(Err(LinkError::Timeout)),
                () = stop.notified() => return,
                _ = shutdown.wait_for(|s| *s) => return,
            };
            match res {
                Ok(est) => {
                    stats.set_dialing(false);
                    let up = Instant::now();
                    tokio::select! {
                        () = self.run_link(est) => {}
                        () = stop.notified() => return,
                        _ = shutdown.wait_for(|s| *s) => return,
                    }
                    backoff = backoff_after_link(backoff, up.elapsed());
                }
                Err(e) => {
                    if self.logs.allow(&name, Kind::Dial) {
                        tracing::warn!(node = %self.me, peer = %name, reason = %e, "peer dial failed");
                    }
                }
            }
            stats.set_dialing(false);
            tokio::select! {
                () = tokio::time::sleep(jitter(backoff)) => {}
                () = stop.notified() => return,
                _ = shutdown.wait_for(|s| *s) => return,
            }
            backoff = doubled(backoff);
        }
    }

    async fn accept_loop(self: Arc<Self>, listener: TcpListener) {
        let mut shutdown = self.stop_rx();
        loop {
            let tcp = tokio::select! {
                r = listener.accept() => r,
                _ = shutdown.wait_for(|s| *s) => return,
            };
            let Ok((tcp, from)) = tcp else {
                // Out of descriptors or similar: do not spin.
                tokio::select! {
                    () = tokio::time::sleep(Duration::from_millis(100)) => {}
                    _ = shutdown.wait_for(|s| *s) => return,
                }
                continue;
            };
            let Some(permit) = self.admit(from.ip()) else {
                if self.logs.allow("unknown", Kind::Refused) {
                    tracing::warn!(node = %self.me, peer = "unknown",
                        reason = "too many handshakes at once from this source", "peer refused");
                }
                continue;
            };
            let inner = self.clone();
            self.spawn(async move { inner.incoming(tcp, permit).await });
        }
    }

    /// A handshake slot for a connection from `ip`: a configured node's IP
    /// draws on its own allowance, anything else on the shared one.
    fn admit(self: &Arc<Self>, ip: IpAddr) -> Option<Slot> {
        let ip = ip.to_canonical();
        let node_ip = {
            let st = lock(&self.state);
            st.nodes.values().any(|n| n.addr.ip().to_canonical() == ip)
        };
        let key = node_ip.then_some(ip);
        lock(&self.pending).admit(key).then(|| Slot {
            inner: self.clone(),
            key,
        })
    }

    async fn incoming(self: Arc<Self>, tcp: TcpStream, permit: Slot) {
        let mut shutdown = self.stop_rx();
        let res = tokio::select! {
            r = tokio::time::timeout(self.handshake_timeout, link::accept(&self, tcp)) => {
                r.unwrap_or(Err(LinkError::Timeout))
            }
            _ = shutdown.wait_for(|s| *s) => return,
        };
        drop(permit);
        match res {
            Ok(est) => {
                tokio::select! {
                    () = self.run_link(est) => {}
                    _ = shutdown.wait_for(|s| *s) => {}
                }
            }
            Err(e) => {
                // Before the name is authenticated every refusal counts as
                // one peer, "unknown", so a stranger cannot flood the log.
                if self.logs.allow("unknown", Kind::Refused) {
                    tracing::warn!(node = %self.me, peer = "unknown", reason = %e, "peer refused");
                }
            }
        }
    }

    /// Every batch interval: take each table's changes once and queue them for
    /// every link that agreed on the table.
    async fn pump(self: Arc<Self>) {
        let mut shutdown = self.stop_rx();
        let mut tick = tokio::time::interval(BATCH_INTERVAL);
        tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
        let mut out: Vec<Update> = Vec::with_capacity(TAKE_MAX);
        loop {
            tokio::select! {
                _ = tick.tick() => {}
                _ = shutdown.wait_for(|s| *s) => return,
            }
            let tables = self.tables();
            let mut chunks = Vec::new();
            for (name, t) in &tables.list {
                for _ in 0..TAKES_PER_BATCH {
                    out.clear();
                    t.table.take_changed(TAKE_MAX, &mut out);
                    if out.is_empty() {
                        break;
                    }
                    let before = out.len();
                    out.retain(|u| u.key.as_bytes().len() <= MAX_KEY);
                    for _ in out.len()..before {
                        self.long_key_skipped();
                    }
                    if !out.is_empty() {
                        chunks.push(Chunk {
                            table: name.clone(),
                            generation: tables.generation,
                            updates: Arc::from(std::mem::take(&mut out)),
                        });
                    }
                }
            }
            if chunks.is_empty() {
                continue;
            }
            // Links are read after the take: a link registered before it gets
            // these chunks, one registered after it sees them in its snapshot.
            let links: Vec<Arc<LinkCtl>> = {
                let st = lock(&self.state);
                st.nodes
                    .values()
                    .flat_map(|n| n.links.iter().map(|l| l.ctl.clone()))
                    .collect()
            };
            for l in &links {
                let mut overflowed = false;
                for c in chunks.iter().filter(|c| l.agrees(c)) {
                    overflowed |= l.push(
                        Chunk {
                            table: c.table.clone(),
                            generation: c.generation,
                            updates: c.updates.clone(),
                        },
                        self.queue_max,
                    );
                }
                if overflowed && self.logs.allow(&l.peer, Kind::Overflow) {
                    tracing::warn!(node = %self.me, peer = %l.peer, limit = self.queue_max,
                        "peer send queue overflow: queue dropped, full resync");
                }
                l.wake.notify_one();
            }
        }
    }
}

/// Connections in their handshake, by source.
#[derive(Default)]
pub(crate) struct Pending {
    /// Per configured node IP; an entry goes when its count reaches 0, so
    /// there are never more entries than node IPs with a handshake open.
    nodes: HashMap<IpAddr, usize>,
    others: usize,
}

impl Pending {
    /// `Some(ip)` for a configured node's IP, `None` for any other source.
    pub(crate) fn admit(&mut self, key: Option<IpAddr>) -> bool {
        match key {
            Some(ip) => {
                let n = self.nodes.entry(ip).or_insert(0);
                if *n >= PENDING_PER_NODE_IP {
                    return false;
                }
                *n += 1;
            }
            None => {
                if self.others >= PENDING_OTHERS {
                    return false;
                }
                self.others += 1;
            }
        }
        true
    }

    pub(crate) fn release(&mut self, key: Option<IpAddr>) {
        match key {
            Some(ip) => {
                if let Some(n) = self.nodes.get_mut(&ip) {
                    *n = n.saturating_sub(1);
                    if *n == 0 {
                        self.nodes.remove(&ip);
                    }
                }
            }
            None => self.others = self.others.saturating_sub(1),
        }
    }
}

/// One admitted handshake; frees its place when dropped.
struct Slot {
    inner: Arc<Inner>,
    key: Option<IpAddr>,
}

impl Drop for Slot {
    fn drop(&mut self) {
        lock(&self.inner.pending).release(self.key);
    }
}

/// Removes a link's registration when the link ends.
struct LinkGuard {
    inner: Arc<Inner>,
    peer: Arc<str>,
    serial: u64,
}

impl Drop for LinkGuard {
    fn drop(&mut self) {
        let mut st = lock(&self.inner.state);
        if let Some(n) = st.nodes.get_mut(&self.peer) {
            n.links.retain(|l| l.serial != self.serial);
            n.retired.retain(|(s, _)| *s != self.serial);
        }
    }
}

/// The backoff after a dialed link ended: back to the first step only if the
/// link stayed up for [`STABLE_LINK`]; a peer that completes the hello and
/// closes keeps the backoff growing.
fn backoff_after_link(current: Duration, up_for: Duration) -> Duration {
    if up_for >= STABLE_LINK {
        BACKOFF_FIRST
    } else {
        current
    }
}

fn doubled(d: Duration) -> Duration {
    (d * 2).min(BACKOFF_CAP)
}

/// A delay in `[d / 2, d]`, from std's randomly seeded hasher.
fn jitter(d: Duration) -> Duration {
    let r = std::collections::hash_map::RandomState::new().hash_one(Instant::now());
    let half = d / 2;
    let span = u64::try_from(half.as_millis())
        .unwrap_or(0)
        .saturating_add(1);
    half + Duration::from_millis(r % span)
}

fn close_node(n: &NodeEntry) {
    if let Some(d) = &n.dialer {
        d.notify_one();
    }
    for l in &n.links {
        l.ctl.close.notify_one();
    }
    for (_, c) in &n.retired {
        c.close.notify_one();
    }
}

impl Mesh {
    /// Takes an already-bound listener (bound before the sandbox). Spawns the
    /// accept loop, the pump and one dial loop per configured node (the lower
    /// name dials first; a higher-named process dials only after
    /// `fallback_dial_after` without a link), on the current tokio runtime.
    /// `cfg.queue_max` is clamped to 65,536: tests may only lower it.
    pub fn start(listener: TcpListener, cfg: MeshConfig) -> Mesh {
        let (shutdown, _) = watch::channel(false);
        let inner = Arc::new(Inner {
            me: Arc::from(cfg.me),
            incarnation: cfg.incarnation,
            clock: cfg.clock,
            queue_max: cfg.queue_max.min(QUEUE_MAX),
            fallback_dial_after: cfg.fallback_dial_after,
            handshake_timeout: cfg.handshake_timeout,
            tls: cfg.tls,
            logs: LogLimiter(Mutex::new(HashMap::new())),
            state: Mutex::new(State {
                stopped: false,
                nodes: BTreeMap::new(),
                ids: HashMap::new(),
                next_id: 0,
                tables: tables_from(0, cfg.tables),
            }),
            tasks: Mutex::new(Some(JoinSet::new())),
            handle: tokio::runtime::Handle::current(),
            shutdown,
            epoch: Instant::now(),
            serial: AtomicU64::new(0),
            long_key_skips: AtomicU64::new(0),
            pending: Mutex::new(Pending::default()),
        });
        {
            let mut st = lock(&inner.state);
            for (name, addr) in cfg.nodes {
                inner.add_node(&mut st, &name, addr);
            }
        }
        let i = inner.clone();
        inner.spawn(async move { i.accept_loop(listener).await });
        let i = inner.clone();
        inner.spawn(async move { i.pump().await });
        Mesh { inner }
    }

    /// Reload: nodes added or removed, tables added, removed or replaced.
    /// Links to unchanged nodes stay up while the tables are unchanged; any
    /// change to the tables restarts every link (a new hello agrees on the new
    /// list and resyncs).
    pub fn reconfigure(
        &self,
        nodes: BTreeMap<String, SocketAddr>,
        tables: BTreeMap<String, SharedTable>,
    ) {
        let inner = &self.inner;
        let mut st = lock(&inner.state);
        if st.stopped {
            return;
        }
        let gone: Vec<Arc<str>> = st
            .nodes
            .keys()
            .filter(|n| !nodes.contains_key(&***n))
            .cloned()
            .collect();
        for name in gone {
            if let Some(n) = st.nodes.remove(&name) {
                close_node(&n);
            }
        }
        for (name, addr) in nodes {
            match st.nodes.get_mut(name.as_str()) {
                Some(n) if n.addr == addr => {}
                Some(n) => {
                    n.addr = addr;
                    if let Some(d) = n.dialer.take() {
                        d.notify_one();
                        n.dialer = Some(inner.spawn_dialer(n.name.clone(), addr));
                    }
                }
                None => inner.add_node(&mut st, &name, addr),
            }
        }
        let same = st.tables.list.len() == tables.len()
            && st
                .tables
                .list
                .iter()
                .zip(tables.iter())
                .all(|((n1, t1), (n2, t2))| **n1 == **n2 && t1.same(t2));
        if !same {
            let generation = st.tables.generation.wrapping_add(1);
            st.tables = tables_from(generation, tables);
            for n in st.nodes.values() {
                for l in &n.links {
                    l.ctl.close.notify_one();
                }
                for (_, c) in &n.retired {
                    c.close.notify_one();
                }
            }
        }
    }

    pub fn status(&self) -> Vec<PeerStatus> {
        let inner = &self.inner;
        let now = inner.since_epoch_ms();
        let st = lock(&inner.state);
        st.nodes
            .values()
            .map(|n| {
                let s = &n.stats;
                let state = if !n.links.is_empty() {
                    LinkState::Up
                } else if s.dialing.load(Ordering::Relaxed) == 1 {
                    LinkState::Connecting
                } else {
                    LinkState::Down
                };
                let heard = s.last_heard.load(Ordering::Relaxed);
                // With two links (a binary upgrade of that node) the per-link
                // facts are the newest process's, and the queue the larger.
                let newest = n.links.iter().max_by_key(|l| l.incarnation);
                let (agreed, refused, offset) = match newest {
                    Some(l) => (l.agreed, l.refused, Some(l.offset_ms)),
                    None => (
                        s.agreed.load(Ordering::Relaxed),
                        s.refused.load(Ordering::Relaxed),
                        s.has_offset
                            .load(Ordering::Relaxed)
                            .then(|| s.offset.load(Ordering::Relaxed)),
                    ),
                };
                PeerStatus {
                    node: n.name.to_string(),
                    state,
                    since_last_message_ms: (heard > 0)
                        .then(|| now.saturating_sub(heard.saturating_sub(1))),
                    clock_offset_ms: offset,
                    queue: n.links.iter().map(|l| l.ctl.len()).max().unwrap_or(0),
                    resyncs: s.resyncs.load(Ordering::Relaxed),
                    tables_agreed: agreed,
                    tables_refused: refused,
                    updates_ignored: s.updates_ignored.load(Ordering::Relaxed),
                    disconnects: s.disconnects.load(Ordering::Relaxed),
                }
            })
            .collect()
    }

    /// Links retired by the tie-break and still in their grace period, over
    /// all nodes (at most one per node). For tests.
    #[doc(hidden)]
    pub fn retired_links(&self) -> usize {
        lock(&self.inner.state)
            .nodes
            .values()
            .map(|n| n.retired.len())
            .sum()
    }

    /// Times an update was skipped because its key is longer than 256 bytes.
    /// A skip, not a key: one key counts once each time the pump takes its
    /// change, and once per link in each resync that reaches it.
    pub fn long_key_skips(&self) -> u64 {
        self.inner.long_key_skips.load(Ordering::Relaxed)
    }

    /// Stops every task and waits for them (aborting any still running after
    /// 5 s). The listener is closed when this returns.
    pub async fn shutdown(self) {
        self.inner.shutdown.send_replace(true);
        {
            let mut st = lock(&self.inner.state);
            st.stopped = true;
            for n in st.nodes.values() {
                close_node(n);
            }
        }
        let set = lock(&self.inner.tasks).take();
        if let Some(mut set) = set {
            let drained = tokio::time::timeout(SHUTDOWN_GRACE, async {
                while set.join_next().await.is_some() {}
            })
            .await;
            if drained.is_err() {
                set.abort_all();
                while set.join_next().await.is_some() {}
            }
        }
    }
}

impl Drop for Mesh {
    fn drop(&mut self) {
        self.inner.shutdown.send_replace(true);
        lock(&self.inner.state).stopped = true;
        // Dropping the set aborts every task still in it; done outside the lock.
        let set = lock(&self.inner.tasks).take();
        drop(set);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_short_lived_link_keeps_the_backoff_growing() {
        // A peer that completes the hello and closes at once: the delay
        // doubles to the cap instead of restarting at 250 ms.
        let mut b = BACKOFF_FIRST;
        for _ in 0..10 {
            b = doubled(backoff_after_link(b, Duration::from_millis(50)));
        }
        assert_eq!(b, BACKOFF_CAP);
        // Just under the stable time still counts as short.
        let short = STABLE_LINK - Duration::from_millis(1);
        assert_eq!(backoff_after_link(BACKOFF_CAP, short), BACKOFF_CAP);
        // A link that stayed up resets it.
        assert_eq!(backoff_after_link(BACKOFF_CAP, STABLE_LINK), BACKOFF_FIRST);
    }

    #[test]
    fn strangers_never_take_a_nodes_handshake_slots() {
        let node: IpAddr = "192.0.2.1".parse().unwrap();
        let mut p = Pending::default();
        // Strangers fill their shared pool and are refused past it.
        let strangers = (0..32).filter(|_| p.admit(None)).count();
        assert_eq!(strangers, PENDING_OTHERS);
        // The configured node still gets its own allowance.
        assert!(p.admit(Some(node)));
        assert!(p.admit(Some(node)));
        assert!(!p.admit(Some(node)));
        p.release(Some(node));
        assert!(p.admit(Some(node)));
        p.release(None);
        assert!(p.admit(None));
        p.release(Some(node));
        p.release(Some(node));
        assert!(p.nodes.is_empty(), "no entry left for an idle node IP");
    }
}
