//! Accept loop, connection limits, and `anvil run`.

use crate::access_log::AccessLog;
use crate::acme_challenges::AcmeChallenges;
use crate::core::{ConnGroup, Shared};
use crate::dispatch::{Transport, handle_conn};
use crate::drain::{OutcomeWriter, flush_aside, warn_aside};
use crate::drain::{Stopped, note};
use crate::runtime::{AcmeControl, DNS_STARTUP_WAIT, ReloadHandle};
use crate::runtime::{ListenerChange, ListenerKey};
use crate::site_log::{OpenedLogs, REOPEN_WAIT, RequestLog, SHUTDOWN_MARGIN};
use anvil_capacity::{Capacity, Held, MemorySource, Refusal};
use anvil_config::LoadedConfig;
use anvil_h1::{ConnLimits, HeadLimits};
use anvil_policy::Policy;
use std::collections::HashMap;
use std::io::{self, Write as _};
use std::net::IpAddr;
use std::net::SocketAddr;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpSocket};
use tokio::sync::{Semaphore, watch};

/// How long shutdown waits for the access log writers to finish: stdout's and every site
/// file's, side by side under this one limit.
pub(crate) const LOG_DRAIN_WAIT: Duration = Duration::from_secs(5);
/// Pause after a failed accept (for example out of file descriptors).
const ACCEPT_BACKOFF: Duration = Duration::from_millis(100);

/// Runs a connection in its own task, so a panic ends only that connection.
pub fn spawn_conn<F: Future<Output = ()> + Send + 'static>(f: F) {
    drop(tokio::spawn(f));
}

/// A bound listener: `tls` set makes it an HTTPS listener.
pub struct ListenerSpec {
    pub name: String,
    pub socket: TcpListener,
    pub tls: Option<Arc<rustls::ServerConfig>>,
    /// Answers ACME HTTP-01 on this listener when it is cleartext and its bound port is
    /// `Http01::port`.
    pub http01: Option<Http01>,
}

/// The pending challenges to answer and the `[acme] http_port` that gates them.
#[derive(Clone)]
pub struct Http01 {
    pub challenges: Arc<AcmeChallenges>,
    pub port: u16,
}

/// What the listeners a reload adds are given: the TLS config every TLS listener shares
/// (`None` when anvil started without a certificate resolver) and, with `[acme]`, the
/// HTTP-01 answers.
#[derive(Clone)]
pub(crate) struct Wiring {
    pub(crate) tls: Option<Arc<rustls::ServerConfig>>,
    pub(crate) http01: Option<Http01>,
}

/// Serves already-bound listeners until the returned future is dropped, which closes them.
/// The config snapshot comes from `reload`, which can replace it while serving and add or
/// remove listeners; the limits are the ones it started with, shared by every listener,
/// those a reload adds included. Never returns on its own, even with no listener left.
/// `log` is where lines go that no site's file takes (`ReloadHandle::site_logs`).
pub async fn serve(
    reload: ReloadHandle,
    listeners: Vec<ListenerSpec>,
    log: AccessLog,
) -> io::Result<()> {
    reload.dns_ready(DNS_STARTUP_WAIT).await;
    let _serving = start_serving(&reload, listeners, log);
    std::future::pending().await
}

/// Starts an accept loop on each of `listeners`, as `serve` does; they run until the
/// returned value is dropped.
pub(crate) fn start_serving(
    reload: &ReloadHandle,
    listeners: Vec<ListenerSpec>,
    log: AccessLog,
) -> Serving {
    let limits = reload.limits();
    let conn_limits = ConnLimits {
        head: HeadLimits {
            max_header_bytes: limits.max_header_bytes,
            max_headers: limits.max_headers,
            max_body: limits.max_body,
        },
        header_timeout: limits.header_timeout.0,
        idle_timeout: limits.idle_timeout.0,
        body_timeout: limits.body_timeout.0,
        body_min_rate: limits.body_min_rate,
        body_rate_grace: limits.body_rate_grace.0,
    };
    let gate = Gate {
        permits: limits.max_connections.map(|n| Arc::new(Semaphore::new(n))),
        per_ip: (
            reload.runtime().load().policy.max_connections_per_peer(),
            Arc::new(Mutex::new(HashMap::new())),
        ),
        capacity: reload.capacity_slot(),
    };
    let shared = Arc::new(Shared {
        room: crate::body_room::Room::new(
            limits.h2_handler_room,
            limits.h2_handler_room_per_client,
        ),
        runtime: reload.runtime(),
        log: RequestLog {
            stdout: log,
            sites: reload.site_logs(),
        },
        limits: conn_limits,
        h2_connection_window: limits.h2_connection_window,
        tarpit: reload.tarpit(),
        handlers: reload.handler_runner(),
        drain: reload.drain(),
    });
    // Set by `prepare`; a caller that built its own listeners gives them by example.
    let wiring = reload.wiring().unwrap_or_else(|| Wiring {
        tls: listeners.iter().find_map(|s| s.tls.clone()),
        http01: listeners.iter().find_map(|s| s.http01.clone()),
    });
    let supervisor = Arc::new(ListenerSupervisor {
        shared,
        gate,
        wiring,
        loops: Mutex::new(Some(Vec::new())),
        drained: Mutex::new(Vec::new()),
    });
    // Each socket serves the next `bind` of its listener's config entry, in order (as
    // `run` binds them); one the config does not name goes by its address.
    let mut keys: Vec<Option<ListenerKey>> = reload.listener_keys().into_iter().map(Some).collect();
    for spec in listeners {
        let bind = keys
            .iter_mut()
            .find(|k| k.as_ref().is_some_and(|k| k.0 == spec.name))
            .and_then(Option::take)
            .map(|k| k.1)
            .or_else(|| spec.socket.local_addr().ok().map(|a| a.to_string()))
            .unwrap_or_default();
        supervisor.start(
            Arc::from(spec.name),
            bind,
            Arc::new(spec.socket),
            spec.tls,
            spec.http01,
            None,
        );
    }
    reload.attach_listeners(&supervisor);
    Serving(supervisor)
}

/// Closes every listener when `serve` ends.
pub(crate) struct Serving(Arc<ListenerSupervisor>);

impl Drop for Serving {
    fn drop(&mut self) {
        self.0.close();
    }
}

/// The accept loops `serve` runs, one per bound address: a reload adds and removes them,
/// and a drain removes them all. Each `Running` holds the only long-lived handle on its
/// socket besides its loop's, so stopping a loop and dropping its entry closes the
/// socket.
pub(crate) struct ListenerSupervisor {
    shared: Arc<Shared>,
    gate: Gate,
    wiring: Wiring,
    /// `None` once `serve` has ended or a drain began: nothing more is started.
    loops: Mutex<Option<Vec<Running>>>,
    /// The groups a drain closed, for a handoff that commits after it began.
    drained: Mutex<Vec<Arc<ConnGroup>>>,
}

/// One accept loop and its socket.
struct Running {
    name: Arc<str>,
    /// The `bind` entry as written in the config.
    bind: String,
    socket: Arc<TcpListener>,
    /// Serves TLS.
    tls: bool,
    /// Dropped to stop the loop accepting: level-triggered, so a stop while the loop is
    /// in its accept backoff is not lost.
    _stop: watch::Sender<()>,
    /// Closed once the loop has ended and released the socket.
    done: watch::Receiver<()>,
    task: tokio::task::AbortHandle,
    /// The connections this loop accepted.
    conns: Arc<ConnGroup>,
}

/// The addresses a reload binds, ready to start once it commits.
pub(crate) struct Staged {
    /// `(name, bind)` of the loops to stop.
    removals: Vec<(String, String)>,
    additions: Vec<Addition>,
    /// The loops `retire` stopped.
    stopped: Stopped,
}

struct Addition {
    name: Arc<str>,
    bind: String,
    socket: Arc<TcpListener>,
    tls: Option<Arc<rustls::ServerConfig>>,
    /// The removed loop whose socket this takes over: it starts once that one ends.
    after: Option<(String, String)>,
}

/// How long a reload waits for the loops it stopped to close their sockets.
const STOP_WAIT: Duration = Duration::from_secs(5);

impl ListenerSupervisor {
    /// Starts an accept loop on `socket`, once the loop `after` (when given) has ended.
    fn start(
        &self,
        name: Arc<str>,
        bind: String,
        socket: Arc<TcpListener>,
        tls: Option<Arc<rustls::ServerConfig>>,
        http01: Option<Http01>,
        after: Option<watch::Receiver<()>>,
    ) {
        let mut loops = self.loops.lock().unwrap_or_else(|p| p.into_inner());
        let Some(loops) = loops.as_mut() else {
            return;
        };
        // Only a cleartext listener bound to `http_port` answers HTTP-01.
        let http01 = match (&tls, http01, socket.local_addr()) {
            (None, Some(h), Ok(addr)) if addr.port() == h.port => Some(h.challenges),
            _ => None,
        };
        let (stop, stopped) = watch::channel(());
        let (finished, done) = watch::channel(());
        let conns = ConnGroup::new();
        let is_tls = tls.is_some();
        let task = tokio::spawn(accept_loop(
            self.shared.clone(),
            self.gate.clone(),
            name.clone(),
            socket.clone(),
            tls,
            http01,
            Signals {
                _accepting: conns.accepting(),
                conns: conns.clone(),
                stopped,
                after,
                _finished: finished,
            },
        ));
        loops.push(Running {
            name,
            bind,
            socket,
            tls: is_tls,
            _stop: stop,
            done,
            task: task.abort_handle(),
            conns,
        });
    }

    /// Binds every address `changes` adds, without starting anything. An address that a
    /// removed listener holds is taken over from it instead of bound again (a rename, or
    /// TLS turned on or off). Any failure returns every reason and closes what this bound.
    pub(crate) fn stage(&self, changes: &[ListenerChange]) -> Result<Staged, Vec<String>> {
        let loops = self.loops.lock().unwrap_or_else(|p| p.into_inner());
        let Some(running) = loops.as_ref() else {
            return Err(vec!["the listeners are shutting down".to_string()]);
        };
        let mut removals = Vec::new();
        // Each socket a removal frees can be taken over once.
        let mut free: Vec<(SocketAddr, &Running)> = Vec::new();
        for c in changes {
            if let ListenerChange::Removed { listener, bind } = c {
                removals.push((listener.clone(), bind.clone()));
                let found = running
                    .iter()
                    .find(|r| &*r.name == listener && &r.bind == bind);
                if let Some(r) = found
                    && let Ok(addr) = r.socket.local_addr()
                {
                    free.push((addr, r));
                }
            }
        }
        let mut additions = Vec::new();
        let mut errors = Vec::new();
        for c in changes {
            let ListenerChange::Added {
                listener,
                bind,
                tls,
            } = c
            else {
                continue;
            };
            let fail = |why: String| format!("listener {listener:?}: bind {bind}: {why}");
            let tls = match (tls, &self.wiring.tls) {
                (false, _) => None,
                (true, Some(config)) => Some(config.clone()),
                (true, None) => {
                    errors.push(fail("no TLS configuration to serve it with".to_string()));
                    continue;
                }
            };
            let Ok(addr) = bind.parse::<SocketAddr>() else {
                errors.push(fail("not a socket address".to_string()));
                continue;
            };
            // Port 0 asks for a new port: never taken over.
            let taken = (addr.port() != 0)
                .then(|| free.iter().position(|(a, _)| *a == addr))
                .flatten()
                .map(|i| free.swap_remove(i).1);
            let (socket, after) = match taken {
                Some(r) => (r.socket.clone(), Some((r.name.to_string(), r.bind.clone()))),
                None => match bind_now(addr) {
                    Ok(socket) => (Arc::new(socket), None),
                    Err(e) => {
                        let held = running.iter().find(|r| {
                            removals.contains(&(r.name.to_string(), r.bind.clone()))
                                && r.socket.local_addr().is_ok_and(|a| a.port() == addr.port())
                        });
                        let hint = match held {
                            Some(r) => format!(
                                " (listener {:?} on {} holds the port and this reload \
                                 closes it: close it in one reload, then bind in the next)",
                                r.name, r.bind
                            ),
                            None => String::new(),
                        };
                        errors.push(fail(format!("{e}{hint}")));
                        continue;
                    }
                },
            };
            additions.push(Addition {
                name: Arc::from(listener.as_str()),
                bind: bind.clone(),
                socket,
                tls,
                after,
            });
        }
        if errors.is_empty() {
            Ok(Staged {
                removals,
                additions,
                stopped: Vec::new(),
            })
        } else {
            Err(errors)
        }
    }

    /// The first half of applying `staged`, before the new snapshot is stored: the removed
    /// loops stop accepting, and their connections are told to close once their in-flight
    /// requests are answered, served meanwhile by `keep` (the running snapshot, which knows
    /// their listener) whenever the new one does not. Where an addition takes the socket
    /// over, the address stays served: connections that have not served a request yet
    /// still answer their first (`ConnGroup::close_taken_over`).
    pub(crate) fn retire(&self, staged: &mut Staged, keep: &Arc<crate::runtime::Runtime>) {
        let mut loops = self.loops.lock().unwrap_or_else(|p| p.into_inner());
        let Some(running) = loops.as_mut() else {
            return;
        };
        for key in std::mem::take(&mut staged.removals) {
            let found = running
                .iter()
                .position(|r| *r.name == *key.0 && r.bind == key.1);
            if let Some(i) = found {
                // Dropping the entry stops the loop.
                let r = running.swap_remove(i);
                let taken = staged
                    .additions
                    .iter()
                    .any(|a| a.after.as_ref() == Some(&key));
                if taken {
                    r.conns.close_taken_over(Some(keep.clone()));
                } else {
                    r.conns.close_after_in_flight(Some(keep.clone()));
                }
                staged.stopped.push((key, r.done.clone()));
            }
        }
    }

    /// The second half, once the new snapshot is stored: the new loops start. Connections
    /// on unchanged listeners are untouched. The returned future waits (bounded) until the
    /// removed loops have closed their sockets; dropping it changes nothing.
    pub(crate) fn commit(&self, staged: Staged) -> impl Future<Output = ()> + use<> {
        let stopped = staged.stopped;
        for a in staged.additions {
            let after = a.after.and_then(|key| {
                stopped
                    .iter()
                    .find(|(k, _)| *k == key)
                    .map(|(_, done)| done.clone())
            });
            let http01 = self.wiring.http01.clone();
            self.start(a.name, a.bind, a.socket, a.tls, http01, after);
        }
        wait_closed(stopped)
    }

    /// Stops every loop for a drain and starts none after: each socket closes, and the
    /// connections are told to close once their in-flight requests are answered, served
    /// by `keep` (the running snapshot) should a later one lack their listener.
    /// `handed_off`: another process accepts on these sockets now, so connections that
    /// have not sent their first request are answered too (`ConnGroup::close_handed_off`).
    pub(crate) fn drain(&self, keep: &Arc<crate::runtime::Runtime>, handed_off: bool) -> Stopped {
        let running = self.loops.lock().unwrap_or_else(|p| p.into_inner()).take();
        let mut drained = self.drained.lock().unwrap_or_else(|p| p.into_inner());
        running
            .into_iter()
            .flatten()
            .map(|r| {
                drained.push(r.conns.clone());
                if handed_off {
                    r.conns.close_handed_off(Some(keep.clone()));
                } else {
                    r.conns.close_after_in_flight(Some(keep.clone()));
                }
                // Dropping the rest of the entry stops the loop.
                (((*r.name).to_string(), r.bind), r.done)
            })
            .collect()
    }

    /// A duplicate of every listening socket, with its listener's name, `bind` and kind,
    /// for a handoff. The duplicates must not be kept: stopping a loop closes its socket
    /// only once no copy is left in this process.
    pub(crate) fn handoff_sockets(&self) -> io::Result<Vec<crate::upgrade::Handed>> {
        let loops = self.loops.lock().unwrap_or_else(|p| p.into_inner());
        let Some(running) = loops.as_ref() else {
            return Err(io::Error::other("the listeners are shutting down"));
        };
        running
            .iter()
            .map(|r| {
                Ok(crate::upgrade::Handed {
                    name: r.name.to_string(),
                    bind: r.bind.clone(),
                    tls: r.tls,
                    fd: r.socket.as_fd().try_clone_to_owned()?,
                })
            })
            .collect()
    }

    /// A handoff committed after a drain began: the connections the drain left open get
    /// the handoff grace from now on.
    pub(crate) fn hand_off_drained(&self) {
        for g in self
            .drained
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .iter()
        {
            g.mark_handed_off();
        }
    }

    /// Stops every loop (`serve` ended) and starts none after.
    fn close(&self) {
        let running = self.loops.lock().unwrap_or_else(|p| p.into_inner()).take();
        for r in running.into_iter().flatten() {
            r.task.abort();
        }
    }
}

/// Waits until the stopped loops have closed their sockets, `STOP_WAIT` for all of them
/// together.
pub(crate) async fn wait_closed(stopped: Stopped) {
    wait_closed_within(stopped, STOP_WAIT).await;
}

/// `wait_closed` with its bound. Never blocks on stderr: a drain waits here.
async fn wait_closed_within(stopped: Stopped, bound: Duration) {
    // One deadline: the loops stop on their own, so waiting for them in turn is waiting
    // for them at once. A loop already closed passes even after the deadline.
    let deadline = tokio::time::Instant::now() + bound;
    for (key, mut done) in stopped {
        let ended = async { while done.changed().await.is_ok() {} };
        if tokio::time::timeout_at(deadline, ended).await.is_err() {
            note(format!(
                "anvil: listener {:?} on {} did not stop within {bound:?}",
                key.0, key.1
            ));
        }
    }
}

/// Binds `addr` the way `TcpListener::bind` does (address reuse, a 1024 backlog), with no
/// await, so a reload's binds and its commit cannot be cut apart.
fn bind_now(addr: SocketAddr) -> io::Result<TcpListener> {
    let socket = if addr.is_ipv4() {
        TcpSocket::new_v4()?
    } else {
        TcpSocket::new_v6()?
    };
    socket.set_reuseaddr(true)?;
    socket.bind(addr)?;
    socket.listen(1024)
}

/// What an accept loop waits on besides connections.
struct Signals {
    /// Closed when the loop is to stop accepting.
    stopped: watch::Receiver<()>,
    /// The loop that served this socket before; accepting starts once it has ended.
    after: Option<watch::Receiver<()>>,
    /// Dropped when the loop ends (or is aborted), closing `Running::done`.
    _finished: watch::Sender<()>,
    /// The loop's place among `conns`' requesters, given up when it ends.
    _accepting: crate::core::Requester,
    /// The group every connection it accepts joins.
    conns: Arc<ConnGroup>,
}

/// Live connection count per peer address, keyed by `client_share`.
type IpCounts = Arc<Mutex<HashMap<IpAddr, usize>>>;

#[derive(Clone)]
struct Gate {
    /// The `max_connections` ceiling; `None` when unset, and then no permit is taken.
    permits: Option<Arc<Semaphore>>,
    per_ip: (usize, IpCounts),
    /// The live admission check, read anew on every accept.
    capacity: Arc<arc_swap::ArcSwap<Capacity>>,
}

/// Holds one slot of a peer address's connection count until dropped.
struct IpSlot {
    ip: IpAddr,
    counts: IpCounts,
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let mut counts = self.counts.lock().unwrap_or_else(|p| p.into_inner());
        if let Some(n) = counts.get_mut(&self.ip) {
            *n -= 1;
            if *n == 0 {
                counts.remove(&self.ip);
            }
        }
    }
}

impl Gate {
    /// `Err(())` when the peer is at its limit; `Ok(None)` when `exempt` (a trusted proxy)
    /// is not counted. The limit is kept for what an upstream's per-client share is kept
    /// for: an IPv6 /64, and an IPv4-mapped address as IPv4.
    fn ip_slot(&self, ip: IpAddr, exempt: bool) -> Result<Option<IpSlot>, ()> {
        if exempt {
            return Ok(None);
        }
        let ip = anvil_proxy::client_share(ip);
        let (max, counts) = &self.per_ip;
        let mut map = counts.lock().unwrap_or_else(|p| p.into_inner());
        let n = map.entry(ip).or_insert(0);
        if *n >= *max {
            return Err(());
        }
        *n += 1;
        Ok(Some(IpSlot {
            ip,
            counts: counts.clone(),
        }))
    }
}

/// Accepts on `listener` until `signals.stopped` closes, then releases the socket (the
/// connections it accepted run on in their own tasks).
async fn accept_loop(
    shared: Arc<Shared>,
    gate: Gate,
    name: Arc<str>,
    listener: Arc<TcpListener>,
    tls: Option<Arc<rustls::ServerConfig>>,
    http01: Option<Arc<AcmeChallenges>>,
    mut signals: Signals,
) {
    // Closed (an error) once the loop is to stop; nothing is ever sent.
    let mut stopped = signals.stopped.clone();
    if let Some(mut before) = signals.after.take() {
        // Taking over a socket: never accept on it under two listeners at once.
        tokio::select! {
            biased;
            _ = stopped.changed() => return,
            _ = async { while before.changed().await.is_ok() {} } => {}
        }
    }
    loop {
        let accepted = tokio::select! {
            biased;
            _ = stopped.changed() => return,
            accepted = listener.accept() => accepted,
        };
        let (stream, peer) = match accepted {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("anvil: accept on listener {name:?}: {e}");
                tokio::select! {
                    biased;
                    _ = stopped.changed() => return,
                    _ = tokio::time::sleep(ACCEPT_BACKOFF) => {}
                }
                continue;
            }
        };
        let capacity = gate.capacity.load();
        // Over max_connections: close at once, no response. The permit is taken only now,
        // so idle listeners hold none.
        let permit = match &gate.permits {
            Some(permits) => match permits.clone().try_acquire_owned() {
                Ok(permit) => Some(permit),
                Err(_) => {
                    capacity.refused(Refusal::Ceiling);
                    continue;
                }
            },
            None => None,
        };
        // Too little descriptor or memory headroom left: close at once, no response. The
        // check and `Held::new` below are synchronous with no await between, so concurrent
        // accepts can pass the check together: the threshold is exceeded by at most the
        // number of accept loops running at once on separate workers, which the reserve
        // absorbs.
        if let Err(why) = capacity.check() {
            capacity.refused(why);
            continue;
        }
        // The client socket, counted for as long as the connection task holds it. Its
        // stream never leaves that task: TLS, HTTP/1, HTTP/2 and an upgrade tunnel all
        // run inside it.
        let held = Held::new();
        // Over the per-IP limit: close without a response.
        // By the whole address, not the /64 the limit is kept for; the list match reads
        // an IPv4-mapped address as IPv4.
        let exempt = shared.runtime.load().policy.is_trusted_peer(peer.ip());
        let Ok(slot) = gate.ip_slot(peer.ip(), exempt) else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let shared = shared.clone();
        let name = name.clone();
        let tls = tls.clone();
        let http01 = http01.clone();
        let member = signals.conns.join();
        let mut live = shared.drain.join();
        spawn_conn(async move {
            let _permit = permit;
            let _slot = slot;
            let _held = held;
            let ip = peer.ip();
            let served = async move {
                let Some(config) = tls else {
                    handle_conn(shared, name, stream, ip, Transport::Plain(http01), member).await;
                    return;
                };
                let mut member = member;
                // A connection still in its handshake holds no request: closing ends it,
                // unless its socket is served on (handed off, or taken over by a reload).
                let shaken = tokio::select! {
                    biased;
                    shaken = handshake(&config, stream, shared.limits.header_timeout) => shaken,
                    () = member.wait_closing_to_cut() => None,
                };
                let Some((stream, names, alpn)) = shaken else {
                    return;
                };
                // A TLS-ALPN-01 validation ends with the handshake: no HTTP follows.
                if alpn.as_deref() == Some(anvil_tls::ACME_TLS_ALPN) {
                    let mut stream = stream;
                    let _ = stream.shutdown().await;
                    return;
                }
                if alpn.as_deref() == Some(b"h2".as_slice()) {
                    crate::h2::serve(shared, name, stream, ip, names, member).await;
                    return;
                }
                handle_conn(shared, name, stream, ip, Transport::Tls(names), member).await;
            };
            // A drain whose cap passed drops the connection wherever it is.
            tokio::select! {
                biased;
                () = live.cut() => {}
                () = served => {}
            }
        });
    }
}

/// The TLS handshake, bounded by `limit` (a timeout or a failure closes silently). Returns
/// the stream, the DNS names of the certificate the handshake chose, and the ALPN result.
async fn handshake(
    config: &Arc<rustls::ServerConfig>,
    stream: tokio::net::TcpStream,
    limit: Duration,
) -> Option<(
    tokio_rustls::server::TlsStream<tokio::net::TcpStream>,
    Arc<[String]>,
    Option<Vec<u8>>,
)> {
    let attempt = async {
        let start =
            tokio_rustls::LazyConfigAcceptor::new(rustls::server::Acceptor::default(), stream)
                .await
                .ok()?;
        // Resolve once. No certificate: the handshake fails (unknown SNI without a default
        // certificate). Invariant: rustls is handed a config pinned to this very key, so the
        // names checked against each Host are the served certificate's names by
        // construction, even if the store is swapped while the handshake runs. Everything
        // else in the config (versions, ALPN, session storage, ticketer) is shared.
        let key = config.cert_resolver.resolve(start.client_hello())?;
        let names: Arc<[String]> = anvil_tls::leaf_dns_names(&key).into();
        let mut pinned = (**config).clone();
        pinned.cert_resolver = Arc::new(rustls::sign::SingleCertAndKey::from(key));
        let tls = start.into_stream(Arc::new(pinned)).await.ok()?;
        let alpn = tls.get_ref().1.alpn_protocol().map(<[u8]>::to_vec);
        Some((tls, names, alpn))
    };
    tokio::time::timeout(limit, attempt).await.ok().flatten()
}

/// Where `anvil run` takes its listening sockets from. Only one applies per run.
pub enum Listeners {
    /// Bind every configured address.
    Bind,
    /// The sockets systemd passed (`systemd_listeners`), one per configured address.
    Systemd(Vec<std::net::TcpListener>),
    /// A binary upgrade: take them over from the anvil serving this admin socket.
    Upgrade(PathBuf),
}

/// `anvil run`: binds every listener address, logs to stdout and serves until Ctrl-C or
/// SIGTERM, then drains (`ReloadHandle::graceful_drain`, up to `[global.limits]
/// drain_cap`; a second signal ends the drain early) and shuts down. TLS listeners share
/// one certificate store read from the config's `[tls]` (or `[acme] store`). On Unix,
/// SIGHUP reloads the config file and the certificate store; the outcome goes to stderr.
/// With `[global] admin_socket`, serves the admin API there; a socket that cannot be
/// created stops the start.
pub async fn run(loaded: &LoadedConfig, policy: Policy) -> io::Result<()> {
    run_with(loaded, policy, Listeners::Bind).await
}

/// `run`, taking the listening sockets from `from`. With `Listeners::Upgrade`, every
/// socket the old process hands over whose address the config binds is served (with this
/// config's listener, TLS included); one the config does not bind is closed; an address
/// it did not hand over is bound. Only once all of that, the certificates and the admin
/// socket succeeded, and the sockets are being accepted on, is the old process told; a
/// failure before is an error (never a fresh bind of what the old process holds). Once
/// the old process has stopped accepting, this one takes over the admin socket path (when
/// it is the one upgraded from), tells systemd it is the main process, and starts ACME
/// once the old process's ACME has stopped. A process whose sockets a later upgrade takes
/// over drains and returns.
pub async fn run_with(loaded: &LoadedConfig, policy: Policy, from: Listeners) -> io::Result<()> {
    let opened = open(loaded, &policy, from)?;
    run_opened(loaded, policy, opened).await
}

/// What `open` set up for `run_opened`: everything `anvil run` does before serving that
/// needs no async runtime and must come before the process is confined.
pub struct Opened {
    sockets: Sockets,
    certs: Certs,
    /// `[global] admin_socket`, made but not yet at its path.
    admin: Option<(PathBuf, crate::admin::Staged)>,
    /// Set by `confine`: what a reload may still read and bind.
    pub(crate) guard: Option<crate::sandbox::Guard>,
    /// Set by `confine`: the capabilities are gone.
    pub(crate) confined: bool,
    /// The host's admission check: the open-file limit and memory source, read before
    /// `confine`.
    capacity: Arc<Capacity>,
    /// The log directory and every site's log file, opened; their writer threads start
    /// only once the process is confined.
    site_logs: OpenedLogs,
    /// `[peers]`: its listener bound and its three files read, before `confine`.
    peers: Option<PeersOpened>,
}

/// What `open` set up for `[peers]`, all of it before the process is confined (the
/// sandbox grants neither the files nor the port): the peers socket, bound and not yet
/// listening; the TLS configs built from `cert`, `key` and `ca`; and this process's
/// incarnation.
pub(crate) struct PeersOpened {
    /// Bound by `bind_peers`. `listen_peers` makes it a listener, just before the mesh
    /// that accepts on it starts.
    pub(crate) socket: std::os::fd::OwnedFd,
    pub(crate) tls: anvil_peers::PeerTls,
    /// Unix milliseconds at process start. Never taken again: a reload keeps it.
    pub(crate) incarnation: u64,
    /// `cert`, `key` and `ca` as they were when read, so a reload can tell they changed.
    pub(crate) files: [crate::runtime::FileStamp; 3],
}

impl Opened {
    /// The old anvil's admin socket, for a binary upgrade.
    pub(crate) fn upgrade_socket(&self) -> Option<&Path> {
        match &self.sockets {
            Sockets::Upgrade(p) => Some(p),
            Sockets::Ready(_) => None,
        }
    }

    /// The log directory `open` holds, when a site has a log file: its path, and the
    /// device and inode of the directory the handle holds. `confine` refuses a start
    /// whose sandbox plan found something else at that path.
    pub(crate) fn log_dir(&self) -> Option<(&Path, (u64, u64))> {
        self.site_logs.log_dir()
    }
}

/// The listening sockets `open` took, or where a binary upgrade will take them from.
enum Sockets {
    /// Bound, or passed by systemd, each with its listener's name, in config order.
    Ready(Vec<(String, std::net::TcpListener)>),
    /// Taken over from the anvil serving this admin socket, once confined.
    Upgrade(PathBuf),
}

/// The certificate store and everything read from credential and trust root files at
/// startup.
struct Certs {
    acme: Option<anvil_acme::AcmeSettings>,
    store: Option<anvil_acme::store::ManagedStore>,
    resolver: Option<Arc<anvil_tls::SniResolver>>,
    dns: crate::runtime::Dns,
    /// The ACME client's trust roots, with `[acme] ca_roots_file`.
    acme_roots: Option<rustls::RootCertStore>,
}

/// The first half of `run_with`, needing no async runtime and starting no thread: the
/// listening sockets are bound (or taken from systemd; a binary upgrade takes them later),
/// the certificate store is loaded, the DNS-01 credentials and the ACME trust roots are
/// read, the admin socket is made (not yet placed), and the log directory and every site's
/// log file are opened; a log file that cannot be opened safely stops the start, with an
/// error that names it. Everything here may need a capability the process gives up
/// afterwards.
pub fn open(loaded: &LoadedConfig, policy: &Policy, from: Listeners) -> io::Result<Opened> {
    // First: a start that fails here has bound nothing and made nothing else.
    let site_logs = OpenedLogs::open(&loaded.config)?;
    for warning in site_logs.warnings() {
        tracing::warn!("access log directory: {warning}");
    }
    let (sockets, upgrade_from) = match from {
        Listeners::Bind => (Sockets::Ready(bind_all(loaded)?), None),
        Listeners::Systemd(passed) => (Sockets::Ready(from_systemd(loaded, passed)?), None),
        Listeners::Upgrade(path) => (Sockets::Upgrade(path.clone()), Some(path)),
    };
    let certs = open_certs(loaded, policy)?;
    // After the client listeners, so a second anvil started on the same config by mistake
    // stops on their addresses before it reaches the peers one (which may be shared).
    let peers = open_peers(loaded)?;
    let global = &loaded.config.global;
    let admin = match &global.admin_socket {
        Some(path) => {
            // The live socket of the process upgraded from is replaced, once it committed.
            let takeover = upgrade_from
                .as_ref()
                .is_some_and(|from| same_socket(from, path));
            let staged = crate::admin::stage(path, global.admin_group.as_deref(), takeover)
                .map_err(|e| admin_error(path, e))?;
            Some((path.clone(), staged))
        }
        None => None,
    };
    let capacity = Arc::new(host_capacity(
        global.limits.max_connections,
        global.limits.h2_connection_window,
    ));
    Ok(Opened {
        sockets,
        certs,
        admin,
        guard: None,
        confined: false,
        capacity,
        peers,
        site_logs,
    })
}

/// `[peers]`, when the config has one: the three files read and the peers address bound.
/// The buffers the files were read into are zeroed when this returns; the parsed key that
/// the TLS configs hold for the life of the process is not. An error names the setting
/// and the file, never a file's content.
fn open_peers(loaded: &LoadedConfig) -> io::Result<Option<PeersOpened>> {
    use anvil_peers::PeerTlsError as E;
    let Some(p) = &loaded.config.peers else {
        return Ok(None);
    };
    // The stamp is taken from the open file, so it is of the very bytes read.
    let read = |field: &str, path: &Path| {
        let mut bytes = zeroize::Zeroizing::new(Vec::new());
        std::fs::File::open(path)
            .and_then(|mut f| {
                let stamp = crate::runtime::FileStamp::new(&f.metadata()?);
                io::Read::read_to_end(&mut f, &mut bytes)?;
                Ok(stamp)
            })
            .map(|stamp| (bytes, stamp))
            .map_err(|e| {
                io::Error::new(e.kind(), format!("[peers] {field} {}: {e}", path.display()))
            })
    };
    let ((cert, cert_stamp), (key, key_stamp), (ca, ca_stamp)) = (
        read("cert", &p.cert)?,
        read("key", &p.key)?,
        read("ca", &p.ca)?,
    );
    let tls = anvil_peers::PeerTls::load(&cert, &key, &ca, &p.name).map_err(|e| {
        io::Error::other(match e {
            E::Cert(why) => format!("[peers] cert {}: {why}", p.cert.display()),
            E::NotThisNode => format!(
                "[peers] cert {}: does not carry this node's name {:?} as a DNS SAN",
                p.cert.display(),
                p.name
            ),
            E::Key(why) => format!("[peers] key {}: {why}", p.key.display()),
            E::Ca(why) => format!("[peers] ca {}: {why}", p.ca.display()),
            E::Config(why) => format!("[peers] tls: {why}"),
        })
    })?;
    let bind = |e: io::Error| io::Error::new(e.kind(), format!("[peers] bind {}: {e}", p.bind));
    let addr: SocketAddr = p
        .bind
        .parse()
        .map_err(|_| bind(io::Error::other("must be an IP address and port")))?;
    Ok(Some(PeersOpened {
        socket: bind_peers(addr).map_err(bind)?,
        tls,
        incarnation: crate::runtime::unix_ms(),
        files: [cert_stamp, key_stamp, ca_stamp],
    }))
}

/// The host's admission check, logging what limits it: the open-file limit raised to the
/// hard limit, the memory source, a `max_connections` the limit cannot reach, and, with
/// `max_connections` unset, HTTP/2 windows that could buffer more than the memory limit.
/// Before `confine`: afterwards neither the limit nor the memory files can be read.
fn host_capacity(max_connections: Option<usize>, h2_connection_window: u32) -> Capacity {
    let fd_limit = match anvil_capacity::raise_fd_limit() {
        Ok(limit) => Some(limit),
        Err(e) => {
            tracing::warn!("cannot raise the open-file limit: {e}");
            match anvil_capacity::soft_fd_limit() {
                Ok(limit) => Some(limit),
                Err(e) => {
                    tracing::warn!("descriptor check off: cannot read the open-file limit: {e}");
                    None
                }
            }
        }
    };
    let (memory, warning) = MemorySource::detect();
    if let Some(w) = warning {
        tracing::warn!("{w}");
    }
    let capacity = Capacity::new(fd_limit, memory);
    if let Some(w) = max_connections.and_then(|n| capacity.ceiling_warning(n)) {
        tracing::warn!("{w}");
    }
    if max_connections.is_none()
        && let (Some(fd), Some(memory)) = (fd_limit, capacity.report().memory_limit)
        && let Some(w) =
            anvil_capacity::h2_window_warning(fd, u64::from(h2_connection_window), memory)
    {
        tracing::warn!("{w}");
    }
    capacity
}

fn admin_error(path: &Path, e: io::Error) -> io::Error {
    io::Error::new(e.kind(), format!("admin socket {}: {e}", path.display()))
}

/// The second half of `run_with`, in a tokio runtime: serves what `open` set up (taking the
/// sockets over first in a binary upgrade) until stopped, then drains.
pub async fn run_opened(loaded: &LoadedConfig, policy: Policy, opened: Opened) -> io::Result<()> {
    // Installed first, so a SIGHUP never takes its default action (exit) once serving.
    let hangups = hangups()?;
    // `anvil run` blocked SIGHUP until now: one sent while it started is a reload once it
    // serves.
    unblock_hangups();
    let Opened {
        sockets,
        certs,
        admin,
        guard,
        confined,
        capacity,
        peers,
        site_logs,
    } = opened;
    let limits = &loaded.config.global.limits;
    let mut handoff = None;
    let sockets = match sockets {
        Sockets::Ready(ready) => {
            let mut sockets = Vec::with_capacity(ready.len());
            for (name, socket) in ready {
                sockets.push((name, TcpListener::from_std(socket)?));
            }
            sockets
        }
        Sockets::Upgrade(path) => {
            let mut h = crate::upgrade::request_handoff(&path, limits.upgrade_timeout.0)
                .await
                .map_err(|e| {
                    io::Error::new(e.kind(), format!("upgrade from {}: {e}", path.display()))
                })?;
            let received = std::mem::take(&mut h.received);
            let sockets = from_handoff(loaded, received, confined).await?;
            handoff = Some((path, h));
            sockets
        }
    };
    let mut bound = Vec::new();
    for (name, socket) in &sockets {
        bound.push((name.clone(), socket.local_addr()?));
    }
    // After an upgrade, ACME starts once the old process's has stopped.
    let (acme_go, acme_gate) = match handoff {
        Some(_) => {
            let (go, gate) = tokio::sync::oneshot::channel();
            (Some(go), Some(gate))
        }
        None => (None, None),
    };
    // The process is confined by now: the site files' writer threads start here.
    let Prepared { reload, listeners } = prepare_with(
        loaded,
        policy,
        certs,
        sockets,
        acme_gate,
        peers,
        Some(site_logs),
    )?;
    // The peer links run from here until this process exits: also beside the old process
    // during a binary upgrade, as an origin of their own.
    if let Some(addr) = reload.peers_addr() {
        eprintln!("anvil: peers listener on {addr}");
    }
    reload.set_capacity(capacity);
    if let Some(guard) = guard {
        reload.set_guard(guard);
    }
    let log = AccessLog::new(Box::new(io::stdout()));
    // Every log the shutdown step ends: stdout and the site files.
    let logs = RequestLog {
        stdout: log.clone(),
        sites: reload.site_logs(),
    };
    let admin = match admin {
        // Without a handoff it is put in place now, before anything is accepted.
        Some((path, staged)) => match handoff {
            Some(_) => Some((path, Err(staged))),
            None => {
                let placed = staged.place().map_err(|e| admin_error(&path, e))?;
                Some((path, Ok(placed)))
            }
        },
        None => None,
    };
    // Installed before the listeners are announced, and kept: a signal is never missed.
    let mut stop = StopSignals::new()?;
    // Hosts with `dns_ttl` are looked up before anything is accepted. After a handoff
    // request the old process waits `upgrade_timeout` for this one: half of it at most.
    let dns_wait = match handoff {
        Some(_) => DNS_STARTUP_WAIT.min(limits.upgrade_timeout.0 / 2),
        None => DNS_STARTUP_WAIT,
    };
    reload.dns_ready(dns_wait).await;
    let serving = start_serving(&reload, listeners, log.clone());
    let take_over = TakeOver {
        admin,
        reload: reload.clone(),
        log: log.clone(),
    };
    // Sent when an upgrade turns out not committed after all: this process then drains
    // and fails.
    let (give_up, gave_up) = tokio::sync::oneshot::channel::<io::Error>();
    match handoff {
        None => {
            take_over.run();
            announce(bound);
            crate::systemd::notify("READY=1\n");
            drop(give_up);
        }
        Some((from, mut h)) => match h.ready(limits.upgrade_timeout.0).await {
            crate::upgrade::Outcome::Refused(why) => {
                // The old process serves on: answer what was accepted here, then fail.
                reload.begin_handed_off_drain();
                reload.graceful_drain(limits.drain_cap.0).await;
                drop(serving);
                reload.shutdown_tarpits().await;
                reload.shutdown_peers().await;
                reload.shutdown_acme().await;
                drain_logs(logs).await;
                return Err(io::Error::other(format!(
                    "upgrade handoff refused by the running anvil, which serves on: {why}"
                )));
            }
            crate::upgrade::Outcome::Committed => {
                // Announced once the old process no longer accepts (bounded: it says so
                // within its own wait).
                let closed = h.closed(OLD_CLOSE_WAIT).await;
                take_over.after_upgrade();
                announce(bound);
                notify_main_pid();
                let wait = limits.upgrade_timeout.0;
                drop((give_up, from));
                let mut old = h.old.clone();
                tokio::spawn(async move {
                    if !(closed && h.acme_stopped(wait).await) {
                        eprintln!(
                            "anvil: the old anvil did not say its ACME stopped; starting ACME \
                             once it (pid {}) has exited",
                            shown_pid(&old)
                        );
                        old.wait_gone().await;
                    }
                    serve_alone(acme_go);
                });
            }
            crate::upgrade::Outcome::Unknown(why) => {
                eprintln!(
                    "anvil: upgrade outcome unknown ({why}); serving beside the old anvil, \
                     without its admin socket, systemd main pid or ACME, until its admin \
                     socket shows how it stands"
                );
                announce(bound);
                let old = h.old.clone();
                drop((h, from));
                tokio::spawn(resolve(old, take_over, acme_go, give_up));
            }
        },
    }
    let reloads = reload_signals(reload.clone(), hangups);
    let handle = reload.clone();
    let serving = async move {
        let _serving = serving;
        reloads.await
    };
    tokio::pin!(serving);
    let mut ended = None;
    tokio::select! {
        r = &mut serving => ended = Some(r),
        () = stop.recv() => {}
        // A newer anvil took the sockets over: drain and exit.
        () = handle.handed_off() => {}
        // An upgrade the old anvil did not commit after all.
        Ok(e) = gave_up => ended = Some(Err(e)),
    }
    // The drain. The admin socket and SIGHUP (which is refused) are still answered.
    {
        let drain = handle.graceful_drain(limits.drain_cap.0);
        tokio::pin!(drain);
        let mut cut = false;
        loop {
            tokio::select! {
                () = &mut drain => break,
                () = stop.recv(), if !cut => {
                    cut = true;
                    handle.cut_drain();
                }
                r = &mut serving, if ended.is_none() => ended = Some(r),
            }
        }
    }
    let result = ended.unwrap_or(Ok(()));
    // A newer anvil is told it serves alone, and this ACME is stopped, before exiting.
    handle.handoff_finished(crate::upgrade::FINISH_WAIT).await;
    // Held tarpit requests answer now, before anything else shuts down.
    handle.shutdown_tarpits().await;
    // Only now, with the drain over: until here this process kept its peer links and its
    // origin. The connections of a drain never wait on a link, and this wait is bounded.
    handle.shutdown_peers().await;
    // Before the runtime goes away: cancel ACME orders and remove their DNS-01 records.
    handle.shutdown_acme().await;
    // Connection tasks still hold log handles, so ask the writers to drain and stop. Bounded:
    // stdout or a log file's disk may be stuck.
    if !drain_logs(logs).await {
        note_and_wait("anvil: access log not fully written at shutdown".to_string());
    }
    result
}

/// Runs `future` on `runtime`, then ends the runtime, waiting at most `LOG_DRAIN_WAIT` for
/// what is still on its blocking pool.
///
/// Dropping a runtime waits without limit for every blocking task that has started, so
/// one stuck on a hung mount or an unanswered name lookup would hold the process open
/// for ever. Here such a task gets `LOG_DRAIN_WAIT` after `future` returned and is then
/// left behind: it ends with the process, and one line on stderr says that work was cut
/// off. With nothing stuck this waits no longer than the drop did and prints nothing.
/// The same holds when `future` panics: the panic unwinds through here within the limit.
#[doc(hidden)]
pub fn block_on_then_stop<F: Future>(runtime: tokio::runtime::Runtime, future: F) -> F::Output {
    let ending = Ending(Some(runtime));
    match &ending.0 {
        Some(runtime) => runtime.block_on(future),
        None => unreachable!("the runtime is held until `ending` is dropped"),
    }
}

/// Holds the runtime of `block_on_then_stop` and ends it when dropped, at the normal end
/// or while a panic unwinds, so that no way out of `block_on` drops the runtime itself.
struct Ending(Option<tokio::runtime::Runtime>);

impl Drop for Ending {
    fn drop(&mut self) {
        let Some(runtime) = self.0.take() else {
            return;
        };
        let cut_off = end_within(runtime, LOG_DRAIN_WAIT);
        // What a reload last had to say, on a stderr that is read.
        flush_aside(SHUTDOWN_MARGIN);
        if cut_off {
            note_and_wait(format!(
                "anvil: work still running {} s after serving ended was cut off at exit",
                LOG_DRAIN_WAIT.as_secs()
            ));
        }
    }
}

/// Writes `text` and a newline to stderr on a thread of its own, and waits at most
/// `SHUTDOWN_MARGIN` for it: for a diagnostic on the way out, which may neither hold the
/// exit nor change it. A stderr that is full (or locked by a thread stuck writing to it)
/// loses the text; one that is closed is ignored. `eprintln!` would block on the first
/// and panic on the second.
fn note_and_wait(text: String) {
    let (done, wrote) = std::sync::mpsc::channel();
    // With no thread to be had the closure is dropped, and `done` with it: no wait.
    let _ = std::thread::Builder::new().spawn(move || {
        let _ = writeln!(io::stderr(), "{text}");
        let _ = done.send(());
    });
    let _ = wrote.recv_timeout(SHUTDOWN_MARGIN);
}

/// Ends `runtime`, waiting at most `limit` for its blocking pool. Whether the limit ran
/// out, so that something still running was left behind.
fn end_within(runtime: tokio::runtime::Runtime, limit: Duration) -> bool {
    let start = std::time::Instant::now();
    runtime.shutdown_timeout(limit);
    start.elapsed() >= limit
}

/// The shutdown step for the logs, the same wherever `run_opened` ends: stdout and the
/// site files are drained side by side, each for at most `LOG_DRAIN_WAIT`
/// (`RequestLog::shutdown`), and the step itself ends `SHUTDOWN_MARGIN` after that at
/// the latest, even when no thread is left to run it. Names each file not fully written
/// on stderr, waiting at most `SHUTDOWN_MARGIN` for stderr to take the names
/// (`note_and_wait`). Whether stdout was fully written.
async fn drain_logs(logs: RequestLog) -> bool {
    let (stdout_written, unwritten) = logs.shutdown(LOG_DRAIN_WAIT).await;
    let names: Vec<String> = unwritten
        .iter()
        .map(|file| {
            format!(
                "anvil: access log {} not fully written at shutdown",
                crate::site_log::shown(file)
            )
        })
        .collect();
    if !names.is_empty() {
        note_and_wait(names.join("\n"));
    }
    stdout_written
}

/// How long a new process waits, after `committed`, for the old one to say it no longer
/// accepts (it waits at most `STOP_WAIT` for its listeners, then writes within a second).
const OLD_CLOSE_WAIT: Duration = Duration::from_secs(7);

/// Writes the `anvil: listener ...` lines.
fn announce(bound: Vec<(String, SocketAddr)>) {
    for (name, addr) in bound {
        eprintln!("anvil: listener {name:?} on {addr}");
    }
}

/// Tells systemd this process is the main one now; says so on stderr when there is no
/// systemd to tell, so an operator of a systemd unit learns the unit was not told.
fn notify_main_pid() {
    if std::env::var_os("NOTIFY_SOCKET").is_none() {
        eprintln!(
            "anvil: upgraded without NOTIFY_SOCKET: if systemd runs the old anvil, it was not \
             told this process (pid {}) is its main process now",
            std::process::id()
        );
        return;
    }
    crate::systemd::notify(&format!("MAINPID={}\nREADY=1\n", std::process::id()));
}

/// What this process takes over from the old one once it alone serves: the admin socket
/// (staged before the handoff, or placed already without one).
struct TakeOver {
    admin: Option<(
        PathBuf,
        Result<tokio::net::UnixListener, crate::admin::Staged>,
    )>,
    reload: ReloadHandle,
    log: AccessLog,
}

impl TakeOver {
    /// `run` at the end of a binary upgrade, and then every log file opened again: this
    /// process opened them before it asked for the handoff, and until now a
    /// `reopen-logs` reached the old one only, so a rotation in between would leave this
    /// one writing into the renamed file. Asked after the admin socket is placed, so that
    /// no later rotation is missed. Never waits.
    fn after_upgrade(self) {
        let reload = self.reload.clone();
        self.run();
        reopen_after_upgrade(&reload);
    }

    /// Puts the admin socket in place and serves it.
    fn run(self) {
        let Some((path, placed)) = self.admin else {
            return;
        };
        match placed.or_else(crate::admin::Staged::place) {
            Ok(listener) => {
                eprintln!("anvil: admin socket on {}", path.display());
                let server = crate::admin::admin_serve(listener, self.reload, self.log);
                tokio::spawn(async move {
                    if let Err(e) = server.await {
                        eprintln!("anvil: admin socket {}: {e}", path.display());
                    }
                });
            }
            // Only after a handoff: this process serves alone, so it serves on without it.
            Err(e) => eprintln!(
                "anvil: admin socket {}: {e}; serving without it",
                path.display()
            ),
        }
    }
}

/// Asks every log writer to open its file again and returns: each does so before the next
/// line it writes. A task then waits for the answers, at most `REOPEN_WAIT` and off the
/// runtime's workers, and warns for each file that was not reopened. It does not take the
/// reload lock, which would delay the ask behind a reload: a file that a reload under way
/// is adding can then be named as pending.
fn reopen_after_upgrade(reload: &ReloadHandle) {
    let asked = reload.site_logs().ask_reopen();
    if asked.is_empty() {
        return;
    }
    tokio::spawn(async move {
        let until = std::time::Instant::now() + REOPEN_WAIT;
        let waiting = {
            let asked = asked.clone();
            tokio::task::spawn_blocking(move || asked.wait(until))
        };
        let limit = REOPEN_WAIT + SHUTDOWN_MARGIN;
        let files = match tokio::time::timeout(limit, waiting).await {
            Ok(Ok(files)) => files,
            Ok(Err(_)) | Err(_) => asked.so_far(),
        };
        let warnings = files
            .into_iter()
            .filter(|file| file.result != "reopened")
            .map(|file| {
                format!(
                    "access log {} not reopened after the upgrade ({}): {}",
                    file.file,
                    file.result,
                    file.error.unwrap_or_default()
                )
            })
            .collect();
        warn_aside(warnings);
    });
}

/// After an upgrade whose outcome is unknown: watches the old process (its pid, and its
/// admin socket answers that carry its instance id) until it shows how it stands.
/// Committed: this process takes over the admin socket and systemd's main pid at once,
/// and ACME once the old one is gone. Gone: it takes over everything. Draining without a
/// commit: it waits for it to be gone. Not committed and serving: it drains and fails
/// through `give_up`. Under way or unclear (its own answer, a third process's, none): it
/// looks again.
async fn resolve(
    mut old: crate::upgrade::Old,
    take_over: TakeOver,
    acme_go: Option<tokio::sync::oneshot::Sender<()>>,
    give_up: tokio::sync::oneshot::Sender<io::Error>,
) {
    use crate::upgrade::OldState;
    let mut take_over = Some(take_over);
    let mut said = false;
    loop {
        match old.look().await {
            OldState::Gone => break,
            OldState::NotCommitted => {
                eprintln!(
                    "anvil: the old anvil did not commit the upgrade and serves on; this one \
                     drains and exits"
                );
                if let Some(t) = take_over {
                    t.reload.begin_handed_off_drain();
                }
                let _ = give_up.send(io::Error::other(
                    "upgrade handoff not committed by the running anvil, which serves on",
                ));
                return;
            }
            // As good as `committed` on the wire: the admin socket and main pid now.
            OldState::Committed => {
                if let Some(t) = take_over.take() {
                    eprintln!(
                        "anvil: the old anvil committed the upgrade; taking over its admin \
                         socket now, ACME once it (pid {}) has exited",
                        shown_pid(&old)
                    );
                    t.after_upgrade();
                    notify_main_pid();
                }
            }
            OldState::Draining if !said => {
                eprintln!(
                    "anvil: the old anvil is draining; taking over once it (pid {}) has exited",
                    shown_pid(&old)
                );
                said = true;
            }
            _ => {}
        }
        tokio::time::sleep(crate::upgrade::POLL).await;
    }
    if let Some(t) = take_over {
        eprintln!("anvil: the old anvil is gone; taking over");
        t.after_upgrade();
        notify_main_pid();
    }
    serve_alone(acme_go);
}

/// The old process's pid as a message shows it.
fn shown_pid(old: &crate::upgrade::Old) -> String {
    old.pid().map_or_else(|| "?".to_string(), |p| p.to_string())
}

/// The old process's ACME has stopped (or it is gone): this one starts its own, and
/// serves alone.
fn serve_alone(acme_go: Option<tokio::sync::oneshot::Sender<()>>) {
    if let Some(go) = acme_go {
        let _ = go.send(());
    }
    eprintln!("anvil: upgrade complete: serving alone, ACME (if configured) runs here");
}

/// Every configured address, bound, in config order. Needs no async runtime.
fn bind_all(loaded: &LoadedConfig) -> io::Result<Vec<(String, std::net::TcpListener)>> {
    let mut sockets = Vec::new();
    for l in &loaded.config.listeners {
        for addr in &l.bind {
            let socket = bind_std(addr)
                .map_err(|e| io::Error::new(e.kind(), format!("bind {addr}: {e}")))?;
            sockets.push((l.name.clone(), socket));
        }
    }
    Ok(sockets)
}

/// Binds `addr` as `tokio::net::TcpListener::bind` does (each address it names in turn,
/// address reuse, a 1024 backlog), non-blocking, with no async runtime.
fn bind_std(addr: &str) -> io::Result<std::net::TcpListener> {
    use std::net::ToSocketAddrs;
    let mut last = None;
    for a in addr.to_socket_addrs()? {
        match listen_on(a) {
            Ok(l) => return Ok(l),
            Err(e) => last = Some(e),
        }
    }
    Err(last.unwrap_or_else(|| {
        io::Error::new(
            io::ErrorKind::InvalidInput,
            "could not resolve to any address",
        )
    }))
}

fn listen_on(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    use rustix::net::{AddressFamily, SocketType, sockopt};
    let family = if addr.is_ipv4() {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    let fd = new_socket(family, SocketType::STREAM)?;
    sockopt::set_socket_reuseaddr(&fd, true)?;
    rustix::net::bind(&fd, &addr)?;
    rustix::net::listen(&fd, 1024)?;
    Ok(std::net::TcpListener::from(fd))
}

/// Connections waiting to be accepted on the peers listener: at most 7 other nodes dial
/// it (each twice while it upgrades), and the mesh caps the handshakes it runs at once.
const PEERS_BACKLOG: i32 = 64;

/// Binds the peers address, as `listen_on` does and with `SO_REUSEPORT`, and does not
/// listen yet. The peers listener is never handed over in a binary upgrade (the old
/// process keeps its links, and its origin, until it exits), so the new process binds the
/// same address while the old one still listens on it, which takes this option on both
/// sockets. On Linux the kernel lets only processes of the same effective user share the
/// address. An address that cannot be bound stops the start here, before the process is
/// confined.
fn bind_peers(addr: SocketAddr) -> io::Result<std::os::fd::OwnedFd> {
    use rustix::net::{AddressFamily, SocketType, sockopt};
    let family = if addr.is_ipv4() {
        AddressFamily::INET
    } else {
        AddressFamily::INET6
    };
    let fd = new_socket(family, SocketType::STREAM)?;
    sockopt::set_socket_reuseaddr(&fd, true)?;
    sockopt::set_socket_reuseport(&fd, true)?;
    rustix::net::bind(&fd, &addr)?;
    Ok(fd)
}

/// Makes the socket `bind_peers` bound a listener. Called just before the mesh starts
/// accepting, and not in `open`: between the two a new process loads its certificates and
/// (in a binary upgrade) takes the client listeners over, and a listening socket would
/// take peer connections in that time that nothing answers, each stalling its dialer
/// until the handshake timeout. Until here Linux refuses a dial, or gives it to the old
/// process, which still listens on the address (macOS drops it instead, and the dialer's
/// own retry lands once this socket listens).
pub(crate) fn listen_peers(socket: std::os::fd::OwnedFd) -> io::Result<std::net::TcpListener> {
    rustix::net::listen(&socket, PEERS_BACKLOG)?;
    Ok(std::net::TcpListener::from(socket))
}

/// A non-blocking, close-on-exec socket.
pub(crate) fn new_socket(
    family: rustix::net::AddressFamily,
    kind: rustix::net::SocketType,
) -> io::Result<std::os::fd::OwnedFd> {
    #[cfg(not(target_vendor = "apple"))]
    {
        use rustix::net::SocketFlags;
        Ok(rustix::net::socket_with(
            family,
            kind,
            SocketFlags::NONBLOCK | SocketFlags::CLOEXEC,
            None,
        )?)
    }
    #[cfg(target_vendor = "apple")]
    {
        let fd = rustix::net::socket(family, kind, None)?;
        rustix::io::fcntl_setfd(&fd, rustix::io::FdFlags::CLOEXEC)?;
        rustix::io::ioctl_fionbio(&fd, true)?;
        Ok(fd)
    }
}

/// The address a `bind` entry names, when other sockets can be matched to it (a literal
/// address with a port other than 0).
fn bind_address(bind: &str) -> Option<SocketAddr> {
    bind.parse::<SocketAddr>().ok().filter(|a| a.port() != 0)
}

/// The listener among `from` bound to `addr`, taken out.
fn take_bound(
    from: &mut Vec<std::net::TcpListener>,
    addr: SocketAddr,
) -> Option<std::net::TcpListener> {
    let i = from
        .iter()
        .position(|l| l.local_addr().is_ok_and(|a| a == addr))?;
    Some(from.swap_remove(i))
}

/// Under socket activation: every configured address must be among the sockets systemd
/// passed, and every passed socket must be one of them.
fn from_systemd(
    loaded: &LoadedConfig,
    mut passed: Vec<std::net::TcpListener>,
) -> io::Result<Vec<(String, std::net::TcpListener)>> {
    let mut sockets = Vec::new();
    for l in &loaded.config.listeners {
        for bind in &l.bind {
            let socket = bind_address(bind)
                .and_then(|addr| take_bound(&mut passed, addr))
                .ok_or_else(|| {
                    io::Error::other(format!(
                        "listener {:?}: bind {bind}: systemd passed no socket bound to it",
                        l.name
                    ))
                })?;
            sockets.push((l.name.clone(), socket));
        }
    }
    if !passed.is_empty() {
        let left: Vec<String> = passed
            .iter()
            .map(|l| {
                l.local_addr()
                    .map_or_else(|e| e.to_string(), |a| a.to_string())
            })
            .collect();
        return Err(io::Error::other(format!(
            "systemd passed sockets no listener binds: {}",
            left.join(", ")
        )));
    }
    Ok(sockets)
}

/// After a handoff: each configured address served on the handed socket bound to it, or
/// bound now when none is; a handed socket no listener binds is closed. `confined`: the
/// capabilities are gone, which a failure to bind then says.
async fn from_handoff(
    loaded: &LoadedConfig,
    received: Vec<crate::upgrade::Received>,
    confined: bool,
) -> io::Result<Vec<(String, TcpListener)>> {
    let mut handed: Vec<std::net::TcpListener> = Vec::new();
    let mut names = Vec::new();
    for r in received {
        names.push((r.listener.local_addr().ok(), r.name));
        handed.push(r.listener);
    }
    let mut sockets = Vec::new();
    for l in &loaded.config.listeners {
        for bind in &l.bind {
            let socket = match bind_address(bind).and_then(|a| take_bound(&mut handed, a)) {
                // Non-blocking, as an old anvil's runtime already made the file description
                // both processes share; it is never made blocking.
                Some(socket) => {
                    socket.set_nonblocking(true)?;
                    TcpListener::from_std(socket)?
                }
                None => TcpListener::bind(bind.as_str())
                    .await
                    .map_err(|e| unhanded_bind_error(bind, &e, confined))?,
            };
            sockets.push((l.name.clone(), socket));
        }
    }
    for l in handed {
        let addr = l.local_addr().ok();
        let name = names
            .iter()
            .find(|(a, _)| *a == addr)
            .map_or("?", |(_, n)| n.as_str());
        let shown = addr.map_or_else(|| "?".to_string(), |a| a.to_string());
        eprintln!("anvil: listener {name:?} on {shown} handed over but not configured: closed");
    }
    Ok(sockets)
}

/// Why an address the old process did not hand over could not be bound. Once confined, a
/// permission failure is the capabilities given up before the handoff (D7): the address
/// needs the running anvil to bind it first, or a restart.
fn unhanded_bind_error(bind: &str, e: &io::Error, confined: bool) -> io::Error {
    let hint = if confined && e.kind() == io::ErrorKind::PermissionDenied {
        " (this anvil gave up its capabilities before the upgrade handoff, so an address the \
         running anvil does not hand over must be bindable without privilege: restart instead \
         of upgrading)"
    } else {
        ""
    };
    io::Error::new(e.kind(), format!("bind {bind}: {e}{hint}"))
}

/// Whether admin socket paths `a` and `b` are the same file name in the same directory.
fn same_socket(a: &Path, b: &Path) -> bool {
    let resolved = |p: &Path| {
        let parent = std::fs::canonicalize(p.parent()?).ok()?;
        Some(parent.join(p.file_name()?))
    };
    matches!((resolved(a), resolved(b)), (Some(x), Some(y)) if x == y)
}

/// Listeners ready to `serve`, and the handle that reloads them.
pub struct Prepared {
    pub reload: ReloadHandle,
    pub listeners: Vec<ListenerSpec>,
}

/// Everything `run` does between binding and serving, for sockets already bound (each with
/// its listener's name): the certificate store and resolver, the reload handle and, with
/// `[acme]`, the challenge answers on every listener and the order scheduler. The
/// scheduler starts once its account is loaded (retried in the background, so a CA outage
/// never stops serving); it gets the certificate plan now and after every reload, and each
/// certificate it writes is swapped into the live resolver. Needs a tokio runtime.
/// `[peers]` is not opened here: only `run` binds the peers listener and starts the links
/// (a `shared` table then counts as one, exchanged with no one).
pub fn prepare(
    loaded: &LoadedConfig,
    policy: Policy,
    sockets: Vec<(String, TcpListener)>,
) -> io::Result<Prepared> {
    let certs = open_certs(loaded, &policy)?;
    prepare_with(loaded, policy, certs, sockets, None, None, None)
}

/// The part of `prepare` that needs no async runtime and starts no thread: the ACME store
/// opened (created mode 700 if absent), the certificate store loaded, the DNS-01 provider
/// credentials and the ACME trust roots read. Any error stops the start.
fn open_certs(loaded: &LoadedConfig, policy: &Policy) -> io::Result<Certs> {
    let acme = loaded.config.acme.as_ref().map(acme_settings);
    // Opened (created mode 700 if absent) before the resolver loads `<store>/certs`.
    let store = match &acme {
        Some(s) => Some(
            anvil_acme::store::ManagedStore::open(&s.store)
                .map_err(|e| io::Error::other(format!("acme store: {e}")))?,
        ),
        None => None,
    };
    let resolver = if loaded.config.listeners.iter().any(|l| l.tls.is_some()) {
        Some(cert_resolver(
            loaded,
            &crate::runtime::planned_dirs(policy),
        )?)
    } else {
        None
    };
    // The DNS-01 providers (their credentials are read here) and the resolver for the
    // address check.
    let dns = match &acme {
        Some(s) => anvil_acme::dns::solver_from_settings(s)
            .map_err(io::Error::other)?
            .map(Arc::new),
        None => None,
    };
    let acme_roots = match &acme {
        Some(s) => Some(
            anvil_acme::roots_with_extra(s.ca_roots_file.as_deref())
                .map_err(|e| io::Error::other(format!("acme: {e}")))?,
        ),
        None => None,
    };
    Ok(Certs {
        acme,
        store,
        resolver,
        dns,
        acme_roots,
    })
}

/// `prepare` with `certs` already opened; with `acme_gate`, the ACME scheduler waits for it
/// before it loads its account, and never starts if it is dropped unsent. With
/// `site_logs`, the log files `open` opened are the ones written; without, they are
/// opened here.
fn prepare_with(
    loaded: &LoadedConfig,
    policy: Policy,
    certs: Certs,
    sockets: Vec<(String, TcpListener)>,
    acme_gate: Option<tokio::sync::oneshot::Receiver<()>>,
    peers: Option<PeersOpened>,
    site_logs: Option<OpenedLogs>,
) -> io::Result<Prepared> {
    let Certs {
        acme,
        store,
        resolver,
        dns,
        acme_roots,
    } = certs;
    let challenges = acme.as_ref().map(|_| Arc::new(AcmeChallenges::new()));
    if let (Some(r), Some(c)) = (&resolver, &challenges) {
        r.set_alpn_source(c.clone());
    }
    let tls = resolver.clone().map(anvil_tls::server_config);
    let http01 = match (&acme, &challenges) {
        (Some(s), Some(c)) => Some(Http01 {
            challenges: c.clone(),
            port: s.http_port,
        }),
        _ => None,
    };
    let wiring = Wiring {
        tls: tls.clone(),
        http01: http01.clone(),
    };
    let listeners = sockets
        .into_iter()
        .map(|(name, socket)| {
            let is_tls = loaded
                .config
                .listeners
                .iter()
                .any(|l| l.name == name && l.tls.is_some());
            ListenerSpec {
                tls: is_tls.then(|| tls.clone()).flatten(),
                http01: http01.clone(),
                name,
                socket,
            }
        })
        .collect();
    let plan = crate::runtime::acme_plan(&policy);
    let reload = ReloadHandle::with_opened(loaded, policy, resolver, peers, site_logs)
        .map_err(io::Error::other)?;
    reload.set_wiring(wiring);
    if let (Some(settings), Some(store), Some(challenges), Some(roots)) =
        (acme, store, challenges, acme_roots)
    {
        let control = Arc::new(AcmeControl::default());
        control.set_plan(plan);
        control.set_dns(dns);
        reload.attach_acme(control.clone());
        start_acme(
            settings,
            store,
            challenges,
            roots,
            control,
            reload.clone(),
            acme_gate,
        );
    }
    Ok(Prepared { reload, listeners })
}

/// `[acme]` as the scheduler takes it.
pub(crate) fn acme_settings(a: &anvil_config::schema::Acme) -> anvil_acme::AcmeSettings {
    anvil_acme::AcmeSettings {
        email: a.email.clone(),
        ca: a.ca.clone(),
        staging_ca: a.staging_ca.clone(),
        store: a.store.clone(),
        ca_roots_file: a.ca_roots_file.clone(),
        http_port: a.http_port,
        tls_port: a.tls_port,
        orders_per_hour: a.orders_per_hour,
        concurrent_orders: a.concurrent_orders,
        per_domain_per_week: a.per_domain_per_week,
        alert_days: a.alert_days,
        // `validate` has already checked these parse.
        expect_addresses: a
            .expect_addresses
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
        dns_resolvers: a
            .dns_resolvers
            .iter()
            .filter_map(|s| s.parse().ok())
            .collect(),
        nameserver_port: a.nameserver_port,
        dns: a
            .dns
            .values()
            .map(|d| anvil_acme::DnsProviderSettings {
                kind: match d.provider {
                    anvil_config::schema::ProviderKind::Cloudflare => {
                        anvil_acme::ProviderKind::Cloudflare
                    }
                    anvil_config::schema::ProviderKind::Route53 => {
                        anvil_acme::ProviderKind::Route53
                    }
                    anvil_config::schema::ProviderKind::Oci => anvil_acme::ProviderKind::Oci,
                },
                credentials_file: d.credentials_file.clone(),
                endpoint: d.endpoint.clone(),
                compartment: d.compartment.clone(),
                metadata_endpoint: d.metadata_endpoint.clone(),
                auth_endpoint: d.auth_endpoint.clone(),
            })
            .collect(),
    }
}

/// Loads (or registers) the account in the background, retrying with backoff, then starts
/// the scheduler and hands it to `control`. With `gate`, nothing starts before it fires,
/// and nothing at all if it is dropped; once it fires, the certificate store is loaded
/// again first.
fn start_acme(
    settings: anvil_acme::AcmeSettings,
    store: anvil_acme::store::ManagedStore,
    challenges: Arc<AcmeChallenges>,
    roots: rustls::RootCertStore,
    control: Arc<AcmeControl>,
    reload: ReloadHandle,
    gate: Option<tokio::sync::oneshot::Receiver<()>>,
) {
    tokio::spawn(async move {
        // Dropped unsent (a handoff that was not committed): ACME never starts here.
        if let Some(gate) = gate {
            if gate.await.is_err() {
                return;
            }
            // The old process's ACME can no longer write the store, but may have since it
            // was loaded here (an order installing through the handoff): load it again, so
            // what it wrote is served (this scheduler finds it valid and does not order).
            let reload = reload.clone();
            let _ = tokio::task::spawn_blocking(move || reload.reload_certs()).await;
        }
        let url = settings.directory_url();
        let mut wait = Duration::from_secs(5);
        // Keeps an account the CA registered but that could not be saved, so a retry saves
        // it instead of registering another.
        let mut loader = anvil_acme::account::AccountLoader::default();
        let account = loop {
            match loader.load(&store, &url, &settings.email, &roots).await {
                Ok(a) => break a,
                Err(e) => {
                    eprintln!(
                        "anvil: acme account at {url}: {e}; retrying in {}s",
                        wait.as_secs()
                    );
                    tokio::time::sleep(wait).await;
                    wait = (wait * 2).min(Duration::from_secs(3600));
                }
            }
        };
        let expect = settings.expect_addresses.clone();
        let handle = anvil_acme::Scheduler::spawn(
            settings,
            store,
            account,
            challenges,
            reload.on_issued(),
            control.dns(),
            expect,
        );
        control.attach(handle);
    });
}

/// The SIGHUP stream.
#[cfg(unix)]
fn hangups() -> io::Result<tokio::signal::unix::Signal> {
    tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup())
}

/// No SIGHUP off Unix.
#[cfg(not(unix))]
fn hangups() -> io::Result<()> {
    Ok(())
}

/// Set once `block_hangups` blocked SIGHUP.
static HANGUPS_BLOCKED: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// For `anvil run`, as its first step, while the process has one thread: blocks SIGHUP, so
/// one sent while it starts (before `run_opened` installs the handler) stays pending instead
/// of ending the process. Threads created later inherit the block; once the handler is
/// installed, `run_opened` unblocks it on the thread it runs on (the main thread, which
/// `block_on` polls on), so SIGHUP is delivered there and becomes a reload.
pub fn block_hangups() -> io::Result<()> {
    hangup_mask(nix::sys::signal::SigmaskHow::SIG_BLOCK)?;
    HANGUPS_BLOCKED.store(true, std::sync::atomic::Ordering::SeqCst);
    Ok(())
}

fn unblock_hangups() {
    if HANGUPS_BLOCKED.swap(false, std::sync::atomic::Ordering::SeqCst)
        && let Err(e) = hangup_mask(nix::sys::signal::SigmaskHow::SIG_UNBLOCK)
    {
        eprintln!("anvil: SIGHUP stays blocked, so it will not reload: {e}");
    }
}

fn hangup_mask(how: nix::sys::signal::SigmaskHow) -> io::Result<()> {
    let mut set = nix::sys::signal::SigSet::empty();
    set.add(nix::sys::signal::Signal::SIGHUP);
    nix::sys::signal::pthread_sigmask(how, Some(&set), None).map_err(io::Error::from)
}

/// Reloads on every SIGHUP, reporting to stderr without waiting for it: this runs on the
/// main task, which also takes the stop signals. Never returns.
#[cfg(unix)]
async fn reload_signals(
    reload: ReloadHandle,
    mut hup: tokio::signal::unix::Signal,
) -> io::Result<()> {
    let mut out = OutcomeWriter::default();
    crate::runtime::reload_on(&reload, async || hup.recv().await, &mut out).await;
    std::future::pending().await
}

/// No SIGHUP off Unix: never returns.
#[cfg(not(unix))]
async fn reload_signals(_reload: ReloadHandle, _hup: ()) -> io::Result<()> {
    std::future::pending().await
}

/// Loads the certificate store into a resolver. A directory that fails to load is a
/// warning; the default certificate failing is fatal, unless `[acme]` will issue it.
fn cert_resolver(
    loaded: &LoadedConfig,
    planned: &[String],
) -> io::Result<Arc<anvil_tls::SniResolver>> {
    let (dir, default_cert) = loaded
        .config
        .cert_store()
        .ok_or_else(|| io::Error::other("a tls listener needs a [tls] section"))?;
    let (store, skipped) =
        crate::runtime::load_certs(&dir, default_cert, planned, &[]).map_err(io::Error::other)?;
    for e in skipped {
        eprintln!("anvil: warning: skipped {e}");
    }
    Ok(Arc::new(anvil_tls::SniResolver::new(&store)))
}

/// Ctrl-C (SIGINT), or SIGTERM on Unix.
#[cfg(unix)]
struct StopSignals {
    int: tokio::signal::unix::Signal,
    term: tokio::signal::unix::Signal,
}

#[cfg(unix)]
impl StopSignals {
    fn new() -> io::Result<StopSignals> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(StopSignals {
            int: signal(SignalKind::interrupt())?,
            term: signal(SignalKind::terminate())?,
        })
    }

    /// The next signal. Cancel-safe: one that arrives between calls is kept.
    async fn recv(&mut self) {
        tokio::select! {
            _ = self.int.recv() => {}
            _ = self.term.recv() => {}
        }
    }
}

/// Ctrl-C.
#[cfg(not(unix))]
struct StopSignals;

#[cfg(not(unix))]
impl StopSignals {
    fn new() -> io::Result<StopSignals> {
        Ok(StopSignals)
    }

    async fn recv(&mut self) {
        let _ = tokio::signal::ctrl_c().await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Instant;

    /// A gate that lets one address hold two connections.
    fn two_per_address() -> Gate {
        Gate {
            permits: None,
            per_ip: (2, IpCounts::default()),
            capacity: Arc::new(arc_swap::ArcSwap::from_pointee(Capacity::unchecked())),
        }
    }

    fn slot(gate: &Gate, ip: &str) -> Result<Option<IpSlot>, ()> {
        gate.ip_slot(ip.parse().unwrap(), false)
    }

    /// Regression caught: each IPv6 address has a cap of its own, so a host with a /64
    /// is not capped at all, or a closed connection does not give its slot back.
    #[test]
    fn an_ipv6_64_holds_one_connection_cap() {
        let gate = two_per_address();
        let first = slot(&gate, "2001:db8:0:1::1").unwrap();
        let _second = slot(&gate, "2001:db8:0:1:ffff:ffff:ffff:ffff").unwrap();
        assert!(slot(&gate, "2001:db8:0:1::3").is_err());
        assert!(slot(&gate, "2001:db8:0:2::1").is_ok());
        drop(first);
        let _third = slot(&gate, "2001:db8:0:1::3").unwrap();
        assert!(slot(&gate, "2001:db8:0:1::4").is_err());
    }

    /// Regression caught: an IPv4 client seen as `::ffff:a.b.c.d` is counted apart from
    /// its plain form, or all of IPv4 written that way is one client.
    #[test]
    fn a_mapped_ipv4_address_shares_the_cap_of_the_plain_one() {
        let gate = two_per_address();
        let mapped = slot(&gate, "::ffff:192.0.2.1").unwrap();
        let plain = slot(&gate, "192.0.2.1").unwrap();
        assert!(slot(&gate, "::ffff:192.0.2.1").is_err());
        assert!(slot(&gate, "192.0.2.1").is_err());
        assert!(slot(&gate, "::ffff:192.0.2.2").is_ok());
        drop((mapped, plain));
        assert!(gate.per_ip.1.lock().unwrap().is_empty());
    }

    /// `block_on_then_stop` on a thread of its own, over a runtime like `anvil run`'s:
    /// what it returned and how long it took, or None when it has not returned within
    /// `within`. A call that never returns fails the test that asked, and hangs nothing.
    fn stop_within<F>(within: Duration, future: F) -> Option<(F::Output, Duration)>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (done, returned) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let start = Instant::now();
            let out = block_on_then_stop(runtime, future);
            let _ = done.send((out, start.elapsed()));
        });
        returned.recv_timeout(within).ok()
    }

    /// A blocking task that never ends (a write or a name lookup on a hung mount or
    /// network) is waited for `LOG_DRAIN_WAIT` and then left behind: the exit is held for
    /// that long and no longer, and the future's value comes back unchanged.
    /// Regression: the runtime dropped (`block_on` alone), which waits for the blocking
    /// pool without a limit, so one stuck task holds the process open for ever; or the
    /// task given less than the whole limit.
    #[test]
    fn a_stuck_blocking_task_does_not_hold_exit() {
        // Held to the end of the test: the task below never ends before that.
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let returned = stop_within(LOG_DRAIN_WAIT + Duration::from_secs(2), async move {
            let (started, running) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = held.recv();
            });
            // Running, not merely queued: a task that never started is not waited for.
            running.await.unwrap();
            7
        });
        let (out, took) = returned.expect("a stuck blocking task held the exit");
        assert_eq!(out, 7);
        assert!(
            took >= LOG_DRAIN_WAIT,
            "{took:?}: given less than the limit"
        );
        drop(hold);
    }

    /// A blocking task that ends within the limit is waited for to its end (a certificate
    /// store write in progress is finished, not cut), and the exit takes no longer than
    /// the task does.
    /// Regression: the runtime ended without waiting (`shutdown_background`), or the
    /// whole limit waited whatever is running.
    #[test]
    fn a_blocking_task_that_ends_is_waited_for() {
        // What the task takes: far below the limit, and long enough that an exit that
        // does not wait is over first.
        const WORK: Duration = Duration::from_millis(300);
        let finished = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let flag = finished.clone();
        let (_never, wait) = std::sync::mpsc::channel::<()>();
        let returned = stop_within(LOG_DRAIN_WAIT + Duration::from_secs(2), async move {
            let (started, running) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = wait.recv_timeout(WORK);
                flag.store(true, std::sync::atomic::Ordering::SeqCst);
            });
            running.await.unwrap();
        });
        let ((), took) = returned.expect("the exit was held");
        assert!(
            finished.load(std::sync::atomic::Ordering::SeqCst),
            "the exit did not wait for a running blocking task"
        );
        assert!(took >= WORK, "{took:?}");
        assert!(
            took < LOG_DRAIN_WAIT,
            "{took:?}: the whole limit was waited"
        );
    }

    /// With nothing on the blocking pool the exit does not wait at all: an orderly exit
    /// is as fast as it was. Also with tasks still spawned on the runtime, which end with
    /// it as before.
    /// Regression: the limit waited as a fixed pause at every exit.
    #[test]
    fn an_exit_with_nothing_stuck_does_not_wait() {
        let returned = stop_within(LOG_DRAIN_WAIT + Duration::from_secs(2), async {
            // A connection task that would never end by itself.
            tokio::spawn(std::future::pending::<()>());
            "done"
        });
        let (out, took) = returned.expect("the exit was held");
        assert_eq!(out, "done");
        assert!(took < Duration::from_secs(2), "{took:?}");
    }

    /// A panic in the future does not leave the runtime to be dropped, which waits for
    /// the blocking pool without a limit: the panic unwinds through `block_on_then_stop`
    /// within the same limit as an orderly exit, and is still a panic to the caller.
    /// Regression: the runtime ended only on the way out of `block_on`, so that a panic
    /// drops it and a stuck blocking task holds the process open for ever.
    #[test]
    fn a_panic_beside_a_stuck_blocking_task_unwinds_within_the_limit() {
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        // Held to the end of the test: the task below never ends before that.
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let (done, unwound) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let start = Instant::now();
            let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                block_on_then_stop(runtime, async move {
                    let (started, running) = tokio::sync::oneshot::channel();
                    tokio::task::spawn_blocking(move || {
                        let _ = started.send(());
                        let _ = held.recv();
                    });
                    running.await.unwrap();
                    panic!("the main future panics (a test of the exit limit)");
                })
            }));
            let _ = done.send((ended.is_err(), start.elapsed()));
        });
        let (panicked, took) = unwound
            .recv_timeout(LOG_DRAIN_WAIT + Duration::from_secs(2))
            .expect("a panic left a stuck blocking task holding the exit");
        assert!(panicked, "the panic was swallowed");
        assert!(
            took >= LOG_DRAIN_WAIT,
            "{took:?}: given less than the limit"
        );
        drop(hold);
    }

    /// `end_within` at its limit: with a blocking task that never ends it waits the
    /// limit, no longer, and says that it cut something off; with nothing running it
    /// returns at once and says nothing was cut.
    /// Regression: a stuck exit that looks like an orderly one, or an orderly exit that
    /// says work was cut off.
    #[test]
    fn end_within_says_when_it_cut_work_off() {
        const LIMIT: Duration = Duration::from_secs(1);
        let build = || {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap()
        };
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let runtime = build();
        runtime.block_on(async move {
            let (started, running) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = held.recv();
            });
            running.await.unwrap();
        });
        let (done, ended) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let start = Instant::now();
            let _ = done.send((end_within(runtime, LIMIT), start.elapsed()));
        });
        let (cut, took) = ended
            .recv_timeout(LIMIT + Duration::from_secs(2))
            .expect("a stuck blocking task held the end of the runtime");
        assert!(cut, "a stuck task was cut off and nothing said so");
        assert!(took >= LIMIT, "{took:?}: given less than the limit");
        drop(hold);

        let runtime = build();
        runtime.block_on(async {
            // A blocking task that ran and ended, and a task that never ends by itself.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            tokio::spawn(std::future::pending::<()>());
        });
        let start = Instant::now();
        assert!(
            !end_within(runtime, LIMIT),
            "an orderly end said it cut work"
        );
        assert!(start.elapsed() < LIMIT, "{:?}", start.elapsed());
    }

    /// Runs the test `name` of this module again in a process of its own, with `var` set
    /// and `--nocapture` (so that `eprintln!` takes the real stderr). With `close_stderr`
    /// the reader of the child's stderr is gone, so every write to it answers EPIPE.
    fn run_alone(name: &str, var: &str, close_stderr: bool) {
        let mut child = std::process::Command::new(std::env::current_exe().unwrap())
            .args([&format!("server::tests::{name}"), "--exact", "--nocapture"])
            .env(var, "1")
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let stderr = child.stderr.take();
        let kept = (!close_stderr).then_some(stderr);
        let out = child.wait_with_output().unwrap();
        drop(kept);
        let said = String::from_utf8_lossy(&out.stdout);
        assert!(
            said.contains("1 passed"),
            "the child run failed ({:?}): {said}",
            out.status
        );
    }

    /// A panic in the main future, work cut off at exit and a stderr whose reader is gone:
    /// the panic goes on unwinding.
    /// Regression: the cut-off line written with `eprintln!` in the guard's `Drop`, which
    /// panics on EPIPE, so that a second panic aborts the process (SIGABRT).
    #[test]
    fn a_closed_stderr_does_not_turn_a_cut_off_panic_into_an_abort() {
        const CHILD: &str = "ANVIL_CLOSED_STDERR_CHILD";
        if std::env::var_os(CHILD).is_none() {
            run_alone(
                "a_closed_stderr_does_not_turn_a_cut_off_panic_into_an_abort",
                CHILD,
                true,
            );
            return;
        }
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .unwrap();
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let ended = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            block_on_then_stop(runtime, async move {
                let (started, running) = tokio::sync::oneshot::channel();
                tokio::task::spawn_blocking(move || {
                    let _ = started.send(());
                    let _ = held.recv();
                });
                running.await.unwrap();
                panic!("the main future panics (a test of the cut-off line)");
            })
        }));
        assert!(ended.is_err(), "the panic was swallowed");
        drop(hold);
    }

    /// A file that never takes a byte.
    struct Stalled(std::sync::mpsc::Receiver<()>);

    impl io::Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let _ = self.0.recv();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The log drain names each file it could not write, on a stderr that may be stuck:
    /// it waits `SHUTDOWN_MARGIN` for that line and goes on.
    /// Regression: the line written with `eprintln!` on the main future, which then never
    /// ends, so the process never reaches the exit limit.
    #[test]
    fn a_stuck_stderr_does_not_hold_the_log_drain() {
        const CHILD: &str = "ANVIL_STUCK_STDERR_DRAIN_CHILD";
        if std::env::var_os(CHILD).is_none() {
            run_alone("a_stuck_stderr_does_not_hold_the_log_drain", CHILD, false);
            return;
        }
        let (_release, released) = std::sync::mpsc::channel();
        let sites = crate::site_log::SiteLogs::over("a", Box::new(Stalled(released)), 2);
        let logs = RequestLog {
            stdout: AccessLog::with_queue(Box::new(io::sink()), 2),
            sites: sites.clone(),
        };
        logs.sites
            .sink_for("a")
            .unwrap()
            .push_for_tests(b"{}".to_vec());
        // Held by this thread; the drain runs on another, so it cannot take it.
        let held = std::io::stderr().lock();
        let (done, drained) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap();
            let _ = done.send(runtime.block_on(drain_logs(logs)));
        });
        let returned = drained.recv_timeout(LOG_DRAIN_WAIT + Duration::from_secs(4));
        drop(held);
        assert!(returned.expect("the log drain blocked on stderr"));
    }

    /// Loops that never end, and the senders that keep them so.
    fn stuck(n: usize) -> (Stopped, Vec<watch::Sender<()>>) {
        (0..n)
            .map(|i| {
                let (tx, rx) = watch::channel(());
                ((("l".to_string(), i.to_string()), rx), tx)
            })
            .unzip()
    }

    /// Regression that fails it: each listener gets a bound of its own, so a drain (and
    /// the admin answer to it) waits once per stuck listener.
    #[tokio::test]
    async fn stuck_listeners_share_one_bound() {
        let (stopped, _running) = stuck(4);
        let start = Instant::now();
        wait_closed_within(stopped, Duration::from_millis(500)).await;
        let took = start.elapsed();
        assert!(took >= Duration::from_millis(500), "{took:?}");
        assert!(took < Duration::from_millis(1500), "{took:?}");
    }

    /// A peers directory in `dir` for node `edge-a`: a CA, a certificate whose DNS SAN is
    /// `san`, and its key. Returns the directory.
    fn peer_files(dir: &Path, san: &str) -> PathBuf {
        let keys = dir.join("keys");
        std::fs::create_dir(&keys).unwrap();
        let mut ca = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
        ca.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        let ca_key = rcgen::KeyPair::generate().unwrap();
        let ca_cert = ca.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca, ca_key);
        let key = rcgen::KeyPair::generate().unwrap();
        let leaf = rcgen::CertificateParams::new(vec![san.to_string()])
            .unwrap()
            .signed_by(&key, &issuer)
            .unwrap();
        std::fs::write(keys.join("ca.crt"), ca_cert.pem()).unwrap();
        std::fs::write(keys.join("edge-a.crt"), leaf.pem()).unwrap();
        std::fs::write(keys.join("edge-a.key"), key.serialize_pem()).unwrap();
        keys
    }

    /// A config for node `edge-a` with the files of `keys` and a peers listener on an
    /// ephemeral loopback port; `peers` false leaves `[peers]` out.
    fn peers_config(dir: &Path, keys: &Path, peers: bool) -> LoadedConfig {
        let k = keys.display();
        let section = format!(
            "[peers]\nname = \"edge-a\"\nbind = \"127.0.0.1:0\"\ncert = \"{k}/edge-a.crt\"\n\
             key = \"{k}/edge-a.key\"\nca = \"{k}/ca.crt\"\n"
        );
        let path = dir.join("anvil.toml");
        let text = format!(
            "{}[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\n",
            if peers { &section } else { "" }
        );
        std::fs::write(&path, text).unwrap();
        anvil_config::load(&path).unwrap()
    }

    /// Regression that fails it: a config without `[peers]` opens a peers socket or reads
    /// a file for it; with `[peers]` the address is not bound by `open` (so it would be
    /// bound after the sandbox applies, and a taken address would not stop the start), or
    /// it listens already (so peer connections are taken before the mesh can answer them,
    /// and stall); or the incarnation is not this start's.
    #[test]
    fn open_binds_the_peers_address_and_does_not_listen() {
        let dir = tempfile::tempdir().unwrap();
        let keys = peer_files(dir.path(), "edge-a");
        assert!(
            open_peers(&peers_config(dir.path(), &keys, false))
                .unwrap()
                .is_none()
        );
        let before = crate::runtime::unix_ms();
        let opened = open_peers(&peers_config(dir.path(), &keys, true))
            .unwrap()
            .expect("[peers] binds its address");
        assert!((before..=crate::runtime::unix_ms()).contains(&opened.incarnation));
        let bound: SocketAddr = rustix::net::getsockname(&opened.socket)
            .unwrap()
            .try_into()
            .unwrap();
        assert!(bound.ip().is_loopback() && bound.port() != 0);
        // Bound and not listening: no connection is taken. Linux refuses the dial at
        // once; macOS drops it, and the dialer's retry lands once the socket listens.
        let short = std::time::Duration::from_millis(300);
        let not_taken = std::net::TcpStream::connect_timeout(&bound, short).unwrap_err();
        if cfg!(target_os = "linux") {
            assert_eq!(not_taken.kind(), io::ErrorKind::ConnectionRefused);
        }
        // Listening, once the mesh is about to start: a connect completes.
        let listener = listen_peers(opened.socket).unwrap();
        assert_eq!(listener.local_addr().unwrap(), bound);
        assert!(std::net::TcpStream::connect(bound).is_ok());

        // An address something else holds stops the start in `open`, naming the setting.
        let taken = listen_on(SocketAddr::from(([127, 0, 0, 1], 0))).unwrap();
        let addr = taken.local_addr().unwrap();
        let path = dir.path().join("anvil.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        let moved = text.replacen("bind = \"127.0.0.1:0\"", &format!("bind = \"{addr}\""), 1);
        assert_ne!(moved, text);
        std::fs::write(&path, moved).unwrap();
        let Err(e) = open_peers(&anvil_config::load(&path).unwrap()) else {
            panic!("a taken peers address was bound")
        };
        assert_eq!(e.kind(), io::ErrorKind::AddrInUse);
        assert!(
            e.to_string().starts_with(&format!("[peers] bind {addr}: ")),
            "{e}"
        );
    }

    /// Regression that fails it: a peers socket that `open` bound and that then cannot be
    /// made a listener is reported as `[peers] bind`, which sends the operator after an
    /// address that did bind. The message must say listen and name the address as
    /// configured. A bound datagram socket stands in: it is bound, and cannot listen.
    #[tokio::test]
    async fn a_peers_socket_that_cannot_listen_says_listen() {
        let dir = tempfile::tempdir().unwrap();
        let keys = peer_files(dir.path(), "edge-a");
        // The client listener on another address than the peers one, so the config
        // compiles (nothing here binds it).
        let path = peers_config(dir.path(), &keys, true).config_path;
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(
            &path,
            text.replace("[\"127.0.0.1:0\"]", "[\"127.0.0.2:0\"]"),
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        let mut opened = open_peers(&loaded).unwrap().expect("[peers] is set");
        let datagram = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        opened.socket = std::os::fd::OwnedFd::from(datagram);
        let policy = anvil_policy::Policy::compile(&loaded).unwrap();
        let Err(e) = ReloadHandle::with_opened(&loaded, policy, None, Some(opened), None) else {
            panic!("a socket that cannot listen started the mesh")
        };
        assert!(
            e.starts_with("[peers] cannot listen on 127.0.0.1:0: "),
            "{e}"
        );
        assert!(!e.contains("bind"), "{e}");
    }

    /// Security. Regression that fails it: a peers certificate for another node, a key
    /// that is not the certificate's, or a missing file starts anyway; or the error does
    /// not name the setting and the file, or shows what a file holds.
    #[test]
    fn open_refuses_peers_files_that_are_not_this_nodes() {
        let why = |loaded: &LoadedConfig| match open_peers(loaded) {
            Ok(_) => panic!("started"),
            Err(e) => e.to_string(),
        };
        let dir = tempfile::tempdir().unwrap();
        let keys = peer_files(dir.path(), "edge-b");
        let loaded = peers_config(dir.path(), &keys, true);
        let cert = keys.join("edge-a.crt");
        assert_eq!(
            why(&loaded),
            format!(
                "[peers] cert {}: does not carry this node's name \"edge-a\" as a DNS SAN",
                cert.display()
            )
        );

        let dir = tempfile::tempdir().unwrap();
        let keys = peer_files(dir.path(), "edge-a");
        let loaded = peers_config(dir.path(), &keys, true);
        let key = keys.join("edge-a.key");
        let other = rcgen::KeyPair::generate().unwrap().serialize_pem();
        std::fs::write(&key, &other).unwrap();
        let text = why(&loaded);
        assert_eq!(
            text,
            format!(
                "[peers] key {}: does not match the certificate",
                key.display()
            )
        );
        std::fs::write(&key, "not a key").unwrap();
        let text = why(&loaded);
        assert!(text.starts_with(&format!("[peers] key {}: ", key.display())));
        assert!(!text.contains("not a key"), "the error shows the file");
        std::fs::remove_file(keys.join("ca.crt")).unwrap();
        let text = why(&loaded);
        let ca = format!("[peers] ca {}: ", keys.join("ca.crt").display());
        assert!(text.starts_with(&ca), "{text}");
    }

    /// The peers listener is not handed over in a binary upgrade: the new process binds
    /// the address while the old one still listens on it. Regression that fails it: the
    /// second bind is refused (the upgrade of a node with `[peers]` cannot start). A
    /// client listener's address stays exclusive.
    #[test]
    fn the_peers_address_can_be_bound_beside_a_running_anvil() {
        let any = SocketAddr::from(([127, 0, 0, 1], 0));
        let old = listen_peers(bind_peers(any).unwrap()).unwrap();
        let addr = old.local_addr().unwrap();
        let new = bind_peers(addr).expect("the new process binds the same address");
        let new = listen_peers(new).unwrap();
        assert_eq!(new.local_addr().unwrap(), addr);
        let client = listen_on(any).unwrap();
        let taken = listen_on(client.local_addr().unwrap());
        assert_eq!(taken.unwrap_err().kind(), io::ErrorKind::AddrInUse);
    }

    /// D7: an upgrading anvil has no capabilities left when it binds what the old one did
    /// not hand over. Regression that fails it: the permission error says nothing of why,
    /// or the hint is given where capabilities play no part.
    #[test]
    fn unhanded_privileged_bind_says_why() {
        let denied = io::Error::from(io::ErrorKind::PermissionDenied);
        let e = unhanded_bind_error("0.0.0.0:80", &denied, true);
        assert_eq!(e.kind(), io::ErrorKind::PermissionDenied);
        let text = e.to_string();
        assert!(text.starts_with("bind 0.0.0.0:80: "), "{text}");
        assert!(text.contains("capabilities"), "{text}");
        assert!(text.contains("restart"), "{text}");
        let unconfined = unhanded_bind_error("0.0.0.0:80", &denied, false).to_string();
        assert!(!unconfined.contains("capabilities"), "{unconfined}");
        let in_use = io::Error::from(io::ErrorKind::AddrInUse);
        let busy = unhanded_bind_error("0.0.0.0:80", &in_use, true).to_string();
        assert!(!busy.contains("capabilities"), "{busy}");
    }

    /// Regression that fails it: the report of a stuck listener is written on the waiting
    /// thread, so a stderr nothing reads holds up the drain.
    ///
    /// The test runs itself again with `--nocapture`, where `eprintln!` takes the real
    /// stderr lock, and holds that lock as a stuck stderr would.
    #[test]
    fn a_stuck_stderr_does_not_hold_the_wait() {
        const CHILD: &str = "ANVIL_STUCK_STDERR_CHILD";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "server::tests::a_stuck_stderr_does_not_hold_the_wait",
                    "--exact",
                    "--nocapture",
                ])
                .env(CHILD, "1")
                .output()
                .unwrap();
            let out = String::from_utf8_lossy(&status.stdout);
            assert!(out.contains("1 passed"), "the child run failed: {out}");
            return;
        }
        let held = std::io::stderr().lock();
        let (done, waited) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let runtime = tokio::runtime::Builder::new_current_thread()
                .enable_time()
                .build()
                .unwrap();
            let (stopped, _running) = stuck(1);
            runtime.block_on(wait_closed_within(stopped, Duration::from_millis(50)));
            let _ = done.send(());
        });
        let returned = waited.recv_timeout(Duration::from_secs(5));
        drop(held);
        returned.expect("the wait blocked on stderr");
    }

    /// Runs `resolve` for `old` over a handle whose site log was renamed away, as a
    /// rotation during the upgrade leaves it, and returns once a file is at the log's
    /// name again. `resolve` is then stopped: it may still be waiting for `old`.
    async fn resolve_opens_the_log_again(old: crate::upgrade::Old) {
        let (_tmp, reload, file) = crate::admin::tests::logged();
        std::fs::rename(&file, file.with_extension("log.1")).unwrap();
        let take_over = TakeOver {
            admin: None,
            reload,
            log: AccessLog::with_queue(Box::new(io::sink()), 2),
        };
        let (give_up, _gave_up) = tokio::sync::oneshot::channel();
        let resolving = tokio::spawn(resolve(old, take_over, None, give_up));
        let end = Instant::now() + Duration::from_secs(10);
        while !file.exists() {
            assert!(Instant::now() < end, "the log file was not opened again");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        resolving.abort();
    }

    /// Regression that fails it: the takeover from an old anvil that is found gone leaves
    /// the log files as they were opened before the handoff.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_takeover_from_a_gone_anvil_opens_the_logs_again() {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        let nowhere = PathBuf::from("/nonexistent/anvil-test.sock");
        resolve_opens_the_log_again(crate::upgrade::Old::for_tests(child.id(), "x", nowhere)).await;
    }

    /// Regression that fails it: the takeover from an old anvil found committed (it is
    /// still running, so the takeover once it is gone does not come) leaves the log files
    /// as they were opened before the handoff.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_takeover_from_a_committed_anvil_opens_the_logs_again() {
        use tokio::io::{AsyncBufReadExt, AsyncWriteExt};
        let dir = tempfile::tempdir().unwrap();
        let socket = dir.path().join("s");
        let listener = tokio::net::UnixListener::bind(&socket).unwrap();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let mut stream = tokio::io::BufReader::new(stream);
                let mut asked = String::new();
                let _ = stream.read_line(&mut asked).await;
                let answer = b"{\"ok\":true,\"instance\":\"x\",\"upgrade\":\"committed\"}\n";
                let _ = stream.write_all(answer).await;
            }
        });
        // This process: alive for as long as the test runs.
        let old = crate::upgrade::Old::for_tests(std::process::id(), "x", socket);
        resolve_opens_the_log_again(old).await;
    }
}
