//! Accept loop, connection limits, and `anvil run`.

use crate::access_log::AccessLog;
use crate::core::Shared;
use crate::dispatch::{Transport, handle_conn};
use anvil_config::LoadedConfig;
use anvil_h1::{ConnLimits, HeadLimits};
use anvil_policy::Policy;
use anvil_proxy::Upstreams;
use std::collections::{BTreeMap, HashMap};
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

/// Default upstream `timeout`, also the default gap allowed between response body frames.
pub(crate) const DEFAULT_UPSTREAM_TIMEOUT: Duration = Duration::from_secs(60);
/// How long shutdown waits for the access log writer to finish.
const LOG_DRAIN_WAIT: Duration = Duration::from_secs(5);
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
}

/// Serves already-bound listeners until the returned future is dropped.
pub async fn serve(
    policy: Arc<Policy>,
    upstreams: Arc<Upstreams>,
    listeners: Vec<ListenerSpec>,
    log: AccessLog,
) -> io::Result<()> {
    let limits = policy.limits();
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
    let body_gap: BTreeMap<String, Duration> = policy
        .upstreams()
        .iter()
        .map(|(name, u)| {
            let t = u.timeout.map_or(DEFAULT_UPSTREAM_TIMEOUT, |d| d.0);
            (name.clone(), t)
        })
        .collect();
    let gate = Gate {
        permits: Arc::new(Semaphore::new(limits.max_connections)),
        per_ip: limits
            .max_connections_per_ip
            .map(|max| (max, Arc::new(Mutex::new(HashMap::new())))),
    };
    let shared = Arc::new(Shared {
        policy,
        upstreams,
        log,
        limits: conn_limits,
        body_gap,
    });
    let mut loops = JoinSet::new();
    for spec in listeners {
        loops.spawn(accept_loop(
            shared.clone(),
            gate.clone(),
            Arc::from(spec.name),
            spec.socket,
            spec.tls,
        ));
    }
    while loops.join_next().await.is_some() {}
    Ok(())
}

/// Live connection count per peer IP.
type IpCounts = Arc<Mutex<HashMap<IpAddr, usize>>>;

#[derive(Clone)]
struct Gate {
    permits: Arc<Semaphore>,
    per_ip: Option<(usize, IpCounts)>,
}

/// Holds one slot of a peer IP's connection count until dropped.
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
    /// `Err(())` when the peer is at its limit; `Ok(None)` when there is no per-IP limit.
    fn ip_slot(&self, ip: IpAddr) -> Result<Option<IpSlot>, ()> {
        let Some((max, counts)) = &self.per_ip else {
            return Ok(None);
        };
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

async fn accept_loop(
    shared: Arc<Shared>,
    gate: Gate,
    name: Arc<str>,
    listener: TcpListener,
    tls: Option<Arc<rustls::ServerConfig>>,
) {
    loop {
        let (stream, peer) = match listener.accept().await {
            Ok(accepted) => accepted,
            Err(e) => {
                eprintln!("anvil: accept on listener {name:?}: {e}");
                tokio::time::sleep(ACCEPT_BACKOFF).await;
                continue;
            }
        };
        // Over max_connections: close at once, no response. The permit is taken only now,
        // so idle listeners hold none.
        let Ok(permit) = gate.permits.clone().try_acquire_owned() else {
            continue;
        };
        // Over the per-IP limit: close without a response.
        let Ok(slot) = gate.ip_slot(peer.ip()) else {
            continue;
        };
        let _ = stream.set_nodelay(true);
        let shared = shared.clone();
        let name = name.clone();
        let tls = tls.clone();
        spawn_conn(async move {
            let _permit = permit;
            let _slot = slot;
            let ip = peer.ip();
            let Some(config) = tls else {
                handle_conn(shared, name, stream, ip, Transport::Plain).await;
                return;
            };
            let Some((stream, names, alpn)) =
                handshake(&config, stream, shared.limits.header_timeout).await
            else {
                return;
            };
            // HTTP/2 arrives with its own driver; until then it is closed.
            if alpn.as_deref() == Some(b"h2".as_slice()) {
                return;
            }
            handle_conn(shared, name, stream, ip, Transport::Tls(names)).await;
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

/// `anvil run`: binds every listener address, logs to stdout and serves until Ctrl-C or
/// SIGTERM. TLS listeners share one certificate store read from the config's `[tls]`.
pub async fn run(loaded: &LoadedConfig, policy: Policy) -> io::Result<()> {
    let tls = if loaded.config.listeners.iter().any(|l| l.tls.is_some()) {
        Some(tls_config(loaded)?)
    } else {
        None
    };
    let mut listeners = Vec::new();
    for l in &loaded.config.listeners {
        for addr in &l.bind {
            let socket = TcpListener::bind(addr.as_str())
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("bind {addr}: {e}")))?;
            eprintln!("anvil: listener {:?} on {}", l.name, socket.local_addr()?);
            listeners.push(ListenerSpec {
                name: l.name.clone(),
                socket,
                tls: l.tls.is_some().then(|| tls.clone()).flatten(),
            });
        }
    }
    let upstreams = Arc::new(Upstreams::from_config(policy.upstreams()));
    let log = AccessLog::new(Box::new(io::stdout()));
    let result = tokio::select! {
        r = serve(Arc::new(policy), upstreams, listeners, log.clone()) => r,
        r = shutdown_signal() => r,
    };
    // Connection tasks still hold log handles, so ask the writer to drain and stop. Bounded:
    // stdout may be stuck.
    let drained = tokio::task::spawn_blocking(move || log.shutdown(LOG_DRAIN_WAIT)).await;
    if !matches!(drained, Ok(true)) {
        eprintln!("anvil: access log not fully written at shutdown");
    }
    result
}

/// Loads the certificate store. A directory that fails to load is a warning; the default
/// certificate failing is fatal.
fn tls_config(loaded: &LoadedConfig) -> io::Result<Arc<rustls::ServerConfig>> {
    let section = loaded
        .config
        .tls
        .as_ref()
        .ok_or_else(|| io::Error::other("a tls listener needs a [tls] section"))?;
    let (store, skipped) =
        anvil_tls::CertStore::load(&section.cert_dir, section.default_cert.as_deref())
            .map_err(io::Error::other)?;
    for e in skipped {
        eprintln!("anvil: warning: skipped {e}");
    }
    let resolver = Arc::new(anvil_tls::SniResolver::new(&store));
    Ok(anvil_tls::server_config(resolver))
}

/// Ctrl-C, or SIGTERM on Unix.
#[cfg(unix)]
async fn shutdown_signal() -> io::Result<()> {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())?;
    tokio::select! {
        r = tokio::signal::ctrl_c() => r,
        _ = term.recv() => Ok(()),
    }
}

/// Ctrl-C.
#[cfg(not(unix))]
async fn shutdown_signal() -> io::Result<()> {
    tokio::signal::ctrl_c().await
}
