//! Accept loop, connection limits, and `anvil run`.

use crate::access_log::AccessLog;
use crate::acme_challenges::AcmeChallenges;
use crate::core::Shared;
use crate::dispatch::{Transport, handle_conn};
use crate::runtime::ReloadHandle;
use anvil_config::LoadedConfig;
use anvil_h1::{ConnLimits, HeadLimits};
use anvil_policy::Policy;
use std::collections::HashMap;
use std::io;
use std::net::IpAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio::task::JoinSet;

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

/// Serves already-bound listeners until the returned future is dropped. The config
/// snapshot comes from `reload`, which can replace it while serving; the limits are the
/// ones it started with.
pub async fn serve(
    reload: ReloadHandle,
    listeners: Vec<ListenerSpec>,
    log: AccessLog,
) -> io::Result<()> {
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
        permits: Arc::new(Semaphore::new(limits.max_connections)),
        per_ip: limits
            .max_connections_per_ip
            .map(|max| (max, Arc::new(Mutex::new(HashMap::new())))),
    };
    let shared = Arc::new(Shared {
        runtime: reload.runtime(),
        log,
        limits: conn_limits,
    });
    let mut loops = JoinSet::new();
    for spec in listeners {
        // Only a cleartext listener bound to `http_port` answers HTTP-01.
        let http01 = match (&spec.tls, spec.http01, spec.socket.local_addr()) {
            (None, Some(h), Ok(addr)) if addr.port() == h.port => Some(h.challenges),
            _ => None,
        };
        loops.spawn(accept_loop(
            shared.clone(),
            gate.clone(),
            Arc::from(spec.name),
            spec.socket,
            spec.tls,
            http01,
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
    http01: Option<Arc<AcmeChallenges>>,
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
        let http01 = http01.clone();
        spawn_conn(async move {
            let _permit = permit;
            let _slot = slot;
            let ip = peer.ip();
            let Some(config) = tls else {
                handle_conn(shared, name, stream, ip, Transport::Plain(http01)).await;
                return;
            };
            let Some((stream, names, alpn)) =
                handshake(&config, stream, shared.limits.header_timeout).await
            else {
                return;
            };
            // A TLS-ALPN-01 validation ends with the handshake: no HTTP follows.
            if alpn.as_deref() == Some(anvil_tls::ACME_TLS_ALPN) {
                let mut stream = stream;
                let _ = stream.shutdown().await;
                return;
            }
            if alpn.as_deref() == Some(b"h2".as_slice()) {
                crate::h2::serve(shared, name, stream, ip, names).await;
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
/// SIGTERM. TLS listeners share one certificate store read from the config's `[tls]`. On
/// Unix, SIGHUP reloads the config file and the certificate store; the outcome goes to
/// stderr.
pub async fn run(loaded: &LoadedConfig, policy: Policy) -> io::Result<()> {
    // Installed first, so a SIGHUP never takes its default action (exit) once serving.
    let hangups = hangups()?;
    let resolver = if loaded.config.listeners.iter().any(|l| l.tls.is_some()) {
        Some(cert_resolver(loaded)?)
    } else {
        None
    };
    let tls = resolver.clone().map(anvil_tls::server_config);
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
                http01: None,
            });
        }
    }
    let reload = ReloadHandle::new(loaded, policy, resolver).map_err(io::Error::other)?;
    let reloads = reload_signals(reload.clone(), hangups);
    let log = AccessLog::new(Box::new(io::stdout()));
    let result = tokio::select! {
        r = serve(reload, listeners, log.clone()) => r,
        r = shutdown_signal() => r,
        r = reloads => r,
    };
    // Connection tasks still hold log handles, so ask the writer to drain and stop. Bounded:
    // stdout may be stuck.
    let drained = tokio::task::spawn_blocking(move || log.shutdown(LOG_DRAIN_WAIT)).await;
    if !matches!(drained, Ok(true)) {
        eprintln!("anvil: access log not fully written at shutdown");
    }
    result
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

/// Reloads on every SIGHUP, reporting to stderr. Never returns.
#[cfg(unix)]
async fn reload_signals(
    reload: ReloadHandle,
    mut hup: tokio::signal::unix::Signal,
) -> io::Result<()> {
    crate::runtime::reload_on(&reload, async || hup.recv().await, &mut io::stderr()).await;
    std::future::pending().await
}

/// No SIGHUP off Unix: never returns.
#[cfg(not(unix))]
async fn reload_signals(_reload: ReloadHandle, _hup: ()) -> io::Result<()> {
    std::future::pending().await
}

/// Loads the certificate store into a resolver. A directory that fails to load is a
/// warning; the default certificate failing is fatal.
fn cert_resolver(loaded: &LoadedConfig) -> io::Result<Arc<anvil_tls::SniResolver>> {
    let (dir, default_cert) = loaded
        .config
        .cert_store()
        .ok_or_else(|| io::Error::other("a tls listener needs a [tls] section"))?;
    let (store, skipped) =
        anvil_tls::CertStore::load(&dir, default_cert).map_err(io::Error::other)?;
    for e in skipped {
        eprintln!("anvil: warning: skipped {e}");
    }
    Ok(Arc::new(anvil_tls::SniResolver::new(&store)))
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
