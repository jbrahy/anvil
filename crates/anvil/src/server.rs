//! Accept loop, connection limits, and `anvil run`.

use crate::access_log::AccessLog;
use crate::acme_challenges::AcmeChallenges;
use crate::admin::admin_listen;
use crate::core::Shared;
use crate::dispatch::{Transport, handle_conn};
use crate::runtime::{AcmeControl, ReloadHandle};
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
        tables: reload.tables(),
        tarpit: reload.tarpit(),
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
/// SIGTERM. TLS listeners share one certificate store read from the config's `[tls]` (or
/// `[acme] store`). On Unix, SIGHUP reloads the config file and the certificate store; the
/// outcome goes to stderr. With `[global] admin_socket`, serves the admin API there; a
/// socket that cannot be created stops the start.
pub async fn run(loaded: &LoadedConfig, policy: Policy) -> io::Result<()> {
    // Installed first, so a SIGHUP never takes its default action (exit) once serving.
    let hangups = hangups()?;
    let mut sockets = Vec::new();
    for l in &loaded.config.listeners {
        for addr in &l.bind {
            let socket = TcpListener::bind(addr.as_str())
                .await
                .map_err(|e| io::Error::new(e.kind(), format!("bind {addr}: {e}")))?;
            sockets.push((l.name.clone(), socket));
        }
    }
    let mut bound = Vec::new();
    for (name, socket) in &sockets {
        bound.push((name.clone(), socket.local_addr()?));
    }
    let Prepared { reload, listeners } = prepare(loaded, policy, sockets)?;
    let log = AccessLog::new(Box::new(io::stdout()));
    let global = &loaded.config.global;
    let admin = match &global.admin_socket {
        Some(path) => {
            let group = global.admin_group.as_deref();
            let server = admin_listen(path, group, reload.clone(), log.clone()).await?;
            eprintln!("anvil: admin socket on {}", path.display());
            Some(server)
        }
        None => None,
    };
    // Announced once the certificates have loaded, so the store's warnings come first.
    for (name, addr) in bound {
        eprintln!("anvil: listener {name:?} on {addr}");
    }
    let reloads = reload_signals(reload.clone(), hangups);
    let acme = reload.clone();
    let admin = async {
        match admin {
            Some(server) => server.await,
            None => std::future::pending().await,
        }
    };
    let result = tokio::select! {
        r = serve(reload, listeners, log.clone()) => r,
        r = shutdown_signal() => r,
        r = reloads => r,
        r = admin => r,
    };
    // Held tarpit requests answer now, before anything else shuts down.
    acme.shutdown_tarpits().await;
    // Before the runtime goes away: cancel ACME orders and remove their DNS-01 records.
    acme.shutdown_acme().await;
    // Connection tasks still hold log handles, so ask the writer to drain and stop. Bounded:
    // stdout may be stuck.
    let drained = tokio::task::spawn_blocking(move || log.shutdown(LOG_DRAIN_WAIT)).await;
    if !matches!(drained, Ok(true)) {
        eprintln!("anvil: access log not fully written at shutdown");
    }
    result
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
pub fn prepare(
    loaded: &LoadedConfig,
    policy: Policy,
    sockets: Vec<(String, TcpListener)>,
) -> io::Result<Prepared> {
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
            &crate::runtime::planned_dirs(&policy),
        )?)
    } else {
        None
    };
    let challenges = acme.as_ref().map(|_| Arc::new(AcmeChallenges::new()));
    if let (Some(r), Some(c)) = (&resolver, &challenges) {
        r.set_alpn_source(c.clone());
    }
    let tls = resolver.clone().map(anvil_tls::server_config);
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
                http01: match (&acme, &challenges) {
                    (Some(s), Some(c)) => Some(Http01 {
                        challenges: c.clone(),
                        port: s.http_port,
                    }),
                    _ => None,
                },
                name,
                socket,
            }
        })
        .collect();
    // The DNS-01 providers (their credentials are read here) and the resolver for the
    // address check. Any error stops the start.
    let dns = match &acme {
        Some(s) => anvil_acme::dns::solver_from_settings(s)
            .map_err(io::Error::other)?
            .map(Arc::new),
        None => None,
    };
    let plan = crate::runtime::acme_plan(&policy);
    let reload = ReloadHandle::new(loaded, policy, resolver).map_err(io::Error::other)?;
    if let (Some(settings), Some(store), Some(challenges)) = (acme, store, challenges) {
        let control = Arc::new(AcmeControl::default());
        control.set_plan(plan);
        control.set_dns(dns);
        reload.attach_acme(control.clone());
        start_acme(settings, store, challenges, control, reload.clone())?;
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
/// the scheduler and hands it to `control`.
fn start_acme(
    settings: anvil_acme::AcmeSettings,
    store: anvil_acme::store::ManagedStore,
    challenges: Arc<AcmeChallenges>,
    control: Arc<AcmeControl>,
    reload: ReloadHandle,
) -> io::Result<()> {
    let roots = anvil_acme::roots_with_extra(settings.ca_roots_file.as_deref())
        .map_err(|e| io::Error::other(format!("acme: {e}")))?;
    tokio::spawn(async move {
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
    Ok(())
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
        crate::runtime::load_certs(&dir, default_cert, planned).map_err(io::Error::other)?;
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
