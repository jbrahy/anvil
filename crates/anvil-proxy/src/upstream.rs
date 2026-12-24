//! One pooled HTTP/1.1 client per upstream. Servers are chosen by the connector (see
//! `connector.rs`); this module builds the clients and the request URIs, which serve
//! only as pool keys. A server resolved through `dns.rs` has a client of its own, which
//! is replaced when its address changes.

use crate::adaptive::{Refused, UpstreamCounters, UpstreamTicket, now_ms};
use crate::client_share::{ClientCounts, ClientSlot};
use crate::connector::{Sni, UpstreamConnector};
use crate::dns::{DnsHost, Resolve, ResolverCache, SystemResolver};
use crate::health::{AdminState, Checks, Operator, ServerState, spawn_checks};
use crate::select::{Tier, choose};
use anvil_config::schema::{DnsHostPlan, Upstream, UpstreamTls, dns_hosts, host_key};
use anvil_limiter::{Limiter, LimiterReport, Settings};
use anvil_policy::{Host, upstream_client_share};
use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::RootCertStore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio_rustls::TlsConnector;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;

const DEFAULT_CONNECT: Duration = Duration::from_secs(3);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const MAX_IDLE_PER_KEY: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// The read buffer the head of an upstream answer must fit: the HTTP client gives up on
/// a head once this many bytes are buffered without its end (one read adds at most as many
/// again, so no head of twice this is ever read). It is hyper's default, stated here so
/// that it is anvil's bound and not whatever a dependency update makes it: the head of
/// every upstream answer, and of every `forward_auth` answer, is held within it before
/// anvil sees it. Stated at the default it costs nothing: hyper builds the same read
/// strategy once per connection.
///
/// The other bound on a head, 100 header fields, is left as hyper's default on purpose:
/// stating it makes hyper keep every response's field table on the heap instead of the
/// stack. `upstream_answer_head_bounds` (in `anvil`'s `proxy_e2e`) fails if a hyper
/// upgrade moves it.
const MAX_ANSWER_HEAD_BUFFER: usize = 8192 + 4096 * 100;
/// Pool key authority for cleartext upstreams. Never dialed, never sent.
const CLEARTEXT_HOST: &str = "upstream.invalid";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    Connect,
    Timeout,
    Protocol,
    /// No server of the upstream takes new requests (each is unhealthy, or set down or
    /// draining). Nothing was dialed.
    NoServer,
    /// The upstream's connection cap (`max_connections`, or the limiter's when unset) is
    /// reached. Nothing was dialed.
    Limit,
    /// The client address already holds the upstream's per-client share of requests.
    ClientLimit,
    /// The upstream's live limit is full. Nothing was dialed.
    Overload,
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProxyError::Connect => "upstream connect failed",
            ProxyError::Timeout => "upstream timed out",
            ProxyError::Protocol => "upstream protocol error",
            ProxyError::NoServer => "no upstream server is up",
            ProxyError::Limit => "upstream connection limit reached",
            ProxyError::ClientLimit => "upstream client share reached",
            ProxyError::Overload => "upstream overloaded",
        })
    }
}

impl std::error::Error for ProxyError {}

impl ProxyError {
    pub fn status(&self) -> StatusCode {
        match self {
            ProxyError::Connect | ProxyError::Protocol | ProxyError::Limit => {
                StatusCode::BAD_GATEWAY
            }
            ProxyError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            ProxyError::NoServer | ProxyError::ClientLimit | ProxyError::Overload => {
                StatusCode::SERVICE_UNAVAILABLE
            }
        }
    }
}

struct Pool {
    timeout: Duration,
    /// A fixed SNI name, which is also the pool key; `None` keys the pool by the
    /// request Host. Meaningful only when `tls`.
    fixed_sni: Option<String>,
    tls: bool,
    servers: Vec<Arc<ServerState>>,
    /// Positions in `servers` of the normal servers and of the backups, in listed order.
    normal: Box<[usize]>,
    backups: Box<[usize]>,
    /// Whether backup servers share traffic with each other when they take it.
    all_backups: bool,
    /// Connections open to the upstream, for the connection cap (see the connector).
    live: Arc<AtomicUsize>,
    /// Connections open for `send_once`, under the same cap, counted apart (see
    /// `send_once`). Shared across reloads.
    live_once: Arc<AtomicUsize>,
    /// The live limit and connection cap, shared across reloads.
    limiter: Arc<Limiter>,
    /// Requests each client holds of the upstream, shared across reloads.
    clients: ClientCounts,
    /// A set `max_requests_per_client`; `None` follows the limiter's default share.
    client_share: Option<usize>,
    /// Refusals for `ClientLimit` and `Limit`, shared across reloads.
    refused: Arc<Refused>,
    /// Whether the upstream is on its backups and what was last reported of it, shared
    /// across reloads.
    tier: Arc<TierState>,
    /// Round-robin position, per request.
    next: AtomicUsize,
    client: PoolClient,
    /// The client of `send_once`: it keeps no connection, so each request it sends is
    /// alone on a connection opened for it.
    once: PoolClient,
    /// Per server: its own clients when its address is resolved through the cache.
    moving: Vec<Option<MovingClient>>,
}

/// Whether an upstream is on its backup servers, as observed per request (not polled), and
/// the state last handed to `take_tier_changes`. It goes on them when a request is given to
/// a backup server, and comes off only when a normal server that is still usable answers a
/// request.
struct TierState {
    on_backups: AtomicBool,
    reported: AtomicBool,
    /// When the last change was reported, in `now_ms`; `NEVER` before the first.
    reported_at_ms: AtomicU64,
}

impl TierState {
    const NEVER: u64 = u64::MAX;

    fn new() -> TierState {
        TierState {
            on_backups: AtomicBool::new(false),
            reported: AtomicBool::new(false),
            reported_at_ms: AtomicU64::new(TierState::NEVER),
        }
    }

    /// If the tier differs from the state last reported and a second has passed since
    /// that report, claims the report and returns the tier now. The report time is
    /// claimed first (compare_exchange from the value read), so two callers cannot report
    /// within one second of each other, and only one gets a given report. `now` (in
    /// `now_ms`) is called only when the tier differs from the state last reported.
    fn claim(&self, now: impl FnOnce() -> u64) -> Option<bool> {
        let current = self.on_backups.load(Ordering::Relaxed);
        if current == self.reported.load(Ordering::Relaxed) {
            return None;
        }
        let now = now();
        let last = self.reported_at_ms.load(Ordering::Relaxed);
        if last != TierState::NEVER && now.saturating_sub(last) < 1000 {
            return None;
        }
        self.reported_at_ms
            .compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed)
            .ok()?;
        self.reported.store(current, Ordering::Relaxed);
        Some(current)
    }
}

type PoolClient = Client<UpstreamConnector, ProxyBody>;

fn pool_client(connector: UpstreamConnector) -> PoolClient {
    Client::builder(TokioExecutor::new())
        .pool_timer(TokioTimer::new())
        .pool_max_idle_per_host(MAX_IDLE_PER_KEY)
        .pool_idle_timeout(IDLE_TIMEOUT)
        // The one retry anvil allows (John, 2026-11-24): hyper-util
        // resends only a request that was never written because a
        // pooled connection had already closed, so the upstream
        // cannot have seen it. Avoids false 502s on idle-closed
        // keep-alive connections; no other retries.
        .retry_canceled_requests(true)
        .http1_max_buf_size(MAX_ANSWER_HEAD_BUFFER)
        .build(connector)
}

/// A client that keeps no idle connection: with no room for one, the pool is off. Every
/// request dials, nothing it opens is ever checked out again, and the connection closes
/// when its one response is done. There is no retry: the only request hyper-util resends
/// is one that found its pooled connection closed, and nothing here is pooled.
///
/// Its connections also look for an answer that states its end with both a
/// `Content-Length` and a `Transfer-Encoding`, and say so in the response (`AnswerEnd`).
///
/// Response heads must stay parsed strictly here: never turn on
/// `http1_allow_spaces_after_header_name_in_responses`,
/// `http1_allow_obsolete_multiline_headers_in_responses` or
/// `http1_ignore_invalid_headers_in_responses`. The check for a length beside a coding
/// compares exact field names; a lenient client would take `Content-Length : 0` for a
/// length that the check does not see. `fail_closed_spaced_length_beside_a_coding`
/// pins this end to end.
fn once_client(connector: UpstreamConnector, live: Arc<AtomicUsize>) -> PoolClient {
    Client::builder(TokioExecutor::new())
        .pool_max_idle_per_host(0)
        .retry_canceled_requests(false)
        .http1_max_buf_size(MAX_ANSWER_HEAD_BUFFER)
        .build(connector.single_use(live))
}

/// The client of one server whose address can change. Pool keys do not name the address,
/// so a change replaces the client: dropping the old one closes its idle connections,
/// and the busy ones close once their response is done.
struct MovingClient {
    host: Arc<DnsHost>,
    connector: UpstreamConnector,
    /// The count of `send_once` connections (`Pool::live_once`).
    live_once: Arc<AtomicUsize>,
    /// The address generation the clients were made for, the pooled client and the
    /// `send_once` client.
    current: Mutex<(u64, PoolClient, PoolClient)>,
}

impl MovingClient {
    fn new(
        host: Arc<DnsHost>,
        connector: UpstreamConnector,
        live_once: Arc<AtomicUsize>,
    ) -> MovingClient {
        let current = Mutex::new((
            host.generation(),
            pool_client(connector.clone()),
            once_client(connector.clone(), live_once.clone()),
        ));
        MovingClient {
            host,
            connector,
            live_once,
            current,
        }
    }

    /// A client holding no connection to an address the host had before now: the
    /// `send_once` client when `once`, else the pooled one.
    fn get(&self, once: bool) -> PoolClient {
        let mut current = self.current.lock().unwrap_or_else(|p| p.into_inner());
        // Read under the lock, so the generation never goes back.
        let generation = self.host.generation();
        if current.0 != generation {
            *current = (
                generation,
                pool_client(self.connector.clone()),
                once_client(self.connector.clone(), self.live_once.clone()),
            );
        }
        if once {
            current.2.clone()
        } else {
            current.1.clone()
        }
    }
}

pub struct Upstreams {
    pools: BTreeMap<String, Pool>,
    /// Dropping `Upstreams` stops every active check (a reload relies on this).
    _checks: Vec<Checks>,
    /// Shared with the `Upstreams` a reload builds from this one.
    dns: Arc<ResolverCache>,
    /// The cached hosts this config uses, with its settings for them.
    hosts: Vec<(Arc<DnsHost>, DnsHostPlan)>,
}

/// One server as `Upstreams::servers` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerStatus<'a> {
    pub upstream: &'a str,
    pub address: &'a str,
    /// What health checks and connect failures say.
    pub healthy: bool,
    /// What `set_admin_state` last set.
    pub admin: AdminState,
    /// Connections open to it now, pooled idle ones included, whichever generation of
    /// `Upstreams` opened them.
    pub open_connections: usize,
    /// Whether it is a backup server (`backup = true`).
    pub backup: bool,
}

/// Why `set_admin_state` changed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownServer {
    Upstream,
    Address,
}

impl Upstreams {
    pub fn from_config(upstreams: &BTreeMap<String, Upstream>) -> Upstreams {
        Upstreams::replacing(upstreams, None)
    }

    /// Like `from_config`, with `resolver` looking up the hosts that set `dns_ttl`, here
    /// and in every `Upstreams` built from this one.
    pub fn with_resolver(
        upstreams: &BTreeMap<String, Upstream>,
        resolver: Arc<dyn Resolve>,
    ) -> Upstreams {
        let dns = Arc::new(ResolverCache::new(resolver));
        Upstreams::build(upstreams, None, dns)
    }

    /// Like `from_config`, for a reload: a server that `previous` also has, by upstream
    /// name and address, keeps its admin state and open connection count (shared, so a
    /// later change reaches both). Others start `Up`. An upstream that `previous` also
    /// has, by name, keeps its open connections, client counts, refusal counters and
    /// limiter state; this config's settings apply to them from now on.
    ///
    /// A host with `dns_ttl` that is still in use keeps its address, failure state and
    /// refresh task; this config's TTL for it applies from `commit_dns`.
    pub fn replacing(
        upstreams: &BTreeMap<String, Upstream>,
        previous: Option<&Upstreams>,
    ) -> Upstreams {
        let dns = match previous {
            Some(p) => p.dns.clone(),
            None => Arc::new(ResolverCache::new(Arc::new(SystemResolver))),
        };
        Upstreams::build(upstreams, previous, dns)
    }

    /// Waits until every host with `dns_ttl` was looked up once, successfully or not,
    /// or `bound` passes. A host without an address by then keeps its servers down until
    /// a lookup succeeds.
    pub async fn dns_ready(&self, bound: Duration) {
        let waits: Vec<_> = self.hosts.iter().map(|(h, _)| h.tried()).collect();
        let all = async {
            for mut tried in waits {
                let _ = tried.wait_for(|t| *t).await;
            }
        };
        let _ = tokio::time::timeout(bound, all).await;
    }

    /// Puts this config's `dns_ttl` into effect for hosts an earlier config also uses.
    /// Called when a reload commits.
    pub fn commit_dns(&self) {
        for (host, plan) in &self.hosts {
            host.apply(plan);
        }
    }

    fn build(
        upstreams: &BTreeMap<String, Upstream>,
        previous: Option<&Upstreams>,
        dns: Arc<ResolverCache>,
    ) -> Upstreams {
        let hosts: BTreeMap<String, (Arc<DnsHost>, DnsHostPlan)> = dns_hosts(upstreams)
            .into_iter()
            .map(|(key, plan)| {
                let host = dns.host(&key, &plan);
                (key, (host, plan))
            })
            .collect();
        let provider = Arc::new(aws_lc_rs::default_provider());
        // The system roots are read once per build, and only if an upstream verifies.
        let system_roots = upstreams
            .values()
            .any(|u| u.tls.as_ref().is_some_and(|t| t.verify))
            .then(system_roots);
        let mut checks = Vec::new();
        let pools: BTreeMap<String, Pool> = upstreams
            .iter()
            .map(|(name, u)| {
                let connect_timeout = u.connect_timeout.map_or(DEFAULT_CONNECT, |d| d.0);
                let tls = u.tls.as_ref().map(|t| {
                    let cfg = client_config(t, &provider, system_roots.as_ref());
                    let sni = match fixed_name(t) {
                        Some(n) => Sni::Fixed(n),
                        None => Sni::FromUri,
                    };
                    (TlsConnector::from(Arc::new(cfg)), sni)
                });
                // By address: entries that repeat one share it.
                let mut operators: BTreeMap<&str, Arc<Operator>> = previous
                    .and_then(|p| p.pools.get(name))
                    .into_iter()
                    .flat_map(|p| &p.servers)
                    .map(|s| (s.addr.as_str(), s.operator.clone()))
                    .collect();
                let servers: Vec<Arc<ServerState>> = u
                    .servers
                    .iter()
                    .map(|spec| {
                        let a = spec.addr.as_str();
                        let mut server = ServerState::new(a.to_string(), u.health.is_some())
                            .with_backup(spec.backup);
                        server.operator = operators.entry(a).or_default().clone();
                        server.dns = spec.addr.host_port().and_then(|(host, port)| {
                            let (entry, _) = hosts.get(&host_key(host))?;
                            Some((entry.clone(), port))
                        });
                        Arc::new(server)
                    })
                    .collect();
                if let Some(hc) = &u.health {
                    checks.push(spawn_checks(&servers, hc, tls.clone()));
                }
                let before = previous.and_then(|p| p.pools.get(name));
                let live = before.map(|p| p.live.clone()).unwrap_or_default();
                let live_once = before.map(|p| p.live_once.clone()).unwrap_or_default();
                let clients = before.map(|p| p.clients.clone()).unwrap_or_default();
                let refused = before.map(|p| p.refused.clone()).unwrap_or_default();
                // The tier carries over: a reload that changes nothing says nothing. An
                // upstream left without backup servers is simply not on them.
                let tier = before
                    .map(|p| p.tier.clone())
                    .unwrap_or_else(|| Arc::new(TierState::new()));
                let (normal, backups): (Vec<usize>, Vec<usize>) =
                    (0..servers.len()).partition(|&i| !servers[i].is_backup());
                if backups.is_empty() {
                    tier.on_backups.store(false, Ordering::Relaxed);
                    tier.reported.store(false, Ordering::Relaxed);
                }
                let settings = Settings {
                    adaptive: u.adaptive_limit.unwrap_or(true),
                    ceiling: u.max_connections.map(|n| n as usize),
                };
                let limiter = match before {
                    Some(p) => {
                        p.limiter.configure(settings);
                        p.limiter.clone()
                    }
                    None => Arc::new(Limiter::new(settings)),
                };
                let conn = UpstreamConnector::new(
                    servers.clone(),
                    connect_timeout,
                    limiter.clone(),
                    live.clone(),
                    tls,
                );
                let moving = servers
                    .iter()
                    .map(|s| {
                        let (host, _) = s.dns.as_ref()?;
                        Some(MovingClient::new(
                            host.clone(),
                            conn.clone(),
                            live_once.clone(),
                        ))
                    })
                    .collect();
                let once = once_client(conn.clone(), live_once.clone());
                let client = pool_client(conn);
                let pool = Pool {
                    timeout: u.timeout.map_or(DEFAULT_TIMEOUT, |d| d.0),
                    fixed_sni: u
                        .tls
                        .as_ref()
                        .filter(|t| t.sni != "host")
                        .map(|t| t.sni.clone()),
                    tls: u.tls.is_some(),
                    servers,
                    normal: normal.into(),
                    backups: backups.into(),
                    all_backups: u.all_backups(),
                    live,
                    live_once,
                    limiter,
                    clients,
                    client_share: upstream_client_share(u),
                    refused,
                    tier,
                    next: AtomicUsize::new(0),
                    client,
                    once,
                    moving,
                };
                (name.clone(), pool)
            })
            .collect();
        Upstreams {
            pools,
            _checks: checks,
            dns,
            hosts: hosts.into_values().collect(),
        }
    }

    /// Every server, by upstream name and then config order. Reading changes nothing.
    pub fn servers(&self) -> impl Iterator<Item = ServerStatus<'_>> {
        self.pools.iter().flat_map(|(name, pool)| {
            pool.servers.iter().map(move |s| ServerStatus {
                upstream: name,
                address: &s.addr,
                healthy: s.looks_up(),
                admin: s.operator.state(),
                open_connections: s.operator.open(),
                backup: s.is_backup(),
            })
        })
    }

    /// A slot of `client`'s share of requests to upstream `upstream`, held until dropped.
    /// `Err(ClientLimit)` when the client already holds the share; an unknown upstream is
    /// `Err(Connect)`, as in `send`. The key is the canonical address, IPv6 as its /64.
    pub fn client_slot(
        &self,
        upstream: &str,
        client: std::net::IpAddr,
    ) -> Result<ClientSlot, ProxyError> {
        let pool = self.pools.get(upstream).ok_or(ProxyError::Connect)?;
        let share = pool
            .client_share
            .unwrap_or_else(|| pool.limiter.default_client_share());
        pool.clients.take(client, share).ok_or_else(|| {
            pool.refused.client.fetch_add(1, Ordering::Relaxed);
            ProxyError::ClientLimit
        })
    }

    /// Admits one request to upstream `upstream` under its live limit, counted in flight
    /// until the ticket is finished or dropped. `Err(Overload)` when the limit is full
    /// (never with `adaptive_limit = false`); an unknown upstream is `Err(Connect)`, as
    /// in `send`. Called after `client_slot` and before `send`.
    pub fn admit(&self, upstream: &str) -> Result<UpstreamTicket, ProxyError> {
        let pool = self.pools.get(upstream).ok_or(ProxyError::Connect)?;
        pool.limiter
            .admit(now_ms())
            .map(UpstreamTicket::new)
            .map_err(|_| ProxyError::Overload)
    }

    /// Every upstream's limiter state and counters, by name. Reading changes nothing.
    pub fn limiter_report(&self) -> impl Iterator<Item = (&str, LimiterReport, UpstreamCounters)> {
        self.pools.iter().map(|(name, pool)| {
            let counters = UpstreamCounters {
                connections: pool.live.load(Ordering::Relaxed)
                    + pool.live_once.load(Ordering::Relaxed),
                refused_client: pool.refused.client.load(Ordering::Relaxed),
                refused_connections: pool.refused.connections.load(Ordering::Relaxed),
            };
            let mut report = pool.limiter.report();
            // The share in effect: a set `max_requests_per_client` is the pool's.
            if let Some(share) = pool.client_share {
                report.client_share = share;
            }
            (name.as_str(), report, counters)
        })
    }

    /// For each upstream with requests refused for overload since its last report, the
    /// count, at most once a second per upstream.
    pub fn take_refused_reports(&self) -> Vec<(String, u64)> {
        let now = now_ms();
        self.pools
            .iter()
            .filter_map(|(name, pool)| {
                let n = pool.limiter.take_refused_report(now)?;
                Some((name.clone(), n))
            })
            .collect()
    }

    /// Whether upstream `upstream` is on its backup servers: from the first request given
    /// to a backup server until a normal server that is still usable (admin state `Up` and
    /// healthy when it answers) answers a request. A request given to a normal server that
    /// fails (connect error, timeout) changes nothing, nor does an answer from one drained
    /// or marked down while the request was in flight, nor a request refused before a
    /// server is chosen. The state is observed by
    /// requests, not polled: it says nothing of an upstream that has taken none since its
    /// servers changed. `None` for an unknown upstream; `Some(false)` for one with no
    /// backup servers.
    pub fn on_backups(&self, upstream: &str) -> Option<bool> {
        let pool = self.pools.get(upstream)?;
        Some(pool.tier.on_backups.load(Ordering::Relaxed))
    }

    /// If whether upstream `upstream` is on its backups (see `on_backups`) differs from
    /// what was last reported and a second has passed since that report, returns whether
    /// it is now on them, once per change. The state is observed by requests, not
    /// polled: a change held back by the one-second window is delivered by the next call
    /// after it, so a caller that calls per request logs it with the next request to that
    /// upstream. A change undone before it was reported is not reported. `None`
    /// otherwise, and for an unknown upstream. The state is shared across reloads. No
    /// lock, no allocation.
    pub fn take_tier_change(&self, upstream: &str) -> Option<bool> {
        self.pools.get(upstream)?.tier.claim(now_ms)
    }

    /// `take_tier_change` at `now_ms`, a time on the clock the one-second window is kept
    /// on, for tests that must not depend on real time passing.
    #[doc(hidden)]
    pub fn take_tier_change_at(&self, upstream: &str, now_ms: u64) -> Option<bool> {
        self.pools.get(upstream)?.tier.claim(|| now_ms)
    }

    /// `take_tier_change` for every upstream, by name. Same rules: on the backups as
    /// `on_backups` says, and a held change is delivered by the first call after the
    /// window.
    pub fn take_tier_changes(&self) -> Vec<(String, bool)> {
        self.pools
            .iter()
            .filter_map(|(name, pool)| Some((name.clone(), pool.tier.claim(now_ms)?)))
            .collect()
    }

    #[cfg(test)]
    pub(crate) fn limiter(&self, upstream: &str) -> Arc<Limiter> {
        self.pools[upstream].limiter.clone()
    }

    /// Sets the admin state of server `address` (as written in the config) of
    /// `upstream`, from the next request on. Health is not touched.
    pub fn set_admin_state(
        &self,
        upstream: &str,
        address: &str,
        state: AdminState,
    ) -> Result<(), UnknownServer> {
        let pool = self.pools.get(upstream).ok_or(UnknownServer::Upstream)?;
        let server = pool.servers.iter().find(|s| s.addr == address);
        server.ok_or(UnknownServer::Address)?.operator.set(state);
        Ok(())
    }

    /// Sends `req` (origin-form URI) to a server of upstream `name`, chosen by the
    /// connector. `host` is the request's validated Host: for a TLS upstream with
    /// `sni = "host"` it is the SNI name and the pool key, and it has no other effect.
    /// The caller sets the Host header. The whole call is bounded by the upstream's
    /// `timeout`. No retries. Moves the upstream on and off its backups (`on_backups`).
    pub async fn send(
        &self,
        name: &str,
        host: &Host,
        req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        self.send_on(name, host, req, false).await
    }

    /// Like `send`, on a connection opened for this request and used for nothing else:
    /// never one that carried a request before, and never used again after. An answer
    /// read on it can only be the answer to `req`, whatever else the server writes, and
    /// whenever. Everything else is `send`'s: the server choice, health, the connection
    /// cap, the timeouts, the TLS settings and the answer head limits.
    ///
    /// The response carries an `AnswerEnd` in its extensions: whether its head had both a
    /// `Content-Length` and a `Transfer-Encoding`. The HTTP client reads such an answer
    /// by the coding and drops the length from the headers, so this is the only trace of
    /// it; the caller decides.
    ///
    /// Its connections are counted under the upstream's connection cap apart from the
    /// pooled ones: at most the cap of each. An upstream is meant to be used through
    /// `send` or through `send_once`, never both (the load refuses a `forward_auth`
    /// upstream that also takes application requests), so in a steady state the cap is
    /// the cap. After a reload that changes an upstream's role under one name, the idle
    /// pooled connections of the old role therefore hold none of the slots a question
    /// needs; until they are closed, up to the cap of each kind can be open at once.
    ///
    /// For a question whose answer decides something (the `forward_auth` verdict). It
    /// costs a connection, and for a TLS upstream a handshake, per request.
    pub async fn send_once(
        &self,
        name: &str,
        host: &Host,
        req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        self.send_on(name, host, req, true).await
    }

    async fn send_on(
        &self,
        name: &str,
        host: &Host,
        mut req: Request<ProxyBody>,
        once: bool,
    ) -> Result<Response<Incoming>, ProxyError> {
        let pool = self.pools.get(name).ok_or(ProxyError::Connect)?;
        let pq = req
            .uri()
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        // The pool does not call the connector for an idle connection, so the server is
        // chosen here, per request, among those that are up (normal servers first, then
        // backups: see `select::choose`). Its index is the URI port,
        // part of the pool key: the connections of a server that takes no new requests
        // are simply not chosen and the others are untouched. None left: answer at once,
        // before the pool. The connector checks health only, so a request already given
        // to a server still reaches it after the operator drains it.
        let start = pool.next.fetch_add(1, Ordering::Relaxed);
        let (idx, tier) = choose(&pool.normal, &pool.backups, start, pool.all_backups, |i| {
            pool.servers[i].takes_new_requests()
        })
        .ok_or(ProxyError::NoServer)?;
        // On the backups from the first request given to one (see `on_backups`): a load
        // per request, a store on change.
        let on_backups = &pool.tier.on_backups;
        if tier == Tier::Backup && !on_backups.load(Ordering::Relaxed) {
            on_backups.store(true, Ordering::Relaxed);
        }
        // `+ 1`: compile caps servers at 1000, so this fits a port. Never dialed.
        let port = idx + 1;
        let uri: Uri = if pool.tls {
            let sni = pool.fixed_sni.as_deref().unwrap_or_else(|| host.as_str());
            format!("https://{sni}:{port}{pq}")
        } else {
            format!("http://{CLEARTEXT_HOST}:{port}{pq}")
        }
        .parse()
        .map_err(|_| ProxyError::Protocol)?;
        *req.uri_mut() = uri;
        let own = pool.moving[idx].as_ref().map(|m| m.get(once));
        let shared = if once { &pool.once } else { &pool.client };
        let client = own.as_ref().unwrap_or(shared);
        match tokio::time::timeout(pool.timeout, client.request(req)).await {
            Err(_) => Err(ProxyError::Timeout),
            Ok(Ok(resp)) => {
                // A normal server that is still usable answered: off the backups. Only an
                // answer counts, so a dead normal server tried again (a passive mark that
                // ended, a reload) changes nothing; and only from a server still usable, so
                // a request that was in flight when the server was drained or marked down
                // changes nothing either. `looks_up`, not `is_up`: reading changes nothing.
                if tier == Tier::Normal && on_backups.load(Ordering::Relaxed) {
                    let server = &pool.servers[idx];
                    if server.operator.state() == AdminState::Up && server.looks_up() {
                        on_backups.store(false, Ordering::Relaxed);
                    }
                }
                Ok(resp)
            }
            Ok(Err(e)) if e.is_connect() => {
                let err = connect_error(&e);
                if err == ProxyError::Limit {
                    pool.refused.connections.fetch_add(1, Ordering::Relaxed);
                }
                Err(err)
            }
            Ok(Err(_)) => Err(ProxyError::Protocol),
        }
    }
}

/// A connect error is `NoServer` or `Limit` when the connector said so, else `Connect`.
fn connect_error(e: &(dyn std::error::Error + 'static)) -> ProxyError {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(p) = err.downcast_ref::<ProxyError>() {
            return *p;
        }
        cur = err.source();
    }
    ProxyError::Connect
}

fn fixed_name(t: &UpstreamTls) -> Option<ServerName<'static>> {
    (t.sni != "host")
        .then(|| ServerName::try_from(t.sni.clone()).ok())
        .flatten()
}

pub(crate) fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    for e in &found.errors {
        tracing::warn!(error = %e, "loading a system root certificate failed");
    }
    let (added, ignored) = roots.add_parsable_certificates(found.certs);
    tracing::debug!(added, ignored, "system roots loaded");
    roots
}

/// TLS 1.2 and 1.3 with aws-lc-rs, HTTP/1.1 only (no ALPN).
fn client_config(
    t: &UpstreamTls,
    provider: &Arc<CryptoProvider>,
    system_roots: Option<&RootCertStore>,
) -> ClientConfig {
    if !t.verify {
        return unverified_config(provider);
    }
    let mut roots = system_roots.cloned().unwrap_or_else(RootCertStore::empty);
    if let Some(path) = &t.ca_file {
        // Compile already checked the file. If it changed since, trust less, not more.
        match CertificateDer::pem_file_iter(path).and_then(|it| it.collect::<Result<Vec<_>, _>>()) {
            Ok(certs) => {
                roots.add_parsable_certificates(certs);
            }
            Err(e) => tracing::error!(error = %e, "upstream tls ca_file could not be read"),
        }
    }
    verifying_config(provider, roots)
}

/// TLS 1.2 and 1.3, no ALPN, verified against `roots`.
pub(crate) fn verifying_config(
    provider: &Arc<CryptoProvider>,
    roots: RootCertStore,
) -> ClientConfig {
    ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions")
        .with_root_certificates(roots)
        .with_no_client_auth()
}

/// TLS 1.2 and 1.3, no ALPN, any certificate (`AcceptAnyCert`).
pub(crate) fn unverified_config(provider: &Arc<CryptoProvider>) -> ClientConfig {
    ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions")
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider.clone())))
        .with_no_client_auth()
}

/// `verify = false`: accepts any certificate chain and name, but still checks that the
/// handshake signature was made by the certificate's key, with the provider's algorithms.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SignatureScheme::ECDSA_NISTP256_SHA256;
    use rustls::internal::msgs::codec::{Codec, Reader};

    const MSG: &[u8] = b"handshake transcript";

    /// A certificate, and a genuine ECDSA P-256 signature over MSG made by its key.
    fn signed() -> (CertificateDer<'static>, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
        let signer = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(der.into())
            .unwrap()
            .choose_scheme(&[ECDSA_NISTP256_SHA256])
            .unwrap();
        (cert.der().clone(), signer.sign(MSG).unwrap())
    }

    /// `DigitallySignedStruct::new` is private; decode the wire form (scheme, u16 length,
    /// signature), which is its `Codec` encoding.
    fn dss(sig: &[u8]) -> DigitallySignedStruct {
        let mut wire = 0x0403u16.to_be_bytes().to_vec(); // ecdsa_secp256r1_sha256
        wire.extend_from_slice(&u16::try_from(sig.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(sig);
        DigitallySignedStruct::read(&mut Reader::init(&wire)).unwrap()
    }

    fn verifier() -> AcceptAnyCert {
        AcceptAnyCert(Arc::new(aws_lc_rs::default_provider()))
    }

    /// Regression caught: the `verify = false` verifier skips handshake signature
    /// checks (returns Ok unconditionally), so a peer that does not hold the
    /// certificate's key is accepted.
    #[test]
    fn verify_false_still_checks_handshake_signatures() {
        let (cert, sig) = signed();
        let v = verifier();
        let good = dss(&sig);
        assert!(v.verify_tls13_signature(MSG, &cert, &good).is_ok());
        assert!(v.verify_tls12_signature(MSG, &cert, &good).is_ok());
        let mut bad = sig;
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        let bad = dss(&bad);
        assert!(v.verify_tls13_signature(MSG, &cert, &bad).is_err());
        assert!(v.verify_tls12_signature(MSG, &cert, &bad).is_err());
        // A valid signature over other data is also refused.
        assert!(v.verify_tls13_signature(b"other", &cert, &good).is_err());
    }
}
