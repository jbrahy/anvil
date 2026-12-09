//! Server health: one `ServerState` per configured server, moved by active checks (a
//! tokio task per server, owned by `Upstreams`) and by passive marking from connect
//! failures. The connector skips servers that are down. A server resolved through
//! `dns.rs` is also down while its host has no usable address.

use crate::connector::{Sni, server_name};
use crate::dns::DnsHost;
use crate::upstream::BoxError;
use anvil_capacity::Held;
use anvil_config::schema::{ExpectStatus, HealthCheck, HealthKind};
use rustls::pki_types::ServerName;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::task::JoinHandle;
use tokio::time::{Instant, MissedTickBehavior};
use tokio_rustls::TlsConnector;

/// Consecutive connect failures that mark a server down.
pub(crate) const PASSIVE_FAILS: u32 = 3;
/// How long a passively downed server stays down when the upstream has no active check.
pub(crate) const PASSIVE_DOWN: Duration = Duration::from_secs(10);

/// What the operator set a server to. A server takes new requests only while this is
/// `Up` and its health is up; requests already sent to it are never cut by it.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub enum AdminState {
    #[default]
    Up,
    Down,
    Drain,
}

/// What belongs to a server's identity, its (upstream name, address), and not to one
/// config snapshot: every `Upstreams` that holds the server shares it.
#[derive(Default)]
pub(crate) struct Operator {
    state: AtomicU8,
    /// Connections open to the server, pooled idle ones included.
    open: AtomicUsize,
}

impl Operator {
    pub(crate) fn state(&self) -> AdminState {
        match self.state.load(Ordering::SeqCst) {
            0 => AdminState::Up,
            1 => AdminState::Down,
            _ => AdminState::Drain,
        }
    }

    pub(crate) fn set(&self, state: AdminState) {
        self.state.store(state as u8, Ordering::SeqCst);
    }

    pub(crate) fn open(&self) -> usize {
        self.open.load(Ordering::Relaxed)
    }
}

/// Counts one open connection to a server until dropped.
pub(crate) struct Open(Arc<Operator>);

impl Open {
    pub(crate) fn new(operator: &Arc<Operator>) -> Open {
        operator.open.fetch_add(1, Ordering::Relaxed);
        Open(operator.clone())
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        self.0.open.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One server and whether it is healthy. Servers start up.
pub(crate) struct ServerState {
    /// As configured: the server's identity, and the name checks send.
    pub(crate) addr: String,
    /// The shared lookup of its host and its port, when the host has `dns_ttl`; without
    /// it every connection resolves `addr` itself.
    pub(crate) dns: Option<(Arc<DnsHost>, u16)>,
    pub(crate) operator: Arc<Operator>,
    /// A backup server takes requests only while no normal server of its upstream can.
    backup: bool,
    up: AtomicBool,
    /// Consecutive failed connects, reset by a successful one.
    connect_failures: AtomicU32,
    /// Without an active check a passive mark expires: milliseconds after `base`, 0 = none.
    passive_expiry: bool,
    base: Instant,
    down_until_ms: AtomicU64,
}

impl ServerState {
    /// `has_check`: the upstream has an active check. Without one, passive marks expire.
    pub(crate) fn new(addr: String, has_check: bool) -> ServerState {
        ServerState {
            addr,
            dns: None,
            operator: Arc::default(),
            backup: false,
            up: AtomicBool::new(true),
            connect_failures: AtomicU32::new(0),
            passive_expiry: !has_check,
            base: Instant::now(),
            down_until_ms: AtomicU64::new(0),
        }
    }

    /// Sets the server's role from its config entry.
    pub(crate) fn with_backup(mut self, backup: bool) -> ServerState {
        self.backup = backup;
        self
    }

    pub(crate) fn is_backup(&self) -> bool {
        self.backup
    }

    /// Opens a TCP connection to the server: for the connector and the checks alike.
    pub(crate) async fn dial(&self) -> io::Result<TcpStream> {
        match &self.dns {
            None => TcpStream::connect(&self.addr).await,
            Some((host, port)) => match host.address(*port) {
                Some(address) => TcpStream::connect(address).await,
                None => Err(io::Error::new(
                    io::ErrorKind::NotFound,
                    "the host has not resolved",
                )),
            },
        }
    }

    /// Whether there is an address to dial that is not stale. Always true without `dns`.
    fn has_address(&self) -> bool {
        self.dns.as_ref().is_none_or(|(host, _)| host.usable())
    }

    /// Whether `is_up` would say yes now, changing nothing.
    pub(crate) fn looks_up(&self) -> bool {
        if !self.has_address() {
            return false;
        }
        if self.up.load(Ordering::Acquire) {
            return true;
        }
        let until = self.down_until_ms.load(Ordering::Acquire);
        self.passive_expiry && until != 0 && self.now_ms() >= until
    }

    /// Whether the server may be chosen for a new request: set up by the operator and
    /// healthy.
    pub(crate) fn takes_new_requests(&self) -> bool {
        self.operator.state() == AdminState::Up && self.is_up()
    }

    pub(crate) fn is_up(&self) -> bool {
        if !self.has_address() {
            return false;
        }
        if self.up.load(Ordering::Acquire) {
            return true;
        }
        let until = self.down_until_ms.load(Ordering::Acquire);
        if self.passive_expiry && until != 0 && self.now_ms() >= until {
            self.mark_up();
            return true;
        }
        false
    }

    fn now_ms(&self) -> u64 {
        u64::try_from(self.base.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn mark_up(&self) {
        self.connect_failures.store(0, Ordering::Release);
        self.down_until_ms.store(0, Ordering::Release);
        self.up.store(true, Ordering::Release);
    }

    #[cfg(test)]
    pub(crate) fn mark_down_for_test(&self) {
        self.mark_down();
    }

    fn mark_down(&self) {
        self.up.store(false, Ordering::Release);
    }

    pub(crate) fn connect_succeeded(&self) {
        self.connect_failures.store(0, Ordering::Release);
    }

    /// A TCP connect to this server failed or timed out. Connections are tried per
    /// request, so concurrent failures during one blip each count toward the threshold.
    pub(crate) fn connect_failed(&self) {
        let n = self.connect_failures.fetch_add(1, Ordering::AcqRel) + 1;
        if n >= PASSIVE_FAILS {
            if self.passive_expiry {
                // +1 so the stored value is never the "none" marker 0.
                let until = self.now_ms() + PASSIVE_DOWN.as_millis() as u64 + 1;
                self.down_until_ms.store(until, Ordering::Release);
            }
            self.mark_down();
        }
    }
}

/// The settings of an active check, resolved from config.
struct Check {
    /// With `Tcp` only the connect and the TLS handshake are made, and the request
    /// settings below are unused.
    kind: HealthKind,
    path: String,
    method: String,
    host: Option<String>,
    /// The header lines after `Host`, each ending in CRLF: anvil's own, then
    /// `health.headers` in byte order of the names. Never logged: values may be secrets.
    extra: String,
    /// Method, path and `health.host` can go on the wire as they are. Compile refuses a
    /// config where they cannot; one built without it fails its checks instead.
    request_ok: bool,
    expect: ExpectStatus,
    interval: Duration,
    timeout: Duration,
    rise: u32,
    fall: u32,
}

/// Stops its tasks when dropped.
pub(crate) struct Checks(Vec<JoinHandle<()>>);

impl Drop for Checks {
    fn drop(&mut self) {
        for h in &self.0 {
            h.abort();
        }
    }
}

/// Starts one check task per server. Must run inside a tokio runtime. The probes dial
/// on their own, outside the connector's connection cap, with the request path's TLS
/// settings.
pub(crate) fn spawn_checks(
    servers: &[Arc<ServerState>],
    hc: &HealthCheck,
    tls: Option<(TlsConnector, Sni)>,
) -> Checks {
    // Compile already validated `expect_status`; a hand-built config that is wrong
    // falls back to the default.
    let expect = ExpectStatus::parse(hc.expect_status())
        .or_else(|_| ExpectStatus::parse("2xx"))
        .expect("2xx parses");
    let check = Arc::new(Check {
        kind: hc.kind,
        path: hc.path.clone().unwrap_or_default(),
        method: hc.method().to_string(),
        host: hc.host.clone(),
        extra: header_lines(hc),
        request_ok: request_ok(hc),
        expect,
        interval: hc.interval.0,
        timeout: hc.timeout.0,
        rise: hc.rise,
        fall: hc.fall,
    });
    let tls = Arc::new(tls);
    Checks(
        servers
            .iter()
            .map(|s| tokio::spawn(run(s.clone(), check.clone(), tls.clone())))
            .collect(),
    )
}

/// One server's check loop: first probe at once, then every `interval`.
async fn run(state: Arc<ServerState>, check: Arc<Check>, tls: Arc<Option<(TlsConnector, Sni)>>) {
    let mut tick = tokio::time::interval(check.interval);
    tick.set_missed_tick_behavior(MissedTickBehavior::Delay);
    let (mut ok, mut bad) = (0u32, 0u32);
    loop {
        tick.tick().await;
        // With no address yet there is nothing to check, and a counted failure would
        // keep the server down after the name resolves.
        if state
            .dns
            .as_ref()
            .is_some_and(|(host, port)| host.address(*port).is_none())
        {
            continue;
        }
        let pass = matches!(
            tokio::time::timeout(check.timeout, probe(&state, &check, tls.as_ref().as_ref())).await,
            Ok(Ok(true))
        );
        if pass {
            (ok, bad) = (ok.saturating_add(1), 0);
            if ok >= check.rise && !state.up.load(Ordering::Acquire) {
                state.mark_up();
            }
        } else {
            (ok, bad) = (0, bad.saturating_add(1));
            if bad >= check.fall {
                state.mark_down();
            }
        }
    }
}

/// The header lines after `Host`: anvil's own, then `health.headers` in byte order of the names. A
/// configured `Accept` replaces anvil's `Accept: */*`.
fn header_lines(hc: &HealthCheck) -> String {
    let configured: Vec<(&str, &str)> = hc.headers.iter().flat_map(|h| h.sendable()).collect();
    let mut out = String::from("User-Agent: anvil-health\r\n");
    if !configured
        .iter()
        .any(|(n, _)| n.eq_ignore_ascii_case("accept"))
    {
        out.push_str("Accept: */*\r\n");
    }
    out.push_str("Connection: close\r\n");
    for (n, v) in configured {
        out.push_str(&format!("{n}: {v}\r\n"));
    }
    out
}

/// Whether the check's method, path and host can go on the wire without changing the
/// request's shape: no space, control or non-ASCII byte. Looser than compile's checks,
/// which come first; this only keeps an unvalidated config from injecting a line.
fn request_ok(hc: &HealthCheck) -> bool {
    let method = hc.method();
    let path = hc.path.as_deref().unwrap_or_default();
    !method.is_empty()
        && method.bytes().all(|b| b.is_ascii_uppercase())
        && path.starts_with('/')
        && path.bytes().all(|b| b.is_ascii_graphic())
        && hc.host.as_deref().is_none_or(on_the_wire)
}

/// No space, control or non-ASCII byte, and not empty.
fn on_the_wire(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic())
}

/// The host part of a `host[:port]` or `[v6]:port` authority.
fn strip_port(authority: &str) -> &str {
    match authority.rsplit_once(':') {
        Some((h, p)) if p.bytes().all(|b| b.is_ascii_digit()) && !h.ends_with(':') => h,
        _ => authority,
    }
}

/// One check: connect, optional TLS, then for an HTTP check send the request and match
/// the status code. The caller bounds it with the check timeout.
async fn probe(
    state: &ServerState,
    check: &Check,
    tls: Option<&(TlsConnector, Sni)>,
) -> Result<bool, BoxError> {
    let tcp_only = check.kind == HealthKind::Tcp;
    // Names come from the configured address, never from the one dialed.
    let server = state.addr.as_str();
    let host = check.host.as_deref().unwrap_or(server);
    if !tcp_only && !(check.request_ok && on_the_wire(host)) {
        return Err("the check request is not valid HTTP".into());
    }
    let tcp = state.dial().await?;
    let _held = Held::new();
    let req = || {
        format!(
            "{} {} HTTP/1.1\r\nHost: {host}\r\n{}\r\n",
            check.method, check.path, check.extra
        )
    };
    let code = match tls {
        None if tcp_only => return Ok(true),
        None => exchange(tcp, &req()).await?,
        Some((connector, sni)) => {
            // SNI as traffic sends it: a fixed `tls.sni` is used as is; with `sni = "host"`
            // it is health.host, else the server address. A TCP check has no
            // health.host, and compile refuses one that would verify by the address.
            let name: ServerName<'static> = match sni {
                Sni::Fixed(n) => n.clone(),
                Sni::FromUri => server_name(strip_port(host))?,
            };
            // With the connector traffic uses, so the same verification: the handshake
            // completes only once the certificate is accepted.
            let mut stream = connector.connect(name, tcp).await?;
            if tcp_only {
                // Close cleanly (close_notify); the caller's timeout still bounds it.
                let _ = stream.shutdown().await;
                return Ok(true);
            }
            exchange(stream, &req()).await?
        }
    };
    Ok(check.expect.matches(code))
}

async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(mut s: S, req: &str) -> io::Result<u16> {
    s.write_all(req.as_bytes()).await?;
    s.flush().await?;
    let mut buf = Vec::with_capacity(64);
    let mut chunk = [0u8; 64];
    while !buf.contains(&b'\n') && buf.len() < 256 {
        let n = s.read(&mut chunk).await?;
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    let line = buf.split(|&b| b == b'\n').next().unwrap_or_default();
    let line = std::str::from_utf8(line).unwrap_or_default();
    status_code(line.strip_suffix('\r').unwrap_or(line))
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidData, "no HTTP status line"))
}

/// The status code of an `HTTP/1.x <3 digits>[ reason]` line. The reason phrase is
/// optional (RFC 9112 requires the space only when a phrase follows).
fn status_code(line: &str) -> Option<u16> {
    let rest = line.strip_prefix("HTTP/1.")?;
    let (_, rest) = rest.split_once(' ')?;
    let digits = rest.get(..3)?;
    let tail = &rest[3..];
    (digits.bytes().all(|b| b.is_ascii_digit()) && (tail.is_empty() || tail.starts_with(' ')))
        .then(|| digits.parse().ok())
        .flatten()
}
