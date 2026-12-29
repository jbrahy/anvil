use crate::duration::{DnsTtl, Duration, LongDuration};
use serde::de::value::MapAccessDeserializer;
use serde::{Deserialize, Deserializer, de};
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub global: Global,
    #[serde(default)]
    pub trusted_proxies: BTreeMap<String, TrustedProxy>,
    #[serde(default)]
    pub stick_tables: BTreeMap<String, StickTable>,
    #[serde(default)]
    pub maps: BTreeMap<String, MapDef>,
    #[serde(default)]
    pub lists: BTreeMap<String, ListDef>,
    #[serde(default)]
    pub upstreams: BTreeMap<String, Upstream>,
    #[serde(default)]
    pub sites: BTreeMap<String, Site>,
    #[serde(default)]
    pub tls: Option<Tls>,
    #[serde(default)]
    pub acme: Option<Acme>,
    #[serde(default)]
    pub x402: Option<X402>,
    #[serde(default)]
    pub handlers: Handlers,
    #[serde(default)]
    pub asn: Option<Asn>,
    #[serde(default)]
    pub peers: Option<Peers>,
    pub listeners: Vec<Listener>,
    /// The directory every `access_log` file is in, resolved: the one the load judged,
    /// set by `load`. It is not a key of the config file. Whatever opens or grants the
    /// log directory takes it from here and does not resolve the written path again.
    #[serde(skip)]
    pub resolved_log_dir: Option<PathBuf>,
}

/// `[peers]`: this node's identity and the other nodes it shares stick-table counters with
/// over mutually authenticated TLS. Addresses are literal IPs so the link needs no DNS.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peers {
    /// This node's name; must match its own certificate.
    pub name: String,
    /// The peers listener, `ip:port`; never a client listener's address.
    pub bind: String,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// The only issuer trusted for peer links.
    pub ca: PathBuf,
    /// The other nodes by name, at most 7.
    #[serde(default)]
    pub nodes: BTreeMap<String, PeerNode>,
}

/// One `[peers.nodes.<name>]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PeerNode {
    /// `ip:port` of the node's peers listener.
    pub addr: String,
}

/// `[asn]`: the IP-to-ASN database the `asn` matcher reads, and its lookup cache.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Asn {
    /// A MaxMind DB format ASN database (GeoLite2-ASN or one shaped like it). Relative to
    /// the config file's directory. Read whole into memory at load and on every `reload`,
    /// never fetched or refreshed by anvil.
    pub database: PathBuf,
    /// Most cached lookups, 1 to 1,000,000; default 10,000.
    pub asn_cache_size: Option<usize>,
    /// How long a cached lookup is used before the database is asked again, 1s to 24h;
    /// default 10m.
    pub asn_cache_ttl: Option<Duration>,
}

impl Asn {
    pub const DEFAULT_CACHE_SIZE: usize = 10_000;
    pub const MAX_CACHE_SIZE: usize = 1_000_000;
    pub const DEFAULT_CACHE_TTL: std::time::Duration = std::time::Duration::from_secs(600);

    pub fn cache_size(&self) -> usize {
        self.asn_cache_size.unwrap_or(Self::DEFAULT_CACHE_SIZE)
    }

    pub fn cache_ttl(&self) -> std::time::Duration {
        self.asn_cache_ttl.map_or(Self::DEFAULT_CACHE_TTL, |d| d.0)
    }

    /// Every out-of-bounds value. The duration type already refuses zero and over 24h.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if !(1..=Self::MAX_CACHE_SIZE).contains(&self.cache_size()) {
            out.push(format!(
                "asn_cache_size must be from 1 to {}",
                Self::MAX_CACHE_SIZE
            ));
        }
        if self.cache_ttl() < std::time::Duration::from_secs(1) {
            out.push("asn_cache_ttl must be from 1s to 24h".to_string());
        }
        out
    }
}

/// Settings of the built-in handlers. A handler without its block is not registered, so
/// a rule naming it does not validate.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Handlers {
    pub click_redirect: Option<ClickRedirect>,
    /// `[handlers.static_files.<name>]`, one per named static root. A `handler` action
    /// names one of these keys.
    #[serde(default)]
    pub static_files: BTreeMap<String, StaticFiles>,
}

/// `[handlers.static_files.<name>]`: serves files under `root`. Checked and bounded where
/// the handler is built (`anvil-handlers`), at validate, startup and every reload; `root`
/// is granted to the sandbox read-only from this config (no `extra_read` entry needed).
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StaticFiles {
    /// Directory files are served from; a relative one is relative to the config file's
    /// directory (`load` joins it there). Every request path resolves to a file that
    /// canonicalizes to somewhere beneath this directory; anything else is refused.
    pub root: PathBuf,
    /// Served for a path that resolves to a directory, or (for a GET/HEAD that found
    /// nothing) in place of a missing file, when set: lets an SPA shell answer every
    /// route. A name, not a path; resolved under `root` the same as any other request.
    pub fallback: Option<String>,
    /// Names tried for a path that resolves to a directory, in order. 1 to 8 plain file
    /// names (no `/`, not hidden). Defaults to `["index.html"]`, today's behaviour.
    #[serde(default = "default_index")]
    pub index: Vec<String>,
    /// Templates tried in order for a request path: `{path}` alone, or `{path}` followed
    /// by a literal suffix. 0 to 8 entries; empty keeps today's behaviour.
    #[serde(default)]
    pub try_files: Vec<String>,
    /// Pre-compressed siblings to serve when the client accepts them, in order of
    /// preference. No repeats.
    #[serde(default)]
    pub precompressed: Vec<Precompressed>,
    /// Page served for an error status, a path relative to `root`. Keys 404, 405 and 500
    /// only; each file is opened and checked where the handler is built, and read again
    /// on each request that sends it (never kept in memory).
    #[serde(default)]
    pub error_pages: BTreeMap<u16, String>,
    /// Extra name suffixes never served, on top of the hidden and backup names. At most
    /// 16 entries.
    #[serde(default)]
    pub deny: Vec<String>,
}

/// A pre-compressed sibling encoding for `[handlers.static_files.<name>] precompressed`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Precompressed {
    Br,
    Zst,
    Gz,
}

fn default_index() -> Vec<String> {
    vec!["index.html".to_owned()]
}

/// `[handlers.click_redirect]`. Checked and bounded where the handler is built
/// (`anvil-handlers`), at validate, startup and every reload.
#[derive(Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClickRedirect {
    /// http or https URL of the click server, without userinfo or fragment. The token is
    /// added to its query once under each name in `token_params`.
    pub click_server_url: String,
    /// What the request path starts with; the rest is the token.
    #[serde(default = "default_token_prefix")]
    pub token_prefix: String,
    /// The query parameter names the token is sent under, in this order. 1 to 8 names, each
    /// 1 to 64 of `A-Z a-z 0-9 - _ .`, none repeated (case ignored) and none already in
    /// `click_server_url`'s query (however a server splits or decodes it).
    #[serde(default = "default_token_params")]
    pub token_params: Vec<String>,
    /// A name without a dot matches any label of a host; with a dot, that host and its
    /// subdomains.
    #[serde(default = "default_blocked_domains")]
    pub blocked_domains: Vec<String>,
    /// Hosts, matched exactly, whose certificates are not verified.
    #[serde(default)]
    pub insecure_hosts: Vec<String>,
}

/// The click server URL may carry a key, so it is left out.
impl std::fmt::Debug for ClickRedirect {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ClickRedirect")
            .field("token_prefix", &self.token_prefix)
            .field("token_params", &self.token_params)
            .field("blocked_domains", &self.blocked_domains)
            .field("insecure_hosts", &self.insecure_hosts)
            .finish_non_exhaustive()
    }
}

fn default_token_prefix() -> String {
    "/A".to_string()
}

fn default_token_params() -> Vec<String> {
    vec!["token".to_string()]
}

fn default_blocked_domains() -> Vec<String> {
    ["google", "bing", "yahoo"].map(String::from).to_vec()
}

/// Settings for the `x402` action: what a payment-gated request is offered.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X402 {
    /// USD decimal string, at most `asset_decimals` places, above 0 and at most 100.
    #[serde(default = "default_x402_price")]
    pub price: String,
    /// CAIP-2 chain id.
    #[serde(default = "default_x402_network")]
    pub network: String,
    /// Token contract: `0x` plus 40 hex digits.
    #[serde(default = "default_x402_asset")]
    pub asset: String,
    #[serde(default = "default_x402_decimals")]
    pub asset_decimals: u8,
    /// EIP-712 domain name and version of the token, sent to clients in `extra`.
    #[serde(default = "default_x402_asset_name")]
    pub asset_name: String,
    #[serde(default = "default_x402_asset_version")]
    pub asset_version: String,
    /// Receiving address: `0x` plus 40 hex digits.
    pub pay_to: String,
    /// https URL of the facilitator, or `unix:/absolute/path`, the socket of a payment
    /// helper on this host (`auth = "none"` only).
    pub facilitator: String,
    #[serde(default)]
    pub auth: X402Auth,
    /// Required when `auth = "cdp"`: a mode 600 file with `key_id` and `key_secret` lines.
    pub credentials_file: Option<PathBuf>,
    /// Offered to clients as `maxTimeoutSeconds`: how long they should sign for.
    #[serde(default = "default_x402_timeout")]
    pub max_timeout_seconds: u32,
    /// The longest authorization accepted (its `validBefore` minus now, plus the clock skew
    /// allowance), never offered. Unset: `max_timeout_seconds`.
    pub max_authorization_seconds: Option<u32>,
    /// Also offer and accept the IETF `Payment` authentication scheme, on https requests.
    #[serde(default)]
    pub payment_auth: bool,
    /// The keys `payment_auth` challenges are made with, one base64 line each in a mode 600
    /// file: the first signs, every one verifies. Unset: a random key of the process.
    pub challenge_key_file: Option<PathBuf>,
    /// Payment authorizations the replay record holds once charged (or possibly charged).
    #[serde(default = "default_x402_replay_capacity")]
    pub replay_capacity: usize,
    /// List file that replaces the built-in bot list.
    pub bot_list: Option<PathBuf>,
    /// List file whose tokens are added to the bot list.
    pub bot_list_extra: Option<PathBuf>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum X402Auth {
    #[default]
    None,
    Cdp,
}

fn default_x402_price() -> String {
    "0.25".to_string()
}

fn default_x402_network() -> String {
    "eip155:8453".to_string()
}

fn default_x402_asset() -> String {
    "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".to_string()
}

fn default_x402_decimals() -> u8 {
    6
}

fn default_x402_asset_name() -> String {
    "USD Coin".to_string()
}

fn default_x402_asset_version() -> String {
    "2".to_string()
}

fn default_x402_timeout() -> u32 {
    60
}

fn default_x402_replay_capacity() -> usize {
    65_536
}

/// Certificate store for listeners with `tls = "auto"`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    /// Required unless `[acme]` is present, whose `store` replaces it.
    pub cert_dir: Option<PathBuf>,
    pub default_cert: Option<String>,
}

/// Automatic certificates. Without this section nothing is ordered.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Acme {
    /// Account contact.
    pub email: String,
    /// `"letsencrypt"`, `"letsencrypt-staging"` or an https directory URL.
    #[serde(default = "default_acme_ca")]
    pub ca: String,
    /// Directory used for staging-first retry; defaults to Let's Encrypt staging
    /// when `ca = "letsencrypt"`.
    pub staging_ca: Option<String>,
    /// Account and certificate directory; replaces `[tls] cert_dir`.
    pub store: PathBuf,
    /// Extra trust roots for the CA's HTTPS.
    pub ca_roots_file: Option<PathBuf>,
    /// A cleartext listener binding this port makes HTTP-01 available.
    #[serde(default = "default_acme_http_port")]
    pub http_port: u16,
    /// A `tls = "auto"` listener binding this port makes TLS-ALPN-01 available.
    #[serde(default = "default_acme_tls_port")]
    pub tls_port: u16,
    #[serde(default = "default_acme_orders_per_hour")]
    pub orders_per_hour: u32,
    #[serde(default = "default_acme_concurrent_orders")]
    pub concurrent_orders: u32,
    #[serde(default = "default_acme_per_domain_per_week")]
    pub per_domain_per_week: u32,
    #[serde(default = "default_acme_alert_days")]
    pub alert_days: u32,
    /// Addresses this edge answers on. When set, a name that resolves to none of them is
    /// not ordered.
    #[serde(default)]
    pub expect_addresses: Vec<String>,
    /// `ip:port` resolvers for the zone walk; empty means the system's.
    #[serde(default)]
    pub dns_resolvers: Vec<String>,
    /// The port authoritative nameservers are queried on.
    #[serde(default = "default_acme_nameserver_port")]
    pub nameserver_port: u16,
    /// DNS-01 providers, one section per provider, any label.
    #[serde(default)]
    pub dns: BTreeMap<String, DnsProviderConfig>,
}

/// A DNS provider that can publish `_acme-challenge` TXT records.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProviderKind {
    Cloudflare,
    Route53,
    Oci,
}

/// One `[acme.dns.<label>]` section.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DnsProviderConfig {
    pub provider: ProviderKind,
    /// Cloudflare and Route53: the file holding the credentials. Forbidden for OCI.
    pub credentials_file: Option<PathBuf>,
    /// API base URL override; `http://` only for a loopback host.
    pub endpoint: Option<String>,
    /// OCI only: compartment OCID.
    pub compartment: Option<String>,
    /// OCI only (tests): instance metadata base URL.
    pub metadata_endpoint: Option<String>,
    /// OCI only (tests): token exchange base URL.
    pub auth_endpoint: Option<String>,
}

fn default_acme_ca() -> String {
    "letsencrypt".to_string()
}
fn default_acme_nameserver_port() -> u16 {
    53
}
fn default_acme_http_port() -> u16 {
    80
}
fn default_acme_tls_port() -> u16 {
    443
}
fn default_acme_orders_per_hour() -> u32 {
    30
}
fn default_acme_concurrent_orders() -> u32 {
    4
}
fn default_acme_per_domain_per_week() -> u32 {
    40
}
fn default_acme_alert_days() -> u32 {
    14
}

impl Config {
    /// The directory the live certificate resolver loads, and its default certificate:
    /// `<acme.store>/certs` when `[acme]` is present, else `[tls] cert_dir`.
    pub fn cert_store(&self) -> Option<(PathBuf, Option<&str>)> {
        let default = self.tls.as_ref().and_then(|t| t.default_cert.as_deref());
        match (
            &self.acme,
            self.tls.as_ref().and_then(|t| t.cert_dir.as_ref()),
        ) {
            (Some(a), _) => Some((a.store.join("certs"), default)),
            (None, Some(dir)) => Some((dir.clone(), default)),
            (None, None) => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Global {
    pub user: Option<String>,
    /// Unix socket of the admin API; without it there is no admin API. Absolute path.
    pub admin_socket: Option<PathBuf>,
    /// Group that may also use the admin socket (mode 660 instead of 600).
    pub admin_group: Option<String>,
    #[serde(default)]
    pub limits: Limits,
    #[serde(default)]
    pub sandbox: Sandbox,
}

/// `[global.sandbox]`: how anvil confines itself once it has started. The envelope (what it
/// may read, write and bind afterwards) is derived from the rest of the config; these lists
/// add to it. Fixed at startup: a change takes a restart.
#[derive(Debug, Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Sandbox {
    pub mode: SandboxMode,
    /// Absolute paths, each existing at load, anvil may also read (a directory: everything
    /// beneath it).
    pub extra_read: Vec<PathBuf>,
    /// Absolute paths, each existing at load, anvil may also read and write.
    pub extra_read_write: Vec<PathBuf>,
}

impl Sandbox {
    /// Most entries in each of `extra_read` and `extra_read_write`.
    pub const MAX_EXTRA_PATHS: usize = 256;

    /// Every problem with the lists: a path that is relative or does not exist, or a list that
    /// is too long. Looks at the filesystem (existence only), in every mode.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        for (field, paths) in [
            ("extra_read", &self.extra_read),
            ("extra_read_write", &self.extra_read_write),
        ] {
            if paths.len() > Self::MAX_EXTRA_PATHS {
                out.push(format!(
                    "[global.sandbox] {field} has {} paths, at most {} are allowed",
                    paths.len(),
                    Self::MAX_EXTRA_PATHS
                ));
                continue;
            }
            for p in paths {
                if !p.is_absolute() {
                    out.push(format!(
                        "[global.sandbox] {field} {} must be an absolute path",
                        p.display()
                    ));
                } else if p.parent().is_none() {
                    out.push(format!(
                        "[global.sandbox] {field} {}: / is never granted as a directory",
                        p.display()
                    ));
                } else if let Err(e) = std::fs::metadata(p) {
                    let why = if e.kind() == std::io::ErrorKind::NotFound {
                        "does not exist".to_string()
                    } else {
                        format!("cannot be checked: {}", e.kind())
                    };
                    out.push(format!("[global.sandbox] {field} {} {why}", p.display()));
                }
            }
        }
        out
    }
}

/// `[global.sandbox] mode`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum SandboxMode {
    /// Apply what the platform supports; a supported mechanism that fails stops the start.
    #[default]
    Enforce,
    /// Apply what can be applied, warn about the rest.
    BestEffort,
    /// Apply no confinement (capabilities are still dropped).
    Off,
}

/// Serving limits and client-side timeouts.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, default)]
pub struct Limits {
    pub header_timeout: Duration,
    pub idle_timeout: Duration,
    pub body_timeout: Duration,
    pub body_min_rate: u64,
    pub body_rate_grace: Duration,
    pub max_body: u64,
    pub max_header_bytes: usize,
    pub max_headers: usize,
    /// Optional ceiling on open connections in all. Unset means no fixed cap: only the
    /// live check of what the host can still hold limits connections.
    pub max_connections: Option<usize>,
    pub max_connections_per_ip: Option<usize>,
    /// Most requests the `tarpit` action holds at once; 0 answers at once.
    pub max_tarpit: usize,
    /// Bytes of handler answers all HTTP/2 connections together may hold until the clients
    /// take them: at most `u32::MAX >> 3`.
    pub h2_handler_room: usize,
    /// Bytes of those one client address (an IPv6 /64) may hold: 1 MiB up to
    /// `h2_handler_room`. A connection holds at most 16 MiB or this, whichever is less.
    pub h2_handler_room_per_client: usize,
    /// HTTP/2 connection receive window in bytes: 65535 to 16777216. The stream window is
    /// this or 1 MiB, whichever is less. Request data buffered for HTTP/2 is at most
    /// the number of open connections times this.
    pub h2_connection_window: u32,
    /// Longest a graceful drain waits for in-flight requests: 1s to 10m.
    pub drain_cap: Duration,
    /// Longest a binary upgrade handoff may take, from the request to the new process's
    /// final acknowledgement: 1s to 10m.
    pub upgrade_timeout: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        let secs = |s| Duration(std::time::Duration::from_secs(s));
        Limits {
            header_timeout: secs(5),
            idle_timeout: secs(15),
            body_timeout: secs(30),
            body_min_rate: 1024,
            body_rate_grace: secs(10),
            max_body: 10_485_760,
            max_header_bytes: 16_384,
            max_headers: 100,
            max_connections: None,
            max_connections_per_ip: None,
            max_tarpit: 1024,
            h2_handler_room: 268_435_456,
            h2_handler_room_per_client: 33_554_432,
            h2_connection_window: 2_097_152,
            drain_cap: secs(30),
            upgrade_timeout: secs(30),
        }
    }
}

/// One `[stick_tables.<name>]`: per-key counters kept in memory.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StickTable {
    pub key: StickKey,
    pub store: Vec<StoreItem>,
    /// Most entries; the least recently used one is evicted when full.
    pub size: usize,
    /// An entry untouched for this long is dropped.
    pub expire: LongDuration,
    /// `src_ip` keys only; default 64.
    pub ipv6_prefix: Option<u8>,
    /// Share the counters with the `[peers]` nodes; default false.
    pub shared: Option<bool>,
}

/// What a table's entries are keyed by.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StickKey {
    SrcIp,
    Header(String),
    Var(String),
}

impl<'de> Deserialize<'de> for StickKey {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct HeaderKey {
            header: String,
        }
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct VarKey {
            var: String,
        }
        #[derive(Deserialize)]
        #[serde(untagged)]
        enum Raw {
            Name(String),
            Header(HeaderKey),
            Var(VarKey),
        }
        match Raw::deserialize(de)? {
            Raw::Name(n) if n == "src_ip" => Ok(StickKey::SrcIp),
            Raw::Name(n) => Err(serde::de::Error::custom(format!(
                "key {n:?} is not \"src_ip\", {{ header = \"<name>\" }} or {{ var = \"<name>\" }}"
            ))),
            Raw::Header(HeaderKey { header }) => Ok(StickKey::Header(header)),
            Raw::Var(VarKey { var }) => Ok(StickKey::Var(var)),
        }
    }
}

/// One entry of a table's `store`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StoreItem {
    ReqRate(std::time::Duration),
    ErrRate(std::time::Duration),
    ConnCur,
    /// `n` general-purpose counters, 1 to 8.
    Gpc(u8),
}

impl StoreItem {
    /// `http_req_rate(<window>)`, `http_err_rate(<window>)`, `conn_cur` or `gpc(<n>)`.
    pub fn parse(s: &str) -> Result<StoreItem, String> {
        let bad = || {
            format!(
                "store item {s:?} is not http_req_rate(<window>), http_err_rate(<window>), conn_cur or gpc(<n>)"
            )
        };
        if s == "conn_cur" {
            return Ok(StoreItem::ConnCur);
        }
        let (name, rest) = s.split_once('(').ok_or_else(bad)?;
        let arg = rest.strip_suffix(')').ok_or_else(bad)?;
        let window = || {
            let d = crate::duration::parse_within(arg, 24 * 3600, "24h")
                .map_err(|e| format!("store item {s:?}: {e}"))?;
            if d < std::time::Duration::from_secs(1) {
                return Err(format!("store item {s:?}: window must be at least 1s"));
            }
            Ok(d)
        };
        match name {
            "http_req_rate" => Ok(StoreItem::ReqRate(window()?)),
            "http_err_rate" => Ok(StoreItem::ErrRate(window()?)),
            "gpc" => match arg.parse::<u8>() {
                Ok(n) if (1..=8).contains(&n) => Ok(StoreItem::Gpc(n)),
                _ => Err(format!("store item {s:?}: gpc(<n>) takes n from 1 to 8")),
            },
            _ => Err(bad()),
        }
    }
}

impl<'de> Deserialize<'de> for StoreItem {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let s = String::deserialize(de)?;
        StoreItem::parse(&s).map_err(serde::de::Error::custom)
    }
}

impl StickTable {
    /// Whether the table's counters are shared with the `[peers]` nodes.
    pub fn shared(&self) -> bool {
        self.shared.unwrap_or(false)
    }

    /// The longest rate window the table stores, if it stores any.
    pub fn longest_window(&self) -> Option<std::time::Duration> {
        self.store
            .iter()
            .filter_map(|i| match i {
                StoreItem::ReqRate(w) | StoreItem::ErrRate(w) => Some(*w),
                _ => None,
            })
            .max()
    }

    /// Every bound violation, one message each. Messages never contain a key.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.store.is_empty() {
            out.push("store must list at least one counter".to_string());
        }
        let (mut req, mut err, mut conn, mut gpc) = (0, 0, 0, 0);
        for i in &self.store {
            match i {
                StoreItem::ReqRate(_) => req += 1,
                StoreItem::ErrRate(_) => err += 1,
                StoreItem::ConnCur => conn += 1,
                StoreItem::Gpc(_) => gpc += 1,
            }
        }
        for (n, kind) in [
            (req, "http_req_rate"),
            (err, "http_err_rate"),
            (conn, "conn_cur"),
            (gpc, "gpc"),
        ] {
            if n > 1 {
                out.push(format!("store lists {kind} more than once"));
            }
        }
        if gpc > 0 && req == 0 && err == 0 {
            out.push(
                "store has gpc but no http_req_rate or http_err_rate (gpc counters use the longest window)"
                    .to_string(),
            );
        }
        if !(1..=10_000_000).contains(&self.size) {
            out.push("size must be from 1 to 10000000".to_string());
        }
        let expire = self.expire.0;
        if expire < std::time::Duration::from_secs(1) {
            out.push("expire must be at least 1s".to_string());
        }
        if let Some(w) = self.longest_window()
            && expire < w
        {
            out.push("expire must be at least the longest window".to_string());
        }
        if let Some(p) = self.ipv6_prefix {
            if self.key != StickKey::SrcIp {
                out.push("ipv6_prefix applies to src_ip keys only".to_string());
            } else if !(32..=128).contains(&p) {
                out.push("ipv6_prefix must be from 32 to 128".to_string());
            }
        }
        out
    }
}

/// `list` must name a list of kind `cidr`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustedProxy {
    pub list: String,
    pub header: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MapDef {
    pub file: PathBuf,
    #[serde(default, rename = "match")]
    pub match_kind: MapMatch,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MapMatch {
    #[default]
    Exact,
    Suffix,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListDef {
    pub file: PathBuf,
    pub kind: ListKind,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ListKind {
    Host,
    Cidr,
    String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub servers: Vec<ServerSpec>,
    pub health: Option<HealthCheck>,
    pub connect_timeout: Option<Duration>,
    pub timeout: Option<Duration>,
    /// Absent means cleartext HTTP/1.1.
    pub tls: Option<UpstreamTls>,
    /// The cap on live connections (idle pooled ones included) anvil holds to this upstream.
    /// Past it a new connection fails at once (502) instead of queueing. When set it is also
    /// a ceiling on the live limit. Unset, the cap is max(1024, 4 x the live limit) with the
    /// live limit on, and 1024 with `adaptive_limit = false`.
    pub max_connections: Option<u32>,
    /// Most requests in flight one client address may have to this upstream. From 1 to
    /// `max_connections`; equal to `max_connections` turns the share off. Unset follows the
    /// live limit divided by 8 (at least 1), or the connection cap divided by 8 when
    /// `adaptive_limit = false`.
    pub max_requests_per_client: Option<u32>,
    /// Default true. false turns off the live limit for this upstream; only `max_connections`
    /// and the client share apply.
    /// An upstream that `forward_auth` names defaults to false.
    pub adaptive_limit: Option<bool>,
    /// Default false. While no normal server is usable, true spreads requests over every
    /// usable backup server instead of sending them all to the first.
    pub all_backups: Option<bool>,
}

impl Upstream {
    /// Whether requests are spread over every usable backup server, not only the first,
    /// while no normal server is usable (`all_backups`, default false).
    pub fn all_backups(&self) -> bool {
        self.all_backups.unwrap_or(false)
    }
}

/// One entry of `servers`: `"host:port"`, or
/// `{ addr = "host:port", dns_ttl = "30s", backup = true }`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerSpec {
    pub addr: ServerAddr,
    /// As written, clamped to 5s..1h. Other servers naming the same host inherit it
    /// (see `dns_hosts`).
    pub dns_ttl: Option<std::time::Duration>,
    /// Default false. A backup server is used only when no normal server can take the
    /// request.
    pub backup: bool,
}

/// A server address as written, `host:port`. It is the server's identity.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServerAddr {
    /// The host is a name to look up.
    Hostname(String),
    /// The host is an IP address (or the whole is not `host:port`, which validation
    /// refuses).
    Literal(String),
}

impl ServerAddr {
    pub fn new(addr: String) -> ServerAddr {
        match addr.rsplit_once(':') {
            Some((host, _)) if !is_ip_literal(host) => ServerAddr::Hostname(addr),
            _ => ServerAddr::Literal(addr),
        }
    }

    pub fn as_str(&self) -> &str {
        match self {
            ServerAddr::Hostname(a) | ServerAddr::Literal(a) => a,
        }
    }

    /// The host and port of a hostname address; `None` for anything else.
    pub fn host_port(&self) -> Option<(&str, u16)> {
        match self {
            ServerAddr::Hostname(a) => {
                let (host, port) = a.rsplit_once(':')?;
                Some((host, port.parse().ok()?))
            }
            ServerAddr::Literal(_) => None,
        }
    }
}

/// Whether `host` is an address and not a name: brackets or a colon (IPv6), a dotted
/// quad, or a last label that is a number (`127.1`, `0x7f000001`), which the system
/// resolver reads as IPv4 and no domain name ends in.
fn is_ip_literal(host: &str) -> bool {
    if host.contains([':', '[', ']']) || host.parse::<IpAddr>().is_ok() {
        return true;
    }
    let host = host.strip_suffix('.').unwrap_or(host);
    let last = host.rsplit('.').next().unwrap_or(host);
    let number = !last.is_empty() && last.bytes().all(|b| b.is_ascii_digit());
    let hex = last
        .strip_prefix("0x")
        .or_else(|| last.strip_prefix("0X"))
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    number || hex
}

impl From<String> for ServerSpec {
    fn from(addr: String) -> ServerSpec {
        ServerSpec {
            addr: ServerAddr::new(addr),
            dns_ttl: None,
            backup: false,
        }
    }
}

impl From<&str> for ServerSpec {
    fn from(addr: &str) -> ServerSpec {
        ServerSpec::from(addr.to_string())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerTable {
    addr: String,
    dns_ttl: Option<DnsTtl>,
    #[serde(default)]
    backup: bool,
}

// Written out because an untagged enum replaces every error with "did not match".
impl<'de> Deserialize<'de> for ServerSpec {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct Visitor;
        impl<'de> de::Visitor<'de> for Visitor {
            type Value = ServerSpec;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("a server, as \"host:port\" or { addr, dns_ttl, backup }")
            }

            fn visit_str<E: de::Error>(self, v: &str) -> Result<ServerSpec, E> {
                Ok(ServerSpec::from(v))
            }

            fn visit_map<A: de::MapAccess<'de>>(self, map: A) -> Result<ServerSpec, A::Error> {
                let t = ServerTable::deserialize(MapAccessDeserializer::new(map))?;
                Ok(ServerSpec {
                    addr: ServerAddr::new(t.addr),
                    dns_ttl: t.dns_ttl.map(|d| d.0),
                    backup: t.backup,
                })
            }
        }
        de.deserialize_any(Visitor)
    }
}

/// How hostnames are compared: letter case and one trailing dot do not matter.
pub fn host_key(host: &str) -> String {
    host.strip_suffix('.').unwrap_or(host).to_ascii_lowercase()
}

/// A host that is looked up again every `ttl`, shared by every server naming it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsHostPlan {
    /// The name to look up: lower case, with the trailing dot only when every server
    /// writes it.
    pub name: String,
    pub ttl: std::time::Duration,
}

/// Every host at least one server sets `dns_ttl` for, by `host_key`. All its servers,
/// in any upstream, use it. Where explicit values differ (which `dns_problems` reports)
/// the shortest counts.
pub fn dns_hosts(upstreams: &BTreeMap<String, Upstream>) -> BTreeMap<String, DnsHostPlan> {
    // Per host: the shortest explicit value, and whether every spelling ends in a dot.
    let mut found: BTreeMap<String, (Option<std::time::Duration>, bool)> = BTreeMap::new();
    for spec in upstreams.values().flat_map(|u| &u.servers) {
        let Some((host, _)) = spec.addr.host_port() else {
            continue;
        };
        let (ttl, dotted) = found.entry(host_key(host)).or_insert((None, true));
        *ttl = ttl.iter().copied().chain(spec.dns_ttl).min();
        *dotted &= host.ends_with('.');
    }
    found
        .into_iter()
        .filter_map(|(key, (ttl, dotted))| {
            let name = if dotted {
                format!("{key}.")
            } else {
                key.clone()
            };
            Some((key, DnsHostPlan { name, ttl: ttl? }))
        })
        .collect()
}

/// What is wrong with the `dns_ttl` settings, as `(upstream, message)`: one on an IP
/// address, or different values for one host.
pub fn dns_problems(upstreams: &BTreeMap<String, Upstream>) -> Vec<(String, String)> {
    let mut problems = Vec::new();
    // Per host: the first upstream that sets a value, and every value set.
    let mut ttls: BTreeMap<String, (&str, BTreeSet<std::time::Duration>)> = BTreeMap::new();
    for (name, u) in upstreams {
        for spec in &u.servers {
            let Some(ttl) = spec.dns_ttl else {
                continue;
            };
            match spec.addr.host_port() {
                Some((host, _)) => {
                    ttls.entry(host_key(host))
                        .or_insert((name, BTreeSet::new()))
                        .1
                        .insert(ttl);
                }
                None => problems.push((
                    name.clone(),
                    format!(
                        "server {:?}: dns_ttl is only for a hostname server",
                        spec.addr.as_str()
                    ),
                )),
            }
        }
    }
    for (host, (owner, values)) in ttls {
        if values.len() > 1 {
            let values: Vec<String> = values.iter().map(|d| format!("{d:?}")).collect();
            problems.push((
                owner.to_string(),
                format!(
                    "host {host:?}: servers set different dns_ttl values ({}); every server \
                     naming a host must set the same value, or none",
                    values.join(", ")
                ),
            ));
        }
    }
    problems
}

/// TLS to the servers of one upstream.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpstreamTls {
    /// Verify the server certificate chain and name. `false` still does TLS but
    /// accepts any certificate.
    #[serde(default = "default_true")]
    pub verify: bool,
    /// `"host"` sends the request Host as SNI; otherwise a fixed DNS name.
    #[serde(default = "default_sni")]
    pub sni: String,
    /// PEM bundle added to the system roots. Only with `verify = true`.
    pub ca_file: Option<PathBuf>,
}

fn default_true() -> bool {
    true
}

fn default_sni() -> String {
    "host".to_string()
}

/// Active health check of every server of an upstream.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    /// `"http"` (the default) sends a request and reads the status; `"tcp"` passes on a
    /// connect, plus the TLS handshake when the upstream has `tls`.
    #[serde(default)]
    pub kind: HealthKind,
    /// Origin-form path, for example `/healthz`. Required for `kind = "http"`, refused
    /// for `"tcp"`.
    pub path: Option<String>,
    /// Time between checks of one server. Default 5s.
    #[serde(default = "default_interval")]
    pub interval: Duration,
    /// Bound on one check: connect to status line, or for `tcp` connect plus TLS handshake.
    /// Default 2s; less than `interval`.
    #[serde(default = "default_check_timeout")]
    pub timeout: Duration,
    /// Default `"GET"`: see [`HealthCheck::method`]. HTTP only.
    pub method: Option<String>,
    /// Host header (and TLS SNI) of the check. Default: the server address. HTTP only.
    pub host: Option<String>,
    /// Extra request headers, sent after anvil's own in byte order of the names (upper
    /// case before lower case). Values may be secrets. HTTP only.
    pub headers: Option<HealthHeaders>,
    /// Comma list of codes or `Nxx` classes. Default `"2xx"`: see
    /// [`HealthCheck::expect_status`]. HTTP only.
    pub expect_status: Option<String>,
    /// Consecutive successes that bring a down server up. Default 2.
    #[serde(default = "default_rise")]
    pub rise: u32,
    /// Consecutive failures that take an up server down. Default 3.
    #[serde(default = "default_fall")]
    pub fall: u32,
}

impl HealthCheck {
    /// The request method, `"GET"` unless set.
    pub fn method(&self) -> &str {
        self.method.as_deref().unwrap_or("GET")
    }

    /// The accepted statuses, `"2xx"` unless set.
    pub fn expect_status(&self) -> &str {
        self.expect_status.as_deref().unwrap_or("2xx")
    }
}

/// What a health check probes.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum HealthKind {
    /// An HTTP request whose status must match `expect_status`.
    #[default]
    Http,
    /// A TCP connect, plus the TLS handshake on a `tls` upstream.
    Tcp,
}

/// Most `health.headers` entries.
pub const MAX_HEALTH_HEADERS: usize = 16;
/// Longest `health.headers` value, in bytes.
pub const MAX_HEALTH_HEADER_VALUE: usize = 1024;
/// Longest `health.headers` name, in bytes.
pub const MAX_HEALTH_HEADER_NAME: usize = 256;

/// Names a health header may not have: anvil sends them itself, they frame the request,
/// or (`expect`) they would make the origin answer `100 Continue`, which the status-line
/// reader takes as a failed check.
const FORBIDDEN_HEALTH_HEADERS: [&str; 8] = [
    "host",
    "connection",
    "content-length",
    "transfer-encoding",
    "upgrade",
    "te",
    "user-agent",
    "expect",
];

/// `health.headers`: extra request headers of the check, sent in byte order of the names.
/// Values may be secrets, so `Debug` shows names only and no message ever holds a value.
#[derive(Clone, PartialEq, Eq, Default, Deserialize)]
#[serde(transparent)]
pub struct HealthHeaders(std::collections::BTreeMap<String, String>);

impl std::fmt::Debug for HealthHeaders {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        struct Hidden;
        impl std::fmt::Debug for Hidden {
            fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("<hidden>")
            }
        }
        f.debug_map()
            .entries(self.0.keys().map(|k| (k, Hidden)))
            .finish()
    }
}

impl HealthHeaders {
    pub fn len(&self) -> usize {
        self.0.len()
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    /// Every entry, in name order.
    pub fn iter(&self) -> impl Iterator<Item = (&str, &str)> {
        self.0.iter().map(|(n, v)| (n.as_str(), v.as_str()))
    }

    /// The entries that may go on the wire, in name order: what the probe sends. Validation
    /// refuses a config with any other, so this only matters for one built without it.
    pub fn sendable(&self) -> impl Iterator<Item = (&str, &str)> {
        self.iter()
            .filter(|(n, v)| health_header_problem(n, v).is_none())
            .take(MAX_HEALTH_HEADERS)
    }

    /// Every problem, each naming the header and never its value.
    pub fn problems(&self) -> Vec<String> {
        let mut out = Vec::new();
        if self.0.len() > MAX_HEALTH_HEADERS {
            out.push(format!(
                "health.headers has {} entries, at most {MAX_HEALTH_HEADERS} are allowed",
                self.0.len()
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for (name, value) in self.iter() {
            if let Some(m) = health_header_problem(name, value) {
                out.push(m);
            }
            if !seen.insert(name.to_ascii_lowercase()) {
                out.push(format!(
                    "health.headers {name:?} is given twice (header names ignore case)"
                ));
            }
        }
        out
    }
}

impl FromIterator<(String, String)> for HealthHeaders {
    fn from_iter<I: IntoIterator<Item = (String, String)>>(iter: I) -> Self {
        HealthHeaders(iter.into_iter().collect())
    }
}

/// What is wrong with one health header, naming it and never its value.
fn health_header_problem(name: &str, value: &str) -> Option<String> {
    // RFC 9110 token characters.
    let tchar = |b: u8| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b);
    if name.is_empty() || name.len() > MAX_HEALTH_HEADER_NAME || !name.bytes().all(tchar) {
        return Some(format!(
            "health.headers {name:?} is not a valid header name: 1 to {MAX_HEALTH_HEADER_NAME} letters, digits or !#$%&'*+-.^_`|~"
        ));
    }
    let lower = name.to_ascii_lowercase();
    if lower == "host" {
        return Some(format!(
            "health.headers {name:?} is not allowed: set health.host instead"
        ));
    }
    if lower == "expect" {
        return Some(format!(
            "health.headers {name:?} is not allowed: the check reads only the first status line, so a 100 Continue would fail it"
        ));
    }
    if FORBIDDEN_HEALTH_HEADERS.contains(&lower.as_str()) {
        return Some(format!(
            "health.headers {name:?} is not allowed: anvil sets it itself or it frames the request"
        ));
    }
    if value.len() > MAX_HEALTH_HEADER_VALUE {
        return Some(format!(
            "health.headers {name:?} value must be at most {MAX_HEALTH_HEADER_VALUE} bytes"
        ));
    }
    if !value.bytes().all(|b| b == b' ' || b.is_ascii_graphic()) {
        return Some(format!(
            "health.headers {name:?} value must be visible ASCII or spaces: no CR, LF, NUL, tab, other control or non-ASCII characters"
        ));
    }
    None
}

fn default_interval() -> Duration {
    Duration(std::time::Duration::from_secs(5))
}

fn default_check_timeout() -> Duration {
    Duration(std::time::Duration::from_secs(2))
}

fn default_rise() -> u32 {
    2
}

fn default_fall() -> u32 {
    3
}

/// A parsed `expect_status`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectStatus(Vec<StatusSpec>);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum StatusSpec {
    Code(u16),
    /// The hundreds digit, 1 to 5.
    Class(u16),
}

impl ExpectStatus {
    /// `"200,204"`, `"2xx"`, `"2xx,3xx"`. Codes are 100 to 599, classes `1xx` to `5xx`.
    pub fn parse(s: &str) -> Result<ExpectStatus, String> {
        let bad = |item: &str| {
            format!(
                "expect_status item {item:?} is not a code from 100 to 599 or a class like \"2xx\""
            )
        };
        let mut specs = Vec::new();
        for item in s.split(',') {
            let item = item.trim();
            let b = item.as_bytes();
            let spec = match b {
                [c @ b'1'..=b'5', b'x', b'x'] => StatusSpec::Class(u16::from(c - b'0')),
                [a, b_, c] if b.iter().all(u8::is_ascii_digit) => {
                    let n =
                        u16::from(a - b'0') * 100 + u16::from(b_ - b'0') * 10 + u16::from(c - b'0');
                    if !(100..=599).contains(&n) {
                        return Err(bad(item));
                    }
                    StatusSpec::Code(n)
                }
                _ => return Err(bad(item)),
            };
            specs.push(spec);
        }
        Ok(ExpectStatus(specs))
    }

    pub fn matches(&self, status: u16) -> bool {
        self.0.iter().any(|s| match *s {
            StatusSpec::Code(c) => c == status,
            StatusSpec::Class(k) => status / 100 == k,
        })
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub upstream: Option<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub response: Vec<ResponseAction>,
    /// Where this site's access log lines go. Absent: stdout, as for every other line.
    pub access_log: Option<SiteAccessLog>,
}

/// `[sites.<name>] access_log = { file = "/var/log/anvil/<name>.log", skip = [...] }`.
///
/// Only a table is taken. The derive below is `remote = "Self"`, so it gives the field
/// rules (unknown keys, types) as an inherent function, and the `Deserialize` impl after
/// the struct is the one way in: a derived impl alone would also take a list, where
/// position and not a key would say which value is the file.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct SiteAccessLog {
    /// The file this site's lines are appended to. Absent: stdout.
    pub file: Option<PathBuf>,
    /// Requests whose line is left out of the file.
    #[serde(default)]
    pub skip: Vec<LogSkip>,
}

impl<'de> Deserialize<'de> for SiteAccessLog {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = SiteAccessLog;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(
                    "a table: access_log takes a table, { file = \"/var/log/anvil/<name>.log\", \
                     skip = [{ path_prefix = \"/healthz\" }] }",
                )
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<SiteAccessLog, A::Error> {
                SiteAccessLog::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        de.deserialize_map(V)
    }
}

/// One `skip` entry: `{ path_prefix = "/healthz" }`. Only a table is taken, as for
/// [`SiteAccessLog`]: a derived impl alone would also take `["/healthz"]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct LogSkip {
    pub path_prefix: String,
}

impl<'de> Deserialize<'de> for LogSkip {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = LogSkip;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(
                    "a table: an access_log skip entry takes a table, \
                     { path_prefix = \"/healthz\" }",
                )
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(self, map: A) -> Result<LogSkip, A::Error> {
                LogSkip::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        de.deserialize_map(V)
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    pub bind: Vec<String>,
    pub tls: Option<String>,
    pub default_site: Option<String>,
    /// How long an upgraded connection (a WebSocket) may carry no bytes before it is
    /// closed; default 10m, 1s to 24h.
    pub upgrade_idle_timeout: Option<Duration>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub response: Vec<ResponseAction>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Rule {
    #[serde(default, rename = "match")]
    pub matcher: Match,
    pub then: Vec<Action>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Match {
    pub host: Option<HostMatch>,
    pub path: Option<PathMatch>,
    pub method: Option<OneOrMany>,
    pub header: Option<HeaderMatch>,
    pub query: Option<QueryMatch>,
    pub src_ip: Option<IpMatch>,
    pub var: Option<VarMatch>,
    /// True when the User-Agent contains a bot token; false when it does not.
    pub bot: Option<bool>,
    pub rate: Option<RateMatch>,
    pub asn: Option<AsnMatch>,
    pub all: Option<Vec<Match>>,
    pub any: Option<Vec<Match>>,
    pub not: Option<Box<Match>>,
}

/// `Exact("@name")` refers to a list.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
#[serde(deny_unknown_fields)]
pub enum HostMatch {
    Exact(String),
    Suffix { suffix: String },
    Map { map: String },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
#[serde(deny_unknown_fields)]
pub enum PathMatch {
    Exact(String),
    Prefix { prefix: String },
    Regex { regex: String },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
pub enum OneOrMany {
    One(String),
    Many(Vec<String>),
}

/// Exactly one test must be set; that is checked at validation time.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderMatch {
    pub name: String,
    pub exact: Option<String>,
    pub contains: Option<String>,
    pub contains_any: Option<Vec<String>>,
    pub regex: Option<String>,
    pub present: Option<bool>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct QueryMatch {
    pub param: String,
    pub exact: Option<String>,
    pub present: Option<bool>,
}

/// The client IP's AS number, from the `[asn]` database: exactly one of `in` and
/// `not_in`, each a non-empty list of AS numbers. Same shape rule as `HeaderMatch`.
///
/// An address the database has no AS number for (no record, a record without a number, a
/// private or loopback address, an IPv6 address in an IPv4-only database, or a record that
/// fails to decode) never matches `in` and always matches `not_in`. So `in` used as a
/// blocklist lets such clients through, and `not_in` used as an allowlist in front of a
/// deny blocks them, local health checks included.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AsnMatch {
    #[serde(rename = "in")]
    pub r#in: Option<Vec<u32>>,
    pub not_in: Option<Vec<u32>>,
}

/// `List("@name")` refers to a list.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
#[serde(deny_unknown_fields)]
pub enum IpMatch {
    List(String),
    Cidrs(Vec<String>),
}

/// True when a table's counter, for this request's key, is above `above`.
/// `counter` is `http_req_rate`, `http_err_rate`, `conn_cur` or `gpc[<i>]`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RateMatch {
    pub table: String,
    pub counter: String,
    pub above: u64,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VarMatch {
    pub name: String,
    pub equals: String,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum Action {
    SetHeader {
        name: String,
        value: String,
    },
    DelHeader(String),
    SetVar {
        name: String,
        value: String,
    },
    SetRealIp(String),
    Site(SiteTarget),
    Proxy(String),
    Redirect {
        status: u16,
        location: String,
    },
    Respond {
        status: u16,
        content_type: Option<String>,
        #[serde(default)]
        body: String,
    },
    Deny(u16),
    /// Count this request in a stick table (non-terminal).
    Track(String),
    /// Raise a general-purpose counter of a table for this request's key (non-terminal).
    IncGpc {
        table: String,
        index: u8,
    },
    /// Hold the request, then answer with a status (terminal).
    Tarpit(TarpitAction),
    /// Marks the request as payment-gated; routing still picks the outcome.
    X402(X402Action),
    /// Answer with the named built-in handler (terminal).
    Handler(String),
    /// Ask an auth upstream whether the request may proceed (non-terminal).
    ForwardAuth(ForwardAuthAction),
}

/// Defaults: status 429, delay 10s.
#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TarpitAction {
    pub status: Option<u16>,
    pub delay: Option<Duration>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct X402Action {
    /// Overrides `[x402].price` for this rule.
    pub price: Option<String>,
}

/// `forward_auth = { upstream = "...", uri = "/..." }`: one subrequest to a declared
/// upstream decides whether the request continues.
///
/// Only a table is taken. The derive below is `remote = "Self"`, so it gives the field
/// rules (unknown keys, missing keys) as an inherent function, and the `Deserialize` impl
/// after the struct is the one way in: a derived impl alone would also take a list, where
/// position would decide which names are `copy_request` and which `copy_response`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields, remote = "Self")]
pub struct ForwardAuthAction {
    /// A declared `[upstreams.<name>]`.
    pub upstream: String,
    /// The fixed path the auth service is asked.
    pub uri: String,
    /// Request header names shown to the auth service.
    #[serde(default)]
    pub copy_request: Vec<String>,
    /// Auth response header names set on the request when it is allowed.
    #[serde(default)]
    pub copy_response: Vec<String>,
    #[serde(default)]
    pub on_deny: OnDeny,
    /// Bounds the whole subrequest.
    pub timeout: Option<Duration>,
}

impl<'de> Deserialize<'de> for ForwardAuthAction {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = ForwardAuthAction;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str(
                    "a table: forward_auth takes a table, { upstream = \"<name>\", uri = \"/<path>\" }",
                )
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                map: A,
            ) -> Result<ForwardAuthAction, A::Error> {
                ForwardAuthAction::deserialize(serde::de::value::MapAccessDeserializer::new(map))
            }
        }
        de.deserialize_map(V)
    }
}

/// What a client gets when the auth service answers 401 or 403.
#[derive(Debug, Clone, PartialEq, Default)]
pub enum OnDeny {
    /// The auth service's own status and body.
    #[default]
    Respond,
    /// A redirect to this fixed target.
    Redirect(String),
}

impl<'de> Deserialize<'de> for OnDeny {
    fn deserialize<D: serde::Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        const FORMS: &str = "\"respond\" or { redirect = \"<target>\" }";
        struct V;
        impl<'de> serde::de::Visitor<'de> for V {
            type Value = OnDeny;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                write!(f, "on_deny to be {FORMS}")
            }

            fn visit_str<E: serde::de::Error>(self, s: &str) -> Result<OnDeny, E> {
                if s == "respond" {
                    Ok(OnDeny::Respond)
                } else {
                    Err(E::custom(format!("on_deny {s:?} is not {FORMS}")))
                }
            }

            fn visit_map<A: serde::de::MapAccess<'de>>(
                self,
                mut map: A,
            ) -> Result<OnDeny, A::Error> {
                use serde::de::Error;
                let mut redirect = None;
                while let Some(key) = map.next_key::<String>()? {
                    if key != "redirect" || redirect.is_some() {
                        return Err(A::Error::custom(format!(
                            "on_deny has the key {key:?}; it takes {FORMS}"
                        )));
                    }
                    // The source error spans several lines; this one names the key itself.
                    redirect = Some(map.next_value::<String>().map_err(|_| {
                        A::Error::custom(format!(
                            "on_deny redirect must be a string; on_deny takes {FORMS}"
                        ))
                    })?);
                }
                redirect
                    .map(OnDeny::Redirect)
                    .ok_or_else(|| A::Error::custom(format!("on_deny is empty; it takes {FORMS}")))
            }
        }
        de.deserialize_any(V)
    }
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
#[serde(deny_unknown_fields)]
pub enum SiteTarget {
    Named(String),
    FromMap { from_map: String },
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
#[serde(deny_unknown_fields)]
pub enum ResponseAction {
    SetHeader {
        name: String,
        value: String,
        #[serde(default)]
        always: bool,
    },
    DelHeader(String),
    ReplaceHeader {
        name: String,
        regex: String,
        replace: String,
    },
}
