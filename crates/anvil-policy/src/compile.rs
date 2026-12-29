//! Normalization of raw map and list data into lookup structures.

use crate::Host;
use crate::admin::DataFile;
use crate::bots::BotTokens;
use crate::eval::{
    CompiledAction, CompiledListener, CompiledRule, CompiledSite, Payment, Policy, ResponseOp,
    SkipPrefix, Summary,
};
use crate::matcher::{Matcher, build_regex};
use crate::path::NormalizedPath;
use crate::template::Template;
use anvil_config::LoadedConfig;
use anvil_config::schema::{
    Action, Rule, SiteAccessLog, SiteTarget, TrustedProxy, X402, X402Auth as CfgAuth,
};
use anvil_config::schema::{ListKind, MapMatch, StoreItem};
use anvil_config::{Config, DataSet, Diagnostic, RawFile};
use http::header::{CONTENT_LOCATION, LOCATION};
use http::{HeaderName, HeaderValue, StatusCode};
use ipnet::{IpNet, Ipv4Net};
use regex::Regex;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// The per-address connection cap when `max_connections_per_ip` is unset.
const DEFAULT_MAX_CONNECTIONS_PER_IP: usize = 256;

/// An upstream's `max_connections` when the config sets none.
pub const DEFAULT_UPSTREAM_MAX_CONNECTIONS: u32 = 1024;

/// The most requests in flight one client address may have to `u`: its `max_requests_per_client`
/// when set, else `None` (the pool then takes the limiter's default share).
pub fn upstream_client_share(u: &anvil_config::schema::Upstream) -> Option<usize> {
    u.max_requests_per_client.map(|n| n as usize)
}

/// A listener's `upgrade_idle_timeout` when the config sets none.
const DEFAULT_UPGRADE_IDLE: std::time::Duration = std::time::Duration::from_secs(600);

/// The most `[sites.<name>] access_log.skip` prefixes one site may have.
pub const MAX_SKIP: usize = 32;

/// The most bytes one `access_log.skip` prefix may have, as written.
pub const MAX_SKIP_PREFIX: usize = 1024;

/// Host to site-name map. Values are site names.
#[derive(Debug, Clone, Default)]
pub struct HostMap {
    exact: HashMap<String, String>,
    /// Keys as normalized; a leading `.` means subdomains only.
    suffix: Vec<(String, String)>,
}

impl HostMap {
    pub fn lookup(&self, host: &Host) -> Option<&str> {
        let host = host.as_str();
        if let Some(v) = self.exact.get(host) {
            return Some(v);
        }
        self.suffix
            .iter()
            .filter(|(k, _)| suffix_matches(k, host))
            .max_by_key(|(k, _)| k.len())
            .map(|(_, v)| v.as_str())
    }

    pub fn len(&self) -> usize {
        self.exact.len() + self.suffix.len()
    }

    /// Exact keys, then suffix keys (normalized, a leading `.` means subdomains only).
    pub(crate) fn keys(&self) -> (impl Iterator<Item = &str>, impl Iterator<Item = &str>) {
        (
            self.exact.keys().map(String::as_str),
            self.suffix.iter().map(|(k, _)| k.as_str()),
        )
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

/// 1 to 63 of `a-z 0-9 -`, with no leading or trailing `-`.
fn is_dns_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The file must hold at least one PEM certificate and nothing unparsable.
fn check_ca_file(path: &std::path::Path) -> Result<(), String> {
    use rustls_pki_types::{CertificateDer, pem::PemObject};
    let mut n = 0;
    for c in CertificateDer::pem_file_iter(path).map_err(|e| e.to_string())? {
        c.map_err(|e| e.to_string())?;
        n += 1;
    }
    if n == 0 {
        return Err("no certificate found".to_string());
    }
    Ok(())
}

/// `key` is a normalized suffix. The host must equal it or end with `"." + key`;
/// a key with a leading `.` matches subdomains only.
pub(crate) fn suffix_matches(key: &str, host: &str) -> bool {
    if key.starts_with('.') {
        host.ends_with(key)
    } else {
        host == key
            || host
                .strip_suffix(key)
                .is_some_and(|rest| rest.ends_with('.'))
    }
}

/// Normalize a suffix key, keeping a leading `.`.
pub(crate) fn parse_suffix_key(raw: &str) -> Result<String, crate::HostError> {
    match raw.strip_prefix('.') {
        Some(rest) => Host::parse(rest).map(|h| format!(".{}", h.as_str())),
        None => Host::parse(raw).map(|h| h.as_str().to_owned()),
    }
}

#[derive(Debug, Clone)]
pub enum CompiledList {
    Hosts(HashSet<Host>),
    Cidrs(Vec<IpNet>),
    Strings(HashSet<String>),
}

#[derive(Debug, Clone, Default)]
pub struct Data {
    pub maps: BTreeMap<String, HostMap>,
    pub lists: BTreeMap<String, CompiledList>,
    /// User-Agent tokens for `bot`: the built-ins unless `[x402].bot_list` replaces them.
    pub bots: BotTokens,
    /// Compiled `[stick_tables]`.
    pub tables: BTreeMap<String, crate::stick::StickSpec>,
    /// The `[asn]` database and its cache, when `[asn]` is set and its database opened.
    pub(crate) asn: Option<std::sync::Arc<crate::asn_cache::AsnData>>,
    /// `[asn]` is set (whether or not its database opened), so an `asn` matcher is
    /// not reported a second time for the same problem.
    pub(crate) asn_declared: bool,
}

/// How anvil authenticates to the facilitator. Holds the path only; the secret is read where
/// the runtime is built.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum X402Auth {
    None,
    Cdp { credentials_file: PathBuf },
}

/// `payment_auth = true`. Holds the path only, as [`X402Auth`] does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PaymentAuth {
    /// `None`: a random key of the process.
    pub key_file: Option<PathBuf>,
}

/// The validated `[x402]` section. The default price is already in atomic units.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledX402 {
    /// Default price in the asset's smallest unit.
    pub amount_atomic: u64,
    /// Default price as written.
    pub price: String,
    pub network: String,
    pub asset: String,
    pub asset_decimals: u8,
    pub asset_name: String,
    pub asset_version: String,
    pub pay_to: String,
    pub facilitator: String,
    pub auth: X402Auth,
    /// Set when the IETF `Payment` scheme is offered beside x402.
    pub payment_auth: Option<PaymentAuth>,
    /// Offered to clients as `maxTimeoutSeconds`.
    pub max_timeout_seconds: u32,
    /// The longest authorization window accepted (before the clock skew allowance): at least
    /// `max_timeout_seconds`, never offered.
    pub max_authorization_seconds: u32,
    /// Charged (or possibly charged) authorizations the replay record holds.
    pub replay_capacity: usize,
}

/// The range of `[x402]` `max_timeout_seconds`: at least 10 seconds, so an authorization a
/// client signs for that long still has more than the facilitator's 6 second floor left when
/// it arrives, and at most a day, so none is meant to live longer (nor its replay entry).
pub const X402_SECONDS: std::ops::RangeInclusive<u32> = 10..=86_400;

/// The range of `[x402]` `replay_capacity`. Each entry costs a few hundred bytes (see the
/// replay record in docs/running.md), so the top is about a GiB.
const REPLAY_CAPACITY: std::ops::RangeInclusive<usize> = 1024..=4_194_304;

/// Convert a USD decimal string to atomic units without rounding. At most `decimals` places,
/// above 0 and at most 100.
pub(crate) fn price_to_atomic(price: &str, decimals: u8) -> Result<u64, String> {
    let bad = |why: &str| format!("price {price:?} {why}");
    let (whole, frac) = price.split_once('.').unwrap_or((price, ""));
    let digits = |s: &str| s.bytes().all(|b| b.is_ascii_digit());
    if whole.is_empty()
        || !digits(whole)
        || !digits(frac)
        || (price.contains('.') && frac.is_empty())
    {
        return Err(bad("is not a plain decimal number such as \"0.25\""));
    }
    if frac.len() > usize::from(decimals) {
        return Err(bad(&format!("has more than {decimals} decimal places")));
    }
    let scale = 10u128.pow(u32::from(decimals));
    // Past three significant digits it is above 100; this keeps the arithmetic from overflowing.
    if whole.trim_start_matches('0').len() > 3 {
        return Err(bad("is above 100"));
    }
    let w: u128 = whole.parse().map_err(|_| bad("is not a number"))?;
    let f: u128 = if frac.is_empty() {
        0
    } else {
        frac.parse().map_err(|_| bad("is not a number"))?
    };
    let atomic = w * scale + f * 10u128.pow((usize::from(decimals) - frac.len()) as u32);
    if atomic == 0 {
        return Err(bad("must be above 0"));
    }
    if atomic > 100 * scale {
        return Err(bad("is above 100"));
    }
    u64::try_from(atomic).map_err(|_| bad("does not fit the asset's amount"))
}

/// Parse a CIDR or bare IP. An IPv4-mapped IPv6 network becomes the equivalent
/// IPv4 network, since client IPs are compared in canonical (IPv4) form.
pub(crate) fn parse_cidr(raw: &str) -> Result<IpNet, String> {
    let net = match raw.parse::<IpNet>() {
        Ok(net) => net,
        Err(_) => raw
            .parse::<IpAddr>()
            .map(IpNet::from)
            .map_err(|_| format!("{raw:?} is not a CIDR or IP address"))?,
    };
    let IpNet::V6(v6) = net else {
        return Ok(net);
    };
    let Some(v4) = v6.addr().to_ipv4_mapped() else {
        return Ok(net);
    };
    let prefix = v6.prefix_len().checked_sub(96).ok_or_else(|| {
        format!("{raw:?} is an IPv4-mapped network with a prefix shorter than 96")
    })?;
    Ipv4Net::new(v4, prefix)
        .map(IpNet::V4)
        .map_err(|_| format!("{raw:?} is not a CIDR or IP address"))
}

fn diag(file: &RawFile, line: usize, message: String) -> Diagnostic {
    Diagnostic {
        file: file.path.clone(),
        line: Some(line),
        message,
    }
}

fn missing(name: &str, what: &str) -> Diagnostic {
    Diagnostic {
        file: Default::default(),
        line: None,
        message: format!("{what} {name:?} has no loaded data file"),
    }
}

fn compile_map(file: &RawFile, kind: &MapMatch, errors: &mut Vec<Diagnostic>) -> HostMap {
    let mut map = HostMap::default();
    let mut seen: HashMap<String, usize> = HashMap::new();
    for e in &file.entries {
        let key = match kind {
            MapMatch::Exact => Host::parse(&e.key).map(|h| h.as_str().to_owned()),
            MapMatch::Suffix => parse_suffix_key(&e.key),
        };
        let key = match key {
            Ok(k) => k,
            Err(err) => {
                errors.push(diag(
                    file,
                    e.line,
                    format!("bad map key {:?}: {err}", e.key),
                ));
                continue;
            }
        };
        let Some(value) = e.value.clone() else {
            errors.push(diag(file, e.line, "map entry has no value".to_string()));
            continue;
        };
        if let Some(first) = seen.insert(key.clone(), e.line) {
            errors.push(diag(
                file,
                e.line,
                format!(
                    "duplicate map key {key:?}: line {first} and line {}",
                    e.line
                ),
            ));
            continue;
        }
        match kind {
            MapMatch::Exact => map.exact.insert(key, value),
            MapMatch::Suffix => {
                map.suffix.push((key, value));
                None
            }
        };
    }
    map
}

fn compile_list(file: &RawFile, kind: &ListKind, errors: &mut Vec<Diagnostic>) -> CompiledList {
    match kind {
        ListKind::Host => {
            let mut set = HashSet::new();
            for e in &file.entries {
                match Host::parse(&e.key) {
                    Ok(h) => {
                        set.insert(h);
                    }
                    Err(err) => {
                        errors.push(diag(file, e.line, format!("bad host {:?}: {err}", e.key)));
                    }
                }
            }
            CompiledList::Hosts(set)
        }
        ListKind::Cidr => {
            let mut nets = Vec::new();
            for e in &file.entries {
                match parse_cidr(&e.key) {
                    Ok(n) => nets.push(n),
                    Err(msg) => errors.push(diag(file, e.line, msg)),
                }
            }
            CompiledList::Cidrs(nets)
        }
        ListKind::String => {
            CompiledList::Strings(file.entries.iter().map(|e| e.key.clone()).collect())
        }
    }
}

/// Normalize every map and list the config declares, reporting all bad entries.
/// A declared map or list with no loaded file is reported and replaced by an
/// empty one of the right kind, so later checks do not cascade from it.
fn compile_data_all(cfg: &Config, data: &DataSet) -> (Data, Vec<Diagnostic>) {
    let mut out = Data::default();
    let mut errors = Vec::new();
    for (name, def) in &cfg.maps {
        let map = match data.maps.get(name) {
            Some(file) => compile_map(file, &def.match_kind, &mut errors),
            None => {
                errors.push(missing(name, "map"));
                HostMap::default()
            }
        };
        out.maps.insert(name.clone(), map);
    }
    for (name, def) in &cfg.lists {
        let list = match data.lists.get(name) {
            Some(file) => compile_list(file, &def.kind, &mut errors),
            None => {
                errors.push(missing(name, "list"));
                match def.kind {
                    ListKind::Host => CompiledList::Hosts(HashSet::new()),
                    ListKind::Cidr => CompiledList::Cidrs(Vec::new()),
                    ListKind::String => CompiledList::Strings(HashSet::new()),
                }
            }
        };
        out.lists.insert(name.clone(), list);
    }
    for (name, t) in &cfg.stick_tables {
        let problems = t.problems();
        for m in &problems {
            errors.push(Diagnostic {
                file: Default::default(),
                line: None,
                message: format!("stick_table {name:?}: {m}"),
            });
        }
        if problems.is_empty() {
            match crate::stick::StickSpec::from_config(t) {
                Some(spec) => {
                    out.tables.insert(name.clone(), spec);
                }
                None => errors.push(Diagnostic {
                    file: Default::default(),
                    line: None,
                    message: format!("stick_table {name:?}: key header is not a valid header name"),
                }),
            }
        }
    }
    if let Some(a) = &cfg.asn {
        out.asn_declared = true;
        let diag = |file: PathBuf, message: String| Diagnostic {
            file,
            line: None,
            message,
        };
        for m in a.problems() {
            errors.push(diag(PathBuf::new(), format!("asn: {m}")));
        }
        match &data.asn {
            Some(file) => match crate::asn_cache::AsnLookup::from_bytes(file.bytes.clone()) {
                Ok(lookup) => {
                    let cache = crate::asn_cache::AsnCache::new(
                        a.cache_size(),
                        a.cache_ttl(),
                        std::sync::Arc::new(anvil_stick::SystemClock::new()),
                    );
                    out.asn = Some(std::sync::Arc::new(crate::asn_cache::AsnData {
                        lookup,
                        cache,
                    }));
                }
                Err(m) => errors.push(diag(file.path.clone(), m)),
            },
            None => errors.push(missing(&a.database.display().to_string(), "asn database")),
        }
    }
    if let Some(x) = &cfg.x402 {
        let tokens = |name: &str,
                      path: &Option<PathBuf>,
                      raw: &Option<RawFile>,
                      errors: &mut Vec<Diagnostic>| {
            let path = path.as_ref()?;
            match raw {
                Some(f) => {
                    let tokens = BotTokens::from_keys(f.entries.iter().map(|e| e.key.as_str()));
                    if name == "bot_list" && tokens.is_empty() {
                        // An empty replacement list would silently treat every agent as
                        // a browser.
                        errors.push(Diagnostic {
                            file: Default::default(),
                            line: None,
                            message: format!(
                                "x402 bot_list {:?} has no tokens",
                                path.display().to_string()
                            ),
                        });
                        return None;
                    }
                    Some(tokens)
                }
                None => {
                    errors.push(missing(
                        &path.display().to_string(),
                        &format!("x402 {name}"),
                    ));
                    None
                }
            }
        };
        let replace = tokens("bot_list", &x.bot_list, &data.bot_list, &mut errors);
        let extra = tokens(
            "bot_list_extra",
            &x.bot_list_extra,
            &data.bot_list_extra,
            &mut errors,
        );
        if let Some(r) = replace {
            out.bots = r;
        }
        if let Some(e) = extra {
            out.bots.extend(e);
        }
    }
    (out, errors)
}

/// Normalize every map and list the config declares. Reports all bad entries.
pub fn compile_data(cfg: &Config, data: &DataSet) -> Result<Data, Vec<Diagnostic>> {
    let (out, errors) = compile_data_all(cfg, data);
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

/// Lower-case header names that rules may not touch: they frame the message or
/// are hop-by-hop, and hyper derives them itself.
pub(crate) const PROXY_OWNED_HEADERS: [&str; 9] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

struct Compiler<'a> {
    loaded: &'a LoadedConfig,
    data: &'a Data,
    /// Trusted proxies that validated: list name and header. `None` once reported.
    proxies: BTreeMap<String, Option<(String, HeaderName)>>,
    errors: Vec<Diagnostic>,
    /// The `[x402]` section is present (valid or not).
    x402_declared: bool,
    /// The `[x402]` section, when present and valid.
    x402: Option<CompiledX402>,
    /// The handler names a `handler` action may use, and those it did.
    known_handlers: &'a BTreeSet<String>,
    used_handlers: BTreeSet<String>,
    /// Per upstream name: the first place that sends application requests to it (a site's
    /// `upstream`, a `proxy` action), and the first `forward_auth` action that names it.
    app_upstreams: BTreeMap<String, String>,
    auth_upstreams: BTreeMap<String, String>,
    /// Per auth upstream: the shortest `timeout` of the gates that name it, and the rule
    /// that has it.
    auth_timeouts: BTreeMap<String, (Duration, String)>,
}

impl Compiler<'_> {
    fn check_health(
        &mut self,
        owner: &str,
        h: &anvil_config::schema::HealthCheck,
        tls: Option<&anvil_config::schema::UpstreamTls>,
    ) {
        use anvil_config::schema::HealthKind;
        for (name, n) in [("rise", h.rise), ("fall", h.fall)] {
            if !(1..=100).contains(&n) {
                self.err(owner, format!("health.{name} must be from 1 to 100"));
            }
        }
        if h.interval.0 < std::time::Duration::from_millis(100) {
            self.err(owner, "health.interval must be at least 100ms".to_string());
        }
        if h.timeout.0.is_zero() {
            self.err(owner, "health.timeout must be above zero".to_string());
        }
        if h.timeout.0 >= h.interval.0 {
            self.err(
                owner,
                "health.timeout must be less than health.interval".to_string(),
            );
        }
        let verifies_by_host = tls.is_some_and(|t| t.verify && t.sni == "host");
        match h.kind {
            HealthKind::Http => self.check_http_health(owner, h, verifies_by_host),
            HealthKind::Tcp => {
                // A TCP check sends no request: a setting it would ignore is refused, so
                // nobody believes a path or a status is being checked.
                for (key, set) in [
                    ("path", h.path.is_some()),
                    ("method", h.method.is_some()),
                    ("host", h.host.is_some()),
                    ("headers", h.headers.is_some()),
                    ("expect_status", h.expect_status.is_some()),
                ] {
                    if set {
                        self.err(
                            owner,
                            format!(
                                "health.{key} is not allowed with kind = \"tcp\": a TCP check sends no request"
                            ),
                        );
                    }
                }
                // The handshake would be named by the server address, which a certificate
                // rarely holds: it would fail and take every server down.
                if verifies_by_host {
                    self.err(
                        owner,
                        "health kind = \"tcp\" on a tls upstream that verifies certificates with sni = \"host\" has no name to check the certificate against: set tls.sni to a name on the certificate".to_string(),
                    );
                }
            }
        }
    }

    /// The settings only an HTTP check has.
    fn check_http_health(
        &mut self,
        owner: &str,
        h: &anvil_config::schema::HealthCheck,
        verifies_by_host: bool,
    ) {
        match &h.path {
            None => self.err(
                owner,
                "health.path is required unless kind = \"tcp\"".to_string(),
            ),
            Some(path) if !valid_check_path(path) => self.err(
                owner,
                format!(
                    "health.path {path:?} must be an origin-form path: start with \"/\", no \"//\" start, spaces, control characters or \"#\""
                ),
            ),
            Some(_) => {}
        }
        if let Err(m) = anvil_config::schema::ExpectStatus::parse(h.expect_status()) {
            self.err(owner, format!("health.{m}"));
        }
        // Each message names the header and never its value, which may be a secret.
        for m in h.headers.iter().flat_map(|hs| hs.problems()) {
            self.err(owner, m);
        }
        // The probe names the server by its address unless told otherwise, and a
        // certificate rarely has an IP SAN: it would fail and take every server down.
        if h.host.is_none() && verifies_by_host {
            self.err(
                owner,
                "health.host is required when tls verifies certificates and sni = \"host\": the check has no request Host to name the server by, so set health.host to a name on the certificate".to_string(),
            );
        }
        let method = h.method();
        if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
            self.err(
                owner,
                format!("health.method {method:?} must be upper-case letters, for example \"GET\""),
            );
        }
        if let Some(host) = &h.host
            && !valid_check_host(host)
        {
            self.err(
                owner,
                format!(
                    "health.host {host:?} is not a host name or IP address, with an optional port"
                ),
            );
        }
    }

    /// Validate `[x402]`, reporting every problem. `None` when anything is wrong.
    fn x402_section(&mut self, x: &X402) -> Option<CompiledX402> {
        let before = self.errors.len();
        let ctx = "x402";
        let decimals_ok = x.asset_decimals <= 18;
        if !decimals_ok {
            self.err(ctx, "asset_decimals must be at most 18".to_string());
        }
        let mut amount = 0;
        if decimals_ok {
            match price_to_atomic(&x.price, x.asset_decimals) {
                Ok(a) => amount = a,
                Err(m) => self.err(ctx, m),
            }
        }
        for (name, v) in [("pay_to", &x.pay_to), ("asset", &x.asset)] {
            if !valid_address(v) {
                self.err(
                    ctx,
                    format!("{name} {v:?} must be 0x followed by 40 hex digits"),
                );
            }
        }
        if !valid_caip2(&x.network) {
            self.err(
                ctx,
                format!(
                    "network {:?} is not a CAIP-2 id such as \"eip155:8453\"",
                    x.network
                ),
            );
        }
        match anvil_config::paths::unix_socket(&x.facilitator) {
            None if valid_https_url(&x.facilitator) => {}
            None => self.err(
                ctx,
                format!(
                    "facilitator {:?} must be an https URL with a host and no credentials, query or fragment",
                    x.facilitator
                ),
            ),
            Some(Err(why)) => self.err(
                ctx,
                format!("facilitator {:?}: the socket path after unix: {why}", x.facilitator),
            ),
            Some(Ok(socket)) => {
                if x.auth != CfgAuth::None {
                    let why = "a unix: facilitator takes auth = \"none\" only";
                    self.err(ctx, why.to_string());
                }
                if let Some(why) = socket_problem(socket, &self.loaded.config) {
                    self.err(ctx, format!("facilitator {:?}: {why}", x.facilitator));
                }
            }
        }
        if !X402_SECONDS.contains(&x.max_timeout_seconds) {
            self.err(
                ctx,
                format!(
                    "max_timeout_seconds must be from {} to {} (it is {})",
                    X402_SECONDS.start(),
                    X402_SECONDS.end(),
                    x.max_timeout_seconds
                ),
            );
        }
        // Unset, it is `max_timeout_seconds`, checked above.
        let max_authorization_seconds =
            x.max_authorization_seconds.unwrap_or(x.max_timeout_seconds);
        if x.max_authorization_seconds.is_some()
            && !X402_SECONDS.contains(&max_authorization_seconds)
        {
            self.err(
                ctx,
                format!(
                    "max_authorization_seconds must be from {} to {} (it is {max_authorization_seconds})",
                    X402_SECONDS.start(),
                    X402_SECONDS.end(),
                ),
            );
        } else if max_authorization_seconds < x.max_timeout_seconds {
            self.err(
                ctx,
                format!(
                    "max_authorization_seconds ({max_authorization_seconds}) must be at least max_timeout_seconds ({}): clients sign for what is offered",
                    x.max_timeout_seconds
                ),
            );
        }
        if !REPLAY_CAPACITY.contains(&x.replay_capacity) {
            self.err(
                ctx,
                format!(
                    "replay_capacity must be from {} to {} (it is {})",
                    REPLAY_CAPACITY.start(),
                    REPLAY_CAPACITY.end(),
                    x.replay_capacity
                ),
            );
        }
        let base = self.loaded.config_path.parent().unwrap_or(Path::new(""));
        let auth = match (x.auth, &x.credentials_file) {
            (CfgAuth::None, _) => X402Auth::None,
            (CfgAuth::Cdp, None) => {
                self.err(ctx, "auth = \"cdp\" needs credentials_file".to_string());
                X402Auth::None
            }
            (CfgAuth::Cdp, Some(f)) => {
                let path = base.join(f);
                if let Err(m) = check_credentials(&path) {
                    self.err(ctx, format!("credentials_file {}: {m}", path.display()));
                }
                X402Auth::Cdp {
                    credentials_file: path,
                }
            }
        };
        let payment_auth = x.payment_auth.then(|| {
            if anvil_x402::auth_scheme::chain_id(&x.network).is_none() {
                self.err(
                    ctx,
                    format!(
                        "payment_auth needs an EVM network such as \"eip155:8453\" (it is {:?})",
                        x.network
                    ),
                );
            }
            let key_file = x.challenge_key_file.as_ref().map(|f| base.join(f));
            if let Some(path) = &key_file
                && let Err(m) = check_challenge_keys(path)
            {
                self.err(ctx, format!("challenge_key_file {}: {m}", path.display()));
            }
            PaymentAuth { key_file }
        });
        (self.errors.len() == before).then(|| CompiledX402 {
            amount_atomic: amount,
            price: x.price.clone(),
            network: x.network.clone(),
            asset: x.asset.clone(),
            asset_decimals: x.asset_decimals,
            asset_name: x.asset_name.clone(),
            asset_version: x.asset_version.clone(),
            pay_to: x.pay_to.clone(),
            facilitator: x.facilitator.clone(),
            auth,
            payment_auth,
            max_timeout_seconds: x.max_timeout_seconds,
            max_authorization_seconds,
            replay_capacity: x.replay_capacity,
        })
    }

    /// `[peers]` and `shared` stick tables. Messages carry no key material: only names,
    /// addresses from the config and file paths.
    fn peers(&mut self) {
        let cfg = &self.loaded.config;
        let mut msgs: Vec<String> = Vec::new();
        // What one peer hello carries: more tables, or a name it refuses, would leave
        // tables unshared (or every link down) with nothing to show for it.
        let shared = cfg.stick_tables.values().filter(|t| t.shared()).count();
        if shared > crate::stick::MAX_SHARED_TABLES {
            msgs.push(format!(
                "at most {} stick tables can be shared",
                crate::stick::MAX_SHARED_TABLES
            ));
        }
        for (name, t) in cfg.stick_tables.iter().filter(|(_, t)| t.shared()) {
            if cfg.peers.is_none() {
                msgs.push(format!(
                    "stick table {name:?} is shared but there is no [peers] section"
                ));
            }
            if name.is_empty() {
                msgs.push(format!(
                    "stick table {name:?} is shared and its name is empty"
                ));
            } else if name.len() > crate::stick::MAX_SHARED_TABLE_NAME
                || name.chars().any(char::is_control)
            {
                msgs.push(format!(
                    "stick table {name:?} is shared and its name is longer than {} bytes or \
                     holds a control character",
                    crate::stick::MAX_SHARED_TABLE_NAME
                ));
            }
            let mut shareable = false;
            let mut short = false;
            for i in &t.store {
                match i {
                    StoreItem::ReqRate(w) | StoreItem::ErrRate(w) => {
                        shareable = true;
                        short |= *w < std::time::Duration::from_secs(10);
                    }
                    StoreItem::Gpc(_) => shareable = true,
                    StoreItem::ConnCur => {}
                }
            }
            if !shareable && !t.store.is_empty() {
                msgs.push(format!(
                    "stick table {name:?} stores only conn_cur, which is never shared"
                ));
            }
            if short {
                msgs.push(format!(
                    "stick table {name:?} is shared and has a window under 10 seconds"
                ));
            }
        }
        if let Some(p) = &cfg.peers {
            if p.nodes.len() > 7 {
                msgs.push("[peers] lists at most 7 other nodes".to_string());
            }
            if p.nodes.contains_key(&p.name) {
                msgs.push(format!(
                    "[peers] name {:?} is also listed under nodes",
                    p.name
                ));
            }
            for n in std::iter::once(&p.name).chain(p.nodes.keys()) {
                if !is_dns_label(n) {
                    msgs.push(format!("[peers] node name {n:?} must be a DNS label"));
                }
            }
            match p.bind.parse::<SocketAddr>() {
                Ok(a) => {
                    if cfg
                        .listeners
                        .iter()
                        .flat_map(|l| &l.bind)
                        .any(|b| b.parse::<SocketAddr>().is_ok_and(|l| l == a))
                    {
                        msgs.push(format!("[peers] bind {} is also a listener", p.bind));
                    }
                }
                Err(_) => msgs.push("[peers] bind must be an IP address and port".to_string()),
            }
            for (name, n) in &p.nodes {
                match n.addr.parse::<SocketAddr>() {
                    // `bind` may use port 0 (the system picks one); an
                    // address to dial cannot.
                    Ok(a) if a.port() == 0 => {
                        msgs.push(format!("[peers] nodes.{name}.addr must not use port 0"))
                    }
                    Ok(_) => {}
                    Err(_) => msgs.push(format!(
                        "[peers] nodes.{name}.addr must be an IP address and port"
                    )),
                }
            }
            for (field, path) in [("cert", &p.cert), ("key", &p.key), ("ca", &p.ca)] {
                match std::fs::metadata(path) {
                    Ok(m) if m.is_file() => {}
                    Ok(_) => {
                        msgs.push(format!("[peers] {field} {}: is not a file", path.display()))
                    }
                    Err(e) => msgs.push(format!(
                        "[peers] {field} {}: cannot read file: {}",
                        path.display(),
                        e.kind()
                    )),
                }
            }
        }
        for message in msgs {
            self.errors.push(Diagnostic {
                file: self.loaded.config_path.clone(),
                line: None,
                message,
            });
        }
    }

    /// An upstream a `forward_auth` action names takes no application requests. Idle
    /// application connections stay pooled and count under the upstream's
    /// `max_connections`; a question is always sent on a connection opened for it, so on
    /// a shared upstream it could find every slot held by idle connections and every
    /// gated request would be refused. With two names the operator sets each cap
    /// knowingly; the most connections to the servers is the sum of the two.
    fn auth_upstreams_serve_nothing_else(&mut self) {
        let shared: Vec<(String, String)> = self
            .auth_upstreams
            .iter()
            .filter_map(|(name, gate)| {
                let app = self.app_upstreams.get(name)?;
                Some((
                    format!("upstream {name:?}"),
                    format!(
                        "{gate} uses it for forward_auth and {app} sends application requests \
                         to it: a forward_auth upstream serves nothing else. Declare a second \
                         [upstreams.<name>] with the same servers and name it in one of the \
                         two places"
                    ),
                ))
            })
            .collect();
        for (owner, message) in shared {
            self.err(&owner, message);
        }
    }

    /// The upstreams as they run: as written, except that one a `forward_auth` action
    /// names has `adaptive_limit` off unless it says otherwise, and has its `connect_timeout` below the deadline of every question to it. A dial
    /// the deadline abandons never counts against its server, so with a longer one a server
    /// that drops connects would never be marked down. A set value that is not below is
    /// refused, never changed.
    fn upstream_settings(&mut self) -> BTreeMap<String, anvil_config::schema::Upstream> {
        let mut upstreams = self.loaded.config.upstreams.clone();
        let mut refused = Vec::new();
        for (name, (gate_timeout, gate)) in &self.auth_timeouts {
            let Some(u) = upstreams.get_mut(name) else {
                continue;
            };
            // Every question dials, so this upstream never gives the adaptive limit a
            // latency sample: left on, it could only cut.
            u.adaptive_limit.get_or_insert(false);
            // The upstream's own `timeout` bounds the question too: the shorter wins.
            let (deadline, what) = match u.timeout {
                Some(t) if t.0 < *gate_timeout => {
                    let text = duration_text(t.0);
                    (t.0, format!("the upstream's timeout {text}"))
                }
                _ => {
                    let text = duration_text(*gate_timeout);
                    (
                        *gate_timeout,
                        format!("forward_auth timeout {text} ({gate})"),
                    )
                }
            };
            match u.connect_timeout {
                None => {
                    // Whole milliseconds, as a config writes one, and never 0.
                    let ms = (deadline.as_millis() as u64 * 3 / 4).max(1);
                    let derived = Duration::from_millis(ms).min(MAX_DERIVED_AUTH_CONNECT);
                    u.connect_timeout = Some(anvil_config::Duration(derived));
                }
                Some(c) if c.0 < deadline => {}
                Some(c) => refused.push((
                    format!("upstream {name:?}"),
                    format!(
                        "connect_timeout {} must be below {what}: a server that does not \
                         answer a connect would never be marked down. Lower connect_timeout, \
                         or leave it out for 3/4 of that timeout (at most 3s)",
                        duration_text(c.0)
                    ),
                )),
            }
        }
        for (owner, message) in refused {
            self.err(&owner, message);
        }
        upstreams
    }

    fn err(&mut self, ctx: &str, message: String) {
        self.errors.push(Diagnostic {
            file: self.loaded.config_path.clone(),
            line: None,
            message: format!("{ctx}: {message}"),
        });
    }

    /// A site's `access_log`: its file as written and its `skip` prefixes, each a valid
    /// request path compared decoded, as a rule's `path = { prefix }` is. One with
    /// neither is refused. `skip` needs
    /// `file`, holds at most [`MAX_SKIP`] prefixes, none over [`MAX_SKIP_PREFIX`] bytes as
    /// written and none holding `;`, which no path could match in every view. Whether the
    /// file may be written is the config loader's check
    /// (`anvil_config::paths::access_log_problems`), not this one.
    fn access_log(
        &mut self,
        owner: &str,
        access_log: Option<&SiteAccessLog>,
    ) -> (Option<PathBuf>, Vec<SkipPrefix>) {
        let Some(log) = access_log else {
            return (None, Vec::new());
        };
        let mut skip = Vec::new();
        if log.skip.is_empty() {
            if log.file.is_none() {
                self.err(
                    owner,
                    "access_log: neither file nor skip is set, so the key does nothing: set \
                     file, or remove access_log"
                        .to_string(),
                );
            }
            return (log.file.clone(), skip);
        }
        if log.file.is_none() {
            self.err(
                owner,
                "access_log: skip needs file: without a file the line goes to stdout, which \
                 is not filtered"
                    .to_string(),
            );
        }
        if log.skip.len() > MAX_SKIP {
            let n = log.skip.len();
            self.err(
                owner,
                format!("access_log: skip has {n} entries, at most {MAX_SKIP}"),
            );
            return (log.file.clone(), skip);
        }
        for (i, entry) in log.skip.iter().enumerate() {
            let (n, prefix) = (i + 1, &entry.path_prefix);
            if prefix.len() > MAX_SKIP_PREFIX {
                // Not repeated: it is over a kilobyte long.
                let len = prefix.len();
                self.err(
                    owner,
                    format!(
                        "access_log: skip entry {n}: path_prefix is {len} bytes, at most \
                         {MAX_SKIP_PREFIX}"
                    ),
                );
                continue;
            }
            match NormalizedPath::parse(prefix) {
                // A path under such a prefix holds `;` too, so it has a view without its
                // parameters, which holds no `;` and is never under the prefix.
                Ok(p) if p.decoded().contains(';') => self.err(
                    owner,
                    format!(
                        "access_log: skip entry {n}: path_prefix {prefix:?} holds ';': no \
                         path matches it once parameters are removed"
                    ),
                ),
                Ok(p) => skip.push(SkipPrefix {
                    written: prefix.clone(),
                    decoded: p.decoded().to_owned(),
                }),
                Err(e) => self.err(
                    owner,
                    format!("access_log: skip entry {n}: bad path {prefix:?}: {e}"),
                ),
            }
        }
        (log.file.clone(), skip)
    }

    /// `[tls]` needs a `cert_dir` unless `[acme]` supplies the store, and `[acme]` fields
    /// must be in range.
    fn tls_and_acme(&mut self) {
        let cfg = &self.loaded.config;
        let cert_dir = cfg.tls.as_ref().and_then(|t| t.cert_dir.as_ref());
        let mut msgs: Vec<String> = Vec::new();
        match (&cfg.acme, cert_dir, &cfg.tls) {
            (Some(_), Some(_), _) => {
                msgs.push("store replaces [tls] cert_dir; set only one of them".to_string())
            }
            (None, None, Some(_)) => msgs.push("[tls] needs cert_dir".to_string()),
            _ => {}
        }
        if let Some(a) = &cfg.acme {
            let ctx = "[acme]";
            let range = |name: &str, v: u32, max: u32, msgs: &mut Vec<String>| {
                if !(1..=max).contains(&v) {
                    msgs.push(format!("{name} must be from 1 to {max}, got {v}"));
                }
            };
            range("orders_per_hour", a.orders_per_hour, 1000, &mut msgs);
            range("concurrent_orders", a.concurrent_orders, 64, &mut msgs);
            range(
                "per_domain_per_week",
                a.per_domain_per_week,
                1000,
                &mut msgs,
            );
            for (name, port) in [("http_port", a.http_port), ("tls_port", a.tls_port)] {
                if port == 0 {
                    msgs.push(format!("{name} must not be 0"));
                }
            }
            if !a.email.contains('@') {
                msgs.push("email must be an address".to_string());
            }
            if !matches!(a.ca.as_str(), "letsencrypt" | "letsencrypt-staging")
                && !valid_https_url(&a.ca)
            {
                msgs.push(format!(
                    "ca must be \"letsencrypt\", \"letsencrypt-staging\" or an https URL, got {:?}",
                    a.ca
                ));
            }
            if let Some(s) = &a.staging_ca
                && !valid_https_url(s)
            {
                msgs.push(format!("staging_ca must be an https URL, got {s:?}"));
            }
            if let Some(p) = &a.ca_roots_file
                && let Err(m) = check_ca_file(p)
            {
                msgs.push(format!("ca_roots_file {}: {m}", p.display()));
            }
            acme_dns(a, &mut msgs);
            for m in msgs {
                self.err(ctx, m);
            }
            return;
        }
        for m in msgs {
            self.err("[tls]", m);
        }
    }

    fn limits_and_upstreams(&mut self) {
        let cfg = &self.loaded.config;
        let l = &cfg.global.limits;
        let zero = |name: &str, bad: bool| bad.then(|| format!("{name} must not be 0"));
        let mut msgs: Vec<String> = [
            zero("body_rate_grace", l.body_rate_grace.0.is_zero()),
            zero("max_body", l.max_body == 0),
            zero("max_headers", l.max_headers == 0),
            zero("max_connections", l.max_connections == Some(0)),
            zero(
                "max_connections_per_ip",
                l.max_connections_per_ip == Some(0),
            ),
        ]
        .into_iter()
        .flatten()
        .collect();
        if l.max_header_bytes < 1024 {
            msgs.push("max_header_bytes must be at least 1024".to_string());
        }
        if l.max_header_bytes > 1_048_576 {
            msgs.push("max_header_bytes must be at most 1048576".to_string());
        }
        if l.max_headers > 1000 {
            msgs.push("max_headers must be at most 1000".to_string());
        }
        if l.max_tarpit > 100_000 {
            msgs.push("max_tarpit must be at most 100000".to_string());
        }
        if !(1000..=600_000).contains(&l.drain_cap.0.as_millis()) {
            msgs.push("drain_cap must be from 1s to 10m".to_string());
        }
        if !(1000..=600_000).contains(&l.upgrade_timeout.0.as_millis()) {
            msgs.push("upgrade_timeout must be from 1s to 10m".to_string());
        }
        if l.h2_handler_room > (u32::MAX >> 3) as usize {
            msgs.push(format!("h2_handler_room must be at most {}", u32::MAX >> 3));
        }
        if l.h2_handler_room_per_client < 1_048_576 {
            msgs.push("h2_handler_room_per_client must be at least 1048576".to_string());
        }
        if l.h2_handler_room_per_client > l.h2_handler_room {
            msgs.push("h2_handler_room_per_client must not exceed h2_handler_room".to_string());
        }
        if !(65_535..=16_777_216).contains(&l.h2_connection_window) {
            msgs.push("h2_connection_window must be from 65535 to 16777216".to_string());
        }
        if l.max_connections.is_some_and(|n| n > 1_000_000) {
            msgs.push("max_connections must be at most 1000000".to_string());
        }
        if l.max_connections_per_ip
            .zip(l.max_connections)
            .is_some_and(|(per_ip, max)| per_ip > max)
        {
            msgs.push("max_connections_per_ip must not exceed max_connections".to_string());
        }
        for m in msgs {
            self.err("global.limits", m);
        }
        for (name, u) in &cfg.upstreams {
            let owner = format!("upstream {name:?}");
            if let Some(t) = u.timeout
                && t.0.as_secs_f64() > 3600.0
            {
                self.err(&owner, "timeout is over 3600s".to_string());
            }
            if let Some(n) = u.max_connections
                && !(1..=100_000).contains(&n)
            {
                self.err(
                    &owner,
                    "max_connections must be from 1 to 100000".to_string(),
                );
            }
            if let Some(n) = u.max_requests_per_client
                && !(1..=u
                    .max_connections
                    .unwrap_or(DEFAULT_UPSTREAM_MAX_CONNECTIONS))
                    .contains(&n)
            {
                self.err(
                    &owner,
                    "max_requests_per_client must be from 1 to max_connections".to_string(),
                );
            }
            if let Some(h) = &u.health {
                self.check_health(&owner, h, u.tls.as_ref());
            }
            if let Some(t) = &u.tls {
                if !t.verify && t.ca_file.is_some() {
                    self.err(
                        &owner,
                        "tls.ca_file has no effect with verify = false".to_string(),
                    );
                }
                if t.sni != "host" && rustls_pki_types::DnsName::try_from(t.sni.as_str()).is_err() {
                    self.err(
                        &owner,
                        format!("tls.sni {:?} is not \"host\" or a valid DNS name", t.sni),
                    );
                }
                if let Some(path) = &t.ca_file
                    && let Err(m) = check_ca_file(path)
                {
                    self.err(&owner, format!("tls.ca_file {}: {m}", path.display()));
                }
            }
            if u.servers.len() > 1000 {
                self.err(&owner, "an upstream has at most 1000 servers".to_string());
            }
            if !u.servers.is_empty() && u.servers.iter().all(|s| s.backup) {
                self.err(
                    &owner,
                    "an upstream needs at least one server that is not a backup".to_string(),
                );
            }
            if u.all_backups() && !u.servers.iter().any(|s| s.backup) {
                self.err(
                    &owner,
                    "all_backups is set but no server is a backup".to_string(),
                );
            }
            for s in u.servers.iter().map(|s| s.addr.as_str()) {
                if !valid_server(s) {
                    self.err(
                        &owner,
                        format!("server {s:?} is not host:port with a non-zero port"),
                    );
                }
            }
        }
        for (name, m) in anvil_config::schema::dns_problems(&cfg.upstreams) {
            self.err(&format!("upstream {name:?}"), m);
        }
    }

    fn header_name(&mut self, ctx: &str, name: &str) -> Option<HeaderName> {
        match HeaderName::from_bytes(name.as_bytes()) {
            Ok(n) => Some(n),
            Err(_) => {
                self.err(ctx, format!("bad header name {name:?}"));
                None
            }
        }
    }

    /// A header name a rule may set, delete or rewrite. Names that carry
    /// message framing or hop-by-hop semantics belong to the proxy.
    fn rewritable_name(&mut self, ctx: &str, name: &str) -> Option<HeaderName> {
        let n = self.header_name(ctx, name)?;
        if PROXY_OWNED_HEADERS.contains(&n.as_str()) {
            self.err(
                ctx,
                format!(
                    "header {name:?} is managed by the proxy and cannot be set, deleted or replaced"
                ),
            );
            return None;
        }
        Some(n)
    }

    fn template(&mut self, ctx: &str, src: &str) -> Option<Template> {
        match Template::parse(src) {
            Ok(t) => Some(t),
            Err(e) => {
                self.err(ctx, format!("bad template {src:?}: {e}"));
                None
            }
        }
    }

    /// A template whose result is sent as a header value. Placeholders expand
    /// to header-safe text, so only the literal parts need checking.
    fn header_value(&mut self, ctx: &str, src: &str) -> Option<Template> {
        let t = self.template(ctx, src)?;
        if t.literals().any(|l| HeaderValue::from_str(l).is_err()) {
            self.err(
                ctx,
                format!("header value {src:?} contains a character not allowed in a header value"),
            );
            return None;
        }
        Some(t)
    }

    /// `allowed` lists the permitted codes, `what` names them in the message.
    fn status(
        &mut self,
        ctx: &str,
        code: u16,
        allowed: impl Fn(u16) -> bool,
        what: &str,
    ) -> Option<StatusCode> {
        match StatusCode::from_u16(code) {
            Ok(s) if allowed(code) => Some(s),
            _ => {
                self.err(ctx, format!("invalid status code {code}, expected {what}"));
                None
            }
        }
    }

    fn trusted_proxy(&mut self, name: &str, tp: &TrustedProxy) -> Option<(String, HeaderName)> {
        let ctx = format!("trusted_proxy {name:?}");
        let header = self.header_name(&ctx, &tp.header);
        let list_ok = match self.data.lists.get(&tp.list) {
            Some(CompiledList::Cidrs(_)) => true,
            Some(_) => {
                self.err(&ctx, format!("list {:?} is not a cidr list", tp.list));
                false
            }
            None => {
                self.err(&ctx, format!("unknown list {:?}", tp.list));
                false
            }
        };
        header.filter(|_| list_ok).map(|h| (tp.list.clone(), h))
    }

    fn action(&mut self, ctx: &str, a: &Action, listener_level: bool) -> Option<CompiledAction> {
        Some(match a {
            Action::SetHeader { name, value } => {
                let n = self.rewritable_name(ctx, name);
                let v = self.header_value(ctx, value);
                CompiledAction::SetHeader(n?, v?)
            }
            Action::DelHeader(name) => CompiledAction::DelHeader(self.rewritable_name(ctx, name)?),
            Action::SetVar { name, value } => {
                CompiledAction::SetVar(name.clone(), self.template(ctx, value)?)
            }
            Action::SetRealIp(name) => {
                // A declared but invalid trusted proxy was reported where it is declared.
                let Some(tp) = self.proxies.get(name) else {
                    self.err(ctx, format!("unknown trusted proxy {name:?}"));
                    return None;
                };
                let (list, header) = tp.clone()?;
                CompiledAction::SetRealIp { list, header }
            }
            Action::Site(_) if !listener_level => {
                self.err(ctx, "site is only allowed in listener rules".to_string());
                return None;
            }
            Action::Site(SiteTarget::Named(site)) => {
                if !self.loaded.config.sites.contains_key(site) {
                    self.err(ctx, format!("unknown site {site:?}"));
                    return None;
                }
                CompiledAction::Site(site.clone())
            }
            Action::Site(SiteTarget::FromMap { from_map }) => {
                if !self.data.maps.contains_key(from_map) {
                    self.err(ctx, format!("unknown map {from_map:?}"));
                    return None;
                }
                CompiledAction::SiteFromMap(from_map.clone())
            }
            Action::Proxy(_) if listener_level => {
                self.err(ctx, "proxy is only allowed in site rules".to_string());
                return None;
            }
            Action::Proxy(upstream) => {
                if !self.loaded.config.upstreams.contains_key(upstream) {
                    self.err(ctx, format!("unknown upstream {upstream:?}"));
                    return None;
                }
                self.app_upstreams
                    .entry(upstream.clone())
                    .or_insert_with(|| ctx.to_string());
                CompiledAction::Proxy(upstream.clone())
            }
            Action::Redirect { status, location } => {
                let s = self.status(
                    ctx,
                    *status,
                    |c| matches!(c, 301 | 302 | 303 | 307 | 308),
                    "301, 302, 303, 307 or 308",
                );
                let l = self.header_value(ctx, location);
                let l = l.filter(|t| {
                    let ok = !t.query_before_question_mark();
                    if !ok {
                        self.err(ctx, query_before_question_mark("location", location));
                    }
                    ok
                });
                CompiledAction::Redirect(s?, l?)
            }
            Action::Respond {
                status,
                content_type,
                body,
            } => {
                let s = self.status(ctx, *status, |c| (200..=599).contains(&c), "200 to 599");
                let ct_ok = match content_type {
                    Some(ct) if HeaderValue::from_str(ct).is_err() => {
                        self.err(
                            ctx,
                            format!(
                                "content_type {ct:?} contains a character not allowed in a header value"
                            ),
                        );
                        false
                    }
                    _ => true,
                };
                if !ct_ok {
                    return None;
                }
                CompiledAction::Respond(s?, content_type.clone(), body.clone())
            }
            Action::X402(a) => {
                if !self.x402_declared {
                    self.err(ctx, "x402 action needs an [x402] section".to_string());
                    return None;
                }
                // An invalid section was reported where it is declared.
                let x = self.x402.as_ref()?;
                match &a.price {
                    None => CompiledAction::X402(Payment {
                        amount_atomic: x.amount_atomic,
                        price: x.price.clone(),
                        auth_scheme: x.payment_auth.is_some(),
                    }),
                    Some(p) => match price_to_atomic(p, x.asset_decimals) {
                        Ok(amount_atomic) => CompiledAction::X402(Payment {
                            amount_atomic,
                            price: p.clone(),
                            auth_scheme: x.payment_auth.is_some(),
                        }),
                        Err(m) => {
                            self.err(ctx, m);
                            return None;
                        }
                    },
                }
            }
            Action::Track(table) => {
                if !self.data.tables.contains_key(table) {
                    self.err(ctx, format!("track: unknown stick table {table:?}"));
                    return None;
                }
                CompiledAction::Track(table.clone())
            }
            Action::IncGpc { table, index } => {
                let Some(spec) = self.data.tables.get(table) else {
                    self.err(ctx, format!("inc_gpc: unknown stick table {table:?}"));
                    return None;
                };
                if !spec.stores(crate::stick::RateCounter::Gpc(*index)) {
                    self.err(
                        ctx,
                        format!("inc_gpc: table {table:?} has no general-purpose counter {index}"),
                    );
                    return None;
                }
                CompiledAction::IncGpc {
                    table: table.clone(),
                    index: *index,
                }
            }
            Action::Tarpit(t) => {
                let status = self.status(
                    ctx,
                    t.status.unwrap_or(429),
                    |c| (400..=599).contains(&c),
                    "400 to 599",
                )?;
                let delay = t.delay.map_or(std::time::Duration::from_secs(10), |d| d.0);
                if !(1..=60).contains(&delay.as_secs())
                    || (delay.as_secs() == 60 && delay.subsec_nanos() > 0)
                {
                    self.err(ctx, "tarpit delay must be from 1s to 60s".to_string());
                    return None;
                }
                CompiledAction::Tarpit { status, delay }
            }
            Action::Deny(status) => CompiledAction::Deny(self.status(
                ctx,
                *status,
                |c| (200..=599).contains(&c),
                "200 to 599",
            )?),
            Action::Handler(name) => {
                if !self.known_handlers.contains(name) {
                    self.err(
                        ctx,
                        format!("unknown handler {name:?}: it is not built in or not configured"),
                    );
                    return None;
                }
                self.used_handlers.insert(name.clone());
                CompiledAction::Handler(name.clone())
            }
            Action::ForwardAuth(a) => {
                if self.loaded.config.upstreams.contains_key(&a.upstream) {
                    self.auth_upstreams
                        .entry(a.upstream.clone())
                        .or_insert_with(|| ctx.to_string());
                }
                match crate::forward_auth::compile(a, &self.loaded.config.upstreams) {
                    Ok(fa) => {
                        let shortest = self
                            .auth_timeouts
                            .entry(fa.upstream.clone())
                            .or_insert_with(|| (fa.timeout, ctx.to_string()));
                        if fa.timeout < shortest.0 {
                            *shortest = (fa.timeout, ctx.to_string());
                        }
                        CompiledAction::ForwardAuth(std::sync::Arc::new(fa))
                    }
                    Err(messages) => {
                        // A refusal with no message would drop the rule, and its gate,
                        // without failing the load.
                        if messages.is_empty() {
                            self.err(ctx, "forward_auth is not valid".to_string());
                        }
                        for m in messages {
                            self.err(ctx, m);
                        }
                        return None;
                    }
                }
            }
        })
    }

    fn rules(&mut self, owner: &str, rules: &[Rule], listener_level: bool) -> Vec<CompiledRule> {
        let mut out = Vec::new();
        // Matchers of earlier rules that cannot fall through, with their rule number.
        let mut terminal: Vec<(usize, Matcher)> = Vec::new();
        for (i, rule) in rules.iter().enumerate() {
            let ctx = format!("{owner} rule {}", i + 1);
            let matcher = match Matcher::compile(&rule.matcher, self.data, &ctx) {
                Ok(m) => Some(m),
                Err(es) => {
                    let file = &self.loaded.config_path;
                    self.errors.extend(es.into_iter().map(|mut d| {
                        if d.file.as_os_str().is_empty() {
                            d.file = file.clone();
                        }
                        d
                    }));
                    None
                }
            };
            if rule.then.is_empty() {
                self.err(&ctx, "rule has no actions (then is empty)".to_string());
            }
            if let Some(n) = rule.then.iter().position(is_terminal)
                && n + 1 < rule.then.len()
            {
                self.err(
                    &ctx,
                    format!(
                        "action {} follows terminal action {} and never runs",
                        n + 2,
                        n + 1
                    ),
                );
            }
            // A map miss skips the whole rule, so a gate in it would be skipped too and
            // the request would go on without it.
            if rule
                .then
                .iter()
                .any(|a| matches!(a, Action::ForwardAuth(_)))
                && rule
                    .then
                    .iter()
                    .any(|a| matches!(a, Action::Site(SiteTarget::FromMap { .. })))
            {
                self.err(
                    &ctx,
                    "forward_auth and site = { from_map } cannot be in one rule: a host the \
                     map does not list skips the whole rule, the gate included; put \
                     forward_auth in a rule of its own, before this one"
                        .to_string(),
                );
            }
            if let Some(m) = &matcher
                && let Some((j, _)) = terminal.iter().find(|(_, t)| t.is_match_all() || t == m)
            {
                self.err(
                    &ctx,
                    format!("unreachable: rule {j} always handles every request this rule matches"),
                );
            }
            // Later rules see the state these actions leave, so an earlier
            // rule that read a var or the client IP no longer shadows them.
            if rule.then.iter().any(|a| {
                matches!(
                    a,
                    Action::SetVar { .. }
                        | Action::SetRealIp(_)
                        | Action::Track(_)
                        | Action::IncGpc { .. }
                )
            }) {
                terminal.retain(|(_, t)| !t.reads_state());
            }
            if let Some(m) = &matcher {
                let falls_through = rule
                    .then
                    .iter()
                    .any(|a| matches!(a, Action::Site(SiteTarget::FromMap { .. })));
                if !falls_through && rule.then.iter().any(is_terminal) {
                    terminal.push((i + 1, m.clone()));
                }
            }
            let actions: Vec<_> = rule
                .then
                .iter()
                .filter_map(|a| self.action(&ctx, a, listener_level))
                .collect();
            if let Some(matcher) = matcher
                && actions.len() == rule.then.len()
            {
                out.push(CompiledRule { matcher, actions });
            }
        }
        out
    }

    /// Every map value must name a site; reported at the map file line.
    fn map_values_name_sites(&mut self) {
        let loaded = self.loaded;
        for name in loaded.config.maps.keys() {
            let Some(file) = loaded.data.maps.get(name) else {
                continue;
            };
            for e in &file.entries {
                if let Some(v) = &e.value
                    && !loaded.config.sites.contains_key(v)
                {
                    self.errors.push(diag(
                        file,
                        e.line,
                        format!("map {name:?} value {v:?} is not a site"),
                    ));
                }
            }
        }
    }

    fn response(
        &mut self,
        owner: &str,
        actions: &[anvil_config::schema::ResponseAction],
    ) -> Vec<ResponseOp> {
        use anvil_config::schema::ResponseAction as R;
        let mut out = Vec::new();
        for (i, a) in actions.iter().enumerate() {
            let ctx = format!("{owner} response {}", i + 1);
            match a {
                R::SetHeader {
                    name,
                    value,
                    always,
                } => {
                    let n = self.rewritable_name(&ctx, name);
                    let v = self.header_value(&ctx, value);
                    if let (Some(n), Some(v)) = (&n, &v) {
                        let key = format!("set_header {name:?} value");
                        if (n == LOCATION || n == CONTENT_LOCATION)
                            && v.query_before_question_mark()
                        {
                            self.err(&ctx, query_before_question_mark(&key, value));
                            continue;
                        }
                        if n.as_str() == "refresh" && v.has_placeholders() {
                            self.err(
                                &ctx,
                                format!(
                                    "{key} {value:?} has a placeholder; a Refresh URL built from the request could send the client to another host, so write the value without placeholders"
                                ),
                            );
                            continue;
                        }
                    }
                    if let (Some(name), Some(value)) = (n, v) {
                        out.push(ResponseOp::Set {
                            name,
                            value,
                            always: *always,
                        });
                    }
                }
                R::DelHeader(name) => {
                    out.extend(self.rewritable_name(&ctx, name).map(ResponseOp::Del));
                }
                R::ReplaceHeader {
                    name,
                    regex,
                    replace,
                } => {
                    let n = self.rewritable_name(&ctx, name);
                    let rx = match build_regex(regex) {
                        Ok(r) => {
                            let errs = replacement_errors(&r, replace);
                            let ok = errs.is_empty();
                            for e in errs {
                                self.err(&ctx, e);
                            }
                            ok.then_some(r)
                        }
                        Err(e) => {
                            self.err(&ctx, e);
                            None
                        }
                    };
                    if let (Some(name), Some(regex)) = (n, rx) {
                        out.push(ResponseOp::Replace {
                            name,
                            regex,
                            replace: replace.clone(),
                        });
                    }
                }
            }
        }
        out
    }
}

/// The error for a URL template with `{query}` ahead of any literal `?`. `key` names what
/// holds the template.
fn query_before_question_mark(key: &str, src: &str) -> String {
    format!(
        "{key} {src:?} uses {{query}} before a literal '?', so the client's query could set the scheme or host; put it after a '?' (for example \"/new?{{query}}\" or \"{{path}}?{{query}}\"), or {{uri}}, which already carries the query"
    )
}

/// Whether `regex` and `replace` make a response `replace_header` a config may hold:
/// the checks `anvil validate` applies to them, the header name aside.
pub fn check_replace_header(regex: &str, replace: &str) -> Result<(), String> {
    let r = build_regex(regex)?;
    match replacement_errors(&r, replace).into_iter().next() {
        Some(e) => Err(e),
        None => Ok(()),
    }
}

/// Check a `replace_header` replacement against the regex crate's syntax:
/// `$$` is a literal `$`, `${name}` and `$name` (greedy over `[0-9A-Za-z_]`)
/// refer to a group by number or name. `\N` is not a backreference there.
fn replacement_errors(regex: &Regex, replace: &str) -> Vec<String> {
    let b = replace.as_bytes();
    let mut errors = Vec::new();
    let mut check = |name: &str| {
        let exists = match name.parse::<usize>() {
            Ok(n) => n < regex.captures_len(),
            Err(_) => regex.capture_names().flatten().any(|c| c == name),
        };
        if !exists {
            errors.push(format!(
                "the replacement refers to capture group {name:?}, which the regex does not have"
            ));
        }
    };
    let mut backrefs = Vec::new();
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'\\' if b.get(i + 1).is_some_and(u8::is_ascii_digit) => {
                let end = (i + 1..b.len())
                    .find(|&j| !b[j].is_ascii_digit())
                    .unwrap_or(b.len());
                backrefs.push(replace[i + 1..end].to_owned());
                i = end;
            }
            b'$' if b.get(i + 1) == Some(&b'$') => i += 2,
            b'$' if b.get(i + 1) == Some(&b'{') => {
                match replace[i + 2..].find('}') {
                    Some(len) => {
                        check(&replace[i + 2..i + 2 + len]);
                        i += len + 3;
                    }
                    // No closing brace: the regex crate treats `$` as literal.
                    None => i += 1,
                }
            }
            b'$' => {
                let end = (i + 1..b.len())
                    .find(|&j| !(b[j].is_ascii_alphanumeric() || b[j] == b'_'))
                    .unwrap_or(b.len());
                if end > i + 1 {
                    check(&replace[i + 1..end]);
                }
                i = end.max(i + 1);
            }
            _ => i += 1,
        }
    }
    for n in backrefs {
        errors.push(format!(
            "the replacement uses a backslash backreference; use \"${{{n}}}\" instead of \"\\{n}\""
        ));
    }
    errors
}

/// An action after which no later action in the same rule runs.
fn is_terminal(a: &Action) -> bool {
    matches!(
        a,
        Action::Site(_)
            | Action::Proxy(_)
            | Action::Redirect { .. }
            | Action::Respond { .. }
            | Action::Deny(_)
            | Action::Tarpit(_)
            | Action::Handler(_)
    )
}

fn list_len(l: &CompiledList) -> usize {
    match l {
        CompiledList::Hosts(s) => s.len(),
        CompiledList::Cidrs(v) => v.len(),
        CompiledList::Strings(s) => s.len(),
    }
}

/// `host:port` with a non-zero port; host is a DNS name, IPv4 or `[IPv6]`.
fn valid_server(s: &str) -> bool {
    let Some((host, port)) = s.rsplit_once(':') else {
        return false;
    };
    if !port.parse::<u16>().is_ok_and(|p| p != 0) {
        return false;
    }
    if let Some(inner) = host.strip_prefix('[').and_then(|h| h.strip_suffix(']')) {
        return inner.parse::<std::net::Ipv6Addr>().is_ok();
    }
    !host.is_empty()
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'-' || b == b'_')
}

impl Policy {
    /// Compile a loaded config with no handler registered: a `handler` action is an
    /// error. Reports every problem it finds, not just the first.
    pub fn compile(loaded: &LoadedConfig) -> Result<Policy, Vec<Diagnostic>> {
        Policy::compile_with_handlers(loaded, &BTreeSet::new())
    }

    /// `compile`, where a `handler` action may name one of `handlers`: the names the
    /// runtime will register for this config.
    pub fn compile_with_handlers(
        loaded: &LoadedConfig,
        handlers: &BTreeSet<String>,
    ) -> Result<Policy, Vec<Diagnostic>> {
        let cfg = &loaded.config;
        let (data, mut data_errors) = compile_data_all(cfg, &loaded.data);
        for d in &mut data_errors {
            if d.file.as_os_str().is_empty() {
                d.file = loaded.config_path.clone();
            }
        }
        let mut c = Compiler {
            loaded,
            data: &data,
            proxies: BTreeMap::new(),
            errors: data_errors,
            x402_declared: cfg.x402.is_some(),
            x402: None,
            known_handlers: handlers,
            used_handlers: BTreeSet::new(),
            app_upstreams: BTreeMap::new(),
            auth_upstreams: BTreeMap::new(),
            auth_timeouts: BTreeMap::new(),
        };
        if let Some(x) = &cfg.x402 {
            c.x402 = c.x402_section(x);
        }
        for (name, tp) in &cfg.trusted_proxies {
            let v = c.trusted_proxy(name, tp);
            c.proxies.insert(name.clone(), v);
        }
        c.map_values_name_sites();
        c.limits_and_upstreams();
        for m in crate::admin::problems(&cfg.global) {
            c.err("global", m);
        }
        c.tls_and_acme();
        c.peers();
        let mut sites = BTreeMap::new();
        for (name, site) in &cfg.sites {
            let owner = format!("site {name:?}");
            if let Some(u) = &site.upstream
                && !cfg.upstreams.contains_key(u)
            {
                c.err(&owner, format!("unknown upstream {u:?}"));
            } else if let Some(u) = &site.upstream {
                c.app_upstreams
                    .entry(u.clone())
                    .or_insert_with(|| owner.clone());
            }
            let (log_file, skip) = c.access_log(&owner, site.access_log.as_ref());
            sites.insert(
                name.clone(),
                CompiledSite {
                    upstream: site.upstream.clone(),
                    rules: c.rules(&owner, &site.rules, false),
                    response: c.response(&owner, &site.response),
                    log_file,
                    skip,
                },
            );
        }
        let mut listeners = BTreeMap::new();
        for l in &cfg.listeners {
            let owner = format!("listener {:?}", l.name);
            for b in &l.bind {
                if b.parse::<SocketAddr>().is_err() {
                    c.err(&owner, format!("bind {b:?} is not a valid socket address"));
                }
            }
            match l.tls.as_deref() {
                None => {}
                Some("auto") if cfg.tls.is_none() && cfg.acme.is_none() => {
                    c.err(&owner, "tls = \"auto\" needs a [tls] section".to_string());
                }
                Some("auto") => {}
                Some(other) => {
                    c.err(&owner, format!("tls must be \"auto\", got {other:?}"));
                }
            }
            if let Some(d) = &l.default_site
                && !cfg.sites.contains_key(d)
            {
                c.err(&owner, format!("unknown default_site {d:?}"));
            }
            // The duration type already refuses zero and over 24h.
            let upgrade_idle = l.upgrade_idle_timeout.map_or(DEFAULT_UPGRADE_IDLE, |d| d.0);
            if upgrade_idle < Duration::from_secs(1) {
                c.err(
                    &owner,
                    "upgrade_idle_timeout must be from 1s to 24h".to_string(),
                );
            }
            let compiled = CompiledListener {
                upgrade_idle,
                tls_auto: l.tls.as_deref() == Some("auto"),
                ports: l
                    .bind
                    .iter()
                    .filter_map(|b| b.parse::<SocketAddr>().ok())
                    .map(|a| a.port())
                    .collect(),
                default_site: l.default_site.clone(),
                rules: c.rules(&owner, &l.rules, true),
                response: c.response(&owner, &l.response),
            };
            if listeners.insert(l.name.clone(), compiled).is_some() {
                c.err(&owner, "listener name is used more than once".to_string());
            }
        }
        c.auth_upstreams_serve_nothing_else();
        let upstreams = c.upstream_settings();
        if !c.errors.is_empty() {
            return Err(c.errors);
        }
        let x402 = c.x402;
        let used_handlers = c.used_handlers;
        let summary = Summary {
            listeners: cfg.listeners.len(),
            sites: cfg.sites.len(),
            upstreams: cfg.upstreams.len(),
            maps: data.maps.len(),
            map_entries: data.maps.values().map(|m| m.len()).sum(),
            lists: data.lists.len(),
            list_entries: data.lists.values().map(list_len).sum(),
        };
        // A file's path as it was read; the config's own spelling when nothing recorded it.
        let file = |read: Option<&RawFile>, written: &PathBuf| {
            read.map_or_else(|| written.clone(), |f| f.path.clone())
        };
        let maps = data
            .maps
            .iter()
            .filter_map(|(name, m)| {
                Some(DataFile {
                    name: name.clone(),
                    file: file(loaded.data.maps.get(name), &cfg.maps.get(name)?.file),
                    entries: m.len(),
                })
            })
            .collect();
        let lists = data
            .lists
            .iter()
            .filter_map(|(name, l)| {
                Some(DataFile {
                    name: name.clone(),
                    file: file(loaded.data.lists.get(name), &cfg.lists.get(name)?.file),
                    entries: list_len(l),
                })
            })
            .collect();
        let trusted_lists: Vec<String> = c
            .proxies
            .values()
            .flatten()
            .map(|(list, _)| list.clone())
            .collect();
        Ok(Policy {
            maps,
            lists,
            digest: crate::admin::digest(loaded),
            listeners,
            sites,
            data,
            summary,
            limits: cfg.global.limits.clone(),
            max_connections_per_peer: cfg.global.limits.max_connections_per_ip.unwrap_or_else(
                || match cfg.global.limits.max_connections {
                    Some(n) => DEFAULT_MAX_CONNECTIONS_PER_IP.min(n),
                    None => DEFAULT_MAX_CONNECTIONS_PER_IP,
                },
            ),
            trusted_lists,
            upstreams,
            x402,
            acme: cfg.acme.clone(),
            handlers: used_handlers,
        })
    }
}

/// The longest `connect_timeout` derived for an auth upstream that sets none: the default
/// of every other upstream.
const MAX_DERIVED_AUTH_CONNECT: Duration = Duration::from_secs(3);

/// A duration as a config writes it: whole seconds as `2s`, anything else in milliseconds.
pub fn duration_text(d: Duration) -> String {
    if d.subsec_nanos() == 0 {
        format!("{}s", d.as_secs())
    } else {
        format!("{}ms", d.as_millis())
    }
}

/// An origin-form path for a health check: `/...`, not `//...`, no whitespace, control
/// characters or fragment.
fn valid_check_path(p: &str) -> bool {
    p.starts_with('/')
        && !p.starts_with("//")
        && p.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
}

/// `host`, `host:port`, `1.2.3.4[:port]` or `[v6][:port]` for the check's Host header.
fn valid_check_host(h: &str) -> bool {
    let name = match h.rsplit_once(':') {
        Some((n, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => n,
        _ => h,
    };
    let name = name
        .strip_prefix('[')
        .and_then(|n| n.strip_suffix(']'))
        .unwrap_or(name);
    name.parse::<std::net::IpAddr>().is_ok() || rustls_pki_types::DnsName::try_from(name).is_ok()
}

/// `0x` followed by 40 hex digits.
fn valid_address(a: &str) -> bool {
    a.strip_prefix("0x")
        .is_some_and(|h| h.len() == 40 && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// CAIP-2: `namespace:reference`, namespace 3 to 8 of `[-a-z0-9]`, reference 1 to 32 of `[-_a-zA-Z0-9]`.
fn valid_caip2(n: &str) -> bool {
    let Some((ns, r)) = n.split_once(':') else {
        return false;
    };
    (3..=8).contains(&ns.len())
        && ns
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && (1..=32).contains(&r.len())
        && r.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
}

/// An https URL with a host, no user info.
/// Why `u` is not an acceptable provider endpoint, if it is not: https, or http only for a
/// loopback host (and, when `metadata`, the link-local instance metadata address).
fn endpoint_problem(u: &str, metadata: bool) -> Option<String> {
    let uri = u.parse::<http::Uri>().ok().filter(|uri| {
        !u.contains(['?', '#'])
            && uri
                .authority()
                .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@'))
    });
    let Some(uri) = uri else {
        return Some(format!("{u:?} is not a URL"));
    };
    match uri.scheme_str() {
        Some("https") => None,
        Some("http") => {
            let host = uri.host().unwrap_or("").trim_matches(['[', ']']);
            let loopback = host.eq_ignore_ascii_case("localhost")
                || host.parse::<std::net::IpAddr>().is_ok_and(|ip| {
                    ip.is_loopback()
                        || (metadata && ip == std::net::Ipv4Addr::new(169, 254, 169, 254))
                });
            (!loopback).then(|| format!("{u:?} is http: only a loopback host may use http"))
        }
        _ => Some(format!("{u:?} must be an https URL")),
    }
}

/// The `[acme]` DNS-01 fields: addresses, resolvers and the provider sections.
fn acme_dns(a: &anvil_config::schema::Acme, msgs: &mut Vec<String>) {
    use anvil_config::schema::ProviderKind;
    for s in &a.expect_addresses {
        if s.parse::<std::net::IpAddr>().is_err() {
            msgs.push(format!("expect_addresses: {s:?} is not an IP address"));
        }
    }
    for s in &a.dns_resolvers {
        if s.parse::<std::net::SocketAddr>().is_err() {
            msgs.push(format!(
                "dns_resolvers: {s:?} is not ip:port (write IPv6 as [::1]:53)"
            ));
        }
    }
    if a.nameserver_port == 0 {
        msgs.push("nameserver_port must not be 0".to_string());
    }
    let mut seen: Vec<(ProviderKind, &str)> = Vec::new();
    for (label, d) in &a.dns {
        let ctx = format!("dns.{label}");
        if let Some((_, first)) = seen.iter().find(|(k, _)| *k == d.provider) {
            msgs.push(format!(
                "{ctx}: provider {:?} is already configured in dns.{first}",
                format!("{:?}", d.provider).to_lowercase()
            ));
        } else {
            seen.push((d.provider, label));
        }
        let oci = d.provider == ProviderKind::Oci;
        match (&d.credentials_file, oci) {
            (None, false) => msgs.push(format!("{ctx}: credentials_file is required")),
            (Some(_), true) => msgs.push(format!(
                "{ctx}: credentials_file is not used by oci (it uses the instance principal)"
            )),
            _ => {}
        }
        if !oci {
            for (name, set) in [
                ("compartment", d.compartment.is_some()),
                ("metadata_endpoint", d.metadata_endpoint.is_some()),
                ("auth_endpoint", d.auth_endpoint.is_some()),
            ] {
                if set {
                    msgs.push(format!("{ctx}: {name} is only for oci"));
                }
            }
        }
        for (name, v, metadata) in [
            ("endpoint", &d.endpoint, false),
            ("metadata_endpoint", &d.metadata_endpoint, true),
            ("auth_endpoint", &d.auth_endpoint, false),
        ] {
            if let Some(why) = v.as_deref().and_then(|u| endpoint_problem(u, metadata)) {
                msgs.push(format!("{ctx}: {name} {why}"));
            }
        }
    }
}

/// The bytes a socket's path may have here: `sun_path`, less the NUL that ends it.
const SOCKET_PATH_MAX: usize = if cfg!(target_os = "linux") { 107 } else { 103 };

/// Why a payment helper's `socket` will not do.
fn socket_problem(socket: &Path, config: &Config) -> Option<String> {
    let length = socket.as_os_str().len();
    if length > SOCKET_PATH_MAX {
        return Some(format!(
            "the socket path is {length} bytes: a socket path here may have {SOCKET_PATH_MAX} bytes"
        ));
    }
    let own = "give the payment helper's socket a directory of its own, such as /run/anvil-pay";
    // A link is judged also by where it leads, there or not yet.
    let mut paths = vec![socket.to_path_buf()];
    while let Some(last) = paths.last()
        && let Ok(target) = std::fs::read_link(last)
    {
        if paths.len() > 8 {
            return Some("the socket path is a link that leads round".to_string());
        }
        let next = last.parent()?.join(target);
        paths.push(next);
    }
    paths
        .iter()
        .find_map(|path| socket_dir_problem(path.parent()?, config))
        .map(|why| format!("{why}: {own}"))
}

/// Why `dir` cannot hold a payment helper's socket.
fn socket_dir_problem(dir: &Path, config: &Config) -> Option<String> {
    use std::os::unix::fs::PermissionsExt;
    let at = dir.display();
    if anvil_config::paths::is_shared_socket_dir(dir) {
        return Some(format!("the socket's directory {at} is a shared one"));
    }
    // Where anybody can listen in the helper's place. One that is not there yet stops the
    // start by itself.
    if std::fs::metadata(dir).is_ok_and(|m| m.permissions().mode() & 0o002 != 0) {
        return Some(format!("anybody can write the socket's directory {at}"));
    }
    // anvil may remove and rename whatever is beneath its admin socket's directory, and
    // connect to whatever is beneath the helper's.
    let admin = config.global.admin_socket.as_deref()?.parent()?;
    let real = |p: &Path| std::fs::canonicalize(p).unwrap_or_else(|_| p.to_path_buf());
    let (real_dir, real_admin) = (real(dir), real(admin));
    let shown = admin.display();
    if dir.starts_with(admin) || real_dir.starts_with(&real_admin) {
        return Some(format!(
            "the socket is inside the admin_socket's directory {shown}"
        ));
    }
    (admin.starts_with(dir) || real_admin.starts_with(&real_dir))
        .then(|| format!("the admin_socket's directory {shown} is at or beneath the socket's"))
}

fn valid_https_url(u: &str) -> bool {
    !u.contains(['?', '#'])
        && u.parse::<http::Uri>().is_ok_and(|uri| {
            uri.scheme_str() == Some("https")
                && uri
                    .authority()
                    .is_some_and(|a| !a.host().is_empty() && !a.as_str().contains('@'))
        })
}

/// The text of a file only its owner may read (so 0600 and 0400 both pass), wiped from
/// memory when dropped. The returned message never contains file content.
fn owner_only_text(path: &Path) -> Result<zeroize::Zeroizing<String>, String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("cannot read file: {}", e.kind()))?;
    if !meta.is_file() {
        return Err("is not a file".to_string());
    }
    if meta.permissions().mode() & 0o077 != 0 {
        return Err(
            "must be readable by its owner only (no group or other permissions)".to_string(),
        );
    }
    std::fs::read_to_string(path)
        .map(zeroize::Zeroizing::new)
        .map_err(|e| format!("cannot read file: {}", e.kind()))
}

/// The file must hold keys anvil can use. The keys are dropped again.
fn check_challenge_keys(path: &Path) -> Result<(), String> {
    let text = owner_only_text(path)?;
    anvil_x402::auth_scheme::ChallengeKeys::parse(&text).map(|_| ())
}

/// The credentials file must be its owner's only and hold `key_id` and `key_secret` lines.
fn check_credentials(path: &Path) -> Result<(), String> {
    let text = owner_only_text(path)?;
    for key in ["key_id", "key_secret"] {
        let has = text.lines().any(|l| {
            let mut f = l.split_whitespace();
            f.next() == Some(key) && f.next().is_some()
        });
        if !has {
            return Err(format!("has no {key} line"));
        }
    }
    Ok(())
}
