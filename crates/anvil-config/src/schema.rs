use crate::duration::Duration;
use serde::Deserialize;
use std::collections::BTreeMap;
use std::path::PathBuf;

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default)]
    pub global: Global,
    #[serde(default)]
    pub trusted_proxies: BTreeMap<String, TrustedProxy>,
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
    pub listeners: Vec<Listener>,
}

/// Certificate store for listeners with `tls = "auto"`.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tls {
    pub cert_dir: PathBuf,
    pub default_cert: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Global {
    pub user: Option<String>,
    #[serde(default)]
    pub limits: Limits,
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
    pub max_connections: usize,
    pub max_connections_per_ip: Option<usize>,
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
            max_connections: 8000,
            max_connections_per_ip: None,
        }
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
    pub servers: Vec<String>,
    pub health: Option<HealthCheck>,
    pub connect_timeout: Option<Duration>,
    pub timeout: Option<Duration>,
    /// Absent means cleartext HTTP/1.1.
    pub tls: Option<UpstreamTls>,
    /// Most live connections (idle pooled ones included) anvil holds to this upstream.
    /// Default 1024. Past it a new connection fails at once (502) instead of queueing.
    pub max_connections: Option<u32>,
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

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HealthCheck {
    pub path: String,
    pub interval: String,
    pub expect_status: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Site {
    pub upstream: Option<String>,
    #[serde(default)]
    pub rules: Vec<Rule>,
    #[serde(default)]
    pub response: Vec<ResponseAction>,
}

#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Listener {
    pub name: String,
    pub bind: Vec<String>,
    pub tls: Option<String>,
    pub default_site: Option<String>,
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

/// `List("@name")` refers to a list.
#[derive(Debug, Clone, PartialEq, Deserialize)]
#[serde(untagged)]
#[serde(deny_unknown_fields)]
pub enum IpMatch {
    List(String),
    Cidrs(Vec<String>),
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
