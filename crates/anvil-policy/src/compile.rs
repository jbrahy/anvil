//! Normalization of raw map and list data into lookup structures.

use crate::Host;
use crate::eval::{
    CompiledAction, CompiledListener, CompiledRule, CompiledSite, Policy, ResponseOp, Summary,
};
use crate::matcher::{Matcher, build_regex};
use crate::template::Template;
use anvil_config::LoadedConfig;
use anvil_config::schema::{Action, Rule, SiteTarget};
use anvil_config::schema::{ListKind, MapMatch};
use anvil_config::{Config, DataSet, Diagnostic, RawFile};
use http::{HeaderName, StatusCode};
use ipnet::IpNet;
use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::IpAddr;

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

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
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
}

pub(crate) fn parse_cidr(raw: &str) -> Result<IpNet, String> {
    if let Ok(net) = raw.parse::<IpNet>() {
        return Ok(net);
    }
    raw.parse::<IpAddr>()
        .map(IpNet::from)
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

/// Normalize every map and list the config declares. Reports all bad entries.
pub fn compile_data(cfg: &Config, data: &DataSet) -> Result<Data, Vec<Diagnostic>> {
    let mut out = Data::default();
    let mut errors = Vec::new();
    for (name, def) in &cfg.maps {
        match data.maps.get(name) {
            Some(file) => {
                out.maps.insert(
                    name.clone(),
                    compile_map(file, &def.match_kind, &mut errors),
                );
            }
            None => errors.push(missing(name, "map")),
        }
    }
    for (name, def) in &cfg.lists {
        match data.lists.get(name) {
            Some(file) => {
                out.lists
                    .insert(name.clone(), compile_list(file, &def.kind, &mut errors));
            }
            None => errors.push(missing(name, "list")),
        }
    }
    if errors.is_empty() {
        Ok(out)
    } else {
        Err(errors)
    }
}

struct Compiler<'a> {
    loaded: &'a LoadedConfig,
    data: &'a Data,
    errors: Vec<Diagnostic>,
}

impl Compiler<'_> {
    fn err(&mut self, ctx: &str, message: String) {
        self.errors.push(Diagnostic {
            file: self.loaded.config_path.clone(),
            line: None,
            message: format!("{ctx}: {message}"),
        });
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

    fn template(&mut self, ctx: &str, src: &str) -> Option<Template> {
        match Template::parse(src) {
            Ok(t) => Some(t),
            Err(e) => {
                self.err(ctx, format!("bad template {src:?}: {e}"));
                None
            }
        }
    }

    fn status(&mut self, ctx: &str, code: u16) -> Option<StatusCode> {
        match StatusCode::from_u16(code) {
            Ok(s) => Some(s),
            Err(_) => {
                self.err(ctx, format!("invalid status code {code}"));
                None
            }
        }
    }

    fn action(&mut self, ctx: &str, a: &Action) -> Option<CompiledAction> {
        Some(match a {
            Action::SetHeader { name, value } => {
                let n = self.header_name(ctx, name);
                let v = self.template(ctx, value);
                CompiledAction::SetHeader(n?, v?)
            }
            Action::DelHeader(name) => CompiledAction::DelHeader(self.header_name(ctx, name)?),
            Action::SetVar { name, value } => {
                CompiledAction::SetVar(name.clone(), self.template(ctx, value)?)
            }
            Action::SetRealIp(name) => {
                let Some(tp) = self.loaded.config.trusted_proxies.get(name) else {
                    self.err(ctx, format!("unknown trusted proxy {name:?}"));
                    return None;
                };
                let header = self.header_name(ctx, &tp.header);
                if !matches!(self.data.lists.get(&tp.list), Some(CompiledList::Cidrs(_))) {
                    self.err(
                        ctx,
                        format!("trusted proxy {name:?}: {:?} is not a cidr list", tp.list),
                    );
                    return None;
                }
                CompiledAction::SetRealIp {
                    list: tp.list.clone(),
                    header: header?,
                }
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
            Action::Proxy(upstream) => CompiledAction::Proxy(upstream.clone()),
            Action::Redirect { status, location } => {
                let s = self.status(ctx, *status);
                let l = self.template(ctx, location);
                CompiledAction::Redirect(s?, l?)
            }
            Action::Respond {
                status,
                content_type,
                body,
            } => CompiledAction::Respond(
                self.status(ctx, *status)?,
                content_type.clone(),
                body.clone(),
            ),
            Action::Deny(status) => CompiledAction::Deny(self.status(ctx, *status)?),
        })
    }

    fn rules(&mut self, owner: &str, rules: &[Rule]) -> Vec<CompiledRule> {
        let mut out = Vec::new();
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
            let actions: Vec<_> = rule
                .then
                .iter()
                .filter_map(|a| self.action(&ctx, a))
                .collect();
            if let Some(matcher) = matcher
                && actions.len() == rule.then.len()
            {
                out.push(CompiledRule { matcher, actions });
            }
        }
        out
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
                    let n = self.header_name(&ctx, name);
                    let v = self.template(&ctx, value);
                    if let (Some(name), Some(value)) = (n, v) {
                        out.push(ResponseOp::Set {
                            name,
                            value,
                            always: *always,
                        });
                    }
                }
                R::DelHeader(name) => {
                    out.extend(self.header_name(&ctx, name).map(ResponseOp::Del));
                }
                R::ReplaceHeader {
                    name,
                    regex,
                    replace,
                } => {
                    let n = self.header_name(&ctx, name);
                    let rx = match build_regex(regex) {
                        Ok(r) => Some(r),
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

fn list_len(l: &CompiledList) -> usize {
    match l {
        CompiledList::Hosts(s) => s.len(),
        CompiledList::Cidrs(v) => v.len(),
        CompiledList::Strings(s) => s.len(),
    }
}

impl Policy {
    /// Compile a loaded config. Reports every problem it finds, not just the first.
    pub fn compile(loaded: &LoadedConfig) -> Result<Policy, Vec<Diagnostic>> {
        let cfg = &loaded.config;
        let data = compile_data(cfg, &loaded.data)?;
        let mut c = Compiler {
            loaded,
            data: &data,
            errors: Vec::new(),
        };
        let mut sites = BTreeMap::new();
        for (name, site) in &cfg.sites {
            let owner = format!("site {name:?}");
            sites.insert(
                name.clone(),
                CompiledSite {
                    upstream: site.upstream.clone(),
                    rules: c.rules(&owner, &site.rules),
                    response: c.response(&owner, &site.response),
                },
            );
        }
        let mut listeners = BTreeMap::new();
        for l in &cfg.listeners {
            let owner = format!("listener {:?}", l.name);
            if let Some(d) = &l.default_site
                && !cfg.sites.contains_key(d)
            {
                c.err(&owner, format!("unknown default_site {d:?}"));
            }
            listeners.insert(
                l.name.clone(),
                CompiledListener {
                    default_site: l.default_site.clone(),
                    rules: c.rules(&owner, &l.rules),
                    response: c.response(&owner, &l.response),
                },
            );
        }
        if !c.errors.is_empty() {
            return Err(c.errors);
        }
        let summary = Summary {
            listeners: cfg.listeners.len(),
            sites: cfg.sites.len(),
            upstreams: cfg.upstreams.len(),
            maps: data.maps.len(),
            map_entries: data.maps.values().map(|m| m.len()).sum(),
            lists: data.lists.len(),
            list_entries: data.lists.values().map(list_len).sum(),
        };
        Ok(Policy {
            listeners,
            sites,
            data,
            summary,
        })
    }
}
