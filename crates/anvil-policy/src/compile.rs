//! Normalization of raw map and list data into lookup structures.

use crate::Host;
use anvil_config::schema::{ListKind, MapMatch};
use anvil_config::{Config, DataSet, Diagnostic, RawFile};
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
