//! Config checks that do not stop a config from loading: `anvil validate` prints them
//! as warnings.

use crate::template::Template;
use anvil_config::schema::{Action, Config, Match, Rule, StickKey};
use std::collections::{BTreeMap, BTreeSet};

/// One warning per rule that checks a `var` set from `{path}` or `{uri}` and then denies,
/// tarpits, redirects, responds, answers with a handler or gates payment, and one per
/// stick table keyed on such a var. Both carry the raw request path: `/admin;x`,
/// `/%61dmin` and `//admin` all differ from `/admin` there, while a path matcher reads
/// them as the backend does.
pub fn path_var_warnings(cfg: &Config) -> Vec<String> {
    let rules: Vec<(String, usize, &Rule)> = cfg
        .listeners
        .iter()
        .flat_map(|l| {
            l.rules
                .iter()
                .enumerate()
                .map(move |(i, r)| (format!("listener {:?}", l.name), i + 1, r))
        })
        .chain(cfg.sites.iter().flat_map(|(name, s)| {
            s.rules
                .iter()
                .enumerate()
                .map(move |(i, r)| (format!("site {name:?}"), i + 1, r))
        }))
        .collect();
    // Each var set from the raw path, with the placeholder that first put it there.
    let mut from_path: BTreeMap<&str, &str> = BTreeMap::new();
    for a in rules.iter().flat_map(|(_, _, r)| &r.then) {
        if let Action::SetVar { name, value } = a
            && let Some(p) = Template::parse(value)
                .ok()
                .and_then(|t| t.raw_path_placeholder())
        {
            from_path.entry(name.as_str()).or_insert(p);
        }
    }
    let mut out = Vec::new();
    for (owner, n, rule) in &rules {
        let gates = rule.then.iter().any(|a| {
            matches!(
                a,
                Action::Deny(_)
                    | Action::Tarpit(_)
                    | Action::Redirect { .. }
                    | Action::Respond { .. }
                    | Action::Handler(_)
                    | Action::X402(_)
                    | Action::ForwardAuth(_)
            )
        });
        if !gates {
            continue;
        }
        let mut read = BTreeSet::new();
        vars_read(&rule.matcher, &mut read);
        for (var, p) in read
            .into_iter()
            .filter_map(|v| from_path.get(v).map(|p| (v, p)))
        {
            out.push(format!(
                "{owner} rule {n}: var {var:?} is set from {p}, the raw request path \
                 (`/admin;x`, `/%61dmin` and `//admin` are not `/admin`); use a path matcher \
                 for access control"
            ));
        }
    }
    for (name, table) in &cfg.stick_tables {
        if let StickKey::Var(var) = &table.key
            && let Some(p) = from_path.get(var.as_str())
        {
            out.push(format!(
                "stick table {name:?}: its key, var {var:?}, is set from {p}, the raw \
                 request path, so each spelling of a path (`/admin;x`, `/%61dmin`, \
                 `//admin`) gets its own counter; key the table on src_ip or a header"
            ));
        }
    }
    out
}

fn vars_read<'a>(m: &'a Match, out: &mut BTreeSet<&'a str>) {
    if let Some(v) = &m.var {
        out.insert(v.name.as_str());
    }
    for c in m.all.iter().chain(&m.any).flatten() {
        vars_read(c, out);
    }
    if let Some(c) = &m.not {
        vars_read(c, out);
    }
}

/// One warning when `[peers]` is set and no stick table is `shared`: the section opens a
/// listener and dials nodes for nothing.
pub fn peers_warnings(cfg: &Config) -> Vec<String> {
    if cfg.peers.is_some() && !cfg.stick_tables.values().any(|t| t.shared()) {
        vec!["[peers] is set but no stick table is shared".to_string()]
    } else {
        Vec::new()
    }
}
