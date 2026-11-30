//! Config checks that do not stop a config from loading: `anvil validate` prints them
//! as warnings.

use crate::template::Template;
use anvil_config::schema::{Action, Config, Match, Rule, StickKey};
use std::collections::BTreeSet;

/// One warning per rule that checks a `var` set from `{path}` and then denies, tarpits,
/// redirects, responds, answers with a handler or gates payment, and one per stick table
/// keyed on such a var. `{path}` is the raw request path: `/admin;x`, `/%61dmin` and
/// `//admin` all differ from `/admin` there, while a path matcher reads them as the
/// backend does.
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
    let from_path: BTreeSet<&str> = rules
        .iter()
        .flat_map(|(_, _, r)| &r.then)
        .filter_map(|a| match a {
            Action::SetVar { name, value }
                if Template::parse(value).is_ok_and(|t| t.reads_path()) =>
            {
                Some(name.as_str())
            }
            _ => None,
        })
        .collect();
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
            )
        });
        if !gates {
            continue;
        }
        let mut read = BTreeSet::new();
        vars_read(&rule.matcher, &mut read);
        for var in read.into_iter().filter(|v| from_path.contains(v)) {
            out.push(format!(
                "{owner} rule {n}: var {var:?} is set from {{path}}, the raw request path \
                 (`/admin;x`, `/%61dmin` and `//admin` are not `/admin`); use a path matcher \
                 for access control"
            ));
        }
    }
    for (name, table) in &cfg.stick_tables {
        if let StickKey::Var(var) = &table.key
            && from_path.contains(var.as_str())
        {
            out.push(format!(
                "stick table {name:?}: its key, var {var:?}, is set from {{path}}, the raw \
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
