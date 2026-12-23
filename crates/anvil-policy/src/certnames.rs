//! Which host names get certificates, derived offline from the compiled policy.

use crate::Host;
use crate::compile::CompiledList;
use crate::eval::{CompiledAction, Policy};
use crate::matcher::HostRef;
use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

/// How a name's ownership can be proven, in preference order.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Challenge {
    Dns01,
    TlsAlpn01,
    Http01,
}

impl Challenge {
    /// The ACME name of the challenge.
    pub fn name(self) -> &'static str {
        match self {
            Challenge::Dns01 => "dns-01",
            Challenge::TlsAlpn01 => "tls-alpn-01",
            Challenge::Http01 => "http-01",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct PlannedCert {
    /// Store directory name: the first name, with `*.` written as `_wildcard.`.
    pub dir: String,
    pub names: Vec<String>,
    pub challenges: Vec<Challenge>,
}

#[derive(Debug, Clone, PartialEq, Default)]
pub struct CertPlan {
    pub certs: Vec<PlannedCert>,
    /// Names that cannot be issued, with the reason.
    pub unissuable: Vec<(String, &'static str)>,
}

const NEEDS_DNS01: &str = "needs DNS-01: no [acme.dns] provider";
const NO_CHALLENGE: &str = "no listener on http_port or tls_port";
const TOO_DEEP: &str = "two or more labels under a wildcard: no wildcard covers it";

fn store_dir(first: &str) -> String {
    first.replacen("*.", "_wildcard.", 1)
}

/// Why a name cannot be a certificate name, if it cannot.
fn name_problem(name: &str) -> Option<&'static str> {
    if name.starts_with('[') || name.parse::<IpAddr>().is_ok() {
        Some("IP address")
    } else if name.contains('_') {
        Some("not a valid DNS name")
    } else if !name.contains('.') {
        Some("not a fully qualified name")
    } else {
        None
    }
}

/// Whether a rule's host is served: unless its first terminal action (evaluation stops
/// there) is a deny. A rule with no terminal action does not end routing (the request goes
/// on to later rules or the default site), so its host still earns a certificate; a
/// deny-terminated rule earns none, whatever headers it sets first.
fn serves(actions: &[CompiledAction]) -> bool {
    actions
        .iter()
        .find_map(|a| match a {
            CompiledAction::Site(_)
            | CompiledAction::SiteFromMap(_)
            | CompiledAction::Proxy(_)
            | CompiledAction::Redirect(..)
            | CompiledAction::Respond(..)
            | CompiledAction::Handler(_) => Some(true),
            CompiledAction::Deny(_) | CompiledAction::Tarpit { .. } => Some(false),
            CompiledAction::SetHeader(..)
            | CompiledAction::DelHeader(_)
            | CompiledAction::SetVar(..)
            | CompiledAction::SetRealIp { .. }
            | CompiledAction::Track(_)
            | CompiledAction::IncGpc { .. }
            | CompiledAction::X402(_)
            | CompiledAction::ForwardAuth(_) => None,
        })
        .unwrap_or(true)
}

/// The names the rules of every `tls = "auto"` listener ask for, and the wildcard names
/// (suffix matchers) that need DNS-01.
fn collect(policy: &Policy) -> (BTreeSet<String>, BTreeSet<String>) {
    let mut exact = BTreeSet::new();
    let mut suffixes = BTreeSet::new();
    for l in policy.listeners.values().filter(|l| l.tls_auto) {
        for rule in &l.rules {
            if !serves(&rule.actions) {
                continue;
            }
            for h in rule.matcher.positive_hosts() {
                match h {
                    HostRef::Exact(h) => {
                        exact.insert(h.as_str().to_owned());
                    }
                    HostRef::List(n) => {
                        if let Some(CompiledList::Hosts(set)) = policy.data.lists.get(n) {
                            exact.extend(set.iter().map(|h| h.as_str().to_owned()));
                        }
                    }
                    HostRef::Suffix(s) => {
                        suffixes.insert(s.to_owned());
                    }
                    HostRef::Map(n) => {
                        if let Some(m) = policy.data.maps.get(n) {
                            let (e, s) = m.keys();
                            exact.extend(e.map(str::to_owned));
                            suffixes.extend(s.map(str::to_owned));
                        }
                    }
                }
            }
        }
    }
    (exact, suffixes)
}

/// Derive the certificates `policy` needs. Pure: no files, no network. Without `[acme]` the
/// plan is empty.
pub fn cert_names(policy: &Policy) -> CertPlan {
    let Some(acme) = &policy.acme else {
        return CertPlan::default();
    };
    let listeners = || policy.listeners.values();
    let dns = !acme.dns.is_empty();
    let mut challenges = Vec::new();
    if dns {
        challenges.push(Challenge::Dns01);
    }
    if listeners().any(|l| l.tls_auto && l.ports.contains(&acme.tls_port)) {
        challenges.push(Challenge::TlsAlpn01);
    }
    if listeners().any(|l| !l.tls_auto && l.ports.contains(&acme.http_port)) {
        challenges.push(Challenge::Http01);
    }
    let (exact, suffixes) = collect(policy);
    let mut unissuable: BTreeMap<String, &'static str> = BTreeMap::new();
    let mut issue = BTreeSet::new();
    for name in &exact {
        match name_problem(name) {
            Some(why) => {
                unissuable.insert(name.clone(), why);
            }
            None if challenges.is_empty() => {
                unissuable.insert(name.clone(), NO_CHALLENGE);
            }
            None => {
                issue.insert(name.clone());
            }
        }
    }
    // Wildcards that will be issued, as `(base, apex)`: `apex` is whether the suffix also
    // covers the bare name.
    let mut wildcards: BTreeMap<String, bool> = BTreeMap::new();
    for s in &suffixes {
        // `.example.com` is subdomains only; `example.com` also covers the apex.
        let (base, apex) = match s.strip_prefix('.') {
            Some(b) => (b, false),
            None => (s.as_str(), true),
        };
        if let Some(why) = name_problem(base) {
            unissuable.insert(base.to_owned(), why);
            continue;
        }
        if dns {
            *wildcards.entry(base.to_owned()).or_default() |= apex;
            // The suffix also routes names two or more labels down, which `*.<base>` does
            // not cover: recorded as `*.*.<base>` so a stored certificate holding one is not
            // renewed without it.
            unissuable.insert(format!("*.*.{base}"), TOO_DEEP);
            continue;
        }
        unissuable.insert(format!("*.{base}"), NEEDS_DNS01);
        if apex && !issue.contains(base) && !unissuable.contains_key(base) {
            unissuable.insert(base.to_owned(), NEEDS_DNS01);
        }
    }
    let mut certs = Vec::new();
    for (base, apex) in wildcards {
        // The apex and its wildcard share one certificate, stored under the apex.
        let share = apex || issue.remove(&base);
        let mut names = vec![format!("*.{base}")];
        if share {
            names.push(base.clone());
        }
        certs.push(PlannedCert {
            dir: if share { base } else { store_dir(&names[0]) },
            names,
            challenges: vec![Challenge::Dns01],
        });
    }
    certs.extend(issue.into_iter().map(|n| PlannedCert {
        dir: store_dir(&n),
        names: vec![n],
        challenges: challenges.clone(),
    }));
    certs.sort_by(|a, b| a.dir.cmp(&b.dir));
    CertPlan {
        certs,
        unissuable: unissuable.into_iter().collect(),
    }
}

impl Policy {
    /// Whether the config has an `[acme]` section.
    pub fn has_acme(&self) -> bool {
        self.acme.is_some()
    }

    /// What `anvil explain` says about the certificate `host` gets on `listener`. `None`
    /// without `[acme]`, where nothing changes.
    pub fn certificate_for(&self, listener: &str, host: &Host) -> Option<String> {
        self.acme.as_ref()?;
        if !self.listeners.get(listener).is_some_and(|l| l.tls_auto) {
            return Some("none".to_string());
        }
        let plan = cert_names(self);
        Some(
            match plan
                .certs
                .iter()
                .find(|c| c.names.iter().any(|n| n == host.as_str()))
            {
                Some(c) => format!("{} (managed)", c.dir),
                None => "(served from store)".to_string(),
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::store_dir;

    #[test]
    fn wildcard_dir_is_underscore_wildcard() {
        assert_eq!(store_dir("*.example.com"), "_wildcard.example.com");
        assert_eq!(store_dir("a.example.com"), "a.example.com");
    }
}
