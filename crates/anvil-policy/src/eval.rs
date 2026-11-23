//! Policy compilation and two-level (listener, then site) evaluation.

use crate::compile::{CompiledList, Data, compile_data};
use crate::matcher::{EvalState, Matcher, RequestFacts, build_regex, in_nets};
use crate::template::Template;
use anvil_config::schema::{Action, Rule, SiteTarget};
use anvil_config::{Diagnostic, LoadedConfig};
use http::{HeaderName, StatusCode};
use regex::Regex;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;

#[derive(Debug, Clone)]
pub enum HeaderOp {
    Set(HeaderName, Template),
    Del(HeaderName),
}

#[derive(Debug, Clone)]
pub enum ResponseOp {
    Set {
        name: HeaderName,
        value: Template,
        always: bool,
    },
    Del(HeaderName),
    Replace {
        name: HeaderName,
        regex: Regex,
        replace: String,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    Proxy {
        site: String,
        upstream: String,
    },
    Redirect {
        status: StatusCode,
        location: String,
    },
    Respond {
        status: StatusCode,
        content_type: Option<String>,
        body: String,
    },
    Deny {
        status: StatusCode,
    },
}

impl fmt::Display for Outcome {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Outcome::Proxy { site, upstream } => write!(f, "proxy site={site} upstream={upstream}"),
            Outcome::Redirect { status, location } => {
                write!(f, "redirect {} {location}", status.as_u16())
            }
            Outcome::Respond { status, .. } => write!(f, "respond {}", status.as_u16()),
            Outcome::Deny { status } => write!(f, "deny {}", status.as_u16()),
        }
    }
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub outcome: Outcome,
    pub client_ip: IpAddr,
    pub request_ops: Vec<HeaderOp>,
    pub response_ops: Vec<ResponseOp>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Summary {
    pub listeners: usize,
    pub sites: usize,
    pub upstreams: usize,
    pub maps: usize,
    pub map_entries: usize,
    pub lists: usize,
    pub list_entries: usize,
}

#[derive(Debug)]
enum CompiledAction {
    SetHeader(HeaderName, Template),
    DelHeader(HeaderName),
    SetVar(String, Template),
    SetRealIp { list: String, header: HeaderName },
    Site(String),
    SiteFromMap(String),
    Proxy(String),
    Redirect(StatusCode, Template),
    Respond(StatusCode, Option<String>, String),
    Deny(StatusCode),
}

#[derive(Debug)]
struct CompiledRule {
    matcher: Matcher,
    actions: Vec<CompiledAction>,
}

#[derive(Debug)]
struct CompiledSite {
    upstream: Option<String>,
    rules: Vec<CompiledRule>,
    response: Vec<ResponseOp>,
}

#[derive(Debug)]
struct CompiledListener {
    default_site: Option<String>,
    rules: Vec<CompiledRule>,
    response: Vec<ResponseOp>,
}

#[derive(Debug)]
pub struct Policy {
    listeners: BTreeMap<String, CompiledListener>,
    sites: BTreeMap<String, CompiledSite>,
    data: Data,
    summary: Summary,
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

/// What a rule's actions did.
enum RuleResult {
    /// No terminal action; keep walking.
    Continue,
    /// A terminal action fired.
    Done(Terminal),
    /// `site = { from_map }` found nothing; the rule did not apply.
    Skipped,
}

enum Terminal {
    Site(String),
    Outcome(Outcome),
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

    pub fn summary(&self) -> Summary {
        self.summary.clone()
    }

    pub fn evaluate(&self, listener: &str, req: &RequestFacts) -> Decision {
        self.run(listener, req, None)
    }

    /// Like `evaluate`, with one trace line per rule evaluated and a final
    /// `decision:` line.
    pub fn explain(&self, listener: &str, req: &RequestFacts) -> (Decision, Vec<String>) {
        let mut trace = Vec::new();
        let d = self.run(listener, req, Some(&mut trace));
        (d, trace)
    }

    fn run(
        &self,
        listener: &str,
        req: &RequestFacts,
        mut trace: Option<&mut Vec<String>>,
    ) -> Decision {
        let mut state = EvalState {
            client_ip: req.peer_ip,
            vars: BTreeMap::new(),
        };
        let mut request_ops = Vec::new();
        let Some(l) = self.listeners.get(listener) else {
            // An unknown listener name is a caller bug; answer 404 rather than panic.
            let outcome = not_found();
            if let Some(t) = trace.as_deref_mut() {
                t.push(format!("listener {listener}: unknown listener"));
                t.push(format!("decision: {outcome}"));
            }
            return Decision {
                outcome,
                client_ip: state.client_ip,
                request_ops,
                response_ops: Vec::new(),
            };
        };

        let label = format!("listener {listener}");
        let chosen = match self.walk(
            &label,
            &l.rules,
            req,
            &mut state,
            &mut request_ops,
            &mut trace,
            true,
        ) {
            Some(Terminal::Outcome(o)) => Err(o),
            Some(Terminal::Site(s)) => Ok(Some(s)),
            None => Ok(l.default_site.clone()),
        };

        let mut response_ops = l.response.clone();
        let outcome = match chosen {
            Err(o) => o,
            Ok(None) => not_found(),
            Ok(Some(name)) => match self.sites.get(&name) {
                None => not_found(),
                Some(site) => {
                    response_ops.extend(site.response.iter().cloned());
                    let label = format!("site {name}");
                    match self.walk(
                        &label,
                        &site.rules,
                        req,
                        &mut state,
                        &mut request_ops,
                        &mut trace,
                        false,
                    ) {
                        Some(Terminal::Outcome(Outcome::Proxy { upstream, .. })) => {
                            Outcome::Proxy {
                                site: name,
                                upstream,
                            }
                        }
                        Some(Terminal::Outcome(o)) => o,
                        _ => match &site.upstream {
                            Some(u) => Outcome::Proxy {
                                site: name,
                                upstream: u.clone(),
                            },
                            None => not_found(),
                        },
                    }
                }
            },
        };
        if !matches!(outcome, Outcome::Proxy { .. }) {
            response_ops.retain(|op| matches!(op, ResponseOp::Set { always: true, .. }));
        }
        if let Some(t) = trace {
            t.push(format!("decision: {outcome}"));
        }
        Decision {
            outcome,
            client_ip: state.client_ip,
            request_ops,
            response_ops,
        }
    }

    /// Walk one phase's rules. Returns the terminal action, if any.
    #[allow(clippy::too_many_arguments)]
    fn walk(
        &self,
        label: &str,
        rules: &[CompiledRule],
        req: &RequestFacts,
        state: &mut EvalState,
        ops: &mut Vec<HeaderOp>,
        trace: &mut Option<&mut Vec<String>>,
        listener_phase: bool,
    ) -> Option<Terminal> {
        for (i, rule) in rules.iter().enumerate() {
            let hit = rule.matcher.matches(req, state, &self.data);
            if let Some(t) = trace.as_deref_mut() {
                let verdict = if hit { "matched" } else { "no match" };
                t.push(format!("{label} rule {}: {verdict}", i + 1));
            }
            if !hit {
                continue;
            }
            // Effects of a rule that turns out not to apply are rolled back.
            let saved = (state.client_ip, state.vars.clone(), ops.len());
            match self.apply(rule, req, state, ops, listener_phase) {
                RuleResult::Continue => {}
                RuleResult::Done(t) => return Some(t),
                RuleResult::Skipped => {
                    state.client_ip = saved.0;
                    state.vars = saved.1;
                    ops.truncate(saved.2);
                }
            }
        }
        None
    }

    fn apply(
        &self,
        rule: &CompiledRule,
        req: &RequestFacts,
        state: &mut EvalState,
        ops: &mut Vec<HeaderOp>,
        listener_phase: bool,
    ) -> RuleResult {
        for a in &rule.actions {
            match a {
                CompiledAction::SetHeader(n, t) => {
                    // Rendered now so `{src_ip}` reflects the state at this rule.
                    ops.push(HeaderOp::Set(
                        n.clone(),
                        Template::literal(t.render(req, state)),
                    ));
                }
                CompiledAction::DelHeader(n) => ops.push(HeaderOp::Del(n.clone())),
                CompiledAction::SetVar(n, t) => {
                    let v = t.render(req, state);
                    state.vars.insert(n.clone(), v);
                }
                CompiledAction::SetRealIp { list, header } => {
                    self.real_ip(list, header, req, state)
                }
                CompiledAction::Site(s) if listener_phase => {
                    return RuleResult::Done(Terminal::Site(s.clone()));
                }
                CompiledAction::SiteFromMap(m) if listener_phase => {
                    let site = self
                        .data
                        .maps
                        .get(m)
                        .and_then(|map| map.lookup(req.host))
                        .filter(|s| self.sites.contains_key(*s));
                    return match site {
                        Some(s) => RuleResult::Done(Terminal::Site(s.to_owned())),
                        None => RuleResult::Skipped,
                    };
                }
                CompiledAction::Proxy(upstream) if !listener_phase => {
                    // The caller fills in the site name.
                    return RuleResult::Done(Terminal::Outcome(Outcome::Proxy {
                        site: String::new(),
                        upstream: upstream.clone(),
                    }));
                }
                CompiledAction::Redirect(status, t) => {
                    return RuleResult::Done(Terminal::Outcome(Outcome::Redirect {
                        status: *status,
                        location: t.render(req, state),
                    }));
                }
                CompiledAction::Respond(status, ct, body) => {
                    return RuleResult::Done(Terminal::Outcome(Outcome::Respond {
                        status: *status,
                        content_type: ct.clone(),
                        body: body.clone(),
                    }));
                }
                CompiledAction::Deny(status) => {
                    return RuleResult::Done(Terminal::Outcome(Outcome::Deny { status: *status }));
                }
                // `site` in a site rule and `proxy` in a listener rule are not
                // allowed; the full validation pass rejects them.
                CompiledAction::Site(_)
                | CompiledAction::SiteFromMap(_)
                | CompiledAction::Proxy(_) => {}
            }
        }
        RuleResult::Continue
    }

    fn real_ip(&self, list: &str, header: &HeaderName, req: &RequestFacts, state: &mut EvalState) {
        let Some(CompiledList::Cidrs(nets)) = self.data.lists.get(list) else {
            return;
        };
        if !in_nets(nets, state.client_ip) {
            return;
        }
        let mut values = req.headers.get_all(header).iter();
        let (Some(v), None) = (values.next(), values.next()) else {
            return;
        };
        if let Some(ip) = v
            .to_str()
            .ok()
            .and_then(|s| s.trim().parse::<IpAddr>().ok())
        {
            state.client_ip = ip;
        }
    }
}

fn not_found() -> Outcome {
    Outcome::Respond {
        status: StatusCode::NOT_FOUND,
        content_type: None,
        body: String::new(),
    }
}
