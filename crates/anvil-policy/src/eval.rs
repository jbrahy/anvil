//! Two-level (listener, then site) evaluation.

use crate::compile::{CompiledList, Data};
use crate::forward_auth::{AuthPlan, ForwardAuth};
use crate::matcher::{EvalState, Matcher, RequestFacts, in_nets};
use crate::path::NormalizedPath;
use crate::stick::{
    Counters, LiveRate, RateCounter, RateEnv, StickSpec, Track, TrackKind, retry_after,
};
use crate::template::Template;
use anvil_stick::Key;
use http::{HeaderName, StatusCode};
use regex::Regex;
use std::collections::BTreeMap;
use std::fmt;
use std::net::IpAddr;
use std::sync::Arc;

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
    /// Hold the request for `delay`, then answer with `status`.
    Tarpit {
        status: StatusCode,
        delay: std::time::Duration,
    },
    /// The runtime's handler of this name answers; nothing goes upstream.
    Handler {
        name: String,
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
            Outcome::Tarpit { status, delay } => {
                write!(f, "tarpit {} {}s", status.as_u16(), delay.as_secs())
            }
            Outcome::Handler { name } => write!(f, "handler {name}"),
        }
    }
}

/// A request gated by the `x402` action: what it costs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Payment {
    /// Price in the asset's smallest unit.
    pub amount_atomic: u64,
    /// The USD decimal price as written in the config.
    pub price: String,
    /// `[x402] payment_auth`: a `Payment` credential is anvil's too, and goes no further.
    pub auth_scheme: bool,
}

#[derive(Debug, Clone)]
pub struct Decision {
    pub outcome: Outcome,
    /// Set by the `x402` action; always `None` when the outcome is `Deny`.
    pub payment: Option<Payment>,
    /// Set by `forward_auth`; always `None` when the outcome is `Deny` or `Tarpit`.
    pub auth: Option<crate::forward_auth::AuthPlan>,
    pub client_ip: IpAddr,
    pub request_ops: Vec<HeaderOp>,
    pub response_ops: Vec<ResponseOp>,
    /// Pending stick table updates, in the order the rules recorded them. Evaluation
    /// applies none of them; the server does.
    pub tracks: Vec<Track>,
    /// Set when the outcome is a deny or tarpit reached through a `rate` match.
    pub limited: Option<crate::stick::Limited>,
    /// The request was refused (`Deny` 400) because a rule matched one view of the
    /// path and not the other: the path as received and the path with every segment's
    /// `;` parameters removed (see `NormalizedPath::unparamed`).
    pub ambiguous_path: bool,
    /// A `set_real_ip` that ran found its header on a request from a peer in its list,
    /// whether or not the value was usable. False when the header was absent: the peer
    /// (a trusted proxy) named no client.
    pub real_ip_header: bool,
    /// Reading such a header stopped at an entry that is not an address, so the client
    /// address is the last proxy named, or stayed as it was: the access log says so.
    pub real_ip_unusable: bool,
    /// The site the listener routed the request to (its rules ran, or its upstream answered),
    /// whatever the outcome; `None` when the listener's own rules decided or no site matched.
    pub site: Option<String>,
    /// Every view of the path starts with one of the site's `access_log.skip` prefixes.
    /// Never set for a `Deny` or `Tarpit`, nor when `payment` is set: a refused request
    /// and one the payment gate ran on are always logged. Whether
    /// the line is really left out is [`skip_applies`], once the response is known: a
    /// request that became a tunnel is always logged too.
    pub skip_log: bool,
}

/// When a line that matched a `skip` prefix is really left out.
pub const SKIP_WHEN: &str = "the request was not denied and matched no rate condition, it did not become a tunnel (an upgrade), term is ok, the status is from 100 to 399, the payment gate did not run and no forward_auth gate answered or refused it";

/// The part of `SKIP_WHEN` only the finished line knows. `term_ok`: the line's `term` is
/// `ok`. `gated`: its `x402` is not null. `tunnel`: its `outcome` is `upgrade`; a tunnel
/// is never left out, however it ended, because its 101 says nothing of the hours and
/// bytes that followed. `auth_stopped`: a
/// `forward_auth` gate had the request and did not let it through; its redirect to a login
/// page is a 3xx that no `deny` made. "Not denied" and "no rate condition" are already in
/// `Decision::skip_log`.
pub fn skip_applies(
    term_ok: bool,
    status: Option<u16>,
    gated: bool,
    tunnel: bool,
    auth_stopped: bool,
) -> bool {
    term_ok
        && !gated
        && !tunnel
        && !auth_stopped
        && status.is_some_and(|s| (100..=399).contains(&s))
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
pub(crate) enum CompiledAction {
    SetHeader(HeaderName, Template),
    DelHeader(HeaderName),
    SetVar(String, Template),
    SetRealIp {
        list: String,
        header: HeaderName,
    },
    Site(String),
    SiteFromMap(String),
    Proxy(String),
    Redirect(StatusCode, Template),
    Respond(StatusCode, Option<String>, String),
    Deny(StatusCode),
    Track(String),
    IncGpc {
        table: String,
        index: u8,
    },
    Tarpit {
        status: StatusCode,
        delay: std::time::Duration,
    },
    X402(Payment),
    Handler(String),
    ForwardAuth(Arc<ForwardAuth>),
}

#[derive(Debug)]
pub(crate) struct CompiledRule {
    pub(crate) matcher: Matcher,
    pub(crate) actions: Vec<CompiledAction>,
}

#[derive(Debug)]
pub(crate) struct CompiledSite {
    pub(crate) upstream: Option<String>,
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) response: Vec<ResponseOp>,
    /// `access_log.file`, as written.
    pub(crate) log_file: Option<std::path::PathBuf>,
    /// `access_log.skip`. Empty without `log_file`.
    pub(crate) skip: Vec<SkipPrefix>,
}

/// One `access_log.skip` prefix.
#[derive(Debug)]
pub(crate) struct SkipPrefix {
    /// As the config writes it, for `explain`.
    pub(crate) written: String,
    /// Decoded, as a request path is compared. Holds no `;`.
    pub(crate) decoded: String,
}

impl CompiledSite {
    /// The `skip` prefix `path` is under, when every view of the path is under one: a
    /// path that reads differently with and without its `;` parameters is not left out of
    /// the log on the word of one reading. Compared like a rule's `path = { prefix }`.
    fn skip_prefix(&self, path: &NormalizedPath) -> Option<&SkipPrefix> {
        let under = |view: &str| self.skip.iter().find(|p| view.starts_with(&p.decoded));
        let first = under(path.decoded())?;
        path.views()
            .all(|view| under(view).is_some())
            .then_some(first)
    }
}

#[derive(Debug)]
pub(crate) struct CompiledListener {
    /// `tls = "auto"`.
    pub(crate) tls_auto: bool,
    /// Ports of the valid `bind` addresses.
    pub(crate) ports: Vec<u16>,
    pub(crate) default_site: Option<String>,
    /// How long an upgraded connection may carry no bytes.
    pub(crate) upgrade_idle: std::time::Duration,
    pub(crate) rules: Vec<CompiledRule>,
    pub(crate) response: Vec<ResponseOp>,
}

#[derive(Debug)]
pub struct Policy {
    pub(crate) listeners: BTreeMap<String, CompiledListener>,
    pub(crate) sites: BTreeMap<String, CompiledSite>,
    pub(crate) data: Data,
    pub(crate) summary: Summary,
    pub(crate) limits: anvil_config::schema::Limits,
    /// The most connections one peer address (an IPv6 /64) may hold:
    /// `max_connections_per_ip`, or `DEFAULT_MAX_CONNECTIONS_PER_IP` (never above
    /// `max_connections`, when that is set) when unset.
    pub(crate) max_connections_per_peer: usize,
    /// The cidr lists of the declared `[trusted_proxies]`.
    pub(crate) trusted_lists: Vec<String>,
    pub(crate) upstreams: BTreeMap<String, anvil_config::schema::Upstream>,
    pub(crate) x402: Option<crate::compile::CompiledX402>,
    pub(crate) acme: Option<anvil_config::schema::Acme>,
    /// The handler names its rules use.
    pub(crate) handlers: std::collections::BTreeSet<String>,
    pub(crate) maps: Vec<crate::admin::DataFile>,
    pub(crate) lists: Vec<crate::admin::DataFile>,
    pub(crate) digest: String,
}

/// Mutable evaluation context shared by both phases.
struct Walk<'t> {
    state: EvalState,
    ops: Vec<HeaderOp>,
    payment: Option<Payment>,
    /// What the `forward_auth` actions of the rules that applied ask for. Only `mark_auth`
    /// writes it, and it never goes from set to unset except with a skipped rule.
    auth: Option<AuthPlan>,
    counters: &'t dyn Counters,
    tracks: Vec<Track>,
    /// Tables this request tracked, with the key `track` fixed.
    tracked: BTreeMap<String, Key>,
    /// The last `rate` matcher that matched on the way to the current rule.
    limit: Option<(String, RateCounter)>,
    /// A `rate` condition was true, whatever became of its branch or its rule. Unlike
    /// `limit` it stays under `not` and when the rule's effects are rolled back.
    rate_matched: bool,
    /// A rule's two path views disagreed: the request is refused.
    ambiguous: bool,
    /// See `Decision::real_ip_header`.
    real_ip_header: bool,
    /// See `Decision::real_ip_unusable`.
    real_ip_unusable: bool,
    trace: Option<&'t mut Vec<String>>,
    /// With a trace: the rules the walk reached whose match holds a `rate` matcher, as
    /// the trace labels them. Empty without one.
    rate_rules: Vec<String>,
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
    pub fn limits(&self) -> &anvil_config::schema::Limits {
        &self.limits
    }

    /// The most connections one peer address may hold at once.
    pub fn max_connections_per_peer(&self) -> usize {
        self.max_connections_per_peer
    }

    /// True when `ip` is inside a network of any declared `[trusted_proxies]` list. Such a
    /// peer is a balancer or CDN with many clients behind it, so the per-address
    /// connection cap does not count it.
    pub fn is_trusted_peer(&self, ip: IpAddr) -> bool {
        self.trusted_lists.iter().any(|name| {
            matches!(self.data.lists.get(name), Some(CompiledList::Cidrs(nets)) if in_nets(nets, ip))
        })
    }

    /// One warning for each network of a `[trusted_proxies]` list that is shorter than /8
    /// (IPv4) or /16 (IPv6). Every address in it may set its own client address and is
    /// exempt from the per-client connection caps, so a range that wide switches those
    /// protections off for most of the Internet. Only a warning: the config still loads.
    pub fn trusted_proxy_warnings(&self) -> Vec<String> {
        let mut seen = std::collections::BTreeSet::new();
        let mut out = Vec::new();
        for name in &self.trusted_lists {
            if !seen.insert(name) {
                continue;
            }
            let Some(CompiledList::Cidrs(nets)) = self.data.lists.get(name) else {
                continue;
            };
            for net in nets {
                let floor = if net.addr().is_ipv4() { 8 } else { 16 };
                if net.prefix_len() < floor {
                    out.push(format!(
                        "trusted_proxies list \"{name}\" contains {net}: every address in it \
                         may set its own client address, and is exempt from \
                         max_connections_per_ip and max_requests_per_client"
                    ));
                }
            }
        }
        out
    }

    pub fn upstreams(&self) -> &BTreeMap<String, anvil_config::schema::Upstream> {
        &self.upstreams
    }

    /// The compiled `[x402]` section, when the config has one.
    pub fn x402(&self) -> Option<&crate::compile::CompiledX402> {
        self.x402.as_ref()
    }

    pub fn summary(&self) -> Summary {
        self.summary.clone()
    }

    /// The loaded maps, by name.
    pub fn map_files(&self) -> &[crate::admin::DataFile] {
        &self.maps
    }

    /// The loaded lists, by name.
    pub fn list_files(&self) -> &[crate::admin::DataFile] {
        &self.lists
    }

    /// SHA-256 (hex) of the config and data this policy was compiled from.
    pub fn digest(&self) -> &str {
        &self.digest
    }

    /// True when the config declares a listener with this name.
    pub fn has_listener(&self, name: &str) -> bool {
        self.listeners.contains_key(name)
    }

    /// How long an upgraded connection of listener `name` may carry no bytes (zero for a
    /// listener the config does not declare, which serves no request).
    pub fn upgrade_idle_timeout(&self, name: &str) -> std::time::Duration {
        self.listeners
            .get(name)
            .map_or_else(Default::default, |l| l.upgrade_idle)
    }

    /// The handler names the rules use: the runtime must have a handler for each.
    pub fn handler_names(&self) -> &std::collections::BTreeSet<String> {
        &self.handlers
    }

    /// Every compiled `forward_auth` action with the rule that holds it, labelled as a load
    /// error labels a rule (`listener "web" rule 2`, `site "app" rule 1`): listeners by
    /// name, then sites by name, each in rule order. One entry per action, so a rule
    /// that names the action twice is listed twice. For `validate -v`; no request reads it.
    pub fn forward_auths(&self) -> Vec<(String, Arc<ForwardAuth>)> {
        let listeners = self
            .listeners
            .iter()
            .map(|(name, l)| (format!("listener {name:?}"), &l.rules));
        let sites = self
            .sites
            .iter()
            .map(|(name, s)| (format!("site {name:?}"), &s.rules));
        let mut out = Vec::new();
        for (owner, rules) in listeners.chain(sites) {
            for (i, rule) in rules.iter().enumerate() {
                for action in &rule.actions {
                    if let CompiledAction::ForwardAuth(a) = action {
                        out.push((format!("{owner} rule {}", i + 1), Arc::clone(a)));
                    }
                }
            }
        }
        out
    }

    /// The compiled `[stick_tables]`.
    pub fn stick_tables(&self) -> &BTreeMap<String, StickSpec> {
        &self.data.tables
    }

    /// Entries in this policy's ASN cache, when the config has `[asn]`.
    pub fn asn_cache_len(&self) -> Option<usize> {
        self.data.asn.as_ref().map(|a| a.cache.len())
    }

    pub fn evaluate(
        &self,
        listener: &str,
        req: &RequestFacts,
        counters: &dyn Counters,
    ) -> Decision {
        self.run(listener, req, counters, None).0
    }

    /// Like `evaluate`, with one trace line per rule evaluated and a final
    /// `decision:` line.
    pub fn explain(
        &self,
        listener: &str,
        req: &RequestFacts,
        counters: &dyn Counters,
    ) -> (Decision, Vec<String>) {
        let (d, trace, _) = self.explain_with_rate_rules(listener, req, counters);
        (d, trace)
    }

    /// Like `explain`, and third the rules the walk reached whose match holds a `rate`
    /// matcher at any depth, labelled as the trace labels them (`listener web rule 1`),
    /// once each and in walk order. A caller that explains without live counters uses it
    /// to say which rules it could not judge.
    pub fn explain_with_rate_rules(
        &self,
        listener: &str,
        req: &RequestFacts,
        counters: &dyn Counters,
    ) -> (Decision, Vec<String>, Vec<String>) {
        let mut trace = Vec::new();
        let (d, rate_rules) = self.run(listener, req, counters, Some(&mut trace));
        (d, trace, rate_rules)
    }

    fn run(
        &self,
        listener: &str,
        req: &RequestFacts,
        counters: &dyn Counters,
        trace: Option<&mut Vec<String>>,
    ) -> (Decision, Vec<String>) {
        let mut w = Walk {
            state: EvalState {
                client_ip: req.peer_ip,
                vars: BTreeMap::new(),
            },
            ops: Vec::new(),
            payment: None,
            auth: None,
            counters,
            tracks: Vec::new(),
            tracked: BTreeMap::new(),
            limit: None,
            rate_matched: false,
            ambiguous: false,
            real_ip_header: false,
            real_ip_unusable: false,
            trace,
            rate_rules: Vec::new(),
        };
        let Some(l) = self.listeners.get(listener) else {
            // An unknown listener name is a caller bug; answer 404 rather than panic.
            let outcome = not_found();
            if let Some(t) = w.trace.as_deref_mut() {
                t.push(format!("listener {listener}: unknown listener"));
                t.push(format!("decision: {outcome}"));
            }
            let decision = Decision {
                outcome,
                payment: None,
                auth: None,
                client_ip: w.state.client_ip,
                request_ops: w.ops,
                response_ops: Vec::new(),
                tracks: Vec::new(),
                limited: None,
                ambiguous_path: false,
                real_ip_header: false,
                real_ip_unusable: false,
                site: None,
                skip_log: false,
            };
            return (decision, Vec::new());
        };

        let label = format!("listener {listener}");
        let chosen = match self.walk(&label, &l.rules, req, &mut w, true) {
            Some(Terminal::Outcome(o)) => Err(o),
            Some(Terminal::Site(s)) => Ok(Some(s)),
            None => Ok(l.default_site.clone()),
        };

        let mut response_ops = l.response.clone();
        // The site the request was routed to, whatever answers it from here on.
        let mut routed = None;
        let outcome = match chosen {
            Err(o) => o,
            Ok(None) => not_found(),
            Ok(Some(name)) => match self.sites.get(&name) {
                None => not_found(),
                Some(site) => {
                    routed = Some((name.clone(), site));
                    response_ops.extend(site.response.iter().cloned());
                    let label = format!("site {name}");
                    match self.walk(&label, &site.rules, req, &mut w, false) {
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
        // A handler stands where the upstream would: its answer gets every response op.
        // anvil's other answers get only the `always` ones.
        if !matches!(outcome, Outcome::Proxy { .. } | Outcome::Handler { .. }) {
            response_ops.retain(|op| matches!(op, ResponseOp::Set { always: true, .. }));
        }
        // A denied request is always logged: `deny` takes any status from 200, so a status
        // test on the finished line could not tell a `deny 204` from a health check.
        // So is one the payment gate ran on: a charge, or a demand for one, leaves a line.
        let denied = matches!(outcome, Outcome::Deny { .. } | Outcome::Tarpit { .. });
        let skipped_by = match &routed {
            Some((_, site)) if !denied && !w.rate_matched && w.payment.is_none() => {
                site.skip_prefix(req.path)
            }
            _ => None,
        };
        if let Some(t) = w.trace.as_deref_mut() {
            t.push(format!("decision: {outcome}"));
            // Only for a site with a file, so every other config explains as before.
            if let Some((_, site)) = &routed
                && let Some(file) = &site.log_file
            {
                let file = file.display();
                t.push(match skipped_by {
                    None => format!("access log: {file}"),
                    Some(p) => format!(
                        "access log: {file}; not written when {SKIP_WHEN} (path_prefix {:?})",
                        p.written
                    ),
                });
            }
        }
        let skip_log = skipped_by.is_some();
        // A denied request is denied, not charged.
        let payment = match outcome {
            Outcome::Deny { .. } | Outcome::Tarpit { .. } => None,
            _ => w.payment,
        };
        let limited = match (&outcome, &w.limit) {
            // A refusal is not a limit, whatever rate matchers ran before it.
            _ if w.ambiguous => None,
            (Outcome::Deny { .. } | Outcome::Tarpit { .. }, Some((table, counter))) => self
                .data
                .tables
                .get(table)
                .map(|spec| crate::stick::Limited {
                    table: table.clone(),
                    counter_label: counter.label(),
                    retry_after: Some(retry_after(spec, *counter)),
                }),
            _ => None,
        };
        // A refusal needs no permission and costs no subrequest. Every other outcome of a
        // request a `forward_auth` rule applied to carries the mark: the gate, not this
        // walk, is what refuses it.
        let auth = match outcome {
            Outcome::Deny { .. } | Outcome::Tarpit { .. } => None,
            _ => w.auth,
        };
        let decision = Decision {
            outcome,
            payment,
            auth,
            client_ip: w.state.client_ip,
            request_ops: w.ops,
            response_ops,
            tracks: w.tracks,
            limited,
            ambiguous_path: w.ambiguous,
            real_ip_header: w.real_ip_header,
            real_ip_unusable: w.real_ip_unusable,
            site: routed.map(|(name, _)| name),
            skip_log,
        };
        (decision, w.rate_rules)
    }

    /// Walk one phase's rules. Returns the terminal action, if any.
    fn walk(
        &self,
        label: &str,
        rules: &[CompiledRule],
        req: &RequestFacts,
        w: &mut Walk,
        listener_phase: bool,
    ) -> Option<Terminal> {
        for (i, rule) in rules.iter().enumerate() {
            // Noted as soon as the walk reaches the rule, whatever it then decides.
            if w.trace.is_some() && rule.matcher.has_rate() {
                w.rate_rules.push(format!("{label} rule {}", i + 1));
            }
            let env = LiveRate {
                tables: &self.data.tables,
                counters: w.counters,
                headers: req.headers,
                state: &w.state,
                tracks: &w.tracks,
                tracked: &w.tracked,
                hits: Default::default(),
                any_true: Default::default(),
            };
            // `explain` reads the ASN cache without changing it.
            let read_only = w.trace.is_some();
            let hit = rule.matcher.matches_with(
                req.path.decoded(),
                req,
                &w.state,
                &self.data,
                &env,
                read_only,
            );
            // Ruling R6: with `;` in the path, a rule that reads the path is also
            // evaluated on the path with each segment's `;` parameters removed, as a Java
            // backend routes it. If the views disagree, no answer is safe: refuse before
            // the rule's actions run. The second evaluation's rate hits are dropped, so
            // a limit counts once. Without `;`, or for a rule that never reads the path,
            // the rule is evaluated once.
            if let Some(unparamed) = req.path.unparamed()
                && rule.matcher.reads_path()
            {
                let mark = env.mark();
                let other = rule
                    .matcher
                    .matches_with(unparamed, req, &w.state, &self.data, &env, read_only);
                env.reset(mark);
                if other != hit {
                    w.ambiguous = true;
                    if let Some(t) = w.trace.as_deref_mut() {
                        t.push(format!(
                            "{label} rule {}: ambiguous path parameters (the path with and \
                             without `;` parameters disagree), refused",
                            i + 1
                        ));
                    }
                    return Some(Terminal::Outcome(Outcome::Deny {
                        status: StatusCode::BAD_REQUEST,
                    }));
                }
            }
            // Read before the rule is judged: a throttle under `not`, or in a rule that
            // then does not match, still leaves its requests their lines.
            w.rate_matched |= env.any_true.get();
            let last_hit = env.hits.into_inner().pop();
            if !hit {
                if let Some(t) = w.trace.as_deref_mut() {
                    t.push(format!("{label} rule {}: no match", i + 1));
                }
                continue;
            }
            // Effects of a rule that turns out not to apply are rolled back.
            let saved = (
                w.state.client_ip,
                w.state.vars.clone(),
                w.ops.len(),
                w.payment.clone(),
                w.auth.clone(),
                w.tracks.len(),
                w.tracked.clone(),
                w.limit.clone(),
                w.real_ip_header,
                w.real_ip_unusable,
            );
            if last_hit.is_some() {
                w.limit = last_hit;
            }
            let result = self.apply(rule, req, w, listener_phase);
            if let Some(t) = w.trace.as_deref_mut() {
                let verdict = match result {
                    RuleResult::Skipped => "matched, map miss, skipped",
                    RuleResult::Continue | RuleResult::Done(_) => "matched",
                };
                t.push(format!("{label} rule {}: {verdict}", i + 1));
            }
            match result {
                RuleResult::Continue => {}
                RuleResult::Done(t) => return Some(t),
                RuleResult::Skipped => {
                    w.state.client_ip = saved.0;
                    w.state.vars = saved.1;
                    w.ops.truncate(saved.2);
                    w.payment = saved.3;
                    w.auth = saved.4;
                    w.tracks.truncate(saved.5);
                    w.tracked = saved.6;
                    w.limit = saved.7;
                    w.real_ip_header = saved.8;
                    w.real_ip_unusable = saved.9;
                }
            }
        }
        None
    }

    fn apply(
        &self,
        rule: &CompiledRule,
        req: &RequestFacts,
        w: &mut Walk,
        listener_phase: bool,
    ) -> RuleResult {
        let (state, ops) = (&mut w.state, &mut w.ops);
        let tables = &self.data.tables;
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
                CompiledAction::X402(p) => w.payment = Some(p.clone()),
                CompiledAction::Track(table) => {
                    if !w.tracked.contains_key(table)
                        && let Some(key) = tables
                            .get(table)
                            .and_then(|spec| spec.build_key(req.headers, state))
                    {
                        w.tracked.insert(table.clone(), key.clone());
                        w.tracks.push(Track {
                            table: table.clone(),
                            key,
                            kind: TrackKind::Request,
                        });
                    }
                }
                CompiledAction::IncGpc { table, index } => {
                    let key = w.tracked.get(table).cloned().or_else(|| {
                        tables
                            .get(table)
                            .and_then(|spec| spec.build_key(req.headers, state))
                    });
                    if let Some(key) = key {
                        w.tracks.push(Track {
                            table: table.clone(),
                            key,
                            kind: TrackKind::Gpc(*index),
                        });
                    }
                }
                CompiledAction::Tarpit { status, delay } => {
                    return RuleResult::Done(Terminal::Outcome(Outcome::Tarpit {
                        status: *status,
                        delay: *delay,
                    }));
                }
                CompiledAction::SetRealIp { list, header } => {
                    if let Some(stopped) = self.real_ip(list, header, req, state) {
                        w.real_ip_header = true;
                        w.real_ip_unusable |= stopped;
                    }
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
                        location: t.render_location(req, state),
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
                CompiledAction::Handler(name) => {
                    return RuleResult::Done(Terminal::Outcome(Outcome::Handler {
                        name: name.clone(),
                    }));
                }
                // Not terminal: the walk goes on and decides the outcome. The mark is what
                // keeps the request closed, so it is set here, before any later action or
                // rule can answer.
                CompiledAction::ForwardAuth(a) => w.auth = Some(mark_auth(w.auth.take(), a)),
                // `site` in a site rule and `proxy` in a listener rule are not
                // allowed; the full validation pass rejects them.
                CompiledAction::Site(_)
                | CompiledAction::SiteFromMap(_)
                | CompiledAction::Proxy(_) => {}
            }
        }
        RuleResult::Continue
    }

    /// Sets the client address from `header` when the peer is in `list`. Every value of
    /// the header is one list, read from the right: each proxy appends the address it
    /// saw, so the client is the first entry that is not in `list` (the leftmost when all
    /// are). Entries to its left are the client's own words and are never read. Reading
    /// also stops at an entry that is no address, keeping the last proxy named.
    ///
    /// `None` when the peer is not in `list` or the header is absent; otherwise whether
    /// reading stopped at an entry that is no address.
    fn real_ip(
        &self,
        list: &str,
        header: &HeaderName,
        req: &RequestFacts,
        state: &mut EvalState,
    ) -> Option<bool> {
        let Some(CompiledList::Cidrs(nets)) = self.data.lists.get(list) else {
            return None;
        };
        if !in_nets(nets, state.client_ip) || !req.headers.contains_key(header) {
            return None;
        }
        // Split as bytes: what is left of the client must not spoil the whole value.
        let entries = req
            .headers
            .get_all(header)
            .iter()
            .rev()
            .flat_map(|v| v.as_bytes().rsplit(|b| *b == b','));
        let (mut named, mut stopped) = (None, false);
        for entry in entries {
            let Some(ip) = std::str::from_utf8(entry)
                .ok()
                .and_then(|s| s.trim().parse::<IpAddr>().ok())
            else {
                stopped = true;
                break;
            };
            let ip = ip.to_canonical();
            named = Some(ip);
            if !in_nets(nets, ip) {
                break;
            }
        }
        if let Some(ip) = named {
            state.client_ip = ip;
        }
        Some(stopped)
    }
}

/// The mark after one more `forward_auth` action applied. The first action is the gate.
/// The same action again (the same compiled action, or one equal to it in every field)
/// changes nothing. A different one is a conflict, and a conflict stays one: an action
/// never replaces another, so a later rule cannot swap or loosen an earlier rule's gate.
fn mark_auth(held: Option<AuthPlan>, action: &Arc<ForwardAuth>) -> AuthPlan {
    match held {
        None => AuthPlan::Gate(Arc::clone(action)),
        Some(AuthPlan::Gate(first)) if Arc::ptr_eq(&first, action) || *first == **action => {
            AuthPlan::Gate(first)
        }
        Some(AuthPlan::Gate(_) | AuthPlan::Conflict) => AuthPlan::Conflict,
    }
}

fn not_found() -> Outcome {
    Outcome::Respond {
        status: StatusCode::NOT_FOUND,
        content_type: None,
        body: String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn site_skipping(decoded: &str) -> CompiledSite {
        CompiledSite {
            upstream: None,
            rules: Vec::new(),
            response: Vec::new(),
            log_file: Some("/var/log/anvil/a.log".into()),
            skip: vec![SkipPrefix {
                written: decoded.to_owned(),
                decoded: decoded.to_owned(),
            }],
        }
    }

    /// The compiler refuses a `skip` prefix holding `;`, so only a hand-built site can
    /// carry one. Should one ever get through, the every-view loop still decides: the
    /// path without its parameters is `/healthz/x`, which is not under `/healthz;a`.
    #[test]
    fn a_skip_prefix_with_parameters_does_not_skip_on_one_view() {
        let site = site_skipping("/healthz;a");
        let path = NormalizedPath::parse("/healthz;a/x").unwrap();
        assert_eq!(path.decoded(), "/healthz;a/x");
        assert_eq!(path.unparamed(), Some("/healthz/x"));
        assert!(site.skip_prefix(&path).is_none());
        // The same site does skip a path that is under the prefix in its only view.
        let plain = site_skipping("/healthz");
        let under = NormalizedPath::parse("/healthz/x").unwrap();
        assert_eq!(
            plain.skip_prefix(&under).map(|p| p.decoded.as_str()),
            Some("/healthz")
        );
    }
}
