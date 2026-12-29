//! `http-request` and `http-response` lines.

use super::Mapper;
use super::cond::{
    Approximation, Condition, Conditions, State, Track, acls, host_expression, scoped,
};
use super::files::{CopiedKind, MAX_FILE_BYTES, data_lines, unique};
use super::regex;
use super::report::MARKER;
use super::report::Report;
use super::section::{Line, Setting, setting};
use super::values::{PROXY_OWNED, duration, header_name, int, literal, millis, one, string, table};
use crate::HaproxyConfig;
use std::collections::BTreeSet;
use toml::{Table, Value};

/// Spec 4.16: what a Lua service mapped by `--service` is. Security relevant: what the
/// script answered, or refused, is unknown.
const SERVICE_MAPPED: &str = "translated by operator mapping; the handler's behavior was not \
     compared with the Lua";

pub(crate) const RETRY_AFTER: &str =
    "anvil adds Retry-After to a 429 answered after a rate match, HAProxy does not";

/// One phase's anvil rules, in order, leaving out what could never run.
#[derive(Default)]
pub(crate) struct RuleList {
    pub rules: Vec<Table>,
    /// Matchers of rules that end evaluation, with their HAProxy line.
    terminal: Vec<(usize, Table)>,
}

/// Whether a matcher reads something a rule can change between evaluations.
fn reads_state(m: &Table) -> bool {
    m.iter().any(|(k, v)| match (k.as_str(), v) {
        ("src_ip" | "var" | "rate", _) => true,
        ("not", Value::Table(t)) => reads_state(t),
        ("all" | "any", Value::Array(a)) => a.iter().filter_map(Value::as_table).any(reads_state),
        _ => false,
    })
}

/// What an action does to the rules after it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    /// Ends evaluation (anvil's compiler refuses a rule that can no longer run).
    Terminal,
    /// A `site` from a map: a miss goes on.
    FromMap,
    /// Changes what a later matcher reads.
    State,
    Plain,
}

impl RuleList {
    /// The line that already handles everything `matcher` matches.
    pub fn covered(&self, matcher: &Table) -> Option<usize> {
        self.terminal
            .iter()
            .find(|(_, t)| t.is_empty() || t == matcher)
            .map(|(by, _)| *by)
    }

    /// Add the rule, or say which line already handles everything it matches. The same
    /// test `anvil validate` applies.
    pub fn push(
        &mut self,
        line: usize,
        matcher: Table,
        action: Table,
        kind: Kind,
    ) -> Result<(), usize> {
        if let Some(by) = self.covered(&matcher) {
            return Err(by);
        }
        if kind == Kind::State {
            self.terminal.retain(|(_, t)| !reads_state(t));
        }
        if kind == Kind::Terminal {
            self.terminal.push((line, matcher.clone()));
        }
        let rule = table([
            ("match", Value::Table(matcher)),
            ("then", Value::Array(vec![Value::Table(action)])),
        ]);
        self.rules.push(rule);
        Ok(())
    }

    /// The final answer where HAProxy would answer 503 and anvil 404.
    pub fn unavailable(&mut self) {
        // Already handled when every request has an end.
        let _ = self.push(0, Table::new(), respond_503(), Kind::Terminal);
    }
}

/// The action that fails closed where HAProxy's answer cannot be given.
pub(crate) fn respond_503() -> Table {
    one("respond", Value::Table(table([("status", int(503))])))
}

/// A translated action, before it joins the rules.
struct Action {
    /// Empty when anvil does what the rule does without one.
    value: Table,
    kind: Kind,
    effect: Effect,
    /// Lines the action reads besides its own.
    reads: Vec<usize>,
    /// A `deny`, `tarpit` or `return` of 400 or more, and with which status.
    refuses: Option<u16>,
    /// How the action itself differs, and whether that is security relevant.
    approximations: Vec<(bool, &'static str)>,
    /// How the action differs when the rule has a condition, and whether that is
    /// security relevant: anvil does part of it for every request.
    conditional: Option<(bool, &'static str)>,
    /// Sets X-Forwarded-For to the client address.
    forwards_src: bool,
    /// Sets a header to the client address (`%[src]`).
    reads_src: bool,
    /// The `[trusted_proxies]` entry a `set_real_ip` names, by name.
    trusted: Option<(String, Table)>,
    notes: Vec<&'static str>,
    /// Behaviour notes for the whole config, given once.
    config_notes: Vec<&'static str>,
    /// The variable this rule sets from the Host.
    host_var: Option<String>,
    /// The Lua service a `--service` maps this rule's handler from.
    service: Option<String>,
}

enum Effect {
    None,
    /// Later conditions would see the new value.
    Header(String),
    Track(u8, String),
}

impl Action {
    fn new(value: Table, kind: Kind) -> Action {
        Action {
            value,
            kind,
            effect: Effect::None,
            reads: Vec::new(),
            refuses: None,
            approximations: Vec::new(),
            conditional: None,
            forwards_src: false,
            reads_src: false,
            trusted: None,
            notes: Vec::new(),
            config_notes: Vec::new(),
            host_var: None,
            service: None,
        }
    }

    /// What anvil does without a rule.
    fn nothing(effect: Effect) -> Action {
        let mut action = Action::new(Table::new(), Kind::Plain);
        action.effect = effect;
        action
    }
}

/// What the whole config says about the rules of sections 4.9 and 4.10 of the design.
#[derive(Debug, Default)]
pub(crate) struct Idioms {
    /// Variables whose every writer is an unconditional `http-request set-var(<v>)` of
    /// the Host, and that nothing else (Lua included) could set.
    host_vars: BTreeSet<String>,
    /// Variables an `http-request set-var` sets from the client's X-Forwarded-For.
    xff_vars: BTreeSet<String>,
    /// What else in the configuration can set a variable: Lua or an SPOE agent.
    scripted: Option<&'static str>,
}

/// A Lua directive, or a word using a Lua action, fetch, converter or service, all
/// named `lua.<name>`.
pub(crate) fn lua_word(word: &str) -> bool {
    matches!(
        word,
        "lua-load" | "lua-load-per-thread" | "lua-prepend-path"
    ) || word
        .split(|c: char| !(c.is_ascii_alphanumeric() || "._-".contains(c)))
        .any(|part| part.starts_with("lua."))
}

/// The variable a word sets or clears, as in `set-var(txn.a)` or
/// `do-resolve(txn.a,dns)`.
fn written_var(word: &str) -> Option<&str> {
    ["set-var(", "set-var-fmt(", "unset-var(", "do-resolve("]
        .iter()
        .find_map(|p| word.strip_prefix(p))
        .map(|rest| rest.split([',', ')']).next().unwrap_or(""))
}

impl Idioms {
    pub fn new(cfg: &HaproxyConfig) -> Idioms {
        let mut out = Idioms::default();
        let directives = cfg.sections.iter().flat_map(|s| &s.directives);
        let mut writers: std::collections::BTreeMap<&str, bool> = Default::default();
        let (mut lua, mut spoe) = (false, false);
        for d in directives {
            let words = || std::iter::once(&d.name).chain(&d.args);
            lua |= words().any(|w| lua_word(w));
            spoe |= (d.name == "filter" && d.args.first().is_some_and(|a| a == "spoe"))
                || words().any(|w| w == "send-spoe-group");
            for (i, word) in d.args.iter().enumerate() {
                let Some(var) = written_var(word) else {
                    continue;
                };
                let set = d.name == "http-request" && i == 0 && *word == format!("set-var({var})");
                let from_host = set && d.args.len() == 2 && host_expression(&d.args[1]);
                *writers.entry(var).or_insert(true) &= from_host;
                // Any writer at all, with any option, in any ruleset.
                if d.args[i + 1..]
                    .iter()
                    .any(|w| w.to_ascii_lowercase().contains("x-forwarded-for"))
                {
                    out.xff_vars.insert(var.to_string());
                }
            }
        }
        out.scripted = match (lua, spoe) {
            (true, _) => Some("Lua"),
            (false, true) => Some("an SPOE agent"),
            (false, false) => None,
        };
        if out.scripted.is_none() {
            out.host_vars = writers
                .into_iter()
                .filter(|(var, host)| *host && scoped(var))
                .map(|(var, _)| var.to_string())
                .collect();
        }
        out
    }
}

/// What holds for the rules being translated, from the listeners that reach them.
#[derive(Debug, Clone, Default)]
pub(crate) struct Chain {
    /// An earlier rule sets X-Forwarded-For from `%[src]` on every way to here.
    pub xff: bool,
    /// Host variables an earlier rule set for every request that reaches here.
    pub host_set: BTreeSet<String>,
    /// An earlier rule, on some way to here, reads the client address.
    pub src_read: bool,
    /// The line of a translated `set-src` before here, on some way to here.
    pub real_ip: Option<usize>,
    /// X-Forwarded-For is set, by such a rule or a plain `option forwardfor`, on every
    /// way to here.
    pub covered: bool,
    /// The first rule setting or removing X-Forwarded-For, on some way to here.
    pub xff_rule: Option<usize>,
}

/// Whether a word reads the client address: a `src` fetch or criterion, `%[src]`, a
/// stick counter or the tracking that fills one.
fn src_word(word: &str) -> bool {
    let w = word.trim_start_matches('!');
    let counter = w
        .strip_prefix("sc")
        .is_some_and(|r| r.starts_with('_') || r.starts_with(|c: char| c.is_ascii_digit()));
    w == "src"
        || w.starts_with("src_")
        || w.starts_with("src,")
        || w.contains("%[src")
        || w.contains("32+src")
        || w.starts_with("track-sc")
        || w.starts_with("table_")
        || counter
}

/// Whether the line, or an ACL its condition names, reads the client address.
pub(crate) fn reads_src(line: &Line, acls: &std::collections::BTreeMap<&str, Vec<Line>>) -> bool {
    line.args().iter().any(|w| {
        src_word(w)
            || acls
                .get(w.trim_start_matches('!'))
                .is_some_and(|ls| ls.iter().flat_map(|l| l.args()).any(|w| src_word(w)))
    })
}

/// What a translated `set-src` before which a rule reads the address notes.
pub(crate) const SET_SRC_FIRST: &str = "rules before this one see the proxy's address, as in \
     HAProxy; anvil's docs recommend set_real_ip first";

/// How anvil's `set_real_ip` reads the header otherwise than HAProxy's `hdr()`.
const REAL_IP_VALUE: &str = "both read every value of a repeated header or comma-separated \
     list from the right, but where HAProxy takes the last value, anvil skips the values that \
     are addresses in the trusted list (the proxies of the condition) and takes the first one \
     that is not, or the leftmost when all are; HAProxy also reads an IPv4 address written \
     with leading zeros or followed by other characters (\"192.0.2.1:443\"), which anvil \
     does not take: it stops there, keeping the last proxy named or else the peer's address. \
     HAProxy 2.4 and earlier change the connection's address, which then holds for the later \
     requests and HTTP/2 streams on that connection; since 2.5, as in anvil, it holds for one \
     request";

/// What a header set to `%[src]` after a translated set-src notes, with that line.
pub(crate) fn after_real_ip(line: usize) -> String {
    format!(
        "the address is the one the set-src on line {line} leaves: see that line for the \
         header values anvil reads otherwise (addresses of the trusted list are skipped) and \
         for HAProxy before 2.5, which keeps it for the whole connection"
    )
}

/// Once for the config when a `[trusted_proxies]` entry is written.
const TRUSTED_EXEMPT: &str = "a peer in a [trusted_proxies] list is exempt, on every \
     listener, from anvil's per-address connection cap ([global.limits] \
     max_connections_per_ip, set or default), and its requests whose header names no client \
     from an upstream's per-client share (max_requests_per_client); HAProxy has neither cap";

/// Why a `set-src` with another condition is not translated.
const REAL_IP_CONDITION: &str = "anvil trusts a header only from the addresses of a list: \
     only set-src hdr(<name>) if <acl>, with one ACL whose every line is src addresses or \
     -f files, is translated";

/// How `{host}` differs from the Host HAProxy copies.
const HOST: &str = "anvil's {host} is the Host in lower case, without its port or a trailing \
     dot, where HAProxy copies it as sent; a request without a Host gets 400 from anvil \
     before any rule, where HAProxy would leave the host empty";

/// How a redirect to the request's own URI differs.
const SLASHES: &str = "a path starting with \"//\" is sent back starting with one \"/\", where \
     HAProxy sends it as received, a Location naming another host (\"//evil.example/x\"), or, \
     in versions with its fix of November 2026, \"/.//evil.example/x\"";

/// What a 302, 303 or 307 from HAProxy carries that anvil's does not: a behaviour
/// note for the config, since it changes nothing about who is let through.
const CACHE_CONTROL: &str = "HAProxy adds Cache-Control: no-cache to a 302, 303 or 307 \
     redirect, anvil adds no Cache-Control";

const EMPTY_RETURN: &str =
    "anvil's answer carries Content-Type: text/plain; charset=utf-8, HAProxy's empty one none";

const XFF_CONDITIONAL: &str = "anvil sets X-Forwarded-For to the client address for every \
     request; where the condition does not hold HAProxy forwards what the client sent";

pub(crate) const XFF_SET_SRC: &str = "the configuration has a set-src, expect-proxy, \
     expect-netscaler-cip, accept-proxy or accept-netscaler-cip that is not translated: \
     HAProxy's %[src] may be an address other than anvil's client address at this rule";

/// Once for the config, where X-Forwarded-For is set from `%[src]` or by `option
/// forwardfor` on some ways only: `backends` are those reached on a way without either.
pub(crate) fn xff_some(backends: &[String]) -> String {
    let named = match backends {
        [one] => format!("backend {one}"),
        many => format!("backends {}", many.join(", ")),
    };
    format!(
        "on {named}, which neither a rule setting X-Forwarded-For nor option forwardfor \
         covers on every way to it, HAProxy passes the client's X-Forwarded-For through, \
         while anvil sends only the address it sees (after set_real_ip); an upstream that \
         trusted the passed value gets the proxy's view instead"
    )
}

const REAL_IP_CONDITIONAL: &str = "anvil sets X-Real-IP to the client address for every \
     request; where the condition does not hold HAProxy forwards what the client sent";

const CLIENT_XFF: &str = "anvil never forwards a client-supplied X-Forwarded-For; the upstream \
     will see only the real client address";

const CAPTURE: &str = "anvil logs Host in every access-log line";

const LOG_FORMAT: &str = "the value holds a log-format expression, which anvil cannot evaluate";
const SCRIPTED: &str = "in the configuration could set the variable, so anvil cannot read it \
     as the Host";
const HOST_CHANGED: &str = "an earlier rule may change the Host this copies";
const PATH_CHANGED: &str = "an earlier rule may change the path this redirect carries";

/// The words before the condition, and the condition.
fn split_condition(words: &[String]) -> (&[String], &[String]) {
    let at = words
        .iter()
        .position(|w| w == "if" || w == "unless")
        .unwrap_or(words.len());
    words.split_at(at)
}

impl<'a> Mapper<'a> {
    /// The `http-request` lines of a proxy, inherited ones first, into `list`.
    pub(crate) fn requests(
        &mut self,
        section: &str,
        lines: &[Line<'a>],
        state: &mut State,
        list: &mut RuleList,
    ) {
        // What other directives change happens before or beside these rules.
        for l in lines {
            let benign = matches!(
                l.name(),
                "http-request" | "http-response" | "acl" | "server" | "use_backend"
            );
            if !benign {
                state.taint.changes(l.name(), l.args(), section);
            }
        }
        let acls = acls(lines);
        // tcp-request rules, and the monitor URI's answer, come before any http-request
        // rule.
        self.chain.src_read |= lines.iter().any(|l| {
            matches!(l.name(), "tcp-request" | "monitor" | "monitor-uri") && reads_src(l, &acls)
        });
        // The line of an untranslated rule that may stop the rules after it from running.
        let mut ended = None;
        if let Some(at) = super::forwardfor::xff_rule(lines, section) {
            self.chain.xff_rule.get_or_insert(at);
        }
        for line in lines.iter().filter(|l| l.name() == "http-request") {
            let src_read = self.chain.src_read;
            // A set-src's own condition reads the address it starts from.
            self.chain.src_read |= line.arg(0) != "set-src" && reads_src(line, &acls);
            // A rule emitted after such a one would also act on the requests it exempts.
            if let Some(at) = ended {
                let words = acls
                    .iter()
                    .filter(|(name, _)| {
                        line.args()
                            .iter()
                            .any(|w| w.trim_start_matches('!') == **name)
                    })
                    .flat_map(|(_, lines)| lines.iter().flat_map(|l| l.args().iter().cloned()))
                    .collect::<Vec<_>>();
                self.report.reject_with(
                    line,
                    format!(
                        "follows the untranslated rule on line {at}, which may end rule \
                         evaluation for some requests"
                    ),
                    &words,
                );
                state.taint.changes(line.name(), line.args(), section);
                unknown_verb(line, state);
                continue;
            }
            if line.bad.is_some() {
                state.taint.changes(line.name(), line.args(), section);
                unknown_verb(line, state);
                if may_end(line) {
                    ended = Some(line.d.line);
                }
                continue;
            }
            let (action_words, condition_words) = split_condition(line.args());
            let mut conditions = Conditions {
                acls: &acls,
                state,
                tables: &self.tables,
                files: &mut self.files,
                report: &mut self.report,
            };
            let read = conditions.read_by(condition_words);
            let condition = conditions.compile(condition_words);
            let result = if line.arg(0) == "set-src" {
                self.real_ip(action_words, condition_words, condition, state, src_read)
            } else {
                self.action(section, lines, action_words, state)
                    .and_then(|a| Ok((a, condition?)))
            };
            match result {
                Ok((action, condition)) => {
                    if let Effect::Track(slot, table) = &action.effect {
                        let track = Track {
                            table: table.clone(),
                            always: condition.matcher.is_empty(),
                        };
                        state.tracks.insert(*slot, track);
                    }
                    let emits = !action.value.is_empty();
                    let placed = if emits {
                        list.push(
                            line.d.line,
                            condition.matcher.clone(),
                            action.value,
                            action.kind,
                        )
                    } else {
                        list.covered(&condition.matcher).map_or(Ok(()), Err)
                    };
                    // Accounted once every reader of the variable is known.
                    let deferred = placed.is_ok() && action.host_var.is_some();
                    match placed {
                        Ok(()) => {
                            if let Effect::Header(name) = action.effect {
                                state.taint.headers.insert(name);
                            }
                            if let Some(var) = action.host_var {
                                // anvil has no such variable for a condition to read.
                                state.taint.vars.insert(var.clone());
                                self.chain.host_set.insert(var.clone());
                                self.host_writers.insert(line.d.line, (*line, var));
                            }
                            for used in action.reads {
                                self.report.translated.insert(used);
                            }
                            if emits {
                                self.approximations(line, &condition, action.refuses.is_some());
                            }
                            // What anvil does without a rule it does whatever the condition.
                            if let Some((security, how)) = action.conditional
                                && !condition.matcher.is_empty()
                            {
                                self.report.approximate(line, security, how);
                            }
                            if action.forwards_src {
                                self.chain.xff = true;
                                self.xff_line.get_or_insert(*line);
                            }
                            if action.reads_src || reads_src(line, &acls) {
                                let header = action.reads_src;
                                self.src_readers.push((*line, self.chain.real_ip, header));
                            }
                            if let Some(lua) = action.service {
                                self.services_used.insert(line.d.line, lua);
                            }
                            if let Some((name, def)) = action.trusted {
                                self.trusted.insert(name, Value::Table(def));
                                self.real_ip_lines.insert(line.d.line);
                                self.chain.real_ip = Some(line.d.line);
                            }
                            for (security, how) in action.approximations {
                                self.report.approximate(line, security, how);
                            }
                            for note in action.notes {
                                self.report.note(line.d.line, note);
                            }
                            for note in action.config_notes {
                                self.report.note(0, note);
                            }
                            state.rated |= condition
                                .approximations
                                .iter()
                                .any(|(a, _)| *a == Approximation::Rate);
                            if action.refuses == Some(429) {
                                if state.rated {
                                    self.report.approximate(line, false, RETRY_AFTER);
                                } else {
                                    self.unrated_429.push(*line);
                                }
                            }
                        }
                        Err(by) => self.unreachable(line, by),
                    }
                    if !deferred {
                        self.used(line, &condition);
                    }
                }
                Err(mut why) => {
                    if line.arg(0) == "allow" {
                        why = "anvil has no allow, which ends http-request evaluation for the \
                               requests it matches, so no later rule of this list is translated"
                            .to_string();
                    }
                    self.report.reject_with(line, why, &read);
                    state.taint.changes(line.name(), line.args(), section);
                    unknown_verb(line, state);
                    if may_end(line) {
                        ended = Some(line.d.line);
                    }
                }
            }
        }
        // In a frontend, every rule comes before the backend's (a set-src's own
        // condition reads the address it starts from).
        self.chain.src_read |= lines.iter().any(|l| {
            let own = l.name() == "http-request" && l.arg(0) == "set-src";
            !own && !matches!(l.name(), "acl" | "http-response") && reads_src(l, &acls)
        });
    }

    /// `set-src hdr(<h>) if <acl>`, where every line of the ACL is `src` addresses or
    /// files: `set_real_ip` with a trusted proxy holding exactly HAProxy's addresses, so
    /// the header is read from those peers only. `condition` is the ACL compiled.
    fn real_ip(
        &mut self,
        words: &[String],
        condition_words: &[String],
        condition: Result<Condition, String>,
        state: &State,
        src_read: bool,
    ) -> Result<(Action, Condition), String> {
        let acl = match condition_words {
            [keyword, name] if keyword == "if" && !name.starts_with(['!', '{']) => name,
            _ => return Err(REAL_IP_CONDITION.to_string()),
        };
        let name_ok = acl
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || "-_.:".contains(c));
        if !name_ok {
            return Err(
                "HAProxy refuses the ACL name, which holds a character other than letters, \
                 digits, \"-\", \"_\", \".\" and \":\""
                    .to_string(),
            );
        }
        let [_, fetch] = words else {
            return Err("set-src takes one expression".to_string());
        };
        let header = fetch
            .strip_prefix("hdr(")
            .or_else(|| fetch.strip_prefix("req.hdr("))
            .and_then(|f| f.strip_suffix(')'))
            .filter(|h| !h.contains(['(', ')']))
            .ok_or(
                "anvil's set_real_ip takes the address from one header as hdr(<name>) gives \
                 it; this fetch or converter has no equivalent",
            )?;
        if header.contains(',') {
            return Err("anvil's set_real_ip has no header occurrence argument".to_string());
        }
        let header = header_name(header).ok_or("the header name is not a valid HTTP token")?;
        if header == "host" {
            return Err(
                "anvil's Host may come from the request target or HTTP/2's :authority, which \
                 hdr(host) reads otherwise"
                    .to_string(),
            );
        }
        if state.taint.header(&header) {
            return Err(
                "an earlier rule may change the header, which anvil's set_real_ip reads as \
                 the client sent it"
                    .to_string(),
            );
        }
        let condition = condition?;
        // Each line is `src_ip = "@<list>"` or `src_ip = [<cidrs>]`.
        let sources: Option<Vec<&Value>> = match condition.matcher.iter().next() {
            _ if condition.matcher.len() != 1 || !condition.approximations.is_empty() => None,
            Some((key, v)) if key == "src_ip" => Some(vec![v]),
            Some((key, Value::Array(any))) if key == "any" => any
                .iter()
                .map(|m| {
                    m.as_table()
                        .filter(|t| t.len() == 1)
                        .and_then(|t| t.get("src_ip"))
                })
                .collect(),
            _ => None,
        };
        let mut sources = sources.ok_or(
            "the ACL holds more than src addresses, and anvil trusts a header from a list of \
             addresses only",
        )?;
        // The same file named twice is one source.
        let mut seen = Vec::new();
        sources.retain(|v| {
            let new = !seen.contains(v);
            seen.push(*v);
            new
        });
        let list = match sources.as_slice() {
            [Value::String(r)] if r.starts_with('@') => r[1..].to_string(),
            _ => {
                let (mut entries, mut once) = (Vec::new(), BTreeSet::new());
                let mut bytes = MARKER.len();
                let mut add = |entry: &str| -> Result<(), String> {
                    if once.insert(entry.to_string()) {
                        bytes += entry.len() + 1;
                        if bytes as u64 > MAX_FILE_BYTES {
                            return Err("the addresses of the ACL's lines and files together \
                                        come to more than 4 MiB, the most written in one list"
                                .to_string());
                        }
                        entries.push(entry.to_string());
                    }
                    Ok(())
                };
                for v in sources {
                    match v {
                        Value::String(r) => {
                            let file = self
                                .files
                                .copied
                                .iter()
                                .find(|f| r.strip_prefix('@') == Some(f.name.as_str()))
                                .ok_or("the ACL's list file is not translated")?;
                            // Not written unless something else names it.
                            self.merged_from.insert(file.name.clone());
                            for (_, e) in data_lines(&file.contents) {
                                add(e)?;
                            }
                        }
                        Value::Array(a) => {
                            for e in a.iter().filter_map(Value::as_str) {
                                add(e)?;
                            }
                        }
                        _ => return Err("the ACL's addresses are not translated".to_string()),
                    }
                }
                let source = std::path::PathBuf::from(format!("{acl}.lst"));
                self.files.add(source, CopiedKind::CidrList, &entries)
            }
        };
        let def = table([("list", string(&list)), ("header", string(&header))]);
        let existing = self
            .trusted
            .iter()
            .find(|(_, v)| v.as_table() == Some(&def))
            .map(|(k, _)| k.clone());
        let name = existing.unwrap_or_else(|| {
            unique(acl, |n| {
                self.trusted.keys().any(|k| k.eq_ignore_ascii_case(n))
            })
        });
        let mut action = Action::new(one("set_real_ip", string(&name)), Kind::State);
        action.trusted = Some((name, def));
        action.approximations.push((true, REAL_IP_VALUE));
        action.config_notes.push(TRUSTED_EXEMPT);
        if src_read {
            action.notes.push(SET_SRC_FIRST);
        }
        let condition = Condition {
            matcher: Table::new(),
            used: condition.used,
            approximations: Vec::new(),
        };
        Ok((action, condition))
    }

    /// Mark a translated rule and what its condition reads.
    pub(crate) fn used(&mut self, line: &Line, condition: &Condition) {
        self.report.done(line);
        for used in &condition.used {
            self.report.translated.insert(*used);
        }
    }

    /// Report how an emitted rule's condition differs. `refuses`: the rule denies or
    /// tarpits, so matching more requests than HAProxy only refuses more.
    pub(crate) fn approximations(&mut self, line: &Line, condition: &Condition, refuses: bool) {
        let rated = condition
            .approximations
            .iter()
            .any(|(a, _)| *a == Approximation::Rate);
        self.rate_routed |= rated && line.name() == "use_backend";
        let mut how = Vec::new();
        let mut security = false;
        for (approximation, negated) in &condition.approximations {
            security |= !refuses
                || *approximation == Approximation::Rate
                || approximation.holds_less(*negated);
            let text = approximation.how();
            if !how.contains(&text) {
                how.push(text);
            }
        }
        if !how.is_empty() {
            self.report.approximate(line, security, &how.join("; "));
        }
    }

    pub(crate) fn unreachable(&mut self, line: &Line, by: usize) {
        self.report.note(
            line.d.line,
            format!(
                "never reached, here or in HAProxy: line {by} already handles every request \
                 it matches, so no rule is emitted"
            ),
        );
    }

    fn action(
        &mut self,
        section: &str,
        lines: &[Line<'a>],
        words: &[String],
        state: &State,
    ) -> Result<Action, String> {
        let words: Vec<&str> = words.iter().map(String::as_str).collect();
        let (verb, args) = words.split_first().ok_or("the rule has no action")?;
        let status = |args: &[&str], default: u16| -> Option<u16> {
            match args {
                [] => Some(default),
                ["deny_status" | "status", n] => n.parse().ok(),
                _ => None,
            }
        };
        match (*verb, args) {
            ("deny", _) => {
                let s = status(args, 403)
                    .filter(|s| (200..=599).contains(s))
                    .ok_or("anvil's deny takes a status from 200 to 599 and nothing else")?;
                let mut action = Action::new(one("deny", int(s.into())), Kind::Terminal);
                action.refuses = Some(s);
                Ok(action)
            }
            ("tarpit", _) => {
                let s = status(args, 500)
                    .filter(|s| (400..=599).contains(s))
                    .ok_or("anvil's tarpit takes a status from 400 to 599 and nothing else")?;
                let (delay, from) = self.tarpit_delay(lines)?;
                let tarpit = table([("status", int(s.into())), ("delay", duration(delay))]);
                let mut action = Action::new(one("tarpit", Value::Table(tarpit)), Kind::Terminal);
                // `timeout connect` has a second meaning, which is not translated.
                action.reads.extend(from);
                action.refuses = Some(s);
                action.approximations.push((
                    true,
                    "anvil holds at most [global.limits] max_tarpit (1024) tarpitted requests \
                     and answers further ones at once",
                ));
                Ok(action)
            }
            ("redirect", _) => self.redirect(args, state),
            ("use-service", [lua]) if lua.starts_with("lua.") => self.service(&lua[4..]),
            ("return", _) => respond(args),
            ("capture", [fetch, "len", n])
                if host_expression(fetch) && n.parse::<u16>().is_ok() =>
            {
                let mut action = Action::nothing(Effect::None);
                action.notes.push(CAPTURE);
                Ok(action)
            }
            ("set-header", [name, value]) => {
                let name = rewritable(name)?;
                if let Some(action) = self.forwarding(&name, value)? {
                    return Ok(action);
                }

                let (value, host) = self.template(value, state, false)?;
                let set = table([("name", string(&name)), ("value", string(value))]);
                let mut action = Action::new(one("set_header", Value::Table(set)), Kind::Plain);
                action.effect = Effect::Header(name);
                if host {
                    action.approximations.push((false, HOST));
                }
                Ok(action)
            }
            ("del-header", [name]) => {
                let name = rewritable(name)?;
                if name == "host" {
                    return Err("anvil always sends a Host header upstream".to_string());
                }
                let mut action = Action::new(one("del_header", string(&name)), Kind::Plain);
                action.effect = Effect::Header(name);
                Ok(action)
            }
            _ if verb.starts_with("set-var(") => {
                let name = verb
                    .strip_prefix("set-var(")
                    .and_then(|v| v.strip_suffix(')'))
                    .filter(|v| scoped(v))
                    .ok_or("only txn and req variables without options are translated")?;
                if let [fetch] = args
                    && host_expression(fetch)
                    && let Some(who) = self.idioms.scripted
                {
                    return Err(format!("{who} {SCRIPTED}"));
                }
                if let [fetch] = args
                    && host_expression(fetch)
                    && self.idioms.host_vars.contains(name)
                {
                    if state.taint.header("host") {
                        return Err(HOST_CHANGED.to_string());
                    }
                    let mut action = Action::nothing(Effect::None);
                    action.host_var = Some(name.to_string());
                    return Ok(action);
                }
                let value = match args {
                    [e] => e.strip_prefix("str(").and_then(|e| e.strip_suffix(')')),
                    _ => None,
                }
                .filter(|v| !v.contains([',', '(', ')', '"', '\'', '\\']))
                .ok_or("only a literal str(...) value can be set")?;
                let set = table([("name", string(name)), ("value", string(literal(value)?))]);
                Ok(Action::new(one("set_var", Value::Table(set)), Kind::State))
            }
            _ if verb.starts_with("track-sc") => self.track(section, verb, args, state),
            _ => Err("anvil has no equivalent of this action or of its arguments".to_string()),
        }
    }

    /// A header set to exactly `%[src]`: `{src_ip}`, at the rule's place, since anvil sets
    /// its own X-Forwarded-For and X-Real-IP before any rule and an earlier rule may have
    /// changed them. An X-Forwarded-For carrying the client's own value is refused.
    /// `None`: an ordinary header.
    fn forwarding(&self, name: &str, value: &str) -> Result<Option<Action>, String> {
        if value == "%[src]" {
            let set = table([("name", string(name)), ("value", string("{src_ip}"))]);
            let mut action = Action::new(one("set_header", Value::Table(set)), Kind::Plain);
            action.effect = Effect::Header(name.to_string());
            // anvil sets these two itself before any rule.
            action.conditional = match name {
                "x-forwarded-for" => Some((true, XFF_CONDITIONAL)),
                "x-real-ip" => Some((true, REAL_IP_CONDITIONAL)),
                _ => None,
            };
            action.forwards_src = name == "x-forwarded-for";
            // Settled once every set-src is known to be translated or not.
            action.reads_src = true;
            return Ok(Some(action));
        }
        if name != "x-forwarded-for" {
            return Ok(None);
        }
        // Any fetch of the header (`hdr`, `fhdr`, with an occurrence or a converter), or
        // a variable set from it; with or without the client address after it.
        let client = expressions(value).any(|e| {
            let e = e.to_ascii_lowercase();
            e.contains("x-forwarded-for")
                || self.idioms.xff_vars.iter().any(|v| {
                    e.strip_prefix(&format!("var({})", v.to_ascii_lowercase()))
                        .is_some_and(|rest| rest.is_empty() || rest.starts_with(','))
                        || e.starts_with(&format!("var({},", v.to_ascii_lowercase()))
                })
        });
        if client {
            return Err(CLIENT_XFF.to_string());
        }
        Ok(None)
    }

    /// `value`, a log-format string, as an anvil template: braces escaped, and each
    /// `%[...]` that is the Host, or a variable set from it, as `{host}`. Whether
    /// `{host}` is used comes second. In a `response` only such a variable can be.
    fn template(
        &self,
        value: &str,
        state: &State,
        response: bool,
    ) -> Result<(String, bool), &'static str> {
        if value.is_empty() || value.trim() != value {
            return Err("the value is empty or has surrounding space");
        }
        if value.chars().any(char::is_control) {
            return Err("the value holds a control character");
        }
        if value.starts_with('@') {
            return Err("anvil would read the value as a list reference");
        }
        let escape = |text: &str| text.replace('{', "{{").replace('}', "}}");
        let (mut out, mut host, mut rest) = (String::new(), false, value);
        while let Some(at) = rest.find('%') {
            out.push_str(&escape(&rest[..at]));
            let after = &rest[at + 1..];
            let (expression, tail) = after
                .strip_prefix('[')
                .and_then(|a| a.split_once(']'))
                .ok_or(LOG_FORMAT)?;
            let var = expression
                .strip_prefix("var(")
                .and_then(|v| v.strip_suffix(')'))
                .filter(|v| self.chain.host_set.contains(*v))
                .filter(|v| !response || v.starts_with("txn."));
            if var.is_none() {
                if response || !host_expression(expression) {
                    return Err(LOG_FORMAT);
                }
                if state.taint.header("host") {
                    return Err(HOST_CHANGED);
                }
            }
            out.push_str("{host}");
            host = true;
            rest = tail;
        }
        out.push_str(&escape(rest));
        Ok((out, host))
    }

    /// `use-service lua.<lua>`: the handler a `--service` names, at the rule's place
    /// (spec 4.16). Without one the Lua is not run, so the rule is refused.
    fn service(&self, lua: &str) -> Result<Action, String> {
        let service = self.options.service(lua).ok_or_else(|| {
            format!(
                "anvil does not run Lua; give --service {lua}=<handler kind> to answer with \
                 an anvil handler (kinds: click_redirect, static_files)"
            )
        })?;
        let mut action = Action::new(one("handler", string(service.handler())), Kind::Terminal);
        action.approximations.push((true, SERVICE_MAPPED));
        action.service = Some(lua.to_string());
        Ok(action)
    }

    /// `redirect scheme|prefix|location <target> [code N] [drop-query]`.
    fn redirect(&self, args: &[&str], state: &State) -> Result<Action, String> {
        let [kind, target, options @ ..] = args else {
            return Err("incomplete redirect".to_string());
        };
        let (mut code, mut drop_query, mut options) = (302, false, options);
        loop {
            match options {
                [] => break,
                ["code", n, rest @ ..] => {
                    code = n
                        .parse()
                        .ok()
                        .filter(|c| matches!(c, 301 | 302 | 303 | 307 | 308))
                        .ok_or("not a redirect status anvil sends")?;
                    options = rest;
                }
                ["drop-query", rest @ ..] => {
                    drop_query = true;
                    options = rest;
                }
                ["set-cookie" | "clear-cookie", ..] => {
                    return Err("anvil's redirect sets no cookie".to_string());
                }
                ["append-slash", ..] => {
                    return Err(
                        "anvil cannot add a slash to only the paths that lack one".to_string()
                    );
                }
                _ => return Err("anvil's redirect has no such option".to_string()),
            }
        }
        // `{path}` and `{uri}` are the path (and query) as received, which is what
        // HAProxy appends.
        let uri = if drop_query { "{path}" } else { "{uri}" };
        let carries_path = matches!(*kind, "scheme" | "prefix");
        if carries_path && (state.taint.all || state.taint.path) {
            return Err(PATH_CHANGED.to_string());
        }
        let mut approximations = Vec::new();
        let location = match *kind {
            "scheme" => {
                let scheme = target.split_at_checked(1).is_some_and(|(first, rest)| {
                    first.chars().all(|c| c.is_ascii_alphabetic())
                        && rest
                            .chars()
                            .all(|c| c.is_ascii_alphanumeric() || "+-.".contains(c))
                });
                if !scheme {
                    return Err("the scheme is not a plain scheme name".to_string());
                }
                if state.taint.header("host") {
                    return Err(HOST_CHANGED.to_string());
                }
                approximations.push((false, HOST));
                format!("{target}://{{host}}{uri}")
            }
            // HAProxy inserts nothing for the prefix "/".
            "prefix" if *target == "/" => {
                approximations.push((false, SLASHES));
                uri.to_string()
            }
            "prefix" | "location" => {
                let (text, host) = self.template(target, state, false)?;
                if host {
                    approximations.push((false, HOST));
                }
                // `drop-query` has no effect on a location.
                if *kind == "prefix" {
                    format!("{text}{uri}")
                } else {
                    text
                }
            }
            _ => return Err("not a redirect anvil has".to_string()),
        };
        let redirect = table([("status", int(code)), ("location", string(location))]);
        let mut action = Action::new(one("redirect", Value::Table(redirect)), Kind::Terminal);
        action.approximations = approximations;
        if matches!(code, 302 | 303 | 307) {
            action.config_notes.push(CACHE_CONTROL);
        }
        Ok(action)
    }

    /// Mark each rule setting a variable from the Host as translated, when every line
    /// reading the variable is: anvil itself has no such variable.
    pub(crate) fn host_writers_read(&mut self) {
        let writers = std::mem::take(&mut self.host_writers);
        let lost = |report: &Report, line: usize| {
            !report.translated.contains(&line)
                || report
                    .unsupported
                    .iter()
                    .any(|u| u.line == line && !u.is_approximate())
        };
        for (line_no, (line, var)) in writers {
            // Inherited by another proxy, where it was not translated.
            let refused = self
                .report
                .unsupported
                .iter()
                .any(|u| u.line == line_no && !u.is_approximate());
            if refused {
                continue;
            }
            let read = format!("var({var})");
            let reader = self
                .cfg
                .sections
                .iter()
                .flat_map(|s| &s.directives)
                .filter(|d| {
                    d.args.iter().any(|w| {
                        w.match_indices(&read).any(|(at, _)| {
                            let before = w[..at].chars().next_back();
                            let after = w[at + read.len()..].chars().next();
                            before != Some('-') && matches!(after, Some(')' | ',' | ']') | None)
                        })
                    })
                })
                .map(|d| d.line)
                .find(|l| lost(&self.report, *l));
            match reader {
                None => self.report.done(&line),
                Some(at) => self.report.reject(
                    &line,
                    format!(
                        "line {at} reads the variable and is not translated, and anvil has no \
                         variable set from the Host"
                    ),
                ),
            }
        }
    }

    fn track(
        &mut self,
        section: &str,
        verb: &str,
        args: &[&str],
        state: &State,
    ) -> Result<Action, String> {
        let slot: u8 = match verb {
            "track-sc0" => 0,
            "track-sc1" => 1,
            "track-sc2" => 2,
            _ => return Err("unknown counter slot".to_string()),
        };
        let name = match args {
            ["src"] => section,
            ["src", "table", name] => name,
            _ => return Err("anvil tables are tracked by source address (src) here".to_string()),
        };
        if state.taint.all || state.taint.src {
            return Err("an earlier rule may change the client address".to_string());
        }
        if state.taint.slots.contains(&slot) || state.tracks.contains_key(&slot) {
            return Err(
                "the counter slot may already be taken, and HAProxy then ignores this rule"
                    .to_string(),
            );
        }
        if state.tracks.values().any(|t| t.table == name) {
            return Err("the table is already tracked by another slot".to_string());
        }
        if !self.tables.contains_key(name) {
            return Err("the stick table it tracks is not translated".to_string());
        }
        let mut action = Action::new(one("track", string(name)), Kind::State);
        action.effect = Effect::Track(slot, name.to_string());
        Ok(action)
    }

    /// `timeout tarpit`, else `timeout connect`, of the proxy holding the rule. The
    /// second value is the line the delay alone consumes.
    fn tarpit_delay(&mut self, lines: &[Line<'a>]) -> Result<(u64, Option<usize>), String> {
        let timeout =
            |kind: &'static str| move |l: &Line| l.name() == "timeout" && l.arg(0) == kind;
        let (line, own) = match setting(lines, "tarpit", timeout("tarpit"), &mut self.report) {
            Setting::One(l) => (l, true),
            Setting::Bad => return Err("the tarpit timeout is not trusted".to_string()),
            Setting::Absent => {
                match setting(lines, "connect", timeout("connect"), &mut self.report) {
                    Setting::One(l) => (l, false),
                    _ => {
                        return Err("no usable timeout tarpit or timeout connect sets the delay"
                            .to_string());
                    }
                }
            }
        };
        let ms = millis(line.arg(1))
            .filter(|ms| (1000..=60_000).contains(ms) && line.args().len() == 2)
            .ok_or("anvil's tarpit delay is 1s to 60s")?;
        Ok((ms, own.then_some(line.d.line)))
    }

    /// The `http-response` lines of a proxy: unconditional literal header changes.
    pub(crate) fn responses(&mut self, lines: &[Line<'a>]) -> Vec<ResponseOp<'a>> {
        let state = State::default();
        let mut out = Vec::new();
        let mut stopped = false;
        for line in lines.iter().filter(|l| l.name() == "http-response") {
            if stopped {
                self.report.reject(
                    line,
                    "follows a response rule that is not translated and may end evaluation",
                );
                continue;
            }
            let words: Vec<&str> = line.args().iter().map(String::as_str).collect();
            let translated = match (line.bad, words.as_slice()) {
                (Some(why), _) => Err(why.to_string()),
                (None, ["set-header", name, value]) => rewritable(name).and_then(|name| {
                    let (value, host) = self.template(value, &state, true)?;
                    if host && name == "refresh" {
                        return Err("anvil takes no placeholder in a Refresh header".to_string());
                    }
                    let set = table([("name", string(&name)), ("value", string(value))]);
                    let note = host.then_some((false, HOST));
                    Ok((name, one("set_header", Value::Table(set)), note))
                }),
                (None, ["del-header", name]) => rewritable(name)
                    .map(|name| (name.clone(), one("del_header", string(name)), None)),
                (None, ["replace-header", name, pattern, replacement]) => rewritable(name)
                    .and_then(|name| {
                        let (pattern, replace) = regex::replace_header(pattern, replacement)?;
                        let op = table([
                            ("name", string(&name)),
                            ("regex", string(pattern)),
                            ("replace", string(replace)),
                        ]);
                        Ok((
                            name,
                            one("replace_header", Value::Table(op)),
                            Some((true, REPLACE_HEADER)),
                        ))
                    }),
                _ => Err(
                    "anvil's response ops are unconditional set-header, del-header and \
                     replace-header, with literal values"
                        .to_string(),
                ),
            };
            match translated {
                Ok((name, op, note)) => out.push(ResponseOp {
                    name,
                    op,
                    note,
                    line: *line,
                }),
                Err(why) => {
                    self.report.reject(line, why);
                    stopped = !matches!(
                        words.first().copied().unwrap_or(""),
                        "set-header"
                            | "add-header"
                            | "del-header"
                            | "replace-header"
                            | "replace-value"
                            | "capture"
                    );
                }
            }
        }
        out
    }
}

/// How a translated `http-response replace-header` differs from HAProxy's.
const REPLACE_HEADER: &str = "anvil leaves a header value holding a character outside \
     printable ASCII as it is, where HAProxy rewrites it; the regex is read as PCRE, so \
     this assumes HAProxy built with PCRE or PCRE2";

/// A translated `http-response` rule: the header it changes, anvil's op, how it differs
/// from HAProxy's, if it does, and the line.
pub(crate) struct ResponseOp<'a> {
    pub name: String,
    pub op: Table,
    /// How it differs, and whether that is security relevant.
    pub note: Option<(bool, &'static str)>,
    pub line: Line<'a>,
}

impl ResponseOp<'_> {
    /// Records the rule as translated, with its approximation if it has one.
    pub(crate) fn done(&self, report: &mut Report) {
        report.done(&self.line);
        if let Some((security, how)) = self.note {
            report.approximate(&self.line, security, how);
        }
    }
}

/// Whether HAProxy may skip the later rules for a request this one matches, while still
/// serving it: `allow`, answers anvil cannot give, and actions not known here. (After a
/// `deny`, `tarpit` or `redirect` the request is over either way.)
fn may_end(line: &Line) -> bool {
    let verb = line.arg(0).split('(').next().unwrap_or("");
    matches!(verb, "allow" | "auth" | "return" | "cache-use") || !known(verb)
}

/// An action the converter does not know could change anything.
fn unknown_verb(line: &Line, state: &mut State) {
    if !known(line.arg(0).split('(').next().unwrap_or("")) {
        state.taint.all = true;
    }
}

fn known(verb: &str) -> bool {
    const KNOWN: [&str; 33] = [
        "add-header",
        "allow",
        "auth",
        "cache-use",
        "capture",
        "del-header",
        "deny",
        "disable-l7-retry",
        "do-resolve",
        "early-hint",
        "normalize-uri",
        "redirect",
        "reject",
        "replace-header",
        "replace-path",
        "replace-pathq",
        "replace-uri",
        "replace-value",
        "return",
        "set-header",
        "set-method",
        "set-path",
        "set-pathq",
        "set-query",
        "set-src",
        "set-uri",
        "set-var",
        "set-var-fmt",
        "silent-drop",
        "tarpit",
        "unset-var",
        "wait-for-body",
        "wait-for-handshake",
    ];
    KNOWN.contains(&verb)
        || verb.starts_with("track-sc")
        || verb.starts_with("sc-")
        || matches!(
            verb,
            "set-log-level" | "set-nice" | "set-mark" | "set-tos" | "set-timeout" | "strict-mode"
        )
}

fn rewritable(name: &str) -> Result<String, String> {
    let name = header_name(name).ok_or("not a header name")?;
    if PROXY_OWNED.contains(&name.as_str()) {
        return Err("anvil manages this header itself".to_string());
    }
    Ok(name)
}

/// `return [status N] [content-type <t>] [string <s> | lf-string <s>]` as `respond`.
fn respond(args: &[&str]) -> Result<Action, String> {
    let (mut status, mut content_type, mut body, mut rest) = (200u16, None, None, args);
    loop {
        match rest {
            [] => break,
            ["status", n, tail @ ..] => {
                status = n
                    .parse()
                    .ok()
                    .filter(|s| (200..=599).contains(s))
                    .ok_or("anvil answers with a status from 200 to 599")?;
                rest = tail;
            }
            ["content-type", t, tail @ ..] => {
                let valid =
                    !t.is_empty() && t.trim() == *t && t.chars().all(|c| (' '..='~').contains(&c));
                if !valid {
                    return Err("the content type is not a header value anvil sends".to_string());
                }
                content_type = Some(*t);
                rest = tail;
            }
            ["string" | "lf-string", s, tail @ ..] if body.is_none() => {
                if rest[0] == "lf-string" && s.contains('%') {
                    return Err(LOG_FORMAT.to_string());
                }
                body = Some(*s);
                rest = tail;
            }
            [
                "errorfile" | "errorfiles" | "default-errorfiles" | "file" | "lf-file",
                ..,
            ] => {
                return Err("anvil answers with a string only, never a file".to_string());
            }
            ["hdr", ..] => return Err("anvil's answer carries no other header".to_string()),
            _ => return Err("anvil's return has no such argument".to_string()),
        }
    }
    let mut respond = table([("status", int(status.into()))]);
    let mut approximations = Vec::new();
    // HAProxy sends an empty payload as no payload, without its content type.
    match (body.filter(|b| !b.is_empty()), content_type) {
        (Some(_), None) => {
            return Err("HAProxy needs a content-type with a string".to_string());
        }
        (Some(_), Some(_)) if matches!(status, 204 | 304) => {
            return Err("anvil sends no body with a 204 or 304".to_string());
        }
        (Some(body), Some(t)) => {
            respond.insert("content_type".to_string(), string(t));
            respond.insert("body".to_string(), string(body));
        }
        // HAProxy ignores the content type of an empty answer.
        (None, _) => approximations.push((false, EMPTY_RETURN)),
    }
    let mut action = Action::new(one("respond", Value::Table(respond)), Kind::Terminal);
    action.refuses = (status >= 400).then_some(status);
    action.approximations = approximations;
    Ok(action)
}

/// The expressions of the `%[...]` in a log-format `value`.
fn expressions(value: &str) -> impl Iterator<Item = &str> {
    value
        .split("%[")
        .skip(1)
        .map(|part| part.split_once(']').map_or(part, |(e, _)| e))
}
