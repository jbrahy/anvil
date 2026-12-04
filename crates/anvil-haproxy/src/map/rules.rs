//! `http-request` and `http-response` lines.

use super::Mapper;
use super::cond::{Approximation, Condition, Conditions, State, Track, acls, scoped};
use super::regex;
use super::report::Report;
use super::section::{Line, Setting, setting};
use super::values::{PROXY_OWNED, duration, header_name, int, literal, millis, one, string, table};
use toml::{Table, Value};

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
    value: Table,
    kind: Kind,
    effect: Effect,
    /// Lines the action reads besides its own.
    reads: Vec<usize>,
    /// A `deny` or `tarpit`, and with which status.
    refuses: Option<u16>,
    /// How the action itself differs, in a way that lets more requests through.
    approximation: Option<&'static str>,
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
            approximation: None,
        }
    }
}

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
                "http-request" | "http-response" | "acl" | "bind" | "server" | "use_backend"
            );
            if !benign {
                state.taint.changes(l.name(), l.args(), section);
            }
        }
        let acls = acls(lines);
        // The line of an untranslated rule that may stop the rules after it from running.
        let mut ended = None;
        for line in lines.iter().filter(|l| l.name() == "http-request") {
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
            let result = self
                .action(section, lines, action_words, state)
                .and_then(|a| Ok((a, condition?)));
            match result {
                Ok((action, condition)) => {
                    if let Effect::Track(slot, table) = &action.effect {
                        let track = Track {
                            table: table.clone(),
                            always: condition.matcher.is_empty(),
                        };
                        state.tracks.insert(*slot, track);
                    }
                    match list.push(
                        line.d.line,
                        condition.matcher.clone(),
                        action.value,
                        action.kind,
                    ) {
                        Ok(()) => {
                            if let Effect::Header(name) = action.effect {
                                state.taint.headers.insert(name);
                            }
                            for used in action.reads {
                                self.report.translated.insert(used);
                            }
                            self.approximations(line, &condition, action.refuses.is_some());
                            if let Some(how) = action.approximation {
                                self.report.approximate(line, true, how);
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
                    self.used(line, &condition);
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
                action.approximation = Some(
                    "anvil holds at most [global.limits] max_tarpit (1024) tarpitted requests \
                     and answers further ones at once",
                );
                Ok(action)
            }
            ("redirect", _) => redirect(args),
            ("set-header", [name, value]) => {
                let name = rewritable(name)?;
                let value = literal(value)?;
                let set = table([("name", string(&name)), ("value", string(value))]);
                let mut action = Action::new(one("set_header", Value::Table(set)), Kind::Plain);
                action.effect = Effect::Header(name);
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
                    let value = literal(value)?;
                    let set = table([("name", string(&name)), ("value", string(value))]);
                    Ok((name, one("set_header", Value::Table(set)), None))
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
                            Some(REPLACE_HEADER),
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
    pub note: Option<&'static str>,
    pub line: Line<'a>,
}

impl ResponseOp<'_> {
    /// Records the rule as translated, with its approximation if it has one.
    pub(crate) fn done(&self, report: &mut Report) {
        report.done(&self.line);
        if let Some(how) = self.note {
            // Which values anvil leaves can decide what a client is sent, as for a
            // cookie flag: count it as security.
            report.approximate(&self.line, true, how);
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

/// `redirect location <url> [code N]` and `redirect prefix <url> drop-query [code N]`.
fn redirect(args: &[&str]) -> Result<Action, String> {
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
            _ => return Err("anvil's redirect has no such option".to_string()),
        }
    }
    let target = literal(target)?;
    let location = match (*kind, drop_query) {
        ("location", false) => target.to_string(),
        // `{path}` is the path as received, which is what HAProxy appends.
        ("prefix", true) if target != "/" => format!("{target}{{path}}"),
        _ => {
            return Err(
                "anvil reproduces `redirect location` and `redirect prefix ... drop-query` \
                 only: it cannot keep a query string or the Host as sent"
                    .to_string(),
            );
        }
    };
    let redirect = table([("status", int(code)), ("location", string(location))]);
    Ok(Action::new(
        one("redirect", Value::Table(redirect)),
        Kind::Terminal,
    ))
}
