//! ACLs and conditions. anvil matchers read the request as the client sent it, while
//! HAProxy's ACLs see what earlier rules changed, so each criterion also checks that
//! nothing before it touched what it reads.

use super::files::{CopiedKind, Files, plain_host, source_nets};
use super::regex;
use super::report::Report;
use super::section::Line;
use super::values::{header_name, int, one, string, strings, table};
use anvil_policy::NormalizedPath;
use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};
use toml::{Table, Value};

/// How a matcher differs from the criterion it stands for.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Approximation {
    Path,
    /// A regex on the path, which anvil runs on the decoded path.
    PathRegex,
    Host,
    /// HAProxy compares the Host with letter case, anvil without.
    HostCase,
    /// A regex on the Host header, which an HTTP/2 request may not carry.
    HostHeader,
    /// Host suffixes without a leading dot, named.
    ByteSuffix(String),
    HeaderPresence,
    /// A regex on a header value other than the Host, read as bytes.
    HeaderRegex,
    Rate,
}

impl Approximation {
    pub fn how(&self) -> Cow<'static, str> {
        Cow::Borrowed(match self {
            Approximation::Path => {
                "path matchers read the percent-decoded path with repeated slashes merged, \
                 so anvil also matches encoded spellings; anvil refuses an encoded \";\" \
                 (%3B) with 400, and refuses with 400 a path whose \";\" parameters, once \
                 removed, change a rule's answer; HAProxy reads the path as received; with \
                 -i, anvil folds case by Unicode, so \"k\" also matches the Kelvin sign \
                 (U+212A) and \"s\" the long s (U+017F), which HAProxy reads as % escapes"
            }
            Approximation::PathRegex => {
                "anvil runs the regex on the percent-decoded path with repeated slashes \
                 merged, HAProxy on the path as received, so anvil can match more requests \
                 or fewer: \"%41\" is one character to anvil and three to HAProxy, and \
                 \"//\" is one slash; anvil refuses an encoded \";\" (%3B) with 400, and \
                 refuses with 400 a path whose \";\" parameters, once removed, change a \
                 rule's answer; anvil reads the decoded path as Unicode text, so \".\" and \
                 a negated class match a character of several bytes as one, \\w, \\d and \
                 \\s also match letters, digits and spaces outside ASCII, and case folding \
                 matches the Kelvin sign (U+212A) with \"k\" and the long s (U+017F) with \
                 \"s\"; the regex is read as PCRE, so this assumes HAProxy built with PCRE \
                 or PCRE2"
            }
            Approximation::HeaderRegex => {
                "anvil also tests a header value that is not valid UTF-8 with each invalid \
                 sequence replaced by U+FFFD, so it may match where HAProxy does not; the \
                 regex is read as PCRE, so this assumes HAProxy built with PCRE or PCRE2"
            }
            Approximation::Host => {
                "host matchers ignore a port and a trailing dot in the Host header, so anvil \
                 also matches those"
            }
            Approximation::HostCase => {
                "HAProxy compares this Host with letter case (and a pattern holding an \
                 upper-case letter never matches a lower-cased Host); anvil ignores case, so \
                 it also matches other spellings"
            }
            Approximation::HostHeader => {
                "anvil reads the Host header as sent, and an HTTP/2 request carrying only \
                 :authority has none; HAProxy builds one from :authority, so anvil matches \
                 fewer HTTP/2 requests; the regex is read as PCRE, so this assumes HAProxy \
                 built with PCRE or PCRE2"
            }
            Approximation::ByteSuffix(names) => {
                return Cow::Owned(format!(
                    "HAProxy matches a byte suffix and anvil whole labels, so anvil does not \
                     match a host that only ends in the same letters as {names}"
                ));
            }
            Approximation::HeaderPresence => {
                "whether HAProxy counts an empty header as found is not verified; anvil does"
            }
            Approximation::Rate => {
                "anvil's rate window is aligned on the clock and rounds down, and a full \
                 table evicts its least recently used entry, so a limit can trip at another \
                 request than in HAProxy"
            }
        })
    }

    /// Whether anvil's condition can hold for fewer requests than HAProxy's, given
    /// whether the matcher sits under an odd number of negations.
    pub fn holds_less(&self, negated: bool) -> bool {
        match self {
            // anvil matches more.
            Approximation::Path | Approximation::Host | Approximation::HostCase => negated,
            // anvil matches fewer.
            Approximation::HostHeader | Approximation::ByteSuffix(_) => !negated,
            // anvil matches more or fewer.
            Approximation::PathRegex
            | Approximation::HeaderRegex
            | Approximation::HeaderPresence
            | Approximation::Rate => true,
        }
    }
}

/// The first few of `names`, and how many more there are.
pub(crate) fn named(names: &[String]) -> String {
    const SHOWN: usize = 5;
    let mut out = names
        .iter()
        .take(SHOWN)
        .map(String::as_str)
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > SHOWN {
        out.push_str(&format!(" and {} more", names.len() - SHOWN));
    }
    out
}

/// The most keys of a suffix map looked up with `-m found`, each inlined as a matcher.
const MAX_SUFFIX_KEYS: usize = 1024;

const CONVERTERS: &str = "anvil has no converters or occurrence numbers on a criterion";

/// A map lookup ending a Host fetch: `map(<file>[,<default>])`, `map_str` or `map_end`.
pub(crate) struct Lookup<'a> {
    pub file: &'a str,
    /// `map_end`: keys are byte suffixes.
    pub suffix: bool,
    pub default: Option<&'a str>,
}

/// `hdr(host)` or `req.hdr(host)` with the converters anvil's host matching stands for:
/// `lower`, `field(1,:)` (the Host without its port), then perhaps a map lookup.
pub(crate) struct HostFetch<'a> {
    pub lower: bool,
    pub portless: bool,
    pub lookup: Option<Lookup<'a>>,
}

impl HostFetch<'_> {
    const PLAIN: HostFetch<'static> = HostFetch {
        lower: false,
        portless: false,
        lookup: None,
    };
}

/// Split at the commas outside parentheses; `None` when they do not balance.
fn split_top(text: &str) -> Option<Vec<&str>> {
    let (mut out, mut depth, mut start) = (Vec::new(), 0usize, 0);
    for (i, c) in text.char_indices() {
        match c {
            '(' => depth += 1,
            ')' => depth = depth.checked_sub(1)?,
            ',' if depth == 0 => {
                out.push(&text[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    (depth == 0).then(|| {
        out.push(&text[start..]);
        out
    })
}

/// The Host fetch `expression` (a criterion or the inside of `%[...]`), when it has at
/// least one converter and each is one anvil stands for.
///
/// `field(1,:)` cuts the Host at its first colon, so `[::1]:8080` becomes `[`: a value
/// or key that is a bracketed IPv6 address never matches, where anvil would match it.
pub(crate) fn host_fetch(expression: &str) -> Option<HostFetch<'_>> {
    let parts = split_top(expression)?;
    let (fetch, mut converters) = parts.split_first()?;
    let header = fetch
        .strip_prefix("req.")
        .unwrap_or(fetch)
        .strip_prefix("hdr(")?
        .strip_suffix(')')?;
    if !header.eq_ignore_ascii_case("host") {
        return None;
    }
    let mut lookup = None;
    if let Some((last, rest)) = converters.split_last() {
        let (inside, suffix) = if let Some(i) = last.strip_prefix("map_end(") {
            (i, true)
        } else if let Some(i) = last
            .strip_prefix("map(")
            .or_else(|| last.strip_prefix("map_str("))
        {
            (i, false)
        } else {
            ("", false)
        };
        if let Some(inside) = inside.strip_suffix(')') {
            let (file, default) = match inside.split_once(',') {
                Some((file, default)) => (file, Some(default)),
                None => (inside, None),
            };
            if file.is_empty() {
                return None;
            }
            lookup = Some(Lookup {
                file,
                suffix,
                default,
            });
            converters = rest;
        }
    }
    const PORT: &str = "field(1,:)";
    let (lower, portless) = match converters {
        ["lower"] => (true, false),
        [PORT] => (false, true),
        ["lower", PORT] | [PORT, "lower"] => (true, true),
        // A lookup alone compares the Host as sent.
        [] if lookup.is_some() => (false, false),
        _ => return None,
    };
    Some(HostFetch {
        lower,
        portless,
        lookup,
    })
}

/// Whether `expression` (the inside of `%[...]`) is the Host as anvil's `{host}` stands
/// for it: `hdr(host)` or `req.hdr(host)`, perhaps with `lower` and `field(1,:)`.
pub(crate) fn host_expression(expression: &str) -> bool {
    let plain = expression
        .strip_prefix("req.")
        .unwrap_or(expression)
        .strip_prefix("hdr(")
        .and_then(|h| h.strip_suffix(')'))
        .is_some_and(|h| h.eq_ignore_ascii_case("host"));
    plain || host_fetch(expression).is_some_and(|f| f.lookup.is_none())
}

/// ACL names HAProxy predefines.
const PREDEFINED: [&str; 20] = [
    "FALSE",
    "HTTP",
    "HTTP_1.0",
    "HTTP_1.1",
    "HTTP_2.0",
    "HTTP_3.0",
    "HTTP_CONTENT",
    "HTTP_URL_ABS",
    "HTTP_URL_SLASH",
    "HTTP_URL_STAR",
    "LOCALHOST",
    "METH_CONNECT",
    "METH_DELETE",
    "METH_GET",
    "METH_HEAD",
    "METH_OPTIONS",
    "METH_POST",
    "METH_PUT",
    "METH_TRACE",
    "TRUE",
];

/// The keywords, actions and bind options that make the client address HAProxy's rules
/// read (`src`, `%[src]`) an address other than the peer's. `set-src-port` changes only
/// the port.
pub(crate) const SRC_CHANGES: [&str; 5] = [
    "set-src",
    "expect-proxy",
    "expect-netscaler-cip",
    "accept-proxy",
    "accept-netscaler-cip",
];

/// What rules that are not reproduced (or that rewrite the request) may have changed.
/// A condition reading any of it would see something else in anvil.
#[derive(Debug, Clone, Default)]
pub(crate) struct Taint {
    pub headers: BTreeSet<String>,
    pub vars: BTreeSet<String>,
    pub path: bool,
    pub method: bool,
    pub src: bool,
    pub tables: BTreeSet<String>,
    /// Counter slots whose tracking is unknown.
    pub slots: BTreeSet<u8>,
    pub all: bool,
}

impl Taint {
    pub fn union(&mut self, other: &Taint) {
        self.headers.extend(other.headers.iter().cloned());
        self.vars.extend(other.vars.iter().cloned());
        self.tables.extend(other.tables.iter().cloned());
        self.slots.extend(other.slots.iter().copied());
        self.path |= other.path;
        self.method |= other.method;
        self.src |= other.src;
        self.all |= other.all;
    }

    /// Add what the directive `words` (of the proxy `section`) could change.
    pub fn changes(&mut self, directive: &str, words: &[String], section: &str) {
        if directive.starts_with("req") {
            self.all = true;
        }
        for (i, word) in words.iter().enumerate() {
            let next = || words.get(i + 1).map(String::as_str);
            let (verb, arg) = match word.split_once('(') {
                Some((v, rest)) => (v, rest.split([')', ',']).next()),
                None => (word.as_str(), None),
            };
            if word.contains("lua.") {
                self.all = true;
            }
            if let Some(slot) = verb.strip_prefix("track-sc") {
                self.slots.extend(slot.parse::<u8>().ok());
                let named = words.iter().position(|w| w == "table");
                let table = named.and_then(|at| words.get(at + 1));
                self.tables
                    .insert(table.map_or(section, String::as_str).to_string());
            }
            match verb {
                "set-var" | "set-var-fmt" | "unset-var" | "do-resolve" => match arg {
                    Some(name) => {
                        self.vars.insert(name.to_string());
                    }
                    None => self.all = true,
                },
                _ if verb == "set-src-port" || SRC_CHANGES.contains(&verb) => self.src = true,
                "set-path" | "replace-path" | "set-pathq" | "replace-pathq" | "set-query"
                | "normalize-uri" => self.path = true,
                "set-uri" | "replace-uri" => {
                    self.path = true;
                    self.headers.insert("host".to_string());
                }
                "set-method" => self.method = true,
                "set-header" | "add-header" | "replace-header" | "replace-value"
                    if directive == "http-request" =>
                {
                    match next() {
                        Some(name) => {
                            self.headers.insert(name.to_ascii_lowercase());
                        }
                        None => self.all = true,
                    }
                }
                "del-header" if directive == "http-request" => match next() {
                    Some(name) if !words.iter().any(|w| w == "-m") => {
                        self.headers.insert(name.to_ascii_lowercase());
                    }
                    _ => self.all = true,
                },
                "set-map" | "add-acl" | "del-acl" | "del-map" | "send-spoe-group" => {
                    self.all = true;
                }
                _ => {}
            }
        }
    }

    pub fn header(&self, name: &str) -> bool {
        self.all || self.headers.contains(name)
    }
}

/// A `track-scN` rule that was translated.
#[derive(Debug, Clone)]
pub(crate) struct Track {
    pub table: String,
    /// It runs for every request that reaches it.
    pub always: bool,
}

/// What one phase's earlier rules did.
#[derive(Debug, Clone, Default)]
pub(crate) struct State {
    pub taint: Taint,
    pub tracks: BTreeMap<u8, Track>,
    /// An emitted rule has a `rate` matcher: anvil then puts Retry-After on a later 429.
    pub rated: bool,
}

/// A translated stick table, as far as `rate` criteria care.
#[derive(Debug, Clone)]
pub(crate) struct TableInfo {
    pub req_rate: bool,
}

/// The ACL lines of one proxy section, by name.
pub(crate) fn acls<'a>(lines: &[Line<'a>]) -> BTreeMap<&'a str, Vec<Line<'a>>> {
    let mut out: BTreeMap<&str, Vec<Line>> = BTreeMap::new();
    for l in lines.iter().filter(|l| l.name() == "acl") {
        out.entry(l.arg(0)).or_default().push(*l);
    }
    out
}

/// A condition as a matcher.
pub(crate) struct Condition {
    /// Empty matches every request.
    pub matcher: Table,
    /// The ACL lines it reads.
    pub used: Vec<usize>,
    /// The approximations it depends on, each with whether it is negated.
    pub approximations: Vec<(Approximation, bool)>,
}

pub(crate) struct Conditions<'a, 'b> {
    pub acls: &'b BTreeMap<&'a str, Vec<Line<'a>>>,
    pub state: &'b State,
    pub tables: &'b BTreeMap<String, TableInfo>,
    pub files: &'b mut Files,
    pub report: &'b mut Report,
}

pub(crate) fn combine(key: &str, mut parts: Vec<Table>) -> Table {
    if parts.len() == 1 {
        parts.remove(0)
    } else {
        one(
            key,
            Value::Array(parts.into_iter().map(Value::Table).collect()),
        )
    }
}

fn negate(m: Table) -> Table {
    one("not", Value::Table(m))
}

impl Conditions<'_, '_> {
    /// The words of every ACL line `words` names: they decide whether a rejected rule is
    /// security relevant.
    pub fn read_by(&self, words: &[String]) -> Vec<String> {
        words
            .iter()
            .filter_map(|w| self.acls.get(w.trim_start_matches('!')))
            .flatten()
            .flat_map(|l| l.args().iter().cloned())
            .collect()
    }

    /// `words` is empty, or `if`/`unless` followed by the condition. Every term must
    /// translate: a part of a condition would match something else.
    pub fn compile(&mut self, words: &[String]) -> Result<Condition, String> {
        let mut out = Condition {
            matcher: Table::new(),
            used: Vec::new(),
            approximations: Vec::new(),
        };
        let Some((keyword, words)) = words.split_first() else {
            return Ok(out);
        };
        if keyword != "if" && keyword != "unless" {
            return Err("unexpected words where a condition would start".to_string());
        }
        let mut groups: Vec<Vec<Table>> = vec![Vec::new()];
        let mut negated = false;
        let mut failure = None;
        let mut words = words.iter();
        while let Some(word) = words.next() {
            if word == "or" || word == "||" {
                if negated || groups.last().is_none_or(Vec::is_empty) {
                    return Err("the condition has an empty alternative".to_string());
                }
                groups.push(Vec::new());
                continue;
            }
            let name = word.trim_start_matches('!');
            negated ^= (word.len() - name.len()) % 2 == 1;
            if name.is_empty() {
                continue;
            }
            // Every term is looked at, so each untranslatable ACL is reported.
            let first = out.approximations.len();
            let found = if name == "{" {
                let mut inner = Vec::new();
                let mut closed = false;
                for w in words.by_ref() {
                    if w == "}" {
                        closed = true;
                        break;
                    }
                    inner.push(w.clone());
                }
                if !closed {
                    return Err("the condition misses the } closing an anonymous ACL".to_string());
                }
                self.anonymous(&inner, &mut out)
            } else if name.starts_with('{') {
                return Err(
                    "HAProxy reads { and } only as separate words, so it refuses this \
                     condition"
                        .to_string(),
                );
            } else {
                self.named(name, &mut out)
            };
            for (_, under) in &mut out.approximations[first..] {
                *under = negated ^ (keyword == "unless");
            }
            match found {
                Ok(m) => {
                    let m = if negated { negate(m) } else { m };
                    if let Some(group) = groups.last_mut() {
                        group.push(m);
                    }
                }
                Err(why) => {
                    failure.get_or_insert(why);
                    if let Some(group) = groups.last_mut() {
                        group.push(Table::new());
                    }
                }
            }
            negated = false;
        }
        if let Some(why) = failure {
            return Err(why);
        }
        if negated || groups.iter().any(Vec::is_empty) {
            return Err("the condition is incomplete".to_string());
        }
        let groups = groups.into_iter().map(|g| combine("all", g)).collect();
        let matcher = combine("any", groups);
        out.matcher = if keyword == "unless" {
            negate(matcher)
        } else {
            matcher
        };
        Ok(out)
    }

    /// The criterion, flags and values between `{` and `}`.
    fn anonymous(&mut self, words: &[String], out: &mut Condition) -> Result<Table, String> {
        let (matchers, approximations) = self.criterion(words)?;
        out.approximations
            .extend(approximations.into_iter().map(|a| (a, false)));
        Ok(combine("any", matchers))
    }

    /// The OR of every line declaring `name`.
    fn named(&mut self, name: &str, out: &mut Condition) -> Result<Table, String> {
        if PREDEFINED.contains(&name) {
            return Err(format!("the predefined ACL {name} is not translated"));
        }
        let lines = self
            .acls
            .get(name)
            .ok_or("the condition names an ACL this section does not declare")?;
        let mut alternatives = Vec::new();
        let mut failure = None;
        for line in lines {
            match self.line(line) {
                Ok((mut matchers, approximations)) => {
                    alternatives.append(&mut matchers);
                    out.used.push(line.d.line);
                    out.approximations
                        .extend(approximations.into_iter().map(|a| (a, false)));
                }
                Err(why) => {
                    self.report.reject(line, why.clone());
                    failure = Some(format!(
                        "the condition reads the ACL on line {}, which is not translated",
                        line.d.line
                    ));
                }
            }
        }
        match failure {
            Some(why) => Err(why),
            None => Ok(combine("any", alternatives)),
        }
    }

    /// The alternatives of one `acl <name> <criterion> [flags] [values]` line.
    fn line(&mut self, line: &Line) -> Matched {
        if let Some(why) = line.bad {
            return Err(why.to_string());
        }
        if line.inherited {
            return Err("an ACL declared in a defaults section is not translated".to_string());
        }
        self.criterion(line.args().get(1..).unwrap_or_default())
    }

    /// The alternatives of `<criterion> [flags] [values]`.
    fn criterion(&mut self, words: &[String]) -> Matched {
        let (criterion, mut args) = words.split_first().ok_or("the ACL has no criterion")?;
        let fetch = if criterion.contains(',') {
            Some(host_fetch(criterion).ok_or(CONVERTERS)?)
        } else {
            None
        };
        let (base, arg) = match criterion.split_once('(') {
            _ if fetch.is_some() => ("hdr", Some("host")),
            Some((base, rest)) => (
                base,
                Some(rest.strip_suffix(')').ok_or("malformed criterion")?),
            ),
            None => (criterion.as_str(), None),
        };
        let (mut fold, mut method, mut files) = (false, None, Vec::new());
        loop {
            match args {
                [flag, rest @ ..] if flag == "-i" => {
                    fold = true;
                    args = rest;
                }
                [flag, value, rest @ ..] if flag == "-m" && method.is_none() => {
                    method = Some(value.as_str());
                    args = rest;
                }
                [flag, value, rest @ ..] if flag == "-f" => {
                    files.push(value.as_str());
                    args = rest;
                }
                [flag, rest @ ..] if flag == "--" => {
                    args = rest;
                    break;
                }
                [flag, ..] if flag.starts_with('-') => {
                    return Err("anvil has no equivalent of one of the ACL's flags".to_string());
                }
                _ => break,
            }
        }
        let acl = Acl {
            base,
            fold,
            method,
            files,
            values: args,
        };
        if self.state.taint.all {
            return Err(
                "an earlier rule that is not translated may change what it reads".to_string(),
            );
        }
        if let Some(fetch) = fetch {
            return self.host(&acl, &fetch, acl.method.unwrap_or("str"));
        }
        match (base, arg) {
            ("path" | "path_beg" | "path_reg", None) => self.path(&acl),
            ("method", None) => self.method(&acl),
            ("src", None) => self.src(&acl),
            ("var", Some(name)) => self.var(&acl, name),
            (
                "hdr" | "req.hdr" | "req.fhdr" | "hdr_sub" | "req.hdr_sub" | "hdr_end"
                | "req.hdr_end" | "hdr_reg" | "req.hdr_reg",
                Some(name),
            ) => self.header(&acl, name),
            ("sc0_http_req_rate", None) => self.rate(&acl, 0),
            ("sc1_http_req_rate", None) => self.rate(&acl, 1),
            ("sc2_http_req_rate", None) => self.rate(&acl, 2),
            ("sc_http_req_rate", Some("0")) => self.rate(&acl, 0),
            ("sc_http_req_rate", Some("1")) => self.rate(&acl, 1),
            ("sc_http_req_rate", Some("2")) => self.rate(&acl, 2),
            _ => Err("anvil has no matcher for this criterion".to_string()),
        }
    }

    fn path(&mut self, acl: &Acl) -> Matched {
        if self.state.taint.path {
            return Err(changed("path"));
        }
        #[derive(PartialEq)]
        enum Kind {
            Exact,
            Prefix,
            Regex,
        }
        let kind = match (acl.base, acl.method) {
            ("path", None | Some("str")) => Kind::Exact,
            ("path", Some("beg")) | ("path_beg", None) => Kind::Prefix,
            ("path", Some("reg")) | ("path_reg", None) => Kind::Regex,
            ("path_beg" | "path_reg", Some(_)) => {
                return Err(format!(
                    "{} with -m is not translated; anvil matches a path exactly, by prefix \
                     or by regex",
                    acl.base
                ));
            }
            _ => {
                return Err("anvil matches a path exactly, by prefix or by regex only".to_string());
            }
        };
        if !acl.files.is_empty() {
            return Err("anvil has no list file for this criterion".to_string());
        }
        let mut out = Vec::new();
        if kind == Kind::Regex {
            for v in acl.values {
                let pattern = regex::path(v, acl.fold)?;
                out.push(one("path", Value::Table(one("regex", string(pattern)))));
            }
            return non_empty(out).map(|out| (out, vec![Approximation::PathRegex]));
        }
        for v in acl.values {
            let same = v
                .bytes()
                .all(|b| b.is_ascii_graphic() && !b"%?#\\".contains(&b))
                && !v.starts_with('@')
                && NormalizedPath::parse(v).is_ok_and(|p| p.decoded() == v);
            if !same {
                return Err(
                    "a path value anvil would not compare as written (it must start with \
                     \"/\" and hold no escapes, repeated slashes or dot segments)"
                        .to_string(),
                );
            }
            let prefix = kind == Kind::Prefix;
            out.push(if acl.fold {
                let pattern = regex::path_folded(v, prefix)?;
                one("path", Value::Table(one("regex", string(pattern))))
            } else if prefix {
                one("path", Value::Table(one("prefix", string(v))))
            } else {
                one("path", string(v))
            });
        }
        non_empty(out).map(|out| (out, vec![Approximation::Path]))
    }

    fn method(&mut self, acl: &Acl) -> Matched {
        if self.state.taint.method {
            return Err(changed("method"));
        }
        acl.plain()?;
        let upper = |v: &String| !v.is_empty() && v.bytes().all(|b| b.is_ascii_uppercase());
        if !matches!(acl.method, None | Some("str")) || !acl.values.iter().all(upper) {
            return Err("anvil matches whole upper-case methods only".to_string());
        }
        let value = match acl.values {
            [v] => string(v),
            many => strings(many.iter().cloned()),
        };
        Ok((vec![one("method", value)], Vec::new()))
    }

    fn src(&mut self, acl: &Acl) -> Matched {
        if self.state.taint.src {
            return Err(changed("client address"));
        }
        if acl.fold || !matches!(acl.method, None | Some("ip")) {
            return Err("anvil matches client addresses by CIDR only".to_string());
        }
        let mut inline = Vec::new();
        for v in acl.values {
            let nets = source_nets(v).ok_or("a source value is not an address or CIDR")?;
            inline.extend(nets);
        }
        let mut out = Vec::new();
        for f in &acl.files {
            let (name, _, _) = self.files.list(f, CopiedKind::CidrList)?;
            out.push(one("src_ip", string(format!("@{name}"))));
        }
        if !inline.is_empty() {
            out.push(one("src_ip", strings(inline)));
        }
        non_empty(out).map(|out| (out, Vec::new()))
    }

    fn var(&mut self, acl: &Acl, name: &str) -> Matched {
        if !scoped(name) {
            return Err("only txn and req variables live as long in anvil".to_string());
        }
        if self.state.taint.vars.contains(name) {
            return Err(changed("variable (a rule setting it is not translated)"));
        }
        acl.plain()?;
        if acl.fold || acl.method != Some("str") {
            return Err("anvil compares a variable exactly (-m str) only".to_string());
        }
        let out = acl
            .values
            .iter()
            .map(|v| {
                one(
                    "var",
                    Value::Table(table([("name", string(name)), ("equals", string(v))])),
                )
            })
            .collect();
        Ok((out, Vec::new()))
    }

    fn header(&mut self, acl: &Acl, name: &str) -> Matched {
        let name = header_name(name).ok_or("not a header name")?;
        if self.state.taint.header(&name) {
            return Err(changed("header"));
        }
        let full = acl.base == "req.fhdr";
        let derived = acl.base.rsplit_once('_').map(|(_, kind)| kind);
        if derived.is_some() && acl.method.is_some() {
            return Err("a derived criterion cannot also take -m".to_string());
        }
        let kind = derived.or(acl.method).unwrap_or("str");
        if name == "host" {
            return self.host(acl, &HostFetch::PLAIN, kind);
        }
        if kind == "end" {
            return Err("anvil matches a header suffix for the Host only".to_string());
        }
        if !acl.files.is_empty() {
            return Err("anvil has no list matcher for this header".to_string());
        }
        let header = |test: &str, value: Value| {
            one(
                "header",
                Value::Table(table([("name", string(&name)), (test, value)])),
            )
        };
        let tidy = |v: &String| !v.is_empty() && v.trim() == v && !v.starts_with('@');
        match kind {
            "reg" if !full => Err(
                "HAProxy splits hdr() values at commas and anvil matches the whole line; use \
                 req.fhdr"
                    .to_string(),
            ),
            "reg" => {
                let mut out = Vec::new();
                for v in acl.values {
                    out.push(header("regex", string(regex::header_bytes(v, acl.fold)?)));
                }
                non_empty(out).map(|out| (out, vec![Approximation::HeaderRegex]))
            }
            "found" if full && acl.values.is_empty() => {
                let present = header("present", Value::Boolean(true));
                Ok((vec![present], vec![Approximation::HeaderPresence]))
            }
            "sub" => {
                // `hdr` splits values at commas: a needle without one is found in a
                // part exactly when it is in the whole value.
                let ok = |v: &String| tidy(v) && v.is_ascii() && (full || !v.contains(','));
                if !acl.fold || acl.values.is_empty() || !acl.values.iter().all(ok) {
                    return Err(
                        "anvil's substring match ignores case (-i needed) and takes plain \
                         text without commas"
                            .to_string(),
                    );
                }
                let needles: Vec<String> =
                    acl.values.iter().map(|v| v.to_ascii_lowercase()).collect();
                let test = match needles.as_slice() {
                    [one_needle] => header("contains", string(one_needle)),
                    _ => header("contains_any", strings(needles)),
                };
                // anvil compares the value's bytes, as HAProxy does.
                Ok((vec![test], Vec::new()))
            }
            "str" if full => {
                if acl.fold || acl.values.is_empty() || !acl.values.iter().all(tidy) {
                    return Err("anvil compares a header value exactly, with case".to_string());
                }
                let out = acl.values.iter().map(|v| header("exact", string(v)));
                Ok((out.collect(), Vec::new()))
            }
            _ => Err(
                "anvil compares whole header values (use req.fhdr), exactly, by substring \
                 or by presence; hdr() splits values at commas"
                    .to_string(),
            ),
        }
    }

    /// The Host, read through `fetch`, compared by `kind`.
    fn host(&mut self, acl: &Acl, fetch: &HostFetch, kind: &str) -> Matched {
        if self.state.taint.header("host") {
            return Err(changed("Host"));
        }
        const PLAIN: &str = "a host value with a port, trailing dot or other character anvil \
                             would not compare as written";
        let ipv6 = |what: &str| {
            format!(
                "field(1,:) cuts an IPv6 Host at its first colon, so HAProxy never matches \
                 {what}, and anvil would"
            )
        };
        let mut out = Vec::new();
        // An upper-case letter in a pattern or key.
        let mut upper = false;
        let mut bytes = Vec::new();
        if let Some(lookup) = &fetch.lookup {
            let plain = acl.files.is_empty() && acl.values.is_empty() && !acl.fold;
            if kind != "found" || !plain || lookup.default.is_some() {
                return Err(
                    "a Host map lookup is translated only as a test that the Host is in the \
                     map (-m found, no value, no default)"
                        .to_string(),
                );
            }
            let (source, keys) = self.files.map_keys(lookup.file)?;
            if lookup.suffix && keys.len() > MAX_SUFFIX_KEYS {
                return Err(format!(
                    "the map has more than {MAX_SUFFIX_KEYS} keys, the most anvil writes out \
                     as host suffixes"
                ));
            }
            let mut hosts = Vec::new();
            for (at, key) in keys {
                if fetch.portless && key.starts_with('[') {
                    return Err(ipv6(&format!("map file line {at}")));
                }
                let bare = match key.strip_prefix('.') {
                    Some(rest) if lookup.suffix => rest,
                    _ => &key,
                };
                if !plain_host(bare) {
                    return Err(format!(
                        "map file line {at} is not one host name without port anvil can hold"
                    ));
                }
                upper |= key.bytes().any(|b| b.is_ascii_uppercase());
                if lookup.suffix {
                    if bare == key {
                        bytes.push(key.to_ascii_lowercase());
                    }
                    let suffix = one("suffix", string(key.to_ascii_lowercase()));
                    out.push(one("host", Value::Table(suffix)));
                } else {
                    hosts.push(key);
                }
            }
            if !lookup.suffix && !hosts.is_empty() {
                let list = self.files.add(source, CopiedKind::HostList, &hosts);
                out.push(one("host", string(format!("@{list}"))));
            }
        } else {
            match kind {
                "str" => {
                    for f in &acl.files {
                        let (list, capital, bracketed) =
                            self.files.list(f, CopiedKind::HostList)?;
                        if fetch.portless && bracketed {
                            return Err(ipv6("an entry of the list"));
                        }
                        upper |= capital;
                        out.push(one("host", string(format!("@{list}"))));
                    }
                    for v in acl.values {
                        if fetch.portless && v.starts_with('[') {
                            return Err(ipv6(v));
                        }
                        if !plain_host(v) {
                            return Err(PLAIN.to_string());
                        }
                        upper |= v.bytes().any(|b| b.is_ascii_uppercase());
                        out.push(one("host", string(v.to_ascii_lowercase())));
                    }
                }
                "end" => {
                    if !acl.files.is_empty() {
                        return Err("anvil holds no list of host suffixes".to_string());
                    }
                    for v in acl.values {
                        if fetch.portless && v.starts_with('[') {
                            return Err(ipv6(v));
                        }
                        let bare = v.strip_prefix('.').unwrap_or(v);
                        if !plain_host(bare) {
                            return Err(PLAIN.to_string());
                        }
                        upper |= v.bytes().any(|b| b.is_ascii_uppercase());
                        if bare == v {
                            bytes.push(v.to_ascii_lowercase());
                        }
                        let suffix = one("suffix", string(v.to_ascii_lowercase()));
                        out.push(one("host", Value::Table(suffix)));
                    }
                }
                "reg" => return self.host_regex(acl, fetch),
                _ => {
                    return Err(
                        "anvil compares the Host whole, by suffix (-m end), by regex (-m reg) \
                         or by map lookup (-m found)"
                            .to_string(),
                    );
                }
            }
        }
        let out = non_empty(out)?;
        let mut approximations = vec![Approximation::Host];
        // HAProxy compares with case unless -i, or `lower` with lower-case patterns.
        if !acl.fold && !(fetch.lower && !upper) {
            approximations.push(Approximation::HostCase);
        }
        if !bytes.is_empty() {
            approximations.push(Approximation::ByteSuffix(named(&bytes)));
        }
        Ok((out, approximations))
    }

    /// `hdr(host) -m reg`: a regex on the Host header itself.
    fn host_regex(&mut self, acl: &Acl, fetch: &HostFetch) -> Matched {
        if fetch.lower || fetch.portless {
            return Err(
                "a Host regex is translated on hdr(host) itself only, without converters"
                    .to_string(),
            );
        }
        if !acl.files.is_empty() {
            return Err("anvil holds no list of regexes".to_string());
        }
        let mut out = Vec::new();
        for v in acl.values {
            let pattern = regex::header(v, acl.fold)?;
            let test = table([("name", string("host")), ("regex", string(pattern))]);
            out.push(one("header", Value::Table(test)));
        }
        non_empty(out).map(|out| (out, vec![Approximation::HostHeader]))
    }

    fn rate(&mut self, acl: &Acl, slot: u8) -> Matched {
        if acl.fold || !acl.files.is_empty() || !matches!(acl.method, None | Some("int")) {
            return Err("unexpected flags on a rate criterion".to_string());
        }
        let above = match acl.values {
            [op, n] => match (op.as_str(), super::values::number(n)) {
                ("gt", Some(n)) => Some(n),
                ("ge", Some(n)) => n.checked_sub(1),
                _ => None,
            },
            _ => None,
        }
        .ok_or("anvil only tests that a rate is above a number (gt or ge)")?;
        let track = self
            .state
            .tracks
            .get(&slot)
            .filter(|t| t.always && !self.state.taint.slots.contains(&slot))
            .ok_or(
                "no translated rule before this one tracks the counter for every request, so \
                 anvil would read the table where HAProxy reads nothing",
            )?;
        if self.state.taint.tables.contains(&track.table) {
            return Err("the table is also tracked by a rule that is not translated".to_string());
        }
        if !self.tables.get(&track.table).is_some_and(|t| t.req_rate) {
            return Err("the table is not translated or stores no http_req_rate".to_string());
        }
        let rate = table([
            ("table", string(&track.table)),
            ("counter", string("http_req_rate")),
            ("above", int(above)),
        ]);
        let rate = one("rate", Value::Table(rate));
        Ok((vec![rate], vec![Approximation::Rate]))
    }
}

type Matched = Result<(Vec<Table>, Vec<Approximation>), String>;

struct Acl<'a> {
    base: &'a str,
    fold: bool,
    method: Option<&'a str>,
    files: Vec<&'a str>,
    values: &'a [String],
}

impl Acl<'_> {
    /// Values written inline, compared with case.
    fn plain(&self) -> Result<(), String> {
        if !self.files.is_empty() {
            Err("anvil has no list file for this criterion".to_string())
        } else if self.fold {
            Err("anvil compares this with case, so -i has no equivalent".to_string())
        } else if self.values.is_empty() {
            Err("the ACL has no value".to_string())
        } else {
            Ok(())
        }
    }
}

fn non_empty(out: Vec<Table>) -> Result<Vec<Table>, String> {
    if out.is_empty() {
        Err("the ACL has no value".to_string())
    } else {
        Ok(out)
    }
}

fn changed(what: &str) -> String {
    format!("an earlier rule changes the {what}, and anvil matches the request as received")
}

/// A variable name that lives as long as anvil's variables do.
pub(crate) fn scoped(name: &str) -> bool {
    (name.starts_with("txn.") || name.starts_with("req."))
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'.' || b == b'_')
}
