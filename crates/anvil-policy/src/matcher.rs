//! Compiled request matchers.

use crate::compile::{parse_cidr, parse_suffix_key, suffix_matches};
use crate::stick::{NoRate, RateCounter, RateEnv};
use crate::{CompiledList, Data, Host, NormalizedPath};
use anvil_config::Diagnostic;
use anvil_config::schema::{
    AsnMatch, HeaderMatch, HostMatch, IpMatch, Match, OneOrMany, PathMatch, QueryMatch, RateMatch,
    VarMatch,
};
use http::header::HeaderName;
use ipnet::IpNet;
use regex::{Regex, RegexBuilder};
use std::collections::BTreeMap;
use std::net::IpAddr;

const MAX_REGEX_LEN: usize = 1024;
/// The most AS numbers one `asn` matcher lists.
const MAX_ASN_LIST: usize = 100_000;

#[derive(Debug)]
pub struct RequestFacts<'a> {
    pub method: &'a http::Method,
    pub host: &'a Host,
    pub path: &'a NormalizedPath,
    pub query: Option<&'a str>,
    pub headers: &'a http::HeaderMap,
    pub peer_ip: IpAddr,
}

#[derive(Debug)]
pub struct EvalState {
    pub client_ip: IpAddr,
    pub vars: BTreeMap<String, String>,
}

/// The compiled size limit of one config regex.
const REGEX_SIZE_LIMIT: usize = 1 << 20;

/// Compile a config regex, enforcing the length and size limits.
pub(crate) fn build_regex(pattern: &str) -> Result<Regex, String> {
    check_regex_len(pattern)?;
    RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| regex_error(&e))
}

/// As `build_regex`, for matching bytes that need not be UTF-8 (header values).
/// The syntax and flags are the same, Unicode mode on by default: on valid UTF-8 it
/// matches exactly what `build_regex` would.
fn build_bytes_regex(pattern: &str) -> Result<regex::bytes::Regex, String> {
    check_regex_len(pattern)?;
    regex::bytes::RegexBuilder::new(pattern)
        .size_limit(REGEX_SIZE_LIMIT)
        .build()
        .map_err(|e| regex_error(&e))
}

/// Whether `pattern` is a header regex a config may hold: within the length and
/// compiled-size limits, in the syntax `header = { regex = ... }` compiles.
pub fn check_header_regex(pattern: &str) -> Result<(), String> {
    build_bytes_regex(pattern).map(|_| ())
}

/// Whether `pattern` is a path regex a config may hold: within the length and
/// compiled-size limits, in the syntax `path = { regex = ... }` compiles.
pub fn check_path_regex(pattern: &str) -> Result<(), String> {
    build_regex(pattern).map(|_| ())
}

fn check_regex_len(pattern: &str) -> Result<(), String> {
    if pattern.chars().count() > MAX_REGEX_LEN {
        return Err(format!("regex is longer than {MAX_REGEX_LEN} characters"));
    }
    Ok(())
}

/// The regex error, on one line and without the pattern: a pattern compared with a
/// credential header can hold the credential, and the error reaches logs and terminals.
fn regex_error(e: &regex::Error) -> String {
    match e {
        regex::Error::CompiledTooBig(limit) => {
            format!("bad regex: it compiles larger than the limit of {limit} bytes")
        }
        // The syntax error quotes the pattern with a caret under the fault; only its
        // `error:` line names the kind.
        regex::Error::Syntax(text) => match text
            .lines()
            .filter_map(|l| l.trim().strip_prefix("error:"))
            .next()
        {
            Some(kind) => format!("bad regex: {}", kind.trim()),
            None => "bad regex: invalid syntax".to_string(),
        },
        _ => "bad regex".to_string(),
    }
}

/// A regex compared by its pattern string.
#[derive(Debug, Clone)]
struct Rx(Regex);

impl PartialEq for Rx {
    fn eq(&self, other: &Rx) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

/// A bytes regex compared by its pattern string.
#[derive(Debug, Clone)]
struct BytesRx(regex::bytes::Regex);

impl PartialEq for BytesRx {
    fn eq(&self, other: &BytesRx) -> bool {
        self.0.as_str() == other.0.as_str()
    }
}

/// Header values are matched as bytes, so a value that is not UTF-8 is still seen.
#[derive(Debug, Clone, PartialEq)]
enum HeaderTest {
    Exact(String),
    /// ASCII-lowercased needle.
    Contains(String),
    /// ASCII-lowercased needles.
    ContainsAny(Vec<String>),
    Regex(BytesRx),
    Present(bool),
}

#[derive(Debug, Clone, PartialEq)]
enum QueryTest {
    Exact(String),
    Present(bool),
}

#[derive(Debug, Clone, PartialEq)]
enum Inner {
    HostExact(Host),
    HostList(String),
    HostSuffix(String),
    HostMap(String),
    PathExact(String),
    PathPrefix(String),
    PathRegex(Rx),
    Method(Vec<String>),
    Header(HeaderName, HeaderTest),
    Query(String, QueryTest),
    SrcList(String),
    SrcCidrs(Vec<IpNet>),
    Var(String, String),
    Bot(bool),
    Rate(String, RateCounter, u64),
    /// Sorted, deduplicated AS numbers; true for `not_in`.
    Asn(Vec<u32>, bool),
    And(Vec<Inner>),
    Or(Vec<Inner>),
    Not(Box<Inner>),
}

/// A compiled `Match`. Equality is structural, with regexes compared by pattern.
#[derive(Debug, Clone, PartialEq)]
pub struct Matcher(Inner);

struct Ctx<'a> {
    data: &'a Data,
    ctx: &'a str,
    errors: Vec<Diagnostic>,
}

impl Ctx<'_> {
    fn err(&mut self, message: String) {
        self.errors.push(Diagnostic {
            file: Default::default(),
            line: None,
            message: format!("{}: {message}", self.ctx),
        });
    }

    fn regex(&mut self, pattern: &str) -> Option<Rx> {
        match build_regex(pattern) {
            Ok(r) => Some(Rx(r)),
            Err(e) => {
                self.err(e);
                None
            }
        }
    }

    /// Resolve `@name` against the lists, requiring the given kind.
    fn list_ref(&mut self, name: &str, want: &str) -> Option<String> {
        match (self.data.lists.get(name), want) {
            (Some(CompiledList::Hosts(_)), "host") | (Some(CompiledList::Cidrs(_)), "cidr") => {
                Some(name.to_owned())
            }
            (Some(_), _) => {
                self.err(format!("list {name:?} is not a {want} list"));
                None
            }
            (None, _) => {
                self.err(format!("unknown list {name:?}"));
                None
            }
        }
    }

    fn host(&mut self, h: &HostMatch, out: &mut Vec<Inner>) {
        match h {
            HostMatch::Exact(s) => {
                if let Some(name) = s.strip_prefix('@') {
                    out.extend(self.list_ref(name, "host").map(Inner::HostList));
                } else {
                    match Host::parse(s) {
                        Ok(h) => out.push(Inner::HostExact(h)),
                        Err(e) => self.err(format!("bad host {s:?}: {e}")),
                    }
                }
            }
            HostMatch::Suffix { suffix } => match parse_suffix_key(suffix) {
                Ok(k) => out.push(Inner::HostSuffix(k)),
                Err(e) => self.err(format!("bad host suffix {suffix:?}: {e}")),
            },
            HostMatch::Map { map } => {
                if self.data.maps.contains_key(map) {
                    out.push(Inner::HostMap(map.clone()));
                } else {
                    self.err(format!("unknown map {map:?}"));
                }
            }
        }
    }

    /// A path value must itself be a valid request path; the matcher compares
    /// against its decoded form, as requests are compared.
    fn path_value(&mut self, s: &str) -> Option<String> {
        match NormalizedPath::parse(s) {
            Ok(p) => Some(p.decoded().to_owned()),
            Err(e) => {
                self.err(format!("bad path {s:?}: {e}"));
                None
            }
        }
    }

    fn path(&mut self, p: &PathMatch, out: &mut Vec<Inner>) {
        match p {
            PathMatch::Exact(s) => out.extend(self.path_value(s).map(Inner::PathExact)),
            PathMatch::Prefix { prefix } => {
                out.extend(self.path_value(prefix).map(Inner::PathPrefix))
            }
            PathMatch::Regex { regex } => out.extend(self.regex(regex).map(Inner::PathRegex)),
        }
    }

    /// Methods are compared exactly, so only uppercase tokens can ever match.
    fn method(&mut self, m: &OneOrMany, out: &mut Vec<Inner>) {
        let list = match m {
            OneOrMany::One(s) => vec![s.clone()],
            OneOrMany::Many(v) => v.clone(),
        };
        let mut ok = true;
        for s in &list {
            if s.is_empty() || !s.bytes().all(|b| b.is_ascii_uppercase()) {
                self.err(format!(
                    "bad method {s:?}: use an uppercase HTTP method such as \"GET\""
                ));
                ok = false;
            }
        }
        if ok {
            out.push(Inner::Method(list));
        }
    }

    fn header(&mut self, h: &HeaderMatch, out: &mut Vec<Inner>) {
        let name = match HeaderName::from_bytes(h.name.as_bytes()) {
            Ok(n) => n,
            Err(_) => {
                self.err(format!("bad header name {:?}", h.name));
                return;
            }
        };
        let set = [
            h.exact.is_some(),
            h.contains.is_some(),
            h.contains_any.is_some(),
            h.regex.is_some(),
            h.present.is_some(),
        ]
        .iter()
        .filter(|b| **b)
        .count();
        if set != 1 {
            self.err(format!(
                "header {:?} needs exactly one of exact, contains, contains_any, regex, present (found {set})",
                h.name
            ));
            return;
        }
        let mut push = |t: HeaderTest| out.push(Inner::Header(name.clone(), t));
        if let Some(v) = &h.exact {
            push(HeaderTest::Exact(v.clone()));
        }
        if let Some(v) = &h.contains {
            push(HeaderTest::Contains(v.to_ascii_lowercase()));
        }
        if let Some(vs) = &h.contains_any {
            push(HeaderTest::ContainsAny(
                vs.iter().map(|v| v.to_ascii_lowercase()).collect(),
            ));
        }
        if let Some(p) = &h.regex {
            match build_bytes_regex(p) {
                Ok(rx) => push(HeaderTest::Regex(BytesRx(rx))),
                Err(e) => self.err(e),
            }
        }
        if let Some(b) = h.present {
            push(HeaderTest::Present(b));
        }
    }

    fn query(&mut self, q: &QueryMatch, out: &mut Vec<Inner>) {
        let set = usize::from(q.exact.is_some()) + usize::from(q.present.is_some());
        if set != 1 {
            self.err(format!(
                "query param {:?} needs exactly one of exact, present (found {set})",
                q.param
            ));
            return;
        }
        let name = String::from_utf8_lossy(&normalize_name(q.param.as_bytes())).into_owned();
        if let Some(v) = &q.exact {
            if has_escape(v) {
                self.err(format!(
                    "query param {:?}: exact value {v:?} contains a %XX escape; values are compared decoded, so write the decoded text",
                    q.param
                ));
                return;
            }
            out.push(Inner::Query(name.clone(), QueryTest::Exact(v.clone())));
        }
        if let Some(b) = q.present {
            out.push(Inner::Query(name, QueryTest::Present(b)));
        }
    }

    fn src_ip(&mut self, ip: &IpMatch, out: &mut Vec<Inner>) {
        match ip {
            IpMatch::List(s) => match s.strip_prefix('@') {
                Some(name) => out.extend(self.list_ref(name, "cidr").map(Inner::SrcList)),
                None => self.err(format!(
                    "src_ip {s:?} must be a list reference like \"@name\""
                )),
            },
            IpMatch::Cidrs(items) => {
                let mut nets = Vec::new();
                for s in items {
                    match parse_cidr(s) {
                        Ok(n) => nets.push(n),
                        Err(e) => self.err(e),
                    }
                }
                out.push(Inner::SrcCidrs(nets));
            }
        }
    }

    fn rate(&mut self, r: &RateMatch, out: &mut Vec<Inner>) {
        let Some(spec) = self.data.tables.get(&r.table) else {
            self.err(format!("rate: unknown stick table {:?}", r.table));
            return;
        };
        let Some(c) = RateCounter::parse(&r.counter) else {
            self.err(format!(
                "rate: counter {:?} is not http_req_rate, http_err_rate, conn_cur or gpc[<i>]",
                r.counter
            ));
            return;
        };
        if !spec.stores(c) {
            self.err(format!(
                "rate: table {:?} does not store {}",
                r.table,
                c.label()
            ));
            return;
        }
        out.push(Inner::Rate(r.table.clone(), c, r.above));
    }

    fn asn(&mut self, a: &AsnMatch, out: &mut Vec<Inner>) {
        if !self.data.asn_declared {
            self.err("asn needs an [asn] section with a database".to_string());
            return;
        }
        let (list, negate) = match (&a.r#in, &a.not_in) {
            (Some(l), None) => (l, false),
            (None, Some(l)) => (l, true),
            (i, n) => {
                let found = usize::from(i.is_some()) + usize::from(n.is_some());
                self.err(format!(
                    "asn needs exactly one of in, not_in (found {found})"
                ));
                return;
            }
        };
        if list.is_empty() {
            self.err("asn list must not be empty".to_string());
            return;
        }
        if list.len() > MAX_ASN_LIST {
            self.err(format!(
                "asn list has {} AS numbers; at most {MAX_ASN_LIST}",
                list.len()
            ));
            return;
        }
        let mut list = list.clone();
        list.sort_unstable();
        list.dedup();
        out.push(Inner::Asn(list, negate));
    }

    fn compile(&mut self, m: &Match) -> Inner {
        let mut parts = Vec::new();
        if let Some(h) = &m.host {
            self.host(h, &mut parts);
        }
        if let Some(p) = &m.path {
            self.path(p, &mut parts);
        }
        if let Some(meth) = &m.method {
            self.method(meth, &mut parts);
        }
        if let Some(h) = &m.header {
            self.header(h, &mut parts);
        }
        if let Some(q) = &m.query {
            self.query(q, &mut parts);
        }
        if let Some(ip) = &m.src_ip {
            self.src_ip(ip, &mut parts);
        }
        if let Some(VarMatch { name, equals }) = &m.var {
            parts.push(Inner::Var(name.clone(), equals.clone()));
        }
        if let Some(b) = m.bot {
            parts.push(Inner::Bot(b));
        }
        if let Some(r) = &m.rate {
            self.rate(r, &mut parts);
        }
        if let Some(a) = &m.asn {
            self.asn(a, &mut parts);
        }
        if let Some(all) = &m.all {
            parts.push(Inner::And(all.iter().map(|c| self.compile(c)).collect()));
        }
        if let Some(any) = &m.any {
            parts.push(Inner::Or(any.iter().map(|c| self.compile(c)).collect()));
        }
        if let Some(not) = &m.not {
            parts.push(Inner::Not(Box::new(self.compile(not))));
        }
        if parts.len() == 1 {
            parts.remove(0)
        } else {
            Inner::And(parts)
        }
    }
}

/// A host matcher found in a positive position.
#[derive(Debug, PartialEq)]
pub(crate) enum HostRef<'a> {
    Exact(&'a Host),
    List(&'a str),
    /// A normalized suffix key; a leading `.` means subdomains only.
    Suffix(&'a str),
    Map(&'a str),
}

fn positive_hosts<'a>(m: &'a Inner, out: &mut Vec<HostRef<'a>>) {
    match m {
        Inner::HostExact(h) => out.push(HostRef::Exact(h)),
        Inner::HostList(l) => out.push(HostRef::List(l)),
        Inner::HostSuffix(s) => out.push(HostRef::Suffix(s)),
        Inner::HostMap(n) => out.push(HostRef::Map(n)),
        Inner::And(v) | Inner::Or(v) => v.iter().for_each(|i| positive_hosts(i, out)),
        // A name under `not` is one the rule excludes, never one it serves.
        Inner::Not(_) => {}
        _ => {}
    }
}

impl Matcher {
    /// Every host matcher in a positive position: the rule's own, and inside `all` and `any`.
    pub(crate) fn positive_hosts(&self) -> Vec<HostRef<'_>> {
        let mut out = Vec::new();
        positive_hosts(&self.0, &mut out);
        out
    }

    /// Compile a config matcher. `ctx` (for example `listener "https" rule 3`)
    /// prefixes every diagnostic message. All errors are reported.
    pub fn compile(m: &Match, data: &Data, ctx: &str) -> Result<Matcher, Vec<Diagnostic>> {
        let mut c = Ctx {
            data,
            ctx,
            errors: Vec::new(),
        };
        let inner = c.compile(m);
        if c.errors.is_empty() {
            Ok(Matcher(inner))
        } else {
            Err(c.errors)
        }
    }

    /// Evaluate with no stick tables read: a `rate` matcher is false. The ASN cache is
    /// read, not written.
    ///
    /// Path matchers read only the path as received (`decoded`), never the
    /// `;`-stripped view, so this is not an access decision for a path with `;`.
    /// Policy evaluation does not call it: `Policy` evaluates each rule that reads the
    /// path on both views and refuses the request when they disagree (ruling R6).
    pub fn matches(&self, req: &RequestFacts, state: &EvalState, data: &Data) -> bool {
        self.matches_view(req.path.decoded(), req, state, data)
    }

    /// As `matches`, with every path matcher reading `path`, one of `req.path.views()`.
    /// The policy evaluates a rule on each view and refuses the request when they differ.
    pub fn matches_view(
        &self,
        path: &str,
        req: &RequestFacts,
        state: &EvalState,
        data: &Data,
    ) -> bool {
        let ctx = Eval {
            req,
            path,
            state,
            data,
            env: &NoRate,
            read_only: true,
        };
        eval(&self.0, &ctx)
    }

    /// `path` is the view path matchers read; `read_only` leaves the ASN cache as it is
    /// (for `explain`).
    pub(crate) fn matches_with(
        &self,
        path: &str,
        req: &RequestFacts,
        state: &EvalState,
        data: &Data,
        env: &dyn RateEnv,
        read_only: bool,
    ) -> bool {
        let ctx = Eval {
            req,
            path,
            state,
            data,
            env,
            read_only,
        };
        eval(&self.0, &ctx)
    }

    /// True when a path matcher appears anywhere in the matcher, so its result can
    /// depend on which view of the path it reads.
    pub(crate) fn reads_path(&self) -> bool {
        reads_path(&self.0)
    }

    /// True when a `rate` matcher appears anywhere in the matcher, so its result depends on
    /// the stick tables' counters.
    pub(crate) fn has_rate(&self) -> bool {
        has_rate(&self.0)
    }

    /// True when the matcher accepts every request (an empty `Match`).
    pub fn is_match_all(&self) -> bool {
        match_all(&self.0)
    }

    /// True when the matcher reads a variable or the client IP, which
    /// `set_var` and `set_real_ip` can change between rules.
    pub(crate) fn reads_state(&self) -> bool {
        reads_state(&self.0)
    }
}

fn reads_state(i: &Inner) -> bool {
    match i {
        Inner::Var(..)
        | Inner::SrcList(_)
        | Inner::SrcCidrs(_)
        | Inner::Rate(..)
        | Inner::Asn(..) => true,
        Inner::And(v) | Inner::Or(v) => v.iter().any(reads_state),
        Inner::Not(c) => reads_state(c),
        Inner::HostExact(_)
        | Inner::HostList(_)
        | Inner::HostSuffix(_)
        | Inner::HostMap(_)
        | Inner::PathExact(_)
        | Inner::PathPrefix(_)
        | Inner::PathRegex(_)
        | Inner::Method(_)
        | Inner::Header(..)
        | Inner::Bot(_)
        | Inner::Query(..) => false,
    }
}

fn has_rate(i: &Inner) -> bool {
    match i {
        Inner::Rate(..) => true,
        Inner::And(v) | Inner::Or(v) => v.iter().any(has_rate),
        Inner::Not(c) => has_rate(c),
        Inner::HostExact(_)
        | Inner::HostList(_)
        | Inner::HostSuffix(_)
        | Inner::HostMap(_)
        | Inner::PathExact(_)
        | Inner::PathPrefix(_)
        | Inner::PathRegex(_)
        | Inner::Method(_)
        | Inner::Header(..)
        | Inner::Query(..)
        | Inner::SrcList(_)
        | Inner::SrcCidrs(_)
        | Inner::Var(..)
        | Inner::Bot(_)
        | Inner::Asn(..) => false,
    }
}

fn reads_path(i: &Inner) -> bool {
    match i {
        Inner::PathExact(_) | Inner::PathPrefix(_) | Inner::PathRegex(_) => true,
        Inner::And(v) | Inner::Or(v) => v.iter().any(reads_path),
        Inner::Not(c) => reads_path(c),
        Inner::HostExact(_)
        | Inner::HostList(_)
        | Inner::HostSuffix(_)
        | Inner::HostMap(_)
        | Inner::Method(_)
        | Inner::Header(..)
        | Inner::Query(..)
        | Inner::SrcList(_)
        | Inner::SrcCidrs(_)
        | Inner::Var(..)
        | Inner::Bot(_)
        | Inner::Rate(..)
        | Inner::Asn(..) => false,
    }
}

fn match_all(i: &Inner) -> bool {
    matches!(i, Inner::And(v) if v.iter().all(match_all))
}

/// One evaluation of a matcher: the request, the one view of its path every path
/// matcher reads, and the evaluation state.
struct Eval<'a> {
    req: &'a RequestFacts<'a>,
    path: &'a str,
    state: &'a EvalState,
    data: &'a Data,
    env: &'a dyn RateEnv,
    read_only: bool,
}

fn eval(i: &Inner, ctx: &Eval) -> bool {
    let Eval {
        req,
        path,
        state,
        data,
        env,
        read_only,
    } = *ctx;
    let eval = |c: &Inner| eval(c, ctx);
    match i {
        Inner::HostExact(h) => req.host == h,
        Inner::HostList(n) => matches!(
            data.lists.get(n),
            Some(CompiledList::Hosts(s)) if s.contains(req.host)
        ),
        Inner::HostSuffix(k) => suffix_matches(k, req.host.as_str()),
        Inner::HostMap(n) => data
            .maps
            .get(n)
            .is_some_and(|m| m.lookup(req.host).is_some()),
        Inner::PathExact(p) => path == p,
        Inner::PathPrefix(p) => path.starts_with(p.as_str()),
        Inner::PathRegex(r) => r.0.is_match(path),
        Inner::Method(ms) => ms.iter().any(|m| m == req.method.as_str()),
        Inner::Header(name, test) => header_matches(req.headers, name, test),
        Inner::Query(param, test) => {
            let mut values = query_values(req.query, param);
            match test {
                QueryTest::Exact(v) => values.any(|x| x == v.as_bytes()),
                QueryTest::Present(b) => values.next().is_some() == *b,
            }
        }
        Inner::SrcList(n) => matches!(
            data.lists.get(n),
            Some(CompiledList::Cidrs(nets)) if in_nets(nets, state.client_ip)
        ),
        Inner::SrcCidrs(nets) => in_nets(nets, state.client_ip),
        Inner::Var(n, v) => state.vars.get(n).is_some_and(|x| x == v),
        Inner::Bot(want) => data.bots.is_bot(req.headers) == *want,
        Inner::Rate(table, counter, above) => {
            let hit = env.rate(table, *counter).is_some_and(|v| v > *above);
            if hit {
                env.hit(table, *counter);
            }
            hit
        }
        // The client IP as `set_real_ip` left it, the same value a `src_ip` key uses.
        // No AS number matches no `in` list and every `not_in` list.
        Inner::Asn(list, negate) => match data
            .asn
            .as_ref()
            .and_then(|a| a.get(state.client_ip, read_only))
        {
            Some(n) => list.binary_search(&n).is_ok() != *negate,
            None => *negate,
        },
        // Rate hits are kept only for the branches that made the matcher true.
        Inner::And(v) => {
            let mark = env.mark();
            let ok = v.iter().all(eval);
            if !ok {
                env.reset(mark);
            }
            ok
        }
        Inner::Or(v) => {
            let mark = env.mark();
            for c in v {
                if eval(c) {
                    return true;
                }
                env.reset(mark);
            }
            false
        }
        Inner::Not(c) => {
            let mark = env.mark();
            let ok = eval(c);
            env.reset(mark);
            !ok
        }
    }
}

pub(crate) fn in_nets(nets: &[IpNet], ip: IpAddr) -> bool {
    let ip = ip.to_canonical();
    nets.iter().any(|n| n.contains(&ip))
}

/// Every value of `param`, name and value each decoded exactly once (`%XX`
/// and `+` as space). A bare `param` has the empty value. Matching any copy
/// means `debug=0&debug=1` cannot slip past a rule on `debug=1`, whichever
/// copy the upstream reads.
///
/// Pairs are split on `&` and `;` (Rack, Perl CGI and older Python split on
/// both). Names are compared after `normalize_name`, which folds the ways PHP
/// rewrites a name, so `de.bug`, ` debug` and `debug[]` all count as `debug`.
/// For a deny rule these only ever widen the match.
fn query_values<'a>(query: Option<&'a str>, param: &'a str) -> impl Iterator<Item = Vec<u8>> + 'a {
    query
        .unwrap_or("")
        .split(['&', ';'])
        .filter_map(move |pair| {
            let (k, v) = pair.split_once('=').unwrap_or((pair, ""));
            (!pair.is_empty() && normalize_name(&decode_component(k)) == param.as_bytes())
                .then(|| decode_component(v))
        })
}

/// PHP-style name folding: leading spaces dropped, everything from the first
/// `[` dropped, `.` and space turned into `_`.
fn normalize_name(name: &[u8]) -> Vec<u8> {
    let start = name.iter().position(|&c| c != b' ').unwrap_or(name.len());
    let name = &name[start..];
    let end = name.iter().position(|&c| c == b'[').unwrap_or(name.len());
    name[..end]
        .iter()
        .map(|&c| if c == b'.' || c == b' ' { b'_' } else { c })
        .collect()
}

/// True when `s` contains a well-formed `%XX` escape.
fn has_escape(s: &str) -> bool {
    s.as_bytes()
        .windows(3)
        .any(|w| w[0] == b'%' && hex(&w[1]).is_some() && hex(&w[2]).is_some())
}

/// Form-style decode, applied once: `+` becomes a space and a valid `%XX`
/// becomes its byte. A malformed escape is kept as literal text.
fn decode_component(s: &str) -> Vec<u8> {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        match b[i] {
            b'+' => {
                out.push(b' ');
                i += 1;
            }
            b'%' => match (b.get(i + 1).and_then(hex), b.get(i + 2).and_then(hex)) {
                (Some(hi), Some(lo)) => {
                    out.push(hi << 4 | lo);
                    i += 3;
                }
                _ => {
                    out.push(b'%');
                    i += 1;
                }
            },
            c => {
                out.push(c);
                i += 1;
            }
        }
    }
    out
}

fn hex(c: &u8) -> Option<u8> {
    (*c as char).to_digit(16).map(|d| d as u8)
}

fn header_matches(headers: &http::HeaderMap, name: &HeaderName, test: &HeaderTest) -> bool {
    if let HeaderTest::Present(b) = test {
        return headers.contains_key(name) == *b;
    }
    // Every value is tested as bytes: skipping one that is not UTF-8 would let a
    // single stray byte hide it from a deny rule.
    headers.get_all(name).iter().any(|v| {
        let v = v.as_bytes();
        match test {
            HeaderTest::Exact(e) => v == e.as_bytes(),
            HeaderTest::Contains(n) => contains_bytes(&v.to_ascii_lowercase(), n.as_bytes()),
            HeaderTest::ContainsAny(ns) => {
                let lower = v.to_ascii_lowercase();
                ns.iter().any(|n| contains_bytes(&lower, n.as_bytes()))
            }
            // Unicode-mode `.`, `[^...]`, `\S` and `\D` never match a lone invalid byte,
            // so a value that is not UTF-8 is also tested with each invalid sequence
            // as U+FFFD: one stray byte cannot break a `.*` a deny rule relies on.
            HeaderTest::Regex(r) => {
                r.0.is_match(v)
                    || (std::str::from_utf8(v).is_err()
                        && r.0.is_match(String::from_utf8_lossy(v).as_bytes()))
            }
            HeaderTest::Present(_) => false,
        }
    })
}

/// True when `needle` occurs in `hay`, in time linear in both; the empty needle
/// occurs everywhere.
fn contains_bytes(hay: &[u8], needle: &[u8]) -> bool {
    memchr::memmem::find(hay, needle).is_some()
}
