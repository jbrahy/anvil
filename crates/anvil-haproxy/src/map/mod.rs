//! Mapping a parsed haproxy.cfg to anvil's configuration.
//!
//! The rule: the output never behaves differently from the input without saying so. A
//! line counts as translated only where a translation marks it; every other line is
//! reported at the end, so a directive nothing here looks at cannot disappear.

mod backend;
mod cond;
mod files;
mod forwardfor;
mod frontend;
mod regex;
mod report;
mod rules;
mod section;
mod service;
mod settings;
mod values;

pub use files::{CopiedFile, CopiedKind};
pub(crate) use report::{MARKER, describe, printable};
pub use report::{Note, Unsupported};
pub use service::{HandlerKind, MAX_SERVICES, Options, Service};

use crate::{HaproxyConfig, Section, SectionKind};
use anvil_config::{DataSet, LoadedConfig, RawEntry, RawFile};
use backend::Site;
use cond::{State, TableInfo};
use files::Files;
use report::{BEHAVIOR, Report};
use section::{Line, Setting, header_problem, setting};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::{self, Write as _};
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use toml::{Table, Value};
use values::{int, number, string, table};

/// Where `anvil import certbot --store` will put what TLS listeners serve, relative to
/// the directory anvil is started in.
const CERT_STORE: &str = "anvil-store";

/// The outcome of a conversion.
pub struct MapResult {
    /// `toml`, parsed. With no listeners there is nothing anvil could serve.
    pub config: anvil_config::Config,
    /// The text of `anvil.toml`.
    pub toml: String,
    /// The map and list files the config names.
    pub copied_files: Vec<CopiedFile>,
    /// What the output does not reproduce, in line order.
    pub unsupported: Vec<Unsupported>,
    pub notes: Vec<Note>,
    /// Lines the output reproduces (in whole, unless also in `unsupported`).
    pub translated: BTreeSet<usize>,
    /// The input's directory, which the output may not go into.
    pub(crate) base_dir: Option<PathBuf>,
}

/// The config, the copied files and the report's entries hold config text, which can be
/// secret: only names, counts and line numbers are shown.
impl fmt::Debug for MapResult {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MapResult")
            .field("listeners", &self.config.listeners.len())
            .field("copied_files", &self.copied_files)
            .field("unsupported", &self.unsupported.len())
            .field("notes", &self.notes.len())
            .field("translated", &self.translated)
            .finish_non_exhaustive()
    }
}

impl MapResult {
    /// What `anvil_config::load` would return once the files are written beside
    /// `config_path`.
    pub fn loaded(&self, config_path: &Path) -> LoadedConfig {
        let base = config_path.parent().unwrap_or(Path::new(""));
        let mut data = DataSet::default();
        for f in &self.copied_files {
            let entries = files::data_lines(&f.contents)
                .map(|(line, text)| {
                    let mut fields = text.split_whitespace().map(str::to_string);
                    RawEntry {
                        line,
                        key: fields.next().unwrap_or_default(),
                        value: fields.next(),
                    }
                })
                .collect();
            let raw = RawFile {
                path: base.join(&f.target),
                entries,
            };
            match f.kind {
                CopiedKind::Map | CopiedKind::SuffixMap => data.maps.insert(f.name.clone(), raw),
                _ => data.lists.insert(f.name.clone(), raw),
            };
        }
        LoadedConfig {
            config: self.config.clone(),
            config_path: config_path.to_path_buf(),
            data,
        }
    }

    /// How many entries are marked `SECURITY:`.
    pub fn security_count(&self) -> usize {
        self.unsupported.iter().filter(|u| u.is_security()).count()
    }

    /// How many entries are `APPROXIMATE:`: emitted, but not exactly as HAProxy behaves.
    pub fn approximate_count(&self) -> usize {
        self.unsupported
            .iter()
            .filter(|u| u.is_approximate())
            .count()
    }

    /// The text of `unsupported.txt`: redacted, one escaped line per entry.
    pub fn report_text(&self) -> String {
        let mut out = format!(
            "{MARKER}# {} not translated exactly: {} APPROXIMATE, {} SECURITY (an entry can \
             be both)\n",
            self.unsupported.len(),
            self.approximate_count(),
            self.security_count()
        );
        for u in &self.unsupported {
            out.push_str(&describe(u));
            out.push('\n');
        }
        out
    }

    /// The notes as printable lines.
    pub fn note_lines(&self) -> Vec<String> {
        self.notes
            .iter()
            .map(|n| match n.line {
                0 => printable(&n.text),
                line => printable(&format!("line {line}: {}", n.text)),
            })
            .collect()
    }
}

/// The converter's own output failed to parse: a bug, reported rather than written.
#[derive(Debug, thiserror::Error)]
#[error("the generated config is not valid: {0}")]
pub struct MapError(String);

/// A `frontend`, `backend` or `listen` section with what it inherits.
pub(crate) struct Proxy<'a> {
    pub section: &'a Section,
    pub name: &'a str,
    /// Inherited lines, then its own.
    pub lines: Vec<Line<'a>>,
    /// Why nothing of it is translated.
    pub problem: Option<&'static str>,
    header: crate::Directive,
}

impl<'a> Proxy<'a> {
    pub fn header(&'a self) -> Line<'a> {
        Line {
            d: &self.header,
            section: self.section,
            bad: None,
            inherited: false,
        }
    }

    fn listens(&self) -> bool {
        self.section.kind != SectionKind::Backend
    }

    fn serves(&self) -> bool {
        self.section.kind != SectionKind::Frontend
    }
}

pub(crate) struct Mapper<'a> {
    cfg: &'a HaproxyConfig,
    /// What the operator adds (`--service`).
    options: &'a Options,
    /// Lines of emitted `use-service` rules, with the Lua service each maps.
    pub services_used: BTreeMap<usize, String>,
    pub report: Report,
    pub files: Files,
    /// `[stick_tables]` and what `rate` criteria need of them.
    pub stick: Table,
    pub tables: BTreeMap<String, TableInfo>,
    pub sites: BTreeMap<String, Site>,
    pub listens_with_rules: BTreeSet<String>,
    pub bound: BTreeSet<SocketAddr>,
    pub listeners: Vec<Value>,
    pub listener_names: BTreeSet<String>,
    pub tls: bool,
    /// An emitted `use_backend` has a `rate` matcher: anvil then puts Retry-After on a
    /// 429 of the backend it reaches.
    pub rate_routed: bool,
    /// Backend rules answering 429 with no rate match of their own phase before them.
    pub unrated_429: Vec<Line<'a>>,
    /// What the whole config says about Host variables, X-Forwarded-For and set-src.
    pub idioms: rules::Idioms,
    /// What holds for the rules being translated now.
    pub chain: rules::Chain,
    /// What holds on every way from a translated frontend to each backend.
    pub reach: BTreeMap<String, rules::Chain>,
    /// Rules setting a variable from the Host, by line: they emit nothing, and readers
    /// of the variable use `{host}`.
    pub host_writers: BTreeMap<usize, (Line<'a>, String)>,
    /// The first rule setting X-Forwarded-For from `%[src]`.
    pub xff_line: Option<Line<'a>>,
    /// The backends reached on some way without such a rule or `option forwardfor`.
    pub xff_bare: Vec<String>,
    /// Plain `option forwardfor` lines, settled once every rule is known.
    pub forwardfor_pending: Vec<forwardfor::Pending<'a>>,
    /// `[trusted_proxies]`, from translated `set-src` rules.
    pub trusted: Table,
    /// The lines of the translated `set-src` rules.
    pub real_ip_lines: BTreeSet<usize>,
    /// Emitted rules reading the client address, with the translated set-src before
    /// them and whether they set a header to `%[src]`.
    pub src_readers: Vec<(Line<'a>, Option<usize>, bool)>,
    /// Lists merged into a trusted proxy's: written only if something else names them.
    pub merged_from: BTreeSet<String>,
}

/// Translate `cfg`. Map and list files are read from `base_dir`, the config's directory,
/// and nowhere else.
pub fn map(cfg: &HaproxyConfig, base_dir: &Path) -> Result<MapResult, MapError> {
    map_with(cfg, base_dir, &Options::default())
}

/// [`map`], with what the operator adds (`--service`).
pub fn map_with(
    cfg: &HaproxyConfig,
    base_dir: &Path,
    options: &Options,
) -> Result<MapResult, MapError> {
    let base_dir = std::fs::canonicalize(base_dir).ok();
    let moved = cfg
        .sections
        .iter()
        .flat_map(|s| &s.directives)
        .any(|d| d.name == "default-path");
    let mut m = Mapper {
        cfg,
        options,
        services_used: BTreeMap::new(),
        report: Report::default(),
        files: Files::new(base_dir.clone().filter(|_| !moved)),
        stick: Table::new(),
        tables: BTreeMap::new(),
        sites: BTreeMap::new(),
        listens_with_rules: BTreeSet::new(),
        bound: BTreeSet::new(),
        listeners: Vec::new(),
        listener_names: BTreeSet::new(),
        tls: false,
        rate_routed: false,
        unrated_429: Vec::new(),
        idioms: rules::Idioms::new(cfg),
        chain: rules::Chain::default(),
        reach: BTreeMap::new(),
        host_writers: BTreeMap::new(),
        xff_line: None,
        xff_bare: Vec::new(),
        forwardfor_pending: Vec::new(),
        trusted: Table::new(),
        real_ip_lines: BTreeSet::new(),
        src_readers: Vec::new(),
        merged_from: BTreeSet::new(),
    };
    section::preflight(cfg, &mut m.report);
    let global = m.global();
    let proxies = m.proxies();
    m.stick_tables(&proxies);
    // Frontend rules first: backends see what they changed.
    let mut fronts = Vec::new();
    let mut seen = State::default();
    for (i, p) in proxies.iter().enumerate() {
        if p.problem.is_none()
            && p.listens()
            && let Some(front) = m.frontend(i, p)
        {
            seen.taint.union(&front.state().taint);
            seen.taint
                .slots
                .extend(front.state().tracks.keys().copied());
            seen.rated |= front.state().rated;
            fronts.push(front);
        }
    }
    // Only what the backends add is wanted: frontend rules run before any use_backend.
    m.unrated_429.clear();
    m.reach = frontend::reach(&fronts, &proxies);
    for p in proxies.iter().filter(|p| p.problem.is_none() && p.serves()) {
        let before = State {
            taint: seen.taint.clone(),
            rated: seen.rated,
            ..State::default()
        };
        if let Some(site) = m.backend(p, before) {
            let rules = p
                .lines
                .iter()
                .any(|l| matches!(l.name(), "http-request" | "http-response"));
            if p.section.kind == SectionKind::Listen && rules {
                m.listens_with_rules.insert(p.name.to_string());
            }
            m.sites.insert(p.name.to_string(), site);
        }
    }
    for front in fronts {
        let proxy = &proxies[front.proxy];
        m.finish(front, proxy);
    }
    // Backends are built before use_backend is, so this is settled last.
    if m.rate_routed {
        for line in std::mem::take(&mut m.unrated_429) {
            m.report.approximate(&line, false, rules::RETRY_AFTER);
        }
    }
    let forwardfor = m.forwardfor_read(&proxies);
    if !m.xff_bare.is_empty()
        && let Some(line) = m.xff_line.map(|l| l.d.line).or(forwardfor)
    {
        m.report.note(line, rules::xff_some(&m.xff_bare));
    }
    m.src_readers_read();
    m.host_writers_read();
    m.unread_acls(&proxies);
    m.harmless_settings();
    m.sweep();
    m.assemble(global, base_dir)
}

/// `name` as a TOML key: bare when it may be, else quoted (a Lua service name holds no
/// character a quoted key escapes).
fn toml_key(name: &str) -> String {
    if !name.is_empty()
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
    {
        name.to_string()
    } else {
        format!("\"{name}\"")
    }
}

/// A global directive HAProxy applies to the TLS toward servers.
fn server_tls_default(name: &str) -> bool {
    name.starts_with("ssl-default-server-")
        || matches!(name, "ssl-security-level" | "ssl-server-verify")
}

impl<'a> Mapper<'a> {
    /// `[global]`: `maxconn` and `user`.
    fn global(&mut self) -> Table {
        let lines: Vec<Line> = self
            .cfg
            .sections
            .iter()
            .filter(|s| s.kind == SectionKind::Global && header_problem(self.cfg, s).is_none())
            .flat_map(|s| {
                self.report.translated.insert(s.line);
                section::lines(self.cfg, s)
            })
            .collect();
        let mut out = Table::new();
        let maxconn = |l: &Line| l.name() == "maxconn";
        if let Setting::One(l) = setting(&lines, "maxconn", maxconn, &mut self.report) {
            match number(l.arg(0)).filter(|n| (1..=1_000_000).contains(n)) {
                Some(n) if l.args().len() == 1 => {
                    let limits = table([("max_connections", int(n))]);
                    out.insert("limits".to_string(), Value::Table(limits));
                    self.report.done(&l);
                    self.report.approximate(
                        &l,
                        false,
                        "over the limit anvil closes new connections, HAProxy queues them",
                    );
                }
                _ => self
                    .report
                    .reject(&l, "anvil's max_connections is 1 to 1000000"),
            }
        }
        for l in lines.iter().filter(|l| server_tls_default(l.name())) {
            self.report.reject(
                l,
                "HAProxy applies it to the TLS of every ssl server; anvil's upstream TLS keeps \
                 its own versions (1.2 and 1.3), cipher suites, groups and signature \
                 schemes, and takes verify from each server line, so it is not carried over",
            );
        }
        let user = |l: &Line| l.name() == "user";
        if let Setting::One(l) = setting(&lines, "user", user, &mut self.report)
            && l.args().len() == 1
        {
            out.insert("user".to_string(), string(l.arg(0)));
            self.report.done(&l);
            self.report.approximate(
                &l,
                true,
                "[global] user is written but anvil does not apply it: an anvil started as \
                 root stays root, so start it as that user",
            );
        }
        out
    }

    /// Every proxy section with its inherited lines and whether it can be translated.
    fn proxies(&mut self) -> Vec<Proxy<'a>> {
        let cfg = self.cfg;
        // The defaults section each proxy takes, by index.
        let takes: Vec<(usize, Option<Result<usize, &'static str>>)> = cfg
            .sections
            .iter()
            .enumerate()
            .filter(|(_, s)| {
                matches!(
                    s.kind,
                    SectionKind::Frontend | SectionKind::Backend | SectionKind::Listen
                )
            })
            .map(|(i, s)| {
                let earlier = cfg.sections[..i]
                    .iter()
                    .enumerate()
                    .filter(|(_, d)| d.kind == SectionKind::Defaults);
                let found = match &s.from {
                    Some(from) => {
                        let mut named = earlier.filter(|(_, d)| d.name.as_ref() == Some(from));
                        Some(match (named.next(), named.next()) {
                            (Some((d, _)), None) => Ok(d),
                            _ => Err("`from` does not name exactly one earlier defaults section"),
                        })
                    }
                    None => earlier.map(|(d, _)| Ok(d)).next_back(),
                };
                (i, found)
            })
            .collect();
        let mut out = Vec::new();
        for (i, defaults) in &takes {
            let s = &cfg.sections[*i];
            let mut problem = header_problem(cfg, s);
            let mut lines = Vec::new();
            match defaults {
                Some(Err(why)) => problem = problem.or(Some(why)),
                Some(Ok(d)) => {
                    let section = &cfg.sections[*d];
                    let own = header_problem(cfg, section);
                    if own.is_some() || section.from.is_some() {
                        problem = problem.or(Some(
                            "its defaults section is not translated (or takes another with \
                             `from`)",
                        ));
                    } else {
                        // HAProxy allows rules in a named defaults section used by one
                        // kind of proxy.
                        let rules = section
                            .directives
                            .iter()
                            .any(|l| matches!(l.name.as_str(), "http-request" | "http-response"));
                        let kinds: BTreeSet<&str> = takes
                            .iter()
                            .filter(|(_, other)| *other == Some(Ok(*d)))
                            .map(|(j, _)| cfg.sections[*j].keyword())
                            .collect();
                        if rules
                            && (section.name.is_none()
                                || kinds.contains("listen")
                                || kinds.len() > 1)
                        {
                            problem = problem.or(Some(
                                "HAProxy refuses rules in this defaults section (it is \
                                 anonymous, or used by different kinds of proxy)",
                            ));
                        }
                        self.report.translated.insert(section.line);
                        lines = section::lines(cfg, section)
                            .into_iter()
                            // HAProxy allows neither in a defaults section.
                            .filter(|l| {
                                !matches!(l.name(), "use_backend" | "server" | "server-template")
                            })
                            .map(|mut l| {
                                l.inherited = true;
                                l
                            })
                            .collect();
                    }
                }
                None => {}
            }
            lines.extend(section::lines(cfg, s));
            out.push(Proxy {
                section: s,
                name: s.name.as_deref().unwrap_or(""),
                lines,
                problem,
                header: s.header(),
            });
        }
        // A name used twice within the frontends or within the backends.
        let duplicate: Vec<bool> = out
            .iter()
            .map(|p| {
                let same = || out.iter().filter(|o| o.name == p.name);
                (p.listens() && same().filter(|o| o.listens()).count() > 1)
                    || (p.serves() && same().filter(|o| o.serves()).count() > 1)
            })
            .collect();
        for (p, duplicate) in out.iter_mut().zip(duplicate) {
            if duplicate {
                p.problem = p.problem.or(Some(
                    "another section has the same name; neither is guessed",
                ));
            }
        }
        for p in &mut out {
            if p.problem.is_none() {
                p.problem = self.mode_and_state(&p.lines);
            }
        }
        for p in &out {
            if let Some(why) = p.problem {
                self.report.reject(&p.header(), why);
            }
        }
        out
    }

    /// Disabled sections and anything but `mode http` are not translated.
    fn mode_and_state(&mut self, lines: &[Line<'a>]) -> Option<&'static str> {
        let own = |name: &str| lines.iter().any(|l| !l.inherited && l.name() == name);
        if own("disabled") || lines.iter().any(|l| l.name() == "disabled") && !own("enabled") {
            return Some("the section is disabled");
        }
        match setting(lines, "mode", |l| l.name() == "mode", &mut self.report) {
            Setting::One(l) if l.args() == ["http"] => None,
            Setting::One(_) | Setting::Absent => Some(
                "mode tcp (HAProxy's mode when none is set) is not supported: anvil only \
                 serves HTTP",
            ),
            Setting::Bad => Some("its mode is not certain"),
        }
    }

    /// Mark each header set to `%[src]` when something that is not a translated
    /// `http-request set-src` may change the address HAProxy has there, and point every
    /// other reader of the address after a translated set-src back to it. A condition
    /// or track reading an address something untranslated changed is refused already.
    fn src_readers_read(&mut self) {
        let changes = self.src_changed();
        for (line, real_ip, header) in std::mem::take(&mut self.src_readers) {
            if header && changes {
                self.report.approximate(&line, true, rules::XFF_SET_SRC);
            } else if let Some(at) = real_ip {
                self.report.note(line.d.line, rules::after_real_ip(at));
            }
        }
    }

    /// Something that is not a translated `http-request set-src` may change the address
    /// HAProxy has for the client.
    fn src_changed(&self) -> bool {
        self.cfg
            .sections
            .iter()
            .flat_map(|s| &s.directives)
            .filter(|d| {
                std::iter::once(&d.name)
                    .chain(&d.args)
                    .any(|w| cond::SRC_CHANGES.contains(&w.as_str()))
            })
            .any(|d| {
                let translated = d.name == "http-request"
                    && d.args.first().is_some_and(|a| a == "set-src")
                    && self.real_ip_lines.contains(&d.line)
                    && !self
                        .report
                        .unsupported
                        .iter()
                        .any(|u| u.line == d.line && !u.is_approximate());
                !translated
            })
    }

    /// An ACL nothing translated: either nothing names it (no effect, here or in
    /// HAProxy), or every rule that does was left out.
    fn unread_acls(&mut self, proxies: &[Proxy]) {
        for p in proxies.iter().filter(|p| p.problem.is_none()) {
            for l in p.lines.iter().filter(|l| l.name() == "acl" && !l.inherited) {
                // Only a condition reads an ACL.
                let read = p.lines.iter().filter(|o| o.name() != "acl").any(|o| {
                    o.args()
                        .iter()
                        .skip_while(|w| *w != "if" && *w != "unless")
                        .skip(1)
                        .any(|w| w.trim_start_matches('!') == l.arg(0))
                });
                let emitted = self.report.translated.contains(&p.section.line)
                    || self.sites.contains_key(p.name);
                if !emitted || l.bad.is_some() || self.report.is_accounted(l.d.line) {
                    continue;
                }
                if read {
                    self.report
                        .reject(l, "the rules that read this ACL were not translated");
                } else {
                    self.report
                        .note(l.d.line, "the ACL is declared but nothing reads it");
                }
            }
        }
    }

    /// Report every line nothing accounted for.
    fn sweep(&mut self) {
        for s in &self.cfg.sections {
            let header = s.header();
            let all =
                std::iter::once((&header, true)).chain(s.directives.iter().map(|d| (d, false)));
            // A section whose header was not translated has nothing translated.
            let emitted = self.report.translated.contains(&s.line);
            for (d, is_header) in all {
                if self.report.is_accounted(d.line) {
                    continue;
                }
                let why = if is_header {
                    "the section has no effect on the output"
                } else if emitted {
                    "not translated: the converter has no equivalent for it as written here"
                } else {
                    "not translated, like the rest of its section"
                };
                let line = Line {
                    d,
                    section: s,
                    bad: None,
                    inherited: false,
                };
                self.report.reject(&line, why);
            }
        }
    }

    /// Leave out the copies of list files merged into a trusted proxy's list that no
    /// rule or trusted proxy names.
    fn drop_merged(&mut self) {
        fn strings<'v>(v: &'v Value, out: &mut BTreeSet<&'v str>) {
            match v {
                Value::String(s) => {
                    out.insert(s.strip_prefix('@').unwrap_or(s));
                }
                Value::Array(a) => a.iter().for_each(|v| strings(v, out)),
                Value::Table(t) => t.values().for_each(|v| strings(v, out)),
                _ => {}
            }
        }
        let mut named = BTreeSet::new();
        let tables = self.sites.values().flat_map(|s| {
            s.rules
                .rules
                .iter()
                .chain(s.response.iter().map(|(_, op)| op))
        });
        for t in tables.chain(std::iter::once(&self.trusted)) {
            t.values().for_each(|v| strings(v, &mut named));
        }
        self.listeners.iter().for_each(|v| strings(v, &mut named));
        let orphan: BTreeSet<String> = self
            .merged_from
            .iter()
            .filter(|n| !named.contains(n.as_str()))
            .cloned()
            .collect();
        self.files.copied.retain(|f| !orphan.contains(&f.name));
    }

    /// `[handlers]`: a stub for each `--service` a translated rule uses, its required
    /// key empty so `anvil validate` refuses it until the operator fills it. A
    /// `--service` no rule uses is noted.
    fn handler_stubs(&mut self) -> Table {
        let used: BTreeSet<&str> = self.services_used.values().map(String::as_str).collect();
        let mut out = Table::new();
        for service in self.options.services() {
            if !used.contains(service.lua.as_str()) {
                self.report.note(
                    0,
                    format!(
                        "--service {service} was given but no translated `use-service lua.{}` \
                         rule uses it, so no handler is written for it",
                        service.lua
                    ),
                );
                continue;
            }
            let key = service.kind.required();
            let stub = table([(key, string(""))]);
            let block = match service.kind {
                HandlerKind::ClickRedirect => {
                    out.insert("click_redirect".to_string(), Value::Table(stub));
                    "[handlers.click_redirect]".to_string()
                }
                HandlerKind::StaticFiles => {
                    let files = out
                        .entry("static_files")
                        .or_insert_with(|| Value::Table(Table::new()));
                    if let Value::Table(files) = files {
                        files.insert(service.lua.clone(), Value::Table(stub));
                    }
                    format!("[handlers.static_files.{}]", toml_key(&service.lua))
                }
            };
            self.report.note(
                0,
                format!(
                    "{block} is a stub for the Lua service {}: fill in {key}; anvil validate \
                     refuses it until then",
                    service.lua
                ),
            );
        }
        out
    }

    fn assemble(mut self, global: Table, base_dir: Option<PathBuf>) -> Result<MapResult, MapError> {
        let mut root = Table::new();
        let section = |root: &mut Table, name: &str, value: Table| {
            if !value.is_empty() {
                root.insert(name.to_string(), Value::Table(value));
            }
        };
        section(&mut root, "global", global);
        self.drop_merged();
        let mut maps = Table::new();
        let mut lists = Table::new();
        for f in &self.files.copied {
            let mut def = table([("file", string(&f.target))]);
            let kind = match f.kind {
                CopiedKind::Map => None,
                CopiedKind::SuffixMap => {
                    def.insert("match".to_string(), string("suffix"));
                    None
                }
                CopiedKind::HostList => Some("host"),
                CopiedKind::CidrList => Some("cidr"),
            };
            match kind {
                Some(kind) => {
                    def.insert("kind".to_string(), string(kind));
                    lists.insert(f.name.clone(), Value::Table(def));
                }
                None => {
                    maps.insert(f.name.clone(), Value::Table(def));
                }
            }
        }
        section(&mut root, "maps", maps);
        section(&mut root, "lists", lists);
        section(
            &mut root,
            "trusted_proxies",
            std::mem::take(&mut self.trusted),
        );
        let mut upstreams = Table::new();
        let mut sites = Table::new();
        for (name, site) in std::mem::take(&mut self.sites) {
            let mut value = Table::new();
            if let Some(upstream) = site.upstream {
                upstreams.insert(name.clone(), Value::Table(upstream));
                value.insert("upstream".to_string(), string(&name));
            }
            for (key, items) in [
                ("rules", site.rules.rules),
                (
                    "response",
                    site.response.into_iter().map(|(_, op)| op).collect(),
                ),
            ] {
                if !items.is_empty() {
                    let items = items.into_iter().map(Value::Table).collect();
                    value.insert(key.to_string(), Value::Array(items));
                }
            }
            sites.insert(name, Value::Table(value));
        }
        section(&mut root, "upstreams", upstreams);
        section(&mut root, "sites", sites);
        section(&mut root, "stick_tables", std::mem::take(&mut self.stick));
        let handlers = self.handler_stubs();
        section(&mut root, "handlers", handlers);
        if self.tls {
            let dir = format!("{CERT_STORE}/certs");
            section(&mut root, "tls", table([("cert_dir", string(&dir))]));
            self.report.note(
                0,
                format!(
                    "TLS listeners serve the certificates in {dir}, relative to the directory \
                     anvil is started in; fill it with `anvil import certbot <letsencrypt dir> \
                     --store {CERT_STORE}`. No certificate was read or copied, and nothing \
                     orders one"
                ),
            );
        }
        root.insert(
            "listeners".to_string(),
            Value::Array(std::mem::take(&mut self.listeners)),
        );
        for text in BEHAVIOR {
            self.report.note(0, text);
        }
        let mut report = self.report;
        report.unsupported.sort_by_key(|u| u.line);
        report.notes.sort_by_key(|n| n.line);

        // The INCOMPLETE line goes on line 2, right under the generated-by line, where
        // loading looks for it (`anvil_config::load`): such a config is
        // refused until the operator deletes it.
        let mut text = MARKER.to_string();
        if !report.unsupported.is_empty() {
            let all = &report.unsupported;
            let security = all.iter().filter(|u| u.is_security()).count();
            let approximate = all.iter().filter(|u| u.is_approximate()).count();
            let _ = writeln!(
                text,
                "{} {} items were not translated exactly ({approximate} \
                 APPROXIMATE, {security} SECURITY, an entry can be both); see \
                 unsupported.txt",
                anvil_config::INCOMPLETE_MARKER,
                all.len()
            );
        }
        text.push_str("# Differences from HAProxy that remain:\n");
        for n in &report.notes {
            let line = match n.line {
                0 => format!("#   {}", n.text),
                at => format!("#   haproxy line {at}: {}", n.text),
            };
            text.push_str(&printable(&line));
            text.push('\n');
        }
        text.push('\n');
        text.push_str(&toml::to_string(&root).map_err(|e| MapError(e.to_string()))?);
        // The parse error is not shown: it would quote the text, credentials included.
        let config = anvil_config::parse_str(&text, Path::new("anvil.toml"))
            .map_err(|e| MapError(format!("it does not parse (line {:?})", e.line)))?;
        Ok(MapResult {
            config,
            toml: text,
            copied_files: self.files.copied,
            unsupported: report.unsupported,
            notes: report.notes,
            translated: report.translated,
            base_dir,
        })
    }
}
