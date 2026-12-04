//! Frontends and the frontend side of `listen`: binds, rules and backend choice.

use super::cond::{Approximation, Condition, Conditions, State, acls, combine, host_fetch, named};
use super::files::{CopiedKind, data_lines, plain_host, unique};
use super::rules::{Kind, RuleList, respond_503};
use super::section::{ENVIRONMENT, Line, Setting, setting};
use super::values::{one, string, strings, table};
use super::{Mapper, Proxy};
use crate::SectionKind;
use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use toml::{Table, Value};

const CERTIFICATES: &str = "certificates are handled separately by `anvil import certbot`";

/// A frontend after its own rules, before backends are chosen.
pub(crate) struct Front<'a> {
    pub proxy: usize,
    /// Cleartext and TLS addresses.
    binds: [Vec<String>; 2],
    rules: RuleList,
    state: State,
    response: Vec<(String, Table, Line<'a>)>,
}

impl<'a> Front<'a> {
    /// What the backends' rules will see.
    pub fn state(&self) -> &State {
        &self.state
    }
}

impl<'a> Mapper<'a> {
    /// The binds and request rules of a proxy that listens; `None` when it opens no
    /// address.
    pub(crate) fn frontend(&mut self, index: usize, proxy: &Proxy<'a>) -> Option<Front<'a>> {
        let binds = self.binds(&proxy.lines);
        if binds.iter().all(Vec::is_empty) {
            self.report.reject(
                &proxy.header(),
                "no bind address of this section can be translated, so it is not emitted",
            );
            return None;
        }
        self.report.done(&proxy.header());
        for l in proxy
            .lines
            .iter()
            .filter(|l| l.name() == "mode" && l.bad.is_none())
        {
            self.report.done(l);
        }
        let mut front = Front {
            proxy: index,
            binds,
            rules: RuleList::default(),
            state: State::default(),
            response: Vec::new(),
        };
        self.requests(proxy.name, &proxy.lines, &mut front.state, &mut front.rules);
        front.response = self.responses(&proxy.lines);
        Some(front)
    }

    fn binds(&mut self, lines: &[Line<'a>]) -> [Vec<String>; 2] {
        let mut out = [Vec::new(), Vec::new()];
        let default_bind = lines.iter().any(|l| l.name() == "default-bind");
        for line in lines
            .iter()
            .filter(|l| l.name() == "bind" && l.bad.is_none())
        {
            if default_bind || line.inherited {
                self.report.reject(
                    line,
                    "default-bind may add any option to this bind, so it is not opened",
                );
                continue;
            }
            match bind(line.args()) {
                Ok((addresses, tls, certificates)) => {
                    if tls && !line.args().iter().any(|a| a == "alpn") {
                        self.report.note(
                            line.d.line,
                            "anvil offers HTTP/2 and HTTP/1.1 by ALPN; HAProxy before 2.8 \
                             offers no ALPN without `alpn`",
                        );
                    }
                    for a in addresses {
                        if self.bound.insert(a) {
                            out[usize::from(tls)].push(a.to_string());
                            self.report.done(line);
                        } else {
                            self.report
                                .reject(line, "the address is bound a second time");
                        }
                    }
                    if certificates {
                        self.report.note(line.d.line, CERTIFICATES);
                    }
                }
                Err(why) => self
                    .report
                    .reject(line, format!("{why}; the address is not opened")),
            }
        }
        out
    }

    /// Choose backends and add the listeners of `front` to the output.
    pub(crate) fn finish(&mut self, mut front: Front<'a>, proxy: &Proxy<'a>) {
        let listen = proxy.section.kind == SectionKind::Listen;
        let lines = &proxy.lines;
        let acls = acls(lines);
        // HAProxy has a default backend that the output lacks.
        let mut default_lost = false;
        let own = listen && self.sites.contains_key(proxy.name);
        let has_servers = lines
            .iter()
            .any(|l| matches!(l.name(), "server" | "server-template"));
        let chosen = setting(
            lines,
            "default_backend",
            |l| l.name() == "default_backend",
            &mut self.report,
        );
        let default = match chosen {
            Setting::One(l) => match self.site_for(l.arg(0), proxy.name) {
                Ok(()) if l.args().len() == 1 => {
                    self.report.done(&l);
                    Some(l.arg(0).to_string())
                }
                Ok(()) => {
                    default_lost = true;
                    self.report
                        .reject(&l, "unexpected words after the backend name");
                    None
                }
                Err(why) => {
                    default_lost = true;
                    self.report
                        .reject(&l, format!("{why}; requests that would reach it get 503"));
                    None
                }
            },
            Setting::Absent if own => Some(proxy.name.to_string()),
            Setting::Absent => {
                if listen && has_servers {
                    default_lost = true;
                    self.report.reject(
                        &proxy.header(),
                        "none of its servers is translated; requests that would reach them \
                         get 503",
                    );
                }
                None
            }
            Setting::Bad => {
                default_lost = true;
                None
            }
        };
        let mut targets = BTreeSet::new();
        let switches: Vec<&Line> = lines.iter().filter(|l| l.name() == "use_backend").collect();
        for (i, line) in switches.iter().enumerate() {
            let target = line.arg(0);
            let condition_words = line.args().get(1..).unwrap_or_default();
            // Only the target depends on the environment: `[*]` could add words.
            let lost_target = line.bad == Some(ENVIRONMENT)
                && !target.contains("[*]")
                && !condition_words.iter().any(|w| w.contains('$'));
            if line.bad.is_some() && !lost_target {
                continue;
            }
            let mut conditions = Conditions {
                acls: &acls,
                state: &front.state,
                tables: &self.tables,
                files: &mut self.files,
                report: &mut self.report,
            };
            let read = conditions.read_by(condition_words);
            let condition = match conditions.compile(condition_words) {
                Ok(c) => c,
                Err(why) => {
                    // An untrusted line has its entry already.
                    if !lost_target {
                        self.report.reject_with(line, why, &read);
                    }
                    continue;
                }
            };
            let outcome = if lost_target {
                self.report.retract(line.d.line);
                Err(ENVIRONMENT.to_string())
            } else if target.contains('%') {
                self.dynamic(
                    target,
                    i + 1 == switches.len(),
                    (default.as_deref(), default_lost),
                    line,
                    &front.state,
                    &condition,
                    &mut front.rules,
                    &mut targets,
                )
            } else {
                self.site_for(target, proxy.name).map(|()| {
                    targets.insert(target.to_string());
                    let site = one("site", string(target));
                    match front.rules.push(
                        line.d.line,
                        condition.matcher.clone(),
                        site,
                        Kind::Terminal,
                    ) {
                        Ok(()) => self.approximations(line, &condition, false),
                        Err(by) => self.unreachable(line, by),
                    }
                })
            };
            match outcome {
                Ok(()) => self.used(line, &condition),
                Err(why) => self.unavailable_switch(line, &why, &condition, &mut front.rules),
            }
        }
        if default.is_none() {
            front.rules.unavailable();
        }
        targets.extend(default.clone());
        // HAProxy runs the backend's response rules first, anvil the listener's: where
        // both touch a header the order cannot be kept.
        let backend_headers: BTreeSet<&str> = targets
            .iter()
            .filter_map(|t| self.sites.get(t))
            .flat_map(|s| s.response.iter().map(|(name, _)| name.as_str()))
            .collect();
        let mut response = Vec::new();
        for (name, op, line) in &front.response {
            if backend_headers.contains(name.as_str()) {
                self.report.reject(
                    line,
                    "a backend it routes to changes the same header, and anvil would apply \
                     the two in the other order",
                );
            } else {
                self.report.done(line);
                response.push(Value::Table(op.clone()));
            }
        }
        let [plain, tls] = front.binds;
        let mut first = true;
        for (addresses, secure) in [(plain, false), (tls, true)] {
            if addresses.is_empty() {
                continue;
            }
            let wanted = if secure && !first {
                format!("{}-tls", proxy.name)
            } else {
                proxy.name.to_string()
            };
            first = false;
            let name = unique(&wanted, |n| self.listener_names.contains(n));
            self.listener_names.insert(name.clone());
            let mut listener = table([("name", string(name)), ("bind", strings(addresses))]);
            if secure {
                self.tls = true;
                listener.insert("tls".to_string(), string("auto"));
            }
            if let Some(d) = &default {
                listener.insert("default_site".to_string(), string(d));
            }
            if !front.rules.rules.is_empty() {
                let rules = front.rules.rules.iter().cloned().map(Value::Table);
                listener.insert("rules".to_string(), Value::Array(rules.collect()));
            }
            if !response.is_empty() {
                listener.insert("response".to_string(), Value::Array(response.clone()));
            }
            self.listeners.push(Value::Table(listener));
        }
    }

    /// A `use_backend` whose condition is known and whose backend is not: the requests
    /// it matches are answered 503, never handed to a later rule or the default.
    fn unavailable_switch(
        &mut self,
        line: &Line<'a>,
        why: &str,
        condition: &Condition,
        rules: &mut RuleList,
    ) {
        let matcher = condition.matcher.clone();
        let pushed = rules.push(line.d.line, matcher, respond_503(), Kind::Terminal);
        let then = match pushed {
            Ok(()) => "the requests it matches are answered 503".to_string(),
            Err(by) => format!("line {by} already handles every request it matches"),
        };
        self.report.lost_backend(line, &format!("{why}; {then}"));
        if pushed.is_ok() {
            self.approximations(line, condition, true);
        }
        self.report
            .translated
            .extend(condition.used.iter().copied());
    }

    /// Whether requests of the proxy `from` can be sent to the site of backend `name`.
    fn site_for(&self, name: &str, from: &str) -> Result<(), String> {
        if !self.sites.contains_key(name) {
            Err("it names a backend that does not exist or is not translated".to_string())
        } else if name != from && self.listens_with_rules.contains(name) {
            Err(
                "it names a listen section with its own rules, which anvil would not run \
                 for another frontend"
                    .to_string(),
            )
        } else {
            Ok(())
        }
    }

    /// `%[req.hdr(host),lower,map(<file>[,<default>])]` as `site = { from_map }`, with
    /// `field(1,:)` for `lower` or beside it, and `map_end` for `map`. `miss` is the
    /// default backend, and whether HAProxy has one the output lacks.
    #[allow(clippy::too_many_arguments)]
    fn dynamic(
        &mut self,
        target: &str,
        last: bool,
        miss: (Option<&str>, bool),
        line: &Line<'a>,
        state: &State,
        condition: &Condition,
        rules: &mut RuleList,
        targets: &mut BTreeSet<String>,
    ) -> Result<(), String> {
        const ONLY: &str = "only a backend looked up by Host, lower-cased or without its port, \
                            in an exact or suffix map is translated";
        let fetch = target
            .strip_prefix("%[")
            .and_then(|t| t.strip_suffix(']'))
            .and_then(host_fetch)
            .ok_or(ONLY)?;
        let lookup = fetch.lookup.as_ref().ok_or(ONLY)?;
        let (suffix, fallback) = (lookup.suffix, lookup.default);
        if state.taint.all || state.taint.headers.contains("host") {
            return Err("an earlier rule changes the Host the map reads".to_string());
        }
        if let Some(f) = fallback {
            self.site_for(f, "")
                .map_err(|why| format!("the map's default cannot be used: {why}"))?;
        }
        let (source, text) = self.files.read(lookup.file)?;
        let mut entries = BTreeMap::new();
        let mut order = Vec::new();
        let mut keys = BTreeSet::new();
        // Well-formed keys, in file order, and the ones without a leading dot.
        let mut earlier: Vec<String> = Vec::new();
        let mut bytes = Vec::new();
        let mut omitted = Vec::new();
        // Keys HAProxy sends to a backend the output lacks.
        let mut lost = Vec::new();
        let well_formed = |key: &str| {
            let bare = match key.strip_prefix('.') {
                Some(rest) if suffix => rest,
                _ => key,
            };
            plain_host(bare) && !key.bytes().any(|b| b.is_ascii_uppercase())
        };
        for (at, entry) in data_lines(&text) {
            let fields: Vec<&str> = entry.split_whitespace().collect();
            let (why, then) = match fields.as_slice() {
                [key, _] if !well_formed(key) => (
                    "its key is not a lower-case host without a port",
                    "; its host goes to the default backend",
                ),
                [key, _] if !keys.insert(key.to_string()) => {
                    ("its key repeats an earlier one (the first is used)", "")
                }
                // HAProxy takes the first key that ends the Host, anvil the longest.
                [key, _] if suffix && earlier.iter().any(|e| key.ends_with(e.as_str())) => (
                    "an earlier key is a suffix of it, so HAProxy never uses it",
                    "",
                ),
                [key, value] => {
                    earlier.push(key.to_string());
                    if suffix && !key.starts_with('.') {
                        bytes.push(key.to_string());
                    }
                    if self.site_for(value, "").is_err() {
                        lost.push(key.to_string());
                        (
                            "its backend does not exist or is not translated",
                            "; requests for its host are answered 503",
                        )
                    } else {
                        entries.insert(key.to_string(), value.to_string());
                        order.push(format!("{key} {value}"));
                        continue;
                    }
                }
                _ => (
                    "it is not a key and one backend name",
                    "; its host goes to the default backend",
                ),
            };
            omitted.push((format!("map file line {at} is left out: {why}"), then));
        }
        if fallback.is_some() && !omitted.is_empty() {
            for (why, _) in &omitted {
                let then = "so every request the rule matches is answered 503";
                self.report.lost_backend(line, &format!("{why}, {then}"));
            }
            return Err(
                "entries of the map are untranslatable, and anvil would give them the map's \
                 default"
                    .to_string(),
            );
        }
        let matcher = &condition.matcher;
        if let Some(by) = rules.covered(matcher) {
            self.unreachable(line, by);
            return Ok(());
        }
        if !lost.is_empty() {
            let suffix_of = |k: &str| one("host", Value::Table(one("suffix", string(k))));
            let lost = lost.iter().map(|k| {
                if !suffix {
                    return one("host", string(k));
                }
                // A longer key the map keeps wins over this one, in both servers.
                let longer: Vec<Table> = entries
                    .keys()
                    .filter(|e| e.len() > k.len() && e.ends_with(k.as_str()))
                    .map(|e| suffix_of(e))
                    .collect();
                if longer.is_empty() {
                    suffix_of(k)
                } else {
                    let not = one("not", Value::Table(combine("any", longer)));
                    combine("all", vec![suffix_of(k), not])
                }
            });
            let mut hosts = combine("any", lost.collect());
            if !matcher.is_empty() {
                hosts = combine("all", vec![matcher.clone(), hosts]);
            }
            // Refused only if an earlier rule has this very matcher, and so answers.
            let _ = rules.push(line.d.line, hosts, respond_503(), Kind::Terminal);
        }
        for (why, then) in omitted {
            let how = format!("{why}{then}");
            if then.ends_with("503") {
                self.report.lost_backend(line, &how);
            } else {
                self.report.approximate(line, true, &how);
            }
        }
        targets.extend(entries.values().cloned());
        let kind = if suffix {
            CopiedKind::SuffixMap
        } else {
            CopiedKind::Map
        };
        let name = self.files.add(source, kind, &order);
        let from_map = table([("from_map", string(name))]);
        let site = one("site", Value::Table(from_map));
        // Not covered, as checked above.
        let _ = rules.push(line.d.line, matcher.clone(), site, Kind::FromMap);
        self.approximations(line, condition, false);
        if let Some(f) = fallback {
            targets.insert(f.to_string());
            let site = one("site", string(f));
            // Shadowed only if the map rule was.
            let _ = rules.push(line.d.line, matcher.clone(), site, Kind::Terminal);
        } else if !last {
            // HAProxy sends a miss to the default backend, skipping later use_backend.
            let (default, default_lost) = miss;
            let then = match default {
                Some(d) => {
                    targets.insert(d.to_string());
                    one("site", string(d))
                }
                None => respond_503(),
            };
            let _ = rules.push(line.d.line, matcher.clone(), then, Kind::Terminal);
            if default_lost {
                self.report.lost_backend(
                    line,
                    "a lookup that finds no backend goes to the default backend, which is not \
                     translated; those requests are answered 503",
                );
            }
        }
        let mut how = vec![if fetch.portless {
            "the map is looked up with the Host without its trailing dot, which HAProxy keeps"
                .to_string()
        } else {
            "the map is looked up with the Host without its port or trailing dot, which \
             HAProxy keeps"
                .to_string()
        }];
        if !fetch.lower {
            how.push(Approximation::HostCase.how().into_owned());
        }
        if !bytes.is_empty() {
            how.push(Approximation::ByteSuffix(named(&bytes)).how().into_owned());
        }
        self.report.approximate(line, true, &how.join("; "));
        Ok(())
    }
}

/// The addresses of a `bind` line, whether they serve TLS, and whether certificates are
/// named. Any option anvil does not reproduce refuses the line.
fn bind(args: &[String]) -> Result<(Vec<SocketAddr>, bool, bool), &'static str> {
    let (first, options) = args.split_first().ok_or("bind has no address")?;
    let mut addresses = Vec::new();
    for a in first.split(',') {
        let (host, port) = a.rsplit_once(':').ok_or("not an address with a port")?;
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|p| *p != 0)
            .ok_or("anvil binds one fixed port per address")?;
        let ip = match host {
            "" | "*" => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
            "::" => IpAddr::V6(Ipv6Addr::UNSPECIFIED),
            _ => host
                .strip_prefix('[')
                .and_then(|h| h.strip_suffix(']'))
                .unwrap_or(host)
                .parse()
                .map_err(|_| "anvil binds IP addresses only")?,
        };
        addresses.push(SocketAddr::new(ip, port));
    }
    let (mut tls, mut certificates) = (false, false);
    let mut options = options.iter().map(String::as_str);
    while let Some(option) = options.next() {
        match option {
            "ssl" => tls = true,
            "crt" | "crt-list" if options.next().is_some() => certificates = true,
            // anvil offers exactly these, and TLS 1.2 and 1.3.
            "alpn" if options.next() == Some("h2,http/1.1") => {}
            "ssl-min-ver" if options.next() == Some("TLSv1.2") => {}
            _ => return Err("the bind line has an option anvil cannot reproduce"),
        }
    }
    if certificates && !tls {
        return Err("certificates without ssl");
    }
    Ok((addresses, tls, certificates))
}
