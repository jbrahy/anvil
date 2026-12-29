//! Frontends and the frontend side of `listen`: binds, rules and backend choice.

use super::cond::{Approximation, Condition, Conditions, State, acls, combine, host_fetch, named};
use super::files::{CopiedKind, MapLine, map_lines, plain_host, unique};
use super::forwardfor::{Pending, Side};
use super::rules::{Chain, Kind, ResponseOp, RuleList, reads_src, respond_503};
use super::section::{ENVIRONMENT, Line, Setting, setting};
use super::values::{one, string, strings, table};
use super::{Mapper, Proxy};
use crate::SectionKind;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use toml::Value;

const CERTIFICATES: &str = "certificates are handled separately by `anvil import certbot`";

/// A frontend after its own rules, before backends are chosen.
pub(crate) struct Front<'a> {
    pub proxy: usize,
    /// Cleartext and TLS addresses.
    binds: [Vec<String>; 2],
    rules: RuleList,
    state: State,
    response: Vec<ResponseOp<'a>>,
    /// What holds after its rules, for the backends it reaches.
    chain: Chain,
}

impl<'a> Front<'a> {
    /// What the backends' rules will see.
    pub fn state(&self) -> &State {
        &self.state
    }
}

/// For each backend, what holds on every way to it from a translated frontend: the
/// backends a frontend names in `use_backend` or `default_backend`, every backend when
/// a target is computed or not trusted, and a `listen` section's own.
pub(crate) fn reach(fronts: &[Front], proxies: &[Proxy]) -> BTreeMap<String, Chain> {
    let mut out: BTreeMap<String, Chain> = BTreeMap::new();
    for front in fronts {
        for backend in targets(&proxies[front.proxy], proxies) {
            match out.get_mut(backend) {
                Some(chain) => {
                    chain.xff &= front.chain.xff;
                    chain.covered &= front.chain.covered;
                    chain.host_set.retain(|v| front.chain.host_set.contains(v));
                    chain.src_read |= front.chain.src_read;
                    chain.real_ip = chain.real_ip.or(front.chain.real_ip);
                    chain.xff_rule = chain.xff_rule.or(front.chain.xff_rule);
                }
                None => {
                    out.insert(backend.to_string(), front.chain.clone());
                }
            }
        }
    }
    out
}

/// The backends a proxy that listens may send a request to: those it names in
/// `use_backend` or `default_backend`, every backend when a target is computed or not
/// trusted, and a `listen` section's own.
pub(crate) fn targets<'p>(proxy: &Proxy, proxies: &[Proxy<'p>]) -> Vec<&'p str> {
    let mut named = BTreeSet::new();
    if proxy.section.kind == SectionKind::Listen {
        named.insert(proxy.name);
    }
    let mut every = false;
    for l in proxy
        .lines
        .iter()
        .filter(|l| matches!(l.name(), "use_backend" | "default_backend"))
    {
        let target = l.arg(0);
        if l.bad.is_some() || target.contains(['%', '$']) {
            every = true;
        }
        named.insert(target);
    }
    proxies
        .iter()
        .filter(|p| p.section.kind != SectionKind::Frontend)
        .map(|p| p.name)
        .filter(|b| every || named.contains(b))
        .collect()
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
            chain: Chain::default(),
        };
        self.chain = Chain::default();
        self.requests(proxy.name, &proxy.lines, &mut front.state, &mut front.rules);
        front.response = self.responses(&proxy.lines);
        front.chain = std::mem::take(&mut self.chain);
        let forwardfor = self.forwardfor(&proxy.lines);
        front.chain.covered = front.chain.xff || forwardfor.is_some();
        if let Some(line) = forwardfor {
            self.forwardfor_pending.push(Pending {
                line,
                side: Side::Front(index),
                rule: front.chain.xff_rule,
                real_ip: front.chain.real_ip,
            });
        }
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
                Ok((addresses, tls, certificates, crt_lists)) => {
                    // As an option of the `bind` line itself: one anvil cannot do keeps
                    // the address closed.
                    let mut closed = false;
                    for written in crt_lists {
                        let list = self.files.crt_list(written);
                        for why in &list.problems {
                            let why = format!("{why}; the address is not opened");
                            self.report.refuse_security(line, &why);
                            closed = true;
                        }
                        if let Some(at) = list.filtered {
                            let how = format!(
                                "crt-list {written} line {at} has SNI filters: anvil picks \
                                 a certificate by the names it holds, not by the list, so a \
                                 name the list adds or leaves out (!name) may get another \
                                 certificate, or be served where HAProxy refuses it (and \
                                 the reverse)"
                            );
                            self.report.approximate(line, true, &how);
                        }
                    }
                    if closed {
                        continue;
                    }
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
                Ok(()) => {
                    self.used(line, &condition);
                    if reads_src(line, &acls) {
                        self.src_readers.push((**line, front.chain.real_ip, false));
                    }
                }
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
        for op in &front.response {
            if backend_headers.contains(op.name.as_str()) {
                self.report.reject(
                    &op.line,
                    "a backend it routes to changes the same header, and anvil would apply \
                     the two in the other order",
                );
            } else {
                op.done(&mut self.report);
                response.push(Value::Table(op.op.clone()));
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

    /// What HAProxy does with a backend name a dynamic `use_backend` produces.
    fn resolve(&self, name: &str) -> Resolved {
        // HAProxy writes `-` for an empty sample.
        let name = if name.is_empty() { "-" } else { name };
        match self.site_for(name, "") {
            Ok(()) => Resolved::Site,
            Err(why) => {
                let known = self.cfg.sections.iter().any(|s| {
                    matches!(s.kind, SectionKind::Backend | SectionKind::Listen)
                        && s.name.as_deref() == Some(name)
                });
                if known {
                    Resolved::Lost(why)
                } else {
                    Resolved::Absent
                }
            }
        }
    }

    /// `%[req.hdr(host),lower,map(<file>[,<default>])]` as `site = { from_map }`, with
    /// `field(1,:)` for `lower` or beside it, and `map_end` for `map`. `miss` is the
    /// default backend, and whether HAProxy has one the output lacks.
    ///
    /// HAProxy uses the first key in file order that is the Host (`map`) or ends it
    /// (`map_end`), else the map's default. A name that is no backend sends the request
    /// to the default backend, never to a later `use_backend` nor to the map's default.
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
        let suffix = lookup.suffix;
        if state.taint.all || state.taint.headers.contains("host") {
            return Err("an earlier rule changes the Host the map reads".to_string());
        }
        let fallback = lookup.default.map(|f| {
            // HAProxy writes `-` for an empty sample.
            let f = if f.is_empty() { "-" } else { f };
            (f, self.resolve(f))
        });
        let (source, text) = self.files.read(lookup.file)?;
        let map = map_lines(&text)?;
        let (default, default_lost) = miss;
        // Every key read so far: a repeat, or for map_end an earlier key ending this one,
        // means HAProxy never uses the line. Keys a host name can match are kept with
        // their lengths, so only suffixes of those lengths are looked up; longer keys are
        // kept apart, for repeats only.
        let mut seen: HashSet<&str> = HashSet::new();
        let mut seen_long: HashSet<&str> = HashSet::new();
        let mut lengths = [false; MAX_KEY_BYTES + 1];
        // Keys HAProxy uses, by where they send the Host.
        let mut used: Vec<&str> = Vec::new();
        let mut entries = BTreeMap::new();
        let mut order = Vec::new();
        let mut lost: Vec<&str> = Vec::new();
        let mut absent: Vec<&str> = Vec::new();
        let mut bytes = Vec::new();
        let mut omitted: Vec<(String, &str)> = Vec::new();
        // Keys anvil cannot hold, which HAProxy may use.
        let mut malformed = Vec::new();
        let well_formed = |key: &str| {
            let bare = match key.strip_prefix('.') {
                Some(rest) if suffix => rest,
                _ => key,
            };
            plain_host(bare) && !key.bytes().any(|b| b.is_ascii_uppercase())
        };
        for MapLine { at, key, value } in &map {
            // HAProxy writes `-` for an empty sample.
            let value = if value.is_empty() { "-" } else { *value };
            let key = *key;
            let short = key.len() <= MAX_KEY_BYTES;
            let ending = suffix
                && (1..key.len().min(MAX_KEY_BYTES + 1)).any(|n| {
                    let at = key.len() - n;
                    lengths[n] && key.is_char_boundary(at) && seen.contains(&key[at..])
                });
            let first = if short {
                seen.insert(key)
            } else {
                seen_long.insert(key)
            };
            if short {
                lengths[key.len()] = true;
            }
            let wrong = if !short {
                Some(format!(
                    "its key is longer than {MAX_KEY_BYTES} bytes, which no host anvil reads \
                     can match"
                ))
            } else if fetch.portless && key == "[" {
                Some(
                    "field(1,:) cuts every IPv6 Host to [, so HAProxy sends each to this key, \
                     and anvil cannot"
                        .to_string(),
                )
            } else if !well_formed(key) {
                Some("its key is not a lower-case host without a port".to_string())
            } else {
                None
            };
            let (why, then) = if !first {
                ("its key repeats an earlier one (the first is used)", "")
            } else if ending {
                // HAProxy takes the first key that ends the Host, anvil the longest.
                (
                    "an earlier key is a suffix of it, so HAProxy never uses it",
                    "",
                )
            } else if fetch.portless && key.starts_with('[') && key.contains(':') {
                (
                    "field(1,:) cuts an IPv6 Host at its first colon, so HAProxy never uses it",
                    "",
                )
            } else if let Some(wrong) = wrong {
                let why = format!("map file line {at} is left out: {wrong}");
                malformed.push(why.clone());
                omitted.push((why, "; its host goes to the default backend"));
                continue;
            } else {
                used.push(key);
                if suffix && !key.starts_with('.') {
                    bytes.push(key.to_string());
                }
                match self.resolve(value) {
                    Resolved::Site => {
                        entries.insert(key.to_string(), value.to_string());
                        order.push(format!("{key} {value}"));
                    }
                    Resolved::Lost(why) => {
                        lost.push(key);
                        omitted.push((
                            format!(
                                "map file line {at} is left out: {why}; HAProxy sends these \
                                 to {value}"
                            ),
                            "; requests for its host are answered 503",
                        ));
                    }
                    Resolved::Absent => {
                        absent.push(key);
                        self.report.note(
                            line.d.line,
                            format!(
                                "map file line {at} names no backend: HAProxy sends its host \
                                 to the default backend, and so does anvil"
                            ),
                        );
                    }
                }
                continue;
            };
            omitted.push((format!("map file line {at} is left out: {why}"), then));
        }
        if fallback.is_some() && !malformed.is_empty() {
            for why in &malformed {
                let then = "so every request the rule matches is answered 503";
                self.report.lost_backend(line, &format!("{why}, {then}"));
            }
            return Err(
                "keys of the map are untranslatable, and anvil would give their hosts the \
                 map's default"
                    .to_string(),
            );
        }
        let matcher = &condition.matcher;
        if let Some(by) = rules.covered(matcher) {
            self.unreachable(line, by);
            return Ok(());
        }
        // The keys longer than each key left out that end with it: HAProxy uses those
        // first, as anvil does.
        let mut longer: HashMap<&str, Vec<&str>> = lost
            .iter()
            .chain(&absent)
            .map(|k| (*k, Vec::new()))
            .collect();
        if suffix && !longer.is_empty() {
            for key in &used {
                for (i, _) in key.char_indices().skip(1) {
                    if let Some(found) = longer.get_mut(&key[i..]) {
                        found.push(key);
                    }
                }
            }
        }
        let host = |k: &str| {
            if suffix {
                one("host", Value::Table(one("suffix", string(k))))
            } else {
                one("host", string(k))
            }
        };
        let hosts = |keys: &[&str]| {
            let each = keys.iter().map(|k| match longer.get(k) {
                Some(l) if !l.is_empty() => {
                    let l = l.iter().map(|e| host(e)).collect();
                    let not = one("not", Value::Table(combine("any", l)));
                    combine("all", vec![host(k), not])
                }
                _ => host(k),
            });
            let hosts = combine("any", each.collect());
            if matcher.is_empty() {
                hosts
            } else {
                combine("all", vec![matcher.clone(), hosts])
            }
        };
        let to_default = || match default {
            Some(d) => one("site", string(d)),
            None => respond_503(),
        };
        let default_answers = "goes to the default backend, which is not translated; those \
                               requests are answered 503";
        if !lost.is_empty() {
            // Refused only if an earlier rule has this very matcher, and so answers.
            let _ = rules.push(line.d.line, hosts(&lost), respond_503(), Kind::Terminal);
        }
        // An exact key naming no backend needs no rule when a miss also reaches the
        // default backend; a suffix key also keeps a shorter key from taking its host.
        let miss_is_default = matches!(fallback, None | Some((_, Resolved::Absent)));
        if !absent.is_empty() && (suffix || !miss_is_default) {
            targets.extend(default.map(str::to_string));
            let _ = rules.push(line.d.line, hosts(&absent), to_default(), Kind::Terminal);
        }
        if !absent.is_empty() && default_lost {
            let how = format!("a key that names no backend {default_answers}");
            self.report.lost_backend(line, &how);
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
        match fallback {
            Some((f, Resolved::Site)) => {
                targets.insert(f.to_string());
                let site = one("site", string(f));
                // Shadowed only if the map rule was.
                let _ = rules.push(line.d.line, matcher.clone(), site, Kind::Terminal);
            }
            Some((f, Resolved::Lost(why))) => {
                let _ = rules.push(line.d.line, matcher.clone(), respond_503(), Kind::Terminal);
                self.report.lost_backend(
                    line,
                    &format!(
                        "the map's default is left out: {why}; HAProxy sends these to {f}; \
                         a lookup that finds no key is answered 503"
                    ),
                );
            }
            _ => {
                if let Some((_, Resolved::Absent)) = fallback {
                    self.report.note(
                        line.d.line,
                        "the map's default names no backend: HAProxy sends a lookup that \
                         finds no key to the default backend, and so does anvil",
                    );
                }
                if !last {
                    // HAProxy sends a miss to the default backend, skipping later
                    // use_backend.
                    targets.extend(default.map(str::to_string));
                    let _ = rules.push(line.d.line, matcher.clone(), to_default(), Kind::Terminal);
                }
                if !last && default_lost {
                    let how = format!("a lookup that finds no backend {default_answers}");
                    self.report.lost_backend(line, &how);
                }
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
            how.push(format!(
                "HAProxy matches a byte suffix and anvil whole labels, so for a host that only \
                 ends in the same letters as {}, anvil may send such a host to the backend of \
                 another key, or to the default",
                named(&bytes)
            ));
        }
        self.report.approximate(line, true, &how.join("; "));
        Ok(())
    }
}

/// The longest map key compared: a host name is at most 253 bytes, 254 with a leading
/// dot.
const MAX_KEY_BYTES: usize = 254;

/// Where HAProxy sends a request for a backend name.
enum Resolved {
    /// A backend the output has.
    Site,
    /// A backend the output lacks, and why.
    Lost(String),
    /// No backend: HAProxy uses the default backend.
    Absent,
}

/// The addresses of a `bind` line, whether they serve TLS, and whether certificates are
/// named, with the `crt-list` files to read. Any option anvil does not reproduce refuses
/// the line.
fn bind(args: &[String]) -> Result<Bind<'_>, &'static str> {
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
    let mut crt_lists = Vec::new();
    let mut options = options.iter().map(String::as_str);
    while let Some(option) = options.next() {
        match option {
            "ssl" => tls = true,
            "crt" if options.next().is_some() => certificates = true,
            "crt-list" => {
                let written = options.next();
                crt_lists.push(written.ok_or("crt-list names no file")?);
                certificates = true;
            }
            // anvil offers exactly these, and TLS 1.2 and 1.3.
            "alpn" if options.next() == Some("h2,http/1.1") => {}
            "ssl-min-ver" if options.next() == Some("TLSv1.2") => {}
            _ => return Err("the bind line has an option anvil cannot reproduce"),
        }
    }
    if certificates && !tls {
        return Err("certificates without ssl");
    }
    Ok((addresses, tls, certificates, crt_lists))
}

/// The addresses of a `bind` line, whether it serves TLS, whether it names certificates,
/// and its `crt-list` files.
type Bind<'a> = (Vec<SocketAddr>, bool, bool, Vec<&'a str>);
