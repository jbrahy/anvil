//! Stick tables, servers, health checks and the sites backends become.

use super::cond::{Approximation, State, TableInfo};
use super::rules::RuleList;
use super::section::{Line, Setting, setting};
use super::values::{duration, int, millis, number, string, strings, table};
use super::{Mapper, Proxy};
use crate::SectionKind;
use anvil_config::schema::ExpectStatus;
use std::net::SocketAddr;
use toml::{Table, Value};

const HOSTNAME: &str = "anvil resolves a hostname server on every new connection, HAProxy once \
                        at startup unless resolvers are set; a dns_ttl may suit better";

/// A backend (or the backend side of a `listen`) in the output.
#[derive(Default)]
pub(crate) struct Site {
    pub upstream: Option<Table>,
    pub rules: RuleList,
    /// Response header names and ops.
    pub response: Vec<(String, Table)>,
}

struct Server<'a> {
    line: Line<'a>,
    addr: String,
    check: bool,
    /// Check interval in milliseconds, rise and fall.
    timing: (u64, u64, u64),
}

impl<'a> Mapper<'a> {
    /// `[stick_tables]`: at most one per proxy section, under the section's name.
    pub(crate) fn stick_tables(&mut self, proxies: &[Proxy<'a>]) {
        let declaring: Vec<(&str, Vec<Line>)> = proxies
            .iter()
            .filter(|p| p.problem.is_none())
            .map(|p| {
                let lines = p.lines.iter().filter(|l| l.name() == "stick-table");
                (p.name, lines.copied().collect::<Vec<_>>())
            })
            .filter(|(_, lines)| !lines.is_empty())
            .collect();
        let ipv6 = proxies
            .iter()
            .flat_map(|p| &p.lines)
            .filter(|l| l.name() == "bind")
            .any(|l| l.arg(0).contains("::") || l.arg(0).contains('['));
        for (name, lines) in &declaring {
            let twice = declaring.iter().filter(|(n, _)| n == name).count() > 1;
            let line = lines[0];
            if twice || lines.len() > 1 || line.inherited {
                for l in lines {
                    self.report
                        .reject(l, "one stick table per name is needed, declared in a proxy");
                }
                continue;
            }
            if let Some(why) = line.bad {
                self.report.reject(&line, why);
                continue;
            }
            match stick_table(line.args()) {
                Ok((value, info, left_out)) => {
                    self.stick.insert(name.to_string(), Value::Table(value));
                    self.tables.insert(name.to_string(), info);
                    self.report.done(&line);
                    self.report
                        .approximate(&line, true, &Approximation::Rate.how());
                    if left_out {
                        self.report.approximate(
                            &line,
                            true,
                            "the table is emitted without the counters anvil does not keep",
                        );
                    }
                    let v4_only = line.args().windows(2).any(|w| w == ["type", "ip"]);
                    if v4_only && ipv6 {
                        self.report.approximate(
                            &line,
                            true,
                            "HAProxy does not count IPv6 clients in a type ip table, anvil \
                             does, and the config binds IPv6: they are limited where they \
                             were not",
                        );
                    }
                }
                Err(why) => self.report.reject(&line, why),
            }
        }
    }

    /// The upstream and site of a backend, or `None` when none can be emitted. `state`
    /// is what the frontends leave behind.
    pub(crate) fn backend(&mut self, proxy: &Proxy<'a>, mut state: State) -> Option<Site> {
        let listen = proxy.section.kind == SectionKind::Listen;
        let lines = &proxy.lines;
        let servers = lines
            .iter()
            .filter(|l| matches!(l.name(), "server" | "server-template"))
            .count();
        // A listen section without servers is no backend.
        if listen && servers == 0 {
            return None;
        }
        let mapped = self.servers(lines);
        let mut site = Site::default();
        if servers > 0 {
            if mapped.is_empty() {
                if !listen {
                    self.report.reject(
                        &proxy.header(),
                        "no server of this section can be translated, so it is not emitted",
                    );
                }
                return None;
            }
            self.balance(lines);
            let addresses = strings(mapped.iter().map(|s| s.addr.clone()));
            let mut upstream = table([("servers", addresses)]);
            if let Some(health) = self.health(lines, &mapped) {
                upstream.insert("health".to_string(), Value::Table(health));
            }
            site.upstream = Some(upstream);
        }
        let reached = self.reach.get(proxy.name).cloned();
        // A listen section's own rules are in its chain already.
        let mut xff = reached.as_ref().is_some_and(|c| c.xff);
        if !listen {
            self.report.done(&proxy.header());
            self.chain = reached.clone().unwrap_or_default();
            self.requests(proxy.name, lines, &mut state, &mut site.rules);
            for op in self.responses(lines) {
                op.done(&mut self.report);
                site.response.push((op.name, op.op));
            }
            xff = std::mem::take(&mut self.chain).xff;
            for l in lines
                .iter()
                .filter(|l| l.name() == "mode" && l.bad.is_none())
            {
                self.report.done(l);
            }
            // Without servers HAProxy answers 503.
            if site.upstream.is_none() {
                site.rules.unavailable();
            }
        }
        // HAProxy passes the client's X-Forwarded-For through to a backend no rule sets
        // it for; anvil does not.
        if reached.is_some() && site.upstream.is_some() && !xff {
            self.xff_bare = true;
        }
        Some(site)
    }

    fn servers(&mut self, lines: &[Line<'a>]) -> Vec<Server<'a>> {
        let all = lines.iter().filter(|l| l.name() == "server");
        if lines.iter().any(|l| l.name() == "default-server") {
            for l in all {
                self.report.reject(
                    l,
                    "default-server changes every server's options, so no server is emitted",
                );
            }
            return Vec::new();
        }
        let mut out = Vec::new();
        for line in all {
            if line.bad.is_some() {
                continue;
            }
            match server(line) {
                Ok((server, hostname)) => {
                    self.report.done(line);
                    if hostname {
                        self.report.approximate(line, true, HOSTNAME);
                    }
                    out.push(server);
                }
                Err(why) => self
                    .report
                    .reject(line, format!("{why}; the server is left out")),
            }
        }
        out
    }

    fn balance(&mut self, lines: &[Line<'a>]) {
        if let Setting::One(l) = setting(
            lines,
            "balance",
            |l| l.name() == "balance",
            &mut self.report,
        ) {
            if l.args() == ["roundrobin"] {
                self.report.done(&l);
            } else {
                self.report.approximate(
                    &l,
                    true,
                    "anvil only balances round-robin, which the upstream uses instead",
                );
            }
        }
    }

    /// `[upstreams.<name>.health]`, or `None` (with the reason reported) when anvil
    /// would not check the way HAProxy does.
    fn health(&mut self, lines: &[Line<'a>], servers: &[Server<'a>]) -> Option<Table> {
        let httpchk = setting(
            lines,
            "httpchk",
            |l| l.name() == "option" && l.arg(0) == "httpchk",
            &mut self.report,
        );
        let checks: Vec<Line> = lines
            .iter()
            .filter(|l| l.name() == "http-check")
            .copied()
            .collect();
        let checked: Vec<&Server> = servers.iter().filter(|s| s.check).collect();
        let Some(first) = checked.first() else {
            // Nothing is checked in HAProxy either.
            let unused = match &httpchk {
                Setting::One(l) => Some(*l),
                _ => None,
            };
            for l in unused.iter().chain(&checks).filter(|l| l.bad.is_none()) {
                self.report.done(l);
                self.report
                    .note(l.d.line, "no server has `check`, so no health check runs");
            }
            return None;
        };
        let option = match httpchk {
            Setting::One(l) => l,
            Setting::Absent => {
                for s in &checked {
                    self.report.reject(
                        &s.line,
                        "`check` without option httpchk is a TCP check, which anvil lacks; \
                         the server is not actively checked",
                    );
                }
                return None;
            }
            Setting::Bad => {
                for l in &checks {
                    self.report.reject(
                        l,
                        "option httpchk is not usable, so no health check is emitted",
                    );
                }
                return None;
            }
        };
        let fail = |mapper: &mut Self, why: &str| {
            for l in std::iter::once(&option).chain(&checks) {
                mapper
                    .report
                    .reject(l, format!("no health check is emitted: {why}"));
            }
            None
        };
        if checked.len() != servers.len() || checked.iter().any(|s| s.timing != first.timing) {
            for s in servers {
                self.report.reject(
                    &s.line,
                    "anvil checks every server of an upstream alike; these differ",
                );
            }
            return fail(self, "its servers are not checked alike");
        }
        let probe = match probe(&option, &checks) {
            Ok(p) => p,
            Err(why) => return fail(self, why),
        };
        let (interval, rise, fall) = first.timing;
        if !(100..=86_400_000).contains(&interval)
            || !(1..=100).contains(&rise)
            || !(1..=100).contains(&fall)
        {
            return fail(self, "inter, rise or fall is outside anvil's range");
        }
        let mut health = table([
            ("method", string(&probe.method)),
            ("path", string(&probe.path)),
            ("expect_status", string(&probe.expect)),
            ("interval", duration(interval)),
            // HAProxy bounds a check by `inter`; anvil's timeout must be below it.
            ("timeout", duration(interval - 1)),
            ("rise", int(rise)),
            ("fall", int(fall)),
        ]);
        self.report.done(&option);
        for l in &checks {
            self.report.done(l);
        }
        if let Some(host) = &probe.host {
            health.insert("host".to_string(), string(host));
        }
        let mut how = "anvil bounds a whole check by just under inter, sends its own \
                       User-Agent and Connection headers, and also marks a server down after \
                       3 failed connects"
            .to_string();
        if !probe.http11 || probe.host.is_none() {
            how.push_str(
                "; HAProxy probes with HTTP/1.0 or without Host here, anvil with HTTP/1.1 \
                 and a Host (the server address unless set)",
            );
        }
        self.report.approximate(&option, true, &how);
        Some(health)
    }
}

struct Probe {
    method: String,
    path: String,
    http11: bool,
    host: Option<String>,
    expect: String,
}

/// What `option httpchk` and the `http-check` lines ask of a server.
fn probe(option: &Line, checks: &[Line]) -> Result<Probe, &'static str> {
    let mut method = "OPTIONS";
    let mut path = "/";
    let mut version = None;
    let mut host = None;
    match option.args().get(1..).unwrap_or_default() {
        [] => {}
        [uri] => path = uri,
        [m, uri] => (method, path) = (m, uri),
        [m, uri, v] => (method, path, version) = (m, uri, Some(v.as_str())),
        [m, uri, v, h] => {
            (method, path, version) = (m, uri, Some(v.as_str()));
            host = Some(h.as_str());
        }
        _ => return Err("option httpchk has unexpected words"),
    }
    let mut expect = None;
    let mut sent = false;
    if checks.iter().any(|l| l.bad.is_some()) {
        return Err("an http-check line is not trusted");
    }
    if checks.iter().any(|l| l.inherited) && checks.iter().any(|l| !l.inherited) {
        return Err("http-check lines come from both defaults and the section");
    }
    for l in checks {
        let words: Vec<&str> = l.args().iter().map(String::as_str).collect();
        match words.as_slice() {
            ["expect", "status", list] if expect.is_none() => expect = Some(statuses(list)?),
            ["send", rest @ ..] if !sent => {
                sent = true;
                let mut rest = rest;
                loop {
                    match rest {
                        [] => break,
                        ["meth", v, tail @ ..] => (method, rest) = (v, tail),
                        ["uri", v, tail @ ..] => (path, rest) = (v, tail),
                        ["ver", v, tail @ ..] => (version, rest) = (Some(*v), tail),
                        ["hdr", name, v, tail @ ..]
                            if name.eq_ignore_ascii_case("host") && host.is_none() =>
                        {
                            (host, rest) = (Some(*v), tail);
                        }
                        _ => return Err("http-check send asks for something anvil cannot send"),
                    }
                }
            }
            _ => return Err("only one http-check send and one expect status are translated"),
        }
    }
    let path_ok = path.starts_with('/')
        && !path.starts_with("//")
        && path.bytes().all(|b| b.is_ascii_graphic() && b != b'#');
    let host_ok = host.is_none_or(|h| {
        !h.is_empty()
            && h.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b".-:".contains(&b))
            && anvil_policy::Host::parse(h).is_ok()
    });
    if method.is_empty() || !method.bytes().all(|b| b.is_ascii_uppercase()) {
        return Err("the check method must be upper-case letters");
    }
    if !path_ok || !host_ok {
        return Err("the check path or Host is not one anvil can send");
    }
    if !matches!(version, None | Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err("the check version is not HTTP/1.0 or HTTP/1.1");
    }
    Ok(Probe {
        method: method.to_string(),
        path: path.to_string(),
        http11: version == Some("HTTP/1.1"),
        host: host.map(str::to_string),
        // HAProxy's default accepts 2xx and 3xx.
        expect: expect.unwrap_or_else(|| "2xx,3xx".to_string()),
    })
}

/// A status list: codes, and ranges that are whole classes.
fn statuses(list: &str) -> Result<String, &'static str> {
    const BAD: &str = "the expected statuses cannot be written for anvil";
    let mut out = Vec::new();
    for item in list.split(',') {
        match item.split_once('-') {
            None => out.push(number(item).ok_or(BAD)?.to_string()),
            Some((a, b)) => {
                let (a, b) = (number(a).ok_or(BAD)?, number(b).ok_or(BAD)?);
                if a % 100 != 0 || b % 100 != 99 || a < 100 || b > 599 || a > b {
                    return Err(BAD);
                }
                out.extend((a / 100..=b / 100).map(|c| format!("{c}xx")));
            }
        }
    }
    let out = out.join(",");
    ExpectStatus::parse(&out).map_err(|_| BAD)?;
    Ok(out)
}

/// `server <name> <address>:<port> [check [inter t] [rise n] [fall n]]`. The flag says
/// the address is a hostname.
fn server<'a>(line: &Line<'a>) -> Result<(Server<'a>, bool), &'static str> {
    let [_, addr, options @ ..] = line.args() else {
        return Err("the server line is incomplete");
    };
    let literal = addr.parse::<SocketAddr>().is_ok_and(|a| a.port() != 0);
    let hostname = !literal
        && addr.rsplit_once(':').is_some_and(|(host, port)| {
            port.bytes().all(|b| b.is_ascii_digit())
                && port.parse::<u16>().is_ok_and(|p| p != 0)
                && host.bytes().any(|b| b.is_ascii_alphabetic())
                && host
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b".-_".contains(&b))
        });
    if !literal && !hostname {
        return Err("the address is not host:port with a fixed port");
    }
    let mut server = Server {
        line: *line,
        addr: addr.clone(),
        check: false,
        timing: (2000, 2, 3),
    };
    let mut options = options.iter();
    while let Some(option) = options.next() {
        let mut value = || options.next().map(String::as_str).unwrap_or("");
        match option.as_str() {
            "check" => server.check = true,
            "inter" => server.timing.0 = millis(value()).ok_or("bad inter")?,
            "rise" => server.timing.1 = number(value()).ok_or("bad rise")?,
            "fall" => server.timing.2 = number(value()).ok_or("bad fall")?,
            _ => return Err("the server has an option anvil cannot express"),
        }
    }
    Ok((server, hostname))
}

/// The table, what `rate` needs to know, and whether some stored counter was left out.
fn stick_table(args: &[String]) -> Result<(Table, TableInfo, bool), &'static str> {
    let mut words = args.iter().map(String::as_str);
    let (mut ip, mut size, mut expire) = (false, None, None);
    let mut store = Vec::new();
    let (mut longest, mut req_rate, mut left_out) = (0, false, false);
    while let Some(word) = words.next() {
        let value = words.next().ok_or("incomplete stick-table")?;
        match word {
            "type" if matches!(value, "ip" | "ipv6") => ip = true,
            "type" => {
                return Err(
                    "only ip and ipv6 keys count as HAProxy does (anvil does not \
                            truncate string keys)",
                );
            }
            "size" => {
                let (digits, factor) = match value.strip_suffix(['k', 'm', 'g']) {
                    Some(d) if value.ends_with('k') => (d, 1 << 10),
                    Some(d) if value.ends_with('m') => (d, 1 << 20),
                    Some(d) => (d, 1 << 30),
                    None => (value, 1),
                };
                size = number(digits)
                    .and_then(|n: u64| n.checked_mul(factor))
                    .filter(|n| (1..=10_000_000).contains(n));
                if size.is_none() {
                    return Err("anvil tables hold 1 to 10000000 entries");
                }
            }
            "expire" => {
                expire = millis(value).filter(|ms| (1000..=604_800_000).contains(ms));
                if expire.is_none() {
                    return Err("anvil tables expire after 1s to 7 days");
                }
            }
            "store" => {
                for item in value.split(',') {
                    let window = |name: &str| {
                        item.strip_prefix(name)
                            .and_then(|i| i.strip_prefix('('))
                            .and_then(|i| i.strip_suffix(')'))
                            .and_then(millis)
                            .filter(|ms| (1000..=86_400_000).contains(ms))
                    };
                    if let Some(ms) = window("http_req_rate") {
                        req_rate = true;
                        longest = longest.max(ms);
                        store.push(format!("http_req_rate({ms}ms)"));
                    } else if let Some(ms) = window("http_err_rate") {
                        longest = longest.max(ms);
                        store.push(format!("http_err_rate({ms}ms)"));
                    } else if item == "conn_cur" {
                        store.push(item.to_string());
                    } else {
                        left_out = true;
                    }
                }
            }
            _ => return Err("anvil tables have no such option"),
        }
    }
    let (true, Some(size), Some(expire)) = (ip, size, expire) else {
        return Err("anvil needs a key type, a size and an expiry");
    };
    if store.is_empty() {
        return Err("anvil keeps none of the table's counters");
    }
    if expire < longest {
        return Err("anvil needs the expiry to cover the longest rate window");
    }
    let value = table([
        ("key", string("src_ip")),
        ("store", strings(store)),
        ("size", int(size)),
        ("expire", duration(expire)),
        // HAProxy keys on the whole address.
        ("ipv6_prefix", int(128)),
    ]);
    Ok((value, TableInfo { req_rate }, left_out))
}
