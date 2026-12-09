//! Stick tables, servers, health checks and the sites backends become.

use super::cond::{Approximation, State, TableInfo};
use super::forwardfor::{Pending, Side};
use super::regex as vetting;
use super::rules::RuleList;
use super::section::{Line, Setting, setting};
use super::values::{duration, exact_duration, int, millis, number, string, strings, table};
use super::{Mapper, Proxy};
use crate::SectionKind;
use anvil_config::schema::{ExpectStatus, HealthHeaders};
use std::collections::BTreeSet;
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

const NOT_VERIFIED: &str = "upstream certificate not verified, as in HAProxy";

const CA_FILE: &str = "anvil trusts the system roots as well as ca-file; HAProxy trusts ca-file \
                       alone";

/// anvil-proxy bounds `client.request` (the request sent, the response head awaited) by
/// the timeout, then each wait for a response body frame by it again.
const TIMEOUT_SERVER: &str = "anvil bounds sending the request and waiting for the response \
                              headers as one span, then each pause between response body \
                              chunks; HAProxy bounds each pause of inactivity throughout, so \
                              anvil can cut a slow but steady exchange HAProxy lets run";

const RSTATUS_WIDE: &str = "the regex also matches status codes outside 100 to 599, which \
                            expect_status cannot list: a server answering one passes HAProxy's \
                            check and fails anvil's";

const RSTATUS_PCRE: &str = "the status codes are those the regex matches as PCRE reads it, \
                            so this assumes HAProxy built with PCRE or PCRE2";

/// The check options besides httpchk. With one, HAProxy's check is no plain TCP check.
const OTHER_CHECKS: [&str; 9] = [
    "tcp-check",
    "ssl-hello-chk",
    "mysql-check",
    "pgsql-check",
    "redis-check",
    "smtpchk",
    "ldap-check",
    "external-check",
    "spop-check",
];

/// The server options this module reads that may be given once.
const ONCE_OPTIONS: [&str; 7] = [
    "ssl",
    "check-ssl",
    "verify",
    "sni",
    "ca-file",
    "check-sni",
    "maxconn",
];

const BACKUP_WITHOUT_CHECK: &str = "HAProxy never leaves a server that has no check, so it would \
                                    not use this backup; anvil moves to it after 3 failed \
                                    connects and returns after 10 seconds";

const MAXCONN: &str = "HAProxy queues requests past maxconn; anvil answers at once, 503 while its adaptive limit (it starts at 64 or this ceiling, whichever is less, and moves under it) is full, 502 when the connections are; anvil's limit counts live connections including idle pooled ones";

/// anvil's most for `max_connections`.
const MAX_CONNECTIONS: u64 = 100_000;

struct Server<'a> {
    line: Line<'a>,
    addr: String,
    check: bool,
    /// Check interval in milliseconds, rise and fall.
    timing: (u64, u64, u64),
    tls: Option<ServerTls>,
    /// `maxconn` as written; 0 is HAProxy's unlimited.
    maxconn: Option<u64>,
    /// `backup`: used only when no other server can take the request.
    backup: bool,
}

impl Server<'_> {
    /// The server as an upstream's `servers` entry: the address, or a table when the
    /// entry needs a key besides it.
    fn entry(&self) -> Value {
        if !self.backup {
            return string(&self.addr);
        }
        Value::Table(table([
            ("addr", string(&self.addr)),
            ("backup", Value::Boolean(true)),
        ]))
    }
}

/// The SNI HAProxy sends with the traffic of a server.
#[derive(Clone, PartialEq)]
enum Sni {
    /// None: with `verify required` only the certificate chain is checked.
    Absent,
    /// The request Host, with its port unless `,field(1,:)` drops it.
    Host { port_kept: bool },
    /// `str(<name>)`.
    Fixed(String),
}

/// `ssl` and what goes with it on a server line.
#[derive(Clone, PartialEq)]
struct ServerTls {
    verify: bool,
    sni: Sni,
    /// Absent with `@system-ca`, or when nothing is verified.
    ca_file: Option<String>,
    /// The SNI of HAProxy's checks.
    check_sni: Option<String>,
}

impl ServerTls {
    /// The `tls.sni` anvil is given unless a check needs otherwise.
    fn anvil_sni(&self) -> String {
        match &self.sni {
            Sni::Fixed(name) => name.clone(),
            Sni::Absent | Sni::Host { .. } => "host".to_string(),
        }
    }

    /// The fixed name a check verifies by when the traffic SNI is the Host, `Err` when
    /// there is none. `Ok(None)` when no name is needed.
    fn name_to_verify(&self) -> Result<Option<String>, ()> {
        if !self.verify || self.anvil_sni() != "host" {
            return Ok(None);
        }
        match (&self.sni, &self.check_sni) {
            // Traffic sends no SNI in HAProxy, so anvil's may as well be check-sni.
            (Sni::Absent, Some(name)) => Ok(Some(name.clone())),
            _ => Err(()),
        }
    }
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
            // anvil refuses an upstream with no server that is not a backup.
            if mapped.iter().all(|s| s.backup) {
                let reason = "every server is a backup; anvil needs one that is not";
                self.report.refuse_security(&proxy.header(), reason);
                // Nothing of the section is in the output, the servers included.
                for s in &mapped {
                    self.report.translated.remove(&s.line.d.line);
                    self.report.retract(s.line.d.line);
                }
                return None;
            }
            self.balance(lines);
            let addresses = Value::Array(mapped.iter().map(Server::entry).collect());
            let mut upstream = table([("servers", addresses)]);
            if self.all_backups(lines, &mapped) {
                upstream.insert("all_backups".to_string(), Value::Boolean(true));
            }
            self.unchecked_backups(&mapped);
            if let Some(limit) = self.maxconn(&mapped) {
                for key in ["max_connections", "max_requests_per_client"] {
                    upstream.insert(key.to_string(), int(limit));
                }
            }
            // Every mapped server has the first one's TLS settings.
            let tls = mapped[0].tls.clone();
            let mut sni = tls.as_ref().map(ServerTls::anvil_sni);
            let connect = self.timeouts(lines, &mut upstream);
            if let Some((health, check_sni)) = self.health(lines, &mapped, tls.as_ref(), connect) {
                upstream.insert("health".to_string(), Value::Table(health));
                sni = check_sni.or(sni);
            }
            if let (Some(tls), Some(sni)) = (&tls, &sni) {
                let tls = self.tls(&mapped, tls, sni);
                upstream.insert("tls".to_string(), Value::Table(tls));
            }
            site.upstream = Some(upstream);
        }
        let reached = self.reach.get(proxy.name).cloned();
        // A listen section's own rules are in its chain already.
        let mut chain = reached.clone().unwrap_or_default();
        if !listen {
            self.report.done(&proxy.header());
            self.chain = chain;
            self.requests(proxy.name, lines, &mut state, &mut site.rules);
            for op in self.responses(lines) {
                op.done(&mut self.report);
                site.response.push((op.name, op.op));
            }
            chain = std::mem::take(&mut self.chain);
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
        // HAProxy appends its X-Forwarded-For after the backend's rules too.
        let forwardfor = self.forwardfor(lines);
        if let Some(line) = forwardfor {
            self.forwardfor_pending.push(Pending {
                line,
                side: Side::Back,
                rule: chain.xff_rule,
                real_ip: chain.real_ip,
            });
        }
        // HAProxy passes the client's X-Forwarded-For through to a backend nothing sets
        // it for; anvil does not.
        let covered =
            chain.xff || forwardfor.is_some() || reached.as_ref().is_some_and(|c| c.covered);
        if reached.is_some() && site.upstream.is_some() && !covered {
            self.xff_bare.push(proxy.name.to_string());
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
        let mut out: Vec<Server<'a>> = Vec::new();
        for line in all {
            if line.bad.is_some() {
                continue;
            }
            match server(line) {
                Ok((server, _)) if out.first().is_some_and(|f| f.tls != server.tls) => {
                    self.report.reject(
                        line,
                        "its TLS settings differ from the first server's, and an anvil \
                         upstream has one TLS setting for all its servers; the server is left \
                         out",
                    );
                }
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

    /// Whether `option allbackups` is on for this backend and has an effect. On a backend
    /// with no backup server the option is read and dropped, with a note when the backend
    /// wrote it itself.
    fn all_backups(&mut self, lines: &[Line<'a>], servers: &[Server<'a>]) -> bool {
        let found = setting(
            lines,
            "allbackups",
            |l| l.name() == "option" && l.arg(0) == "allbackups",
            &mut self.report,
        );
        let Setting::One(line) = found else {
            return false;
        };
        if line.args().len() != 1 {
            return false;
        }
        self.report.done(&line);
        if servers.iter().any(|s| s.backup) {
            return true;
        }
        if !line.inherited {
            self.report.note(
                line.d.line,
                "option allbackups has no effect: no server in this backend is a backup",
            );
        }
        false
    }

    /// HAProxy leaves a server that has no `check` in rotation whatever happens, so it
    /// never reaches a backup; anvil does after failed connects.
    fn unchecked_backups(&mut self, servers: &[Server<'a>]) {
        if servers.iter().all(|s| s.backup || s.check) {
            return;
        }
        for s in servers.iter().filter(|s| s.backup) {
            self.report
                .approximate(&s.line, false, BACKUP_WITHOUT_CHECK);
        }
    }

    /// The `max_connections` of servers that all have a `maxconn` above 0: their sum, at
    /// most anvil's most. `max_requests_per_client` takes the same value, so no client is
    /// held to a share of it, as in HAProxy. When only some servers are limited, every
    /// server is kept under anvil's default limit.
    fn maxconn(&mut self, servers: &[Server<'a>]) -> Option<u64> {
        let limits: Vec<Option<u64>> = servers
            .iter()
            .map(|s| s.maxconn.filter(|n| *n > 0))
            .collect();
        if limits.iter().all(Option::is_none) {
            return None;
        }
        if limits.iter().any(Option::is_none) {
            let how = "servers in this backend have different maxconn; anvil applies its default upstream limit (adaptive, starting at 64 requests in flight, a per-client share of an eighth) instead".to_string();
            for s in servers.iter().filter(|s| s.maxconn.is_some()) {
                self.report.approximate(&s.line, false, &how);
            }
            return None;
        }
        let sum = limits
            .iter()
            .flatten()
            .fold(0u64, |sum, n| sum.saturating_add(*n));
        let limit = sum.min(MAX_CONNECTIONS);
        let mut how = format!(
            "{MAXCONN}; the limit is upstream-wide, the sum of the servers' maxconn \
             ({limit}), where HAProxy's is per server"
        );
        if sum > MAX_CONNECTIONS {
            how = format!(
                "{MAXCONN}; the limit is upstream-wide where HAProxy's is per server, and \
                 the servers' maxconn add up to {sum}, above anvil's most of \
                 {MAX_CONNECTIONS}, so the limit is {MAX_CONNECTIONS}"
            );
        }
        for s in servers {
            self.report.approximate(&s.line, false, &how);
        }
        Some(limit)
    }

    /// `[upstreams.<name>.tls]` with `sni`, and what each server line says of it.
    fn tls(&mut self, servers: &[Server<'a>], tls: &ServerTls, sni: &str) -> Table {
        let mut out = table([("verify", Value::Boolean(tls.verify)), ("sni", string(sni))]);
        if let Some(ca) = &tls.ca_file {
            out.insert("ca_file".to_string(), string(ca));
        }
        let absent = if !tls.verify {
            let sent = if sni == "host" {
                "the request Host".to_string()
            } else {
                sni.to_string()
            };
            format!(
                "HAProxy sends no SNI; anvil sends {sent} as SNI, so an upstream that picks \
                 a certificate or vhost by SNI may answer differently"
            )
        } else if sni == "host" {
            "HAProxy sends no SNI and checks only the certificate chain; anvil sends the \
             request Host as SNI and checks the certificate against it too"
                .to_string()
        } else {
            format!(
                "HAProxy sends no SNI with traffic and checks only the certificate chain; \
                 anvil sends {sni}, the check-sni, and checks the certificate against it too"
            )
        };
        for s in servers {
            if !tls.verify {
                self.report.approximate(&s.line, true, NOT_VERIFIED);
            }
            if tls.ca_file.is_some() {
                self.report.approximate(&s.line, true, CA_FILE);
            }
            match tls.sni {
                Sni::Host { port_kept: true } => self.report.approximate(
                    &s.line,
                    tls.verify,
                    if tls.verify {
                        "HAProxy sends the Host's port, if any, in the SNI and verifies the \
                         certificate against host:port, which fails; anvil sends the Host \
                         without it and connects"
                    } else {
                        "HAProxy sends the Host's port, if any, in the SNI; anvil sends the \
                         Host without it"
                    },
                ),
                // Unverified, the name only picks the certificate or vhost.
                Sni::Absent => self.report.approximate(&s.line, !tls.verify, &absent),
                Sni::Host { .. } | Sni::Fixed(_) => {}
            }
        }
        out
    }

    /// `timeout server` and `timeout connect` of the proxy, inherited or its own. Returns
    /// the connect timeout in milliseconds as HAProxy reads it, `Err` when it is set but
    /// not usable.
    fn timeouts(&mut self, lines: &[Line<'a>], upstream: &mut Table) -> Connect {
        let mut connect = Ok(None);
        for (kind, key, most, bound) in [
            ("server", "timeout", 3_600_000, "1h"),
            ("connect", "connect_timeout", 86_400_000, "24h"),
        ] {
            let found = setting(
                lines,
                kind,
                |l| l.name() == "timeout" && l.arg(0) == kind,
                &mut self.report,
            );
            let line = match found {
                Setting::One(line) => line,
                Setting::Bad if kind == "connect" => {
                    connect = Err(());
                    continue;
                }
                _ => continue,
            };
            let read = millis(line.arg(1)).filter(|_| line.args().len() == 2);
            if kind == "connect" {
                connect = read.map(Some).ok_or(());
            }
            let ms = read.filter(|ms| *ms <= most);
            let Some(ms) = ms else {
                self.report.reject(
                    &line,
                    format!(
                        "anvil's upstream {key} is a whole number of milliseconds from 1ms to \
                         {bound}"
                    ),
                );
                continue;
            };
            upstream.insert(key.to_string(), exact_duration(ms));
            self.report.done(&line);
            if kind == "server" {
                self.report.approximate(&line, true, TIMEOUT_SERVER);
            }
        }
        connect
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
    /// would not check the way HAProxy does. With it, the `tls.sni` the check needs when
    /// it is not the one traffic gives.
    fn health(
        &mut self,
        lines: &[Line<'a>],
        servers: &[Server<'a>],
        tls: Option<&ServerTls>,
        connect: Connect,
    ) -> Option<(Table, Option<String>)> {
        let timeout_check = setting(
            lines,
            "check",
            |l| l.name() == "timeout" && l.arg(0) == "check",
            &mut self.report,
        );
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
        let other = lines
            .iter()
            .any(|l| l.name() == "option" && OTHER_CHECKS.contains(&l.arg(0)));
        let checked: Vec<&Server> = servers.iter().filter(|s| s.check).collect();
        if checked.is_empty() {
            // Nothing is checked in HAProxy either.
            let unused = [&httpchk, &timeout_check]
                .into_iter()
                .filter_map(|s| match s {
                    Setting::One(l) => Some(*l),
                    _ => None,
                });
            let unused: Vec<Line> = unused.collect();
            for l in unused.iter().chain(&checks).filter(|l| l.bad.is_none()) {
                self.report.done(l);
                self.report
                    .note(l.d.line, "no server has `check`, so no health check runs");
            }
            return None;
        }
        // With `timeout check`, HAProxy bounds a check's connect by `timeout connect` (and
        // inter) and the rest by `timeout check`.
        let limit = match timeout_check {
            Setting::Absent => Ok(None),
            Setting::Bad => Err("timeout check is not usable"),
            Setting::One(l) => match millis(l.arg(1)).filter(|_| l.args().len() == 2) {
                None => {
                    self.report.reject_check(
                        &l,
                        "timeout check is not a whole number of milliseconds of at least 1ms, \
                         so no health check is emitted",
                    );
                    Err("timeout check is not usable")
                }
                Some(check) => match connect {
                    Ok(connect) => Ok(Some((l, Limit { check, connect }))),
                    Err(()) => {
                        self.report.reject_check(
                            &l,
                            "timeout connect, which bounds the check's connect with it, is not \
                             usable, so no health check is emitted",
                        );
                        Err("timeout connect, which bounds the check's connect, is not usable")
                    }
                },
            },
        };
        let limit = match limit {
            Ok(limit) => limit,
            Err(why) => {
                let option = match httpchk {
                    Setting::One(l) => Some(l),
                    _ => None,
                };
                if option.is_none() && checks.is_empty() {
                    for s in &checked {
                        self.report.reject_check(
                            &s.line,
                            format!(
                                "no health check is emitted: {why}; the server is not \
                                 actively checked"
                            ),
                        );
                    }
                }
                for l in option.iter().chain(&checks) {
                    self.report
                        .reject_check(l, format!("no health check is emitted: {why}"));
                }
                return None;
            }
        };
        let bound = limit.as_ref().map(|(_, b)| *b);
        let out = self.checked_health(httpchk, &checks, other, servers, &checked, tls, bound);
        if let Some((l, _)) = limit {
            if out.is_some() {
                self.report.done(&l);
            } else {
                self.report
                    .reject_check(&l, "no health check is emitted, so it bounds none");
            }
        }
        out
    }

    /// `health` once the servers are known to be checked and the bound of a check is
    /// read.
    #[allow(clippy::too_many_arguments)]
    fn checked_health(
        &mut self,
        httpchk: Setting<'a>,
        checks: &[Line<'a>],
        other: bool,
        servers: &[Server<'a>],
        checked: &[&Server<'a>],
        tls: Option<&ServerTls>,
        limit: Option<Limit>,
    ) -> Option<(Table, Option<String>)> {
        let first = checked[0];
        let option = match httpchk {
            Setting::One(l) => l,
            Setting::Absent if !other && checks.is_empty() => {
                return self.tcp_health(servers, checked, tls, limit);
            }
            Setting::Absent => {
                for s in checked {
                    self.report.reject_check(
                        &s.line,
                        "the check is not one anvil runs: an option other than httpchk sets \
                         it, or http-check lines come without option httpchk; the server is \
                         not actively checked",
                    );
                }
                return None;
            }
            Setting::Bad => {
                for l in checks {
                    self.report.reject_check(
                        l,
                        "option httpchk is not usable, so no health check is emitted",
                    );
                }
                return None;
            }
        };
        let fail = |mapper: &mut Self, why: &str| {
            for l in std::iter::once(&option).chain(checks) {
                mapper
                    .report
                    .reject_check(l, format!("no health check is emitted: {why}"));
            }
            None
        };
        if other {
            return fail(
                self,
                "another check option is set as well, and HAProxy runs the last one",
            );
        }
        if !alike(servers, checked) {
            for s in servers {
                self.report.reject_check(
                    &s.line,
                    "anvil checks every server of an upstream alike; these differ",
                );
            }
            return fail(self, "its servers are not checked alike");
        }
        let probe = match probe(&option, checks) {
            Ok(p) => p,
            Err(why) => return fail(self, &why),
        };
        let Some((interval, rise, fall)) = timing(first) else {
            return fail(self, "inter, rise or fall is outside anvil's range");
        };
        let mut sni = None;
        if probe.host.is_none()
            && let Some(t) = tls
        {
            match t.name_to_verify() {
                Ok(name) => sni = name,
                Err(()) => {
                    return fail(
                        self,
                        "the upstream verifies TLS by the request Host and the check sends no \
                         Host, so anvil would have no name to verify",
                    );
                }
            }
        }
        let mut health = table([
            ("method", string(&probe.method)),
            ("path", string(&probe.path)),
            ("expect_status", string(&probe.expect)),
            ("interval", duration(interval)),
            ("timeout", duration(bound(interval, limit))),
            ("rise", int(rise)),
            ("fall", int(fall)),
        ]);
        self.report.done(&option);
        for l in checks {
            self.report.done(l);
        }
        if let Some(host) = &probe.host {
            health.insert("host".to_string(), string(host));
        }
        if !probe.headers.is_empty() {
            let headers = probe.headers.iter().map(|(n, v)| (n.clone(), string(v)));
            health.insert("headers".to_string(), Value::Table(headers.collect()));
        }
        if let Some(l) = checks.iter().find(|l| l.arg(1) == "rstatus") {
            self.report.note(l.d.line, RSTATUS_PCRE);
            if probe.wide {
                self.report.approximate(l, false, RSTATUS_WIDE);
            }
        }
        let mut how = format!(
            "{}; anvil sends its own User-Agent and Connection headers, and also marks a \
             server down after 3 failed connects",
            bound_text(interval, limit)
        );
        if !probe.http11 || probe.host.is_none() {
            how.push_str(
                "; HAProxy probes with HTTP/1.0 or without Host here, anvil with HTTP/1.1 \
                 and a Host (the server address unless set)",
            );
        }
        if let Some(t) = tls {
            let anvil = sni.clone().unwrap_or_else(|| t.anvil_sni());
            how.push_str(&check_sni(t, &anvil, probe.host.as_deref(), servers));
        }
        self.report.approximate(&option, false, &how);
        Some((health, sni))
    }

    /// `check` with no check option: HAProxy connects, and completes the TLS handshake
    /// on an `ssl` or `check-ssl` server.
    fn tcp_health(
        &mut self,
        servers: &[Server<'a>],
        checked: &[&Server<'a>],
        tls: Option<&ServerTls>,
        limit: Option<Limit>,
    ) -> Option<(Table, Option<String>)> {
        let fail = |mapper: &mut Self, why: &str| {
            for s in checked {
                mapper.report.reject_check(
                    &s.line,
                    format!(
                        "no health check is emitted: {why}; the server is not actively checked"
                    ),
                );
            }
            None
        };
        if !alike(servers, checked) {
            for s in servers {
                self.report.reject_check(
                    &s.line,
                    "anvil checks every server of an upstream alike; these differ",
                );
            }
            return None;
        }
        let first = checked[0];
        let Some((interval, rise, fall)) = timing(first) else {
            return fail(self, "inter, rise or fall is outside anvil's range");
        };
        let sni = match tls.map(ServerTls::name_to_verify) {
            None | Some(Ok(None)) => None,
            Some(Ok(Some(name))) => Some(name),
            Some(Err(())) => {
                return fail(
                    self,
                    "anvil refuses a TCP check on a TLS upstream that verifies by the request \
                     Host, as the check has no name to verify (a check-sni, with no sni on \
                     traffic, would give one)",
                );
            }
        };
        let health = table([
            ("kind", string("tcp")),
            ("interval", duration(interval)),
            ("timeout", duration(bound(interval, limit))),
            ("rise", int(rise)),
            ("fall", int(fall)),
        ]);
        let mut how = format!(
            "{}; anvil also marks a server down after 3 failed connects",
            bound_text(interval, limit)
        );
        if let Some(t) = tls {
            let anvil = sni.clone().unwrap_or_else(|| t.anvil_sni());
            how.push_str(&check_sni(t, &anvil, None, servers));
        }
        self.report.approximate(&first.line, false, &how);
        Some((health, sni))
    }
}

/// The connect timeout in milliseconds, if set; `Err` when set but not usable.
type Connect = Result<Option<u64>, ()>;

/// `timeout check`, and `timeout connect` beside it, in milliseconds.
#[derive(Clone, Copy)]
struct Limit {
    check: u64,
    connect: Option<u64>,
}

/// anvil's timeout for a whole check, connect included. HAProxy bounds a check by inter;
/// with `timeout check` it bounds the connect by `timeout connect` (and inter) and the
/// rest by `timeout check`. The least of them keeps anvil from passing a check HAProxy
/// fails.
fn bound(interval: u64, limit: Option<Limit>) -> u64 {
    let mut ms = interval - 1;
    if let Some(l) = limit {
        ms = ms.min(l.check).min(l.connect.unwrap_or(u64::MAX));
    }
    ms
}

/// How anvil's check timeout differs from HAProxy's, as the start of a note.
fn bound_text(interval: u64, limit: Option<Limit>) -> String {
    let ms = bound(interval, limit);
    match limit {
        None => format!("anvil bounds a whole check by just under inter ({ms}ms)"),
        Some(_) => format!(
            "anvil bounds a whole check, connect included, by {ms}ms, the least of just under \
             inter, timeout check and timeout connect; HAProxy bounds the connect by timeout \
             connect and inter and the rest by timeout check"
        ),
    }
}

/// Every server is checked, all with the same timing.
fn alike(servers: &[Server], checked: &[&Server]) -> bool {
    checked.len() == servers.len() && checked.iter().all(|s| s.timing == checked[0].timing)
}

/// The interval in milliseconds, rise and fall, when anvil takes them.
fn timing(server: &Server) -> Option<(u64, u64, u64)> {
    let (interval, rise, fall) = server.timing;
    ((100..=86_400_000).contains(&interval)
        && (1..=100).contains(&rise)
        && (1..=100).contains(&fall))
    .then_some(server.timing)
}

/// How the SNI of anvil's TLS check (`sni` is its `tls.sni`, `host` the check's Host)
/// differs from HAProxy's, as the end of a note, or nothing.
fn check_sni(tls: &ServerTls, sni: &str, host: Option<&str>, servers: &[Server]) -> String {
    // `None`: the server address, which gives no SNI for an IP.
    let anvil = if sni == "host" {
        host.map(|h| {
            anvil_policy::Host::parse(h).map_or_else(|_| h.to_string(), |h| h.as_str().to_string())
        })
    } else {
        Some(sni.to_string())
    };
    let literal = servers.iter().all(|s| s.addr.parse::<SocketAddr>().is_ok());
    let same = match (&anvil, &tls.check_sni) {
        (Some(a), Some(c)) => a == c,
        (None, None) => literal,
        _ => false,
    };
    if same {
        return String::new();
    }
    let haproxy = match (&tls.check_sni, tls.verify) {
        (Some(n), true) => format!("SNI {n} and verifies the certificate against it"),
        (Some(n), false) => format!("SNI {n}"),
        (None, true) => "no SNI and verifies only the certificate chain".to_string(),
        (None, false) => "no SNI".to_string(),
    };
    let ours = match anvil {
        Some(n) => format!("SNI {n}"),
        None => "the server address as SNI (none for an IP)".to_string(),
    };
    let verified = if tls.verify {
        " and verifies the certificate against it"
    } else {
        ""
    };
    format!("; HAProxy's TLS check sends {haproxy}, anvil's sends {ours}{verified}")
}

struct Probe {
    method: String,
    path: String,
    http11: bool,
    host: Option<String>,
    /// Further headers, names as written.
    headers: Vec<(String, String)>,
    expect: String,
    /// An `rstatus` regex also matches codes `expect` cannot hold.
    wide: bool,
}

/// What `option httpchk` and the `http-check` lines ask of a server.
fn probe(option: &Line, checks: &[Line]) -> Result<Probe, String> {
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
        _ => return Err("option httpchk has unexpected words".into()),
    }
    let mut expect = None;
    let mut wide = false;
    let mut headers: Vec<(String, String)> = Vec::new();
    let mut sent = false;
    if checks.iter().any(|l| l.bad.is_some()) {
        return Err("an http-check line is not trusted".into());
    }
    if checks.iter().any(|l| l.inherited) && checks.iter().any(|l| !l.inherited) {
        return Err("http-check lines come from both defaults and the section".into());
    }
    for l in checks {
        let words: Vec<&str> = l.args().iter().map(String::as_str).collect();
        match words.as_slice() {
            ["expect", "status", list] if expect.is_none() => expect = Some(statuses(list)?),
            ["expect", "rstatus", re] if expect.is_none() => {
                let (list, outside) = rstatus(re)?;
                (expect, wide) = (Some(list), outside);
            }
            ["send", rest @ ..] if !sent => {
                sent = true;
                let mut rest = rest;
                loop {
                    match rest {
                        [] => break,
                        ["meth", v, tail @ ..] => (method, rest) = (v, tail),
                        ["uri", v, tail @ ..] => (path, rest) = (v, tail),
                        ["ver", v, tail @ ..] => (version, rest) = (Some(*v), tail),
                        ["hdr", name, _, ..]
                            if name.eq_ignore_ascii_case("host") && host.is_some() =>
                        {
                            return Err("the check sets Host twice".into());
                        }
                        ["hdr", name, v, tail @ ..] if name.eq_ignore_ascii_case("host") => {
                            (host, rest) = (Some(*v), tail);
                        }
                        // The value may be a credential: no message holds it.
                        ["hdr", name, v, tail @ ..] => {
                            if v.contains('%') {
                                return Err(format!(
                                    "the check header {name:?} holds a log-format expression, \
                                     which anvil cannot evaluate"
                                ));
                            }
                            if headers.iter().any(|(n, _)| n.eq_ignore_ascii_case(name)) {
                                return Err(format!(
                                    "the check header {name:?} is sent twice, and anvil sends \
                                     each once"
                                ));
                            }
                            headers.push((name.to_string(), v.to_string()));
                            rest = tail;
                        }
                        _ => {
                            return Err(
                                "http-check send asks for something anvil cannot send".into()
                            );
                        }
                    }
                }
            }
            _ => {
                return Err(
                    "only one http-check send and one expect status or rstatus are translated"
                        .into(),
                );
            }
        }
    }
    let problems = headers
        .iter()
        .cloned()
        .collect::<HealthHeaders>()
        .problems();
    if !problems.is_empty() {
        return Err(problems.join("; "));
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
        return Err("the check method must be upper-case letters".into());
    }
    if !path_ok || !host_ok {
        return Err("the check path or Host is not one anvil can send".into());
    }
    if !matches!(version, None | Some("HTTP/1.0" | "HTTP/1.1")) {
        return Err("the check version is not HTTP/1.0 or HTTP/1.1".into());
    }
    Ok(Probe {
        method: method.to_string(),
        path: path.to_string(),
        http11: version == Some("HTTP/1.1"),
        host: host.map(str::to_string),
        headers,
        // HAProxy's default accepts 2xx and 3xx.
        expect: expect.unwrap_or_else(|| "2xx,3xx".to_string()),
        wide,
    })
}

/// The codes from 100 to 599 that `http-check expect rstatus <re>` accepts, whole
/// classes as `Nxx`, and whether it accepts a three-digit code outside them. HAProxy
/// searches the code's text for the regex (`regex_exec2` on the status code in
/// `tcpcheck_eval_expect_http`), case-sensitively.
fn rstatus(re: &str) -> Result<(String, bool), String> {
    vetting::vet(re)?;
    let regex = ::regex::Regex::new(re)
        .map_err(|_| "anvil's regex engine refuses the rstatus regex".to_string())?;
    let found = |code: u16| regex.is_match(&format!("{code:03}"));
    let mut out = Vec::new();
    for class in 1..=5u16 {
        let codes: Vec<u16> = (class * 100..class * 100 + 100)
            .filter(|c| found(*c))
            .collect();
        if codes.len() == 100 {
            out.push(format!("{class}xx"));
        } else {
            out.extend(codes.iter().map(u16::to_string));
        }
    }
    if out.is_empty() {
        return Err("the rstatus regex matches no status code from 100 to 599".to_string());
    }
    let outside = (0..100).chain(600..1000).any(found);
    let out = out.join(",");
    ExpectStatus::parse(&out)?;
    Ok((out, outside))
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

/// `server <name> <address>:<port>` with `check [inter t] [rise n] [fall n]` and the TLS
/// options `ServerTls` holds. The flag says the address is a hostname.
fn server<'a>(line: &Line<'a>) -> Result<(Server<'a>, bool), String> {
    let [_, addr, options @ ..] = line.args() else {
        return Err("the server line is incomplete".into());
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
        return Err("the address is not host:port with a fixed port".into());
    }
    let mut server = Server {
        line: *line,
        addr: addr.clone(),
        check: false,
        timing: (2000, 2, 3),
        tls: None,
        maxconn: None,
        backup: false,
    };
    let mut words = TlsWords::default();
    let mut seen = BTreeSet::new();
    let mut options = options.iter();
    while let Some(option) = options.next() {
        let option = option.as_str();
        if ONCE_OPTIONS.contains(&option) && !seen.insert(option) {
            return Err(format!("the server sets {option} twice"));
        }
        let mut value = || options.next().map(String::as_str).unwrap_or("");
        match option {
            "check" => server.check = true,
            "backup" => server.backup = true,
            "inter" => server.timing.0 = millis(value()).ok_or("bad inter")?,
            "rise" => server.timing.1 = number(value()).ok_or("bad rise")?,
            "fall" => server.timing.2 = number(value()).ok_or("bad fall")?,
            "ssl" => words.ssl = true,
            "check-ssl" => words.check_ssl = true,
            "verify" => words.verify = Some(value()),
            "sni" => words.sni = Some(value()),
            "ca-file" => words.ca_file = Some(value()),
            "check-sni" => words.check_sni = Some(value()),
            "maxconn" => {
                server.maxconn = Some(number(value()).ok_or("bad maxconn")?);
            }
            _ => return Err("the server has an option anvil cannot express".into()),
        }
    }
    server.tls = server_tls(&words)?;
    Ok((server, hostname))
}

/// The TLS options of a server line, as written.
#[derive(Default)]
struct TlsWords<'w> {
    ssl: bool,
    check_ssl: bool,
    verify: Option<&'w str>,
    sni: Option<&'w str>,
    ca_file: Option<&'w str>,
    check_sni: Option<&'w str>,
}

/// The TLS of a server, when anvil can do it alike.
fn server_tls(w: &TlsWords) -> Result<Option<ServerTls>, String> {
    if !w.ssl {
        if w.check_ssl {
            return Err(
                "check-ssl without ssl checks over TLS while traffic is cleartext, \
                        which anvil cannot do"
                    .into(),
            );
        }
        if w.verify.is_some() || w.sni.is_some() || w.ca_file.is_some() || w.check_sni.is_some() {
            return Err(
                "verify, sni, ca-file or check-sni without ssl: anvil has no TLS \
                        settings for a cleartext server"
                    .into(),
            );
        }
        return Ok(None);
    }
    let verify = match w.verify {
        Some("none") => false,
        Some("required") => true,
        Some(_) => return Err("verify is neither none nor required".into()),
        None => {
            return Err("ssl without verify takes its default from the global \
                        ssl-server-verify; write verify none or verify required"
                .into());
        }
    };
    let sni = match w.sni {
        None => Sni::Absent,
        Some(expr) => sni(expr).ok_or(
            "the sni expression is not req.hdr(host), optionally with ,field(1,:), or \
             str(<DNS name>)",
        )?,
    };
    let check_sni = match w.check_sni {
        None => None,
        Some(name) => Some(dns_name(name).ok_or("check-sni is not a DNS name")?),
    };
    let ca_file = match (verify, w.ca_file) {
        // HAProxy reads no CA when it verifies nothing.
        (false, _) => None,
        (true, None) => {
            return Err("verify required without ca-file is refused by HAProxy itself".into());
        }
        (true, Some("@system-ca")) => None,
        (true, Some(path)) if path.starts_with('/') => {
            ca_file_problem(path)?;
            Some(path.to_string())
        }
        (true, Some(_)) => {
            return Err(
                "ca-file is a relative path, which HAProxy resolves against ca-base \
                        or its working directory; anvil needs it absolute"
                    .into(),
            );
        }
    };
    Ok(Some(ServerTls {
        verify,
        sni,
        ca_file,
        check_sni,
    }))
}

/// Why anvil, which reads `path` when it loads the config, could not use it as a
/// ca_file. Only the PEM header is looked for; anvil's own load parses the rest.
fn ca_file_problem(path: &str) -> Result<(), String> {
    let meta =
        std::fs::metadata(path).map_err(|e| format!("ca-file {path} cannot be read: {e}"))?;
    if !meta.is_file() {
        return Err(format!("ca-file {path} is not a file"));
    }
    let bytes = std::fs::read(path).map_err(|e| format!("ca-file {path} cannot be read: {e}"))?;
    if !bytes
        .windows(CERTIFICATE.len())
        .any(|w| w == CERTIFICATE.as_bytes())
    {
        return Err(format!(
            "ca-file {path} holds no PEM certificate, which anvil's ca_file needs"
        ));
    }
    Ok(())
}

const CERTIFICATE: &str = "-----BEGIN CERTIFICATE-----";

/// `req.hdr(host)` or `hdr(host)`, optionally followed by `,field(1,:)`, or
/// `str(<DNS name>)`.
fn sni(expr: &str) -> Option<Sni> {
    let (fetch, port_kept) = match expr.strip_suffix(",field(1,:)") {
        Some(fetch) => (fetch, false),
        None => (expr, true),
    };
    let host = ["req.hdr(", "hdr("].into_iter().any(|prefix| {
        fetch
            .strip_prefix(prefix)
            .and_then(|rest| rest.strip_suffix(')'))
            .is_some_and(|name| name.eq_ignore_ascii_case("host"))
    });
    if host {
        return Some(Sni::Host { port_kept });
    }
    let name = expr.strip_prefix("str(")?.strip_suffix(')')?;
    dns_name(name).map(Sni::Fixed)
}

/// A DNS name, lower-cased: dot-separated labels of letters, digits and inner hyphens,
/// the last holding a letter (so no IP address).
fn dns_name(name: &str) -> Option<String> {
    let name = name.to_ascii_lowercase();
    let label = |l: &str| {
        (1..=63).contains(&l.len())
            && !l.starts_with('-')
            && !l.ends_with('-')
            && l.bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    };
    let last = name
        .rsplit('.')
        .next()
        .is_some_and(|l| l.bytes().any(|b| b.is_ascii_lowercase()));
    (name.len() <= 253 && name.split('.').all(label) && last).then_some(name)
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
