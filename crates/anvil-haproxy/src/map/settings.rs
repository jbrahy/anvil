//! Settings anvil needs no equivalent of (spec 4.15): each is one note in the header of
//! `anvil.toml` and not an entry of `unsupported.txt`. Where anvil holds less than the
//! setting asks, it is an approximation instead.

use super::Mapper;
use super::rules::lua_word;
use super::section::{self, Line, NO_EQUIVALENT, header_problem};
use crate::{HaproxyConfig, Section, SectionKind};

/// The TLS 1.2 suites anvil's listeners offer, by their OpenSSL names: rustls's
/// aws-lc-rs defaults (`anvil-tls` `server_config`).
const TLS12_SUITES: [&[&str]; 6] = [
    &["ECDHE-ECDSA-AES256-GCM-SHA384"],
    &["ECDHE-ECDSA-AES128-GCM-SHA256"],
    &["ECDHE-ECDSA-CHACHA20-POLY1305"],
    &["ECDHE-RSA-AES256-GCM-SHA384"],
    &["ECDHE-RSA-AES128-GCM-SHA256"],
    &["ECDHE-RSA-CHACHA20-POLY1305"],
];

/// The TLS 1.3 suites anvil's listeners offer.
const TLS13_SUITES: [&[&str]; 3] = [
    &["TLS_AES_256_GCM_SHA384"],
    &["TLS_AES_128_GCM_SHA256"],
    &["TLS_CHACHA20_POLY1305_SHA256"],
];

/// The key exchange groups anvil's listeners offer, each with the names OpenSSL takes
/// for it.
const GROUPS: [&[&str]; 4] = [
    &["X25519", "x25519"],
    &["P-256", "prime256v1", "secp256r1"],
    &["P-384", "secp384r1"],
    &["X25519MLKEM768"],
];

const BIND_STRICT: &str = "anvil's TLS listeners are at least as strict: they accept TLS 1.2 \
     and 1.3 only, with AEAD suites, prefer the client's suite order and issue no stateless \
     session tickets";

const BIND_UNUSED: &str = "no TLS listener is translated, so it applies to nothing in the \
     output (a TLS bind left out is reported on its own line)";

const NO_TLS13_ONLY: &str = "HAProxy accepts TLS 1.3 only, anvil's TLS listeners also accept \
     TLS 1.2 (anvil has no setting for the lowest version)";

const CIPHERS: &str = "anvil's TLS listeners offer the TLS 1.2 suites \
     ECDHE-ECDSA-AES256-GCM-SHA384, ECDHE-ECDSA-AES128-GCM-SHA256, \
     ECDHE-ECDSA-CHACHA20-POLY1305, ECDHE-RSA-AES256-GCM-SHA384, \
     ECDHE-RSA-AES128-GCM-SHA256 and ECDHE-RSA-CHACHA20-POLY1305 whatever this list says, \
     and it may leave some of them out";

const CIPHERSUITES: &str = "anvil's TLS listeners offer the TLS 1.3 suites \
     TLS_AES_256_GCM_SHA384, TLS_AES_128_GCM_SHA256 and TLS_CHACHA20_POLY1305_SHA256 whatever \
     this list says, and it may leave some of them out";

const CURVES: &str = "anvil's TLS listeners offer the groups X25519, P-256, P-384 and \
     X25519MLKEM768 whatever this list says, and it leaves some of them out";

const SIGALGS: &str = "anvil's TLS listeners use the signature schemes rustls allows for the \
     certificate's key whatever this list says, and it may leave some of them out";

const CLIENT_SIGALGS: &str = "anvil asks no client for a certificate, so client signature \
     algorithms are never used";

/// An uncalled Lua script (controller decision, stricter than spec 4.15): what its tasks
/// and init code do is unknown and not reproduced.
const LUA_NOT_RUN: &str = "anvil does not run this script; if it registers tasks or init code \
     that change maps, ACLs or servers, nothing replaces them";

const LUA_MAPPED: &str = "no rule calls Lua except the services --service answers with anvil \
     handlers; anvil does not run this script; if it registers tasks or init code that change \
     maps, ACLs or servers, nothing replaces them";

const LUA_PATH: &str = "it only says where Lua modules are found, and no rule calls Lua";

const CHROOT: &str = "anvil has no chroot; it limits its own file access with Landlock on \
     Linux kernels that support it (Landlock ABI 2, Linux 5.19 or later), unless \
     [global.sandbox] mode is \"off\"; on other systems, or with the sandbox off, nothing \
     replaces chroot";

const SESSION_CACHE: &str = "anvil keeps its own cache of 256 TLS sessions (rustls's default) \
     whatever size this sets";

const NO_SESSION_CACHE: &str = "HAProxy keeps no TLS session cache, so it resumes no session \
     by its ID; anvil caches the last 256 sessions and resumes them by ID and by the two TLS \
     1.3 tickets it sends after each handshake";

const SESSION_LIFETIME: &str = "anvil puts no time limit on resuming a TLS session: any of the \
     last 256 it cached can be resumed however old it is (TLS 1.3 clients are told 24 hours)";

const OCSP_UPDATE: &str = "anvil staples no OCSP responses, so there are none to update";

/// Lines that load Lua or say where it is found.
const LUA_LOADS: [&str; 3] = ["lua-load", "lua-load-per-thread", "lua-prepend-path"];

/// The keywords of a resolvers section.
const RESOLVERS: [&str; 7] = [
    "nameserver",
    "parse-resolv-conf",
    "accepted_payload_size",
    "hold",
    "resolve_retries",
    "timeout",
    "resolution_pool_size",
];

/// What becomes of a global line.
enum Verdict {
    Harmless(&'static str),
    Approximate(bool, &'static str),
    /// Reported, for this reason.
    Refuse(String),
    /// Reported as before.
    Keep,
}

/// Whether anything calls Lua.
enum Lua {
    /// No word of the config names Lua.
    Uncalled,
    /// Only `use-service` rules a `--service` maps.
    Mapped,
    Called,
    /// A line the converter cannot read may call it; why.
    Unknown(String),
}

impl Mapper<'_> {
    /// Note the global settings and sections anvil needs no equivalent of. Run once the
    /// listeners and every rule are translated.
    pub(crate) fn harmless_settings(&mut self) {
        let cfg = self.cfg;
        let unreadable = unreadable(cfg);
        let lua = match (&unreadable, self.lua_called()) {
            (_, Some(true)) => Lua::Called,
            (Some(why), _) => Lua::Unknown(format!(
                "{why} may call this Lua, so whether any rule does is unknown; anvil does \
                 not run it"
            )),
            (None, Some(false)) => Lua::Mapped,
            (None, None) => Lua::Uncalled,
        };
        let globals = cfg
            .sections
            .iter()
            .filter(|s| s.kind == SectionKind::Global && header_problem(cfg, s).is_none());
        for s in globals {
            for l in section::lines(cfg, s) {
                if l.bad.is_some() || self.report.is_accounted(l.d.line) {
                    continue;
                }
                match verdict(&l, self.tls, &lua) {
                    Verdict::Harmless(note) => self.report.note(l.d.line, note),
                    Verdict::Approximate(security, how) => {
                        self.report.approximate(&l, security, how);
                    }
                    Verdict::Refuse(why) => self.report.reject(&l, why),
                    Verdict::Keep => {}
                }
            }
        }
        for s in unused_resolvers(cfg) {
            // Said by `preflight`, before anything was known of its use.
            self.report.retract(s.line);
            if let Some(why) = &unreadable {
                let header = s.header();
                let line = Line {
                    d: &header,
                    section: s,
                    bad: None,
                    inherited: false,
                };
                self.report
                    .reject(&line, format!("{NO_EQUIVALENT}, and {why} may name it"));
                continue;
            }
            self.report.note(
                s.line,
                "no server or rule names this resolvers section, so it is left out",
            );
            // An unknown keyword HAProxy would refuse stays reported.
            for d in s
                .directives
                .iter()
                .filter(|d| RESOLVERS.contains(&d.name.as_str()))
            {
                if !self.report.is_accounted(d.line) {
                    self.report.translated.insert(d.line);
                }
            }
        }
    }

    /// `None` when no word of the config names Lua; else whether something does
    /// besides a translated `use-service` a `--service` maps.
    fn lua_called(&self) -> Option<bool> {
        let mut named = false;
        let mut called = false;
        for d in self.cfg.sections.iter().flat_map(|s| &s.directives) {
            if LUA_LOADS.contains(&d.name.as_str()) {
                continue;
            }
            let mapped = self.services_used.contains_key(&d.line);
            for (i, word) in std::iter::once(&d.name).chain(&d.args).enumerate() {
                if lua_word(word) {
                    named = true;
                    // `http-request use-service lua.<name>`: the service is word 2.
                    called |= !(mapped && i == 2);
                }
            }
        }
        named.then_some(called)
    }
}

fn verdict(l: &Line, tls: bool, lua: &Lua) -> Verdict {
    let name = l.name();
    match name {
        "chroot" => Verdict::Harmless(CHROOT),
        "pidfile" => {
            Verdict::Harmless("anvil writes no pid file; its service manager tracks the process")
        }
        "daemon" => Verdict::Harmless(
            "anvil runs in the foreground; its service manager runs it in the background",
        ),
        "nbthread" => Verdict::Harmless(
            "anvil runs one worker thread per CPU available to it (TOKIO_WORKER_THREADS sets \
             another number)",
        ),
        _ if name.starts_with("tune.ssl.") => tls_tuning(&name["tune.ssl.".len()..], l.args()),
        _ if name.starts_with("ssl-default-bind-") && !tls => Verdict::Harmless(BIND_UNUSED),
        "ssl-default-bind-options" => bind_options(l.args()),
        "ssl-default-bind-ciphers" => match l.args() {
            [list] if names_all(list, &TLS12_SUITES, true) => Verdict::Harmless(BIND_STRICT),
            [_] => Verdict::Approximate(false, CIPHERS),
            _ => Verdict::Keep,
        },
        "ssl-default-bind-ciphersuites" => match l.args() {
            [list] if names_all(list, &TLS13_SUITES, false) => Verdict::Harmless(BIND_STRICT),
            [_] => Verdict::Approximate(false, CIPHERSUITES),
            _ => Verdict::Keep,
        },
        "ssl-default-bind-curves" => match l.args() {
            [list] if names_all(list, &GROUPS, false) => Verdict::Harmless(BIND_STRICT),
            [_] => Verdict::Approximate(false, CURVES),
            _ => Verdict::Keep,
        },
        "ssl-default-bind-sigalgs" => match l.args() {
            [_] => Verdict::Approximate(false, SIGALGS),
            _ => Verdict::Keep,
        },
        "ssl-default-bind-client-sigalgs" => Verdict::Harmless(CLIENT_SIGALGS),
        _ if LUA_LOADS.contains(&name) => match (lua, name) {
            (Lua::Called, _) => Verdict::Keep,
            (Lua::Unknown(why), _) => Verdict::Refuse(why.clone()),
            (_, "lua-prepend-path") => Verdict::Harmless(LUA_PATH),
            (Lua::Uncalled, _) => Verdict::Approximate(true, LUA_NOT_RUN),
            (Lua::Mapped, _) => Verdict::Approximate(true, LUA_MAPPED),
        },
        _ => Verdict::Keep,
    }
}

/// `tune.ssl.<key>`: an allowlist. Turning off or limiting session reuse is a SECURITY
/// approximation, as anvil resumes from rustls's cache of 256 sessions with no time
/// limit; any key not named here stays reported.
fn tls_tuning(key: &str, args: &[String]) -> Verdict {
    match (key, args) {
        ("default-dh-param", [_]) => Verdict::Harmless(
            "anvil's TLS listeners offer no finite-field Diffie-Hellman suites, so no DH \
             parameters are used",
        ),
        ("maxrecord" | "hard-maxrecord", [_]) => Verdict::Harmless(
            "anvil's TLS (rustls) sizes its own records; the record size does not change what \
             is accepted",
        ),
        ("capture-buffer-size", [_]) => Verdict::Harmless(
            "anvil captures no client cipher lists, so there is no buffer to size",
        ),
        ("ssl-ctx-cache-size", [_]) => Verdict::Harmless(
            "anvil generates no TLS context per name, so there is no context cache to size",
        ),
        ("force-private-cache", []) => Verdict::Harmless(
            "anvil is one process, so its TLS session cache is never shared with another",
        ),
        ("keylog", [_]) => Verdict::Harmless(
            "anvil exposes no TLS session keys, so there is nothing to turn on or off",
        ),
        ("cachesize", [n]) => match n.parse::<u64>() {
            Ok(0) => Verdict::Approximate(true, NO_SESSION_CACHE),
            Ok(_) => Verdict::Harmless(SESSION_CACHE),
            Err(_) => Verdict::Keep,
        },
        // anvil has no time limit at all, so every lifetime is one it does not hold.
        ("lifetime", [_]) => Verdict::Approximate(true, SESSION_LIFETIME),
        (_, [_, ..]) if key.starts_with("ocsp-update.") => Verdict::Approximate(false, OCSP_UPDATE),
        _ => Verdict::Keep,
    }
}

/// The first line whose words the converter cannot know, which may then call Lua or name
/// a resolvers section, as `line N (what)`.
fn unreadable(cfg: &HaproxyConfig) -> Option<String> {
    let include = cfg
        .preprocessor
        .iter()
        .filter(|p| p.name == ".include")
        .map(|p| (p.line, ".include, whose file is not read"));
    let environment = cfg
        .sections
        .iter()
        .flat_map(|s| {
            std::iter::once((s.line, s.env_expansion))
                .chain(s.directives.iter().map(|d| (d.line, d.env_expansion)))
        })
        .filter(|(_, env)| *env)
        .map(|(line, _)| {
            (
                line,
                "environment variable reference, which is not expanded",
            )
        });
    let continued = cfg
        .continuation_lines
        .iter()
        .map(|line| (*line, "continued line, which HAProxy may read differently"));
    include
        .chain(environment)
        .chain(continued)
        .min_by_key(|(line, _)| *line)
        .map(|(line, what)| format!("line {line} ({what})"))
}

/// `ssl-default-bind-options`: harmless when every option is one anvil's listeners
/// already hold; an approximation that is security relevant when one asks for TLS 1.3
/// only.
fn bind_options(args: &[String]) -> Verdict {
    let mut tls13_only = false;
    let mut words = args.iter().map(String::as_str);
    while let Some(word) = words.next() {
        match word {
            // rustls's defaults: the client's order, no stateless tickets.
            "no-sslv3" | "no-tlsv10" | "no-tlsv11" | "prefer-client-ciphers" | "no-tls-tickets" => {
            }
            "force-tlsv13" | "no-tlsv12" => tls13_only = true,
            "ssl-min-ver" => match words.next() {
                Some("SSLv3" | "TLSv1.0" | "TLSv1.1" | "TLSv1.2") => {}
                Some("TLSv1.3") => tls13_only = true,
                _ => return Verdict::Keep,
            },
            "ssl-max-ver" => match words.next() {
                Some("TLSv1.3") => {}
                _ => return Verdict::Keep,
            },
            _ => return Verdict::Keep,
        }
    }
    if tls13_only {
        Verdict::Approximate(true, NO_TLS13_ONLY)
    } else {
        Verdict::Harmless(BIND_STRICT)
    }
}

/// Whether the OpenSSL list `list` enables each of `wanted` (any of its names), so what
/// anvil offers is a subset of what it allows. `operators`: the list may hold OpenSSL's
/// cipher string operators, and then holds none that removes or limits ciphers.
fn names_all(list: &str, wanted: &[&[&str]], operators: bool) -> bool {
    let items: Vec<&str> = list.split([':', ',', ' ']).collect();
    let removes = items
        .iter()
        .any(|i| i.starts_with(['!', '-', '+', '@']) || i.contains('+'));
    if operators && removes {
        return false;
    }
    wanted
        .iter()
        .all(|names| names.iter().any(|n| items.contains(n)))
}

/// Resolvers sections nothing else in the config names, and that would otherwise be
/// reported only for being a section anvil has no equivalent of.
fn unused_resolvers(cfg: &HaproxyConfig) -> Vec<&Section> {
    cfg.sections
        .iter()
        .filter(|s| {
            s.kind == SectionKind::Other("resolvers".to_string())
                && header_problem(cfg, s) == Some(NO_EQUIVALENT)
        })
        .filter(|s| {
            let Some(name) = &s.name else {
                return false;
            };
            let named = cfg
                .sections
                .iter()
                .filter(|o| o.line != s.line)
                .flat_map(|o| &o.directives)
                .flat_map(|d| std::iter::once(&d.name).chain(&d.args))
                .any(|w| {
                    w.split(|c: char| !(c.is_ascii_alphanumeric() || "._-:".contains(c)))
                        .any(|part| part == name)
                });
            !named
        })
        .collect()
}
