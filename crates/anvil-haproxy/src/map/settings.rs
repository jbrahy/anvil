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

const LUA_UNCALLED: &str = "no rule calls Lua (no lua.<name> action, fetch, converter, filter \
     or service), so the script is left out; anvil does not run the task or init code it may \
     register either (core.register_task, core.register_init): check the script has none \
     that changes maps, ACLs or servers";

const LUA_MAPPED: &str = "Lua is called only by the services --service maps to anvil \
     handlers, so the script is left out; anvil does not run the task or init code it may \
     register either (core.register_task, core.register_init): check the script has none \
     that changes maps, ACLs or servers";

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
    /// Reported as before.
    Keep,
}

impl Mapper<'_> {
    /// Note the global settings and sections anvil needs no equivalent of. Run once the
    /// listeners and every rule are translated.
    pub(crate) fn harmless_settings(&mut self) {
        let cfg = self.cfg;
        let lua = self.lua_called();
        let globals = cfg
            .sections
            .iter()
            .filter(|s| s.kind == SectionKind::Global && header_problem(cfg, s).is_none());
        for s in globals {
            for l in section::lines(cfg, s) {
                if l.bad.is_some() || self.report.is_accounted(l.d.line) {
                    continue;
                }
                match verdict(&l, self.tls, lua) {
                    Verdict::Harmless(note) => self.report.note(l.d.line, note),
                    Verdict::Approximate(security, how) => {
                        self.report.approximate(&l, security, how);
                    }
                    Verdict::Keep => {}
                }
            }
        }
        for s in unused_resolvers(cfg) {
            // Said by `preflight`, before anything was known of its use.
            self.report.retract(s.line);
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

fn verdict(l: &Line, tls: bool, lua: Option<bool>) -> Verdict {
    let name = l.name();
    match name {
        "chroot" => Verdict::Harmless(
            "anvil has no chroot; it confines its own file and port access at startup (its \
             sandbox)",
        ),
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
        _ if name.starts_with("tune.ssl.") => Verdict::Harmless(
            "TLS tuning HAProxy's library takes; anvil's (rustls) keeps its own buffers, \
             caches and record sizes",
        ),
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
        _ if LUA_LOADS.contains(&name) => match lua {
            None => Verdict::Harmless(LUA_UNCALLED),
            Some(false) => Verdict::Harmless(LUA_MAPPED),
            Some(true) => Verdict::Keep,
        },
        _ => Verdict::Keep,
    }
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
