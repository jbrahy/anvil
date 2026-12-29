//! The `anvil` command line: validate a config, explain a routing decision, or run the server.

use anvil_config::LoadedConfig;
use anvil_policy::{
    AuthDeny, AuthPlan, HeaderOp, Host, NormalizedPath, Policy, RequestFacts, ResponseOp,
    duration_text,
};
use clap::{Parser, Subcommand};
use http::{HeaderMap, HeaderName, HeaderValue, Method};
use std::io::{Read, Write};
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

#[derive(Parser)]
#[command(name = "anvil", version, about = "Security-focused edge proxy")]
struct Cli {
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// Load and compile a config, reporting every error.
    Validate {
        config: PathBuf,
        /// Also print table memory, every certificate name (and why one cannot be
        /// issued), every site log file and what `run` would sandbox on this host.
        #[arg(short, long)]
        verbose: bool,
    },
    /// Serve every listener (HTTPS where configured) until Ctrl-C or SIGTERM, then drain.
    /// Listening sockets come from `--upgrade-from`, else from systemd socket activation
    /// (`LISTEN_FDS` for this pid), else they are bound.
    Run {
        config: PathBuf,
        /// Take the listening sockets over from the anvil serving this admin socket (a
        /// binary upgrade); it drains and exits once this one serves. Failing to is an
        /// error, never a fresh bind.
        #[arg(long)]
        upgrade_from: Option<PathBuf>,
    },
    /// Send one command to a running anvil's admin socket and print the response.
    /// Exits 0 when the response says ok, else 1.
    Admin {
        /// show-config, show-certs, show-maps, show-stick, show-server, show-capacity,
        /// show-upstreams, show-peers, reload, reload-map, renew-cert, set-server, drain or
        /// reopen-logs. (upgrade-handoff is spoken by
        /// `anvil run --upgrade-from`, not by this command.)
        cmd: String,
        /// The command's fields, as `--field value` pairs.
        #[arg(trailing_var_arg = true, allow_hyphen_values = true)]
        fields: Vec<String>,
        /// The admin socket [default: /run/anvil/admin.sock].
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Ask a running anvil to reload its config, certificates and listeners, as SIGHUP does,
    /// through its admin socket. Exits 0 when it reloaded cleanly, 3 when it reloaded but a
    /// certificate directory failed to load (on stderr), 1 when nothing was applied.
    Reload {
        /// The admin socket [default: /run/anvil/admin.sock].
        #[arg(long)]
        socket: Option<PathBuf>,
    },
    /// Bring certificates or a configuration over from another tool.
    Import {
        #[command(subcommand)]
        from: ImportFrom,
    },
    /// Show how a request would be routed.
    Explain {
        config: PathBuf,
        #[arg(long)]
        listener: String,
        #[arg(long)]
        host: String,
        /// Path with an optional `?query`.
        #[arg(long)]
        path: String,
        #[arg(long, default_value = "GET")]
        method: Method,
        /// Request header as "Name: value"; may be repeated.
        #[arg(long = "header", value_parser = parse_header)]
        headers: Vec<(HeaderName, HeaderValue)>,
        #[arg(long, default_value = "203.0.113.9")]
        peer_ip: IpAddr,
    },
}

#[derive(Subcommand)]
enum ImportFrom {
    /// Copy certbot's lineages (and its account, when it is ECDSA P-256) into an anvil store.
    Certbot {
        /// certbot's directory, usually /etc/letsencrypt. It is only read.
        letsencrypt_dir: PathBuf,
        /// The `[acme] store` directory to import into.
        #[arg(long)]
        store: PathBuf,
        /// Report what would be imported and write nothing.
        #[arg(long)]
        dry_run: bool,
    },
    /// Convert an haproxy.cfg, and the map and list files beside it, into an anvil
    /// config. Exits 0 when everything was translated exactly, 1 when something was not or
    /// only approximately (see unsupported.txt; the output is still written), 2 when there
    /// is no usable output.
    Haproxy {
        /// The haproxy.cfg. It and the files it names are only read.
        config: PathBuf,
        /// The directory to write anvil.toml, the map and list files and
        /// unsupported.txt into; not the config's own directory.
        #[arg(long)]
        out: PathBuf,
        /// Report what would be written and write nothing.
        #[arg(long)]
        dry_run: bool,
        /// Answer `http-request use-service lua.<lua-name>` with an anvil handler of this
        /// kind (click_redirect or static_files). Its settings are left empty for you to
        /// fill in; anvil refuses the config until then. Repeatable, at most 16.
        #[arg(long = "service", value_name = "LUA-NAME=HANDLER-KIND")]
        services: Vec<anvil_haproxy::Service>,
    },
}

/// `s` with every control character written as an escape (`\n`, `\u{1b}`) and nothing else
/// changed. A name in a config is a TOML key or string with no character rule, and a
/// request value comes from the command line: printed raw, a newline in one starts a line
/// of its own (an `auth:` line on a path nothing gates) and an ESC drives the terminal.
/// A path, a diagnostic and a warning carry the same text.
fn printable(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// `println!` of one line of `validate` or `explain` that can hold config text, a path or
/// a request value: its control characters are escaped, so it stays one line.
macro_rules! say {
    ($($arg:tt)*) => {
        println!("{}", printable(&format!($($arg)*)))
    };
}

/// `eprintln!` of one diagnostic, error or warning, escaped like `say!`. No diagnostic is
/// more than one line on purpose, so a line end inside one is always config text.
macro_rules! complain {
    ($($arg:tt)*) => {
        eprintln!("{}", printable(&format!($($arg)*)))
    };
}

/// Split on the first ':' and trim the value.
fn parse_header(s: &str) -> Result<(HeaderName, HeaderValue), String> {
    let (name, value) = s
        .split_once(':')
        .ok_or_else(|| format!("expected \"Name: value\", got {s:?}"))?;
    let name = HeaderName::from_bytes(name.trim().as_bytes()).map_err(|e| e.to_string())?;
    let value = HeaderValue::from_str(value.trim()).map_err(|e| e.to_string())?;
    Ok((name, value))
}

fn compile(config: &Path) -> Result<Policy, ExitCode> {
    load_and_compile(config).map(|(_, policy)| policy)
}

fn load_and_compile(config: &Path) -> Result<(LoadedConfig, Policy), ExitCode> {
    anvil_config::load(config)
        .and_then(|loaded| anvil::compile_policy(&loaded).map(|policy| (loaded, policy)))
        .map_err(|diagnostics| {
            for d in diagnostics {
                complain!("{d}");
            }
            ExitCode::from(1)
        })
}

/// `anvil run`. Until the async runtime is built the process has one thread, and every step
/// that needs a capability or wider access than the sandbox leaves comes first (D1): SIGHUP
/// blocked, systemd's sockets taken, the config loaded and compiled, the listeners bound,
/// the certificates, credential and trust root files read and the admin socket made
/// (`anvil::open`); then the capabilities are dropped and the sandbox applied
/// (`anvil::confine`); only then is the runtime built and everything else run
/// (`anvil::run_opened`, which takes the sockets over first in a binary upgrade).
fn run(config: &Path, upgrade_from: Option<PathBuf>) -> ExitCode {
    // First, on the only thread: every thread inherits the block, and `run_opened` lifts it
    // once its handler is installed, so a SIGHUP during startup is a reload once serving.
    if let Err(e) = anvil::block_hangups() {
        complain!("error: {e}");
        return ExitCode::from(1);
    }
    // Invariant: this comes before anything that may spawn a thread (taking systemd's
    // sockets edits the environment).
    let passed = match anvil::systemd_listeners() {
        Ok(passed) => passed,
        Err(e) => {
            complain!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let listeners = match (upgrade_from, passed) {
        // `--upgrade-from` wins; sockets systemd passed this pid are closed, not kept.
        (Some(path), passed) => {
            if passed.is_some() {
                eprintln!("anvil: --upgrade-from given: closing the sockets systemd passed");
            }
            drop(passed);
            anvil::Listeners::Upgrade(path)
        }
        (None, Some(passed)) => anvil::Listeners::Systemd(passed),
        (None, None) => anvil::Listeners::Bind,
    };
    let skipped_confd = anvil_config::confd::skipped_confd_warning(config);
    let (loaded, policy) = match load_and_compile(config) {
        Ok(compiled) => compiled,
        Err(code) => {
            if let Some(w) = &skipped_confd {
                complain!("warning: {w}");
            }
            return code;
        }
    };
    // Warnings go to stderr; stdout is the access log.
    tracing_subscriber::fmt()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_max_level(tracing_subscriber::filter::LevelFilter::INFO)
        .init();
    if let Some(w) = &skipped_confd {
        tracing::warn!("{}", printable(w));
    }
    for w in policy.trusted_proxy_warnings() {
        tracing::warn!("{}", printable(&w));
    }
    for w in anvil_config::paths::static_root_warnings(&loaded.config, &loaded.config_path) {
        tracing::warn!("{}", printable(&w));
    }
    // `[peers]` with nothing shared still opens its listener and dials every node.
    for w in anvil_policy::peers_warnings(&loaded.config) {
        tracing::warn!("{}", printable(&w));
    }
    // Read now: counting the CPUs reads cgroup and /proc files the sandbox may not allow.
    let workers = worker_threads();
    let result = anvil::open(&loaded, &policy, listeners)
        .and_then(|mut opened| {
            anvil::confine(&loaded, &mut opened)?;
            Ok(opened)
        })
        .and_then(|opened| {
            tokio::runtime::Builder::new_multi_thread()
                .worker_threads(workers)
                .enable_all()
                .build()
                // Not `block_on` alone: dropping the runtime would wait without limit for
                // a blocking task stuck on a hung disk or name lookup.
                .and_then(|rt| {
                    anvil::block_on_then_stop(rt, anvil::run_opened(&loaded, policy, opened))
                })
        });
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            complain!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// The runtime's worker threads, as tokio would choose them: `TOKIO_WORKER_THREADS` when
/// it is a positive number, else one per CPU available to the process.
fn worker_threads() -> usize {
    std::env::var("TOKIO_WORKER_THREADS")
        .ok()
        .and_then(|n| n.parse::<usize>().ok())
        .filter(|n| *n > 0)
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, usize::from))
}

fn admin(cmd: String, fields: &[String], socket: Option<PathBuf>) -> ExitCode {
    if cmd == "upgrade-handoff" {
        eprintln!(
            "error: upgrade-handoff is the binary upgrade protocol; run `anvil run <config> \
             --upgrade-from <admin socket>` instead"
        );
        return ExitCode::from(2);
    }
    let parsed = anvil::parse_admin_args(cmd, fields).and_then(|(request, named)| {
        if socket.is_some() && named.is_some() {
            return Err("--socket is given twice".to_string());
        }
        let socket = socket.or(named);
        Ok((
            request,
            socket.unwrap_or_else(|| anvil::DEFAULT_ADMIN_SOCKET.into()),
        ))
    });
    let (request, socket) = match parsed {
        Ok(p) => p,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(2);
        }
    };
    let response = anvil::admin_send(&socket, &request).and_then(|response| {
        let text = serde_json::to_string_pretty(&response)?;
        writeln!(std::io::stdout(), "{text}")?;
        Ok(response["ok"] == true)
    });
    match response {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::from(1),
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::from(1)
        }
    }
}

/// `anvil reload`: `reloaded`, each warning and listener change on stdout, and each error
/// of a reload that applied (a certificate directory that failed to load, its certificate
/// kept or dropped) on stderr; exit 0 when there was no such error, 3 when there was. Or
/// `reload failed` and each reason on stderr, exit 1: nothing was applied.
fn reload(socket: Option<PathBuf>) -> ExitCode {
    let socket = socket.unwrap_or_else(|| anvil::DEFAULT_ADMIN_SOCKET.into());
    let request = anvil::AdminRequest {
        cmd: "reload".to_string(),
        fields: Default::default(),
    };
    let response = match anvil::admin_send(&socket, &request) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("error: {e}");
            return ExitCode::from(1);
        }
    };
    let lines = |key: &str| -> Vec<String> {
        response[key]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|d| d.as_str().map(str::to_owned))
            .collect()
    };
    if response["ok"] != true {
        let error = response["error"].as_str().unwrap_or("reload failed");
        eprintln!("{error}");
        for d in lines("diagnostics") {
            eprintln!("  {d}");
        }
        return ExitCode::from(1);
    }
    let outcome: anvil::ReloadOutcome = match serde_json::from_value(response) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("error: unexpected response: {e}");
            return ExitCode::from(1);
        }
    };
    println!("reloaded");
    let mut errors = false;
    for d in &outcome.diagnostics {
        if d.starts_with("error: ") {
            eprintln!("{d}");
            errors = true;
        } else {
            println!("{d}");
        }
    }
    for c in &outcome.listener_changes {
        match c {
            anvil::ListenerChange::Added { listener, bind, .. } => {
                println!("listener {listener:?} on {bind}");
            }
            anvil::ListenerChange::Removed { listener, bind } => {
                println!("listener {listener:?} on {bind} closed");
            }
        }
    }
    // Applied, but a certificate is stale or missing: not a clean reload.
    if errors {
        ExitCode::from(3)
    } else {
        ExitCode::SUCCESS
    }
}

/// `anvil import haproxy`.
fn import_haproxy(
    config: &Path,
    out: &Path,
    dry_run: bool,
    services: Vec<anvil_haproxy::Service>,
) -> ExitCode {
    let options = match anvil_haproxy::Options::new(services) {
        Ok(options) => options,
        Err(message) => {
            eprintln!("error: {message}");
            return ExitCode::from(2);
        }
    };
    match convert_haproxy(config, out, dry_run, &options) {
        Ok(complete) => ExitCode::from(u8::from(!complete)),
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::from(2)
        }
    }
}

/// The text of the haproxy.cfg, from a regular file.
fn read_haproxy(config: &Path) -> std::io::Result<String> {
    // Checked before opening, so a FIFO is never opened.
    if !std::fs::metadata(config)?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "not a regular file",
        ));
    }
    let mut text = String::new();
    // One byte past the limit lets the parser refuse a larger file.
    let limit = anvil_haproxy::MAX_INPUT_BYTES as u64 + 1;
    std::fs::File::open(config)?
        .take(limit)
        .read_to_string(&mut text)?;
    Ok(text)
}

/// Whether everything was translated exactly; `Err` when there is no usable output.
fn convert_haproxy(
    config: &Path,
    out: &Path,
    dry_run: bool,
    options: &anvil_haproxy::Options,
) -> Result<bool, String> {
    let shown = config.display();
    let text = read_haproxy(config).map_err(|e| format!("{shown} cannot be read: {e}"))?;
    let parsed = anvil_haproxy::parse(&text).map_err(|e| format!("{shown}: {e}"))?;
    let base = match config.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    let result = anvil_haproxy::map_with(&parsed, base, options).map_err(|e| e.to_string())?;
    // A closed stdout must not turn the exit code into a panic.
    let mut stdout = std::io::stdout();
    for line in result.note_lines() {
        let _ = writeln!(stdout, "note: {line}");
    }
    // The first line marks the file as the converter's; it says nothing here.
    for line in result.report_text().lines().skip(1) {
        let _ = writeln!(stdout, "{line}");
    }
    let report_only = |why: &str| match anvil_haproxy::write_report(&result, out, dry_run) {
        Ok(summary) => {
            let mut message = why.to_string();
            if !dry_run {
                message.push_str("; only unsupported.txt was written");
            }
            if summary.removed.is_some() {
                message.push_str(if dry_run {
                    "; the anvil.toml of an earlier run would be removed"
                } else {
                    "; the anvil.toml of an earlier run was removed"
                });
            } else if out.join("anvil.toml").symlink_metadata().is_ok() {
                message.push_str(
                    "; the anvil.toml there was not written by this converter and is left \
                     alone",
                );
            }
            message
        }
        Err(e) => format!("{why}; unsupported.txt cannot be written: {e}"),
    };
    if result.config.listeners.is_empty() {
        return Err(report_only(
            "no listener could be translated, so no anvil.toml is written",
        ));
    }
    // What `anvil validate` would say of the files about to be written. The handler
    // stubs `--service` writes are refused until filled in, so their names are taken as
    // known and only the rest is checked.
    let loaded = result.loaded(&out.join("anvil.toml"));
    let handlers = &loaded.config.handlers;
    let compiled = if handlers.click_redirect.is_some() || !handlers.static_files.is_empty() {
        let mut names: std::collections::BTreeSet<String> =
            handlers.static_files.keys().cloned().collect();
        if handlers.click_redirect.is_some() {
            names.insert("click_redirect".to_string());
        }
        anvil_policy::Policy::compile_with_handlers(&loaded, &names).map(|_| ())
    } else {
        anvil::compile_policy(&loaded).map(|_| ())
    };
    if let Err(diagnostics) = compiled {
        for d in diagnostics {
            // A diagnostic can quote a value, which can be a credential.
            eprintln!("{}", unquoted(&d.message).escape_debug());
        }
        return Err(report_only(
            "the generated config does not compile, so no anvil.toml is written",
        ));
    }
    let summary = anvil_haproxy::write_output(&result, out, dry_run)
        .map_err(|e| format!("{} cannot be written: {e}", out.display()))?;
    let verb = if dry_run { "would write" } else { "wrote" };
    for path in &summary.written {
        let _ = writeln!(stdout, "{verb} {}", path.display());
    }
    let prefix = if dry_run {
        "dry run, nothing written: "
    } else {
        ""
    };
    let _ = writeln!(
        stdout,
        "{prefix}{} not translated exactly: {} APPROXIMATE, {} SECURITY (an entry can be \
         both)",
        result.unsupported.len(),
        result.approximate_count(),
        result.security_count()
    );
    Ok(result.unsupported.is_empty())
}

/// `message` with each quoted value (Rust's `{:?}`, so `\"` and `\\` are escapes in it)
/// shown as `"..."`, for a message that may quote a credential.
fn unquoted(message: &str) -> String {
    let mut out = String::with_capacity(message.len());
    let mut chars = message.chars();
    while let Some(c) = chars.next() {
        out.push(c);
        if c != '"' {
            continue;
        }
        out.push_str("...\"");
        // Skip to the closing quote; an unclosed one hides the rest.
        while let Some(c) = chars.next() {
            match c {
                '\\' => {
                    chars.next();
                }
                '"' => break,
                _ => {}
            }
        }
    }
    out
}

/// The `certificates:` line, and with `-v` every name and its challenges or reason.
fn print_cert_summary(policy: &Policy, verbose: bool) {
    let plan = anvil_policy::cert_names(policy);
    let names: usize = plan.certs.iter().map(|c| c.names.len()).sum();
    say!(
        "certificates: {names} names in {} certificates, {} cannot be issued",
        plan.certs.len(),
        plan.unissuable.len()
    );
    if !verbose {
        return;
    }
    for c in &plan.certs {
        let how: Vec<&str> = c.challenges.iter().map(|ch| ch.name()).collect();
        for n in &c.names {
            say!("  {n}: {}", how.join(", "));
        }
    }
    for (n, why) in &plan.unissuable {
        say!("  {n}: cannot be issued: {why}");
    }
}

/// Warnings to stderr: planned names Let's Encrypt refuses (their suffix is not in the
/// Public Suffix List) and, with `-v`, managed certificates holding names anvil cannot renew
/// in 2a. Reads the store; never creates or changes it.
fn cert_warnings(acme: &anvil_config::schema::Acme, policy: &Policy, verbose: bool) {
    let plan = anvil_policy::cert_names(policy);
    if anvil_acme::is_lets_encrypt(&acme.ca) {
        for n in plan.certs.iter().flat_map(|c| &c.names) {
            if !anvil_acme::limits::public_suffix_known(n) {
                complain!(
                    "warning: {n}: its suffix is not in the Public Suffix List; Let's Encrypt \
                     will refuse it"
                );
            }
        }
    }
    if !verbose {
        return;
    }
    let unissuable: Vec<(String, String)> = plan
        .unissuable
        .iter()
        .map(|(n, why)| (n.clone(), why.to_string()))
        .collect();
    let planned: std::collections::HashSet<&str> = plan
        .certs
        .iter()
        .flat_map(|c| c.names.iter().map(String::as_str))
        .collect();
    for (dir, meta) in anvil_acme::store::read_metas(&acme.store) {
        let stuck: Vec<String> = meta
            .names
            .iter()
            .filter(|n| !planned.contains(n.as_str()))
            .filter(|n| {
                anvil_acme::covering_wildcard(n).is_none_or(|w| !planned.contains(w.as_str()))
            })
            .filter_map(|n| {
                anvil_acme::unissuable_reason(n, &unissuable).map(|why| format!("{n} ({why})"))
            })
            .collect();
        if !stuck.is_empty() {
            complain!(
                "warning: certificate {dir}: anvil cannot renew {}; it is served until it \
                 expires",
                stuck.join(", ")
            );
        }
    }
}

/// A `max_connections` this shell's hard open-file limit cannot reach. `anvil run` makes
/// the same check against its own limit at startup; a service's limit may differ.
fn ceiling_warning(max_connections: Option<usize>) -> Option<String> {
    let n = max_connections?;
    let limit = anvil_capacity::hard_fd_limit().ok()?;
    let room = anvil_capacity::room_for(limit);
    (n > room).then(|| {
        format!(
            "max_connections {n} cannot be reached: the open-file limit {limit} of this shell \
             leaves room for about {room} connections"
        )
    })
}

/// `validate -v`: one line per `forward_auth` action, then one per upstream they name with
/// the settings it runs with. The header lists are counted, not named: the line states how
/// much is copied, and the names are in the config.
fn print_forward_auths(policy: &Policy) {
    for (rule, fa) in policy.forward_auths() {
        let on_deny = match &fa.on_deny {
            AuthDeny::Respond => "respond".to_owned(),
            // Fixed text from the config, visible ASCII by the load-time rules.
            AuthDeny::Redirect(target) => {
                format!("redirect to {}", String::from_utf8_lossy(target.as_bytes()))
            }
        };
        say!(
            "forward_auth {rule}: GET {} on upstream {:?}, timeout {}, copies {} request and {} \
             response headers, on deny: {on_deny}",
            fa.uri,
            fa.upstream,
            duration_text(fa.timeout),
            fa.copy_request.len(),
            fa.copy_response.len(),
        );
    }
    let named: std::collections::BTreeSet<_> = policy
        .forward_auths()
        .into_iter()
        .map(|(_, fa)| fa.upstream.clone())
        .collect();
    for name in named {
        let Some(u) = policy.upstreams().get(&name) else {
            continue;
        };
        // Both are always set on an upstream a gate names.
        let (Some(connect), Some(adaptive)) = (u.connect_timeout, u.adaptive_limit) else {
            continue;
        };
        say!(
            "forward_auth upstream {name:?}: connect_timeout {}, adaptive_limit {adaptive}",
            duration_text(connect.0)
        );
    }
}

/// `anvil validate`: the summary on stdout and warnings on stderr, exit 0; or each
/// diagnostic on stderr, exit 1.
fn validate(config: &Path, verbose: bool) -> ExitCode {
    match load_and_compile(config) {
        Ok((loaded, policy)) => {
            let s = policy.summary();
            println!(
                "ok: {} listeners, {} sites, {} upstreams, {} maps ({} entries), {} lists ({} entries)",
                s.listeners, s.sites, s.upstreams, s.maps, s.map_entries, s.lists, s.list_entries
            );
            if let Some(p) = loaded.config.peers.as_ref().filter(|p| !p.nodes.is_empty()) {
                // One node's config cannot show whether the others list it.
                let others = p.nodes.len();
                let s = if others == 1 { "" } else { "s" };
                say!(
                    "peers: {} and {others} other node{s}; the node list must be a full mesh \
                     (every node lists every other node), which validate cannot check from \
                     one node's config",
                    p.name
                );
            }
            if verbose {
                // This node and the others: in the steady state, one origin each.
                let nodes = loaded
                    .config
                    .peers
                    .as_ref()
                    .map_or(1, |p| p.nodes.len() + 1);
                for (name, spec) in policy.stick_tables() {
                    let about = format!(
                        "table {name}: up to {} entries, about {} bytes",
                        spec.table.size,
                        spec.estimated_bytes(nodes)
                    );
                    if spec.shared {
                        // A restart or an upgrade adds an origin for a while; an entry
                        // never holds more than `MAX_ORIGINS`.
                        let most = anvil_stick::MAX_ORIGINS;
                        let s = if nodes == 1 { "" } else { "s" };
                        say!(
                            "{about} (shared by {nodes} node{s}; at most {} bytes with {most} \
                             origins an entry)",
                            spec.estimated_bytes(most)
                        );
                    } else {
                        say!("{about}");
                    }
                }
                print_forward_auths(&policy);
            }
            if policy.has_acme() {
                print_cert_summary(&policy, verbose);
            }
            if let Some(acme) = &loaded.config.acme {
                cert_warnings(acme, &policy, verbose);
            }
            for w in anvil_policy::path_var_warnings(&loaded.config) {
                complain!("warning: {w}");
            }
            for w in anvil_policy::peers_warnings(&loaded.config) {
                complain!("warning: {w}");
            }
            for w in policy.trusted_proxy_warnings() {
                complain!("warning: {w}");
            }
            for w in anvil_config::paths::static_root_warnings(&loaded.config, &loaded.config_path)
            {
                complain!("warning: {w}");
            }
            for w in anvil_handlers::static_files::root_warnings(&loaded.config) {
                complain!("warning: {w}");
            }
            if let Some(w) = ceiling_warning(loaded.config.global.limits.max_connections) {
                complain!("warning: {w}");
            }
            let logs = anvil::site_log_preflight(&loaded.config);
            for w in &logs {
                complain!("warning: {w}");
            }
            if !logs.is_empty() {
                eprintln!(
                    "warning: anvil run checks this as the user it runs as; validate as that user"
                );
            }
            if verbose {
                for line in anvil::site_log_summary(&loaded.config) {
                    say!("{line}");
                }
                for line in anvil::sandbox_preview(&loaded) {
                    say!("{line}");
                }
            }
            ExitCode::SUCCESS
        }
        Err(code) => code,
    }
}

fn main() -> ExitCode {
    match Cli::parse().command {
        Command::Run {
            config,
            upgrade_from,
        } => run(&config, upgrade_from),
        Command::Admin {
            cmd,
            fields,
            socket,
        } => admin(cmd, &fields, socket),
        Command::Reload { socket } => reload(socket),
        Command::Import {
            from:
                ImportFrom::Certbot {
                    letsencrypt_dir,
                    store,
                    dry_run,
                },
        } => match anvil_acme::import::import_certbot(&letsencrypt_dir, &store, dry_run) {
            Ok(report) => {
                for line in report.lines {
                    println!("{line}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("error: {e}");
                ExitCode::from(1)
            }
        },
        Command::Import {
            from:
                ImportFrom::Haproxy {
                    config,
                    out,
                    dry_run,
                    services,
                },
        } => import_haproxy(&config, &out, dry_run, services),
        Command::Validate { config, verbose } => {
            // Said whether or not the config loads: a skipped conf.d is often why it does not.
            if let Some(w) = anvil_config::confd::skipped_confd_warning(&config) {
                complain!("warning: {w}");
            }
            validate(&config, verbose)
        }
        Command::Explain {
            config,
            listener,
            host,
            path,
            method,
            headers,
            peer_ip,
        } => {
            let policy = match compile(&config) {
                Ok(p) => p,
                Err(code) => return code,
            };
            if !policy.has_listener(&listener) {
                say!("error: unknown listener {listener:?}");
                return ExitCode::from(2);
            }
            let (path, query) = match path.split_once('?') {
                Some((p, q)) => (p, Some(q)),
                None => (path.as_str(), None),
            };
            let host = match Host::parse(&host) {
                Ok(h) => h,
                Err(e) => {
                    say!("error: {e:?}");
                    return ExitCode::from(2);
                }
            };
            let path = match NormalizedPath::parse(path) {
                Ok(p) => p,
                Err(e) => {
                    say!("error: {e:?}");
                    return ExitCode::from(2);
                }
            };
            let mut map = HeaderMap::new();
            for (name, value) in headers {
                map.append(name, value);
            }
            let facts = RequestFacts {
                method: &method,
                host: &host,
                path: &path,
                query,
                headers: &map,
                peer_ip,
            };
            let (decision, trace, rate_rules) =
                policy.explain_with_rate_rules(&listener, &facts, &anvil_policy::NoCounters);
            // Every line of the answer is one line, whatever a config name or a request
            // value holds: `say!` escapes it.
            for line in trace {
                say!("{line}");
            }
            // No traffic is counted here: a `rate` matcher sees only this request itself.
            // Where a gate exists, a rule that would send a busy client around it must
            // not pass unseen.
            if !policy.forward_auths().is_empty() {
                for rule in rate_rules {
                    say!(
                        "note: {rule} has a rate matcher; explain evaluates it with no traffic \
                         counted, so a busy client may be handled differently"
                    );
                }
            }
            for op in &decision.request_ops {
                match op {
                    HeaderOp::Set(name, value) => {
                        say!("request: set {name}: {}", value.as_str())
                    }
                    HeaderOp::Del(name) => say!("request: del {name}"),
                }
            }
            for op in &decision.response_ops {
                match op {
                    ResponseOp::Set {
                        name,
                        value,
                        always,
                    } => {
                        let always = if *always { " (always)" } else { "" };
                        say!("response: set {name}: {}{always}", value.as_str());
                    }
                    ResponseOp::Del(name) => say!("response: del {name}"),
                    ResponseOp::Replace {
                        name,
                        regex,
                        replace,
                    } => say!("response: replace {name} {regex} -> {replace}"),
                }
            }
            // Printed only when the gate applies: no `auth:` line means nothing asks an auth
            // service before this exact request is answered, with every `rate` matcher
            // evaluated with no traffic counted (the notes above name the rules that have
            // one; a busy client may be handled differently there).
            match &decision.auth {
                Some(AuthPlan::Gate(fa)) => say!(
                    "auth: forward_auth upstream={} uri={} timeout={} on_deny={}",
                    fa.upstream,
                    fa.uri,
                    duration_text(fa.timeout),
                    match fa.on_deny {
                        AuthDeny::Respond => "respond",
                        AuthDeny::Redirect(_) => "redirect",
                    }
                ),
                Some(AuthPlan::Conflict) => say!(
                    "auth: conflict (two different forward_auth actions matched): refused with 503"
                ),
                None => {}
            }
            if let Some(pay) = &decision.payment {
                say!("payment: x402 {} USD", pay.price);
            }
            if decision.real_ip_unusable {
                say!("note: the real-IP header holds an entry that is not an address");
            }
            say!("client_ip: {}", decision.client_ip);
            if let Some(cert) = policy.certificate_for(&listener, &host) {
                say!("certificate: {cert}");
            }
            ExitCode::SUCCESS
        }
    }
}
