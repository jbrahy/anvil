//! The sandbox as `anvil run` applies it: the envelope derived from the config, the
//! capability drop and confinement (`confine`), and the guard that refuses a reload needing
//! more than the envelope fixed at startup.

use crate::server::Opened;
use anvil_config::LoadedConfig;
use anvil_config::schema::{Config, SandboxMode as ConfigMode};
use anvil_sandbox::{SandboxEnvelope, SandboxMode, SandboxReport, SandboxSupport};
use std::io;
use std::path::{Path, PathBuf};

/// System files anvil (through the C library and its own crates) reads after startup, when
/// present: name resolution (`getaddrinfo` threads, the ACME resolver), user and group
/// lookups (`admin_group`, checked on every reload), the dynamic loader's cache (NSS
/// modules are loaded on first lookup), randomness and the trust roots (`load_native_certs`
/// on every reload with TLS upstreams or x402).
const SYSTEM_READ: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/passwd",
    "/etc/group",
    "/etc/ld.so.cache",
    "/dev/urandom",
    "/dev/random",
];

/// System directories read after startup, when present: the trust root stores
/// `rustls-native-certs` probes (and where their links lead), the NSS modules the C library
/// loads on its first lookup, systemd-resolved's files (`/etc/resolv.conf` often links there,
/// and the file is replaced, not rewritten), and this process's own `/proc` entry (a
/// no-follow chmod of the admin socket goes through `/proc/self/fd` on older kernels).
const SYSTEM_READ_DIRS: &[&str] = &[
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/etc/security/certificates",
    "/usr/share/ca-certificates",
    "/usr/local/share/ca-certificates",
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/run/systemd/resolve",
    "/proc/self",
];

/// System paths written after startup, when present.
const SYSTEM_READ_WRITE: &[&str] = &["/dev/null"];

/// How anvil uses a path the config names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A file read again after startup (on a reload, or as a credential is rotated). Its
    /// directory is granted: such files are often replaced (written elsewhere, then renamed
    /// over), and a rule on the file itself would hold only the replaced one.
    File,
    /// A directory read.
    Dir,
    /// A directory read and written.
    DirReadWrite,
}

/// One path the config makes anvil use after startup, named for a diagnostic.
#[derive(Debug, Clone)]
struct Need {
    what: String,
    path: PathBuf,
    how: Use,
}

/// Every path a config makes anvil use after startup, and every port it binds. Paths
/// relative to the config file's directory are joined to it, as `load` and `compile` do;
/// the others are as written (relative to the working directory).
fn needs(config: &Config, config_path: &Path) -> (Vec<Need>, Vec<(String, String, u16)>) {
    let base = config_path.parent().unwrap_or_else(|| Path::new(""));
    let mut out = Vec::new();
    let mut need = |what: String, path: PathBuf, how: Use| out.push(Need { what, path, how });
    need(
        "the config file".to_string(),
        config_path.to_path_buf(),
        Use::File,
    );
    for (name, m) in &config.maps {
        need(format!("map {name:?} file"), base.join(&m.file), Use::File);
    }
    for (name, l) in &config.lists {
        need(format!("list {name:?} file"), base.join(&l.file), Use::File);
    }
    if let Some(x) = &config.x402 {
        for (what, path) in [
            ("bot_list", &x.bot_list),
            ("bot_list_extra", &x.bot_list_extra),
            ("credentials_file", &x.credentials_file),
        ] {
            if let Some(p) = path {
                need(format!("[x402] {what}"), base.join(p), Use::File);
            }
        }
    }
    if let Some(a) = &config.asn {
        need(
            "[asn] database".to_string(),
            base.join(&a.database),
            Use::File,
        );
    }
    if let Some(a) = &config.acme {
        need(
            "[acme] store".to_string(),
            a.store.clone(),
            Use::DirReadWrite,
        );
        if let Some(p) = &a.ca_roots_file {
            need("[acme] ca_roots_file".to_string(), p.clone(), Use::File);
        }
        for (label, d) in &a.dns {
            if let Some(p) = &d.credentials_file {
                need(
                    format!("[acme.dns.{label}] credentials_file"),
                    p.clone(),
                    Use::File,
                );
            }
        }
    }
    // Loaded only when a listener serves TLS; with `[acme]` it is under the store.
    if config.acme.is_none()
        && config.listeners.iter().any(|l| l.tls.is_some())
        && let Some((dir, _)) = config.cert_store()
    {
        need("[tls] cert_dir".to_string(), dir, Use::Dir);
    }
    for (name, u) in &config.upstreams {
        if let Some(p) = u.tls.as_ref().and_then(|t| t.ca_file.as_ref()) {
            need(
                format!("upstream {name:?} tls.ca_file"),
                p.clone(),
                Use::File,
            );
        }
    }
    if let Some(parent) = config.global.admin_socket.as_ref().and_then(|p| p.parent()) {
        need(
            "[global] admin_socket directory".to_string(),
            parent.to_path_buf(),
            Use::DirReadWrite,
        );
    }
    let ports = config
        .listeners
        .iter()
        .flat_map(|l| {
            l.bind.iter().filter_map(|b| {
                let port = b.parse::<std::net::SocketAddr>().ok()?.port();
                Some((l.name.clone(), b.clone(), port))
            })
        })
        .collect();
    (out, ports)
}

/// `path` made absolute (against the working directory) and resolved.
fn resolve(path: &Path) -> io::Result<PathBuf> {
    std::fs::canonicalize(std::path::absolute(path)?)
}

/// The envelope `anvil run` confines itself to, from the live config: every path it reads
/// or writes after startup (the config file and the map, list and ASN files, credential and
/// CA files, the ACME store or `[tls] cert_dir`, the admin socket's directory, and the
/// system files the C library and the TLS trust roots need), `[global.sandbox]`
/// `extra_read` and `extra_read_write`, and every port a listener binds (0 included when a
/// listener binds port 0). Paths are absolute and resolved; a missing system path is left
/// out, a missing configured one is an error.
pub fn build_envelope(loaded: &LoadedConfig) -> io::Result<SandboxEnvelope> {
    let config = &loaded.config;
    let (needs, ports) = needs(config, &loaded.config_path);
    let mut read = Vec::new();
    let mut write = Vec::new();
    let missing = |what: &str, path: &Path, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!(
                "sandbox: {what} {}: cannot be put in the sandbox: {e}",
                path.display()
            ),
        )
    };
    for n in &needs {
        match n.how {
            Use::File => {
                let given =
                    std::path::absolute(&n.path).map_err(|e| missing(&n.what, &n.path, e))?;
                let parent = given.parent().unwrap_or(&given);
                read.push(resolve(parent).map_err(|e| missing(&n.what, &n.path, e))?);
                // A link: where it leads is read too.
                let target = resolve(&given).map_err(|e| missing(&n.what, &n.path, e))?;
                if let Some(dir) = target.parent() {
                    read.push(dir.to_path_buf());
                }
            }
            Use::Dir => read.push(resolve(&n.path).map_err(|e| missing(&n.what, &n.path, e))?),
            Use::DirReadWrite => {
                write.push(resolve(&n.path).map_err(|e| missing(&n.what, &n.path, e))?);
            }
        }
    }
    let sandbox = &config.global.sandbox;
    for p in &sandbox.extra_read {
        read.push(resolve(p).map_err(|e| missing("[global.sandbox] extra_read", p, e))?);
    }
    for p in &sandbox.extra_read_write {
        write.push(resolve(p).map_err(|e| missing("[global.sandbox] extra_read_write", p, e))?);
    }
    for p in SYSTEM_READ {
        if let Ok(r) = resolve(Path::new(p)) {
            read.push(r);
        }
    }
    for p in SYSTEM_READ_DIRS {
        if let Ok(r) = resolve(Path::new(p)) {
            read.push(r);
        }
    }
    for p in SYSTEM_READ_WRITE {
        if let Ok(r) = resolve(Path::new(p)) {
            write.push(r);
        }
    }
    // The trust roots the environment points `rustls-native-certs` at.
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        let Some(value) = std::env::var_os(var) else {
            continue;
        };
        for p in std::env::split_paths(&value).filter(|p| p.is_absolute()) {
            if let Ok(r) = resolve(&p) {
                read.push(r);
            }
        }
    }
    let ports = ports.into_iter().map(|(_, _, port)| port).collect();
    Ok(SandboxEnvelope::new(read, write, ports))
}

fn mode(m: ConfigMode) -> SandboxMode {
    match m {
        ConfigMode::Enforce => SandboxMode::Enforce,
        ConfigMode::BestEffort => SandboxMode::BestEffort,
        ConfigMode::Off => SandboxMode::Off,
    }
}

/// For `anvil run`, between `open` and building the async runtime, while the process has one
/// thread: builds the envelope, drops every capability (in every mode, `off` included),
/// confines the process with what the platform supports (`[global.sandbox] mode`) and logs
/// what was applied (info) and skipped (warn), then records in `opened` what reloads may
/// still use. Any error stops the start. Never call it from a test process: it confines the
/// caller for good.
pub fn confine(loaded: &LoadedConfig, opened: &mut Opened) -> io::Result<()> {
    let settings = &loaded.config.global.sandbox;
    let envelope = build_envelope(loaded)?;
    if nix::unistd::geteuid().is_root() {
        tracing::warn!(
            "sandbox: anvil runs as root (uid 0): with its capabilities dropped it still owns \
             root's files, and [global] user is not applied"
        );
    }
    anvil_sandbox::drop_capabilities().map_err(io::Error::other)?;
    if cfg!(target_os = "linux") {
        opened.confined = true;
        tracing::info!("sandbox: capabilities dropped");
    }
    let report = anvil_sandbox::apply(&envelope, mode(settings.mode)).map_err(io::Error::other)?;
    log_report(settings.mode, &report, &envelope);
    opened.guard = Guard::new(&envelope, settings.mode, anvil_sandbox::detect());
    if let Some(g) = &opened.guard {
        tracing::info!(
            "sandbox: a reload that needs {} outside the envelope fixed at startup is refused",
            if g.ports.is_some() {
                "a path or a port"
            } else {
                "a path"
            }
        );
    }
    Ok(())
}

fn log_report(mode: ConfigMode, report: &SandboxReport, envelope: &SandboxEnvelope) {
    if mode == ConfigMode::Off {
        tracing::warn!("sandbox: mode = \"off\": no Landlock or seccomp confinement is applied");
        return;
    }
    for c in &report.applied {
        tracing::info!(
            "sandbox: {c} applied ({} read-only paths, {} read-write paths, {} ports)",
            envelope.read_only.len(),
            envelope.read_write.len(),
            envelope.bind_ports.len()
        );
    }
    for (c, why) in &report.skipped {
        tracing::warn!("sandbox: {c} skipped: {why}");
    }
}

/// What a reload, `reload-map` or a certificate write may still read and bind, fixed at
/// startup. Paths are guarded only when the sandbox can confine them: `[global.sandbox]`
/// mode other than `off` on a kernel with Landlock ABI 2 or later; ports likewise with ABI
/// 4 or later (TCP bind rules). Elsewhere (`off`, macOS, an older kernel) there is no guard
/// and reloads behave as without a sandbox.
#[derive(Debug, Clone)]
pub(crate) struct Guard {
    /// Resolved paths beneath which reading is allowed (the read-write ones included).
    read: Vec<PathBuf>,
    /// Resolved paths beneath which writing is allowed.
    write: Vec<PathBuf>,
    /// The ports that may be bound; `None` when ports are not guarded.
    ports: Option<Vec<u16>>,
}

impl Guard {
    pub(crate) fn new(
        envelope: &SandboxEnvelope,
        mode: ConfigMode,
        support: SandboxSupport,
    ) -> Option<Guard> {
        let abi = support.landlock_abi.unwrap_or(0);
        if mode == ConfigMode::Off || abi < 2 {
            return None;
        }
        Some(Guard {
            read: envelope
                .read_only
                .iter()
                .chain(&envelope.read_write)
                .cloned()
                .collect(),
            write: envelope.read_write.clone(),
            ports: (abi >= 4).then(|| envelope.bind_ports.clone()),
        })
    }

    /// Why `config` (read from `config_path`) needs more than the envelope: one line per
    /// path or port outside it. A path that does not exist is not judged here (loading the
    /// config reports it).
    pub(crate) fn check_config(&self, config: &Config, config_path: &Path) -> Vec<String> {
        let (needs, ports) = needs(config, config_path);
        let mut out: Vec<String> = needs
            .iter()
            .filter_map(|n| self.check(&n.what, &n.path, n.how))
            .collect();
        if let Some(allowed) = &self.ports {
            for (listener, bind, port) in ports {
                if !allowed.contains(&port) {
                    let mut shown: Vec<String> = allowed.iter().map(u16::to_string).collect();
                    shown.dedup();
                    out.push(format!(
                        "sandbox: listener {listener:?} bind {bind}: port {port} is outside the \
                         sandbox fixed at startup (ports {}); binding it takes a restart",
                        shown.join(", ")
                    ));
                }
            }
        }
        out
    }

    /// The config file at `path` read and parsed, then `check_config`. A file that does not
    /// read or parse passes: loading it reports why.
    pub(crate) fn check_config_file(&self, path: &Path) -> Vec<String> {
        let Ok(text) = std::fs::read_to_string(path) else {
            return Vec::new();
        };
        match anvil_config::parse_str(&text, path) {
            Ok(config) => self.check_config(&config, path),
            Err(_) => Vec::new(),
        }
    }

    /// Why reading the file at `path` (`what`, for the message) is outside the envelope.
    pub(crate) fn check_read(&self, what: &str, path: &Path) -> Option<String> {
        self.check(what, path, Use::File)
    }

    fn check(&self, what: &str, path: &Path, how: Use) -> Option<String> {
        // Resolved now: a link may lead elsewhere than it did at startup.
        let resolved = resolve(path).ok()?;
        let (within, verb, extra) = match how {
            Use::File | Use::Dir => (&self.read, "reading", "extra_read"),
            Use::DirReadWrite => (&self.write, "writing", "extra_read_write"),
        };
        if within.iter().any(|w| resolved.starts_with(w)) {
            return None;
        }
        Some(format!(
            "sandbox: {what} {} is outside the sandbox fixed at startup; {verb} it takes a \
             restart (with its directory in the config's own paths or in [global.sandbox] \
             {extra})",
            path.display()
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ABI: SandboxSupport = SandboxSupport {
        landlock_abi: Some(10),
        seccomp: true,
    };

    fn loaded_from(dir: &Path, text: &str) -> LoadedConfig {
        let path = dir.join("anvil.toml");
        std::fs::write(&path, text).unwrap();
        anvil_config::load(&path).unwrap()
    }

    const LISTENERS: &str = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\", \
                             \"127.0.0.1:8080\"]\n[[listeners]]\nname = \"b\"\nbind = \
                             [\"[::1]:9443\"]\n";

    #[test]
    fn envelope_holds_config_dirs_data_files_and_ports() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        let data = dir.join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::write(data.join("m.map"), "a b\n").unwrap();
        let state = dir.join("state");
        std::fs::create_dir(&state).unwrap();
        let extra = dir.join("extra.pem");
        std::fs::write(&extra, "x").unwrap();
        let loaded = loaded_from(
            &dir,
            &format!(
                "[global]\nadmin_socket = {:?}\n[global.sandbox]\nextra_read = [{:?}]\n\
                 extra_read_write = [{:?}]\n[maps.m]\nfile = \"data/m.map\"\nmatch = \"exact\"\n\
                 {LISTENERS}",
                state.join("admin.sock").display().to_string(),
                extra.display().to_string(),
                state.display().to_string(),
            ),
        );
        let e = build_envelope(&loaded).unwrap();
        // The config's directory and the map's, never the files alone.
        assert!(e.read_only.contains(&dir), "{e:?}");
        assert!(e.read_only.contains(&data), "{e:?}");
        assert!(e.read_only.contains(&extra), "{e:?}");
        assert!(e.read_write.contains(&state), "{e:?}");
        assert_eq!(e.bind_ports, [0, 8080, 9443]);
        assert!(
            e.read_only
                .iter()
                .chain(&e.read_write)
                .all(|p| p.is_absolute()),
            "{e:?}"
        );
    }

    /// A configured path that is gone by the time the envelope is built stops the start.
    #[test]
    fn missing_configured_path_is_an_error() {
        let tmp = tempfile::tempdir().unwrap();
        let dir = tmp.path();
        std::fs::write(dir.join("m.map"), "a b\n").unwrap();
        let loaded = loaded_from(
            dir,
            &format!("[maps.m]\nfile = \"m.map\"\nmatch = \"exact\"\n{LISTENERS}"),
        );
        let mut gone = loaded.clone();
        gone.config.maps.get_mut("m").unwrap().file = "sub/m.map".into();
        let e = build_envelope(&gone).unwrap_err();
        assert!(e.to_string().contains("map \"m\" file"), "{e}");
    }

    fn guard_for(dir: &Path, extra: &str) -> (Guard, PathBuf) {
        let loaded = loaded_from(dir, &format!("{extra}{LISTENERS}"));
        let e = build_envelope(&loaded).unwrap();
        (
            Guard::new(&e, ConfigMode::Enforce, ABI).unwrap(),
            loaded.config_path,
        )
    }

    /// Regression: a reload binding a new port is let through, and then fails half way (or,
    /// with Landlock, after the old listener was retired).
    #[test]
    fn guard_refuses_a_new_port_and_keeps_known_ones() {
        let tmp = tempfile::tempdir().unwrap();
        let (guard, path) = guard_for(tmp.path(), "");
        let same = anvil_config::parse_str(LISTENERS, &path).unwrap();
        assert!(guard.check_config(&same, &path).is_empty());
        let more = anvil_config::parse_str(
            &format!("{LISTENERS}[[listeners]]\nname = \"c\"\nbind = [\"127.0.0.1:8181\"]\n"),
            &path,
        )
        .unwrap();
        let refused = guard.check_config(&more, &path);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("sandbox"), "{refused:?}");
        assert!(refused[0].contains("port 8181"), "{refused:?}");
        assert!(refused[0].contains("\"c\""), "{refused:?}");
    }

    /// Regression: a reload reading a file outside the envelope is let through.
    #[test]
    fn guard_refuses_a_path_outside_and_allows_one_beside_the_config() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(tmp.path().join("near.map"), "a b\n").unwrap();
        std::fs::write(outside.path().join("far.map"), "a b\n").unwrap();
        let (guard, path) = guard_for(tmp.path(), "");
        let near = anvil_config::parse_str(
            &format!("[maps.m]\nfile = \"near.map\"\nmatch = \"exact\"\n{LISTENERS}"),
            &path,
        )
        .unwrap();
        assert!(guard.check_config(&near, &path).is_empty());
        let far_path = outside.path().join("far.map");
        let far = anvil_config::parse_str(
            &format!(
                "[maps.m]\nfile = {:?}\nmatch = \"exact\"\n{LISTENERS}",
                far_path.display().to_string()
            ),
            &path,
        )
        .unwrap();
        let refused = guard.check_config(&far, &path);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(refused[0].contains("sandbox"), "{refused:?}");
        assert!(
            refused[0].contains(&far_path.display().to_string()),
            "{refused:?}"
        );
        assert!(guard.check_read("map", &far_path).is_some());
    }

    /// Regression: a link inside the envelope that leads outside passes the check.
    #[test]
    fn guard_follows_links() {
        let tmp = tempfile::tempdir().unwrap();
        let outside = tempfile::tempdir().unwrap();
        std::fs::write(outside.path().join("far.map"), "a b\n").unwrap();
        let (guard, _) = guard_for(tmp.path(), "");
        let link = tmp.path().join("link.map");
        std::os::unix::fs::symlink(outside.path().join("far.map"), &link).unwrap();
        assert!(guard.check_read("map", &link).is_some());
    }

    /// The guard exists only where the sandbox can confine: not in `off`, not without
    /// Landlock (macOS, old kernels); ports only from ABI 4.
    #[test]
    fn guard_applies_only_where_landlock_confines() {
        let e = SandboxEnvelope::new(Vec::new(), Vec::new(), vec![80]);
        let with = |abi| SandboxSupport {
            landlock_abi: abi,
            seccomp: true,
        };
        assert!(Guard::new(&e, ConfigMode::Off, ABI).is_none());
        assert!(Guard::new(&e, ConfigMode::Enforce, with(None)).is_none());
        assert!(Guard::new(&e, ConfigMode::Enforce, with(Some(1))).is_none());
        let paths_only = Guard::new(&e, ConfigMode::BestEffort, with(Some(3))).unwrap();
        assert!(paths_only.ports.is_none());
        let both = Guard::new(&e, ConfigMode::Enforce, with(Some(4))).unwrap();
        assert_eq!(both.ports, Some(vec![80]));
    }
}
