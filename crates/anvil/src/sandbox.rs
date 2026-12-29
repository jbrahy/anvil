//! The sandbox as `anvil run` applies it: the envelope derived from the config, the
//! capability drop and confinement (`confine`), and the guard that refuses a reload needing
//! more than the envelope fixed at startup.

use crate::server::Opened;
use anvil_config::LoadedConfig;
use anvil_config::schema::{Config, SandboxMode as ConfigMode};
use anvil_sandbox::{
    RESOLVER_DIRS, RESOLVER_FILES, SandboxEnvelope, SandboxMode, SandboxReport, SandboxSupport,
};
use std::collections::BTreeMap;
use std::io;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// System files anvil (through the C library and its own crates) reads after startup, when
/// present, beside those of name resolution (`anvil_sandbox::RESOLVER_FILES`, for
/// `getaddrinfo` threads and the ACME resolver): user and group lookups (`admin_group`,
/// checked on every reload) and randomness.
const SYSTEM_READ: &[&str] = &["/etc/passwd", "/etc/group", "/dev/urandom", "/dev/random"];

/// System directories read after startup, when present, beside
/// `anvil_sandbox::RESOLVER_DIRS`: the trust root stores `rustls-native-certs` probes (and
/// where their links lead; `load_native_certs` runs on every reload with TLS upstreams or
/// x402), and this process's own `/proc` entry (a no-follow chmod of the admin socket goes
/// through `/proc/self/fd` on older kernels).
const SYSTEM_READ_DIRS: &[&str] = &[
    "/etc/ssl",
    "/etc/pki",
    "/etc/ca-certificates",
    "/etc/security/certificates",
    "/usr/share/ca-certificates",
    "/usr/local/share/ca-certificates",
    "/proc/self",
];

/// System paths written after startup, when present.
const SYSTEM_READ_WRITE: &[&str] = &["/dev/null"];

/// System Unix sockets the C library's name service may connect to after startup, when
/// present: systemd-resolved and systemd's user database (NSS modules), nscd.
const SYSTEM_CONNECT: &[&str] = &["/run/systemd/resolve", "/run/systemd/userdb", "/run/nscd"];

/// Ok when every socket directory of `envelope` is dedicated: none of `shared`, and holding
/// no other path of the envelope. Checked where the sandbox confines: the rights of a socket
/// directory (removing, making and renaming entries) reach everything beneath it.
fn dedicated_socket_dirs(envelope: &SandboxEnvelope, shared: &[PathBuf]) -> io::Result<()> {
    for s in &envelope.socket_dirs {
        let why = if shared.contains(s) {
            Some("is a shared directory".to_string())
        } else {
            envelope
                .read_only
                .iter()
                .chain(&envelope.read_write)
                .find(|p| p.starts_with(s))
                .map(|p| format!("also holds {}, which anvil reads or writes", p.display()))
        };
        if let Some(why) = why {
            return Err(io::Error::other(format!(
                "sandbox: [global] admin_socket directory {} {why}: the sandbox lets anvil \
                 make, remove and rename entries anywhere beneath it, so give the admin socket \
                 a directory of its own, such as /run/anvil",
                s.display()
            )));
        }
    }
    Ok(())
}

/// Ok when every log directory of `envelope` stands apart: not equal to, inside or holding
/// any other path of it. Landlock adds up the rules that cover a file, so an overlap would
/// make the log files readable (or removable), or make a path anvil reads writable.
/// Checked in every mode: the paths the config names are refused when it loads
/// (`anvil_config::paths::access_log_problems`); this also sees the system paths, the
/// environment's and an upgrade's old admin socket, which only `run` knows. `unresolved`
/// is those of them that do not resolve now, as written: they have no rule, but a log
/// directory holding the place one appears in later could make files there. Each is
/// compared as written and as far as it does resolve ([`resolve_missing`]): the part of it
/// that exists may be a link into the log directory.
fn separate_log_dirs(envelope: &SandboxEnvelope, unresolved: &[PathBuf]) -> io::Result<()> {
    for d in &envelope.log_dirs {
        let overlaps = |p: &Path| p.starts_with(d) || d.starts_with(p);
        let rival = envelope
            .read_only
            .iter()
            .chain(&envelope.read_write)
            .chain(&envelope.socket_dirs)
            .chain(&envelope.connect_sockets)
            .chain(unresolved)
            .find(|p| overlaps(p))
            .map(|p| p.display().to_string())
            .or_else(|| {
                unresolved.iter().find_map(|p| {
                    let leads = resolve_missing(p).ok().filter(|r| overlaps(r))?;
                    Some(format!(
                        "{} (which leads to {})",
                        p.display(),
                        leads.display()
                    ))
                })
            });
        if let Some(rival) = rival {
            return Err(io::Error::other(format!(
                "sandbox: [sites] access_log directory {} also holds or is inside {rival}, \
                 which anvil reads or writes: give the log files a directory of their own, \
                 such as /var/log/anvil",
                d.display()
            )));
        }
    }
    Ok(())
}

/// Ok when no log directory of `envelope` is another of its paths under a second name (a
/// bind mount, a second spelling where the volume folds case), holds one or sits inside
/// one that way: the text of the paths is apart ([`separate_log_dirs`]), this compares
/// what they are. Refused when the log directory's identity (device, inode) is that of
/// another path or of a directory above it, or a directory above the log directory has the
/// identity of another path. Only a match with an envelope path itself counts: a parent
/// both merely share (`/`, `/var`) is nothing. A path without a recorded identity is not
/// compared. `stat` says what a directory above a path is now ([`above_now`]). The
/// paths were resolved, so no directory above one is a link unless it was swapped for one
/// since: its identity would then be the link's own, or that of wherever the link leads,
/// and say nothing about the path that was judged. Such a start is refused, for the
/// directories above the log directory and above every path it is compared with. One
/// that is gone has no identity and is left out. Nothing is looked at without a log
/// directory.
fn log_dir_identities_apart(
    envelope: &SandboxEnvelope,
    stat: &dyn Fn(&Path) -> Above,
) -> io::Result<()> {
    // The identities of the directories above `p`, refusing one that is a link.
    let above = |p: &Path| -> io::Result<Vec<FileId>> {
        let mut ids = Vec::new();
        for a in p.ancestors().skip(1) {
            match stat(a) {
                Above::Is(id) => ids.push(id),
                Above::Gone => {}
                Above::Link => {
                    return Err(cannot(
                        "path",
                        a,
                        "it became a symbolic link while it was resolved",
                    ));
                }
            }
        }
        Ok(ids)
    };
    for d in &envelope.log_dirs {
        let above_log = above(d)?;
        // Every other path with a recorded identity, with those of the directories above it.
        let mut others = Vec::new();
        for p in envelope
            .read_only
            .iter()
            .chain(&envelope.read_write)
            .chain(&envelope.socket_dirs)
            .chain(&envelope.connect_sockets)
        {
            if let Some(other) = envelope.identities.get(p) {
                others.push((p, *other, above(p)?));
            }
        }
        let Some(id) = envelope.identities.get(d) else {
            continue;
        };
        let rival = others.iter().find(|(_, other, above_other)| {
            other == id || above_log.contains(other) || above_other.contains(id)
        });
        if let Some((p, _, _)) = rival {
            return Err(io::Error::other(format!(
                "sandbox: [sites] access_log directory {} is, holds or is inside {} under \
                 another name (the same device and inode), which anvil reads or writes: give \
                 the log files a directory of their own, such as /var/log/anvil",
                d.display(),
                p.display()
            )));
        }
    }
    Ok(())
}

/// How anvil uses a path the config names.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Use {
    /// A file read again after startup (on a reload, or as a credential is rotated). Its
    /// directory is granted: such files are often replaced (written elsewhere, then renamed
    /// over), and a rule on the file itself would hold only the replaced one. In a broad
    /// directory only the file is granted.
    File,
    /// A certificate directory read, and wherever the links in it (and in its entries)
    /// lead, as in certbot's `live/<name>/*.pem` into `archive/<name>/`.
    CertDir,
    /// A file read again after startup, granted alone (never its directory): a `conf.d`
    /// member that is a link to a file elsewhere. Replacing that file with a new one (a
    /// rename over it) takes a restart.
    ExactFile,
    /// A directory read and written.
    DirReadWrite,
    /// A directory read, never written (a `[handlers.static_files]` root, `conf.d`); never
    /// a broad directory.
    DirRead,
    /// The directory of the payment helper's socket (`[x402] facilitator = "unix:..."`):
    /// sockets beneath it may be connected to, and nothing there read or written. The
    /// directory and not the socket, which a restarted helper makes anew.
    ConnectDir,
    /// The directory the admin socket is made in (`SandboxEnvelope::socket_dirs`).
    SocketDir,
    /// The directory the sites' access log files are made and written in
    /// (`SandboxEnvelope::log_dirs`); never a broad directory.
    LogDir,
}

/// One path the config makes anvil use after startup, named for a diagnostic.
#[derive(Debug, Clone)]
struct Need {
    what: String,
    path: PathBuf,
    how: Use,
}

/// Every path a config makes anvil use after startup, and every port it binds, each path
/// as anvil opens it: map, list, `[x402]` and `[asn]` files joined to the config file's
/// directory (as `load` and `compile` do), `[handlers.static_files]` roots as
/// `anvil_config::parse_config` resolved them (so `config` must come from it: `load` or
/// `parse_config`, never `parse_str`), the sites' access log directory as
/// `anvil_config::paths::log_files` resolved it, the others as written (so a relative one is
/// relative to the working directory, as the code that opens it sees it).
fn needs(config: &Config, config_path: &Path) -> (Vec<Need>, Vec<(String, String, u16)>) {
    let base = config_path.parent().unwrap_or_else(|| Path::new(""));
    let mut out = Vec::new();
    let mut need = |what: String, path: PathBuf, how: Use| out.push(Need { what, path, how });
    need(
        "the config file".to_string(),
        config_path.to_path_buf(),
        Use::File,
    );
    // `conf.d`, read again on every reload, when there is one (never beside a config in
    // one of the fixed broad directories: see `anvil_config::confd::confd_dir`; beside a
    // config directly in `$HOME` there is one, and only it is granted). The directory itself,
    // read-only (the config file's own grant does not cover it when `conf.d` is a link
    // elsewhere), which covers every member in it; and a member that is a link, its file
    // alone, wherever it leads.
    if let Some(confd) = anvil_config::confd::confd_dir(config_path)
        && std::fs::metadata(&confd).is_ok_and(|m| m.is_dir())
    {
        if let Ok(files) = anvil_config::confd::member_files(config_path) {
            for f in files.into_iter().skip(1) {
                if std::fs::symlink_metadata(&f).is_ok_and(|m| m.file_type().is_symlink()) {
                    need("the linked conf.d file".to_string(), f, Use::ExactFile);
                }
            }
        }
        need("the conf.d directory".to_string(), confd, Use::DirRead);
    }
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
            ("challenge_key_file", &x.challenge_key_file),
        ] {
            if let Some(p) = path {
                need(format!("[x402] {what}"), base.join(p), Use::File);
            }
        }
    }
    if let Some(x) = &config.x402
        && let Some(Ok(socket)) = anvil_config::paths::unix_socket(&x.facilitator)
        && let Some(dir) = socket.parent()
    {
        need(
            "[x402] facilitator socket's directory".to_string(),
            dir.to_path_buf(),
            Use::ConnectDir,
        );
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
        need("[tls] cert_dir".to_string(), dir, Use::CertDir);
    }
    for (name, s) in &config.handlers.static_files {
        need(
            format!("[handlers.static_files.{name}] root"),
            s.root.clone(),
            Use::DirRead,
        );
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
            Use::SocketDir,
        );
    }
    // `[peers]` adds nothing, by decision: its `cert`, `key` and `ca` are read and its
    // `bind` is bound once, by `open`, before the process is confined, and a reload that
    // changes any of them is refused. So the confined process never needs to open the
    // node's private key or bind the peer port again. It cannot read the key only when the
    // key sits outside every granted path: a key under the config file's directory (which
    // is granted read-only, with everything below it) stays readable. Dialing the other
    // nodes needs no grant (outgoing TCP is not confined).
    // The one directory every site's `access_log` file is in, when a site has one.
    if let Some((dir, _)) = anvil_config::paths::log_files(config) {
        need("[sites] access_log directory".to_string(), dir, Use::LogDir);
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

fn is_missing(path: &Path) -> bool {
    std::fs::symlink_metadata(path).is_err_and(|e| e.kind() == io::ErrorKind::NotFound)
}

/// `path`, which does not exist, made absolute and resolved as far as it does exist.
fn resolve_missing(path: &Path) -> io::Result<PathBuf> {
    let path = std::path::absolute(path)?;
    for a in path.ancestors().skip(1) {
        if let (Ok(resolved), Ok(rest)) = (std::fs::canonicalize(a), path.strip_prefix(a)) {
            return Ok(resolved.join(rest));
        }
    }
    Ok(path)
}

fn is_root(p: &Path) -> bool {
    p.has_root() && p.parent().is_none()
}

/// What `confine` applies: the envelope, and a warning per file granted alone.
struct Plan {
    envelope: SandboxEnvelope,
    warnings: Vec<String>,
    /// Why a path is in the envelope when the path alone does not say, for the preview.
    notes: BTreeMap<PathBuf, String>,
    /// Why the start is refused where the sandbox confines: a `[tls] cert_dir` link that
    /// leads to a broad directory.
    broad_links: Vec<String>,
    /// System and environment paths that do not resolve now, as written: in no rule, but
    /// the log directory is kept apart from them too.
    unresolved: Vec<PathBuf>,
}

/// Collects the grants while the envelope is built.
struct Grants<'a> {
    broad: &'a [PathBuf],
    read: Vec<PathBuf>,
    write: Vec<PathBuf>,
    sockets: Vec<PathBuf>,
    connect: Vec<PathBuf>,
    logs: Vec<PathBuf>,
    unresolved: Vec<PathBuf>,
    warnings: Vec<String>,
    notes: BTreeMap<PathBuf, String>,
    broad_links: Vec<String>,
    /// For the preview: a missing directory that `anvil run` creates before it builds the
    /// envelope (the ACME store) is no error.
    preview: bool,
}

fn cannot(what: &str, path: &Path, why: impl std::fmt::Display) -> io::Error {
    io::Error::other(format!(
        "sandbox: {what} {}: cannot be put in the sandbox: {why}",
        path.display()
    ))
}

impl Grants<'_> {
    /// A directory resolved, never `/`.
    fn dir(&self, what: &str, path: &Path) -> io::Result<PathBuf> {
        let r = resolve(path).map_err(|e| cannot(what, path, e))?;
        if is_root(&r) {
            return Err(cannot(what, path, "/ is never granted as a directory"));
        }
        Ok(r)
    }

    /// The log directory resolved: never `/`, never a system directory other programs
    /// use, never broad or holding a broad directory. What is judged here is the resolved
    /// path: `path` is the directory as `anvil_config::paths::log_files` resolved it (as
    /// written only when it no longer resolves), judged as given and as it resolves now.
    /// The path as the config writes it is judged when the config loads
    /// (`anvil_config::paths::access_log_problems`).
    fn log_dir(&self, what: &str, path: &Path) -> io::Result<PathBuf> {
        const OWN: &str = "give the log files a directory of their own, such as /var/log/anvil";
        let system = |p: &Path| {
            anvil_config::paths::log_dir_system_problem(p).map(|why| {
                cannot(
                    what,
                    path,
                    format!("it {why}, where other programs keep their files: {OWN}"),
                )
            })
        };
        if let Some(e) = system(path) {
            return Err(e);
        }
        let dir = self.dir(what, path)?;
        // The grant is of the directory the load judged, never of where its path has
        // come to lead since.
        if dir != path {
            return Err(cannot(
                what,
                path,
                format!(
                    "it now leads to {}: it was replaced while anvil started; start again",
                    dir.display()
                ),
            ));
        }
        if let Some(e) = system(&dir) {
            return Err(e);
        }
        // Broad, or holding a broad directory: the grant reaches all beneath it.
        if let Some(b) = self.broad.iter().find(|b| b.starts_with(&dir)) {
            return Err(cannot(
                what,
                path,
                format!("it is or holds {}, too broad to grant: {OWN}", b.display()),
            ));
        }
        Ok(dir)
    }

    /// A file read after startup: its (resolved) directory, or in a broad directory the
    /// file alone, with a warning.
    fn file(&mut self, what: &str, path: &Path) -> io::Result<()> {
        let given = std::path::absolute(path).map_err(|e| cannot(what, path, e))?;
        let target = resolve(&given).map_err(|e| cannot(what, path, e))?;
        if is_root(&target) {
            return Err(cannot(what, path, "/ is never granted as a directory"));
        }
        // Reached through a link (a ConfigMap's `anvil.toml -> ..data/anvil.toml`,
        // `current -> releases/N`): the directory holding each link on the way is granted
        // too, so a link re-pointed later still leads inside, with the same floor for broad
        // directories.
        for link in given.ancestors() {
            let is_link = std::fs::symlink_metadata(link).is_ok_and(|m| m.file_type().is_symlink());
            if is_link
                && let Some(parent) = link.parent()
                && let Ok(dir) = resolve(parent)
                && !is_root(&dir)
                && !self.broad.contains(&dir)
            {
                self.notes.entry(dir.clone()).or_insert_with(|| {
                    format!("holds a link on the way to {what} {}", path.display())
                });
                self.read.push(dir);
            }
        }
        self.resolved_file(what, path, target);
        Ok(())
    }

    fn resolved_file(&mut self, what: &str, shown: &Path, target: PathBuf) {
        let dir = target.parent().unwrap_or(&target).to_path_buf();
        if is_root(&dir) || self.broad.contains(&dir) {
            self.warnings.push(format!(
                "sandbox: {what} {} is directly in {}, too broad to grant: only the file \
                 itself is in the sandbox, so replacing it with a new file (a rename over it) \
                 takes a restart",
                shown.display(),
                dir.display()
            ));
            self.read.push(target);
        } else {
            self.read.push(dir);
        }
    }

    fn need(&mut self, n: &Need) -> io::Result<()> {
        match n.how {
            Use::File => self.file(&n.what, &n.path)?,
            Use::CertDir => {
                let dir = self.dir(&n.what, &n.path)?;
                for t in anvil_config::paths::link_targets(&dir) {
                    if t.is_dir() {
                        if is_root(&t) {
                            return Err(cannot(&n.what, &n.path, "a link in it leads to /"));
                        }
                        if self.broad.contains(&t) {
                            self.broad_links.push(format!(
                                "sandbox: {} {}: a link in it leads to {}, too broad to grant: \
                                 link to the certificate files or a directory of their own",
                                n.what,
                                n.path.display(),
                                t.display()
                            ));
                        }
                        self.notes
                            .entry(t.clone())
                            .or_insert_with(|| format!("a link in {} leads here", n.what));
                        self.read.push(t);
                    } else {
                        let what = format!("{} link target", n.what);
                        if let Some(dir) = t.parent() {
                            self.notes
                                .entry(dir.to_path_buf())
                                .or_insert_with(|| format!("a link in {} leads here", n.what));
                        }
                        self.resolved_file(&what, &t.clone(), t);
                    }
                }
                self.read.push(dir);
            }
            Use::ExactFile => {
                let target = resolve(&n.path).map_err(|e| cannot(&n.what, &n.path, e))?;
                if is_root(&target) {
                    return Err(cannot(&n.what, &n.path, "/ is never granted"));
                }
                self.notes
                    .entry(target.clone())
                    .or_insert_with(|| format!("{} {} leads here", n.what, n.path.display()));
                self.read.push(target);
            }
            Use::DirReadWrite => {
                let dir = if self.preview && is_missing(&n.path) {
                    let dir = resolve_missing(&n.path).map_err(|e| cannot(&n.what, &n.path, e))?;
                    self.notes.insert(
                        dir.clone(),
                        "does not exist yet: anvil run creates it".to_string(),
                    );
                    dir
                } else {
                    self.dir(&n.what, &n.path)?
                };
                self.write.push(dir);
            }
            Use::ConnectDir => {
                let dir = self.dir(&n.what, &n.path)?;
                self.connect.push(dir);
            }
            Use::DirRead => {
                let dir = self.dir(&n.what, &n.path)?;
                if self.broad.contains(&dir) {
                    return Err(cannot(
                        &n.what,
                        &n.path,
                        format!(
                            "it is {}, too broad to grant: give it a directory of its own",
                            dir.display()
                        ),
                    ));
                }
                self.read.push(dir);
            }
            Use::SocketDir => {
                let dir = self.dir(&n.what, &n.path)?;
                self.sockets.push(dir);
            }
            Use::LogDir => {
                let dir = self.log_dir(&n.what, &n.path)?;
                self.logs.push(dir);
            }
        }
        Ok(())
    }

    /// An `extra_*` entry, file or directory, granted as it is (never `/`).
    fn extra(&self, what: &str, path: &Path) -> io::Result<PathBuf> {
        self.dir(what, path)
    }
}

/// The envelope `anvil run` confines itself to, from the live config: every path it reads
/// or writes after startup (the config file and the map, list and ASN files, credential and
/// CA files, the ACME store or `[tls] cert_dir` with where its links lead, the admin
/// socket's directory as a socket directory only, the sites' access log directory as a log
/// directory only, and the system files the C library and the TLS trust roots need), the
/// Unix sockets that may be connected to (the name service's and a pathname
/// `NOTIFY_SOCKET`; `confine` adds an upgrade's old admin socket), `[global.sandbox]`
/// `extra_read` and `extra_read_write`, and every port a listener binds (0 included when a
/// listener binds port 0). Paths are absolute and resolved; `/` is never a directory in
/// it; a missing system path is left out, a missing configured one is an error. A log
/// directory that is, holds or is inside another path of it is an error.
pub fn build_envelope(loaded: &LoadedConfig) -> io::Result<SandboxEnvelope> {
    plan(loaded, &anvil_config::paths::broad_dirs()).map(|p| p.envelope)
}

fn plan(loaded: &LoadedConfig, broad: &[PathBuf]) -> io::Result<Plan> {
    plan_with(loaded, broad, false)
}

/// [`plan`], or for the preview the same with a not yet created ACME store allowed.
fn plan_with(loaded: &LoadedConfig, broad: &[PathBuf], preview: bool) -> io::Result<Plan> {
    let config = &loaded.config;
    let (needs, ports) = needs(config, &loaded.config_path);
    let mut g = Grants {
        broad,
        read: Vec::new(),
        write: Vec::new(),
        sockets: Vec::new(),
        connect: Vec::new(),
        logs: Vec::new(),
        unresolved: Vec::new(),
        warnings: Vec::new(),
        notes: BTreeMap::new(),
        broad_links: Vec::new(),
        preview,
    };
    for n in &needs {
        g.need(n)?;
    }
    let sandbox = &config.global.sandbox;
    for p in &sandbox.extra_read {
        let r = g.extra("[global.sandbox] extra_read", p)?;
        g.read.push(r);
    }
    for p in &sandbox.extra_read_write {
        let r = g.extra("[global.sandbox] extra_read_write", p)?;
        g.write.push(r);
    }
    for p in RESOLVER_FILES
        .iter()
        .chain(SYSTEM_READ)
        .chain(RESOLVER_DIRS)
        .chain(SYSTEM_READ_DIRS)
    {
        match resolve(Path::new(p)) {
            Ok(r) => g.read.push(r),
            Err(_) => g.unresolved.push(PathBuf::from(p)),
        }
    }
    for p in SYSTEM_READ_WRITE {
        match resolve(Path::new(p)) {
            Ok(r) => g.write.push(r),
            Err(_) => g.unresolved.push(PathBuf::from(p)),
        }
    }
    // The trust roots the environment points `rustls-native-certs` at.
    for var in ["SSL_CERT_FILE", "SSL_CERT_DIR"] {
        let Some(value) = std::env::var_os(var) else {
            continue;
        };
        for p in std::env::split_paths(&value).filter(|p| p.is_absolute()) {
            match resolve(&p) {
                Ok(r) if !is_root(&r) => g.read.push(r),
                Ok(_) => {}
                Err(_) => g.unresolved.push(p),
            }
        }
    }
    let mut connect = std::mem::take(&mut g.connect);
    for p in SYSTEM_CONNECT {
        match resolve(Path::new(p)) {
            Ok(r) => connect.push(r),
            Err(_) => g.unresolved.push(PathBuf::from(p)),
        }
    }
    // systemd's readiness socket, when it is a path (`@name` is abstract: no file).
    if let Some(n) = std::env::var_os("NOTIFY_SOCKET").map(PathBuf::from)
        && n.is_absolute()
    {
        match resolve(&n) {
            Ok(r) => connect.push(r),
            Err(_) => g.unresolved.push(n),
        }
    }
    let ports = ports.into_iter().map(|(_, _, port)| port).collect();
    let envelope = SandboxEnvelope::new(g.read, g.write, ports)
        .with_socket_dirs(g.sockets)
        .with_log_dirs(g.logs)
        .with_connect_sockets(connect);
    // Here, so that no caller gets an envelope that was not checked.
    separate_log_dirs(&envelope, &g.unresolved)?;
    Ok(Plan {
        envelope,
        warnings: g.warnings,
        notes: g.notes,
        broad_links: g.broad_links,
        unresolved: g.unresolved,
    })
}

fn mode(m: ConfigMode) -> SandboxMode {
    match m {
        ConfigMode::Enforce => SandboxMode::Enforce,
        ConfigMode::BestEffort => SandboxMode::BestEffort,
        ConfigMode::Off => SandboxMode::Off,
    }
}

/// What running as root means, said at startup when anvil does and by the preview.
const ROOT_NOTE: &str = "with its capabilities dropped it still owns root's files, and \
                         [global] user is not applied";

/// Said at startup (and by the preview) when Landlock applies: the system files in
/// `SYSTEM_READ` and `RESOLVER_FILES` are granted as files, so a rule holds the file present at startup.
const SYSTEM_FILES_NOTE: &str = "sandbox: system files such as /etc/resolv.conf, /etc/hosts, \
                                 /etc/passwd and /etc/group are granted as single files: once \
                                 one is replaced by a rename, name lookups can fail and a \
                                 reload can be refused until anvil restarts";

/// Everything a start decides about the sandbox before it changes anything, shared by
/// `confine` and the preview so they cannot differ: the envelope (with an upgrade's old
/// admin socket), a log directory apart from every other path of it (in every mode), the
/// identity of its paths, and, where the sandbox confines, a dedicated admin socket
/// directory.
fn startup_plan(
    loaded: &LoadedConfig,
    support: SandboxSupport,
    upgrade_socket: Option<&Path>,
    preview: bool,
) -> io::Result<Plan> {
    let mut plan = plan_with(loaded, &anvil_config::paths::broad_dirs(), preview)?;
    // An upgrade connects to the old anvil's admin socket after confinement (D7). One
    // that is not there gets no grant: connecting fails with its own error.
    if let Some(old) = upgrade_socket {
        match resolve(old) {
            Ok(old) => {
                let mut sockets = plan.envelope.connect_sockets.clone();
                sockets.push(old);
                plan.envelope = plan.envelope.with_connect_sockets(sockets);
            }
            Err(_) => plan
                .unresolved
                .push(std::path::absolute(old).unwrap_or_else(|_| old.to_path_buf())),
        }
        // Again, with the socket: `plan_with` could not know it.
        separate_log_dirs(&plan.envelope, &plan.unresolved)?;
    }
    plan.envelope = with_identities(plan.envelope)?;
    log_dir_identities_apart(&plan.envelope, &above_now)?;
    if confines(loaded.config.global.sandbox.mode, support) {
        if let Some(why) = plan.broad_links.first() {
            return Err(io::Error::other(why.clone()));
        }
        dedicated_socket_dirs(&plan.envelope, &anvil_config::paths::shared_socket_dirs())?;
    }
    Ok(plan)
}

/// For `anvil run`, between `open` and building the async runtime, while the process has one
/// thread: probes the kernel (once, before anything is given up), builds the envelope, refuses
/// a start whose log directory is no longer the one `open` holds (`log_dir_matches`), drops
/// every capability (in every mode, `off` included), confines the process with what the
/// platform supports (`[global.sandbox] mode`) and logs what was applied (info) and skipped
/// (warn), then records in `opened` what reloads may still use. Any error stops the start.
/// Never call it from a test process: it confines the caller for good.
pub fn confine(loaded: &LoadedConfig, opened: &mut Opened) -> io::Result<()> {
    let settings = &loaded.config.global.sandbox;
    let support = anvil_sandbox::detect();
    let Plan {
        envelope, warnings, ..
    } = startup_plan(loaded, support, opened.upgrade_socket(), false)?;
    // Before anything is given up or applied: the directory the plan just named must be
    // the one `open` holds and opened the log files in.
    if let Some((dir, id)) = opened.log_dir() {
        log_dir_matches(&envelope, dir, id)?;
    }
    for w in &warnings {
        tracing::warn!("{w}");
    }
    if nix::unistd::geteuid().is_root() {
        tracing::warn!("sandbox: anvil runs as root (uid 0): {ROOT_NOTE}");
    }
    warm_up_name_service(settings.mode);
    anvil_sandbox::drop_capabilities().map_err(io::Error::other)?;
    if cfg!(target_os = "linux") {
        opened.confined = true;
    }
    let report = anvil_sandbox::apply_with(&envelope, mode(settings.mode), support)
        .map_err(io::Error::other)?;
    opened.guard = guard_for(&envelope, settings.mode, support, &report);
    for (level, line) in report_lines(settings.mode, &report, &envelope, opened.guard.as_ref()) {
        match level {
            Level::Info => tracing::info!("{line}"),
            Level::Warn => tracing::warn!("{line}"),
        }
    }
    Ok(())
}

/// Ok when the log directory `open` holds (`dir`, with the device and inode `id` of its
/// handle) is what the sandbox plan found at that path: `envelope.identities` has `dir`
/// with that identity and grants it as a log directory. `open` opened the directory and the log files before the plan named
/// the path again; had the directory been replaced in between, the Landlock rule would be
/// for the new one while every file anvil writes is in the old one, and a later reopen
/// would make files where nobody granted it. Anything else refuses the start: another
/// identity, a path the envelope does not hold, or one it holds with no identity recorded.
/// It looks at nothing on disk and changes no grant.
fn log_dir_matches(envelope: &SandboxEnvelope, dir: &Path, id: FileId) -> io::Result<()> {
    // `identities` holds every path of the envelope: the directory must also be one that
    // gets the log directory's grant.
    if envelope.log_dirs.iter().any(|d| d == dir) && envelope.identities.get(dir) == Some(&id) {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "sandbox: [sites] access_log directory {} was replaced while anvil started; start \
         again",
        dir.display()
    )))
}

/// The reserved name (RFC 6761: never exists) looked up once before confinement. Written
/// absolute, so no search domain is appended and the lookup is of this one name.
const WARMUP_NAME: &str = "warmup.invalid.";

/// With glibc on Linux, unless `mode = "off"`: one lookup of [`WARMUP_NAME`] on this (the
/// only) thread, so the C library loads the `hosts` name service modules named in
/// `/etc/nsswitch.conf` now. Loaded after confinement instead, a module's mapping is killed
/// by seccomp on aarch64 with branch protection and glibc before 2.38. It asks the system's
/// resolver once (A and AAAA). Bounded by the resolver's own `timeout` and `attempts`, with
/// no retry here; its result, an answer or an error, is ignored, so it never stops a start.
/// Never run by `validate` (the preview only announces it). musl loads no modules, so
/// nothing is looked up there.
fn warm_up_name_service(mode: ConfigMode) {
    let Some(line) = warmup_line(mode) else {
        return;
    };
    let _ = std::net::ToSocketAddrs::to_socket_addrs(&(WARMUP_NAME, 0));
    tracing::info!("{line}");
}

/// The line a start logs once it made the warm-up lookup, if it makes one.
fn warmup_line(mode: ConfigMode) -> Option<&'static str> {
    (cfg!(all(target_os = "linux", target_env = "gnu")) && mode != ConfigMode::Off).then_some(
        "sandbox: name service warmed up before confinement (one lookup of warmup.invalid)",
    )
}

/// The reload guard: only what Landlock really confines is guarded (best-effort may have
/// skipped it).
fn guard_for(
    envelope: &SandboxEnvelope,
    mode: ConfigMode,
    support: SandboxSupport,
    report: &SandboxReport,
) -> Option<Guard> {
    report
        .applied
        .contains(&anvil_sandbox::SandboxCapability::Landlock)
        .then(|| Guard::new(envelope, mode, support))
        .flatten()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Level {
    Info,
    Warn,
}

/// The lines a start logs once confined, in order; the preview shows the same ones.
fn report_lines(
    mode: ConfigMode,
    report: &SandboxReport,
    envelope: &SandboxEnvelope,
    guard: Option<&Guard>,
) -> Vec<(Level, String)> {
    let mut out = Vec::new();
    if cfg!(target_os = "linux") {
        out.push((Level::Info, "sandbox: capabilities dropped".to_string()));
    }
    if mode == ConfigMode::Off {
        out.push((
            Level::Warn,
            "sandbox: mode = \"off\": no Landlock or seccomp confinement is applied".to_string(),
        ));
        return out;
    }
    for c in &report.applied {
        let detail = match c {
            anvil_sandbox::SandboxCapability::Landlock => format!(
                "{} read-only paths, {} read-write paths, {} socket directories, {}{} Unix \
                 sockets to connect to, {} ports",
                envelope.read_only.len(),
                envelope.read_write.len(),
                envelope.socket_dirs.len(),
                // Said only when there is one: the line is unchanged without `access_log`.
                match envelope.log_dirs.len() {
                    0 => String::new(),
                    n => format!("{n} access log directories, "),
                },
                envelope.connect_sockets.len(),
                envelope.bind_ports.len()
            ),
            anvil_sandbox::SandboxCapability::Seccomp => format!(
                "{} system calls allowed for {} with {}; any other kills anvil with SIGSYS, \
                 which the kernel logs as audit type 1326 naming the call",
                report.seccomp_syscalls,
                std::env::consts::ARCH,
                if cfg!(target_env = "musl") {
                    "musl"
                } else {
                    "glibc"
                }
            ),
        };
        out.push((Level::Info, format!("sandbox: {c} applied ({detail})")));
    }
    for (c, why) in &report.partial {
        out.push((Level::Warn, format!("sandbox: {c} applied in part: {why}")));
    }
    for (c, why) in &report.unverified {
        out.push((
            Level::Warn,
            format!("sandbox: {c} applied but unverified: {why}"),
        ));
    }
    for (c, why) in &report.skipped {
        out.push((Level::Warn, format!("sandbox: {c} skipped: {why}")));
    }
    if report
        .applied
        .contains(&anvil_sandbox::SandboxCapability::Landlock)
    {
        out.push((Level::Warn, SYSTEM_FILES_NOTE.to_string()));
    }
    if let Some(g) = guard {
        let what = if g.ports.is_some() {
            "a path or a port"
        } else {
            "a path"
        };
        out.push((
            Level::Info,
            format!(
                "sandbox: a reload that needs {what} outside the envelope fixed at startup is \
                 refused"
            ),
        ));
    }
    out
}

/// What `anvil run` would do to sandbox itself on this host with this config, as lines for
/// `anvil validate -v`. Changes nothing: no capability is dropped, nothing is confined,
/// bound or created. Paths are resolved as the calling user, from its working directory and
/// environment.
pub fn sandbox_preview(loaded: &LoadedConfig) -> Vec<String> {
    preview_with(loaded, anvil_sandbox::detect())
}

fn preview_with(loaded: &LoadedConfig, support: SandboxSupport) -> Vec<String> {
    let settings = &loaded.config.global.sandbox;
    let mut out = vec![
        "sandbox preview (validate changes nothing; paths are resolved as this user, from \
         this directory and environment):"
            .to_string(),
    ];
    let name = match settings.mode {
        ConfigMode::Enforce => "enforce",
        ConfigMode::BestEffort => "best-effort",
        ConfigMode::Off => "off",
    };
    out.push(format!("  mode: {name}"));
    let landlock = match support.landlock_abi {
        Some(abi) => format!("Landlock ABI {abi}"),
        None => "no Landlock".to_string(),
    };
    let seccomp = match support.seccomp.reason() {
        Some(why) => format!("no seccomp ({why})"),
        None => "seccomp available".to_string(),
    };
    out.push(format!("  this host: {landlock}; {seccomp}"));
    let planned = startup_plan(loaded, support, None, true).and_then(|plan| {
        let report = anvil_sandbox::preview(&plan.envelope, mode(settings.mode), support)
            .map_err(io::Error::other)?;
        Ok((plan, report))
    });
    match planned {
        Err(e) => out.push(format!("  anvil run would stop with: {e}")),
        Ok((plan, report)) => {
            let guard = guard_for(&plan.envelope, settings.mode, support, &report);
            out.push("  anvil run would log:".to_string());
            let warnings = plan.warnings.iter().map(|w| (Level::Warn, w.clone()));
            // Announced, not made: validate sends no lookup.
            let warmup = warmup_line(settings.mode).map(|l| (Level::Info, l.to_string()));
            let lines = report_lines(settings.mode, &report, &plan.envelope, guard.as_ref());
            for (level, line) in warnings.chain(warmup).chain(lines) {
                let level = match level {
                    Level::Info => "info",
                    Level::Warn => "warn",
                };
                out.push(format!("    {level} {line}"));
            }
            let enforced = report
                .applied
                .contains(&anvil_sandbox::SandboxCapability::Landlock);
            out.extend(envelope_lines(&plan, enforced));
        }
    }
    let from_env: Vec<&str> = ["SSL_CERT_FILE", "SSL_CERT_DIR", "NOTIFY_SOCKET"]
        .into_iter()
        .filter(|v| std::env::var_os(v).is_some())
        .collect();
    if !from_env.is_empty() {
        out.push(format!(
            "  note: {} (set here) can add paths; anvil run reads its own environment",
            from_env.join(", ")
        ));
    }
    out.push(
        "  note: anvil run --upgrade-from also grants connecting to the old admin socket"
            .to_string(),
    );
    out.push(format!(
        "  note: if anvil run starts as root (uid 0), {ROOT_NOTE}"
    ));
    out
}

/// The preview's title for the log directory, with what its rights come to.
const LOG_DIR_TITLE: &str =
    "access log directory (create and write; no read, list, delete or rename)";

/// Every path and port of the envelope under the rights it gets.
fn envelope_lines(plan: &Plan, enforced: bool) -> Vec<String> {
    let e = &plan.envelope;
    let mut out = vec![if enforced {
        "  envelope Landlock would enforce:".to_string()
    } else {
        "  envelope (NOT enforced here: Landlock would not be applied):".to_string()
    }];
    for (title, paths) in [
        ("read-only", &e.read_only),
        ("read-write", &e.read_write),
        (
            "admin socket directories (socket rights only)",
            &e.socket_dirs,
        ),
        (LOG_DIR_TITLE, &e.log_dirs),
        ("Unix sockets to connect to", &e.connect_sockets),
    ] {
        // Listed only when there is one: the preview is unchanged without `access_log`.
        if title == LOG_DIR_TITLE && paths.is_empty() {
            continue;
        }
        out.push(format!("    {title} ({}):", paths.len()));
        for p in paths {
            // A path that is not there is the directory `run` creates.
            let kind = match std::fs::metadata(p) {
                Ok(m) if !m.is_dir() => "file only",
                _ => "directory",
            };
            let note = plan
                .notes
                .get(p)
                .map(|n| format!("  ({n})"))
                .unwrap_or_default();
            out.push(format!("      {kind:<9} {}{note}", p.display()));
        }
    }
    let ports: Vec<String> = e
        .bind_ports
        .iter()
        .map(|p| match p {
            0 => "0 (any ephemeral port)".to_string(),
            p => p.to_string(),
        })
        .collect();
    out.push(format!("    TCP bind ports: {}", ports.join(", ")));
    out
}

/// Whether the sandbox can confine paths here: a mode other than `off` on a kernel with
/// Landlock ABI 2 or later (enforce, or best-effort with Landlock available).
fn confines(mode: ConfigMode, support: SandboxSupport) -> bool {
    mode != ConfigMode::Off && support.landlock_abi.unwrap_or(0) >= 2
}

/// A file's identity: device and inode.
type FileId = (u64, u64);

/// Why the guard refuses a path.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Denied {
    /// Beneath no granted directory, and not a granted file.
    Outside,
    /// A file granted alone, replaced since startup.
    ReplacedFile,
    /// Beneath granted directories only, each replaced since startup (this one among them).
    ReplacedDir(PathBuf),
}

/// Ok when `resolved` is beneath one of `dirs` that is still the directory it was at
/// startup (the one its rule holds).
fn beneath(dirs: &[(PathBuf, Option<FileId>)], resolved: &Path) -> Result<(), Denied> {
    let mut replaced = None;
    for (d, id) in dirs.iter().filter(|(d, _)| resolved.starts_with(d)) {
        if *id == file_id(d) {
            return Ok(());
        }
        replaced.get_or_insert_with(|| d.clone());
    }
    Err(replaced.map_or(Denied::Outside, Denied::ReplacedDir))
}

fn replaced_dir(what: &str, path: &Path, dir: &Path) -> String {
    format!(
        "sandbox: {what} {}: its directory {} was replaced by a new one since startup, and \
         the sandbox holds the directory it granted then: reading from the new one takes a \
         restart",
        path.display(),
        dir.display()
    )
}

fn file_id(path: &Path) -> Option<FileId> {
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// What a directory above a resolved path is now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Above {
    /// Not there (or not readable): it has no identity to compare.
    Gone,
    /// A symbolic link: it was swapped in after the path was resolved.
    Link,
    Is(FileId),
}

/// What `path` itself is now, a link not followed.
fn above_now(path: &Path) -> Above {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => Above::Link,
        Ok(m) => Above::Is((m.dev(), m.ino())),
        Err(_) => Above::Gone,
    }
}

/// `envelope` with the identity of each of its paths as it is now, right after they were
/// resolved: Landlock grants a path only if it still names that object, so swapping a
/// granted directory (or an ancestor) for a link to somewhere wider between here and the
/// rules fails the start instead of widening the sandbox. A path that is a link now (it
/// was resolved, so it was swapped) is refused here already; one that is gone is left out.
fn with_identities(envelope: SandboxEnvelope) -> io::Result<SandboxEnvelope> {
    let mut ids = BTreeMap::new();
    for p in envelope
        .read_only
        .iter()
        .chain(&envelope.read_write)
        .chain(&envelope.socket_dirs)
        .chain(&envelope.connect_sockets)
        .chain(&envelope.log_dirs)
    {
        match std::fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => {
                return Err(cannot(
                    "path",
                    p,
                    "it became a symbolic link while it was resolved",
                ));
            }
            Ok(m) => {
                ids.insert(p.clone(), (m.dev(), m.ino()));
            }
            Err(_) => {}
        }
    }
    Ok(envelope.with_identities(ids))
}

/// What a reload, `reload-map` or a certificate load may still read and bind, fixed at
/// startup. Paths are guarded only when the sandbox can confine them: `[global.sandbox]`
/// mode other than `off` on a kernel with Landlock ABI 2 or later; ports likewise with ABI
/// 4 or later (TCP bind rules). Elsewhere (`off`, macOS, an older kernel) there is no guard
/// and reloads behave as without a sandbox.
#[derive(Debug, Clone)]
pub(crate) struct Guard {
    /// Resolved directories beneath which reading is allowed (the read-write ones included),
    /// with their identity at startup: a rule holds that directory, so a new one put in its
    /// place is not readable.
    read_dirs: Vec<(PathBuf, Option<FileId>)>,
    /// Files granted alone, with their identity at startup: a rule holds that file, so one
    /// put in its place is not readable.
    read_files: Vec<(PathBuf, Option<FileId>)>,
    /// Resolved paths beneath which writing is allowed, with their identity at startup.
    write: Vec<(PathBuf, Option<FileId>)>,
    /// Resolved socket directories.
    socket_dirs: Vec<PathBuf>,
    /// Where sockets may be connected to, with their identity at startup: a rule holds that
    /// directory. Kernels before Landlock ABI 9 do not restrict this, and a reload is held
    /// to it on them too.
    connect: Vec<(PathBuf, Option<FileId>)>,
    /// Resolved log directories, with their identity at startup: a rule holds that
    /// directory, so nothing can be made in another one, or in a new one put in its place.
    log_dirs: Vec<(PathBuf, Option<FileId>)>,
    /// The ports that may be bound; `None` when ports are not guarded.
    ports: Option<Vec<u16>>,
}

impl Guard {
    pub(crate) fn new(
        envelope: &SandboxEnvelope,
        mode: ConfigMode,
        support: SandboxSupport,
    ) -> Option<Guard> {
        if !confines(mode, support) {
            return None;
        }
        let abi = support.landlock_abi.unwrap_or(0);
        // The identity the rules were built for, when recorded.
        let id = |p: &PathBuf| envelope.identities.get(p).copied().or_else(|| file_id(p));
        let mut read_dirs = Vec::new();
        let mut read_files = Vec::new();
        for p in envelope.read_only.iter().chain(&envelope.read_write) {
            if p.is_dir() {
                read_dirs.push((p.clone(), id(p)));
            } else {
                read_files.push((p.clone(), id(p)));
            }
        }
        Some(Guard {
            read_dirs,
            read_files,
            write: envelope
                .read_write
                .iter()
                .map(|p| (p.clone(), id(p)))
                .collect(),
            socket_dirs: envelope.socket_dirs.clone(),
            connect: envelope
                .connect_sockets
                .iter()
                .map(|p| (p.clone(), id(p)))
                .collect(),
            log_dirs: envelope
                .log_dirs
                .iter()
                .map(|p| (p.clone(), id(p)))
                .collect(),
            ports: (abi >= 4).then(|| envelope.bind_ports.clone()),
        })
    }

    /// Why `config` (read from `config_path`) needs more than the envelope: one line per
    /// path or port outside it. A path that does not exist is not judged here (loading the
    /// config reports it), except the log directory: one that cannot be shown to be the
    /// directory fixed at startup is refused.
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

    /// The config file at `path` read and merged with its `conf.d` files (as loading it
    /// does), then `check_config`. A config that does not read or parse passes: loading it
    /// reports why.
    pub(crate) fn check_config_file(&self, path: &Path) -> Vec<String> {
        match anvil_config::parse_config(path) {
            Ok(config) => self.check_config(&config, path),
            Err(_) => Vec::new(),
        }
    }

    /// Why reading the file at `path` (`what`, for the message) is outside the envelope.
    pub(crate) fn check_read(&self, what: &str, path: &Path) -> Option<String> {
        self.check(what, path, Use::File)
    }

    /// Why reading the certificate directory `path`, or what its links lead to, is outside
    /// the envelope.
    pub(crate) fn check_cert_dir(&self, what: &str, path: &Path) -> Option<String> {
        self.check(what, path, Use::CertDir)
    }

    fn check(&self, what: &str, path: &Path, how: Use) -> Option<String> {
        let not_the_log_dir = || {
            format!(
                "sandbox: {what} {} is not the log directory fixed at startup; changing it \
                 takes a restart",
                path.display()
            )
        };
        // Resolved now: a link may lead elsewhere than it did at startup.
        let resolved = match resolve(path) {
            Ok(resolved) => resolved,
            // Gone, or not to be looked at: not shown to be the directory the rule holds.
            Err(_) if how == Use::LogDir => return Some(not_the_log_dir()),
            Err(_) => return None,
        };
        let outside = |verb: &str, extra: &str| {
            format!(
                "sandbox: {what} {} is outside the sandbox fixed at startup; {verb} it takes a \
                 restart (with its directory in the config's own paths or in [global.sandbox] \
                 {extra})",
                path.display()
            )
        };
        if how != Use::SocketDir
            && let Some(s) = self.socket_dirs.iter().find(|s| resolved.starts_with(s))
        {
            return Some(format!(
                "sandbox: {what} {} is inside the admin socket's directory {}, which must hold \
                 the socket alone; keep it elsewhere",
                path.display(),
                s.display()
            ));
        }
        match how {
            Use::File | Use::ExactFile => self.readable(&resolved).err().map(|why| match why {
                Denied::Outside => outside("reading", "extra_read"),
                Denied::ReplacedFile => self.replaced(what, path, &resolved),
                Denied::ReplacedDir(d) => replaced_dir(what, path, &d),
            }),
            Use::CertDir => {
                match beneath(&self.read_dirs, &resolved) {
                    Ok(()) => {}
                    Err(Denied::ReplacedDir(d)) => return Some(replaced_dir(what, path, &d)),
                    Err(_) => return Some(outside("reading", "extra_read")),
                }
                anvil_config::paths::link_targets(&resolved)
                    .into_iter()
                    .find_map(|t| {
                        let ok = if t.is_dir() {
                            beneath(&self.read_dirs, &t).is_ok()
                        } else {
                            self.readable(&t).is_ok()
                        };
                        (!ok).then(|| {
                        format!(
                            "sandbox: {what} {}: a link in it leads to {}, which is outside the \
                             sandbox fixed at startup; reading it takes a restart",
                            path.display(),
                            t.display()
                        )
                    })
                    })
            }
            Use::DirReadWrite => match beneath(&self.write, &resolved) {
                Ok(()) => None,
                Err(Denied::ReplacedDir(d)) => Some(replaced_dir(what, path, &d)),
                Err(_) => Some(outside("writing", "extra_read_write")),
            },
            Use::DirRead => match beneath(&self.read_dirs, &resolved) {
                Ok(()) => None,
                Err(Denied::ReplacedDir(d)) => Some(replaced_dir(what, path, &d)),
                Err(_) => Some(outside("reading", "extra_read")),
            },
            Use::ConnectDir => match beneath(&self.connect, &resolved) {
                Ok(()) => None,
                Err(Denied::ReplacedDir(d)) => Some(replaced_dir(what, path, &d)),
                Err(_) => Some(format!(
                    "sandbox: {what} {} is outside the sandbox fixed at startup; connecting \
                     there takes a restart",
                    path.display()
                )),
            },
            Use::SocketDir => (!self.socket_dirs.contains(&resolved)).then(|| {
                format!(
                    "sandbox: {what} {} is not the admin socket directory fixed at startup; \
                     moving the admin socket takes a restart",
                    path.display()
                )
            }),
            // The directory itself, never one beneath it, and still the one the rule holds.
            Use::LogDir => match self.log_dirs.iter().find(|(d, _)| *d == resolved) {
                Some((_, id)) if id.is_some() && *id == file_id(&resolved) => None,
                Some(_) => Some(format!(
                    "sandbox: {what} {} was replaced by a new directory since startup, and \
                     the sandbox holds the one it granted then: writing log files in the new \
                     one takes a restart",
                    path.display()
                )),
                None => Some(not_the_log_dir()),
            },
        }
    }

    /// Ok when `resolved` may be read, else why not.
    fn readable(&self, resolved: &Path) -> Result<(), Denied> {
        let in_dirs = beneath(&self.read_dirs, resolved);
        if in_dirs.is_ok() {
            return Ok(());
        }
        match self.read_files.iter().find(|(p, _)| p == resolved) {
            Some((_, id)) if *id == file_id(resolved) => Ok(()),
            Some(_) => Err(Denied::ReplacedFile),
            None => in_dirs,
        }
    }

    fn replaced(&self, what: &str, path: &Path, resolved: &Path) -> String {
        let dir = resolved.parent().unwrap_or(resolved);
        format!(
            "sandbox: {what} {} was replaced by a new file since startup, and only the file \
             itself (not its directory {}) is in the sandbox: reading the new file takes a \
             restart",
            path.display(),
            dir.display()
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use anvil_config::paths::{SHARED_SOCKET_DIRS, shared_socket_dirs};

    const ABI: SandboxSupport = SandboxSupport {
        landlock_abi: Some(10),
        seccomp: anvil_sandbox::SeccompSupport::Available,
    };

    fn loaded_from(dir: &Path, text: &str) -> LoadedConfig {
        let path = dir.join("anvil.toml");
        std::fs::write(&path, text).unwrap();
        anvil_config::load(&path).unwrap()
    }

    const LISTENERS: &str = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\", \
                             \"127.0.0.1:8080\"]\n[[listeners]]\nname = \"b\"\nbind = \
                             [\"[::1]:9443\"]\n";

    /// Named without a leading `.`: a static root beneath a hidden directory is refused.
    fn canonical_tempdir() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        (tmp, dir)
    }

    #[test]
    fn envelope_holds_config_dirs_data_files_and_ports() {
        let (_tmp, dir) = canonical_tempdir();
        let data = dir.join("data");
        std::fs::create_dir(&data).unwrap();
        std::fs::write(data.join("m.map"), "a b\n").unwrap();
        let state = dir.join("state");
        std::fs::create_dir(&state).unwrap();
        let sock = dir.join("sock");
        std::fs::create_dir(&sock).unwrap();
        let extra = dir.join("extra.pem");
        std::fs::write(&extra, "x").unwrap();
        let loaded = loaded_from(
            &dir,
            &format!(
                "[global]\nadmin_socket = {:?}\n[global.sandbox]\nextra_read = [{:?}]\n\
                 extra_read_write = [{:?}]\n[maps.m]\nfile = \"data/m.map\"\nmatch = \"exact\"\n\
                 {LISTENERS}",
                sock.join("admin.sock").display().to_string(),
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
                .chain(&e.socket_dirs)
                .all(|p| p.is_absolute()),
            "{e:?}"
        );
    }

    /// Security. Regression that fails it: `[peers]` widens the sandbox. The three files
    /// are read and the listener is bound before confinement and never again (a reload
    /// that changes them is refused), so `[peers]` must add no path and no port, and the
    /// reload guard must still pass a config with `[peers]`, with a node added too. With
    /// the files outside the config directory no granted path reaches the node's private
    /// key; under the config directory they are covered by that directory's own grant,
    /// `[peers]` or not.
    #[test]
    fn peers_add_no_path_and_no_port_to_the_envelope() {
        let (_tmp, dir) = canonical_tempdir();
        let (_tmp_keys, outside) = canonical_tempdir();
        let inside = dir.join("peers");
        std::fs::create_dir(&inside).unwrap();
        for keys in [&outside, &inside] {
            for f in ["edge-a.crt", "edge-a.key", "ca.crt"] {
                std::fs::write(keys.join(f), "x").unwrap();
            }
        }
        let peers = |keys: &Path, nodes: &str| {
            let k = keys.display();
            format!(
                "{LISTENERS}[peers]\nname = \"edge-a\"\nbind = \"127.0.0.1:7946\"\n\
                 cert = \"{k}/edge-a.crt\"\nkey = \"{k}/edge-a.key\"\nca = \"{k}/ca.crt\"\n\
                 [peers.nodes.edge-b]\naddr = \"127.0.0.1:7947\"\n{nodes}"
            )
        };
        let without = build_envelope(&loaded_from(&dir, LISTENERS)).unwrap();
        for keys in [&outside, &inside] {
            let loaded = loaded_from(&dir, &peers(keys, ""));
            assert!(loaded.config.peers.is_some());
            let with = build_envelope(&loaded).unwrap();
            assert_eq!(with.read_only, without.read_only);
            assert_eq!(with.read_write, without.read_write);
            assert_eq!(with.socket_dirs, without.socket_dirs);
            assert_eq!(with.connect_sockets, without.connect_sockets);
            assert_eq!(with.bind_ports, without.bind_ports);
            // Only the config directory's grant can reach a key, and only one below it.
            let covered = with.read_only.iter().any(|p| keys.starts_with(p));
            assert_eq!(covered, *keys == inside, "{with:?}");
            // A reload of the same config, or with a node added, needs nothing more.
            let guard = Guard::new(&with, ConfigMode::Enforce, ABI).unwrap();
            let path = dir.join("anvil.toml");
            assert_eq!(guard.check_config_file(&path), Vec::<String>::new());
            let more = peers(keys, "[peers.nodes.edge-c]\naddr = \"127.0.0.1:7948\"\n");
            loaded_from(&dir, &more);
            assert_eq!(guard.check_config_file(&path), Vec::<String>::new());
        }
    }

    /// Regression: a relative `[handlers.static_files]` root was granted relative to the
    /// working directory, while the handler (and every other relative config path) uses the
    /// config file's directory.
    #[test]
    fn a_relative_static_root_is_granted_from_the_config_directory() {
        let (_tmp, dir) = canonical_tempdir();
        let conf = dir.join("conf");
        std::fs::create_dir(&conf).unwrap();
        let www = dir.join("www");
        std::fs::create_dir(&www).unwrap();
        let path = conf.join("anvil.toml");
        std::fs::write(
            &path,
            format!("[handlers.static_files.w]\nroot = \"../www\"\n{LISTENERS}"),
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        let e = build_envelope(&loaded).unwrap();
        assert!(e.read_only.contains(&www), "{e:?}");
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        // The guard judges the config as `parse_config` resolves it (the root once).
        assert!(guard.check_config_file(&path).is_empty());
        let parsed = anvil_config::parse_config(&path).unwrap();
        let (needs, _) = needs(&parsed, &path);
        assert!(needs.iter().any(|n| n.path == www), "{needs:?}");
    }

    /// Regression: the reload guard judged the main config file alone, so a list (or map,
    /// or static root) a `conf.d` file added outside the sandbox was not named as outside
    /// it; the load then failed on a bare permission error instead.
    #[cfg(unix)]
    #[test]
    fn the_reload_guard_judges_the_config_merged_with_conf_d() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, dir) = canonical_tempdir();
        let conf = dir.join("conf");
        std::fs::create_dir(&conf).unwrap();
        let path = conf.join("anvil.toml");
        std::fs::write(&path, LISTENERS).unwrap();
        let e = build_envelope(&anvil_config::load(&path).unwrap()).unwrap();
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        assert!(guard.check_config_file(&path).is_empty());

        let outside = tempfile::tempdir().unwrap();
        let list = outside.path().join("x.list");
        std::fs::write(&list, "a.test\n").unwrap();
        let confd = conf.join("conf.d");
        std::fs::create_dir(&confd).unwrap();
        std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o755)).unwrap();
        let member = confd.join("x.toml");
        std::fs::write(
            &member,
            format!(
                "[lists.x]\nfile = {:?}\nkind = \"host\"\n",
                list.display().to_string()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&member, std::fs::Permissions::from_mode(0o644)).unwrap();
        let refused = guard.check_config_file(&path);
        assert!(
            refused.iter().any(|r| r.contains("list \"x\" file")),
            "{refused:?}"
        );
    }

    /// A `conf.d` directory with mode 755 holding `files` (name, text), each mode 644.
    #[cfg(unix)]
    fn confd(dir: &Path, files: &[(&str, &str)]) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let confd = dir.join("conf.d");
        std::fs::create_dir_all(&confd).unwrap();
        std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o755)).unwrap();
        for (name, text) in files {
            let f = confd.join(name);
            std::fs::write(&f, text).unwrap();
            std::fs::set_permissions(&f, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        confd
    }

    /// Regression (B1): with the config file's directory not granted (it was directly in a
    /// broad directory), every reload found `conf.d` unreadable (and before B1 took it for
    /// absent, dropping its rules). `conf.d` is granted read-only on its own. Since ruling
    /// R7 a config file directly in a fixed broad directory has no `conf.d` at all, but one
    /// directly in `$HOME` (broad for the sandbox only) does: that is this case, with the
    /// `plan` broad list keeping the config file's directory out of the grant.
    #[cfg(unix)]
    #[test]
    fn conf_d_beside_a_config_in_a_broad_directory_is_granted() {
        let (_tmp, dir) = canonical_tempdir();
        let confd = confd(
            &dir,
            &[(
                "a.toml",
                "[[sites.a.rules]]\nthen = [{ respond = { status = 200 } }]\n",
            )],
        );
        let loaded = loaded_from(&dir, LISTENERS);
        let p = plan(&loaded, std::slice::from_ref(&dir)).unwrap();
        assert!(p.envelope.read_only.contains(&confd), "{:?}", p.envelope);
        assert!(!p.envelope.read_only.contains(&dir), "{:?}", p.envelope);
    }

    /// Regression (B1): a `conf.d` that is a link to a directory elsewhere, or a member that
    /// is a link to a file elsewhere, was not granted, so a reload could not read it.
    #[cfg(unix)]
    #[test]
    fn a_linked_conf_d_and_a_linked_member_are_granted() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, dir) = canonical_tempdir();
        let (_real_tmp, real) = canonical_tempdir();
        let real_confd = confd(
            &real,
            &[(
                "a.toml",
                "[[sites.a.rules]]\nthen = [{ respond = { status = 200 } }]\n",
            )],
        );
        let (_m_tmp, elsewhere) = canonical_tempdir();
        let target = elsewhere.join("b.toml");
        std::fs::write(
            &target,
            "[[sites.b.rules]]\nthen = [{ respond = { status = 200 } }]\n",
        )
        .unwrap();
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, real_confd.join("b.toml")).unwrap();
        let conf = dir.join("conf");
        std::fs::create_dir(&conf).unwrap();
        std::os::unix::fs::symlink(&real_confd, conf.join("conf.d")).unwrap();
        let loaded = loaded_from(&conf, LISTENERS);
        assert_eq!(loaded.config.sites.len(), 2);
        let e = build_envelope(&loaded).unwrap();
        assert!(e.read_only.contains(&real_confd), "{e:?}");
        // The linked member's file alone, never the directory it sits in.
        assert!(e.read_only.contains(&target), "{e:?}");
        assert!(!e.read_only.contains(&elsewhere), "{e:?}");
        // And the reload guard passes the same config.
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        assert!(
            guard.check_config_file(&conf.join("anvil.toml")).is_empty(),
            "{:?}",
            guard.check_config_file(&conf.join("anvil.toml"))
        );
    }

    /// Regression (fix round 1): every `conf.d` member had its own grant, a member that is a
    /// link granted the whole directory its target sits in, and a member directly in
    /// `conf.d` (already covered by the `conf.d` grant) was granted again. Only a linked
    /// member needs a grant, and only for its file.
    #[cfg(unix)]
    #[test]
    fn only_a_linked_conf_d_member_is_granted_and_only_its_file() {
        let (_tmp, dir) = canonical_tempdir();
        let confd = confd(
            &dir,
            &[(
                "a.toml",
                "[[sites.a.rules]]\nthen = [{ respond = { status = 200 } }]\n",
            )],
        );
        let (_m_tmp, elsewhere) = canonical_tempdir();
        let target = elsewhere.join("b.toml");
        std::fs::write(
            &target,
            "[[sites.b.rules]]\nthen = [{ respond = { status = 200 } }]\n",
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        }
        std::os::unix::fs::symlink(&target, confd.join("b.toml")).unwrap();
        let loaded = loaded_from(&dir, LISTENERS);
        assert_eq!(loaded.config.sites.len(), 2);
        let (needs, _) = needs(&loaded.config, &loaded.config_path);
        let members: Vec<&PathBuf> = needs
            .iter()
            .filter(|n| n.what.contains("conf.d file"))
            .map(|n| &n.path)
            .collect();
        assert_eq!(members, vec![&confd.join("b.toml")], "{needs:?}");
        let p = plan(&loaded, &[]).unwrap();
        assert!(p.envelope.read_only.contains(&target), "{:?}", p.envelope);
        assert!(
            !p.envelope.read_only.contains(&elsewhere),
            "{:?}",
            p.envelope
        );
    }

    /// A `conf.d` link to a broad directory is refused, never granted whole.
    #[cfg(unix)]
    #[test]
    fn a_conf_d_link_to_a_broad_directory_is_refused() {
        let (_tmp, dir) = canonical_tempdir();
        let (_b_tmp, broad) = canonical_tempdir();
        std::os::unix::fs::symlink(&broad, dir.join("conf.d")).unwrap();
        let loaded = loaded_from(&dir, LISTENERS);
        let e = plan(&loaded, std::slice::from_ref(&broad)).err().unwrap();
        assert!(e.to_string().contains("conf.d"), "{e}");
        assert!(e.to_string().contains("too broad"), "{e}");
    }

    /// Regression: the admin socket's directory granted read-write, so a socket in
    /// `/etc/anvil` (beside the config and credentials) or `/run` made all of it writable.
    #[test]
    fn admin_socket_directory_is_a_socket_directory_only() {
        let (_tmp, dir) = canonical_tempdir();
        let loaded = loaded_from(
            &dir,
            &format!(
                "[global]\nadmin_socket = {:?}\n{LISTENERS}",
                dir.join("admin.sock").display().to_string()
            ),
        );
        let e = build_envelope(&loaded).unwrap();
        assert_eq!(e.socket_dirs, std::slice::from_ref(&dir), "{e:?}");
        assert!(
            !e.read_write
                .iter()
                .any(|p| dir.starts_with(p) || p.starts_with(&dir)),
            "{e:?}"
        );
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        assert!(guard.check("x", &dir, Use::SocketDir).is_none());
        // Writing there is not allowed: the directory is not in `write`.
        assert!(guard.check("x", &dir, Use::DirReadWrite).is_some());
    }

    /// Regression: `/` granted as a directory (an admin socket, store or extra path at `/`).
    #[test]
    fn root_is_never_a_directory_in_the_envelope() {
        let (_tmp, dir) = canonical_tempdir();
        let mut loaded = loaded_from(&dir, LISTENERS);
        loaded.config.global.admin_socket = Some("/admin.sock".into());
        let e = plan(&loaded, &[]).err().unwrap();
        assert!(e.to_string().contains("/ is never granted"), "{e}");
        let mut loaded = loaded_from(&dir, LISTENERS);
        loaded.config.global.sandbox.extra_read = vec!["/".into()];
        assert!(plan(&loaded, &[]).is_err());
    }

    /// Regression: a file directly in a broad directory (`/etc`, `/root`, the home
    /// directory) granting that whole directory. The broad set is the test's own directory.
    #[test]
    fn a_file_in_a_broad_directory_is_granted_alone_with_a_warning() {
        let (_tmp, dir) = canonical_tempdir();
        let broad = dir.join("etc");
        std::fs::create_dir(&broad).unwrap();
        let map = broad.join("m.map");
        std::fs::write(&map, "a b\n").unwrap();
        // The config elsewhere, so its own directory does not cover the map's.
        let (_conf_tmp, conf) = canonical_tempdir();
        let loaded = loaded_from(
            &conf,
            &format!(
                "[maps.m]\nfile = {:?}\nmatch = \"exact\"\n{LISTENERS}",
                map.display().to_string()
            ),
        );
        let p = plan(&loaded, std::slice::from_ref(&broad)).unwrap();
        assert!(p.envelope.read_only.contains(&map), "{:?}", p.envelope);
        assert!(!p.envelope.read_only.contains(&broad), "{:?}", p.envelope);
        assert_eq!(p.warnings.len(), 1, "{:?}", p.warnings);
        assert!(p.warnings[0].contains("only the file"), "{:?}", p.warnings);
        // A reload after the file was replaced (a new inode) is refused, saying why.
        let guard = Guard::new(&p.envelope, ConfigMode::Enforce, ABI).unwrap();
        assert!(guard.check_read("map", &map).is_none());
        let new = broad.join("m.map.new");
        std::fs::write(&new, "a c\n").unwrap();
        std::fs::rename(&new, &map).unwrap();
        let why = guard.check_read("map", &map).unwrap();
        assert!(why.contains("was replaced"), "{why}");
        // A sibling stays outside.
        let sibling = broad.join("other.map");
        std::fs::write(&sibling, "a b\n").unwrap();
        assert!(
            guard
                .check_read("map", &sibling)
                .unwrap()
                .contains("outside")
        );
    }

    /// A synthetic certbot layout: `live/<name>/*.pem` link into `archive/<name>/`.
    fn certbot(dir: &Path) -> (PathBuf, PathBuf) {
        let live = dir.join("le/live");
        let archive = dir.join("le/archive/a.test");
        std::fs::create_dir_all(live.join("a.test")).unwrap();
        std::fs::create_dir_all(&archive).unwrap();
        for f in ["fullchain", "privkey"] {
            std::fs::write(archive.join(format!("{f}1.pem")), "x").unwrap();
            std::os::unix::fs::symlink(
                format!("../../archive/a.test/{f}1.pem"),
                live.join(format!("a.test/{f}.pem")),
            )
            .unwrap();
        }
        (live, archive)
    }

    fn tls_config(cert_dir: &Path) -> String {
        format!(
            "[tls]\ncert_dir = {:?}\n[[listeners]]\nname = \"t\"\nbind = [\"127.0.0.1:0\"]\n\
             tls = \"auto\"\n",
            cert_dir.display().to_string()
        )
    }

    /// Regression: only `cert_dir` itself in the envelope, so with Landlock reading a
    /// certbot `live` link (into `archive`) fails with a bare EACCES on every reload.
    #[test]
    fn cert_dir_link_targets_are_in_the_envelope_and_the_guard() {
        let (_tmp, dir) = canonical_tempdir();
        let (live, archive) = certbot(&dir);
        // The config elsewhere, so its own directory does not cover the certificates.
        let (_conf_tmp, conf) = canonical_tempdir();
        let loaded = loaded_from(&conf, &tls_config(&live));
        let e = build_envelope(&loaded).unwrap();
        assert!(e.read_only.contains(&live), "{e:?}");
        assert!(e.read_only.contains(&archive), "{e:?}");
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        assert!(guard.check_cert_dir("store", &live).is_none());
        // Renewal: a new file in the same archive directory, the link moved to it.
        std::fs::write(archive.join("fullchain2.pem"), "y").unwrap();
        let link = live.join("a.test/fullchain.pem");
        std::fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink("../../archive/a.test/fullchain2.pem", &link).unwrap();
        assert!(guard.check_cert_dir("store", &live).is_none());
        // A new name whose archive directory did not exist at startup: refused, saying so.
        let new_archive = dir.join("le/archive/b.test");
        std::fs::create_dir_all(&new_archive).unwrap();
        std::fs::write(new_archive.join("fullchain1.pem"), "x").unwrap();
        std::fs::create_dir_all(live.join("b.test")).unwrap();
        std::os::unix::fs::symlink(
            "../../archive/b.test/fullchain1.pem",
            live.join("b.test/fullchain.pem"),
        )
        .unwrap();
        let why = guard.check_cert_dir("store", &live).unwrap();
        assert!(why.contains("a link in it leads to"), "{why}");
        assert!(why.contains("b.test"), "{why}");
        // The reload check of a config naming that store says the same.
        let cfg = anvil_config::parse_str(&tls_config(&live), &loaded.config_path).unwrap();
        assert_eq!(guard.check_config(&cfg, &loaded.config_path).len(), 1);
    }

    /// Regression: an entry of `cert_dir` that is itself a link to a directory
    /// (`a.test -> .../live/a.test`) granted, but the links inside it (into `archive/`) not
    /// followed, so reading the certificates fails under Landlock and the guard passes.
    #[test]
    fn cert_dir_entry_linking_to_a_directory_is_followed() {
        let (_tmp, dir) = canonical_tempdir();
        let (live, archive) = certbot(&dir);
        let certs = dir.join("certs");
        std::fs::create_dir(&certs).unwrap();
        std::os::unix::fs::symlink(live.join("a.test"), certs.join("a.test")).unwrap();
        let (_conf_tmp, conf) = canonical_tempdir();
        let loaded = loaded_from(&conf, &tls_config(&certs));
        let e = build_envelope(&loaded).unwrap();
        assert!(e.read_only.contains(&archive), "{e:?}");
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        assert!(guard.check_cert_dir("store", &certs).is_none());
        // A new name behind a linked entry, into an archive directory not granted: refused.
        let other = dir.join("le/archive/c.test");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("fullchain1.pem"), "x").unwrap();
        let link = live.join("a.test/chain.pem");
        std::os::unix::fs::symlink(other.join("fullchain1.pem"), &link).unwrap();
        let why = guard.check_cert_dir("store", &certs).unwrap();
        assert!(why.contains("c.test"), "{why}");
    }

    /// Regression: a config or data file reached through a link (a Kubernetes ConfigMap's
    /// `anvil.toml -> ..data/anvil.toml`, `current -> releases/N`) whose reload is refused
    /// once the link is re-pointed, because only the first target's directory was granted.
    #[test]
    fn a_repointed_link_stays_inside() {
        let (_tmp, dir) = canonical_tempdir();
        let cm = dir.join("cm");
        std::fs::create_dir_all(cm.join("..v1")).unwrap();
        std::fs::create_dir_all(cm.join("..v2")).unwrap();
        std::fs::write(cm.join("..v1/m.map"), "a b\n").unwrap();
        std::fs::write(cm.join("..v2/m.map"), "a c\n").unwrap();
        std::os::unix::fs::symlink("..v1", cm.join("..data")).unwrap();
        std::os::unix::fs::symlink("..data/m.map", cm.join("m.map")).unwrap();
        let app = dir.join("app");
        std::fs::create_dir_all(app.join("releases/1")).unwrap();
        std::fs::create_dir_all(app.join("releases/2")).unwrap();
        std::fs::write(app.join("releases/1/l.list"), "a.test\n").unwrap();
        std::fs::write(app.join("releases/2/l.list"), "b.test\n").unwrap();
        std::os::unix::fs::symlink("releases/1", app.join("current")).unwrap();
        let (_conf_tmp, conf) = canonical_tempdir();
        let loaded = loaded_from(
            &conf,
            &format!(
                "[maps.m]\nfile = {:?}\nmatch = \"exact\"\n[lists.l]\nfile = {:?}\nkind = \
                 \"host\"\n{LISTENERS}",
                cm.join("m.map").display().to_string(),
                app.join("current/l.list").display().to_string()
            ),
        );
        let e = build_envelope(&loaded).unwrap();
        assert!(e.read_only.contains(&cm), "{e:?}");
        assert!(e.read_only.contains(&app), "{e:?}");
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        // Both links re-pointed, as a ConfigMap update and a deploy do.
        std::fs::remove_file(cm.join("..data")).unwrap();
        std::os::unix::fs::symlink("..v2", cm.join("..data")).unwrap();
        std::fs::remove_file(app.join("current")).unwrap();
        std::os::unix::fs::symlink("releases/2", app.join("current")).unwrap();
        assert!(guard.check_read("map", &cm.join("m.map")).is_none());
        assert!(
            guard
                .check_read("list", &app.join("current/l.list"))
                .is_none()
        );
    }

    /// Regression: a file need resolving to `/` granted (as a file or a directory).
    #[test]
    fn a_file_resolving_to_root_is_refused() {
        let (_tmp, dir) = canonical_tempdir();
        std::fs::write(dir.join("m.map"), "a b\n").unwrap();
        let mut loaded = loaded_from(
            &dir,
            &format!("[maps.m]\nfile = \"m.map\"\nmatch = \"exact\"\n{LISTENERS}"),
        );
        loaded.config.maps.get_mut("m").unwrap().file = "/".into();
        let e = plan(&loaded, &[]).err().unwrap();
        assert!(e.to_string().contains("/ is never granted"), "{e}");
    }

    /// Regression: an admin socket directory that is shared (`/run`, `/tmp`, `/etc`, ...)
    /// or that holds the config or other files anvil uses, where the socket directory's
    /// rights (remove, make, rename beneath it) reach files that are not the socket's.
    #[test]
    fn admin_socket_directory_must_be_dedicated() {
        let (_tmp, dir) = canonical_tempdir();
        let sock = dir.join("sock");
        std::fs::create_dir(&sock).unwrap();
        let admin = |p: &Path| {
            format!(
                "[global]\nadmin_socket = {:?}\n{LISTENERS}",
                p.join("admin.sock").display().to_string()
            )
        };
        // Dedicated: fine.
        let e = build_envelope(&loaded_from(&dir, &admin(&sock))).unwrap();
        assert!(dedicated_socket_dirs(&e, &[]).is_ok());
        // Shared: refused, pointing at a dedicated directory.
        let why = dedicated_socket_dirs(&e, std::slice::from_ref(&sock)).unwrap_err();
        assert!(why.to_string().contains("shared"), "{why}");
        assert!(why.to_string().contains("/run/anvil"), "{why}");
        // Beside the config: refused, naming what it holds.
        let e = build_envelope(&loaded_from(&dir, &admin(&dir))).unwrap();
        let why = dedicated_socket_dirs(&e, &[]).unwrap_err();
        assert!(why.to_string().contains("also holds"), "{why}");
        // The guard refuses a reload that puts a file anvil reads into it.
        let e = build_envelope(&loaded_from(&dir, &admin(&sock))).unwrap();
        let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
        std::fs::write(sock.join("m.map"), "a b\n").unwrap();
        let why = guard.check_read("map", &sock.join("m.map")).unwrap();
        assert!(why.contains("admin socket's directory"), "{why}");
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

    /// A canonical directory beside this test binary, so under the target directory.
    fn built_tempdir() -> (tempfile::TempDir, PathBuf) {
        let exe = std::env::current_exe().unwrap();
        let tmp = tempfile::tempdir_in(exe.parent().unwrap()).unwrap();
        let dir = std::fs::canonicalize(tmp.path()).unwrap();
        (tmp, dir)
    }

    fn pays_through(socket: &Path) -> String {
        format!(
            "[x402]\npay_to = \"0x{}\"\nfacilitator = \"unix:{}\"\n",
            "0".repeat(40),
            socket.display()
        )
    }

    /// Regression: the payment helper's directory granted more than connecting (anvil could
    /// then read or replace what is there), or its socket alone, which a restarted helper
    /// makes anew.
    #[test]
    fn the_payment_helpers_directory_is_a_connect_grant_only() {
        let (_tmp, dir) = built_tempdir();
        let conf = dir.join("conf");
        let pay = dir.join("pay");
        std::fs::create_dir(&conf).unwrap();
        std::fs::create_dir(&pay).unwrap();
        // The socket is not there: a helper that is down does not stop anvil.
        let text = format!("{}{LISTENERS}", pays_through(&pay.join("pay.sock")));
        let e = build_envelope(&loaded_from(&conf, &text)).unwrap();
        assert!(e.connect_sockets.contains(&pay), "{e:?}");
        let others = e.read_only.iter().chain(&e.read_write);
        let others = others.chain(&e.socket_dirs).chain(&e.log_dirs);
        for p in others {
            assert!(!p.starts_with(&pay) && !pay.starts_with(p), "{e:?}");
        }
    }

    /// Regression: a directory that is not there passed over, so that anvil starts, is
    /// confined, and can never reach the helper.
    #[test]
    fn a_missing_payment_helper_directory_stops_the_start() {
        let (_tmp, dir) = built_tempdir();
        let text = format!("{}{LISTENERS}", pays_through(&dir.join("gone/pay.sock")));
        let why = build_envelope(&loaded_from(&dir, &text))
            .unwrap_err()
            .to_string();
        assert!(why.contains("[x402] facilitator socket"), "{why}");
    }

    /// Regression: a reload that moves payments to a socket the confined process cannot
    /// reach, taken: every sale would then fail.
    #[test]
    fn guard_refuses_a_payment_helper_outside_the_envelope() {
        let (_tmp, dir) = built_tempdir();
        let conf = dir.join("conf");
        let pay = dir.join("pay");
        let other = dir.join("other");
        for d in [&conf, &pay, &other] {
            std::fs::create_dir(d).unwrap();
        }
        let refused = |guard: &Guard, path: &Path, socket: &Path| {
            let text = format!("{}{LISTENERS}", pays_through(socket));
            let config = anvil_config::parse_str(&text, path).unwrap();
            guard.check_config(&config, path)
        };
        let (without, path) = guard_for(&conf, "");
        let why = refused(&without, &path, &pay.join("pay.sock"));
        assert_eq!(why.len(), 1, "{why:?}");
        assert!(why[0].contains("takes a restart"), "{why:?}");
        let (with, path) = guard_for(&conf, &pays_through(&pay.join("pay.sock")));
        assert!(refused(&with, &path, &pay.join("pay.sock")).is_empty());
        assert!(refused(&with, &path, &pay.join("another.sock")).is_empty());
        assert_eq!(refused(&with, &path, &other.join("pay.sock")).len(), 1);
        // A new directory in its place is not the one the rule holds.
        std::fs::remove_dir(&pay).unwrap();
        std::fs::create_dir(dir.join("kept-inode")).unwrap();
        std::fs::create_dir(&pay).unwrap();
        let why = refused(&with, &path, &pay.join("pay.sock"));
        assert_eq!(why.len(), 1, "{why:?}");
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

    /// Regression: a granted directory replaced by a new one at the same path (renamed
    /// away, made again) passes the path check, and the reload then fails with a bare
    /// "Permission denied" from Landlock (its rule holds the old directory) instead of
    /// this diagnostic. Also with `envelope.identities` recorded (as `confine` does): the
    /// identity the rule was built for is the one compared.
    #[test]
    fn a_replaced_directory_is_refused_with_the_sandbox_diagnostic() {
        let (_tmp, root) = canonical_tempdir();
        let cfg = root.join("cfg");
        let data = root.join("data");
        std::fs::create_dir(&cfg).unwrap();
        std::fs::create_dir(&data).unwrap();
        let map = data.join("m.map");
        std::fs::write(&map, "a b\n").unwrap();
        let text = format!(
            "[maps.m]\nfile = {:?}\nmatch = \"exact\"\n{LISTENERS}",
            map.display().to_string()
        );
        let loaded = loaded_from(&cfg, &text);
        for recorded in [false, true] {
            let mut e = build_envelope(&loaded).unwrap();
            if recorded {
                e = with_identities(e).unwrap();
                assert!(e.identities.contains_key(&data), "{e:?}");
            }
            let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
            let config = anvil_config::parse_str(&text, &loaded.config_path).unwrap();
            assert!(guard.check_config(&config, &loaded.config_path).is_empty());
            std::fs::rename(&data, root.join("data.old")).unwrap();
            std::fs::create_dir(&data).unwrap();
            std::fs::write(&map, "a c\n").unwrap();
            let refused = guard.check_config(&config, &loaded.config_path);
            assert_eq!(refused.len(), 1, "{refused:?}");
            assert!(
                refused[0].contains("was replaced by a new one"),
                "{refused:?}"
            );
            assert!(
                refused[0].contains(&data.display().to_string()),
                "{refused:?}"
            );
            // Put back for the next round.
            std::fs::remove_file(&map).unwrap();
            std::fs::remove_dir(&data).unwrap();
            std::fs::rename(root.join("data.old"), &data).unwrap();
        }
    }

    /// Regression: an envelope path that is a link by the time identities are recorded
    /// (swapped after it was resolved) is granted.
    #[test]
    fn a_path_swapped_for_a_link_is_refused() {
        let (_tmp, root) = canonical_tempdir();
        let granted = root.join("granted");
        std::fs::create_dir(&granted).unwrap();
        let e = SandboxEnvelope::new(vec![granted.clone()], Vec::new(), Vec::new());
        let ids = with_identities(e.clone()).unwrap().identities;
        assert!(ids.contains_key(&granted));
        std::fs::remove_dir(&granted).unwrap();
        std::os::unix::fs::symlink("/", &granted).unwrap();
        let err = with_identities(e).unwrap_err().to_string();
        assert!(err.contains(&granted.display().to_string()), "{err}");
        assert!(err.contains("symbolic link"), "{err}");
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
            seccomp: anvil_sandbox::SeccompSupport::Available,
        };
        assert!(Guard::new(&e, ConfigMode::Off, ABI).is_none());
        assert!(Guard::new(&e, ConfigMode::Enforce, with(None)).is_none());
        assert!(Guard::new(&e, ConfigMode::Enforce, with(Some(1))).is_none());
        let paths_only = Guard::new(&e, ConfigMode::BestEffort, with(Some(3))).unwrap();
        assert!(paths_only.ports.is_none());
        let both = Guard::new(&e, ConfigMode::Enforce, with(Some(4))).unwrap();
        assert_eq!(both.ports, Some(vec![80]));
    }

    const NO_SANDBOX: SandboxSupport = SandboxSupport {
        landlock_abi: None,
        seccomp: anvil_sandbox::SeccompSupport::Absent,
    };

    /// Regression: the preview silent about (or passing) a config a start refuses where
    /// the sandbox confines, or reporting a refusal where it does not.
    #[test]
    fn preview_reports_a_refused_start_as_startup_would() {
        let (_tmp, dir) = canonical_tempdir();
        let loaded = loaded_from(
            &dir,
            &format!(
                "[global]\nadmin_socket = {:?}\n{LISTENERS}",
                dir.join("admin.sock").display().to_string()
            ),
        );
        let refused = preview_with(&loaded, LANDLOCK_ONLY).join("\n");
        let startup = startup_plan(&loaded, LANDLOCK_ONLY, None, false)
            .err()
            .unwrap();
        assert!(
            refused.contains(&format!("anvil run would stop with: {startup}")),
            "{refused}"
        );
        assert!(refused.contains("a directory of its own"), "{refused}");
        assert!(!refused.contains("would log"), "{refused}");
        let fine = preview_with(&loaded, NO_SANDBOX).join("\n");
        assert!(!fine.contains("would stop"), "{fine}");
        assert!(fine.contains("Landlock skipped"), "{fine}");
        assert!(fine.contains("NOT enforced here"), "{fine}");
    }

    /// Landlock to preview on any platform (a preview applies nothing). No seccomp: its
    /// allowlist exists in Linux builds only.
    const LANDLOCK_ONLY: SandboxSupport = SandboxSupport {
        landlock_abi: Some(10),
        seccomp: anvil_sandbox::SeccompSupport::Absent,
    };

    /// Regression: a seccomp that an outer filter denies (a failed start in enforce) shown
    /// as an ordinary skip.
    #[test]
    fn preview_reports_a_blocked_seccomp() {
        let (_tmp, dir) = canonical_tempdir();
        let loaded = loaded_from(&dir, LISTENERS);
        let blocked = SandboxSupport {
            landlock_abi: None,
            seccomp: anvil_sandbox::SeccompSupport::Blocked { errno: 1 },
        };
        let text = preview_with(&loaded, blocked).join("\n");
        assert!(
            text.contains("anvil run would stop with: sandbox: cannot apply seccomp"),
            "{text}"
        );
    }

    /// Regression: the preview failing on the ACME store `anvil run` creates before it
    /// builds the envelope, creating it itself, or startup planning accepting it missing.
    #[test]
    fn preview_allows_a_store_that_run_creates() {
        let (_tmp, dir) = canonical_tempdir();
        let store = dir.join("state/store");
        let loaded = loaded_from(
            &dir,
            &format!(
                "[upstreams.u]\nservers = [\"127.0.0.1:9\"]\n[sites.s]\nupstream = \"u\"\n\
                 [acme]\nemail = \"a@example.com\"\nstore = {:?}\n[[listeners]]\nname = \
                 \"h\"\nbind = [\"127.0.0.1:8443\"]\ntls = \"auto\"\n\
                 default_site = \"s\"\n",
                store.display().to_string()
            ),
        );
        let text = preview_with(&loaded, LANDLOCK_ONLY).join("\n");
        assert!(
            text.contains(&format!(
                "{}  (does not exist yet: anvil run creates it)",
                store.display()
            )),
            "{text}"
        );
        assert!(!dir.join("state").exists(), "the preview created the store");
        assert!(startup_plan(&loaded, LANDLOCK_ONLY, None, false).is_err());
    }

    /// Regression: the preview listing paths without their rights category, or without
    /// why a link or a file in a broad directory is granted as it is.
    #[test]
    fn preview_lists_rights_links_and_single_files() {
        let (_tmp, dir) = canonical_tempdir();
        let conf = dir.join("conf");
        let releases = dir.join("releases");
        std::fs::create_dir(&conf).unwrap();
        std::fs::create_dir(&releases).unwrap();
        std::fs::write(releases.join("m.map"), "a b\n").unwrap();
        std::os::unix::fs::symlink(releases.join("m.map"), conf.join("m.map")).unwrap();
        let sock = dir.join("sock");
        std::fs::create_dir(&sock).unwrap();
        let loaded = loaded_from(
            &conf,
            &format!(
                "[global]\nadmin_socket = {:?}\n[maps.m]\nfile = \"m.map\"\nmatch = \
                 \"exact\"\n{LISTENERS}",
                sock.join("admin.sock").display().to_string()
            ),
        );
        let text = preview_with(&loaded, LANDLOCK_ONLY).join("\n");
        for want in [
            "mode: enforce".to_string(),
            "this host: Landlock ABI 10; no seccomp (".to_string(),
            "info sandbox: Landlock applied (".to_string(),
            "envelope Landlock would enforce:".to_string(),
            format!(
                "directory {}  (holds a link on the way to map",
                conf.display()
            ),
            format!("directory {}\n", releases.display()),
            "admin socket directories (socket rights only) (1):".to_string(),
            format!("directory {}", sock.display()),
            "TCP bind ports: 0 (any ephemeral port), 8080, 9443".to_string(),
            "starts as root (uid 0)".to_string(),
        ] {
            assert!(text.contains(&want), "missing {want:?} in\n{text}");
        }
        let plan = plan(&loaded, std::slice::from_ref(&releases)).unwrap();
        let alone = envelope_lines(&plan, true).join("\n");
        assert!(
            alone.contains(&format!("file only {}", releases.join("m.map").display())),
            "{alone}"
        );
        assert!(plan.warnings[0].contains("only the file itself"));
    }

    /// Regression: `/var`, `/opt`, `/srv` or `/usr` accepted as the admin socket's directory
    /// where the sandbox confines (socket rights over the whole tree). The envelope holds
    /// that directory alone, so only the shared list can refuse it (not "also holds").
    #[test]
    fn wide_system_directories_are_shared_socket_directories() {
        for d in ["/var", "/opt", "/srv", "/usr"] {
            assert!(SHARED_SOCKET_DIRS.contains(&d), "{d} not in the list");
            let Ok(dir) = std::fs::canonicalize(d) else {
                continue;
            };
            let e = SandboxEnvelope::new(Vec::new(), Vec::new(), Vec::new())
                .with_socket_dirs(vec![dir.clone()]);
            let why = dedicated_socket_dirs(&e, &shared_socket_dirs()).unwrap_err();
            assert!(
                why.to_string().contains("is a shared directory"),
                "{d}: {why}"
            );
        }
    }

    /// Regression: a `[tls] cert_dir` entry linking to a broad directory (`/etc`) granting
    /// all of it read-only (and what its own links lead to) where the sandbox confines.
    #[test]
    fn a_cert_dir_link_to_a_broad_directory_is_refused_where_confined() {
        let (_tmp, dir) = canonical_tempdir();
        let certs = dir.join("certs");
        std::fs::create_dir(&certs).unwrap();
        std::os::unix::fs::symlink("/etc", certs.join("a.test")).unwrap();
        let (_conf_tmp, conf) = canonical_tempdir();
        let loaded = loaded_from(&conf, &tls_config(&certs));
        let why = startup_plan(&loaded, LANDLOCK_ONLY, None, false)
            .err()
            .unwrap()
            .to_string();
        let etc = std::fs::canonicalize("/etc").unwrap();
        assert!(why.contains("[tls] cert_dir"), "{why}");
        assert!(
            why.contains(&format!("leads to {}", etc.display())),
            "{why}"
        );
        assert!(why.contains("too broad"), "{why}");
        // The preview says the same; where nothing confines, the start goes on.
        let text = preview_with(&loaded, LANDLOCK_ONLY).join("\n");
        assert!(
            text.contains(&format!("anvil run would stop with: {why}")),
            "{text}"
        );
        assert!(startup_plan(&loaded, NO_SANDBOX, None, false).is_ok());
        let mut off = loaded.clone();
        off.config.global.sandbox.mode = ConfigMode::Off;
        assert!(startup_plan(&off, LANDLOCK_ONLY, None, false).is_ok());
        // A link one level down (inside an entry) is refused too.
        std::fs::remove_file(certs.join("a.test")).unwrap();
        std::fs::create_dir(certs.join("a.test")).unwrap();
        std::os::unix::fs::symlink("/etc", certs.join("a.test/etc")).unwrap();
        assert!(startup_plan(&loaded, LANDLOCK_ONLY, None, false).is_err());
    }

    /// A config in `<dir>/conf` whose site `a` logs to `<dir>/<logs>/a.log`, as text.
    fn logs_text(dir: &Path, logs: &str) -> String {
        format!(
            "[sites.a]\naccess_log = {{ file = {:?} }}\n{LISTENERS}",
            dir.join(logs).join("a.log").display().to_string()
        )
    }

    /// `<dir>/conf` and `<dir>/logs` made, and the config of [`logs_text`] loaded from the
    /// first: the loaded config and the log directory.
    fn logs_loaded(dir: &Path) -> (LoadedConfig, PathBuf) {
        let conf = dir.join("conf");
        let logs = dir.join("logs");
        std::fs::create_dir(&conf).unwrap();
        std::fs::create_dir(&logs).unwrap();
        (loaded_from(&conf, &logs_text(dir, "logs")), logs)
    }

    fn overlaps(a: &Path, b: &Path) -> bool {
        a.starts_with(b) || b.starts_with(a)
    }

    /// Regression: the log directory granted read-write (its files readable, listed,
    /// deleted and renamed by a compromised worker), granted read-only, not granted at all,
    /// or a broad directory (or one holding a broad directory) taken as the log directory.
    #[test]
    fn log_dir_is_granted_as_a_log_directory_only() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, logs) = logs_loaded(&dir);
        let (needs, _) = needs(&loaded.config, &loaded.config_path);
        let log_needs: Vec<_> = needs.iter().filter(|n| n.how == Use::LogDir).collect();
        assert_eq!(log_needs.len(), 1, "{needs:?}");
        assert_eq!(log_needs[0].what, "[sites] access_log directory");
        assert_eq!(log_needs[0].path, logs);
        let e = build_envelope(&loaded).unwrap();
        assert_eq!(e.log_dirs, std::slice::from_ref(&logs), "{e:?}");
        for p in e
            .read_only
            .iter()
            .chain(&e.read_write)
            .chain(&e.socket_dirs)
            .chain(&e.connect_sockets)
        {
            assert!(!overlaps(p, &logs), "{} in {e:?}", p.display());
        }
        // The start passes its own check in every mode, and records the identity.
        for support in [LANDLOCK_ONLY, NO_SANDBOX] {
            let plan = startup_plan(&loaded, support, None, false).unwrap();
            assert!(plan.envelope.identities.contains_key(&logs));
        }
        // Broad, or holding a broad directory: refused, never granted.
        let inside = logs.join("deep");
        for broad in [&logs, &inside] {
            let why = plan(&loaded, std::slice::from_ref(broad)).err().unwrap();
            assert!(
                why.to_string().contains("[sites] access_log directory"),
                "{why}"
            );
            assert!(why.to_string().contains("too broad"), "{why}");
        }
        // Without `access_log` nothing is granted and nothing is said.
        let (_plain_tmp, plain) = canonical_tempdir();
        let none = build_envelope(&loaded_from(&plain, LISTENERS)).unwrap();
        assert!(none.log_dirs.is_empty(), "{none:?}");
    }

    /// Regression: a log directory that is, holds or sits inside another path of the
    /// envelope (a system path, one from the environment, an upgrade's old admin socket)
    /// accepted: the rights add up, so the log files become readable or a path anvil reads
    /// becomes writable. Config-named paths are refused at load; here the config is changed
    /// after it loaded, to stand for the paths only `run` knows.
    #[test]
    fn log_dir_overlapping_a_system_path_is_refused() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, logs) = logs_loaded(&dir);
        let held = logs.join("held");
        std::fs::create_dir(&held).unwrap();
        let said = |why: io::Error, rival: &Path| {
            let why = why.to_string();
            let want = format!(
                "sandbox: [sites] access_log directory {} also holds or is inside {}, which \
                 anvil reads or writes: give the log files a directory of their own, such as \
                 /var/log/anvil",
                logs.display(),
                rival.display()
            );
            assert_eq!(why, want);
        };
        // A read path inside the log directory, the log directory inside a read path, and
        // the two equal; then the same for a written path.
        for rival in [&held, &dir, &logs] {
            for write in [false, true] {
                let mut loaded = loaded.clone();
                let extra = &mut loaded.config.global.sandbox;
                if write {
                    extra.extra_read_write = vec![rival.clone()];
                } else {
                    extra.extra_read = vec![rival.clone()];
                }
                // In the shared path: `build_envelope` cannot skip it either.
                said(plan_with(&loaded, &[], false).err().unwrap(), rival);
                said(build_envelope(&loaded).unwrap_err(), rival);
                // In every mode, enforced or not, and in the preview.
                for support in [LANDLOCK_ONLY, NO_SANDBOX] {
                    said(
                        startup_plan(&loaded, support, None, false).err().unwrap(),
                        rival,
                    );
                }
                let mut off = loaded.clone();
                off.config.global.sandbox.mode = ConfigMode::Off;
                said(
                    startup_plan(&off, LANDLOCK_ONLY, None, false)
                        .err()
                        .unwrap(),
                    rival,
                );
                let text = preview_with(&loaded, LANDLOCK_ONLY).join("\n");
                assert!(text.contains("anvil run would stop with: sandbox: [sites] access_log"));
            }
        }
        // A socket directory or a socket to connect to (`NOTIFY_SOCKET`) in it.
        let base = plan_with(&loaded, &[], false).unwrap().envelope;
        assert!(separate_log_dirs(&base, &[]).is_ok());
        let e = base.clone().with_socket_dirs(vec![held.clone()]);
        said(separate_log_dirs(&e, &[]).unwrap_err(), &held);
        let e = base.clone().with_connect_sockets(vec![logs.join("notify")]);
        said(
            separate_log_dirs(&e, &[]).unwrap_err(),
            &logs.join("notify"),
        );
        // A system or environment path that does not resolve (not there yet), as written:
        // inside the log directory, or holding it.
        let apart = dir.join("elsewhere/certs");
        assert!(separate_log_dirs(&base, std::slice::from_ref(&apart)).is_ok());
        for missing in [logs.join("not/there/yet"), logs.clone(), dir.clone()] {
            said(
                separate_log_dirs(&base, std::slice::from_ref(&missing)).unwrap_err(),
                &missing,
            );
        }
        // An upgrade's old admin socket that is not there (yet), in it.
        let gone = logs.join("gone.sock");
        said(
            startup_plan(&loaded, NO_SANDBOX, Some(&gone), false)
                .err()
                .unwrap(),
            &gone,
        );
        // An upgrade's old admin socket in it.
        let old = logs.join("old.sock");
        std::fs::write(&old, "").unwrap();
        said(
            startup_plan(&loaded, NO_SANDBOX, Some(&old), false)
                .err()
                .unwrap(),
            &old,
        );
    }

    /// Regression (Task 4 re-review): a path that does not resolve compared only as
    /// written, so one behind a linked prefix (`SSL_CERT_FILE=/etc/ssl/certs/new.pem` where
    /// `/etc/ssl` leads into the log directory) passed as apart from the log directory.
    #[cfg(unix)]
    #[test]
    fn unresolved_path_behind_a_linked_prefix_is_held_by_the_log_directory() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, logs) = logs_loaded(&dir);
        let base = plan_with(&loaded, &[], false).unwrap().envelope;
        // `ssl` leads into the log directory; `other` leads elsewhere.
        std::fs::create_dir(dir.join("elsewhere")).unwrap();
        std::os::unix::fs::symlink(&logs, dir.join("ssl")).unwrap();
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("other")).unwrap();
        let written = dir.join("ssl/certs/new.pem");
        assert!(!overlaps(&written, &logs), "apart as written");
        let why = separate_log_dirs(&base, std::slice::from_ref(&written))
            .unwrap_err()
            .to_string();
        assert_eq!(
            why,
            format!(
                "sandbox: [sites] access_log directory {} also holds or is inside {} (which \
                 leads to {}), which anvil reads or writes: give the log files a directory \
                 of their own, such as /var/log/anvil",
                logs.display(),
                written.display(),
                logs.join("certs/new.pem").display()
            )
        );
        // A linked prefix that leads elsewhere is still apart.
        let apart = dir.join("other/certs/new.pem");
        assert!(separate_log_dirs(&base, std::slice::from_ref(&apart)).is_ok());
    }

    /// Regression (Task 5 fix round 1): a directory above the log directory, or above a
    /// path it is compared with, swapped for a link after the paths were resolved. Read
    /// through the link it has the identity of where the link leads, read without
    /// following it the link's own: neither matches anything, so the start passed with a
    /// grant on a path that no longer leads where it was judged to. The start is refused.
    #[cfg(unix)]
    #[test]
    fn a_parent_that_became_a_link_refuses_the_start() {
        let (_tmp, dir) = canonical_tempdir();
        for d in ["real/logs", "real/www", "plain/logs", "plain/www"] {
            std::fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(dir.join("real"), dir.join("link")).unwrap();
        let envelope = |logs: Vec<PathBuf>, www: &Path| {
            with_identities(
                SandboxEnvelope::new(vec![www.to_path_buf()], vec![], vec![]).with_log_dirs(logs),
            )
            .unwrap()
        };
        let refused = |e: &SandboxEnvelope| {
            let why = log_dir_identities_apart(e, &above_now)
                .unwrap_err()
                .to_string();
            assert_eq!(
                why,
                format!(
                    "sandbox: path {}: cannot be put in the sandbox: it became a symbolic \
                     link while it was resolved",
                    dir.join("link").display()
                )
            );
        };
        // Nothing linked: fine.
        let plain = envelope(vec![dir.join("plain/logs")], &dir.join("plain/www"));
        assert!(log_dir_identities_apart(&plain, &above_now).is_ok());
        // Above the log directory.
        refused(&envelope(
            vec![dir.join("link/logs")],
            &dir.join("plain/www"),
        ));
        // Above a path the log directory is compared with.
        refused(&envelope(
            vec![dir.join("plain/logs")],
            &dir.join("link/www"),
        ));
        // Without a log directory nothing is looked at: such a config starts as before.
        let none = envelope(vec![], &dir.join("link/www"));
        assert!(log_dir_identities_apart(&none, &above_now).is_ok());
        // A directory above that is gone has no identity and is skipped, as before.
        let gone = envelope(vec![dir.join("plain/logs")], &dir.join("plain/www"));
        std::fs::remove_dir_all(dir.join("plain")).unwrap();
        assert!(log_dir_identities_apart(&gone, &above_now).is_ok());
    }

    /// Regression (fix round 1): a system path that does not resolve at startup dropped
    /// without a trace, so a log directory holding the place it will appear in passed.
    #[test]
    fn unresolved_system_paths_are_kept_for_the_log_directory_check() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, _logs) = logs_loaded(&dir);
        let plan = plan_with(&loaded, &[], false).unwrap();
        let mut missing = 0;
        for p in RESOLVER_FILES
            .iter()
            .chain(SYSTEM_READ)
            .chain(RESOLVER_DIRS)
            .chain(SYSTEM_READ_DIRS)
            .chain(SYSTEM_READ_WRITE)
            .chain(SYSTEM_CONNECT)
            .map(Path::new)
        {
            if resolve(p).is_err() {
                missing += 1;
                assert!(plan.unresolved.iter().any(|u| u == p), "{}", p.display());
            }
        }
        // No host has every one of them (`/etc/pki` and `/etc/ca-certificates`, `/run/nscd`).
        assert!(missing > 0);
        // The environment's (`SSL_CERT_DIR`, `NOTIFY_SOCKET`) may add to them.
        assert!(plan.unresolved.len() >= missing, "{:?}", plan.unresolved);
    }

    /// Regression (fix round 1): `/var/log` itself or a directory in `/usr` granted as the
    /// log directory: not broad, and for an anvil run as root owned by the running user,
    /// so the write grant would cover other programs' logs or the binaries. The config is
    /// changed after it loaded, to stand for a load that did not see it.
    #[test]
    fn log_dir_in_a_shared_system_directory_is_refused() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, _logs) = logs_loaded(&dir);
        for (shared, what) in [
            ("/var/log", "it is the shared system directory "),
            ("/usr/bin", "it is inside the system directory "),
        ] {
            let mut loaded = loaded.clone();
            let site = loaded.config.sites.get_mut("a").unwrap();
            site.access_log.as_mut().unwrap().file = Some(Path::new(shared).join("a.log"));
            // As the load would have judged it.
            loaded.config.resolved_log_dir = Some(PathBuf::from(shared));
            let said = |why: io::Error| {
                let why = why.to_string();
                assert!(
                    why.starts_with("sandbox: [sites] access_log directory "),
                    "{why}"
                );
                assert!(why.contains(what), "{why}");
                assert!(
                    why.ends_with(
                        "give the log files a directory of their own, such as /var/log/anvil"
                    ),
                    "{why}"
                );
            };
            said(plan_with(&loaded, &[], false).err().unwrap());
            said(build_envelope(&loaded).unwrap_err());
            for support in [LANDLOCK_ONLY, NO_SANDBOX] {
                said(startup_plan(&loaded, support, None, false).err().unwrap());
            }
            let mut off = loaded.clone();
            off.config.global.sandbox.mode = ConfigMode::Off;
            said(
                startup_plan(&off, LANDLOCK_ONLY, None, false)
                    .err()
                    .unwrap(),
            );
        }
        // The path as written counts even when it leads elsewhere: a link named like a
        // shared directory cannot be made here, so the need is judged directly.
        let g = Grants {
            broad: &[],
            read: Vec::new(),
            write: Vec::new(),
            sockets: Vec::new(),
            connect: Vec::new(),
            logs: Vec::new(),
            unresolved: Vec::new(),
            warnings: Vec::new(),
            notes: BTreeMap::new(),
            broad_links: Vec::new(),
            preview: false,
        };
        assert!(g.log_dir("x", Path::new("/var/log")).is_err());
        assert_eq!(g.log_dir("x", &dir.join("logs")).unwrap(), dir.join("logs"));
    }

    /// Regression (fix round 1): a log directory that is another envelope path under a
    /// second name (a bind mount, a second spelling on a volume that folds case), or that
    /// holds one or sits inside one that way, passing the comparison of path text.
    /// Identities are made up: the comparison is what is tested.
    #[test]
    fn log_dir_sharing_an_identity_with_an_envelope_path_is_refused() {
        let p = |s: &str| PathBuf::from(s);
        let envelope = |ids: &[(&str, FileId)]| {
            SandboxEnvelope::new(
                vec![p("/data/www"), p("/etc/hosts")],
                vec![p("/state")],
                vec![],
            )
            .with_socket_dirs(vec![p("/run/anvil")])
            .with_connect_sockets(vec![p("/run/notify/sock")])
            .with_log_dirs(vec![p("/mnt/logs/anvil")])
            .with_identities(ids.iter().map(|(k, v)| (p(k), *v)).collect())
        };
        // What a `stat` of each ancestor would say.
        let stat = |ids: &'static [(&'static str, FileId)]| {
            move |path: &Path| {
                ids.iter()
                    .find(|(k, _)| Path::new(k) == path)
                    .map_or(Above::Gone, |(_, v)| Above::Is(*v))
            }
        };
        const LOG: FileId = (1, 100);
        let base = [
            ("/mnt/logs/anvil", LOG),
            ("/data/www", (1, 200)),
            ("/etc/hosts", (1, 201)),
            ("/state", (1, 202)),
            ("/run/anvil", (2, 100)),
            ("/run/notify/sock", (2, 300)),
        ];
        // Ordinary: every identity distinct, the parents (`/`, `/mnt`, `/data`) shared by
        // nothing in the envelope. The same inode number on another device is no match.
        const PLAIN: &[(&str, FileId)] = &[
            ("/", (1, 2)),
            ("/mnt", (1, 3)),
            ("/mnt/logs", (1, 4)),
            ("/data", (1, 5)),
            ("/etc", (1, 6)),
            ("/run", (2, 2)),
            ("/run/notify", (2, 3)),
        ];
        assert!(log_dir_identities_apart(&envelope(&base), &stat(PLAIN)).is_ok());
        let refused = |e: &SandboxEnvelope, ids, rival: &str| {
            let why = log_dir_identities_apart(e, &stat(ids))
                .unwrap_err()
                .to_string();
            assert_eq!(
                why,
                format!(
                    "sandbox: [sites] access_log directory /mnt/logs/anvil is, holds or is \
                     inside {rival} under another name (the same device and inode), which \
                     anvil reads or writes: give the log files a directory of their own, \
                     such as /var/log/anvil"
                )
            );
        };
        // The same object as another path, in each category.
        for rival in ["/data/www", "/state", "/run/anvil", "/run/notify/sock"] {
            let mut ids = base;
            ids.iter_mut().find(|(k, _)| *k == rival).unwrap().1 = LOG;
            refused(&envelope(&ids), PLAIN, rival);
        }
        // An ancestor of another path is the log directory: it holds that path.
        const HOLDS: &[(&str, FileId)] = &[("/", (1, 2)), ("/data", LOG), ("/mnt", (1, 3))];
        refused(&envelope(&base), HOLDS, "/data/www");
        // An ancestor of the log directory is another path: it is inside that path.
        const INSIDE: &[(&str, FileId)] =
            &[("/", (1, 2)), ("/mnt", (1, 3)), ("/mnt/logs", (1, 202))];
        refused(&envelope(&base), INSIDE, "/state");
        // Without a recorded identity nothing is compared.
        let unknown: Vec<_> = base
            .iter()
            .copied()
            .filter(|(k, _)| *k != "/mnt/logs/anvil")
            .collect();
        assert!(log_dir_identities_apart(&envelope(&unknown), &stat(HOLDS)).is_ok());
        let mut ids = base;
        ids[1].1 = LOG;
        let partial: Vec<_> = ids
            .iter()
            .copied()
            .filter(|(k, _)| *k != "/data/www")
            .collect();
        assert!(log_dir_identities_apart(&envelope(&partial), &stat(PLAIN)).is_ok());
        // A real start: distinct directories on this host pass.
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, _logs) = logs_loaded(&dir);
        for support in [LANDLOCK_ONLY, NO_SANDBOX] {
            assert!(startup_plan(&loaded, support, None, false).is_ok());
        }
    }

    /// The same on a real start, where this host has a second name for a directory: on
    /// macOS the data volume is also reached through `/System/Volumes/Data` (a firmlink,
    /// which resolving a path does not undo). The text of the paths is apart, so only the
    /// identities can refuse.
    #[cfg(target_os = "macos")]
    #[test]
    fn log_dir_under_a_second_name_is_refused_at_startup() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, logs) = logs_loaded(&dir);
        let held = logs.join("held");
        std::fs::create_dir(&held).unwrap();
        let alias = |p: &Path| {
            let mut s = std::ffi::OsString::from("/System/Volumes/Data");
            s.push(p);
            PathBuf::from(s)
        };
        if std::fs::canonicalize(alias(&dir)).ok() != Some(alias(&dir)) {
            eprintln!("skipped: no second name for {} here", dir.display());
            return;
        }
        // The log directory itself, a directory in it, and the directory it is in.
        for rival in [alias(&logs), alias(&held), alias(&dir)] {
            let mut loaded = loaded.clone();
            loaded.config.global.sandbox.extra_read = vec![rival.clone()];
            // Apart as text.
            assert!(plan_with(&loaded, &[], false).is_ok());
            for support in [LANDLOCK_ONLY, NO_SANDBOX] {
                let why = startup_plan(&loaded, support, None, false)
                    .err()
                    .unwrap()
                    .to_string();
                assert!(
                    why.contains(&format!(
                        "is, holds or is inside {} under another name",
                        rival.display()
                    )),
                    "{why}"
                );
            }
        }
    }

    /// Regression: `validate -v` silent about the log directory or its rights, or its
    /// output changed for a config without `access_log`.
    #[test]
    fn preview_lists_the_log_directory() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, logs) = logs_loaded(&dir);
        const TITLE: &str =
            "    access log directory (create and write; no read, list, delete or rename) (1):";
        for support in [LANDLOCK_ONLY, NO_SANDBOX] {
            let lines = preview_with(&loaded, support);
            let at = lines.iter().position(|l| l == TITLE);
            let at = at.unwrap_or_else(|| panic!("no group title in {lines:#?}"));
            assert_eq!(
                lines[at + 1],
                format!("      directory {}", logs.display()),
                "{lines:#?}"
            );
        }
        let text = preview_with(&loaded, LANDLOCK_ONLY).join("\n");
        assert!(
            text.contains("socket directories, 1 access log directories, "),
            "{text}"
        );
        // No `access_log`: the words do not appear and the Landlock line is the old one.
        let (_plain_tmp, plain) = canonical_tempdir();
        let text = preview_with(&loaded_from(&plain, LISTENERS), LANDLOCK_ONLY).join("\n");
        assert!(!text.contains("access log"), "{text}");
        let e = SandboxEnvelope::new(vec!["/a".into()], vec!["/b".into()], vec![80]);
        let landlock = SandboxReport {
            applied: vec![anvil_sandbox::SandboxCapability::Landlock],
            ..SandboxReport::default()
        };
        let lines = report_lines(ConfigMode::Enforce, &landlock, &e, None);
        assert_eq!(
            lines[usize::from(cfg!(target_os = "linux"))].1,
            "sandbox: Landlock applied (1 read-only paths, 1 read-write paths, 0 socket \
             directories, 0 Unix sockets to connect to, 1 ports)"
        );
        let plan = Plan {
            envelope: e,
            warnings: Vec::new(),
            notes: BTreeMap::new(),
            broad_links: Vec::new(),
            unresolved: Vec::new(),
        };
        assert_eq!(
            envelope_lines(&plan, true),
            [
                "  envelope Landlock would enforce:",
                "    read-only (1):",
                "      directory /a",
                "    read-write (1):",
                "      directory /b",
                "    admin socket directories (socket rights only) (0):",
                "    Unix sockets to connect to (0):",
                "    TCP bind ports: 80",
            ]
        );
    }

    /// Regression: a reload in a confined process moving the log directory, or adding one
    /// where the start had none: Landlock holds the directory granted at startup (or
    /// none), so the new files could not be made, or the guard passed what it must not.
    #[test]
    fn guard_refuses_another_log_directory() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, _logs) = logs_loaded(&dir);
        let path = &loaded.config_path;
        std::fs::create_dir(dir.join("logs2")).unwrap();
        std::fs::create_dir(dir.join("logs/deeper")).unwrap();
        let parsed = |text: &str| anvil_config::parse_str(text, path).unwrap();
        let guard =
            Guard::new(&build_envelope(&loaded).unwrap(), ConfigMode::Enforce, ABI).unwrap();
        // The same directory passes, with one more file in it too; so does no log at all.
        assert!(guard.check_config(&loaded.config, path).is_empty());
        let more = format!(
            "{}[sites.b]\naccess_log = {{ file = {:?} }}\n",
            logs_text(&dir, "logs"),
            dir.join("logs/b.log").display().to_string()
        );
        assert_eq!(
            guard.check_config(&parsed(&more), path),
            Vec::<String>::new()
        );
        assert!(guard.check_config(&parsed(LISTENERS), path).is_empty());
        // Another directory, and one inside the granted one: refused.
        for other in ["logs2", "logs/deeper"] {
            let refused = guard.check_config(&parsed(&logs_text(&dir, other)), path);
            assert_eq!(
                refused,
                [format!(
                    "sandbox: [sites] access_log directory {} is not the log directory fixed \
                     at startup; changing it takes a restart",
                    dir.join(other).display()
                )]
            );
        }
        // A start without a log directory: a reload cannot add the first one.
        let (_plain_tmp, plain) = canonical_tempdir();
        let none = loaded_from(&plain, LISTENERS);
        let guard = Guard::new(&build_envelope(&none).unwrap(), ConfigMode::Enforce, ABI).unwrap();
        let path = &none.config_path;
        let adds = anvil_config::parse_str(&logs_text(&dir, "logs"), path).unwrap();
        let refused = guard.check_config(&adds, path);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].contains("is not the log directory fixed at startup"),
            "{refused:?}"
        );
        // Not even through `extra_read_write` over it: a log directory is its own grant.
        let mut wide = none.clone();
        wide.config.global.sandbox.extra_read_write = vec![dir.clone()];
        let guard = Guard::new(&build_envelope(&wide).unwrap(), ConfigMode::Enforce, ABI).unwrap();
        let refused = guard.check_config(&adds, path);
        assert_eq!(refused.len(), 1, "{refused:?}");
        assert!(
            refused[0].contains("is not the log directory fixed at startup"),
            "{refused:?}"
        );
    }

    /// Regression: a log directory replaced by a new one at the same path (or gone) passing
    /// the reload guard: Landlock's rule holds the old directory, so nothing can be made in
    /// the new one. Also with the identities recorded, as `confine` does.
    #[test]
    fn guard_refuses_a_replaced_log_directory() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, logs) = logs_loaded(&dir);
        let path = &loaded.config_path;
        for recorded in [false, true] {
            let mut e = build_envelope(&loaded).unwrap();
            if recorded {
                e = with_identities(e).unwrap();
                assert!(e.identities.contains_key(&logs), "{e:?}");
            }
            let guard = Guard::new(&e, ConfigMode::Enforce, ABI).unwrap();
            assert!(guard.check_config(&loaded.config, path).is_empty());
            std::fs::rename(&logs, dir.join("logs.old")).unwrap();
            // Gone: refused, not left for the load to report.
            let refused = guard.check_config(&loaded.config, path);
            assert_eq!(refused.len(), 1, "{refused:?}");
            assert!(
                refused[0].contains("is not the log directory fixed at startup"),
                "{refused:?}"
            );
            // A new directory in its place.
            std::fs::create_dir(&logs).unwrap();
            let refused = guard.check_config(&loaded.config, path);
            assert_eq!(refused.len(), 1, "{refused:?}");
            assert!(
                refused[0].starts_with("sandbox: [sites] access_log directory "),
                "{refused:?}"
            );
            assert_eq!(
                refused[0],
                format!(
                    "sandbox: [sites] access_log directory {} was replaced by a new directory \
                     since startup, and the sandbox holds the one it granted then: writing \
                     log files in the new one takes a restart",
                    logs.display()
                )
            );
            // Put back for the next round.
            std::fs::remove_dir(&logs).unwrap();
            std::fs::rename(dir.join("logs.old"), &logs).unwrap();
            assert!(guard.check_config(&loaded.config, path).is_empty());
        }
    }

    /// A config that names the log directory through a symbolic link starts: the load
    /// resolves the path once, `open` holds the directory the link led to, and the plan
    /// records that same directory under the resolved path.
    /// Regression: the check comparing the path as written, or the link's own identity,
    /// and refusing every start whose log directory is reached through a link.
    #[test]
    fn log_dir_matches_accepts_a_directory_named_through_a_link() {
        let (_tmp, dir) = canonical_tempdir();
        let conf = dir.join("conf");
        let real = dir.join("real-logs");
        std::fs::create_dir(&conf).unwrap();
        std::fs::create_dir(&real).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("logs")).unwrap();
        let loaded = loaded_from(&conf, &logs_text(&dir, "logs"));
        let opened = crate::site_log::OpenedLogs::open(&loaded.config).unwrap();
        let (held_path, held) = opened.log_dir().unwrap();
        // The directory itself, not the link.
        assert_eq!(held_path, real);
        assert_eq!(Some(held), file_id(&real));
        for support in [LANDLOCK_ONLY, NO_SANDBOX] {
            let plan = startup_plan(&loaded, support, None, false).unwrap();
            log_dir_matches(&plan.envelope, held_path, held).unwrap();
        }
    }

    /// [security] Regression: a log directory replaced between `open` (which holds it and
    /// opened the files in it) and the sandbox plan (which names the path again) starting
    /// anyway: Landlock's rule would be for the new directory and the files written would
    /// be in the old one. Also a path the envelope does not hold, and one it holds with no
    /// identity recorded.
    #[test]
    fn log_dir_matches_refuses_another_directory() {
        let (_tmp, dir) = canonical_tempdir();
        let (loaded, logs) = logs_loaded(&dir);
        let refused = |envelope: &SandboxEnvelope, path: &Path, id: FileId| {
            let why = log_dir_matches(envelope, path, id).unwrap_err().to_string();
            assert_eq!(
                why,
                format!(
                    "sandbox: [sites] access_log directory {} was replaced while anvil \
                     started; start again",
                    path.display()
                )
            );
        };
        // As a start does it: opened first, planned afterwards.
        let opened = crate::site_log::OpenedLogs::open(&loaded.config).unwrap();
        let (held_path, held) = opened.log_dir().unwrap();
        assert_eq!(held_path, logs);
        assert_eq!(Some(held), file_id(&logs));
        let plan = |support| startup_plan(&loaded, support, None, false).unwrap();
        for support in [LANDLOCK_ONLY, NO_SANDBOX] {
            log_dir_matches(&plan(support).envelope, held_path, held).unwrap();
        }
        // A path the envelope does not hold, whatever identity is claimed for it.
        let in_place = plan(NO_SANDBOX).envelope;
        // Another directory the envelope holds, claimed with its own identity: it gets
        // no log directory's grant.
        let conf = dir.join("conf");
        assert_eq!(in_place.identities.get(&conf).copied(), file_id(&conf));
        refused(&in_place, &conf, file_id(&conf).unwrap());
        refused(&in_place, &dir.join("elsewhere"), held);
        refused(&in_place, &dir.join("conf"), held);
        // The right path with another identity.
        refused(&in_place, &logs, (held.0, held.1.wrapping_add(1)));
        refused(&in_place, &logs, (held.0.wrapping_add(1), held.1));
        // Replaced after `open`: the plan records the new directory, the handle is the old.
        std::fs::rename(&logs, dir.join("logs.old")).unwrap();
        std::fs::create_dir(&logs).unwrap();
        for support in [LANDLOCK_ONLY, NO_SANDBOX] {
            refused(&plan(support).envelope, &logs, held);
        }
        // A link to another directory in its place: nothing is granted where it leads.
        std::fs::remove_dir(&logs).unwrap();
        std::os::unix::fs::symlink(dir.join("logs.old"), &logs).unwrap();
        for support in [LANDLOCK_ONLY, NO_SANDBOX] {
            let why = startup_plan(&loaded, support, None, false)
                .err()
                .unwrap()
                .to_string();
            assert!(why.contains("it now leads to "), "{why}");
        }
        std::fs::remove_file(&logs).unwrap();
        std::fs::create_dir(&logs).unwrap();
        // Granted with no identity recorded (`with_identities` leaves out a path that is
        // gone): nothing vouches for it.
        let unrecorded = SandboxEnvelope::new(Vec::new(), Vec::new(), Vec::new())
            .with_log_dirs(vec![logs.clone()]);
        refused(&unrecorded, &logs, held);
        // Put back: the same start passes again.
        std::fs::remove_dir(&logs).unwrap();
        std::fs::rename(dir.join("logs.old"), &logs).unwrap();
        log_dir_matches(&plan(NO_SANDBOX).envelope, &logs, held).unwrap();
        // No site with a log file: nothing to compare.
        let (_tmp, plain) = canonical_tempdir();
        let none = crate::site_log::OpenedLogs::open(&loaded_from(&plain, LISTENERS).config);
        assert!(none.unwrap().log_dir().is_none());
    }

    /// Regression: a start that applies Landlock silent about the system files it grants
    /// one by one, which stop being readable once replaced by a rename (C1).
    #[test]
    fn landlock_start_warns_about_system_files_granted_alone() {
        let e = SandboxEnvelope::new(Vec::new(), Vec::new(), Vec::new());
        let landlock = SandboxReport {
            applied: vec![anvil_sandbox::SandboxCapability::Landlock],
            ..SandboxReport::default()
        };
        let lines = report_lines(ConfigMode::Enforce, &landlock, &e, None);
        let warned: Vec<_> = lines
            .iter()
            .filter(|(l, s)| *l == Level::Warn && s.contains("granted as single files"))
            .collect();
        assert_eq!(warned.len(), 1, "{lines:?}");
        for want in [
            "/etc/resolv.conf",
            "/etc/hosts",
            "/etc/passwd",
            "/etc/group",
            "rename",
            "name lookups can fail",
            "reload can be refused",
            "restart",
        ] {
            assert!(
                warned[0].1.contains(want),
                "missing {want:?}: {}",
                warned[0].1
            );
        }
        let skipped = SandboxReport {
            skipped: vec![(anvil_sandbox::SandboxCapability::Landlock, "x".into())],
            ..SandboxReport::default()
        };
        for (mode, report) in [
            (ConfigMode::Enforce, &skipped),
            (ConfigMode::Off, &SandboxReport::default()),
        ] {
            let lines = report_lines(mode, report, &e, None);
            assert!(
                !lines.iter().any(|(_, s)| s.contains("single files")),
                "{lines:?}"
            );
        }
        // The preview shows the line where Landlock would apply.
        let (_tmp, dir) = canonical_tempdir();
        let loaded = loaded_from(&dir, LISTENERS);
        let text = preview_with(&loaded, LANDLOCK_ONLY).join("\n");
        assert!(
            text.contains("warn sandbox: system files such as"),
            "{text}"
        );
    }
}
