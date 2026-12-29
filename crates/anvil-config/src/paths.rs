//! Paths the config names that anvil must never hand out: the broad system directories
//! (shared with the sandbox, which never grants them as a directory), and the check that a
//! `[handlers.static_files]` root cannot serve anvil's own config, keys or credentials.
//! Also where a `[sites.<name>] access_log` file may be: one directory made for the logs,
//! overlapping nothing else anvil reads, writes or serves.

use crate::{Config, Diagnostic};
use std::collections::HashSet;
use std::path::{Component, Path, PathBuf};

/// Directories too broad to grant or serve as a whole: the sandbox (`anvil::sandbox`) grants only the file
/// for a config file sitting directly in one, and a static root may not be one (or hold
/// one). With the home directory (`$HOME`), see [`broad_dirs`]. `/` is never granted or
/// served as a directory at all.
pub const BROAD_DIRS: &[&str] = &[
    "/", "/etc", "/root", "/home", "/usr", "/var", "/tmp", "/run", "/opt", "/srv",
];

/// [`BROAD_DIRS`] resolved (those that exist), `/` always: no environment variable
/// changes it. Whether `conf.d` is read is judged against this list (see
/// [`crate::confd::confd_dir`]), so the same files merge the same way for every user.
pub fn system_broad_dirs() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/")];
    out.extend(
        BROAD_DIRS
            .iter()
            .filter_map(|p| std::fs::canonicalize(p).ok()),
    );
    out
}

/// [`system_broad_dirs`] and the home directory (`$HOME`, when absolute and present),
/// resolved: what the sandbox never grants as a directory and a static root may not be.
pub fn broad_dirs() -> Vec<PathBuf> {
    let mut out = system_broad_dirs();
    if let Some(home) = std::env::var_os("HOME").map(PathBuf::from)
        && home.is_absolute()
        && let Ok(r) = std::fs::canonicalize(&home)
    {
        out.push(r);
    }
    out
}

/// System directories that hold secrets or kernel state: a static root may not be one, hold
/// one, or sit anywhere inside one (`/etc/letsencrypt`, `/etc/ssl/private`, `/proc/self`).
pub const SECRET_DIRS: &[&str] = &["/etc", "/root", "/proc", "/sys", "/dev", "/boot", "/run"];

/// [`SECRET_DIRS`] as written and, for those that exist, resolved (`/etc` is
/// `/private/etc` on macOS), so a root is compared with both.
fn secret_dirs() -> Vec<PathBuf> {
    let mut out = Vec::new();
    for p in SECRET_DIRS.iter().map(PathBuf::from) {
        if let Ok(r) = std::fs::canonicalize(&p)
            && r != p
        {
            out.push(r);
        }
        out.push(p);
    }
    out
}

/// The links in `dir` and in its subdirectories (one level), resolved: what reading the
/// certificates there opens (the sandbox grants these, and a static root may not serve
/// them). Every entry is looked at, however many there are: one left out would be served
/// without a word. A link that leads nowhere is left out (loading it fails on its own).
/// A directory that several links lead to is read once.
pub fn link_targets(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let visit = |d: &Path, out: &mut Vec<PathBuf>, subdirs: &mut Vec<PathBuf>| {
        let Ok(entries) = std::fs::read_dir(d) else {
            return;
        };
        for e in entries.flatten() {
            let path = e.path();
            match std::fs::symlink_metadata(&path) {
                Ok(m) if m.file_type().is_symlink() => {
                    if let Ok(t) = std::fs::canonicalize(&path) {
                        // An entry that links to a directory (`a.test -> .../live/a.test`)
                        // is read through: what is in it is visited like a subdirectory.
                        if t.is_dir() {
                            subdirs.push(t.clone());
                        }
                        out.push(t);
                    }
                }
                Ok(m) if m.is_dir() => subdirs.push(path),
                _ => {}
            }
        }
    };
    let mut subdirs = Vec::new();
    visit(dir, &mut out, &mut subdirs);
    let mut seen: HashSet<PathBuf> = std::fs::canonicalize(dir).into_iter().collect();
    let mut ignored = Vec::new();
    for s in subdirs {
        if std::fs::canonicalize(&s).is_ok_and(|real| seen.insert(real)) {
            visit(&s, &mut out, &mut ignored);
        }
    }
    out
}

/// `path` made absolute and resolved as far as it exists: the deepest existing ancestor is
/// canonicalized and the rest appended, so a directory not yet created (an ACME store
/// before the first run) still compares correctly. `None` when it cannot be made absolute.
fn resolve_lenient(path: &Path) -> Option<PathBuf> {
    let abs = std::path::absolute(path).ok()?;
    let mut rest = Vec::new();
    let mut cur = abs.as_path();
    loop {
        if let Ok(real) = std::fs::canonicalize(cur) {
            let mut out = real;
            out.extend(rest.iter().rev());
            return Some(out);
        }
        rest.push(cur.file_name()?.to_os_string());
        cur = cur.parent()?;
    }
}

/// The secret files `[x402]` names, each with its key.
fn x402_secrets(x: &crate::schema::X402) -> impl Iterator<Item = (&'static str, &PathBuf)> {
    [
        ("credentials_file", &x.credentials_file),
        ("challenge_key_file", &x.challenge_key_file),
    ]
    .into_iter()
    .filter_map(|(key, p)| Some((key, p.as_ref()?)))
}

/// The device and inode of what `path` names, links followed.
fn identity(path: &Path) -> Option<(u64, u64)> {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata(path).ok().map(|m| (m.dev(), m.ino()))
}

/// Whether `inner` is `outer` or lies in it, by name or by what is on disk: one directory
/// can have two names no link shows (macOS's `/System/Volumes/Data`, a bind mount).
fn within(inner: &Path, outer: &Path) -> bool {
    inner.starts_with(outer)
        || identity(outer).is_some_and(|id| inner.ancestors().any(|a| identity(a) == Some(id)))
}

/// Every secret file the config names: what it is, and the path anvil opens. `[x402]` ones
/// are joined to the config file's directory; the others are as written, a relative one
/// from the working directory.
fn secret_files(config: &Config, config_path: &Path) -> Vec<(String, PathBuf)> {
    let base = crate::confd::config_dir(config_path);
    let mut out = Vec::new();
    for (key, p) in config.x402.iter().flat_map(x402_secrets) {
        out.push((format!("[x402] {key}"), base.join(p)));
    }
    for (label, d) in config.acme.iter().flat_map(|a| &a.dns) {
        if let Some(p) = &d.credentials_file {
            out.push((format!("[acme.dns.{label}] credentials_file"), p.clone()));
        }
    }
    if let Some(p) = &config.peers {
        for (field, file) in [("cert", &p.cert), ("key", &p.key), ("ca", &p.ca)] {
            out.push((format!("[peers] {field}"), file.clone()));
        }
    }
    out
}

/// Whether the two name one place.
fn same(a: &Path, b: &Path) -> bool {
    within(a, b) && within(b, a)
}

/// [`broad_dirs`] and, on macOS, the data volume, which holds the home and system
/// directories under other names: what nothing anvil serves or writes may be or hold.
fn broad_or_data_volume() -> Vec<PathBuf> {
    let mut out = broad_dirs();
    out.extend(std::fs::canonicalize("/System/Volumes/Data").ok());
    out
}

/// Where a secret file the config names really is.
enum Place {
    /// It is there, at this resolved path.
    Found(PathBuf),
    /// This user may not look that far.
    Unreachable,
    /// Not there (yet): it will be where it is written.
    Absent,
    /// Where it will be cannot be told: a link on the way leads nowhere.
    Unknown(std::io::Error),
}

fn place(file: &Path) -> Place {
    let denied = |e: &std::io::Error| e.kind() == std::io::ErrorKind::PermissionDenied;
    let error = match std::fs::canonicalize(file) {
        Ok(real) => return Place::Found(real),
        Err(e) if denied(&e) => return Place::Unreachable,
        Err(e) => e,
    };
    // The file, or a directory above it.
    let leads_nowhere = file.ancestors().any(|a| {
        std::fs::symlink_metadata(a).is_ok_and(|m| m.file_type().is_symlink())
            && std::fs::canonicalize(a).is_err_and(|e| !denied(&e))
    });
    let parent = match file.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    };
    if leads_nowhere || resolve_lenient(parent).is_none() {
        return Place::Unknown(error);
    }
    // A link replaced between the two looks leads somewhere now.
    std::fs::canonicalize(file).map_or(Place::Absent, Place::Found)
}

/// [`secret_files`], each looked up once, so that what is checked is what is guarded.
fn placed_secrets(config: &Config, config_path: &Path) -> Vec<(String, PathBuf, Place)> {
    secret_files(config, config_path)
        .into_iter()
        .map(|(what, file)| {
            let at = place(&file);
            (what, file, at)
        })
        .collect()
}

/// The paths a static root must neither be, sit inside, nor hold, each with what it is.
/// Paths are taken the way anvil uses them: relative `[x402] credentials_file` against the
/// config file's directory, the others as written; each is resolved (links followed). An
/// error listing the `conf.d` files is returned, never dropped: without that list the
/// linked members cannot be guarded.
fn guarded(
    config: &Config,
    config_path: &Path,
    secrets: &[(String, PathBuf, Place)],
) -> Result<Vec<(String, PathBuf)>, Diagnostic> {
    let base = crate::confd::config_dir(config_path);
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let mut add = |what: String, dir: Option<&Path>| {
        // The parent of a bare filename is the empty path: the working directory.
        let dir = dir.map(|d| {
            if d.as_os_str().is_empty() {
                Path::new(".")
            } else {
                d
            }
        });
        if let Some(p) = dir.and_then(resolve_lenient) {
            out.push((what, p));
        }
    };
    add("the config file's directory".to_string(), Some(base));
    // A config file that is a link (a ConfigMap's `anvil.toml -> ..data/anvil.toml`):
    // where it leads too.
    if std::fs::symlink_metadata(config_path).is_ok_and(|m| m.file_type().is_symlink()) {
        add(
            "where the config file links to,".to_string(),
            Some(config_path),
        );
    }
    // `conf.d` (a link to a directory elsewhere is followed) and each of its files that
    // is a link to a file elsewhere.
    if let Some(confd) = crate::confd::confd_dir(config_path)
        && std::fs::symlink_metadata(&confd).is_ok()
    {
        add("the conf.d directory".to_string(), Some(&confd));
    }
    for f in crate::confd::member_files(config_path)?.iter().skip(1) {
        if std::fs::symlink_metadata(f).is_ok_and(|m| m.file_type().is_symlink()) {
            add("a conf.d file".to_string(), Some(f));
        }
    }
    if let Some(a) = &config.acme {
        add("the [acme] store".to_string(), Some(&a.store));
        // A part of the store (the account keys) kept elsewhere behind a link.
        let store = resolve_lenient(&a.store);
        for t in link_targets(&a.store) {
            if !store.as_ref().is_some_and(|s| t.starts_with(s)) {
                let held = if t.is_dir() {
                    Some(t.as_path())
                } else {
                    t.parent()
                };
                add("where a link in the [acme] store leads,".to_string(), held);
            }
        }
    }
    if let Some(dir) = config.tls.as_ref().and_then(|t| t.cert_dir.as_ref()) {
        add("[tls] cert_dir".to_string(), Some(dir));
    }
    // Where the links in the certificate directory lead (the sandbox grants them): a
    // directory, or the directory holding a file.
    if let Some((dir, _)) = config.cert_store() {
        for t in link_targets(&dir) {
            let held = if t.is_dir() {
                Some(t.as_path())
            } else {
                t.parent()
            };
            add("where a [tls] cert_dir link leads,".to_string(), held);
        }
    }
    if let Some(sock) = &config.global.admin_socket {
        add(
            "the [global] admin_socket directory".to_string(),
            sock.parent(),
        );
    }
    // The directory each is written in and, when the file is a link (or a chain of
    // them), the one the file really is in.
    for (what, file, at) in secrets {
        add(format!("the directory of {what}"), file.parent());
        let written = file.parent().and_then(resolve_lenient);
        if let Place::Found(real) = at
            && real.parent() != written.as_deref()
        {
            let link = match what.strip_prefix("[peers] ") {
                Some(field) => format!("the [peers] {field} link"),
                None => what.clone(),
            };
            add(format!("where {link} leads,"), real.parent());
        }
    }
    // Many links lead to one directory: say it once.
    let mut seen = HashSet::new();
    out.retain(|entry| seen.insert(entry.clone()));
    Ok(out)
}

/// Every `[handlers.static_files]` root of `config` (read from `config_path`) that would
/// expose anvil's own files or the system's secrets: a root that is, sits inside, or holds
/// the config file's directory (or where the config file links to), `conf.d` and where
/// its linked files lead, the `[acme]` store, `[tls] cert_dir` and where its links lead,
/// where a link in the store leads, the admin socket's directory, the directory of a
/// credentials file or of a `[peers]` `cert`, `key` or `ca`, and of where one that is a
/// link leads; a root that is,
/// holds or sits inside one of the [secret system directories](SECRET_DIRS); a root that
/// is or holds one of the [broad directories](broad_dirs); and a root beneath a hidden
/// directory (a name starting with `.`). A root that cannot be resolved is refused too, and
/// so is every root while a secret file is behind a link that leads nowhere. A secret file
/// that is only missing is guarded where it is written. `config`
/// comes from [`crate::parse_config`], so each root is already resolved against the config
/// file's directory. Paths are compared resolved (symlinks followed).
///
/// Each refusal names the file that set the root: its entry in `sources` (from
/// [`crate::parse_config_sourced`]), else the config file. When the `conf.d` files cannot
/// be listed, that error is the one returned.
pub fn static_root_problems(
    config: &Config,
    config_path: &Path,
    sources: &crate::confd::Sources,
) -> Vec<Diagnostic> {
    let statics = &config.handlers.static_files;
    if statics.is_empty() {
        return Vec::new();
    }
    let secrets = placed_secrets(config, config_path);
    let guarded = match guarded(config, config_path, &secrets) {
        Ok(guarded) => guarded,
        Err(d) => return vec![d],
    };
    let broad = broad_or_data_volume();
    let secret = secret_dirs();
    let mut out = Vec::new();
    for (what, file, at) in &secrets {
        if let Place::Unknown(e) = at {
            out.push(Diagnostic {
                file: config_path.to_path_buf(),
                line: None,
                message: format!(
                    "{what} {} cannot be resolved ({e}), so no [handlers.static_files.*] \
                     root can be checked against it",
                    file.display()
                ),
            });
        }
    }
    for (name, s) in statics {
        // Resolved once by `parse_config`, never joined again here. One that does not
        // exist (yet) is still compared, resolved as far as it exists, then refused.
        let (root, missing) = match std::fs::canonicalize(&s.root) {
            Ok(root) => (root, None),
            Err(e) => match resolve_lenient(&s.root) {
                Some(root) => (root, Some(e)),
                None => (s.root.clone(), Some(e)),
            },
        };
        let head = format!("[handlers.static_files.{name}] root {}", s.root.display());
        let shown = if root == s.root {
            String::new()
        } else {
            format!(" (resolved {})", root.display())
        };
        let file = sources
            .get(&("handlers.static_files".to_string(), name.clone()))
            .map_or(config_path, PathBuf::as_path);
        let mut refuse = |message: String| {
            out.push(Diagnostic {
                file: file.to_path_buf(),
                line: None,
                message,
            })
        };
        if let Some(b) = broad.iter().find(|b| within(b, &root)) {
            refuse(format!(
                "{head}{shown} is too broad: it is or holds the system directory {}; \
                 serve a directory made for the site",
                b.display()
            ));
        } else if let Some(d) = secret.iter().find(|d| within(&root, d) || within(d, &root)) {
            refuse(format!(
                "{head}{shown} is, holds or is inside the system directory {}, which must \
                 never be served; serve a directory made for the site",
                d.display()
            ));
        }
        if let Some(seg) = root.components().find_map(|c| match c {
            std::path::Component::Normal(n) if n.as_encoded_bytes().first() == Some(&b'.') => {
                Some(n.to_string_lossy().into_owned())
            }
            _ => None,
        }) {
            refuse(format!(
                "{head}{shown} is beneath the hidden directory {seg:?} (a name starting with \
                 `.`, such as ~/.ssh or .git), which is never served"
            ));
        }
        for (what, p) in &guarded {
            let how = match (within(&root, p), within(p, &root)) {
                (true, true) => "is",
                (true, false) => "is inside",
                (false, true) => "holds",
                (false, false) => continue,
            };
            refuse(format!(
                "{head}{shown} {how} {what} {}, which must never be served; \
                 serve a directory outside it",
                p.display()
            ));
        }
        if let Some(e) = missing {
            refuse(format!("{head} cannot be resolved: {e}"));
        }
    }
    out
}

/// The socket path of a `facilitator = "unix:/absolute/path"`, or why it is not one (the
/// reason continues "the socket path after unix: ..."). `None` for any other URL.
pub fn unix_socket(url: &str) -> Option<Result<&Path, &'static str>> {
    let text = url.strip_prefix("unix:")?;
    let path = Path::new(text);
    Some(if !path.is_absolute() {
        Err("must be absolute")
    } else if path.components().any(|c| c == Component::ParentDir) {
        Err("must not contain \"..\"")
    } else if text.ends_with('/') || text.ends_with("/.") || path.file_name().is_none() {
        Err("must name the socket itself")
    } else {
        Ok(path)
    })
}

/// Shared directories, and ones other programs keep files in. Never the directory of a
/// socket anvil relies on: anybody who can write there can put their own socket in its
/// place, and where the sandbox confines, the rights an admin socket's directory gets
/// (removing and renaming entries anywhere beneath it) would reach files that are not
/// anvil's. `$HOME` counts as one too.
pub const SHARED_SOCKET_DIRS: &[&str] = &[
    "/", "/run", "/var/run", "/tmp", "/var/tmp", "/etc", "/root", "/home", "/var", "/opt", "/srv",
    "/usr",
];

/// `SHARED_SOCKET_DIRS` and `$HOME`, resolved (those that exist), `/` always.
pub fn shared_socket_dirs() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/")];
    let home = std::env::var_os("HOME").map(PathBuf::from);
    for p in SHARED_SOCKET_DIRS.iter().map(PathBuf::from).chain(home) {
        if p.is_absolute()
            && let Ok(r) = std::fs::canonicalize(&p)
        {
            out.push(r);
        }
    }
    out
}

/// Whether `dir`, as written or as it resolves, is one of [`shared_socket_dirs`].
pub fn is_shared_socket_dir(dir: &Path) -> bool {
    let home = std::env::var_os("HOME");
    let written = SHARED_SOCKET_DIRS.iter().map(Path::new);
    let mut written = written.chain(home.as_deref().map(Path::new));
    let shared = shared_socket_dirs();
    written.any(|s| s == dir)
        || shared.iter().any(|s| s == dir)
        || std::fs::canonicalize(dir).is_ok_and(|r| shared.contains(&r))
}

/// What [`static_root_problems`] could not check and does not refuse: a secret file this
/// user may not reach, so where it leads is unknown. Names settings, never a path. Empty
/// without a static root.
pub fn static_root_warnings(config: &Config, config_path: &Path) -> Vec<String> {
    if config.handlers.static_files.is_empty() {
        return Vec::new();
    }
    placed_secrets(config, config_path)
        .into_iter()
        .filter(|(_, _, at)| matches!(at, Place::Unreachable))
        .map(|(what, _, _)| {
            format!(
                "{what} cannot be reached (permission denied), so where it leads is not \
                 checked against the [handlers.static_files.*] roots"
            )
        })
        .collect()
}

/// Most distinct log files one config may name (each gets a queue and a writer thread).
pub const MAX_LOG_FILES: usize = 64;

/// System directories other programs keep their files in: the log directory may not be
/// one of them. One of its own beneath is fine (`/var/log/anvil`). None is "broad", and
/// for an anvil run as root each passes an ownership check, so a write grant on one would
/// cover other programs' logs and state.
pub const SHARED_LOG_DIRS: &[&str] = &[
    "/var/log",
    "/var/lib",
    "/var/cache",
    "/var/spool",
    "/var/tmp",
    "/var/run",
    "/var/db",
    "/run",
    "/opt",
    "/srv",
];

/// System directories the log directory may not be or lie anywhere inside: programs,
/// libraries, devices, kernel state and configuration.
pub const SYSTEM_TREES: &[&str] = &[
    "/usr", "/bin", "/sbin", "/lib", "/lib64", "/boot", "/dev", "/proc", "/sys", "/etc",
];

/// The local state directory inside `/usr`: what `/var` is to `/`. A log directory beneath
/// it is judged as one beneath `/var` is, not as part of `/usr`.
const LOCAL_STATE_DIR: &str = "/usr/local/var";

/// The forms of [`LOCAL_STATE_DIR`] a log directory may lie beneath without counting as
/// part of `/usr`: the directory as written, and `resolved` (where it leads on this host)
/// only when that differs, is not `/` and lies outside every one of `trees` (the forms of
/// the [`SYSTEM_TREES`] entries). A link from it into `/usr/lib` or `/etc` excuses nothing.
fn local_state_forms(resolved: Option<&Path>, trees: &[PathBuf]) -> Vec<PathBuf> {
    let written = PathBuf::from(LOCAL_STATE_DIR);
    let honoured = resolved
        .filter(|r| *r != written && r.parent().is_some())
        .filter(|r| !trees.iter().any(|t| r.starts_with(t)));
    let mut out = vec![written.clone()];
    out.extend(honoured.map(Path::to_path_buf));
    out
}

/// Why `dir` (absolute, as written or resolved) cannot be the log directory for being a
/// system directory: one of [`SHARED_LOG_DIRS`] itself, or one of [`SYSTEM_TREES`] or
/// inside one. Each list entry counts as written and as it resolves on this host (`/etc`
/// is `/private/etc` on macOS, `/bin` often leads to `/usr/bin`). The phrase continues
/// "the directory <dir> ...". Only the log directory is judged by this; call it for the
/// path as written and for the resolved one.
pub fn log_dir_system_problem(dir: &Path) -> Option<String> {
    // By name first, so the reason names the directory as the operator knows it: `/var/run`
    // and `/run` are often one place.
    system_problem(dir, |inner, outer| inner.starts_with(outer))
        .or_else(|| system_problem(dir, within))
}

fn system_problem(dir: &Path, within: fn(&Path, &Path) -> bool) -> Option<String> {
    let same = |a: &Path, b: &Path| within(a, b) && within(b, a);
    // `p` and, when it leads somewhere else than `/`, where it leads.
    let forms = |p: &Path| {
        let mut out = vec![p.to_path_buf()];
        if let Ok(r) = std::fs::canonicalize(p)
            && r != p
            && r.parent().is_some()
        {
            out.push(r);
        }
        out
    };
    let local = forms(Path::new(LOCAL_STATE_DIR));
    for s in SHARED_LOG_DIRS.iter().map(Path::new) {
        let mut all = forms(s);
        if let Ok(rest) = s.strip_prefix("/var") {
            all.extend(local.iter().map(|l| l.join(rest)));
        }
        if let Some(f) = all.iter().find(|f| same(f, dir)) {
            return Some(format!("is the shared system directory {}", f.display()));
        }
    }
    // What excuses a directory from `/usr` is narrower than what is refused above: where
    // the local state directory leads counts only outside every system tree.
    let trees: Vec<PathBuf> = SYSTEM_TREES
        .iter()
        .flat_map(|t| forms(Path::new(t)))
        .collect();
    let excused = local_state_forms(
        std::fs::canonicalize(LOCAL_STATE_DIR).ok().as_deref(),
        &trees,
    );
    for t in SYSTEM_TREES.iter().map(Path::new) {
        if t == Path::new("/usr") && excused.iter().any(|l| dir.starts_with(l) && dir != l) {
            continue;
        }
        if let Some(f) = forms(t).into_iter().find(|f| within(dir, f)) {
            let how = if same(dir, &f) { "is" } else { "is inside" };
            return Some(format!("{how} the system directory {}", f.display()));
        }
    }
    None
}

/// Longest log file name, in bytes: what one directory entry holds.
const MAX_LOG_FILE_NAME: usize = 255;

/// Ok when `name` may be a log file name: 1 to 255 bytes of ASCII letters, digits, `.`,
/// `_` and `-`, not starting with `.`. One path component that no shell, glob or terminal
/// can misread; `.` and `..` fail the first-byte rule.
pub fn log_file_name_ok(name: &std::ffi::OsStr) -> Result<(), &'static str> {
    let bytes = name.as_encoded_bytes();
    if bytes.is_empty() {
        return Err("the file name is empty");
    }
    if bytes.len() > MAX_LOG_FILE_NAME {
        return Err("the file name is longer than 255 bytes");
    }
    if bytes[0] == b'.' {
        return Err("the file name starts with `.`");
    }
    if !bytes
        .iter()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    {
        return Err(
            "the file name has a character other than ASCII letters, digits, `.`, `_` and `-`",
        );
    }
    Ok(())
}

/// `[sites.<name>] access_log.file` of every site that sets one, in site-name order.
fn site_log_paths(config: &Config) -> Vec<(&str, &Path)> {
    config
        .sites
        .iter()
        .filter_map(|(name, site)| {
            let file = site.access_log.as_ref()?.file.as_deref()?;
            Some((name.as_str(), file))
        })
        .collect()
}

/// What is wrong with a log path as written, with the fix, before anything on disk is
/// looked at: not absolute, a `.` or `..` component, a doubled or trailing `/`, or a file
/// name [`log_file_name_ok`] refuses. The bytes are split on `/` here because
/// `Path::components` drops `.` and empty components without a word.
fn log_path_problem(path: &Path) -> Option<String> {
    const EXAMPLE: &str = "such as /var/log/anvil/<name>.log";
    if !path.is_absolute() {
        return Some(format!(
            "is not an absolute path; write the full path, {EXAMPLE}"
        ));
    }
    let bytes = path.as_os_str().as_encoded_bytes();
    if bytes == b"/" {
        return Some(format!("has no file name; name a file, {EXAMPLE}"));
    }
    // The first piece is the empty one before the leading `/`.
    for part in bytes.split(|b| *b == b'/').skip(1) {
        let what = match part {
            b"" => "an empty component (a doubled or trailing `/`)",
            b"." => "the component `.`",
            b".." => "the component `..`",
            _ => continue,
        };
        return Some(format!(
            "has {what}; write the path one way, with no `.`, `..` or empty component"
        ));
    }
    let name = path.file_name()?;
    log_file_name_ok(name)
        .err()
        .map(|why| format!("{why}; rename the file, {EXAMPLE}"))
}

/// What is wrong with what `symlink_metadata` found at a log file's path, with the fix.
/// Permission denied passes: the user running `validate` may not be the user anvil runs
/// as, and the open as that user is the check that binds (it refuses a link itself).
fn log_file_found_problem(found: std::io::Result<std::fs::Metadata>) -> Option<String> {
    match found {
        Ok(m) if m.file_type().is_symlink() => Some(
            "is a symbolic link; anvil appends only to a regular file, so remove the link"
                .to_string(),
        ),
        Ok(m) if !m.is_file() => {
            Some("is not a regular file; remove what is there or name another file".to_string())
        }
        Ok(_) => None,
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::PermissionDenied
            ) =>
        {
            None
        }
        Err(e) => Some(format!(
            "cannot be looked at ({e}); fix what is at that path or name another file"
        )),
    }
}

/// What the log directory must not be, sit inside or hold, each with what it is and each
/// resolved (links followed, `..` folded, as far as the path exists): everything
/// [`guarded`] lists, every `[handlers.static_files]` root, the directory of every map,
/// list, `[asn]`, `[x402]` and CA file (as written and, when the file is a link, where it
/// leads), and every `[global.sandbox]` `extra_read` and `extra_read_write` path.
fn log_dir_rivals(
    config: &Config,
    config_path: &Path,
) -> Result<Vec<(String, PathBuf)>, Diagnostic> {
    let mut out = guarded(config, config_path, &placed_secrets(config, config_path))?;
    for (name, s) in &config.handlers.static_files {
        if let Some(p) = resolve_lenient(&s.root) {
            out.push((format!("[handlers.static_files.{name}] root"), p));
        }
    }
    // Data files are read joined to the config file's directory (see `crate::data::load`).
    let base = config_path.parent().unwrap_or_else(|| Path::new(""));
    let mut files: Vec<(String, PathBuf)> = Vec::new();
    for (name, m) in &config.maps {
        files.push((format!("[maps.{name}] file"), base.join(&m.file)));
    }
    for (name, l) in &config.lists {
        files.push((format!("[lists.{name}] file"), base.join(&l.file)));
    }
    if let Some(x) = &config.x402 {
        for (key, path) in [
            ("bot_list", &x.bot_list),
            ("bot_list_extra", &x.bot_list_extra),
        ] {
            if let Some(p) = path {
                files.push((format!("[x402] {key}"), base.join(p)));
            }
        }
    }
    if let Some(a) = &config.asn {
        files.push(("[asn] database".to_string(), base.join(&a.database)));
    }
    // These two are opened as written (see `needs` in the anvil crate's sandbox module).
    if let Some(p) = config.acme.as_ref().and_then(|a| a.ca_roots_file.as_ref()) {
        files.push(("[acme] ca_roots_file".to_string(), p.clone()));
    }
    for (name, u) in &config.upstreams {
        if let Some(p) = u.tls.as_ref().and_then(|t| t.ca_file.as_ref()) {
            files.push((format!("[upstreams.{name}] tls.ca_file"), p.clone()));
        }
    }
    for (what, file) in files {
        // Made absolute first, so a bare file name has a parent to resolve.
        let Ok(file) = std::path::absolute(&file) else {
            continue;
        };
        let dir = file.parent().and_then(resolve_lenient);
        let led = std::fs::canonicalize(&file)
            .ok()
            .and_then(|real| real.parent().map(Path::to_path_buf));
        if let Some(led) = led
            && Some(&led) != dir.as_ref()
        {
            out.push((format!("where {what} leads,"), led));
        }
        if let Some(dir) = dir {
            out.push((format!("the directory of {what}"), dir));
        }
    }
    let sandbox = &config.global.sandbox;
    for (key, paths) in [
        ("extra_read", &sandbox.extra_read),
        ("extra_read_write", &sandbox.extra_read_write),
    ] {
        for p in paths {
            if let Some(p) = resolve_lenient(p) {
                out.push((format!("[global.sandbox] {key}"), p));
            }
        }
    }
    Ok(out)
}

/// Every refusal about `[sites.*] access_log.file`, each naming the file that set it (the
/// site's entry in `sources`, else the config file) and reading
/// `site "<name>" access_log file <path>: <why>; <fix>`. A config in which no site sets a
/// file returns at once and looks at nothing on disk.
///
/// A path must be absolute and written one way (no `.`, `..`, doubled or trailing `/`),
/// with a file name [`log_file_name_ok`] takes. Its directory must exist (anvil never
/// creates it) and is compared resolved, links followed: every file of the config is in
/// that one directory, which holds at most [`MAX_LOG_FILES`] distinct files, no two of
/// them the same name but for ASCII letter case (one file where case is ignored). The
/// directory
/// is not `/`, not and does not hold a [broad directory](broad_dirs), not, not inside and
/// does not hold a [secret system directory](SECRET_DIRS), not a system directory other
/// programs use ([`log_dir_system_problem`]), not beneath a hidden directory,
/// and not, not inside and does not hold anything else the config has anvil read, write
/// or serve (the config directory, `conf.d`, the `[acme]` store, `[tls] cert_dir` and
/// where its links lead, the admin socket's directory, a credentials file's directory, the
/// directory of a `[peers]` `cert`, `key` or `ca`, a static root, the directory of a map, list, `[asn]`, `[x402]` or CA file, an `extra_read`
/// or `extra_read_write` path). What already exists at a file's path is a regular file, never
/// a link. A problem with the directory is reported once, for the first site that uses it.
///
/// A log file whose `lstat` is refused with permission denied passes here (`validate` is
/// often run by a user who cannot search the log directory): what is at its path is then
/// not looked at, and the open at start, as the user anvil runs as, is the check that
/// binds.
pub fn access_log_problems(
    config: &Config,
    config_path: &Path,
    sources: &crate::confd::Sources,
) -> (Vec<Diagnostic>, Option<PathBuf>) {
    let paths = site_log_paths(config);
    if paths.is_empty() {
        return (Vec::new(), None);
    }
    let mut out = Vec::new();
    let mut refuse = |site: &str, path: &Path, why: String| {
        let file = sources
            .get(&("sites".to_string(), site.to_string()))
            .map_or(config_path, PathBuf::as_path);
        // An empty path is shown as `""`, so the message still reads.
        let shown = if path.as_os_str().is_empty() {
            "\"\"".to_string()
        } else {
            path.display().to_string()
        };
        out.push(Diagnostic {
            file: file.to_path_buf(),
            line: None,
            message: format!("site {site:?} access_log file {shown}: {why}"),
        });
    };
    const DEDICATED: &str = "use a directory made for the logs, such as /var/log/anvil";

    // Each path on its own. `dirs` is each distinct resolved directory with the first
    // site and path that use it; `names` is the distinct file names in the first one.
    let mut dirs: Vec<(PathBuf, &str, &Path)> = Vec::new();
    let mut names: std::collections::BTreeSet<&std::ffi::OsStr> = Default::default();
    // Each name with ASCII letters folded, with the first spelling and its site: a volume
    // that folds case would make two spellings one file with two writers.
    let mut folded: std::collections::BTreeMap<Vec<u8>, (&std::ffi::OsStr, &str)> =
        Default::default();
    for &(site, path) in &paths {
        if let Some(why) = log_path_problem(path) {
            refuse(site, path, why);
            continue;
        }
        // Both are there for a path `log_path_problem` passed.
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        let dir = match std::fs::canonicalize(parent) {
            Ok(dir) => dir,
            Err(e) => {
                let why = if e.kind() == std::io::ErrorKind::NotFound {
                    "does not exist; create it (anvil never creates a log directory)".to_string()
                } else {
                    format!("cannot be resolved ({e}); fix that path or {DEDICATED}")
                };
                refuse(
                    site,
                    path,
                    format!("the directory {} {why}", parent.display()),
                );
                continue;
            }
        };
        if !std::fs::metadata(&dir).is_ok_and(|m| m.is_dir()) {
            refuse(
                site,
                path,
                format!("{} is not a directory; {DEDICATED}", parent.display()),
            );
            continue;
        }
        // What is already at the file's path, the link itself and not where it leads.
        if let Some(why) = log_file_found_problem(std::fs::symlink_metadata(dir.join(name))) {
            refuse(site, path, why);
        }
        match dirs.first() {
            Some((first, first_site, _)) if *first != dir => {
                refuse(
                    site,
                    path,
                    format!(
                        "is in the directory {}, but site {first_site:?} logs to {}; put \
                         every site's log file in one directory",
                        dir.display(),
                        first.display()
                    ),
                );
                if !dirs.iter().any(|(d, _, _)| *d == dir) {
                    dirs.push((dir, site, path));
                }
            }
            Some(_) | None => {
                if dirs.is_empty() {
                    dirs.push((dir, site, path));
                }
                let (spelled, first_site) = *folded
                    .entry(name.as_encoded_bytes().to_ascii_lowercase())
                    .or_insert((name, site));
                if spelled != name {
                    refuse(
                        site,
                        path,
                        format!(
                            "differs only in letter case from {}, the log file of site \
                             {first_site:?}, and a file system that ignores case makes them \
                             one file; use one spelling",
                            spelled.display()
                        ),
                    );
                } else if names.insert(name) && names.len() == MAX_LOG_FILES + 1 {
                    refuse(
                        site,
                        path,
                        format!(
                            "is one distinct log file too many, at most {MAX_LOG_FILES} are \
                             allowed; have sites share a file"
                        ),
                    );
                }
            }
        }
    }
    if dirs.is_empty() {
        return (out, None);
    }
    let judged = dirs.first().map(|(dir, _, _)| dir.clone());

    // Each directory against the system's directories and everything else anvil uses.
    let rivals = match log_dir_rivals(config, config_path) {
        Ok(rivals) => rivals,
        Err(d) => {
            out.push(d);
            return (out, None);
        }
    };
    let broad = broad_or_data_volume();
    let secret = secret_dirs();
    for (dir, site, path) in &dirs {
        let head = format!("the directory {}", dir.display());
        if let Some(b) = broad.iter().find(|b| within(b, dir)) {
            refuse(
                site,
                path,
                format!(
                    "{head} is too broad: it is or holds the system directory {}; {DEDICATED}",
                    b.display()
                ),
            );
        } else if let Some(d) = secret.iter().find(|d| within(dir, d) || within(d, dir)) {
            let how = if same(dir, d) {
                "is"
            } else if within(dir, d) {
                "is inside"
            } else {
                "holds"
            };
            refuse(
                site,
                path,
                format!(
                    "{head} {how} the system directory {}, which anvil never writes \
                     logs in; {DEDICATED}",
                    d.display()
                ),
            );
        } else if let Some((shown, why)) = log_dir_system_problem(dir)
            .map(|why| (dir.as_path(), why))
            .or_else(|| {
                // As written too: the name may lead elsewhere today and not tomorrow.
                let written = path.parent()?;
                Some((written, log_dir_system_problem(written)?))
            })
        {
            refuse(
                site,
                path,
                format!(
                    "the directory {} {why}, where other programs keep their files; give \
                     the log files a directory of their own, such as /var/log/anvil",
                    shown.display()
                ),
            );
        }
        if let Some(seg) = dir.components().find_map(|c| match c {
            std::path::Component::Normal(n) if n.as_encoded_bytes().first() == Some(&b'.') => {
                Some(n.to_string_lossy().into_owned())
            }
            _ => None,
        }) {
            refuse(
                site,
                path,
                format!(
                    "{head} is beneath the hidden directory {seg:?} (a name starting with \
                     `.`); {DEDICATED}"
                ),
            );
        }
        for (what, p) in &rivals {
            let how = match (within(dir, p), within(p, dir)) {
                (true, true) => "is",
                (true, false) => "is inside",
                (false, true) => "holds",
                (false, false) => continue,
            };
            let why = if how == "is inside" {
                "a directory anvil reads or serves must not contain the logs"
            } else {
                "the log directory holds log files and nothing else anvil uses"
            };
            refuse(
                site,
                path,
                format!("{head} {how} {what} {}; {why}, so {DEDICATED}", p.display()),
            );
        }
    }
    (out, judged)
}

/// What [`log_files`] gives: the log directory, and each file name with its sites.
pub type LogFiles = (PathBuf, Vec<(std::ffi::OsString, Vec<String>)>);

/// The one log directory (the one the load judged) and each distinct file name
/// with the sites that use it, sorted by name; `None` when no site has a file. The
/// directory is [`Config::resolved_log_dir`] and nothing is looked at here: resolving the
/// written path a second time would follow a link that has changed since. Call it only on
/// a config that loaded: [`access_log_problems`] is what makes one directory and plain
/// names true. A config that did not come from `load` gives the directory as written,
/// which the open refuses when a link is on the way.
pub fn log_files(config: &Config) -> Option<LogFiles> {
    let mut dir = None;
    let mut files: std::collections::BTreeMap<std::ffi::OsString, Vec<String>> = Default::default();
    for (site, path) in site_log_paths(config) {
        let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
            continue;
        };
        if dir.is_none() {
            dir = Some(
                config
                    .resolved_log_dir
                    .clone()
                    .unwrap_or_else(|| parent.to_path_buf()),
            );
        }
        files
            .entry(name.to_os_string())
            .or_default()
            .push(site.to_string());
    }
    Some((dir?, files.into_iter().collect()))
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::path::{Path, PathBuf};

    const LISTENER: &str = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n";

    /// A canonical scratch directory with `conf/anvil.toml` holding `top` and a static
    /// root `w` at `root`.
    fn load(
        dir: &Path,
        top: &str,
        root: &Path,
    ) -> Result<crate::LoadedConfig, Vec<crate::Diagnostic>> {
        let conf = dir.join("conf");
        fs::create_dir_all(&conf).unwrap();
        let path = conf.join("anvil.toml");
        fs::write(
            &path,
            format!(
                "{top}\n[handlers.static_files.w]\nroot = {:?}\n{LISTENER}",
                root.display().to_string()
            ),
        )
        .unwrap();
        crate::load(&path)
    }

    /// A scratch directory whose own name does not start with `.` (a root beneath a
    /// hidden directory is refused).
    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
        let dir = fs::canonicalize(tmp.path()).unwrap();
        (tmp, dir)
    }

    fn refused(r: Result<crate::LoadedConfig, Vec<crate::Diagnostic>>, what: &str) {
        let errs = r.err().unwrap_or_else(|| panic!("{what}: accepted"));
        assert!(
            errs.iter()
                .any(|e| e.message.contains("[handlers.static_files.w] root")
                    && e.message.contains(what)),
            "{what}: {errs:?}"
        );
    }

    /// Regression (B4): a static root could be the config directory, sit inside it or hold
    /// it, so the config and anything beside it (credentials) was served.
    #[test]
    fn a_root_at_in_or_around_the_config_directory_is_refused() {
        let (_tmp, dir) = scratch();
        let conf = dir.join("conf");
        fs::create_dir_all(conf.join("www")).unwrap();
        refused(load(&dir, "", &conf), "the config file's directory");
        refused(
            load(&dir, "", &conf.join("www")),
            "the config file's directory",
        );
        refused(load(&dir, "", &dir), "the config file's directory");
        // A relative root that leads back into the config directory too.
        refused(
            load(&dir, "", Path::new(".")),
            "the config file's directory",
        );
    }

    /// Regression (B4): the ACME store (account and certificate keys), `[tls] cert_dir`,
    /// the admin socket's directory and a credentials file's directory could be served.
    #[test]
    fn a_root_at_in_or_around_anvils_own_directories_is_refused() {
        let (_tmp, dir) = scratch();
        for d in ["store", "certs", "admin", "x402", "dns", "www"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        fs::write(dir.join("x402/cdp.key"), "key_id x\nkey_secret y\n").unwrap();
        fs::write(dir.join("dns/cf.cred"), "token\n").unwrap();
        let acme = format!(
            "[acme]\nemail = \"a@example.test\"\nstore = {:?}\n",
            dir.join("store").display().to_string()
        );
        refused(load(&dir, &acme, &dir.join("store")), "the [acme] store");
        fs::create_dir_all(dir.join("store/certs")).unwrap();
        refused(
            load(&dir, &acme, &dir.join("store/certs")),
            "the [acme] store",
        );
        let tls = format!(
            "[tls]\ncert_dir = {:?}\n",
            dir.join("certs").display().to_string()
        );
        refused(load(&dir, &tls, &dir.join("certs")), "[tls] cert_dir");
        let admin = format!(
            "[global]\nadmin_socket = {:?}\n",
            dir.join("admin/admin.sock").display().to_string()
        );
        refused(
            load(&dir, &admin, &dir.join("admin")),
            "the [global] admin_socket directory",
        );
        let dns = format!(
            "{acme}[acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = {:?}\n",
            dir.join("dns/cf.cred").display().to_string()
        );
        refused(
            load(&dir, &dns, &dir.join("dns")),
            "[acme.dns.cf] credentials_file",
        );
        let x402 = "[x402]\nprice = \"0.05\"\nnetwork = \"eip155:84532\"\n\
             asset = \"0x036CbD53842c5426634e7929541eC2318f3dCF7e\"\n\
             pay_to = \"0x0000000000000000000000000000000000000001\"\n\
             facilitator = \"https://127.0.0.1:1/f\"\nauth = \"cdp\"\n\
             credentials_file = \"../x402/cdp.key\"\n";
        refused(
            load(&dir, x402, &dir.join("x402")),
            "[x402] credentials_file",
        );
        let keys = x402.replace("credentials_file", "challenge_key_file");
        refused(
            load(&dir, &keys, &dir.join("x402")),
            "[x402] challenge_key_file",
        );
        // None of them: accepted.
        let all = format!("{tls}{admin}{x402}");
        assert!(load(&dir, &all, &dir.join("www")).is_ok());
    }

    /// Regression (B4): `/`, `/etc`, `/home` and the other broad directories could be
    /// a static root. A directory beneath one of them (`/usr/share`) is not refused here.
    #[test]
    fn a_root_that_is_or_holds_a_broad_directory_is_refused() {
        let (_tmp, dir) = scratch();
        for broad in ["/", "/etc", "/usr", "/tmp"] {
            refused(load(&dir, "", Path::new(broad)), "too broad");
        }
        assert!(load(&dir, "", Path::new("/usr/share")).is_ok());
    }

    /// Regression caught: a static root over the directory a linked credential file is
    /// really in is accepted, whether the file is a link, a chain of links or reached
    /// through a linked directory; or the directory it is written in no longer counts.
    #[cfg(unix)]
    #[test]
    fn a_root_over_where_a_linked_credential_file_really_is_is_refused() {
        use std::os::unix::fs::symlink;
        let x402 = |key: &str, path: &str| {
            format!(
                "[x402]\nprice = \"0.05\"\nnetwork = \"eip155:84532\"\n\
                 asset = \"0x036CbD53842c5426634e7929541eC2318f3dCF7e\"\n\
                 pay_to = \"0x0000000000000000000000000000000000000001\"\n\
                 facilitator = \"https://127.0.0.1:1/f\"\n{key} = {path:?}\n"
            )
        };
        let dns = |path: &str| {
            format!(
                "[acme]\nemail = \"a@example.test\"\nstore = \"../store\"\n\
                 [acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = {path:?}\n"
            )
        };
        for shape in ["link", "chain", "linked directory"] {
            let (_tmp, dir) = scratch();
            for d in ["written", "middle", "real", "www"] {
                fs::create_dir_all(dir.join(d)).unwrap();
            }
            fs::write(dir.join("real/secret"), "made up\n").unwrap();
            let named = match shape {
                "link" => {
                    symlink(dir.join("real/secret"), dir.join("written/secret")).unwrap();
                    dir.join("written/secret")
                }
                "chain" => {
                    symlink(dir.join("real/secret"), dir.join("middle/secret")).unwrap();
                    symlink("../middle/secret", dir.join("written/secret")).unwrap();
                    dir.join("written/secret")
                }
                _ => {
                    // The linked directory holds a link itself.
                    symlink(dir.join("real/secret"), dir.join("middle/secret")).unwrap();
                    symlink(dir.join("middle"), dir.join("written/in")).unwrap();
                    dir.join("written/in/secret")
                }
            };
            let named = shown(&named);
            for (top, what) in [
                (x402("credentials_file", &named), "[x402] credentials_file"),
                (
                    x402("challenge_key_file", &named),
                    "[x402] challenge_key_file",
                ),
                (dns(&named), "[acme.dns.cf] credentials_file"),
            ] {
                refused(load(&dir, &top, &dir.join("real")), what);
                // As written: a linked directory's written place is the real one.
                if shape != "linked directory" {
                    refused(load(&dir, &top, &dir.join("written")), what);
                }
                let r = load(&dir, &top, &dir.join("www"));
                assert!(r.is_ok(), "{shape} {what}: {r:?}");
            }
        }
    }

    /// Regression caught: a directory of the ACME store that is a link elsewhere (the
    /// account keys) can be served from where it leads.
    #[cfg(unix)]
    #[test]
    fn a_root_over_where_a_link_in_the_acme_store_leads_is_refused() {
        let (_tmp, dir) = scratch();
        for d in ["store", "elsewhere/ca", "moved", "www"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        std::os::unix::fs::symlink(dir.join("elsewhere"), dir.join("store/accounts")).unwrap();
        let acme = format!(
            "[acme]\nemail = \"a@example.test\"\nstore = {:?}\n",
            shown(&dir.join("store"))
        );
        refused(load(&dir, &acme, &dir.join("elsewhere")), "[acme] store");
        assert!(load(&dir, &acme, &dir.join("www")).is_ok());
        // One account file kept elsewhere behind a link.
        fs::remove_file(dir.join("store/accounts")).unwrap();
        fs::create_dir_all(dir.join("store/accounts")).unwrap();
        fs::write(dir.join("moved/key"), "made up").unwrap();
        std::os::unix::fs::symlink(dir.join("moved/key"), dir.join("store/accounts/key")).unwrap();
        refused(load(&dir, &acme, &dir.join("moved")), "[acme] store");
    }

    /// Regression caught: a store with many certificates no longer loads.
    #[cfg(unix)]
    #[test]
    fn a_store_of_a_thousand_certificates_loads() {
        let (_tmp, dir) = scratch();
        for d in ["store/certs", "www"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        for i in 0..1000 {
            let v = dir.join(format!("store/versions/{i}.test/1"));
            fs::create_dir_all(&v).unwrap();
            fs::write(v.join("fullchain.pem"), "").unwrap();
            std::os::unix::fs::symlink("1", v.parent().unwrap().join("current")).unwrap();
            std::os::unix::fs::symlink(
                format!("../versions/{i}.test/current"),
                dir.join(format!("store/certs/{i}.test")),
            )
            .unwrap();
        }
        let acme = format!(
            "[acme]\nemail = \"a@example.test\"\nstore = {:?}\n",
            shown(&dir.join("store"))
        );
        let r = load(&dir, &acme, &dir.join("www"));
        assert!(r.is_ok(), "{r:?}");
    }

    /// Regression caught: a root written through the macOS data volume is compared by
    /// its spelling alone, so it can hold what anvil never serves.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_root_spelled_through_the_data_volume_is_judged_as_what_it_is() {
        let data = |p: &Path| PathBuf::from(format!("/System/Volumes/Data{}", p.display()));
        let (_tmp, dir) = scratch();
        fs::create_dir_all(dir.join("www")).unwrap();
        let conf = dir.join("conf");
        fs::create_dir_all(&conf).unwrap();
        refused(load(&dir, "", &data(&conf)), "the config file's directory");
        refused(load(&dir, "", &data(&dir)), "the config file's directory");
        refused(
            load(&dir, "", Path::new("/System/Volumes/Data/private/etc")),
            "/etc",
        );
        for broad in ["/System/Volumes/Data", "/System/Volumes", "/System"] {
            refused(load(&dir, "", Path::new(broad)), "too broad");
        }
        let r = load(&dir, "", &data(&dir.join("www")));
        assert!(r.is_ok(), "{r:?}");
    }

    /// The `[acme.dns.cf]` and `[peers]` tops that name `file`, each with its key.
    fn naming(file: &Path) -> [(String, &'static str); 2] {
        let dns = format!(
            "[acme]\nemail = \"a@example.test\"\nstore = \"../store\"\n\
             [acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = {:?}\n",
            shown(file)
        );
        [
            (dns, "[acme.dns.cf] credentials_file"),
            (peers(file, file, file), "[peers] key"),
        ]
    }

    /// Regression caught: a secret file behind a link that leads nowhere (the file or a
    /// directory above it) loads, so the place it will be in is not guarded.
    #[cfg(unix)]
    #[test]
    fn a_secret_file_behind_a_link_to_nothing_is_refused() {
        let (_tmp, dir) = scratch();
        fs::create_dir_all(dir.join("www")).unwrap();
        fs::create_dir_all(dir.join("keys")).unwrap();
        for (to, link) in [
            ("gone/key", "keys/dangling"),
            ("gone", "keys/nowhere"),
            ("keys/loop", "keys/loop"),
        ] {
            std::os::unix::fs::symlink(dir.join(to), dir.join(link)).unwrap();
        }
        for file in [
            "keys/dangling",
            "keys/nowhere/key",
            "keys/loop",
            // Where this will be cannot be told before `missing` exists.
            "keys/missing/../key",
        ] {
            for (top, what) in naming(&dir.join(file)) {
                let Err(errs) = load(&dir, &top, &dir.join("www")) else {
                    panic!("{file} {what}: accepted");
                };
                assert!(
                    errs.iter()
                        .any(|e| e.message.starts_with(what)
                            && e.message.contains("cannot be resolved")),
                    "{file} {what}: {errs:?}"
                );
            }
        }
    }

    /// Regression caught: a file that is only missing for now (being rewritten) refuses
    /// the config, or the directory it is written in stops being guarded.
    #[test]
    fn a_plain_missing_secret_file_is_guarded_where_it_is_written() {
        let (_tmp, dir) = scratch();
        fs::create_dir_all(dir.join("www")).unwrap();
        fs::create_dir_all(dir.join("keys")).unwrap();
        for file in ["keys/missing", "keys/later/key"] {
            for (top, what) in naming(&dir.join(file)) {
                let ok = load(&dir, &top, &dir.join("www"));
                assert!(ok.is_ok(), "{file} {what}: {:?}", ok.err());
                let Err(errs) = load(&dir, &top, &dir.join("keys")) else {
                    panic!("{file} {what}: a root over its directory was accepted");
                };
                assert!(
                    errs.iter()
                        .all(|e| !e.message.contains("cannot be resolved")),
                    "{errs:?}"
                );
            }
        }
        // As in 0.12.0: nothing is said about an `[x402]` file that is not there yet.
        let x402 = format!(
            "[x402]\npay_to = \"0x0000000000000000000000000000000000000001\"\n\
             facilitator = \"https://127.0.0.1:1/f\"\npayment_auth = true\n\
             challenge_key_file = {:?}\n",
            shown(&dir.join("keys/missing"))
        );
        let ok = load(&dir, &x402, &dir.join("www"));
        assert!(ok.is_ok(), "{:?}", ok.err());
    }

    /// Regression caught: a secret file this user may not reach is passed over without a
    /// word, so nobody learns that where it leads was not checked.
    #[cfg(unix)]
    #[test]
    fn a_secret_file_out_of_reach_is_warned_about() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, dir) = scratch();
        fs::create_dir_all(dir.join("www")).unwrap();
        fs::create_dir_all(dir.join("locked")).unwrap();
        let file = dir.join("locked/key");
        fs::write(&file, "made up").unwrap();
        let mode = |m| fs::set_permissions(dir.join("locked"), fs::Permissions::from_mode(m));
        mode(0).unwrap();
        // As root nothing is out of reach.
        let reached = fs::metadata(&file).is_ok();
        let [(_, _), (top, _)] = naming(&file);
        let loaded = load(&dir, &top, &dir.join("www"));
        let said = loaded.as_ref().map(|config| {
            super::static_root_warnings(&config.config, &dir.join("conf/anvil.toml"))
        });
        mode(0o700).unwrap();
        let said = said.unwrap();
        if reached {
            return;
        }
        let expected: Vec<String> = ["cert", "key", "ca"]
            .map(|field| {
                format!(
                    "[peers] {field} cannot be reached (permission denied), so where it \
                     leads is not checked against the [handlers.static_files.*] roots"
                )
            })
            .into();
        assert_eq!(said, expected);
    }

    /// Regression caught: many links into one directory have it read, and guarded, once
    /// for each of them.
    #[cfg(unix)]
    #[test]
    fn a_directory_many_links_lead_to_is_read_and_guarded_once() {
        let (_tmp, dir) = scratch();
        for d in ["certs", "shared", "moved", "www"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        fs::write(dir.join("moved/key"), "made up").unwrap();
        std::os::unix::fs::symlink(dir.join("moved/key"), dir.join("shared/k")).unwrap();
        for name in ["a.test", "b.test", "c.test"] {
            std::os::unix::fs::symlink(dir.join("shared"), dir.join("certs").join(name)).unwrap();
        }
        // A link back to the store itself reads nothing twice either.
        std::os::unix::fs::symlink(dir.join("certs"), dir.join("certs/self")).unwrap();
        let targets = super::link_targets(&dir.join("certs"));
        let key = targets.iter().filter(|t| **t == dir.join("moved/key"));
        assert_eq!(key.count(), 1, "{targets:?}");
        let tls = format!("[tls]\ncert_dir = {:?}\n", shown(&dir.join("certs")));
        let Err(errs) = load(&dir, &tls, &dir.join("shared")) else {
            panic!("accepted");
        };
        let said = errs
            .iter()
            .filter(|e| e.message.contains("[tls] cert_dir link"))
            .count();
        assert_eq!(said, 1, "{errs:?}");
    }

    /// Regression caught: links past a fixed number of entries in a certificate store
    /// are silently left unguarded.
    #[cfg(unix)]
    #[test]
    fn every_link_of_a_large_certificate_store_is_guarded() {
        let (_tmp, dir) = scratch();
        for d in ["certs", "moved", "www"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        let tls = format!("[tls]\ncert_dir = {:?}\n", shown(&dir.join("certs")));
        // Every entry is a link, each to a file of its own.
        for i in 0..5000 {
            let target = dir.join(format!("moved/{i}"));
            fs::write(&target, "").unwrap();
            std::os::unix::fs::symlink(target, dir.join(format!("certs/{i}"))).unwrap();
        }
        assert_eq!(super::link_targets(&dir.join("certs")).len(), 5000);
        let Err(errs) = load(&dir, &tls, &dir.join("moved")) else {
            panic!("accepted");
        };
        assert_eq!(errs.len(), 1, "{errs:?}");
        refused(load(&dir, &tls, &dir.join("moved")), "[tls] cert_dir link");
        assert!(load(&dir, &tls, &dir.join("www")).is_ok());
    }

    /// A `[peers]` section naming these three files.
    fn peers(cert: &Path, key: &Path, ca: &Path) -> String {
        format!(
            "[peers]\nname = \"edge-a\"\nbind = \"127.0.0.1:7946\"\ncert = {:?}\nkey = {:?}\n\
             ca = {:?}\n",
            cert.display().to_string(),
            key.display().to_string(),
            ca.display().to_string()
        )
    }

    /// Regression: a static root could be, hold or sit inside the directory of a `[peers]`
    /// file, so the node's private key was served. Each file has a directory of its own,
    /// so one field's guard cannot stand in for another's.
    #[test]
    fn a_root_at_in_or_around_a_peers_file_is_refused() {
        let (_tmp, dir) = scratch();
        let fields = ["cert", "key", "ca"];
        for f in fields {
            fs::create_dir_all(dir.join(f).join("d/sub")).unwrap();
            fs::write(dir.join(f).join("d/x.pem"), "made up").unwrap();
        }
        fs::create_dir_all(dir.join("www")).unwrap();
        let file = |f: &str| dir.join(f).join("d/x.pem");
        let top = peers(&file("cert"), &file("key"), &file("ca"));
        for f in fields {
            let d = dir.join(f).join("d");
            for (how, root) in [
                ("is", d.clone()),
                ("is inside", d.join("sub")),
                ("holds", dir.join(f)),
            ] {
                let what = format!("{how} the directory of [peers] {f} {}", d.display());
                refused(load(&dir, &top, &root), &what);
            }
        }
        assert!(load(&dir, &top, &dir.join("www")).is_ok());
        // A relative path is opened from the working directory, so that is what is guarded.
        let cwd = fs::canonicalize(std::env::current_dir().unwrap()).unwrap();
        let top = peers(&file("cert"), Path::new("x.key"), &file("ca"));
        refused(
            load(&dir, &top, &cwd),
            &format!("is the directory of [peers] key {}", cwd.display()),
        );
    }

    /// Regression: a `[peers]` file that is a link: a static root over the directory it
    /// leads to served the key as much as one over the link's own directory.
    #[cfg(unix)]
    #[test]
    fn a_root_where_a_linked_peers_file_leads_is_refused() {
        let (_tmp, dir) = scratch();
        let fields = ["cert", "key", "ca"];
        for f in fields {
            fs::create_dir_all(dir.join(f).join("real/d/sub")).unwrap();
            fs::create_dir_all(dir.join(f).join("links")).unwrap();
            fs::write(dir.join(f).join("real/d/x.pem"), "made up").unwrap();
            // Two links: `links/x.pem` -> `mid/x.pem` -> the file.
            fs::create_dir_all(dir.join(f).join("mid")).unwrap();
            std::os::unix::fs::symlink(
                dir.join(f).join("real/d/x.pem"),
                dir.join(f).join("mid/x.pem"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                dir.join(f).join("mid/x.pem"),
                dir.join(f).join("links/x.pem"),
            )
            .unwrap();
        }
        fs::create_dir_all(dir.join("www")).unwrap();
        let file = |f: &str| dir.join(f).join("links/x.pem");
        let top = peers(&file("cert"), &file("key"), &file("ca"));
        for f in fields {
            let links = dir.join(f).join("links");
            refused(
                load(&dir, &top, &links),
                &format!("is the directory of [peers] {f} {}", links.display()),
            );
            let d = dir.join(f).join("real/d");
            for (how, root) in [
                ("is", d.clone()),
                ("is inside", d.join("sub")),
                ("holds", dir.join(f).join("real")),
            ] {
                let what = format!("{how} where the [peers] {f} link leads, {}", d.display());
                refused(load(&dir, &top, &root), &what);
            }
        }
        assert!(load(&dir, &top, &dir.join("www")).is_ok());
    }

    /// The diagnostic names the root as written and what it collides with, never a file's
    /// contents.
    #[test]
    fn the_refusal_names_the_root_and_the_collision() {
        let (_tmp, dir) = scratch();
        let conf = dir.join("conf");
        fs::create_dir_all(&conf).unwrap();
        let errs = load(&dir, "", &conf).unwrap_err();
        let msg = &errs[0].message;
        assert!(msg.contains(&conf.display().to_string()), "{msg}");
        assert_eq!(errs[0].file, conf.join("anvil.toml"));
    }

    /// Regression (fix round 1): the system directories that hold secrets were refused
    /// only when the root was or held them, so `/etc/letsencrypt`, `/etc/ssl/private` or
    /// `/proc` could be served. A root inside one is refused too, whether it exists or not.
    #[test]
    fn a_root_inside_a_secret_system_directory_is_refused() {
        let (_tmp, dir) = scratch();
        for root in [
            "/etc/letsencrypt",
            "/etc/ssl/private",
            "/etc",
            "/root/site",
            "/proc",
            "/proc/self",
            "/sys/kernel",
            "/dev/shm",
            "/boot/efi",
            "/run/secrets",
        ] {
            let errs = load(&dir, "", Path::new(root))
                .err()
                .unwrap_or_else(|| panic!("{root}"));
            assert!(
                errs.iter()
                    .any(|e| e.message.contains("[handlers.static_files.w] root")
                        && e.message.contains("system directory")),
                "{root}: {errs:?}"
            );
        }
    }

    /// Regression (fix round 1): a root beneath a hidden directory (`~/.ssh`, `~/.aws`,
    /// a checkout's `.git`) was served.
    #[test]
    fn a_root_beneath_a_hidden_directory_is_refused() {
        let (_tmp, dir) = scratch();
        fs::create_dir_all(dir.join("home/.ssh")).unwrap();
        fs::create_dir_all(dir.join("repo/.git/objects")).unwrap();
        refused(load(&dir, "", &dir.join("home/.ssh")), "hidden");
        refused(load(&dir, "", &dir.join("repo/.git/objects")), "hidden");
        fs::create_dir_all(dir.join("home/www")).unwrap();
        assert!(load(&dir, "", &dir.join("home/www")).is_ok());
    }

    /// Regression (fix round 1): where the links in `[tls] cert_dir` lead (certbot's
    /// `live/` into `archive/`, which the sandbox grants) could be served.
    #[cfg(unix)]
    #[test]
    fn a_root_at_a_cert_dir_link_target_is_refused() {
        let (_tmp, dir) = scratch();
        fs::create_dir_all(dir.join("archive/a")).unwrap();
        fs::write(dir.join("archive/a/privkey1.pem"), "key").unwrap();
        fs::create_dir_all(dir.join("files/b")).unwrap();
        fs::write(dir.join("files/b/privkey1.pem"), "key").unwrap();
        fs::create_dir_all(dir.join("live/b")).unwrap();
        // An entry that is a link to a directory, and a file link one level down.
        std::os::unix::fs::symlink(dir.join("archive/a"), dir.join("live/a")).unwrap();
        std::os::unix::fs::symlink(
            dir.join("files/b/privkey1.pem"),
            dir.join("live/b/privkey.pem"),
        )
        .unwrap();
        let tls = format!(
            "[tls]\ncert_dir = {:?}\n",
            dir.join("live").display().to_string()
        );
        refused(
            load(&dir, &tls, &dir.join("archive/a")),
            "[tls] cert_dir link",
        );
        refused(
            load(&dir, &tls, &dir.join("archive")),
            "[tls] cert_dir link",
        );
        refused(
            load(&dir, &tls, &dir.join("files/b")),
            "[tls] cert_dir link",
        );
        fs::create_dir_all(dir.join("www")).unwrap();
        assert!(load(&dir, &tls, &dir.join("www")).is_ok());
    }

    /// Regression (fix round 1): a `conf.d` that is a link to a directory outside the config
    /// directory, or a `conf.d` file that is a link to a file elsewhere, could be served.
    #[cfg(unix)]
    #[test]
    fn a_root_over_conf_d_or_a_linked_member_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, dir) = scratch();
        let real = dir.join("confd-real");
        let sites = dir.join("sites");
        fs::create_dir_all(&real).unwrap();
        fs::create_dir_all(&sites).unwrap();
        fs::set_permissions(&real, fs::Permissions::from_mode(0o755)).unwrap();
        let target = sites.join("x.toml");
        fs::write(
            &target,
            "[[sites.x.rules]]\nthen = [{ respond = { status = 200 } }]\n",
        )
        .unwrap();
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        std::os::unix::fs::symlink(&target, real.join("x.toml")).unwrap();
        fs::create_dir_all(dir.join("conf")).unwrap();
        std::os::unix::fs::symlink(&real, dir.join("conf/conf.d")).unwrap();
        refused(load(&dir, "", &real), "the conf.d directory");
        refused(load(&dir, "", &sites), "a conf.d file");
        fs::create_dir_all(dir.join("www")).unwrap();
        assert!(load(&dir, "", &dir.join("www")).is_ok());
    }

    /// Fix round 2: a `conf.d` whose files cannot be listed (here a dangling link) left the
    /// linked-member collisions out of the static root check without a word; the error is
    /// reported now, not dropped.
    #[cfg(unix)]
    #[test]
    fn a_conf_d_that_cannot_be_listed_is_reported_by_the_static_root_check() {
        let (_tmp, dir) = scratch();
        let conf = dir.join("conf");
        fs::create_dir_all(&conf).unwrap();
        fs::create_dir_all(dir.join("www")).unwrap();
        let path = conf.join("anvil.toml");
        let src = format!(
            "[handlers.static_files.w]\nroot = {:?}\n{LISTENER}",
            dir.join("www").display().to_string()
        );
        let config = crate::parse_str(&src, &path).unwrap();
        let sources = crate::confd::Sources::new();
        assert!(super::static_root_problems(&config, &path, &sources).is_empty());
        std::os::unix::fs::symlink(dir.join("nowhere"), conf.join("conf.d")).unwrap();
        let problems = super::static_root_problems(&config, &path, &sources);
        assert!(
            problems.iter().any(|d| d.message.contains("conf.d")),
            "{problems:?}"
        );
    }

    /// `conf/anvil.toml` under `dir` holding `top` and one site per entry of `files`, each
    /// with `access_log = { file = <the string as given> }`.
    fn load_logs(
        dir: &Path,
        top: &str,
        files: &[(&str, String)],
    ) -> Result<crate::LoadedConfig, Vec<crate::Diagnostic>> {
        let conf = dir.join("conf");
        fs::create_dir_all(&conf).unwrap();
        let path = conf.join("anvil.toml");
        let mut src = format!("{top}\n");
        for (site, file) in files {
            src.push_str(&format!(
                "[sites.{site}]\naccess_log = {{ file = {file:?} }}\n"
            ));
        }
        src.push_str(LISTENER);
        fs::write(&path, src).unwrap();
        crate::load(&path)
    }

    fn shown(path: &Path) -> String {
        path.display().to_string()
    }

    /// One site `a` logging to `file`.
    fn one(file: impl AsRef<Path>) -> Vec<(&'static str, String)> {
        vec![("a", shown(file.as_ref()))]
    }

    /// The load failed with a diagnostic that names `site` and the key and holds `what`.
    fn log_refused(r: Result<crate::LoadedConfig, Vec<crate::Diagnostic>>, site: &str, what: &str) {
        let errs = r.err().unwrap_or_else(|| panic!("{what}: accepted"));
        let head = format!("site {site:?} access_log file ");
        assert!(
            errs.iter()
                .any(|e| e.message.starts_with(&head) && e.message.contains(what)),
            "{what}: {errs:?}"
        );
    }

    /// A scratch directory with an empty `logs` directory in it.
    fn scratch_logs() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let (tmp, dir) = scratch();
        let logs = dir.join("logs");
        fs::create_dir(&logs).unwrap();
        (tmp, dir, logs)
    }

    /// Regression caught: a log directory that is, holds or sits inside the directory of a
    /// `[peers]` file is accepted, so a site could log into the node's private key or beside
    /// it.
    #[test]
    fn a_log_directory_at_in_or_around_a_peers_file_is_refused() {
        let (_tmp, dir, logs) = scratch_logs();
        let fields = ["cert", "key", "ca"];
        for f in fields {
            fs::create_dir_all(dir.join(f).join("d/sub")).unwrap();
            fs::write(dir.join(f).join("d/x.pem"), "made up").unwrap();
        }
        let file = |f: &str| dir.join(f).join("d/x.pem");
        let top = peers(&file("cert"), &file("key"), &file("ca"));
        for f in fields {
            let d = dir.join(f).join("d");
            for at in [d.clone(), d.join("sub"), dir.join(f)] {
                let r = load_logs(&dir, &top, &one(at.join("a.log")));
                log_refused(r, "a", &format!("the directory of [peers] {f}"));
            }
        }
        // The key itself as the log file.
        let r = load_logs(&dir, &top, &one(file("key")));
        log_refused(r, "a", "the directory of [peers] key");
        assert!(load_logs(&dir, &top, &one(logs.join("a.log"))).is_ok());
    }

    /// Regression caught: a log directory written through the macOS data volume is
    /// compared by its spelling alone.
    #[cfg(target_os = "macos")]
    #[test]
    fn a_log_directory_spelled_through_the_data_volume_is_judged_as_what_it_is() {
        let data = |p: &Path| PathBuf::from(format!("/System/Volumes/Data{}", p.display()));
        let (_tmp, dir, logs) = scratch_logs();
        fs::create_dir_all(dir.join("conf")).unwrap();
        let r = load_logs(&dir, "", &one(data(&dir.join("conf")).join("a.log")));
        log_refused(r, "a", "the config file's directory");
        for (at, what) in [
            ("/System/Volumes/Data/private/etc/a.log", "/etc"),
            (
                "/System/Volumes/Data/private/var/log/a.log",
                "shared system directory",
            ),
            ("/System/Volumes/Data/a.log", "too broad"),
        ] {
            log_refused(load_logs(&dir, "", &one(at)), "a", what);
        }
        let r = load_logs(&dir, "", &one(data(&logs).join("a.log")));
        assert!(r.is_ok(), "{r:?}");
    }

    /// Regression caught: a relative log path (or an empty one) is accepted and lands
    /// wherever the working directory happens to be.
    #[test]
    fn log_path_must_be_absolute() {
        let (_tmp, dir, logs) = scratch_logs();
        for file in ["", "a.log", "logs/a.log", "./a.log", "../logs/a.log"] {
            let r = load_logs(&dir, "", &[("a", file.to_string())]);
            log_refused(r, "a", "is not an absolute path; ");
        }
        // The empty path is shown as written, so the message still reads.
        let errs = load_logs(&dir, "", &[("a", String::new())]).unwrap_err();
        assert!(
            errs[0]
                .message
                .starts_with("site \"a\" access_log file \"\": "),
            "{errs:?}"
        );
        assert!(load_logs(&dir, "", &one(logs.join("a.log"))).is_ok());
    }

    /// Regression caught [security]: a path with `..` or `.` is accepted, so the directory
    /// the operator reads in the config is not the directory anvil is granted and writes.
    /// Checked on the path as written, before anything is resolved: each of these resolves
    /// to a directory that would otherwise be fine.
    #[test]
    fn log_path_refuses_dot_dot() {
        let (_tmp, dir, logs) = scratch_logs();
        fs::create_dir(dir.join("other")).unwrap();
        let l = shown(&logs);
        let d = shown(&dir);
        for file in [
            format!("{d}/other/../logs/a.log"),
            format!("{l}/../logs/a.log"),
            format!("{l}/.."),
            format!("{l}/../a.log"),
        ] {
            log_refused(
                load_logs(&dir, "", &[("a", file)]),
                "a",
                "the component `..`; ",
            );
        }
        for file in [
            format!("{l}/./a.log"),
            format!("{d}/./logs/a.log"),
            format!("{l}/a.log/."),
            format!("{l}/."),
        ] {
            log_refused(
                load_logs(&dir, "", &[("a", file)]),
                "a",
                "the component `.`; ",
            );
        }
        // A doubled or trailing `/` is not a second way to write the same file.
        for file in [
            format!("{l}//a.log"),
            format!("{l}/a.log/"),
            format!("/{l}/a.log"),
        ] {
            log_refused(
                load_logs(&dir, "", &[("a", file)]),
                "a",
                "an empty component",
            );
        }
        // A name that merely holds dots is a name.
        assert!(load_logs(&dir, "", &one(logs.join("a..b.log"))).is_ok());
    }

    /// Regression caught: a file name a shell, glob or terminal can misread, a hidden one, or
    /// one longer than a directory entry can be. At the limit: 255 bytes pass, 256 fail.
    #[test]
    fn log_file_name_charset_and_length() {
        use std::ffi::OsStr;
        let (_tmp, dir, logs) = scratch_logs();
        for (name, why) in [
            (".a.log", "starts with `.`"),
            ("a b.log", "other than ASCII letters"),
            ("a*.log", "other than ASCII letters"),
            ("a$b.log", "other than ASCII letters"),
            ("a:b.log", "other than ASCII letters"),
            ("a\\b.log", "other than ASCII letters"),
            ("caf\u{e9}.log", "other than ASCII letters"),
            ("a\tb.log", "other than ASCII letters"),
            ("a\nb.log", "other than ASCII letters"),
        ] {
            assert!(
                super::log_file_name_ok(OsStr::new(name)).is_err(),
                "{name:?}"
            );
            log_refused(load_logs(&dir, "", &one(logs.join(name))), "a", why);
        }
        assert!(super::log_file_name_ok(OsStr::new("")).is_err());
        assert!(super::log_file_name_ok(OsStr::new(".")).is_err());
        assert!(super::log_file_name_ok(OsStr::new("..")).is_err());
        // A path with no file name at all.
        log_refused(
            load_logs(&dir, "", &[("a", "/".to_string())]),
            "a",
            "has no file name",
        );
        for name in ["a.log", "A-b_c.0.log", "site.example.test.log", "9"] {
            assert_eq!(super::log_file_name_ok(OsStr::new(name)), Ok(()), "{name}");
            assert!(load_logs(&dir, "", &one(logs.join(name))).is_ok(), "{name}");
        }
        let at = "a".repeat(255);
        let over = "a".repeat(256);
        assert_eq!(super::log_file_name_ok(OsStr::new(&at)), Ok(()));
        assert!(load_logs(&dir, "", &one(logs.join(&at))).is_ok());
        assert!(super::log_file_name_ok(OsStr::new(&over)).is_err());
        log_refused(
            load_logs(&dir, "", &one(logs.join(&over))),
            "a",
            "longer than 255 bytes",
        );
    }

    /// Regression caught: a log directory that is not there is accepted (and then created,
    /// or the start fails later with less to go on). anvil never creates it.
    #[test]
    fn log_dir_must_exist() {
        let (_tmp, dir, logs) = scratch_logs();
        let r = load_logs(&dir, "", &one(dir.join("nologs/a.log")));
        log_refused(r, "a", "does not exist; create it");
        assert!(!dir.join("nologs").exists());
        // Something that is not a directory where the directory should be.
        fs::write(logs.join("plain"), "").unwrap();
        let r = load_logs(&dir, "", &one(logs.join("plain/a.log")));
        log_refused(r, "a", "is not a directory");
    }

    /// Regression caught: two sites log to two directories, when one directory is all that
    /// is held and granted. The same directory written two ways is one directory.
    #[cfg(unix)]
    #[test]
    fn log_files_share_one_directory() {
        let (_tmp, dir, logs) = scratch_logs();
        fs::create_dir(dir.join("logs2")).unwrap();
        let two = [
            ("a", shown(&logs.join("a.log"))),
            ("b", shown(&dir.join("logs2/b.log"))),
        ];
        let errs = load_logs(&dir, "", &two).unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        let m = &errs[0].message;
        assert!(m.starts_with("site \"b\" access_log file "), "{m}");
        assert!(m.contains(&shown(&dir.join("logs2"))), "{m}");
        assert!(m.contains("site \"a\""), "{m}");
        assert!(m.contains(&shown(&logs)), "{m}");
        assert!(
            m.contains("; put every site's log file in one directory"),
            "{m}"
        );

        std::os::unix::fs::symlink(&logs, dir.join("alias")).unwrap();
        let same = [
            ("a", shown(&logs.join("a.log"))),
            ("b", shown(&dir.join("alias/b.log"))),
        ];
        let loaded = load_logs(&dir, "", &same).unwrap();
        let (held, files) = super::log_files(&loaded.config).unwrap();
        assert_eq!(held, logs);
        assert_eq!(files.len(), 2);
    }

    /// At the limit: 64 distinct log files load, 65 are refused. Sites that share a file
    /// count once.
    #[test]
    fn log_files_at_most_64() {
        let (_tmp, dir, logs) = scratch_logs();
        assert_eq!(super::MAX_LOG_FILES, 64);
        let sites: Vec<String> = (0..66).map(|i| format!("s{i:02}")).collect();
        let files = |n: usize, shared: usize| -> Vec<(&str, String)> {
            sites[..n]
                .iter()
                .enumerate()
                .map(|(i, s)| {
                    let name = if i < shared {
                        "shared.log".to_string()
                    } else {
                        format!("{s}.log")
                    };
                    (s.as_str(), shown(&logs.join(name)))
                })
                .collect()
        };
        let loaded = load_logs(&dir, "", &files(64, 0)).unwrap();
        assert_eq!(super::log_files(&loaded.config).unwrap().1.len(), 64);
        let errs = load_logs(&dir, "", &files(65, 0)).unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        let m = &errs[0].message;
        assert!(m.starts_with("site \"s64\" access_log file "), "{m}");
        assert!(m.contains("at most 64"), "{m}");
        assert!(m.contains("; have sites share a file"), "{m}");
        // 66 sites, three of them on one file: 64 distinct files.
        assert!(load_logs(&dir, "", &files(66, 3)).is_ok());
        log_refused(load_logs(&dir, "", &files(66, 2)), "s65", "at most 64");
    }

    /// Regression (Task 4, fix round 1): a directory other programs keep their files in
    /// (`/var/log` itself, anything in `/usr`) taken as the log directory. It is not
    /// "broad", and for an anvil run as root it passes the ownership check, so the write
    /// grant would cover `auth.log` or the binaries.
    #[test]
    fn log_dir_refuses_shared_system_directories() {
        const HINT: &str = "give the log files a directory of their own, such as /var/log/anvil";
        let (_tmp, dir, logs) = scratch_logs();
        for (file, what) in [
            ("/var/log/a.log", "the shared system directory"),
            ("/usr/bin/a.log", "inside the system directory"),
        ] {
            let r = load_logs(&dir, "", &[("a", file.to_string())]);
            let errs = r.err().unwrap_or_else(|| panic!("{file}: accepted"));
            assert!(
                errs.iter()
                    .any(|e| e.message.starts_with("site \"a\" access_log file ")
                        && e.message.contains(what)
                        && e.message.ends_with(HINT)),
                "{file}: {errs:?}"
            );
        }
        assert!(load_logs(&dir, "", &one(logs.join("a.log"))).is_ok());

        let problem = |p: &str| super::log_dir_system_problem(Path::new(p));
        // The directory itself; one of its own beneath it is what the hint asks for.
        for d in super::SHARED_LOG_DIRS {
            let why = problem(d).unwrap_or_else(|| panic!("{d}: accepted"));
            assert_eq!(why, format!("is the shared system directory {d}"));
            assert_eq!(problem(&format!("{d}/anvil")), None, "{d}/anvil");
        }
        assert_eq!(super::SHARED_LOG_DIRS.len(), 10);
        // The directory and everything inside it.
        for d in super::SYSTEM_TREES {
            let why = problem(d).unwrap_or_else(|| panic!("{d}: accepted"));
            assert_eq!(why, format!("is the system directory {d}"));
            let why = problem(&format!("{d}/a/b")).unwrap_or_else(|| panic!("{d}/a/b: accepted"));
            assert_eq!(why, format!("is inside the system directory {d}"));
        }
        assert_eq!(super::SYSTEM_TREES.len(), 10);
        // A name that only starts like one is another directory.
        for fine in [
            "/var/logs",
            "/usrlocal/logs",
            "/etcetera",
            "/data/var/log",
            "/srv/logs",
        ] {
            assert_eq!(problem(fine), None, "{fine}");
        }
        // The local state directory under `/usr/local` is `/var` again: its shared
        // directories are refused, one of the log files' own beneath them is not.
        assert_eq!(problem("/usr/local/var/log/anvil"), None);
        for d in ["/usr/local/var", "/usr/local/var/log", "/usr/local/var/lib"] {
            assert!(problem(d).is_some(), "{d}");
        }
        for d in ["/usr/local", "/usr/local/bin/x", "/usr/local/variable"] {
            assert!(problem(d).is_some(), "{d}");
        }
        // Where the local state directory leads is honoured only outside every system
        // tree: a link from it into `/usr/lib` or `/etc` excuses nothing.
        let trees: Vec<PathBuf> = ["/usr", "/etc", "/private/etc"]
            .iter()
            .map(PathBuf::from)
            .collect();
        let forms =
            |resolved: Option<&str>| super::local_state_forms(resolved.map(Path::new), &trees);
        let written = PathBuf::from("/usr/local/var");
        let only = std::slice::from_ref(&written);
        assert_eq!(forms(None), only);
        assert_eq!(forms(Some("/usr/local/var")), only);
        assert_eq!(
            forms(Some("/data/var")),
            [written.clone(), PathBuf::from("/data/var")]
        );
        for inside in [
            "/usr/lib/anvil",
            "/usr",
            "/etc/anvil",
            "/private/etc/x",
            "/",
        ] {
            assert_eq!(forms(Some(inside)), only, "{inside}");
        }
        // A name that only starts like a tree is outside it.
        assert_eq!(forms(Some("/usrlocal/var")).len(), 2);
        // The lists' resolved forms count too (`/etc` is `/private/etc` on macOS).
        for d in ["/etc", "/var/log"] {
            let Ok(real) = fs::canonicalize(d) else {
                continue;
            };
            assert!(super::log_dir_system_problem(&real).is_some(), "{real:?}");
            if d == "/var/log" {
                assert_eq!(super::log_dir_system_problem(&real.join("anvil")), None);
            }
        }
    }

    /// Regression caught: logs written straight into `/`, a broad system directory, a
    /// directory that holds secrets or kernel state, or a hidden directory.
    #[test]
    fn log_dir_refuses_broad_and_secret_dirs() {
        let (_tmp, dir, _logs) = scratch_logs();
        for file in ["/a.log", "/usr/a.log", "/tmp/a.log"] {
            let r = load_logs(&dir, "", &[("a", file.to_string())]);
            log_refused(r, "a", "is too broad");
        }
        for file in ["/etc/a.log", "/dev/a.log"] {
            let r = load_logs(&dir, "", &[("a", file.to_string())]);
            log_refused(r, "a", "the system directory");
        }
        // Inside one: whichever plain subdirectory of /etc this host has.
        let sub = fs::read_dir("/etc")
            .unwrap()
            .flatten()
            .map(|e| e.path())
            .find(|p| {
                p.is_dir()
                    && fs::read_dir(p).is_ok()
                    && !p.file_name().unwrap().as_encoded_bytes().starts_with(b".")
            })
            .expect("a readable subdirectory of /etc");
        let r = load_logs(&dir, "", &one(sub.join("a.log")));
        log_refused(r, "a", "is inside the system directory");

        fs::create_dir_all(dir.join(".cache/logs")).unwrap();
        let r = load_logs(&dir, "", &one(dir.join(".cache/logs/a.log")));
        log_refused(r, "a", "beneath the hidden directory \".cache\"");
    }

    /// Regression caught [security]: the log directory is, is inside or holds a directory
    /// anvil reads its config, keys or credentials from, or serves files from. The write
    /// grant would then cover those files, or the logs would be served.
    #[test]
    fn log_dir_refuses_anvils_own_dirs() {
        let (_tmp, dir, logs) = scratch_logs();
        let conf = dir.join("conf");
        for d in ["conf/logs", "www/logs", "logs/www", "store", "admin"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        // The config directory: equal, inside, holding.
        let what = "the config file's directory";
        let r = load_logs(&dir, "", &one(conf.join("a.log")));
        log_refused(r, "a", &format!("is {what}"));
        let r = load_logs(&dir, "", &one(conf.join("logs/a.log")));
        log_refused(r, "a", &format!("is inside {what}"));
        // Fix round 1 (M-4): "inside" says which way round the problem is.
        let r = load_logs(&dir, "", &one(conf.join("logs/a.log")));
        log_refused(
            r,
            "a",
            "; a directory anvil reads or serves must not contain the logs, so use",
        );
        let r = load_logs(&dir, "", &one(dir.join("a.log")));
        log_refused(r, "a", &format!("holds {what}"));

        // A static root: equal, the log directory inside it, it inside the log directory.
        let www = |root: &Path| format!("[handlers.static_files.w]\nroot = {:?}\n", shown(root));
        let what = "[handlers.static_files.w] root";
        let r = load_logs(&dir, &www(&dir.join("www")), &one(dir.join("www/a.log")));
        log_refused(r, "a", &format!("is {what}"));
        let r = load_logs(
            &dir,
            &www(&dir.join("www")),
            &one(dir.join("www/logs/a.log")),
        );
        log_refused(r, "a", &format!("is inside {what}"));
        let r = load_logs(&dir, &www(&logs.join("www")), &one(logs.join("a.log")));
        log_refused(r, "a", &format!("holds {what}"));

        // The ACME store and the admin socket's directory.
        let acme = format!(
            "[acme]\nemail = \"a@example.test\"\nstore = {:?}\n",
            shown(&dir.join("store"))
        );
        let r = load_logs(&dir, &acme, &one(dir.join("store/a.log")));
        log_refused(r, "a", "is the [acme] store");
        let admin = format!(
            "[global]\nadmin_socket = {:?}\n",
            shown(&dir.join("admin/admin.sock"))
        );
        let r = load_logs(&dir, &admin, &one(dir.join("admin/a.log")));
        log_refused(r, "a", "is the [global] admin_socket directory");

        // Beside all of them: accepted.
        let all = format!("{admin}{acme}{}", www(&dir.join("www")));
        assert!(load_logs(&dir, &all, &one(logs.join("a.log"))).is_ok());
    }

    /// Regression caught [security]: the log directory is where a map, list, `[asn]` or
    /// `[x402]` file lives, so a write there replaces what the next reload reads. A file
    /// that is a link is followed: where the file really is counts too.
    #[cfg(unix)]
    #[test]
    fn log_dir_refuses_data_file_dirs() {
        let (_tmp, dir, logs) = scratch_logs();
        fs::create_dir_all(dir.join("data")).unwrap();
        fs::create_dir_all(dir.join("x402")).unwrap();
        fs::write(dir.join("x402/cdp.key"), "key_id x\nkey_secret y\n").unwrap();
        for f in ["m.map", "l.list", "asn.mmdb", "bots.list", "more.list"] {
            let body = if f == "m.map" { "k v\n" } else { "k\n" };
            fs::write(logs.join(f), body).unwrap();
            fs::write(dir.join("data").join(f), body).unwrap();
        }
        let top = |at: &Path, which: &str| -> String {
            let f = |name: &str| shown(&at.join(name));
            match which {
                "map" => format!("[maps.m]\nfile = {:?}\n", f("m.map")),
                "list" => format!("[lists.l]\nfile = {:?}\nkind = \"host\"\n", f("l.list")),
                "asn" => format!("[asn]\ndatabase = {:?}\n", f("asn.mmdb")),
                _ => format!(
                    "[x402]\nprice = \"0.05\"\nnetwork = \"eip155:84532\"\n\
                     asset = \"0x036CbD53842c5426634e7929541eC2318f3dCF7e\"\n\
                     pay_to = \"0x0000000000000000000000000000000000000001\"\n\
                     facilitator = \"https://127.0.0.1:1/f\"\nauth = \"cdp\"\n\
                     credentials_file = \"../x402/cdp.key\"\n{which} = {:?}\n",
                    f(if which == "bot_list" {
                        "bots.list"
                    } else {
                        "more.list"
                    })
                ),
            }
        };
        for (which, what) in [
            ("map", "is the directory of [maps.m] file"),
            ("list", "is the directory of [lists.l] file"),
            ("asn", "is the directory of [asn] database"),
            ("bot_list", "is the directory of [x402] bot_list"),
            (
                "bot_list_extra",
                "is the directory of [x402] bot_list_extra",
            ),
        ] {
            let r = load_logs(&dir, &top(&logs, which), &one(logs.join("a.log")));
            log_refused(r, "a", what);
            // The same file kept elsewhere: accepted.
            let r = load_logs(
                &dir,
                &top(&dir.join("data"), which),
                &one(logs.join("a.log")),
            );
            assert!(r.is_ok(), "{which}: {r:?}");
        }
        // The CA files anvil trusts: `[acme] ca_roots_file` and an upstream's `tls.ca_file`.
        for at in [&logs, &dir.join("data")] {
            fs::write(at.join("roots.pem"), "").unwrap();
        }
        let roots = |at: &Path| {
            format!(
                "[acme]\nemail = \"a@example.test\"\nstore = {:?}\nca_roots_file = {:?}\n",
                shown(&dir.join("store")),
                shown(&at.join("roots.pem"))
            )
        };
        let ca = |at: &Path| {
            format!(
                "[upstreams.u]\nservers = [\"127.0.0.1:1\"]\ntls = {{ ca_file = {:?} }}\n",
                shown(&at.join("roots.pem"))
            )
        };
        let log = one(logs.join("a.log"));
        let r = load_logs(&dir, &roots(&logs), &log);
        log_refused(r, "a", "is the directory of [acme] ca_roots_file");
        let r = load_logs(&dir, &ca(&logs), &log);
        log_refused(r, "a", "is the directory of [upstreams.u] tls.ca_file");
        let r = load_logs(
            &dir,
            &format!("{}{}", roots(&dir.join("data")), ca(&dir.join("data"))),
            &log,
        );
        assert!(r.is_ok(), "{r:?}");
        // A relative path is taken against the config file's directory, as `load` reads it.
        let rel = "[maps.m]\nfile = \"../logs/m.map\"\n";
        let r = load_logs(&dir, rel, &one(logs.join("a.log")));
        log_refused(r, "a", "is the directory of [maps.m] file");
        // A map file that is a link into the log directory.
        std::os::unix::fs::symlink(logs.join("m.map"), dir.join("data/linked.map")).unwrap();
        let linked = format!(
            "[maps.m]\nfile = {:?}\n",
            shown(&dir.join("data/linked.map"))
        );
        let r = load_logs(&dir, &linked, &one(logs.join("a.log")));
        log_refused(r, "a", "is where [maps.m] file leads");
    }

    /// Regression caught [security] (I8): the log directory is, is inside or holds a
    /// `[global.sandbox] extra_read` or `extra_read_write` path, so one grant widens the
    /// other: the logs become readable, or the write grant reaches the operator's files.
    /// Compared resolved, so a link or a `..` in the other key hides nothing.
    #[cfg(unix)]
    #[test]
    fn log_dir_refuses_extra_read_and_extra_read_write() {
        let (_tmp, dir, logs) = scratch_logs();
        for d in ["data/logs", "logs/sub", "other"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        fs::write(logs.join("keep.txt"), "").unwrap();
        std::os::unix::fs::symlink(&logs, dir.join("alias")).unwrap();
        for field in ["extra_read", "extra_read_write"] {
            let top = |p: PathBuf| format!("[global.sandbox]\n{field} = [{:?}]\n", shown(&p));
            let what = format!("[global.sandbox] {field}");
            let log = one(logs.join("a.log"));
            // Equal.
            let r = load_logs(&dir, &top(logs.clone()), &log);
            log_refused(r, "a", &format!("is {what}"));
            // The log directory inside the entry.
            let r = load_logs(
                &dir,
                &top(dir.join("data")),
                &one(dir.join("data/logs/a.log")),
            );
            log_refused(r, "a", &format!("is inside {what}"));
            // The entry inside the log directory: a directory, then a file.
            let r = load_logs(&dir, &top(logs.join("sub")), &log);
            log_refused(r, "a", &format!("holds {what}"));
            let r = load_logs(&dir, &top(logs.join("keep.txt")), &log);
            log_refused(r, "a", &format!("holds {what}"));
            // The entry reaches the log directory through a link, or through `..`.
            let r = load_logs(&dir, &top(dir.join("alias")), &log);
            log_refused(r, "a", &format!("is {what}"));
            let r = load_logs(&dir, &top(dir.join("other/../logs")), &log);
            log_refused(r, "a", &format!("is {what}"));
            // Beside it: accepted.
            assert!(load_logs(&dir, &top(dir.join("data")), &log).is_ok());
        }
    }

    /// Regression caught [security]: something that is not a regular file sits at the log
    /// file's path (a link to a file elsewhere, a directory) and the config loads. A log
    /// directory reached through a link is accepted as the directory it really is.
    #[cfg(unix)]
    #[test]
    fn log_path_refuses_a_symlink() {
        let (_tmp, dir, logs) = scratch_logs();
        fs::create_dir(dir.join("other")).unwrap();
        fs::write(dir.join("other/victim"), "").unwrap();
        std::os::unix::fs::symlink(dir.join("other/victim"), logs.join("a.log")).unwrap();
        let r = load_logs(&dir, "", &one(logs.join("a.log")));
        log_refused(r, "a", "is a symbolic link; ");
        // A link that leads nowhere is a link all the same.
        std::os::unix::fs::symlink(dir.join("nowhere"), logs.join("b.log")).unwrap();
        let r = load_logs(&dir, "", &one(logs.join("b.log")));
        log_refused(r, "a", "is a symbolic link; ");
        fs::create_dir(logs.join("c.log")).unwrap();
        let r = load_logs(&dir, "", &one(logs.join("c.log")));
        log_refused(r, "a", "is not a regular file");
        // A regular file already there, and no file yet: both fine.
        fs::write(logs.join("d.log"), "").unwrap();
        assert!(load_logs(&dir, "", &one(logs.join("d.log"))).is_ok());
        assert!(load_logs(&dir, "", &one(logs.join("e.log"))).is_ok());

        // The directory through a link: the real directory is the one held.
        std::os::unix::fs::symlink(&logs, dir.join("alias")).unwrap();
        let loaded = load_logs(&dir, "", &one(dir.join("alias/e.log"))).unwrap();
        let (held, files) = super::log_files(&loaded.config).unwrap();
        assert_eq!(held, logs);
        assert_eq!(files, vec![("e.log".into(), vec!["a".to_string()])]);
        // And the link at the file's path is found through it too.
        let r = load_logs(&dir, "", &one(dir.join("alias/a.log")));
        log_refused(r, "a", "is a symbolic link; ");
    }

    /// Fix round 1 (I-1): `validate` run by a user who cannot search the log directory (an
    /// operator outside the group of a 0750 directory) was refused. The file cannot be
    /// looked at from here, which is not a fault of the config: it loads, and the open as
    /// the user anvil runs as is the check that binds.
    #[cfg(unix)]
    #[test]
    fn log_file_behind_a_directory_closed_to_this_user_loads() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, dir, logs) = scratch_logs();
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o000)).unwrap();
        // A user the mode bits do not hold back (root) has nothing to see here.
        let held_back = fs::symlink_metadata(logs.join("a.log"))
            .is_err_and(|e| e.kind() == std::io::ErrorKind::PermissionDenied);
        let r = load_logs(&dir, "", &one(logs.join("a.log")));
        fs::set_permissions(&logs, fs::Permissions::from_mode(0o700)).unwrap();
        if held_back {
            assert!(r.is_ok(), "{r:?}");
        }
    }

    /// What looking at the file's path found, case by case: nothing there and permission
    /// denied pass; any other error is refused, stated, with a fix that does not send the
    /// operator to another user.
    #[test]
    fn log_file_lstat_errors() {
        use std::io::{Error, ErrorKind};
        assert_eq!(
            super::log_file_found_problem(Err(ErrorKind::NotFound.into())),
            None
        );
        assert_eq!(
            super::log_file_found_problem(Err(ErrorKind::PermissionDenied.into())),
            None
        );
        for kind in [
            ErrorKind::Other,
            ErrorKind::InvalidInput,
            ErrorKind::TimedOut,
        ] {
            let why = super::log_file_found_problem(Err(Error::new(kind, "the reason")))
                .unwrap_or_else(|| panic!("{kind:?}: accepted"));
            assert!(
                why.starts_with("cannot be looked at (the reason); "),
                "{why}"
            );
            assert!(!why.contains("user anvil runs as"), "{why}");
        }
        let (_tmp, _dir, logs) = scratch_logs();
        assert_eq!(
            super::log_file_found_problem(fs::symlink_metadata(&logs))
                .as_deref()
                .map(|w| w.contains("is not a regular file")),
            Some(true)
        );
        fs::write(logs.join("a.log"), "").unwrap();
        assert_eq!(
            super::log_file_found_problem(fs::symlink_metadata(logs.join("a.log"))),
            None
        );
    }

    /// Fix round 1 (I-2): `A.log` and `a.log` are two names here and one file on a volume
    /// that folds case, so two writers would share a file unknowingly. Refused on every
    /// platform, naming both sites; the same spelling on two sites is still one file.
    #[test]
    fn log_file_names_differing_only_in_case_are_refused() {
        let (_tmp, dir, logs) = scratch_logs();
        let files = [
            ("a", shown(&logs.join("Site.log"))),
            ("b", shown(&logs.join("site.log"))),
            ("c", shown(&logs.join("Site.log"))),
            ("d", shown(&logs.join("SITE.LOG"))),
        ];
        let errs = load_logs(&dir, "", &files).unwrap_err();
        assert_eq!(errs.len(), 2, "{errs:?}");
        for (e, site) in errs.iter().zip(["b", "d"]) {
            let m = &e.message;
            assert!(
                m.starts_with(&format!("site {site:?} access_log file ")),
                "{m}"
            );
            assert!(m.contains("site \"a\""), "{m}");
            assert!(m.contains("Site.log"), "{m}");
            assert!(m.contains("; use one spelling"), "{m}");
        }
        assert!(load_logs(&dir, "", &files[..1]).is_ok());
        let same = [files[0].clone(), files[2].clone()];
        assert!(load_logs(&dir, "", &same).is_ok());
        // Folding is ASCII only and names are ASCII only: nothing else can collide.
        let apart = [
            ("a", shown(&logs.join("a-b.log"))),
            ("b", shown(&logs.join("a_b.log"))),
        ];
        assert!(load_logs(&dir, "", &apart).is_ok());
    }

    /// Fix round 1 (M-1): a credentials file that is a link into the log directory. Its
    /// own directory is on the list already; where it leads counts too.
    #[cfg(unix)]
    #[test]
    fn log_dir_refuses_where_a_credentials_link_leads() {
        let (_tmp, dir, logs) = scratch_logs();
        for d in ["x402", "dns", "store", "keys"] {
            fs::create_dir_all(dir.join(d)).unwrap();
        }
        let x402 = {
            "[x402]\nprice = \"0.05\"\nnetwork = \"eip155:84532\"\n\
             asset = \"0x036CbD53842c5426634e7929541eC2318f3dCF7e\"\n\
             pay_to = \"0x0000000000000000000000000000000000000001\"\n\
             facilitator = \"https://127.0.0.1:1/f\"\nauth = \"cdp\"\n\
             credentials_file = \"../x402/cdp.key\"\n"
                .to_string()
        };
        let dns = format!(
            "[acme]\nemail = \"a@example.test\"\nstore = {:?}\n\
             [acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = {:?}\n",
            shown(&dir.join("store")),
            shown(&dir.join("dns/cf.cred"))
        );
        let log = one(logs.join("a.log"));
        for (top, link, what) in [
            (
                x402,
                "x402/cdp.key",
                "is where [x402] credentials_file leads",
            ),
            (
                dns,
                "dns/cf.cred",
                "is where [acme.dns.cf] credentials_file leads",
            ),
        ] {
            let link = dir.join(link);
            // Kept elsewhere, as a file and then as a link: accepted.
            fs::write(&link, "x y\n").unwrap();
            let r = load_logs(&dir, &top, &log);
            assert!(r.is_ok(), "{what}: {r:?}");
            fs::remove_file(&link).unwrap();
            fs::write(dir.join("keys/k"), "x y\n").unwrap();
            std::os::unix::fs::symlink(dir.join("keys/k"), &link).unwrap();
            let r = load_logs(&dir, &top, &log);
            assert!(r.is_ok(), "{what}: {r:?}");
            // A link into the log directory.
            fs::remove_file(&link).unwrap();
            fs::write(logs.join("k"), "x y\n").unwrap();
            std::os::unix::fs::symlink(logs.join("k"), &link).unwrap();
            log_refused(load_logs(&dir, &top, &log), "a", what);
        }
    }

    /// Fix round 1 (M-2): a log directory that is there but does not resolve (here a link
    /// to itself) was answered with "does not exist; create it". The error is stated.
    #[cfg(unix)]
    #[test]
    fn log_dir_that_cannot_be_resolved_states_the_error() {
        let (_tmp, dir, _logs) = scratch_logs();
        std::os::unix::fs::symlink(dir.join("loop"), dir.join("loop")).unwrap();
        let errs = load_logs(&dir, "", &one(dir.join("loop/a.log"))).unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        let m = &errs[0].message;
        assert!(m.contains("cannot be resolved ("), "{m}");
        assert!(!m.contains("create it"), "{m}");
        assert!(!m.contains("does not exist"), "{m}");
    }

    /// Fix round 1 (M-3): a directory that stopped resolving after the config loaded is
    /// returned as written, so the open fails by name and the files are not dropped.
    #[test]
    fn log_files_keeps_a_directory_that_no_longer_resolves() {
        let (_tmp, dir, _logs) = scratch_logs();
        let gone = dir.join("gone");
        let src = format!(
            "[sites.a]\naccess_log = {{ file = {:?} }}\n{LISTENER}",
            shown(&gone.join("a.log"))
        );
        let config = crate::parse_str(&src, &dir.join("anvil.toml")).unwrap();
        assert_eq!(
            super::log_files(&config),
            Some((gone, vec![("a.log".into(), vec!["a".to_string()])]))
        );
    }

    /// [security] Regression: the log directory resolved again after the load, so that a
    /// link changed in between gives a directory the overlap rules never judged.
    #[cfg(unix)]
    #[test]
    fn log_files_keeps_the_directory_the_load_judged() {
        let (_tmp, dir, logs) = scratch_logs();
        let link = dir.join("link");
        std::os::unix::fs::symlink(&logs, &link).unwrap();
        let loaded = load_logs(&dir, "", &[("a", shown(&link.join("a.log")))]).unwrap();
        assert_eq!(loaded.config.resolved_log_dir.as_deref(), Some(&*logs));
        // Now it leads to the config's own directory, which the load would refuse.
        fs::remove_file(&link).unwrap();
        std::os::unix::fs::symlink(dir.join("conf"), &link).unwrap();
        assert_eq!(super::log_files(&loaded.config).unwrap().0, logs);
    }

    /// Two sites naming one file is one file with two users, listed once, sorted by name.
    #[test]
    fn two_sites_may_share_a_file() {
        let (_tmp, dir, logs) = scratch_logs();
        let files = [
            ("b", shown(&logs.join("shared.log"))),
            ("a", shown(&logs.join("shared.log"))),
            ("c", shown(&logs.join("c.log"))),
        ];
        let loaded = load_logs(&dir, "", &files).unwrap();
        assert_eq!(
            super::log_files(&loaded.config),
            Some((
                logs,
                vec![
                    ("c.log".into(), vec!["c".to_string()]),
                    ("shared.log".into(), vec!["a".to_string(), "b".to_string()]),
                ]
            ))
        );
    }

    /// Regression caught: a config with no log file pays for the check. Nothing is looked
    /// at: with a `conf.d` that cannot be listed (which the overlap list would report) the
    /// answer is still empty, for no `access_log`, an empty one, and `skip` alone.
    #[cfg(unix)]
    #[test]
    fn log_checks_look_at_nothing_without_a_file() {
        let (_tmp, dir, logs) = scratch_logs();
        let conf = dir.join("conf");
        fs::create_dir_all(&conf).unwrap();
        let path = conf.join("anvil.toml");
        let sources = crate::confd::Sources::new();
        std::os::unix::fs::symlink(dir.join("nowhere"), conf.join("conf.d")).unwrap();
        for body in [
            "",
            "access_log = {}",
            "access_log = { skip = [{ path_prefix = \"/healthz\" }] }",
        ] {
            let src = format!("[sites.a]\n{body}\n{LISTENER}");
            let config = crate::parse_str(&src, &path).unwrap();
            assert!(
                super::access_log_problems(&config, &path, &sources)
                    .0
                    .is_empty()
            );
            assert_eq!(super::log_files(&config), None);
        }
        // With a file the same broken `conf.d` is reported, not dropped.
        let src = format!(
            "[sites.a]\naccess_log = {{ file = {:?} }}\n{LISTENER}",
            shown(&logs.join("a.log"))
        );
        let config = crate::parse_str(&src, &path).unwrap();
        let (problems, _) = super::access_log_problems(&config, &path, &sources);
        assert!(
            problems.iter().any(|d| d.message.contains("conf.d")),
            "{problems:?}"
        );
    }

    /// Each refusal names the file that set the site: its `conf.d` file when it has one.
    #[cfg(unix)]
    #[test]
    fn log_refusal_names_the_file_that_set_the_site() {
        use std::os::unix::fs::PermissionsExt;
        let (_tmp, dir, _logs) = scratch_logs();
        let confd = dir.join("conf/conf.d");
        fs::create_dir_all(&confd).unwrap();
        fs::set_permissions(&confd, fs::Permissions::from_mode(0o755)).unwrap();
        let member = confd.join("b.toml");
        fs::write(&member, "[sites.b]\naccess_log = { file = \"b.log\" }\n").unwrap();
        fs::set_permissions(&member, fs::Permissions::from_mode(0o644)).unwrap();
        let errs = load_logs(&dir, "", &[("a", "a.log".to_string())]).unwrap_err();
        let file_of = |site: &str| {
            let head = format!("site {site:?} access_log file ");
            &errs
                .iter()
                .find(|e| e.message.starts_with(&head))
                .unwrap()
                .file
        };
        assert_eq!(file_of("a"), &dir.join("conf/anvil.toml"));
        assert_eq!(file_of("b"), &member);
    }
}
