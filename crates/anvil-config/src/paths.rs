//! Paths the config names that anvil must never hand out: the broad system directories
//! (shared with the sandbox, which never grants them as a directory), and the check that a
//! `[handlers.static_files]` root cannot serve anvil's own config, keys or credentials.

use crate::{Config, Diagnostic};
use std::path::{Path, PathBuf};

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

/// Most links followed in a certificate directory (its entries and theirs).
pub const MAX_CERT_LINKS: usize = 4096;

/// The links in `dir` and in its subdirectories (one level), resolved: what reading the
/// certificates there opens (the sandbox grants these, and a static root may not serve
/// them). At most [`MAX_CERT_LINKS`]; a link that leads nowhere is left
/// out (loading it fails on its own).
pub fn link_targets(dir: &Path) -> Vec<PathBuf> {
    let mut out = Vec::new();
    let mut seen = 0;
    let mut visit = |d: &Path, out: &mut Vec<PathBuf>, subdirs: &mut Vec<PathBuf>| {
        let Ok(entries) = std::fs::read_dir(d) else {
            return;
        };
        for e in entries.flatten() {
            seen += 1;
            if seen > MAX_CERT_LINKS {
                return;
            }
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
    let mut ignored = Vec::new();
    for s in subdirs {
        visit(&s, &mut out, &mut ignored);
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

/// The paths a static root must neither be, sit inside, nor hold, each with what it is.
/// Paths are taken the way anvil uses them: relative `[x402] credentials_file` against the
/// config file's directory, the others as written; each is resolved (links followed). An
/// error listing the `conf.d` files is returned, never dropped: without that list the
/// linked members cannot be guarded.
fn guarded(config: &Config, config_path: &Path) -> Result<Vec<(String, PathBuf)>, Diagnostic> {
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
        for (label, d) in &a.dns {
            if let Some(p) = &d.credentials_file {
                add(
                    format!("the directory of [acme.dns.{label}] credentials_file"),
                    p.parent(),
                );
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
    if let Some(p) = config
        .x402
        .as_ref()
        .and_then(|x| x.credentials_file.as_ref())
    {
        let p = base.join(p);
        add(
            "the directory of [x402] credentials_file".to_string(),
            p.parent(),
        );
    }
    // The paths as written, as `anvil run` opens them: a relative one from the working
    // directory.
    if let Some(p) = &config.peers {
        for (field, file) in [("cert", &p.cert), ("key", &p.key), ("ca", &p.ca)] {
            add(format!("the directory of [peers] {field}"), file.parent());
            // A link: the directory holding the file it leads to, too.
            if std::fs::symlink_metadata(file).is_ok_and(|m| m.file_type().is_symlink())
                && let Ok(t) = std::fs::canonicalize(file)
            {
                add(format!("where the [peers] {field} link leads,"), t.parent());
            }
        }
    }
    Ok(out)
}

/// Every `[handlers.static_files]` root of `config` (read from `config_path`) that would
/// expose anvil's own files or the system's secrets: a root that is, sits inside, or holds
/// the config file's directory (or where the config file links to), `conf.d` and where
/// its linked files lead, the `[acme]` store, `[tls] cert_dir` and where its links lead,
/// the admin socket's directory, the directory of a credentials file, or the directory of a
/// `[peers]` `cert`, `key` or `ca` and of where one that is a link leads; a root that is,
/// holds or sits inside one of the [secret system directories](SECRET_DIRS); a root that
/// is or holds one of the [broad directories](broad_dirs); and a root beneath a hidden
/// directory (a name starting with `.`). A root that cannot be resolved is refused too. `config`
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
    let guarded = match guarded(config, config_path) {
        Ok(guarded) => guarded,
        Err(d) => return vec![d],
    };
    let broad = broad_dirs();
    let secret = secret_dirs();
    let mut out = Vec::new();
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
        if let Some(b) = broad.iter().find(|b| b.starts_with(&root)) {
            refuse(format!(
                "{head}{shown} is too broad: it is or holds the system directory {}; \
                 serve a directory made for the site",
                b.display()
            ));
        } else if let Some(d) = secret
            .iter()
            .find(|d| root.starts_with(d) || d.starts_with(&root))
        {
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
            let how = if root == *p {
                "is"
            } else if root.starts_with(p) {
                "is inside"
            } else if p.starts_with(&root) {
                "holds"
            } else {
                continue;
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
}
