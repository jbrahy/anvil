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

/// [`BROAD_DIRS`] and the home directory, resolved (those that exist), `/` always.
pub fn broad_dirs() -> Vec<PathBuf> {
    let mut out = vec![PathBuf::from("/")];
    let home = std::env::var_os("HOME").map(PathBuf::from);
    for p in BROAD_DIRS.iter().map(PathBuf::from).chain(home) {
        if p.is_absolute()
            && let Ok(r) = std::fs::canonicalize(&p)
        {
            out.push(r);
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

/// The directories a static root must neither be, sit inside, nor hold, each with what it
/// is. Paths are taken the way anvil uses them: relative `[x402] credentials_file` against
/// the config file's directory, the others as written.
fn guarded(config: &Config, config_path: &Path) -> Vec<(String, PathBuf)> {
    let base = config_path.parent().unwrap_or_else(|| Path::new(""));
    let mut out: Vec<(String, PathBuf)> = Vec::new();
    let mut add = |what: String, dir: Option<&Path>| {
        if let Some(p) = dir.and_then(resolve_lenient) {
            out.push((what, p));
        }
    };
    add("the config file's directory".to_string(), Some(base));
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
    out
}

/// Every `[handlers.static_files]` root of `config` (read from `config_path`) that would
/// expose anvil's own files: a root that is, sits inside, or holds the config file's
/// directory, the `[acme]` store, `[tls] cert_dir`, the admin socket's directory or the
/// directory of a credentials file; and a root that is or holds one of the
/// [broad directories](broad_dirs). A root that cannot be resolved is refused too. `config`
/// comes from [`crate::parse_config`], so each root is already resolved against the config
/// file's directory. Paths are compared resolved (symlinks followed).
pub fn static_root_problems(config: &Config, config_path: &Path) -> Vec<Diagnostic> {
    let statics = &config.handlers.static_files;
    if statics.is_empty() {
        return Vec::new();
    }
    let guarded = guarded(config, config_path);
    let broad = broad_dirs();
    let mut out = Vec::new();
    for (name, s) in statics {
        // Resolved once by `parse_config`, never joined again here.
        let root = match std::fs::canonicalize(&s.root) {
            Ok(root) => root,
            Err(e) => {
                out.push(Diagnostic {
                    file: config_path.to_path_buf(),
                    line: None,
                    message: format!(
                        "[handlers.static_files.{name}] root {} cannot be resolved: {e}",
                        s.root.display()
                    ),
                });
                continue;
            }
        };
        let head = format!("[handlers.static_files.{name}] root {}", s.root.display());
        let shown = if root == s.root {
            String::new()
        } else {
            format!(" (resolved {})", root.display())
        };
        if let Some(b) = broad.iter().find(|b| b.starts_with(&root)) {
            out.push(Diagnostic {
                file: config_path.to_path_buf(),
                line: None,
                message: format!(
                    "{head}{shown} is too broad: it is or holds the system directory {}; \
                     serve a directory made for the site",
                    b.display()
                ),
            });
            continue;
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
            out.push(Diagnostic {
                file: config_path.to_path_buf(),
                line: None,
                message: format!(
                    "{head}{shown} {how} {what} {}, which must never be served; \
                     serve a directory outside it",
                    p.display()
                ),
            });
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

    fn scratch() -> (tempfile::TempDir, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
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
}
