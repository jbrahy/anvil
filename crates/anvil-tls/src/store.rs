use crate::pem::PemKey;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;
use rustls::sign::CertifiedKey;
use std::fs::File;
use std::io::{self, Read};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};
use zeroize::Zeroizing;

const FULLCHAIN: &str = "fullchain.pem";
const PRIVKEY: &str = "privkey.pem";
/// What one certificate file may hold at most; a bigger one is refused, not read whole.
const MAX_FILE: u64 = 1 << 20;

/// One certificate directory that could not be loaded. `kept`: the certificate loaded from
/// it before (by `CertStore::load_keeping`) stays in the store in its place. `stray`: the
/// entry is not a certificate directory at all (a file such as a README, or a name that
/// starts with a dot such as `.DS_Store`, which is never loaded), worth a warning rather
/// than an error. An entry whose name was loaded before is never stray.
#[derive(Debug, thiserror::Error)]
#[error(
    "certificate directory {}: {reason}{}",
    dir.display(),
    if *kept { "; keeping the certificate loaded from it before" } else { "" }
)]
pub struct LoadError {
    pub dir: PathBuf,
    pub reason: String,
    pub kept: bool,
    pub stray: bool,
}

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("cannot read certificate directory {}: {source}", dir.display())]
    ReadDir {
        dir: PathBuf,
        source: std::io::Error,
    },
    #[error("default certificate {name:?} is not usable: {reason}")]
    Default { name: String, reason: String },
}

/// A loaded certificate: the directory name, the DNS names of the leaf
/// (lowercase), the signing key and chain, and the leaf's expiry.
#[derive(Debug)]
pub struct CertEntry {
    pub name: String,
    pub dns_names: Vec<String>,
    pub key: Arc<CertifiedKey>,
    pub not_after: SystemTime,
}

/// Certificates read from `<dir>/<name>/fullchain.pem` and `privkey.pem`.
#[derive(Debug)]
pub struct CertStore {
    entries: Vec<Arc<CertEntry>>,
    default: Option<Arc<CertEntry>>,
}

impl CertStore {
    /// Load every subdirectory of `dir` whose name does not start with a dot (a dot name
    /// is reported as stray and never loaded). A directory that fails is skipped and
    /// reported in the returned list; the configured `default` failing (or being
    /// absent) is fatal. Entries are ordered by directory name.
    pub fn load(
        dir: &Path,
        default: Option<&str>,
    ) -> Result<(CertStore, Vec<LoadError>), StoreError> {
        CertStore::load_keeping(dir, default, &[])
    }

    /// `load` again, for a reload of the same `dir`: a directory that fails keeps its entry
    /// from `previous` (the store loaded before, same name, same certificate), reported with
    /// `kept` set, so its names do not fall to the default certificate while it is broken (a
    /// certbot rotation half done, a key left group-readable), unless unexpired entries loaded
    /// afresh serve all of its names (then its later expiry would hide them). A directory with
    /// no previous entry is skipped as in `load`. A directory that is gone, or where following
    /// links finds neither `privkey.pem` nor `fullchain.pem` (both not found), is dropped:
    /// removing a directory or both files (or the files their links lead to) is how a
    /// certificate stops being served. Any other error on either file (a directory anvil may
    /// not search, an I/O error) keeps the previous entry, and so does something that is not
    /// a directory where one was (a regular file, a link to one): a name loaded before is
    /// never taken for a stray entry. The `default` failing stays fatal,
    /// as in `load`: the caller keeps everything it serves (a failed reload), which drops
    /// nothing.
    pub fn load_keeping(
        dir: &Path,
        default: Option<&str>,
        previous: &[Arc<CertEntry>],
    ) -> Result<(CertStore, Vec<LoadError>), StoreError> {
        let read = |source| StoreError::ReadDir {
            dir: dir.to_path_buf(),
            source,
        };
        let mut dirs = Vec::new();
        for item in std::fs::read_dir(dir).map_err(read)? {
            dirs.push(item.map_err(read)?.path());
        }
        load_listed(dir, dirs, default, previous)
    }

    pub fn entries(&self) -> &[Arc<CertEntry>] {
        &self.entries
    }

    pub fn default_entry(&self) -> Option<&Arc<CertEntry>> {
        self.default.as_ref()
    }
}

/// `CertStore::load_keeping` with the listing of `dir` taken: `dirs`.
fn load_listed(
    dir: &Path,
    mut dirs: Vec<PathBuf>,
    default: Option<&str>,
    previous: &[Arc<CertEntry>],
) -> Result<(CertStore, Vec<LoadError>), StoreError> {
    // A listing taken while a directory's link is renamed over may miss that name on
    // some filesystems; a previous name still there is loaded all the same.
    for e in previous {
        let path = dir.join(&e.name);
        if !dirs.contains(&path) && std::fs::symlink_metadata(&path).is_ok() {
            dirs.push(path);
        }
    }
    dirs.sort();

    let mut entries = Vec::new();
    let mut failed = Vec::new();
    let mut default_failure = None;
    for path in dirs {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let loaded = if name.starts_with('.') {
            // `.DS_Store`, `.git`, or a directory renamed to a dot name to disable it.
            Err("the name starts with a dot; skipped".to_string())
        } else {
            load_dir(&path, &name, &mut |_| {})
        };
        match loaded {
            Ok(e) => entries.push(Arc::new(e)),
            Err(reason) if default == Some(name.as_str()) => default_failure = Some(reason),
            Err(reason) => failed.push((path, name, reason)),
        }
    }
    // A previous entry is kept only once every directory has loaded: one whose names the
    // fresh entries all serve is dropped, or its later expiry would hide the fresh one.
    let fresh = entries.len();
    let mut errors = Vec::new();
    for (path, name, reason) in failed {
        let dot = name.starts_with('.');
        let before = previous.iter().find(|e| !dot && e.name == name);
        let kept = before
            .filter(|_| holds_a_pair_file(&path))
            .filter(|e| !covered(&e.dns_names, &entries[..fresh]));
        if let Some(e) = kept {
            entries.push(e.clone());
        }
        // A name loaded before is a broken certificate (an error), whatever is there now.
        let stray =
            before.is_none() && (dot || std::fs::metadata(&path).is_ok_and(|m| !m.is_dir()));
        errors.push(LoadError {
            dir: path,
            reason,
            kept: kept.is_some(),
            stray,
        });
    }
    entries.sort_by(|a, b| a.name.cmp(&b.name));
    let default = match default {
        None => None,
        Some(name) => match entries.iter().find(|e| e.name == name) {
            Some(e) if default_failure.is_none() => Some(e.clone()),
            _ => {
                return Err(StoreError::Default {
                    name: name.to_string(),
                    reason: default_failure
                        .unwrap_or_else(|| "no such certificate directory".to_string()),
                });
            }
        },
    };
    Ok((CertStore { entries, default }, errors))
}

/// Whether unexpired `fresh` entries serve every one of `names`: the same name, or, for a
/// name that is not a wildcard, a wildcard one label above it.
fn covered(names: &[String], fresh: &[Arc<CertEntry>]) -> bool {
    let now = SystemTime::now();
    let serves = |f: &str, n: &str| {
        f == n
            || (!n.starts_with("*.")
                && f.strip_prefix("*.")
                    .is_some_and(|rest| n.split_once('.').is_some_and(|(_, tail)| tail == rest)))
    };
    names.iter().all(|n| {
        fresh
            .iter()
            .any(|e| e.not_after > now && e.dns_names.iter().any(|f| serves(f, n)))
    })
}

/// Whether the directory at `path` may still hold its `privkey.pem` or `fullchain.pem`:
/// false only when following links finds nothing at `path`, or finds a directory holding
/// neither file (both not found). Something that is not a directory at `path` (a regular
/// file, a link to one, a FIFO) counts as there: it is not how a certificate is removed, so
/// in doubt the previous certificate is kept and the error reported. Any other error
/// (permission denied, an I/O error, a stale handle) counts as there too, so a directory
/// anvil cannot read for a while keeps its certificate rather than being dropped.
fn holds_a_pair_file(path: &Path) -> bool {
    match std::fs::metadata(path) {
        Ok(m) if m.is_dir() => {}
        Ok(_) => return true,
        Err(e) => return e.kind() != io::ErrorKind::NotFound,
    }
    let gone = |e: io::Error| {
        matches!(
            e.kind(),
            io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
        )
    };
    ![PRIVKEY, FULLCHAIN]
        .iter()
        .all(|f| std::fs::metadata(path.join(f)).is_err_and(gone))
}

/// How many times `load_dir` resolves a directory whose files vanished while it opened them.
const ATTEMPTS: u32 = 10;

/// Load the certificate directory at `path`. A version directory of the managed store is
/// never changed once linked, but a write prunes the one before the previous: a load that
/// resolved `certs/<dir>` to it just before two writes landed finds its files gone. Then
/// the link is resolved again (it now leads to a complete version), up to `ATTEMPTS`
/// times; anything else missing fails as before. `resolved` runs each time `path` has been
/// resolved, before its files are opened (a test seam for a write landing right there).
fn load_dir(path: &Path, name: &str, resolved: &mut dyn FnMut(&Path)) -> Result<CertEntry, String> {
    let mut attempt = 1;
    loop {
        match open_pair(path, resolved) {
            Ok((key, chain)) => return load_entry(key, chain, name),
            Err((_, true)) if attempt < ATTEMPTS => attempt += 1,
            Err((reason, _)) => return Err(reason),
        }
    }
}

/// Resolve `path` once and open the key and the chain from that one directory, so a link
/// swapped meanwhile (a renewal) cannot pair a new chain with an old key; once both are
/// open their content is fixed. `metadata` follows links, so certbot-style link layouts
/// load. The error says whether something was missing.
fn open_pair(path: &Path, resolved: &mut dyn FnMut(&Path)) -> Result<(File, File), (String, bool)> {
    let missing = |e: &io::Error| e.kind() == io::ErrorKind::NotFound;
    let meta =
        std::fs::metadata(path).map_err(|e| (format!("cannot be read: {e}"), missing(&e)))?;
    if !meta.is_dir() {
        return Err(("not a directory".to_string(), false));
    }
    let real = std::fs::canonicalize(path)
        .map_err(|e| (format!("cannot be resolved: {e}"), missing(&e)))?;
    resolved(&real);
    let key =
        open_file(&real.join(PRIVKEY)).map_err(|e| (format!("{PRIVKEY}: {e}"), missing(&e)))?;
    let chain =
        open_file(&real.join(FULLCHAIN)).map_err(|e| (format!("{FULLCHAIN}: {e}"), missing(&e)))?;
    Ok((key, chain))
}

/// Open `path` for reading without blocking: a FIFO opens at once (and is then refused as
/// not a regular file) instead of waiting for a writer, under the reload lock. A terminal
/// device opened by mistake never becomes anvil's controlling terminal.
fn open_file(path: &Path) -> io::Result<File> {
    let mut options = std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK | libc::O_NOCTTY);
    }
    options.open(path)
}

/// The metadata of the open file `what`, which must be a regular file (not a FIFO, a
/// device, a directory).
fn regular_file(file: &File, what: &str) -> Result<std::fs::Metadata, String> {
    let meta = file.metadata().map_err(|e| format!("{what}: {e}"))?;
    if !meta.is_file() {
        return Err(format!("{what} is not a regular file"));
    }
    Ok(meta)
}

/// Read the open file `what` into `buf`, at most `MAX_FILE` bytes; a file bigger than that
/// (or grown past it while read) is refused. `buf` is sized for `len` first, so a key is
/// not moved (leaving a copy) while it is read.
fn read_capped(file: &mut File, what: &str, len: u64, buf: &mut Vec<u8>) -> Result<(), String> {
    if len > MAX_FILE {
        return Err(format!("{what} is larger than 1 MiB"));
    }
    buf.reserve_exact(usize::try_from(len).unwrap_or(0).saturating_add(1));
    file.take(MAX_FILE + 1)
        .read_to_end(buf)
        .map_err(|e| format!("{what}: {e}"))?;
    if buf.len() as u64 > MAX_FILE {
        return Err(format!("{what} is larger than 1 MiB"));
    }
    Ok(())
}

fn load_entry(mut key_file: File, mut chain_file: File, name: &str) -> Result<CertEntry, String> {
    let key_meta = regular_file(&key_file, PRIVKEY)?;
    check_key_mode(&key_meta)?;
    let chain_meta = regular_file(&chain_file, FULLCHAIN)?;
    let mut chain_pem = Vec::new();
    read_capped(&mut chain_file, FULLCHAIN, chain_meta.len(), &mut chain_pem)?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_slice_iter(&chain_pem)
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{FULLCHAIN}: {e}"))?;
    let leaf = chain
        .first()
        .ok_or_else(|| format!("{FULLCHAIN} holds no certificate"))?;
    let (dns_names, not_after) = leaf_facts(leaf)?;
    let mut key_pem = Zeroizing::new(Vec::new());
    read_capped(&mut key_file, PRIVKEY, key_meta.len(), &mut key_pem)?;
    // Decoded by anvil, so the base64 and the DER are wiped too once the signer holds its
    // own copy.
    let key = PemKey::parse(&key_pem).map_err(|e| format!("{PRIVKEY}: {e}"))?;
    let signer =
        aws_lc_rs::sign::any_supported_type(&key.key()).map_err(|e| format!("{PRIVKEY}: {e}"))?;
    let key = CertifiedKey::new(chain, signer);
    key.keys_match()
        .map_err(|e| format!("{PRIVKEY} does not match {FULLCHAIN}: {e}"))?;
    if not_after < SystemTime::now() {
        tracing::warn!(cert = name, "certificate has expired; loading it anyway");
    }
    Ok(CertEntry {
        name: name.to_string(),
        dns_names,
        key: Arc::new(key),
        not_after,
    })
}

/// A private key readable by group or other is refused.
#[cfg(unix)]
fn check_key_mode(meta: &std::fs::Metadata) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{PRIVKEY} has mode {mode:04o}; group and other must have no access (chmod 600)"
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_mode(_meta: &std::fs::Metadata) -> Result<(), String> {
    Ok(())
}

/// The DNS names (lowercase) in the leaf of a certificate chain; empty when the chain has no
/// parseable leaf.
pub fn leaf_dns_names(key: &CertifiedKey) -> Vec<String> {
    key.cert
        .first()
        .and_then(|leaf| leaf_facts(leaf).ok())
        .map(|(names, _)| names)
        .unwrap_or_default()
}

/// DNS subjectAltNames (lowercase) and notAfter of a leaf certificate.
fn leaf_facts(der: &CertificateDer<'_>) -> Result<(Vec<String>, SystemTime), String> {
    use x509_parser::extensions::GeneralName;
    let (_, cert) = x509_parser::parse_x509_certificate(der.as_ref())
        .map_err(|e| format!("{FULLCHAIN}: leaf certificate: {e}"))?;
    let mut names = Vec::new();
    if let Ok(Some(san)) = cert.subject_alternative_name() {
        for gn in &san.value.general_names {
            if let GeneralName::DNSName(n) = gn {
                let n = n.to_ascii_lowercase();
                let n = n.strip_suffix('.').unwrap_or(&n).to_string();
                let body = n.strip_prefix("*.").unwrap_or(&n);
                if body.is_empty() || body.contains('*') {
                    return Err(format!("unsupported wildcard name {n:?}"));
                }
                names.push(n);
            }
        }
    }
    if names.is_empty() {
        return Err("leaf certificate has no DNS subjectAltName".to_string());
    }
    let secs = cert.validity().not_after.timestamp();
    let not_after = match u64::try_from(secs) {
        Ok(s) => SystemTime::UNIX_EPOCH + Duration::from_secs(s),
        Err(_) => SystemTime::UNIX_EPOCH,
    };
    Ok((names, not_after))
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    /// A self-signed pair for `name`, written into `dir` (key mode 600). Returns the leaf.
    fn write_pair(dir: &Path, name: &str) -> Vec<u8> {
        use std::os::unix::fs::PermissionsExt;
        let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(FULLCHAIN), ck.cert.pem()).unwrap();
        let key = dir.join(PRIVKEY);
        std::fs::write(&key, ck.signing_key.serialize_pem()).unwrap();
        std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o600)).unwrap();
        ck.cert.der().to_vec()
    }

    /// Regression caught (the pre-existing `live_load_never_sees_a_mismatched_pair` race):
    /// the loader resolves `certs/a` to version 1, then two writes land before it opens the
    /// files, the second pruning version 1, so the load fails with `privkey.pem: No such
    /// file or directory` and the name vanishes from the store. The write lands at exactly
    /// that point here, every time.
    #[test]
    fn a_version_pruned_after_resolving_is_resolved_again() {
        let t = tempfile::tempdir().unwrap();
        let versions = t.path().join("versions");
        write_pair(&versions.join("1"), "a.example");
        let new_leaf = write_pair(&versions.join("3"), "a.example");
        let certs = t.path().join("certs");
        std::fs::create_dir(&certs).unwrap();
        std::os::unix::fs::symlink("../versions/1", certs.join("a")).unwrap();

        let mut resolved = Vec::new();
        let entry = load_dir(&certs.join("a"), "a", &mut |real| {
            resolved.push(real.to_path_buf());
            if resolved.len() == 1 {
                // The writer: swap the link to the new version, prune the old one.
                std::os::unix::fs::symlink("../versions/3", certs.join(".tmp")).unwrap();
                std::fs::rename(certs.join(".tmp"), certs.join("a")).unwrap();
                std::fs::remove_dir_all(versions.join("1")).unwrap();
            }
        })
        .unwrap_or_else(|e| panic!("the load lost the race: {e}"));
        assert_eq!(entry.key.cert[0].as_ref(), new_leaf.as_slice());
        assert_eq!(resolved.len(), 2);
        assert!(resolved[1].ends_with("versions/3"), "{resolved:?}");
    }

    /// A key that is really missing (not a race) still fails, after a bounded number of
    /// attempts, naming the file.
    #[test]
    fn a_missing_key_fails_after_a_few_attempts() {
        let t = tempfile::tempdir().unwrap();
        write_pair(&t.path().join("a"), "a.example");
        std::fs::remove_file(t.path().join("a").join(PRIVKEY)).unwrap();
        let mut attempts = 0;
        let err = load_dir(&t.path().join("a"), "a", &mut |_| attempts += 1).unwrap_err();
        assert!(err.starts_with("privkey.pem: "), "{err}");
        assert_eq!(attempts, ATTEMPTS, "bounded");
    }

    /// Regression caught: a reload whose listing of the certificate directory missed a
    /// name (an entry renamed over during the listing, as btrfs and overlayfs can) drops
    /// that certificate for the reload. A name loaded before and still there is loaded
    /// again from disk; one that is really gone is not.
    #[test]
    fn a_name_the_listing_missed_is_loaded_again() {
        let t = tempfile::tempdir().unwrap();
        write_pair(&t.path().join("a"), "a.example");
        write_pair(&t.path().join("b"), "b.example");
        let (first, errs) = CertStore::load(t.path(), None).unwrap();
        assert!(errs.is_empty(), "{errs:?}");
        let listing = || vec![t.path().join("a")];

        let new_b = write_pair(&t.path().join("b"), "b.example");
        let (store, errs) = load_listed(t.path(), listing(), None, first.entries()).unwrap();
        assert!(errs.is_empty(), "{errs:?}");
        let names: Vec<&str> = store.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a", "b"]);
        assert_eq!(store.entries()[1].key.cert[0].as_ref(), new_b.as_slice());

        std::fs::remove_dir_all(t.path().join("b")).unwrap();
        let (store, errs) = load_listed(t.path(), listing(), None, first.entries()).unwrap();
        assert!(errs.is_empty(), "{errs:?}");
        let names: Vec<&str> = store.entries().iter().map(|e| e.name.as_str()).collect();
        assert_eq!(names, ["a"]);
    }
}
