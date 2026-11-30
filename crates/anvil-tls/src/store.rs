use rustls::crypto::aws_lc_rs;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::sign::CertifiedKey;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, SystemTime};

const FULLCHAIN: &str = "fullchain.pem";
const PRIVKEY: &str = "privkey.pem";

/// One certificate directory that could not be loaded. `kept`: the certificate loaded from
/// it before (by `CertStore::load_keeping`) stays in the store in its place.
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
    /// Load every subdirectory of `dir`. A directory that fails is skipped and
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
    /// `kept` set, so its names do not fall to the default certificate while it is broken
    /// (a certbot rotation half done, a key left group-readable). A directory with no
    /// previous entry is skipped as in `load`. A directory that is gone is dropped: only one
    /// still there and failing is kept. The `default` failing stays fatal, as in `load`:
    /// the caller keeps everything it serves (a failed reload), which drops nothing.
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
        let mut errors = Vec::new();
        let mut default_failure = None;
        for path in dirs {
            let name = path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            // metadata() follows symlinks, so certbot-style link layouts load.
            let loaded = match std::fs::metadata(&path) {
                // Resolve links once: every file is then read from the same directory, so a
                // link swapped mid-load (a renewal) cannot pair a new chain with an old key.
                Ok(m) if m.is_dir() => std::fs::canonicalize(&path)
                    .map_err(|e| format!("cannot be resolved: {e}"))
                    .and_then(|real| load_entry(&real, &name)),
                Ok(_) => Err("not a directory".to_string()),
                Err(e) => Err(format!("cannot be read: {e}")),
            };
            match loaded {
                Ok(e) => entries.push(Arc::new(e)),
                Err(reason) => {
                    if default == Some(name.as_str()) {
                        default_failure = Some(reason);
                        continue;
                    }
                    let kept = previous.iter().find(|e| e.name == name);
                    if let Some(e) = kept {
                        entries.push(e.clone());
                    }
                    errors.push(LoadError {
                        dir: path,
                        reason,
                        kept: kept.is_some(),
                    });
                }
            }
        }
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

    pub fn entries(&self) -> &[Arc<CertEntry>] {
        &self.entries
    }

    pub fn default_entry(&self) -> Option<&Arc<CertEntry>> {
        self.default.as_ref()
    }
}

fn load_entry(dir: &Path, name: &str) -> Result<CertEntry, String> {
    let key_path = dir.join(PRIVKEY);
    check_key_mode(&key_path)?;
    let chain: Vec<CertificateDer<'static>> = CertificateDer::pem_file_iter(dir.join(FULLCHAIN))
        .map_err(|e| format!("{FULLCHAIN}: {e}"))?
        .collect::<Result<_, _>>()
        .map_err(|e| format!("{FULLCHAIN}: {e}"))?;
    let leaf = chain
        .first()
        .ok_or_else(|| format!("{FULLCHAIN} holds no certificate"))?;
    let (dns_names, not_after) = leaf_facts(leaf)?;
    let key = PrivateKeyDer::from_pem_file(&key_path).map_err(|e| format!("{PRIVKEY}: {e}"))?;
    let signer =
        aws_lc_rs::sign::any_supported_type(&key).map_err(|e| format!("{PRIVKEY}: {e}"))?;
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
fn check_key_mode(path: &Path) -> Result<(), String> {
    use std::os::unix::fs::PermissionsExt;
    let meta = std::fs::metadata(path).map_err(|e| format!("{PRIVKEY}: {e}"))?;
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(format!(
            "{PRIVKEY} has mode {mode:04o}; group and other must have no access (chmod 600)"
        ));
    }
    Ok(())
}

#[cfg(not(unix))]
fn check_key_mode(_path: &Path) -> Result<(), String> {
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
