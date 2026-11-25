//! The managed certificate store.
//!
//! ```text
//! <store>/                      mode 700
//!   account.json                mode 600
//!   certs/                      mode 700, read by anvil_tls::CertStore::load
//!     <dir>/{fullchain.pem, privkey.pem (600), meta.toml}
//! ```
//!
//! A write stages every file as a dot-file in the target directory and fsyncs it, hard
//! links the current pair to `.*.old`, then renames key, chain and meta (in that order)
//! into place and fsyncs the directory. The only window where chain and key disagree is
//! between the key rename and the chain rename. `open` closes it after a crash: a `.old`
//! pair beside a mismatched current pair is put back.

use crate::Challenge;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
use rustls::sign::CertifiedKey;
use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use time::OffsetDateTime;
use zeroize::Zeroizing;

const FULLCHAIN: &str = "fullchain.pem";
const PRIVKEY: &str = "privkey.pem";
const META: &str = "meta.toml";
const ACCOUNT: &str = "account.json";

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("{}: {source}", path.display())]
    Io {
        path: PathBuf,
        #[source]
        source: io::Error,
    },
    #[error("{} is not a directory", .0.display())]
    NotDirectory(PathBuf),
    #[error(
        "{} has mode {mode:04o}; group and other must have no access (chmod 700)",
        path.display()
    )]
    OpenPermissions { path: PathBuf, mode: u32 },
    #[error("{0:?} is not a usable certificate directory name")]
    BadName(String),
    #[error("meta.toml for {name}: {reason}")]
    Meta { name: String, reason: String },
    /// A failure injected by `fail_rename_for_test`.
    #[error("injected rename failure")]
    Injected,
}

fn io_err(path: &Path) -> impl FnOnce(io::Error) -> StoreError + '_ {
    move |source| StoreError::Io {
        path: path.to_path_buf(),
        source,
    }
}

/// What anvil knows about a certificate it manages.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Meta {
    pub names: Vec<String>,
    pub issuer: String,
    #[serde(with = "time::serde::rfc3339")]
    pub not_before: OffsetDateTime,
    #[serde(with = "time::serde::rfc3339")]
    pub not_after: OffsetDateTime,
    #[serde(default, with = "ari_window", skip_serializing_if = "Option::is_none")]
    pub ari_window: Option<(OffsetDateTime, OffsetDateTime)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ari_explanation_url: Option<String>,
    pub challenge: Challenge,
    pub account: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_error: Option<String>,
    #[serde(default)]
    pub failures: u32,
    #[serde(
        default,
        with = "time::serde::rfc3339::option",
        skip_serializing_if = "Option::is_none"
    )]
    pub next_attempt: Option<OffsetDateTime>,
}

mod ari_window {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};
    use time::OffsetDateTime;

    #[derive(Serialize, Deserialize)]
    struct Repr(
        #[serde(with = "time::serde::rfc3339")] OffsetDateTime,
        #[serde(with = "time::serde::rfc3339")] OffsetDateTime,
    );

    pub fn serialize<S: Serializer>(
        v: &Option<(OffsetDateTime, OffsetDateTime)>,
        s: S,
    ) -> Result<S::Ok, S::Error> {
        v.map(|(a, b)| Repr(a, b)).serialize(s)
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        d: D,
    ) -> Result<Option<(OffsetDateTime, OffsetDateTime)>, D::Error> {
        Ok(Option::<Repr>::deserialize(d)?.map(|Repr(a, b)| (a, b)))
    }
}

/// A rename failure to inject: fail the `at`th rename of the next `write_cert`; with
/// `crash` set, leave everything exactly as a kill would (no cleanup, no recovery).
#[derive(Clone, Copy)]
struct Injection {
    at: usize,
    crash: bool,
}

pub struct ManagedStore {
    root: PathBuf,
    inject: Mutex<Option<Injection>>,
}

impl std::fmt::Debug for ManagedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedStore")
            .field("root", &self.root)
            .finish()
    }
}

fn check_private_dir(path: &Path) -> Result<(), StoreError> {
    let meta = std::fs::metadata(path).map_err(io_err(path))?;
    if !meta.is_dir() {
        return Err(StoreError::NotDirectory(path.to_path_buf()));
    }
    let mode = meta.permissions().mode() & 0o777;
    if mode & 0o077 != 0 {
        return Err(StoreError::OpenPermissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    Ok(())
}

fn create_private_dir(path: &Path) -> Result<(), StoreError> {
    match std::fs::symlink_metadata(path) {
        Ok(_) => Ok(()),
        Err(e) if e.kind() == io::ErrorKind::NotFound => DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(path)
            .map_err(io_err(path)),
        Err(e) => Err(io_err(path)(e)),
    }
}

fn fsync_dir(dir: &Path) -> Result<(), StoreError> {
    File::open(dir)
        .and_then(|d| d.sync_all())
        .map_err(io_err(dir))
}

/// Create a fresh dot-file at `dir/.<name>.tmp` with `mode` from the start, write, fsync.
fn stage(dir: &Path, name: &str, bytes: &[u8], mode: u32) -> Result<PathBuf, StoreError> {
    let path = dir.join(format!(".{name}.tmp"));
    let _ = std::fs::remove_file(&path);
    let write = || -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(&path)?;
        f.write_all(bytes)?;
        f.sync_all()
    };
    write().map_err(io_err(&path))?;
    Ok(path)
}

fn old_name(name: &str) -> String {
    format!(".{name}.old")
}

fn leftovers() -> [String; 5] {
    [
        format!(".{FULLCHAIN}.tmp"),
        format!(".{PRIVKEY}.tmp"),
        format!(".{META}.tmp"),
        old_name(FULLCHAIN),
        old_name(PRIVKEY),
    ]
}

/// The chain's leaf and the key belong together.
fn pair_matches(dir: &Path) -> bool {
    let chain: Result<Vec<CertificateDer<'static>>, _> =
        CertificateDer::pem_file_iter(dir.join(FULLCHAIN))
            .and_then(|it| it.collect::<Result<Vec<_>, _>>());
    let Ok(chain) = chain else { return false };
    let Ok(key) = PrivateKeyDer::from_pem_file(dir.join(PRIVKEY)) else {
        return false;
    };
    let Ok(signer) = rustls::crypto::aws_lc_rs::sign::any_supported_type(&key) else {
        return false;
    };
    CertifiedKey::new(chain, signer).keys_match().is_ok()
}

/// Settle a directory after an interrupted write: put the old pair back if the current
/// one is mismatched, then remove every temp and backup.
fn recover_dir(dir: &Path) -> Result<(), StoreError> {
    let old_chain = dir.join(old_name(FULLCHAIN));
    let old_key = dir.join(old_name(PRIVKEY));
    if old_chain.exists() && old_key.exists() && !pair_matches(dir) {
        // Key first, as the write did: the pair is whole again after the second rename.
        std::fs::rename(&old_key, dir.join(PRIVKEY)).map_err(io_err(&old_key))?;
        std::fs::rename(&old_chain, dir.join(FULLCHAIN)).map_err(io_err(&old_chain))?;
    }
    for name in leftovers() {
        match std::fs::remove_file(dir.join(&name)) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(io_err(&dir.join(&name))(e)),
        }
    }
    fsync_dir(dir)
}

fn check_name(name: &str) -> Result<(), StoreError> {
    let bad = name.is_empty() || name.starts_with('.') || name.contains(['/', '\\', '\0']);
    if bad {
        return Err(StoreError::BadName(name.to_string()));
    }
    Ok(())
}

impl ManagedStore {
    /// Open (creating mode 700 if absent) the store at `dir`. An existing directory that
    /// group or other can access is refused, not repaired. Interrupted writes are settled.
    pub fn open(dir: &Path) -> Result<ManagedStore, StoreError> {
        create_private_dir(dir)?;
        check_private_dir(dir)?;
        let certs = dir.join("certs");
        create_private_dir(&certs)?;
        check_private_dir(&certs)?;
        let read = || std::fs::read_dir(&certs).map_err(io_err(&certs));
        for entry in read()? {
            let path = entry.map_err(io_err(&certs))?.path();
            if path.is_dir()
                && !path
                    .file_name()
                    .is_some_and(|n| n.as_encoded_bytes().starts_with(b"."))
            {
                recover_dir(&path)?;
            }
        }
        Ok(ManagedStore {
            root: dir.to_path_buf(),
            inject: Mutex::new(None),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    pub fn certs_dir(&self) -> PathBuf {
        self.root.join("certs")
    }

    pub fn account_path(&self) -> PathBuf {
        self.root.join(ACCOUNT)
    }

    /// Test hook: fail the `nth` (1-based) rename of the next `write_cert`. The renames
    /// are key, chain, meta. With `crash`, nothing is cleaned up, as if the process died.
    #[doc(hidden)]
    pub fn fail_rename_for_test(&self, nth: usize, crash: bool) {
        *self.inject.lock().unwrap() = Some(Injection { at: nth, crash });
    }

    /// Write `<store>/account.json`, mode 600, atomically.
    pub fn write_account(&self, json: &Zeroizing<Vec<u8>>) -> Result<(), StoreError> {
        let tmp = stage(&self.root, ACCOUNT, json, 0o600)?;
        let dest = self.account_path();
        std::fs::rename(&tmp, &dest).map_err(io_err(&dest))?;
        fsync_dir(&self.root)
    }

    /// Write a certificate directory: chain, key (mode 600) and `meta.toml`, last.
    pub fn write_cert(
        &self,
        dir_name: &str,
        chain_pem: &str,
        key_pem: &Zeroizing<String>,
        meta: &Meta,
    ) -> Result<(), StoreError> {
        check_name(dir_name)?;
        let dir = self.certs_dir().join(dir_name);
        create_private_dir(&dir)?;
        recover_dir(&dir)?;
        let meta_toml = toml::to_string_pretty(meta).map_err(|e| StoreError::Meta {
            name: dir_name.to_string(),
            reason: e.to_string(),
        })?;
        let injection = self.inject.lock().unwrap().take();
        match self.swap_in(&dir, chain_pem, key_pem, &meta_toml, injection) {
            Err(StoreError::Injected) if injection.is_some_and(|i| i.crash) => {
                Err(StoreError::Injected)
            }
            Err(e) => {
                // Not a crash: settle the directory now. A failure here is secondary.
                let _ = recover_dir(&dir);
                Err(e)
            }
            Ok(()) => Ok(()),
        }
    }

    fn swap_in(
        &self,
        dir: &Path,
        chain_pem: &str,
        key_pem: &Zeroizing<String>,
        meta_toml: &str,
        injection: Option<Injection>,
    ) -> Result<(), StoreError> {
        let chain_tmp = stage(dir, FULLCHAIN, chain_pem.as_bytes(), 0o644)?;
        let key_tmp = stage(dir, PRIVKEY, key_pem.as_bytes(), 0o600)?;
        let meta_tmp = stage(dir, META, meta_toml.as_bytes(), 0o644)?;
        fsync_dir(dir)?;
        for name in [FULLCHAIN, PRIVKEY] {
            let current = dir.join(name);
            if current.exists() {
                let old = dir.join(old_name(name));
                std::fs::hard_link(&current, &old).map_err(io_err(&old))?;
            }
        }
        let renames = [(key_tmp, PRIVKEY), (chain_tmp, FULLCHAIN), (meta_tmp, META)];
        for (n, (from, name)) in renames.into_iter().enumerate() {
            let renames = n + 1;
            if injection.is_some_and(|i| i.at == renames) {
                return Err(StoreError::Injected);
            }
            let to = dir.join(name);
            std::fs::rename(&from, &to).map_err(io_err(&to))?;
        }
        for name in [old_name(FULLCHAIN), old_name(PRIVKEY)] {
            let _ = std::fs::remove_file(dir.join(name));
        }
        fsync_dir(dir)
    }

    /// The certificate's metadata, or `None` when the directory has no `meta.toml`
    /// (such a directory is served but never renewed).
    pub fn read_meta(&self, dir_name: &str) -> Result<Option<Meta>, StoreError> {
        check_name(dir_name)?;
        let path = self.certs_dir().join(dir_name).join(META);
        let text = match std::fs::read_to_string(&path) {
            Ok(t) => t,
            Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(io_err(&path)(e)),
        };
        toml::from_str(&text)
            .map(Some)
            .map_err(|e| StoreError::Meta {
                name: dir_name.to_string(),
                reason: e.to_string(),
            })
    }
}
