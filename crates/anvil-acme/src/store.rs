//! The managed certificate store.
//!
//! ```text
//! <store>/                          mode 700
//!   accounts/<sha256 of CA url>.json  mode 600, one account per CA directory
//!   versions/<dir>/<n>/             mode 700; fullchain.pem, privkey.pem (600), meta.toml
//!   versions/<dir>/current  ->  <n>   a relative symlink: the version being served
//!   certs/<dir>  ->  ../versions/<dir>/current   a relative symlink, made once; certs/ is
//!                                   what anvil_tls::CertStore::load reads
//! ```
//!
//! A write puts key, chain and meta (last) into a new numbered version directory, fsyncs
//! them, then renames a temporary symlink over `versions/<dir>/current`. That one rename is
//! the whole swap, so a reader sees the old pair or the new pair and a crash leaves one of
//! them. `certs/<dir>` is never replaced by a write: a reader listing `certs/` while a
//! renewal lands always finds the name (a directory entry renamed over during a listing may
//! be missed, as on btrfs). The previous version is kept; older ones are pruned. A version
//! is never changed once linked (only its `meta.toml` is replaced, atomically), but pruning
//! removes it: a reader that resolved the link to it just before two writes landed finds
//! its files gone, and must resolve the link again (`anvil_tls::CertStore::load` does, and
//! opens key and chain from the one version it resolved).
//!
//! A store written before `current` existed has `certs/<dir> -> ../versions/<dir>/<n>`. It
//! loads as it is; the next write (or restore) of that directory makes `current` first,
//! then points `certs/<dir>` at it with one rename, the only time that entry is replaced.

use crate::Challenge;
use serde::{Deserialize, Serialize};
use std::fs::{DirBuilder, File, OpenOptions};
use std::io::{self, Write};
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use time::OffsetDateTime;
use zeroize::Zeroizing;

const FULLCHAIN: &str = "fullchain.pem";
const PRIVKEY: &str = "privkey.pem";
const META: &str = "meta.toml";
const LINK_TMP: &str = ".link.tmp";
const CERTS_LINK_TMP: &str = ".certs-link.tmp";
const CURRENT: &str = "current";
const STATE: &str = "scheduler-state.json";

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
        "{} has mode {mode:04o}; group and other must have no access (chmod 700 or 600)",
        path.display()
    )]
    OpenPermissions { path: PathBuf, mode: u32 },
    #[error("{0:?} is not a usable certificate directory name")]
    BadName(String),
    /// `certs/<dir>` exists and is not a link this store made.
    #[error("certs/{0} exists and is not managed by anvil")]
    NotManaged(String),
    #[error("meta.toml for {name}: {reason}")]
    Meta { name: String, reason: String },
    /// A failure injected by `crash_at_for_test`.
    #[cfg(feature = "test-hooks")]
    #[error("injected failure")]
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
    /// Issued by anvil as a renewal for the same names as the certificate it replaced. Such
    /// a certificate is not counted against its domain's weekly cap when the counts are
    /// rebuilt at start.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub renewal: bool,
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

/// Where `write_cert` stops, as if the process were killed there.
#[cfg(feature = "test-hooks")]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CrashPoint {
    /// The new version is written and fsynced; `current` has not been swapped.
    BeforeSwap,
    /// `current` is swapped; `certs/<dir>` may not lead to it yet (a first write, or a
    /// store from before `current` being migrated).
    BeforeCertsLink,
    /// `current` is swapped and `certs/<dir>` leads to it; nothing was pruned.
    AfterSwap,
}

pub struct ManagedStore {
    root: PathBuf,
    #[cfg(feature = "test-hooks")]
    crash: std::sync::Mutex<Option<(CrashPoint, u32)>>,
    /// Test hook: the next this many keys are written group-readable (so they do not load).
    #[cfg(feature = "test-hooks")]
    open_keys: std::sync::Mutex<u32>,
}

impl std::fmt::Debug for ManagedStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ManagedStore")
            .field("root", &self.root)
            .finish()
    }
}

/// The mode of an existing directory or secret file must leave group and other out.
fn check_private(path: &Path, want_dir: bool) -> Result<(), StoreError> {
    let meta = std::fs::metadata(path).map_err(io_err(path))?;
    if want_dir && !meta.is_dir() {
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

pub(crate) fn check_private_file(path: &Path) -> Result<(), StoreError> {
    check_private(path, false)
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

/// Create `path` (which must not exist) with `mode` from the start, write, fsync.
fn write_new(path: &Path, bytes: &[u8], mode: u32) -> Result<(), StoreError> {
    let write = || -> io::Result<()> {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)?;
        f.write_all(bytes)?;
        f.sync_all()
    };
    write().map_err(io_err(path))
}

fn check_name(name: &str) -> Result<(), StoreError> {
    let bad = name.is_empty() || name.starts_with('.') || name.contains(['/', '\\', '\0']);
    if bad {
        return Err(StoreError::BadName(name.to_string()));
    }
    Ok(())
}

/// The numbered version directories under `versions/<dir>`.
fn version_numbers(vdir: &Path) -> Result<Vec<u64>, StoreError> {
    let mut out = Vec::new();
    for entry in std::fs::read_dir(vdir).map_err(io_err(vdir))? {
        let entry = entry.map_err(io_err(vdir))?;
        if let Some(n) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<u64>().ok())
        {
            out.push(n);
        }
    }
    Ok(out)
}

/// The file name (`<sha256 of the CA directory URL, hex>.json`) of the account for
/// `directory_url`. One trailing slash is ignored. `Meta::account` records this name.
pub fn account_file_name(directory_url: &str) -> String {
    let url = directory_url.strip_suffix('/').unwrap_or(directory_url);
    let digest = aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA256, url.as_bytes());
    let mut name = String::with_capacity(70);
    for b in digest.as_ref() {
        name.push_str(&format!("{b:02x}"));
    }
    name.push_str(".json");
    name
}

impl ManagedStore {
    /// Open (creating mode 700 if absent) the store at `dir`. An existing directory that
    /// group or other can access is refused, not repaired.
    pub fn open(dir: &Path) -> Result<ManagedStore, StoreError> {
        create_private_dir(dir)?;
        check_private(dir, true)?;
        for sub in ["certs", "versions", "accounts"] {
            let path = dir.join(sub);
            create_private_dir(&path)?;
            check_private(&path, true)?;
        }
        Ok(ManagedStore {
            root: dir.to_path_buf(),
            #[cfg(feature = "test-hooks")]
            crash: std::sync::Mutex::new(None),
            #[cfg(feature = "test-hooks")]
            open_keys: std::sync::Mutex::new(0),
        })
    }

    pub fn root(&self) -> &Path {
        &self.root
    }

    /// What the live resolver loads.
    pub fn certs_dir(&self) -> PathBuf {
        self.root.join("certs")
    }

    pub fn account_path(&self, directory_url: &str) -> PathBuf {
        self.root
            .join("accounts")
            .join(account_file_name(directory_url))
    }

    /// Test hook: make the next `write_cert` stop at `point`, leaving the disk as a kill
    /// there would.
    #[cfg(feature = "test-hooks")]
    pub fn crash_at_for_test(&self, point: CrashPoint) {
        self.crash_times_for_test(point, u32::MAX);
    }

    /// Test hook: write the next `times` private keys mode 640, which the loader refuses.
    #[cfg(feature = "test-hooks")]
    pub fn open_keys_for_test(&self, times: u32) {
        *self.open_keys.lock().unwrap() = times;
    }

    /// The mode the next private key is written with.
    fn key_mode(&self) -> u32 {
        #[cfg(feature = "test-hooks")]
        {
            let mut n = self.open_keys.lock().unwrap();
            if *n > 0 {
                *n -= 1;
                return 0o640;
            }
        }
        0o600
    }

    /// Test hook: make the next `times` writes stop at `point`.
    #[cfg(feature = "test-hooks")]
    pub fn crash_times_for_test(&self, point: CrashPoint, times: u32) {
        *self.crash.lock().unwrap() = Some((point, times));
    }

    #[cfg(feature = "test-hooks")]
    fn crashes_at(&self, point: CrashPoint) -> bool {
        match &mut *self.crash.lock().unwrap() {
            Some((p, n)) if *p == point && *n > 0 => {
                *n -= 1;
                true
            }
            _ => false,
        }
    }

    /// Write the account for `directory_url`, mode 600, atomically.
    pub fn write_account(
        &self,
        directory_url: &str,
        json: &Zeroizing<Vec<u8>>,
    ) -> Result<(), StoreError> {
        let dest = self.account_path(directory_url);
        let dir = dest.parent().expect("account files live in accounts/");
        let tmp = dir.join(".account.tmp");
        let _ = std::fs::remove_file(&tmp);
        write_new(&tmp, json, 0o600)?;
        std::fs::rename(&tmp, &dest).map_err(io_err(&dest))?;
        fsync_dir(dir)
    }

    /// Write a certificate: a new version directory (key mode 600, chain, `meta.toml` last),
    /// then one atomic swap of `versions/<dir_name>/current`. `certs/<dir_name>` is made
    /// (or migrated from a link straight to a version) only when it does not already lead
    /// to `current`.
    pub fn write_cert(
        &self,
        dir_name: &str,
        chain_pem: &str,
        key_pem: &Zeroizing<String>,
        meta: &Meta,
    ) -> Result<(), StoreError> {
        check_name(dir_name)?;
        let meta_toml = toml::to_string_pretty(meta).map_err(|e| StoreError::Meta {
            name: dir_name.to_string(),
            reason: e.to_string(),
        })?;
        let certs = self.certs_dir();
        let link = certs.join(dir_name);
        let versions = self.root.join("versions");
        let vdir = versions.join(dir_name);
        create_private_dir(&vdir)?;
        // The new `versions/<dir>` entry is durable before anything links to it.
        fsync_dir(&versions)?;

        // The version served now, if any. A real directory is not ours, unless it is empty
        // (it holds nothing to lose).
        let previous = match std::fs::symlink_metadata(&link) {
            Ok(m) if m.file_type().is_symlink() => self.linked_version(dir_name)?,
            Ok(m) if m.is_dir() && std::fs::remove_dir(&link).is_ok() => None,
            Ok(_) => return Err(StoreError::NotManaged(dir_name.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            Err(e) => return Err(io_err(&link)(e)),
        };

        let n = version_numbers(&vdir)?.into_iter().max().unwrap_or(0) + 1;
        let version = vdir.join(n.to_string());
        DirBuilder::new()
            .mode(0o700)
            .create(&version)
            .map_err(io_err(&version))?;
        write_new(&version.join(PRIVKEY), key_pem.as_bytes(), self.key_mode())?;
        write_new(&version.join(FULLCHAIN), chain_pem.as_bytes(), 0o644)?;
        write_new(&version.join(META), meta_toml.as_bytes(), 0o644)?;
        fsync_dir(&version)?;
        fsync_dir(&vdir)?;

        #[cfg(feature = "test-hooks")]
        if self.crashes_at(CrashPoint::BeforeSwap) {
            return Err(StoreError::Injected);
        }

        self.point_current(dir_name, n)?;

        #[cfg(feature = "test-hooks")]
        if self.crashes_at(CrashPoint::BeforeCertsLink) {
            return Err(StoreError::Injected);
        }

        self.link_certs(dir_name)?;

        #[cfg(feature = "test-hooks")]
        if self.crashes_at(CrashPoint::AfterSwap) {
            return Err(StoreError::Injected);
        }

        // Keep the new version and the one it replaced; drop the rest, including versions
        // a killed write left behind.
        for old in version_numbers(&vdir)? {
            if old != n && Some(old) != previous {
                let doomed = vdir.join(old.to_string());
                std::fs::remove_dir_all(&doomed).map_err(io_err(&doomed))?;
            }
        }
        fsync_dir(&vdir)
    }

    /// The swap: `versions/<dir_name>/current` renamed over by a link to version `n`.
    fn point_current(&self, dir_name: &str, n: u64) -> Result<(), StoreError> {
        let vdir = self.root.join("versions").join(dir_name);
        let tmp = vdir.join(LINK_TMP);
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(n.to_string(), &tmp).map_err(io_err(&tmp))?;
        let current = vdir.join(CURRENT);
        std::fs::rename(&tmp, &current).map_err(io_err(&current))?;
        fsync_dir(&vdir)
    }

    /// Make `certs/<dir_name>` lead to `versions/<dir_name>/current`, unless it already
    /// does: once for a new directory, or for one of a store written before `current`
    /// existed. The link is made in `versions/<dir_name>/` and renamed into `certs/`, so
    /// `certs/` never holds a half-made entry.
    fn link_certs(&self, dir_name: &str) -> Result<(), StoreError> {
        let certs = self.certs_dir();
        let link = certs.join(dir_name);
        let target = current_target(dir_name);
        if std::fs::read_link(&link).is_ok_and(|t| t == target) {
            return Ok(());
        }
        let tmp = self
            .root
            .join("versions")
            .join(dir_name)
            .join(CERTS_LINK_TMP);
        let _ = std::fs::remove_file(&tmp);
        std::os::unix::fs::symlink(&target, &tmp).map_err(io_err(&tmp))?;
        std::fs::rename(&tmp, &link).map_err(io_err(&link))?;
        fsync_dir(&certs)
    }

    /// The version the symlink `certs/<dir_name>` leads to: through `current`, or (a store
    /// written before `current` existed) straight to a numbered version. `None` when it
    /// leads to no version.
    fn linked_version(&self, dir_name: &str) -> Result<Option<u64>, StoreError> {
        let link = self.certs_dir().join(dir_name);
        let target = std::fs::read_link(&link).map_err(io_err(&link))?;
        if target != current_target(dir_name) {
            return Ok(version_of(&target));
        }
        let current = self.root.join("versions").join(dir_name).join(CURRENT);
        match std::fs::read_link(&current) {
            Ok(t) => Ok(version_of(&t)),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(&current)(e)),
        }
    }

    /// The version `certs/<dir_name>` leads to now; `None` when there is no link yet.
    pub fn current_version(&self, dir_name: &str) -> Result<Option<u64>, StoreError> {
        check_name(dir_name)?;
        let link = self.certs_dir().join(dir_name);
        match std::fs::symlink_metadata(&link) {
            Ok(m) if m.file_type().is_symlink() => self.linked_version(dir_name),
            Ok(m) if m.is_dir() && is_empty_dir(&link) => Ok(None),
            Ok(_) => Err(StoreError::NotManaged(dir_name.to_string())),
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(&link)(e)),
        }
    }

    /// Point `certs/<dir_name>` back at `version` (one atomic rename of `current`), or
    /// remove the link when `version` is `None` (there was no certificate before).
    pub fn restore_version(&self, dir_name: &str, version: Option<u64>) -> Result<(), StoreError> {
        check_name(dir_name)?;
        let certs = self.certs_dir();
        let link = certs.join(dir_name);
        match version {
            None => {
                match std::fs::remove_file(&link) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io_err(&link)(e)),
                }
                fsync_dir(&certs)?;
                let current = self.root.join("versions").join(dir_name).join(CURRENT);
                match std::fs::remove_file(&current) {
                    Ok(()) => {}
                    Err(e) if e.kind() == io::ErrorKind::NotFound => {}
                    Err(e) => return Err(io_err(&current)(e)),
                }
                Ok(())
            }
            Some(n) => {
                self.point_current(dir_name, n)?;
                self.link_certs(dir_name)
            }
        }
    }

    /// The scheduler's saved state, `<store>/scheduler-state.json`, if any. A file group or
    /// other can access is refused.
    pub fn read_state(&self) -> Result<Option<Vec<u8>>, StoreError> {
        let path = self.root.join(STATE);
        match std::fs::read(&path) {
            Ok(bytes) => {
                check_private_file(&path)?;
                Ok(Some(bytes))
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(io_err(&path)(e)),
        }
    }

    /// Replace the scheduler's saved state atomically, mode 600.
    pub fn write_state(&self, bytes: &[u8]) -> Result<(), StoreError> {
        let dest = self.root.join(STATE);
        let tmp = self.root.join(".state.tmp");
        let _ = std::fs::remove_file(&tmp);
        write_new(&tmp, bytes, 0o600)?;
        std::fs::rename(&tmp, &dest).map_err(io_err(&dest))?;
        fsync_dir(&self.root)
    }

    /// Replace the `meta.toml` of the version `certs/<dir_name>` points at, atomically (a
    /// temporary dot-file, fsync, rename). The pair is untouched and no version is added, so
    /// recording a failure or an ARI window never prunes the previous pair. The directory
    /// must already have a `meta.toml`.
    pub fn update_meta(&self, dir_name: &str, meta: &Meta) -> Result<(), StoreError> {
        check_name(dir_name)?;
        let text = toml::to_string_pretty(meta).map_err(|e| StoreError::Meta {
            name: dir_name.to_string(),
            reason: e.to_string(),
        })?;
        let dir = std::fs::canonicalize(self.certs_dir().join(dir_name))
            .map_err(io_err(&self.certs_dir().join(dir_name)))?;
        let dest = dir.join(META);
        std::fs::metadata(&dest).map_err(io_err(&dest))?;
        let tmp = dir.join(".meta.tmp");
        let _ = std::fs::remove_file(&tmp);
        write_new(&tmp, text.as_bytes(), 0o644)?;
        std::fs::rename(&tmp, &dest).map_err(io_err(&dest))?;
        fsync_dir(&dir)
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

/// What `certs/<dir_name>` holds in this layout: `../versions/<dir_name>/current`.
fn current_target(dir_name: &str) -> PathBuf {
    Path::new("..")
        .join("versions")
        .join(dir_name)
        .join(CURRENT)
}

/// The version number a link target names (its last component).
fn version_of(target: &Path) -> Option<u64> {
    target.file_name()?.to_str()?.parse().ok()
}

fn is_empty_dir(path: &Path) -> bool {
    std::fs::read_dir(path).is_ok_and(|mut d| d.next().is_none())
}

/// Whether `certs/<dir>` at `path` holds no certificate in a shape a write may replace: a
/// link that leads nowhere, or an empty directory. Anything else there (a file of any name)
/// is left alone.
pub fn holds_no_certificate(path: &Path) -> bool {
    match std::fs::symlink_metadata(path) {
        Ok(m) if m.file_type().is_symlink() => std::fs::metadata(path).is_err(),
        Ok(m) if m.is_dir() => is_empty_dir(path),
        _ => false,
    }
}

/// Every managed certificate under `<root>/certs` (directory name and meta), read without
/// creating or changing anything. Directories without a readable `meta.toml` are left out.
pub fn read_metas(root: &Path) -> Vec<(String, Meta)> {
    let Ok(read) = std::fs::read_dir(root.join("certs")) else {
        return Vec::new();
    };
    let mut out: Vec<(String, Meta)> = read
        .filter_map(|e| e.ok()?.file_name().into_string().ok())
        .filter(|n| !n.starts_with('.'))
        .filter_map(|n| {
            let text = std::fs::read_to_string(root.join("certs").join(&n).join(META)).ok()?;
            Some((n, toml::from_str(&text).ok()?))
        })
        .collect();
    out.sort_by(|a, b| a.0.cmp(&b.0));
    out
}
