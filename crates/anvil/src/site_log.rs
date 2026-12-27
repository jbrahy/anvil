//! Per-site access log files: judging the log directory, opening a file beneath it, and
//! the writers.
//!
//! The log directory is opened once, before confinement, and held to exit. Every log file
//! is opened relative to that handle by [`LogDir::open_file`] and judged on the open
//! descriptor, never by a second look at its path. Nothing here changes a mode or an
//! owner, truncates, renames or removes: what does not pass is refused as it stands.
//!
//! Each file has a bounded queue and a writer thread of its own ([`Sink`]), and after the
//! start only that thread writes to the file or opens it again ([`FileOut`]). Everyone
//! else posts a request and waits until a deadline ([`Asks`]), so a disk that is full or
//! a mount that hangs holds no request, no other file, no reload and no exit.

use std::any::Any;
use std::collections::{BTreeMap, BTreeSet};
use std::ffi::{OsStr, OsString};
use std::fs::File;
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::os::unix::fs::{FileExt, MetadataExt};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, Weak};
use std::time::{Duration, Instant};

use anvil_capacity::Held;
use anvil_config::paths::{MAX_LOG_FILES, log_file_name_ok, log_files};
use arc_swap::ArcSwap;
use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;

use crate::access_log::{
    AccessLog, AuthLog, DROP_REPORT_EVERY, Entry, LineOut, LogWatch, OutcomeKind, QUEUE_LINES,
    QueueSpec, Term, encode,
};

/// The mode a new log file is asked for. The process umask can only narrow it, and anvil
/// never changes a mode afterwards.
pub(crate) const LOG_FILE_MODE: u32 = 0o640;

/// The bits of a mode that [`LOG_FILE_MODE`] does not have, setuid, setgid and sticky
/// included: an existing file with one of them is refused.
const WIDER_THAN_LOG_FILE_MODE: u32 = 0o7777 & !LOG_FILE_MODE;

/// The file type bits of `st_mode`, the same on Linux and macOS.
const S_IFMT: u32 = 0o170000;
const S_IFREG: u32 = 0o100000;

/// Why the log directory itself is refused: not owned by `euid`, writable by group or
/// others, or without owner write and search.
pub(crate) fn judge_dir(owner: u32, mode: u32, euid: u32) -> Result<(), &'static str> {
    if owner != euid {
        Err("is not owned by the user anvil runs as: chown it to that user")
    } else if mode & 0o022 != 0 {
        Err("is writable by group or others: chmod it to 0750")
    } else if mode & 0o300 != 0o300 {
        Err("lacks owner write and search: chmod it to 0750")
    } else {
        Ok(())
    }
}

/// Why the log directory `meta` describes is refused, with what was found: the answer of
/// [`judge_dir`], for the open (on its handle) and the preflight (on a `stat`) alike.
/// `who` says whose uid `euid` is.
fn dir_refusal(meta: &std::fs::Metadata, euid: u32, who: &str) -> Option<String> {
    judge_dir(meta.uid(), meta.mode(), euid).err().map(|why| {
        format!(
            "{why} (it is owned by uid {} with mode {:04o}; {who} uid {euid})",
            meta.uid(),
            meta.mode() & 0o7777
        )
    })
}

/// What a system without `O_PATH` says of a log directory its owner cannot read: there the
/// directory is held open for reading.
const NEEDS_OWNER_READ: &str = "cannot be opened (permission denied): on this system it needs \
     owner read as well as write and search; chmod it to 0750";

/// What the open says of a link or a non-directory at the log directory's path.
const NOT_A_DIRECTORY: &str =
    "is not a directory, or is a symbolic link to one: name the directory itself";

/// What [`judge_above`] makes of a directory above the log directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Above {
    Fine,
    Warn(&'static str),
    Refuse(&'static str),
}

/// A directory above the log directory, on its resolved path, or one a name is looked up
/// in on the way the config writes it ([`judge_written`]).
pub(crate) fn judge_above(owner: u32, mode: u32, euid: u32) -> Above {
    let sticky = mode & 0o1000 != 0;
    if owner != 0 && owner != euid {
        Above::Refuse("owned by another user")
    } else if mode & 0o002 != 0 && !sticky {
        Above::Refuse("writable by others without the sticky bit")
    } else if mode & 0o020 != 0 && !sticky {
        Above::Warn(
            "writable by its group: a member can move the log directory aside; anvil then \
             keeps writing to the one it holds and reopen fails until restart",
        )
    } else {
        Above::Fine
    }
}

/// Why an existing file is refused. `mode` is `st_mode`.
pub(crate) fn judge_file(mode: u32, owner: u32, links: u64, euid: u32) -> Result<(), String> {
    if mode & S_IFMT != S_IFREG {
        let kind = match mode & S_IFMT {
            0o040000 => "a directory",
            0o010000 => "a FIFO",
            0o020000 => "a character device",
            0o060000 => "a block device",
            0o140000 => "a socket",
            0o120000 => "a symbolic link",
            _ => "of an unknown kind",
        };
        return Err(format!(
            "is {kind}, not a regular file: remove it or name another file"
        ));
    }
    if owner != euid {
        return Err(format!(
            "is owned by uid {owner}, not the user anvil runs as (uid {euid}): create it as \
             that user, as logrotate's `create 0640 <user> <group>` does"
        ));
    }
    if links == 0 {
        return Err("was removed while it was being opened; try again".to_string());
    }
    if links != 1 {
        return Err(format!(
            "has {links} hard links, and a log file has exactly one name: remove the other \
             names, or remove the file and let anvil create it"
        ));
    }
    if mode & WIDER_THAN_LOG_FILE_MODE != 0 {
        return Err(format!(
            "has mode {:04o}, wider than 0640: chmod it to 0640, as logrotate's \
             `create 0640 <user> <group>` does",
            mode & 0o7777
        ));
    }
    Ok(())
}

/// The log directory, held open from before confinement to exit. Counted as a descriptor.
pub(crate) struct LogDir {
    handle: OwnedFd,
    pub path: PathBuf,
    /// Device and inode of the directory held, from `fstat` on the handle.
    pub id: (u64, u64),
    _held: Held,
}

/// Linux holds the directory with `O_PATH`: a handle to open beneath, with no right to
/// list it. Other Unix systems have no such flag, so the directory is opened for reading.
#[cfg(target_os = "linux")]
const DIR_ACCESS: OFlag = OFlag::O_PATH;
#[cfg(not(target_os = "linux"))]
const DIR_ACCESS: OFlag = OFlag::O_RDONLY;

impl LogDir {
    /// `path` must be resolved (Task 2 guarantees it); one with a link on the way is refused.
    /// Returns the warnings of `judge_above`.
    pub(crate) fn open(path: &Path, euid: u32) -> io::Result<(LogDir, Vec<String>)> {
        let refuse = |kind: io::ErrorKind, why: &str| {
            io::Error::new(kind, format!("log directory {} {why}", shown(path)))
        };
        if !path.is_absolute() {
            return Err(refuse(
                io::ErrorKind::InvalidInput,
                "is not an absolute path",
            ));
        }
        let flags = DIR_ACCESS | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC;
        let handle: File = match open(path, flags, Mode::empty()) {
            Ok(fd) => fd.into(),
            Err(e) => {
                let why = match e {
                    Errno::ENOENT => "does not exist: anvil never creates it; create it owned \
                                      by the user anvil runs as, with mode 0750"
                        .to_string(),
                    // `O_NOFOLLOW` answers a link with ELOOP, or with ENOTDIR where the
                    // link itself is what `O_PATH` would open.
                    Errno::ELOOP | Errno::ENOTDIR => NOT_A_DIRECTORY.to_string(),
                    Errno::EACCES if cfg!(not(target_os = "linux")) => NEEDS_OWNER_READ.to_string(),
                    e => format!("cannot be opened: {e}"),
                };
                return Err(refuse(io::Error::from(e).kind(), &why));
            }
        };
        // Judged on the handle: what was opened is what is checked and what is kept.
        let meta = handle
            .metadata()
            .map_err(|e| refuse(e.kind(), &format!("cannot be examined: {e}")))?;
        if !meta.is_dir() {
            return Err(refuse(io::ErrorKind::InvalidInput, "is not a directory"));
        }
        if let Some(why) = dir_refusal(&meta, euid, "anvil runs as") {
            return Err(refuse(io::ErrorKind::PermissionDenied, &why));
        }
        let id = (meta.dev(), meta.ino());
        let warnings = judge_way(path, id, euid)?;
        Ok((
            LogDir {
                handle: handle.into(),
                path: path.to_path_buf(),
                id,
                _held: Held::new(),
            },
            warnings,
        ))
    }

    /// Err when `path` no longer names the directory held. May block on a hung mount:
    /// after start, call it only on a writer thread, or where a look at the same path
    /// already blocks (a reload, whose config load resolves the log directory first).
    pub(crate) fn still_in_place(&self) -> io::Result<()> {
        let moved = |why: &str| {
            io::Error::other(format!(
                "log directory {} {why}: anvil keeps writing to the directory it opened at \
                 start; put that directory back at this path, or restart anvil",
                shown(&self.path)
            ))
        };
        // A link is not followed: one that leads to the directory held is still not it.
        match std::fs::symlink_metadata(&self.path) {
            Ok(meta) if meta.is_dir() && (meta.dev(), meta.ino()) == self.id => Ok(()),
            Ok(_) => Err(moved("is no longer the directory anvil holds")),
            Err(e) => Err(moved(&format!("cannot be found ({e})"))),
        }
    }

    /// The one way a log file is opened. May block: after start, writer threads only.
    ///
    /// The file is opened beneath the handle, created with [`LOG_FILE_MODE`] when missing,
    /// and then judged on the descriptor ([`judge_file`]). A file that is refused is closed
    /// as it was found: an empty file this call created stays, and nothing is removed.
    pub(crate) fn open_file(&self, name: &OsStr, euid: u32) -> io::Result<(File, Held)> {
        // Checked again here, whatever the caller checked: one plain component, so the
        // open cannot leave the directory.
        if let Err(why) = log_file_name_ok(name) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("log file name {name:?}: {why}"),
            ));
        }
        let refuse = |kind: io::ErrorKind, why: &str| {
            io::Error::new(
                kind,
                format!("log file {} {why}", shown(&self.path.join(name))),
            )
        };
        // No `O_TRUNC`: a file that is then refused is left as it was. `O_NOFOLLOW`: never
        // through a link. `O_NONBLOCK`: a FIFO or a device cannot hold the open.
        // `O_NOCTTY`: a terminal device cannot become the controlling terminal.
        let flags = OFlag::O_WRONLY
            | OFlag::O_APPEND
            | OFlag::O_CREAT
            | OFlag::O_NOFOLLOW
            | OFlag::O_NONBLOCK
            | OFlag::O_NOCTTY
            | OFlag::O_CLOEXEC;
        // LOG_FILE_MODE, spelled in the flags `openat` takes.
        let mode = Mode::S_IRUSR | Mode::S_IWUSR | Mode::S_IRGRP;
        let file: File = match openat(&self.handle, name, flags, mode) {
            Ok(fd) => fd.into(),
            Err(e) => {
                let why = match e {
                    // FreeBSD answers `O_NOFOLLOW` on a link with EMLINK.
                    Errno::ELOOP | Errno::EMLINK => "is a symbolic link, and anvil never \
                                                     writes through a link: remove the link"
                        .to_string(),
                    Errno::ENXIO => "is a FIFO, a socket or a device with nothing behind it, \
                                     not a regular file: remove it or name another file"
                        .to_string(),
                    Errno::EISDIR => {
                        "is a directory, not a regular file: remove it or name another file"
                            .to_string()
                    }
                    Errno::EACCES | Errno::EPERM => format!(
                        "cannot be opened for writing ({e}): the file and the log directory \
                         must be owned by the user anvil runs as (uid {euid}), as logrotate's \
                         `create 0640 <user> <group>` makes the file"
                    ),
                    e => format!("cannot be opened: {e}"),
                };
                return Err(refuse(io::Error::from(e).kind(), &why));
            }
        };
        // From here a failure drops `file`, which closes the descriptor and nothing more.
        let meta = file
            .metadata()
            .map_err(|e| refuse(e.kind(), &format!("cannot be examined: {e}")))?;
        judge_file(meta.mode(), meta.uid(), meta.nlink(), euid)
            .map_err(|why| refuse(io::ErrorKind::PermissionDenied, &why))?;
        Ok((file, Held::new()))
    }

    /// Whether `writing`, the file `name` as [`LogDir::open_file`] gave it, ends inside a
    /// line, as a full disk can leave it. It reads the last byte through a second,
    /// read-only handle, opened and judged as the first and required to be the same file.
    /// When it cannot be read, a file that is not empty counts as ending inside a line:
    /// the price of that is one blank line. Before confinement only: afterwards no log
    /// file may be read.
    fn ends_inside_a_line(&self, name: &OsStr, writing: &File, euid: u32) -> bool {
        let Ok(written) = writing.metadata() else {
            return true;
        };
        if written.len() == 0 {
            return false;
        }
        let flags = OFlag::O_RDONLY
            | OFlag::O_NOFOLLOW
            | OFlag::O_NONBLOCK
            | OFlag::O_NOCTTY
            | OFlag::O_CLOEXEC;
        let last = || -> Option<u8> {
            let file: File = openat(&self.handle, name, flags, Mode::empty())
                .ok()?
                .into();
            let meta = file.metadata().ok()?;
            judge_file(meta.mode(), meta.uid(), meta.nlink(), euid).ok()?;
            if (meta.dev(), meta.ino()) != (written.dev(), written.ino()) {
                return None;
            }
            let mut byte = [0];
            file.read_exact_at(&mut byte, meta.len().checked_sub(1)?)
                .ok()?;
            Some(byte[0])
        };
        last() != Some(b'\n')
    }
}

/// Err when the directory `path` resolves to now (`found`) is not the one held (`held`):
/// it was swapped between the open and this look at its path.
fn same_directory(path: &Path, held: (u64, u64), found: (u64, u64)) -> io::Result<()> {
    if held == found {
        return Ok(());
    }
    Err(io::Error::other(format!(
        "log directory {} was replaced while it was being checked",
        shown(path)
    )))
}

/// Judges the way to the log directory `path`, which is held with identity `id`. The path
/// must be its own resolved form: one with a link (or `..`) on the way is refused, with
/// the path to write instead. Then every directory above it goes to [`judge_above`];
/// returns the warnings.
fn judge_way(path: &Path, id: (u64, u64), euid: u32) -> io::Result<Vec<String>> {
    let seen = |at: &Path, e: io::Error| {
        io::Error::new(
            e.kind(),
            format!(
                "log directory {}: {} cannot be examined: {e}",
                shown(path),
                shown(at)
            ),
        )
    };
    let resolved = std::fs::canonicalize(path).map_err(|e| seen(path, e))?;
    // Whoever owns a link on the way can point it elsewhere before the next start.
    if resolved != path {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            format!(
                "log directory {} is not a resolved path (a symbolic link or `..` is on the \
                 way): write {} instead",
                shown(path),
                shown(&resolved)
            ),
        ));
    }
    let meta = std::fs::metadata(&resolved).map_err(|e| seen(&resolved, e))?;
    same_directory(path, id, (meta.dev(), meta.ino()))?;
    // Whoever controls a directory above can move the log directory aside.
    let mut warnings = Vec::new();
    for at in resolved.ancestors().skip(1) {
        let meta = std::fs::metadata(at).map_err(|e| seen(at, e))?;
        match judge_above(meta.uid(), meta.mode(), euid) {
            Above::Fine => {}
            Above::Warn(why) => warnings.push(format!("{} is {why}", shown(at))),
            Above::Refuse(why) => {
                return Err(io::Error::new(
                    io::ErrorKind::PermissionDenied,
                    format!(
                        "log directory {}: {} above it is {why}",
                        shown(path),
                        shown(at)
                    ),
                ));
            }
        }
    }
    Ok(warnings)
}

/// The most links followed on one written path, as many as Linux follows.
const MAX_LINKS: usize = 40;

/// Judges the way every site's log file is written in the config, for the start and for
/// `validate` alike: the directory opened is the one the load judged (`dir`), and this is
/// what says who can point the written path somewhere else before the next start. Each
/// link on it must be owned by root or by `euid`, and every directory a name is looked up
/// in, the one that holds a link included, passes [`judge_above`]; the way must end at
/// `dir`, by name or by identity (`id`): a file system that ignores case takes two
/// spellings for one directory. Returns warnings for group-writable directories that are not above `dir` (those
/// above it are [`judge_way`]'s to say).
fn judge_written(
    config: &anvil_config::schema::Config,
    dir: &Path,
    id: Option<(u64, u64)>,
    said: Option<&Path>,
    euid: u32,
    who: &str,
) -> io::Result<Vec<String>> {
    let parents: BTreeSet<&Path> = config
        .sites
        .values()
        .filter_map(|site| site.access_log.as_ref()?.file.as_deref()?.parent())
        .collect();
    let mut held = Vec::new();
    for written in parents {
        let end = walk(written, said, euid, who, &mut held)?;
        if end != dir && (id.is_none() || identity(&end) != id) {
            return Err(io::Error::other(format!(
                "log directory path {} leads to {}, not to {}, the directory the config \
                 check judged: it was changed while anvil was starting; start again",
                shown(written),
                shown(&end),
                shown(dir)
            )));
        }
    }
    let warnings: BTreeSet<String> = held
        .into_iter()
        .filter(|at| !(dir.starts_with(at) && at != dir))
        .map(|at| {
            format!(
                "{} is writable by its group: a member can point the way to the log \
                 directory somewhere else before the next start",
                shown(&at)
            )
        })
        .collect();
    Ok(warnings.into_iter().collect())
}

/// Device and inode of what is at `path`, when it can be looked at.
fn identity(path: &Path) -> Option<(u64, u64)> {
    let meta = std::fs::metadata(path).ok()?;
    Some((meta.dev(), meta.ino()))
}

/// Follows `written`, an absolute path, one name at a time and gives where it leads.
/// `group_writable` collects the directories [`judge_above`] warns about. The directories
/// above `said` were reported by the caller and are not refused again.
fn walk(
    written: &Path,
    said: Option<&Path>,
    euid: u32,
    who: &str,
    group_writable: &mut Vec<PathBuf>,
) -> io::Result<PathBuf> {
    let refuse = |kind: io::ErrorKind, why: String| {
        io::Error::new(
            kind,
            format!("log directory path {}: {why}", shown(written)),
        )
    };
    let seen = |at: &Path, e: io::Error| {
        refuse(e.kind(), format!("{} cannot be examined: {e}", shown(at)))
    };
    let names = |path: &Path| -> Vec<OsString> {
        path.components()
            .filter(|c| matches!(c, Component::Normal(_) | Component::ParentDir))
            .map(|c| c.as_os_str().to_os_string())
            .collect()
    };
    // The names still to look up, the next one last. `at` never has a link on it.
    let mut left: Vec<OsString> = names(written).into_iter().rev().collect();
    let mut at = PathBuf::from("/");
    let mut links = 0;
    while let Some(name) = left.pop() {
        if name == ".." {
            at.pop();
            continue;
        }
        // Whoever can write here can put something else at `name`.
        let meta = std::fs::metadata(&at).map_err(|e| seen(&at, e))?;
        match judge_above(meta.uid(), meta.mode(), euid) {
            Above::Fine => {}
            Above::Warn(_) => group_writable.push(at.clone()),
            Above::Refuse(_) if said.is_some_and(|d| d != at && d.starts_with(&at)) => {}
            Above::Refuse(why) => {
                return Err(refuse(
                    io::ErrorKind::PermissionDenied,
                    format!("{} on the way is {why}", shown(&at)),
                ));
            }
        }
        let next = at.join(&name);
        let meta = std::fs::symlink_metadata(&next).map_err(|e| seen(&next, e))?;
        if !meta.file_type().is_symlink() {
            at = next;
            continue;
        }
        // Whoever owns a link can replace it wherever the directory lets them.
        if meta.uid() != 0 && meta.uid() != euid {
            return Err(refuse(
                io::ErrorKind::PermissionDenied,
                format!(
                    "{} is a symbolic link owned by uid {}, neither root nor the user anvil \
                     runs as ({who} uid {euid})",
                    shown(&next),
                    meta.uid()
                ),
            ));
        }
        links += 1;
        if links > MAX_LINKS {
            return Err(refuse(
                io::ErrorKind::InvalidInput,
                format!("has more than {MAX_LINKS} symbolic links on the way"),
            ));
        }
        let target = std::fs::read_link(&next).map_err(|e| seen(&next, e))?;
        if target.is_absolute() {
            at = PathBuf::from("/");
        }
        left.extend(names(&target).into_iter().rev());
    }
    Ok(at)
}

/// `path` for a message, with control characters escaped: a line break in a path must not
/// start a line of its own in the operator's log.
pub(crate) fn shown(path: &Path) -> String {
    let mut out = String::new();
    for c in path.to_string_lossy().chars() {
        if c.is_control() {
            out.extend(c.escape_default());
        } else {
            out.push(c);
        }
    }
    out
}

/// What [`OpenedLogs::open`] would refuse or warn about for the user calling, one line
/// each, for `anvil validate`; empty when it finds nothing. It looks with `stat` alone:
/// nothing is created and nothing is opened, so it cannot see what only an open finds (a
/// read-only or full file system, an ACL, an immutable file). It decides with the open's
/// own functions, `judge_dir`, `judge_above` and `judge_file`. Unlike the open it goes on
/// after a refusal, so that one run says all it can, and it also says which files the
/// user calling cannot look at.
pub fn site_log_preflight(config: &anvil_config::schema::Config) -> Vec<String> {
    preflight_as(config, nix::unistd::geteuid().as_raw())
}

/// [`site_log_preflight`] as the user `euid`.
fn preflight_as(config: &anvil_config::schema::Config, euid: u32) -> Vec<String> {
    let mut out = Vec::new();
    let Some((path, names)) = log_files(config) else {
        return out;
    };
    let dir = |why: String| format!("log directory {} {why}", shown(&path));
    // A directory of another user is one finding: its files would be judged against the
    // wrong user.
    let mut ours = true;
    // The directory was refused, so what stands above it was said or cannot be judged.
    let mut told = false;
    match std::fs::symlink_metadata(&path) {
        Ok(meta) if !meta.is_dir() => {
            out.push(dir(NOT_A_DIRECTORY.to_string()));
            return out;
        }
        Ok(meta) => {
            ours = meta.uid() == euid;
            // Root reads any directory, and so does the open.
            let unreadable =
                cfg!(not(target_os = "linux")) && euid != 0 && meta.mode() & 0o400 == 0;
            if let Some(why) = dir_refusal(&meta, euid, "checked as") {
                told = true;
                out.push(dir(why));
            } else if unreadable {
                out.push(dir(NEEDS_OWNER_READ.to_string()));
            } else {
                match judge_way(&path, (meta.dev(), meta.ino()), euid) {
                    Ok(warnings) => out.extend(
                        warnings
                            .iter()
                            .map(|why| format!("access log directory: {why}")),
                    ),
                    Err(e) => {
                        told = true;
                        out.push(e.to_string());
                    }
                }
            }
        }
        Err(e) => {
            out.push(dir(format!("cannot be looked at ({e})")));
            if e.kind() != io::ErrorKind::PermissionDenied {
                return out;
            }
        }
    }
    // Said whatever was said before: `run` refuses these whether or not it refuses more.
    // Only a directory above the log directory is not said a second time.
    let said = told.then_some(path.as_path());
    match judge_written(config, &path, identity(&path), said, euid, "checked as") {
        Ok(warnings) => out.extend(
            warnings
                .iter()
                .map(|why| format!("access log directory: {why}")),
        ),
        Err(e) => out.push(e.to_string()),
    }
    for (name, _) in names {
        let file = path.join(name);
        let why = match std::fs::symlink_metadata(&file) {
            // The open creates it.
            Err(e) if e.kind() == io::ErrorKind::NotFound => continue,
            Err(e) => format!("cannot be looked at ({e}), so it is not checked here"),
            Ok(_) if !ours => continue,
            Ok(meta) => match judge_file(meta.mode(), meta.uid(), meta.nlink(), euid) {
                Err(why) => why,
                // `judge_file` judges an open descriptor; the open itself needs this bit
                // of anyone but root.
                Ok(()) if euid != 0 && meta.mode() & 0o200 == 0 => format!(
                    "has mode {:04o}, without owner write, so it cannot be opened for \
                     writing: chmod it to 0640",
                    meta.mode() & 0o7777
                ),
                Ok(()) => continue,
            },
        };
        out.push(format!("log file {} {why}", shown(&file)));
    }
    out
}

/// One line per distinct log file, for `anvil validate -v`: the file, the sites that use
/// it, and how many `skip` prefixes those sites have between them.
pub fn site_log_summary(config: &anvil_config::schema::Config) -> Vec<String> {
    let Some((dir, names)) = log_files(config) else {
        return Vec::new();
    };
    names
        .into_iter()
        .map(|(name, sites)| {
            let skip: usize = sites
                .iter()
                .filter_map(|site| config.sites.get(site)?.access_log.as_ref())
                .map(|log| log.skip.len())
                .sum();
            let sites: Vec<String> = sites.iter().map(|s| shown(Path::new(s))).collect();
            format!(
                "log {}: sites {}; skip {skip} prefixes",
                shown(&dir.join(name)),
                sites.join(", ")
            )
        })
        .collect()
}

/// Bytes the lines of one file's queue may hold, the line being written included, before
/// further lines are dropped. What is counted is the capacity of each line's buffer (the
/// memory it holds), not its length, so one file's lines hold at most 4 MiB and those of
/// [`MAX_LOG_FILES`] files at most 256 MiB. On top come the queue's own slots, about
/// 256 KiB per file (8192 slots of 32 bytes on a 64-bit machine), about 16 MiB for
/// [`MAX_LOG_FILES`] files, and for a writer that closes a torn line one copy of the line
/// it is writing.
pub(crate) const QUEUE_BYTES: usize = 4 * 1024 * 1024;

/// How long `reopen-logs` waits for each writer, and a reload for each new file.
pub(crate) const REOPEN_WAIT: Duration = Duration::from_secs(5);

/// Opens the file again. Production: `dir.still_in_place()` then `dir.open_file(name, euid)`.
pub(crate) type Opener<W = File> = Box<dyn FnMut() -> io::Result<(W, Held)> + Send>;

/// The production [`Opener`] of the file `name` beneath `dir`. It may block on a mount
/// that hangs, so only a writer thread calls it.
pub(crate) fn file_opener(dir: &Arc<LogDir>, name: &OsStr, euid: u32) -> Opener {
    let dir = dir.clone();
    let name = name.to_os_string();
    Box::new(move || {
        dir.still_in_place()?;
        dir.open_file(&name, euid)
    })
}

/// Why the last line that was not written whole was not. It holds no part of a line.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum WriteFault {
    /// The sink has no file yet: its first open has not succeeded.
    NoFile,
    /// The write took part of the line and reported no error.
    Short,
    /// The write failed with this operating system error number.
    Os(i32),
    /// The write failed with an error that has no number.
    Kind(io::ErrorKind),
}

impl WriteFault {
    /// The error's text, for the operator.
    pub(crate) fn text(self) -> String {
        match self {
            WriteFault::NoFile => "the file is not open".to_string(),
            WriteFault::Short => "the write was cut short".to_string(),
            WriteFault::Os(code) => io::Error::from_raw_os_error(code).to_string(),
            WriteFault::Kind(kind) => kind.to_string(),
        }
    }
}

/// What [`Asks`] guards.
struct AskState {
    /// The newest reopen asked for: a count of requests.
    wanted: u64,
    /// The newest request an open has answered.
    done: u64,
    /// How the last open went.
    last: Result<(), String>,
    /// The writer thread has ended and answers nothing more.
    gone: bool,
}

/// What the admin or reload side shares with one writer: requests to open the file again
/// and how the last open went. Its lock is held only to read or change these values,
/// never across an open, a write or a wait for anything but its own condition.
pub(crate) struct Asks {
    state: Mutex<AskState>,
    changed: Condvar,
    /// Why the writer's last failed line failed. A lock of its own, held only to copy
    /// the value in or out.
    fault: Mutex<Option<WriteFault>>,
}

/// What became of a request to open the file again.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Asked {
    /// The file was opened again after the request was made.
    Done,
    /// The open failed and the writer kept the file it had, or the writer has stopped.
    Failed(String),
    /// The writer had not answered by the deadline: it is in a slow write or a slow open.
    Pending,
}

impl Asks {
    pub(crate) fn new() -> Arc<Asks> {
        Arc::new(Asks {
            state: Mutex::new(AskState {
                wanted: 0,
                done: 0,
                last: Ok(()),
                gone: false,
            }),
            changed: Condvar::new(),
            fault: Mutex::new(None),
        })
    }

    /// Why the last line that was not written whole was not; None when none failed yet.
    pub(crate) fn last_fault(&self) -> Option<WriteFault> {
        *self.fault.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// A panic elsewhere must not hide `gone`: a poisoned lock is taken all the same.
    fn lock(&self) -> MutexGuard<'_, AskState> {
        self.state.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Asks the writer to open its file again and returns the generation asked for.
    /// Never waits.
    pub(crate) fn ask(&self) -> u64 {
        let mut state = self.lock();
        state.wanted += 1;
        state.wanted
    }

    /// Waits until an open has answered `generation` or the writer is gone. Never blocks
    /// past `until`. It answers with the result of the newest open, not of the open that
    /// served the generation asked about; that is the truer answer.
    pub(crate) fn wait(&self, generation: u64, until: Instant) -> Asked {
        let mut state = self.lock();
        loop {
            if state.done >= generation {
                return match &state.last {
                    Ok(()) => Asked::Done,
                    Err(why) => Asked::Failed(why.clone()),
                };
            }
            if state.gone {
                return Asked::Failed("the writer has stopped".to_string());
            }
            let left = until.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return Asked::Pending;
            }
            state = self
                .changed
                .wait_timeout(state, left)
                .unwrap_or_else(|p| p.into_inner())
                .0;
        }
    }

    /// The writer's side: a line was not written whole, for this reason.
    fn note_fault(&self, fault: WriteFault) {
        *self.fault.lock().unwrap_or_else(|p| p.into_inner()) = Some(fault);
    }

    /// The writer's side: the generation to open for, when one is asked for and not yet
    /// answered.
    fn unanswered(&self) -> Option<u64> {
        let state = self.lock();
        (state.wanted != state.done).then_some(state.wanted)
    }

    /// The writer's side: the open made for `read` ended with `last`. `read` is what
    /// [`Asks::unanswered`] gave before the open, never what is wanted by now: a request
    /// that arrived while the open ran stays unanswered and gets an open of its own.
    fn answer(&self, read: u64, last: Result<(), String>) {
        let mut state = self.lock();
        state.last = last;
        state.done = read;
        self.changed.notify_all();
    }

    /// The writer's side: its thread is ending.
    fn leave(&self) {
        self.lock().gone = true;
        self.changed.notify_all();
    }
}

/// Owned by a writer thread, inside its [`FileOut`]: counts the thread while it lives and,
/// when the thread lets go of it (it was asked to stop, its sink was retired, or it
/// panicked), takes it off the count and tells everyone waiting on its [`Asks`].
struct Leaving {
    asks: Arc<Asks>,
    writers: Arc<AtomicUsize>,
}

impl Leaving {
    fn new(asks: Arc<Asks>, writers: Arc<AtomicUsize>) -> Leaving {
        writers.fetch_add(1, Ordering::Relaxed);
        Leaving { asks, writers }
    }
}

impl Drop for Leaving {
    fn drop(&mut self) {
        // Off the count first: whoever `leave` wakes may look at it.
        self.writers.fetch_sub(1, Ordering::Relaxed);
        self.asks.leave();
    }
}

/// Device and inode of `file`, and whether it is empty; `None` for what is not a [`File`]
/// (in tests of what a failing write does) or cannot be examined.
fn found<W: 'static>(file: &W) -> Option<((u64, u64), bool)> {
    let meta = (file as &dyn Any).downcast_ref::<File>()?.metadata().ok()?;
    Some(((meta.dev(), meta.ino()), meta.len() == 0))
}

/// A `LineOut` over a file it can open again itself, on the writer thread. `W` is a
/// [`File`] everywhere but in tests of what a failing write does.
pub(crate) struct FileOut<W = File> {
    /// None until the first open succeeds, for a sink that starts without a file.
    file: Option<(W, Held)>,
    opener: Opener<W>,
    asks: Arc<Asks>,
    /// The file may end inside a line: the next write starts with a newline.
    torn: bool,
    /// Device and inode of the file last held, which `torn` is about.
    id: Option<(u64, u64)>,
    /// The last field, so that the file is closed before the writer is said to be gone.
    _leaving: Leaving,
}

impl<W: 'static> FileOut<W> {
    /// `writers` counts this writer from here until its thread lets go of it.
    pub(crate) fn new(
        file: Option<(W, Held)>,
        opener: Opener<W>,
        asks: Arc<Asks>,
        writers: Arc<AtomicUsize>,
    ) -> FileOut<W> {
        FileOut {
            id: file.as_ref().and_then(|(file, _)| Some(found(file)?.0)),
            file,
            opener,
            _leaving: Leaving::new(asks.clone(), writers),
            asks,
            torn: false,
        }
    }
}

impl<W: Write + Send + 'static> LineOut for FileOut<W> {
    /// One `write` call carries the whole line, so that lines appended to one file by two
    /// processes (a binary upgrade) stay whole. A write that fails or is cut short is not
    /// tried again: the line is lost and counted. Nothing is synced.
    fn line(&mut self, line: &[u8]) -> bool {
        let Some((file, _)) = self.file.as_mut() else {
            self.asks.note_fault(WriteFault::NoFile);
            return false;
        };
        // After a torn line the newline that closes the fragment goes out in the same
        // call as this line.
        let closed;
        let bytes = if self.torn {
            let mut with_newline = Vec::with_capacity(line.len() + 1);
            with_newline.push(b'\n');
            with_newline.extend_from_slice(line);
            closed = with_newline;
            closed.as_slice()
        } else {
            line
        };
        // Of an error only its number or its kind is kept, never its text or a byte of
        // the line.
        let (written, fault) = match file.write(bytes) {
            Ok(n) => (n.min(bytes.len()), WriteFault::Short),
            Err(e) => (
                0,
                e.raw_os_error()
                    .map_or(WriteFault::Kind(e.kind()), WriteFault::Os),
            ),
        };
        // Whatever went out last decides whether the file now ends inside a line. With
        // nothing written the file is as it was.
        if let Some(last) = written.checked_sub(1) {
            self.torn = bytes[last] != b'\n';
        }
        if written == bytes.len() {
            return true;
        }
        self.asks.note_fault(fault);
        false
    }

    /// Opens the file again when that was asked for. No lock is held while the open runs.
    fn idle(&mut self) {
        let Some(read) = self.asks.unanswered() else {
            return;
        };
        let last = match (self.opener)() {
            Ok(file) => {
                // The same file keeps what is known of it (a reopen with no rotation
                // before it). Another one (rotated, or added by a reload) cannot be read
                // once confined, so one that is not empty gets a newline first: a blank
                // line at worst, never a line glued to a fragment.
                if let Some((id, empty)) = found(&file.0)
                    && self.id != Some(id)
                {
                    self.torn = !empty;
                    self.id = Some(id);
                }
                // The old file and its `Held` drop here.
                self.file = Some(file);
                Ok(())
            }
            // The old file is kept.
            Err(e) => Err(e.to_string()),
        };
        self.asks.answer(read, last);
    }
}

/// One file in use: its queue, its writer and its counters. Holding it keeps the writer's
/// queue open; once the last holder lets go, the writer writes what is queued and ends.
pub(crate) struct Sink {
    pub name: OsString,
    pub path: PathBuf,
    log: AccessLog,
    asks: Arc<Asks>,
    /// (dropped, write_failed) the reporter has warned about so far. Changed only under
    /// the lock of [`Files`].
    reported: Arc<Mutex<(u64, u64)>>,
}

/// A file no site uses any more, kept while its writer drains and until what it lost has
/// been said. It holds no end of the writer's queue.
struct Retired {
    path: PathBuf,
    log: LogWatch,
    asks: Arc<Asks>,
    reported: Arc<Mutex<(u64, u64)>>,
}

impl Retired {
    /// Whether nothing is left to wait for or to say: the writer ended having written all
    /// it was given, and no loss is unreported.
    fn is_over(&self) -> bool {
        self.log.written_by(Instant::now())
            && *self.reported.lock().unwrap_or_else(|p| p.into_inner()) == self.log.counters()
    }
}

/// Every file with a writer that was routed to.
#[derive(Default)]
struct Files {
    active: Vec<Arc<Sink>>,
    /// Oldest first.
    retired: Vec<Retired>,
    /// Writers a plan started that no commit has taken: those of a reload under way,
    /// and of one that gave up, which may still be opening their files.
    starting: Vec<Starting>,
}

/// A writer a plan started. The sink is not kept alive: a plan that is dropped lets
/// its writers end.
struct Starting {
    path: PathBuf,
    log: LogWatch,
    sink: Weak<Sink>,
}

impl Files {
    /// Forgets the retired files that are over. A reporter that is stuck warns of
    /// nothing, and a writer that panicked never wrote all it was given (its entry is
    /// kept so that shutdown names the file), so beyond that at most [`MAX_LOG_FILES`]
    /// ended files are kept, the newest (those still draining are bounded by the writer
    /// count).
    fn prune(&mut self) {
        self.retired.retain(|file| !file.is_over());
        let ended = |file: &Retired| file.log.ended();
        let mut excess = self
            .retired
            .iter()
            .filter(|file| ended(file))
            .count()
            .saturating_sub(MAX_LOG_FILES);
        self.retired.retain(|file| {
            if excess > 0 && ended(file) {
                excess -= 1;
                return false;
            }
            true
        });
    }
}

/// The lines lost since `reported` was last brought up to date, as (dropped,
/// write_failed); None when there are none. The counts are taken as reported before the
/// warning is written, so a reporter stuck in its warning has already consumed them.
fn newly_lost(counters: (u64, u64), reported: &Mutex<(u64, u64)>) -> Option<(u64, u64)> {
    let (dropped, write_failed) = counters;
    let mut reported = reported.lock().unwrap_or_else(|p| p.into_inner());
    let new = (
        dropped.saturating_sub(reported.0),
        write_failed.saturating_sub(reported.1),
    );
    *reported = (dropped, write_failed);
    (new != (0, 0)).then_some(new)
}

impl Sink {
    /// Starts the writer thread of one file, over a queue of `lines` lines. `file` is
    /// None for a file that the writer opens itself, on its first request. `writers`
    /// counts the thread until it ends. `W` is a [`File`] everywhere but in tests.
    ///
    /// Err, with no thread left and nothing counted, when the thread cannot be started.
    fn start<W: Write + Send + 'static>(
        name: OsString,
        path: PathBuf,
        file: Option<(W, Held)>,
        opener: Opener<W>,
        torn: bool,
        lines: usize,
        writers: &Arc<AtomicUsize>,
    ) -> io::Result<Arc<Sink>> {
        let asks = Asks::new();
        let mut out = FileOut::new(file, opener, asks.clone(), writers.clone());
        out.torn = torn;
        let log = AccessLog::try_with_out(
            Box::new(out),
            QueueSpec {
                name: "anvil-site-log",
                lines,
                bytes: QUEUE_BYTES,
                reporter: None,
                count_late: true,
            },
        )?;
        Ok(Arc::new(Sink {
            name,
            path,
            log,
            asks,
            reported: Arc::new(Mutex::new((0, 0))),
        }))
    }

    /// What is kept of this file once no site uses it.
    fn retired(&self) -> Retired {
        Retired {
            path: self.path.clone(),
            log: self.log.watch(),
            asks: self.asks.clone(),
            reported: self.reported.clone(),
        }
    }

    /// Queues one line as a request's line is queued.
    #[cfg(test)]
    pub(crate) fn push_for_tests(&self, line: Vec<u8>) {
        self.log.push_line(line);
    }
}

/// What it says when an earlier writer of a file has not ended.
pub(crate) const STILL_DRAINING: &str = "an earlier writer of this file has not ended (it is \
     writing what it queued, or a reload that failed left it opening the file); it closes \
     the file when it ends";

/// What a file's entry says under `error` when its writer had not answered in time.
pub(crate) const STILL_BUSY: &str =
    "the writer is still busy (a slow write or a slow open); it switches when that returns";

/// One file's entry in the answer of `reopen-logs`.
#[derive(Debug, serde::Serialize)]
pub(crate) struct Reopened {
    /// The file's path, as [`shown`] gives it.
    pub file: String,
    /// `reopened`: the writer opened the file again, and every line it takes from now on
    /// goes to what is at the path now. `failed`: the open was refused and the writer
    /// keeps the file it had. `pending`: the writer had not answered by the deadline, or
    /// a writer the file had before a reload had not ended and may still write to it.
    pub result: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    /// Lines dropped since the start: at a full queue, over the byte limit, or queued
    /// after the writer had ended.
    pub dropped: u64,
    /// Lines a write failed or cut short since the start.
    pub write_errors: u64,
}

/// A request to open the file again, posted to every writer of a file in use, with the
/// generation asked of it, and the writers that were still draining after a reload.
#[derive(Clone)]
pub(crate) struct Reopening {
    asked: Vec<(Arc<Sink>, u64)>,
    /// Nothing is asked of these: each closes its file when it ends.
    draining: Vec<(PathBuf, LogWatch)>,
}

impl Reopening {
    /// No writer to ask or to wait for: anvil holds no log file.
    pub(crate) fn is_empty(&self) -> bool {
        self.asked.is_empty() && self.draining.is_empty()
    }

    /// Waits for each writer's answer, and for each draining writer to end, for all of
    /// them together at most until `until`. It blocks, on nothing but the writers and
    /// never past `until`: not for an async worker.
    ///
    /// One entry for each path, in path order (all are in one directory, so in name
    /// order). A draining writer that ended has closed its file and adds nothing; one
    /// that has not is `pending`, whatever a new writer of the same path answered,
    /// unless that one failed.
    pub(crate) fn wait(&self, until: Instant) -> Vec<Reopened> {
        let mut files: BTreeMap<&Path, Reopened> = BTreeMap::new();
        for (sink, generation) in &self.asked {
            let (result, error) = match sink.asks.wait(*generation, until) {
                Asked::Done => ("reopened", None),
                Asked::Failed(why) => ("failed", Some(why)),
                Asked::Pending => ("pending", Some(STILL_BUSY.to_string())),
            };
            // Read after the wait: what the file lost while it was waited for counts.
            let (dropped, write_errors) = sink.log.counters();
            files.insert(
                &sink.path,
                Reopened {
                    file: shown(&sink.path),
                    result,
                    error,
                    dropped,
                    write_errors,
                },
            );
        }
        for (path, log) in &self.draining {
            // `ended`, not the result of the wait: a writer that panicked never wrote
            // all it was given, but it holds no file any more.
            log.written_by(until);
            if log.ended() {
                continue;
            }
            let (dropped, write_errors) = log.counters();
            let entry = files.entry(path).or_insert_with(|| Reopened {
                file: shown(path),
                result: "pending",
                error: Some(STILL_DRAINING.to_string()),
                dropped,
                write_errors,
            });
            if entry.result == "reopened" {
                entry.result = "pending";
                entry.error = Some(STILL_DRAINING.to_string());
            }
        }
        files.into_values().collect()
    }

    /// What each writer has answered by now. Never waits: each writer's lock is taken
    /// only to read its answer.
    pub(crate) fn so_far(&self) -> Vec<Reopened> {
        self.wait(Instant::now())
    }
}

/// One file opened before confinement.
struct OpenedFile {
    name: OsString,
    sites: Vec<String>,
    file: File,
    held: Held,
    /// The file ends inside a line ([`LogDir::ends_inside_a_line`]).
    torn: bool,
}

/// Opened before confinement: the directory and one file per distinct name. No thread yet.
pub struct OpenedLogs {
    dir: Option<LogDir>,
    files: Vec<OpenedFile>,
    warnings: Vec<String>,
}

impl OpenedLogs {
    /// Opens the log directory and every site's file, as the user anvil runs as. Empty
    /// (nothing opened, nothing held) when no site has a file. Starts no thread.
    pub fn open(config: &anvil_config::schema::Config) -> io::Result<OpenedLogs> {
        let mut opened = OpenedLogs {
            dir: None,
            files: Vec::new(),
            warnings: Vec::new(),
        };
        let Some((path, names)) = log_files(config) else {
            return Ok(opened);
        };
        // The config check refuses this first; checked again where the files are opened
        // and their threads counted.
        if names.len() > MAX_LOG_FILES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!(
                    "{} distinct access log files are configured, and at most \
                     {MAX_LOG_FILES} are allowed; have sites share a file",
                    names.len()
                ),
            ));
        }
        let euid = nix::unistd::geteuid().as_raw();
        let (dir, mut warnings) = LogDir::open(&path, euid)?;
        // Before any file is made.
        warnings.extend(judge_written(
            config,
            &dir.path,
            Some(dir.id),
            None,
            euid,
            "anvil runs as",
        )?);
        for (name, sites) in names {
            let (file, held) = dir.open_file(&name, euid)?;
            let torn = dir.ends_inside_a_line(&name, &file, euid);
            opened.files.push(OpenedFile {
                name,
                sites,
                file,
                held,
                torn,
            });
        }
        opened.dir = Some(dir);
        opened.warnings = warnings;
        Ok(opened)
    }

    /// What `LogDir::open` warned about: directories above the log directory.
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }

    /// The log directory held, when a site has a file: its path, and the device and inode
    /// of what the handle holds (from `fstat` on it, not from the path).
    pub(crate) fn log_dir(&self) -> Option<(&Path, (u64, u64))> {
        self.dir.as_ref().map(|dir| (dir.path.as_path(), dir.id))
    }
}

/// Where the reporter sends what one file lost since its last pass: the file, the lines
/// dropped (at a queue limit, or pushed after the writer ended), the lines a write failed
/// and, when a write failed, the text of the last write error.
type LossSink = Box<dyn Fn(&Path, u64, u64, Option<&str>) + Send>;

fn warn_lost(file: &Path, dropped: u64, write_failed: u64, last_write_error: Option<&str>) {
    let file = shown(file);
    match last_write_error {
        Some(error) => tracing::warn!(
            file = %file,
            dropped,
            write_failed,
            last_write_error = error,
            "site access log lines lost"
        ),
        None => {
            tracing::warn!(file = %file, dropped, write_failed, "site access log lines lost");
        }
    }
}

/// The one reporter thread of all site files.
struct Reporter {
    stop: Mutex<bool>,
    wake: Condvar,
    /// Reporter threads that have not ended: 1 or 0.
    running: AtomicUsize,
}

impl Reporter {
    /// Asks the reporter to make a last pass and end. Never waits.
    fn stop(&self) {
        *self.stop.lock().unwrap_or_else(|p| p.into_inner()) = true;
        self.wake.notify_all();
    }
}

/// Owned by the reporter thread: takes it off the count when it ends, a panic included.
struct Reporting(Arc<Reporter>);

impl Drop for Reporting {
    fn drop(&mut self) {
        self.0.running.fetch_sub(1, Ordering::Relaxed);
    }
}

/// One pass of the reporter: names each file that lost lines since the pass before, a
/// file that is draining included, and forgets a retired file that is over. The list's
/// lock is let go before `lost` runs, which may block (stderr nobody reads).
fn report_pass(files: &Mutex<Files>, lost: &LossSink) {
    let mut losses = Vec::new();
    {
        let mut files = files.lock().unwrap_or_else(|p| p.into_inner());
        let mut look = |path: &Path, counters, reported: &Mutex<(u64, u64)>, asks: &Asks| {
            let Some((dropped, write_failed)) = newly_lost(counters, reported) else {
                return;
            };
            // The last write error is named only when a write failed since the last pass.
            let error = (write_failed > 0)
                .then(|| asks.last_fault())
                .flatten()
                .map(WriteFault::text);
            losses.push((path.to_path_buf(), dropped, write_failed, error));
        };
        for file in &files.active {
            look(&file.path, file.log.counters(), &file.reported, &file.asks);
        }
        for file in &files.retired {
            look(&file.path, file.log.counters(), &file.reported, &file.asks);
        }
        files.prune();
    }
    for (file, dropped, write_failed, error) in losses {
        lost(&file, dropped, write_failed, error.as_deref());
    }
}

/// Body of the reporter thread: a pass every `every`, and a last one when asked to stop.
fn report_loop(reporter: &Reporter, files: &Mutex<Files>, every: Duration, lost: &LossSink) {
    loop {
        let stopping = {
            let guard = reporter.stop.lock().unwrap_or_else(|p| p.into_inner());
            let (guard, _) = reporter
                .wake
                .wait_timeout_while(guard, every, |stop| !*stop)
                .unwrap_or_else(|p| p.into_inner());
            *guard
        };
        report_pass(files, lost);
        if stopping {
            return;
        }
    }
}

/// What a reload made ready: the files in use once it is committed and which site writes
/// where. Dropped uncommitted, it lets go of the writers it started, which then end.
#[derive(Default)]
pub(crate) struct LogPlan {
    /// The files kept, in the order they had, then the new ones.
    active: Vec<Arc<Sink>>,
    routes: BTreeMap<String, Arc<Sink>>,
}

/// A file's path, its counters and what was last reported of them.
type Report = (PathBuf, LogWatch, Arc<Mutex<(u64, u64)>>);

/// Every site log file of the running process: which site writes where, the writers and
/// the one reporter.
pub(crate) struct SiteLogs {
    /// The directory every file is in; None when the process started without log files.
    dir: Option<Arc<LogDir>>,
    /// Never held across a wait: take what is needed and let go.
    files: Arc<Mutex<Files>>,
    /// Site name to its file.
    routes: ArcSwap<BTreeMap<String, Arc<Sink>>>,
    /// Writer threads that have not ended, whatever became of their sink: in use,
    /// draining, or left in an open by a reload that gave up. Never more than
    /// [`MAX_LOG_FILES`]; after the start only `plan`, one reload at a time, adds to it.
    writers: Arc<AtomicUsize>,
    reporter: Option<Arc<Reporter>>,
}

impl SiteLogs {
    /// Spawns one writer per file, and one reporter when there is a log directory. Call
    /// it after confinement, which needs a process of one thread.
    ///
    /// Err, naming the file, when a thread cannot be started (a task limit): the writers
    /// started before it are let go of and end.
    pub(crate) fn start(opened: OpenedLogs) -> io::Result<Arc<SiteLogs>> {
        let euid = nix::unistd::geteuid().as_raw();
        SiteLogs::start_with(
            opened,
            &|dir, name| file_opener(dir, name, euid),
            DROP_REPORT_EVERY,
            Box::new(warn_lost),
        )
    }

    /// As `start`, with the opener of each file, the reporter's interval and where its
    /// warnings go chosen.
    fn start_with(
        opened: OpenedLogs,
        opener_for: &dyn Fn(&Arc<LogDir>, &OsStr) -> Opener,
        report_every: Duration,
        lost: LossSink,
    ) -> io::Result<Arc<SiteLogs>> {
        let writers = Arc::new(AtomicUsize::new(0));
        let dir = opened.dir.map(Arc::new);
        let mut active = Vec::new();
        let mut routes = BTreeMap::new();
        if let Some(dir) = &dir {
            for OpenedFile {
                name,
                sites,
                file,
                held,
                torn,
            } in opened.files
            {
                let path = dir.path.join(&name);
                let sink = Sink::start(
                    name.clone(),
                    path.clone(),
                    Some((file, held)),
                    opener_for(dir, &name),
                    torn,
                    QUEUE_LINES,
                    &writers,
                )
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "log file {}: its writer thread cannot be started: {e}",
                            shown(&path)
                        ),
                    )
                })?;
                for site in sites {
                    routes.insert(site, sink.clone());
                }
                active.push(sink);
            }
        }
        let files = Arc::new(Mutex::new(Files {
            active,
            retired: Vec::new(),
            starting: Vec::new(),
        }));
        // Without a log directory there is no file now and a reload cannot add the first
        // one: no reporter is ever needed.
        let reporter = if let Some(dir) = &dir {
            let reporter = Arc::new(Reporter {
                stop: Mutex::new(false),
                wake: Condvar::new(),
                running: AtomicUsize::new(1),
            });
            let reporting = Reporting(reporter.clone());
            let files = files.clone();
            std::thread::Builder::new()
                .name("anvil-site-log-report".into())
                .spawn(move || report_loop(&reporting.0, &files, report_every, &lost))
                .map_err(|e| {
                    io::Error::new(
                        e.kind(),
                        format!(
                            "log directory {}: the thread that reports lost lines cannot \
                             be started: {e}",
                            shown(&dir.path)
                        ),
                    )
                })?;
            Some(reporter)
        } else {
            None
        };
        Ok(Arc::new(SiteLogs {
            dir,
            files,
            routes: ArcSwap::from_pointee(routes),
            writers,
            reporter,
        }))
    }

    /// For tests of a file that takes nothing: `site` logs to `out` over a queue of
    /// `lines` lines. No directory, no file and no reporter.
    pub(crate) fn over(site: &str, out: Box<dyn Write + Send>, lines: usize) -> Arc<SiteLogs> {
        let writers = Arc::new(AtomicUsize::new(0));
        let opener: Opener<Box<dyn Write + Send>> =
            Box::new(|| Err(io::Error::other("a test output is not opened again")));
        let sink = Sink::start(
            OsString::from(site),
            PathBuf::from(site),
            Some((out, Held::new())),
            opener,
            false,
            lines,
            &writers,
        )
        .expect("spawn a site log writer thread");
        let routes = BTreeMap::from([(site.to_string(), sink.clone())]);
        Arc::new(SiteLogs {
            dir: None,
            files: Arc::new(Mutex::new(Files {
                active: vec![sink],
                retired: Vec::new(),
                starting: Vec::new(),
            })),
            routes: ArcSwap::from_pointee(routes),
            writers,
            reporter: None,
        })
    }

    /// The fallible half of a reload: starts a writer for each file `config` adds and
    /// waits, at most until `until` for all of them together, for each to open its file.
    /// A file already in use keeps its writer and is not opened again. Nothing that is
    /// running changes, and a plan that is dropped (or refused here) lets its new writers
    /// go. One caller at a time (the reload lock), and not for an async worker: it waits.
    ///
    /// It looks at nothing on disk itself: the log directory is the one the config load
    /// resolved, and only the writers open anything.
    pub(crate) fn plan(
        &self,
        config: &anvil_config::schema::Config,
        until: Instant,
    ) -> Result<LogPlan, Vec<String>> {
        let euid = nix::unistd::geteuid().as_raw();
        self.plan_with(config, until, &|dir, name| file_opener(dir, name, euid))
    }

    fn plan_with(
        &self,
        config: &anvil_config::schema::Config,
        until: Instant,
        opener_for: &dyn Fn(&Arc<LogDir>, &OsStr) -> Opener,
    ) -> Result<LogPlan, Vec<String>> {
        const RESTART: &str = "changing it takes a restart (or a binary upgrade)";
        let mut plan = LogPlan::default();
        let Some((wanted_dir, names)) = log_files(config) else {
            return Ok(plan);
        };
        // What an error about one file starts with, naming its first site.
        let about = |sites: &[String], path: &Path| {
            format!(
                "site {:?} access_log file {}",
                sites.first().map_or("", String::as_str),
                shown(path)
            )
        };
        let refuse_all = |why: String| -> Vec<String> {
            names
                .iter()
                .map(|(name, sites)| {
                    format!("{}: {why}; {RESTART}", about(sites, &wanted_dir.join(name)))
                })
                .collect()
        };
        let Some(dir) = &self.dir else {
            return Err(refuse_all(
                "anvil started without an access log file, so it holds no log directory"
                    .to_string(),
            ));
        };
        if wanted_dir != dir.path {
            return Err(refuse_all(format!(
                "the log directory is not {}, the one anvil opened at start",
                shown(&dir.path)
            )));
        }
        // A writer that has ended (it panicked) writes nothing more: its file gets a new
        // one, opened and checked as a new file is, and `commit` retires the old.
        let mut in_use = self.active();
        in_use.retain(|sink| !sink.log.watch().ended());
        for sink in &in_use {
            if let Some((_, sites)) = names.iter().find(|(name, _)| *name == sink.name) {
                plan.active.push(sink.clone());
                for site in sites {
                    plan.routes.insert(site.clone(), sink.clone());
                }
            }
        }
        let new: Vec<_> = names
            .iter()
            .filter(|(name, _)| !in_use.iter().any(|sink| sink.name == *name))
            .collect();
        // Checked here and added to below without a gate between: only a reload adds
        // writers, one at a time, and meanwhile the count only falls.
        let running = self.writers_running();
        if !new.is_empty() && running + new.len() > MAX_LOG_FILES {
            let mut why = format!(
                "{running} access log writers have not finished; retry once they have (running \
                 and new writers together may not exceed {MAX_LOG_FILES} in one reload, and \
                 this one adds {})",
                new.len()
            );
            // A file this reload would remove still counts: its writer runs until the
            // reload that removes it is committed.
            if plan.active.len() < in_use.len() {
                why.push_str(
                    " (a file this reload removes still counts: remove it in one reload, \
                     then add the new one in the next; in between, a site without its file \
                     logs to stdout)",
                );
            }
            return Err(vec![why]);
        }
        let mut opening = Vec::new();
        let mut errors = Vec::new();
        for (name, sites) in new {
            let path = dir.path.join(name);
            let started = Sink::start(
                name.clone(),
                path.clone(),
                None,
                opener_for(dir, name),
                false,
                QUEUE_LINES,
                &self.writers,
            );
            match started {
                Ok(sink) => {
                    let mut files = self.files.lock().unwrap_or_else(|p| p.into_inner());
                    files.starting.retain(|writer| !writer.log.ended());
                    files.starting.push(Starting {
                        path: path.clone(),
                        log: sink.log.watch(),
                        sink: Arc::downgrade(&sink),
                    });
                    drop(files);
                    let asked = sink.asks.ask();
                    for site in sites {
                        plan.routes.insert(site.clone(), sink.clone());
                    }
                    plan.active.push(sink.clone());
                    opening.push((sink, asked, about(sites, &path)));
                }
                Err(e) => errors.push(format!(
                    "{}: its writer thread cannot be started: {e}",
                    about(sites, &path)
                )),
            }
        }
        for (sink, asked, about) in opening {
            match sink.asks.wait(asked, until) {
                Asked::Done => {}
                Asked::Failed(why) => errors.push(format!("{about}: {why}")),
                Asked::Pending => errors.push(format!(
                    "{about}: not opened within {}s (is its mount responding?); the running \
                     config is kept",
                    REOPEN_WAIT.as_secs()
                )),
            }
        }
        if errors.is_empty() {
            Ok(plan)
        } else {
            Err(errors)
        }
    }

    /// The infallible half of a reload: the sites write where `plan` says from here on. A
    /// file no site uses any more is let go of, not told to stop: its writer ends once
    /// the last request holding it has queued its line and the queue is written, and is
    /// counted until then. Never waits on a writer.
    pub(crate) fn commit(&self, plan: LogPlan) {
        let mut files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        self.routes.store(Arc::new(plan.routes));
        let before = std::mem::replace(&mut files.active, plan.active);
        for sink in before {
            if !files.active.iter().any(|kept| Arc::ptr_eq(kept, &sink)) {
                files.retired.push(sink.retired());
            }
        }
        let Files {
            active, starting, ..
        } = &mut *files;
        starting.retain(|writer| {
            !writer.log.ended()
                && !active
                    .iter()
                    .any(|sink| std::ptr::eq(Arc::as_ptr(sink), writer.sink.as_ptr()))
        });
        files.prune();
    }

    /// The file of `site`, when it has one.
    pub(crate) fn sink_for(&self, site: &str) -> Option<Arc<Sink>> {
        self.routes.load().get(site).cloned()
    }

    /// Err when the log directory's path no longer names the directory held from the
    /// start (`LogDir::still_in_place`); Ok without a log directory. May block on a mount
    /// that hangs: never call it on a request path or an async worker.
    pub(crate) fn dir_in_place(&self) -> io::Result<()> {
        self.dir.as_ref().map_or(Ok(()), |dir| dir.still_in_place())
    }

    /// Whether there is a file in use or still draining: false for a process started
    /// without `access_log`.
    pub(crate) fn has_files(&self) -> bool {
        !self.all().is_empty()
    }

    /// The files in use. The list's lock is let go before this returns.
    fn active(&self) -> Vec<Arc<Sink>> {
        let files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        files.active.clone()
    }

    /// The path and a handle of every file in use or draining. The list's lock is let go
    /// before this returns.
    fn all(&self) -> Vec<(PathBuf, LogWatch)> {
        let files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        let active = files.active.iter().map(|f| (f.path.clone(), f.log.watch()));
        let retired = files
            .retired
            .iter()
            .map(|f| (f.path.clone(), f.log.clone()));
        active.chain(retired).collect()
    }

    /// The path, counters and what was last reported of every file in use or draining.
    /// The list's lock is let go before this returns.
    fn reports(&self) -> Vec<Report> {
        let files = self.files.lock().unwrap_or_else(|p| p.into_inner());
        let active = files
            .active
            .iter()
            .map(|f| (f.path.clone(), f.log.watch(), f.reported.clone()));
        let retired = files
            .retired
            .iter()
            .map(|f| (f.path.clone(), f.log.clone(), f.reported.clone()));
        active.chain(retired).collect()
    }

    /// The path of every file in use or draining, each once.
    fn paths(&self) -> Vec<PathBuf> {
        let mut paths: Vec<PathBuf> = self.all().into_iter().map(|(path, _)| path).collect();
        paths.sort();
        paths.dedup();
        paths
    }

    /// (dropped, write_failed) of the file of `site`, since the start.
    pub(crate) fn counters_of(&self, site: &str) -> Option<(u64, u64)> {
        self.sink_for(site).map(|sink| sink.log.counters())
    }

    /// Lines of the file of `site` that are queued or with its writer.
    pub(crate) fn held_of(&self, site: &str) -> Option<usize> {
        self.sink_for(site).map(|sink| sink.log.queued().0)
    }

    /// Waits (at most 5 s for each file) until every line queued so far was written or
    /// failed to be.
    pub(crate) fn flush_for_tests(&self) {
        for sink in self.active() {
            sink.log.flush_for_tests();
        }
    }

    /// Asks the writer of every file in use to open its file again, and returns what to
    /// wait on: those writers, and the writers still draining after a reload or left by
    /// one that gave up, which may hold their files until they end. Opens nothing and never waits: each open happens
    /// on the file's own writer thread, before the next line it writes, and that writer
    /// first checks that the log directory is still the one held. The list's lock is let
    /// go before any writer is asked.
    pub(crate) fn ask_reopen(&self) -> Reopening {
        let (active, draining) = {
            let files = self.files.lock().unwrap_or_else(|p| p.into_inner());
            // With the reload lock held by the caller (`reopen-logs`) no reload is under
            // way, and what is left in `starting` belongs to reloads that gave up. Without
            // it (after an upgrade) it may hold the files a reload is still opening.
            let abandoned = files.starting.iter().map(|w| (&w.path, &w.log));
            let draining = files
                .retired
                .iter()
                .map(|file| (&file.path, &file.log))
                .chain(abandoned)
                .filter(|(_, log)| !log.ended())
                .map(|(path, log)| (path.clone(), log.clone()))
                .collect();
            (files.active.clone(), draining)
        };
        Reopening {
            asked: active
                .into_iter()
                .map(|sink| {
                    let generation = sink.asks.ask();
                    (sink, generation)
                })
                .collect(),
            draining,
        }
    }

    /// Has every file opened again (after logrotate renamed it) and says what became of
    /// each, in name order. It opens nothing itself and blocks on nothing but the
    /// writers' answers, never past `until`: a file whose writer is stuck in a write or
    /// an open is `pending`, and holds up neither the answer nor the other files.
    ///
    /// For tests: `reopen-logs` asks and waits apart (`ask_reopen`).
    #[cfg(test)]
    pub(crate) fn reopen(&self, until: Instant) -> Vec<Reopened> {
        self.ask_reopen().wait(until)
    }

    /// Stops every writer, those draining since a reload included, and waits at most
    /// until `until`. Returns the files not fully written: those whose writer had not
    /// ended by then (it is left behind, stuck in a write or an open), whose writer died
    /// or left a line in its queue, or that lost a line after the stop was asked for or
    /// since the reporter's last pass. No
    /// thread is joined and the reporter is not waited for.
    pub(crate) fn shutdown(&self, until: Instant) -> Vec<PathBuf> {
        let files = self.reports();
        let before: Vec<(u64, u64)> = files.iter().map(|(_, log, _)| log.counters()).collect();
        for (_, log, _) in &files {
            log.stop();
        }
        let mut unwritten = Vec::new();
        for ((path, log, reported), before) in files.iter().zip(before) {
            let written = log.written_by(until);
            let now = log.counters();
            // The reporter is asked to stop below and not waited for, so what it has not
            // said yet is said here.
            let unsaid = *reported.lock().unwrap_or_else(|p| p.into_inner()) != now;
            if !written || now != before || unsaid {
                unwritten.push(path.clone());
            }
        }
        unwritten.sort();
        unwritten.dedup();
        // After the writers, so that its last pass covers what they lost on the way out.
        if let Some(reporter) = &self.reporter {
            reporter.stop();
        }
        unwritten
    }

    /// Writer threads that have not ended.
    pub(crate) fn writers_running(&self) -> usize {
        self.writers.load(Ordering::Relaxed)
    }

    #[cfg(test)]
    fn writers_for_tests(&self) -> usize {
        self.writers_running()
    }

    /// Reporter threads that have not ended.
    #[cfg(test)]
    fn reporters_for_tests(&self) -> usize {
        self.reporter
            .as_ref()
            .map_or(0, |reporter| reporter.running.load(Ordering::Relaxed))
    }
}

impl Drop for SiteLogs {
    /// Let go without a shutdown (a test, a start that failed later): the reporter must
    /// not outlive the logs. The writers end by themselves once their sinks are let go.
    fn drop(&mut self) {
        if let Some(reporter) = &self.reporter {
            reporter.stop();
        }
    }
}

/// How long past its wait the shutdown step gives its two blocking tasks to answer.
pub(crate) const SHUTDOWN_MARGIN: Duration = Duration::from_secs(1);

/// What request code logs to: the site's file when it has one, else stdout.
#[derive(Clone)]
pub(crate) struct RequestLog {
    pub stdout: AccessLog,
    pub sites: Arc<SiteLogs>,
}

impl RequestLog {
    /// Queues the line of one request, in one place: the file of the site the request was
    /// routed to, or stdout when that site has no file or no site was reached (a head
    /// anvil refused, a listener rule's answer, an ACME challenge). Never waits.
    ///
    /// A line for a file is left out, and written nowhere, only when the site's `skip`
    /// covers it (`Entry::skip`) and the finished line is one `anvil_policy::SKIP_WHEN`
    /// allows: the request did not become a tunnel, `term` is `ok`, the status is from
    /// 100 to 399, the payment gate did not run and no `forward_auth` gate answered or
    /// refused it. A line bound for stdout is never left out.
    pub(crate) fn record(&self, entry: Entry<'_>, start: Instant) {
        let Some(sink) = entry.site.and_then(|site| self.sites.sink_for(site)) else {
            self.stdout.record(entry, start);
            return;
        };
        let term_ok = entry.term == Term::Ok;
        let gated = entry.x402.is_some();
        let tunnel = entry.outcome == OutcomeKind::Upgrade;
        // The upstream's name alone means the gate asked and got no verdict.
        let auth_stopped = match entry.auth {
            Some(AuthLog::Allowed) => false,
            Some(_) => true,
            None => entry.auth_upstream.is_some(),
        };
        if entry.skip
            && anvil_policy::skip_applies(term_ok, entry.status, gated, tunnel, auth_stopped)
        {
            return;
        }
        // A line the queue has no room for is dropped and counted there, never moved to
        // stdout: where a site's lines go does not depend on load.
        if let Some(line) = encode(entry, start) {
            sink.log.push_line(line);
        }
    }

    /// The shutdown step for every log: asks the stdout writer and each file's writer to
    /// write what is queued and end, and waits at most `wait` for all of them together.
    /// Stdout and the files are waited for side by side, each with the whole of `wait`,
    /// so a stdout nobody reads takes none of the files' time. Returns whether stdout was
    /// fully written, and the files that were not.
    ///
    /// Both waits run on the blocking pool. When no thread of the pool takes them (every
    /// one is stuck), this gives up [`SHUTDOWN_MARGIN`] after `wait` and answers that
    /// nothing was fully written: what it could not learn it does not call written.
    pub(crate) async fn shutdown(self, wait: Duration) -> (bool, Vec<PathBuf>) {
        let RequestLog { stdout, sites } = self;
        let limit = wait.saturating_add(SHUTDOWN_MARGIN);
        let stdout = tokio::task::spawn_blocking(move || stdout.shutdown(wait));
        // Without a file there is nothing more to wait for, and no task to start for it.
        if !sites.has_files() {
            let stdout = tokio::time::timeout(limit, stdout).await;
            return (matches!(stdout, Ok(Ok(true))), Vec::new());
        }
        let files = {
            let sites = sites.clone();
            tokio::task::spawn_blocking(move || sites.shutdown(Instant::now() + wait))
        };
        let both = tokio::time::timeout(limit, async { tokio::join!(stdout, files) }).await;
        let Ok((stdout, files)) = both else {
            return (false, sites.paths());
        };
        // A wait that died says nothing about its files: all of them are named.
        let unwritten = files.unwrap_or_else(|_| sites.paths());
        (matches!(stdout, Ok(true)), unwritten)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};

    fn euid() -> u32 {
        nix::unistd::geteuid().as_raw()
    }

    fn chmod(path: &Path, mode: u32) {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
    }

    fn mode_of(path: &Path) -> u32 {
        std::fs::symlink_metadata(path).unwrap().mode() & 0o7777
    }

    /// A scratch directory (resolved, kept by the first value) and a log directory `logs`
    /// of mode 0750 in it.
    fn scratch() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        let logs = base.join("logs");
        std::fs::create_dir(&logs).unwrap();
        chmod(&logs, 0o750);
        (tmp, base, logs)
    }

    /// The warnings that name a path under `base`: what stands above the scratch directory
    /// belongs to the machine, not to the test.
    fn ours<'a>(warnings: &'a [String], base: &Path) -> Vec<&'a String> {
        let base = base.display().to_string();
        warnings.iter().filter(|w| w.contains(&base)).collect()
    }

    fn held(logs: &Path) -> LogDir {
        LogDir::open(logs, euid()).unwrap().0
    }

    /// An existing file in `dir` with `content` and `mode`.
    fn existing(dir: &Path, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = dir.join(name);
        std::fs::write(&path, content).unwrap();
        chmod(&path, mode);
        path
    }

    /// The process umask, read without changing it: the mode a file asked for as 0777 gets.
    fn umask_now(base: &Path) -> u32 {
        let probe = base.join("umask-probe");
        std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o777)
            .open(&probe)
            .unwrap();
        0o777 & !mode_of(&probe)
    }

    fn refused(dir: &LogDir, name: &str) -> String {
        dir.open_file(OsStr::new(name), euid())
            .unwrap_err()
            .to_string()
    }

    /// A resolved scratch directory with no hidden name on the way, so that a config in
    /// it loads: `conf` for the config, `logs` (0750) for the log files.
    fn loadable() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let tmp = tempfile::Builder::new()
            .prefix("anvil-log")
            .tempdir()
            .unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        std::fs::create_dir(base.join("conf")).unwrap();
        let logs = base.join("logs");
        std::fs::create_dir(&logs).unwrap();
        chmod(&logs, 0o750);
        (tmp, base, logs)
    }

    /// Loads a config whose sites `s0`, `s1`, ... log to `files`, as a start does.
    fn loaded(base: &Path, files: &[PathBuf]) -> anvil_config::schema::Config {
        let mut src = String::new();
        for (i, file) in files.iter().enumerate() {
            src.push_str(&format!(
                "[sites.s{i}]\naccess_log = {{ file = {file:?} }}\n"
            ));
        }
        src.push_str("[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n");
        let path = base.join("conf/anvil.toml");
        std::fs::write(&path, src).unwrap();
        anvil_config::load(&path).unwrap().config
    }

    fn names_in(dir: &Path) -> Vec<OsString> {
        std::fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect()
    }

    fn open_error(config: &anvil_config::schema::Config) -> String {
        OpenedLogs::open(config).map(drop).unwrap_err().to_string()
    }

    /// [security] Regression: the written path resolved once for the overlap rules and
    /// again for the open, so that a link changed in between puts the files in a
    /// directory no rule has judged (the config's own).
    #[test]
    fn a_link_changed_after_the_load_stops_the_start() {
        let (_tmp, base, logs) = loadable();
        let link = base.join("link");
        symlink(&logs, &link).unwrap();
        let config = loaded(&base, &[link.join("a.log")]);
        let conf = base.join("conf");
        chmod(&conf, 0o750);
        std::fs::remove_file(&link).unwrap();
        symlink(&conf, &link).unwrap();
        let why = open_error(&config);
        assert!(why.contains("leads to"), "{why}");
        assert_eq!(names_in(&conf), ["anvil.toml"]);
        assert_eq!(names_in(&logs), Vec::<OsString>::new());
        // A real directory in the link's place is not the judged one either.
        std::fs::remove_file(&link).unwrap();
        std::fs::create_dir(&link).unwrap();
        let why = open_error(&config);
        assert!(why.contains("leads to"), "{why}");
        assert_eq!(names_in(&link), Vec::<OsString>::new());
        // Put back: the same config opens, in the judged directory.
        std::fs::remove_dir(&link).unwrap();
        symlink(&logs, &link).unwrap();
        let opened = OpenedLogs::open(&config).unwrap();
        assert_eq!(opened.log_dir().unwrap().0, logs);
        assert_eq!(names_in(&logs), ["a.log"]);
    }

    /// [security] Regression: a link on the written path held by a directory anyone can
    /// write, so that anyone chooses where the next start logs. Every site's written path
    /// is judged, not only the first one's, and `validate` says the same.
    #[test]
    fn a_link_in_a_shared_directory_is_refused() {
        let (_tmp, base, logs) = loadable();
        let shared = base.join("shared");
        std::fs::create_dir(&shared).unwrap();
        chmod(&shared, 0o777);
        let link = shared.join("logs");
        symlink(&logs, &link).unwrap();
        let config = loaded(&base, &[logs.join("a.log"), link.join("b.log")]);
        let refusal = format!(
            "log directory path {}: {} on the way is writable by others without the sticky bit",
            link.display(),
            shared.display()
        );
        assert_eq!(open_error(&config), refusal);
        assert_eq!(names_in(&logs), Vec::<OsString>::new());
        assert_eq!(preflight_as(&config, euid()), [refusal]);
        // Through a second link in a good place, the bad one is still on the way.
        let good = base.join("good");
        symlink(&link, &good).unwrap();
        let chained = loaded(&base, &[good.join("a.log")]);
        let why = open_error(&chained);
        assert!(why.contains("on the way is writable by others"), "{why}");
        // With the sticky bit, as `/tmp` has, only an owner can replace the link.
        chmod(&shared, 0o1777);
        OpenedLogs::open(&config).unwrap();
        // Group writable: a warning (Ruling 17's reading), said by both.
        chmod(&shared, 0o770);
        let opened = OpenedLogs::open(&config).unwrap();
        let said = ours(opened.warnings(), &base);
        assert_eq!(said.len(), 1, "{said:?}");
        assert!(
            said[0].starts_with(&format!("{} is writable by its group", shared.display())),
            "{said:?}"
        );
        assert!(
            ours(&preflight_as(&config, euid()), &base)
                .iter()
                .any(|line| line.ends_with(said[0].as_str())),
        );
    }

    /// Regression: the new rules refusing a normal setup, a link of ours (absolute or
    /// relative, with `..`) in a directory only we write. The scratch directory of macOS
    /// is itself reached through root's `/var` link.
    #[test]
    fn links_of_our_own_still_start() {
        let tmp = tempfile::Builder::new()
            .prefix("anvil-log")
            .tempdir()
            .unwrap();
        let (_tmp, base, logs) = loadable();
        std::fs::create_dir(base.join("etc")).unwrap();
        symlink("../etc/../logs", base.join("etc/relative")).unwrap();
        symlink(base.join("etc/relative"), base.join("absolute")).unwrap();
        let config = loaded(&base, &[base.join("absolute/a.log")]);
        assert_eq!(
            OpenedLogs::open(&config).unwrap().log_dir().unwrap().0,
            logs
        );
        // The system's temporary directory, written as the system names it.
        let written = tmp.path().join("logs");
        std::fs::create_dir(&written).unwrap();
        chmod(&written, 0o750);
        OpenedLogs::open(&loaded(&base, &[written.join("a.log")])).unwrap();
    }

    /// [security] Regression: `validate` dropping the refusal of a link because something
    /// else, here only a warning, was already said.
    #[test]
    fn preflight_says_a_refused_link_after_a_warning() {
        let (_tmp, base, _logs) = loadable();
        let above = base.join("group");
        std::fs::create_dir(&above).unwrap();
        chmod(&above, 0o770);
        let logs = above.join("logs");
        std::fs::create_dir(&logs).unwrap();
        chmod(&logs, 0o750);
        let shared = base.join("shared");
        std::fs::create_dir(&shared).unwrap();
        chmod(&shared, 0o777);
        symlink(&logs, shared.join("logs")).unwrap();
        let config = loaded(&base, &[shared.join("logs/a.log")]);
        let said = preflight_as(&config, euid());
        let said = ours(&said, &base);
        assert_eq!(said.len(), 2, "{said:?}");
        assert!(said[0].contains("writable by its group"), "{said:?}");
        assert!(
            said[1].contains("on the way is writable by others"),
            "{said:?}"
        );
    }

    /// Regression: a log directory written in another letter case, which a file system
    /// that ignores case accepts, taken for a directory changed while anvil started.
    #[test]
    fn a_path_written_in_another_case_still_starts() {
        let (_tmp, base, logs) = loadable();
        let written = base.join("LOGS");
        // Only where the file system takes the two for one.
        if !written.exists() {
            return;
        }
        let config = loaded(&base, &[written.join("a.log")]);
        OpenedLogs::open(&config).unwrap();
        assert_eq!(names_in(&logs), ["a.log"]);
    }

    #[test]
    fn the_walk_follows_at_most_the_limit_of_links() {
        let (_tmp, base, logs) = loadable();
        let mut at = logs.clone();
        for i in 0..=MAX_LINKS {
            let link = base.join(format!("l{i}"));
            symlink(&at, &link).unwrap();
            at = link;
        }
        let mut held = Vec::new();
        let last = base.join(format!("l{}", MAX_LINKS - 1));
        assert_eq!(
            walk(&last, None, euid(), "anvil runs as", &mut held).unwrap(),
            logs
        );
        let why = walk(&at, None, euid(), "anvil runs as", &mut held)
            .unwrap_err()
            .to_string();
        assert!(
            why.ends_with("has more than 40 symbolic links on the way"),
            "{why}"
        );
    }

    #[test]
    fn creates_file_mode_0640_owned_by_us() {
        let (_tmp, base, logs) = scratch();
        let dir = held(&logs);
        let (file, _held) = dir.open_file(OsStr::new("a.log"), euid()).unwrap();
        let meta = file.metadata().unwrap();
        assert!(meta.is_file());
        // Never wider than 0640, whatever the umask.
        assert_eq!(meta.mode() & 0o137, 0, "{:o}", meta.mode());
        // Exactly 0640 narrowed by the umask (0640 under 022): nothing chmods it afterwards.
        assert_eq!(
            meta.mode() & 0o7777,
            LOG_FILE_MODE & !umask_now(&base),
            "{:o}",
            meta.mode()
        );
        assert_eq!(meta.uid(), euid());
        assert_eq!(meta.nlink(), 1);
        // It is the entry of that name in the directory held.
        let there = std::fs::symlink_metadata(logs.join("a.log")).unwrap();
        assert_eq!((there.dev(), there.ino()), (meta.dev(), meta.ino()));
    }

    #[test]
    fn appends_to_an_existing_file_and_never_truncates() {
        use std::io::Write;
        let (_tmp, _base, logs) = scratch();
        let path = existing(&logs, "a.log", "one\n", 0o640);
        let dir = held(&logs);
        let (mut file, _held) = dir.open_file(OsStr::new("a.log"), euid()).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one\n");
        file.write_all(b"two\n").unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), b"one\ntwo\n");
        assert_eq!(mode_of(&path), 0o640);
        // A stricter existing mode is taken as it is and not widened.
        let strict = existing(&logs, "b.log", "", 0o600);
        dir.open_file(OsStr::new("b.log"), euid()).unwrap();
        assert_eq!(mode_of(&strict), 0o600);
    }

    /// Security. Regression that fails it: the open follows a link at the file's name (no
    /// `O_NOFOLLOW`), so log lines land in a file outside the log directory. The target has
    /// a mode, an owner and a link count the file checks accept: only the link is wrong.
    #[test]
    fn refuses_a_symlink_at_the_name() {
        let (_tmp, base, logs) = scratch();
        let outside = existing(&base, "outside.log", "keep\n", 0o600);
        symlink(&outside, logs.join("a.log")).unwrap();
        let dir = held(&logs);
        let why = refused(&dir, "a.log");
        assert!(why.contains("symbolic link"), "{why}");
        assert!(why.contains("a.log"), "{why}");
        assert_eq!(std::fs::read(&outside).unwrap(), b"keep\n");
        assert_eq!(mode_of(&outside), 0o600);
        // A link to nothing: the open must not create what it points at.
        symlink(base.join("absent.log"), logs.join("b.log")).unwrap();
        let why = refused(&dir, "b.log");
        assert!(why.contains("symbolic link"), "{why}");
        assert!(!base.join("absent.log").exists());
        // A link to a good file inside the directory is a link all the same.
        existing(&logs, "real.log", "", 0o640);
        symlink("real.log", logs.join("c.log")).unwrap();
        let why = refused(&dir, "c.log");
        assert!(why.contains("symbolic link"), "{why}");
    }

    /// Security. Regression that fails it: the name is passed to `openat` as the caller
    /// gave it, so a name with a `/` or `..` opens or creates a file outside the directory.
    #[test]
    fn refuses_names_that_leave_the_directory() {
        let (_tmp, base, logs) = scratch();
        // With `a` there, "a/b.log" would open if the name reached `openat`.
        std::fs::create_dir(logs.join("a")).unwrap();
        let dir = held(&logs);
        let names: [&[u8]; 9] = [
            b"../x.log",
            b"a/b.log",
            b"..",
            b".",
            b"",
            b".hidden",
            b"a\0b.log",
            b"/x.log",
            b"a.log/",
        ];
        for name in names {
            let name = OsStr::from_bytes(name);
            let err = dir.open_file(name, euid()).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{name:?}: {err}");
            assert!(err.to_string().contains("file name"), "{name:?}: {err}");
        }
        let long = "a".repeat(256);
        let err = dir.open_file(OsStr::new(&long), euid()).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{err}");
        // Nothing was made, in the directory or beside it.
        let entries = |d: &Path| -> Vec<_> {
            let mut names: Vec<_> = std::fs::read_dir(d)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect();
            names.sort();
            names
        };
        assert_eq!(entries(&base), ["logs"]);
        assert_eq!(entries(&logs), ["a"]);
        assert!(entries(&logs.join("a")).is_empty());
    }

    #[test]
    fn refuses_a_hard_link() {
        let (_tmp, base, logs) = scratch();
        let path = existing(&logs, "a.log", "keep\n", 0o640);
        std::fs::hard_link(&path, base.join("other-name")).unwrap();
        let dir = held(&logs);
        let why = refused(&dir, "a.log");
        assert!(why.contains("2 hard links"), "{why}");
        assert_eq!(std::fs::read(&path).unwrap(), b"keep\n");
        assert_eq!(mode_of(&path), 0o640);
    }

    /// Runs `open_file` on another thread and fails when it has not returned within 1 s.
    /// On that failure the FIFO is opened for reading first, which lets the stuck open go.
    fn refused_within_a_second(logs: &Path, name: &'static str) -> String {
        let dir = held(logs);
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(dir.open_file(OsStr::new(name), euid()).map(drop));
        });
        match rx.recv_timeout(Duration::from_secs(1)) {
            Ok(answer) => answer.unwrap_err().to_string(),
            Err(_) => {
                let _reader = std::fs::File::open(logs.join(name));
                panic!("open_file did not return within 1 s");
            }
        }
    }

    #[test]
    fn refuses_a_fifo() {
        let (_tmp, _base, logs) = scratch();
        let fifo = logs.join("a.log");
        nix::unistd::mkfifo(&fifo, nix::sys::stat::Mode::from_bits_truncate(0o640)).unwrap();
        // Nothing reads it: a plain open for writing would wait for ever.
        let why = refused_within_a_second(&logs, "a.log");
        assert!(why.contains("FIFO"), "{why}");
        // Something reads it: the open succeeds, and what was opened is judged.
        let _reader = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
            .open(&fifo)
            .unwrap();
        let why = refused_within_a_second(&logs, "a.log");
        assert!(why.contains("is a FIFO, not a regular file"), "{why}");
    }

    #[test]
    fn refuses_a_wider_mode() {
        let (_tmp, _base, logs) = scratch();
        let dir = held(&logs);
        for mode in [0o644, 0o660, 0o750, 0o641, 0o642, 0o4640, 0o2640, 0o1640] {
            let path = existing(&logs, "a.log", "keep\n", mode);
            // Some systems do not let an ordinary user set every special bit on a file;
            // `judge_file_cases` covers those bits everywhere.
            if mode_of(&path) != mode {
                assert!(mode > 0o777, "{mode:o}");
                continue;
            }
            let why = refused(&dir, "a.log");
            assert!(why.contains(&format!("has mode {mode:04o}")), "{why}");
            // Refused, not fixed: the mode and the content are as they were.
            assert_eq!(mode_of(&path), mode);
            assert_eq!(std::fs::read(&path).unwrap(), b"keep\n");
        }
    }

    /// A setgid log directory hands its group to a new file, not the setgid bit, so the
    /// file anvil just made is not refused for a bit anvil did not ask for.
    #[test]
    fn a_setgid_directory_does_not_refuse_a_new_file() {
        let (_tmp, _base, logs) = scratch();
        chmod(&logs, 0o2750);
        assert_eq!(mode_of(&logs), 0o2750);
        let dir = held(&logs);
        let (file, _held) = dir.open_file(OsStr::new("a.log"), euid()).unwrap();
        assert_eq!(file.metadata().unwrap().mode() & 0o7000, 0);
        // And it opens again, as a reopen would.
        dir.open_file(OsStr::new("a.log"), euid()).unwrap();
    }

    #[test]
    fn refuses_a_directory_at_the_name() {
        let (_tmp, _base, logs) = scratch();
        std::fs::create_dir(logs.join("a.log")).unwrap();
        let why = refused(&held(&logs), "a.log");
        assert!(why.contains("is a directory"), "{why}");
        assert!(logs.join("a.log").is_dir());
    }

    #[test]
    fn refuses_a_file_owned_by_another_user() {
        let (_tmp, _base, logs) = scratch();
        let path = existing(&logs, "a.log", "keep\n", 0o640);
        let dir = held(&logs);
        // The file is ours; anvil is told it runs as someone else.
        let other = euid() + 1;
        let why = dir
            .open_file(OsStr::new("a.log"), other)
            .unwrap_err()
            .to_string();
        let want = format!(
            "is owned by uid {}, not the user anvil runs as (uid {other})",
            euid()
        );
        assert!(why.contains(&want), "{why}");
        assert!(why.contains("create 0640 <user> <group>"), "{why}");
        assert_eq!(std::fs::read(&path).unwrap(), b"keep\n");
    }

    #[test]
    fn judge_dir_cases() {
        // Owned by someone else, root included when anvil is not root.
        assert!(judge_dir(1000, 0o750, 993).is_err());
        assert!(judge_dir(0, 0o750, 993).is_err());
        assert!(judge_dir(993, 0o750, 0).is_err());
        // Writable by group or others.
        assert!(judge_dir(993, 0o770, 993).is_err());
        assert!(judge_dir(993, 0o757, 993).is_err());
        assert!(judge_dir(993, 0o1777, 993).is_err());
        // Without owner write, or without owner search.
        assert!(judge_dir(993, 0o550, 993).is_err());
        assert!(judge_dir(993, 0o600, 993).is_err());
        for mode in [0o750, 0o755, 0o700, 0o300] {
            assert_eq!(judge_dir(993, mode, 993), Ok(()), "{mode:o}");
            // The file type bits of `st_mode` change nothing.
            assert_eq!(judge_dir(993, 0o040000 | mode, 993), Ok(()), "{mode:o}");
        }
        assert_eq!(judge_dir(0, 0o750, 0), Ok(()));
    }

    #[test]
    fn judge_above_cases() {
        let warn = Above::Warn(
            "writable by its group: a member can move the log directory aside; anvil then \
             keeps writing to the one it holds and reopen fails until restart",
        );
        // A stock /var/log owned by root with a writable group.
        assert_eq!(judge_above(0, 0o775, 993), warn);
        assert_eq!(judge_above(0, 0o755, 993), Above::Fine);
        assert_eq!(judge_above(0, 0o1777, 993), Above::Fine);
        assert!(matches!(judge_above(0, 0o777, 993), Above::Refuse(_)));
        assert!(matches!(judge_above(0, 0o757, 993), Above::Refuse(_)));
        assert_eq!(
            judge_above(1000, 0o755, 993),
            Above::Refuse("owned by another user")
        );
        assert_eq!(
            judge_above(1000, 0o755, 0),
            Above::Refuse("owned by another user")
        );
        assert_eq!(judge_above(993, 0o775, 993), warn);
        assert_eq!(judge_above(993, 0o755, 993), Above::Fine);
        // Group-writable with the sticky bit: a member cannot move what is not theirs.
        assert_eq!(judge_above(0, 0o1775, 993), Above::Fine);
    }

    #[test]
    fn judge_file_cases() {
        const REG: u32 = 0o100000;
        for mode in [0o640, 0o600, 0o400, 0o440, 0o200, 0o000] {
            assert_eq!(judge_file(REG | mode, 993, 1, 993), Ok(()), "{mode:o}");
        }
        assert_eq!(judge_file(REG | 0o640, 0, 1, 0), Ok(()));
        // Each bit outside 0640, alone.
        for bit in [0o100, 0o020, 0o010, 0o004, 0o002, 0o001] {
            let why = judge_file(REG | 0o640 | bit, 993, 1, 993).unwrap_err();
            assert!(why.contains("wider than 0640"), "{bit:o}: {why}");
        }
        assert_eq!(
            judge_file(REG | 0o640, 0, 1, 993).unwrap_err(),
            "is owned by uid 0, not the user anvil runs as (uid 993): create it as that \
             user, as logrotate's `create 0640 <user> <group>` does"
        );
        // Root running anvil does not make another user's file acceptable.
        assert!(judge_file(REG | 0o640, 993, 1, 0).is_err());
        assert!(judge_file(REG | 0o640, 993, 2, 993).is_err());
        assert_eq!(
            judge_file(REG | 0o640, 993, 0, 993).unwrap_err(),
            "was removed while it was being opened; try again"
        );
        // Setuid, setgid and sticky are outside 0640 as well.
        for (mode, shown) in [(0o4640, "4640"), (0o2640, "2640"), (0o1640, "1640")] {
            let why = judge_file(REG | mode, 993, 1, 993).unwrap_err();
            assert!(
                why.contains(&format!("has mode {shown}, wider than 0640")),
                "{why}"
            );
        }
        assert!(judge_file(REG | 0o640, 993, u64::MAX, 993).is_err());
        let kinds = [
            (0o040000, "a directory"),
            (0o010000, "a FIFO"),
            (0o020000, "a character device"),
            (0o060000, "a block device"),
            (0o140000, "a socket"),
            (0o120000, "a symbolic link"),
            (0o000000, "of an unknown kind"),
        ];
        for (kind, name) in kinds {
            let why = judge_file(kind | 0o640, 993, 1, 993).unwrap_err();
            assert!(why.contains(name), "{why}");
            assert!(why.contains("not a regular file"), "{why}");
        }
    }

    #[test]
    fn dir_is_judged_on_the_handle() {
        let (_tmp, base, logs) = scratch();
        let link = base.join("link");
        symlink(&logs, &link).unwrap();
        // The last component is a link: refused, though what it leads to would pass.
        let err = LogDir::open(&link, euid()).map(drop).unwrap_err();
        assert!(err.to_string().contains("symbolic link"), "{err}");
        let (dir, warnings) = LogDir::open(&logs, euid()).unwrap();
        let real = std::fs::metadata(&logs).unwrap();
        assert_eq!(dir.id, (real.dev(), real.ino()));
        assert_eq!(dir.path, logs);
        assert!(ours(&warnings, &base).is_empty(), "{warnings:?}");
        // The handle, not the path, is what files are opened beneath: with the directory
        // moved and another put at its path, a new file lands in the one held.
        let moved = base.join("moved");
        std::fs::rename(&logs, &moved).unwrap();
        std::fs::create_dir(&logs).unwrap();
        dir.open_file(OsStr::new("a.log"), euid()).unwrap();
        assert!(moved.join("a.log").is_file());
        assert!(!logs.join("a.log").exists());
    }

    #[test]
    fn open_refuses_what_is_not_a_dedicated_directory() {
        let (_tmp, base, logs) = scratch();
        let said = |path: &Path, euid: u32, want: &str| {
            let err = LogDir::open(path, euid).map(drop).unwrap_err().to_string();
            assert!(err.contains(want), "{err}");
            assert!(err.contains(&path.display().to_string()), "{err}");
        };
        chmod(&logs, 0o770);
        said(&logs, euid(), "writable by group or others");
        chmod(&logs, 0o757);
        said(&logs, euid(), "writable by group or others");
        chmod(&logs, 0o750);
        said(&logs, euid() + 1, "not owned by the user anvil runs as");
        said(&base.join("absent"), euid(), "does not exist");
        let file = existing(&base, "file", "", 0o640);
        said(&file, euid(), "not a directory");
        let err = LogDir::open(Path::new("logs"), euid())
            .map(drop)
            .unwrap_err();
        assert!(err.to_string().contains("not an absolute path"), "{err}");
        // Without owner write and search no file could be made in it.
        chmod(&logs, 0o550);
        said(&logs, euid(), "owner write and search");
        chmod(&logs, 0o750);
        assert!(LogDir::open(&logs, euid()).is_ok());
    }

    /// Security. Regression that fails it: a path with a link on the way is accepted, so
    /// whoever can repoint the link chooses the directory at the next start.
    #[test]
    fn open_refuses_a_path_through_a_link() {
        let (_tmp, base, _logs) = scratch();
        let real = base.join("real");
        let logs = real.join("logs");
        std::fs::create_dir_all(&logs).unwrap();
        chmod(&logs, 0o750);
        // In the middle, absolute; relative; and a chain of two.
        symlink(&real, base.join("mid")).unwrap();
        symlink("real", base.join("rel")).unwrap();
        symlink("hop", base.join("chain")).unwrap();
        symlink("real", base.join("hop")).unwrap();
        for via in ["mid", "rel", "chain"] {
            let written = base.join(via).join("logs");
            let err = LogDir::open(&written, euid()).map(drop).unwrap_err();
            assert_eq!(err.kind(), io::ErrorKind::InvalidInput, "{via}: {err}");
            let err = err.to_string();
            assert!(err.contains("is not a resolved path"), "{via}: {err}");
            // The message gives the path to write instead.
            assert!(
                err.contains(&format!("write {} instead", logs.display())),
                "{via}: {err}"
            );
        }
        // `..` is not a resolved form either, link or no link.
        let dotted = real.join("logs").join("..").join("logs");
        let err = LogDir::open(&dotted, euid()).map(drop).unwrap_err();
        assert!(err.to_string().contains("is not a resolved path"), "{err}");
        assert!(LogDir::open(&logs, euid()).is_ok());
    }

    /// Security. Regression that fails it: the directory found at the path after the open
    /// is taken for the one held without comparing them, so a directory swapped in between
    /// has its parents judged in place of the real ones.
    #[test]
    fn a_directory_replaced_while_checked_is_refused() {
        let path = Path::new("/var/log/anvil");
        assert!(same_directory(path, (7, 42), (7, 42)).is_ok());
        for found in [(7, 43), (8, 42), (42, 7)] {
            let err = same_directory(path, (7, 42), found).unwrap_err();
            assert!(
                err.to_string()
                    .contains("was replaced while it was being checked"),
                "{err}"
            );
        }
    }

    /// A control character in the directory's path does not reach a message raw: a line
    /// break there would start a line of the operator's log that anvil did not write.
    #[test]
    fn control_characters_in_paths_are_escaped() {
        let (_tmp, base, _logs) = scratch();
        let clean = |text: String| {
            assert!(!text.chars().any(char::is_control), "{text:?}");
            assert!(text.contains("lo\\ngs\\u{1b}"), "{text:?}");
        };
        let odd = base.join("lo\ngs\u{1b}");
        clean(
            LogDir::open(&odd, euid())
                .map(drop)
                .unwrap_err()
                .to_string(),
        );
        std::fs::create_dir(&odd).unwrap();
        chmod(&odd, 0o770);
        clean(
            LogDir::open(&odd, euid())
                .map(drop)
                .unwrap_err()
                .to_string(),
        );
        chmod(&odd, 0o750);
        let dir = held(&odd);
        std::fs::create_dir(odd.join("a.log")).unwrap();
        clean(refused(&dir, "a.log"));
        // A directory above it, in a refusal and in a warning.
        let logs = odd.join("logs");
        std::fs::create_dir(&logs).unwrap();
        chmod(&logs, 0o750);
        chmod(&odd, 0o777);
        clean(
            LogDir::open(&logs, euid())
                .map(drop)
                .unwrap_err()
                .to_string(),
        );
        chmod(&odd, 0o775);
        let (below, warnings) = LogDir::open(&logs, euid()).unwrap();
        clean(ours(&warnings, &base)[0].clone());
        std::fs::rename(&logs, odd.join("moved")).unwrap();
        clean(below.still_in_place().unwrap_err().to_string());
    }

    /// Owner write and search are what Linux needs (the handle is `O_PATH`); elsewhere the
    /// directory is opened for reading, and the error says that owner read is missing.
    #[test]
    fn a_directory_without_owner_read() {
        let (_tmp, _base, logs) = scratch();
        chmod(&logs, 0o300);
        let opened = LogDir::open(&logs, euid());
        // Root reads any directory, so there is nothing to refuse.
        if cfg!(target_os = "linux") || euid() == 0 {
            let (dir, _) = opened.unwrap();
            dir.open_file(OsStr::new("a.log"), euid()).unwrap();
            assert!(logs.join("a.log").is_file());
        } else {
            let err = opened.map(drop).unwrap_err().to_string();
            assert!(err.contains("owner read"), "{err}");
        }
        chmod(&logs, 0o750);
    }

    #[test]
    fn directories_above_are_judged() {
        let (_tmp, base, _logs) = scratch();
        let under = |name: &str, mode: u32| {
            let above = base.join(name);
            let logs = above.join("logs");
            std::fs::create_dir_all(&logs).unwrap();
            chmod(&logs, 0o750);
            chmod(&above, mode);
            (above, logs)
        };
        // Writable by others, no sticky bit: anyone can move the log directory aside.
        let (above, logs) = under("open", 0o777);
        let err = LogDir::open(&logs, euid()).map(drop).unwrap_err();
        assert_eq!(err.kind(), io::ErrorKind::PermissionDenied);
        let err = err.to_string();
        assert!(err.contains("writable by others"), "{err}");
        assert!(err.contains(&above.display().to_string()), "{err}");
        // The same with the sticky bit is what /tmp is.
        let (_, logs) = under("sticky", 0o1777);
        let (_dir, warnings) = LogDir::open(&logs, euid()).unwrap();
        assert!(ours(&warnings, &base).is_empty(), "{warnings:?}");
        // Writable by its group: accepted, with a warning that names the directory.
        let (above, logs) = under("shared", 0o775);
        let (_dir, warnings) = LogDir::open(&logs, euid()).unwrap();
        let warnings = ours(&warnings, &base);
        assert_eq!(warnings.len(), 1, "{warnings:?}");
        assert!(
            warnings[0].starts_with(&format!("{} is writable by its group", above.display())),
            "{warnings:?}"
        );
        // Owned by neither root nor the user anvil runs as. The log directory itself is
        // judged first, so tell it the same user owns that.
        let (_dir, _) = LogDir::open(&logs, euid()).unwrap();
        if euid() != 0 {
            let err = LogDir::open(&logs, euid() + 1).map(drop).unwrap_err();
            assert!(err.to_string().contains("not owned by"), "{err}");
        }
    }

    #[test]
    fn still_in_place_fails_after_the_directory_is_replaced() {
        let (_tmp, base, logs) = scratch();
        let dir = held(&logs);
        dir.still_in_place().unwrap();
        // Moved aside, nothing at the path.
        let moved = base.join("moved");
        std::fs::rename(&logs, &moved).unwrap();
        let err = dir.still_in_place().unwrap_err().to_string();
        assert!(err.contains(&logs.display().to_string()), "{err}");
        // Another directory at the path.
        std::fs::create_dir(&logs).unwrap();
        chmod(&logs, 0o750);
        let err = dir.still_in_place().unwrap_err().to_string();
        assert!(err.contains("no longer the directory anvil holds"), "{err}");
        // A link at the path, even one that leads to the directory held.
        std::fs::remove_dir(&logs).unwrap();
        symlink(&moved, &logs).unwrap();
        assert!(dir.still_in_place().is_err());
        // Put back: in place again.
        std::fs::remove_file(&logs).unwrap();
        std::fs::rename(&moved, &logs).unwrap();
        dir.still_in_place().unwrap();
    }

    // The writers: `FileOut`, `Asks`, `Sink`, `OpenedLogs`, `SiteLogs`.

    use std::collections::VecDeque;
    use std::sync::mpsc::{Receiver, Sender, channel};

    /// How long a test waits for something that must happen.
    const SOON: Duration = Duration::from_secs(5);

    fn line_n(n: usize) -> Vec<u8> {
        format!("{{\"n\":{n}}}\n").into_bytes()
    }

    const ENOSPC: i32 = Errno::ENOSPC as i32;

    /// What a fake file does with its next write; with nothing scripted it takes it all.
    enum Step {
        Take(usize),
        Fail,
    }

    #[derive(Default)]
    struct Disk {
        data: Vec<u8>,
        script: VecDeque<Step>,
    }

    /// A file in memory whose writes can be cut short or failed.
    #[derive(Clone, Default)]
    struct Fake(Arc<Mutex<Disk>>);

    impl Fake {
        fn scripted(steps: impl IntoIterator<Item = Step>) -> Fake {
            let fake = Fake::default();
            fake.0.lock().unwrap().script.extend(steps);
            fake
        }

        fn data(&self) -> String {
            String::from_utf8(self.0.lock().unwrap().data.clone()).unwrap()
        }
    }

    impl Write for Fake {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let mut disk = self.0.lock().unwrap();
            let n = match disk.script.pop_front() {
                Some(Step::Fail) => return Err(io::Error::from_raw_os_error(ENOSPC)),
                Some(Step::Take(n)) => n.min(buf.len()),
                None => buf.len(),
            };
            disk.data.extend_from_slice(&buf[..n]);
            Ok(n)
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A `FileOut` over `disk`, which every reopen hands out again.
    fn fake_out(disk: &Fake) -> (FileOut<Fake>, Arc<Asks>) {
        let asks = Asks::new();
        let again = disk.clone();
        let out = FileOut::new(
            Some((disk.clone(), Held::new())),
            Box::new(move || Ok((again.clone(), Held::new()))),
            asks.clone(),
            Arc::new(AtomicUsize::new(0)),
        );
        (out, asks)
    }

    fn writers() -> Arc<AtomicUsize> {
        Arc::new(AtomicUsize::new(0))
    }

    /// A sink over the file `name` in `dir`, opened as the start does, reopening by `opener`.
    fn sink(
        dir: &Arc<LogDir>,
        name: &str,
        opener: Opener,
        writers: &Arc<AtomicUsize>,
    ) -> Arc<Sink> {
        let file = dir.open_file(OsStr::new(name), euid()).unwrap();
        Sink::start(
            OsString::from(name),
            dir.path.join(name),
            Some(file),
            opener,
            false,
            QUEUE_LINES,
            writers,
        )
        .unwrap()
    }

    /// An opener that says when it is entered and stays there until the test lets go (drops
    /// the sender); then, and in every later call, it does what `then` does.
    fn blocked(mut then: Opener) -> (Opener, Receiver<()>, Sender<()>) {
        let (entered_tx, entered) = channel();
        let (release, release_rx) = channel::<()>();
        let opener: Opener = Box::new(move || {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
            then()
        });
        (opener, entered, release)
    }

    /// Waits until every line queued so far was handed to the file.
    fn drained(sink: &Sink) -> bool {
        sink.log.flush_for_tests();
        sink.log.queued() == (0, 0)
    }

    /// The fastest of three waits for a generation just asked for, each with a 5 s
    /// deadline, and what they answered. Three, so that a busy machine cannot fail it.
    fn asked_now(asks: &Asks) -> (Asked, Duration) {
        let mut fastest = Duration::MAX;
        let mut answer = None;
        for _ in 0..3 {
            let generation = asks.ask();
            let t = Instant::now();
            let now = asks.wait(generation, t + SOON);
            fastest = fastest.min(t.elapsed());
            if let Some(before) = &answer {
                assert_eq!(before, &now);
            }
            answer = Some(now);
        }
        (answer.unwrap(), fastest)
    }

    fn stopped() -> Asked {
        Asked::Failed("the writer has stopped".to_string())
    }

    /// Regression (Review Focus 2): the disk fills in the middle of a line and the next
    /// line is glued to the fragment.
    #[test]
    fn torn_line_is_closed_before_the_next() {
        let disk = Fake::scripted([Step::Take(5), Step::Fail]);
        let asks = Asks::new();
        let again = disk.clone();
        let out: FileOut<Fake> = FileOut::new(
            Some((disk.clone(), Held::new())),
            Box::new(move || Ok((again.clone(), Held::new()))),
            asks,
            writers(),
        );
        let log = AccessLog::with_out(
            Box::new(out),
            QueueSpec {
                name: "anvil-site-log",
                lines: 8,
                bytes: QUEUE_BYTES,
                reporter: None,
                count_late: true,
            },
        );
        // Line 1 is cut after 5 bytes, line 2 fails with nothing written, 3 and 4 pass.
        for n in 1..=4 {
            log.push_line(line_n(n));
        }
        log.flush_for_tests();
        assert_eq!(log.queued(), (0, 0));
        let data = disk.data();
        let rest = data
            .strip_prefix("{\"n\":")
            .expect("the fragment of line 1");
        assert_eq!(rest, "\n{\"n\":3}\n{\"n\":4}\n");
        let parsed: Vec<serde_json::Value> = rest
            .lines()
            .filter(|l| !l.is_empty())
            .map(|l| serde_json::from_str(l).expect("a whole line"))
            .collect();
        assert_eq!(
            parsed,
            [serde_json::json!({"n": 3}), serde_json::json!({"n": 4})]
        );
        // Both lost lines are counted, and neither as a drop.
        assert_eq!(log.counters(), (0, 2));
    }

    /// Whether the file ends inside a line follows the last byte that went out, and one
    /// `write` call carries the whole line, the closing newline included.
    #[test]
    fn torn_state_follows_the_last_byte_written() {
        // Only the closing newline of the second write goes out: the fragment is closed.
        let disk = Fake::scripted([Step::Take(5), Step::Take(1)]);
        let (mut out, _asks) = fake_out(&disk);
        assert!(!out.line(&line_n(1)));
        assert!(out.torn);
        assert!(!out.line(&line_n(2)));
        assert!(!out.torn);
        assert!(out.line(&line_n(3)));
        assert_eq!(disk.data(), "{\"n\":\n{\"n\":3}\n");
        // The closing newline and two more bytes go out: torn again, closed again.
        let disk = Fake::scripted([Step::Take(5), Step::Take(3)]);
        let (mut out, _asks) = fake_out(&disk);
        assert!(!out.line(&line_n(1)));
        assert!(!out.line(&line_n(2)));
        assert!(out.torn);
        assert!(out.line(&line_n(3)));
        assert!(!out.torn);
        assert_eq!(disk.data(), "{\"n\":\n{\"\n{\"n\":3}\n");
        // A write that takes nothing changes nothing.
        let disk = Fake::scripted([Step::Take(0), Step::Fail]);
        let (mut out, _asks) = fake_out(&disk);
        assert!(!out.line(&line_n(1)));
        assert!(!out.line(&line_n(2)));
        assert!(!out.torn);
        assert!(out.line(&line_n(3)));
        assert_eq!(disk.data(), "{\"n\":3}\n");
        // A reopen keeps the state: the file opened may be the one that was torn.
        let disk = Fake::scripted([Step::Take(5)]);
        let (mut out, asks) = fake_out(&disk);
        assert!(!out.line(&line_n(1)));
        let generation = asks.ask();
        out.idle();
        assert_eq!(asks.wait(generation, Instant::now()), Asked::Done);
        assert!(out.torn);
        assert!(out.line(&line_n(2)));
        assert_eq!(disk.data(), "{\"n\":\n{\"n\":2}\n");
        // A line handed over without its newline does not swallow the next one either.
        let disk = Fake::default();
        let (mut out, _asks) = fake_out(&disk);
        assert!(out.line(b"{\"n\":1}"));
        assert!(out.line(&line_n(2)));
        assert_eq!(disk.data(), "{\"n\":1}\n{\"n\":2}\n");
    }

    /// A real full device (M2): the write fails with nothing written, so nothing is torn.
    #[cfg(target_os = "linux")]
    #[test]
    fn dev_full_counts_a_write_error() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let full = std::fs::OpenOptions::new()
            .write(true)
            .open("/dev/full")
            .unwrap();
        let asks = Asks::new();
        let mut out: FileOut = FileOut::new(
            Some((full, Held::new())),
            file_opener(&dir, OsStr::new("a.log"), euid()),
            asks.clone(),
            writers(),
        );
        assert!(!out.line(&line_n(1)));
        assert!(!out.torn);
        assert_eq!(asks.last_fault(), Some(WriteFault::Os(ENOSPC)));
        let generation = asks.ask();
        out.idle();
        assert_eq!(asks.wait(generation, Instant::now()), Asked::Done);
        assert!(out.line(&line_n(2)));
        assert_eq!(std::fs::read(logs.join("a.log")).unwrap(), line_n(2));
    }

    /// A sink that starts without a file (a reload's new one) fails every line until its
    /// first open succeeds.
    #[test]
    fn no_file_fails_every_line_until_the_first_open() {
        let disk = Fake::default();
        let asks = Asks::new();
        let again = disk.clone();
        let mut fail_once = true;
        let mut out: FileOut<Fake> = FileOut::new(
            None,
            Box::new(move || {
                if std::mem::take(&mut fail_once) {
                    Err(io::Error::other("not yet"))
                } else {
                    Ok((again.clone(), Held::new()))
                }
            }),
            asks.clone(),
            writers(),
        );
        // Nothing asked for: no open, no file.
        out.idle();
        assert!(!out.line(&line_n(1)));
        // An open that fails leaves it without one.
        let generation = asks.ask();
        out.idle();
        assert_eq!(
            asks.wait(generation, Instant::now()),
            Asked::Failed("not yet".to_string())
        );
        assert!(!out.line(&line_n(2)));
        assert!(!out.torn);
        let generation = asks.ask();
        out.idle();
        assert_eq!(asks.wait(generation, Instant::now()), Asked::Done);
        assert!(out.line(&line_n(3)));
        assert_eq!(disk.data(), "{\"n\":3}\n");
    }

    /// Why the last failed line failed is kept: the error, never a byte of a line.
    #[test]
    fn the_last_write_error_is_kept() {
        let disk = Fake::scripted([Step::Fail, Step::Take(3)]);
        let (mut out, asks) = fake_out(&disk);
        assert_eq!(asks.last_fault(), None);
        assert!(!out.line(&line_n(1)));
        assert_eq!(asks.last_fault(), Some(WriteFault::Os(ENOSPC)));
        let text = asks.last_fault().unwrap().text();
        assert_eq!(text, io::Error::from_raw_os_error(ENOSPC).to_string());
        assert!(text.contains("os error"), "{text}");
        // A write cut short reports no error of its own.
        assert!(!out.line(&line_n(2)));
        assert_eq!(asks.last_fault(), Some(WriteFault::Short));
        // A line that is written leaves the last error as it was.
        assert!(out.line(&line_n(3)));
        assert_eq!(asks.last_fault(), Some(WriteFault::Short));
        // An error without a number keeps its kind; no file is its own case.
        struct Broken;
        impl Write for Broken {
            fn write(&mut self, _: &[u8]) -> io::Result<usize> {
                Err(io::Error::new(io::ErrorKind::BrokenPipe, "{\"n\":9}"))
            }
            fn flush(&mut self) -> io::Result<()> {
                Ok(())
            }
        }
        let asks = Asks::new();
        let mut out: FileOut<Broken> = FileOut::new(
            Some((Broken, Held::new())),
            Box::new(|| Ok((Broken, Held::new()))),
            asks.clone(),
            writers(),
        );
        assert!(!out.line(&line_n(1)));
        assert_eq!(
            asks.last_fault(),
            Some(WriteFault::Kind(io::ErrorKind::BrokenPipe))
        );
        // Only the kind is kept: what else the error carried is not repeated.
        let text = asks.last_fault().unwrap().text();
        assert_eq!(text, io::ErrorKind::BrokenPipe.to_string());
        let asks = Asks::new();
        let mut out: FileOut<Broken> = FileOut::new(
            None,
            Box::new(|| Ok((Broken, Held::new()))),
            asks.clone(),
            writers(),
        );
        assert!(!out.line(&line_n(1)));
        assert_eq!(asks.last_fault(), Some(WriteFault::NoFile));
        assert_eq!(WriteFault::NoFile.text(), "the file is not open");
        assert_eq!(WriteFault::Short.text(), "the write was cut short");
    }

    /// The reporter's warning names the last write error when a write failed in that
    /// pass, and only then.
    #[test]
    fn the_reporter_names_the_last_write_error() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        // The reopen hands over a descriptor that cannot be written to.
        let unwritable = logs.join("a.log");
        let opener: Opener = Box::new(move || Ok((File::open(&unwritable)?, Held::new())));
        let sink = sink(&dir, "a.log", opener, &writers());
        let generation = sink.asks.ask();
        assert_eq!(
            sink.asks.wait(generation, Instant::now() + SOON),
            Asked::Done
        );
        for n in 0..2 {
            sink.log.push_line(line_n(n));
        }
        assert!(drained(&sink));
        let (lost, warned) = losses();
        let sinks = files_of(&[&sink]);
        report_pass(&sinks, &lost);
        let (file, dropped, write_failed, error) = warned.try_recv().unwrap();
        assert_eq!((file, dropped, write_failed), (logs.join("a.log"), 0, 2));
        let error = error.expect("the last write error");
        assert_eq!(
            error,
            io::Error::from_raw_os_error(Errno::EBADF as i32).to_string()
        );
        assert!(!error.contains("\"n\""), "{error}");
        // A pass in which lines were only dropped names no write error.
        sink.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        report_pass(&sinks, &lost);
        assert_eq!(warned.try_recv().unwrap(), (logs.join("a.log"), 1, 0, None));
    }

    /// A line pushed to a file whose writer has ended is lost: it is counted as dropped
    /// and the reporter names the file.
    #[test]
    fn lines_pushed_after_a_writer_ended_are_reported() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let opener = file_opener(&dir, OsStr::new("a.log"), euid());
        let sink = sink(&dir, "a.log", opener, &writers());
        sink.log.stop();
        assert!(sink.log.written_by(Instant::now() + SOON));
        // Until the writer's end of the queue closes, a line still goes into the queue
        // (at most 5000 of them in the 5 s: neither limit of the queue is reached).
        let until = Instant::now() + SOON;
        while sink.log.counters() == (0, 0) {
            sink.log.push_line(line_n(0));
            assert!(Instant::now() < until, "a late line is never counted");
            std::thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(sink.log.counters(), (1, 0));
        for _ in 0..4 {
            sink.log.push_line(line_n(0));
        }
        assert_eq!(sink.log.counters(), (5, 0));
        let (lost, warned) = losses();
        report_pass(&files_of(&[&sink]), &lost);
        assert_eq!(warned.try_recv().unwrap(), (logs.join("a.log"), 5, 0, None));
        assert!(lines_of(&logs.join("a.log")).is_empty());
    }

    #[test]
    fn reopen_happens_on_the_writer_thread() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let (tx, names) = channel();
        let mut real = file_opener(&dir, OsStr::new("a.log"), euid());
        let opener: Opener = Box::new(move || {
            let _ = tx.send(std::thread::current().name().map(str::to_string));
            real()
        });
        let sink = sink(&dir, "a.log", opener, &writers());
        // Nothing asked for, nothing opened.
        sink.log.push_line(line_n(1));
        assert!(drained(&sink));
        assert!(names.try_recv().is_err());
        let generation = sink.asks.ask();
        assert_eq!(
            sink.asks.wait(generation, Instant::now() + SOON),
            Asked::Done
        );
        assert_eq!(
            names.recv_timeout(SOON).unwrap().as_deref(),
            Some("anvil-site-log")
        );
        assert_ne!(std::thread::current().name(), Some("anvil-site-log"));
        // One ask, one open.
        sink.log.push_line(line_n(2));
        assert!(drained(&sink));
        assert!(names.try_recv().is_err());
    }

    /// N2: a reopen asked for while an open runs is not answered by that open.
    #[test]
    fn ask_during_an_open_gets_a_second_open() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let calls = Arc::new(AtomicUsize::new(0));
        let counted = calls.clone();
        let mut real = file_opener(&dir, OsStr::new("a.log"), euid());
        let (opener, entered, release) = blocked(Box::new(move || {
            counted.fetch_add(1, Ordering::Relaxed);
            real()
        }));
        let sink = sink(&dir, "a.log", opener, &writers());
        let first = sink.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        // The open is running. A second request arrives, and is taken without waiting
        // for that open (asked from a thread of its own, so that a lock held across the
        // open fails this test instead of hanging it).
        let (tx, asked) = channel();
        let asks = sink.asks.clone();
        std::thread::spawn(move || {
            let _ = tx.send(asks.ask());
        });
        let second = asked
            .recv_timeout(SOON)
            .expect("ask never waits for an open");
        assert_eq!(second, first + 1);
        assert_eq!(sink.asks.wait(first, Instant::now()), Asked::Pending);
        drop(release);
        assert_eq!(sink.asks.wait(first, Instant::now() + SOON), Asked::Done);
        assert_eq!(sink.asks.wait(second, Instant::now() + SOON), Asked::Done);
        assert_eq!(calls.load(Ordering::Relaxed), 2);
        // And no third one.
        sink.log.push_line(line_n(1));
        assert!(drained(&sink));
        assert_eq!(calls.load(Ordering::Relaxed), 2);
    }

    /// N2: nobody waits out a deadline for a writer that is no longer there.
    #[test]
    fn wait_fails_at_once_when_the_writer_is_gone() {
        const AT_ONCE: Duration = Duration::from_millis(100);
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let real = |name: &str| file_opener(&dir, OsStr::new(name), euid());

        // The sink was stopped.
        let count = writers();
        let stopped_sink = sink(&dir, "stopped.log", real("stopped.log"), &count);
        assert_eq!(count.load(Ordering::Relaxed), 1);
        stopped_sink.log.stop();
        assert!(stopped_sink.log.written_by(Instant::now() + SOON));
        let (answer, took) = asked_now(&stopped_sink.asks);
        assert_eq!(answer, stopped());
        assert!(took < AT_ONCE, "{took:?}");
        assert_eq!(count.load(Ordering::Relaxed), 0);

        // The sink was retired: nothing holds it any more.
        let count = writers();
        let retired = sink(&dir, "retired.log", real("retired.log"), &count);
        let asks = retired.asks.clone();
        drop(retired);
        // The writer may still be on its way out: this wait ends when it is gone.
        let generation = asks.ask();
        let t = Instant::now();
        assert_eq!(asks.wait(generation, t + SOON), stopped());
        assert!(t.elapsed() < SOON / 2, "{:?}", t.elapsed());
        let (answer, took) = asked_now(&asks);
        assert_eq!(answer, stopped());
        assert!(took < AT_ONCE, "{took:?}");
        assert_eq!(count.load(Ordering::Relaxed), 0);

        // The writer panicked, in its opener, with a wait already under way.
        let count = writers();
        let (opener, entered, release) = blocked(Box::new(|| {
            panic!("the opener panics (this test asks for it)")
        }));
        let panicked = sink(&dir, "panicked.log", opener, &count);
        let generation = panicked.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        let asks = panicked.asks.clone();
        let waiter = std::thread::spawn(move || {
            let t = Instant::now();
            (asks.wait(generation, t + SOON), t.elapsed())
        });
        drop(release);
        let (answer, took) = waiter.join().unwrap();
        assert_eq!(answer, stopped());
        assert!(took < SOON / 2, "{took:?}");
        let (answer, took) = asked_now(&panicked.asks);
        assert_eq!(answer, stopped());
        assert!(took < AT_ONCE, "{took:?}");
        assert_eq!(count.load(Ordering::Relaxed), 0);
        // And the log does not claim that it wrote everything.
        assert!(!panicked.log.written_by(Instant::now() + SOON));
    }

    /// A reopen that was carried out before the writer left is still answered as done.
    #[test]
    fn a_reopen_done_before_the_writer_left_stays_done() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let opener = file_opener(&dir, OsStr::new("a.log"), euid());
        let sink = sink(&dir, "a.log", opener, &writers());
        let generation = sink.asks.ask();
        assert_eq!(
            sink.asks.wait(generation, Instant::now() + SOON),
            Asked::Done
        );
        sink.log.stop();
        assert!(sink.log.written_by(Instant::now() + SOON));
        assert_eq!(sink.asks.wait(generation, Instant::now()), Asked::Done);
    }

    #[test]
    fn failed_reopen_keeps_the_old_file() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let opener: Opener = Box::new(|| Err(io::Error::other("the new file is refused")));
        let sink = sink(&dir, "a.log", opener, &writers());
        sink.log.push_line(line_n(1));
        let generation = sink.asks.ask();
        assert_eq!(
            sink.asks.wait(generation, Instant::now() + SOON),
            Asked::Failed("the new file is refused".to_string())
        );
        sink.log.push_line(line_n(2));
        assert!(drained(&sink));
        assert_eq!(
            std::fs::read_to_string(logs.join("a.log")).unwrap(),
            "{\"n\":1}\n{\"n\":2}\n"
        );
        assert_eq!(sink.log.counters(), (0, 0));
    }

    #[test]
    fn wait_returns_pending_at_the_deadline() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let (opener, entered, release) = blocked(file_opener(&dir, OsStr::new("a.log"), euid()));
        let sink = sink(&dir, "a.log", opener, &writers());
        let generation = sink.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        let t = Instant::now();
        let wait = Duration::from_millis(100);
        assert_eq!(sink.asks.wait(generation, t + wait), Asked::Pending);
        assert!(t.elapsed() >= wait, "{:?}", t.elapsed());
        assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
        // A deadline already past answers without waiting.
        assert_eq!(sink.asks.wait(generation, t), Asked::Pending);
        drop(release);
        assert_eq!(
            sink.asks.wait(generation, Instant::now() + SOON),
            Asked::Done
        );
    }

    /// The byte limit, with the real constant: 64 lines of 64 KiB are 4 MiB.
    #[test]
    fn queue_bytes_bound_holds_for_a_file() {
        assert_eq!(QUEUE_BYTES, 4 * 1024 * 1024);
        const LINE: usize = 64 * 1024;
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let (opener, entered, release) = blocked(file_opener(&dir, OsStr::new("a.log"), euid()));
        let sink = sink(&dir, "a.log", opener, &writers());
        sink.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        let mut line = vec![b'x'; LINE - 1];
        line.push(b'\n');
        for n in 1..=64 {
            sink.log.push_line(line.clone());
            assert_eq!(sink.log.counters(), (0, 0), "line {n}");
        }
        assert_eq!(sink.log.queued(), (64, QUEUE_BYTES));
        // The 65th is dropped, and so is a line of one byte.
        sink.log.push_line(line.clone());
        assert_eq!(sink.log.counters(), (1, 0));
        sink.log.push_line(b"\n".to_vec());
        assert_eq!(sink.log.counters(), (2, 0));
        assert_eq!(sink.log.queued(), (64, QUEUE_BYTES));
        drop(release);
        assert!(drained(&sink));
        assert_eq!(
            std::fs::metadata(logs.join("a.log")).unwrap().len(),
            QUEUE_BYTES as u64
        );
        assert_eq!(sink.log.counters(), (2, 0));
    }

    /// The count of writers goes down when the thread ends, not when its sink is let go.
    #[test]
    fn a_retired_writer_counts_until_its_thread_ends() {
        let (_tmp, _base, logs) = scratch();
        let dir = Arc::new(held(&logs));
        let count = writers();
        let (opener, entered, release) = blocked(file_opener(&dir, OsStr::new("a.log"), euid()));
        let stuck = sink(&dir, "a.log", opener, &count);
        let other = sink(
            &dir,
            "b.log",
            file_opener(&dir, OsStr::new("b.log"), euid()),
            &count,
        );
        assert_eq!(count.load(Ordering::Relaxed), 2);
        let asks = stuck.asks.clone();
        asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        drop(stuck);
        assert_eq!(count.load(Ordering::Relaxed), 2);
        drop(release);
        let generation = asks.ask();
        assert_eq!(asks.wait(generation, Instant::now() + SOON), stopped());
        assert_eq!(count.load(Ordering::Relaxed), 1);
        drop(other);
    }

    /// A config whose sites `files` (site, file name) log into `logs`.
    fn config(logs: &Path, files: &[(String, String)]) -> anvil_config::schema::Config {
        let mut src = String::new();
        for (site, file) in files {
            let path = logs.join(file).display().to_string();
            src.push_str(&format!(
                "[sites.{site}]\naccess_log = {{ file = {path:?} }}\n"
            ));
        }
        src.push_str("[sites.plain]\n[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n");
        match anvil_config::parse_str(&src, Path::new("anvil.toml")) {
            Ok(config) => config,
            Err(e) => panic!("{}", e.message),
        }
    }

    fn pairs(files: &[(&str, &str)]) -> Vec<(String, String)> {
        files
            .iter()
            .map(|(site, file)| (site.to_string(), file.to_string()))
            .collect()
    }

    /// Where a test reads the reporter's warnings: (file, dropped, write_failed, the
    /// last write error).
    type Losses = Receiver<(PathBuf, u64, u64, Option<String>)>;

    fn losses() -> (LossSink, Losses) {
        let (tx, rx) = channel();
        let sink: LossSink = Box::new(move |file, dropped, write_failed, error| {
            let error = error.map(str::to_string);
            let _ = tx.send((file.to_path_buf(), dropped, write_failed, error));
        });
        (sink, rx)
    }

    /// A list of files in use, for a pass made by hand.
    fn files_of(sinks: &[&Arc<Sink>]) -> Mutex<Files> {
        Mutex::new(Files {
            active: sinks.iter().map(|sink| (*sink).clone()).collect(),
            retired: Vec::new(),
            starting: Vec::new(),
        })
    }

    /// Every file reopens as in production.
    fn real_openers(dir: &Arc<LogDir>, name: &OsStr) -> Opener {
        file_opener(dir, name, euid())
    }

    /// As [`real_openers`], but the file `name` gets `special`.
    fn openers_with(
        name: &'static str,
        special: Opener,
    ) -> impl Fn(&Arc<LogDir>, &OsStr) -> Opener {
        let special = Mutex::new(Some(special));
        move |dir, file| {
            if file == OsStr::new(name) {
                special.lock().unwrap().take().expect("asked for once")
            } else {
                real_openers(dir, file)
            }
        }
    }

    /// Runs `shutdown` on a thread of its own and gives its answer, or `None` when it has
    /// not answered within `within`.
    fn shutdown_within(
        logs: &Arc<SiteLogs>,
        deadline: Duration,
        within: Duration,
    ) -> Option<Vec<PathBuf>> {
        let (tx, rx) = channel();
        let logs = logs.clone();
        std::thread::spawn(move || {
            let _ = tx.send(logs.shutdown(Instant::now() + deadline));
        });
        rx.recv_timeout(within).ok()
    }

    fn lines_of(path: &Path) -> Vec<String> {
        std::fs::read_to_string(path)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect()
    }

    /// Waits until the reporter thread has ended.
    fn reporter_ended(reporter: &Arc<Reporter>) {
        let until = Instant::now() + SOON;
        while reporter.running.load(Ordering::Relaxed) != 0 {
            assert!(Instant::now() < until, "the reporter is still running");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// The preflight and the open answer alike, tree by tree: what the open refuses the
    /// preflight reports, and what it opens without a word the preflight says nothing of.
    /// The preflight goes first, and leaves a missing file missing.
    ///
    /// Regression that fails it: a preflight that judges less than the open (the file
    /// without owner write, which `judge_file` passes and `openat` refuses), that judges
    /// more, or that creates or opens what it looks at.
    #[test]
    fn preflight_refuses_what_the_open_refuses() {
        type Stage = fn(&Path, &Path);
        let none: Stage = |_, _| {};
        // (name, what is wrong, the stage, needs a user that is not root)
        let cases: &[(&str, bool, Stage, bool)] = &[
            ("no file yet", false, none, false),
            (
                "a good file",
                false,
                |_, l| drop(existing(l, "a.log", "", 0o640)),
                false,
            ),
            (
                "mode 0644",
                true,
                |_, l| drop(existing(l, "a.log", "", 0o644)),
                false,
            ),
            (
                "mode 0400",
                true,
                |_, l| drop(existing(l, "a.log", "", 0o400)),
                true,
            ),
            (
                "mode 0000",
                true,
                |_, l| drop(existing(l, "a.log", "", 0o000)),
                true,
            ),
            (
                "a hard link",
                true,
                |b, l| {
                    let file = existing(l, "a.log", "", 0o640);
                    std::fs::hard_link(file, b.join("other")).unwrap();
                },
                false,
            ),
            (
                "a symlink",
                true,
                |b, l| symlink(b.join("x"), l.join("a.log")).unwrap(),
                false,
            ),
            (
                "a FIFO",
                true,
                |_, l| {
                    let mode = nix::sys::stat::Mode::from_bits_truncate(0o640);
                    nix::unistd::mkfifo(&l.join("a.log"), mode).unwrap();
                },
                false,
            ),
            (
                "a directory",
                true,
                |_, l| std::fs::create_dir(l.join("a.log")).unwrap(),
                false,
            ),
            ("directory 0770", true, |_, l| chmod(l, 0o770), false),
            ("directory 0500", true, |_, l| chmod(l, 0o500), false),
            (
                "directory without owner read",
                cfg!(not(target_os = "linux")),
                |_, l| chmod(l, 0o300),
                true,
            ),
            ("world-writable above", true, |b, _| chmod(b, 0o757), false),
        ];
        for &(name, wrong, stage, unprivileged) in cases {
            if unprivileged && euid() == 0 {
                continue;
            }
            let (_tmp, base, logs) = scratch();
            stage(&base, &logs);
            let config = config(&logs, &pairs(&[("a", "a.log")]));
            let there = std::fs::symlink_metadata(logs.join("a.log")).is_ok();
            let found = site_log_preflight(&config);
            assert_eq!(
                std::fs::symlink_metadata(logs.join("a.log")).is_ok(),
                there,
                "{name}: the preflight made or removed the file"
            );
            let found = ours(&found, &base);
            assert_eq!(!found.is_empty(), wrong, "{name}: {found:?}");
            let opened = OpenedLogs::open(&config);
            assert_eq!(opened.is_err(), wrong, "{name}: {:?}", opened.err());
            // For the scratch directory to be removed.
            chmod(&base, 0o700);
            chmod(&logs, 0o700);
        }
    }

    /// A group-writable directory above is a warning to both, in the same words.
    #[test]
    fn preflight_warns_as_the_open_does() {
        let (_tmp, base, logs) = scratch();
        chmod(&base, 0o775);
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let found = site_log_preflight(&config);
        assert!(!logs.join("a.log").exists());
        let opened = OpenedLogs::open(&config).unwrap();
        let want: Vec<String> = ours(opened.warnings(), &base)
            .into_iter()
            .map(|w| format!("access log directory: {w}"))
            .collect();
        assert_eq!(want.len(), 1, "{want:?}");
        assert_eq!(ours(&found, &base), want.iter().collect::<Vec<_>>());
    }

    /// A directory that belongs to another user is one line: the files in it are not then
    /// judged against the wrong user, which would advise handing them to that user.
    #[test]
    fn preflight_does_not_judge_files_against_another_owner() {
        let (_tmp, _base, logs) = scratch();
        existing(&logs, "a.log", "", 0o644);
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let found = preflight_as(&config, euid() + 1);
        assert_eq!(found.len(), 1, "{found:?}");
        assert!(
            found[0].contains("is not owned by the user anvil runs as"),
            "{found:?}"
        );
        assert!(
            found[0].contains(&format!("checked as uid {}", euid() + 1)),
            "{found:?}"
        );
    }

    /// The file lines of `validate -v`: one per distinct file, with its sites and the
    /// prefixes they skip between them.
    #[test]
    fn summary_names_each_file_once() {
        let (_tmp, _base, logs) = scratch();
        let mut config = config(
            &logs,
            &pairs(&[("a", "one.log"), ("b", "two.log"), ("c", "one.log")]),
        );
        for site in ["a", "c"] {
            let log = config
                .sites
                .get_mut(site)
                .unwrap()
                .access_log
                .as_mut()
                .unwrap();
            log.skip.push(anvil_config::schema::LogSkip {
                path_prefix: "/healthz".to_string(),
            });
        }
        let logs = logs.display();
        assert_eq!(
            site_log_summary(&config),
            [
                format!("log {logs}/one.log: sites a, c; skip 2 prefixes"),
                format!("log {logs}/two.log: sites b; skip 0 prefixes"),
            ]
        );
    }

    #[test]
    fn log_dir_and_files_each_hold_a_capacity_slot() {
        let (_tmp, _base, logs) = scratch();
        // Three sites, two files: two of the sites share one.
        let config = config(
            &logs,
            &pairs(&[("a", "one.log"), ("b", "two.log"), ("c", "one.log")]),
        );
        let opened = OpenedLogs::open(&config).unwrap();
        let mut held: Vec<&Held> = Vec::new();
        held.extend(opened.dir.as_ref().map(|dir| &dir._held));
        held.extend(opened.files.iter().map(|file| &file.held));
        assert_eq!(held.len(), 3);
        let names: Vec<(&OsStr, &[String])> = opened
            .files
            .iter()
            .map(|f| (f.name.as_os_str(), f.sites.as_slice()))
            .collect();
        assert_eq!(
            names,
            [
                (
                    OsStr::new("one.log"),
                    &["a".to_string(), "c".to_string()][..]
                ),
                (OsStr::new("two.log"), &["b".to_string()][..]),
            ]
        );
        assert_eq!(mode_of(&logs.join("one.log")), 0o640 & !umask_now(&_base));
        // No site with a file: nothing is opened and nothing is held.
        let none = OpenedLogs::open(&super::tests::config(&logs, &[])).unwrap();
        assert!(none.dir.is_none());
        assert!(none.files.is_empty());
        assert!(none.warnings().is_empty());
        // A file that is refused refuses the start, by name.
        symlink(logs.join("one.log"), logs.join("link.log")).unwrap();
        let config = super::tests::config(&logs, &pairs(&[("a", "link.log")]));
        let err = OpenedLogs::open(&config).map(drop).unwrap_err().to_string();
        assert!(
            err.contains("link.log") && err.contains("symbolic link"),
            "{err}"
        );
    }

    /// The limit on files, at the limit: 64 open, 65 are refused before anything is opened.
    #[test]
    fn opened_logs_hold_at_most_the_limit() {
        assert_eq!(MAX_LOG_FILES, 64);
        let (_tmp, _base, logs) = scratch();
        let files = |n: usize| -> Vec<(String, String)> {
            (0..n)
                .map(|i| (format!("s{i:02}"), format!("f{i:02}.log")))
                .collect()
        };
        let opened = OpenedLogs::open(&config(&logs, &files(64))).unwrap();
        assert_eq!(opened.files.len(), 64);
        let started = SiteLogs::start(opened).unwrap();
        assert_eq!(started.writers_for_tests(), 64);
        assert_eq!(started.reporters_for_tests(), 1);
        assert!(started.shutdown(Instant::now() + SOON).is_empty());
        let err = OpenedLogs::open(&config(&logs, &files(65)))
            .map(drop)
            .unwrap_err()
            .to_string();
        assert!(err.contains("65") && err.contains("at most 64"), "{err}");
        assert!(!logs.join("f64.log").exists());
    }

    #[test]
    fn one_reporter_thread_for_many_files() {
        let (_tmp, _base, logs) = scratch();
        let config = config(
            &logs,
            &pairs(&[
                ("a", "a.log"),
                ("b", "b.log"),
                ("c", "c.log"),
                ("d", "a.log"),
            ]),
        );
        let (lost, warned) = losses();
        let started = SiteLogs::start_with(
            OpenedLogs::open(&config).unwrap(),
            &real_openers,
            Duration::from_millis(10),
            lost,
        )
        .unwrap();
        assert_eq!(started.writers_for_tests(), 3);
        assert_eq!(started.reporters_for_tests(), 1);
        // Sites reach their file, two of them the same one; a site without a file none.
        let a = started.sink_for("a").expect("a has a file");
        assert_eq!(a.name, OsStr::new("a.log"));
        assert_eq!(a.path, logs.join("a.log"));
        assert!(Arc::ptr_eq(&a, &started.sink_for("d").unwrap()));
        let b = started.sink_for("b").expect("b has a file");
        assert!(!Arc::ptr_eq(&a, &b));
        assert!(started.sink_for("plain").is_none());
        assert!(started.sink_for("nobody").is_none());
        // A line over the byte limit is lost: the reporter says so, for that file.
        b.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        assert_eq!(
            warned.recv_timeout(SOON).unwrap(),
            (logs.join("b.log"), 1, 0, None)
        );
        assert!(started.shutdown(Instant::now() + SOON).is_empty());
        // The reporter's last pass must not run between the passes made by hand below.
        reporter_ended(started.reporter.as_ref().unwrap());

        // One pass at a time, by hand: a file is named once for what it lost since the
        // pass before, and a file that lost nothing is not named.
        let (lost, warned) = losses();
        let sinks = files_of(&[&a, &b]);
        report_pass(&sinks, &lost);
        assert!(warned.try_recv().is_err());
        a.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        report_pass(&sinks, &lost);
        assert_eq!(warned.try_recv().unwrap(), (logs.join("a.log"), 1, 0, None));
        assert!(warned.try_recv().is_err());
        report_pass(&sinks, &lost);
        assert!(warned.try_recv().is_err());
        for _ in 0..2 {
            a.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        }
        b.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        report_pass(&sinks, &lost);
        assert_eq!(warned.try_recv().unwrap(), (logs.join("a.log"), 2, 0, None));
        assert_eq!(warned.try_recv().unwrap(), (logs.join("b.log"), 1, 0, None));
        assert!(warned.try_recv().is_err());
    }

    /// P2: a config without log files starts no thread at all.
    #[test]
    fn no_log_file_starts_no_thread() {
        let (_tmp, _base, logs) = scratch();
        let opened = OpenedLogs::open(&config(&logs, &[])).unwrap();
        let started = SiteLogs::start(opened).unwrap();
        assert_eq!(started.reporters_for_tests(), 0);
        assert_eq!(started.writers_for_tests(), 0);
        assert!(started.sink_for("plain").is_none());
        assert!(started.shutdown(Instant::now() + SOON).is_empty());
    }

    /// The reporter stops when the logs are shut down, and when they are let go.
    #[test]
    fn the_reporter_stops_with_the_logs() {
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let started = SiteLogs::start(OpenedLogs::open(&config).unwrap()).unwrap();
        let reporter = started.reporter.clone().unwrap();
        assert_eq!(started.reporters_for_tests(), 1);
        assert!(started.shutdown(Instant::now() + SOON).is_empty());
        reporter_ended(&reporter);
        let started = SiteLogs::start(OpenedLogs::open(&config).unwrap()).unwrap();
        let reporter = started.reporter.clone().unwrap();
        drop(started);
        reporter_ended(&reporter);
    }

    #[test]
    fn shutdown_drains_queued_lines_within_the_limit() {
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let started = SiteLogs::start(OpenedLogs::open(&config).unwrap()).unwrap();
        let a = started.sink_for("a").unwrap();
        for n in 0..1000 {
            a.log.push_line(line_n(n));
        }
        assert!(started.shutdown(Instant::now() + SOON).is_empty());
        let want: Vec<String> = (0..1000).map(|n| format!("{{\"n\":{n}}}")).collect();
        assert_eq!(lines_of(&logs.join("a.log")), want);
        assert_eq!(a.log.counters(), (0, 0));
        assert_eq!(started.writers_for_tests(), 0);
    }

    /// I5, Review Focus 3: a mount that hangs holds neither the exit nor the other files.
    #[test]
    fn shutdown_is_not_held_by_a_blocked_open() {
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "stuck.log"), ("b", "fine.log")]));
        // Never let go while the test runs: this open does not return.
        let (opener, entered, release) = blocked(Box::new(|| Err(io::Error::other("let go"))));
        let (lost, _warned) = losses();
        let started = SiteLogs::start_with(
            OpenedLogs::open(&config).unwrap(),
            &openers_with("stuck.log", opener),
            DROP_REPORT_EVERY,
            lost,
        )
        .unwrap();
        let stuck = started.sink_for("a").unwrap();
        let fine = started.sink_for("b").unwrap();
        stuck.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        for n in 0..100 {
            stuck.log.push_line(line_n(n));
            fine.log.push_line(line_n(n));
        }
        let t = Instant::now();
        let unwritten = shutdown_within(&started, Duration::from_secs(1), SOON)
            .expect("shutdown answers soon after its deadline of one second");
        assert_eq!(unwritten, [logs.join("stuck.log")]);
        assert!(t.elapsed() >= Duration::from_secs(1), "{:?}", t.elapsed());
        let want: Vec<String> = (0..100).map(|n| format!("{{\"n\":{n}}}")).collect();
        assert_eq!(lines_of(&logs.join("fine.log")), want);
        assert!(lines_of(&logs.join("stuck.log")).is_empty());
        // The stuck writer is still counted, the other is gone.
        assert_eq!(started.writers_for_tests(), 1);
        drop(release);
    }

    /// N7: a reporter stuck in its warning (stderr that nobody reads) does not hold exit.
    #[test]
    fn shutdown_does_not_wait_for_the_reporter() {
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let (entered_tx, entered) = channel();
        let (release, release_rx) = channel::<()>();
        let lost: LossSink = Box::new(move |_, _, _, _| {
            let _ = entered_tx.send(());
            let _ = release_rx.recv();
        });
        let started = SiteLogs::start_with(
            OpenedLogs::open(&config).unwrap(),
            &real_openers,
            Duration::from_millis(10),
            lost,
        )
        .unwrap();
        let a = started.sink_for("a").unwrap();
        a.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        entered.recv_timeout(SOON).expect("the reporter warns");
        a.log.push_line(line_n(1));
        let unwritten = shutdown_within(&started, Duration::from_secs(1), SOON)
            .expect("shutdown answers soon after its deadline of one second");
        assert!(unwritten.is_empty());
        assert_eq!(lines_of(&logs.join("a.log")), ["{\"n\":1}"]);
        assert_eq!(started.reporters_for_tests(), 1);
        drop(release);
    }

    /// A writer that finished in time but lost lines on the way is not "fully written".
    #[test]
    fn shutdown_names_a_file_that_lost_lines_while_draining() {
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "bad.log"), ("b", "fine.log")]));
        // The reopen hands over a descriptor that cannot be written to, once the test
        // lets it return.
        let unwritable = logs.join("bad.log");
        let (opener, entered, release) = blocked(Box::new(move || {
            Ok((File::open(&unwritable)?, Held::new()))
        }));
        let (lost, _warned) = losses();
        let started = SiteLogs::start_with(
            OpenedLogs::open(&config).unwrap(),
            &openers_with("bad.log", opener),
            DROP_REPORT_EVERY,
            lost,
        )
        .unwrap();
        let bad = started.sink_for("a").unwrap();
        let fine = started.sink_for("b").unwrap();
        bad.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        for n in 0..3 {
            bad.log.push_line(line_n(n));
            fine.log.push_line(line_n(n));
        }
        let (tx, answer) = channel();
        let logs_handle = started.clone();
        std::thread::spawn(move || {
            let _ = tx.send(logs_handle.shutdown(Instant::now() + SOON));
        });
        // Only once the stop was asked for (the counters were read before it) may the
        // writer go on and fail its three lines.
        let until = Instant::now() + SOON;
        while !bad.log.stopping_for_tests() {
            assert!(
                Instant::now() < until,
                "shutdown never asked the writer to stop"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        drop(release);
        let unwritten = answer.recv_timeout(SOON).expect("shutdown answers");
        assert_eq!(unwritten, [logs.join("bad.log")]);
        assert_eq!(bad.log.counters(), (0, 3));
        assert_eq!(fine.log.counters(), (0, 0));
        assert_eq!(started.writers_for_tests(), 0);
    }

    // Reopening every file: `SiteLogs::reopen`.

    /// `reopen` on a thread of its own, with `deadline` from now: its answer and how
    /// long it took, or `None` when it has not answered within `within`.
    fn reopen_within(
        logs: &Arc<SiteLogs>,
        deadline: Duration,
        within: Duration,
    ) -> Option<(Vec<Reopened>, Duration)> {
        let (tx, rx) = channel();
        let logs = logs.clone();
        std::thread::spawn(move || {
            let start = Instant::now();
            let answer = logs.reopen(start + deadline);
            let _ = tx.send((answer, start.elapsed()));
        });
        rx.recv_timeout(within).ok()
    }

    /// (file name, result, error) of each entry, in the order answered.
    fn results(answer: &[Reopened]) -> Vec<(String, &'static str, Option<&str>)> {
        answer
            .iter()
            .map(|r| {
                let name = Path::new(&r.file).file_name().unwrap();
                let name = name.to_string_lossy().into_owned();
                (name, r.result, r.error.as_deref())
            })
            .collect()
    }

    /// I5, Review Focus 3: one file's open never returns (a mount that hangs). `reopen`
    /// with 500 ms answers within a second, `pending` for that file and `reopened` for
    /// the others, in name order (the files also start in name order, `log_files` sorts
    /// them, so this does not hold the sort in `ask_reopen`); once the open
    /// returns, the writer switches by itself and the next `reopen` says so.
    /// Regression: `reopen` opening the files itself, or waiting for a writer without a
    /// deadline (it then never answers, and this test fails at its own one second); a
    /// stuck file holding up the files after it.
    #[test]
    fn reopen_returns_within_the_limit_when_open_blocks() {
        const LIMIT: Duration = Duration::from_millis(500);
        let (_tmp, _base, logs) = scratch();
        let config = config(
            &logs,
            &pairs(&[("z", "a.log"), ("y", "b.log"), ("x", "c.log")]),
        );
        let (opener, entered, release) = blocked(file_opener(
            &Arc::new(held(&logs)),
            OsStr::new("b.log"),
            euid(),
        ));
        let (lost, _warned) = losses();
        let started = SiteLogs::start_with(
            OpenedLogs::open(&config).unwrap(),
            &openers_with("b.log", opener),
            DROP_REPORT_EVERY,
            lost,
        )
        .unwrap();
        let (answer, took) = reopen_within(&started, LIMIT, Duration::from_secs(1))
            .expect("reopen was held by a file whose open does not return");
        entered
            .recv_timeout(SOON)
            .expect("the writer of b.log opens");
        assert_eq!(
            results(&answer),
            [
                ("a.log".to_string(), "reopened", None),
                ("b.log".to_string(), "pending", Some(STILL_BUSY)),
                ("c.log".to_string(), "reopened", None),
            ]
        );
        assert!(took >= LIMIT, "{took:?}: the stuck file was not waited for");
        // A line for the stuck file is still accepted, and no other file is held up.
        started.sink_for("y").unwrap().log.push_line(line_n(1));
        started.sink_for("x").unwrap().log.push_line(line_n(2));
        assert!(drained(&started.sink_for("x").unwrap()));
        assert_eq!(lines_of(&logs.join("c.log")), ["{\"n\":2}"]);
        // The open returns: the writer switches, and writes what it was given meanwhile.
        drop(release);
        let (answer, _) = reopen_within(&started, SOON, SOON + Duration::from_secs(1))
            .expect("reopen answers once nothing is stuck");
        assert!(answer.iter().all(|r| r.result == "reopened"), "{answer:?}");
        assert!(drained(&started.sink_for("y").unwrap()));
        assert_eq!(lines_of(&logs.join("b.log")), ["{\"n\":1}"]);
    }

    /// With no log file there is nothing to reopen: an empty answer, at once.
    #[test]
    fn reopen_without_files_answers_at_once() {
        let started =
            SiteLogs::start(OpenedLogs::open(&config(Path::new("/"), &[])).unwrap()).unwrap();
        let start = Instant::now();
        assert!(started.reopen(start + SOON).is_empty());
        assert!(start.elapsed() < Duration::from_secs(1));
    }

    /// A file that fails its first write and then takes nothing until the test lets go.
    struct FailsThenStalls {
        failed: bool,
        entered: Sender<()>,
        release: Receiver<()>,
    }

    impl Write for FailsThenStalls {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if !self.failed {
                self.failed = true;
                return Err(io::Error::from_raw_os_error(ENOSPC));
            }
            let _ = self.entered.send(());
            let _ = self.release.recv();
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// The two counters of a file are in its entry of the answer, whatever the result:
    /// here after one failed write and lines dropped at a full queue, first while
    /// the writer is stuck (`pending`), then once it answers (`failed`: this test's
    /// output cannot be opened again). The entry is the JSON object the admin answer
    /// carries: its keys are checked, and `error` is left out of a reopened file's.
    /// A fourth line is dropped while the first `reopen` waits, and its answer counts it.
    /// Regression: an entry without the counters, with the two swapped, or with counts
    /// taken before the wait instead of after it.
    #[test]
    fn reopen_answer_carries_the_counters() {
        let (entered_tx, entered) = channel();
        let (release, release_rx) = channel::<()>();
        let out = FailsThenStalls {
            failed: false,
            entered: entered_tx,
            release: release_rx,
        };
        // Two lines queued at most, beside the one the writer holds.
        let started = SiteLogs::over("a", Box::new(out), 2);
        let a = started.sink_for("a").unwrap();
        // Line 0 fails. Line 1 is with the writer, which is stuck in the write; lines 2
        // and 3 fill the queue; lines 4, 5 and 6 are dropped.
        a.log.push_line(line_n(0));
        a.log.push_line(line_n(1));
        entered
            .recv_timeout(SOON)
            .expect("the writer writes line 1");
        for n in 2..=6 {
            a.log.push_line(line_n(n));
        }
        assert_eq!(started.counters_of("a"), Some((3, 1)));
        let (tx, answered) = channel();
        let logs = started.clone();
        std::thread::spawn(move || {
            let _ = tx.send(logs.reopen(Instant::now() + Duration::from_secs(1)));
        });
        // No answer yet: `reopen` waits for the stuck writer. One more line is dropped now.
        assert!(
            answered.recv_timeout(Duration::from_millis(200)).is_err(),
            "reopen answered before its deadline"
        );
        a.log.push_line(line_n(7));
        let answer = answered
            .recv_timeout(SOON)
            .expect("reopen answers at its deadline");
        assert_eq!(
            results(&answer),
            [("a".to_string(), "pending", Some(STILL_BUSY))]
        );
        assert_eq!((answer[0].dropped, answer[0].write_errors), (4, 1));
        // The writer goes on: it answers the request, and this output cannot be opened.
        drop(release);
        let (answer, _) =
            reopen_within(&started, SOON, SOON + Duration::from_secs(1)).expect("reopen answers");
        assert_eq!(
            serde_json::to_value(&answer).unwrap(),
            serde_json::json!([{
                "file": "a",
                "result": "failed",
                "error": "a test output is not opened again",
                "dropped": 4,
                "write_errors": 1,
            }])
        );
        // A file that reopened says nothing under `error`.
        let (_tmp, _base, logs) = scratch();
        let fine =
            SiteLogs::start(OpenedLogs::open(&config(&logs, &pairs(&[("a", "a.log")]))).unwrap())
                .unwrap();
        assert_eq!(
            serde_json::to_value(fine.reopen(Instant::now() + SOON)).unwrap(),
            serde_json::json!([{
                "file": logs.join("a.log").display().to_string(),
                "result": "reopened",
                "dropped": 0,
                "write_errors": 0,
            }])
        );
    }

    /// What was asked for before a wait could start is not lost with the wait: `asked`
    /// alone, without a deadline to wait for, answers for each file what its writer has
    /// done by now, and never blocks.
    /// Regression: the fallback of `reopen-logs` (no thread to wait on) calling every
    /// file reopened, or waiting.
    #[test]
    fn what_was_asked_can_be_read_without_waiting() {
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log"), ("b", "b.log")]));
        let (opener, entered, release) = blocked(file_opener(
            &Arc::new(held(&logs)),
            OsStr::new("b.log"),
            euid(),
        ));
        let (lost, _warned) = losses();
        let started = SiteLogs::start_with(
            OpenedLogs::open(&config).unwrap(),
            &openers_with("b.log", opener),
            DROP_REPORT_EVERY,
            lost,
        )
        .unwrap();
        let asked = started.ask_reopen();
        assert!(!asked.is_empty());
        entered
            .recv_timeout(SOON)
            .expect("the writer of b.log opens");
        // The writer of a.log answers by itself, within its poll and an open.
        let until = Instant::now() + SOON;
        let now = loop {
            let start = Instant::now();
            let now = asked.so_far();
            assert!(start.elapsed() < Duration::from_secs(1), "so_far waited");
            if now[0].result != "pending" || Instant::now() >= until {
                break now;
            }
            std::thread::sleep(Duration::from_millis(1));
        };
        assert_eq!(
            results(&now),
            [
                ("a.log".to_string(), "reopened", None),
                ("b.log".to_string(), "pending", Some(STILL_BUSY)),
            ]
        );
        drop(release);
    }

    // Routing and the shutdown step: `RequestLog`.

    /// A stdout whose `write` never returns: a pipe nobody reads.
    struct NeverReturns;

    impl Write for NeverReturns {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            loop {
                std::thread::park();
            }
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    /// A stdout log whose writer is stuck inside a write.
    fn stuck_stdout() -> AccessLog {
        let stdout = AccessLog::with_queue(Box::new(NeverReturns), 8);
        stdout.push_line(line_n(0));
        stdout
    }

    /// N7. Regression that fails it: stdout and the files are shut down one after the
    /// other under one deadline, so a stdout nobody reads uses the whole wait and every
    /// file is reported as not written, or left with lines in its queue.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_stuck_stdout_does_not_take_the_files_drain_time() {
        let wait = crate::server::LOG_DRAIN_WAIT;
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let sites = SiteLogs::start(OpenedLogs::open(&config).unwrap()).unwrap();
        let log = RequestLog {
            stdout: stuck_stdout(),
            sites: sites.clone(),
        };
        let a = sites.sink_for("a").unwrap();
        for n in 0..1000 {
            a.log.push_line(line_n(n));
        }
        let start = Instant::now();
        let (stdout_written, unwritten) = log.shutdown(wait).await;
        let took = start.elapsed();
        assert!(!stdout_written, "the stuck stdout was said to be written");
        assert_eq!(unwritten, Vec::<PathBuf>::new());
        let want: Vec<String> = (0..1000).map(|n| format!("{{\"n\":{n}}}")).collect();
        assert_eq!(lines_of(&logs.join("a.log")), want);
        assert!(
            took >= wait,
            "stdout was not given its whole wait: {took:?}"
        );
        assert!(took <= wait + Duration::from_secs(1), "{took:?}");
    }

    /// The limit of the shutdown step. Regression that fails it: stdout and the files each
    /// wait in turn, so with both stuck the step takes twice its limit.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_shutdown_step_ends_within_one_wait_when_all_is_stuck() {
        // Long enough that two waits in a row cannot pass for one.
        let wait = Duration::from_secs(2);
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let (opener, entered, _release) = blocked(Box::new(|| Err(io::Error::other("never"))));
        let (lost, _warned) = losses();
        let sites = SiteLogs::start_with(
            OpenedLogs::open(&config).unwrap(),
            &openers_with("a.log", opener),
            DROP_REPORT_EVERY,
            lost,
        )
        .unwrap();
        let a = sites.sink_for("a").unwrap();
        a.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        a.log.push_line(line_n(0));
        let log = RequestLog {
            stdout: stuck_stdout(),
            sites: sites.clone(),
        };
        let start = Instant::now();
        let (stdout_written, unwritten) = log.shutdown(wait).await;
        let took = start.elapsed();
        assert!(!stdout_written);
        assert_eq!(unwritten, [logs.join("a.log")]);
        assert!(took >= wait, "{took:?}");
        assert!(took <= wait + Duration::from_secs(1), "{took:?}");
    }

    /// Without `access_log` nothing is added to the shutdown: stdout alone is waited for.
    #[tokio::test]
    async fn shutdown_without_files_is_the_stdout_shutdown() {
        let sites =
            SiteLogs::start(OpenedLogs::open(&config(Path::new("/"), &[])).unwrap()).unwrap();
        assert!(!sites.has_files());
        let (stdout, written) = {
            let lines = Arc::new(Mutex::new(Vec::new()));
            let out = SharedBuf(lines.clone());
            (AccessLog::with_queue(Box::new(out), 8), lines)
        };
        stdout.push_line(line_n(7));
        let log = RequestLog { stdout, sites };
        assert_eq!(log.shutdown(SOON).await, (true, Vec::new()));
        assert_eq!(*written.lock().unwrap(), line_n(7));
    }

    /// The shutdown step has a limit of its own when no thread of the blocking pool is
    /// free to run its waits (every thread of the pool is stuck): it gives up `wait` plus
    /// `SHUTDOWN_MARGIN` after it began, and says that nothing was fully written, with
    /// files and without.
    /// Regression: the step awaiting its blocking tasks without a limit, so that a pool
    /// with no free thread holds the exit for ever; or its running out taken for
    /// "everything was written".
    #[test]
    fn the_shutdown_step_ends_when_no_pool_thread_runs_it() {
        const WAIT: Duration = Duration::from_millis(200);
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .max_blocking_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log"), ("b", "b.log")]));
        let with_files = SiteLogs::start(OpenedLogs::open(&config).unwrap()).unwrap();
        let without =
            SiteLogs::start(OpenedLogs::open(&self::config(&logs, &[])).unwrap()).unwrap();
        let quiet = || AccessLog::with_queue(Box::new(io::sink()), 8);
        // Held until the checks are made: the pool's one thread is taken.
        let (hold, held) = std::sync::mpsc::channel::<()>();
        let answers = runtime.block_on(async move {
            let (started, running) = tokio::sync::oneshot::channel();
            tokio::task::spawn_blocking(move || {
                let _ = started.send(());
                let _ = held.recv();
            });
            running.await.unwrap();
            let mut answers = Vec::new();
            for sites in [with_files, without] {
                let log = RequestLog {
                    stdout: quiet(),
                    sites,
                };
                let start = Instant::now();
                let answer = tokio::time::timeout(SOON, log.shutdown(WAIT)).await;
                answers.push((answer, start.elapsed()));
            }
            answers
        });
        // Let the pool's thread go, so that the runtime can end.
        drop(hold);
        let want = [vec![logs.join("a.log"), logs.join("b.log")], Vec::new()];
        for ((answer, took), unwritten) in answers.into_iter().zip(want) {
            let answer = answer.expect("the shutdown step waited for a pool thread");
            assert_eq!(answer, (false, unwritten));
            assert!(took >= WAIT + SHUTDOWN_MARGIN, "{took:?}");
            assert!(
                took < WAIT + SHUTDOWN_MARGIN + Duration::from_secs(1),
                "{took:?}"
            );
        }
    }

    /// A writer into a buffer the test reads.
    struct SharedBuf(Arc<Mutex<Vec<u8>>>);

    impl Write for SharedBuf {
        fn write(&mut self, data: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(data);
            Ok(data.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    fn entry_for<'a>(site: Option<&'a str>, path: &'a str) -> crate::access_log::Entry<'a> {
        let mut entry = crate::access_log::Entry::new("http", "192.0.2.1".parse().unwrap());
        entry.site = site;
        entry.path = Some(path);
        entry.status = Some(200);
        entry
    }

    /// The routing rule of `RequestLog::record`, case by case. Regression that fails it: a
    /// line goes to two places or to none, a skipped line that states an error, a payment
    /// or no answer is left out, or a site without a file is skipped.
    #[test]
    fn record_routes_each_line_to_one_place() {
        use crate::access_log::{Term, X402Log};
        let (_tmp, _base, logs) = scratch();
        let config = config(&logs, &pairs(&[("a", "a.log")]));
        let sites = SiteLogs::start(OpenedLogs::open(&config).unwrap()).unwrap();
        let stdout_text = Arc::new(Mutex::new(Vec::new()));
        let stdout = AccessLog::with_queue(Box::new(SharedBuf(stdout_text.clone())), 64);
        let log = RequestLog {
            stdout: stdout.clone(),
            sites: sites.clone(),
        };
        let start = Instant::now();
        // To the file: the site has one.
        log.record(entry_for(Some("a"), "/file"), start);
        // To stdout: no site, a site without a file, a site nobody configured.
        log.record(entry_for(None, "/none"), start);
        log.record(entry_for(Some("plain"), "/plain"), start);
        log.record(entry_for(Some("unknown"), "/unknown"), start);
        // Skipped: written nowhere.
        let mut skipped = entry_for(Some("a"), "/skipped");
        skipped.skip = true;
        log.record(skipped, start);
        // `skip` set, but the line states something: each is written to the file.
        let mut error = entry_for(Some("a"), "/kept-status");
        error.skip = true;
        error.status = Some(503);
        log.record(error, start);
        let mut cut = entry_for(Some("a"), "/kept-term");
        cut.skip = true;
        cut.term = Term::ClientAbort;
        log.record(cut, start);
        let mut unanswered = entry_for(Some("a"), "/kept-no-status");
        unanswered.skip = true;
        unanswered.status = None;
        log.record(unanswered, start);
        let mut paid = entry_for(Some("a"), "/kept-paid");
        paid.skip = true;
        paid.x402 = Some(X402Log::Paid);
        log.record(paid, start);
        // A tunnel is always written, a clean one included.
        let mut tunnel = entry_for(Some("a"), "/kept-tunnel");
        tunnel.skip = true;
        tunnel.status = Some(101);
        tunnel.outcome = crate::access_log::OutcomeKind::Upgrade;
        log.record(tunnel, start);
        // A `forward_auth` gate that let the request through changes nothing; one that
        // answered it, refused it or got no verdict is always written.
        let mut allowed = entry_for(Some("a"), "/skipped-allowed");
        allowed.skip = true;
        allowed.auth = Some(AuthLog::Allowed);
        allowed.auth_upstream = Some("auth");
        log.record(allowed, start);
        for (path, auth) in [
            ("/kept-auth-denied", Some(AuthLog::Denied)),
            ("/kept-auth-redirected", Some(AuthLog::Redirected)),
            ("/kept-auth-error", Some(AuthLog::Error)),
            ("/kept-auth-conflict", Some(AuthLog::Conflict)),
            ("/kept-auth-left", None),
        ] {
            let mut stopped = entry_for(Some("a"), path);
            stopped.skip = true;
            stopped.status = Some(302);
            stopped.auth = auth;
            stopped.auth_upstream = Some("auth");
            log.record(stopped, start);
        }
        // `skip` on a line that has no file to be skipped from: stdout, as ever.
        let mut plain = entry_for(Some("plain"), "/plain-skip");
        plain.skip = true;
        log.record(plain, start);
        assert!(sites.shutdown(Instant::now() + SOON).is_empty());
        assert!(stdout.shutdown(SOON));
        let paths = |text: &str| -> Vec<String> {
            text.lines()
                .map(|l| {
                    let v: serde_json::Value = serde_json::from_str(l).unwrap();
                    v["path"].as_str().unwrap().to_string()
                })
                .collect()
        };
        assert_eq!(
            paths(&std::fs::read_to_string(logs.join("a.log")).unwrap()),
            [
                "/file",
                "/kept-status",
                "/kept-term",
                "/kept-no-status",
                "/kept-paid",
                "/kept-tunnel",
                "/kept-auth-denied",
                "/kept-auth-redirected",
                "/kept-auth-error",
                "/kept-auth-conflict",
                "/kept-auth-left"
            ]
        );
        let stdout_text = String::from_utf8(stdout_text.lock().unwrap().clone()).unwrap();
        assert_eq!(
            paths(&stdout_text),
            ["/none", "/plain", "/unknown", "/plain-skip"]
        );
    }

    // Reload: `plan` and `commit`.

    fn after(wait: Duration) -> Instant {
        Instant::now() + wait
    }

    /// `n` sites, each with a file of its own.
    fn numbered(n: std::ops::Range<usize>) -> Vec<(String, String)> {
        n.map(|i| (format!("s{i:02}"), format!("f{i:02}.log")))
            .collect()
    }

    fn started(logs: &Path, files: &[(String, String)]) -> Arc<SiteLogs> {
        SiteLogs::start_with(
            OpenedLogs::open(&config(logs, files)).unwrap(),
            &real_openers,
            DROP_REPORT_EVERY,
            losses().0,
        )
        .unwrap()
    }

    /// A reload of `files` with the production openers, committed.
    fn reload(sites: &SiteLogs, logs: &Path, files: &[(String, String)]) -> Result<(), String> {
        let plan = sites
            .plan(&config(logs, files), after(SOON))
            .map_err(|e| e.join("\n"))?;
        sites.commit(plan);
        Ok(())
    }

    /// Queues `line` for `site` and waits until it is written.
    fn put(sites: &SiteLogs, site: &str, line: &str) {
        sites
            .sink_for(site)
            .unwrap()
            .log
            .push_line(line.as_bytes().to_vec());
        sites.flush_for_tests();
    }

    /// `name` in `logs` with `content`, mode 0640 unless given.
    fn left(logs: &Path, name: &str, content: &str, mode: u32) -> PathBuf {
        let path = logs.join(name);
        std::fs::write(&path, content).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
        path
    }

    fn text(path: &Path) -> String {
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o640)).unwrap();
        std::fs::read_to_string(path).unwrap()
    }

    /// Regression: a new process gluing its first line to the fragment a full disk left,
    /// so that an accepted line cannot be read and nothing counts it.
    #[test]
    fn a_start_closes_the_line_a_file_ends_inside() {
        for (before, mode, after_one) in [
            ("{\"cut", 0o640, "{\"cut\none\n"),
            ("whole\n", 0o640, "whole\none\n"),
            ("", 0o640, "one\n"),
            // A file that can be written and not read: its end is not known.
            ("whole\n", 0o200, "whole\n\none\n"),
            ("", 0o200, "one\n"),
        ] {
            let (_tmp, _base, logs) = scratch();
            let path = left(&logs, "a.log", before, mode);
            let sites = started(&logs, &pairs(&[("a", "a.log")]));
            put(&sites, "a", "one\n");
            assert_eq!(text(&path), after_one, "{before:?} {mode:o}");
        }
    }

    /// Regression: the same for a file a reload adds, which cannot be read once confined:
    /// a blank line at worst, never a glued one.
    #[test]
    fn a_file_a_reload_adds_starts_on_a_line_of_its_own() {
        let (_tmp, _base, logs) = scratch();
        let cut = left(&logs, "cut.log", "{\"cut", 0o640);
        let whole = left(&logs, "whole.log", "whole\n", 0o640);
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        let all = pairs(&[
            ("a", "a.log"),
            ("b", "cut.log"),
            ("c", "whole.log"),
            ("d", "new.log"),
        ]);
        reload(&sites, &logs, &all).unwrap();
        for site in ["b", "c", "d"] {
            put(&sites, site, "one\n");
            put(&sites, site, "two\n");
        }
        assert_eq!(text(&cut), "{\"cut\none\ntwo\n");
        assert_eq!(text(&whole), "whole\n\none\ntwo\n");
        assert_eq!(text(&logs.join("new.log")), "one\ntwo\n");
    }

    /// Regression: a reopen forgetting that the file it finds is the one it left inside a
    /// line, or closing a line in a file it has never written.
    #[test]
    fn a_reopen_keeps_what_it_knows_of_the_same_file_only() {
        let (_tmp, _base, logs) = scratch();
        let path = left(&logs, "a.log", "", 0o640);
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        let reopen = || assert_eq!(sites.reopen(after(SOON))[0].result, "reopened");
        put(&sites, "a", "one\n");
        // The same file, ending in a whole line: nothing is added.
        reopen();
        put(&sites, "a", "two\n");
        assert_eq!(text(&path), "one\ntwo\n");
        // Another file, not empty: its end is not known.
        std::fs::rename(&path, logs.join("a.log.1")).unwrap();
        left(&logs, "a.log", "{\"cut", 0o640);
        reopen();
        put(&sites, "a", "three\n");
        assert_eq!(text(&path), "{\"cut\nthree\n");
        // Another file, empty.
        std::fs::rename(&path, logs.join("a.log.2")).unwrap();
        reopen();
        put(&sites, "a", "four\n");
        assert_eq!(text(&path), "four\n");
    }

    /// Regression: lines lost since the reporter's last pass never said, because the exit
    /// asks the reporter to stop and does not wait for it.
    #[test]
    fn shutdown_names_a_file_with_losses_not_yet_reported() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &pairs(&[("a", "a.log"), ("b", "b.log")]));
        // Over the byte limit of a queue: dropped and counted.
        let lose = |site: &str| {
            let sink = sites.sink_for(site).unwrap();
            sink.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        };
        lose("a");
        lose("b");
        let (sink, said) = losses();
        report_pass(&sites.files, &sink);
        assert_eq!(said.try_iter().count(), 2);
        // Since that pass, `b` alone lost one more.
        lose("b");
        assert_eq!(sites.shutdown(after(SOON)), [logs.join("b.log")]);
    }

    /// Regression: a writer thread that cannot be started at start (a task limit) ending
    /// the process in a panic that names no file.
    #[test]
    fn a_writer_thread_that_cannot_be_started_stops_the_start_by_name() {
        let (_tmp, _base, logs) = scratch();
        let opened = OpenedLogs::open(&config(&logs, &pairs(&[("a", "a.log")]))).unwrap();
        crate::access_log::fail_next_spawn_for_tests();
        let why = SiteLogs::start(opened).map(drop).unwrap_err().to_string();
        assert_eq!(
            why,
            format!(
                "log file {}: its writer thread cannot be started: a test refuses this thread",
                logs.join("a.log").display()
            )
        );
    }

    fn writers_become(sites: &SiteLogs, n: usize) {
        let until = after(SOON);
        while sites.writers_for_tests() != n {
            assert!(
                Instant::now() < until,
                "{} writers, not {n}",
                sites.writers_for_tests()
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    /// Waits until the writer's thread is done with the log, which is after it left the
    /// writer count.
    fn ended(log: &LogWatch) {
        let until = after(SOON);
        while !log.ended() {
            assert!(Instant::now() < until, "the writer never ended");
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn retired_ended(sites: &SiteLogs) {
        let logs: Vec<LogWatch> = {
            let files = sites.files.lock().unwrap();
            files.retired.iter().map(|f| f.log.clone()).collect()
        };
        logs.iter().for_each(ended);
    }

    fn routed(sites: &SiteLogs) -> Vec<(String, PathBuf)> {
        sites
            .routes
            .load()
            .iter()
            .map(|(site, sink)| (site.clone(), sink.path.clone()))
            .collect()
    }

    /// I5. Regression that fails it: the reload waits for a new file's open without a
    /// limit (a hung mount then holds the reload lock for ever), or says it succeeded.
    #[test]
    fn reload_fails_within_the_limit_when_open_blocks() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        let before = routed(&sites);
        let (opener, entered, release) = blocked(Box::new(|| Err(io::Error::other("never"))));
        let wanted = config(&logs, &pairs(&[("a", "a.log"), ("b", "b.log")]));
        let start = Instant::now();
        let errors = sites
            .plan_with(
                &wanted,
                after(Duration::from_millis(100)),
                &openers_with("b.log", opener),
            )
            .map(drop)
            .unwrap_err();
        assert!(
            start.elapsed() < Duration::from_secs(1),
            "{:?}",
            start.elapsed()
        );
        entered.recv_timeout(SOON).expect("the new writer opens");
        assert_eq!(
            errors,
            [format!(
                "site \"b\" access_log file {}: not opened within 5s (is its mount \
                 responding?); the running config is kept",
                logs.join("b.log").display()
            )]
        );
        assert_eq!(routed(&sites), before);
        // The writer left behind is counted until it is gone.
        assert_eq!(sites.writers_for_tests(), 2);
        release.send(()).unwrap();
        writers_become(&sites, 1);
    }

    /// M3, first part. Regression that fails it: a writer told to stop is no longer
    /// counted although it is stuck in a write, so reloads pile up stuck threads.
    #[test]
    fn draining_writers_count_toward_the_limit() {
        let (_tmp, _base, logs) = scratch();
        // Writer f00 gets stuck in an open and stays there while it drains.
        let (opener, entered, release) = blocked(Box::new(|| Err(io::Error::other("never"))));
        let sites = SiteLogs::start_with(
            OpenedLogs::open(&config(&logs, &numbered(0..64))).unwrap(),
            &openers_with("f00.log", opener),
            DROP_REPORT_EVERY,
            losses().0,
        )
        .unwrap();
        sites.sink_for("s00").unwrap().asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        // One out and one in at the limit: refused, and said how to do it.
        let err = reload(&sites, &logs, &numbered(1..65)).unwrap_err();
        assert!(
            err.starts_with("64 access log writers have not finished; retry once they have"),
            "{err}"
        );
        assert!(
            err.contains("remove") && err.contains("logs to stdout"),
            "{err}"
        );
        assert!(!logs.join("f64.log").exists());
        // The one that goes, on its own. It stays, stuck, and is counted.
        reload(&sites, &logs, &numbered(1..64)).unwrap();
        assert_eq!(sites.writers_for_tests(), 64);
        let err = reload(&sites, &logs, &numbered(1..65)).unwrap_err();
        assert_eq!(
            err,
            "64 access log writers have not finished; retry once they have (running and new \
             writers together may not exceed 64 in one reload, and this one adds 1)"
        );
        assert!(!logs.join("f64.log").exists());
        release.send(()).unwrap();
        writers_become(&sites, 63);
        reload(&sites, &logs, &numbered(1..65)).unwrap();
        assert_eq!(sites.writers_for_tests(), 64);
    }

    /// N8, second part. Regression that fails it: the writer of a dropped plan, still
    /// stuck in `open`, is not counted, so each retry of a reload on a hung mount adds a
    /// thread; or it is counted so that no reload adds a file while it is stuck.
    #[test]
    fn a_dropped_plan_stuck_in_open_counts_toward_the_limit() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &numbered(0..62));
        let (opener, entered, release) = blocked(Box::new(|| Err(io::Error::other("never"))));
        sites
            .plan_with(
                &config(&logs, &numbered(0..63)),
                after(Duration::from_millis(100)),
                &openers_with("f62.log", opener),
            )
            .map(drop)
            .unwrap_err();
        entered.recv_timeout(SOON).expect("the new writer opens");
        assert_eq!(sites.writers_for_tests(), 63);
        // A healthy file beside the stuck writer: the 64th.
        let mut files = numbered(0..62);
        files.extend(numbered(63..64));
        reload(&sites, &logs, &files).unwrap();
        assert_eq!(sites.writers_for_tests(), 64);
        files.extend(numbered(64..65));
        let err = reload(&sites, &logs, &files).unwrap_err();
        assert_eq!(
            err,
            "64 access log writers have not finished; retry once they have (running and new \
             writers together may not exceed 64 in one reload, and this one adds 1)"
        );
        assert!(!logs.join("f64.log").exists());
        release.send(()).unwrap();
        writers_become(&sites, 63);
        reload(&sites, &logs, &files).unwrap();
        assert_eq!(sites.writers_for_tests(), 64);
    }

    /// Regression that fails it: `spawn` panics (`expect`) and takes the reload task, or
    /// the failed writer stays on the count.
    #[test]
    fn a_writer_that_cannot_be_started_refuses_the_reload() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        let before = routed(&sites);
        crate::access_log::fail_next_spawn_for_tests();
        let err = reload(&sites, &logs, &pairs(&[("a", "a.log"), ("b", "b.log")])).unwrap_err();
        assert!(
            err.contains("b.log") && err.contains("cannot be started"),
            "{err}"
        );
        assert_eq!(routed(&sites), before);
        assert_eq!(sites.writers_for_tests(), 1);
    }

    /// Regression that fails it: a retired writer is told to stop, not left to the last
    /// holder: a request that took the sink before the reload and queues its line after
    /// the writer looked a last time loses the line.
    #[test]
    fn a_line_queued_by_a_late_holder_of_a_retired_sink_is_written() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        let held_by_a_request = sites.sink_for("a").unwrap();
        reload(&sites, &logs, &[]).unwrap();
        assert!(sites.sink_for("a").is_none());
        // Longer than the writer's poll, several times.
        std::thread::sleep(Duration::from_millis(250));
        assert_eq!(sites.writers_for_tests(), 1);
        held_by_a_request.log.push_line(line_n(1));
        drop(held_by_a_request);
        writers_become(&sites, 0);
        assert_eq!(lines_of(&logs.join("a.log")), ["{\"n\":1}"]);
    }

    /// Regression that fails it: shutdown looks only at the files in use (or returns
    /// early because none is), so lines a removed file still holds are lost unsaid.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn shutdown_waits_for_a_draining_writer_and_names_it() {
        let (_tmp, _base, logs) = scratch();
        let (opener, entered, _release) = blocked(Box::new(|| Err(io::Error::other("never"))));
        let sites = SiteLogs::start_with(
            OpenedLogs::open(&config(&logs, &pairs(&[("a", "a.log")]))).unwrap(),
            &openers_with("a.log", opener),
            DROP_REPORT_EVERY,
            losses().0,
        )
        .unwrap();
        let a = sites.sink_for("a").unwrap();
        a.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        a.log.push_line(line_n(0));
        drop(a);
        reload(&sites, &logs, &[]).unwrap();
        assert!(sites.has_files());
        let log = RequestLog {
            stdout: AccessLog::with_queue(Box::new(io::sink()), 8),
            sites,
        };
        let (_, unwritten) = log.shutdown(Duration::from_millis(200)).await;
        assert_eq!(unwritten, [logs.join("a.log")]);
    }

    /// Regression that fails it: lines lost by a file a reload removed are never said,
    /// and ended entries pile up across reloads.
    #[test]
    fn a_retired_file_is_reported_and_then_forgotten() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        // The reporter of `started` must not take the count first.
        sites.reporter.as_ref().unwrap().stop();
        reporter_ended(sites.reporter.as_ref().unwrap());
        let a = sites.sink_for("a").unwrap();
        a.log.push_line(vec![b'x'; QUEUE_BYTES + 1]);
        drop(a);
        reload(&sites, &logs, &[]).unwrap();
        retired_ended(&sites);
        let retired = || sites.files.lock().unwrap().retired.len();
        assert_eq!(retired(), 1);
        let (lost, warned) = losses();
        report_pass(&sites.files, &lost);
        assert_eq!(warned.try_recv().unwrap(), (logs.join("a.log"), 1, 0, None));
        assert_eq!(retired(), 0);
        assert!(!sites.has_files());
        // Nothing lost: forgotten at a later commit, with no reporter running.
        for _ in 0..3 {
            reload(&sites, &logs, &pairs(&[("a", "a.log")])).unwrap();
            reload(&sites, &logs, &[]).unwrap();
            retired_ended(&sites);
        }
        reload(&sites, &logs, &[]).unwrap();
        assert_eq!(retired(), 0);
    }

    /// With a reporter that never runs (stuck on stderr) the entries of ended files
    /// with losses are still bounded.
    #[test]
    fn retired_entries_are_bounded_without_a_reporter() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        sites.reporter.as_ref().unwrap().stop();
        reporter_ended(sites.reporter.as_ref().unwrap());
        for _ in 0..2 * MAX_LOG_FILES + 5 {
            sites
                .sink_for("a")
                .unwrap()
                .log
                .push_line(vec![b'x'; QUEUE_BYTES + 1]);
            reload(&sites, &logs, &[]).unwrap();
            retired_ended(&sites);
            reload(&sites, &logs, &pairs(&[("a", "a.log")])).unwrap();
        }
        // One more commit, with every writer done, prunes to the bound exactly.
        retired_ended(&sites);
        reload(&sites, &logs, &pairs(&[("a", "a.log")])).unwrap();
        assert_eq!(sites.files.lock().unwrap().retired.len(), MAX_LOG_FILES);
    }

    /// [security] The writer's own open, on a reload, refuses a link: the config here was
    /// never looked at by the config load, as for a link planted after it.
    #[test]
    fn a_new_file_that_is_a_link_is_refused_by_its_writer() {
        let (_tmp, base, logs) = scratch();
        let outside = existing(&base, "outside", "", 0o640);
        symlink(&outside, logs.join("b.log")).unwrap();
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        let err = reload(&sites, &logs, &pairs(&[("a", "a.log"), ("b", "b.log")])).unwrap_err();
        assert!(
            err.contains("b.log") && err.contains("symbolic link"),
            "{err}"
        );
        assert!(sites.sink_for("b").is_none());
        writers_become(&sites, 1);
        assert_eq!(std::fs::read_to_string(&outside).unwrap(), "");
    }

    /// A writer that panicked has ended without writing all it was given. Its entry is
    /// kept, so that shutdown names the file, but no more of them than any ended files.
    /// Regression: such an entry taken for one still draining, and so never dropped: the
    /// list grows with every reload.
    #[test]
    fn entries_of_writers_that_panicked_are_bounded() {
        let (_tmp, _base, logs) = scratch();
        let sites = started(&logs, &[]);
        assert!(!sites.has_files());
        let sites = started(&logs, &pairs(&[("keep", "keep.log")]));
        let both = pairs(&[("keep", "keep.log"), ("a", "a.log")]);
        for _ in 0..MAX_LOG_FILES + 3 {
            let mut first = true;
            let opener: Opener = Box::new(move || {
                if std::mem::take(&mut first) {
                    return Ok((File::open("/dev/null")?, Held::new()));
                }
                panic!("a test opener panics");
            });
            let plan = sites
                .plan_with(
                    &config(&logs, &both),
                    after(SOON),
                    &openers_with("a.log", opener),
                )
                .unwrap();
            sites.commit(plan);
            sites.sink_for("a").unwrap().asks.ask();
            writers_become(&sites, 1);
            reload(&sites, &logs, &pairs(&[("keep", "keep.log")])).unwrap();
        }
        retired_ended(&sites);
        reload(&sites, &logs, &pairs(&[("keep", "keep.log")])).unwrap();
        assert_eq!(sites.files.lock().unwrap().retired.len(), MAX_LOG_FILES);
        assert_eq!(sites.shutdown(Instant::now() + SOON), [logs.join("a.log")]);
    }

    /// Ruling 42. Regression that fails it: a file added again while its old writer is
    /// stuck is refused, shares that writer, or a line of either is lost or torn.
    #[test]
    fn a_file_added_again_while_its_writer_drains_keeps_every_line() {
        let (_tmp, _base, logs) = scratch();
        let (opener, entered, release) = blocked(Box::new(|| Err(io::Error::other("kept"))));
        let sites = SiteLogs::start_with(
            OpenedLogs::open(&config(&logs, &pairs(&[("a", "a.log")]))).unwrap(),
            &openers_with("a.log", opener),
            DROP_REPORT_EVERY,
            losses().0,
        )
        .unwrap();
        let old = sites.sink_for("a").unwrap();
        old.asks.ask();
        entered.recv_timeout(SOON).expect("the writer opens");
        old.log.push_line(line_n(1));
        drop(old);
        reload(&sites, &logs, &[]).unwrap();
        reload(&sites, &logs, &pairs(&[("a", "a.log")])).unwrap();
        assert_eq!(sites.writers_for_tests(), 2);
        sites.sink_for("a").unwrap().log.push_line(line_n(2));
        sites.flush_for_tests();
        release.send(()).unwrap();
        writers_become(&sites, 1);
        let mut lines = lines_of(&logs.join("a.log"));
        lines.sort();
        assert_eq!(lines, ["{\"n\":1}", "{\"n\":2}"]);
    }

    /// I1, first fix round. A writer that drains after a reload still holds its file
    /// under whatever name it has by now. Regression: `reopen-logs` asking only the
    /// files in use, so that it answers at once (or says `reopened` of the file added
    /// again) and a line then lands in the renamed file, which logrotate may by then
    /// have compressed or removed.
    #[test]
    fn reopen_waits_for_a_writer_that_drains_after_a_reload() {
        for added_again in [false, true] {
            let (_tmp, _base, logs) = scratch();
            let (file, rotated) = (logs.join("a.log"), logs.join("a.log.1"));
            // The writer is stuck in an open that then fails: it keeps the file it has.
            let (opener, entered, release) = blocked(Box::new(|| Err(io::Error::other("kept"))));
            let sites = SiteLogs::start_with(
                OpenedLogs::open(&config(&logs, &pairs(&[("a", "a.log")]))).unwrap(),
                &openers_with("a.log", opener),
                DROP_REPORT_EVERY,
                losses().0,
            )
            .unwrap();
            let old = sites.sink_for("a").unwrap();
            old.asks.ask();
            entered.recv_timeout(SOON).expect("the writer opens");
            old.log.push_line(line_n(1));
            drop(old);
            reload(&sites, &logs, &[]).unwrap();
            if added_again {
                reload(&sites, &logs, &pairs(&[("a", "a.log")])).unwrap();
            }
            std::fs::rename(&file, &rotated).unwrap();

            let asked = sites.ask_reopen();
            assert!(!asked.is_empty(), "added again: {added_again}");
            let answer = asked.wait(after(Duration::from_secs(2)));
            let results = |answer: &[Reopened]| -> Vec<(String, &str)> {
                answer.iter().map(|f| (f.file.clone(), f.result)).collect()
            };
            // One entry for the path, not done while the old writer holds the file.
            assert_eq!(results(&answer), [(shown(&file), "pending")]);
            assert_eq!(answer[0].error.as_deref(), Some(STILL_DRAINING));
            assert_eq!(results(&asked.so_far()), [(shown(&file), "pending")]);

            release.send(()).unwrap();
            let answer = sites.ask_reopen().wait(after(SOON));
            let want = if added_again {
                vec![(shown(&file), "reopened")]
            } else {
                Vec::new()
            };
            assert_eq!(results(&answer), want);
            // By the answer the line is in the renamed file, and nothing is left that
            // could put another there.
            assert_eq!(lines_of(&rotated), ["{\"n\":1}"]);
            assert_eq!(sites.writers_for_tests(), usize::from(added_again));
        }
    }

    /// The writer of a reload that gave up is still in its `open`, and once that
    /// returns it holds the file for a moment under whatever name it has by then.
    /// Regression: `reopen-logs` answering `ok` without it, since no commit saw it.
    #[test]
    fn reopen_waits_for_the_writer_of_a_dropped_plan() {
        let (_tmp, _base, logs) = scratch();
        let both = pairs(&[("a", "a.log"), ("b", "b.log")]);
        let sites = started(&logs, &pairs(&[("a", "a.log")]));
        let (opener, entered, release) = blocked(Box::new(|| Err(io::Error::other("never"))));
        sites
            .plan_with(
                &config(&logs, &both),
                after(Duration::from_millis(100)),
                &openers_with("b.log", opener),
            )
            .map(drop)
            .unwrap_err();
        entered.recv_timeout(SOON).expect("the new writer opens");
        let answer = sites.ask_reopen().wait(after(Duration::from_secs(2)));
        let got: Vec<_> = answer.iter().map(|f| (f.file.clone(), f.result)).collect();
        assert_eq!(
            got,
            [
                (shown(&logs.join("a.log")), "reopened"),
                (shown(&logs.join("b.log")), "pending"),
            ]
        );
        assert_eq!(answer[1].error.as_deref(), Some(STILL_DRAINING));
        release.send(()).unwrap();
        let answer = sites.ask_reopen().wait(after(SOON));
        assert_eq!(answer.len(), 1, "{answer:?}");
        assert_eq!(answer[0].result, "reopened");
        // A plan that opened its files and was then dropped (a later failure of the
        // reload) leaves nothing to wait for once its writers have ended.
        drop(sites.plan(&config(&logs, &both), after(SOON)).unwrap());
        let answer = sites.ask_reopen().wait(after(SOON));
        assert_eq!(answer.len(), 1, "{answer:?}");
        // And a committed plan's writers are listed once, as files in use.
        reload(&sites, &logs, &both).unwrap();
        assert!(sites.files.lock().unwrap().starting.is_empty());
    }

    /// A writer that panicked has let its file go: it does not fail `reopen-logs` for
    /// ever. And M4: a reload that names its file gives it a new writer, with one entry
    /// in use. Regression: the dead sink kept by every later reload, so that the site's
    /// lines are dropped until the file is removed and added again.
    #[test]
    fn a_reload_replaces_a_writer_that_panicked() {
        let (_tmp, _base, logs) = scratch();
        let both = pairs(&[("a", "a.log")]);
        let sites = SiteLogs::start_with(
            OpenedLogs::open(&config(&logs, &both)).unwrap(),
            &openers_with("a.log", Box::new(|| panic!("a test opener panics"))),
            DROP_REPORT_EVERY,
            losses().0,
        )
        .unwrap();
        let dead = sites.sink_for("a").unwrap();
        dead.asks.ask();
        ended(&dead.log.watch());
        reload(&sites, &logs, &both).unwrap();
        let new = sites.sink_for("a").unwrap();
        assert!(!Arc::ptr_eq(&dead, &new));
        assert_eq!(sites.active().len(), 1);
        assert_eq!(sites.writers_for_tests(), 1);
        new.log.push_line(line_n(1));
        assert!(drained(&new));
        assert_eq!(lines_of(&logs.join("a.log")), ["{\"n\":1}"]);
        let answer = sites.ask_reopen().wait(after(SOON));
        assert_eq!(answer.len(), 1, "{answer:?}");
        assert_eq!(answer[0].result, "reopened");
        // The dead writer lost what it was given: the path is named, once.
        dead.log.push_line(line_n(2));
        drop(dead);
        assert_eq!(sites.shutdown(after(SOON)), [logs.join("a.log")]);
    }
}
