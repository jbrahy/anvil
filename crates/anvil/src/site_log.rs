//! Per-site access log files: judging the log directory and opening a file beneath it.
//!
//! The log directory is opened once, before confinement, and held to exit. Every log file
//! is opened relative to that handle by [`LogDir::open_file`] and judged on the open
//! descriptor, never by a second look at its path. Nothing here changes a mode or an
//! owner, truncates, renames or removes: what does not pass is refused as it stands.

use std::ffi::OsStr;
use std::fs::File;
use std::io;
use std::os::fd::OwnedFd;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

use anvil_capacity::Held;
use anvil_config::paths::log_file_name_ok;
use nix::errno::Errno;
use nix::fcntl::{OFlag, open, openat};
use nix::sys::stat::Mode;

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

/// What [`judge_above`] makes of a directory above the log directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Above {
    Fine,
    Warn(&'static str),
    Refuse(&'static str),
}

/// A directory above the log directory, on its resolved path. A link on the way is not
/// judged: [`LogDir::open`] refuses a path that is not resolved.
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
                    Errno::ELOOP | Errno::ENOTDIR => {
                        "is not a directory, or is a symbolic link to one: name the \
                         directory itself"
                            .to_string()
                    }
                    Errno::EACCES if cfg!(not(target_os = "linux")) => {
                        "cannot be opened (permission denied): on this system it needs owner \
                         read as well as write and search; chmod it to 0750"
                            .to_string()
                    }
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
        if let Err(why) = judge_dir(meta.uid(), meta.mode(), euid) {
            return Err(refuse(
                io::ErrorKind::PermissionDenied,
                &format!(
                    "{why} (it is owned by uid {} with mode {:04o}; anvil runs as uid {euid})",
                    meta.uid(),
                    meta.mode() & 0o7777
                ),
            ));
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
    /// after start, call it only on a writer thread.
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

/// `path` for a message, with control characters escaped: a line break in a path must not
/// start a line of its own in the operator's log.
fn shown(path: &Path) -> String {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{OpenOptionsExt, PermissionsExt, symlink};
    use std::time::Duration;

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
}
