//! The fixed set of paths and ports the process keeps access to.

use std::collections::{BTreeMap, BTreeSet};
use std::path::PathBuf;

/// What a confined process may still touch. Built once at startup by the caller, which is also
/// responsible for making paths absolute and checking that they exist: this type does no
/// filesystem access.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxEnvelope {
    /// Paths (with everything beneath them) that may be read. An entry may be a single file.
    pub read_only: Vec<PathBuf>,
    /// Paths (with everything beneath them) that may be read and written.
    pub read_write: Vec<PathBuf>,
    /// Directories a Unix socket is made in (the admin socket). Only what making it there
    /// takes is allowed, in the directory and beneath it: listing a directory, creating a
    /// socket, creating and removing a directory (the private staging directory), removing
    /// a file (the socket replaced or left behind) and moving an entry between directories
    /// (the staged socket renamed into place). In Landlock terms: `ReadDir`, `MakeSock`,
    /// `MakeDir`, `RemoveDir`, `RemoveFile`, `Refer`. Never `ReadFile`, `WriteFile`,
    /// `Truncate`, `Execute` or making any other kind of file: the other files there can be
    /// neither read nor changed. Never `/`.
    pub socket_dirs: Vec<PathBuf>,
    /// Directories access log files are made and written in. Landlock: `WriteFile`,
    /// `MakeReg`. Never `ReadFile`, `ReadDir`, `Truncate`, `RemoveFile`, `MakeDir`,
    /// `MakeSym`, `Refer`. Landlock has no append-only right: a file here can be opened for
    /// writing at any offset, so its contents can be overwritten in place, never read,
    /// listed, deleted or renamed. Never `/`. Directories only.
    pub log_dirs: Vec<PathBuf>,
    /// Pathname Unix sockets (or directories holding them) that may be connected or sent
    /// to: the old process's admin socket in an upgrade, systemd's `NOTIFY_SOCKET`, the
    /// name service sockets. Only that is allowed (Landlock `ResolveUnix`, ABI 9): nothing
    /// there can be read, written, made or removed.
    pub connect_sockets: Vec<PathBuf>,
    /// TCP ports that may be bound (0: an ephemeral port).
    pub bind_ports: Vec<u16>,
    /// The identity (device, inode) each path had when the caller checked it. A rule is
    /// added only for the object that still has it: a path swapped since (an ancestor
    /// replaced by a link to somewhere wider) is an error naming it. Paths without an
    /// entry are not checked. Paths are expected canonical: a final symbolic link is never
    /// followed.
    pub identities: BTreeMap<PathBuf, (u64, u64)>,
}

impl SandboxEnvelope {
    /// Sorts and deduplicates, so the result does not depend on the order of the input. A path
    /// asked for both ways is kept in `read_write` only. Trailing slashes and `.` components are
    /// removed. A path beneath another listed path is kept: it may be a symlink that leads
    /// elsewhere, and only the kernel can tell. A value built field by field skips all of this,
    /// which is harmless to the rules made from it.
    pub fn new(read_only: Vec<PathBuf>, read_write: Vec<PathBuf>, bind_ports: Vec<u16>) -> Self {
        let read_write = normalize(read_write);
        let read_only = normalize(read_only);
        Self {
            read_only: read_only.difference(&read_write).cloned().collect(),
            read_write: read_write.into_iter().collect(),
            socket_dirs: Vec::new(),
            log_dirs: Vec::new(),
            connect_sockets: Vec::new(),
            identities: BTreeMap::new(),
            bind_ports: BTreeSet::from_iter(bind_ports).into_iter().collect(),
        }
    }

    /// The same envelope with `dirs` as its socket directories, sorted and deduplicated.
    /// They are kept apart from `read_only` and `read_write`: a socket directory listed
    /// there too keeps those rights as well.
    pub fn with_socket_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.socket_dirs = normalize(dirs).into_iter().collect();
        self
    }

    /// The same envelope with `dirs` as its log directories, sorted and deduplicated. They
    /// are kept apart from the other categories: a log directory that is also listed in
    /// one, or lies beneath or above a path listed in one, has those rights as well, so the
    /// caller must refuse such an overlap.
    pub fn with_log_dirs(mut self, dirs: Vec<PathBuf>) -> Self {
        self.log_dirs = normalize(dirs).into_iter().collect();
        self
    }

    /// The same envelope with `identities` (device, inode) recorded for its paths.
    pub fn with_identities(mut self, identities: BTreeMap<PathBuf, (u64, u64)>) -> Self {
        self.identities = identities;
        self
    }

    /// The same envelope with `sockets` as the Unix sockets it may connect to, sorted and
    /// deduplicated.
    pub fn with_connect_sockets(mut self, sockets: Vec<PathBuf>) -> Self {
        self.connect_sockets = normalize(sockets).into_iter().collect();
        self
    }
}

fn normalize(paths: Vec<PathBuf>) -> BTreeSet<PathBuf> {
    paths.iter().map(|p| p.components().collect()).collect()
}
