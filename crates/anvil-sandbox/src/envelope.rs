//! The fixed set of paths and ports the process keeps access to.

use std::collections::BTreeSet;
use std::path::PathBuf;

/// What a confined process may still touch. Built once at startup by the caller, which is also
/// responsible for making paths absolute and checking that they exist: this type does no
/// filesystem access.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxEnvelope {
    /// Paths (with everything beneath them) that may be read.
    pub read_only: Vec<PathBuf>,
    /// Paths (with everything beneath them) that may be read and written.
    pub read_write: Vec<PathBuf>,
    /// TCP ports that may be bound.
    pub bind_ports: Vec<u16>,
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
            bind_ports: BTreeSet::from_iter(bind_ports).into_iter().collect(),
        }
    }
}

fn normalize(paths: Vec<PathBuf>) -> BTreeSet<PathBuf> {
    paths.iter().map(|p| p.components().collect()).collect()
}
