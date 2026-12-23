//! Landlock filesystem and TCP bind confinement, built from a [`SandboxEnvelope`].
//!
//! Every filesystem right the kernel's Landlock ABI knows is handled (denied unless a rule
//! grants it), and from ABI 4 TCP bind is handled too. What each envelope category grants:
//!
//! | Category | Directory | Single file |
//! |---|---|---|
//! | `read_only` | `ReadFile`, `ReadDir` | `ReadFile` |
//! | `read_write` | `ReadFile`, `ReadDir`, `WriteFile`, `Truncate`, `MakeReg`, `MakeDir`, `MakeSym`, `RemoveFile`, `RemoveDir`, `Refer` | `ReadFile`, `WriteFile`, `Truncate` |
//! | `socket_dirs` | `ReadDir`, `MakeSock`, `MakeDir`, `RemoveDir`, `RemoveFile`, `Refer` | refused |
//! | `log_dirs` | `WriteFile`, `MakeReg` | refused |
//! | `connect_sockets` | `ResolveUnix` | `ResolveUnix` |
//! | `bind_ports` | `BindTcp` on each port (0: an ephemeral port) | |
//!
//! Never granted: `Execute` (anvil starts no program; loading a shared library maps it,
//! which Landlock does not check), `MakeChar`, `MakeBlock`, `MakeFifo`, `IoctlDev` (no
//! device is opened for an ioctl after startup) and `ConnectTcp` (not even handled:
//! upstreams, ACME, DNS and the click server connect to arbitrary ports). Scopes (abstract
//! Unix sockets, signals) are not used: an abstract `NOTIFY_SOCKET` and the upgrade's
//! `kill(old, 0)` reach outside the domain.

use crate::SandboxEnvelope;

/// What the kernel's Landlock ABI `abi` (2 or later) leaves unrestricted that a newer one
/// would restrict, one phrase each; empty when nothing is missing.
pub(crate) fn unrestricted(abi: u8) -> Vec<String> {
    let mut out = Vec::new();
    for (since, what) in [
        (3, "truncating files"),
        (4, "binding TCP ports"),
        (5, "device ioctls"),
        (9, "connecting to Unix sockets"),
    ] {
        if abi < since {
            out.push(format!("{what} (ABI {since})"));
        }
    }
    if abi > KNOWN_ABI {
        out.push(format!(
            "rights added after ABI {KNOWN_ABI}, which this build does not know"
        ));
    }
    out
}

/// The newest Landlock ABI the `landlock` crate in this build knows.
pub(crate) const KNOWN_ABI: u8 = 10;

/// The partial-support note for `abi`, `None` when the ABI restricts everything this build
/// would.
pub(crate) fn partial_note(abi: u8) -> Option<String> {
    let missing = unrestricted(abi);
    (!missing.is_empty()).then(|| {
        format!(
            "Landlock ABI {abi} leaves unrestricted: {}",
            missing.join(", ")
        )
    })
}

/// Confines the calling thread (and every thread it creates later) to `envelope` with the
/// rights of Landlock ABI `abi`, and sets `no_new_privs`. A path that no longer exists gets
/// no rule (so it stays denied); any other failure names the path. Returns the
/// partial-support note.
#[cfg(target_os = "linux")]
pub(crate) fn apply_landlock(
    envelope: &SandboxEnvelope,
    abi: u8,
) -> Result<Option<String>, String> {
    linux::apply(envelope, abi)?;
    Ok(partial_note(abi))
}

#[cfg(not(target_os = "linux"))]
pub(crate) fn apply_landlock(
    _envelope: &SandboxEnvelope,
    _abi: u8,
) -> Result<Option<String>, String> {
    Err("not Linux".to_owned())
}

#[cfg(target_os = "linux")]
pub(crate) mod linux {
    use super::SandboxEnvelope;
    use landlock::{
        ABI, Access, AccessFs, AccessNet, BitFlags, CompatLevel, Compatible, NetPort, PathBeneath,
        Ruleset, RulesetAttr, RulesetCreated, RulesetCreatedAttr, RulesetStatus, make_bitflags,
    };
    use std::io;
    use std::os::fd::OwnedFd;
    use std::path::Path;

    /// Rights that make sense on a file that is not a directory.
    const FILE_RIGHTS: BitFlags<AccessFs> = make_bitflags!(AccessFs::{
        ReadFile | WriteFile | Execute | Truncate | IoctlDev | ResolveUnix
    });

    pub(crate) const READ: BitFlags<AccessFs> = make_bitflags!(AccessFs::{ReadFile | ReadDir});

    /// What the ACME store's writes take: files written (`std::fs::write` truncates),
    /// version directories made and pruned, the `versions/<dir>/current` symlink swapped,
    /// and the `certs/<dir>` symlink made in `versions/<dir>/` and renamed into `certs/` (a
    /// rename between directories, on a directory's first write or its migration).
    pub(crate) const READ_WRITE: BitFlags<AccessFs> = make_bitflags!(AccessFs::{
        ReadFile | ReadDir | WriteFile | Truncate | MakeReg | MakeDir | MakeSym
            | RemoveFile | RemoveDir | Refer
    });

    /// As documented on `SandboxEnvelope::socket_dirs`.
    pub(crate) const SOCKET_DIR: BitFlags<AccessFs> = make_bitflags!(AccessFs::{
        ReadDir | MakeSock | MakeDir | RemoveDir | RemoveFile | Refer
    });

    /// As documented on `SandboxEnvelope::log_dirs`: a log file made and written, nothing
    /// else. No `Truncate`, so from ABI 3 a file there cannot be emptied either.
    pub(crate) const LOG_DIR: BitFlags<AccessFs> = make_bitflags!(AccessFs::{WriteFile | MakeReg});

    pub(crate) const CONNECT: BitFlags<AccessFs> = make_bitflags!(AccessFs::{ResolveUnix});

    /// The filesystem rights handled for `abi`: all the ABI knows. Asked for as a hard
    /// requirement, so the kernel either takes every one or creating the ruleset fails.
    pub(crate) fn handled_fs(abi: u8) -> BitFlags<AccessFs> {
        AccessFs::from_all(ABI::from(i32::from(abi)))
    }

    /// `wanted` as a rule may carry it: within the handled rights, and only file rights on
    /// a file that is not a directory. Possibly empty.
    pub(crate) fn rule_rights(
        wanted: BitFlags<AccessFs>,
        handled: BitFlags<AccessFs>,
        is_dir: bool,
    ) -> BitFlags<AccessFs> {
        let rights = wanted & handled;
        if is_dir { rights } else { rights & FILE_RIGHTS }
    }

    /// An `O_PATH` descriptor for `path`, opened without following a final symbolic link
    /// (envelope paths are canonical), and whether it is a directory; `None` when the path
    /// does not exist (any more). `expected` is the identity (device, inode) the path had
    /// when the envelope was built: anything else in its place now is an error, so a
    /// granted directory swapped for a link to somewhere wider is never granted.
    fn open(path: &Path, expected: Option<(u64, u64)>) -> Result<Option<(OwnedFd, bool)>, String> {
        use rustix::fs::{FileType, Mode, OFlags};
        let fail = |e: rustix::io::Errno| format!("{}: {}", path.display(), io::Error::from(e));
        let flags = OFlags::PATH | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let fd = match rustix::fs::open(path, flags, Mode::empty()) {
            Ok(fd) => fd,
            Err(rustix::io::Errno::NOENT) => return Ok(None),
            Err(e) => return Err(fail(e)),
        };
        // What was opened, not what the path names now.
        let st = rustix::fs::fstat(&fd).map_err(fail)?;
        let kind = FileType::from_raw_mode(st.st_mode);
        if kind == FileType::Symlink {
            return Err(format!(
                "{}: is a symbolic link, the sandbox grants only resolved paths",
                path.display()
            ));
        }
        let found = (st.st_dev, st.st_ino);
        if let Some(want) = expected
            && want != found
        {
            return Err(format!(
                "{}: is not the file or directory it was when the sandbox envelope was built \
                 (replaced meanwhile); start again",
                path.display()
            ));
        }
        Ok(Some((fd, kind == FileType::Directory)))
    }

    fn add(
        ruleset: RulesetCreated,
        envelope: &SandboxEnvelope,
        path: &Path,
        wanted: BitFlags<AccessFs>,
        handled: BitFlags<AccessFs>,
        files_too: bool,
    ) -> Result<RulesetCreated, String> {
        let Some((fd, is_dir)) = open(path, envelope.identities.get(path).copied())? else {
            return Ok(ruleset);
        };
        if !is_dir && !files_too {
            return Err(format!("{}: not a directory", path.display()));
        }
        let rights = rule_rights(wanted, handled, is_dir);
        if rights.is_empty() {
            // Nothing this kernel handles is granted here (ResolveUnix below ABI 9).
            return Ok(ruleset);
        }
        ruleset
            .add_rule(PathBeneath::new(fd, rights).set_compatibility(CompatLevel::HardRequirement))
            .map_err(|e| format!("{}: {e}", path.display()))
    }

    pub(crate) fn apply(envelope: &SandboxEnvelope, abi: u8) -> Result<(), String> {
        let handled = handled_fs(abi);
        let mut ruleset = Ruleset::default()
            .set_compatibility(CompatLevel::HardRequirement)
            .handle_access(handled)
            .map_err(|e| e.to_string())?;
        let net = abi >= 4;
        if net {
            ruleset = ruleset
                .handle_access(AccessNet::BindTcp)
                .map_err(|e| e.to_string())?;
        }
        let mut created = ruleset.create().map_err(|e| e.to_string())?;
        for p in &envelope.read_only {
            created = add(created, envelope, p, READ, handled, true)?;
        }
        for p in &envelope.read_write {
            created = add(created, envelope, p, READ_WRITE, handled, true)?;
        }
        for p in &envelope.socket_dirs {
            created = add(created, envelope, p, SOCKET_DIR, handled, false)?;
        }
        for p in &envelope.log_dirs {
            created = add(created, envelope, p, LOG_DIR, handled, false)?;
        }
        for p in &envelope.connect_sockets {
            created = add(created, envelope, p, CONNECT, handled, true)?;
        }
        if net {
            for &port in &envelope.bind_ports {
                created = created
                    .add_rule(
                        NetPort::new(port, AccessNet::BindTcp)
                            .set_compatibility(CompatLevel::HardRequirement),
                    )
                    .map_err(|e| format!("TCP port {port}: {e}"))?;
            }
        }
        let status = created
            .no_new_privs(true)
            .restrict_self()
            .map_err(|e| e.to_string())?;
        if status.ruleset != RulesetStatus::FullyEnforced {
            return Err(format!("the ruleset is {:?}", status.ruleset));
        }
        if !status.no_new_privs {
            return Err("no_new_privs was not set".to_owned());
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn partial_notes_name_what_each_abi_lacks() {
        let two = partial_note(2).unwrap();
        assert!(two.contains("truncating files (ABI 3)"), "{two}");
        assert!(two.contains("binding TCP ports (ABI 4)"), "{two}");
        let three = partial_note(3).unwrap();
        assert!(!three.contains("truncating"), "{three}");
        assert!(three.contains("binding TCP ports"), "{three}");
        let eight = partial_note(8).unwrap();
        assert!(!eight.contains("TCP"), "{eight}");
        assert!(eight.contains("Unix sockets"), "{eight}");
        assert_eq!(partial_note(KNOWN_ABI), None);
        assert!(
            partial_note(KNOWN_ABI + 1)
                .unwrap()
                .contains("does not know")
        );
    }

    /// Regression: a category given more (or other) rights than documented, a file rule
    /// carrying directory rights (the kernel rejects it), or rights the ABI does not handle.
    #[cfg(target_os = "linux")]
    #[test]
    fn rights_per_category_are_exact() {
        use ::landlock::{AccessFs, AccessFs::*, BitFlags, make_bitflags};
        use linux::*;
        let all = handled_fs(KNOWN_ABI);
        assert_eq!(
            rule_rights(READ, all, true),
            make_bitflags!(AccessFs::{ReadFile | ReadDir})
        );
        assert_eq!(rule_rights(READ, all, false), BitFlags::from(ReadFile));
        assert_eq!(
            rule_rights(READ_WRITE, all, false),
            make_bitflags!(AccessFs::{ReadFile | WriteFile | Truncate})
        );
        for denied in [
            Execute,
            MakeChar,
            MakeBlock,
            MakeFifo,
            MakeSock,
            IoctlDev,
            ResolveUnix,
        ] {
            assert!(!READ_WRITE.contains(denied), "{denied:?}");
            assert!(!READ.contains(denied), "{denied:?}");
        }
        assert_eq!(
            SOCKET_DIR,
            make_bitflags!(AccessFs::{ReadDir | MakeSock | MakeDir | RemoveDir | RemoveFile | Refer})
        );
        // The log directory: two rights, at every ABI (both exist since ABI 1).
        assert_eq!(LOG_DIR, make_bitflags!(AccessFs::{WriteFile | MakeReg}));
        for abi in [2, 3, KNOWN_ABI] {
            assert_eq!(rule_rights(LOG_DIR, handled_fs(abi), true), LOG_DIR);
        }
        assert_eq!(
            rule_rights(CONNECT, all, false),
            BitFlags::from(ResolveUnix)
        );
        // Below ABI 3 truncation is not handled, so a rule must not carry it.
        assert!(!rule_rights(READ_WRITE, handled_fs(2), true).contains(Truncate));
        assert!(rule_rights(CONNECT, handled_fs(8), false).is_empty());
    }

    /// Regression: fewer rights handled than the kernel's ABI offers (for example a fixed
    /// older ABI, or best-effort negotiation dropping some), which leaves them unrestricted.
    #[cfg(target_os = "linux")]
    #[test]
    fn every_right_of_the_abi_is_handled() {
        use ::landlock::{ABI, Access, AccessFs};
        use linux::handled_fs;
        for abi in 1..=KNOWN_ABI {
            assert_eq!(
                handled_fs(abi),
                AccessFs::from_all(ABI::from(i32::from(abi))),
                "ABI {abi}"
            );
        }
        assert!(handled_fs(3).contains(AccessFs::Truncate));
        assert!(handled_fs(5).contains(AccessFs::IoctlDev));
        assert!(handled_fs(9).contains(AccessFs::ResolveUnix));
        assert_eq!(handled_fs(KNOWN_ABI + 5), handled_fs(KNOWN_ABI));
    }
}
