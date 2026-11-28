//! What this kernel can do, found out without changing anything about the process.

/// Confinement mechanisms the running kernel offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxSupport {
    /// The kernel's Landlock ABI, `None` when Landlock is not built in or not enabled.
    pub landlock_abi: Option<u8>,
    /// Whether seccomp filters with the kill-process action can be installed, and if not why.
    pub seccomp: SeccompSupport,
}

/// Whether this process can install a seccomp filter whose violations kill the process.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeccompSupport {
    /// The seccomp call accepts the kill-process action.
    Available,
    /// Not Linux, or a kernel without seccomp filters (the call answers ENOSYS).
    Absent,
    /// A kernel whose seccomp lacks the kill-process action (before Linux 4.14).
    NoKillProcess,
    /// The seccomp call answered EINVAL (`errno`) and `/proc/sys/kernel/seccomp/actions_avail`
    /// could not be read either (`file`), so whether the kernel has it cannot be told.
    Unreadable {
        errno: i32,
        file: std::io::ErrorKind,
    },
    /// The seccomp call answered EINVAL (`errno`), the answer of a kernel that does not know
    /// the question, although the kernel lists the kill-process action: the call is not
    /// implemented here, as under an emulator (Rosetta answers EINVAL to every seccomp
    /// operation).
    Refused { errno: i32 },
    /// The seccomp call was refused with another `errno` (EPERM, EACCES, ...): an outer
    /// filter or security policy denies seccomp on a kernel that has it. Unlike the others,
    /// this fails the start in enforce (design 5.3); best-effort warns and goes on.
    Blocked { errno: i32 },
}

impl SeccompSupport {
    /// Whether a filter can be installed.
    pub fn is_available(self) -> bool {
        self == Self::Available
    }

    /// Whether seccomp is there but denied, so enforce must not start without it.
    pub fn is_blocked(self) -> bool {
        matches!(self, Self::Blocked { .. })
    }

    /// Why seccomp cannot be used, for the operator; `None` when it can.
    pub fn reason(self) -> Option<String> {
        Some(match self {
            Self::Available => return None,
            Self::Absent if cfg!(target_os = "linux") => {
                "seccomp not supported by this kernel".to_owned()
            }
            Self::Absent => "not Linux".to_owned(),
            Self::NoKillProcess => {
                "this kernel's seccomp has no kill-process action (Linux 4.14 or later has it)"
                    .to_owned()
            }
            Self::Unreadable { errno, file } => format!(
                "seccomp support cannot be determined: /proc/sys/kernel/seccomp/actions_avail \
                 is unreadable ({file}) and the seccomp call answered errno {errno}"
            ),
            Self::Refused { errno } => format!(
                "the seccomp call refuses filters here (errno {errno}) although the kernel \
                 lists kill_process: not implemented here, as under an emulator (Rosetta, \
                 qemu-user)"
            ),
            Self::Blocked { errno } => format!(
                "the seccomp call is refused (errno {errno}) on a kernel that has seccomp: an \
                 outer filter or security policy denies it"
            ),
        })
    }
}

/// Probes the kernel. Informational only: it restricts nothing, installs no filter and leaves
/// `no_new_privs` as it was.
pub fn detect() -> SandboxSupport {
    #[cfg(target_os = "linux")]
    {
        SandboxSupport {
            landlock_abi: landlock_abi(),
            seccomp: seccomp_support(
                seccomp_call_offers_kill_process(),
                std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail"),
            ),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        SandboxSupport {
            landlock_abi: None,
            seccomp: SeccompSupport::Absent,
        }
    }
}

/// `call` is the seccomp call's answer to "is the kill-process action available" (`Err`
/// holds its errno), `file` the content of `/proc/sys/kernel/seccomp/actions_avail`. The
/// call is what installing a filter will meet, so it decides; the file explains a refusal.
#[cfg(any(target_os = "linux", test))]
fn seccomp_support(call: Result<(), i32>, file: std::io::Result<String>) -> SeccompSupport {
    const ENOSYS: i32 = 38;
    const EOPNOTSUPP: i32 = 95;
    const EINVAL: i32 = 22;
    let Err(errno) = call else {
        return SeccompSupport::Available;
    };
    match (errno, file) {
        (ENOSYS, _) => SeccompSupport::Absent,
        (EOPNOTSUPP, _) => SeccompSupport::NoKillProcess,
        // Only EINVAL means "not implemented here"; any other refusal is a denial.
        (e, _) if e != EINVAL => SeccompSupport::Blocked { errno },
        (_, Ok(actions)) if offers_kill_process(&actions) => SeccompSupport::Refused { errno },
        // Readable without kill_process: a kernel before 4.14.
        (_, Ok(_)) => SeccompSupport::NoKillProcess,
        // Absent from a visible /proc/sys/kernel while the call does not know the question
        // (EINVAL): also a kernel before 4.14, which had neither.
        (_, Err(e)) if e.kind() == std::io::ErrorKind::NotFound && kernel_sysctl_visible() => {
            SeccompSupport::NoKillProcess
        }
        (_, Err(e)) => SeccompSupport::Unreadable {
            errno,
            file: e.kind(),
        },
    }
}

/// Whether `/proc/sys/kernel` can be seen at all, so that a missing `actions_avail` in it
/// means the kernel lacks the file rather than a hidden `/proc/sys`.
#[cfg(any(target_os = "linux", test))]
fn kernel_sysctl_visible() -> bool {
    std::path::Path::new("/proc/sys/kernel/ostype").exists()
}

/// Asks the seccomp call itself whether the kill-process action is available
/// (`SECCOMP_GET_ACTION_AVAIL`, Linux 4.14). This installs nothing and changes no state.
/// Unlike `actions_avail`, it also sees an emulator that refuses seccomp: Rosetta answers
/// EINVAL to every seccomp operation while the host kernel's file lists every action.
#[cfg(target_os = "linux")]
#[allow(unsafe_code)]
fn seccomp_call_offers_kill_process() -> Result<(), i32> {
    let action: u32 = libc::SECCOMP_RET_KILL_PROCESS;
    // SAFETY: SECCOMP_GET_ACTION_AVAIL with flags 0 only reads one u32 through the third
    // argument and changes no process state; `action` is a live, aligned u32 that outlives
    // the call, and the other arguments are plain integers.
    let rc = unsafe {
        libc::syscall(
            libc::SYS_seccomp,
            libc::SECCOMP_GET_ACTION_AVAIL,
            0,
            &action as *const u32,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error().raw_os_error().unwrap_or(0))
    }
}

#[cfg(target_os = "linux")]
fn landlock_abi() -> Option<u8> {
    use ::landlock::{LandlockStatus, RestrictSelf};

    // With no flag set and `no_new_privs` off, `apply` makes no system call beyond the version
    // query, so nothing is restricted. The crate's default would set `no_new_privs`.
    let status = RestrictSelf::default().no_new_privs(false).apply().ok()?;
    match status.landlock {
        LandlockStatus::Available {
            effective_abi,
            kernel_abi,
        } => {
            // `kernel_abi` is set only when the kernel is newer than the crate knows.
            let abi = kernel_abi.unwrap_or(effective_abi as i32);
            Some(u8::try_from(abi).unwrap_or(u8::MAX))
        }
        _ => None,
    }
}

/// `actions` is the content of `/proc/sys/kernel/seccomp/actions_avail`.
#[cfg(any(target_os = "linux", test))]
fn offers_kill_process(actions: &str) -> bool {
    actions.split_whitespace().any(|a| a == "kill_process")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kill_process_action_is_required() {
        assert!(offers_kill_process(
            "kill_process kill_thread trap errno user_notif trace log allow\n"
        ));
        assert!(!offers_kill_process("kill_thread trap errno allow\n"));
        assert!(!offers_kill_process("kill trap errno allow\n"));
        assert!(!offers_kill_process(""));
    }

    #[test]
    #[cfg_attr(target_os = "linux", ignore = "non-Linux only")]
    fn nothing_is_supported_off_linux() {
        assert_eq!(
            detect(),
            SandboxSupport {
                landlock_abi: None,
                seccomp: SeccompSupport::Absent
            }
        );
        assert_eq!(SeccompSupport::Absent.reason().unwrap(), "not Linux");
    }

    /// Regression (Task 1 minor): an unreadable `actions_avail` was reported as "not
    /// supported by this kernel". Each answer of the call and state of the file gets its
    /// own reason, and only an accepting call means available.
    #[test]
    fn each_seccomp_answer_has_its_own_reason() {
        use std::io::{Error, ErrorKind};
        let all = || Ok("kill_process kill_thread trap errno log allow".to_owned());
        let hidden = || Err(Error::from(ErrorKind::PermissionDenied));
        assert_eq!(seccomp_support(Ok(()), hidden()), SeccompSupport::Available);
        assert_eq!(seccomp_support(Err(38), all()), SeccompSupport::Absent);
        assert_eq!(
            seccomp_support(Err(95), all()),
            SeccompSupport::NoKillProcess
        );
        assert_eq!(
            seccomp_support(Err(22), all()),
            SeccompSupport::Refused { errno: 22 }
        );
        assert_eq!(
            seccomp_support(Err(22), Ok("kill_thread trap errno allow".to_owned())),
            SeccompSupport::NoKillProcess
        );
        let unreadable = seccomp_support(Err(22), hidden());
        assert_eq!(
            unreadable,
            SeccompSupport::Unreadable {
                errno: 22,
                file: ErrorKind::PermissionDenied
            }
        );
        let why = unreadable.reason().unwrap();
        assert!(why.contains("actions_avail is unreadable"), "{why}");
        assert!(!why.contains("not supported"), "{why}");
        let refused = SeccompSupport::Refused { errno: 22 }.reason().unwrap();
        assert!(refused.contains("emulator"), "{refused}");
        // Regression: an outer filter's EPERM or EACCES taken as "not supported" (skipped
        // even in enforce), whatever the file says.
        for (errno, file) in [(1, all()), (13, all()), (1, hidden()), (13, hidden())] {
            let s = seccomp_support(Err(errno), file);
            assert_eq!(s, SeccompSupport::Blocked { errno });
            assert!(s.is_blocked());
            assert!(s.reason().unwrap().contains("outer filter"));
        }
        assert!(!SeccompSupport::Refused { errno: 22 }.is_blocked());
        assert_eq!(SeccompSupport::Available.reason(), None);
    }

    /// The lines of this thread's status that confinement would change. `no_new_privs`, seccomp
    /// and capabilities are per thread, so `/proc/self` (the main thread) would not show them.
    #[cfg(target_os = "linux")]
    fn confinement_state() -> Vec<String> {
        let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
        let lines: Vec<String> = status
            .lines()
            .filter(|l| {
                l.starts_with("NoNewPrivs") || l.starts_with("Seccomp") || l.starts_with("Cap")
            })
            .map(str::to_owned)
            .collect();
        assert!(lines.iter().any(|l| l.starts_with("NoNewPrivs")));
        lines
    }

    /// Fails if `detect` changes process state, for example by letting the Landlock probe set
    /// `no_new_privs` (the crate's default).
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only: reads /proc")]
    fn detect_is_read_only_and_never_panics() {
        #[cfg(target_os = "linux")]
        {
            // A fresh thread, so no other test has touched its state.
            std::thread::spawn(|| {
                let before = confinement_state();
                let first = detect();
                for _ in 0..100 {
                    assert_eq!(detect(), first);
                }
                assert_eq!(confinement_state(), before);
                // Nothing was restricted: an ordinary read still works.
                std::fs::read_to_string("/etc/passwd").unwrap();
            })
            .join()
            .unwrap();
        }
    }

    /// Checked against a second, independent question to the kernel: whether it accepts a ruleset
    /// that handles a given access. Fails if the probe reports a wrong ABI or none at all.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only: asks the kernel")]
    fn detected_landlock_abi_matches_what_the_kernel_accepts() {
        #[cfg(target_os = "linux")]
        {
            use ::landlock::{AccessFs, AccessNet, CompatLevel, Compatible, Ruleset, RulesetAttr};

            let hard = || Ruleset::default().set_compatibility(CompatLevel::HardRequirement);
            // Refer arrived in ABI 2, BindTcp in ABI 4. Creating a ruleset restricts nothing.
            let refer = hard()
                .handle_access(AccessFs::Refer)
                .and_then(|r| r.create())
                .is_ok();
            let bind = hard()
                .handle_access(AccessNet::BindTcp)
                .and_then(|r| r.create())
                .is_ok();
            let abi = detect().landlock_abi;
            println!("detected: {:?}", detect());
            assert_eq!(abi >= Some(2), refer, "{abi:?}");
            assert_eq!(abi >= Some(4), bind, "{abi:?}");
        }
    }

    /// Fails if seccomp is reported absent where a filter can be installed (it would be
    /// skipped), or present where it cannot. Checked by installing one for real on a thread
    /// of its own (filters and `no_new_privs` are per thread): it allows every call of the
    /// native architecture.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only: asks the kernel")]
    fn detected_seccomp_matches_the_kernel() {
        #[cfg(target_os = "linux")]
        {
            use seccompiler::{BpfProgram, SeccompAction, SeccompFilter};
            let detected = detect().seccomp;
            println!("detected seccomp: {detected:?}");
            let installed = std::thread::spawn(|| {
                let filter = SeccompFilter::new(
                    Default::default(),
                    SeccompAction::Allow,
                    SeccompAction::KillThread,
                    std::env::consts::ARCH.try_into().unwrap(),
                )
                .unwrap();
                let program: BpfProgram = filter.try_into().unwrap();
                seccompiler::apply_filter(&program).is_ok()
            })
            .join()
            .unwrap();
            assert_eq!(detected.is_available(), installed, "{detected:?}");
        }
    }
}
