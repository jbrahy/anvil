//! What this kernel can do, found out without changing anything about the process.

/// Confinement mechanisms the running kernel offers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SandboxSupport {
    /// The kernel's Landlock ABI, `None` when Landlock is not built in or not enabled.
    pub landlock_abi: Option<u8>,
    /// Whether seccomp filters with the kill-process action can be installed.
    pub seccomp: bool,
}

/// Probes the kernel. Informational only: it restricts nothing, installs no filter and leaves
/// `no_new_privs` as it was.
pub fn detect() -> SandboxSupport {
    #[cfg(target_os = "linux")]
    {
        SandboxSupport {
            landlock_abi: landlock_abi(),
            // The file is absent when the kernel lacks seccomp filters. A system that hides it
            // gets seccomp reported absent, and so skipped with a reason.
            seccomp: std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail")
                .is_ok_and(|actions| offers_kill_process(&actions)),
        }
    }
    #[cfg(not(target_os = "linux"))]
    {
        SandboxSupport {
            landlock_abi: None,
            seccomp: false,
        }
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
                seccomp: false
            }
        );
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

    /// Fails if seccomp is reported absent on a kernel that has it (it would be skipped), or
    /// present on one that lacks it.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only: reads /proc")]
    fn detected_seccomp_matches_the_kernel() {
        #[cfg(target_os = "linux")]
        {
            let status = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let actions = std::fs::read_to_string("/proc/sys/kernel/seccomp/actions_avail");
            let expected = status.lines().any(|l| l.starts_with("Seccomp:"))
                && actions.is_ok_and(|a| a.split_whitespace().any(|w| w == "kill_process"));
            assert_eq!(detect().seccomp, expected);
        }
    }
}
