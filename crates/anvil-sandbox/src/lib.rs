//! Process confinement for anvil: a fixed filesystem and port envelope applied once at startup.

use std::fmt;

mod caps;
mod detect;
mod envelope;
mod landlock;
mod seccomp;

pub use caps::drop_capabilities;
pub use detect::{SandboxSupport, SeccompSupport, detect};
pub use envelope::SandboxEnvelope;

/// Files name resolution reads after startup, when present: `getaddrinfo`'s own and the
/// dynamic loader's cache (NSS modules are loaded on first lookup).
pub const RESOLVER_FILES: &[&str] = &[
    "/etc/resolv.conf",
    "/etc/hosts",
    "/etc/nsswitch.conf",
    "/etc/host.conf",
    "/etc/gai.conf",
    "/etc/ld.so.cache",
];

/// Directories name resolution reads after startup, when present: the NSS modules the C
/// library loads on its first lookup, and systemd-resolved's files (`/etc/resolv.conf`
/// often links there, and the file is replaced, not rewritten).
pub const RESOLVER_DIRS: &[&str] = &[
    "/lib",
    "/lib64",
    "/usr/lib",
    "/usr/lib64",
    "/run/systemd/resolve",
];

/// How strictly to confine the process.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum SandboxMode {
    /// Apply what the platform supports; fail if a supported mechanism cannot be applied.
    #[default]
    Enforce,
    /// Apply what can be applied and report the rest as skipped.
    BestEffort,
    /// Apply nothing.
    Off,
}

/// A confinement mechanism.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SandboxCapability {
    Landlock,
    Seccomp,
}

impl fmt::Display for SandboxCapability {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Landlock => "Landlock",
            Self::Seccomp => "seccomp",
        })
    }
}

/// What [`apply`] did.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SandboxReport {
    /// Mechanisms now confining the process.
    pub applied: Vec<SandboxCapability>,
    /// Mechanisms not confining the process, each with the reason, for the operator.
    pub skipped: Vec<(SandboxCapability, String)>,
    /// Mechanisms in `applied` that this kernel supports only in part, each with what is
    /// left unrestricted (Landlock below ABI 4: TCP bind, so ports are not confined).
    pub partial: Vec<(SandboxCapability, String)>,
    /// Mechanisms in `applied` whose rules have not been run under a real kernel of this
    /// architecture (seccomp on x86_64), each with what that means for the operator.
    pub unverified: Vec<(SandboxCapability, String)>,
    /// How many system calls the seccomp allowlist lets through (0 when not applied).
    pub seccomp_syscalls: usize,
}

/// Why the process could not be confined.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum SandboxError {
    /// The change acts on the calling thread only and the process does not have exactly one.
    MultipleThreads { threads: usize },
    /// The number of threads could not be determined.
    ThreadCountUnavailable { reason: String },
    /// A mechanism the platform supports failed to apply.
    Apply {
        capability: SandboxCapability,
        reason: String,
    },
    /// Capabilities could not be dropped.
    CapabilityDrop { reason: String },
}

impl fmt::Display for SandboxError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MultipleThreads { threads } => write!(
                f,
                "sandbox: the process has {threads} threads, confinement must be applied while it has one"
            ),
            Self::ThreadCountUnavailable { reason } => {
                write!(f, "sandbox: cannot count the process's threads: {reason}")
            }
            Self::Apply { capability, reason } => {
                write!(f, "sandbox: cannot apply {capability}: {reason}")
            }
            Self::CapabilityDrop { reason } => {
                write!(f, "sandbox: cannot drop capabilities: {reason}")
            }
        }
    }
}

impl std::error::Error for SandboxError {}

/// What `apply` asks of the system. Private on purpose: a caller must not be able to substitute
/// its own answer for the thread count.
trait Platform {
    fn support(&self) -> SandboxSupport;
    fn thread_count(&self) -> std::io::Result<usize>;
    /// Whether applying `capability` confines every thread of the process, not only the caller.
    fn covers_all_threads(&self, capability: SandboxCapability) -> bool;
    /// Confines the process with Landlock ABI `abi` (2 or later); the partial-support note.
    fn landlock(&self, envelope: &SandboxEnvelope, abi: u8) -> Result<Option<String>, String>;
    /// Installs the seccomp filters (the one answering ENOSYS, then the allowlist).
    fn seccomp(&self) -> Result<seccomp::Installed, String>;
}

struct Host;

impl Platform for Host {
    fn support(&self) -> SandboxSupport {
        detect()
    }

    fn thread_count(&self) -> std::io::Result<usize> {
        let mut threads = 0;
        for task in std::fs::read_dir("/proc/self/task")? {
            task?;
            threads += 1;
        }
        Ok(threads)
    }

    fn covers_all_threads(&self, _capability: SandboxCapability) -> bool {
        false
    }

    fn landlock(&self, envelope: &SandboxEnvelope, abi: u8) -> Result<Option<String>, String> {
        landlock::apply_landlock(envelope, abi)
    }

    fn seccomp(&self) -> Result<seccomp::Installed, String> {
        seccomp::apply_seccomp()
    }
}

/// Confines the process to `envelope` with what the kernel supports, and reports what was and
/// was not applied. A mechanism the platform lacks is never an error, in any mode.
///
/// # Calling contract
///
/// Call this once, at startup, **while the process has exactly one thread**: before an async
/// runtime or any other thread is created, and after everything that needs wider access has been
/// opened. Confinement acts on the calling thread and is inherited by threads created later;
/// threads that already exist would stay unconfined. Never call it from a task or worker of a
/// multi-threaded runtime.
///
/// This is checked. The thread count is read from `/proc/self/task`. If it is not one, or cannot
/// be read, and a mechanism to be applied does not cover all threads, nothing is applied:
/// [`SandboxMode::Enforce`] returns an error and [`SandboxMode::BestEffort`] reports every
/// supported mechanism as skipped. [`SandboxMode::Off`] does nothing and reports nothing.
///
/// Capabilities are not touched here, see [`drop_capabilities`].
///
/// Landlock (ABI 2 or later) handles every filesystem right the kernel's ABI knows and,
/// from ABI 4, TCP bind: only what `envelope` grants stays allowed, and `no_new_privs` is
/// set. Below ABI 4 it is applied with ports unconfined, listed in
/// [`SandboxReport::partial`]. A rule or the restriction failing is an error in
/// [`SandboxMode::Enforce`] (naming the path) and skips Landlock in
/// [`SandboxMode::BestEffort`]; a path that no longer exists gets no rule.
///
/// Seccomp comes last, after Landlock: a per-architecture allowlist of the system calls anvil
/// makes once confined, where any other call (or one from another ABI) kills the process with
/// SIGSYS, logged by the kernel as audit type 1326 with the call's number. `clone3` answers
/// ENOSYS so that glibc creates threads with `clone`, allowed only with `CLONE_THREAD`; no
/// process can be started. An architecture without a list is skipped, never half applied;
/// one whose list no kernel of it has run is named in [`SandboxReport::unverified`]. After
/// this, the process cannot confine itself again (Landlock and seccomp calls are killed), so
/// a second call must be [`apply_with`] in [`SandboxMode::Off`].
pub fn apply(envelope: &SandboxEnvelope, mode: SandboxMode) -> Result<SandboxReport, SandboxError> {
    apply_on(&Host, envelope, mode)
}

/// [`apply`] with `support` as found by a [`detect`] the caller ran earlier, so nothing is
/// probed once capabilities are gone (and a later seccomp filter need not allow the probes).
/// The thread count is still read from the system. Passing less than the kernel offers only
/// applies less: a lower Landlock ABI restricts the rights of that ABI (reported as partial),
/// `None` skips it.
pub fn apply_with(
    envelope: &SandboxEnvelope,
    mode: SandboxMode,
    support: SandboxSupport,
) -> Result<SandboxReport, SandboxError> {
    apply_on(&Detected(support), envelope, mode)
}

/// The host, with support as detected before.
struct Detected(SandboxSupport);

impl Platform for Detected {
    fn support(&self) -> SandboxSupport {
        self.0
    }

    fn thread_count(&self) -> std::io::Result<usize> {
        Host.thread_count()
    }

    fn covers_all_threads(&self, capability: SandboxCapability) -> bool {
        Host.covers_all_threads(capability)
    }

    fn landlock(&self, envelope: &SandboxEnvelope, abi: u8) -> Result<Option<String>, String> {
        Host.landlock(envelope, abi)
    }

    fn seccomp(&self) -> Result<seccomp::Installed, String> {
        Host.seccomp()
    }
}

/// What [`apply_with`] would report for `mode` on a host with `support`, **applying
/// nothing**: no ruleset, no filter, no `no_new_privs`, no thread requirement. For showing
/// an operator what a start would do. The decisions (what is skipped and why, what is
/// partial or unverified, a blocked seccomp failing enforce) are the ones [`apply_with`]
/// makes; a rule or filter the kernel would refuse cannot be foreseen.
pub fn preview(
    envelope: &SandboxEnvelope,
    mode: SandboxMode,
    support: SandboxSupport,
) -> Result<SandboxReport, SandboxError> {
    apply_on(&DryRun(support), envelope, mode)
}

/// A host on which every mechanism `support` offers succeeds and nothing happens.
struct DryRun(SandboxSupport);

impl Platform for DryRun {
    fn support(&self) -> SandboxSupport {
        self.0
    }

    fn thread_count(&self) -> std::io::Result<usize> {
        Ok(1)
    }

    fn covers_all_threads(&self, _capability: SandboxCapability) -> bool {
        false
    }

    fn landlock(&self, _envelope: &SandboxEnvelope, abi: u8) -> Result<Option<String>, String> {
        Ok(landlock::partial_note(abi))
    }

    fn seccomp(&self) -> Result<seccomp::Installed, String> {
        seccomp::planned()
    }
}

fn apply_on(
    platform: &dyn Platform,
    envelope: &SandboxEnvelope,
    mode: SandboxMode,
) -> Result<SandboxReport, SandboxError> {
    let mut report = SandboxReport::default();
    if mode == SandboxMode::Off {
        return Ok(report);
    }
    let support = platform.support();
    // Seccomp present but denied (an outer filter or policy) is a failure in enforce, found
    // before anything is applied; best-effort reports it skipped with the reason below.
    if mode == SandboxMode::Enforce && support.seccomp.is_blocked() {
        return Err(SandboxError::Apply {
            capability: SandboxCapability::Seccomp,
            reason: support.seccomp.reason().unwrap_or_default(),
        });
    }
    let mut supported = Vec::new();
    for capability in [SandboxCapability::Landlock, SandboxCapability::Seccomp] {
        match unsupported(capability, support) {
            Some(reason) => report.skipped.push((capability, reason)),
            None => supported.push(capability),
        }
    }
    // Checked before anything is applied, so a refusal never leaves the process half confined.
    if supported.iter().any(|c| !platform.covers_all_threads(*c))
        && let Err(error) = require_single_thread(platform)
    {
        if mode == SandboxMode::Enforce {
            return Err(error);
        }
        let reason = error.to_string();
        report
            .skipped
            .extend(supported.into_iter().map(|c| (c, reason.clone())));
        return Ok(report);
    }
    // Landlock first, then seccomp: the allowlist then need not allow the Landlock calls,
    // nor `seccomp` itself.
    for capability in supported {
        let outcome = match capability {
            SandboxCapability::Landlock => {
                let abi = support.landlock_abi.expect("supported means an ABI");
                platform
                    .landlock(envelope, abi)
                    .map(|partial| (partial, None))
            }
            SandboxCapability::Seccomp => platform.seccomp().map(|installed| {
                report.seccomp_syscalls = installed.syscalls;
                (None, installed.unverified)
            }),
        };
        match outcome {
            Ok((partial, unverified)) => {
                report.applied.push(capability);
                report.partial.extend(partial.map(|p| (capability, p)));
                report
                    .unverified
                    .extend(unverified.map(|u| (capability, u)));
            }
            Err(reason) if mode == SandboxMode::Enforce => {
                return Err(SandboxError::Apply { capability, reason });
            }
            Err(reason) => report.skipped.push((capability, reason)),
        }
    }
    Ok(report)
}

/// Why `capability` cannot be used here, `None` when it can.
fn unsupported(capability: SandboxCapability, support: SandboxSupport) -> Option<String> {
    let available = match capability {
        SandboxCapability::Landlock => match support.landlock_abi {
            // ABI 1 cannot allow renaming or linking between directories.
            Some(abi) if abi < 2 => {
                return Some(format!("Landlock ABI {abi} is below the minimum 2"));
            }
            abi => abi.is_some(),
        },
        SandboxCapability::Seccomp => {
            return support.seccomp.reason().or_else(seccomp::unsupported_arch);
        }
    };
    if available {
        None
    } else if cfg!(target_os = "linux") {
        Some(format!("{capability} not supported by this kernel"))
    } else {
        Some("not Linux".to_owned())
    }
}

fn require_single_thread(platform: &dyn Platform) -> Result<(), SandboxError> {
    match platform.thread_count() {
        Ok(1) => Ok(()),
        Ok(threads) => Err(SandboxError::MultipleThreads { threads }),
        Err(error) => Err(SandboxError::ThreadCountUnavailable {
            reason: error.to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use std::cell::Cell;
    use std::io;

    use super::SandboxCapability::{Landlock, Seccomp};
    use super::*;

    const NOTHING: SandboxSupport = SandboxSupport {
        landlock_abi: None,
        seccomp: SeccompSupport::Absent,
    };
    const EVERYTHING: SandboxSupport = SandboxSupport {
        landlock_abi: Some(10),
        seccomp: SeccompSupport::Available,
    };

    struct Fake {
        support: SandboxSupport,
        /// `None` makes counting fail.
        threads: Option<usize>,
        all_threads: &'static [SandboxCapability],
        counted: Cell<bool>,
        /// The ABI each Landlock application was asked for.
        landlock_calls: std::cell::RefCell<Vec<u8>>,
        /// What applying Landlock returns.
        landlock_result: Result<Option<String>, String>,
        /// The order mechanisms were applied in.
        order: std::cell::RefCell<Vec<SandboxCapability>>,
        /// What installing seccomp returns.
        seccomp_result: Result<seccomp::Installed, String>,
    }

    fn installed() -> seccomp::Installed {
        seccomp::Installed {
            syscalls: 77,
            unverified: None,
        }
    }

    fn fake(support: SandboxSupport, threads: Option<usize>) -> Fake {
        Fake {
            support,
            threads,
            all_threads: &[],
            counted: Cell::new(false),
            landlock_calls: Default::default(),
            landlock_result: Ok(None),
            order: Default::default(),
            seccomp_result: Ok(installed()),
        }
    }

    impl Platform for Fake {
        fn support(&self) -> SandboxSupport {
            self.support
        }
        fn thread_count(&self) -> io::Result<usize> {
            self.counted.set(true);
            self.threads
                .ok_or_else(|| io::Error::other("no /proc here"))
        }
        fn covers_all_threads(&self, capability: SandboxCapability) -> bool {
            self.all_threads.contains(&capability)
        }
        fn landlock(&self, _envelope: &SandboxEnvelope, abi: u8) -> Result<Option<String>, String> {
            self.landlock_calls.borrow_mut().push(abi);
            self.order.borrow_mut().push(Landlock);
            self.landlock_result.clone()
        }
        fn seccomp(&self) -> Result<seccomp::Installed, String> {
            self.order.borrow_mut().push(Seccomp);
            self.seccomp_result.clone()
        }
    }

    fn run(platform: &Fake, mode: SandboxMode) -> Result<SandboxReport, SandboxError> {
        apply_on(platform, &SandboxEnvelope::default(), mode)
    }

    fn skipped(report: &SandboxReport) -> Vec<SandboxCapability> {
        report.skipped.iter().map(|(c, _)| *c).collect()
    }

    /// Regression: the preview deciding differently from a start (a skip, a partial note
    /// or a blocked seccomp it does not report).
    #[test]
    fn preview_decides_as_apply_does() {
        let blocked = SandboxSupport {
            landlock_abi: Some(3),
            seccomp: SeccompSupport::Blocked { errno: 1 },
        };
        let refused = SandboxSupport {
            landlock_abi: Some(1),
            seccomp: SeccompSupport::Refused { errno: 22 },
        };
        let old = SandboxSupport {
            landlock_abi: Some(3),
            seccomp: SeccompSupport::Absent,
        };
        for support in [NOTHING, old, blocked, refused] {
            for mode in [
                SandboxMode::Enforce,
                SandboxMode::BestEffort,
                SandboxMode::Off,
            ] {
                let mut platform = fake(support, Some(1));
                platform.landlock_result =
                    Ok(landlock::partial_note(support.landlock_abi.unwrap_or(0)));
                assert_eq!(
                    preview(&SandboxEnvelope::default(), mode, support),
                    run(&platform, mode),
                    "{support:?} {mode:?}"
                );
            }
        }
        let report = preview(&SandboxEnvelope::default(), SandboxMode::Enforce, old).unwrap();
        assert_eq!(report.applied, [Landlock]);
        assert!(report.partial[0].1.contains("ABI 4"), "{report:?}");
    }

    #[test]
    fn off_mode_applies_nothing_but_succeeds() {
        // Even with several threads: nothing is applied, so nothing can be half applied.
        let platform = fake(EVERYTHING, Some(8));
        assert_eq!(
            run(&platform, SandboxMode::Off),
            Ok(SandboxReport::default())
        );
        assert!(!platform.counted.get());
    }

    #[test]
    fn non_linux_or_no_support_enforce_still_ok() {
        for mode in [SandboxMode::Enforce, SandboxMode::BestEffort] {
            // With several threads too: there is nothing to apply, so there is nothing to refuse.
            let platform = fake(NOTHING, Some(8));
            let report = run(&platform, mode).unwrap();
            assert!(report.applied.is_empty());
            assert_eq!(skipped(&report), [Landlock, Seccomp]);
            assert!(report.skipped.iter().all(|(_, why)| !why.is_empty()));
            assert!(!platform.counted.get());
        }
    }

    #[test]
    fn landlock_abi_below_minimum_is_skipped_with_its_level() {
        let support = SandboxSupport {
            landlock_abi: Some(1),
            seccomp: SeccompSupport::Absent,
        };
        let report = run(&fake(support, Some(8)), SandboxMode::Enforce).unwrap();
        assert!(report.applied.is_empty());
        assert!(report.skipped[0].1.contains("ABI 1"), "{report:?}");
    }

    /// Fails if the thread check is removed or weakened: Landlock, seccomp and capabilities act
    /// per thread, so applying them from one of several threads leaves the others unconfined.
    #[test]
    fn enforce_refuses_a_multi_threaded_process() {
        for support in [
            EVERYTHING,
            SandboxSupport {
                landlock_abi: Some(2),
                seccomp: SeccompSupport::Absent,
            },
            SandboxSupport {
                landlock_abi: None,
                seccomp: SeccompSupport::Available,
            },
        ] {
            for threads in [0, 2, 17] {
                assert_eq!(
                    run(&fake(support, Some(threads)), SandboxMode::Enforce),
                    Err(SandboxError::MultipleThreads { threads }),
                    "{support:?}"
                );
            }
        }
    }

    /// Fails if an unreadable thread count is treated as "one thread".
    #[test]
    fn enforce_refuses_when_threads_cannot_be_counted() {
        let error = run(&fake(EVERYTHING, None), SandboxMode::Enforce).unwrap_err();
        assert!(
            matches!(&error, SandboxError::ThreadCountUnavailable { reason } if reason == "no /proc here"),
            "{error:?}"
        );
    }

    /// The real kernel probe through the public entry point, from the multi-threaded harness.
    /// Fails if the real platform claims support off Linux, which would end in a refusal to start.
    #[test]
    #[cfg_attr(target_os = "linux", ignore = "non-Linux only")]
    fn real_apply_off_linux_skips_everything() {
        for mode in [SandboxMode::Enforce, SandboxMode::BestEffort] {
            let report = apply(&SandboxEnvelope::default(), mode).unwrap();
            assert!(report.applied.is_empty(), "{report:?}");
            assert_eq!(
                report.skipped,
                [
                    (Landlock, "not Linux".to_owned()),
                    (Seccomp, "not Linux".to_owned())
                ]
            );
        }
    }

    /// Fails if confinement acts on only the calling thread of several, or if a skip gives no
    /// reason.
    #[test]
    fn best_effort_skips_everything_in_a_multi_threaded_process() {
        for threads in [Some(2), None] {
            let report = run(&fake(EVERYTHING, threads), SandboxMode::BestEffort).unwrap();
            assert!(report.applied.is_empty());
            assert_eq!(skipped(&report), [Landlock, Seccomp]);
            for (_, why) in &report.skipped {
                assert!(why.contains("thread"), "{why}");
            }
        }
    }

    /// One mechanism that covers only the caller is enough to refuse.
    #[test]
    fn partial_thread_coverage_still_refuses() {
        for all_threads in [&[Landlock][..], &[Seccomp][..]] {
            let platform = Fake {
                all_threads,
                ..fake(EVERYTHING, Some(2))
            };
            assert_eq!(
                run(&platform, SandboxMode::Enforce),
                Err(SandboxError::MultipleThreads { threads: 2 })
            );
        }
    }

    #[test]
    fn full_thread_coverage_does_not_refuse() {
        let platform = Fake {
            all_threads: &[Landlock, Seccomp],
            ..fake(EVERYTHING, Some(2))
        };
        assert!(run(&platform, SandboxMode::Enforce).is_ok());
    }

    /// Landlock is applied with the kernel's ABI, then seccomp. Fails if either is not
    /// applied where supported, or if seccomp comes first (its allowlist does not allow the
    /// Landlock calls).
    #[test]
    fn single_threaded_landlock_then_seccomp_applied() {
        let platform = fake(EVERYTHING, Some(1));
        let report = run(&platform, SandboxMode::Enforce).unwrap();
        assert!(platform.counted.get());
        assert_eq!(*platform.landlock_calls.borrow(), [10]);
        assert_eq!(*platform.order.borrow(), [Landlock, Seccomp]);
        assert_eq!(report.applied, [Landlock, Seccomp]);
        assert_eq!(report.seccomp_syscalls, 77);
        assert!(report.skipped.is_empty(), "{report:?}");
        assert!(report.partial.is_empty());
        assert!(report.unverified.is_empty());
    }

    /// Regression: seccomp attempted where the kernel (or an emulator) cannot install it, a
    /// skip without its own reason, or its absence turned into an error.
    #[test]
    fn seccomp_unavailable_is_skipped_not_fatal() {
        for seccomp in [
            SeccompSupport::Absent,
            SeccompSupport::NoKillProcess,
            SeccompSupport::Refused { errno: 22 },
            SeccompSupport::Unreadable {
                errno: 22,
                file: io::ErrorKind::PermissionDenied,
            },
        ] {
            for mode in [SandboxMode::Enforce, SandboxMode::BestEffort] {
                let support = SandboxSupport {
                    landlock_abi: Some(10),
                    seccomp,
                };
                let platform = fake(support, Some(1));
                let report = run(&platform, mode).unwrap();
                assert_eq!(*platform.order.borrow(), [Landlock], "{seccomp:?}");
                assert_eq!(report.applied, [Landlock]);
                assert_eq!(report.skipped, [(Seccomp, seccomp.reason().unwrap())]);
                assert_eq!(report.seccomp_syscalls, 0);
            }
        }
    }

    /// Regression: an outer filter or policy that refuses seccomp skipped in enforce (the
    /// edge would run unfiltered), or anything applied before the refusal; or best-effort
    /// failing on it instead of warning.
    #[test]
    fn blocked_seccomp_fails_enforce_and_is_skipped_in_best_effort() {
        for errno in [1, 13] {
            let blocked = SeccompSupport::Blocked { errno };
            let support = SandboxSupport {
                landlock_abi: Some(10),
                seccomp: blocked,
            };
            let platform = fake(support, Some(1));
            assert_eq!(
                run(&platform, SandboxMode::Enforce),
                Err(SandboxError::Apply {
                    capability: Seccomp,
                    reason: blocked.reason().unwrap()
                })
            );
            assert!(platform.order.borrow().is_empty());
            let platform = fake(support, Some(1));
            let report = run(&platform, SandboxMode::BestEffort).unwrap();
            assert_eq!(report.applied, [Landlock]);
            assert_eq!(report.skipped, [(Seccomp, blocked.reason().unwrap())]);
        }
    }

    /// Regression: a seccomp failure on a kernel that has it ignored in enforce, or fatal
    /// in best-effort.
    #[test]
    fn seccomp_failure_fails_enforce_and_is_skipped_in_best_effort() {
        let failing = || Fake {
            seccomp_result: Err("installing the allowlist: EFAULT".to_owned()),
            ..fake(EVERYTHING, Some(1))
        };
        assert_eq!(
            run(&failing(), SandboxMode::Enforce),
            Err(SandboxError::Apply {
                capability: Seccomp,
                reason: "installing the allowlist: EFAULT".to_owned()
            })
        );
        let report = run(&failing(), SandboxMode::BestEffort).unwrap();
        assert_eq!(report.applied, [Landlock]);
        assert_eq!(
            report.skipped,
            [(Seccomp, "installing the allowlist: EFAULT".to_owned())]
        );
    }

    /// Regression: an allowlist no kernel of its architecture has run reported like a
    /// verified one.
    #[test]
    fn an_unverified_allowlist_is_reported() {
        let platform = Fake {
            seccomp_result: Ok(seccomp::Installed {
                syscalls: 80,
                unverified: Some("not run on x86_64".to_owned()),
            }),
            ..fake(EVERYTHING, Some(1))
        };
        let report = run(&platform, SandboxMode::Enforce).unwrap();
        assert_eq!(report.applied, [Landlock, Seccomp]);
        assert_eq!(
            report.unverified,
            [(Seccomp, "not run on x86_64".to_owned())]
        );
    }

    /// Regression: Landlock attempted without kernel support (or below ABI 2), or its
    /// absence turned into an error.
    #[test]
    fn landlock_unavailable_is_skipped_not_fatal() {
        for abi in [None, Some(0), Some(1)] {
            for mode in [SandboxMode::Enforce, SandboxMode::BestEffort] {
                let support = SandboxSupport {
                    landlock_abi: abi,
                    seccomp: SeccompSupport::Absent,
                };
                let platform = fake(support, Some(1));
                let report = run(&platform, mode).unwrap();
                assert!(platform.landlock_calls.borrow().is_empty(), "{abi:?}");
                assert!(report.applied.is_empty());
                assert_eq!(skipped(&report), [Landlock, Seccomp]);
            }
        }
    }

    /// Regression: a Landlock failure on a kernel that has it ignored in enforce (the
    /// process would run unconfined), or fatal in best-effort.
    #[test]
    fn landlock_failure_fails_enforce_and_is_skipped_in_best_effort() {
        let failing = || Fake {
            landlock_result: Err("/x/y: Permission denied".to_owned()),
            ..fake(EVERYTHING, Some(1))
        };
        assert_eq!(
            run(&failing(), SandboxMode::Enforce),
            Err(SandboxError::Apply {
                capability: Landlock,
                reason: "/x/y: Permission denied".to_owned()
            })
        );
        let report = run(&failing(), SandboxMode::BestEffort).unwrap();
        // Seccomp does not depend on Landlock and is still applied.
        assert_eq!(report.applied, [Seccomp]);
        assert_eq!(
            report.skipped[0],
            (Landlock, "/x/y: Permission denied".to_owned())
        );
    }

    /// Regression: partial support (ports unconfined below ABI 4) not visible in the report.
    #[test]
    fn partial_landlock_is_applied_and_reported() {
        let platform = Fake {
            landlock_result: Ok(Some("no ports".to_owned())),
            ..fake(
                SandboxSupport {
                    landlock_abi: Some(3),
                    seccomp: SeccompSupport::Absent,
                },
                Some(1),
            )
        };
        let report = run(&platform, SandboxMode::Enforce).unwrap();
        assert_eq!(*platform.landlock_calls.borrow(), [3]);
        assert_eq!(report.applied, [Landlock]);
        assert_eq!(report.partial, [(Landlock, "no ports".to_owned())]);
    }

    /// A refusal for threads comes before anything is applied.
    #[test]
    fn several_threads_never_reach_landlock_or_seccomp() {
        for mode in [SandboxMode::Enforce, SandboxMode::BestEffort] {
            let platform = fake(EVERYTHING, Some(3));
            let _ = run(&platform, mode);
            assert!(platform.order.borrow().is_empty());
        }
    }

    /// `apply_with` uses the support it is given and the real thread count (the harness has
    /// several threads; off Linux they cannot be counted). Regression that fails it:
    /// `apply_with` probing the kernel again (after the capability drop, under a filter that
    /// may not allow it), on either platform.
    #[test]
    fn apply_with_uses_the_given_support() {
        let envelope = SandboxEnvelope::default();
        let none = apply_with(&envelope, SandboxMode::Enforce, NOTHING).unwrap();
        assert_eq!(skipped(&none), [Landlock, Seccomp]);
        let all = apply_with(&envelope, SandboxMode::Enforce, EVERYTHING);
        assert!(
            matches!(
                all,
                Err(SandboxError::MultipleThreads { .. }
                    | SandboxError::ThreadCountUnavailable { .. })
            ),
            "{all:?}"
        );
    }

    #[test]
    fn mode_defaults_to_enforce() {
        assert_eq!(SandboxMode::default(), SandboxMode::Enforce);
    }
}
