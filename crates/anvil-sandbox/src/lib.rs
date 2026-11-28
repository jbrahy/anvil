//! Process confinement for anvil: a fixed filesystem and port envelope applied once at startup.

use std::fmt;

mod caps;
mod detect;
mod envelope;
mod landlock;
mod seccomp;

pub use caps::drop_capabilities;
pub use detect::{SandboxSupport, detect};
pub use envelope::SandboxEnvelope;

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
/// Landlock and seccomp are not built yet: a supported mechanism is reported as skipped.
pub fn apply(envelope: &SandboxEnvelope, mode: SandboxMode) -> Result<SandboxReport, SandboxError> {
    apply_on(&Host, envelope, mode)
}

/// [`apply`] with `support` as found by a [`detect`] the caller ran earlier, so nothing is
/// probed once capabilities are gone (and a later seccomp filter need not allow the probes).
/// The thread count is still read from the system. Passing less than the kernel offers only
/// skips mechanisms (reported as skipped).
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
}

fn apply_on(
    platform: &dyn Platform,
    _envelope: &SandboxEnvelope,
    mode: SandboxMode,
) -> Result<SandboxReport, SandboxError> {
    let mut report = SandboxReport::default();
    if mode == SandboxMode::Off {
        return Ok(report);
    }
    let support = platform.support();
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
    for capability in supported {
        report
            .skipped
            .push((capability, "not implemented in this build".to_owned()));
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
        SandboxCapability::Seccomp => support.seccomp,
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
        seccomp: false,
    };
    const EVERYTHING: SandboxSupport = SandboxSupport {
        landlock_abi: Some(10),
        seccomp: true,
    };

    struct Fake {
        support: SandboxSupport,
        /// `None` makes counting fail.
        threads: Option<usize>,
        all_threads: &'static [SandboxCapability],
        counted: Cell<bool>,
    }

    fn fake(support: SandboxSupport, threads: Option<usize>) -> Fake {
        Fake {
            support,
            threads,
            all_threads: &[],
            counted: Cell::new(false),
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
    }

    fn run(platform: &Fake, mode: SandboxMode) -> Result<SandboxReport, SandboxError> {
        apply_on(platform, &SandboxEnvelope::default(), mode)
    }

    fn skipped(report: &SandboxReport) -> Vec<SandboxCapability> {
        report.skipped.iter().map(|(c, _)| *c).collect()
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
            seccomp: false,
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
                seccomp: false,
            },
            SandboxSupport {
                landlock_abi: None,
                seccomp: true,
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

    /// Until the mechanisms are built, a supported one must be reported as skipped, never applied.
    /// Fails if a mechanism that confines nothing is listed in `applied`.
    #[test]
    fn single_threaded_unbuilt_mechanisms_are_reported_skipped() {
        let platform = fake(EVERYTHING, Some(1));
        let report = run(&platform, SandboxMode::Enforce).unwrap();
        assert!(platform.counted.get());
        assert!(report.applied.is_empty());
        assert_eq!(skipped(&report), [Landlock, Seccomp]);
        for (_, why) in &report.skipped {
            assert_eq!(why, "not implemented in this build");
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
