//! Capability drop.

use crate::SandboxError;

/// Clears the capabilities of the calling thread, which must be the only one: the effective,
/// permitted, inheritable and ambient sets always, and the bounding set when the thread holds
/// `CAP_SETPCAP` (the bounding set can only be lowered with it). Threads created afterwards
/// inherit the empty sets. An unprivileged process has nothing to clear and succeeds.
///
/// # Calling contract
///
/// Call it once, at startup, after everything that needs a capability (binding a privileged
/// port, reading files only root may read) and before any other thread exists. A process with
/// more than one thread, or whose threads cannot be counted, is refused and nothing is
/// changed: the other threads would keep their capabilities.
///
/// Off Linux there are no capabilities, and this does nothing.
pub fn drop_capabilities() -> Result<(), SandboxError> {
    #[cfg(target_os = "linux")]
    {
        crate::require_single_thread(&crate::Host)?;
        linux::drop_all()
    }
    #[cfg(not(target_os = "linux"))]
    {
        Ok(())
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use crate::SandboxError;
    use caps::{CapSet, Capability};

    fn failed(what: &str, e: impl std::fmt::Display) -> SandboxError {
        SandboxError::CapabilityDrop {
            reason: format!("{what}: {e}"),
        }
    }

    pub(super) fn drop_all() -> Result<(), SandboxError> {
        // The bounding set first, while CAP_SETPCAP is still effective: once the effective set
        // is cleared it can no longer be lowered.
        let setpcap = caps::has_cap(None, CapSet::Effective, Capability::CAP_SETPCAP)
            .map_err(|e| failed("reading the effective set", e))?;
        if setpcap {
            caps::clear(None, CapSet::Bounding)
                .map_err(|e| failed("clearing the bounding set", e))?;
        }
        caps::clear(None, CapSet::Ambient).map_err(|e| failed("clearing the ambient set", e))?;
        caps::clear(None, CapSet::Inheritable)
            .map_err(|e| failed("clearing the inheritable set", e))?;
        // Clears the effective set in the same call: it may never exceed the permitted one.
        caps::clear(None, CapSet::Permitted)
            .map_err(|e| failed("clearing the permitted and effective sets", e))?;

        // Read back, so a kernel or library that silently kept something is an error.
        let mut sets = vec![
            CapSet::Effective,
            CapSet::Permitted,
            CapSet::Inheritable,
            CapSet::Ambient,
        ];
        if setpcap {
            sets.push(CapSet::Bounding);
        }
        for set in sets {
            let left = caps::read(None, set).map_err(|e| failed("reading back", e))?;
            if !left.is_empty() {
                let mut names: Vec<String> = left.iter().map(ToString::to_string).collect();
                names.sort();
                return Err(SandboxError::CapabilityDrop {
                    reason: format!("{set:?} set still holds {}", names.join(", ")),
                });
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    #[cfg_attr(target_os = "linux", ignore = "non-Linux only")]
    fn nothing_to_drop_off_linux() {
        assert_eq!(drop_capabilities(), Ok(()));
    }

    /// The libtest harness has several threads, so the drop must refuse here and change
    /// nothing. Fails if the thread check is removed: the other threads would keep their
    /// capabilities. (The drop itself is tested in `tests/caps.rs`, a single-threaded process.)
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
    fn refuses_a_multi_threaded_process() {
        let (release, parked) = std::sync::mpsc::channel::<()>();
        let other = std::thread::spawn(move || {
            let _ = parked.recv();
        });
        let status = || std::fs::read_to_string("/proc/self/status").unwrap();
        let before: Vec<String> = status()
            .lines()
            .filter(|l| l.starts_with("Cap"))
            .map(str::to_owned)
            .collect();
        assert!(matches!(
            drop_capabilities(),
            Err(SandboxError::MultipleThreads { .. })
        ));
        let after: Vec<String> = status()
            .lines()
            .filter(|l| l.starts_with("Cap"))
            .map(str::to_owned)
            .collect();
        assert_eq!(before, after);
        release.send(()).unwrap();
        other.join().unwrap();
    }
}
