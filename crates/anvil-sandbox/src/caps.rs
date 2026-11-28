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

        // Read back from the kernel's own account, every bit of every set: the `caps` crate
        // knows only the capabilities of its release, so one the kernel added later would
        // pass a check through it unseen (and stay in the bounding set).
        let mut sets = vec!["CapEff", "CapPrm", "CapInh", "CapAmb"];
        if setpcap {
            sets.push("CapBnd");
        }
        let status = std::fs::read_to_string("/proc/thread-self/status")
            .map_err(|e| failed("reading /proc/thread-self/status back", e))?;
        super::still_held(&status, &sets)
    }
}

/// An error naming every set in `sets` that `status` (a `/proc/<pid>/task/<tid>/status`)
/// shows non-zero, or missing.
#[cfg(any(target_os = "linux", test))]
fn still_held(status: &str, sets: &[&str]) -> Result<(), SandboxError> {
    let mut held = Vec::new();
    for set in sets {
        let value = status.lines().find_map(|l| {
            let (name, hex) = l.split_once(':')?;
            (name == *set).then(|| u64::from_str_radix(hex.trim(), 16).ok())?
        });
        match value {
            Some(0) => {}
            Some(v) => held.push(format!("{set} {v:016x}")),
            None => held.push(format!("{set} unreadable")),
        }
    }
    if held.is_empty() {
        Ok(())
    } else {
        Err(SandboxError::CapabilityDrop {
            reason: format!("still held after the drop: {}", held.join(", ")),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression that fails it: the read-back through a list of known capabilities, which
    /// misses one the kernel knows and the library does not (bit 50 here), or a set missing
    /// from the status taken as empty.
    #[test]
    fn read_back_sees_every_bit() {
        let status = "Name:\tanvil\nCapInh:\t0000000000000000\nCapPrm:\t0000000000000000\n\
                      CapEff:\t0000000000000000\nCapBnd:\t0004000000000000\n\
                      CapAmb:\t0000000000000000\n";
        assert_eq!(
            still_held(status, &["CapEff", "CapPrm", "CapInh", "CapAmb"]),
            Ok(())
        );
        let e = still_held(status, &["CapEff", "CapBnd"]).unwrap_err();
        assert!(e.to_string().contains("CapBnd 0004000000000000"), "{e}");
        let e = still_held("CapEff:\t0\n", &["CapEff", "CapAmb"]).unwrap_err();
        assert!(e.to_string().contains("CapAmb unreadable"), "{e}");
    }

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
