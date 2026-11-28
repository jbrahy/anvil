//! Capability drop.

use crate::SandboxError;

/// Clears the process's capabilities. Off Linux there are none, and this does nothing. On Linux
/// it is not built yet and always fails, so no caller can believe it worked.
pub fn drop_capabilities() -> Result<(), SandboxError> {
    if cfg!(target_os = "linux") {
        Err(SandboxError::CapabilityDrop {
            reason: "not implemented in this build".to_owned(),
        })
    } else {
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

    /// The drop is not built yet. Fails if the placeholder claims success on Linux.
    #[test]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
    fn unbuilt_drop_does_not_claim_success() {
        assert!(matches!(
            drop_capabilities(),
            Err(SandboxError::CapabilityDrop { .. })
        ));
    }
}
