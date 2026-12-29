//! What the helper may still touch once it serves: the resolver's files, read, and its
//! state directory. No port, and neither the key nor the config, which are read before.

use crate::config::Config;
use anvil_sandbox::{RESOLVER_DIRS, RESOLVER_FILES, SandboxEnvelope, SandboxMode};
use std::collections::BTreeMap;
use std::fs;
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};

/// What is wrong when the key or the config is in the state directory by whatever path: the
/// confined helper may write there. `Err` when that cannot be seen, which may pass.
pub(crate) fn inside_state(config: &Config, file: &Path) -> Result<Option<String>, String> {
    let real = |path: &Path| fs::canonicalize(path).map_err(|e| format!("{}: {e}", path.display()));
    let state = real(&config.state_dir)?;
    for (what, path) in [("the config file", file), ("key_file", &config.key_file)] {
        if real(path)?.starts_with(&state) {
            let why = format!("{what} is inside state_dir: the helper may write there");
            return Ok(Some(why));
        }
    }
    Ok(None)
}

/// Drops the capabilities and confines the process. For the one thread of a start, before
/// any other exists.
pub(crate) fn confine(config: &Config) -> Result<(), String> {
    let support = anvil_sandbox::detect();
    let at = |e: std::io::Error| format!("sandbox: state_dir {}: {e}", config.state_dir.display());
    let state = fs::canonicalize(&config.state_dir).map_err(at)?;
    // So that a directory swapped from here on gets no rule.
    let meta = fs::metadata(&state).map_err(at)?;
    let identities = BTreeMap::from([(state.clone(), (meta.dev(), meta.ino()))]);
    let read: Vec<PathBuf> = RESOLVER_FILES
        .iter()
        .chain(RESOLVER_DIRS)
        .filter_map(|p| fs::canonicalize(p).ok())
        .collect();
    let envelope = SandboxEnvelope::new(read, vec![state], Vec::new()).with_identities(identities);
    // As anvil does: the C library loads its name service modules on the first lookup, and
    // the system call filter may refuse the mapping that takes. The name never exists.
    if cfg!(all(target_os = "linux", target_env = "gnu")) {
        let _ = std::net::ToSocketAddrs::to_socket_addrs(&("warmup.invalid.", 0));
    }
    anvil_sandbox::drop_capabilities().map_err(|e| e.to_string())?;
    let report = anvil_sandbox::apply_with(&envelope, SandboxMode::Enforce, support)
        .map_err(|e| e.to_string())?;
    for capability in &report.applied {
        eprintln!("anvil-pay: sandbox: {capability} applied");
    }
    for (capability, why) in &report.skipped {
        eprintln!("anvil-pay: WARN sandbox: {capability} not applied: {why}");
    }
    for (capability, what) in report.partial.iter().chain(&report.unverified) {
        eprintln!("anvil-pay: WARN sandbox: {capability}: {what}");
    }
    Ok(())
}
