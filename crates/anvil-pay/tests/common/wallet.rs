//! A gas key and a journal for one test, under the target directory.

use anvil_pay::journal::{Journal, State};
use anvil_pay::key::GasKey;
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::time::{SystemTime, UNIX_EPOCH};
use tempfile::TempDir;

use super::chain::CHAIN_ID;

pub fn dir() -> TempDir {
    let dir = tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap();
    fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
    dir
}

/// The key kept in `dir`, made on the first call.
pub fn key(dir: &Path) -> GasKey {
    let file = dir.join("gas.key");
    if !file.exists() {
        GasKey::create(&file).unwrap();
    }
    GasKey::read(&file).unwrap()
}

#[allow(dead_code)] // Not every test binary opens one this way.
pub fn journal(dir: &Path, key: &GasKey) -> (Journal, State) {
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    Journal::open(dir, key.address(), CHAIN_ID, now).unwrap()
}
