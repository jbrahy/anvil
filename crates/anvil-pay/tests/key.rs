//! The gas key's file. Integration tests, for `CARGO_TARGET_TMPDIR`: nothing is written to
//! the system's temporary directory.

use anvil_pay::key::GasKey;
use std::fs;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::mpsc;
use std::thread;
use std::time::Duration;
use tempfile::TempDir;

/// The published example key of web3.js, and its address.
const KEY: &str = "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318";
const ADDRESS: &str = "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23";

fn dir() -> TempDir {
    tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

fn file(dir: &TempDir, name: &str, content: &str, mode: u32) -> PathBuf {
    let path = dir.path().join(name);
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    path
}

fn mode(path: &Path) -> u32 {
    fs::metadata(path).unwrap().permissions().mode() & 0o777
}

fn new_key(path: &Path) -> std::process::Output {
    Command::new(env!("CARGO_BIN_EXE_anvil-pay"))
        .arg("new-key")
        .arg(path)
        .output()
        .unwrap()
}

/// Regression caught: a key others can read, or one written over a funded one.
#[test]
fn new_key_is_0600_and_never_overwrites() {
    let dir = dir();
    let path = dir.path().join("gas.key");
    let made = new_key(&path);
    assert!(made.status.success());
    assert_eq!(mode(&path), 0o600);
    let address = GasKey::read(&path).unwrap().address();
    assert!(String::from_utf8(made.stdout).unwrap() == format!("{address}\n"));
    assert!(made.stderr.is_empty());

    let before = fs::read(&path).unwrap();
    let again = new_key(&path);
    assert!(!again.status.success());
    assert!(again.stdout.is_empty());
    assert!(GasKey::create(&path).is_err());
    assert!(fs::read(&path).unwrap() == before, "overwritten");

    let other = dir.path().join("other.key");
    assert_ne!(
        GasKey::create(&other).unwrap(),
        address,
        "the same key twice"
    );

    let link = dir.path().join("dangling");
    symlink(dir.path().join("nowhere"), &link).unwrap();
    assert!(GasKey::create(&link).is_err(), "written through a link");
}

#[test]
fn a_key_is_read_with_or_without_its_prefix() {
    let dir = dir();
    for (name, content) in [
        ("a", format!("0x{KEY}\n")),
        ("b", KEY.to_owned()),
        ("c", format!("{KEY}\r\n")),
    ] {
        let key = GasKey::read(&file(&dir, name, &content, 0o600)).unwrap();
        assert_eq!(key.address().to_string(), ADDRESS);
    }
    let read_only = file(&dir, "d", KEY, 0o400);
    assert!(GasKey::read(&read_only).is_ok());
}

/// Regression caught: a key that another account on the box can copy being used anyway.
#[test]
fn a_key_others_can_read_is_refused() {
    let dir = dir();
    for bits in [0o640, 0o604, 0o620, 0o644] {
        let path = file(&dir, &format!("k{bits:o}"), KEY, bits);
        assert!(GasKey::read(&path).is_err(), "{bits:o}");
    }
    let open = file(&dir, "open", KEY, 0o644);
    let closed = file(&dir, "closed", KEY, 0o600);
    symlink(&open, dir.path().join("to-open")).unwrap();
    symlink(&closed, dir.path().join("to-closed")).unwrap();
    assert!(GasKey::read(&dir.path().join("to-open")).is_err());
    assert!(GasKey::read(&dir.path().join("to-closed")).is_ok());
    assert!(GasKey::read(dir.path()).is_err(), "a directory");
}

/// Regression caught: the key, or part of a bad key file, reaching a log.
#[test]
fn errors_and_debug_hold_no_key() {
    let dir = dir();
    let key = GasKey::read(&file(&dir, "good", KEY, 0o600)).unwrap();
    assert!(format!("{key:?}") == "GasKey { .. }");

    let bad = [
        (format!("{KEY}00"), 0o600),
        (format!("{KEY} {KEY}"), 0o600),
        (format!("0x{}zz", &KEY[2..]), 0o600),
        (KEY[1..].to_owned(), 0o600),
        ("f".repeat(64), 0o600),
        ("0".repeat(64), 0o600),
        (KEY.to_owned(), 0o644),
        (String::new(), 0o600),
    ];
    for (i, (content, bits)) in bad.iter().enumerate() {
        let path = file(&dir, &format!("bad{i}"), content, *bits);
        let error = GasKey::read(&path).expect_err("accepted");
        assert!(error.contains(&format!("bad{i}")), "case {i} names no file");
        for part in [&KEY[..8], &KEY[56..], "ffffffff", "00000000"] {
            assert!(!error.contains(part), "case {i} shows the file");
        }
    }
}

/// Regression caught: a bare file name, whose parent is the empty path, failing when the
/// directory is synced.
#[test]
fn new_key_takes_a_bare_file_name() {
    let dir = dir();
    let made = Command::new(env!("CARGO_BIN_EXE_anvil-pay"))
        .args(["new-key", "gas.key"])
        .current_dir(dir.path())
        .output()
        .unwrap();
    assert!(made.status.success());
    assert!(GasKey::read(&dir.path().join("gas.key")).is_ok());
}

/// Regression caught: the start hanging on a FIFO, which waits for a writer when opened.
#[test]
fn a_fifo_is_refused_without_waiting() {
    let dir = dir();
    let path = dir.path().join("fifo");
    assert!(
        Command::new("mkfifo")
            .args(["-m", "600"])
            .arg(&path)
            .status()
            .unwrap()
            .success()
    );
    let (sent, got) = mpsc::channel();
    thread::spawn(move || sent.send(GasKey::read(&path).is_err()));
    assert_eq!(got.recv_timeout(Duration::from_secs(5)), Ok(true));
}
