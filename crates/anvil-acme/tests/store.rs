//! The managed store: layout, permissions, and atomic writes, judged by what a restart
//! would run (`ManagedStore::open`, then the live resolver's `CertStore::load`).

use anvil_acme::Challenge;
use anvil_acme::store::{ManagedStore, Meta, StoreError};
use anvil_tls::CertStore;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use time::{Duration, OffsetDateTime};
use zeroize::Zeroizing;

fn meta(names: &[&str]) -> Meta {
    let now = OffsetDateTime::now_utc();
    Meta {
        names: names.iter().map(|n| n.to_string()).collect(),
        issuer: "CN=test".into(),
        not_before: now,
        not_after: now + Duration::days(90),
        ari_window: None,
        ari_explanation_url: None,
        challenge: Challenge::Http01,
        account: "acct-1".into(),
        last_error: None,
        failures: 0,
        next_attempt: None,
    }
}

/// A self-signed certificate and key for `name`; distinct on every call.
fn pair(name: &str) -> (String, Zeroizing<String>) {
    let ck = rcgen::generate_simple_self_signed(vec![name.to_string()]).unwrap();
    (
        ck.cert.pem(),
        Zeroizing::new(ck.signing_key.serialize_pem()),
    )
}

fn mode(p: &Path) -> u32 {
    std::fs::metadata(p).unwrap().permissions().mode() & 0o777
}

fn dot_files(dir: &Path) -> Vec<String> {
    std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|n| n.starts_with('.'))
        .collect()
}

fn load_ok(store_root: &Path, name: &str) -> std::sync::Arc<anvil_tls::CertEntry> {
    let (loaded, errors) = CertStore::load(&store_root.join("certs"), None).unwrap();
    assert!(errors.is_empty(), "load errors: {errors:?}");
    let e = loaded
        .entries()
        .iter()
        .find(|e| e.name == name)
        .unwrap_or_else(|| panic!("{name} not loaded"));
    e.clone()
}

#[test]
fn write_then_live_load_reads_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain, key) = pair("a.example");
    store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap();

    let dir = root.join("certs/a.example");
    assert_eq!(mode(&root), 0o700);
    assert_eq!(mode(&dir.join("privkey.pem")), 0o600);
    assert_eq!(
        std::fs::read_to_string(dir.join("fullchain.pem")).unwrap(),
        chain
    );
    assert!(
        dot_files(&dir).is_empty(),
        "stray files: {:?}",
        dot_files(&dir)
    );
    let m = store.read_meta("a.example").unwrap().unwrap();
    assert_eq!(m.names, ["a.example"]);
    assert_eq!(m.account, "acct-1");
    assert!(store.read_meta("missing.example").unwrap().is_none());
    assert_eq!(load_ok(&root, "a.example").dns_names, ["a.example"]);
}

/// Regression caught: a kill or failure partway through a write leaves a new chain beside
/// an old key (or a half-written file), so the restart cannot load the name and the site
/// goes dark. Every rename position (key, chain, meta) is cut and the restart is judged
/// by `CertStore::load`.
#[test]
fn atomic_store_write() {
    for (cut, new_cert_is_live) in [(1, false), (2, false), (3, true)] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        let store = ManagedStore::open(&root).unwrap();
        let (chain1, key1) = pair("a.example");
        store
            .write_cert("a.example", &chain1, &key1, &meta(&["a.example"]))
            .unwrap();

        let (chain2, key2) = pair("a.example");
        store.fail_rename_for_test(cut, true);
        let err = store
            .write_cert(
                "a.example",
                &chain2,
                &key2,
                &meta(&["a.example", "b.example"]),
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::Injected), "cut {cut}: {err}");
        drop(store);

        // The restart.
        let _store = ManagedStore::open(&root).unwrap();
        let live = load_ok(&root, "a.example");
        let on_disk = std::fs::read_to_string(root.join("certs/a.example/fullchain.pem")).unwrap();
        let want = if new_cert_is_live { &chain2 } else { &chain1 };
        assert_eq!(&on_disk, want, "cut {cut}: wrong certificate live");
        assert_eq!(live.dns_names, ["a.example"]);
        assert_eq!(mode(&root.join("certs/a.example/privkey.pem")), 0o600);
        assert!(
            dot_files(&root.join("certs/a.example")).is_empty(),
            "cut {cut}: leftovers {:?}",
            dot_files(&root.join("certs/a.example"))
        );
    }
}

/// Regression caught: a failed write (not a crash) leaves temp files or the half-swapped
/// pair behind, or leftovers from a killed run make the next write fail.
#[test]
fn failed_write_cleans_up_and_next_write_succeeds() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain1, key1) = pair("a.example");
    store
        .write_cert("a.example", &chain1, &key1, &meta(&["a.example"]))
        .unwrap();
    let dir = root.join("certs/a.example");

    let (chain2, key2) = pair("a.example");
    store.fail_rename_for_test(2, false);
    store
        .write_cert("a.example", &chain2, &key2, &meta(&["a.example"]))
        .unwrap_err();
    assert!(
        dot_files(&dir).is_empty(),
        "leftovers {:?}",
        dot_files(&dir)
    );
    assert_eq!(
        std::fs::read_to_string(dir.join("fullchain.pem")).unwrap(),
        chain1
    );
    load_ok(&root, "a.example");

    // A killed run leaves temp files and backups behind; the next write still works.
    std::fs::write(dir.join(".fullchain.pem.tmp"), "junk").unwrap();
    std::fs::write(dir.join(".privkey.pem.tmp"), "junk").unwrap();
    std::fs::write(dir.join(".meta.toml.tmp"), "junk").unwrap();
    store
        .write_cert("a.example", &chain2, &key2, &meta(&["a.example"]))
        .unwrap();
    assert_eq!(
        std::fs::read_to_string(dir.join("fullchain.pem")).unwrap(),
        chain2
    );
    assert!(
        dot_files(&dir).is_empty(),
        "leftovers {:?}",
        dot_files(&dir)
    );
    load_ok(&root, "a.example");
}

/// Regression caught: a directory name from a name list escapes the store (`..`, a slash)
/// or hides as a dot-file the loader skips.
#[test]
fn bad_directory_names_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ManagedStore::open(&tmp.path().join("store")).unwrap();
    let (chain, key) = pair("a.example");
    for bad in ["", ".", "..", ".hidden", "a/b", "../x", "a\\b", "a\0b"] {
        let err = store
            .write_cert(bad, &chain, &key, &meta(&["a.example"]))
            .unwrap_err();
        assert!(matches!(err, StoreError::BadName(_)), "{bad:?}: {err}");
        assert!(store.read_meta(bad).is_err(), "{bad:?}");
    }
}

/// Regression caught: the store accepts a group- or other-accessible directory, so keys
/// sit in a directory other users can list or replace.
#[test]
fn store_refuses_open_permissions() {
    let tmp = tempfile::tempdir().unwrap();
    for bad in [0o755, 0o750, 0o770, 0o701, 0o707] {
        let root = tmp.path().join(format!("s{bad:o}"));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(bad)).unwrap();
        let err = ManagedStore::open(&root).unwrap_err();
        assert!(
            matches!(err, StoreError::OpenPermissions { .. }),
            "{bad:o}: {err}"
        );
        assert_eq!(mode(&root), bad, "open must not chmod what it refuses");
    }
    let ok = tmp.path().join("fresh/nested");
    let _store = ManagedStore::open(&ok).unwrap();
    assert_eq!(mode(&ok), 0o700);
    assert_eq!(mode(&ok.join("certs")), 0o700);
    // Reopening a store it created is fine.
    ManagedStore::open(&ok).unwrap();
}
