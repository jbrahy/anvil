//! The managed store: layout, permissions, and atomic writes, judged by what a restart
//! would run (`ManagedStore::open`, then the live resolver's `CertStore::load`).

use anvil_acme::Challenge;
use anvil_acme::store::{CrashPoint, ManagedStore, Meta, StoreError};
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
        renewal: false,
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

    assert_eq!(mode(&root), 0o700);
    for sub in ["certs", "versions", "accounts"] {
        assert_eq!(mode(&root.join(sub)), 0o700, "{sub}");
    }
    let link = root.join("certs/a.example");
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        Path::new("../versions/a.example/current"),
        "a relative link"
    );
    assert_eq!(
        std::fs::read_link(root.join("versions/a.example/current")).unwrap(),
        Path::new("1")
    );
    assert_eq!(store.current_version("a.example").unwrap(), Some(1));
    let version = root.join("versions/a.example/1");
    assert_eq!(mode(&version.join("privkey.pem")), 0o600);
    assert_eq!(
        std::fs::read_to_string(link.join("fullchain.pem")).unwrap(),
        chain
    );
    let m = store.read_meta("a.example").unwrap().unwrap();
    assert_eq!(m.names, ["a.example"]);
    assert!(store.read_meta("missing.example").unwrap().is_none());
    assert_eq!(load_ok(&root, "a.example").dns_names, ["a.example"]);
}

/// Regression caught: a crash before the swap leaves anything but the old certificate
/// served, or a crash after it leaves the new certificate without its own meta.toml. Each
/// crash point is cut and the restart is judged by `CertStore::load`.
#[test]
fn atomic_store_write() {
    for (point, new_is_live) in [
        (CrashPoint::BeforeSwap, false),
        (CrashPoint::AfterSwap, true),
    ] {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path().join("store");
        let store = ManagedStore::open(&root).unwrap();
        let (chain1, key1) = pair("a.example");
        store
            .write_cert("a.example", &chain1, &key1, &meta(&["a.example"]))
            .unwrap();

        let (chain2, key2) = pair("a.example");
        store.crash_at_for_test(point);
        let err = store
            .write_cert(
                "a.example",
                &chain2,
                &key2,
                &meta(&["a.example", "b.example"]),
            )
            .unwrap_err();
        assert!(matches!(err, StoreError::Injected), "{point:?}: {err}");
        drop(store);

        // The restart.
        let store = ManagedStore::open(&root).unwrap();
        let live = load_ok(&root, "a.example");
        let on_disk = std::fs::read_to_string(root.join("certs/a.example/fullchain.pem")).unwrap();
        let (want, names): (&String, &[&str]) = if new_is_live {
            (&chain2, &["a.example", "b.example"])
        } else {
            (&chain1, &["a.example"])
        };
        assert_eq!(&on_disk, want, "{point:?}: wrong certificate live");
        assert_eq!(live.dns_names, ["a.example"]);
        assert_eq!(mode(&root.join("certs/a.example/privkey.pem")), 0o600);
        assert_eq!(
            store.read_meta("a.example").unwrap().unwrap().names,
            names,
            "{point:?}"
        );
    }
}

/// Regression caught: a crash during the very first write leaves a half-made certificate
/// that the loader reports as an error or serves.
#[test]
fn first_ever_write_crash_leaves_nothing_live() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain, key) = pair("a.example");
    store.crash_at_for_test(CrashPoint::BeforeSwap);
    store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap_err();
    drop(store);

    let store = ManagedStore::open(&root).unwrap();
    let (loaded, errors) = CertStore::load(&root.join("certs"), None).unwrap();
    assert!(errors.is_empty(), "{errors:?}");
    assert!(loaded.entries().is_empty());
    assert!(store.read_meta("a.example").unwrap().is_none());
    // The next write works, and the orphaned version is gone afterwards.
    store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap();
    load_ok(&root, "a.example");
    assert_eq!(versions(&root, "a.example"), [2]);
}

fn versions(root: &Path, dir: &str) -> Vec<u64> {
    let mut v: Vec<u64> = std::fs::read_dir(root.join("versions").join(dir))
        .unwrap()
        .filter_map(|e| e.unwrap().file_name().to_str()?.parse().ok())
        .collect();
    v.sort();
    v
}

/// Regression caught: versions pile up forever (every renewal keeps a private key on
/// disk), or pruning removes the version still being served.
#[test]
fn old_versions_are_pruned_keeping_the_previous() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    for i in 1..=5u64 {
        let (chain, key) = pair("a.example");
        store
            .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
            .unwrap();
        let want: Vec<u64> = if i == 1 { vec![1] } else { vec![i - 1, i] };
        assert_eq!(versions(&root, "a.example"), want);
        assert_eq!(
            std::fs::read_link(root.join("versions/a.example/current")).unwrap(),
            Path::new(&i.to_string())
        );
        assert_eq!(store.current_version("a.example").unwrap(), Some(i));
        load_ok(&root, "a.example");
    }
}

fn inode(p: &Path) -> u64 {
    use std::os::unix::fs::MetadataExt;
    std::fs::symlink_metadata(p).unwrap().ino()
}

/// Regression caught: every write renames a new link over `certs/<dir>`, and a reader
/// listing `certs/` during that rename can miss the name (btrfs and overlayfs do: the
/// replacing entry lands past the listing's position), so the certificate vanishes from
/// that load. The entry a reader lists must stay the same one across writes and restores.
#[test]
fn a_write_never_replaces_the_certs_entry() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain, key) = pair("a.example");
    store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap();
    let link = root.join("certs/a.example");
    let first = inode(&link);
    for _ in 0..3 {
        let (chain, key) = pair("a.example");
        store
            .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
            .unwrap();
        assert_eq!(inode(&link), first, "certs/a.example was replaced");
    }
    store.restore_version("a.example", Some(3)).unwrap();
    assert_eq!(inode(&link), first, "certs/a.example was replaced");
    assert_eq!(store.current_version("a.example").unwrap(), Some(3));
    load_ok(&root, "a.example");
}

/// Regression caught: a store written before `versions/<dir>/current` existed (its
/// `certs/<dir>` links straight to a numbered version) stops loading, reports no current
/// version, or is half migrated by a write: the new certificate not served, the old
/// version pruned while still linked, or the link left pointing past `current`.
#[test]
fn a_store_from_before_current_loads_and_migrates() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain1, key1) = pair("a.example");
    store
        .write_cert("a.example", &chain1, &key1, &meta(&["a.example"]))
        .unwrap();
    // Turn it into the old layout: certs/a.example -> ../versions/a.example/1, no current.
    let link = root.join("certs/a.example");
    std::fs::remove_file(root.join("versions/a.example/current")).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("../versions/a.example/1", &link).unwrap();
    drop(store);

    let store = ManagedStore::open(&root).unwrap();
    assert_eq!(store.current_version("a.example").unwrap(), Some(1));
    assert_eq!(load_ok(&root, "a.example").dns_names, ["a.example"]);
    assert_eq!(
        store.read_meta("a.example").unwrap().unwrap().names,
        ["a.example"]
    );

    // A write that crashes before its swap leaves the old layout serving the old pair.
    let (chain2, key2) = pair("a.example");
    store.crash_times_for_test(CrashPoint::BeforeSwap, 1);
    store
        .write_cert("a.example", &chain2, &key2, &meta(&["a.example"]))
        .unwrap_err();
    assert_eq!(store.current_version("a.example").unwrap(), Some(1));
    assert_eq!(
        std::fs::read_to_string(link.join("fullchain.pem")).unwrap(),
        chain1
    );

    // The next write migrates: certs/a.example leads through current to the new version,
    // and the version it replaced is kept.
    store
        .write_cert("a.example", &chain2, &key2, &meta(&["a.example"]))
        .unwrap();
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        Path::new("../versions/a.example/current")
    );
    assert_eq!(store.current_version("a.example").unwrap(), Some(3));
    assert_eq!(versions(&root, "a.example"), [1, 3]);
    assert_eq!(
        std::fs::read_to_string(link.join("fullchain.pem")).unwrap(),
        chain2
    );
    load_ok(&root, "a.example");

    // Restoring the version it replaced, and then no version at all.
    store.restore_version("a.example", Some(1)).unwrap();
    assert_eq!(
        std::fs::read_to_string(link.join("fullchain.pem")).unwrap(),
        chain1
    );
    store.restore_version("a.example", None).unwrap();
    assert_eq!(store.current_version("a.example").unwrap(), None);
    assert!(std::fs::symlink_metadata(&link).is_err());
    let (loaded, errors) = CertStore::load(&root.join("certs"), None).unwrap();
    assert!(errors.is_empty() && loaded.entries().is_empty());
}

/// Regression caught: a crash after `versions/<dir>/current` is swapped but before
/// `certs/<dir>` leads to it (a first write, or a store from before `current` being
/// migrated) leaves a half made certificate served, the wrong version reported, or a store
/// the next write cannot fix.
#[test]
fn a_crash_between_current_and_the_certs_link_recovers() {
    // A first write: nothing is served, and the next write serves its own version.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain, key) = pair("a.example");
    store.crash_times_for_test(CrashPoint::BeforeCertsLink, 1);
    let err = store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap_err();
    assert!(matches!(err, StoreError::Injected), "{err}");
    drop(store);
    let store = ManagedStore::open(&root).unwrap();
    let (loaded, errors) = CertStore::load(&root.join("certs"), None).unwrap();
    assert!(
        errors.is_empty() && loaded.entries().is_empty(),
        "{errors:?}"
    );
    assert_eq!(store.current_version("a.example").unwrap(), None);
    assert!(store.read_meta("a.example").unwrap().is_none());
    store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap();
    assert_eq!(store.current_version("a.example").unwrap(), Some(2));
    assert_eq!(versions(&root, "a.example"), [2]);
    load_ok(&root, "a.example");

    // A migration: the old link still serves the old version, and the next write
    // finishes the migration, keeping the version served until then.
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain1, key1) = pair("a.example");
    store
        .write_cert("a.example", &chain1, &key1, &meta(&["a.example"]))
        .unwrap();
    let link = root.join("certs/a.example");
    std::fs::remove_file(root.join("versions/a.example/current")).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("../versions/a.example/1", &link).unwrap();
    let (chain2, key2) = pair("a.example");
    store.crash_times_for_test(CrashPoint::BeforeCertsLink, 1);
    store
        .write_cert("a.example", &chain2, &key2, &meta(&["a.example"]))
        .unwrap_err();
    drop(store);
    let store = ManagedStore::open(&root).unwrap();
    assert_eq!(store.current_version("a.example").unwrap(), Some(1));
    assert_eq!(
        std::fs::read_to_string(link.join("fullchain.pem")).unwrap(),
        chain1
    );
    load_ok(&root, "a.example");
    let (chain3, key3) = pair("a.example");
    store
        .write_cert("a.example", &chain3, &key3, &meta(&["a.example"]))
        .unwrap();
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        Path::new("../versions/a.example/current")
    );
    assert_eq!(store.current_version("a.example").unwrap(), Some(3));
    assert_eq!(versions(&root, "a.example"), [1, 3]);
    assert_eq!(
        std::fs::read_to_string(link.join("fullchain.pem")).unwrap(),
        chain3
    );
}

/// Restoring a legacy link to an older version migrates it too.
#[test]
fn restoring_a_store_from_before_current_migrates_it() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain1, key1) = pair("a.example");
    store
        .write_cert("a.example", &chain1, &key1, &meta(&["a.example"]))
        .unwrap();
    let (chain2, key2) = pair("a.example");
    store
        .write_cert("a.example", &chain2, &key2, &meta(&["a.example"]))
        .unwrap();
    let link = root.join("certs/a.example");
    std::fs::remove_file(root.join("versions/a.example/current")).unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink("../versions/a.example/2", &link).unwrap();

    assert_eq!(store.current_version("a.example").unwrap(), Some(2));
    store.restore_version("a.example", Some(1)).unwrap();
    assert_eq!(
        std::fs::read_link(&link).unwrap(),
        Path::new("../versions/a.example/current")
    );
    assert_eq!(store.current_version("a.example").unwrap(), Some(1));
    assert_eq!(
        std::fs::read_to_string(link.join("fullchain.pem")).unwrap(),
        chain1
    );
}

/// A leftover temp link from a killed run does not block the next write.
#[test]
fn leftover_temp_link_does_not_block_a_write() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let (chain, key) = pair("a.example");
    store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap();
    std::os::unix::fs::symlink("nowhere", root.join("versions/a.example/.link.tmp")).unwrap();
    store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap();
    load_ok(&root, "a.example");
}

/// A real directory at certs/<dir> (an imported or hand-made certificate) is not ours to
/// replace; an empty one holds nothing and is replaced.
#[test]
fn an_unmanaged_directory_is_not_replaced() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    std::fs::create_dir(root.join("certs/a.example")).unwrap();
    std::fs::write(root.join("certs/a.example/fullchain.pem"), "x").unwrap();
    let (chain, key) = pair("a.example");
    let err = store
        .write_cert("a.example", &chain, &key, &meta(&["a.example"]))
        .unwrap_err();
    assert!(matches!(err, StoreError::NotManaged(_)), "{err}");

    std::fs::create_dir(root.join("certs/b.example")).unwrap();
    assert_eq!(store.current_version("b.example").unwrap(), None);
    let (chain, key) = pair("b.example");
    store
        .write_cert("b.example", &chain, &key, &meta(&["b.example"]))
        .unwrap();
    assert!(
        std::fs::symlink_metadata(root.join("certs/b.example"))
            .unwrap()
            .file_type()
            .is_symlink()
    );
    assert!(store.read_meta("b.example").unwrap().is_some());
}

/// Regression caught: the swap is not one atomic step (files replaced one by one), so a
/// reader loading while a renewal lands sees a new chain beside the old key; or a reader
/// that resolved the link to a version reads it after a later write pruned it, so the
/// name vanishes for that load (`privkey.pem: No such file or directory`). Several readers
/// loop over `CertStore::load` while the writer swaps many times, with the pairs made
/// beforehand so the writes land back to back and versions are pruned as fast as the
/// store can go.
#[test]
fn live_load_never_sees_a_mismatched_pair() {
    const READERS: usize = 4;
    const WRITES: usize = 300;
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let pairs: Vec<_> = (0..16).map(|_| pair("a.example")).collect();
    store
        .write_cert("a.example", &pairs[0].0, &pairs[0].1, &meta(&["a.example"]))
        .unwrap();

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let readers: Vec<_> = (0..READERS)
        .map(|_| {
            let (stop, certs) = (stop.clone(), root.join("certs"));
            std::thread::spawn(move || {
                let (mut loads, mut bad) = (0u32, Vec::new());
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let (loaded, errors) = CertStore::load(&certs, None).unwrap();
                    loads += 1;
                    for e in errors {
                        bad.push(format!("{e:?}"));
                    }
                    if loaded.entries().is_empty() {
                        bad.push("a.example vanished".into());
                    }
                }
                (loads, bad)
            })
        })
        .collect();
    for i in 0..WRITES {
        let (chain, key) = &pairs[(i + 1) % pairs.len()];
        store
            .write_cert("a.example", chain, key, &meta(&["a.example"]))
            .unwrap();
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    let (mut loads, mut bad) = (0u32, Vec::new());
    for r in readers {
        let (l, b) = r.join().unwrap();
        loads += l;
        bad.extend(b);
    }
    assert!(loads > 20, "readers barely ran: {loads} loads");
    assert!(
        bad.is_empty(),
        "{} bad loads of {loads}: {:?}",
        bad.len(),
        &bad[..bad.len().min(3)]
    );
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
    ManagedStore::open(&ok).unwrap();
}
