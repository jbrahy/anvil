//! `anvil import certbot`, against a fake `/etc/letsencrypt` built in a tempdir. The real
//! one is never read.

use anvil_acme::import::import_certbot;
use anvil_acme::store::{ManagedStore, account_file_name};
use anvil_tls::CertStore;
use aws_lc_rs::encoding::AsBigEndian;
use aws_lc_rs::signature::{ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, KeyPair};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64;
use rcgen::{CertificateParams, KeyPair as RcKeyPair};
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::Path;
use time::{Duration, OffsetDateTime};

const SERVER: &str = "https://acme-v02.api.letsencrypt.org/directory";
const ACCOUNT: &str = "0123456789abcdef";

/// A self-signed certificate valid until `days` from now (negative: already expired).
fn cert(names: &[&str], days: i64) -> (String, String) {
    let key = RcKeyPair::generate().unwrap();
    let mut p =
        CertificateParams::new(names.iter().map(|n| n.to_string()).collect::<Vec<_>>()).unwrap();
    p.not_before = OffsetDateTime::now_utc() - Duration::days(100);
    p.not_after = OffsetDateTime::now_utc() + Duration::days(days);
    let c = p.self_signed(&key).unwrap();
    (c.pem(), key.serialize_pem())
}

fn write(path: &Path, body: &str) {
    std::fs::create_dir_all(path.parent().unwrap()).unwrap();
    std::fs::write(path, body).unwrap();
}

/// A lineage the way certbot lays it out: numbered files in `archive/<name>`, symlinks in
/// `live/<name>`, and a renewal conf naming the account.
fn lineage(root: &Path, name: &str, generation: u32, pems: &(String, String), account: bool) {
    let arch = root.join("archive").join(name);
    write(&arch.join(format!("fullchain{generation}.pem")), &pems.0);
    write(&arch.join(format!("privkey{generation}.pem")), &pems.1);
    point_live(root, name, generation);
    let conf = if account {
        format!(
            "version = 2.9.0\n[renewalparams]\nauthenticator = webroot\naccount = {ACCOUNT}\nserver = {SERVER}\n"
        )
    } else {
        "[renewalparams]\nauthenticator = webroot\n".to_string()
    };
    write(&root.join("renewal").join(format!("{name}.conf")), &conf);
}

fn point_live(root: &Path, name: &str, generation: u32) {
    let live = root.join("live").join(name);
    std::fs::create_dir_all(&live).unwrap();
    for f in ["fullchain", "privkey"] {
        let link = live.join(format!("{f}.pem"));
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(format!("../../archive/{name}/{f}{generation}.pem"), link)
            .unwrap();
    }
}

/// An EC P-256 account: the JWK certbot stores, and the public coordinates it holds.
fn ec_account(root: &Path) -> (String, Vec<u8>) {
    let pkcs8 = EcdsaKeyPair::generate_pkcs8(
        &ECDSA_P256_SHA256_FIXED_SIGNING,
        &aws_lc_rs::rand::SystemRandom::new(),
    )
    .unwrap();
    let pair = EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, pkcs8.as_ref()).unwrap();
    let public = pair.public_key().as_ref().to_vec();
    let d = pair.private_key().as_be_bytes().unwrap();
    let jwk = format!(
        r#"{{"kty":"EC","crv":"P-256","d":"{}","x":"{}","y":"{}"}}"#,
        B64.encode(d.as_ref()),
        B64.encode(&public[1..33]),
        B64.encode(&public[33..])
    );
    account_files(root, &jwk);
    (B64.encode(d.as_ref()), public)
}

fn account_files(root: &Path, jwk: &str) {
    let dir = root
        .join("accounts/acme-v02.api.letsencrypt.org/directory")
        .join(ACCOUNT);
    write(&dir.join("private_key.json"), jwk);
    write(
        &dir.join("regr.json"),
        r#"{"body":{},"uri":"https://acme-v02.api.letsencrypt.org/acme/acct/424242"}"#,
    );
    write(&dir.join("meta.json"), r#"{"creation_host":"h"}"#);
}

fn rsa_account(root: &Path) {
    account_files(
        root,
        r#"{"kty":"RSA","n":"AQAB","e":"AQAB","d":"AQAB","p":"AQAB","q":"AQAB"}"#,
    );
}

/// A digest of every path, mode, link target and file body under `dir`.
fn tree_hash(dir: &Path) -> u64 {
    fn walk(dir: &Path, h: &mut DefaultHasher) {
        let mut entries: Vec<_> = std::fs::read_dir(dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .collect();
        entries.sort();
        for p in entries {
            let m = std::fs::symlink_metadata(&p).unwrap();
            p.hash(h);
            m.mode().hash(h);
            if m.file_type().is_symlink() {
                std::fs::read_link(&p).unwrap().hash(h);
            } else if m.is_dir() {
                walk(&p, h);
            } else {
                std::fs::read(&p).unwrap().hash(h);
                m.mtime_nsec().hash(h);
            }
        }
    }
    let mut h = DefaultHasher::new();
    walk(dir, &mut h);
    h.finish()
}

fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
    let tmp = tempfile::tempdir().unwrap();
    let cb = tmp.path().join("letsencrypt");
    let store = tmp.path().join("store");
    std::fs::create_dir(&cb).unwrap();
    (tmp, cb, store)
}

fn leaf(store: &Path, name: &str) -> String {
    std::fs::read_to_string(store.join("certs").join(name).join("fullchain.pem")).unwrap()
}

// Catches: a lineage imported without its certificate's names in meta.toml (the scheduler
// then cannot match it to the plan), a bad lineage aborting the whole import, and an
// imported certificate the live resolver cannot load.
#[test]
fn imports_lineages_with_names() {
    let (_t, cb, store) = fixture();
    lineage(
        &cb,
        "a.example",
        1,
        &cert(&["a.example", "www.a.example"], 60),
        false,
    );
    lineage(&cb, "b.example", 1, &cert(&["b.example"], 60), false);
    lineage(&cb, "old.example", 1, &cert(&["old.example"], -2), false);
    // A dangling live link.
    std::fs::create_dir_all(cb.join("live/broken.example")).unwrap();
    std::os::unix::fs::symlink(
        "../../archive/gone.pem",
        cb.join("live/broken.example/fullchain.pem"),
    )
    .unwrap();
    // certbot's README sits in live/ too.
    write(&cb.join("live/README"), "readme");

    let r = import_certbot(&cb, &store, false).unwrap();
    assert_eq!((r.imported, r.skipped), (2, 2), "{:#?}", r.lines);
    assert!(
        r.lines
            .iter()
            .any(|l| l.starts_with("imported a.example (2 names, expires 20")),
        "{:#?}",
        r.lines
    );
    assert!(
        r.lines
            .iter()
            .any(|l| l.starts_with("imported b.example (1 names, expires "))
    );
    assert!(
        r.lines
            .iter()
            .any(|l| l.starts_with("skipped old.example: ") && l.contains("expired"))
    );
    assert!(
        r.lines
            .iter()
            .any(|l| l.starts_with("skipped broken.example: "))
    );
    assert!(r.lines.iter().any(|l| l == "2 imported, 2 skipped"));

    let s = ManagedStore::open(&store).unwrap();
    let meta = s.read_meta("a.example").unwrap().expect("managed");
    assert_eq!(meta.names, ["a.example", "www.a.example"]);
    assert!(s.read_meta("old.example").unwrap().is_none());
    let (loaded, errors) = CertStore::load(&s.certs_dir(), None).unwrap();
    assert_eq!((loaded.entries().len(), errors.len()), (2, 0));
}

// Catches: reading the newest archive file or the first one instead of what live/ points at.
#[test]
fn follows_certbot_symlinks() {
    let (_t, cb, store) = fixture();
    let old = cert(&["a.example"], 30);
    let new = cert(&["a.example"], 80);
    lineage(&cb, "a.example", 1, &old, false);
    lineage(&cb, "a.example", 2, &new, false);
    point_live(&cb, "a.example", 1); // live still points at generation 1
    import_certbot(&cb, &store, false).unwrap();
    assert_eq!(leaf(&store, "a.example"), old.0);
    assert_ne!(leaf(&store, "a.example"), new.0);
}

// Catches: any write under the certbot directory (a lock file, a converted account, a
// fixed permission), in a real run, a rerun and a dry run.
#[test]
fn never_writes_source() {
    let (_t, cb, store) = fixture();
    lineage(&cb, "a.example", 1, &cert(&["a.example"], 60), true);
    ec_account(&cb);
    let before = tree_hash(&cb);
    import_certbot(&cb, &store, true).unwrap();
    assert_eq!(tree_hash(&cb), before, "dry run");
    import_certbot(&cb, &store, false).unwrap();
    import_certbot(&cb, &store, false).unwrap();
    assert_eq!(tree_hash(&cb), before, "import");
}

// Catches: a rerun adding a version or re-importing; and a newer certbot certificate (or
// an older one) being handled wrongly.
#[test]
fn idempotent_rerun() {
    let (_t, cb, store) = fixture();
    let first = cert(&["a.example"], 30);
    lineage(&cb, "a.example", 1, &first, false);
    let s = ManagedStore::open(&store).unwrap();
    assert_eq!(import_certbot(&cb, &store, false).unwrap().imported, 1);
    assert_eq!(s.current_version("a.example").unwrap(), Some(1));

    let again = import_certbot(&cb, &store, false).unwrap();
    assert_eq!(
        (again.imported, again.skipped),
        (0, 1),
        "{:#?}",
        again.lines
    );
    assert_eq!(s.current_version("a.example").unwrap(), Some(1));

    // certbot renews: the newer certificate replaces the stored one.
    let newer = cert(&["a.example"], 90);
    lineage(&cb, "a.example", 2, &newer, false);
    assert_eq!(import_certbot(&cb, &store, false).unwrap().imported, 1);
    assert_eq!(leaf(&store, "a.example"), newer.0);
    assert_eq!(s.current_version("a.example").unwrap(), Some(2));

    // certbot points back at an older one: the store keeps the later-expiring certificate.
    point_live(&cb, "a.example", 1);
    assert_eq!(import_certbot(&cb, &store, false).unwrap().imported, 0);
    assert_eq!(leaf(&store, "a.example"), newer.0);
}

// Catches: an RSA account key being "converted" (garbage credentials that fail at the CA),
// silent skipping, and Meta.account claiming an account that was not brought over.
#[test]
fn rsa_account_not_imported_reported() {
    let (_t, cb, store) = fixture();
    lineage(&cb, "a.example", 1, &cert(&["a.example"], 60), true);
    rsa_account(&cb);
    let r = import_certbot(&cb, &store, false).unwrap();
    let line = r
        .lines
        .iter()
        .find(|l| l.starts_with("account: "))
        .expect("account line");
    assert!(
        line.contains("not ECDSA P-256") && line.contains("new account"),
        "{line}"
    );
    assert!(
        !store
            .join("accounts")
            .join(account_file_name(SERVER))
            .exists()
    );
    let meta = ManagedStore::open(&store)
        .unwrap()
        .read_meta("a.example")
        .unwrap()
        .unwrap();
    assert_eq!(meta.account, "");
}

// Catches: a converted account that is not the certbot key (wrong key bytes or JSON shape),
// loose file permissions, and Meta.account not tying the lineage to the account.
#[test]
fn ecdsa_account_imported() {
    let (_t, cb, store) = fixture();
    lineage(&cb, "a.example", 1, &cert(&["a.example"], 60), true);
    let (_d, public) = ec_account(&cb);
    let r = import_certbot(&cb, &store, false).unwrap();
    assert!(
        r.lines.iter().any(|l| l.starts_with("account: imported ")),
        "{:#?}",
        r.lines
    );

    let path = store.join("accounts").join(account_file_name(SERVER));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    let v: serde_json::Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    assert_eq!(
        v["id"],
        "https://acme-v02.api.letsencrypt.org/acme/acct/424242"
    );
    assert_eq!(v["directory"], SERVER);
    let der = B64.decode(v["key_pkcs8"].as_str().unwrap()).unwrap();
    let pair =
        EcdsaKeyPair::from_pkcs8(&ECDSA_P256_SHA256_FIXED_SIGNING, &der).expect("a usable key");
    assert_eq!(pair.public_key().as_ref(), public.as_slice());

    let meta = ManagedStore::open(&store)
        .unwrap()
        .read_meta("a.example")
        .unwrap()
        .unwrap();
    assert_eq!(meta.account, account_file_name(SERVER));
}

// Catches: an import replacing an account anvil already registered for that CA (its
// certificates would then name an account that did not issue them).
#[test]
fn existing_account_is_kept() {
    let (_t, cb, store) = fixture();
    lineage(&cb, "a.example", 1, &cert(&["a.example"], 60), true);
    ec_account(&cb);
    let s = ManagedStore::open(&store).unwrap();
    let mine = zeroize::Zeroizing::new(br#"{"id":"https://other/acct/1"}"#.to_vec());
    s.write_account(SERVER, &mine).unwrap();
    let r = import_certbot(&cb, &store, false).unwrap();
    assert!(
        r.lines
            .iter()
            .any(|l| l.contains("already has a different account")),
        "{:#?}",
        r.lines
    );
    let held = std::fs::read(store.join("accounts").join(account_file_name(SERVER))).unwrap();
    assert_eq!(held, mine.as_slice());
    assert_eq!(s.read_meta("a.example").unwrap().unwrap().account, "");
}

// Catches: a dry run creating the store directory or any file in it.
#[test]
fn dry_run_writes_nothing() {
    let (_t, cb, store) = fixture();
    lineage(&cb, "a.example", 1, &cert(&["a.example"], 60), true);
    ec_account(&cb);
    let r = import_certbot(&cb, &store, true).unwrap();
    assert!(!store.exists());
    assert_eq!(r.imported, 1);
    assert!(r.lines.iter().any(|l| l.starts_with("imported a.example")));
    assert!(r.lines.iter().any(|l| l.contains("would import")));
}

// Catches: key material reaching the output (private key PEM, account key scalar).
#[test]
fn output_holds_no_key_material() {
    let (_t, cb, store) = fixture();
    let pems = cert(&["a.example"], 60);
    lineage(&cb, "a.example", 1, &pems, true);
    let (d, _) = ec_account(&cb);
    let r = import_certbot(&cb, &store, false).unwrap();
    let all = r.lines.join("\n");
    let body = pems.1.lines().nth(1).unwrap();
    assert!(!all.contains(body) && !all.contains(&d) && !all.contains("PRIVATE"));
}

// Catches: serving a certificate with a private key that is not its own.
#[test]
fn mismatched_key_is_skipped() {
    let (_t, cb, store) = fixture();
    let a = cert(&["a.example"], 60);
    let b = cert(&["a.example"], 60);
    lineage(&cb, "a.example", 1, &(a.0, b.1), false);
    let r = import_certbot(&cb, &store, false).unwrap();
    assert_eq!((r.imported, r.skipped), (0, 1));
    assert!(r.lines[0].contains("not the key"));
}

/// Every path under `dir`, relative, sorted.
fn listing(dir: &Path) -> Vec<String> {
    fn walk(base: &Path, dir: &Path, out: &mut Vec<String>) {
        for e in std::fs::read_dir(dir).unwrap() {
            let p = e.unwrap().path();
            out.push(p.strip_prefix(base).unwrap().display().to_string());
            let m = std::fs::symlink_metadata(&p).unwrap();
            if m.is_dir() {
                walk(base, &p, out);
            }
        }
    }
    let mut out = Vec::new();
    walk(dir, dir, &mut out);
    out.sort();
    out
}

// Catches: a hostile renewal conf (server and account made of `..`) steering the account
// read to a planted key outside certbot's accounts directory; a `.hidden` lineage name; a
// live/<name> link leading outside the certbot tree. Nothing may be written outside
// <store>/{versions,certs,accounts}.
#[test]
fn hostile_paths_are_refused() {
    let tmp = tempfile::tempdir().unwrap();
    let cb = tmp.path().join("nest/letsencrypt");
    let store = tmp.path().join("store");
    std::fs::create_dir_all(&cb).unwrap();
    // `accounts/x/../..` is the certbot dir; `../..` more reaches the tempdir, where a valid
    // account is planted.
    std::fs::create_dir_all(cb.join("accounts/x")).unwrap();
    let scratch = tmp.path().join("scratch");
    ec_account(&scratch);
    let planted = scratch
        .join("accounts/acme-v02.api.letsencrypt.org/directory")
        .join(ACCOUNT);
    for f in ["regr.json", "private_key.json"] {
        std::fs::copy(planted.join(f), tmp.path().join(f)).unwrap();
    }
    std::fs::remove_dir_all(&scratch).unwrap();

    let good = cert(&["evil.example"], 60);
    lineage(&cb, "evil.example", 1, &good, false);
    write(
        &cb.join("renewal/evil.example.conf"),
        "[renewalparams]\nserver = https://x/../..\naccount = ../..\n",
    );
    lineage(&cb, ".hidden", 1, &cert(&["hidden.example"], 60), false);
    // live/linked is a link to a directory holding a valid pair outside the tree.
    let outside = tmp.path().join("outside");
    let pems = cert(&["linked.example"], 60);
    write(&outside.join("fullchain.pem"), &pems.0);
    write(&outside.join("privkey.pem"), &pems.1);
    std::os::unix::fs::symlink(&outside, cb.join("live/linked")).unwrap();

    let outside_before: Vec<String> = listing(tmp.path())
        .into_iter()
        .filter(|p| !p.starts_with("store"))
        .collect();
    let r = import_certbot(&cb, &store, false).unwrap();
    let all = r.lines.join("\n");
    assert!(
        all.contains("skipped .hidden: not a usable directory name"),
        "{all}"
    );
    assert!(all.contains("skipped linked: not a directory"), "{all}");
    assert!(all.contains("imported evil.example"), "{all}");
    assert!(all.contains("not usable"), "{all}");
    assert!(!all.contains("account: imported"), "{all}");

    let s = ManagedStore::open(&store).unwrap();
    assert_eq!(s.read_meta("evil.example").unwrap().unwrap().account, "");
    assert!(s.read_meta("linked").unwrap().is_none());
    assert_eq!(
        std::fs::read_dir(store.join("accounts")).unwrap().count(),
        0
    );
    let mut top: Vec<String> = std::fs::read_dir(&store)
        .unwrap()
        .map(|e| e.unwrap().file_name().into_string().unwrap())
        .collect();
    top.sort();
    assert_eq!(top, ["accounts", "certs", "versions"]);
    let outside_after: Vec<String> = listing(tmp.path())
        .into_iter()
        .filter(|p| !p.starts_with("store"))
        .collect();
    assert_eq!(outside_before, outside_after);
}

// Catches: a lineage whose name is not UTF-8 vanishing from the report instead of being
// listed as skipped.
#[test]
fn non_utf8_lineage_is_reported() {
    use std::os::unix::ffi::OsStrExt;
    let (_t, cb, store) = fixture();
    let bad = cb
        .join("live")
        .join(std::ffi::OsStr::from_bytes(b"bad\xff"));
    if std::fs::create_dir_all(&bad).is_err() {
        return; // this filesystem refuses such names; nothing to test
    }
    let r = import_certbot(&cb, &store, false).unwrap();
    assert_eq!((r.imported, r.skipped), (0, 1), "{:#?}", r.lines);
    assert!(
        r.lines[0].starts_with("skipped bad") && r.lines[0].contains("not UTF-8"),
        "{:#?}",
        r.lines
    );
}

// Catches: reading an unbounded file (a huge file or a link to a device) into memory: a
// private key, then an account registration, over 1 MiB are skipped with a reason.
#[test]
fn oversized_files_are_refused() {
    let (_t, cb, store) = fixture();
    lineage(&cb, "a.example", 1, &cert(&["a.example"], 60), true);
    let big = "a".repeat((1 << 20) + 1);
    write(&cb.join("archive/a.example/privkey1.pem"), &big);
    lineage(&cb, "b.example", 1, &cert(&["b.example"], 60), true);
    ec_account(&cb);
    write(
        &cb.join("accounts/acme-v02.api.letsencrypt.org/directory")
            .join(ACCOUNT)
            .join("regr.json"),
        &big,
    );
    let r = import_certbot(&cb, &store, false).unwrap();
    let all = r.lines.join("\n");
    assert!(
        all.contains("skipped a.example: privkey.pem cannot be read (or is over 1 MiB)"),
        "{all}"
    );
    assert!(all.contains("imported b.example"), "{all}");
    assert!(
        all.contains("not imported (its registration file is missing or over 1 MiB)"),
        "{all}"
    );
}

/// Regression caught: a lineage with a wildcard name is imported silently, though anvil
/// cannot renew it without a DNS provider: it would expire without the operator knowing.
#[test]
fn wildcard_lineage_warns_it_cannot_be_renewed() {
    let (_tmp, le, store) = fixture();
    lineage(
        &le,
        "example.com",
        1,
        &cert(&["example.com", "*.example.com"], 60),
        false,
    );
    lineage(
        &le,
        "plain.example",
        1,
        &cert(&["plain.example"], 60),
        false,
    );
    let report = import_certbot(&le, &store, false).unwrap();
    let warnings: Vec<&String> = report
        .lines
        .iter()
        .filter(|l| l.starts_with("warning:"))
        .collect();
    assert_eq!(
        warnings,
        [
            &"warning: example.com: anvil cannot renew *.example.com (needs a [acme.dns] \
           provider to renew); renew it outside anvil or it expires"
                .to_string()
        ],
        "{:?}",
        report.lines
    );
}
