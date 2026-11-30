use anvil_policy::Host;
use anvil_tls::{CertStore, SniResolver, StoreError, covers, server_config};
use rcgen::{CertificateParams, KeyPair, SanType};
use rustls::pki_types::{CertificateDer, ServerName};
use std::path::Path;
use std::sync::Arc;
use std::time::SystemTime;

/// Write `<root>/<dir>/fullchain.pem` and `privkey.pem` (mode 0600) for a
/// self-signed certificate valid for `sans`. Returns the certificate DER.
fn write_cert(root: &Path, dir: &str, sans: &[&str]) -> CertificateDer<'static> {
    write_cert_with(root, dir, sans, 0o600, None)
}

fn write_cert_with(
    root: &Path,
    dir: &str,
    sans: &[&str],
    key_mode: u32,
    expired: Option<()>,
) -> CertificateDer<'static> {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = sans
        .iter()
        .map(|s| SanType::DnsName((*s).try_into().unwrap()))
        .collect();
    if expired.is_some() {
        params.not_before = rcgen::date_time_ymd(2020, 1, 1);
        params.not_after = rcgen::date_time_ymd(2021, 1, 1);
    }
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let d = root.join(dir);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("fullchain.pem"), cert.pem()).unwrap();
    let key_path = d.join("privkey.pem");
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    set_mode(&key_path, key_mode);
    cert.der().clone()
}

#[cfg(unix)]
fn set_mode(p: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(p, std::fs::Permissions::from_mode(mode)).unwrap();
}
#[cfg(not(unix))]
fn set_mode(_: &Path, _: u32) {}

fn host(s: &str) -> Host {
    Host::parse(s).unwrap()
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| s.to_string()).collect()
}

fn resolver(root: &Path, default: Option<&str>) -> (SniResolver, CertStore) {
    let (store, errs) = CertStore::load(root, default).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    (SniResolver::new(&store), store)
}

fn entry<'a>(store: &'a CertStore, name: &str) -> &'a anvil_tls::CertEntry {
    store.entries().iter().find(|e| e.name == name).unwrap()
}

#[test]
fn loads_cert_dirs() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "a.example", &["a.example", "www.a.example"]);
    write_cert(t.path(), "wild", &["*.b.example", "B.Example"]);
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    assert!(errs.is_empty());
    let all: Vec<_> = store.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(all, ["a.example", "wild"]);
    assert_eq!(
        entry(&store, "a.example").dns_names,
        ["a.example", "www.a.example"]
    );
    assert_eq!(
        entry(&store, "wild").dns_names,
        ["*.b.example", "b.example"]
    );
    assert!(entry(&store, "a.example").not_after > SystemTime::now());
    assert!(store.default_entry().is_none());
}

#[test]
fn bad_dir_skipped_and_reported() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "good", &["good.example"]);
    std::fs::create_dir(t.path().join("empty")).unwrap();
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    assert_eq!(store.entries().len(), 1);
    assert_eq!(errs.len(), 1);
    assert!(errs[0].dir.ends_with("empty"));
}

#[test]
fn bad_default_is_fatal() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "good", &["good.example"]);
    std::fs::create_dir(t.path().join("broken")).unwrap();
    let e = CertStore::load(t.path(), Some("broken")).unwrap_err();
    assert!(matches!(e, StoreError::Default { .. }), "{e}");
    let e = CertStore::load(t.path(), Some("missing")).unwrap_err();
    assert!(matches!(e, StoreError::Default { .. }), "{e}");
    assert!(CertStore::load(t.path(), Some("good")).is_ok());
}

#[cfg(unix)]
#[test]
fn world_readable_key_refused() {
    // Regression caught: the key mode is not checked, so a 0644 key loads.
    let t = tempfile::tempdir().unwrap();
    write_cert_with(t.path(), "open", &["open.example"], 0o644, None);
    write_cert_with(t.path(), "group", &["group.example"], 0o640, None);
    write_cert(t.path(), "ok", &["ok.example"]);
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    let loaded: Vec<_> = store.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(loaded, ["ok"]);
    assert_eq!(errs.len(), 2);
    assert!(
        errs.iter().all(|e| e.reason.contains("chmod 600")),
        "{errs:?}"
    );
    let e = CertStore::load(t.path(), Some("open")).unwrap_err();
    assert!(matches!(e, StoreError::Default { .. }));
}

#[test]
fn mismatched_key_refused() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "one", &["one.example"]);
    write_cert(t.path(), "two", &["two.example"]);
    std::fs::copy(
        t.path().join("two/privkey.pem"),
        t.path().join("one/privkey.pem"),
    )
    .unwrap();
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    assert_eq!(store.entries().len(), 1);
    assert!(errs[0].reason.contains("does not match"), "{errs:?}");
}

#[test]
fn exact_beats_wildcard() {
    // Regression caught: the wildcard is consulted before the exact name, so
    // the wildcard certificate answers for a name that has its own certificate.
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "a-wild", &["*.example.com"]);
    write_cert(t.path(), "z-exact", &["www.example.com"]);
    let (r, store) = resolver(t.path(), None);
    let exact = entry(&store, "z-exact").key.clone();
    let wild = entry(&store, "a-wild").key.clone();
    assert!(Arc::ptr_eq(
        &r.select(Some("www.example.com")).unwrap(),
        &exact
    ));
    assert!(Arc::ptr_eq(
        &r.select(Some("WWW.Example.com.")).unwrap(),
        &exact
    ));
    assert!(Arc::ptr_eq(
        &r.select(Some("api.example.com")).unwrap(),
        &wild
    ));
}

/// A certificate for `sans` valid from the start of 2020 to the start of `until` (a year).
fn write_cert_until(root: &Path, dir: &str, sans: &[&str], until: i32) {
    let mut params = CertificateParams::new(Vec::<String>::new()).unwrap();
    params.subject_alt_names = sans
        .iter()
        .map(|s| SanType::DnsName((*s).try_into().unwrap()))
        .collect();
    params.not_before = rcgen::date_time_ymd(2020, 1, 1);
    params.not_after = rcgen::date_time_ymd(until, 1, 1);
    let key = KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    let d = root.join(dir);
    std::fs::create_dir_all(&d).unwrap();
    std::fs::write(d.join("fullchain.pem"), cert.pem()).unwrap();
    let key_path = d.join("privkey.pem");
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    set_mode(&key_path, 0o600);
}

#[test]
fn latest_unexpired_certificate_wins() {
    // Regression caught: the certificate whose directory sorts first answers for a name, so
    // a freshly issued managed certificate stays hidden behind an older unmanaged one (or an
    // expired one) until that directory is removed.
    let t = tempfile::tempdir().unwrap();
    write_cert_until(t.path(), "a-unmanaged", &["www.example.com"], 2030);
    write_cert_until(t.path(), "z-managed", &["www.example.com"], 2040);
    write_cert_until(t.path(), "a-expired", &["x.example.com"], 2021);
    write_cert_until(t.path(), "z-fresh", &["x.example.com"], 2030);
    // An expired exact certificate loses to an unexpired wildcard.
    write_cert_until(t.path(), "a-exact-expired", &["w.wild.example"], 2021);
    write_cert_until(t.path(), "z-wild", &["*.wild.example"], 2030);
    // Expired, but nothing else covers the name: it is still served.
    write_cert_until(t.path(), "only-expired", &["only.example.com"], 2021);
    let (r, store) = resolver(t.path(), None);
    let pick = |sni: &str, dir: &str| {
        assert!(
            Arc::ptr_eq(&r.select(Some(sni)).unwrap(), &entry(&store, dir).key),
            "{sni} should be served by {dir}"
        );
    };
    pick("www.example.com", "z-managed");
    pick("x.example.com", "z-fresh");
    pick("w.wild.example", "z-wild");
    pick("only.example.com", "only-expired");
}

#[test]
fn wildcard_one_label_only() {
    // Regression caught: a wildcard matches by suffix, so `example.com` or
    // `a.b.example.com` is served a certificate that does not cover it.
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "wild", &["*.example.com"]);
    let (r, _) = resolver(t.path(), None);
    assert!(r.select(Some("a.example.com")).is_some());
    assert!(r.select(Some("example.com")).is_none());
    assert!(r.select(Some("a.b.example.com")).is_none());
    assert!(r.names_for(Some("a.b.example.com")).is_none());
}

#[test]
fn unknown_sni_uses_default() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "main", &["main.example"]);
    write_cert(t.path(), "dflt", &["dflt.example", "*.dflt.example"]);
    let (r, store) = resolver(t.path(), Some("dflt"));
    let d = entry(&store, "dflt").key.clone();
    assert!(Arc::ptr_eq(&r.select(Some("other.example")).unwrap(), &d));
    assert!(Arc::ptr_eq(&r.select(None).unwrap(), &d));
    assert_eq!(
        &*r.names_for(Some("other.example")).unwrap(),
        ["dflt.example", "*.dflt.example"]
    );
    assert_eq!(
        &*r.names_for(None).unwrap(),
        ["dflt.example", "*.dflt.example"]
    );
    assert_eq!(
        &*r.names_for(Some("main.example")).unwrap(),
        ["main.example"]
    );
}

#[test]
fn unknown_sni_without_default_fails() {
    // Regression caught: with no default configured, an unknown or absent SNI
    // is handed some certificate (for example the first one) instead of failing.
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "main", &["main.example"]);
    let (r, _) = resolver(t.path(), None);
    assert!(r.select(Some("other.example")).is_none());
    assert!(r.select(None).is_none());
    assert!(r.names_for(Some("other.example")).is_none());
    assert!(r.names_for(None).is_none());
}

#[test]
fn covers_rules() {
    let n = names(&["example.com", "*.example.com"]);
    assert!(covers(&n, &host("example.com")));
    assert!(covers(&n, &host("a.example.com")));
    assert!(covers(&n, &host("A.Example.com:8443")));
    assert!(!covers(&n, &host("a.b.example.com")));
    assert!(!covers(&n, &host("badexample.com")));
    assert!(!covers(&n, &host("example.org")));
    let only_wild = names(&["*.example.com"]);
    assert!(!covers(&only_wild, &host("example.com")));
    assert!(!covers(&only_wild, &host("[::1]")));
    assert!(!covers(&[], &host("example.com")));
}

#[test]
fn swap_replaces_index() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "old", &["old.example"]);
    let (r, _) = resolver(t.path(), None);
    assert!(r.select(Some("old.example")).is_some());
    let t2 = tempfile::tempdir().unwrap();
    write_cert(t2.path(), "new", &["new.example"]);
    let (store2, _) = CertStore::load(t2.path(), None).unwrap();
    r.swap(store2);
    assert!(r.select(Some("old.example")).is_none());
    assert!(r.select(Some("new.example")).is_some());
}

#[test]
fn expired_cert_loads() {
    let t = tempfile::tempdir().unwrap();
    write_cert_with(t.path(), "old", &["old.example"], 0o600, Some(()));
    let (store, errs) = CertStore::load(t.path(), Some("old")).unwrap();
    assert!(errs.is_empty());
    assert!(entry(&store, "old").not_after < SystemTime::now());
}

/// Run a full in-memory TLS handshake; returns the client result and the
/// negotiated ALPN protocol.
fn handshake(
    cfg: Arc<rustls::ServerConfig>,
    trust: &CertificateDer<'static>,
    sni: &str,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<Option<Vec<u8>>, String> {
    let mut roots = rustls::RootCertStore::empty();
    roots.add(trust.clone()).unwrap();
    let mut ccfg = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_root_certificates(roots)
    .with_no_client_auth();
    ccfg.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec()];
    let mut client = rustls::ClientConnection::new(
        Arc::new(ccfg),
        ServerName::try_from(sni.to_string()).unwrap(),
    )
    .unwrap();
    let mut server = rustls::ServerConnection::new(cfg).unwrap();
    for _ in 0..20 {
        let mut buf = Vec::new();
        client.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            server
                .read_tls(&mut buf.as_slice())
                .map_err(|e| e.to_string())?;
            server
                .process_new_packets()
                .map_err(|e| format!("server: {e}"))?;
        }
        let mut buf = Vec::new();
        server.write_tls(&mut buf).unwrap();
        if !buf.is_empty() {
            client
                .read_tls(&mut buf.as_slice())
                .map_err(|e| e.to_string())?;
            client
                .process_new_packets()
                .map_err(|e| format!("client: {e}"))?;
        }
        if !client.is_handshaking() && !server.is_handshaking() {
            return Ok(client.alpn_protocol().map(|p| p.to_vec()));
        }
    }
    Err("handshake did not finish".to_string())
}

const BOTH: &[&rustls::SupportedProtocolVersion] =
    &[&rustls::version::TLS13, &rustls::version::TLS12];

#[test]
fn server_config_serves_by_sni_with_h2() {
    let t = tempfile::tempdir().unwrap();
    let der = write_cert(t.path(), "main", &["main.example"]);
    let (r, _) = resolver(t.path(), None);
    let cfg = server_config(Arc::new(r));
    // `acme-tls/1` is last, so a client offering anything else never negotiates it.
    assert_eq!(
        cfg.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()]
    );
    assert_eq!(
        handshake(cfg.clone(), &der, "main.example", BOTH)
            .unwrap()
            .unwrap(),
        b"h2"
    );
    // Regression caught: an unknown SNI with no default is handed another
    // certificate. The failure must come from the server, not from the client
    // rejecting the name.
    let e = handshake(cfg, &der, "other.example", BOTH).unwrap_err();
    assert!(e.starts_with("server:"), "{e}");
}

#[test]
fn tls12_and_tls13_both_accepted() {
    let t = tempfile::tempdir().unwrap();
    let der = write_cert(t.path(), "main", &["main.example"]);
    let (r, _) = resolver(t.path(), None);
    let cfg = server_config(Arc::new(r));
    for v in [&rustls::version::TLS12, &rustls::version::TLS13] {
        let alpn = handshake(cfg.clone(), &der, "main.example", &[v]).unwrap();
        assert_eq!(alpn.unwrap(), b"h2");
    }
}

#[cfg(unix)]
#[test]
fn symlinked_cert_dir_loads() {
    // Regression caught: symlinked certificate directories are ignored.
    let t = tempfile::tempdir().unwrap();
    let real = tempfile::tempdir().unwrap();
    write_cert(real.path(), "real", &["link.example"]);
    std::os::unix::fs::symlink(real.path().join("real"), t.path().join("link")).unwrap();
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    assert_eq!(entry(&store, "link").dns_names, ["link.example"]);
}

#[cfg(unix)]
#[test]
fn symlinked_default_loads() {
    let t = tempfile::tempdir().unwrap();
    let real = tempfile::tempdir().unwrap();
    write_cert(real.path(), "real", &["link.example"]);
    std::os::unix::fs::symlink(real.path().join("real"), t.path().join("link")).unwrap();
    let (store, _) = CertStore::load(t.path(), Some("link")).unwrap();
    assert_eq!(store.default_entry().unwrap().name, "link");
}

#[cfg(unix)]
#[test]
fn dangling_link_reported() {
    // Regression caught: a dangling link or stray file is silently ignored.
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "good", &["good.example"]);
    std::os::unix::fs::symlink(t.path().join("nowhere"), t.path().join("dangling")).unwrap();
    std::fs::write(t.path().join("README"), "x").unwrap();
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    assert_eq!(store.entries().len(), 1);
    assert_eq!(errs.len(), 2, "{errs:?}");
    assert!(errs.iter().any(|e| e.dir.ends_with("dangling")));
    assert!(errs.iter().any(|e| e.dir.ends_with("README")));
    let e = CertStore::load(t.path(), Some("dangling")).unwrap_err();
    assert!(
        matches!(e, StoreError::Default { ref reason, .. } if reason.contains("cannot be read")),
        "{e}"
    );
}

#[test]
fn trailing_dot_san_is_stripped() {
    // Regression caught: a SAN written `example.com.` never matches SNI.
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "dot", &["dot.example."]);
    let (r, store) = resolver(t.path(), None);
    assert_eq!(entry(&store, "dot").dns_names, ["dot.example"]);
    assert!(r.select(Some("dot.example")).is_some());
}

/// B12. Regression caught: a reload drops a directory that fails to load (a certbot rotation
/// half done, a key left group-readable), so its names fall to the default certificate.
/// `load_keeping` keeps the previous entry for it, reported with `kept`; a new directory
/// that fails has nothing to keep; a directory that is gone is dropped; the default failing
/// stays fatal; and a fixed directory loads its new certificate.
#[cfg(unix)]
#[test]
fn load_keeping_keeps_the_previous_entry_of_a_failing_dir() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "a", &["a.example"]);
    write_cert(t.path(), "b", &["b.example"]);
    write_cert(t.path(), "gone", &["gone.example"]);
    let (first, errs) = CertStore::load(t.path(), Some("a")).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    let r = SniResolver::new(&first);
    let old_b = entry(&first, "b").key.clone();

    // b's chain is half written, c is new and empty, gone is removed.
    std::fs::write(
        t.path().join("b/fullchain.pem"),
        "-----BEGIN CERTIFICATE-----\n",
    )
    .unwrap();
    std::fs::create_dir(t.path().join("c")).unwrap();
    std::fs::remove_dir_all(t.path().join("gone")).unwrap();
    let (store, errs) = CertStore::load_keeping(t.path(), Some("a"), &r.entries()).unwrap();
    let dirs: Vec<&str> = store.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(dirs, ["a", "b"]);
    assert!(Arc::ptr_eq(&entry(&store, "b").key, &old_b));
    assert_eq!(store.default_entry().unwrap().name, "a");
    let kept: Vec<(&str, bool)> = errs
        .iter()
        .map(|e| (e.dir.file_name().unwrap().to_str().unwrap(), e.kept))
        .collect();
    assert_eq!(kept, [("b", true), ("c", false)]);
    assert!(
        errs[0]
            .to_string()
            .contains("keeping the certificate loaded"),
        "{}",
        errs[0]
    );
    assert!(!errs[1].to_string().contains("keeping"), "{}", errs[1]);
    r.swap(store);
    assert_eq!(
        r.names_for(Some("b.example")).as_deref(),
        Some(&names(&["b.example"])[..])
    );

    // The default failing stays fatal (the caller keeps everything), previous or not.
    set_mode(&t.path().join("a/privkey.pem"), 0o640);
    for previous in [r.entries(), Vec::new()] {
        assert!(matches!(
            CertStore::load_keeping(t.path(), Some("a"), &previous),
            Err(StoreError::Default { .. })
        ));
    }
    set_mode(&t.path().join("a/privkey.pem"), 0o600);

    // Fixed: the next load serves the new certificate.
    let new_b = write_cert(t.path(), "b", &["b.example"]);
    let (store, errs) = CertStore::load_keeping(t.path(), Some("a"), &r.entries()).unwrap();
    assert_eq!(errs.len(), 1, "only c: {errs:?}");
    assert_eq!(entry(&store, "b").key.cert[0], new_b);
}

/// The directory names of a load, with whether each failure kept its previous entry.
fn outcome(store: &CertStore, errs: &[anvil_tls::LoadError]) -> (Vec<String>, Vec<(String, bool)>) {
    let dirs = store.entries().iter().map(|e| e.name.clone()).collect();
    let errs = errs
        .iter()
        .map(|e| {
            (
                e.dir.file_name().unwrap().to_string_lossy().into_owned(),
                e.kept,
            )
        })
        .collect();
    (dirs, errs)
}

/// R9. Regression caught: deleting a directory's key and chain (to stop serving a leaked
/// key) keeps the old key served on every reload, forever, while a restart drops it; so
/// does shredding the archive files the links of a certbot directory lead to. A directory
/// where neither file is there any more (following links) is dropped like a removed
/// directory (and reported); one where only one of them is missing or leads nowhere (a
/// certbot rotation half done) keeps its certificate.
#[cfg(unix)]
#[test]
fn a_directory_with_neither_file_is_dropped_on_reload() {
    let t = tempfile::tempdir().unwrap();
    for d in ["both", "nokey", "nochain", "dangling", "rotating"] {
        write_cert(t.path(), d, &[&format!("{d}.example")]);
    }
    let (first, errs) = CertStore::load(t.path(), None).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    let previous = first.entries().to_vec();

    for f in ["fullchain.pem", "privkey.pem"] {
        std::fs::remove_file(t.path().join("both").join(f)).unwrap();
    }
    std::fs::remove_file(t.path().join("nokey/privkey.pem")).unwrap();
    std::fs::remove_file(t.path().join("nochain/fullchain.pem")).unwrap();
    let dangling = t.path().join("dangling");
    std::fs::remove_file(dangling.join("fullchain.pem")).unwrap();
    std::fs::remove_file(dangling.join("privkey.pem")).unwrap();
    std::os::unix::fs::symlink("../../archive/privkey9.pem", dangling.join("privkey.pem")).unwrap();
    std::os::unix::fs::symlink(
        "../../archive/fullchain9.pem",
        dangling.join("fullchain.pem"),
    )
    .unwrap();
    let rotating = t.path().join("rotating");
    std::fs::remove_file(rotating.join("privkey.pem")).unwrap();
    std::os::unix::fs::symlink("../../archive/privkey9.pem", rotating.join("privkey.pem")).unwrap();

    let (store, errs) = CertStore::load_keeping(t.path(), None, &previous).unwrap();
    let (dirs, errs) = outcome(&store, &errs);
    assert_eq!(dirs, ["nochain", "nokey", "rotating"]);
    assert_eq!(
        errs,
        [
            ("both".to_string(), false),
            ("dangling".to_string(), false),
            ("nochain".to_string(), true),
            ("nokey".to_string(), true),
            ("rotating".to_string(), true),
        ]
    );
}

/// R9. Regression caught: a loaded directory that cannot be searched (certbot or a package
/// upgrade resetting `/etc/letsencrypt/live` to 0700 with anvil not its owner) counts as
/// holding neither file, so a reload drops every certificate in it and its names fall to
/// the default certificate: the B12 outage again. Only "not found" for both files drops a
/// directory; any other error (permission denied, I/O) keeps its certificate.
#[cfg(unix)]
#[test]
fn a_certificate_directory_that_cannot_be_read_keeps_its_certificate() {
    let t = tempfile::tempdir().unwrap();
    let probe = t.path().join("probe");
    std::fs::write(&probe, "x").unwrap();
    set_mode(&probe, 0o000);
    let unreadable = std::fs::read(&probe).is_err();
    std::fs::remove_file(&probe).unwrap();
    if !unreadable {
        eprintln!("skipped: this user (root) reads a file whatever its mode");
        return;
    }
    let vault = tempfile::tempdir().unwrap();
    for d in ["locked", "keyless", "chainless", "linked"] {
        write_cert(t.path(), d, &[&format!("{d}.example")]);
    }
    let (first, errs) = CertStore::load(t.path(), None).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    let previous = first.entries().to_vec();

    // linked: its key is a link into a directory anvil cannot search, its chain is gone.
    let linked = t.path().join("linked");
    std::fs::rename(linked.join("privkey.pem"), vault.path().join("privkey.pem")).unwrap();
    std::os::unix::fs::symlink(vault.path().join("privkey.pem"), linked.join("privkey.pem"))
        .unwrap();
    std::fs::remove_file(linked.join("fullchain.pem")).unwrap();
    let locked = [
        t.path().join("locked"),
        t.path().join("keyless/privkey.pem"),
        t.path().join("chainless/fullchain.pem"),
        vault.path().to_path_buf(),
    ];
    for p in &locked {
        set_mode(p, 0o000);
    }
    let result = CertStore::load_keeping(t.path(), None, &previous);
    for (p, mode) in locked.iter().zip([0o700, 0o600, 0o644, 0o700]) {
        set_mode(p, mode);
    }

    let (store, errs) = result.unwrap();
    let (dirs, errs) = outcome(&store, &errs);
    assert_eq!(dirs, ["chainless", "keyless", "linked", "locked"]);
    assert_eq!(
        errs,
        [
            ("chainless".to_string(), true),
            ("keyless".to_string(), true),
            ("linked".to_string(), true),
            ("locked".to_string(), true),
        ]
    );
}

/// Audit M4 (R9). Regression caught: a loaded certificate directory replaced by a regular
/// file (or a link to one) was reported as stray, a warning, and dropped: its names fell
/// to the default certificate and `anvil reload` exited 0. A name loaded before is never
/// stray. Something that is not a directory where one was is not how a certificate is
/// removed (removing the entry is), so the previous entry is kept and reported as an
/// error, until fresh entries cover its names.
#[cfg(unix)]
#[test]
fn a_loaded_directory_now_a_file_keeps_its_certificate_and_is_an_error() {
    let t = tempfile::tempdir().unwrap();
    for d in ["a", "file", "linked", "covered"] {
        write_cert(t.path(), d, &[&format!("{d}.example")]);
    }
    let (first, errs) = CertStore::load(t.path(), None).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    let previous = first.entries().to_vec();

    for d in ["file", "linked", "covered"] {
        std::fs::remove_dir_all(t.path().join(d)).unwrap();
    }
    std::fs::write(t.path().join("file"), "x").unwrap();
    std::fs::write(t.path().join("covered"), "x").unwrap();
    let elsewhere = tempfile::NamedTempFile::new().unwrap();
    std::os::unix::fs::symlink(elsewhere.path(), t.path().join("linked")).unwrap();
    // A fresh directory now serves covered.example: the kept entry gives way to it.
    write_cert(t.path(), "covered2", &["covered.example"]);

    let (store, errs) = CertStore::load_keeping(t.path(), None, &previous).unwrap();
    let stray: Vec<bool> = errs.iter().map(|e| e.stray).collect();
    let (dirs, errs) = outcome(&store, &errs);
    assert_eq!(dirs, ["a", "covered2", "file", "linked"]);
    assert_eq!(
        errs,
        [
            ("covered".to_string(), false),
            ("file".to_string(), true),
            ("linked".to_string(), true),
        ]
    );
    assert_eq!(
        stray,
        [false, false, false],
        "a name loaded before is never stray"
    );
    let r = SniResolver::new(&store);
    for n in ["file.example", "linked.example"] {
        assert!(r.select(Some(n)).is_some(), "{n} still served");
    }

    // Removing the entry is what stops serving it.
    std::fs::remove_file(t.path().join("file")).unwrap();
    let (store, errs) = CertStore::load_keeping(t.path(), None, store.entries()).unwrap();
    let (dirs, _) = outcome(&store, &errs);
    assert!(!dirs.contains(&"file".to_string()), "{dirs:?}");
}

/// Regression caught: a stray file in the certificate directory (`.DS_Store`, a README)
/// reported like a broken certificate, which a reload logs at error level every time; and
/// a directory whose name starts with a dot, called stray, is loaded and served all the
/// same (`.b.disabled/` serves b.example). An entry that is not a directory, or whose name
/// starts with a dot, is marked stray (a warning), and a dot name is never loaded; a
/// directory that holds no certificate is not stray.
#[test]
fn a_stray_entry_is_marked_stray() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "a", &["a.example"]);
    write_cert(t.path(), ".b.disabled", &["b.example"]);
    std::fs::write(t.path().join(".DS_Store"), "x").unwrap();
    std::fs::write(t.path().join("README"), "x").unwrap();
    std::fs::create_dir(t.path().join(".git")).unwrap();
    std::fs::create_dir(t.path().join("empty")).unwrap();
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    let dirs: Vec<&str> = store.entries().iter().map(|e| e.name.as_str()).collect();
    assert_eq!(dirs, ["a"]);
    assert!(SniResolver::new(&store).select(Some("b.example")).is_none());
    let stray: Vec<(String, bool)> = errs
        .iter()
        .map(|e| {
            (
                e.dir.file_name().unwrap().to_string_lossy().into_owned(),
                e.stray,
            )
        })
        .collect();
    assert_eq!(
        stray,
        [
            (".DS_Store".to_string(), true),
            (".b.disabled".to_string(), true),
            (".git".to_string(), true),
            ("README".to_string(), true),
            ("empty".to_string(), false),
        ]
    );
}

/// Renaming a certificate directory to a dot name and reloading stops serving it: the
/// old name is gone, so its entry is dropped, and the dot name is skipped as stray.
#[test]
fn renaming_a_directory_to_a_dot_name_disables_it() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "a", &["a.example"]);
    write_cert(t.path(), "b", &["b.example"]);
    let (first, errs) = CertStore::load(t.path(), None).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    std::fs::rename(t.path().join("b"), t.path().join(".b.disabled")).unwrap();
    let (store, errs) = CertStore::load_keeping(t.path(), None, first.entries()).unwrap();
    let (dirs, _) = outcome(&store, &errs);
    assert_eq!(dirs, ["a"]);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert!(errs[0].dir.ends_with(".b.disabled") && errs[0].stray && !errs[0].kept);
    // A default certificate under a dot name is refused like a missing one.
    assert!(matches!(
        CertStore::load(t.path(), Some(".b.disabled")),
        Err(StoreError::Default { .. })
    ));
}

/// Regression caught: a reload keeps the old entry of a broken directory, and that entry,
/// having the latest expiry, goes on answering for its names although another directory
/// now loads a good certificate for all of them. A kept entry whose names the freshly
/// loaded entries all cover (an exact name, or one label under a wildcard) is dropped; one
/// with a name nothing fresh covers is kept. A wildcard name is covered only by the same
/// wildcard.
#[cfg(unix)]
#[test]
fn a_kept_entry_covered_by_a_fresh_one_is_dropped() {
    let t = tempfile::tempdir().unwrap();
    write_cert_until(
        t.path(),
        "old",
        &["www.example.com", "w.wild.example"],
        2040,
    );
    write_cert_until(t.path(), "new", &["www.example.com"], 2035);
    write_cert_until(t.path(), "wild", &["*.wild.example"], 2035);
    write_cert_until(
        t.path(),
        "partial",
        &["x.example.com", "y.example.com"],
        2040,
    );
    write_cert_until(t.path(), "x", &["x.example.com"], 2035);
    write_cert_until(t.path(), "oldwild", &["*.z.example"], 2040);
    write_cert_until(t.path(), "z", &["a.z.example"], 2035);
    let (first, errs) = CertStore::load(t.path(), None).unwrap();
    assert!(errs.is_empty(), "{errs:?}");
    for d in ["old", "partial", "oldwild"] {
        std::fs::write(
            t.path().join(d).join("fullchain.pem"),
            "-----BEGIN CERTIFICATE-----\n",
        )
        .unwrap();
    }
    let (store, errs) = CertStore::load_keeping(t.path(), None, first.entries()).unwrap();
    let (dirs, errs) = outcome(&store, &errs);
    assert_eq!(dirs, ["new", "oldwild", "partial", "wild", "x", "z"]);
    assert_eq!(
        errs,
        [
            ("old".to_string(), false),
            ("oldwild".to_string(), true),
            ("partial".to_string(), true),
        ]
    );
    let r = SniResolver::new(&store);
    assert!(Arc::ptr_eq(
        &r.select(Some("www.example.com")).unwrap(),
        &entry(&store, "new").key
    ));
}

/// The value of the DER element at the start of `der` (tag, length, value), and the rest.
fn der_element(der: &[u8]) -> (&[u8], &[u8]) {
    let (len, at) = match der[1] {
        n if n < 0x80 => (usize::from(n), 2),
        n => {
            let k = usize::from(n & 0x7f);
            let len = der[2..2 + k]
                .iter()
                .fold(0, |acc, b| (acc << 8) | usize::from(*b));
            (len, 2 + k)
        }
    };
    (&der[at..at + len], &der[at + len..])
}

/// The privateKey of a PKCS#8 PrivateKeyInfo: PKCS#1 for RSA, SEC1 for EC.
fn pkcs8_inner(pkcs8: &[u8]) -> Vec<u8> {
    let (info, _) = der_element(pkcs8);
    let (_, rest) = der_element(info); // version
    let (_, rest) = der_element(rest); // algorithm
    assert_eq!(rest[0], 0x04, "an OCTET STRING");
    der_element(rest).0.to_vec()
}

fn pem_of(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// anvil decodes the key's PEM itself (so it can wipe every copy): a key in each of the
/// three PEM forms certbot, openssl and anvil write loads and serves, and one whose armor
/// is broken is refused with a reason that names no key content.
#[test]
fn each_private_key_label_loads() {
    let t = tempfile::tempdir().unwrap();
    let rsa = KeyPair::generate_for(&rcgen::PKCS_RSA_SHA256).unwrap();
    let ec = KeyPair::generate().unwrap();
    let pairs = [
        ("pkcs8", &ec, pem_of("PRIVATE KEY", &ec.serialize_der())),
        (
            "pkcs1",
            &rsa,
            pem_of("RSA PRIVATE KEY", &pkcs8_inner(&rsa.serialize_der())),
        ),
        (
            "sec1",
            &ec,
            pem_of("EC PRIVATE KEY", &pkcs8_inner(&ec.serialize_der())),
        ),
        (
            "broken",
            &ec,
            ec.serialize_pem().replace("-----END PRIVATE KEY-----", ""),
        ),
    ];
    for (dir, key, pem) in &pairs {
        let mut params = CertificateParams::new(vec![format!("{dir}.example")]).unwrap();
        params.subject_alt_names = vec![SanType::DnsName(
            format!("{dir}.example").try_into().unwrap(),
        )];
        let cert = params.self_signed(*key).unwrap();
        let d = t.path().join(dir);
        std::fs::create_dir(&d).unwrap();
        std::fs::write(d.join("fullchain.pem"), cert.pem()).unwrap();
        std::fs::write(d.join("privkey.pem"), pem).unwrap();
        set_mode(&d.join("privkey.pem"), 0o600);
    }
    let (store, errs) = CertStore::load(t.path(), None).unwrap();
    let (dirs, _) = outcome(&store, &errs);
    assert_eq!(dirs, ["pkcs1", "pkcs8", "sec1"]);
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].reason, "privkey.pem: the PEM armor is malformed");
    let r = SniResolver::new(&store);
    for d in ["pkcs1", "pkcs8", "sec1"] {
        assert!(r.select(Some(&format!("{d}.example"))).is_some(), "{d}");
    }
}

/// Runs `CertStore::load(dir)` on its own thread; panics when it has not returned in 10s.
fn load_within(dir: &Path) -> Vec<anvil_tls::LoadError> {
    let (tx, rx) = std::sync::mpsc::channel();
    let dir = dir.to_path_buf();
    std::thread::spawn(move || {
        let _ = tx.send(CertStore::load(&dir, None).map(|(_, errs)| errs));
    });
    rx.recv_timeout(std::time::Duration::from_secs(10))
        .expect("the load blocked")
        .unwrap()
}

/// Regression caught: a FIFO named `privkey.pem` (or a chain linked to a device) blocks
/// the load forever, under the reload lock, so no reload or ACME write ever finishes. It
/// is refused as not a regular file.
#[cfg(unix)]
#[test]
fn a_fifo_in_a_certificate_directory_does_not_block_the_load() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "a", &["a.example"]);
    write_cert(t.path(), "b", &["b.example"]);
    let key = t.path().join("a/privkey.pem");
    std::fs::remove_file(&key).unwrap();
    let made = std::process::Command::new("mkfifo")
        .arg(&key)
        .status()
        .unwrap();
    assert!(made.success());
    std::fs::remove_file(t.path().join("b/fullchain.pem")).unwrap();
    std::os::unix::fs::symlink("/dev/null", t.path().join("b/fullchain.pem")).unwrap();
    let errs = load_within(t.path());
    let reasons: Vec<&str> = errs.iter().map(|e| e.reason.as_str()).collect();
    assert_eq!(
        reasons,
        [
            "privkey.pem is not a regular file",
            "fullchain.pem is not a regular file"
        ]
    );
}

/// Regression caught: a certificate file is read without a limit (a chain grown huge, or
/// linked to an endless file), so one directory can take all the memory. Files over 1 MiB
/// are refused.
#[test]
fn an_oversized_certificate_file_is_refused() {
    let t = tempfile::tempdir().unwrap();
    write_cert(t.path(), "a", &["a.example"]);
    let chain = t.path().join("a/fullchain.pem");
    let mut pem = std::fs::read(&chain).unwrap();
    pem.resize(pem.len() + (1 << 20), b'\n');
    std::fs::write(&chain, pem).unwrap();
    let errs = load_within(t.path());
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].reason, "fullchain.pem is larger than 1 MiB");
    // A file of exactly 1 MiB still loads.
    write_cert(t.path(), "a", &["a.example"]);
    let mut pem = std::fs::read(&chain).unwrap();
    pem.resize(1 << 20, b'\n');
    std::fs::write(&chain, pem).unwrap();
    assert!(load_within(t.path()).is_empty());
}
