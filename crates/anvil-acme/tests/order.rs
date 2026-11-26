//! Accounts and orders against Pebble on loopback. Nothing here contacts a real CA.

mod common;

use anvil_acme::account::load_or_create;
use anvil_acme::order::issue;
use anvil_acme::store::ManagedStore;
use anvil_acme::{AcmeError, Challenge};
use common::pebble::Pebble;
use common::responder::{Event, TestResponder};
use rustls::RootCertStore;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::ServerCertVerifier;
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName, UnixTime, pem::PemObject};
use rustls::sign::CertifiedKey;
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;

const EMAIL: &str = "ops@example.test";

fn names(n: &[&str]) -> Vec<String> {
    n.iter().map(|s| s.to_string()).collect()
}

/// The chain verifies to Pebble's issuing root for each name, and the key matches it.
fn assert_valid_issue(issued: &anvil_acme::Issued, root: RootCertStore, names: &[&str]) {
    let chain: Vec<CertificateDer<'static>> =
        CertificateDer::pem_slice_iter(issued.chain_pem.as_bytes())
            .collect::<Result<_, _>>()
            .unwrap();
    assert!(chain.len() >= 2, "expected leaf and intermediate");
    let verifier = WebPkiServerVerifier::builder_with_provider(
        Arc::new(root),
        Arc::new(aws_lc_rs::default_provider()),
    )
    .build()
    .unwrap();
    for n in names {
        verifier
            .verify_server_cert(
                &chain[0],
                &chain[1..],
                &ServerName::try_from(n.to_string()).unwrap(),
                &[],
                UnixTime::now(),
            )
            .unwrap_or_else(|e| panic!("{n}: {e}"));
    }
    let key = PrivateKeyDer::from_pem_slice(issued.key_pem.as_bytes()).unwrap();
    let signer = aws_lc_rs::sign::any_supported_type(&key).unwrap();
    CertifiedKey::new(chain, signer).keys_match().unwrap();
    assert!(issued.not_after > time::OffsetDateTime::now_utc());
}

async fn account(p: &Pebble, dir: &std::path::Path) -> anvil_acme::Account {
    let store = ManagedStore::open(dir).unwrap();
    load_or_create(&store, &p.directory_url, EMAIL, &p.api_roots())
        .await
        .unwrap()
}

/// Regression caught: a new ACME account is registered on every start (rate limits, lost
/// order history), one CA's account is used for another (a staging call sent to the stored
/// production CA), or an account file other users can read is accepted.
#[tokio::test]
async fn account_created_once_and_reloaded() {
    let p = Pebble::start();
    let other = Pebble::start();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();

    let first = load_or_create(&store, &p.directory_url, EMAIL, &p.api_roots())
        .await
        .unwrap();
    let path = store.account_path(&p.directory_url);
    assert_eq!(path.parent().unwrap(), root.join("accounts"));
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert_eq!(
        first.file_name(),
        path.file_name().unwrap().to_str().unwrap()
    );
    let saved = std::fs::read(&path).unwrap();

    let second = load_or_create(&store, &p.directory_url, EMAIL, &p.api_roots())
        .await
        .unwrap();
    assert_eq!(first.id(), second.id());
    assert_eq!(
        std::fs::read(&path).unwrap(),
        saved,
        "the account file was rewritten"
    );

    // Another CA directory gets its own account and its own file.
    let third = load_or_create(&store, &other.directory_url, EMAIL, &other.api_roots())
        .await
        .unwrap();
    assert_ne!(third.file_name(), first.file_name());
    assert_eq!(std::fs::read(&path).unwrap(), saved);
    assert_eq!(std::fs::read_dir(root.join("accounts")).unwrap().count(), 2);
    // A trailing slash names the same file.
    assert_eq!(
        store.account_path(&format!("{}/", p.directory_url)),
        store.account_path(&p.directory_url)
    );

    // A file group or other can read is refused, not used.
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
    let err = load_or_create(&store, &p.directory_url, EMAIL, &p.api_roots())
        .await
        .unwrap_err();
    assert!(matches!(err, AcmeError::Store(_)), "{err}");
}

/// Regression caught: a read error on the account file is reported as "not found" or with
/// its kind dropped, so a permissions problem looks like a corrupt file.
#[tokio::test]
async fn account_io_error_keeps_its_kind() {
    let tmp = tempfile::tempdir().unwrap();
    let store = ManagedStore::open(&tmp.path().join("store")).unwrap();
    let url = "https://localhost:9/dir";
    // A directory where the file should be: reading it fails, and it is not "not found".
    std::fs::create_dir(store.account_path(url)).unwrap();
    let err = load_or_create(&store, url, EMAIL, &RootCertStore::empty())
        .await
        .unwrap_err();
    assert!(
        matches!(err, AcmeError::AccountIo(k) if k != std::io::ErrorKind::NotFound),
        "{err:?}"
    );
}

#[tokio::test]
async fn issue_over_http01_with_test_responder() {
    let mut p = Pebble::start();
    let tmp = tempfile::tempdir().unwrap();
    let acct = account(&p, &tmp.path().join("store")).await;
    let responder = TestResponder::new();
    let _server = responder.serve_http(p.take_http_listener());

    let want = ["a.http.example", "b.http.example"];
    let issued = issue(&acct, &names(&want), Challenge::Http01, &responder, None)
        .await
        .unwrap();
    assert_valid_issue(&issued, p.issuing_root().await, &want);

    // Every token that was put is removed, and nothing is left served.
    let log = responder.log();
    let puts: Vec<_> = log
        .iter()
        .filter_map(|e| match e {
            Event::PutHttp { token, .. } => Some(token.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(puts.len(), 2);
    for t in &puts {
        assert!(
            log.contains(&Event::Remove(t.clone())),
            "token not removed: {log:?}"
        );
    }
    assert_eq!(responder.outstanding(), 0);
}

#[tokio::test]
async fn issue_over_tls_alpn01_with_test_responder() {
    let mut p = Pebble::start();
    let tmp = tempfile::tempdir().unwrap();
    let acct = account(&p, &tmp.path().join("store")).await;
    let responder = TestResponder::new();
    let _server = responder.serve_alpn(p.take_tls_listener());

    let want = ["a.alpn.example", "b.alpn.example"];
    let issued = issue(&acct, &names(&want), Challenge::TlsAlpn01, &responder, None)
        .await
        .unwrap();
    assert_valid_issue(&issued, p.issuing_root().await, &want);

    // The name (not a token) is what is put and removed for TLS-ALPN-01.
    let log = responder.log();
    for n in want {
        assert!(log.contains(&Event::PutAlpn { name: n.into() }), "{log:?}");
        assert!(
            log.contains(&Event::Remove(n.into())),
            "name not removed: {log:?}"
        );
    }
    assert_eq!(responder.outstanding(), 0);
}

/// Regression caught: a CA error message (which can echo the challenge URL, token or key
/// authorization), the account key or the issued private key reaches an error's Display,
/// Debug or source chain, or a failed order leaves its challenge being served.
#[tokio::test]
async fn secrets_not_in_errors() {
    let mut p = Pebble::start();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let acct = account(&p, &root).await;
    let responder = TestResponder::sabotaged();
    let _server = responder.serve_http(p.take_http_listener());

    let err = issue(
        &acct,
        &names(&["fail.example"]),
        Challenge::Http01,
        &responder,
        None,
    )
    .await
    .unwrap_err();
    let ptype = err.problem_type().expect("a CA problem type");
    assert!(ptype.starts_with("urn:ietf:params:acme:error:"), "{ptype}");

    let log = responder.log();
    let (token, key_auth) = log
        .iter()
        .find_map(|e| match e {
            Event::PutHttp { token, key_auth } => Some((token.clone(), key_auth.clone())),
            _ => None,
        })
        .expect("a challenge was put");
    assert!(
        log.contains(&Event::Remove(token.clone())),
        "removal missing on failure"
    );
    assert_eq!(responder.outstanding(), 0);

    // The account key as stored, and its pieces.
    let account_json = std::fs::read_to_string(
        ManagedStore::open(&root)
            .unwrap()
            .account_path(&p.directory_url),
    )
    .unwrap();
    let creds: serde_json::Value = serde_json::from_str(&account_json).unwrap();
    let key_b64 = creds["key_pkcs8"].as_str().expect("stored key").to_string();

    let mut texts = vec![err.to_string(), format!("{err:?}"), format!("{err:#?}")];
    let mut src = std::error::Error::source(&err);
    while let Some(s) = src {
        texts.push(s.to_string());
        texts.push(format!("{s:?}"));
        src = s.source();
    }
    texts.push(format!("{acct:?}"));
    for t in &texts {
        for secret in [&token, &key_auth, &key_b64] {
            assert!(!t.contains(secret.as_str()), "secret leaked into: {t}");
        }
        assert!(!t.contains("PRIVATE KEY"), "key leaked into: {t}");
    }
}

/// Regression caught: the problem document the CA sends (detail and subproblems are
/// attacker- and CA-controlled text) is carried into the error instead of only its type.
#[test]
fn ca_problem_detail_is_dropped() {
    let problem: instant_acme::Problem = serde_json::from_str(
        r#"{"type":"urn:ietf:params:acme:error:unauthorized","status":403,
            "detail":"Invalid response from http://x/.well-known/acme-challenge/TOKEN123: KEYAUTH456",
            "subproblems":[{"type":"urn:ietf:params:acme:error:dns","detail":"SUBSECRET789"}]}"#,
    )
    .unwrap();
    let err = AcmeError::from(instant_acme::Error::Api(problem));
    assert_eq!(
        err.problem_type(),
        Some("urn:ietf:params:acme:error:unauthorized")
    );
    for t in [err.to_string(), format!("{err:?}")] {
        for secret in ["TOKEN123", "KEYAUTH456", "SUBSECRET789"] {
            assert!(!t.contains(secret), "{secret} leaked into: {t}");
        }
    }
}

/// Regression caught: `Issued` derives Debug and a `{:?}` in a log line prints the key.
#[test]
fn issued_debug_hides_the_key() {
    let issued = anvil_acme::Issued {
        chain_pem: "CHAIN".into(),
        key_pem: zeroize::Zeroizing::new("-----BEGIN PRIVATE KEY-----SECRET".into()),
        not_after: time::OffsetDateTime::now_utc(),
    };
    for t in [format!("{issued:?}"), format!("{issued:#?}")] {
        assert!(!t.contains("SECRET") && !t.contains("PRIVATE"), "{t}");
    }
}

/// Regression caught: cancelling an order (the future dropped, as on shutdown or a timeout)
/// leaves its challenge being answered, because cleanup ran only on return.
#[tokio::test]
async fn cancelled_order_removes_its_challenge() {
    let mut p = Pebble::start();
    let tmp = tempfile::tempdir().unwrap();
    let acct = account(&p, &tmp.path().join("store")).await;
    let put = std::sync::Arc::new(tokio::sync::Notify::new());
    let responder = TestResponder::with_put_signal(put.clone());
    let _server = responder.serve_http(p.take_http_listener());

    let n = names(&["cancel.example"]);
    tokio::select! {
        _ = issue(&acct, &n, Challenge::Http01, &responder, None) => panic!("the order finished before it was cancelled"),
        _ = put.notified() => {}
    }
    // The order future is dropped here, mid-order, right after the put.
    let log = responder.log();
    let token = log
        .iter()
        .find_map(|e| match e {
            Event::PutHttp { token, .. } => Some(token.clone()),
            _ => None,
        })
        .expect("a challenge was put");
    assert!(
        log.contains(&Event::Remove(token)),
        "challenge left behind: {log:?}"
    );
    assert_eq!(responder.outstanding(), 0);
}

/// Regression caught: a refused put is ignored and the CA is asked to validate an answer that
/// is not being served, spending validation budget (and failing later with a CA error instead
/// of a local one).
#[tokio::test]
async fn refused_put_stops_before_validation() {
    for challenge in [Challenge::Http01, Challenge::TlsAlpn01] {
        let p = Pebble::start();
        let tmp = tempfile::tempdir().unwrap();
        let acct = account(&p, &tmp.path().join("store")).await;
        let responder = TestResponder::refusing();
        let err = issue(
            &acct,
            &names(&["refused.example"]),
            challenge,
            &responder,
            None,
        )
        .await
        .unwrap_err();
        assert!(
            matches!(err, AcmeError::ChallengeRefused),
            "{challenge:?}: {err}"
        );
        assert_eq!(responder.outstanding(), 0);
    }
}

/// Regression caught: the CA registers an account, saving it fails, and the retry registers
/// a second account (the first is lost with its order history and rate-limit standing).
#[tokio::test]
async fn unsaved_account_is_saved_on_retry_not_registered_again() {
    let p = Pebble::start();
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path().join("store");
    let store = ManagedStore::open(&root).unwrap();
    let accounts = root.join("accounts");
    std::fs::set_permissions(&accounts, std::fs::Permissions::from_mode(0o500)).unwrap();

    let mut loader = anvil_acme::account::AccountLoader::default();
    let first = loader
        .load(&store, &p.directory_url, EMAIL, &p.api_roots())
        .await;
    assert!(first.is_err(), "the account file could not be written");
    let registered = loader.unsaved_id().expect("the registered account is kept");

    std::fs::set_permissions(&accounts, std::fs::Permissions::from_mode(0o700)).unwrap();
    let account = loader
        .load(&store, &p.directory_url, EMAIL, &p.api_roots())
        .await
        .unwrap();
    assert_eq!(account.id(), registered, "a second account was registered");
    assert!(loader.unsaved_id().is_none());
    let reloaded = load_or_create(&store, &p.directory_url, EMAIL, &p.api_roots())
        .await
        .unwrap();
    assert_eq!(
        reloaded.id(),
        registered,
        "the saved account is not the registered one"
    );
}

// DNS-01 against Pebble, the fake DNS server (Pebble's resolver and the zone's authoritative
// nameservers) and the in-memory provider. Everything is on loopback.

mod dns01 {
    use super::*;
    use anvil_acme::ProviderKind;
    use anvil_acme::dns::{DnsProvider, DnsSolver, Resolver};
    use common::fakedns::FakeDns;
    use common::memprovider::{Call, MemProvider};
    use hickory_proto::rr::RecordType;
    use std::io::Write;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    const AMY: &str = "amy.ns.cloudflare.com";
    const BOB: &str = "bob.ns.cloudflare.com";

    /// Log lines written by the solver.
    #[derive(Clone, Default)]
    struct Buf(Arc<Mutex<Vec<u8>>>);

    impl Write for Buf {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    impl Buf {
        fn text(&self) -> String {
            String::from_utf8_lossy(&self.0.lock().unwrap()).into_owned()
        }
    }

    struct Rig {
        fake: Arc<FakeDns>,
        provider: Arc<MemProvider>,
        pebble: Pebble,
        acct: anvil_acme::Account,
        log: Buf,
        _tmp: tempfile::TempDir,
    }

    /// `example.test` served by two Cloudflare-named nameserver hosts (127.0.0.1 and ::1),
    /// Pebble resolving through the same fake, and an account.
    async fn rig() -> Rig {
        let fake = Arc::new(FakeDns::start().await);
        // A zone over the nameserver host names, so their addresses resolve recursively.
        fake.set_ns("ns.cloudflare.com", &[]);
        for host in [AMY, BOB] {
            fake.add_nameserver("example.test", host).await;
        }
        let pebble = Pebble::start_with_dns(fake.addr());
        let tmp = tempfile::tempdir().unwrap();
        let acct = account(&pebble, &tmp.path().join("store")).await;
        let provider = MemProvider::new(fake.clone(), ProviderKind::Cloudflare);
        Rig {
            fake,
            provider,
            pebble,
            acct,
            log: Buf::default(),
            _tmp: tmp,
        }
    }

    impl Rig {
        fn solver(&self, timeout: Duration) -> DnsSolver {
            let resolver = Resolver::new(vec![self.fake.addr()], self.fake.port())
                .with_query_timeout(Duration::from_millis(300));
            let providers: Vec<Arc<dyn DnsProvider>> = vec![self.provider.clone()];
            DnsSolver::new(resolver, providers)
                .with_timing(timeout, Duration::from_millis(200))
                .with_log(Box::new(self.log.clone()))
        }

        async fn issue(
            &self,
            solver: &DnsSolver,
            n: &[&str],
        ) -> Result<anvil_acme::Issued, AcmeError> {
            issue(
                &self.acct,
                &names(n),
                Challenge::Dns01,
                &TestResponder::new(),
                Some(solver),
            )
            .await
        }

        /// When Pebble asked for TXT at `fqdn` (its queries are the recursive ones; the
        /// solver's are not).
        fn pebble_lookups(&self, fqdn: &str) -> Vec<Instant> {
            self.fake
                .seen()
                .into_iter()
                .filter(|s| s.recursion_desired && s.qtype == RecordType::TXT && s.name == fqdn)
                .map(|s| s.at)
                .collect()
        }

        /// Every added value was removed, and the provider removed nothing else.
        fn assert_all_removed(&self) {
            let calls = self.provider.calls();
            let mut added: Vec<_> = calls
                .iter()
                .filter_map(|c| match c {
                    Call::Add { zone, fqdn, value } => Some((zone, fqdn, value)),
                    _ => None,
                })
                .collect();
            let mut removed: Vec<_> = calls
                .iter()
                .filter_map(|c| match c {
                    Call::Remove { zone, fqdn, value } => Some((zone, fqdn, value)),
                    _ => None,
                })
                .collect();
            assert!(!added.is_empty(), "nothing was added: {calls:?}");
            added.sort();
            removed.sort();
            assert_eq!(added, removed, "{calls:?}");
            for (_, fqdn, value) in added {
                assert!(
                    !self.fake.txt_values(fqdn).contains(value),
                    "{fqdn} still holds an order's value"
                );
            }
        }
    }

    /// Wait (up to 5 s) until `check` holds.
    async fn eventually(mut check: impl FnMut() -> bool) -> bool {
        let deadline = Instant::now() + Duration::from_secs(5);
        while Instant::now() < deadline {
            if check() {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        check()
    }

    /// Regression caught: the wildcard's record goes at `_acme-challenge.*.<base>` (the
    /// identifier printed with its `*.`), or the second value at `_acme-challenge.<base>`
    /// replaces the first, so one of the two authorizations fails.
    #[tokio::test]
    async fn issue_wildcard_and_apex_over_dns01() {
        let r = rig().await;
        let solver = r.solver(Duration::from_secs(30));
        let issued = r
            .issue(&solver, &["*.example.test", "example.test"])
            .await
            .unwrap();
        assert_valid_issue(
            &issued,
            r.pebble.issuing_root().await,
            &["example.test", "any.example.test"],
        );
        let fqdn = "_acme-challenge.example.test";
        let calls = r.provider.calls();
        let adds: Vec<_> = calls
            .iter()
            .filter(|c| matches!(c, Call::Add { fqdn: f, zone, .. } if f == fqdn && zone == "example.test"))
            .collect();
        assert_eq!(adds.len(), 2, "{calls:?}");
        assert_eq!(
            r.provider.most_at_once(fqdn),
            2,
            "the two values never coexisted"
        );
        r.assert_all_removed();
        assert!(r.fake.txt_values(fqdn).is_empty());
    }

    /// Regression caught: the CA is told to validate once any nameserver (or the first one)
    /// serves the value, or before the propagation check, so a lagging nameserver fails the
    /// authorization. Pebble's resolver sees the value at once, so the order would still
    /// issue; the check is that Pebble's first lookup (made only after `set_ready`) comes
    /// after the lagging nameserver began serving.
    #[tokio::test]
    async fn ready_only_after_all_nameservers() {
        let r = rig().await;
        let lag = Duration::from_secs(3);
        r.fake.set_txt_lag(BOB, lag);
        let solver = r.solver(Duration::from_secs(30));
        r.issue(&solver, &["lag.example.test"]).await.unwrap();

        let fqdn = "_acme-challenge.lag.example.test";
        let (added_at, _) = r
            .provider
            .timed_calls()
            .into_iter()
            .find(|(_, c)| matches!(c, Call::Add { .. }))
            .expect("an add");
        let first = *r
            .pebble_lookups(fqdn)
            .iter()
            .min()
            .expect("Pebble looked the record up");
        assert!(
            first >= added_at + lag,
            "the CA validated {:?} after the add, before {BOB} served it",
            first - added_at
        );
        let polls_of_bob = r
            .fake
            .seen()
            .iter()
            .filter(|s| !s.recursion_desired && s.host.as_deref() == Some(BOB) && s.name == fqdn)
            .count();
        assert!(polls_of_bob >= 2, "{BOB} polled {polls_of_bob} times");
        r.assert_all_removed();
    }

    /// Regression caught: a propagation timeout still sends `set_ready` (burning a failed
    /// authorization at the CA), or the wait never ends.
    #[tokio::test]
    async fn propagation_timeout_fails_without_ready() {
        let r = rig().await;
        r.fake.set_txt_lag(BOB, Duration::MAX);
        let solver = r.solver(Duration::from_millis(1500));
        let started = Instant::now();
        let err = r.issue(&solver, &["slow.example.test"]).await.unwrap_err();
        assert!(started.elapsed() < Duration::from_secs(10));
        match &err {
            AcmeError::Propagation { lagging } => assert_eq!(lagging, &vec![BOB.to_string()]),
            other => panic!("{other:?}"),
        }
        assert_eq!(err.problem_type(), Some("dns_propagation"));
        assert!(!err.ca_unavailable());
        assert!(
            r.pebble_lookups("_acme-challenge.slow.example.test")
                .is_empty(),
            "the CA was asked to validate"
        );
        r.assert_all_removed();
    }

    /// Regression caught: a record is left in the zone after the order succeeds, fails, or is
    /// cancelled (the future dropped mid-propagation, as on shutdown), because removal ran
    /// only on one path or only synchronously on return.
    #[tokio::test]
    async fn txt_removed_on_success_failure_and_cancel() {
        let r = rig().await;
        let solver = r.solver(Duration::from_secs(30));

        // Success.
        r.issue(&solver, &["ok.example.test"]).await.unwrap();
        r.assert_all_removed();

        // Failure: propagation never completes.
        r.fake.set_txt_lag(BOB, Duration::MAX);
        let short = r.solver(Duration::from_millis(800));
        r.issue(&short, &["fail.example.test"]).await.unwrap_err();
        r.assert_all_removed();

        // Cancel: drop the order future while it waits for propagation, shortly after this
        // order's own add (not an earlier order's).
        let fqdn = "_acme-challenge.cancel.example.test";
        let provider = r.provider.clone();
        let this_add = || {
            provider
                .calls()
                .iter()
                .any(|c| matches!(c, Call::Add { fqdn: f, .. } if f == fqdn))
        };
        tokio::select! {
            _ = r.issue(&solver, &["cancel.example.test"]) => panic!("the order finished before it was cancelled"),
            _ = async {
                while !this_add() {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
                tokio::time::sleep(Duration::from_millis(500)).await;
            } => {}
        }
        assert!(
            r.provider
                .calls()
                .iter()
                .any(|c| matches!(c, Call::Add { fqdn: f, .. } if f == fqdn)),
            "the cancelled order published nothing"
        );
        let fake = r.fake.clone();
        assert!(
            eventually(|| fake.txt_values(fqdn).is_empty()).await,
            "the cancelled order's record was left behind"
        );
        r.assert_all_removed();
    }

    /// Regression caught: cleanup removes every value at the record name (or a provider's
    /// remove replaces the record set) instead of only the value the order added, deleting a
    /// record a second order or someone else put there.
    #[tokio::test]
    async fn other_values_at_name_kept() {
        let r = rig().await;
        let fqdn = "_acme-challenge.keep.example.test";
        r.fake.add_txt(fqdn, "someone-else");
        let solver = r.solver(Duration::from_secs(30));
        r.issue(&solver, &["keep.example.test"]).await.unwrap();
        r.assert_all_removed();
        assert_eq!(r.fake.txt_values(fqdn), vec!["someone-else".to_string()]);
    }

    /// Regression caught: the TXT value (the key authorization's digest) is carried into an
    /// error's Display or Debug, or into the `dns_cleanup_failed` log line.
    #[tokio::test]
    async fn dns01_secrets_not_in_errors() {
        let r = rig().await;

        // A propagation timeout whose cleanup also fails (so the log line is written).
        r.fake.set_txt_lag(BOB, Duration::MAX);
        r.provider.fail_remove(true);
        let short = r.solver(Duration::from_millis(800));
        let timeout_err = r.issue(&short, &["secret.example.test"]).await.unwrap_err();
        assert!(matches!(timeout_err, AcmeError::Propagation { .. }));
        let line = r.log.text();
        assert!(line.contains("\"event\":\"dns_cleanup_failed\""), "{line}");
        assert!(line.contains("\"provider\":\"cloudflare\""), "{line}");
        assert!(
            line.contains("\"name\":\"_acme-challenge.secret.example.test\""),
            "{line}"
        );

        // A provider that refuses the add.
        r.provider.fail_remove(false);
        r.provider.fail_add(true);
        let add_err = r
            .issue(&short, &["refused.example.test"])
            .await
            .unwrap_err();
        assert!(matches!(add_err, AcmeError::DnsProvider(_)), "{add_err:?}");
        assert_eq!(add_err.problem_type(), Some("dns_provider"));

        let values = r.provider.added_values();
        assert_eq!(values.len(), 2);
        let mut texts = vec![line];
        for err in [&timeout_err, &add_err] {
            texts.push(err.to_string());
            texts.push(format!("{err:?}"));
            texts.push(format!("{err:#?}"));
        }
        for t in &texts {
            for v in &values {
                assert!(!t.contains(v.as_str()), "TXT value leaked into: {t}");
            }
        }
    }

    /// Regression caught: a name whose zone no configured provider serves (or whose zone
    /// cannot be found, or whose zone is on the provider's nameservers but not in its
    /// account) places a CA order first and fails afterwards, spending CA budget.
    /// The CA here is stopped before the order: placing one would give a transport error.
    #[tokio::test]
    async fn dns01_unserved_zone_places_no_order() {
        let fake = Arc::new(FakeDns::start().await);
        fake.add_nameserver("other.test", "ns1.other.test").await;
        fake.set_ns("ns.cloudflare.com", &[]);
        fake.add_nameserver("cf.test", "amy.ns.cloudflare.com")
            .await;
        let p = Pebble::start_with_dns(fake.addr());
        let tmp = tempfile::tempdir().unwrap();
        let acct = account(&p, &tmp.path().join("store")).await;
        drop(p);
        let provider = MemProvider::new(fake.clone(), ProviderKind::Cloudflare);
        let resolver = Resolver::new(vec![fake.addr()], fake.port())
            .with_query_timeout(Duration::from_millis(300));
        let providers: Vec<Arc<dyn DnsProvider>> = vec![provider.clone()];
        let solver = DnsSolver::new(resolver, providers);
        let responder = TestResponder::new();
        provider.set_zones(&["other.test"]);

        let err = issue(
            &acct,
            &names(&["a.cf.test"]),
            Challenge::Dns01,
            &responder,
            Some(&solver),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AcmeError::ZoneNotFound { .. }), "{err:?}");
        assert_eq!(err.problem_type(), Some("zone_not_found"));

        let err = issue(
            &acct,
            &names(&["a.other.test"]),
            Challenge::Dns01,
            &responder,
            Some(&solver),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AcmeError::NoDnsProvider { .. }), "{err:?}");
        assert_eq!(err.problem_type(), Some("no_dns_provider"));

        let err = issue(
            &acct,
            &names(&["a.nozone.invalid"]),
            Challenge::Dns01,
            &responder,
            Some(&solver),
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AcmeError::DnsDiscovery(_)), "{err:?}");
        assert_eq!(err.problem_type(), Some("dns_discovery"));

        let err = issue(
            &acct,
            &names(&["a.other.test"]),
            Challenge::Dns01,
            &responder,
            None,
        )
        .await
        .unwrap_err();
        assert!(matches!(err, AcmeError::NoDnsProvider { .. }), "{err:?}");
        assert!(provider.calls().is_empty());
    }
}
