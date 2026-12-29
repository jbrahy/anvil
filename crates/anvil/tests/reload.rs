//! Reload: a new config and certificate store swapped in through `ReloadHandle`, the old
//! one kept on any error, and a snapshot per request on HTTP/1 and HTTP/2. No test sends a
//! real signal; `sighup_triggers_reload` drives the loop `anvil run` feeds SIGHUP into.
//! Certificates are generated at runtime (keys 0600 in temp directories); none is committed.

mod common;

use anvil::{AccessLog, ListenerSpec, ReloadHandle, serve};
use anvil_policy::Policy;
use bytes::Bytes;
use common::*;
use h2::client::SendRequest;
use http::Request;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// A server whose config file can be rewritten and reloaded. With `tls`, the listener
/// serves HTTPS with the certificates in `certs` (leaf `a` for a.test, the default).
struct Srv {
    addr: SocketAddr,
    handle: ReloadHandle,
    path: PathBuf,
    certs: PathBuf,
    ca: Ca,
    tls: bool,
    resolver: Option<Arc<anvil_tls::SniResolver>>,
    _dir: tempfile::TempDir,
}

/// Adds `tls = "auto"` to the listener and a `[tls]` section in front.
fn tlsify(cfg: &str, certs: &std::path::Path) -> String {
    format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}",
        certs.display(),
        cfg.replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
    )
}

/// One listener `http` answering every request with 200 `body`. `top` goes in front
/// (tables such as `[global.limits]` or `[upstreams.x]`).
fn respond(top: &str, body: &str) -> String {
    format!(
        r#"{top}

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]

[[listeners.rules]]
then = [{{ respond = {{ status = 200, body = "{body}" }} }}]
"#
    )
}

/// Listener `http` proxying to upstream `app` at `up` with `timeout`, and a response op
/// setting `X-Cfg: <tag>`.
fn proxied(up: SocketAddr, timeout: &str, tag: &str) -> String {
    format!(
        r#"
[upstreams.app]
servers = ["{up}"]
timeout = "{timeout}"

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"

[[listeners.response]]
set_header = {{ name = "X-Cfg", value = "{tag}" }}
"#
    )
}

impl Srv {
    async fn start(cfg: &str, tls: bool) -> Srv {
        let dir = tempfile::tempdir().unwrap();
        let certs = dir.path().join("certs");
        let ca = Ca::new();
        ca.write_leaf(&certs, "a", &["a.test"]);
        let path = dir.path().join("anvil.toml");
        let cfg = if tls {
            tlsify(cfg, &certs)
        } else {
            cfg.to_owned()
        };
        std::fs::write(&path, cfg).unwrap();
        let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
        let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
        let resolver = tls.then(|| {
            let (store, skipped) = anvil_tls::CertStore::load(&certs, Some("a")).unwrap();
            assert!(skipped.is_empty(), "{skipped:?}");
            Arc::new(anvil_tls::SniResolver::new(&store))
        });
        let handle = ReloadHandle::new(&loaded, policy, resolver.clone()).unwrap();
        let kept = resolver.clone();
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let listeners = vec![ListenerSpec {
            name: "http".into(),
            socket,
            tls: resolver.map(anvil_tls::server_config),
            http01: None,
        }];
        let access = AccessLog::new(Box::new(LogBuf::default()));
        tokio::spawn(serve(handle.clone(), listeners, access));
        Srv {
            addr,
            handle,
            path,
            certs,
            ca,
            tls,
            resolver: kept,
            _dir: dir,
        }
    }

    /// Writes `cfg` (made TLS like the start config) to the config file.
    fn write(&self, cfg: &str) {
        let cfg = if self.tls {
            tlsify(cfg, &self.certs)
        } else {
            cfg.to_owned()
        };
        std::fs::write(&self.path, cfg).unwrap();
    }

    async fn reload(&self, cfg: &str) -> Result<(), Vec<String>> {
        self.write(cfg);
        self.handle.reload().await.map(drop)
    }

    /// GET `path` with Host a.test on a new HTTP/1.1 connection (TLS with SNI a.test when
    /// the server is TLS).
    async fn get(&self, path: &str) -> Response {
        let req = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n");
        if self.tls {
            let mut c = tls_connect(self.addr, self.ca.client_config(&[b"http/1.1"]), "a.test")
                .await
                .unwrap();
            c.stream.write_all(req.as_bytes()).await.unwrap();
            read_response(&mut c, false).await.expect("a response")
        } else {
            let mut c = Reader::new(tokio::net::TcpStream::connect(self.addr).await.unwrap());
            c.stream.write_all(req.as_bytes()).await.unwrap();
            read_response(&mut c, false).await.expect("a response")
        }
    }

    async fn body(&self) -> String {
        String::from_utf8(self.get("/").await.body).unwrap()
    }

    /// An h2 client connection with SNI a.test.
    async fn h2(&self) -> SendRequest<Bytes> {
        let c = tls_connect(self.addr, self.ca.client_config(&[b"h2"]), "a.test")
            .await
            .unwrap();
        let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
        tokio::spawn(conn);
        send
    }
}

/// One HTTP/2 GET: status, `x-cfg` and the body.
async fn h2_get(send: &SendRequest<Bytes>, path: &str) -> (u16, Option<String>, Vec<u8>) {
    let req = Request::get(format!("https://a.test{path}"))
        .body(())
        .unwrap();
    let mut send = send.clone().ready().await.unwrap();
    let (resp, _) = send.send_request(req, true).unwrap();
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    let (parts, mut body) = resp.into_parts();
    let mut data = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    let tag = parts
        .headers
        .get("x-cfg")
        .map(|v| v.to_str().unwrap().to_owned());
    (parts.status.as_u16(), tag, data)
}

/// Regression caught: the reload compiles the new config but never stores the new
/// runtime, so the old respond body keeps being served (proved by skipping the store).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_swaps_routing() {
    let s = Srv::start(&respond("", "one"), false).await;
    assert_eq!(s.body().await, "one");
    s.reload(&respond("", "two")).await.unwrap();
    assert_eq!(s.body().await, "two");
}

/// Regression caught: a reload that applies one half before the other half failed (the
/// certificate store swapped although the config did not compile, or the config stored
/// although the default certificate failed). Proved by swapping the store before the
/// config errors are checked, and by storing the runtime before the certificate load.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn broken_reload_keeps_old() {
    let s = Srv::start(&respond("", "one"), true).await;
    assert_eq!(s.body().await, "one");
    let b_client = s.ca.client_config(&[b"http/1.1"]);

    // Bad TOML.
    std::fs::write(&s.path, "listeners = [").unwrap();
    let errs = s.handle.reload().await.unwrap_err();
    assert!(!errs.is_empty());
    assert_eq!(s.body().await, "one");

    // An unknown upstream, with a new certificate for b.test on disk: neither is applied.
    s.ca.write_leaf(&s.certs, "b", &["b.test"]);
    let bad = respond("[sites.x]\nupstream = \"nope\"", "two");
    let errs = s.reload(&bad).await.unwrap_err();
    assert!(errs.iter().any(|e| e.contains("nope")), "{errs:?}");
    assert_eq!(s.body().await, "one");
    assert!(
        tls_connect(s.addr, b_client.clone(), "b.test")
            .await
            .is_err(),
        "the certificate store was swapped by a reload that failed"
    );

    // A broken default certificate with a valid new config: the config is not applied.
    std::fs::write(s.certs.join("a").join("fullchain.pem"), "not a certificate").unwrap();
    let errs = s.reload(&respond("", "two")).await.unwrap_err();
    assert!(!errs.is_empty());
    assert_eq!(s.body().await, "one", "the old store still serves a.test");
    assert!(
        tls_connect(s.addr, b_client.clone(), "b.test")
            .await
            .is_err()
    );

    // Positive control: the same config with the certificate fixed applies both.
    s.ca.write_leaf(&s.certs, "a", &["a.test"]);
    s.reload(&respond("", "two")).await.unwrap();
    assert_eq!(s.body().await, "two");
    assert!(tls_connect(s.addr, b_client, "b.test").await.is_ok());
}

/// Regression caught: TLS turned on for a listener of a server that started without a
/// certificate resolver is applied (served in cleartext, or not at all) instead of
/// refused, so the new respond body is served. A reload may now add, remove and rebind
/// listeners (`tests/reload_listeners.rs`); this one change still takes a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn first_tls_listener_refused() {
    let s = Srv::start(&respond("", "one"), false).await;
    let two = respond("", "two");
    std::fs::write(&s.path, tlsify(&two, &s.certs)).unwrap();
    let errs = s.handle.reload().await.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("listener") && e.contains("restart")),
        "{errs:?}"
    );
    assert_eq!(s.body().await, "one");
}

/// Regression caught: a `[global.limits]` change is applied or ignored instead of refused
/// (proved by dropping the limits comparison). The comparison is by value: limits written
/// out but equal to the running ones reload.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_change_refused() {
    let s = Srv::start(&respond("", "one"), false).await;
    let errs = s
        .reload(&respond("[global.limits]\nmax_headers = 50", "two"))
        .await
        .unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("limits") && e.contains("restart")),
        "{errs:?}"
    );
    assert_eq!(s.body().await, "one");
    s.reload(&respond("[global.limits]\nmax_headers = 100", "two"))
        .await
        .unwrap();
    assert_eq!(s.body().await, "two");
}

/// Regression caught: the handler room is built once per process, so a change to it that
/// a reload applied silently (or not at all) instead of being refused with the restart
/// line.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_room_change_refused() {
    let s = Srv::start(&respond("", "one"), false).await;
    for limit in [
        "h2_handler_room = 134217728",
        "h2_handler_room_per_client = 16777216",
        "h2_connection_window = 1048576",
    ] {
        let errs = s
            .reload(&respond(&format!("[global.limits]\n{limit}"), "two"))
            .await
            .unwrap_err();
        assert!(
            errs.iter()
                .any(|e| e.contains("limits") && e.contains("restart")),
            "{limit}: {errs:?}"
        );
    }
    assert_eq!(s.body().await, "one");
}

/// A slow upstream: the head after 400ms, half the body, then the rest after 700ms.
async fn slow_upstream() -> Upstream {
    upstream(|_| {
        vec![
            Step::Sleep(Duration::from_millis(400)),
            Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nhello".to_vec()),
            Step::Sleep(Duration::from_millis(700)),
            Step::Write(b"world".to_vec()),
        ]
    })
    .await
}

/// Regression caught: part of a request in flight reads the new snapshot. The new config
/// shortens the upstream timeout to 200ms, below the 700ms gap in the body, so a request
/// that looks up its body gap (or anything else) again after the reload is cut off.
/// Proved by loading the runtime a second time in `send_upstream`: the HTTP/1 body is cut
/// short and the HTTP/2 stream is reset.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn in_flight_request_keeps_old_snapshot() {
    // HTTP/1.
    let up = slow_upstream().await;
    let s = Srv::start(&proxied(up.addr, "5s", "old"), false).await;
    let s = Arc::new(s);
    let req = tokio::spawn({
        let s = s.clone();
        async move { s.get("/").await }
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    s.reload(&proxied(up.addr, "200ms", "new")).await.unwrap();
    let r = req.await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"helloworld");
    assert_eq!(r.header("x-cfg").as_deref(), Some("old"));
    // A new request uses the new snapshot.
    let up2 = upstream(|_| ok("x")).await;
    s.reload(&proxied(up2.addr, "200ms", "new")).await.unwrap();
    assert_eq!(s.get("/").await.header("x-cfg").as_deref(), Some("new"));

    // HTTP/2: the response body outlives the stream handler.
    let up = slow_upstream().await;
    let s = Srv::start(&proxied(up.addr, "5s", "old"), true).await;
    let send = s.h2().await;
    let req = tokio::spawn(async move { h2_get(&send, "/").await });
    tokio::time::sleep(Duration::from_millis(150)).await;
    s.reload(&proxied(up.addr, "200ms", "new")).await.unwrap();
    let (status, tag, body) = req.await.unwrap();
    assert_eq!(status, 200);
    assert_eq!(body, b"helloworld");
    assert_eq!(tag.as_deref(), Some("old"));
}

/// Two servers, `a` and `b`, one of them a backup, in listener `http`.
fn backup_pair(a: SocketAddr, b: SocketAddr, a_is_backup: bool) -> String {
    let backup = |is: bool| if is { ", backup = true" } else { "" };
    format!(
        r#"
[upstreams.app]
servers = [{{ addr = "{a}"{} }}, {{ addr = "{b}"{} }}]
timeout = "5s"

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"
"#,
        backup(a_is_backup),
        backup(!a_is_backup),
    )
}

/// Regression caught: a reload keeps the old roles (the servers' state is carried over
/// by address, and the role with it), so the server that is now the backup keeps taking
/// the traffic. A request in flight to it still completes.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_flips_a_backup_role() {
    let a = slow_upstream().await;
    let b = upstream(|_| ok("from b")).await;
    let s = Arc::new(Srv::start(&backup_pair(a.addr, b.addr, false), false).await);
    let slow = tokio::spawn({
        let s = s.clone();
        async move { s.get("/").await }
    });
    tokio::time::sleep(Duration::from_millis(150)).await;
    s.reload(&backup_pair(a.addr, b.addr, true)).await.unwrap();
    let r = slow.await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"helloworld");
    assert_eq!(s.body().await, "from b");
    assert_eq!(a.seen.lock().unwrap().len(), 1);
}

/// Regression caught: the snapshot is taken once per connection instead of once per
/// request, so a keep-alive HTTP/1 connection or an HTTP/2 connection keeps the old
/// config. Proved by loading it above the HTTP/1 request loop, and separately once per
/// HTTP/2 connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn next_request_uses_new_snapshot() {
    // HTTP/1 keep-alive.
    let s = Srv::start(&respond("", "one"), false).await;
    let mut c = Reader::new(tokio::net::TcpStream::connect(s.addr).await.unwrap());
    let req = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    c.stream.write_all(req).await.unwrap();
    assert_eq!(read_response(&mut c, false).await.unwrap().body, b"one");
    s.reload(&respond("", "two")).await.unwrap();
    c.stream.write_all(req).await.unwrap();
    assert_eq!(read_response(&mut c, false).await.unwrap().body, b"two");

    // HTTP/2, same connection.
    let s = Srv::start(&respond("", "one"), true).await;
    let send = s.h2().await;
    assert_eq!(h2_get(&send, "/").await.2, b"one");
    s.reload(&respond("", "two")).await.unwrap();
    assert_eq!(h2_get(&send, "/").await.2, b"two");
}

/// Regression caught: a reload re-reads the config but not the certificate store, so a
/// certificate added to `cert_dir` is not served (proved by skipping the swap).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_swaps_certificates() {
    let s = Srv::start(&respond("", "one"), true).await;
    let client = s.ca.client_config(&[b"http/1.1"]);
    // Only a.test's certificate: a client verifying b.test refuses it.
    assert!(tls_connect(s.addr, client.clone(), "b.test").await.is_err());
    s.ca.write_leaf(&s.certs, "b", &["b.test"]);
    s.reload(&respond("", "one")).await.unwrap();
    let mut c = tls_connect(s.addr, client, "b.test").await.unwrap();
    c.stream
        .write_all(b"GET / HTTP/1.1\r\nHost: b.test\r\n\r\n")
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.body, b"one");
}

/// The leaf certificate the server would present for `sni`.
fn served(s: &Srv, sni: &str) -> Option<Vec<u8>> {
    let resolver = s.resolver.as_ref().expect("a TLS server");
    resolver.select(Some(sni)).map(|k| k.cert[0].to_vec())
}

/// B12. Regression caught: a certificate directory that fails to load on reload (a
/// certbot rotation half done, a key left group-readable) is dropped from the new store, so
/// its names silently fall to the default certificate until the next good reload. Now the
/// certificate loaded before stays, the reload says so as an error, and once the directory
/// is fixed the next reload picks it up.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_keeps_a_broken_certificate_directory() {
    use std::os::unix::fs::PermissionsExt;
    let s = Srv::start(&respond("", "one"), true).await;
    s.ca.write_leaf(&s.certs, "b", &["b.test"]);
    s.reload(&respond("", "one")).await.unwrap();
    let old_b = served(&s, "b.test").expect("b.test served");
    let default_a = served(&s, "a.test").unwrap();
    assert_ne!(old_b, default_a);

    // The key goes group-readable: the directory no longer loads.
    let key = s.certs.join("b/privkey.pem");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    let outcome = s.handle.reload().await.unwrap();
    assert!(
        served(&s, "b.test") == Some(old_b.clone()),
        "b.test fell to the default"
    );
    let report = outcome.diagnostics.join("\n");
    assert!(
        report.contains("error") && report.contains("/b") && report.contains("keeping"),
        "{report}"
    );
    assert!(!report.contains("PRIVATE KEY"), "{report}");

    // The certificate store reloaded by itself (an ACME write elsewhere, or after an
    // upgrade) keeps it too.
    let handle = s.handle.clone();
    tokio::task::spawn_blocking(move || handle.certs_written("a"))
        .await
        .unwrap();
    assert!(served(&s, "b.test") == Some(old_b.clone()));

    // A new directory that does not load has nothing to keep: it stays out, reported.
    std::fs::create_dir(s.certs.join("c")).unwrap();
    let outcome = s.handle.reload().await.unwrap();
    let report = outcome.diagnostics.join("\n");
    assert!(
        report.contains("error") && report.contains("/c"),
        "{report}"
    );
    assert!(served(&s, "c.test") == Some(default_a.clone()));
    std::fs::remove_dir(s.certs.join("c")).unwrap();

    // Fixed (a renewed certificate): the next reload serves the new one.
    s.ca.write_leaf(&s.certs, "b", &["b.test"]);
    let outcome = s.handle.reload().await.unwrap();
    assert!(outcome.diagnostics.is_empty(), "{:?}", outcome.diagnostics);
    let new_b = served(&s, "b.test").unwrap();
    assert!(
        new_b != old_b && new_b != default_a,
        "the fixed b not served"
    );
}

/// R9. Regression caught: removing a directory's key and chain (to stop serving a leaked
/// key) keeps the old key served on every reload, while a restart drops it. With neither
/// file there the reload drops the directory, its names get the default certificate, and
/// the reload reports it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_drops_a_directory_without_key_and_chain() {
    let s = Srv::start(&respond("", "one"), true).await;
    s.ca.write_leaf(&s.certs, "b", &["b.test"]);
    s.reload(&respond("", "one")).await.unwrap();
    let old_b = served(&s, "b.test").expect("b.test served");
    let default_a = served(&s, "a.test").unwrap();

    for f in ["privkey.pem", "fullchain.pem"] {
        std::fs::remove_file(s.certs.join("b").join(f)).unwrap();
    }
    let outcome = s.handle.reload().await.unwrap();
    assert!(
        served(&s, "b.test") == Some(default_a),
        "the removed key is still served"
    );
    assert!(served(&s, "b.test") != Some(old_b));
    let report = outcome.diagnostics.join("\n");
    assert!(
        report.contains("error") && report.contains("/b") && !report.contains("keeping"),
        "{report}"
    );
}

/// Regression caught: a reload that moves `cert_dir` keeps a failing directory's
/// certificate loaded from the old directory, so the new directory's broken `b` is
/// covered by a certificate it does not hold.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_new_cert_dir_keeps_nothing_from_the_old_one() {
    use std::os::unix::fs::PermissionsExt;
    let s = Srv::start(&respond("", "one"), true).await;
    s.ca.write_leaf(&s.certs, "b", &["b.test"]);
    s.reload(&respond("", "one")).await.unwrap();
    let old_b = served(&s, "b.test").expect("b.test served");

    let other = s.certs.with_file_name("other-certs");
    s.ca.write_leaf(&other, "a", &["a.test"]);
    s.ca.write_leaf(&other, "b", &["b.test"]);
    let key = other.join("b/privkey.pem");
    std::fs::set_permissions(&key, std::fs::Permissions::from_mode(0o640)).unwrap();
    std::fs::write(&s.path, tlsify(&respond("", "one"), &other)).unwrap();
    let outcome = s.handle.reload().await.unwrap();
    let new_a = served(&s, "a.test").unwrap();
    assert!(
        served(&s, "b.test") == Some(new_a),
        "b.test is not the new directory's default"
    );
    assert!(served(&s, "b.test") != Some(old_b));
    let report = outcome.diagnostics.join("\n");
    assert!(
        report.contains("other-certs/b") && !report.contains("keeping"),
        "{report}"
    );
}

/// Regression caught: a stray file in `cert_dir` (`.DS_Store`, a README) reported as an
/// error on every reload, as if a certificate were broken. It is a warning, as at startup.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stray_file_in_cert_dir_is_a_warning() {
    let s = Srv::start(&respond("", "one"), true).await;
    std::fs::write(s.certs.join(".DS_Store"), "x").unwrap();
    std::fs::write(s.certs.join("README"), "x").unwrap();
    let outcome = s.handle.reload().await.unwrap();
    assert_eq!(outcome.diagnostics.len(), 2, "{:?}", outcome.diagnostics);
    for d in &outcome.diagnostics {
        assert!(d.starts_with("warning: "), "{d}");
    }
}

/// Probes `path` every 100ms against `up`.
fn checked(up: SocketAddr, path: &str) -> String {
    format!(
        r#"
[upstreams.app]
servers = ["{up}"]
health = {{ path = "{path}", interval = "100ms", timeout = "50ms" }}

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"
"#
    )
}

/// Regression caught: the old runtime stays referenced after a reload, so its health
/// checks keep probing (proved by leaking an `Arc` of the old runtime in `reload`).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_restarts_health_checks() {
    let up = upstream(|_| ok("")).await;
    let count = |path: &str| {
        let line = format!("GET {path} HTTP/1.1");
        up.seen()
            .iter()
            .filter(|r| r.request_line() == line)
            .count()
    };
    let s = Srv::start(&checked(up.addr, "/a"), false).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(count("/a") >= 2, "the first checks run");
    s.reload(&checked(up.addr, "/b")).await.unwrap();
    // Let a probe already on the wire land.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let a = count("/a");
    let b = count("/b");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(count("/a"), a, "the old checks still run");
    assert!(count("/b") >= b + 3, "the new checks run");
}

/// Regression caught: the reload loop that `anvil run` feeds SIGHUP into ignores its
/// trigger or does not report the outcome (proved by a loop that never reloads). The
/// loop is driven by a channel here; `run` passes `SignalKind::hangup()`.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn sighup_triggers_reload() {
    let s = Srv::start(&respond("", "one"), false).await;
    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
    let out = LogBuf::default();
    let mut w = out.clone();
    let reloads = anvil::reload_on(&s.handle, async || rx.recv().await, &mut w);
    let wait_for = async |text: &str| {
        let deadline = tokio::time::Instant::now() + WAIT;
        while !out.text().contains(text) {
            assert!(tokio::time::Instant::now() < deadline, "{}", out.text());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    let test = async {
        s.write(&respond("", "two"));
        tx.send(()).await.unwrap();
        wait_for("anvil: reloaded").await;
        assert_eq!(s.body().await, "two");
        std::fs::write(&s.path, "listeners = [").unwrap();
        tx.send(()).await.unwrap();
        wait_for("anvil: reload failed").await;
        assert_eq!(s.body().await, "two");
    };
    tokio::select! {
        _ = reloads => panic!("the reload loop ended"),
        _ = test => {}
    }
}

/// Regression (B1): a reload that could not read `conf.d` (as under the Landlock sandbox)
/// took it for no `conf.d` and applied the main file alone, dropping every rule in it (a
/// catch-all deny included). It must fail and keep the running config.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_cannot_read_conf_d_keeps_the_old_config() {
    use std::os::unix::fs::PermissionsExt;
    let main = r#"
[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]

[[listeners.rules]]
match = { path = "/healthz" }
then = [{ respond = { status = 200, body = "ok" } }]
"#;
    let s = Srv::start(main, false).await;
    let confd = s.path.with_file_name("conf.d");
    std::fs::create_dir(&confd).unwrap();
    std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o755)).unwrap();
    let deny = confd.join("zz-default.toml");
    std::fs::write(
        &deny,
        "[[listeners]]\nname = \"http\"\n[[listeners.rules]]\nthen = [{ deny = 403 }]\n",
    )
    .unwrap();
    std::fs::set_permissions(&deny, std::fs::Permissions::from_mode(0o644)).unwrap();
    s.handle.reload().await.unwrap();
    assert_eq!(s.get("/secret").await.status, 403);

    std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&confd).is_ok();
    let result = s.handle.reload().await;
    std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        return; // root: the mode does not stop the read
    }
    let errs = result.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains(&confd.display().to_string())),
        "{errs:?}"
    );
    assert_eq!(
        s.get("/secret").await.status,
        403,
        "the catch-all still applies"
    );
}

/// Regression (B4): a reload could point a static root at the config directory and serve
/// the config. The reload is refused and the running config kept.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_that_serves_the_config_directory_is_refused() {
    let s = Srv::start(&respond("", "one"), false).await;
    let bad = respond("[handlers.static_files.w]\nroot = \".\"", "two");
    let errs = s.reload(&bad).await.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("[handlers.static_files.w] root ")
                && e.contains("the config file's directory")),
        "{errs:?}"
    );
    assert_eq!(s.body().await, "one");
}

/// Regression caught: a reload judges a static root by where a secret file is written
/// only, so a link repointed into the root is served.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_checks_where_a_linked_secret_file_leads() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let dir = std::fs::canonicalize(dir.path()).unwrap();
    for d in ["keys", "site"] {
        std::fs::create_dir(dir.join(d)).unwrap();
    }
    // A made-up key of 32 bytes.
    let key = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY=\n";
    for file in ["keys/real", "site/real"] {
        let file = dir.join(file);
        std::fs::write(&file, key).unwrap();
        std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    let link = dir.join("keys/challenge");
    std::os::unix::fs::symlink(dir.join("keys/real"), &link).unwrap();
    let top = format!(
        "[x402]\npay_to = \"0x0000000000000000000000000000000000000001\"\n\
         facilitator = \"https://127.0.0.1:1/f\"\npayment_auth = true\n\
         challenge_key_file = {:?}\n[handlers.static_files.w]\nroot = {:?}\n",
        link.display().to_string(),
        dir.join("site").display().to_string()
    );
    let s = Srv::start(&respond(&top, "one"), false).await;
    s.reload(&respond(&top, "two")).await.unwrap();
    std::fs::remove_file(&link).unwrap();
    std::os::unix::fs::symlink(dir.join("site/real"), &link).unwrap();
    let errs = s.reload(&respond(&top, "three")).await.unwrap_err();
    assert!(
        errs.iter()
            .any(|e| e.contains("[handlers.static_files.w] root ")
                && e.contains("[x402] challenge_key_file leads")),
        "{errs:?}"
    );
    assert_eq!(s.body().await, "two");
}

/// Regression caught: a reload that goes through with a secret file out of reach does not
/// say that where it leads was not checked.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_warns_about_a_secret_file_out_of_reach() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let dir = dir.path();
    for d in ["locked", "site"] {
        std::fs::create_dir(dir.join(d)).unwrap();
    }
    let secret = dir.join("locked/credentials");
    std::fs::write(&secret, "made up").unwrap();
    // With no `auth = "cdp"` the file is named and not read.
    let top = format!(
        "[x402]\npay_to = \"0x0000000000000000000000000000000000000001\"\n\
         facilitator = \"https://127.0.0.1:1/f\"\ncredentials_file = {secret:?}\n\
         [handlers.static_files.w]\nroot = {:?}\n",
        dir.join("site")
    );
    let s = Srv::start(&respond(&top, "one"), false).await;
    let mode = |m| {
        std::fs::set_permissions(dir.join("locked"), std::fs::Permissions::from_mode(m)).unwrap()
    };
    mode(0);
    // As root nothing is out of reach.
    let reached = std::fs::metadata(&secret).is_ok();
    s.write(&respond(&top, "two"));
    let outcome = s.handle.reload().await;
    mode(0o700);
    let said = outcome.expect("the reload goes through").diagnostics;
    if !reached {
        assert!(
            said.iter().any(|d| d.starts_with(
                "warning: [x402] credentials_file cannot be reached (permission denied)"
            )),
            "{said:?}"
        );
    }
}

/// A reload of a config `anvil import` marked INCOMPLETE is refused with the load error,
/// naming the file and line, and the running config is kept. With the line deleted, the
/// same config applies.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_of_an_incomplete_import_is_refused() {
    let s = Srv::start(&respond("", "one"), false).await;
    let marked = respond(
        "# generated by anvil import haproxy\n# INCOMPLETE: 1 items were not translated \
         exactly (0 APPROXIMATE, 0 SECURITY); see unsupported.txt",
        "two",
    );
    let errs = s.reload(&marked).await.unwrap_err();
    assert_eq!(
        errs,
        vec![format!(
            "error: {}:2: this config has an `# INCOMPLETE:` line in its first 10 lines \
             (written by anvil import when a config is not fully translated); review \
             unsupported.txt, then delete the line",
            s.path.display()
        )]
    );
    assert_eq!(s.body().await, "one");

    // Positive control: the marker line deleted, the reload applies.
    s.reload(&respond("# generated by anvil import haproxy", "two"))
        .await
        .unwrap();
    assert_eq!(s.body().await, "two");
}

/// Regression caught: a reload starts the per-client counts from zero (so a client
/// holding requests gets a fresh share), or keeps the old share, or cuts requests in
/// flight when the share is lowered. The share starts at 3 so the refusal below needs
/// both the new share and the kept counts.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_share_change_applies_on_reload_and_keeps_counts() {
    let (open, gate) = tokio::sync::watch::channel(false);
    let up = upstream(move |req| {
        if req.request_line().starts_with("GET /hold ") {
            let mut s = vec![Step::Until(gate.clone())];
            s.extend(ok("held"));
            s
        } else {
            ok("now")
        }
    })
    .await;
    let cfg = |share: u32| {
        proxied(up.addr, "30s", "x").replace(
            "timeout = \"30s\"",
            &format!("timeout = \"30s\"\nmax_connections = 8\nmax_requests_per_client = {share}"),
        )
    };
    let s = Srv::start(&cfg(3), false).await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut c = Reader::new(tokio::net::TcpStream::connect(s.addr).await.unwrap());
        c.stream
            .write_all(b"GET /hold HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .unwrap();
        held.push(c);
    }
    let deadline = std::time::Instant::now() + WAIT;
    while up.seen().len() < 2 {
        assert!(
            std::time::Instant::now() < deadline,
            "the held requests never arrived"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    s.reload(&cfg(2)).await.unwrap();
    assert_eq!(
        s.get("/").await.status,
        503,
        "the lowered share did not apply"
    );
    open.send(true).unwrap();
    for c in &mut held {
        let r = read_response(c, false)
            .await
            .expect("the held request was cut");
        assert_eq!((r.status, r.body.as_slice()), (200, b"held".as_slice()));
    }
    // Back under the share: served again.
    let deadline = std::time::Instant::now() + WAIT;
    loop {
        match s.get("/").await.status {
            200 => break,
            status => assert_eq!(status, 503),
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the share never came back"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}
