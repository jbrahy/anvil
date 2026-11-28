//! The `asn` matcher through the server, `reload`, `reload-map`, `validate` and `explain`.
//! The database is the synthetic fixture of `anvil-policy` (documentation networks,
//! private-use AS numbers); every request is on loopback, its client address set through a
//! trusted proxy header.

#[path = "../../anvil-policy/tests/fixtures/make_test_mmdb.rs"]
mod make_test_mmdb;

mod common;

use anvil::{AccessLog, ListenerSpec, ReloadHandle, serve};
use common::*;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// 418 for AS 64500, 419 for AS 64510, 204 otherwise; loopback peers are a trusted proxy
/// naming the client in `X-Real`.
const CONFIG: &str = r#"
[asn]
database = "db.mmdb"
asn_cache_ttl = "24h"

[lists.lo]
file = "lo.txt"
kind = "cidr"

[trusted_proxies.lo]
list = "lo"
header = "X-Real"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]

[[listeners.rules]]
match = { src_ip = "@lo" }
then = [{ set_real_ip = "lo" }]

[[listeners.rules]]
match = { asn = { in = [64500] } }
then = [{ respond = { status = 418 } }]

[[listeners.rules]]
match = { asn = { in = [64510] } }
then = [{ respond = { status = 419 } }]

[[listeners.rules]]
then = [{ respond = { status = 204 } }]
"#;

struct Srv {
    addr: SocketAddr,
    handle: ReloadHandle,
    dir: tempfile::TempDir,
}

impl Srv {
    async fn start() -> Srv {
        let dir = tempfile::tempdir().unwrap();
        std::fs::write(dir.path().join("db.mmdb"), make_test_mmdb::fixture()).unwrap();
        std::fs::write(dir.path().join("lo.txt"), "127.0.0.0/8\n").unwrap();
        let path = dir.path().join("anvil.toml");
        std::fs::write(&path, CONFIG).unwrap();
        let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
        let policy = anvil::compile_policy(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
        let handle = ReloadHandle::new(&loaded, policy, None).unwrap();
        let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = socket.local_addr().unwrap();
        let listeners = vec![ListenerSpec {
            name: "http".into(),
            socket,
            tls: None,
            http01: None,
        }];
        let access = AccessLog::new(Box::new(LogBuf::default()));
        tokio::spawn(serve(handle.clone(), listeners, access));
        Srv { addr, handle, dir }
    }

    fn db(&self) -> PathBuf {
        self.dir.path().join("db.mmdb")
    }

    /// The status of a GET whose client, per the trusted proxy header, is `client`.
    async fn status(&self, client: &str) -> u16 {
        let req = format!("GET / HTTP/1.1\r\nHost: a.test\r\nX-Real: {client}\r\n\r\n");
        let mut c = Reader::new(tokio::net::TcpStream::connect(self.addr).await.unwrap());
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false)
            .await
            .expect("a response")
            .status
    }
}

/// Regression caught: the server judges the loopback peer instead of the client the
/// trusted proxy named; a reload keeps the old database (or its cached answers, which live
/// for 24h here) after the file was replaced; a reload whose database cannot be read swaps
/// anything in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn database_follows_reload_and_a_failed_reload_keeps_it() {
    let s = Srv::start().await;
    assert_eq!(s.status("192.0.2.9").await, 418);
    assert_eq!(s.status("10.0.0.1").await, 204);
    assert_eq!(s.status("::ffff:192.0.2.9").await, 418);

    // Replacing the file changes nothing until a reload.
    std::fs::write(s.db(), make_test_mmdb::fixture_b()).unwrap();
    assert_eq!(s.status("192.0.2.9").await, 418);
    s.handle.reload().await.unwrap();
    assert_eq!(
        s.status("192.0.2.9").await,
        419,
        "the old answer survived the reload"
    );

    // A database that cannot be read fails the reload; the running one stays.
    std::fs::remove_file(s.db()).unwrap();
    let errors = s.handle.reload().await.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("db.mmdb") && e.contains("cannot read file")),
        "{errors:?}"
    );
    assert_eq!(s.status("192.0.2.9").await, 419);
    // So does one that is not a valid database.
    std::fs::write(s.db(), b"not a database").unwrap();
    let errors = s.handle.reload().await.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("not a valid MaxMind DB file")),
        "{errors:?}"
    );
    assert_eq!(s.status("192.0.2.9").await, 419);
}

fn write_cli_config(dir: &Path) -> PathBuf {
    std::fs::write(dir.join("db.mmdb"), make_test_mmdb::fixture()).unwrap();
    std::fs::write(dir.join("lo.txt"), "127.0.0.0/8\n").unwrap();
    let path = dir.join("anvil.toml");
    std::fs::write(&path, CONFIG).unwrap();
    path
}

/// Regression caught: `validate` or `explain` compiles the `asn` matcher differently from
/// the server (no database, or the peer address instead of the resolved client).
#[test]
fn validate_and_explain_agree_with_the_server() {
    let dir = tempfile::tempdir().unwrap();
    let path = write_cli_config(dir.path());
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("validate")
        .arg(&path)
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    assert!(String::from_utf8_lossy(&out.stdout).starts_with("ok: 1 listeners"));
    let explain = |client: &str| {
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
            .arg("explain")
            .arg(&path)
            .args(["--listener", "http", "--host", "a.test", "--path", "/"])
            .args(["--peer-ip", "127.0.0.1", "--header"])
            .arg(format!("X-Real: {client}"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        String::from_utf8(out.stdout).unwrap()
    };
    assert!(explain("192.0.2.9").contains("decision: respond 418"));
    assert!(explain("10.0.0.1").contains("decision: respond 204"));
    // A missing database fails validate, naming the file.
    std::fs::remove_file(dir.path().join("db.mmdb")).unwrap();
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("validate")
        .arg(&path)
        .output()
        .unwrap();
    assert!(!out.status.success());
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(text.contains("db.mmdb"), "{text}");
}
