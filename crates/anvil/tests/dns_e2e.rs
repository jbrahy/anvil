//! Hostname upstreams with `dns_ttl` through a running server: startup, reload and the
//! admin commands. Lookups go to a test resolver (the in-process fake DNS server, or a
//! table in memory), never to the system resolver. The config clamps `dns_ttl` to 5s, so
//! a refresh takes that long here.

mod common;
#[path = "../../anvil-proxy/tests/common/fake_resolver.rs"]
mod fake_resolver;
#[path = "../../anvil-acme/tests/common/fakedns.rs"]
#[allow(dead_code)]
mod fakedns;

use anvil::{AccessLog, AdminRequest, ListenerSpec, ReloadHandle, serve};
use anvil_policy::Policy;
use anvil_proxy::Resolve;
use common::{LogBuf, Reader};
use fake_resolver::{FakeResolver, MemResolver};
use serde_json::{Value, json};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};

struct Server {
    addr: SocketAddr,
    log: LogBuf,
    access: AccessLog,
    reload: ReloadHandle,
    dir: tempfile::TempDir,
}

/// `anvil` serving `config` on an ephemeral port, resolving through `dns`.
async fn start(config: &str, dns: Arc<dyn Resolve>) -> Server {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, config).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    let reload = ReloadHandle::with_dns_resolver(&loaded, policy, None, dns).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let listeners = vec![ListenerSpec {
        name: "http".into(),
        socket,
        tls: None,
        http01: None,
    }];
    tokio::spawn(serve(reload.clone(), listeners, access.clone()));
    Server {
        addr,
        log,
        access,
        reload,
        dir,
    }
}

impl Server {
    /// The status and body of a request for `host`, however long startup takes.
    async fn get(&self, host: &str) -> (u16, String) {
        let ask = async {
            let mut c = Reader::new(TcpStream::connect(self.addr).await.unwrap());
            let req = format!("GET / HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n");
            c.stream.write_all(req.as_bytes()).await.unwrap();
            // Not `read_response`: startup may take as long as its own bound.
            let head = c.read_head().await.expect("a response");
            let body = c.read_body(&head).await.expect("a body");
            let status: u16 = head[9..12].parse().unwrap();
            (status, String::from_utf8_lossy(&body).into_owned())
        };
        tokio::time::timeout(Duration::from_secs(10), ask)
            .await
            .expect("an answer within 10s")
    }

    /// Asks every 100ms until `host` answers `want`, for up to 12s.
    async fn until(&self, host: &str, want: (u16, &str)) {
        let deadline = Instant::now() + Duration::from_secs(12);
        loop {
            let got = self.get(host).await;
            if (got.0, got.1.as_str()) == want {
                return;
            }
            assert!(Instant::now() < deadline, "{host}: {got:?}, want {want:?}");
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    }

    async fn rewrite_and_reload(&self, config: &str) {
        std::fs::write(self.dir.path().join("anvil.toml"), config).unwrap();
        self.reload
            .reload()
            .await
            .unwrap_or_else(|e| panic!("{e:?}"));
    }
}

/// A config with one upstream per `(name, server entry)`, each serving host
/// `<name>.test`.
fn config(upstreams: &[(&str, String)]) -> String {
    let mut out = String::new();
    for (name, server) in upstreams {
        out += &format!(
            "[upstreams.{name}]\nservers = [{server}]\n[sites.{name}]\nupstream = \"{name}\"\n"
        );
    }
    out += "[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\n";
    for (name, _) in upstreams {
        out += &format!(
            "[[listeners.rules]]\nmatch = {{ host = \"{name}.test\" }}\nthen = [{{ site = \"{name}\" }}]\n"
        );
    }
    out
}

fn named(host: &str, port: u16, ttl: &str) -> String {
    format!("{{ addr = \"{host}:{port}\", dns_ttl = \"{ttl}\" }}")
}

/// An upstream answering 200 with `body` on `ip` and `port` (0: any).
async fn origin(ip: &str, port: u16, body: &'static str) -> std::io::Result<SocketAddr> {
    let l = TcpListener::bind((ip, port)).await?;
    let addr = l.local_addr()?;
    tokio::spawn(async move {
        loop {
            let Ok((s, _)) = l.accept().await else { return };
            tokio::spawn(async move {
                let mut r = Reader::new(s);
                while r.read_head().await.is_some() {
                    let reply = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if r.stream.write_all(reply.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Ok(addr)
}

/// Origins on 127.0.0.1 (body `four`) and ::1 (body `six`) sharing a port.
async fn pair() -> u16 {
    for _ in 0..50 {
        let port = origin("127.0.0.1", 0, "four").await.unwrap().port();
        if origin("::1", port, "six").await.is_ok() {
            return port;
        }
    }
    panic!("no port free on both loopback addresses");
}

/// The names are resolved before the first request is accepted, and a changed answer
/// reaches new requests after a refresh.
#[tokio::test]
async fn resolves_before_serving_and_follows_the_answer() {
    let dns = fakedns::FakeDns::start().await;
    dns.set_ns("test", &[]);
    dns.set_addrs("backend.test", &["127.0.0.1".parse().unwrap()]);
    let port = pair().await;
    let fake = Arc::new(FakeResolver {
        server: dns.addr(),
        calls: Arc::default(),
    });
    // Slow answers: serving or committing without waiting for them would give 503.
    fake.calls.delay(Duration::from_millis(500));
    let app = ("app", named("backend.test", port, "1ms"));
    let server = start(&config(std::slice::from_ref(&app)), fake).await;
    assert_eq!(server.get("app.test").await, (200, "four".into()));
    dns.set_addrs("added.test", &["127.0.0.1".parse().unwrap()]);
    let added = [app, ("added", named("added.test", port, "5s"))];
    server.rewrite_and_reload(&config(&added)).await;
    assert_eq!(server.get("added.test").await, (200, "four".into()));
    dns.set_addrs("backend.test", &["::1".parse().unwrap()]);
    server.until("app.test", (200, "six")).await;
}

/// Regression caught: an unresolvable name stops the start or the other sites, or never
/// recovers.
#[tokio::test]
async fn startup_resolution_failure_is_warning_not_fatal() {
    let port = origin("127.0.0.1", 0, "ok").await.unwrap().port();
    let dns = Arc::new(MemResolver::default());
    let server = start(
        &config(&[
            ("app", format!("\"127.0.0.1:{port}\"")),
            ("gone", named("gone.invalid", port, "5s")),
        ]),
        dns.clone(),
    )
    .await;
    assert_eq!(server.get("app.test").await, (200, "ok".into()));
    assert_eq!(server.get("gone.test").await.0, 503);
    let lines = server.log.lines(2).await;
    assert_eq!(lines[1]["term"], "no_server");
    dns.set("gone.invalid", &["127.0.0.1"]);
    server.until("gone.test", (200, "ok")).await;
}

/// Regression caught: startup or a reload waits on a resolver that never answers.
#[tokio::test]
async fn hung_resolver_does_not_hang_startup_or_reload() {
    let port = origin("127.0.0.1", 0, "ok").await.unwrap().port();
    let dns = Arc::new(MemResolver::default());
    dns.calls.hang(true);
    let one = [("app", named("one.invalid", port, "5s"))];
    let began = Instant::now();
    let server = start(&config(&one), dns.clone()).await;
    assert_eq!(server.get("app.test").await.0, 503);
    assert!(began.elapsed() < Duration::from_secs(8));
    let two = [one[0].clone(), ("more", named("two.invalid", port, "5s"))];
    let began = Instant::now();
    server.rewrite_and_reload(&config(&two)).await;
    assert!(began.elapsed() < Duration::from_secs(8));
    assert_eq!(server.get("more.test").await.0, 503);
}

/// Regression caught: a reload (or reload-map's shared upstreams) loses the last good
/// address, fails because a new host does not resolve, or resolves a kept host with a
/// second task.
#[tokio::test]
async fn reload_keeps_addresses_and_accepts_an_unresolved_host() {
    let port = origin("127.0.0.1", 0, "ok").await.unwrap().port();
    let dns = Arc::new(MemResolver::default());
    dns.set("kept.invalid", &["127.0.0.1"]);
    let kept = ("app", named("kept.invalid", port, "1h"));
    let server = start(&config(std::slice::from_ref(&kept)), dns.clone()).await;
    assert_eq!(server.get("app.test").await.0, 200);
    dns.remove("kept.invalid");
    let new = [kept, ("fresh", named("fresh.invalid", port, "5s"))];
    let began = Instant::now();
    server.rewrite_and_reload(&config(&new)).await;
    // The failed first lookup of the new host ends the wait at once.
    assert!(began.elapsed() < Duration::from_secs(4));
    assert_eq!(server.get("app.test").await, (200, "ok".into()));
    assert_eq!(server.get("fresh.test").await.0, 503);
    assert_eq!(dns.calls.count("kept.invalid"), 1);
    dns.set("fresh.invalid", &["127.0.0.1"]);
    server.until("fresh.test", (200, "ok")).await;
}

/// Regression caught: the reload commits without putting the new TTL into effect.
#[tokio::test]
async fn reload_applies_a_new_dns_ttl() {
    let dns = Arc::new(MemResolver::default());
    dns.set("api.invalid", &["127.0.0.1"]);
    let at = |ttl| config(&[("app", named("api.invalid", 1, ttl))]);
    let server = start(&at("1h"), dns.clone()).await;
    server.get("app.test").await;
    assert_eq!(dns.calls.count("api.invalid"), 1);
    server.rewrite_and_reload(&at("5s")).await;
    let deadline = Instant::now() + Duration::from_secs(12);
    while dns.calls.count("api.invalid") < 2 {
        assert!(Instant::now() < deadline, "the old TTL still applies");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Regression caught: `show-server` or `set-server` use the resolved address as the
/// server's name, or `show-server` calls an unresolved server up.
#[cfg(unix)]
#[tokio::test(flavor = "multi_thread")]
async fn admin_commands_name_servers_as_configured() {
    let port = origin("127.0.0.1", 0, "ok").await.unwrap().port();
    let dns = Arc::new(MemResolver::default());
    dns.set("api.invalid", &["127.0.0.1"]);
    let server = start(
        &config(&[
            ("app", named("api.invalid", port, "5s")),
            ("gone", named("gone.invalid", port, "5s")),
        ]),
        dns,
    )
    .await;
    let socket = server.dir.path().join("admin.sock");
    let admin = anvil::admin_listen(&socket, None, server.reload.clone(), server.access.clone())
        .await
        .unwrap();
    tokio::spawn(admin);
    let ask = |cmd: &'static str, fields: Value| {
        let socket = socket.clone();
        let request = AdminRequest {
            cmd: cmd.to_string(),
            fields: fields.as_object().unwrap().clone(),
        };
        async move {
            tokio::task::spawn_blocking(move || anvil::admin_send(&socket, &request))
                .await
                .unwrap()
                .unwrap()
        }
    };
    assert_eq!(server.get("app.test").await.0, 200);
    let shown = ask("show-server", json!({})).await;
    let servers = shown["servers"].as_array().unwrap();
    let row: Vec<(&str, &str)> = servers
        .iter()
        .map(|s| (s["address"].as_str().unwrap(), s["state"].as_str().unwrap()))
        .collect();
    let (api, gone) = (
        format!("api.invalid:{port}"),
        format!("gone.invalid:{port}"),
    );
    assert_eq!(row, [(api.as_str(), "up"), (gone.as_str(), "down")]);
    let by_ip = json!({"upstream": "app", "addr": format!("127.0.0.1:{port}"), "state": "drain"});
    assert_eq!(ask("set-server", by_ip).await["ok"], false);
    let by_name = json!({"upstream": "app", "addr": api, "state": "drain"});
    assert_eq!(ask("set-server", by_name).await["ok"], true);
    assert_eq!(server.get("app.test").await.0, 503);
}
