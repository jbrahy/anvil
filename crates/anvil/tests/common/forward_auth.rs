//! Shared `forward_auth` test support: anvil in front of two recording upstreams on
//! loopback, the app and a scripted auth service.
#![allow(dead_code)]

use super::*;

pub struct T {
    pub anvil: Anvil,
    pub app: Upstream,
    pub auth: Upstream,
}

/// What the app answers when a request reaches it.
pub const APP_BODY: &str = "the app's page";

/// Upstreams `app` and `auth`, site `app` as the default site of listener `http`, and one
/// listener rule that matches every request and gates it. `fa` is the inside of the
/// forward_auth table after `upstream` and `uri`; `extra` is appended config.
pub fn cfg(app: SocketAddr, auth: SocketAddr, fa: &str, extra: &str) -> String {
    let fa = if fa.is_empty() {
        String::new()
    } else {
        format!(", {fa}")
    };
    format!(
        r#"[upstreams.app]
servers = ["{app}"]

[upstreams.auth]
servers = ["{auth}"]

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"

[[listeners.rules]]
then = [{{ forward_auth = {{ upstream = "auth", uri = "/verify"{fa} }} }}]
{extra}
"#
    )
}

/// anvil with `cfg`'s config: the app answers 200 with `APP_BODY`, the auth service runs
/// `auth_reply` for each request it gets.
pub async fn setup(
    auth_reply: impl Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
    fa: &str,
    extra: &str,
) -> T {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(auth_reply).await;
    let anvil = start(&cfg(app.addr, auth.addr, fa, extra)).await;
    T { anvil, app, auth }
}

/// A response with `status`, `headers` and a Content-Length `body`.
pub fn answer(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<Step> {
    let reason = http::StatusCode::from_u16(status)
        .ok()
        .and_then(|s| s.canonical_reason())
        .unwrap_or("Status");
    let mut out = format!("HTTP/1.1 {status} {reason}\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str(&format!("Content-Length: {}\r\n\r\n", body.len()));
    let mut out = out.into_bytes();
    out.extend_from_slice(body);
    vec![Step::Write(out)]
}

/// Like `setup`, with the config passed through `edit` first (a rule before the gate, a
/// site key).
pub async fn setup_edited(
    auth_reply: impl Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
    fa: &str,
    edit: impl Fn(String) -> String,
) -> T {
    let app = upstream(|_| ok(APP_BODY)).await;
    let auth = upstream(auth_reply).await;
    let anvil = start(&edit(cfg(app.addr, auth.addr, fa, ""))).await;
    T { anvil, app, auth }
}

/// The text of the gate rule in `cfg`'s output, for an `edit` that puts a rule before it.
pub const GATE_RULE: &str = "[[listeners.rules]]\nthen = [{ forward_auth";

/// `answer`, with the body in chunked framing: one chunk and the last chunk.
pub fn answer_chunked(status: u16, headers: &[(&str, &str)], body: &[u8]) -> Vec<Step> {
    let mut out = format!("HTTP/1.1 {status} Status\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("Transfer-Encoding: chunked\r\n\r\n");
    let mut out = out.into_bytes();
    if !body.is_empty() {
        out.extend_from_slice(format!("{:x}\r\n", body.len()).as_bytes());
        out.extend_from_slice(body);
        out.extend_from_slice(b"\r\n");
    }
    out.extend_from_slice(b"0\r\n\r\n");
    vec![Step::Write(out)]
}

/// A request for `path` on `a.test` with `headers` and no body.
pub fn request(method: &str, path: &str, headers: &[(&str, &str)]) -> String {
    let mut out = format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    out
}

/// Every value of header `name` in a recorded request, in order.
pub fn values(seen: &Recorded, name: &str) -> Vec<String> {
    seen.head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
        .collect()
}

/// The header names of a recorded request, lower-case, in order.
pub fn names(seen: &Recorded) -> Vec<String> {
    seen.head
        .split("\r\n")
        .skip(1)
        .filter_map(|line| Some(line.split_once(':')?.0.trim().to_ascii_lowercase()))
        .collect()
}

/// Waits until `done`, at most `WAIT`.
pub async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: not within {WAIT:?}"));
}

/// Like `start`, with the built-in handlers known to the policy (a `handler` rule for a
/// `[handlers.static_files.<name>]` loads), and, with `http01`, the listener answering
/// that store's pending HTTP-01 tokens on its own port.
pub async fn start_full(config: &str, http01: Option<Arc<anvil::AcmeChallenges>>) -> Anvil {
    start_full_tls(config, http01, None).await
}

/// `start_full`, serving TLS with `tls` when it is set.
pub async fn start_full_tls(
    config: &str,
    http01: Option<Arc<anvil::AcmeChallenges>>,
    tls: Option<Arc<rustls::ServerConfig>>,
) -> Anvil {
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, config).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let names = anvil_handlers::builtin(&loaded.config).unwrap().names();
    let policy = Policy::compile_with_handlers(&loaded, &names).unwrap_or_else(|d| panic!("{d:?}"));
    let reload = ReloadHandle::new(&loaded, policy, None).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let listeners = vec![ListenerSpec {
        name: loaded.config.listeners[0].name.clone(),
        socket,
        tls,
        http01: http01.map(|challenges| anvil::Http01 {
            challenges,
            port: addr.port(),
        }),
    }];
    tokio::spawn(serve(reload.clone(), listeners, access.clone()));
    Anvil {
        addr,
        log,
        access,
        reload,
        config_path: path,
        _dir: dir,
    }
}

/// anvil serving `config` on one TLS listener, `http`, with a certificate resolver over
/// `certs` (default `a`), so a reload may add a TLS listener.
pub async fn start_reloadable_tls(config: &str, certs: &std::path::Path) -> Anvil {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, config).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    let (store, _) = anvil_tls::CertStore::load(certs, Some("a")).unwrap();
    let resolver = Arc::new(anvil_tls::SniResolver::new(&store));
    let reload = ReloadHandle::new(&loaded, policy, Some(resolver.clone())).unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let listeners = vec![ListenerSpec {
        name: "http".to_owned(),
        socket,
        tls: Some(anvil_tls::server_config(resolver)),
        http01: None,
    }];
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    tokio::spawn(serve(reload.clone(), listeners, access.clone()));
    Anvil {
        addr,
        log,
        access,
        reload,
        config_path: path,
        _dir: dir,
    }
}
