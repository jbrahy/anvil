//! Reload that adds, removes and changes listeners, driven the way an operator drives it:
//! a real `anvil run` child process, the admin socket and `anvil reload`, or SIGHUP.
//! `sighup_and_admin_reload_hit_the_same_path` runs the server in this process instead,
//! so both triggers can be compared on one `ReloadHandle`. Loopback and temporary
//! directories only; certificates are generated at run time.
#![cfg(unix)]

mod common;

use anvil::{AccessLog, ListenerSpec, ReloadHandle, ReloadOutcome, serve};
use anvil_policy::Policy;
use common::ports::{self, free_port};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);
const BIN: &str = env!("CARGO_BIN_EXE_anvil");

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
}

/// A listener answering every request with `body`.
fn respond(name: &str, port: u16, body: &str) -> String {
    format!(
        "[[listeners]]\nname = \"{name}\"\nbind = [\"127.0.0.1:{port}\"]\n\n\
         [[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"{body}\" }} }}]\n\n"
    )
}

/// A listener proxying everything to the upstream `slow`.
fn proxied(name: &str, port: u16) -> String {
    format!(
        "[[listeners]]\nname = \"{name}\"\nbind = [\"127.0.0.1:{port}\"]\n\
         default_site = \"slow\"\n\n"
    )
}

fn lines_of(r: impl Read + Send + 'static) -> Receiver<String> {
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for l in BufReader::new(r).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                return;
            }
        }
    });
    rx
}

/// A running `anvil run` with an admin socket, killed when dropped.
struct Anvil {
    child: Child,
    err: Receiver<String>,
    seen: Vec<String>,
    _dir: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    /// Written in front of every config.
    top: String,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Anvil {
    /// `start` with `[global.sandbox] mode = "off"`, for a test whose reload binds a port
    /// the config did not bind at startup: the sandbox refuses that where Landlock can
    /// confine ports (D5), which `sandbox_run` tests. Every other test here runs sandboxed.
    fn start_unguarded(top: &str, rest: &str, listeners: usize) -> Anvil {
        Anvil::start(
            &format!("[global.sandbox]\nmode = \"off\"\n\n{top}"),
            rest,
            listeners,
        )
    }

    /// Starts anvil on `rest` (listeners and anything else) and waits until `listeners`
    /// listeners are announced.
    fn start(top: &str, rest: &str, listeners: usize) -> Anvil {
        let dir = tempfile::tempdir().unwrap();
        // The admin socket in a directory of its own (the sandbox refuses one beside the config).
        let socket = {
            let own = dir.path().join("s");
            std::fs::create_dir(&own).unwrap();
            own.join("admin.sock")
        };
        let config = dir.path().join("anvil.toml");
        let top = format!(
            "[global]\nadmin_socket = \"{}\"\n\n{top}\n",
            socket.display()
        );
        std::fs::write(&config, format!("{top}{rest}")).unwrap();
        let mut child = ports::spawn(
            Command::new(BIN)
                .arg("run")
                .arg(&config)
                .stdout(Stdio::null())
                .stderr(Stdio::piped()),
        )
        .unwrap();
        let err = lines_of(child.stderr.take().unwrap());
        let mut anvil = Anvil {
            child,
            err,
            seen: Vec::new(),
            _dir: dir,
            config,
            socket,
            top,
        };
        anvil.wait_err("anvil: admin socket on");
        for _ in 0..listeners {
            anvil.wait_err("anvil: listener");
        }
        anvil
    }

    fn dir(&self) -> &Path {
        self._dir.path()
    }

    /// The next stderr line containing `needle`.
    fn wait_err(&mut self, needle: &str) -> String {
        let end = Instant::now() + WAIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.err.recv_timeout(left) {
                Ok(l) => {
                    self.seen.push(l.clone());
                    if l.contains(needle) {
                        return l;
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => panic!(
                    "no stderr line containing {needle:?}; saw {}",
                    self.seen.join("\n")
                ),
            }
        }
    }

    fn write(&self, rest: &str) {
        std::fs::write(&self.config, format!("{}{rest}", self.top)).unwrap();
    }

    /// Writes `rest` and reloads through the admin socket.
    fn reload(&self, rest: &str) -> Value {
        self.write(rest);
        admin(&self.socket, json!({ "cmd": "reload" }))
    }

    fn hup(&self) {
        let pid = self.child.id().to_string();
        let st = ports::status(Command::new("kill").args(["-HUP", &pid])).unwrap();
        assert!(st.success());
    }
}

/// One admin request, one response.
fn admin(socket: &Path, request: Value) -> Value {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    serde_json::from_str(&out).expect("the response is not JSON")
}

fn connect(port: u16) -> std::io::Result<TcpStream> {
    let s = ports::locked(|| TcpStream::connect_timeout(&addr(port), WAIT))?;
    s.set_read_timeout(Some(WAIT)).unwrap();
    Ok(s)
}

/// Reads one HTTP/1.1 response with a Content-Length body; returns (head, body).
fn read_response(s: &mut TcpStream) -> (String, String) {
    let mut buf = Vec::new();
    let mut byte = [0u8; 1];
    while !buf.ends_with(b"\r\n\r\n") {
        let n = s.read(&mut byte).unwrap();
        assert!(n == 1, "the connection closed before a response head");
        buf.push(byte[0]);
    }
    let head = String::from_utf8(buf).unwrap();
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().unwrap())
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    s.read_exact(&mut body).unwrap();
    (head, String::from_utf8(body).unwrap())
}

/// One GET on a new connection; the body.
fn get(port: u16) -> String {
    let mut s = connect(port).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    read_response(&mut s).1
}

/// Connecting to `port` is refused by the OS (nothing listens), not queued.
fn assert_refused(port: u16) {
    match TcpStream::connect_timeout(&addr(port), Duration::from_secs(2)) {
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionRefused, "port {port}"),
        Ok(_) => panic!("port {port} still accepts connections"),
    }
}

fn changes(r: &Value) -> Vec<Value> {
    r["listener_changes"]
        .as_array()
        .cloned()
        .unwrap_or_default()
}

fn added(name: &str, port: u16) -> Value {
    json!({ "change": "added", "listener": name, "bind": format!("127.0.0.1:{port}"), "tls": false })
}

fn removed(name: &str, port: u16) -> Value {
    json!({ "change": "removed", "listener": name, "bind": format!("127.0.0.1:{port}") })
}

/// Regression that fails it: a reload that adds a listener is refused (or needs a
/// restart), or adding one closes or replaces the connections of the listeners already
/// serving.
#[test]
fn reload_adds_listener_without_disturbing_others() {
    let (pa, pb) = (free_port(), free_port());
    let anvil = Anvil::start_unguarded("", &respond("a", pa, "a"), 1);
    // A long-lived connection to A, used before and after the reload.
    let mut kept = connect(pa).unwrap();
    kept.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .unwrap();
    assert_eq!(read_response(&mut kept).1, "a");
    assert_refused(pb);

    let r = anvil.reload(&(respond("a", pa, "a") + &respond("b", pb, "b")));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(changes(&r), [added("b", pb)]);
    assert_eq!(r["diagnostics"], json!([]));
    assert_eq!(get(pb), "b");
    // The same connection to A still serves.
    kept.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .unwrap();
    assert_eq!(read_response(&mut kept).1, "a");
    assert_eq!(get(pa), "a");
}

/// A request on a new connection to `port` gets no response: anvil closes it at once.
fn assert_turned_away(port: u16) {
    let mut s = connect(port).unwrap();
    let _ = s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n");
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    assert!(out.is_empty(), "served over the connection limit");
}

/// Security. Regression that fails it: a listener a reload adds gets its own connection
/// limits, so `max_connections` and `max_connections_per_ip` are per listener instead of
/// per process, and every reload raises them.
#[test]
fn added_listener_shares_the_connection_limits() {
    for limit in ["max_connections = 1", "max_connections_per_ip = 1"] {
        let (pa, pb) = (free_port(), free_port());
        let top = format!("[global.limits]\n{limit}\n");
        let anvil = Anvil::start_unguarded(&top, &respond("a", pa, "a"), 1);
        let r = anvil.reload(&(respond("a", pa, "a") + &respond("b", pb, "b")));
        assert_eq!(r["ok"], true, "{r}");
        // A holds the only slot.
        let mut kept = connect(pa).unwrap();
        kept.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
            .unwrap();
        assert_eq!(read_response(&mut kept).1, "a");
        assert_turned_away(pb);
        drop(kept);
        let end = Instant::now() + WAIT;
        loop {
            let mut s = connect(pb).unwrap();
            s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
                .unwrap();
            let mut out = String::new();
            let _ = s.read_to_string(&mut out);
            if out.ends_with("b") {
                break;
            }
            assert!(
                Instant::now() < end,
                "{limit}: B never served after A closed"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}

/// An upstream that answers `slow` after `delay`, and reports each request it reads.
fn slow_upstream(delay: Duration) -> (u16, Receiver<()>) {
    let l = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = l.local_addr().unwrap().port();
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let tx = tx.clone();
            std::thread::spawn(move || {
                let mut buf = Vec::new();
                let mut byte = [0u8; 1];
                while !buf.ends_with(b"\r\n\r\n") {
                    if s.read(&mut byte).unwrap_or(0) == 0 {
                        return;
                    }
                    buf.push(byte[0]);
                }
                let _ = tx.send(());
                std::thread::sleep(delay);
                let _ = s.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 4\r\nConnection: close\r\n\r\nslow",
                );
            });
        }
    });
    (port, rx)
}

fn upstream_section(port: u16) -> String {
    format!(
        "[upstreams.slow]\nservers = [\"127.0.0.1:{port}\"]\n\n[sites.slow]\nupstream = \"slow\"\n\n"
    )
}

/// Regression that fails it: removing a listener leaves its socket open (new connections
/// queue in the backlog instead of being refused), or cuts the requests it is serving.
#[test]
fn reload_removes_listener_drains_in_flight() {
    let (up, seen) = slow_upstream(Duration::from_millis(1500));
    let (pa, pb) = (free_port(), free_port());
    let top = upstream_section(up);
    let anvil = Anvil::start(&top, &(respond("a", pa, "a") + &proxied("b", pb)), 2);
    let in_flight = std::thread::spawn(move || {
        let mut s = connect(pb).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
            .unwrap();
        read_response(&mut s)
    });
    seen.recv_timeout(WAIT)
        .expect("the request did not reach the upstream");

    let r = anvil.reload(&respond("a", pa, "a"));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(changes(&r), [removed("b", pb)]);
    // Refused at once, while the request on B is still waiting for its upstream.
    assert_refused(pb);
    assert!(
        !in_flight.is_finished(),
        "the in-flight request ended early"
    );
    let (head, body) = in_flight.join().unwrap();
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert_eq!(body, "slow");
    assert_eq!(get(pa), "a");
}

/// Regression that fails it: a changed `bind` on a listener of the same name is ignored,
/// or the old address keeps accepting, or the new one never does.
#[test]
fn reload_changed_bind_is_remove_then_add() {
    let (p1, p2) = (free_port(), free_port());
    let anvil = Anvil::start_unguarded("", &respond("a", p1, "a"), 1);
    assert_eq!(get(p1), "a");
    let r = anvil.reload(&respond("a", p2, "a"));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(changes(&r), [removed("a", p1), added("a", p2)]);
    assert_refused(p1);
    assert_eq!(get(p2), "a");
}

/// Regression that fails it: a listener renamed (or given another bind list) on an
/// address it already holds fails to bind it again (address in use), so the reload is
/// refused, or the address stops accepting.
#[test]
fn reload_renamed_listener_keeps_its_address() {
    let p = free_port();
    let anvil = Anvil::start("", &respond("a", p, "a"), 1);
    assert_eq!(get(p), "a");
    let r = anvil.reload(&respond("renamed", p, "renamed"));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(changes(&r), [removed("a", p), added("renamed", p)]);
    assert_eq!(get(p), "renamed");
    // And back, on the socket it took over.
    let r = anvil.reload(&respond("a", p, "a"));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(get(p), "a");
}

/// Regression that fails it: a reload whose new address cannot be bound commits the rest
/// (the new policy, a removal, or another new address that did bind), so anvil serves half
/// the old config and half the new; or a broken config disturbs the listeners.
#[test]
fn reload_failure_leaves_old_listeners_untouched() {
    let (pa, pb, pd) = (free_port(), free_port(), free_port());
    // Held by this test: anvil cannot bind it.
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let pc = held.local_addr().unwrap().port();
    let anvil = Anvil::start_unguarded("", &respond("a", pa, "a"), 1);
    // B is added by a reload: new listeners are as safe as old ones.
    let r = anvil.reload(&(respond("a", pa, "a") + &respond("b", pb, "b")));
    assert_eq!(r["ok"], true, "{r}");

    // B removed, A's body changed, C on a held port and D on a free one.
    let r = anvil
        .reload(&(respond("a", pa, "changed") + &respond("c", pc, "c") + &respond("d", pd, "d")));
    assert_eq!(r["ok"], false, "{r}");
    let diagnostics = r["diagnostics"].to_string();
    assert!(
        diagnostics.contains(&format!("127.0.0.1:{pc}")),
        "the bind failure is not named: {diagnostics}"
    );
    assert_eq!(get(pa), "a", "the new policy was committed");
    assert_eq!(get(pb), "b", "the removal was committed");
    assert_refused(pd);

    // A config that does not parse: nothing changes either.
    let r = anvil.reload("listeners = [");
    assert_eq!(r["ok"], false, "{r}");
    assert!(!r["diagnostics"].as_array().unwrap().is_empty());
    assert_eq!(get(pa), "a");
    assert_eq!(get(pb), "b");
    drop(held);
}

/// Regression that fails it: a reload that adds a TLS listener while anvil has no
/// certificate resolver (it started without one) serves it in cleartext, or binds it.
#[test]
fn reload_refuses_first_tls_listener() {
    let (pa, pt) = (free_port(), free_port());
    let anvil = Anvil::start("", &respond("a", pa, "a"), 1);
    let certs = anvil.dir().join("certs");
    common::Ca::new().write_leaf(&certs, "a", &["a.test"]);
    let tls = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}{}",
        certs.display(),
        respond("a", pa, "a"),
        respond("t", pt, "t").replace(
            "\n\n[[listeners.rules]]",
            "\ntls = \"auto\"\n\n[[listeners.rules]]"
        ),
    );
    let r = anvil.reload(&tls);
    assert_eq!(r["ok"], false, "{r}");
    assert!(r["diagnostics"].to_string().contains("restart"), "{r}");
    assert_refused(pt);
    assert_eq!(get(pa), "a");
}

/// Regression that fails it: a TLS listener added by a reload is served in cleartext, or
/// without the running certificates.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_adds_tls_listener_with_the_running_certificates() {
    let (pa, pt) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    let ca = common::Ca::new();
    ca.write_leaf(&certs, "a", &["a.test"]);
    let tls_listener = |name: &str, port: u16| {
        respond(name, port, name).replace(
            "\n\n[[listeners.rules]]",
            "\ntls = \"auto\"\n\n[[listeners.rules]]",
        )
    };
    let top = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n",
        certs.display()
    );
    let anvil =
        tokio::task::block_in_place(|| Anvil::start_unguarded(&top, &tls_listener("a", pa), 1));
    let r = tokio::task::block_in_place(|| {
        anvil.reload(&(tls_listener("a", pa) + &tls_listener("t", pt)))
    });
    assert_eq!(r["ok"], true, "{r}");
    let client = ca.client_config(&[b"http/1.1"]);
    let mut c = common::tls_connect(addr(pt), client, "a.test")
        .await
        .expect("the new listener does not serve TLS");
    tokio::io::AsyncWriteExt::write_all(
        &mut c.stream,
        b"GET / HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
    )
    .await
    .unwrap();
    let resp = common::read_response(&mut c, false).await.unwrap();
    assert_eq!(resp.status, 200);
    assert_eq!(resp.body, b"t");
    // Cleartext on it gets no HTTP response.
    tokio::task::block_in_place(|| {
        let mut s = connect(pt).unwrap();
        s.write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .unwrap();
        let mut out = Vec::new();
        let _ = s.read_to_end(&mut out);
        assert!(!out.starts_with(b"HTTP/"), "cleartext HTTP was served");
    });
}

/// `reload` on a server run in this process. It binds here, so no child may be spawned
/// meanwhile. Needs a multi-thread runtime.
fn reload_here(handle: &ReloadHandle) -> ReloadOutcome {
    let runtime = tokio::runtime::Handle::current();
    tokio::task::block_in_place(|| ports::locked(|| runtime.block_on(handle.reload()))).unwrap()
}

/// Writes text to a shared buffer (the reload loop's stderr).
#[derive(Clone, Default)]
struct Out(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

impl Write for Out {
    fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(b);
        Ok(b.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl Out {
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
}

/// Regression that fails it: SIGHUP and the admin `reload` take different paths, so one
/// applies listener changes the other refuses or reports differently.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[allow(clippy::await_holding_lock)] // See the guard below: nothing awaited takes it.
async fn sighup_and_admin_reload_hit_the_same_path() {
    let (pa, pb) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    let socket = dir.path().join("admin.sock");
    let one = respond("a", pa, "a");
    let two = respond("a", pa, "a") + &respond("b", pb, "b");
    std::fs::write(&path, &one).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    let policy = Policy::compile(&loaded).unwrap();
    let handle = ReloadHandle::new(&loaded, policy, None).unwrap();
    let listeners = vec![ListenerSpec {
        name: "a".into(),
        socket: ports::listener(addr(pa)),
        tls: None,
        http01: None,
    }];
    let access = AccessLog::new(Box::new(Out::default()));
    tokio::spawn(serve(handle.clone(), listeners, access.clone()));
    let server = anvil::admin_listen(&socket, None, handle.clone(), access)
        .await
        .unwrap();
    tokio::spawn(server);

    // SIGHUP's loop, fed by a channel instead of the signal.
    let (tx, mut rx) = tokio::sync::mpsc::channel::<()>(1);
    let out = Out::default();
    let mut w = out.clone();
    let reloads = anvil::reload_on(&handle, async || rx.recv().await, &mut w);
    let test = async {
        std::fs::write(&path, &two).unwrap();
        {
            // This reload runs beside this future, so the guard spans the wait for it.
            let _no_spawn = tokio::task::block_in_place(ports::lock);
            tx.send(()).await.unwrap();
            let deadline = Instant::now() + WAIT;
            while !out.text().contains("anvil: reloaded") {
                assert!(Instant::now() < deadline, "{}", out.text());
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        }
        let by_signal = handle.last_reload_for_tests().expect("no outcome");
        let line = format!("anvil: listener \"b\" on 127.0.0.1:{pb}");
        assert!(out.text().contains(&line), "{}", out.text());
        tokio::task::block_in_place(|| assert_eq!(get(pb), "b"));

        // Back to one listener, then the same change through the admin socket.
        std::fs::write(&path, &one).unwrap();
        reload_here(&handle);
        tokio::task::block_in_place(|| assert_refused(pb));
        std::fs::write(&path, &two).unwrap();
        let r = tokio::task::block_in_place(|| {
            ports::locked(|| admin(&socket, json!({ "cmd": "reload" })))
        });
        assert_eq!(r["ok"], true, "{r}");
        let by_admin: ReloadOutcome = serde_json::from_value(r).unwrap();
        assert_eq!(by_admin, by_signal);
        assert_eq!(handle.last_reload_for_tests(), Some(by_signal));
        tokio::task::block_in_place(|| assert_eq!(get(pb), "b"));
    };
    tokio::select! {
        _ = reloads => panic!("the reload loop ended"),
        _ = test => {}
    }
}

/// Regression that fails it: a cleartext listener a reload adds on `[acme] http_port` does
/// not answer HTTP-01, so issuing through it fails until a restart.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn added_listener_on_http_port_answers_http01() {
    use anvil_acme::Challenges;
    let (pa, ph) = (free_port(), free_port());
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, respond("a", pa, "a")).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    let policy = Policy::compile(&loaded).unwrap();
    let handle = ReloadHandle::new(&loaded, policy, None).unwrap();
    let challenges = std::sync::Arc::new(anvil::AcmeChallenges::new());
    challenges.http01_put("tok-reload_1", "tok-reload_1.thumbprint");
    let listeners = vec![ListenerSpec {
        name: "a".into(),
        socket: ports::listener(addr(pa)),
        tls: None,
        http01: Some(anvil::Http01 {
            challenges: challenges.clone(),
            port: ph,
        }),
    }];
    tokio::spawn(serve(
        handle.clone(),
        listeners,
        AccessLog::new(Box::new(Out::default())),
    ));
    // Serving before the reload, or the reload may come before `serve` can take a listener.
    assert_eq!(tokio::task::block_in_place(|| get(pa)), "a");
    std::fs::write(&path, respond("a", pa, "a") + &respond("h", ph, "h")).unwrap();
    reload_here(&handle);
    let body = tokio::task::block_in_place(|| {
        let mut s = connect(ph).unwrap();
        s.write_all(
            b"GET /.well-known/acme-challenge/tok-reload_1 HTTP/1.1\r\nHost: a.test\r\n\
              Connection: close\r\n\r\n",
        )
        .unwrap();
        read_response(&mut s).1
    });
    assert_eq!(body, "tok-reload_1.thumbprint");
    // Only on that port: the other listener routes it as any request.
    assert_eq!(tokio::task::block_in_place(|| get(pa)), "a");
}

/// Regression that fails it: SIGHUP in `anvil run` does not apply listener changes, or a
/// failed one does not report on stderr as before.
#[test]
fn sighup_adds_and_removes_listeners() {
    let (pa, pb) = (free_port(), free_port());
    let mut anvil = Anvil::start_unguarded("", &respond("a", pa, "a"), 1);
    anvil.write(&(respond("a", pa, "a") + &respond("b", pb, "b")));
    anvil.hup();
    anvil.wait_err("anvil: reloaded");
    anvil.wait_err(&format!("anvil: listener \"b\" on 127.0.0.1:{pb}"));
    assert_eq!(get(pb), "b");
    anvil.write(&respond("a", pa, "a"));
    anvil.hup();
    anvil.wait_err("anvil: reloaded");
    anvil.wait_err(&format!("anvil: listener \"b\" on 127.0.0.1:{pb} closed"));
    assert_refused(pb);
    std::fs::write(&anvil.config, "listeners = [").unwrap();
    anvil.hup();
    anvil.wait_err("anvil: reload failed, keeping the running config");
    assert_eq!(get(pa), "a");
}

/// Regression that fails it: `anvil reload` exits 0 when the reload failed, does not print
/// why, or does not reach the server's reload at all.
#[test]
fn anvil_reload_cli_prints_diagnostics_and_exit_code() {
    let (pa, pb) = (free_port(), free_port());
    let anvil = Anvil::start_unguarded("", &respond("a", pa, "a"), 1);
    let socket = anvil.socket.to_str().unwrap().to_string();
    anvil.write(&(respond("a", pa, "a") + &respond("b", pb, "b")));
    let out = ports::output(Command::new(BIN).args(["reload", "--socket", &socket])).unwrap();
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert_eq!(out.status.code(), Some(0), "{stdout}");
    assert!(stdout.contains("reloaded"), "{stdout}");
    assert!(
        stdout.contains(&format!("listener \"b\" on 127.0.0.1:{pb}")),
        "{stdout}"
    );
    assert_eq!(get(pb), "b");

    anvil.write(&(respond("a", pa, "a") + "[sites.x]\nupstream = \"nope\"\n"));
    let out = ports::output(Command::new(BIN).args(["reload", "--socket", &socket])).unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("reload failed"), "{stderr}");
    assert!(stderr.contains("unknown upstream \"nope\""), "{stderr}");
    assert_eq!(get(pb), "b");

    // No server: exit 1 with the reason.
    let out =
        ports::output(Command::new(BIN).args(["reload", "--socket", "/nonexistent/admin.sock"]))
            .unwrap();
    assert_eq!(out.status.code(), Some(1));
    let help = ports::output(Command::new(BIN).args(["reload", "--help"])).unwrap();
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("/run/anvil/admin.sock")
    );
}

/// Regression caught: `anvil reload` prints a certificate directory that failed to load
/// on stdout among the routine lines and exits 0, so an operator, a script or systemd's
/// `ExecReload` takes a reload that kept a stale certificate (or dropped one) for a clean
/// one. Each `error:` line goes to stderr and the exit code is 3 (applied, with
/// certificate errors); a warning alone (a stray file) stays on stdout with exit 0.
#[test]
fn anvil_reload_cli_exits_3_on_a_certificate_error() {
    let port = free_port();
    let certs_dir = tempfile::tempdir().unwrap();
    let certs = certs_dir.path().join("certs");
    common::Ca::new().write_leaf(&certs, "a", &["a.test"]);
    let tls = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n",
        certs.display()
    );
    let listener = respond("a", port, "a").replace(
        &format!("bind = [\"127.0.0.1:{port}\"]"),
        &format!("bind = [\"127.0.0.1:{port}\"]\ntls = \"auto\""),
    );
    let anvil = Anvil::start_unguarded(&tls, &listener, 1);
    let socket = anvil.socket.to_str().unwrap().to_string();
    let reload = || {
        let out = ports::output(Command::new(BIN).args(["reload", "--socket", &socket])).unwrap();
        (
            out.status.code(),
            String::from_utf8(out.stdout).unwrap(),
            String::from_utf8(out.stderr).unwrap(),
        )
    };

    std::fs::write(certs.join("README"), "x").unwrap();
    let (code, stdout, stderr) = reload();
    assert_eq!(code, Some(0), "a warning alone: {stdout}{stderr}");
    assert!(
        stdout.contains("reloaded") && stdout.contains("warning: certificate directory"),
        "{stdout}"
    );
    assert!(stderr.is_empty(), "{stderr}");

    std::fs::create_dir(certs.join("broken")).unwrap();
    let (code, stdout, stderr) = reload();
    assert_eq!(code, Some(3), "{stdout}{stderr}");
    assert!(stdout.contains("reloaded"), "{stdout}");
    assert!(
        stderr.contains("error: certificate directory") && stderr.contains("/broken"),
        "{stderr}"
    );
    assert!(!stdout.contains("error:"), "{stdout}");
    assert!(
        stdout.contains("warning: certificate directory") && stdout.contains("/README"),
        "{stdout}"
    );
}

/// Regression that fails it: an admin client that disconnects right after sending
/// `reload` cancels the reload part way (the reload runs in the connection's future, and
/// that future is dropped once the client is seen to have gone).
#[test]
fn admin_reload_survives_a_client_that_leaves() {
    let (pa, pb) = (free_port(), free_port());
    let anvil = Anvil::start_unguarded("", &respond("a", pa, "a"), 1);
    anvil.write(&(respond("a", pa, "a") + &respond("b", pb, "b")));
    let mut s = UnixStream::connect(&anvil.socket).unwrap();
    s.write_all(b"{\"cmd\":\"reload\"}\n").unwrap();
    drop(s);
    let end = Instant::now() + WAIT;
    while connect(pb).is_err() {
        assert!(Instant::now() < end, "the reload never finished");
        std::thread::sleep(Duration::from_millis(20));
    }
    assert_eq!(get(pb), "b");
    let r = admin(&anvil.socket, json!({ "cmd": "show-config" }));
    assert_eq!(r["listeners"], 2);
}

// Connections on a retired listener (removed, or renamed on the same address).

/// Listener `name` on `port`: `/slow` goes to the slow upstream, anything else is answered
/// with the listener's name.
fn retiring(name: &str, port: u16, tls: bool) -> String {
    let tls = if tls { "tls = \"auto\"\n" } else { "" };
    format!(
        "[[listeners]]\nname = \"{name}\"\nbind = [\"127.0.0.1:{port}\"]\n{tls}\n\
         [[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/slow\" }} }}\n\
         then = [{{ site = \"slow\" }}]\n\n\
         [[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"{name}\" }} }}]\n\n"
    )
}

/// A server in this process: listener `a` and `b` (`retiring`), TLS ones served with leaf
/// `a` (a.test).
struct Live {
    handle: ReloadHandle,
    path: PathBuf,
    top: String,
    ca: common::Ca,
    _dir: tempfile::TempDir,
}

impl Live {
    async fn start(up: u16, rest: &str) -> Live {
        let dir = tempfile::tempdir().unwrap();
        let certs = dir.path().join("certs");
        let ca = common::Ca::new();
        ca.write_leaf(&certs, "a", &["a.test"]);
        let top = format!(
            "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}",
            certs.display(),
            upstream_section(up)
        );
        let path = dir.path().join("anvil.toml");
        std::fs::write(&path, format!("{top}{rest}")).unwrap();
        let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
        let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
        let (store, _) = anvil_tls::CertStore::load(&certs, Some("a")).unwrap();
        let resolver = std::sync::Arc::new(anvil_tls::SniResolver::new(&store));
        let handle = ReloadHandle::new(&loaded, policy, Some(resolver.clone())).unwrap();
        let tls = anvil_tls::server_config(resolver);
        let mut listeners = Vec::new();
        for l in &loaded.config.listeners {
            for b in &l.bind {
                listeners.push(ListenerSpec {
                    name: l.name.clone(),
                    socket: ports::listener(b.as_str()),
                    tls: l.tls.is_some().then(|| tls.clone()),
                    http01: None,
                });
            }
        }
        let access = AccessLog::new(Box::new(Out::default()));
        tokio::spawn(serve(handle.clone(), listeners, access));
        Live {
            handle,
            path,
            top,
            ca,
            _dir: dir,
        }
    }

    async fn reload(&self, rest: &str) -> ReloadOutcome {
        std::fs::write(&self.path, format!("{}{rest}", self.top)).unwrap();
        reload_here(&self.handle)
    }
}

fn says_close(head: &str) -> bool {
    head.to_ascii_lowercase().contains("connection: close")
}

/// Everything until the server closes, bounded by `WAIT`.
fn rest_of(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    let _ = s.read_to_end(&mut out);
    out
}

/// Security. Regression that fails it: keep-alive HTTP/1 connections on a listener a
/// reload removed or renamed keep serving under its old name, so every later request (and
/// one read while the reload commits) is answered 404 by a config that no longer has the
/// listener; or they are cut, losing the request in flight; or idle ones stay open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_h1_connections_finish_then_close() {
    for rename in [false, true] {
        let (up, seen) = slow_upstream(Duration::from_millis(800));
        let (pa, pb) = (free_port(), free_port());
        let live = Live::start(up, &(respond("a", pa, "a") + &retiring("b", pb, false))).await;
        let (mut idle, mut partial, mut kept_a) = tokio::task::block_in_place(|| {
            let mut idle = connect(pb).unwrap();
            idle.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
                .unwrap();
            assert_eq!(read_response(&mut idle).1, "b");
            let mut kept_a = connect(pa).unwrap();
            kept_a
                .write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
                .unwrap();
            assert_eq!(read_response(&mut kept_a).1, "a");
            // A request whose head is still arriving when the reload lands.
            let mut partial = connect(pb).unwrap();
            partial
                .write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n")
                .unwrap();
            (idle, partial, kept_a)
        });
        let busy = std::thread::spawn(move || {
            let mut s = connect(pb).unwrap();
            s.write_all(b"GET /slow HTTP/1.1\r\nHost: x.test\r\n\r\n")
                .unwrap();
            let response = read_response(&mut s);
            (response, rest_of(&mut s))
        });
        seen.recv_timeout(WAIT)
            .expect("the request did not reach the upstream");
        tokio::time::sleep(Duration::from_millis(100)).await;
        let next = if rename {
            respond("a", pa, "a") + &retiring("renamed", pb, false)
        } else {
            respond("a", pa, "a")
        };
        live.reload(&next).await;
        tokio::task::block_in_place(|| {
            // Idle: closed at once, nothing written.
            assert!(
                rest_of(&mut idle).is_empty(),
                "rename {rename}: idle kept or answered"
            );
            // Read after the reload: served by the config that knows its listener, and
            // the last on its connection.
            partial.write_all(b"\r\n").unwrap();
            let (head, body) = read_response(&mut partial);
            assert!(head.starts_with("HTTP/1.1 200"), "rename {rename}: {head}");
            assert_eq!(body, "b");
            assert!(says_close(&head), "rename {rename}: {head}");
            assert!(rest_of(&mut partial).is_empty());
            // In flight: its real answer, then the connection closes.
            let ((head, body), after) = busy.join().unwrap();
            assert!(head.starts_with("HTTP/1.1 200"), "rename {rename}: {head}");
            assert_eq!(body, "slow");
            assert!(says_close(&head), "rename {rename}: {head}");
            assert!(after.is_empty());
            // Unchanged listeners keep their connections.
            kept_a
                .write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
                .unwrap();
            let (head, body) = read_response(&mut kept_a);
            assert_eq!(body, "a");
            assert!(!says_close(&head), "{head}");
            if rename {
                assert_eq!(get(pb), "renamed");
            } else {
                assert_refused(pb);
            }
        });
    }
}

/// An HTTP/2 connection to `port` with SNI a.test, and its connection task.
async fn h2_connect(
    live: &Live,
    port: u16,
) -> (
    h2::client::SendRequest<bytes::Bytes>,
    tokio::task::JoinHandle<()>,
) {
    let c = common::tls_connect(addr(port), live.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (send, task)
}

/// Starts a GET of `path`.
async fn h2_start(
    send: &h2::client::SendRequest<bytes::Bytes>,
    path: &str,
) -> Result<h2::client::ResponseFuture, h2::Error> {
    let req = http::Request::get(format!("https://a.test{path}"))
        .body(())
        .unwrap();
    let mut send = send.clone().ready().await?;
    Ok(send.send_request(req, true)?.0)
}

/// The status and body of a started GET.
async fn h2_finish(resp: h2::client::ResponseFuture) -> (u16, Vec<u8>) {
    let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
    let (parts, mut body) = resp.into_parts();
    let mut data = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.unwrap() {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    (parts.status.as_u16(), data)
}

/// Security. Regression that fails it: HTTP/2 connections on a listener a reload removed
/// or renamed keep serving under its old name (every later stream answered 404), or the
/// stream in flight is cut, or they are never told to go away.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn retired_h2_connections_finish_then_go_away() {
    for rename in [false, true] {
        let (up, seen) = slow_upstream(Duration::from_millis(800));
        let (pa, pb) = (free_port(), free_port());
        let live = Live::start(up, &(respond("a", pa, "a") + &retiring("b", pb, true))).await;
        let (idle, idle_task) = h2_connect(&live, pb).await;
        let r = h2_start(&idle, "/").await.unwrap();
        assert_eq!(h2_finish(r).await, (200, b"b".to_vec()));
        let (busy, busy_task) = h2_connect(&live, pb).await;
        let in_flight = h2_start(&busy, "/slow").await.unwrap();
        tokio::task::block_in_place(|| seen.recv_timeout(WAIT))
            .expect("the request did not reach the upstream");
        let next = if rename {
            respond("a", pa, "a") + &retiring("renamed", pb, true)
        } else {
            respond("a", pa, "a")
        };
        live.reload(&next).await;
        // In flight: its real answer.
        assert_eq!(
            h2_finish(in_flight).await,
            (200, b"slow".to_vec()),
            "rename {rename}"
        );
        // Both connections are told to go away and end.
        for task in [idle_task, busy_task] {
            tokio::time::timeout(WAIT, task)
                .await
                .unwrap_or_else(|_| panic!("rename {rename}: an h2 connection stayed open"))
                .unwrap();
        }
        assert!(
            h2_start(&idle, "/").await.is_err(),
            "rename {rename}: served after GOAWAY"
        );
        if rename {
            let (send, _task) = h2_connect(&live, pb).await;
            let r = h2_start(&send, "/").await.unwrap();
            assert_eq!(h2_finish(r).await, (200, b"renamed".to_vec()));
        }
    }
}

/// Regression that fails it: a reload that keeps an address served (here its listener is
/// renamed) closes the connections on it that have not sent their first request yet, or
/// are still in their TLS handshake, so the first request the client then sends is lost;
/// or such a request is not served by the config that knows its listener, or the
/// connection stays open after it. A plain removal still closes them at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn taken_over_socket_answers_connections_that_had_not_sent_a_request() {
    let (up, _seen) = slow_upstream(Duration::from_millis(10));
    let (pa, pb, pt) = (free_port(), free_port(), free_port());
    let live = Live::start(
        up,
        &(respond("a", pa, "a") + &retiring("b", pb, false) + &retiring("t", pt, true)),
    )
    .await;
    let (mut removed, mut fresh, handshaking) = tokio::task::block_in_place(|| {
        (
            connect(pa).unwrap(),
            connect(pb).unwrap(),
            connect(pt).unwrap(),
        )
    });
    // Accepted by the loops the reload retires.
    tokio::time::sleep(Duration::from_millis(300)).await;
    live.reload(&(retiring("b2", pb, false) + &retiring("t2", pt, true)))
        .await;
    tokio::task::block_in_place(|| {
        // The address is no longer served: closed at once, as before.
        let mut rest = Vec::new();
        let closed = removed.read_to_end(&mut rest);
        assert!(
            closed.is_ok() && rest.is_empty(),
            "a removed listener kept it: {closed:?}"
        );
        // Taken over: its first request is answered under its own listener, then it closes.
        fresh
            .write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\n\r\n")
            .unwrap();
        let (head, body) = read_response(&mut fresh);
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(body, "b");
        assert!(says_close(&head), "{head}");
        let mut rest = Vec::new();
        assert!(fresh.read_to_end(&mut rest).is_ok() && rest.is_empty());
    });
    handshaking.set_nonblocking(true).unwrap();
    let tcp = tokio::net::TcpStream::from_std(handshaking).unwrap();
    let name = rustls::pki_types::ServerName::try_from("a.test").unwrap();
    let tls = tokio_rustls::TlsConnector::from(live.ca.client_config(&[b"http/1.1"]))
        .connect(name, tcp)
        .await
        .expect("the TLS handshake was cut");
    let mut c = common::Reader::new(tls);
    tokio::io::AsyncWriteExt::write_all(&mut c.stream, b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    let head = c.read_head().await.expect("no answer after the handshake");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    assert!(says_close(&head), "{head}");
    assert_eq!(c.read_exact(1).await.unwrap(), b"t");
    assert!(c.closed().await, "kept open after its first request");
    // The new listeners serve the address.
    tokio::task::block_in_place(|| assert_eq!(get(pb), "b2"));
}
