//! Per-server drain (`set-server`, `show-server`) and process-level graceful drain (admin
//! `drain`, SIGINT, SIGTERM), driven the way an operator drives them: a real `anvil run`
//! child process and its admin socket. Loopback and temporary directories only;
//! certificates are generated at run time.
#![cfg(unix)]

mod common;

use serde_json::{Value, json};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicU16, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);
const BIN: &str = env!("CARGO_BIN_EXE_anvil");
/// Well under the default `drain_cap` of 30 s, well over a loaded machine's noise.
const PROMPT: Duration = Duration::from_secs(8);

/// A port free now, below the ephemeral ranges (Linux from 32768, macOS from 49152), so
/// that no client connection takes it as its own port between the pick and the bind (or
/// the check that nothing listens on it).
fn free_port() -> u16 {
    static NEXT: AtomicU64 = AtomicU64::new(0);
    let seed = u64::from(std::process::id()) * 7919;
    loop {
        let n = NEXT.fetch_add(1, Ordering::SeqCst);
        let port = 20000 + ((seed + n) % 12000) as u16;
        if TcpListener::bind(("127.0.0.1", port)).is_ok() {
            return port;
        }
    }
}

fn addr(port: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], port))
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
    out: Receiver<String>,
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
    fn start(limits: &str, rest: &str, listeners: usize) -> Anvil {
        Anvil::start_in(tempfile::tempdir().unwrap(), limits, rest, listeners)
    }

    /// Starts anvil with `[global.limits]` `limits` on `rest` and waits until `listeners`
    /// listeners are announced.
    fn start_in(dir: tempfile::TempDir, limits: &str, rest: &str, listeners: usize) -> Anvil {
        let socket = dir.path().join("admin.sock");
        let config = dir.path().join("anvil.toml");
        let top = format!(
            "[global]\nadmin_socket = \"{}\"\n\n[global.limits]\n{limits}\n\n",
            socket.display()
        );
        std::fs::write(&config, format!("{top}{rest}")).unwrap();
        let mut child = Command::new(BIN)
            .arg("run")
            .arg(&config)
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let err = lines_of(child.stderr.take().unwrap());
        let out = lines_of(child.stdout.take().unwrap());
        let mut anvil = Anvil {
            child,
            err,
            out,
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

    fn reload(&self, rest: &str) -> Value {
        self.write(rest);
        self.ask(json!({ "cmd": "reload" }))
    }

    fn ask(&self, request: Value) -> Value {
        admin(&self.socket, request)
    }

    fn set_server(&self, upstream: &str, server: u16, state: &str) -> Value {
        self.ask(json!({
            "cmd": "set-server", "upstream": upstream,
            "addr": format!("127.0.0.1:{server}"), "state": state,
        }))
    }

    /// The `show-server` row of `upstream`'s server on `port`.
    fn server(&self, upstream: &str, port: u16) -> Value {
        let r = self.ask(json!({ "cmd": "show-server" }));
        r["servers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|s| s["upstream"] == upstream && s["address"] == format!("127.0.0.1:{port}"))
            .unwrap_or_else(|| panic!("no such server in {r}"))
            .clone()
    }

    fn drain(&self) {
        let r = self.ask(json!({ "cmd": "drain" }));
        assert_eq!(r["ok"], true, "{r}");
    }

    fn phase(&self) -> String {
        let r = self.ask(json!({ "cmd": "show-config" }));
        r["drain"].as_str().unwrap_or_default().to_string()
    }

    /// Waits until `show-config` says the drain is over; how long it took from `since`.
    fn drained_after(&self, since: Instant) -> Duration {
        loop {
            if self.phase() == "drained" {
                return since.elapsed();
            }
            assert!(since.elapsed() < WAIT, "the drain did not end");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn signal(&self, signal: &str) {
        let pid = self.child.id().to_string();
        let st = Command::new("kill")
            .args([signal, pid.as_str()])
            .status()
            .unwrap();
        assert!(st.success());
    }

    fn exit(&mut self) -> ExitStatus {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status;
            }
            assert!(Instant::now() < end, "anvil did not exit");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    fn running(&mut self) -> bool {
        self.child.try_wait().unwrap().is_none()
    }

    /// The next access log line for a request of `path`.
    fn log_line(&self, path: &str) -> Value {
        let end = Instant::now() + WAIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let line = self
                .out
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no log line for {path}"));
            let line: Value = serde_json::from_str(&line).unwrap();
            if line["path"] == path {
                return line;
            }
        }
    }
}

fn admin(socket: &Path, request: Value) -> Value {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    serde_json::from_str(&out).expect("the response is not JSON")
}

fn connect(port: u16) -> TcpStream {
    let s = TcpStream::connect_timeout(&addr(port), WAIT).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s
}

/// Connects and sends a keep-alive GET of `path`.
fn send(port: u16, path: &str) -> TcpStream {
    let mut s = connect(port);
    again(&mut s, path);
    s
}

fn again(s: &mut TcpStream, path: &str) {
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x.test\r\n\r\n").as_bytes())
        .unwrap();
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

/// One GET on a new connection: (status, body).
fn get(port: u16, path: &str) -> (u16, String) {
    let mut s = send(port, path);
    let (head, body) = read_response(&mut s);
    (status(&head), body)
}

fn status(head: &str) -> u16 {
    head.split(' ').nth(1).unwrap().parse().unwrap()
}

fn says_close(head: &str) -> bool {
    head.to_ascii_lowercase().contains("connection: close")
}

/// Everything until the server closes (a reset counts as closed), bounded by `WAIT`.
fn rest_of(s: &mut TcpStream) -> Vec<u8> {
    let mut out = Vec::new();
    if let Err(e) = s.read_to_end(&mut out) {
        assert!(
            !matches!(e.kind(), ErrorKind::WouldBlock | ErrorKind::TimedOut),
            "the connection was never closed"
        );
    }
    out
}

fn assert_refused(port: u16) {
    match TcpStream::connect_timeout(&addr(port), Duration::from_secs(2)) {
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionRefused, "port {port}"),
        Ok(_) => panic!("port {port} still accepts connections"),
    }
}

/// A keep-alive upstream answering every request with its name. `/hold` waits for
/// `release`, `/slow` takes 600 ms, `/never` is not answered, and `/health` answers
/// `health`.
struct Backend {
    port: u16,
    /// The path of every request read, health checks excluded.
    seen: Receiver<String>,
    gate: Arc<(Mutex<bool>, Condvar)>,
    health: Arc<AtomicU16>,
}

impl Backend {
    fn new(name: &'static str) -> Backend {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let (tx, seen) = channel();
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let health = Arc::new(AtomicU16::new(200));
        let (g, h) = (gate.clone(), health.clone());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let (tx, g, h) = (tx.clone(), g.clone(), h.clone());
                std::thread::spawn(move || {
                    loop {
                        let mut buf = Vec::new();
                        let mut byte = [0u8; 1];
                        while !buf.ends_with(b"\r\n\r\n") {
                            if s.read(&mut byte).unwrap_or(0) == 0 {
                                return;
                            }
                            buf.push(byte[0]);
                        }
                        let head = String::from_utf8_lossy(&buf).into_owned();
                        let path = head.split(' ').nth(1).unwrap_or_default().to_string();
                        let mut code = 200;
                        if path == "/health" {
                            code = h.load(Ordering::SeqCst);
                        } else {
                            let _ = tx.send(path.clone());
                        }
                        match path.as_str() {
                            "/hold" => {
                                let open = g.0.lock().unwrap();
                                drop(g.1.wait_timeout_while(open, WAIT, |o| !*o).unwrap());
                            }
                            "/slow" => std::thread::sleep(Duration::from_millis(600)),
                            "/never" => std::thread::sleep(Duration::from_secs(120)),
                            // Switches protocols and echoes.
                            "/ws" => {
                                let _ = s.write_all(
                                    b"HTTP/1.1 101 Switching Protocols\r\n\
                                      Connection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
                                );
                                let _ = std::io::copy(&mut &s, &mut &s);
                                return;
                            }
                            _ => {}
                        }
                        let out = format!(
                            "HTTP/1.1 {code} X\r\nContent-Length: {}\r\n\r\n{name}",
                            name.len()
                        );
                        if s.write_all(out.as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Backend {
            port,
            seen,
            gate,
            health,
        }
    }

    fn release(&self) {
        *self.gate.0.lock().unwrap() = true;
        self.gate.1.notify_all();
    }

    fn wait_seen(&self, path: &str) {
        loop {
            let p = self
                .seen
                .recv_timeout(WAIT)
                .unwrap_or_else(|_| panic!("{path} did not reach the upstream"));
            if p == path {
                return;
            }
        }
    }

    /// Requests read since the last look.
    fn new_requests(&self) -> usize {
        self.seen.try_iter().count()
    }
}

/// Upstream `pool` over `servers`, and its site.
fn pool(servers: &[u16], extra: &str) -> String {
    let list: Vec<String> = servers
        .iter()
        .map(|p| format!("\"127.0.0.1:{p}\""))
        .collect();
    format!(
        "[upstreams.pool]\nservers = [{}]\n{extra}\n[sites.pool]\nupstream = \"pool\"\n\n",
        list.join(", ")
    )
}

/// Listener `name`: `/tarpit` is held for 60 s, `/ok` is answered by anvil, the rest goes
/// upstream.
fn listener(name: &str, port: u16, tls: bool) -> String {
    let tls = if tls { "tls = \"auto\"\n" } else { "" };
    format!(
        "[[listeners]]\nname = \"{name}\"\nbind = [\"127.0.0.1:{port}\"]\n{tls}\n\
         [[listeners.rules]]\nmatch = {{ path = \"/tarpit\" }}\n\
         then = [{{ tarpit = {{ status = 429, delay = \"60s\" }} }}]\n\n\
         [[listeners.rules]]\nmatch = {{ path = \"/ok\" }}\n\
         then = [{{ respond = {{ status = 200, body = \"{name}\" }} }}]\n\n\
         [[listeners.rules]]\nthen = [{{ site = \"pool\" }}]\n\n"
    )
}

/// Waits until `f`, bounded.
fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !f() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

// Per-server drain.

/// Regression that fails it: a server set to `drain` still gets new requests (eligibility
/// ignores the admin state, or only the connector checks it, so pooled keep-alive
/// connections are still used), the request already on it is cut, or `show-server` does
/// not show the state and its open connections.
#[test]
fn per_server_drain_only_affects_one_backend() {
    let (a, b) = (Backend::new("a"), Backend::new("b"));
    let p = free_port();
    let anvil = Anvil::start(
        "",
        &(pool(&[a.port, b.port], "") + &listener("p", p, false)),
        1,
    );
    // A pooled keep-alive connection to each.
    let bodies: Vec<String> = (0..4).map(|_| get(p, "/").1).collect();
    assert_eq!(bodies, ["a", "b", "a", "b"]);
    // One request in flight on `a` (round robin is at `a` again).
    let mut held = send(p, "/hold");
    a.wait_seen("/hold");
    assert_eq!(a.new_requests() + b.new_requests(), 2);

    assert_eq!(
        anvil.set_server("pool", a.port, "drain"),
        json!({ "ok": true })
    );
    for _ in 0..8 {
        assert_eq!(get(p, "/"), (200, "b".to_string()));
    }
    assert_eq!(a.new_requests(), 0, "a draining server got a new request");
    let row = anvil.server("pool", a.port);
    assert_eq!(row["admin_state"], "drain");
    assert_eq!(row["state"], "up");
    assert!(row["open_connections"].as_u64().unwrap() >= 1, "{row}");
    assert_eq!(anvil.server("pool", b.port)["admin_state"], "up");

    // The request already on it finishes.
    a.release();
    let (head, body) = read_response(&mut held);
    assert_eq!((status(&head), body.as_str()), (200, "a"));

    assert_eq!(anvil.set_server("pool", a.port, "up")["ok"], true);
    let mut after: Vec<String> = (0..2).map(|_| get(p, "/").1).collect();
    after.sort();
    assert_eq!(after, ["a", "b"]);
}

/// Regression that fails it: `down` still routes to the server, or an upstream with every
/// server out answers something other than the 503 of "no server".
#[test]
fn down_servers_get_nothing_and_none_left_is_503() {
    let (a, b) = (Backend::new("a"), Backend::new("b"));
    let p = free_port();
    let anvil = Anvil::start(
        "",
        &(pool(&[a.port, b.port], "") + &listener("p", p, false)),
        1,
    );
    assert_eq!(anvil.set_server("pool", b.port, "down")["ok"], true);
    for _ in 0..4 {
        assert_eq!(get(p, "/").1, "a");
    }
    assert_eq!(anvil.server("pool", b.port)["admin_state"], "down");
    assert_eq!(b.new_requests(), 0);
    assert_eq!(anvil.set_server("pool", a.port, "drain")["ok"], true);
    a.new_requests();
    assert_eq!(get(p, "/").0, 503);
    assert_eq!(a.new_requests() + b.new_requests(), 0);
    assert_eq!(anvil.set_server("pool", b.port, "up")["ok"], true);
    assert_eq!(get(p, "/").1, "b");
}

/// Regression that fails it: `state=up` marks a server healthy that its health check has
/// failed, so traffic goes to a broken backend.
#[test]
fn set_server_up_does_not_override_health() {
    let a = Backend::new("a");
    a.health.store(500, Ordering::SeqCst);
    let p = free_port();
    let check = "[upstreams.pool.health]\npath = \"/health\"\ninterval = \"1s\"\n\
                 timeout = \"500ms\"\nfall = 1\nrise = 1\n";
    let anvil = Anvil::start("", &(pool(&[a.port], check) + &listener("p", p, false)), 1);
    eventually("the check never failed the server", || {
        anvil.server("pool", a.port)["state"] == "down"
    });
    for state in ["up", "drain", "up"] {
        assert_eq!(anvil.set_server("pool", a.port, state)["ok"], true);
    }
    assert_eq!(get(p, "/").0, 503);
    let row = anvil.server("pool", a.port);
    assert_eq!(
        (&row["state"], &row["admin_state"]),
        (&json!("down"), &json!("up"))
    );
    assert_eq!(a.new_requests(), 0);
}

/// Security. Regression that fails it: `set-server` accepts an unknown upstream, server or
/// state (or extra or missing fields), reports success, or repeats what was sent.
#[test]
fn set_server_refuses_unknown_without_echo() {
    let a = Backend::new("a");
    let p = free_port();
    let anvil = Anvil::start("", &(pool(&[a.port], "") + &listener("p", p, false)), 1);
    let addr = format!("127.0.0.1:{}", a.port);
    for (request, error) in [
        (
            json!({ "upstream": "echo-me-77", "addr": addr, "state": "drain" }),
            "unknown upstream",
        ),
        (
            json!({ "upstream": "pool", "addr": "echo-me-77:1", "state": "drain" }),
            "unknown server",
        ),
        (
            json!({ "upstream": "pool", "addr": addr, "state": "echo-me-77" }),
            "state must be",
        ),
        (json!({ "upstream": "pool", "addr": addr }), "takes"),
        (
            json!({ "upstream": "pool", "addr": addr, "state": "drain", "echo-me-77": "1" }),
            "takes",
        ),
        (
            json!({ "upstream": "pool", "addr": addr, "weight": "echo-me-77" }),
            "takes",
        ),
        (
            json!({ "upstream": "pool", "addr": addr, "state": 1 }),
            "takes",
        ),
    ] {
        let mut request = request;
        request["cmd"] = json!("set-server");
        let r = anvil.ask(request);
        assert_eq!(r["ok"], false, "{r}");
        assert!(r["error"].as_str().unwrap().contains(error), "{r}");
        assert!(!r.to_string().contains("echo-me"), "the request is echoed");
    }
    assert_eq!(anvil.server("pool", a.port)["admin_state"], "up");
    // The CLI's form.
    let out = Command::new(BIN)
        .args(["admin", "set-server", "--upstream", "pool", "--addr", &addr])
        .args(["--state", "drain", "--socket"])
        .arg(&anvil.socket)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(anvil.server("pool", a.port)["admin_state"], "drain");
}

/// Regression that fails it: a reload (or `reload-map` style rebuild) forgets the admin
/// state or the open connections of a server it keeps, or keeps the state of a server it
/// removed and brings it back drained.
#[test]
fn set_server_state_survives_unrelated_reload() {
    let (a, b) = (Backend::new("a"), Backend::new("b"));
    let p = free_port();
    let both = pool(&[a.port, b.port], "") + &listener("p", p, false);
    let anvil = Anvil::start("", &both, 1);
    let mut held = send(p, "/hold");
    a.wait_seen("/hold");
    assert_eq!(anvil.set_server("pool", a.port, "drain")["ok"], true);

    // Another upstream is added and `a` moves down the list: same (upstream, address).
    let other = format!(
        "[upstreams.other]\nservers = [\"127.0.0.1:{}\"]\n\n",
        b.port
    );
    let moved = other + &pool(&[b.port, a.port], "") + &listener("p", p, false);
    assert_eq!(anvil.reload(&moved)["ok"], true);
    let row = anvil.server("pool", a.port);
    assert_eq!(row["admin_state"], "drain", "{row}");
    // The connection of the old snapshot, still carrying its request, is counted.
    assert_eq!(row["open_connections"], 1, "{row}");
    assert_eq!(anvil.server("other", b.port)["admin_state"], "up");
    for _ in 0..4 {
        assert_eq!(get(p, "/").1, "b");
    }
    a.release();
    assert_eq!(read_response(&mut held).1, "a");
    // The old snapshot is gone, and its connection with it.
    eventually("the connection was never counted down", || {
        anvil.server("pool", a.port)["open_connections"] == 0
    });

    // Removed and added again: a new server, up.
    assert_eq!(
        anvil.reload(&(pool(&[b.port], "") + &listener("p", p, false)))["ok"],
        true
    );
    assert_eq!(anvil.set_server("pool", a.port, "up")["ok"], false);
    assert_eq!(anvil.reload(&both)["ok"], true);
    assert_eq!(anvil.server("pool", a.port)["admin_state"], "up");
}

// Process drain.

/// Regression that fails it: admin `drain` leaves a listener's socket open, exits the
/// process or stops the admin socket, changes a server's state, fails the second time, or
/// does not report that it ended.
#[test]
fn process_drain_stops_accepting_not_backend_state() {
    let a = Backend::new("a");
    let (p, q) = (free_port(), free_port());
    let rest = pool(&[a.port], "") + &listener("p", p, false) + &listener("q", q, false);
    let mut anvil = Anvil::start("", &rest, 2);
    assert_eq!(get(p, "/").1, "a");
    assert_eq!(get(q, "/ok").1, "q");
    assert_eq!(anvil.phase(), "serving");
    let before = anvil.ask(json!({ "cmd": "show-server" }));

    let r = anvil.ask(json!({ "cmd": "drain", "name": "x" }));
    assert_eq!(r["ok"], false, "{r}");
    assert_eq!(anvil.phase(), "serving");

    let since = Instant::now();
    anvil.drain();
    // The answer means the sockets are closed.
    assert_refused(p);
    assert_refused(q);
    anvil.drain();
    assert!(anvil.drained_after(since) < PROMPT);
    anvil.drain();
    assert_eq!(anvil.ask(json!({ "cmd": "show-server" })), before);
    assert!(anvil.running(), "drain exited the process");
    // Still bindable by someone else: no copy of a listening socket is left.
    let _p = TcpListener::bind(addr(p)).unwrap();
    let _q = TcpListener::bind(addr(q)).unwrap();
}

/// Regression that fails it: a reload after `drain` (admin or SIGHUP) opens the listeners
/// again, or is refused without saying why.
#[test]
fn reload_is_refused_once_draining() {
    let a = Backend::new("a");
    let (p, q) = (free_port(), free_port());
    let rest = pool(&[a.port], "") + &listener("p", p, false);
    let mut anvil = Anvil::start("", &rest, 1);
    anvil.drain();
    let r = anvil.reload(&(rest.clone() + &listener("q", q, false)));
    assert_eq!(r["ok"], false, "{r}");
    assert!(r["diagnostics"].to_string().contains("drain"), "{r}");
    assert_refused(p);
    assert_refused(q);
    anvil.signal("-HUP");
    anvil.wait_err("anvil: reload failed");
    anvil.wait_err("draining");
    assert_refused(p);
    assert_refused(q);
    assert!(anvil.running());
}

/// Regression that fails it: draining cuts a request in flight or one half read, answers
/// it without `Connection: close`, keeps idle connections open, misses the connections of
/// a listener an earlier reload retired, or waits for the cap although everything ended.
#[test]
fn drain_closes_idle_and_finishes_in_flight() {
    let a = Backend::new("a");
    let (p, q) = (free_port(), free_port());
    let only_p = pool(&[a.port], "") + &listener("p", p, false);
    let anvil = Anvil::start("", &(only_p.clone() + &listener("q", q, false)), 2);
    // In flight on a listener a reload then removes.
    let mut retired = send(q, "/hold");
    a.wait_seen("/hold");
    assert_eq!(anvil.reload(&only_p)["ok"], true);
    let mut idle = send(p, "/ok");
    assert_eq!(read_response(&mut idle).1, "p");
    let mut partial = connect(p);
    partial
        .write_all(b"GET /ok HTTP/1.1\r\nHost: x.test\r\n")
        .unwrap();
    let mut busy = send(p, "/hold");
    a.wait_seen("/hold");
    std::thread::sleep(Duration::from_millis(100));

    let since = Instant::now();
    anvil.drain();
    assert!(rest_of(&mut idle).is_empty(), "idle answered");
    assert!(since.elapsed() < Duration::from_secs(2), "idle kept open");
    assert_eq!(anvil.phase(), "draining");
    let r = anvil.ask(json!({ "cmd": "show-config" }));
    assert!(r["client_connections"].as_u64().unwrap() >= 3, "{r}");

    partial.write_all(b"\r\n").unwrap();
    let (head, body) = read_response(&mut partial);
    assert_eq!((status(&head), body.as_str()), (200, "p"));
    assert!(says_close(&head), "{head}");
    drop(partial);
    a.release();
    for s in [&mut busy, &mut retired] {
        let (head, body) = read_response(s);
        assert_eq!((status(&head), body.as_str()), (200, "a"));
        assert!(says_close(&head), "{head}");
        assert!(rest_of(s).is_empty());
    }
    drop((busy, retired, idle));
    assert!(anvil.drained_after(since) < PROMPT);
    assert_eq!(
        anvil.ask(json!({ "cmd": "show-config" }))["client_connections"],
        0
    );
}

/// Security. Regression that fails it: the drain has no cap, so a request the upstream
/// never answers, or a client that never finishes its head, keeps the process draining
/// for as long as they like; or the cap cuts a request that was about to finish.
#[test]
fn drain_cap_bounds_the_wait() {
    let a = Backend::new("a");
    let p = free_port();
    let anvil = Anvil::start(
        "drain_cap = \"2s\"\nheader_timeout = \"60s\"",
        &(pool(&[a.port], "") + &listener("p", p, false)),
        1,
    );
    let mut stuck = connect(p);
    stuck.write_all(b"GET / HTTP/1.1\r\n").unwrap();
    let mut never = send(p, "/never");
    a.wait_seen("/never");
    let mut slow = send(p, "/slow");
    a.wait_seen("/slow");

    let since = Instant::now();
    anvil.drain();
    let (head, body) = read_response(&mut slow);
    assert_eq!((status(&head), body.as_str()), (200, "a"));
    assert!(
        rest_of(&mut never).is_empty(),
        "the stuck request was answered"
    );
    assert!(rest_of(&mut stuck).is_empty());
    assert!(
        since.elapsed() >= Duration::from_millis(1900),
        "cut before the cap"
    );
    assert!(anvil.drained_after(since) < Duration::from_secs(5));
}

/// Regression that fails it: a held tarpit request makes the drain wait for its delay or
/// the whole cap.
#[test]
fn drain_releases_tarpit_holds() {
    let a = Backend::new("a");
    let p = free_port();
    let anvil = Anvil::start("", &(pool(&[a.port], "") + &listener("p", p, false)), 1);
    let mut held = send(p, "/tarpit");
    std::thread::sleep(Duration::from_millis(300));
    let since = Instant::now();
    anvil.drain();
    let (head, _) = read_response(&mut held);
    assert_eq!(status(&head), 429);
    assert!(says_close(&head), "{head}");
    drop(held);
    assert!(anvil.drained_after(since) < PROMPT);
}

/// Regression that fails it: SIGTERM or SIGINT exits without draining (the request in
/// flight is lost), a held tarpit request is not answered, or the process does not exit.
///
/// What it does not prove about the steps after the drain: the drain itself releases the
/// tarpit holds, so removing `run`'s later tarpit step fails nothing here; the ACME step
/// and its place after the drain are `acme_e2e::sigterm_drains_then_removes_the_dns01_record`;
/// the access log step is `shutdown_writes_the_queued_log_before_exit`.
#[test]
fn drain_survives_into_shutdown_sequence() {
    for signal in ["-TERM", "-INT"] {
        let a = Backend::new("a");
        let p = free_port();
        let mut anvil = Anvil::start("", &(pool(&[a.port], "") + &listener("p", p, false)), 1);
        let mut held = send(p, "/tarpit");
        let mut busy = send(p, "/hold");
        a.wait_seen("/hold");
        let since = Instant::now();
        anvil.signal(signal);
        assert_eq!(status(&read_response(&mut held).0), 429);
        eventually("the listener stayed open", || {
            TcpStream::connect(addr(p)).is_err()
        });
        // The admin socket answers while the process drains.
        assert_eq!(anvil.phase(), "draining");
        std::thread::sleep(Duration::from_millis(300));
        assert!(anvil.running(), "{signal}: exited with a request in flight");
        a.release();
        let (head, body) = read_response(&mut busy);
        assert_eq!((status(&head), body.as_str()), (200, "a"));
        assert!(says_close(&head), "{head}");
        drop((held, busy));
        assert!(anvil.exit().success(), "{signal}");
        assert!(since.elapsed() < PROMPT);
        // Both requests are logged.
        let mut paths: Vec<String> = anvil
            .out
            .iter()
            .map(|l| serde_json::from_str::<Value>(&l).unwrap())
            .filter_map(|l| l["path"].as_str().map(str::to_owned))
            .collect();
        paths.sort();
        assert_eq!(paths, ["/hold", "/tarpit"]);
    }
}

/// Regression that fails it: shutdown exits without waiting for the access log writer, so
/// lines still queued behind a slow stdout are lost.
#[test]
fn shutdown_writes_the_queued_log_before_exit() {
    let dir = tempfile::tempdir().unwrap();
    let p = free_port();
    let config = dir.path().join("anvil.toml");
    let rest = pool(&[free_port()], "") + &listener("p", p, false);
    std::fs::write(&config, rest).unwrap();
    let mut child = Command::new(BIN)
        .arg("run")
        .arg(&config)
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Not read until after the signal: the pipe fills and lines queue in anvil.
    let stdout = child.stdout.take().unwrap();
    let err = lines_of(child.stderr.take().unwrap());
    assert!(err.recv_timeout(WAIT).unwrap().contains("listener"));
    // About 400 KB of log lines, far over a pipe's buffer.
    let long = "x".repeat(4000);
    for _ in 0..100 {
        let mut s = send(p, "/ok");
        read_response(&mut s);
        again(&mut s, &format!("/{long}"));
        read_response(&mut s);
    }
    let st = Command::new("kill")
        .args(["-TERM", &child.id().to_string()])
        .status()
        .unwrap();
    assert!(st.success());
    std::thread::sleep(Duration::from_millis(500));
    let lines = BufReader::new(stdout).lines().map_while(Result::ok).count();
    assert!(child.wait().unwrap().success());
    assert_eq!(lines, 200, "queued log lines were lost");
}

/// Regression that fails it: a second signal during the drain is ignored, so the operator
/// waits for the cap; and a signal after an admin `drain` does not end the process.
#[test]
fn second_signal_ends_the_drain_early() {
    for admin_first in [false, true] {
        let a = Backend::new("a");
        let p = free_port();
        let mut anvil = Anvil::start("", &(pool(&[a.port], "") + &listener("p", p, false)), 1);
        let mut never = send(p, "/never");
        a.wait_seen("/never");
        if admin_first {
            anvil.drain();
        }
        anvil.signal("-INT");
        std::thread::sleep(Duration::from_millis(500));
        assert!(anvil.running(), "exited with a request in flight");
        assert_eq!(anvil.phase(), "draining");
        let since = Instant::now();
        anvil.signal("-TERM");
        assert!(anvil.exit().success());
        assert!(
            since.elapsed() < Duration::from_secs(5),
            "waited for the cap"
        );
        assert!(rest_of(&mut never).is_empty());
    }
}

/// A TLS listener `p` over one backend, with its certificates.
fn tls_anvil(limits: &str, a: &Backend) -> (Anvil, u16, common::Ca) {
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    let ca = common::Ca::new();
    ca.write_leaf(&certs, "a", &["a.test"]);
    let p = free_port();
    let rest = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{}{}",
        certs.display(),
        pool(&[a.port], ""),
        listener("p", p, true)
    );
    (Anvil::start_in(dir, limits, &rest, 1), p, ca)
}

type H2 = h2::client::SendRequest<bytes::Bytes>;

/// An HTTP/2 connection to `port` with SNI a.test, and its connection task.
async fn h2_connect(ca: &common::Ca, port: u16) -> (H2, tokio::task::JoinHandle<()>) {
    let c = common::tls_connect(addr(port), ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (send, task)
}

async fn h2_start(send: &H2, path: &str) -> Result<h2::client::ResponseFuture, h2::Error> {
    let req = http::Request::get(format!("https://a.test{path}"))
        .body(())
        .unwrap();
    let mut send = send.clone().ready().await?;
    Ok(send.send_request(req, true)?.0)
}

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

async fn ended(task: tokio::task::JoinHandle<()>) {
    tokio::time::timeout(WAIT, task)
        .await
        .expect("an h2 connection stayed open")
        .unwrap();
}

/// Regression that fails it: HTTP/2 connections get no GOAWAY on a drain (idle ones stay,
/// new streams are served), or a stream in flight is cut.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_h2_goes_away_after_streams_finish() {
    let a = Backend::new("a");
    let (anvil, p, ca) = tokio::task::block_in_place(|| tls_anvil("", &a));
    let (idle, idle_task) = h2_connect(&ca, p).await;
    let r = h2_start(&idle, "/ok").await.unwrap();
    assert_eq!(h2_finish(r).await, (200, b"p".to_vec()));
    let (busy, busy_task) = h2_connect(&ca, p).await;
    let in_flight = h2_start(&busy, "/hold").await.unwrap();
    let tarpit = h2_start(&busy, "/tarpit").await.unwrap();
    tokio::task::block_in_place(|| a.wait_seen("/hold"));
    tokio::time::sleep(Duration::from_millis(200)).await;

    let since = Instant::now();
    tokio::task::block_in_place(|| anvil.drain());
    ended(idle_task).await;
    assert!(h2_start(&idle, "/ok").await.is_err(), "served after GOAWAY");
    assert_eq!(h2_finish(tarpit).await.0, 429);
    a.release();
    assert_eq!(h2_finish(in_flight).await, (200, b"a".to_vec()));
    ended(busy_task).await;
    assert!(tokio::task::block_in_place(|| anvil.drained_after(since)) < PROMPT);
}

/// Security. Regression that fails it: an HTTP/2 stream that never ends, or a TLS client
/// that never starts its handshake, outlives the cap; or the cut stream's task lives on
/// (no log line, its upstream exchange kept).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn drain_cap_cuts_h2_streams_and_silent_clients() {
    let a = Backend::new("a");
    let (anvil, p, ca) = tokio::task::block_in_place(|| {
        tls_anvil("drain_cap = \"1s\"\nheader_timeout = \"60s\"", &a)
    });
    // No bytes at all: idle, closed at once.
    let mut silent = connect(p);
    let (busy, busy_task) = h2_connect(&ca, p).await;
    let never = h2_start(&busy, "/never").await.unwrap();
    tokio::task::block_in_place(|| a.wait_seen("/never"));

    let since = Instant::now();
    tokio::task::block_in_place(|| {
        anvil.drain();
        assert!(rest_of(&mut silent).is_empty());
        assert!(
            since.elapsed() < Duration::from_millis(900),
            "kept to the cap"
        );
    });
    let cut = tokio::time::timeout(WAIT, never)
        .await
        .expect("the stream was never cut");
    assert!(cut.is_err(), "the stream was answered");
    ended(busy_task).await;
    tokio::task::block_in_place(|| {
        assert!(anvil.drained_after(since) < Duration::from_secs(4));
        let line = anvil.log_line("/never");
        assert_eq!(line["term"], "client_abort", "{line}");
    });
}

/// Regression that fails it: a drain that begins before the listeners are served (an
/// admin client quicker than startup, or an embedder) leaves them accepting once `serve`
/// starts.
#[tokio::test]
async fn drain_before_serve_accepts_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    // Bound first, so no other test can take the port.
    let socket = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let p = socket.local_addr().unwrap().port();
    let up = pool(&[free_port()], "");
    std::fs::write(&path, up + &listener("p", p, false)).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let policy = anvil_policy::Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    let handle = anvil::ReloadHandle::new(&loaded, policy, None).unwrap();
    handle.graceful_drain(Duration::from_secs(1)).await;
    let spec = anvil::ListenerSpec {
        name: "p".to_string(),
        socket,
        tls: None,
        http01: None,
    };
    let access = anvil::AccessLog::new(Box::new(std::io::sink()));
    let serving = tokio::spawn(anvil::serve(handle.clone(), vec![spec], access));
    let end = Instant::now() + WAIT;
    while TcpStream::connect(addr(p)).is_ok() {
        assert!(Instant::now() < end, "the listener stayed open");
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!serving.is_finished());
}

// Upgraded connections (tunnels).

/// A tunnel through the listener on `port`.
fn tunnel(port: u16) -> TcpStream {
    let mut s = connect(port);
    s.write_all(
        b"GET /ws HTTP/1.1\r\nHost: x.test\r\nConnection: Upgrade\r\n\
          Upgrade: websocket\r\n\r\n",
    )
    .unwrap();
    let (head, _) = read_response(&mut s);
    assert_eq!(status(&head), 101, "{head}");
    assert!(!says_close(&head), "{head}");
    s
}

fn echo(s: &mut TcpStream) {
    s.write_all(b"ping").unwrap();
    let mut back = [0u8; 4];
    s.read_exact(&mut back).expect("the tunnel was closed");
    assert_eq!(&back, b"ping");
}

/// Regression that fails it: a drain closes a tunnel as if it were idle between requests,
/// the cap does not cut it (shutdown waits for the tunnel), the cut tunnel's log line is
/// lost, or the upstream's open connection is not counted while the tunnel runs.
#[test]
fn tunnel_runs_through_a_drain_and_is_cut_at_the_cap() {
    let a = Backend::new("a");
    let p = free_port();
    let mut anvil = Anvil::start(
        "drain_cap = \"2s\"",
        &(pool(&[a.port], "") + &listener("p", p, false)),
        1,
    );
    let mut s = tunnel(p);
    echo(&mut s);
    assert_eq!(anvil.server("pool", a.port)["open_connections"], 1);

    let since = Instant::now();
    anvil.signal("-TERM");
    eventually("the listener stays open", || {
        TcpStream::connect(addr(p)).is_err()
    });
    // Quiet for a while, then still relaying.
    std::thread::sleep(Duration::from_millis(800));
    echo(&mut s);
    assert!(rest_of(&mut s).is_empty());
    assert!(
        since.elapsed() >= Duration::from_millis(1900),
        "cut before the cap"
    );
    let line = anvil.log_line("/ws");
    assert_eq!(line["outcome"], "upgrade", "{line}");
    assert_eq!(line["status"], 101, "{line}");
    assert_eq!(line["term"], "timeout", "{line}");
    assert_eq!(line["bytes_client_to_upstream"], 8, "{line}");
    assert_eq!(line["bytes_upstream_to_client"], 8, "{line}");
    assert!(line["tunnel_ms"].as_u64().unwrap() >= 1900, "{line}");
    assert!(anvil.exit().success());
    assert!(since.elapsed() < PROMPT, "shutdown waited past the cap");
}

/// Regression that fails it: a reload that retires the listener cuts its tunnels (at once,
/// or after `drain_cap`, which is for the process drain only).
#[test]
fn tunnel_outlives_the_retirement_of_its_listener() {
    let a = Backend::new("a");
    let (p, q) = (free_port(), free_port());
    let anvil = Anvil::start(
        "drain_cap = \"1s\"",
        &(pool(&[a.port], "") + &listener("p", p, false)),
        1,
    );
    let mut s = tunnel(p);
    let r = anvil.reload(&(pool(&[a.port], "") + &listener("q", q, false)));
    assert_eq!(r["ok"], true, "{r}");
    eventually("the retired listener stays open", || {
        TcpStream::connect(addr(p)).is_err()
    });
    std::thread::sleep(Duration::from_millis(1500));
    echo(&mut s);
    assert_eq!(anvil.server("pool", a.port)["open_connections"], 1);
    drop(s);
    eventually("the upstream connection stays open", || {
        anvil.server("pool", a.port)["open_connections"] == 0
    });
}
