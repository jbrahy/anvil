//! Binary upgrade by listening-socket handoff (`anvil run --upgrade-from`), systemd socket
//! activation (`LISTEN_FDS`) and `sd_notify`, driven with real `anvil run` child processes
//! on loopback. A "test double" stands in for a new process that misbehaves: it speaks the
//! handoff protocol on the admin socket itself. Temporary directories only; certificates
//! are generated at run time.
#![cfg(unix)]

mod common;

use common::ports::{self, free_port};
use rustix::io::{FdFlags, fcntl_getfd, fcntl_setfd};
use rustix::net::{
    RecvAncillaryBuffer, RecvAncillaryMessage, RecvFlags, SendAncillaryBuffer,
    SendAncillaryMessage, SendFlags,
};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::io::{BufRead, BufReader, ErrorKind, IoSlice, IoSliceMut, Read, Write};
use std::mem::MaybeUninit;
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::os::fd::{AsFd, AsRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::net::{UnixDatagram, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(15);
const BIN: &str = env!("CARGO_BIN_EXE_anvil");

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

/// A running anvil child, killed when dropped.
struct Proc {
    child: Child,
    err: Receiver<String>,
    out: Receiver<String>,
    seen: Vec<String>,
    /// Every stdout line read so far.
    log: Vec<String>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// `anvil run <config>`, with none of the activation variables of the test's own
/// environment.
fn anvil_run(config: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.arg("run").arg(config);
    clean_env(&mut c);
    c
}

fn clean_env(c: &mut Command) {
    for v in [
        "LISTEN_PID",
        "LISTEN_FDS",
        "LISTEN_FDNAMES",
        "LISTEN_FDS_FIRST_FD",
        "NOTIFY_SOCKET",
    ] {
        c.env_remove(v);
    }
}

impl Proc {
    fn spawn(mut c: Command) -> Proc {
        let mut child = ports::spawn(c.stdout(Stdio::piped()).stderr(Stdio::piped())).unwrap();
        let err = lines_of(child.stderr.take().unwrap());
        let out = lines_of(child.stdout.take().unwrap());
        Proc {
            child,
            err,
            out,
            seen: Vec::new(),
            log: Vec::new(),
        }
    }

    fn pid(&self) -> u32 {
        self.child.id()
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

    /// Waits until some stderr line, seen already or not, contains `needle`.
    fn saw(&mut self, needle: &str) {
        if self.seen.iter().any(|l| l.contains(needle)) {
            return;
        }
        self.wait_err(needle);
    }

    /// Waits for the admin socket and `listeners` listener announcements.
    fn ready(&mut self, listeners: usize) {
        self.wait_err("anvil: admin socket on");
        for _ in 0..listeners {
            self.wait_err("anvil: listener");
        }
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

    /// Every stdout line so far.
    fn log(&mut self) -> &[String] {
        self.log.extend(self.out.try_iter());
        &self.log
    }

    /// Waits for the access log line of an admin command and returns its outcome.
    fn admin_outcome(&mut self, command: &str) -> String {
        let end = Instant::now() + WAIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let line = self
                .out
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("no admin line for {command}"));
            self.log.push(line.clone());
            let v: Value = serde_json::from_str(&line).unwrap();
            if v["event"] == "admin" && v["command"] == command {
                return v["outcome"].as_str().unwrap().to_string();
            }
        }
    }

    /// All the stderr seen so far, and what is waiting.
    fn stderr(&mut self) -> String {
        self.seen.extend(self.err.try_iter());
        self.seen.join("\n")
    }
}

/// A config file and its admin socket in a private temporary directory.
struct Rig {
    dir: tempfile::TempDir,
    socket: PathBuf,
}

impl Rig {
    fn new() -> Rig {
        let dir = tempfile::tempdir().unwrap();
        // The admin socket in a directory of its own (the sandbox refuses one beside the config).
        let socket = {
            let own = dir.path().join("s");
            std::fs::create_dir(&own).unwrap();
            own.join("admin.sock")
        };
        Rig { dir, socket }
    }

    /// Writes config `name` with `[global]` pointing at `socket` and returns its path.
    fn write(&self, name: &str, socket: &Path, limits: &str, rest: &str) -> PathBuf {
        let path = self.dir.path().join(name);
        let text = format!(
            "[global]\nadmin_socket = \"{}\"\n\n[global.limits]\n{limits}\n\n{rest}",
            socket.display()
        );
        std::fs::write(&path, text).unwrap();
        path
    }
}

/// Upstream `pool` on `backend`, and its site. One client holds more requests than the default share (live limit / 8): the 0.5.0 limits.
fn site(backend: u16) -> String {
    format!(
        "[upstreams.pool]\nservers = [\"127.0.0.1:{backend}\"]\nadaptive_limit = false\n\n\
         [sites.pool]\nupstream = \"pool\"\n\n"
    )
}

/// Listener `name` on `port`: `/who` is answered by anvil with `who`, the rest goes to the
/// pool.
fn listener(name: &str, port: u16, who: &str, tls: bool) -> String {
    let tls = if tls { "tls = \"auto\"\n" } else { "" };
    format!(
        "[[listeners]]\nname = \"{name}\"\nbind = [\"127.0.0.1:{port}\"]\n{tls}\n\
         [[listeners.rules]]\nmatch = {{ path = \"/who\" }}\n\
         then = [{{ respond = {{ status = 200, body = \"{who}\" }} }}]\n\n\
         [[listeners.rules]]\nthen = [{{ site = \"pool\" }}]\n\n"
    )
}

fn admin(socket: &Path, request: Value) -> Value {
    let mut s = UnixStream::connect(socket).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(format!("{request}\n").as_bytes()).unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    serde_json::from_str(&out).expect("the response is not JSON")
}

/// One request on a new connection that asks the server to close after it: (status, body).
fn get(port: u16, path: &str) -> std::io::Result<(u16, String)> {
    let mut s = TcpStream::connect_timeout(&addr(port), Duration::from_secs(5))?;
    s.set_read_timeout(Some(WAIT))?;
    s.write_all(
        format!("GET {path} HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n").as_bytes(),
    )?;
    let mut raw = Vec::new();
    s.read_to_end(&mut raw)?;
    parse_response(&raw)
}

/// One keep-alive request on `s`: (status, body, whether the server will close).
fn get_on(s: &mut TcpStream, path: &str) -> std::io::Result<(u16, String, bool)> {
    s.set_read_timeout(Some(WAIT))?;
    s.write_all(format!("GET {path} HTTP/1.1\r\nHost: x.test\r\n\r\n").as_bytes())?;
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    while !head.ends_with(b"\r\n\r\n") {
        if s.read(&mut byte)? == 0 {
            return Err(std::io::Error::other("closed before a response"));
        }
        head.push(byte[0]);
    }
    let text = String::from_utf8_lossy(&head).to_string();
    let len: usize = text
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .unwrap_or(0);
    let mut body = vec![0u8; len];
    s.read_exact(&mut body)?;
    let mut raw = head;
    raw.extend_from_slice(&body);
    let (status, body) = parse_response(&raw)?;
    Ok((
        status,
        body,
        text.to_ascii_lowercase().contains("connection: close"),
    ))
}

/// (status, body) of one complete HTTP/1.1 response with a Content-Length body.
fn parse_response(raw: &[u8]) -> std::io::Result<(u16, String)> {
    let bad = |what: &str| std::io::Error::other(what.to_string());
    let text = String::from_utf8_lossy(raw);
    let (head, body) = text
        .split_once("\r\n\r\n")
        .ok_or_else(|| bad("no complete response head"))?;
    let status = head
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| bad("no status"))?;
    let len: usize = head
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("content-length")
                .then(|| v.trim().parse().ok())
                .flatten()
        })
        .ok_or_else(|| bad("no content-length"))?;
    if body.len() != len {
        return Err(bad("the body is incomplete or too long"));
    }
    Ok((status, body.to_string()))
}

fn who(port: u16) -> String {
    let (status, body) = get(port, "/who").unwrap();
    assert_eq!(status, 200);
    body
}

fn assert_refused(port: u16) {
    match TcpStream::connect_timeout(&addr(port), Duration::from_secs(2)) {
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionRefused, "port {port}"),
        Ok(_) => panic!("port {port} still accepts connections"),
    }
}

/// Waits until `f`, bounded.
fn eventually(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !f() {
        assert!(Instant::now() < end, "{what}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// The file descriptors process `pid` has open.
/// What process `pid` has open, one entry per descriptor (Linux: the link targets).
fn fd_list(pid: u32) -> Vec<String> {
    if let Ok(dir) = std::fs::read_dir(format!("/proc/{pid}/fd")) {
        let mut all: Vec<String> = dir
            .filter_map(Result::ok)
            .map(|e| {
                let target = std::fs::read_link(e.path()).map(|t| t.display().to_string());
                format!(
                    "{}={}",
                    e.file_name().to_string_lossy(),
                    target.unwrap_or_default()
                )
            })
            .collect();
        all.sort();
        return all;
    }
    let out =
        ports::output(Command::new("lsof").args(["-n", "-P", "-F", "f", "-p", &pid.to_string()]))
            .expect("lsof is needed to count descriptors off Linux");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter(|l| {
            l.strip_prefix('f')
                .is_some_and(|n| n.parse::<u32>().is_ok())
        })
        .map(str::to_string)
        .collect()
}

/// What process `pid` has open once nothing has changed for 300 ms: a connection the
/// test just made may still be closing.
fn settled_fds(pid: u32) -> Vec<String> {
    let mut last = fd_list(pid);
    loop {
        std::thread::sleep(Duration::from_millis(300));
        let now = fd_list(pid);
        if now == last {
            return now;
        }
        last = now;
    }
}

/// Waits until process `pid` has no more descriptors open than `before` lists.
fn same_fds(pid: u32, before: &[String], what: &str) {
    let end = Instant::now() + WAIT;
    loop {
        let now = fd_list(pid);
        if now.len() <= before.len() {
            return;
        }
        assert!(
            Instant::now() < end,
            "{what}: before {before:?}, now {now:?}"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// An upstream answering each request with its path. `/hold` waits for `release`.
struct Backend {
    port: u16,
    /// The path of every request read.
    seen: Arc<Mutex<Vec<String>>>,
    gate: Arc<(Mutex<bool>, Condvar)>,
}

impl Backend {
    fn new() -> Backend {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = l.local_addr().unwrap().port();
        let seen = Arc::new(Mutex::new(Vec::new()));
        let gate = Arc::new((Mutex::new(false), Condvar::new()));
        let (seen2, g) = (seen.clone(), gate.clone());
        std::thread::spawn(move || {
            for s in l.incoming() {
                let Ok(mut s) = s else { return };
                let (seen, g) = (seen2.clone(), g.clone());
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
                        seen.lock().unwrap().push(path.clone());
                        if path == "/hold" {
                            let open = g.0.lock().unwrap();
                            drop(g.1.wait_timeout_while(open, WAIT, |o| !*o).unwrap());
                        }
                        let out = format!(
                            "HTTP/1.1 200 X\r\nContent-Length: {}\r\n\r\n{path}",
                            path.len()
                        );
                        if s.write_all(out.as_bytes()).is_err() {
                            return;
                        }
                    }
                });
            }
        });
        Backend { port, seen, gate }
    }

    fn release(&self) {
        *self.gate.0.lock().unwrap() = true;
        self.gate.1.notify_all();
    }

    fn wait_seen(&self, path: &str) {
        eventually(&format!("{path} did not reach the upstream"), || {
            self.seen.lock().unwrap().iter().any(|p| p == path)
        });
    }
}

/// The handoff protocol spoken by hand, as a new process would.
struct Double {
    s: UnixStream,
    buf: Vec<u8>,
}

impl Double {
    fn connect(socket: &Path) -> Double {
        let s = UnixStream::connect(socket).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        Double { s, buf: Vec::new() }
    }

    /// Connects and asks for the handoff.
    fn begin(socket: &Path) -> Double {
        let mut d = Double::connect(socket);
        d.send(&json!({ "cmd": "upgrade-handoff" }).to_string());
        d
    }

    fn send(&mut self, line: &str) {
        self.s.write_all(format!("{line}\n").as_bytes()).unwrap();
    }

    /// Sends `line` with `fd` attached.
    fn send_with_fd(&mut self, line: &str, fd: &impl AsFd) {
        let fds = [fd.as_fd()];
        let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(1))];
        let mut control = SendAncillaryBuffer::new(&mut space);
        assert!(control.push(SendAncillaryMessage::ScmRights(&fds)));
        let line = format!("{line}\n");
        let n = rustix::net::sendmsg(
            &self.s,
            &[IoSlice::new(line.as_bytes())],
            &mut control,
            SendFlags::empty(),
        )
        .unwrap();
        self.s.write_all(&line.as_bytes()[n..]).unwrap();
    }

    /// The next line and the descriptors that came with it; `None` on EOF or a reset.
    fn recv(&mut self) -> Option<(Value, Vec<OwnedFd>)> {
        let mut fds = Vec::new();
        loop {
            if let Some(i) = self.buf.iter().position(|&b| b == b'\n') {
                let line: Vec<u8> = self.buf.drain(..=i).collect();
                return Some((serde_json::from_slice(&line).unwrap(), fds));
            }
            let mut chunk = [0u8; 4096];
            let mut space = [MaybeUninit::uninit(); rustix::cmsg_space!(ScmRights(8))];
            let mut control = RecvAncillaryBuffer::new(&mut space);
            // Wait outside the lock. Descriptors arrive without close-on-exec (macOS
            // has no flag to ask for it), so receive and mark them with no spawn between.
            let _ = rustix::net::recv(&self.s, &mut [0u8; 1], RecvFlags::PEEK);
            let one = ports::lock();
            let got = rustix::net::recvmsg(
                &self.s,
                &mut [IoSliceMut::new(&mut chunk)],
                &mut control,
                RecvFlags::empty(),
            );
            for m in control.drain() {
                if let RecvAncillaryMessage::ScmRights(r) = m {
                    for fd in r {
                        fcntl_setfd(&fd, FdFlags::CLOEXEC).unwrap();
                        fds.push(fd);
                    }
                }
            }
            drop(one);
            let n = match got {
                Ok(m) if m.bytes > 0 => m.bytes,
                Ok(_) => return None,
                Err(e) if e == rustix::io::Errno::CONNRESET => return None,
                Err(e) => panic!("recvmsg: {e}"),
            };
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }

    /// Takes every listener the old process offers, acknowledging each, and returns them.
    fn take_all(&mut self) -> Vec<(Value, OwnedFd)> {
        let (hello, fds) = self.recv().expect("no answer to the handoff request");
        assert_eq!(hello["ok"], true, "{hello}");
        assert!(fds.is_empty());
        self.send(r#"{"ack":true}"#);
        let n = hello["listeners"].as_u64().unwrap();
        let mut out = Vec::new();
        for _ in 0..n {
            let (meta, mut fds) = self.recv().expect("a listener was not sent");
            assert_eq!(fds.len(), 1, "{meta}");
            out.push((meta, fds.pop().unwrap()));
            self.send(r#"{"ack":true}"#);
        }
        out
    }

    /// Waits until the old process closes the connection; what it said meanwhile.
    fn until_closed(&mut self) -> Vec<Value> {
        let mut said = Vec::new();
        while let Some((line, fds)) = self.recv() {
            assert!(fds.is_empty());
            said.push(line);
        }
        said
    }
}

/// The old process ("A") of most tests: one listener on `port` answering `/who` with `A`.
fn start_old(rig: &Rig, limits: &str, port: u16, backend: u16) -> (Proc, PathBuf) {
    let config = rig.write(
        "a.toml",
        &rig.socket,
        limits,
        &(site(backend) + &listener("web", port, "A", false)),
    );
    let mut a = Proc::spawn(anvil_run(&config));
    a.ready(1);
    (a, config)
}

/// `anvil run <config> --upgrade-from <from>`.
fn upgrade(config: &Path, from: &Path) -> Command {
    let mut c = anvil_run(config);
    c.arg("--upgrade-from").arg(from);
    c
}

/// One request's id and its (status, body), or why it got none.
type Outcome = (u64, Result<(u16, String), String>);

/// Many clients, each opening a new connection per request, until stopped.
struct Load {
    stop: Arc<AtomicBool>,
    threads: Vec<std::thread::JoinHandle<Vec<Outcome>>>,
}

impl Load {
    /// `clients` that open a new connection per request, and `keep_alive` that each reuse
    /// one connection, pausing 20 ms between requests (idle most of the time), and open a
    /// new one only once the server said `Connection: close`.
    fn start(port: u16, clients: u64, keep_alive: u64) -> Load {
        let stop = Arc::new(AtomicBool::new(false));
        let next = Arc::new(AtomicU64::new(0));
        let mut threads: Vec<_> = (0..clients)
            .map(|_| {
                let (stop, next) = (stop.clone(), next.clone());
                std::thread::spawn(move || {
                    let mut out = Vec::new();
                    while !stop.load(Ordering::SeqCst) {
                        let id = next.fetch_add(1, Ordering::SeqCst);
                        let r = get(port, &format!("/r/{id}")).map_err(|e| e.to_string());
                        out.push((id, r));
                    }
                    out
                })
            })
            .collect();
        threads.extend((0..keep_alive).map(|_| {
            let (stop, next) = (stop.clone(), next.clone());
            std::thread::spawn(move || {
                let mut out = Vec::new();
                let mut conn: Option<TcpStream> = None;
                while !stop.load(Ordering::SeqCst) {
                    let id = next.fetch_add(1, Ordering::SeqCst);
                    let s = match conn.take() {
                        Some(s) => s,
                        None => match TcpStream::connect_timeout(&addr(port), WAIT) {
                            Ok(s) => s,
                            Err(e) => {
                                out.push((id, Err(e.to_string())));
                                continue;
                            }
                        },
                    };
                    let mut s = s;
                    match get_on(&mut s, &format!("/r/{id}")) {
                        Ok((status, body, close)) => {
                            out.push((id, Ok((status, body))));
                            if !close {
                                conn = Some(s);
                            }
                        }
                        Err(e) => out.push((id, Err(format!("keep-alive: {e}")))),
                    }
                    std::thread::sleep(Duration::from_millis(20));
                }
                out
            })
        }));
        Load { stop, threads }
    }

    fn finish(self) -> Vec<Outcome> {
        self.stop.store(true, Ordering::SeqCst);
        self.threads
            .into_iter()
            .flat_map(|t| t.join().unwrap())
            .collect()
    }
}

/// The `/r/<id>` paths in an access log.
fn request_ids(log: &[String]) -> Vec<u64> {
    log.iter()
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .filter_map(|v| {
            v["path"]
                .as_str()
                .and_then(|p| p.strip_prefix("/r/"))
                .and_then(|id| id.parse().ok())
        })
        .collect()
}

// The handoff.

/// Review focus 4. Many clients open a new connection per request across the handoff
/// window; each must get exactly one complete, correct answer, every request must reach
/// the upstream once and be logged by one process, and both processes must have served
/// some. Regressions that fail it: the old process cuts its in-flight request at the
/// commit, never exits after it, or the new process cannot take over the admin socket
/// path. The microsecond race of a request still in transit at the commit is proven by
/// `handoff_answers_connections_that_had_not_sent_a_request`, which stretches it.
#[test]
fn upgrade_handoff_no_dropped_or_duplicated_connection() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let (mut a, _) = start_old(&rig, "", port, backend.port);
    assert_eq!(who(port), "A");
    // A slow request in flight on A.
    let mut held = TcpStream::connect(addr(port)).unwrap();
    held.set_read_timeout(Some(WAIT)).unwrap();
    held.write_all(b"GET /hold HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    backend.wait_seen("/hold");

    let load = Load::start(port, 12, 8);
    std::thread::sleep(Duration::from_millis(300));
    // The same address and the same admin socket path, which B takes over.
    let config_b = rig.write(
        "b.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "B", false)),
    );
    let mut b = Proc::spawn(upgrade(&config_b, &rig.socket));
    b.ready(1);
    // Once B has announced, A has stopped accepting: a new connection is B's.
    assert_eq!(who(port), "B");
    // No systemd here: B says it could not tell one.
    assert!(
        b.stderr().contains("without NOTIFY_SOCKET"),
        "{}",
        b.stderr()
    );
    std::thread::sleep(Duration::from_millis(500));
    let results = load.finish();

    // A still finishes its slow request, then exits.
    assert!(a.running(), "A exited with a request in flight");
    backend.release();
    let mut raw = Vec::new();
    held.read_to_end(&mut raw).unwrap();
    assert_eq!(parse_response(&raw).unwrap(), (200, "/hold".to_string()));
    let status = a.exit();
    assert!(status.success(), "A exited with {status}");
    // B serves alone and its ACME gate opened (`acme_stopped` from A).
    b.saw(ALONE);

    let failed: Vec<_> = results
        .iter()
        .filter(|(id, r)| r.as_ref().ok() != Some(&(200, format!("/r/{id}"))))
        .collect();
    assert!(
        failed.is_empty(),
        "{} of {} requests failed: {:?}",
        failed.len(),
        results.len(),
        &failed[..failed.len().min(5)]
    );
    // Each request reached the upstream exactly once, through exactly one process.
    let mut upstream: BTreeMap<String, usize> = BTreeMap::new();
    for p in backend.seen.lock().unwrap().iter() {
        *upstream.entry(p.clone()).or_default() += 1;
    }
    let served_a = request_ids(a.log());
    let served_b = request_ids(b.log());
    let mut by_process: BTreeMap<u64, usize> = BTreeMap::new();
    for id in served_a.iter().chain(&served_b) {
        *by_process.entry(*id).or_default() += 1;
    }
    for (id, _) in &results {
        assert_eq!(
            upstream.get(&format!("/r/{id}")),
            Some(&1),
            "request {id} upstream"
        );
        assert_eq!(by_process.get(id), Some(&1), "request {id} logged");
    }
    assert!(
        !served_a.is_empty() && !served_b.is_empty(),
        "the load did not span the handoff"
    );
    // The admin socket path is B's now, and A, gone, did not take it back.
    let r = admin(&rig.socket, json!({ "cmd": "show-config" }));
    assert_eq!(r["config"], config_b.display().to_string(), "{r}");
    assert_eq!(who(port), "B");
}

/// Regression that fails it: after the handoff the old process closes a connection it
/// accepted whose first request had not arrived yet, whose TLS handshake was still under
/// way, or an idle keep-alive one, as its drain does with idle connections, or it keeps
/// an idle one past the idle timeout (it would not exit before `drain_cap`). Such a client sees its new
/// connection dropped, although a process serves the address throughout. The test holds
/// both connections silent across the handoff, which a client's request in transit does
/// for microseconds.
#[test]
fn handoff_answers_connections_that_had_not_sent_a_request() {
    let backend = Backend::new();
    let rig = Rig::new();
    let (plain, secure) = (free_port(), free_port());
    let certs = rig.dir.path().join("certs");
    let ca = common::Ca::new();
    ca.write_leaf(&certs, "a", &["a.test"]);
    let tls = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n",
        certs.display()
    );
    let both = |who: &str| {
        tls.clone()
            + &site(backend.port)
            + &listener("plain", plain, who, false)
            + &listener("secure", secure, who, true)
    };
    let config_a = rig.write(
        "a.toml",
        &rig.socket,
        "header_timeout = \"10s\"\nidle_timeout = \"3s\"",
        &both("A"),
    );
    let mut a = Proc::spawn(anvil_run(&config_a));
    a.ready(2);
    // Keep-alive connections that served a request and are idle: one sends its next
    // request after the handoff, one never does (closed by the idle timeout).
    let mut idle = TcpStream::connect(addr(plain)).unwrap();
    assert_eq!(
        get_on(&mut idle, "/who").unwrap(),
        (200, "A".to_string(), false)
    );
    let mut quiet = TcpStream::connect(addr(plain)).unwrap();
    assert_eq!(
        get_on(&mut quiet, "/who").unwrap(),
        (200, "A".to_string(), false)
    );
    // Connected to A, nothing sent yet.
    let mut silent = TcpStream::connect(addr(plain)).unwrap();
    silent.set_read_timeout(Some(WAIT)).unwrap();
    let handshaking = TcpStream::connect(addr(secure)).unwrap();
    std::thread::sleep(Duration::from_millis(300));

    let config_b = rig.write(
        "b.toml",
        &rig.socket,
        "header_timeout = \"10s\"",
        &both("B"),
    );
    let mut b = Proc::spawn(upgrade(&config_b, &rig.socket));
    b.ready(2);
    assert_eq!(who(plain), "B");
    // A stopped accepting; its two connections are still to be answered.
    silent
        .write_all(b"GET /who HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .unwrap();
    let mut raw = Vec::new();
    silent.read_to_end(&mut raw).unwrap();
    assert_eq!(
        parse_response(&raw).map_err(|e| e.to_string()),
        Ok((200, "A".to_string())),
        "the connection that had sent nothing was dropped"
    );
    assert!(
        String::from_utf8_lossy(&raw)
            .to_ascii_lowercase()
            .contains("connection: close")
    );
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let body = rt.block_on(async {
        handshaking.set_nonblocking(true).unwrap();
        let tcp = tokio::net::TcpStream::from_std(handshaking).unwrap();
        let name = rustls::pki_types::ServerName::try_from("a.test").unwrap();
        let mut tls = tokio_rustls::TlsConnector::from(ca.client_config(&[b"http/1.1"]))
            .connect(name, tcp)
            .await
            .expect("the connection still in its TLS handshake was dropped");
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        tls.write_all(b"GET /who HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .unwrap();
        let mut raw = Vec::new();
        let _ = tls.read_to_end(&mut raw).await;
        parse_response(&raw).map_err(|e| e.to_string())
    });
    assert_eq!(body, Ok((200, "A".to_string())));
    // The idle keep-alive connection's next request is answered, and told to close.
    let answer = get_on(&mut idle, "/who").map_err(|e| e.to_string());
    assert_eq!(
        answer,
        Ok((200, "A".to_string(), true)),
        "the idle keep-alive connection was dropped"
    );
    // The one that never sends is closed by the idle timeout, and A then exits.
    let mut rest = Vec::new();
    let _ = quiet.read_to_end(&mut rest);
    assert!(rest.is_empty());
    assert!(a.exit().success());
}

/// Regression that fails it: the old process waits for the final ack without a bound,
/// commits (stops serving) when it never comes, or keeps its duplicates of the handed
/// descriptors.
#[test]
fn upgrade_handoff_timeout_keeps_old_process_serving() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let (mut a, _) = start_old(&rig, "upgrade_timeout = \"1s\"", port, backend.port);
    assert_eq!(who(port), "A");
    let before = settled_fds(a.pid());

    let mut d = Double::begin(&rig.socket);
    let start = Instant::now();
    let taken = d.take_all();
    assert_eq!(taken.len(), 1);
    assert_eq!(taken[0].0["listener"], "web");
    // Never ready: A gives up on its own.
    d.until_closed();
    let took = start.elapsed();
    assert!(took >= Duration::from_millis(900), "gave up after {took:?}");
    assert!(took < Duration::from_secs(5), "waited {took:?}");
    assert_eq!(a.admin_outcome("upgrade-handoff"), "error");
    drop(taken);

    assert!(a.running());
    for _ in 0..5 {
        assert_eq!(who(port), "A");
    }
    let r = admin(&rig.socket, json!({ "cmd": "show-config" }));
    assert_eq!(r["drain"], "serving", "{r}");
    same_fds(
        a.pid(),
        &before,
        "A kept a descriptor of the failed handoff",
    );
    // Nothing is left of it: a real upgrade still works.
    let config_b = rig.write(
        "b.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "B", false)),
    );
    let mut b = Proc::spawn(upgrade(&config_b, &rig.socket));
    b.ready(1);
    assert_eq!(who(port), "B");
    assert!(a.exit().success());
}

/// Security. Regression that fails it: a request with fields or with bytes after its line
/// is answered with anything but an immediate refusal, an ack other than `{"ack":true}`
/// is taken, or a descriptor the new side sends is kept. Every case must leave the old
/// process serving, undrained, with the descriptors it had. (The size bound on a line is
/// proven by the unit test `upgrade::tests::lines_are_bounded`; here a long line fails
/// by the timeout too.)
#[test]
fn malformed_or_partial_handoff_keeps_old_process_serving() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let (mut a, _) = start_old(&rig, "upgrade_timeout = \"3s\"", port, backend.port);
    let before = settled_fds(a.pid());
    let pipe = std::io::pipe().unwrap();

    type Case = Box<dyn Fn(&Path) -> Vec<Value>>;
    let cases: Vec<(&str, Case)> = vec![
        (
            "fields on the request",
            Box::new(|s| {
                let mut d = Double::connect(s);
                d.send(r#"{"cmd":"upgrade-handoff","x":"1"}"#);
                refused_at_once(d.until_closed())
            }),
        ),
        (
            "bytes after the request line",
            Box::new(|s| {
                let mut d = Double::connect(s);
                d.send("{\"cmd\":\"upgrade-handoff\"}\n{\"ack\":true}");
                refused_at_once(d.until_closed())
            }),
        ),
        (
            "closed before the first ack",
            Box::new(|s| {
                let mut d = Double::begin(s);
                let _ = d.recv();
                Vec::new()
            }),
        ),
        (
            "a wrong ack",
            Box::new(|s| {
                let mut d = Double::begin(s);
                let _ = d.recv();
                d.send(r#"{"ack":false}"#);
                d.until_closed()
            }),
        ),
        (
            "an unknown field in the ack",
            Box::new(|s| {
                let mut d = Double::begin(s);
                let _ = d.recv();
                d.send(r#"{"ack":true,"more":1}"#);
                d.until_closed()
            }),
        ),
        (
            "a line over the bound",
            Box::new(|s| {
                let mut d = Double::begin(s);
                let _ = d.recv();
                let _ = d.s.write_all(&vec![b'x'; 64 * 1024]);
                d.until_closed()
            }),
        ),
        (
            "an ack carrying a descriptor",
            Box::new(move |s| {
                let mut d = Double::begin(s);
                let _ = d.recv();
                d.send_with_fd(r#"{"ack":true}"#, &pipe.1);
                d.until_closed()
            }),
        ),
        (
            "a malformed ready",
            Box::new(|s| {
                let mut d = Double::begin(s);
                drop(d.take_all());
                d.send(r#"{"ready":"yes"}"#);
                d.until_closed()
            }),
        ),
        (
            "closed before ready",
            Box::new(|s| {
                let mut d = Double::begin(s);
                drop(d.take_all());
                Vec::new()
            }),
        ),
    ];
    for (what, case) in cases {
        let said = case(&rig.socket);
        assert!(
            said.iter().all(|v| v.get("committed").is_none()),
            "{what}: {said:?}"
        );
        assert_eq!(a.admin_outcome("upgrade-handoff"), "error", "{what}");
        assert!(a.running(), "{what}");
        assert_eq!(who(port), "A", "{what}");
        let r = admin(&rig.socket, json!({ "cmd": "show-config" }));
        assert_eq!(r["drain"], "serving", "{what}: {r}");
    }
    same_fds(a.pid(), &before, "A kept a descriptor");
}

/// The one answer of a request refused before anything is handed over.
fn refused_at_once(said: Vec<Value>) -> Vec<Value> {
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0]["ok"], false, "{said:?}");
    said
}

/// Regression that fails it: a second handoff is not refused at once while one is under
/// way, a reload commits during a handoff, or a drained process offers its sockets (that
/// refusal has three layers: the handoff flag, the socket list and the closed
/// supervisor; only removing the first two shows here).
#[test]
fn second_handoff_reload_and_drain_wait_or_are_refused() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    // The reload below binds a new port, which the sandbox refuses where Landlock can
    // confine ports (D5); this test is about the handoff lock, so the sandbox is off.
    let (mut a, config) = start_old(
        &rig,
        "upgrade_timeout = \"3s\"\n\n[global.sandbox]\nmode = \"off\"",
        port,
        backend.port,
    );
    let mut first = Double::begin(&rig.socket);
    let taken = first.take_all();

    // A second one is refused at once.
    let start = Instant::now();
    let mut second = Double::begin(&rig.socket);
    let said = refused_at_once(second.until_closed());
    assert!(
        start.elapsed() < Duration::from_secs(2),
        "{:?}",
        start.elapsed()
    );
    let error = said[0]["error"].as_str().unwrap();
    assert!(error.contains("another upgrade handoff"), "{error}");
    assert_eq!(a.admin_outcome("upgrade-handoff"), "error");

    // A reload asked now (adding a listener) waits for the handoff to end.
    let added = free_port();
    std::fs::write(
        &config,
        std::fs::read_to_string(&config).unwrap() + &listener("more", added, "A", false),
    )
    .unwrap();
    let socket = rig.socket.clone();
    let (tx, reloaded) = channel();
    std::thread::spawn(move || {
        let _ = tx.send(admin(&socket, json!({ "cmd": "reload" })));
    });
    assert!(
        reloaded.recv_timeout(Duration::from_millis(800)).is_err(),
        "a reload ran during the handoff"
    );
    assert_refused(added);
    // The first handoff ends unacknowledged; the reload then runs.
    drop(first);
    drop(taken);
    assert_eq!(a.admin_outcome("upgrade-handoff"), "error");
    let r = reloaded.recv_timeout(WAIT).expect("the reload never ran");
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(who(added), "A");

    // Draining: no handoff.
    assert_eq!(admin(&rig.socket, json!({ "cmd": "drain" }))["ok"], true);
    let mut late = Double::begin(&rig.socket);
    let said = late.until_closed();
    assert_eq!(said.len(), 1, "{said:?}");
    assert_eq!(said[0]["ok"], false);
    assert!(
        said[0]["error"].as_str().unwrap().contains("drain"),
        "{said:?}"
    );
    assert_eq!(a.admin_outcome("upgrade-handoff"), "error");
}

/// Design step 4. Regression that fails it: a new process acknowledges before its
/// certificates have loaded, so the old one stops serving for a new one that then fails.
/// A config that does not load fails before anything is asked.
#[test]
fn upgrade_new_process_bad_config_never_acks() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let (mut a, _) = start_old(&rig, "", port, backend.port);

    // A config that does not load: B exits before it even asks.
    let broken = rig.dir.path().join("broken.toml");
    std::fs::write(&broken, "[[listeners]\nname = ").unwrap();
    let mut b = Proc::spawn(upgrade(&broken, &rig.socket));
    assert_eq!(b.exit().code(), Some(1));

    // A config that loads, but whose TLS certificates do not: B fails before it asks, as
    // certificates are loaded before the process is confined and the handoff comes after
    // (3d, D1 and D7).
    let no_certs = rig.dir.path().join("missing-certs");
    let config_b = rig.write(
        "b.toml",
        &rig.socket,
        "",
        &(format!(
            "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n",
            no_certs.display()
        ) + &site(backend.port)
            + &listener("web", port, "B", true)),
    );
    let mut b = Proc::spawn(upgrade(&config_b, &rig.socket));
    assert_eq!(b.exit().code(), Some(1), "{}", b.stderr());
    assert!(a.running());
    for _ in 0..5 {
        assert_eq!(who(port), "A");
    }

    // A config whose extra address cannot be bound (another socket holds it): B fails after
    // it received the sockets and before it acknowledges.
    let held = ports::locked(|| TcpListener::bind("127.0.0.1:0")).unwrap();
    let held_port = held.local_addr().unwrap().port();
    let config_b = rig.write(
        "b2.toml",
        &rig.socket,
        "",
        &(site(backend.port)
            + &listener("web", port, "B", false)
            + &listener("extra", held_port, "B", false)),
    );
    let mut b = Proc::spawn(upgrade(&config_b, &rig.socket));
    assert_eq!(b.exit().code(), Some(1), "{}", b.stderr());
    assert_eq!(a.admin_outcome("upgrade-handoff"), "error");
    assert!(a.running());
    for _ in 0..5 {
        assert_eq!(who(port), "A");
    }
    let r = admin(&rig.socket, json!({ "cmd": "show-config" }));
    assert_eq!(r["drain"], "serving", "{r}");
    drop(held);
}

/// What a fake old process does once the new one said `ready`.
#[derive(Clone, Copy, PartialEq, Debug)]
enum AfterReady {
    /// `committed`, then the connection closes without `closed` or `acme_stopped`.
    CommittedThenEof,
    /// The connection closes with no answer.
    Eof,
    /// Nothing, for `SILENCE`, then the connection closes.
    Silent,
    /// An explicit refusal.
    Refuse,
    /// An explicit refusal, once stdin says `refuse`.
    RefuseWhenTold,
}

/// How long `AfterReady::Silent` says nothing: well past the new process's 1 s
/// `upgrade_timeout`.
const SILENCE: Duration = Duration::from_millis(2500);

/// The fake old process's own environment variables.
const FAKE_SOCKET: &str = "ANVIL_FAKE_OLD_SOCKET";
const FAKE_AFTER: &str = "ANVIL_FAKE_OLD_AFTER";

/// Not a test: the body of a fake old process, run in a child process of its own (this
/// test binary again) so that it has a pid of its own that ends. It binds the admin
/// socket and a listening socket, hands that over, reads `ready`, does what
/// `ANVIL_FAKE_OLD_AFTER` says, and answers each `show-config` with its state. Its stdin
/// sets the state (`state <drain> <upgrade>`), the instance id it reports (`instance
/// <id>`), or ends it (`exit`). It writes `FAKE port <n>` and `FAKE handed` on stdout.
#[test]
fn fake_old_process() {
    let Some(socket) = std::env::var_os(FAKE_SOCKET) else {
        return;
    };
    let after = match std::env::var(FAKE_AFTER).unwrap().as_str() {
        "CommittedThenEof" => AfterReady::CommittedThenEof,
        "Eof" => AfterReady::Eof,
        "Silent" => AfterReady::Silent,
        "RefuseWhenTold" => AfterReady::RefuseWhenTold,
        _ => AfterReady::Refuse,
    };
    let held = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = held.local_addr().unwrap().port();
    let listener = std::os::unix::net::UnixListener::bind(&socket).unwrap();
    let state = Arc::new(Mutex::new((
        "serving".to_string(),
        "under_way".to_string(),
        "fake-old".to_string(),
    )));
    let shared = state.clone();
    let (refuse, told) = channel::<()>();
    let mut told = Some(told);
    std::thread::spawn(move || {
        for line in std::io::stdin().lines().map_while(Result::ok) {
            let words: Vec<&str> = line.split_whitespace().collect();
            match words.as_slice() {
                ["state", drain, upgrade] => {
                    let mut s = shared.lock().unwrap();
                    s.0 = drain.to_string();
                    s.1 = upgrade.to_string();
                }
                ["instance", id] => shared.lock().unwrap().2 = id.to_string(),
                ["refuse"] => refuse.send(()).unwrap(),
                _ => std::process::exit(0),
            }
        }
        std::process::exit(0);
    });
    println!("FAKE port {port}");
    let mut first = true;
    for s in listener.incoming() {
        let Ok(s) = s else { continue };
        s.set_read_timeout(Some(WAIT)).unwrap();
        let mut d = Double { s, buf: Vec::new() };
        if first {
            first = false;
            let (request, _) = d.recv().unwrap();
            assert_eq!(request, json!({ "cmd": "upgrade-handoff" }));
            d.send(r#"{"ok":true,"listeners":1,"instance":"fake-old"}"#);
            assert_eq!(d.recv().unwrap().0, json!({ "ack": true }));
            let record =
                json!({ "listener": "web", "bind": format!("127.0.0.1:{port}"), "tls": false });
            d.send_with_fd(&record.to_string(), &held);
            assert_eq!(d.recv().unwrap().0, json!({ "ack": true }));
            let told = told.take().unwrap();
            std::thread::spawn(move || {
                assert_eq!(d.recv().unwrap().0, json!({ "ready": true }));
                match after {
                    AfterReady::CommittedThenEof => d.send(r#"{"committed":true}"#),
                    AfterReady::Eof => {}
                    AfterReady::Silent => std::thread::sleep(SILENCE),
                    AfterReady::Refuse | AfterReady::RefuseWhenTold => {
                        if after == AfterReady::RefuseWhenTold {
                            told.recv().unwrap();
                        }
                        d.send(r#"{"ok":false,"error":"refused by the fake"}"#);
                    }
                }
                println!("FAKE handed");
            });
            continue;
        }
        if d.recv().is_some_and(|(r, _)| r["cmd"] == "show-config") {
            let (drain, upgrade, instance) = state.lock().unwrap().clone();
            let answer =
                json!({ "ok": true, "drain": drain, "upgrade": upgrade, "instance": instance });
            d.send(&answer.to_string());
        }
    }
}

/// A fake old process in a child process (`fake_old_process`).
struct FakeOld {
    child: Child,
    out: Receiver<String>,
    port: u16,
}

impl Drop for FakeOld {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl FakeOld {
    fn start(socket: &Path, after: AfterReady, state: (&str, &str)) -> FakeOld {
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args([
            "fake_old_process",
            "--exact",
            "--nocapture",
            "--test-threads=1",
        ])
        .env(FAKE_SOCKET, socket)
        .env(FAKE_AFTER, format!("{after:?}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
        clean_env(&mut c);
        let mut child = ports::spawn(&mut c).unwrap();
        let out = lines_of(child.stdout.take().unwrap());
        let mut fake = FakeOld {
            child,
            out,
            port: 0,
        };
        let line = fake.wait_line("FAKE port ");
        fake.port = line.trim_start_matches("FAKE port ").parse().unwrap();
        fake.set(state);
        fake
    }

    fn wait_line(&mut self, prefix: &str) -> String {
        let end = Instant::now() + WAIT;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let line = self
                .out
                .recv_timeout(left)
                .expect("the fake old process said nothing");
            if let Some(i) = line.find(prefix) {
                return line[i..].to_string();
            }
        }
    }

    fn tell(&mut self, line: &str) {
        let stdin = self.child.stdin.as_mut().unwrap();
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
    }

    fn set(&mut self, (drain, upgrade): (&str, &str)) {
        self.tell(&format!("state {drain} {upgrade}"));
    }

    /// Waits until its handoff is over (`ready` read and answered as told).
    fn handed(&mut self) {
        self.wait_line("FAKE handed");
    }

    /// Ends the fake process and reaps it: its pid no longer exists.
    fn gone(&mut self) {
        self.tell("exit");
        let _ = self.child.wait();
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }
}

/// A new process upgrading from a `FakeOld` with `upgrade_timeout = "1s"`, with a
/// notification socket: (the process, the notification socket, the inode at the admin
/// socket path before, the fake).
fn upgrade_from_fake(
    rig: &Rig,
    after: AfterReady,
    state: (&str, &str),
) -> (Proc, UnixDatagram, u64, FakeOld) {
    let backend = Backend::new();
    let fake = FakeOld::start(&rig.socket, after, state);
    let served = std::fs::metadata(&rig.socket).unwrap().ino();
    let (notify, path) = notify_socket(rig, "notify.sock");
    notify
        .set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    let config = rig.write(
        "b.toml",
        &rig.socket,
        "upgrade_timeout = \"1s\"",
        &(site(backend.port) + &listener("web", fake.port, "B", false)),
    );
    let mut c = upgrade(&config, &rig.socket);
    c.env("NOTIFY_SOCKET", &path);
    let b = Proc::spawn(c);
    std::mem::forget(backend);
    (b, notify, served, fake)
}

/// Whether a notification arrived (within the socket's read timeout).
fn notified(s: &UnixDatagram) -> Option<String> {
    let mut buf = [0u8; 256];
    s.set_read_timeout(Some(Duration::from_millis(300)))
        .unwrap();
    s.recv(&mut buf)
        .ok()
        .map(|n| String::from_utf8_lossy(&buf[..n]).into_owned())
}

/// The line the new process writes once it serves alone (the stand-in for ACME starting:
/// it is written exactly when the ACME gate opens).
const ALONE: &str = "anvil: upgrade complete: serving alone";

/// Asserts the new process took nothing over yet: the old socket is at the path, systemd
/// was not told, no admin socket announced, ACME not started.
fn took_nothing_over(rig: &Rig, b: &mut Proc, notify: &UnixDatagram, served: u64) {
    assert_eq!(
        std::fs::metadata(&rig.socket).map(|m| m.ino()).ok(),
        Some(served),
        "the admin path was taken"
    );
    assert_eq!(notified(notify), None, "systemd was told");
    let said = b.stderr();
    assert!(!said.contains("anvil: admin socket on"), "{said}");
    assert!(!said.contains(ALONE), "ACME started: {said}");
}

/// Asserts the new process took over the admin socket path and told systemd its pid.
fn took_the_path(rig: &Rig, b: &mut Proc, notify: &UnixDatagram, served: u64) {
    b.saw("anvil: admin socket on");
    assert_ne!(std::fs::metadata(&rig.socket).unwrap().ino(), served);
    let said = notify_within(notify, WAIT);
    assert!(said.contains(&format!("MAINPID={}", b.pid())), "{said}");
    assert_eq!(
        admin(&rig.socket, json!({ "cmd": "show-config" }))["upgrade"],
        "none"
    );
}

fn notify_within(s: &UnixDatagram, wait: Duration) -> String {
    s.set_read_timeout(Some(wait)).unwrap();
    let mut buf = [0u8; 256];
    let n = s.recv(&mut buf).expect("no notification");
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Asserts ACME has not started on the new process for `wait`.
fn not_alone_for(b: &mut Proc, wait: Duration) {
    std::thread::sleep(wait);
    let said = b.stderr();
    assert!(
        !said.contains(ALONE),
        "ACME started while the old process lives: {said}"
    );
}

/// Critical, and N1. Regression that fails it: once it said `ready`, the new process
/// exits on anything but an explicit refusal (here: `committed`, then the connection
/// closing without its last lines); or, having moved its own admin socket onto the path,
/// it takes its own answer there for the old process's and never starts ACME, or starts
/// it while the old process still lives.
#[test]
fn committed_then_eof_keeps_the_new_process_serving() {
    let rig = Rig::new();
    let (mut b, notify, served, mut fake) = upgrade_from_fake(
        &rig,
        AfterReady::CommittedThenEof,
        ("draining", "committed"),
    );
    b.saw("anvil: listener");
    fake.handed();
    took_the_path(&rig, &mut b, &notify, served);
    assert_eq!(who(fake.port), "B");
    not_alone_for(&mut b, Duration::from_millis(800));
    fake.gone();
    b.saw(ALONE);
    assert!(b.running());
}

/// Critical. Regression that fails it: the connection closing right after `ready` makes
/// the new process exit, or take over while the old one serves on. Here the old one did
/// not commit: the new one learns it from the old admin socket, and drains and exits.
#[test]
fn eof_after_ready_then_not_committed_exits() {
    let rig = Rig::new();
    let (mut b, notify, served, mut fake) =
        upgrade_from_fake(&rig, AfterReady::Eof, ("serving", "none"));
    fake.handed();
    assert_eq!(b.exit().code(), Some(1), "{}", b.stderr());
    assert!(b.stderr().contains("did not commit"), "{}", b.stderr());
    took_nothing_over(&rig, &mut b, &notify, served);
}

/// N3. Regression that fails it: after an unanswered `ready`, the new process waits for
/// the old one to exit before taking the admin socket and main pid although the old one
/// shows it committed (systemd could see the main pid exit first), or starts ACME before
/// the old process is gone.
#[test]
fn eof_after_ready_then_committed_takes_the_path_at_once() {
    let rig = Rig::new();
    let (mut b, notify, served, mut fake) =
        upgrade_from_fake(&rig, AfterReady::Eof, ("draining", "committed"));
    fake.handed();
    b.saw("outcome unknown");
    took_the_path(&rig, &mut b, &notify, served);
    assert_eq!(who(fake.port), "B");
    not_alone_for(&mut b, Duration::from_millis(800));
    fake.gone();
    b.saw(ALONE);
    assert!(b.running());
}

/// Regression that fails it: after an unanswered `ready`, the new process takes over
/// while an old one that drains without a commit still lives, or never once it is gone.
#[test]
fn eof_after_ready_then_draining_waits_for_the_old_one() {
    let rig = Rig::new();
    let (mut b, notify, served, mut fake) =
        upgrade_from_fake(&rig, AfterReady::Eof, ("draining", "none"));
    fake.handed();
    b.saw("is draining");
    std::thread::sleep(Duration::from_millis(500));
    took_nothing_over(&rig, &mut b, &notify, served);
    fake.gone();
    took_the_path(&rig, &mut b, &notify, served);
    b.saw(ALONE);
}

/// N4 and N5. Regression that fails it: while the old process lives, an admin socket
/// answer from another process (a different instance id: a third anvil) or a missing
/// socket file is taken for its state or for it being gone.
#[test]
fn old_process_identity_is_its_pid_and_instance_not_the_socket() {
    let rig = Rig::new();
    let (mut b, notify, served, mut fake) =
        upgrade_from_fake(&rig, AfterReady::Eof, ("serving", "under_way"));
    fake.handed();
    b.saw("outcome unknown");
    // Another process's answer: it does not commit, nor does it not.
    fake.tell("instance someone-else");
    fake.set(("serving", "none"));
    std::thread::sleep(Duration::from_millis(800));
    assert!(b.running(), "{}", b.stderr());
    took_nothing_over(&rig, &mut b, &notify, served);
    // No socket file at all, the old pid alive: not gone.
    std::fs::remove_file(&rig.socket).unwrap();
    std::thread::sleep(Duration::from_millis(800));
    assert!(b.running());
    assert!(!b.stderr().contains("is gone"), "{}", b.stderr());
    assert!(!b.stderr().contains(ALONE), "{}", b.stderr());
    let _ = fake.pid();
    fake.gone();
    b.saw("is gone");
    b.saw("anvil: admin socket on");
    b.saw(ALONE);
}

/// Critical. Regression that fails it: silence past the timeout after `ready` makes the
/// new process exit, or take over while the old one says its handoff is under way.
#[test]
fn silence_after_ready_serves_until_the_old_one_is_gone() {
    let rig = Rig::new();
    let (mut b, notify, served, mut fake) =
        upgrade_from_fake(&rig, AfterReady::Silent, ("serving", "under_way"));
    b.saw("anvil: listener");
    b.saw("outcome unknown");
    took_nothing_over(&rig, &mut b, &notify, served);
    assert_eq!(who(fake.port), "B");
    assert!(b.running());
    fake.handed();
    fake.gone();
    took_the_path(&rig, &mut b, &notify, served);
    b.saw(ALONE);
}

/// Whether a TLS handshake on `port` with SNI `name` gets a certificate for `name` that
/// `ca` signed.
fn serves(port: u16, ca: &common::Ca, name: &str) -> bool {
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(common::tls_connect(
        addr(port),
        ca.client_config(&[b"http/1.1"]),
        name,
    ))
    .is_ok()
}

/// I1. Regression that fails it: a certificate the old process's ACME writes into the
/// store after the new process loaded it (an order that was installing when the handoff
/// went through) is never loaded by the new process, which then serves the certificate
/// it loaded until that expires (its own scheduler finds the new one valid on disk and
/// does not swap it in).
#[test]
fn a_certificate_the_old_process_writes_after_the_handoff_is_served() {
    let rig = Rig::new();
    let backend = Backend::new();
    let mut fake = FakeOld::start(&rig.socket, AfterReady::Eof, ("draining", "committed"));
    let store = rig.dir.path().join("store");
    anvil_acme::store::ManagedStore::open(&store).unwrap();
    let certs = store.join("certs");
    let ca = common::Ca::new();
    ca.write_leaf(&certs, "a", &["a.test"]);
    // Loopback only: nothing answers there, so the account never loads.
    let acme = format!(
        "[acme]\nemail = \"ops@example.test\"\nca = \"https://127.0.0.1:9/dir\"\n\
         staging_ca = \"https://127.0.0.1:9/dir\"\nstore = \"{}\"\nhttp_port = {}\n\
         tls_port = {}\n\n[tls]\ndefault_cert = \"a\"\n\n",
        store.display(),
        free_port(),
        fake.port
    );
    let config = rig.write(
        "b.toml",
        &rig.socket,
        "upgrade_timeout = \"1s\"",
        &(acme + &site(backend.port) + &listener("web", fake.port, "B", true)),
    );
    let mut b = Proc::spawn(upgrade(&config, &rig.socket));
    b.saw("anvil: listener");
    fake.handed();
    b.saw("outcome unknown");
    assert!(serves(fake.port, &ca, "a.test"));
    // The old process's ACME, still running, writes a certificate.
    ca.write_leaf(&certs, "b", &["b.test"]);
    assert!(!serves(fake.port, &ca, "b.test"), "loaded before the write");
    fake.gone();
    b.saw(ALONE);
    eventually(
        "the certificate the old process wrote is never served",
        || serves(fake.port, &ca, "b.test"),
    );
    assert!(serves(fake.port, &ca, "a.test"));
}

/// Regression that fails it: an explicit refusal after `ready` is not taken as one (the
/// new process keeps serving beside an old one that serves on), or the new process takes
/// something over first.
#[test]
fn refusal_after_ready_exits_and_takes_nothing_over() {
    let rig = Rig::new();
    let (mut b, notify, served, mut fake) =
        upgrade_from_fake(&rig, AfterReady::Refuse, ("serving", "none"));
    fake.handed();
    assert_eq!(b.exit().code(), Some(1), "{}", b.stderr());
    assert!(b.stderr().contains("refused"), "{}", b.stderr());
    took_nothing_over(&rig, &mut b, &notify, served);
}

/// Regression that fails it: `--upgrade-from` falls back to binding the addresses itself
/// when there is nothing to take them from.
#[test]
fn upgrade_from_failure_is_an_error_not_a_fresh_bind() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let config = rig.write(
        "b.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "B", false)),
    );
    let nobody = rig.dir.path().join("nobody.sock");
    let mut b = Proc::spawn(upgrade(&config, &nobody));
    assert_eq!(b.exit().code(), Some(1));
    assert!(b.stderr().contains("upgrade"), "{}", b.stderr());
    assert_refused(port);
}

/// Regression that fails it: handed sockets are matched to listeners by order or by name
/// rather than by address, a handed socket the new config does not bind stays open, an address only
/// the new config has is not bound, or a socket is served under the old process's
/// listener name, so one the new config serves over TLS is served in cleartext.
#[test]
fn handoff_matches_sockets_by_address_and_serves_the_new_config() {
    let backend = Backend::new();
    let rig = Rig::new();
    let (p1, p2, p3) = (free_port(), free_port(), free_port());
    let config_a = rig.write(
        "a.toml",
        &rig.socket,
        "",
        &(site(backend.port)
            + &listener("one", p1, "A1", false)
            + &listener("two", p2, "A2", false)),
    );
    let mut a = Proc::spawn(anvil_run(&config_a));
    a.ready(2);
    assert_eq!(who(p1), "A1");
    assert_eq!(who(p2), "A2");

    // B: p1 under another name and over TLS, p3 new, p2 gone; its own admin socket.
    let certs = rig.dir.path().join("certs");
    let ca = common::Ca::new();
    ca.write_leaf(&certs, "a", &["a.test"]);
    let socket_b = rig.dir.path().join("s/b.sock");
    let config_b = rig.write(
        "b.toml",
        &socket_b,
        "",
        &(format!(
            "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n",
            certs.display()
        ) + &site(backend.port)
            + &listener("fresh", p3, "B3", false)
            + &listener("secure", p1, "B1", true)),
    );
    let mut b = Proc::spawn(upgrade(&config_b, &rig.socket));
    b.ready(2);
    assert!(a.exit().success());

    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    let body = rt.block_on(async {
        let mut c = common::tls_connect(addr(p1), ca.client_config(&[b"http/1.1"]), "a.test")
            .await
            .expect("p1 does not speak TLS");
        tokio::io::AsyncWriteExt::write_all(
            &mut c.stream,
            b"GET /who HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n",
        )
        .await
        .unwrap();
        let head = c.read_head().await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        String::from_utf8(c.read_exact(2).await.unwrap()).unwrap()
    });
    assert_eq!(body, "B1");
    // Cleartext on the TLS listener gets no HTTP answer.
    assert!(get(p1, "/who").is_err());
    assert_eq!(who(p3), "B3");
    assert_refused(p2);
    // Each process kept its own admin socket path.
    let r = admin(&socket_b, json!({ "cmd": "show-config" }));
    assert_eq!(r["config"], config_b.display().to_string());
    assert!(rig.socket.exists(), "A's socket path was removed");
}

// sd_notify.

/// A datagram socket standing in for systemd's notification socket.
fn notify_socket(rig: &Rig, name: &str) -> (UnixDatagram, PathBuf) {
    let path = rig.dir.path().join(name);
    let s = UnixDatagram::bind(&path).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    (s, path)
}

fn notification(s: &UnixDatagram, from: &mut Proc) -> String {
    let mut buf = [0u8; 4096];
    let n = s
        .recv(&mut buf)
        .unwrap_or_else(|e| panic!("no notification ({e}); stderr: {}", from.stderr()));
    String::from_utf8_lossy(&buf[..n]).into_owned()
}

/// Regression that fails it: `READY=1` is not sent at start, or an upgrade does not name
/// the new main process (systemd would follow the old one and stop the unit when it
/// exits).
#[test]
fn sd_notify_ready_and_main_pid_on_upgrade() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let (notify, path) = notify_socket(&rig, "notify.sock");
    let config = rig.write(
        "a.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "A", false)),
    );
    let mut c = anvil_run(&config);
    c.env("NOTIFY_SOCKET", &path);
    let mut a = Proc::spawn(c);
    assert_eq!(notification(&notify, &mut a).trim(), "READY=1");
    // Ready means accepting.
    assert_eq!(who(port), "A");
    a.ready(1);

    let config_b = rig.write(
        "b.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "B", false)),
    );
    let mut c = upgrade(&config_b, &rig.socket);
    c.env("NOTIFY_SOCKET", &path);
    let mut b = Proc::spawn(c);
    let said = notification(&notify, &mut b);
    let lines: Vec<&str> = said.lines().collect();
    assert!(lines.contains(&"READY=1"), "{said}");
    assert!(
        lines.contains(&format!("MAINPID={}", b.pid()).as_str()),
        "{said}"
    );
    // Sent once A had committed: B alone accepts.
    assert_eq!(who(port), "B");
    b.ready(1);
    assert!(a.exit().success());
}

/// Regression that fails it: an abstract notification socket (`@name`, Linux) is ignored.
#[cfg(target_os = "linux")]
#[test]
fn sd_notify_abstract_socket() {
    use std::os::linux::net::SocketAddrExt;
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let name = format!("anvil-test-{}-{port}", std::process::id());
    let at = std::os::unix::net::SocketAddr::from_abstract_name(name.as_bytes()).unwrap();
    let notify = UnixDatagram::bind_addr(&at).unwrap();
    notify.set_read_timeout(Some(WAIT)).unwrap();
    let config = rig.write(
        "a.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "A", false)),
    );
    let mut c = anvil_run(&config);
    c.env("NOTIFY_SOCKET", format!("@{name}"));
    let mut a = Proc::spawn(c);
    assert_eq!(notification(&notify, &mut a).trim(), "READY=1");
}

// systemd socket activation.

/// Runs anvil through `bash` with `listeners` as descriptors 3, 4 and so on,
/// `LISTEN_FDS` their count and `LISTEN_PID` set to `pid` (`$$`, the shell, which `exec`
/// makes anvil, when `None`).
fn activated(config: &Path, listeners: &[&TcpListener], pid: Option<u32>, extra: &[&str]) -> Proc {
    let pid = pid.map_or("$$".to_string(), |p| p.to_string());
    // Through descriptors above all of them, so no move overwrites a socket not yet moved.
    let base = listeners
        .iter()
        .map(|l| l.as_raw_fd())
        .max()
        .unwrap_or(0)
        .max(10)
        + 1;
    let mut park = String::new();
    let mut place = String::new();
    for (i, l) in listeners.iter().enumerate() {
        let (fd, parked) = (l.as_raw_fd(), base + i as i32);
        park += &format!(" {parked}<&{fd} {fd}<&-");
        place += &format!(" {}<&{parked} {parked}<&-", 3 + i);
    }
    let n = listeners.len();
    let script =
        format!("exec{park}; exec{place}; LISTEN_PID={pid} LISTEN_FDS={n} exec \"$0\" run \"$@\"");
    let mut c = Command::new("bash");
    clean_env(&mut c);
    c.arg("-c").arg(script).arg(BIN).arg(config).args(extra);
    c.stdout(Stdio::piped()).stderr(Stdio::piped());
    // Only this child may inherit the sockets.
    let one = ports::lock();
    for l in listeners {
        fcntl_setfd(l, FdFlags::empty()).unwrap();
    }
    let spawned = c.spawn();
    for l in listeners {
        fcntl_setfd(l, FdFlags::CLOEXEC).unwrap();
        assert!(fcntl_getfd(l).unwrap().contains(FdFlags::CLOEXEC));
    }
    drop(one);
    let mut child = spawned.unwrap();
    let err = lines_of(child.stderr.take().unwrap());
    let out = lines_of(child.stdout.take().unwrap());
    Proc {
        child,
        err,
        out,
        seen: Vec::new(),
        log: Vec::new(),
    }
}

/// A listening socket the test owns, as systemd would hold it.
fn systemd_socket() -> (TcpListener, u16) {
    let l = ports::locked(|| TcpListener::bind("127.0.0.1:0")).unwrap();
    let port = l.local_addr().unwrap().port();
    (l, port)
}

/// Regression that fails it: anvil binds its own socket although systemd passed one, so
/// it does not start (address in use) or does not serve what systemd holds.
#[test]
fn systemd_listen_fds_used_when_pid_matches() {
    let backend = Backend::new();
    let rig = Rig::new();
    let (held, port) = systemd_socket();
    let config = rig.write(
        "a.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "S", false)),
    );
    let mut a = activated(&config, &[&held], None, &[]);
    a.ready(1);
    assert_eq!(who(port), "S");
    drop(held);
}

impl Proc {
    fn signal_term(&self) {
        let st =
            ports::status(Command::new("kill").args(["-TERM", &self.pid().to_string()])).unwrap();
        assert!(st.success());
    }
}

/// Regression that fails it: descriptors passed to another process (`LISTEN_PID` is not
/// anvil's) are taken, or their presence stops a normal start.
#[test]
fn systemd_listen_fds_ignored_when_pid_mismatches() {
    let backend = Backend::new();
    let rig = Rig::new();
    let (held, other) = systemd_socket();
    let port = free_port();
    let config = rig.write(
        "a.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "F", false)),
    );
    let mut a = activated(&config, &[&held], Some(1), &[]);
    a.ready(1);
    assert_eq!(who(port), "F");
    // The other socket is not served: a connection there gets no answer.
    let mut s = TcpStream::connect(addr(other)).unwrap();
    s.set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    s.write_all(b"GET /who HTTP/1.1\r\nHost: x.test\r\n\r\n")
        .unwrap();
    let mut buf = [0u8; 16];
    assert!(
        s.read(&mut buf).is_err(),
        "a socket passed to another pid was served"
    );
}

/// Regression that fails it: under socket activation a configured address systemd did
/// not pass is bound anyway, or a passed socket no listener names is left unused.
#[test]
fn systemd_listen_fds_must_match_every_bind() {
    let backend = Backend::new();
    let rig = Rig::new();
    let (held, port) = systemd_socket();
    // A second configured address systemd does not pass.
    let missing = free_port();
    let config = rig.write(
        "a.toml",
        &rig.socket,
        "",
        &(site(backend.port)
            + &listener("web", port, "S", false)
            + &listener("more", missing, "S", false)),
    );
    let mut a = activated(&config, &[&held], None, &[]);
    assert_eq!(a.exit().code(), Some(1));
    assert!(
        a.stderr().contains(&format!("127.0.0.1:{missing}")),
        "{}",
        a.stderr()
    );
    assert_refused(missing);
    // A passed socket no listener binds, beside one that is.
    let (extra, other) = systemd_socket();
    let config = rig.write(
        "b.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "S", false)),
    );
    let mut a = activated(&config, &[&held, &extra], None, &[]);
    assert_eq!(a.exit().code(), Some(1));
    let said = a.stderr();
    assert!(
        said.contains("no listener binds") && said.contains(&format!("127.0.0.1:{other}")),
        "{said}"
    );
}

/// Design step 7: only one way per run. Regression that fails it: socket activation wins
/// over `--upgrade-from`, its sockets are matched although `--upgrade-from` is given, or
/// they are left open in the new process.
#[test]
fn upgrade_from_and_systemd_both_present_upgrade_from_wins() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let (mut a, _) = start_old(&rig, "", port, backend.port);
    let (held, other) = systemd_socket();
    let config_b = rig.write(
        "b.toml",
        &rig.socket,
        "",
        &(site(backend.port) + &listener("web", port, "B", false)),
    );
    let from = rig.socket.display().to_string();
    let mut b = activated(&config_b, &[&held], None, &["--upgrade-from", &from]);
    b.ready(1);
    assert_eq!(who(port), "B");
    assert!(a.exit().success());
    // B closed the socket systemd passed: with the test's own copy gone, nothing holds it.
    drop(held);
    assert_refused(other);
    assert!(
        b.stderr().contains("closing the sockets systemd passed"),
        "{}",
        b.stderr()
    );
}

/// Regression that fails it: a drain that begins while a handoff is under way (SIGTERM)
/// closes idle keep-alive connections at once, although the handoff may still commit and
/// the new process accept on the same address; a client sending on one then loses it.
#[test]
fn drain_during_a_handoff_keeps_idle_connections() {
    let backend = Backend::new();
    let rig = Rig::new();
    let port = free_port();
    let (mut a, _) = start_old(&rig, "upgrade_timeout = \"5s\"", port, backend.port);
    let mut idle = TcpStream::connect(addr(port)).unwrap();
    assert_eq!(
        get_on(&mut idle, "/who").unwrap(),
        (200, "A".to_string(), false)
    );
    let mut d = Double::begin(&rig.socket);
    let taken = d.take_all();
    a.signal_term();
    std::thread::sleep(Duration::from_millis(400));
    let answer = get_on(&mut idle, "/who").map_err(|e| e.to_string());
    assert_eq!(
        answer,
        Ok((200, "A".to_string(), true)),
        "the idle connection was dropped"
    );
    drop((d, taken));
    assert!(a.exit().success());
}

/// Regression that fails it: `anvil admin upgrade-handoff` reaches the socket (it would
/// hold the running anvil's reload lock until `upgrade_timeout`).
#[test]
fn admin_cli_refuses_upgrade_handoff() {
    let rig = Rig::new();
    let out = ports::output(
        Command::new(BIN)
            .args(["admin", "upgrade-handoff", "--socket"])
            .arg(&rig.socket),
    )
    .unwrap();
    assert_eq!(out.status.code(), Some(2));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("anvil run <config> --upgrade-from"), "{err}");
}

/// A refused upgrade ends through the shutdown step for the logs, like any other exit:
/// the new process served beside the old one until the refusal, and what it logged then
/// is waited for. Its stdout here is a pipe nobody reads, so the step takes its whole
/// limit (`LOG_DRAIN_WAIT`, 5 s).
/// Regression: the refused branch of `run_opened` returning without `drain_logs`, so that
/// the process ends at once with the lines still in the queues.
#[test]
fn a_refused_upgrade_waits_for_the_logs() {
    let rig = Rig::new();
    let backend = Backend::new();
    // The new process's own admin socket path is the fake's: it takes nothing over.
    let mut fake = FakeOld::start(&rig.socket, AfterReady::RefuseWhenTold, ("serving", "none"));
    let config = rig.write(
        "b.toml",
        &rig.socket,
        // Long enough that the refusal is what ends the wait, not the timeout.
        "upgrade_timeout = \"30s\"",
        &(site(backend.port) + &listener("web", fake.port, "B", false)),
    );
    let mut c = upgrade(&config, &rig.socket);
    let (unread, stdout) = std::io::pipe().unwrap();
    let mut child = ports::spawn(c.stdout(stdout).stderr(Stdio::piped())).unwrap();
    // The command holds a write end of its own until it is gone.
    drop(c);
    let err = lines_of(child.stderr.take().unwrap());
    let (_no_stdout, out) = channel();
    let mut b = Proc {
        child,
        err,
        out,
        seen: Vec::new(),
        log: Vec::new(),
    };
    // It accepts beside the fake, which never does. More is logged than the pipe holds.
    let long = "x".repeat(2000);
    for n in 0..100 {
        assert_eq!(get(fake.port, &format!("/{n}/{long}")).unwrap().0, 200);
    }
    assert!(b.running(), "{}", b.stderr());
    let told = Instant::now();
    fake.tell("refuse");
    assert_eq!(b.exit().code(), Some(1), "{}", b.stderr());
    let took = told.elapsed();
    b.saw("refused by the running anvil");
    assert!(
        took >= Duration::from_secs(5),
        "exited {took:?} after the refusal: stdout was not waited for"
    );
    drop(unread);
}
