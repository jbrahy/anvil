//! Per-site access log files on a real `anvil run`, seen from outside the process: where a
//! site's line goes, that SIGTERM leaves no answered request without its line, that the
//! log descriptors are counted against the open-file limit, that the exit waits its limit
//! for a file writer that does not write (Linux), that a confined process (Landlock
//! and seccomp, Linux) still writes its files and accepts a reload, and `anvil admin
//! reopen-logs` as logrotate runs it: its exit codes and answer, on a confined process
//! and with a writer that does not answer (Linux). Every child is killed when its test
//! ends, failed or not. Loopback and temporary directories only.
#![cfg(unix)]

mod common;

use common::ports;
use nix::sys::signal::Signal;
use serde_json::Value;
use std::collections::BTreeSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_anvil");
/// How long a test waits for something that must happen.
const WAIT: Duration = Duration::from_secs(15);
/// The sites of every config here. `a` is the listener's default site; `b.test` and
/// `c.test` name the others.
const SITES: [&str; 3] = ["a", "b", "c"];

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

/// A running `anvil run`, killed when dropped.
struct Proc {
    child: Child,
    out: Receiver<String>,
    err: Receiver<String>,
    /// Every stderr line taken in so far.
    seen: Vec<String>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proc {
    fn spawn(config: &Path) -> Proc {
        Proc::spawn_with(config, &[])
    }

    /// With `vars` set in the child's environment.
    fn spawn_with(config: &Path, vars: &[(&str, &str)]) -> Proc {
        let mut c = Command::new(BIN);
        c.arg("run").arg(config).envs(vars.iter().copied());
        Proc::start(c)
    }

    /// `anvil run <config> --upgrade-from <from>`.
    fn upgrade(config: &Path, from: &Path) -> Proc {
        let mut c = Command::new(BIN);
        c.arg("run").arg(config).arg("--upgrade-from").arg(from);
        Proc::start(c)
    }

    fn start(mut c: Command) -> Proc {
        for v in [
            "LISTEN_PID",
            "LISTEN_FDS",
            "NOTIFY_SOCKET",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ] {
            c.env_remove(v);
        }
        c.stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = ports::spawn(&mut c).unwrap();
        let out = lines_of(child.stdout.take().unwrap());
        let err = lines_of(child.stderr.take().unwrap());
        Proc {
            child,
            out,
            err,
            seen: Vec::new(),
        }
    }

    /// A stderr line containing `needle`: one already taken in, or the next to come.
    fn wait_err(&mut self, needle: &str) -> String {
        if let Some(l) = self.seen.iter().find(|l| l.contains(needle)) {
            return l.clone();
        }
        let end = Instant::now() + WAIT;
        loop {
            match self
                .err
                .recv_timeout(end.saturating_duration_since(Instant::now()))
            {
                Ok(l) => {
                    self.seen.push(l.clone());
                    if l.contains(needle) {
                        return l;
                    }
                }
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => panic!(
                    "no stderr line containing {needle:?}; saw:\n{}",
                    self.seen.join("\n")
                ),
            }
        }
    }

    /// The listener's address, once the admin socket is there too.
    fn addr(&mut self) -> String {
        self.wait_err("anvil: admin socket on");
        let line = self.wait_err("anvil: listener");
        line.rsplit(" on ").next().unwrap().trim().to_string()
    }

    fn pid(&self) -> u32 {
        self.child.id()
    }

    /// Sends SIGTERM and waits for the exit (`Proc::exit`).
    fn terminate(&mut self) -> (ExitStatus, Vec<String>) {
        sigterm(self.pid());
        self.exit()
    }

    /// Waits for the exit. Then everything the process wrote to stdout that was not taken
    /// yet, to its end: the pipes are closed by then, so nothing can follow. Stderr is in
    /// `seen`.
    fn exit(&mut self) -> (ExitStatus, Vec<String>) {
        let end = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                break status;
            }
            assert!(
                Instant::now() < end,
                "anvil did not exit after SIGTERM; saw:\n{}",
                self.seen.join("\n")
            );
            std::thread::sleep(Duration::from_millis(10));
        };
        // Each reader thread ends at the end of its pipe and lets go of its sender.
        let rest = |rx: &Receiver<String>| {
            let mut lines = Vec::new();
            loop {
                match rx.recv_timeout(WAIT) {
                    Ok(l) => lines.push(l),
                    Err(RecvTimeoutError::Disconnected) => return lines,
                    Err(RecvTimeoutError::Timeout) => panic!("a pipe of anvil never closed"),
                }
            }
        };
        let err = rest(&self.err);
        self.seen.extend(err);
        (status, rest(&self.out))
    }
}

/// What `anvil run` says on stderr when its exit left work behind that was still running
/// when the limit ran out (`block_on_then_stop` in `server.rs`).
#[cfg(target_os = "linux")]
const CUT_OFF: &str = "anvil: work still running 5 s after serving ended was cut off at exit";

/// The stderr lines of `p` that say work was cut off at exit.
fn cut_off(p: &Proc) -> Vec<&String> {
    p.seen.iter().filter(|l| l.contains("cut off")).collect()
}

fn sigterm(pid: u32) {
    signal(pid, Signal::SIGTERM);
}

fn signal(pid: u32, signal: Signal) {
    let pid = nix::unistd::Pid::from_raw(i32::try_from(pid).unwrap());
    nix::sys::signal::kill(pid, signal).unwrap();
}

/// One scratch tree: `conf/anvil.toml`, the admin socket in `sock` (a directory of its
/// own, as the sandbox requires) and the log directory `logs`, made as an operator makes
/// it (dedicated, mode 0750, resolved, beneath no hidden directory).
struct Rig {
    _tmp: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    logs: PathBuf,
}

impl Rig {
    fn new() -> Rig {
        let tmp = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
        let base = std::fs::canonicalize(tmp.path()).unwrap();
        for (dir, mode) in [("conf", 0o755), ("sock", 0o700), ("logs", 0o750)] {
            std::fs::create_dir(base.join(dir)).unwrap();
            std::fs::set_permissions(base.join(dir), std::fs::Permissions::from_mode(mode))
                .unwrap();
        }
        Rig {
            config: base.join("conf/anvil.toml"),
            socket: base.join("sock/admin.sock"),
            logs: base.join("logs"),
            _tmp: tmp,
        }
    }

    fn log(&self, site: &str) -> PathBuf {
        self.logs.join(format!("{site}.log"))
    }

    /// Writes the config: the three sites, each answering with its own name, each with the
    /// log file `<site>.log` when `logged`. `sandbox` is the body of `[global.sandbox]`.
    fn write(&self, logged: bool, sandbox: &str) {
        self.write_sites(if logged { &SITES } else { &[] }, sandbox);
    }

    /// As `write`, with a log file for the sites in `logged` only.
    fn write_sites(&self, logged: &[&str], sandbox: &str) {
        let mut text = format!(
            "[global]\nadmin_socket = {:?}\n\n[global.sandbox]\n{sandbox}\n",
            self.socket.display().to_string()
        );
        for site in SITES {
            text.push_str(&format!("[sites.{site}]\n"));
            if logged.contains(&site) {
                text.push_str(&format!(
                    "access_log = {{ file = {:?} }}\n",
                    self.log(site).display().to_string()
                ));
            }
            text.push_str(&format!(
                "\n[[sites.{site}.rules]]\n\
                 then = [{{ respond = {{ status = 200, body = \"{site}\" }} }}]\n\n"
            ));
        }
        text.push_str(
            "[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"a\"\n\n\
             [[listeners.rules]]\nmatch = { host = \"b.test\" }\nthen = [{ site = \"b\" }]\n\n\
             [[listeners.rules]]\nmatch = { host = \"c.test\" }\nthen = [{ site = \"c\" }]\n",
        );
        std::fs::write(&self.config, text).unwrap();
    }
}

/// One response from `r`: its status and body, and whether the server keeps the connection.
/// An error when the connection ended or stalled before the whole response was read.
fn read_response(r: &mut BufReader<TcpStream>) -> std::io::Result<(u16, String, bool)> {
    let short = || std::io::Error::other("the connection ended inside a response");
    let mut line = String::new();
    if r.read_line(&mut line)? == 0 {
        return Err(short());
    }
    let status = line
        .split(' ')
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(short)?;
    let (mut length, mut keep) = (0usize, true);
    loop {
        line.clear();
        if r.read_line(&mut line)? == 0 {
            return Err(short());
        }
        let header = line.trim_end().to_ascii_lowercase();
        if header.is_empty() {
            break;
        }
        if let Some(n) = header.strip_prefix("content-length:") {
            length = n.trim().parse().map_err(|_| short())?;
        }
        if header == "connection: close" {
            keep = false;
        }
    }
    let mut body = vec![0; length];
    r.read_exact(&mut body)?;
    Ok((status, String::from_utf8_lossy(&body).into_owned(), keep))
}

fn connect(addr: &str) -> std::io::Result<BufReader<TcpStream>> {
    let s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(5)))?;
    s.set_write_timeout(Some(Duration::from_secs(5)))?;
    Ok(BufReader::new(s))
}

/// `GET path` for `host` on a connection of its own: the status and the body.
fn get(addr: &str, host: &str, path: &str) -> (u16, String) {
    let mut c = connect(addr).unwrap();
    c.get_mut()
        .write_all(
            format!("GET {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .unwrap();
    let (status, body, _) = read_response(&mut c).unwrap();
    (status, body)
}

fn text_of(path: &Path) -> String {
    std::fs::read_to_string(path).unwrap()
}

/// Every line of `path`, each of which must be one whole JSON object.
fn parsed(path: &Path) -> Vec<Value> {
    text_of(path)
        .lines()
        .map(|l| serde_json::from_str(l).unwrap_or_else(|e| panic!("not a whole line ({e})")))
        .collect()
}

/// Waits until `path` holds at least `n` lines, then parses every line.
fn file_lines(path: &Path, n: usize) -> Vec<Value> {
    let end = Instant::now() + WAIT;
    while text_of(path).lines().count() < n && Instant::now() < end {
        std::thread::sleep(Duration::from_millis(10));
    }
    parsed(path)
}

/// `anvil reload --socket`: (exit code, stdout and stderr).
fn reload(socket: &Path) -> (i32, String) {
    let out = ports::output(Command::new(BIN).arg("reload").arg("--socket").arg(socket)).unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// `anvil admin reopen-logs` with `fields`, then `--socket`: the exit code, and the
/// answer it printed on stdout (the JSON object of the admin socket's answer).
fn reopen_logs(socket: &Path, fields: &[&str]) -> (i32, Value) {
    let out = ports::output(
        Command::new(BIN)
            .args(["admin", "reopen-logs"])
            .args(fields)
            .arg("--socket")
            .arg(socket),
    )
    .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let answer = serde_json::from_str(&stdout).unwrap_or_else(|e| {
        panic!(
            "reopen-logs printed no JSON answer ({e}): {stdout:?}\n{}",
            String::from_utf8_lossy(&out.stderr)
        )
    });
    (out.status.code().unwrap_or(-1), answer)
}

/// (file, result) of each entry of a `reopen-logs` answer, in its order.
fn results(answer: &Value) -> Vec<(String, String)> {
    answer["files"]
        .as_array()
        .unwrap_or_else(|| panic!("no files in {answer}"))
        .iter()
        .map(|f| {
            (
                f["file"].as_str().unwrap().to_string(),
                f["result"].as_str().unwrap().to_string(),
            )
        })
        .collect()
}

/// `results` when every file of `rig` reopened.
fn all_reopened(rig: &Rig) -> Vec<(String, String)> {
    SITES
        .iter()
        .map(|site| (rig.log(site).display().to_string(), "reopened".to_string()))
        .collect()
}

/// The `path` of every line of `file`.
fn paths_in(file: &Path) -> Vec<String> {
    parsed(file)
        .iter()
        .map(|l| l["path"].as_str().unwrap().to_string())
        .collect()
}

/// The file `path` renamed as logrotate renames it; the new name.
fn rotate(path: &Path) -> PathBuf {
    let rotated = path.with_extension("log.1");
    std::fs::rename(path, &rotated).unwrap();
    rotated
}

/// Waits until something is at `path`.
fn appears(path: &Path) {
    let end = Instant::now() + WAIT;
    while std::fs::symlink_metadata(path).is_err() {
        assert!(Instant::now() < end, "{} never appeared", path.display());
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// `sockets_held` as `show-capacity` answers it over the admin socket.
fn sockets_held(socket: &Path) -> u64 {
    let mut s = ports::locked(|| UnixStream::connect(socket)).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.set_write_timeout(Some(WAIT)).unwrap();
    s.write_all(b"{\"cmd\":\"show-capacity\"}\n").unwrap();
    let mut text = String::new();
    s.read_to_string(&mut text).unwrap();
    let answer: Value = serde_json::from_str(&text).expect("show-capacity answers JSON");
    assert_eq!(answer["ok"], true, "show-capacity failed");
    answer["sockets_held"]
        .as_u64()
        .expect("show-capacity has sockets_held")
}

/// `sockets_held` at rest: the value five readings in a row agree on. A connection that
/// just ended is counted until its task has let go, so one reading alone could be high.
fn held_at_rest(socket: &Path) -> u64 {
    let end = Instant::now() + WAIT;
    let (mut last, mut same) = (sockets_held(socket), 1);
    while same < 5 {
        assert!(Instant::now() < end, "sockets_held never settled ({last})");
        std::thread::sleep(Duration::from_millis(10));
        let now = sockets_held(socket);
        same = if now == last { same + 1 } else { 1 };
        last = now;
    }
    last
}

/// What the kernel says process `pid` has open, where it can be asked (`/proc/<pid>/fd`,
/// Linux): the count five readings in a row agree on. The connection of the last admin
/// command or request is closed by anvil a moment after its client has read the answer
/// to the end, so one reading alone could be one high.
fn open_at_rest(pid: u32) -> Option<usize> {
    let count = || {
        std::fs::read_dir(format!("/proc/{pid}/fd"))
            .ok()
            .map(Iterator::count)
    };
    let end = Instant::now() + WAIT;
    let (mut last, mut same) = (count()?, 1);
    while same < 5 {
        assert!(
            Instant::now() < end,
            "open descriptors never settled ({last})"
        );
        std::thread::sleep(Duration::from_millis(10));
        let now = count()?;
        same = if now == last { same + 1 } else { 1 };
        last = now;
    }
    Some(last)
}

/// No file is wider than 0640, whatever the umask made of it.
fn assert_modes(rig: &Rig) {
    for site in SITES {
        let mode = std::fs::metadata(rig.log(site))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o7777 & !0o640, 0, "{site}.log has mode {mode:o}");
    }
}

/// A site's line goes to its file and nowhere else; a line no site owns stays on stdout.
/// Regression: `anvil run` not routing (every line on stdout and the files empty), a
/// site's line in another site's file, or in its file and on stdout both.
#[test]
fn run_logs_to_the_site_file() {
    let rig = Rig::new();
    rig.write(true, "");
    let mut p = Proc::spawn(&rig.config);
    let addr = p.addr();
    assert_eq!(get(&addr, "b.test", "/one"), (200, "b".to_string()));
    let lines = file_lines(&rig.log("b"), 1);
    // A request head anvil refuses belongs to no site: its line is stdout's. It is also
    // the proof that stdout is read at all.
    let mut c = connect(&addr).unwrap();
    c.get_mut()
        .write_all(b"GET /bad HTTP/1.1\r\nHost: b.test\r\nNo Colon Here\r\n\r\n")
        .unwrap();
    assert_eq!(read_response(&mut c).unwrap().0, 400);
    let (status, stdout) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    assert_eq!(lines.len(), 1, "{lines:?}");
    let lines = parsed(&rig.log("b"));
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert_eq!(lines[0]["path"], "/one");
    assert_eq!(lines[0]["status"], 200);
    assert_eq!(lines[0]["host"], "b.test");
    // Opened at start, and nothing of site `b` in them.
    assert_eq!(text_of(&rig.log("a")), "");
    assert_eq!(text_of(&rig.log("c")), "");
    assert_modes(&rig);
    // The whole of stdout, to its end: the refused head and no line of the site.
    assert_eq!(stdout.len(), 1, "{stdout:?}");
    let refused: Value = serde_json::from_str(&stdout[0]).unwrap();
    assert_eq!(refused["status"], 400, "{stdout:?}");
    assert!(
        !p.seen.iter().any(|l| l.contains("not fully written")),
        "{:?}",
        p.seen
    );
    // An orderly exit cut nothing off and says nothing of it.
    assert_eq!(cut_off(&p), Vec::<&String>::new());
}

/// What one client of `sigterm_writes_every_accepted_line` did.
#[derive(Default)]
struct Sent {
    /// The paths whose whole answer was read.
    answered: Vec<String>,
    /// A request that failed before SIGTERM was sent, which nothing explains.
    early_failure: Option<String>,
}

/// The state the clients of `sigterm_writes_every_accepted_line` share.
struct Burst {
    /// Answers read so far, by all clients.
    answered: AtomicUsize,
    /// Set just before SIGTERM is sent.
    signalled: AtomicBool,
    /// The answer count at which SIGTERM is sent, and the process it is sent to.
    signal_at: usize,
    pid: u32,
}

/// One connection: `requests` requests, each with a path of its own, sent at once
/// (pipelined) from a thread of its own while this one reads the answers, until they are
/// all read or the connection ends. The client whose answer brings the shared count to
/// `signal_at` sends SIGTERM, with the rest of the burst still on its way. Bounded: every
/// read, write and connect has a timeout.
fn client(addr: &str, id: usize, requests: usize, burst: &Burst) -> Sent {
    let mut sent = Sent::default();
    let mut c = match connect(addr) {
        Ok(c) => c,
        Err(e) => {
            sent.early_failure = Some(format!("connect: {e}"));
            return sent;
        }
    };
    let mut all = String::new();
    for n in 0..requests {
        all.push_str(&format!("GET /c{id}/{n} HTTP/1.1\r\nHost: a.test\r\n\r\n"));
    }
    let mut writer = c.get_ref().try_clone().unwrap();
    // A failed write shows as answers that never come.
    let writing = std::thread::spawn(move || writer.write_all(all.as_bytes()).is_ok());
    for n in 0..requests {
        // Read before the attempt: a failure is only unexplained when SIGTERM had not
        // been sent even by then.
        let before = burst.signalled.load(Ordering::SeqCst);
        match read_response(&mut c) {
            Ok((200, _, keep)) => {
                sent.answered.push(format!("/c{id}/{n}"));
                if burst.answered.fetch_add(1, Ordering::SeqCst) + 1 == burst.signal_at {
                    burst.signalled.store(true, Ordering::SeqCst);
                    sigterm(burst.pid);
                }
                if !keep {
                    break;
                }
            }
            Ok((status, _, _)) => {
                sent.early_failure = Some(format!("/c{id}/{n} was answered {status}"));
                break;
            }
            Err(e) => {
                if !before {
                    sent.early_failure = Some(format!("/c{id}/{n}: {e}"));
                }
                // After SIGTERM: anvil closed the connection with requests unanswered.
                break;
            }
        }
    }
    // Ends the writer too, if it still waits for room.
    let _ = c.get_ref().shutdown(std::net::Shutdown::Both);
    let _ = writing.join();
    sent
}

/// SIGTERM in the middle of a burst of requests: every request a client read the whole
/// answer of has its line in the file, each line whole and once, and the exit is clean.
/// The burst comes from several connections at once and is smaller than the file's queue
/// (8192 lines, 4 MiB), so no line may be dropped either.
/// Regression: `run_opened` ending without draining the site files (lines still queued
/// are lost with the writer thread), a line dropped though its queue had room, or a line
/// torn by the exit. On a fast disk the writer keeps up with the burst and little is
/// queued at the exit, so a missing drain shows here only when writes are slow: this is
/// the check from outside, and `site_log`'s unit tests hold the drain itself to account.
#[test]
fn sigterm_writes_every_accepted_line() {
    const CLIENTS: usize = 4;
    const EACH: usize = 1500;
    let rig = Rig::new();
    rig.write(true, "");
    let mut p = Proc::spawn_with(&rig.config, &[("TOKIO_WORKER_THREADS", "4")]);
    let addr = p.addr();
    let burst = Arc::new(Burst {
        answered: AtomicUsize::new(0),
        signalled: AtomicBool::new(false),
        signal_at: CLIENTS * EACH / 4,
        pid: p.pid(),
    });
    let clients: Vec<_> = (0..CLIENTS)
        .map(|id| {
            let (addr, burst) = (addr.clone(), burst.clone());
            std::thread::spawn(move || client(&addr, id, EACH, &burst))
        })
        .collect();
    // The clients end by themselves: all answers read, or the connection closed, or a
    // read timed out. Then SIGTERM was sent, or it never will be.
    let sent: Vec<Sent> = clients.into_iter().map(|c| c.join().unwrap()).collect();
    for s in &sent {
        assert!(s.early_failure.is_none(), "{:?}", s.early_failure);
    }
    let all: Vec<&String> = sent.iter().flat_map(|s| &s.answered).collect();
    assert!(
        burst.signalled.load(Ordering::SeqCst),
        "only {} requests were answered: SIGTERM was never sent",
        all.len()
    );
    let (status, stdout) = p.exit();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    assert!(all.len() >= burst.signal_at, "{} answered", all.len());
    // Every line is whole (`parsed` refuses a fragment), and no path is there twice.
    let lines = parsed(&rig.log("a"));
    let logged: BTreeSet<&str> = lines.iter().map(|l| l["path"].as_str().unwrap()).collect();
    assert_eq!(logged.len(), lines.len(), "a line was written twice");
    let missing: Vec<&&String> = all
        .iter()
        .filter(|path| !logged.contains(path.as_str()))
        .collect();
    assert!(
        missing.is_empty(),
        "{} of {} answered requests have no line (the file has {}), such as {:?}",
        missing.len(),
        all.len(),
        lines.len(),
        missing.first()
    );
    assert!(lines.len() <= CLIENTS * EACH, "{} lines", lines.len());
    assert_eq!(stdout, Vec::<String>::new());
    assert!(
        !p.seen
            .iter()
            .any(|l| l.contains("not fully written") || l.contains("lines lost")),
        "{:?}",
        p.seen
    );
}

/// The descriptors anvil's own accounting does not explain would eat the reserve kept
/// for everything but connections: the log directory and each log file are counted, once
/// each, from start to exit.
/// Regression: a log file or the directory held open without an `anvil_capacity::Held`.
#[test]
fn log_descriptors_are_counted() {
    // The same config, without and with its three log files.
    let at_rest = |logged: bool| {
        let rig = Rig::new();
        rig.write(logged, "");
        let mut p = Proc::spawn(&rig.config);
        let addr = p.addr();
        let first = held_at_rest(&rig.socket);
        // Serving and logging do not change it: nothing is opened per line.
        for (site, host) in [("a", "a.test"), ("b", "b.test"), ("c", "c.test")] {
            assert_eq!(get(&addr, host, "/"), (200, site.to_string()));
            if logged {
                assert_eq!(file_lines(&rig.log(site), 1).len(), 1);
            }
        }
        assert_eq!(held_at_rest(&rig.socket), first);
        (first, open_at_rest(p.pid()))
    };
    let (plain, plain_open) = at_rest(false);
    let (logged, logged_open) = at_rest(true);
    assert_eq!(
        logged,
        plain + 4,
        "three files and their directory: {plain} held without, {logged} with"
    );
    if cfg!(target_os = "linux") {
        // The count is of real descriptors: the process has exactly four more open.
        let (plain_open, logged_open) = (plain_open.unwrap(), logged_open.unwrap());
        assert_eq!(logged_open, plain_open + 4, "open descriptors");
    }
}

/// `anvil admin reopen-logs` as logrotate's `postrotate` runs it: exit 0 and every file
/// `reopened` when all reopened, and the next line is in the new file; exit 1, `ok`
/// false and the file named when one was refused (here a planted symbolic link), with
/// the other files reopened all the same.
/// Regression: a failed reopen that exits 0, so that logrotate goes on to compress a
/// file anvil still writes; an answer that does not say which file failed.
#[test]
fn admin_reopen_logs_cli_exit_codes() {
    let rig = Rig::new();
    rig.write(true, "");
    let mut p = Proc::spawn(&rig.config);
    let addr = p.addr();
    assert_eq!(get(&addr, "b.test", "/one"), (200, "b".to_string()));
    assert_eq!(file_lines(&rig.log("b"), 1).len(), 1);
    let rotated = rotate(&rig.log("b"));
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 0, "{answer}\n{}", p.seen.join("\n"));
    assert_eq!(answer["ok"], true, "{answer}");
    assert_eq!(results(&answer), all_reopened(&rig), "{answer}");
    assert_eq!(get(&addr, "b.test", "/two"), (200, "b".to_string()));
    assert_eq!(file_lines(&rig.log("b"), 1).len(), 1);
    assert_eq!(paths_in(&rig.log("b")), ["/two"]);
    assert_eq!(paths_in(&rotated), ["/one"]);
    // One file's name is now a link that leads out of the log directory.
    let outside = rig.logs.with_file_name("outside.log");
    std::fs::write(&outside, "").unwrap();
    std::fs::set_permissions(&outside, std::fs::Permissions::from_mode(0o640)).unwrap();
    let kept = rotate(&rig.log("c"));
    std::os::unix::fs::symlink(&outside, rig.log("c")).unwrap();
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 1, "{answer}");
    assert_eq!(answer["ok"], false, "{answer}");
    assert_eq!(
        answer["error"], "1 of 3 log files were not reopened",
        "{answer}"
    );
    let mut want = all_reopened(&rig);
    want[2].1 = "failed".to_string();
    assert_eq!(results(&answer), want, "{answer}");
    let why = answer["files"][2]["error"].as_str().unwrap();
    assert!(
        why.contains(&rig.log("c").display().to_string()) && why.contains("symbolic link"),
        "{why}"
    );
    // Site `c` still logs, to the file it had; nothing went through the link.
    assert_eq!(get(&addr, "c.test", "/three"), (200, "c".to_string()));
    assert_eq!(file_lines(&kept, 1).len(), 1);
    assert_eq!(text_of(&outside), "");
    let (status, _) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
}

/// `reopen-logs` takes no fields: with one it is refused, exit 1, and nothing is
/// reopened (the file that was renamed away is not made again).
/// Regression: a field ignored (a typo for another command's field then looks obeyed).
#[test]
fn admin_reopen_logs_takes_no_fields() {
    let rig = Rig::new();
    rig.write_sites(&["a"], "");
    let mut p = Proc::spawn(&rig.config);
    let addr = p.addr();
    let rotated = rotate(&rig.log("a"));
    let (code, answer) = reopen_logs(&rig.socket, &["--file", "a.log"]);
    assert_eq!(code, 1, "{answer}");
    assert_eq!(
        answer,
        serde_json::json!({ "ok": false, "error": "reopen-logs takes no fields" })
    );
    assert_eq!(get(&addr, "a.test", "/one"), (200, "a".to_string()));
    assert_eq!(file_lines(&rotated, 1).len(), 1);
    assert!(
        !rig.log("a").exists(),
        "a refused command reopened the file"
    );
}

/// `reopen-logs` changes state, so each one leaves an admin line on stdout, as `reload`
/// and `drain` do: `ok` when every file reopened, `error` when not. A process without
/// log files answers `ok` with no files.
/// Regression: the command not logged; a failed one logged as `ok`.
#[test]
fn reopen_logs_writes_an_admin_line_on_stdout() {
    let rig = Rig::new();
    rig.write_sites(&["a"], "");
    let mut p = Proc::spawn(&rig.config);
    p.addr();
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 0, "{answer}");
    let (code, _) = reopen_logs(&rig.socket, &["--file", "a.log"]);
    assert_eq!(code, 1);
    // The file's name is a directory now: the reopen fails.
    rotate(&rig.log("a"));
    std::fs::create_dir(rig.log("a")).unwrap();
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 1, "{answer}");
    assert_eq!(answer["files"][0]["result"], "failed", "{answer}");
    let (status, stdout) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    let lines: Vec<Value> = stdout
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let admin: Vec<(&str, &str, &str)> = lines
        .iter()
        .map(|l| {
            (
                l["event"].as_str().unwrap_or("not an admin line"),
                l["command"].as_str().unwrap_or(""),
                l["outcome"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        admin,
        [
            ("admin", "reopen-logs", "ok"),
            ("admin", "reopen-logs", "error"),
            ("admin", "reopen-logs", "error"),
        ],
        "{stdout:?}"
    );
    // Without a log file there is nothing to reopen, and that is no failure.
    let rig = Rig::new();
    rig.write(false, "");
    let mut p = Proc::spawn(&rig.config);
    p.addr();
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 0, "{answer}");
    assert_eq!(answer, serde_json::json!({ "ok": true, "files": [] }));
}

/// The threads of process `pid` named `name` (`/proc/<pid>/task/<tid>/comm`, which holds
/// the first 15 bytes of a thread's name).
#[cfg(target_os = "linux")]
fn threads_named(pid: u32, name: &str) -> BTreeSet<i32> {
    let mut found = BTreeSet::new();
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let task = task.unwrap();
        // A thread that ended meanwhile has no `comm` to read.
        let comm = std::fs::read_to_string(task.path().join("comm")).unwrap_or_default();
        if comm.trim_end() == name {
            found.insert(task.file_name().to_str().unwrap().parse().unwrap());
        }
    }
    found
}

/// The thread of process `pid` named `name`, which must be the only one: waits for it,
/// since a thread takes its name just after it starts.
#[cfg(target_os = "linux")]
fn thread_named(pid: u32, name: &str) -> i32 {
    let end = Instant::now() + WAIT;
    loop {
        let found = threads_named(pid, name);
        if found.len() == 1 {
            return found.into_iter().next().unwrap();
        }
        assert!(
            Instant::now() < end,
            "process {pid} has {} threads named {name}, not one",
            found.len()
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// One thread of another process, held stopped by ptrace from outside, with no hook in
/// the process. Let go when dropped, so a failed test leaves nothing stopped.
#[cfg(target_os = "linux")]
struct Stopped {
    release: Option<std::sync::mpsc::Sender<()>>,
    tracer: Option<std::thread::JoinHandle<()>>,
}

#[cfg(target_os = "linux")]
impl Stopped {
    /// Stops thread `tid` and returns once the kernel says it has stopped.
    ///
    /// One plain thread, the tracer, makes every ptrace call and every wait for `tid`:
    /// the kernel takes them from the attaching thread only. It attaches without
    /// stopping the rest of the process (`seize`), asks for the stop (`interrupt`), and
    /// from then on leaves the thread where it is, looking every 10 ms for one of two
    /// ends. The thread is gone (the process exited): the tracer takes its exit status,
    /// without which the kernel does not report the exit of the process to its parent,
    /// this test. Or this value is dropped: the tracer detaches and the thread runs on.
    /// Should the tracer end in any other way, the kernel detaches by itself.
    ///
    /// The thread stops wherever it is. A writer is nearly always waiting for a line
    /// then; were it caught inside its queue's lock instead, requests would wait for
    /// that lock and the test would fail at a read timeout, never hang.
    fn stop(tid: i32) -> Stopped {
        use nix::sys::ptrace;
        use nix::sys::wait::{WaitPidFlag, WaitStatus, waitpid};
        let (said, stopped) = channel::<Result<(), String>>();
        let (release, released) = channel::<()>();
        let tracer = std::thread::spawn(move || {
            let tid = nix::unistd::Pid::from_raw(tid);
            if let Err(e) =
                ptrace::seize(tid, ptrace::Options::empty()).and_then(|()| ptrace::interrupt(tid))
            {
                let _ = said.send(Err(format!("ptrace of thread {tid}: {e}")));
                return;
            }
            let end = Instant::now() + WAIT;
            let mut is_stopped = false;
            loop {
                match waitpid(tid, Some(WaitPidFlag::__WALL | WaitPidFlag::WNOHANG)) {
                    Ok(WaitStatus::StillAlive) => {}
                    // Gone, and its status taken.
                    Ok(WaitStatus::Exited(..) | WaitStatus::Signaled(..)) | Err(_) => {
                        let _ = said.send(Err(format!("thread {tid} ended before it stopped")));
                        return;
                    }
                    // The stop asked for. Nothing resumes the thread before the detach.
                    Ok(_) => {
                        is_stopped = true;
                        let _ = said.send(Ok(()));
                    }
                }
                if !is_stopped && Instant::now() >= end {
                    let _ = said.send(Err(format!("thread {tid} never stopped")));
                    return;
                }
                match released.recv_timeout(Duration::from_millis(10)) {
                    Err(RecvTimeoutError::Timeout) => {}
                    Ok(()) | Err(RecvTimeoutError::Disconnected) => {
                        // Fails when the thread is gone already: nothing to let go then.
                        let _ = ptrace::detach(tid, None);
                        return;
                    }
                }
            }
        });
        let held = Stopped {
            release: Some(release),
            tracer: Some(tracer),
        };
        match stopped.recv_timeout(WAIT + Duration::from_secs(5)) {
            Ok(Ok(())) => held,
            Ok(Err(why)) => panic!("{why}"),
            Err(e) => panic!("the tracer thread said nothing: {e}"),
        }
    }
}

#[cfg(target_os = "linux")]
impl Drop for Stopped {
    fn drop(&mut self) {
        drop(self.release.take());
        if let Some(tracer) = self.tracer.take() {
            let _ = tracer.join();
        }
    }
}

/// With a site file's writer thread stopped, so that it writes nothing: requests are
/// still answered, their lines wait in the file's queue, and at SIGTERM the process
/// waits `LOG_DRAIN_WAIT` (5 s) for that file, names it on stderr as not fully written,
/// and exits with code 0 all the same. The requests are far fewer than the queue holds
/// (8192 lines), so each line is queued, not dropped.
/// Regression: `run_opened` ending without the shutdown step for the site files at its
/// normal end, the one a SIGTERM reaches (the process then exits at once and says
/// nothing of the lines it lost); or that step waiting without a limit (the exit is then
/// held for as long as the writer is, here until this test gives up). `run_opened` has
/// that step in one more place, where an upgrade was refused by the running anvil: this
/// test does not reach it.
#[cfg(target_os = "linux")]
#[test]
fn exit_waits_for_a_stopped_file_writer() {
    /// `LOG_DRAIN_WAIT` in `server.rs`.
    const DRAIN_WAIT: Duration = Duration::from_secs(5);
    const REQUESTS: usize = 20;
    let rig = Rig::new();
    // One file, so one writer thread: the name says whose it is.
    rig.write_sites(&["a"], "");
    let mut p = Proc::spawn(&rig.config);
    let addr = p.addr();
    let stopped = Stopped::stop(thread_named(p.pid(), "anvil-site-log"));
    for n in 0..REQUESTS {
        assert_eq!(
            get(&addr, "a.test", &format!("/{n}")),
            (200, "a".to_string())
        );
    }
    // All answered, and nothing written: the lines are in the queue.
    assert_eq!(text_of(&rig.log("a")), "");
    let asked = Instant::now();
    // `exit` gives up, and fails the test, when the process is still there after `WAIT`.
    let (status, stdout) = p.terminate();
    let took = asked.elapsed();
    let unwritten: Vec<&String> = p
        .seen
        .iter()
        .filter(|l| l.contains("not fully written"))
        .collect();
    assert_eq!(
        unwritten,
        [&format!(
            "anvil: access log {} not fully written at shutdown",
            rig.log("a").display()
        )],
        "{:?}",
        p.seen
    );
    assert!(
        took >= DRAIN_WAIT,
        "exited {took:?} after SIGTERM: the file's writer was not waited for"
    );
    // One limit, not one after another: `exit` itself gives up only after `WAIT`.
    assert!(
        took < 2 * DRAIN_WAIT,
        "exited {took:?} after SIGTERM: more than one limit was waited"
    );
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    // The writer is no thread of the runtime: the runtime itself ended in order.
    assert_eq!(cut_off(&p), Vec::<&String>::new());
    // The writer was stopped to the end: no line reached the file or went elsewhere.
    assert_eq!(text_of(&rig.log("a")), "");
    assert_eq!(stdout, Vec::<String>::new());
    drop(stopped);
}

/// A thread of the runtime's blocking pool that never ends does not hold the exit of a
/// real `anvil run`: after SIGTERM the process waits `LOG_DRAIN_WAIT` (5 s) for it, then
/// exits with code 0, its usual last messages and one line that says work was cut off.
/// This is the check that `main` ends the
/// runtime through `block_on_then_stop`; the unit tests in `server.rs` hold that
/// function itself to account.
///
/// How the stuck thread is made, with no hook in the process: a reload runs its file
/// reads on the blocking pool, on a thread the pool starts for it and then keeps, idle,
/// for some seconds. That thread, the one runtime thread the reload added, is stopped
/// with ptrace; the runtime cannot end it any more. The shutdown step for the logs
/// still runs, because it starts two blocking tasks (stdout and the site files): the
/// pool hands the first to the idle thread, which is stopped, and starts a thread for
/// the second, which then runs both. That is how tokio 1.54 behaves, not a promise of
/// its API: should it change, this test fails ("did not exit") and never passes
/// wrongly.
/// Regression: `main` running `run_opened` with `block_on` alone, so that the runtime
/// is dropped, which waits for every thread of the blocking pool without a limit (the
/// process then never exits, and this test fails once `WAIT` is over).
#[cfg(target_os = "linux")]
#[test]
fn exit_is_not_held_by_a_stopped_blocking_thread() {
    /// `LOG_DRAIN_WAIT` in `server.rs`.
    const DRAIN_WAIT: Duration = Duration::from_secs(5);
    /// The name tokio gives its threads, workers and blocking pool alike.
    const RUNTIME_THREAD: &str = "tokio-rt-worker";
    let rig = Rig::new();
    rig.write(true, "");
    let mut p = Proc::spawn_with(&rig.config, &[("TOKIO_WORKER_THREADS", "2")]);
    let addr = p.addr();
    // A thread names itself once it runs, which can be after the listener is announced.
    let end = Instant::now() + WAIT;
    let mut before = threads_named(p.pid(), RUNTIME_THREAD);
    while before.len() < 2 {
        assert!(
            Instant::now() < end,
            "the runtime's threads are not named {RUNTIME_THREAD}"
        );
        std::thread::sleep(Duration::from_millis(10));
        before = threads_named(p.pid(), RUNTIME_THREAD);
    }
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 0, "{said}\n{}", p.seen.join("\n"));
    let after = threads_named(p.pid(), RUNTIME_THREAD);
    let added: Vec<i32> = after.difference(&before).copied().collect();
    assert_eq!(
        added.len(),
        1,
        "the reload should add one blocking thread: {before:?} before, {after:?} after"
    );
    let stopped = Stopped::stop(added[0]);
    // Still serving and logging.
    assert_eq!(get(&addr, "a.test", "/one"), (200, "a".to_string()));
    assert_eq!(file_lines(&rig.log("a"), 1).len(), 1);
    let asked = Instant::now();
    // `exit` gives up, and fails the test, when the process is still there after `WAIT`.
    let (status, stdout) = p.terminate();
    let took = asked.elapsed();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    assert!(
        took >= DRAIN_WAIT,
        "exited {took:?} after SIGTERM: the stopped thread was not what the exit waited for"
    );
    // One limit, not one after another: `exit` itself gives up only after `WAIT`.
    assert!(
        took < 2 * DRAIN_WAIT,
        "exited {took:?} after SIGTERM: more than one limit was waited"
    );
    // The process says, once, that it left work behind.
    assert_eq!(cut_off(&p), [&CUT_OFF.to_string()], "{:?}", p.seen);
    // The logs were written in full all the same, and said so by saying nothing.
    assert_eq!(parsed(&rig.log("a")).len(), 1);
    assert!(
        !p.seen.iter().any(|l| l.contains("not fully written")),
        "{:?}",
        p.seen
    );
    // Stdout has the reload, which belongs to no site, and nothing else.
    assert_eq!(stdout.len(), 1, "{stdout:?}");
    drop(stopped);
}

/// `Seccomp_filters` of a `/proc/<pid>/status` text.
#[cfg(target_os = "linux")]
fn seccomp_filters(status: &str) -> usize {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))
        .map_or(0, |n| n.trim().parse().unwrap())
}

/// Whether a `/proc/<pid>/status` text has `NoNewPrivs: 1`.
#[cfg(target_os = "linux")]
fn no_new_privs(status: &str) -> bool {
    status.lines().any(|l| l == "NoNewPrivs:\t1")
}

/// What the kernel says of every thread of `pid`: `NoNewPrivs: 1`, which Landlock's
/// restriction sets, and with `seccomp` filter mode with anvil's two filters on top of
/// this process's own (a container runtime's). The number of threads seen.
///
/// `NoNewPrivs` is inherited by every child and can never be cleared. When this test
/// process has it already (a container started with `no-new-privileges`, a systemd unit
/// with `NoNewPrivileges=`), anvil's threads have it whether or not anvil confined
/// itself: the check then proves nothing, and this says so on stderr. It proves that
/// anvil set the bit only where this process's own value is 0.
#[cfg(target_os = "linux")]
fn assert_confined(pid: u32, seccomp: bool) -> usize {
    let own_status = std::fs::read_to_string("/proc/self/status").unwrap();
    let own = seccomp_filters(&own_status);
    if no_new_privs(&own_status) {
        eprintln!(
            "assert_confined: this test process has NoNewPrivs set itself, so anvil \
             inherits it: NoNewPrivs proves nothing in this run"
        );
    }
    let mut threads = 0;
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let Ok(status) = std::fs::read_to_string(task.unwrap().path().join("status")) else {
            continue; // the thread ended meanwhile
        };
        assert!(no_new_privs(&status), "{status}");
        if seccomp {
            assert!(status.lines().any(|l| l == "Seccomp:\t2"), "{status}");
            assert_eq!(seccomp_filters(&status), own + 2, "{status}");
        }
        threads += 1;
    }
    threads
}

/// A kernel newer than this build knows: only the rights it added are unrestricted.
fn newer_kernel(line: &str) -> bool {
    line.contains("leaves unrestricted: rights added after ABI")
}

/// A process confined with Landlock in enforce, and seccomp where the kernel offers it,
/// writes each site's lines after the sandbox was applied, accepts a reload that changes
/// nothing, refuses one once the directory was replaced, and drains its files at SIGTERM.
/// What the accepted reload proves is the system call list, on the architecture that ran
/// this test, and nothing about Landlock: the reload looks at the log directory's path
/// again with `lstat`, a call Landlock does not restrict, and which system call carries it
/// differs between architectures. The sandbox state is
/// asserted from what the process logs and from what the kernel reports for its threads,
/// so a kernel without Landlock fails this instead of passing it unconfined.
/// Regression: a reload refused, or the process killed by SIGSYS, because the look at the
/// log directory needs a right or a system call the sandbox does not allow; lines lost
/// because a confined writer cannot write.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn a_confined_run_logs_and_reloads() {
    let rig = Rig::new();
    rig.write(true, "mode = \"enforce\"\n");
    let mut p = Proc::spawn(&rig.config);
    let landlock = p.wait_err("sandbox: Landlock applied");
    assert!(landlock.contains("1 access log directories"), "{landlock}");
    #[cfg(target_os = "linux")]
    let seccomp = match anvil_sandbox::detect().seccomp.reason() {
        None => {
            p.wait_err("sandbox: seccomp applied");
            true
        }
        Some(why) => {
            // An emulator can refuse seccomp; the process must say so, with the reason.
            let line = p.wait_err("sandbox: seccomp skipped");
            assert!(line.contains(&why), "{line}");
            eprintln!(
                "a_confined_run_logs_and_reloads: seccomp is refused here ({why}): this was \
                 the weaker run, Landlock only, and proves nothing about the system call list"
            );
            false
        }
    };
    let addr = p.addr();
    assert!(
        !p.seen.iter().any(|l| {
            l.contains("Landlock skipped")
                || (l.contains("Landlock applied in part") && !newer_kernel(l))
                || l.contains("Landlock applied but unverified")
        }),
        "{:?}",
        p.seen
    );
    #[cfg(target_os = "linux")]
    assert!(assert_confined(p.pid(), seccomp) > 1);
    assert_eq!(get(&addr, "a.test", "/first"), (200, "a".to_string()));
    assert_eq!(file_lines(&rig.log("a"), 1).len(), 1);
    // Nothing changed: accepted, and the site still logs to its file.
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 0, "{said}\n{}", p.seen.join("\n"));
    assert_eq!(get(&addr, "a.test", "/second"), (200, "a".to_string()));
    assert_eq!(file_lines(&rig.log("a"), 2).len(), 2);
    // The directory replaced: the same reload is refused, naming it, and nothing is made
    // in the new one.
    let aside = rig.logs.with_file_name("logs.old");
    std::fs::rename(&rig.logs, &aside).unwrap();
    std::fs::create_dir(&rig.logs).unwrap();
    std::fs::set_permissions(&rig.logs, std::fs::Permissions::from_mode(0o750)).unwrap();
    let (code, said) = reload(&rig.socket);
    assert_ne!(code, 0, "{said}");
    assert!(
        said.contains(&rig.logs.display().to_string()),
        "the refusal does not name the log directory: {said}"
    );
    assert_eq!(std::fs::read_dir(&rig.logs).unwrap().count(), 0);
    // Still serving, still writing to the directory it holds.
    assert_eq!(get(&addr, "b.test", "/third"), (200, "b".to_string()));
    assert_eq!(file_lines(&aside.join("b.log"), 1).len(), 1);
    // Put back: accepted again.
    std::fs::remove_dir(&rig.logs).unwrap();
    std::fs::rename(&aside, &rig.logs).unwrap();
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 0, "{said}\n{}", p.seen.join("\n"));
    assert_eq!(get(&addr, "c.test", "/fourth"), (200, "c".to_string()));
    #[cfg(target_os = "linux")]
    assert!(assert_confined(p.pid(), seccomp) > 1);
    let (status, stdout) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    let paths = |site: &str| -> Vec<String> {
        parsed(&rig.log(site))
            .iter()
            .map(|l| l["path"].as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(paths("a"), ["/first", "/second"]);
    assert_eq!(paths("b"), ["/third"]);
    assert_eq!(paths("c"), ["/fourth"]);
    assert_modes(&rig);
    // Stdout has the three admin commands, which belong to no site, and no request.
    let stdout: Vec<Value> = stdout
        .iter()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    let outcomes: Vec<(&str, &str)> = stdout
        .iter()
        .map(|l| {
            (
                l["command"].as_str().unwrap_or("not an admin line"),
                l["outcome"].as_str().unwrap_or(""),
            )
        })
        .collect();
    assert_eq!(
        outcomes,
        [("reload", "ok"), ("reload", "error"), ("reload", "ok")],
        "{stdout:?}"
    );
    assert!(
        !p.seen.iter().any(|l| l.contains("not fully written")),
        "{:?}",
        p.seen
    );
}

/// With a file's writer thread stopped, so that it answers nothing (as on a disk that
/// hangs): `reopen-logs` waits `REOPEN_WAIT` (5 s) for it, then exits 1 with `pending`
/// for the file and the reason; once the writer runs again it switches by itself, and
/// the next command says `reopened`. The process serves throughout.
/// Regression: the command waiting for the writer without a limit (it then holds the
/// reload lock too, and this test fails at the admin client's own limit), or calling a
/// file reopened that its writer has not opened.
#[cfg(target_os = "linux")]
#[test]
fn reopen_logs_answers_pending_for_a_stopped_writer() {
    /// `REOPEN_WAIT` in `site_log.rs`.
    const REOPEN_WAIT: Duration = Duration::from_secs(5);
    let rig = Rig::new();
    // One file, so one writer thread: the name says whose it is.
    rig.write_sites(&["a"], "");
    let mut p = Proc::spawn(&rig.config);
    let addr = p.addr();
    let stopped = Stopped::stop(thread_named(p.pid(), "anvil-site-log"));
    let rotated = rotate(&rig.log("a"));
    let asked = Instant::now();
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    let took = asked.elapsed();
    assert_eq!(code, 1, "{answer}");
    assert_eq!(
        answer,
        serde_json::json!({
            "ok": false,
            "error": "1 of 1 log files were not reopened",
            "files": [{
                "file": rig.log("a").display().to_string(),
                "result": "pending",
                "error": "the writer is still busy (a slow write or a slow open); it switches \
                          when that returns",
                "dropped": 0,
                "write_errors": 0,
            }],
        })
    );
    assert!(took >= REOPEN_WAIT, "answered after {took:?}");
    assert!(took < 2 * REOPEN_WAIT, "answered after {took:?}");
    // Requests are answered all the same, and a reload is not held up.
    assert_eq!(get(&addr, "a.test", "/one"), (200, "a".to_string()));
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 0, "{said}");
    assert!(!rig.log("a").exists());
    // The writer runs again: it opens the new file by itself, before the line it held.
    drop(stopped);
    appears(&rig.log("a"));
    assert_eq!(file_lines(&rig.log("a"), 1).len(), 1);
    assert_eq!(paths_in(&rig.log("a")), ["/one"]);
    assert_eq!(text_of(&rotated), "");
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 0, "{answer}");
    let (status, _) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
}

/// The body of the two confined reopen tests. A process confined with Landlock in
/// enforce, and seccomp where the kernel offers it, reopens its files: `open_file` runs
/// on a writer thread under both, makes the new file (`MakeReg`) and opens it for
/// appending (`WriteFile`) beneath the directory handle taken before confinement, and
/// `still_in_place` looks at the directory's path. A refused file is refused in the same
/// way as before confinement, and the process is neither killed nor stopped by it.
/// As root (`root`), the files and the directory belong to root, whose capabilities
/// were dropped: plain owner mode bits must be enough, and a file that belongs to
/// another user is refused.
/// Regression: a reopen refused with EACCES, or the process killed by SIGSYS, because
/// the open needs a Landlock right or a system call the sandbox does not allow; a
/// start that needs `CAP_DAC_OVERRIDE` for what a later reopen must do without it.
#[cfg(target_os = "linux")]
fn reopen_confined(root: bool) {
    let rig = Rig::new();
    rig.write(true, "mode = \"enforce\"\n");
    let mut p = Proc::spawn(&rig.config);
    let landlock = p.wait_err("sandbox: Landlock applied");
    assert!(landlock.contains("1 access log directories"), "{landlock}");
    let seccomp = match anvil_sandbox::detect().seccomp.reason() {
        None => {
            p.wait_err("sandbox: seccomp applied");
            true
        }
        Some(why) => {
            // An emulator can refuse seccomp; the process must say so, with the reason.
            let line = p.wait_err("sandbox: seccomp skipped");
            assert!(line.contains(&why), "{line}");
            eprintln!(
                "reopen_confined: seccomp is refused here ({why}): this was the weaker \
                 run, Landlock only, and proves nothing about the system call list"
            );
            false
        }
    };
    let addr = p.addr();
    assert!(
        !p.seen.iter().any(|l| {
            l.contains("Landlock skipped")
                || (l.contains("Landlock applied in part") && !newer_kernel(l))
                || l.contains("Landlock applied but unverified")
        }),
        "{:?}",
        p.seen
    );
    if root {
        assert!(
            p.seen.iter().any(|l| l.contains("runs as root (uid 0)")),
            "{:?}",
            p.seen
        );
    }
    assert!(assert_confined(p.pid(), seccomp) > 1);
    assert_eq!(get(&addr, "a.test", "/first"), (200, "a".to_string()));
    assert_eq!(file_lines(&rig.log("a"), 1).len(), 1);
    // Rotated: the confined writer makes the new file and writes to it.
    let rotated = rotate(&rig.log("a"));
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 0, "{answer}\n{}", p.seen.join("\n"));
    assert_eq!(results(&answer), all_reopened(&rig), "{answer}");
    assert_eq!(get(&addr, "a.test", "/second"), (200, "a".to_string()));
    assert_eq!(file_lines(&rig.log("a"), 1).len(), 1);
    assert_eq!(paths_in(&rig.log("a")), ["/second"]);
    assert_eq!(paths_in(&rotated), ["/first"]);
    assert_modes(&rig);
    // An existing file, as logrotate's `create` leaves it, is opened as well.
    let rotated_b = rotate(&rig.log("b"));
    std::fs::write(rig.log("b"), "").unwrap();
    std::fs::set_permissions(rig.log("b"), std::fs::Permissions::from_mode(0o640)).unwrap();
    // And one that must be refused: a link out of the directory, or as root a file of
    // another user.
    let rotated_c = rotate(&rig.log("c"));
    let outside = rig.logs.with_file_name("outside.log");
    std::fs::write(&outside, "").unwrap();
    if root {
        std::fs::write(rig.log("c"), "").unwrap();
        std::fs::set_permissions(rig.log("c"), std::fs::Permissions::from_mode(0o640)).unwrap();
        std::os::unix::fs::chown(rig.log("c"), Some(1000), Some(1000)).unwrap();
    } else {
        std::os::unix::fs::symlink(&outside, rig.log("c")).unwrap();
    }
    let (code, answer) = reopen_logs(&rig.socket, &[]);
    assert_eq!(code, 1, "{answer}");
    let mut want = all_reopened(&rig);
    want[2].1 = "failed".to_string();
    assert_eq!(results(&answer), want, "{answer}");
    let why = answer["files"][2]["error"].as_str().unwrap();
    let reason = if root { "uid 0" } else { "symbolic link" };
    assert!(why.contains(reason), "{why}");
    assert_eq!(get(&addr, "b.test", "/third"), (200, "b".to_string()));
    assert_eq!(get(&addr, "c.test", "/fourth"), (200, "c".to_string()));
    assert_eq!(file_lines(&rig.log("b"), 1).len(), 1);
    assert_eq!(file_lines(&rotated_c, 1).len(), 1);
    assert_eq!(text_of(&rotated_b), "");
    assert_eq!(text_of(&outside), "");
    // Still confined, every thread, the writers that opened included.
    assert!(assert_confined(p.pid(), seccomp) > 1);
    let (status, _) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    assert_eq!(paths_in(&rig.log("b")), ["/third"]);
    assert_eq!(paths_in(&rotated_c), ["/fourth"]);
    assert!(
        !p.seen.iter().any(|l| l.contains("not fully written")),
        "{:?}",
        p.seen
    );
}

/// `reopen-logs` on a confined process (`reopen_confined`), as the user the tests run as.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn reopen_works_once_confined() {
    #[cfg(target_os = "linux")]
    reopen_confined(false);
}

/// `reopen-logs` on a confined process started by root (`reopen_confined`): the log
/// directory and its files belong to root, and after the capability drop a process of
/// uid 0 has no `CAP_DAC_OVERRIDE` left to open them with.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
#[cfg_attr(
    target_os = "linux",
    ignore = "needs root: LINUX_ROOT=1 linux-test.sh ... --test site_logs_run -- --include-ignored"
)]
fn reopen_works_as_root_after_capabilities_are_dropped() {
    #[cfg(target_os = "linux")]
    {
        assert!(
            nix::unistd::geteuid().is_root(),
            "run as root (LINUX_ROOT=1); as any other user this proves nothing"
        );
        reopen_confined(true);
    }
}

/// The body of the two confined reload tests. A process confined with Landlock in
/// enforce (and seccomp where the kernel offers it) takes a reload that adds files: a
/// writer thread started after confinement makes the new file beneath the directory
/// handle and writes to it, with the grant made at start and no other. A new file that
/// is refused (a wider mode, or as root another user's) refuses the reload, and the
/// files in use go on.
/// Regression: a new writer that cannot open under the sandbox, or a process killed by
/// SIGSYS for starting a thread or opening a file at a reload.
#[cfg(target_os = "linux")]
fn reload_confined(root: bool) {
    let rig = Rig::new();
    rig.write_sites(&["a"], "mode = \"enforce\"\n");
    let mut p = Proc::spawn(&rig.config);
    let landlock = p.wait_err("sandbox: Landlock applied");
    assert!(landlock.contains("1 access log directories"), "{landlock}");
    let seccomp = anvil_sandbox::detect().seccomp.reason().is_none();
    let addr = p.addr();
    assert!(assert_confined(p.pid(), seccomp) > 1);
    assert_eq!(get(&addr, "a.test", "/one"), (200, "a".to_string()));
    // Refused first: `c.log` exists and may not be used.
    let mode = if root { 0o640 } else { 0o644 };
    std::fs::write(rig.log("c"), "").unwrap();
    std::fs::set_permissions(rig.log("c"), std::fs::Permissions::from_mode(mode)).unwrap();
    if root {
        std::os::unix::fs::chown(rig.log("c"), Some(1000), Some(1000)).unwrap();
    }
    rig.write_sites(&["a", "c"], "mode = \"enforce\"\n");
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 1, "{said}");
    // Root without capabilities cannot even open another user's 0640 file.
    let reason = if root { "uid 0" } else { "wider than 0640" };
    assert!(said.contains("c.log") && said.contains(reason), "{said}");
    assert_eq!(get(&addr, "c.test", "/refused"), (200, "c".to_string()));
    assert_eq!(text_of(&rig.log("c")), "");
    // Applied: `b.log` is made by the confined writer, `a.log` stays open.
    std::fs::remove_file(rig.log("c")).unwrap();
    rig.write_sites(&["a", "b", "c"], "mode = \"enforce\"\n");
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 0, "{said}\n{}", p.seen.join("\n"));
    assert_eq!(get(&addr, "a.test", "/two"), (200, "a".to_string()));
    assert_eq!(get(&addr, "b.test", "/three"), (200, "b".to_string()));
    assert_eq!(get(&addr, "c.test", "/four"), (200, "c".to_string()));
    assert_eq!(file_lines(&rig.log("b"), 1).len(), 1);
    assert_eq!(file_lines(&rig.log("c"), 1).len(), 1);
    assert_modes(&rig);
    assert!(assert_confined(p.pid(), seccomp) > 1);
    let (status, _) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    assert_eq!(paths_in(&rig.log("a")), ["/one", "/two"]);
    assert_eq!(paths_in(&rig.log("b")), ["/three"]);
    assert_eq!(paths_in(&rig.log("c")), ["/four"]);
}

/// A reload adds files to a confined process (`reload_confined`).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn reload_adds_files_once_confined() {
    #[cfg(target_os = "linux")]
    reload_confined(false);
}

/// The same for a process started by root, after its capabilities were dropped.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
#[cfg_attr(
    target_os = "linux",
    ignore = "needs root: LINUX_ROOT=1 linux-test.sh ... --test site_logs_run -- --include-ignored"
)]
fn reload_adds_files_as_root_after_capabilities_are_dropped() {
    #[cfg(target_os = "linux")]
    {
        assert!(
            nix::unistd::geteuid().is_root(),
            "run as root (LINUX_ROOT=1); as any other user this proves nothing"
        );
        reload_confined(true);
    }
}

/// Root could write into a log directory of any owner while it has `CAP_DAC_OVERRIDE`,
/// and could not once the capabilities are dropped. So the start refuses a log
/// directory that is not owned by the user anvil runs as, root included, and says whose
/// it is.
/// Regression: the start accepted, with files made by a capability that every later
/// reopen lacks.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
#[cfg_attr(
    target_os = "linux",
    ignore = "needs root: LINUX_ROOT=1 linux-test.sh ... --test site_logs_run -- --include-ignored"
)]
fn start_refuses_a_log_directory_owned_by_another_user() {
    #[cfg(target_os = "linux")]
    {
        assert!(
            nix::unistd::geteuid().is_root(),
            "run as root (LINUX_ROOT=1); as any other user this proves nothing"
        );
        let rig = Rig::new();
        rig.write(true, "");
        std::os::unix::fs::chown(&rig.logs, Some(1000), Some(1000)).unwrap();
        let mut p = Proc::spawn(&rig.config);
        let (status, stdout) = p.exit();
        assert!(!status.success(), "{:?}", p.seen);
        let refusal = format!(
            "error: log directory {} is not owned by the user anvil runs as: chown it to \
             that user (it is owned by uid 1000 with mode 0750; anvil runs as uid 0)",
            rig.logs.display()
        );
        assert!(p.seen.contains(&refusal), "{:?}", p.seen);
        assert_eq!(stdout, Vec::<String>::new());
        // Nothing was made in it.
        assert_eq!(std::fs::read_dir(&rig.logs).unwrap().count(), 0);
    }
}

/// `LOG_DRAIN_WAIT` in `server.rs`.
const EXIT_LIMIT: Duration = Duration::from_secs(5);
/// `SHUTDOWN_MARGIN` in `site_log.rs`, plus what a loaded machine may add.
const EXIT_SLACK: Duration = Duration::from_secs(4);

/// A running `anvil run` whose stderr nobody reads once it has started. Killed when
/// dropped.
struct Unread {
    child: Child,
    stderr: BufReader<std::io::PipeReader>,
    /// The test's own end for writing to the same pipe.
    writer: std::io::PipeWriter,
    /// The address of the listener `http`.
    addr: String,
}

impl Unread {
    /// Everything left on stderr, once the process has ended: the test's own end for
    /// writing is closed first.
    fn stderr_to_end(&mut self, into: &mut String) {
        drop(std::mem::replace(
            &mut self.writer,
            std::io::pipe().unwrap().1,
        ));
        self.stderr.read_to_string(into).unwrap();
    }
}

impl Drop for Unread {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

/// Starts `anvil run` on a rig whose config also has a `[trusted_proxies]` list that
/// trusts every address, so that each reload writes one warning to stderr. Returns once
/// the listener and the admin socket are announced and one reload was answered.
fn spawn_unread(rig: &Rig) -> Unread {
    spawn_unread_with(rig, Stdio::null())
}

/// As `spawn_unread`, with the child's stdout given.
fn spawn_unread_with(rig: &Rig, stdout: Stdio) -> Unread {
    let mut unread = spawn_unread_on(rig, stdout, "");
    reload_and_read_its_warning(&mut unread, &rig.socket);
    unread
}

/// As `spawn_unread_with`, with `more` appended to the config and no reload asked for.
fn spawn_unread_on(rig: &Rig, stdout: Stdio, more: &str) -> Unread {
    rig.write(true, "");
    let mut text = text_of(&rig.config);
    text.push_str(
        "\n[lists.proxies]\nfile = \"proxies.txt\"\nkind = \"cidr\"\n\n\
         [trusted_proxies.edge]\nlist = \"proxies\"\nheader = \"X-Real\"\n",
    );
    text.push_str(more);
    std::fs::write(&rig.config, text).unwrap();
    std::fs::write(rig.config.with_file_name("proxies.txt"), "0.0.0.0/0\n").unwrap();
    let (reader, writer) = std::io::pipe().unwrap();
    let mut c = Command::new(BIN);
    c.arg("run")
        .arg(&rig.config)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(Stdio::from(writer.try_clone().unwrap()));
    for v in ["LISTEN_PID", "LISTEN_FDS", "NOTIFY_SOCKET"] {
        c.env_remove(v);
    }
    let child = ports::spawn(&mut c).unwrap();
    // The command holds a write end of its own until it is gone.
    drop(c);
    let mut unread = Unread {
        child,
        stderr: BufReader::new(reader),
        writer,
        addr: String::new(),
    };
    // Read on a thread of its own: a start that says nothing fails here instead of
    // hanging. The thread hands the pipe back once it has seen both lines.
    let mut stderr = std::mem::replace(
        &mut unread.stderr,
        BufReader::new(std::io::pipe().unwrap().0),
    );
    let (seen, started) = channel();
    std::thread::spawn(move || {
        let (mut socket, mut listener) = (false, String::new());
        let mut line = String::new();
        while !socket || listener.is_empty() {
            line.clear();
            if stderr.read_line(&mut line).unwrap_or(0) == 0 {
                return;
            }
            socket |= line.contains("anvil: admin socket on");
            if let Some(addr) = line.strip_prefix("anvil: listener \"http\" on ") {
                listener = addr.trim().to_string();
            }
        }
        let _ = seen.send((stderr, listener));
    });
    (unread.stderr, unread.addr) = started
        .recv_timeout(WAIT)
        .expect("anvil did not announce its listener and admin socket");
    unread
}

/// A reload that warns, and its warning read from `p`'s stderr: it is written by a thread
/// of its own, after the answer may already be there.
fn reload_and_read_its_warning(p: &mut Unread, socket: &Path) {
    let (code, said) = reload(socket);
    assert_eq!(code, 0, "{said}");
    let mut line = String::new();
    while !line.contains("every address in it may set its own client address") {
        line.clear();
        assert_ne!(p.stderr.read_line(&mut line).unwrap(), 0, "no warning");
    }
}

/// Asks for a reload over the admin socket and returns the connection, without waiting
/// for the answer.
fn ask_reload(socket: &Path) -> UnixStream {
    let mut admin = UnixStream::connect(socket).unwrap();
    admin.write_all(b"{\"cmd\":\"reload\"}\n").unwrap();
    admin
}

/// Fills the pipe to the last byte. The writer is left blocking again, as the child has it
/// (the two share the flag).
fn fill(writer: &std::io::PipeWriter) {
    use nix::fcntl::{FcntlArg, OFlag, fcntl};
    let was = OFlag::from_bits_retain(fcntl(writer, FcntlArg::F_GETFL).unwrap());
    fcntl(writer, FcntlArg::F_SETFL(was | OFlag::O_NONBLOCK)).unwrap();
    for chunk in [4096, 1] {
        let bytes = vec![b'x'; chunk];
        let mut to = writer;
        let full = loop {
            if let Err(e) = to.write(&bytes) {
                break e;
            }
        };
        assert_eq!(full.kind(), std::io::ErrorKind::WouldBlock, "{full}");
    }
    fcntl(writer, FcntlArg::F_SETFL(was)).unwrap();
}

/// SIGTERM, then the exit code and how long the exit took. Fails when the process is still
/// there after `WAIT`.
fn terminate_unread(p: &mut Unread) -> (Option<i32>, Duration) {
    let asked = Instant::now();
    sigterm(p.child.id());
    loop {
        if let Some(status) = p.child.try_wait().unwrap() {
            return (status.code(), asked.elapsed());
        }
        assert!(
            asked.elapsed() < WAIT,
            "anvil did not exit {WAIT:?} after SIGTERM"
        );
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Stderr is a full pipe nobody reads, a thread is stuck writing a warning to it (holding
/// std's lock on stderr) and a reload is stuck reading, so that the exit cuts work off and
/// has a line to say about it: the exit still ends at its limit.
/// Regression: the cut-off line written by the exiting thread itself, which then waits for
/// that lock for ever.
#[test]
fn a_full_stderr_does_not_hold_the_exit() {
    let rig = Rig::new();
    let mut p = spawn_unread(&rig);
    fill(&p.writer);
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 0, "{said}");
    let _held = stick_a_reload(&rig);
    let (code, took) = terminate_unread(&mut p);
    assert_eq!(code, Some(0));
    assert!(
        took >= EXIT_LIMIT,
        "exited after {took:?}: the stuck reload was not waited for"
    );
    assert!(took < EXIT_LIMIT + EXIT_SLACK, "exited after {took:?}");
}

/// Replaces the list file with a FIFO and asks for a reload, which then waits for ever to
/// read it for as long as the two ends returned are held.
fn stick_a_reload(rig: &Rig) -> (std::fs::File, UnixStream) {
    use std::os::unix::fs::OpenOptionsExt;
    let list = rig.config.with_file_name("proxies.txt");
    std::fs::remove_file(&list).unwrap();
    nix::unistd::mkfifo(&list, nix::sys::stat::Mode::from_bits_truncate(0o644)).unwrap();
    let admin = ask_reload(&rig.socket);
    // Opening the FIFO to write succeeds once the reload has it open to read. Held open
    // and never written, it keeps the reload's read waiting for ever.
    let end = Instant::now() + WAIT;
    loop {
        let open = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::fcntl::OFlag::O_NONBLOCK.bits())
            .open(&list);
        match open {
            Ok(held) => return (held, admin),
            Err(e) => assert!(Instant::now() < end, "the reload never read the list: {e}"),
        }
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// The reader of stderr is gone and a reload is stuck (its list file was replaced by a
/// FIFO that nothing writes to), so the exit cuts work off and cannot say so: the exit
/// code stays what it was.
/// Regression: the cut-off line written with `eprintln!`, which panics on EPIPE, so that
/// an orderly exit answers 101.
#[test]
fn a_closed_stderr_does_not_change_the_exit_code() {
    let rig = Rig::new();
    let mut p = spawn_unread(&rig);
    // Both ends for the test are replaced: no reader of the pipe is left.
    let (reader, writer) = std::io::pipe().unwrap();
    p.stderr = BufReader::new(reader);
    p.writer = writer;
    let _held = stick_a_reload(&rig);
    let (code, took) = terminate_unread(&mut p);
    assert_eq!(code, Some(0));
    assert!(
        took >= EXIT_LIMIT,
        "exited after {took:?}: the stuck reload was not waited for"
    );
    assert!(took < EXIT_LIMIT + EXIT_SLACK, "exited after {took:?}");
}

/// Starts `anvil run` with a stdout that is a full pipe nobody reads and leaves one line
/// for it (the admin line of a reload), so that the shutdown step cannot write stdout and
/// has a line to say about it. The pipe's ends are returned to be kept open.
fn spawn_with_stuck_stdout(rig: &Rig) -> (Unread, std::io::PipeReader, std::io::PipeWriter) {
    let (reader, writer) = std::io::pipe().unwrap();
    let mut p = spawn_unread_with(rig, Stdio::from(writer.try_clone().unwrap()));
    fill(&writer);
    reload_and_read_its_warning(&mut p, &rig.socket);
    (p, reader, writer)
}

/// Stdout and stderr are both full pipes nobody reads: the line that says stdout was not
/// fully written may not hold the exit.
/// Regression: that line written with `eprintln!` on the exiting thread, which then waits
/// for ever for room on stderr.
#[test]
fn a_full_stderr_does_not_hold_the_stdout_drain_line() {
    let rig = Rig::new();
    let (mut p, _reader, _writer) = spawn_with_stuck_stdout(&rig);
    fill(&p.writer);
    let (code, took) = terminate_unread(&mut p);
    assert_eq!(code, Some(0));
    assert!(
        took >= EXIT_LIMIT,
        "exited after {took:?}: stdout was not waited for, so the line was never reached"
    );
    assert!(took < EXIT_LIMIT + EXIT_SLACK, "exited after {took:?}");
}

/// The reader of stderr is gone and stdout cannot be written: the exit code stays what it
/// was.
/// Regression: the line written with `eprintln!`, which panics on EPIPE, so that an
/// orderly exit answers 101.
#[test]
fn a_closed_stderr_at_the_stdout_drain_line_does_not_change_the_exit_code() {
    let rig = Rig::new();
    let (mut p, _reader, _writer) = spawn_with_stuck_stdout(&rig);
    // Both ends for the test are replaced: no reader of the pipe is left.
    let (reader, writer) = std::io::pipe().unwrap();
    p.stderr = BufReader::new(reader);
    p.writer = writer;
    let (code, took) = terminate_unread(&mut p);
    assert_eq!(code, Some(0));
    assert!(
        took >= EXIT_LIMIT,
        "exited after {took:?}: stdout was not waited for, so the line was never reached"
    );
    assert!(took < EXIT_LIMIT + EXIT_SLACK, "exited after {took:?}");
}

/// Review Focus 5: a binary upgrade has two processes appending to one file. Requests
/// before, while and after the new process takes over are each one whole line in it.
/// The lines are long, so that a line written in pieces would be torn by the other
/// process's.
/// Regression: a line written by more than one `write`, a new process that truncates or
/// replaces the file, or an old one that exits without writing what it queued.
#[test]
fn upgrade_keeps_lines_whole() {
    const CLIENTS: usize = 8;
    const BEFORE: usize = 20;
    let rig = Rig::new();
    rig.write(true, "");
    // The new process takes over the old one's listening socket, by name and bind: a
    // port of its own, not 0.
    let text = text_of(&rig.config).replace(
        "bind = [\"127.0.0.1:0\"]",
        &format!("bind = [\"127.0.0.1:{}\"]", ports::free_port()),
    );
    std::fs::write(&rig.config, text).unwrap();
    let mut old = Proc::spawn(&rig.config);
    let addr = old.addr();
    let pad = "p".repeat(3000);
    let mut sent = Vec::new();
    let mut ask = |name: String| {
        let path = format!("/{name}/{pad}");
        assert_eq!(get(&addr, "a.test", &path), (200, "a".to_string()));
        sent.push(path);
    };
    for n in 0..BEFORE {
        ask(format!("before-{n}"));
    }
    let stop = Arc::new(AtomicBool::new(false));
    let answered = Arc::new(AtomicUsize::new(0));
    let clients: Vec<_> = (0..CLIENTS)
        .map(|id| {
            let (addr, pad) = (addr.clone(), pad.clone());
            let (stop, answered) = (stop.clone(), answered.clone());
            std::thread::spawn(move || {
                let mut sent = Vec::new();
                for n in 0.. {
                    if stop.load(Ordering::SeqCst) {
                        break;
                    }
                    let path = format!("/during-{id}-{n}/{pad}");
                    assert_eq!(get(&addr, "a.test", &path), (200, "a".to_string()));
                    sent.push(path);
                    answered.fetch_add(1, Ordering::SeqCst);
                }
                sent
            })
        })
        .collect();
    let answered_reaches = |n: usize| {
        let end = Instant::now() + WAIT;
        while answered.load(Ordering::SeqCst) < n {
            assert!(Instant::now() < end, "the clients stopped at {answered:?}");
            std::thread::sleep(Duration::from_millis(5));
        }
    };
    answered_reaches(50);
    let mut new = Proc::upgrade(&rig.config, &rig.socket);
    new.wait_err("anvil: admin socket on");
    // The old one drains and exits.
    let (status, _) = old.exit();
    assert!(status.success(), "{status:?}\n{}", old.seen.join("\n"));
    answered_reaches(answered.load(Ordering::SeqCst) + 50);
    stop.store(true, Ordering::SeqCst);
    for client in clients {
        sent.extend(client.join().unwrap());
    }
    for n in 0..BEFORE {
        let path = format!("/after-{n}/{pad}");
        assert_eq!(get(&addr, "a.test", &path), (200, "a".to_string()));
        sent.push(path);
    }
    let (status, _) = new.terminate();
    assert!(status.success(), "{status:?}\n{}", new.seen.join("\n"));
    for p in [&old, &new] {
        assert!(
            !p.seen.iter().any(|l| l.contains("not fully written")),
            "{:?}",
            p.seen
        );
    }
    // Every line is parsed: a torn or glued one fails here. A blank one is allowed: the
    // new process reads where the file ends while the old one writes to it.
    let mut got: Vec<String> = text_of(&rig.log("a"))
        .lines()
        .filter(|line| !line.is_empty())
        .map(|line| {
            let line: Value = serde_json::from_str(line).expect("every line is whole");
            line["path"].as_str().unwrap().to_string()
        })
        .collect();
    got.sort();
    sent.sort();
    assert_eq!(got.len(), sent.len());
    assert!(got == sent, "a line is missing, doubled or changed");
}

/// [security] A link on the written log path that another user owns, in a directory only
/// root writes: it stops the start, and `validate` says so. The same link owned by root
/// starts.
/// Regression: links followed without a look at who owns them.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
#[cfg_attr(
    target_os = "linux",
    ignore = "needs root: LINUX_ROOT=1 linux-test.sh ... --test site_logs_run -- --include-ignored"
)]
fn start_refuses_a_log_link_owned_by_another_user() {
    #[cfg(target_os = "linux")]
    {
        assert!(
            nix::unistd::geteuid().is_root(),
            "run as root (LINUX_ROOT=1); as any other user this proves nothing"
        );
        let rig = Rig::new();
        rig.write(true, "");
        let link = rig.logs.with_file_name("link");
        std::os::unix::fs::symlink(&rig.logs, &link).unwrap();
        let text = text_of(&rig.config).replace(
            &format!("{}/", rig.logs.display()),
            &format!("{}/", link.display()),
        );
        std::fs::write(&rig.config, text).unwrap();
        std::os::unix::fs::lchown(&link, Some(1000), Some(1000)).unwrap();
        let why = format!(
            "log directory path {0}: {0} is a symbolic link owned by uid 1000, neither \
             root nor the user anvil runs as",
            link.display()
        );
        let checked = Command::new(BIN)
            .arg("validate")
            .arg(&rig.config)
            .output()
            .unwrap();
        let said = String::from_utf8_lossy(&checked.stderr);
        assert!(said.contains(&why), "{said}");
        let mut p = Proc::spawn(&rig.config);
        let (status, _) = p.exit();
        assert!(!status.success(), "{:?}", p.seen);
        assert!(p.seen.iter().any(|l| l.contains(&why)), "{:?}", p.seen);
        assert_eq!(std::fs::read_dir(&rig.logs).unwrap().count(), 0);
        // Root's link: the start goes through it.
        std::os::unix::fs::lchown(&link, Some(0), Some(0)).unwrap();
        let mut p = Proc::spawn(&rig.config);
        let addr = p.addr();
        assert_eq!(get(&addr, "a.test", "/"), (200, "a".to_string()));
        assert_eq!(file_lines(&rig.log("a"), 1).len(), 1);
    }
}

/// An upgrade whose log file is rotated while the new process waits for the old one: the
/// new process has opened the file, the old one (stopped) has not committed, and the
/// rename happens in between. Once the new process has taken over it opens the file at
/// the path again, with an admin socket in its config and without one; a file it cannot
/// open again (here a link planted at the path) is named in a warning.
/// Regression: the new process writing into the renamed file until the next rotation,
/// which with `compress` loses those lines and says nothing.
#[test]
fn upgrade_reopens_a_file_rotated_before_the_commit() {
    for (socket, planted) in [(true, false), (false, false), (true, true)] {
        let rig = Rig::new();
        // The old process logs site `a`; the new one `a` and `b`, so that `b.log` shows
        // that the new one has opened its files (in name order).
        rig.write_sites(&["a"], "");
        let text = text_of(&rig.config).replace(
            "bind = [\"127.0.0.1:0\"]",
            &format!("bind = [\"127.0.0.1:{}\"]", ports::free_port()),
        );
        std::fs::write(&rig.config, text).unwrap();
        let mut old = Proc::spawn(&rig.config);
        let addr = old.addr();
        assert_eq!(get(&addr, "a.test", "/before"), (200, "a".to_string()));
        file_lines(&rig.log("a"), 1);

        let next = rig.config.with_file_name("next.toml");
        let mut text = text_of(&rig.config).replace(
            "[sites.b]\n",
            &format!(
                "[sites.b]\naccess_log = {{ file = {:?} }}\n",
                rig.log("b").display().to_string()
            ),
        );
        if !socket {
            let line = format!("admin_socket = {:?}\n", rig.socket.display().to_string());
            assert!(text.contains(&line));
            text = text.replace(&line, "");
        }
        std::fs::write(&next, text).unwrap();

        signal(old.pid(), Signal::SIGSTOP);
        let mut new = Proc::upgrade(&next, &rig.socket);
        appears(&rig.log("b"));
        let rotated = rotate(&rig.log("a"));
        if planted {
            std::os::unix::fs::symlink(&rotated, rig.log("a")).unwrap();
        }
        signal(old.pid(), Signal::SIGCONT);

        new.wait_err("anvil: listener");
        if planted {
            let said = new.wait_err("not reopened after the upgrade (failed)");
            assert!(said.contains(&rig.log("a").display().to_string()), "{said}");
        } else {
            appears(&rig.log("a"));
            assert_eq!(get(&addr, "a.test", "/after"), (200, "a".to_string()));
            assert_eq!(file_lines(&rig.log("a"), 1)[0]["path"], "/after");
            assert_eq!(paths_in(&rotated), ["/before"]);
        }
        let (status, _) = old.exit();
        assert!(status.success(), "{status:?}\n{}", old.seen.join("\n"));
        let (status, _) = new.terminate();
        assert!(status.success(), "{status:?}\n{}", new.seen.join("\n"));
    }
}

/// A file left ending inside a line (a full disk, then a stop): the first line after the
/// restart is a line of its own.
/// Regression: the fragment and the next accepted line glued into one that cannot be read.
#[test]
fn a_restart_does_not_glue_a_line_to_a_fragment() {
    let rig = Rig::new();
    rig.write(true, "");
    std::fs::write(rig.log("a"), "{\"ts\":\"cut").unwrap();
    std::fs::set_permissions(rig.log("a"), std::fs::Permissions::from_mode(0o640)).unwrap();
    let mut p = Proc::spawn(&rig.config);
    let addr = p.addr();
    assert_eq!(get(&addr, "a.test", "/first"), (200, "a".to_string()));
    let (status, _) = p.terminate();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
    let text = text_of(&rig.log("a"));
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(lines.len(), 2, "{text}");
    assert_eq!(lines[0], "{\"ts\":\"cut");
    let line: Value = serde_json::from_str(lines[1]).expect("the accepted line parses");
    assert_eq!(line["path"], "/first");
}

/// Sends one admin request and returns the answer, which must come within `WAIT`.
fn answered(socket: &Path, request: &str) -> Value {
    let mut admin = ports::locked(|| UnixStream::connect(socket)).unwrap();
    admin.set_read_timeout(Some(WAIT)).unwrap();
    writeln!(admin, "{request}").unwrap();
    let mut text = String::new();
    admin
        .read_to_string(&mut text)
        .unwrap_or_else(|e| panic!("{request} was not answered: {e}"));
    serde_json::from_str(&text).expect("an admin answer is JSON")
}

/// Stderr is a full pipe nobody reads and every reload has a warning to write: the reload
/// answers all the same, `reload-map` too, and `reopen-logs` after them answers ok.
/// Regression: the warning written while the reload lock is held, so that the reload
/// never answers and no log file can be reopened for as long as stderr stays full.
#[test]
fn a_full_stderr_does_not_hold_a_reload_that_warns() {
    let rig = Rig::new();
    let p = spawn_unread(&rig);
    fill(&p.writer);
    // More than there may be warnings waiting for stderr.
    for _ in 0..6 {
        for request in [
            "{\"cmd\":\"reload\"}",
            "{\"cmd\":\"reload-map\",\"list\":\"proxies\"}",
        ] {
            let answer = answered(&rig.socket, request);
            assert_eq!(answer["ok"], true, "{request}: {answer}");
            assert!(answer.to_string().contains("warning: "), "{answer}");
        }
    }
    let answer = answered(&rig.socket, "{\"cmd\":\"reopen-logs\"}");
    assert_eq!(answer["ok"], true, "{answer}");
}

/// A TLS listener over a certificate store that holds one good certificate, a directory
/// that is not one (an error at each reload) and a stray file (a warning).
fn tls_with_a_bad_certificate_directory(rig: &Rig) -> String {
    let store = rig.config.parent().unwrap().with_file_name("certs");
    let good = store.join("good.test");
    std::fs::create_dir_all(&good).unwrap();
    let pair = rcgen::generate_simple_self_signed(vec!["good.test".to_string()]).unwrap();
    std::fs::write(good.join("fullchain.pem"), pair.cert.pem()).unwrap();
    std::fs::write(good.join("privkey.pem"), pair.signing_key.serialize_pem()).unwrap();
    let key = good.join("privkey.pem");
    std::fs::set_permissions(key, std::fs::Permissions::from_mode(0o600)).unwrap();
    std::fs::create_dir(store.join("broken.test")).unwrap();
    std::fs::write(store.join("README"), "notes").unwrap();
    format!(
        "\n[tls]\ncert_dir = {:?}\n\n[[listeners]]\nname = \"https\"\n\
         bind = [\"127.0.0.1:0\"]\ntls = \"auto\"\ndefault_site = \"a\"\n",
        store.display().to_string()
    )
}

/// Stderr lines of `p`, up to and with the one that holds `last`.
fn lines_until(p: &mut Unread, last: &str) -> Vec<String> {
    let mut lines = Vec::new();
    loop {
        let mut line = String::new();
        assert_ne!(p.stderr.read_line(&mut line).unwrap(), 0, "no {last:?}");
        let done = line.contains(last);
        lines.push(line);
        if done {
            return lines;
        }
    }
}

/// A certificate directory a reload cannot load is logged once, at its level and with its
/// fields, before the warnings that follow it. With stderr full the reload answers all the
/// same, the answer names the directory, and `reopen-logs` after it answers ok.
/// Regression: those lines written while the reload lock is held.
#[test]
fn a_full_stderr_does_not_hold_a_reload_with_a_bad_certificate_directory() {
    let rig = Rig::new();
    let more = tls_with_a_bad_certificate_directory(&rig);
    let mut p = spawn_unread_on(&rig, Stdio::null(), &more);
    let (code, said) = reload(&rig.socket);
    assert_eq!(code, 3, "{said}");
    let mut lines = lines_until(&mut p, "every address in it may set its own client address");
    // The second listener's line, when the start's two were not both read yet.
    lines.retain(|l| !l.starts_with("anvil: listener"));
    assert_eq!(lines.len(), 3, "{lines:?}");
    let has = |level: &str, text: &str, dir: &str| {
        let found = lines[..2].iter().filter(|l| {
            l.contains(level)
                && l.contains(&format!("anvil::runtime: {text} dir="))
                && l.contains(dir)
                && l.contains("reason=")
        });
        assert_eq!(found.count(), 1, "{level} {text}: {lines:?}");
    };
    has(
        " WARN ",
        "not a certificate directory; skipped",
        "certs/README",
    );
    has(
        " ERROR ",
        "certificate directory failed to load; not served, its names get another \
         certificate that covers them or the default certificate",
        "certs/broken.test",
    );
    fill(&p.writer);
    // More than there may be warnings waiting for stderr.
    for _ in 0..6 {
        let answer = answered(&rig.socket, "{\"cmd\":\"reload\"}");
        assert_eq!(answer["ok"], true, "{answer}");
        assert!(answer.to_string().contains("error: "), "{answer}");
        assert!(answer.to_string().contains("broken.test"), "{answer}");
    }
    let answer = answered(&rig.socket, "{\"cmd\":\"reopen-logs\"}");
    assert_eq!(answer["ok"], true, "{answer}");
}

/// Gives the site `a` the answer `a<n>`, sends SIGHUP and waits until it is served: the
/// `n`th reload asked for that way has then applied. From 1 on.
fn sighup_and_wait(p: &Unread, rig: &Rig, n: usize) {
    let answer = |n: usize| match n {
        0 => "body = \"a\"".to_string(),
        n => format!("body = \"a{n}\""),
    };
    let text = text_of(&rig.config);
    assert!(text.contains(&answer(n - 1)), "{text}");
    std::fs::write(&rig.config, text.replace(&answer(n - 1), &answer(n))).unwrap();
    signal(p.child.id(), Signal::SIGHUP);
    let end = Instant::now() + WAIT;
    while get(&p.addr, "x.test", "/").1 != format!("a{n}") {
        assert!(Instant::now() < end, "SIGHUP {n} did not reload");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// Stderr is a full pipe nobody reads and SIGHUP has reloaded `hups` times, each with a
/// warning to write when `warns`: every one of them applied, and SIGTERM still ends the
/// process in order, within its limit.
/// Regression: the outcome of a SIGHUP reload written by the main task, which then polls
/// neither the next SIGHUP nor SIGTERM.
fn sighup_with_a_full_stderr(hups: usize, warns: bool) {
    let rig = Rig::new();
    let mut p = spawn_unread(&rig);
    if !warns {
        let list = rig.config.with_file_name("proxies.txt");
        std::fs::write(list, "10.0.0.0/8\n").unwrap();
    }
    fill(&p.writer);
    for n in 1..=hups {
        sighup_and_wait(&p, &rig, n);
    }
    let (code, took) = terminate_unread(&mut p);
    assert_eq!(code, Some(0));
    assert!(took < EXIT_LIMIT, "{took:?}");
    // The outcomes still wait for stderr, and the exit gives them its margin.
    assert!(took >= Duration::from_secs(1), "{took:?}");
}

#[test]
fn a_full_stderr_after_a_sighup_does_not_hold_sigterm() {
    sighup_with_a_full_stderr(1, false);
}

#[test]
fn a_full_stderr_after_five_sighups_does_not_hold_sigterm() {
    sighup_with_a_full_stderr(5, false);
}

#[test]
fn a_full_stderr_after_a_sighup_that_warns_does_not_hold_sigterm() {
    sighup_with_a_full_stderr(1, true);
}

#[test]
fn a_full_stderr_after_five_sighups_that_warn_does_not_hold_sigterm() {
    sighup_with_a_full_stderr(5, true);
}

/// With stderr read, each SIGHUP reload writes its certificate lines, its warning and its
/// outcome once each, in that order, a failed one its errors after its outcome, and the
/// outcome of a reload that SIGTERM follows at once is there when the process has ended.
#[test]
fn sighup_lines_come_once_and_in_order() {
    let rig = Rig::new();
    let more = tls_with_a_bad_certificate_directory(&rig);
    let mut p = spawn_unread_on(&rig, Stdio::null(), &more);
    let kinds = |lines: &[String]| -> Vec<&'static str> {
        lines
            .iter()
            .filter(|l| !l.starts_with("anvil: listener"))
            .map(|l| match l.as_str() {
                l if l.contains("not a certificate directory; skipped") => "stray",
                l if l.contains("certificate directory failed to load") => "broken",
                l if l.contains("every address in it") => "proxies",
                "anvil: reloaded\n" => "reloaded",
                l => panic!("an unexpected line: {l:?}"),
            })
            .collect()
    };
    for n in 1..=3 {
        sighup_and_wait(&p, &rig, n);
        let mut got = kinds(&lines_until(&mut p, "anvil: reloaded"));
        // The two directories come in the order the store listed them.
        got[..2].sort_unstable();
        assert_eq!(got, ["broken", "stray", "proxies", "reloaded"]);
    }
    let good = text_of(&rig.config);
    std::fs::write(&rig.config, "[[listeners]]\n").unwrap();
    signal(p.child.id(), Signal::SIGHUP);
    let failed = "anvil: reload failed, keeping the running config\n";
    let lines = lines_until(&mut p, "anvil: reload failed");
    assert_eq!(lines, [failed]);
    let lines = lines_until(&mut p, "anvil:   ");
    assert_eq!(lines.len(), 1, "{lines:?}");
    // The next reload's lines follow whatever other errors the failed one had.
    std::fs::write(&rig.config, good).unwrap();
    sighup_and_wait(&p, &rig, 4);
    let (code, _) = terminate_unread(&mut p);
    assert_eq!(code, Some(0));
    let mut rest = String::new();
    p.stderr_to_end(&mut rest);
    assert_eq!(rest.matches("anvil: reloaded\n").count(), 1, "{rest}");
}

/// Writes the rig's config with `files` sites, `s00` on, each with a log file of its own.
fn write_numbered(rig: &Rig, files: usize) {
    let mut text = format!(
        "[global]\nadmin_socket = {:?}\n\n",
        rig.socket.display().to_string()
    );
    for n in 0..files {
        text.push_str(&format!(
            "[sites.s{n:02}]\naccess_log = {{ file = {:?} }}\n",
            rig.log(&format!("s{n:02}")).display().to_string()
        ));
    }
    text.push_str(
        "[[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"s00\"\n",
    );
    std::fs::write(&rig.config, text).unwrap();
}

/// What `pid` has open and what anvil counts, once both are back at `baseline`; fails with
/// what they stayed at.
fn returns_to(socket: &Path, pid: u32, baseline: (u64, Option<usize>)) {
    let end = Instant::now() + WAIT;
    loop {
        let now = (held_at_rest(socket), open_at_rest(pid));
        if now == baseline {
            return;
        }
        assert!(Instant::now() < end, "{now:?} and not {baseline:?}");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Many reopens and reloads, 64 files once, leave as many descriptors counted (and, on
/// Linux, open) as there were before them.
/// Regression: a descriptor kept at each reopen, or for a file a reload took away.
#[test]
fn reopens_and_reloads_keep_no_descriptor() {
    let rig = Rig::new();
    write_numbered(&rig, 1);
    // Not empty, so that the start also reads where it ends.
    std::fs::write(rig.log("s00"), "whole\n").unwrap();
    std::fs::set_permissions(rig.log("s00"), std::fs::Permissions::from_mode(0o640)).unwrap();
    let mut p = Proc::spawn(&rig.config);
    p.addr();
    let baseline = (held_at_rest(&rig.socket), open_at_rest(p.pid()));
    let reload_to = |files: usize| {
        write_numbered(&rig, files);
        let (code, said) = reload(&rig.socket);
        assert_eq!(code, 0, "{said}");
    };
    let rotate_and_reopen = |files: usize| {
        for n in 0..files {
            rotate(&rig.log(&format!("s{n:02}")));
        }
        let (code, answer) = reopen_logs(&rig.socket, &[]);
        assert_eq!(code, 0, "{answer}");
        assert_eq!(results(&answer).len(), files);
    };
    for _ in 0..10 {
        reload_to(3);
        rotate_and_reopen(3);
        reload_to(1);
        returns_to(&rig.socket, p.pid(), baseline);
    }
    reload_to(64);
    assert_eq!(held_at_rest(&rig.socket), baseline.0 + 63);
    for _ in 0..3 {
        rotate_and_reopen(64);
    }
    assert_eq!(held_at_rest(&rig.socket), baseline.0 + 63);
    reload_to(1);
    returns_to(&rig.socket, p.pid(), baseline);
}
