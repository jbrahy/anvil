//! Per-site access log files on a real `anvil run`, seen from outside the process: where a
//! site's line goes, that SIGTERM leaves no answered request without its line, that the
//! log descriptors are counted against the open-file limit, that the exit waits its limit
//! for a file writer that does not write (Linux), and that a confined process (Landlock
//! and seccomp, Linux) still writes its files and accepts a reload. Every child is killed
//! when its test ends, failed or not. Loopback and temporary directories only.
#![cfg(unix)]

mod common;

use common::ports;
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
    let pid = nix::unistd::Pid::from_raw(i32::try_from(pid).unwrap());
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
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
    let before = threads_named(p.pid(), RUNTIME_THREAD);
    assert!(
        before.len() >= 2,
        "the runtime's threads are not named {RUNTIME_THREAD}"
    );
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
                || l.contains("Landlock applied in part")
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
