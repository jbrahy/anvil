//! The sandbox as `anvil run` applies it, observed from outside on real child processes:
//! every thread without capabilities, confinement while single threaded, and reloads that
//! need more than the envelope fixed at startup refused. Linux only (the gate host has
//! Landlock and seccomp); the root case runs with `LINUX_ROOT=1 ... -- --include-ignored`.
#![cfg(unix)]

mod common;

use common::ports::{self, free_port};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_anvil");
const WAIT: Duration = Duration::from_secs(15);

/// A running `anvil run`, killed when dropped.
struct Proc {
    child: Child,
    err: Receiver<String>,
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
        let mut c = Command::new(BIN);
        c.arg("run").arg(config);
        for v in ["LISTEN_PID", "LISTEN_FDS", "NOTIFY_SOCKET"] {
            c.env_remove(v);
        }
        let mut child = ports::spawn(c.stdout(Stdio::null()).stderr(Stdio::piped())).unwrap();
        let (tx, err) = channel();
        let stderr = child.stderr.take().unwrap();
        std::thread::spawn(move || {
            for l in BufReader::new(stderr).lines().map_while(Result::ok) {
                if tx.send(l).is_err() {
                    return;
                }
            }
        });
        Proc {
            child,
            err,
            seen: Vec::new(),
        }
    }

    fn wait_err(&mut self, needle: &str) -> String {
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

    /// The address of the first listener announced.
    fn addr(&mut self) -> String {
        let line = self.wait_err("anvil: listener");
        line.rsplit(" on ").next().unwrap().trim().to_string()
    }

    #[cfg(target_os = "linux")]
    fn pid(&self) -> u32 {
        self.child.id()
    }
}

fn config(admin: &Path, body: &str, extra: &str) -> String {
    format!(
        "[global]\nadmin_socket = {admin:?}\n{extra}\n[[listeners]]\nname = \"http\"\n\
         bind = [\"127.0.0.1:0\"]\n\n[[listeners.rules]]\n\
         then = [{{ respond = {{ status = 200, body = \"{body}\" }} }}]\n",
        admin = admin.display().to_string()
    )
}

fn get(addr: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.rsplit("\r\n\r\n").next().unwrap().to_string()
}

/// `anvil reload --socket`: (exit code, stdout, stderr).
fn reload(admin: &Path) -> (i32, String, String) {
    let out = ports::output(Command::new(BIN).arg("reload").arg("--socket").arg(admin)).unwrap();
    (
        out.status.code().unwrap_or(-1),
        String::from_utf8_lossy(&out.stdout).into_owned(),
        String::from_utf8_lossy(&out.stderr).into_owned(),
    )
}

/// A scratch directory and the admin socket path in it.
/// A scratch directory and the admin socket path in a directory of its own in it (the
/// sandbox refuses one that also holds the config).
fn scratch() -> (tempfile::TempDir, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::create_dir(dir.path().join("sock")).unwrap();
    let admin = dir.path().join("sock/admin.sock");
    (dir, path, admin)
}

/// Regression: an admin socket directory that also holds the config accepted where the
/// sandbox confines (its rights would let anvil remove and rename the config). `off` (and
/// any platform without Landlock) starts as before.
#[test]
fn admin_socket_beside_the_config() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    let admin = dir.path().join("admin.sock");
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    if cfg!(target_os = "linux") {
        // Bounded: an anvil that starts anyway is killed when `p` is dropped.
        let mut p = Proc::spawn(&path);
        p.wait_err("a directory of its own");
        assert_eq!(p.child.wait().unwrap().code(), Some(1));
        assert!(
            !p.seen.iter().any(|l| l.contains("anvil: listener")),
            "{:?}",
            p.seen
        );
    }
    let off = "[global.sandbox]\nmode = \"off\"\n";
    std::fs::write(&path, config(&admin, "one", off)).unwrap();
    let mut p = Proc::spawn(&path);
    let addr = p.addr();
    assert_eq!(get(&addr), "one");
}

/// Every thread's `Cap*` values, by thread id.
#[cfg(target_os = "linux")]
fn thread_caps(pid: u32) -> Vec<(String, Vec<(String, u64)>)> {
    let mut out = Vec::new();
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let task = task.unwrap();
        let Ok(status) = std::fs::read_to_string(task.path().join("status")) else {
            continue; // the thread ended meanwhile
        };
        let caps = status
            .lines()
            .filter_map(|l| {
                let (name, hex) = l.split_once(':')?;
                name.starts_with("Cap").then(|| {
                    (
                        name.to_owned(),
                        u64::from_str_radix(hex.trim(), 16).unwrap(),
                    )
                })
            })
            .collect();
        out.push((task.file_name().to_string_lossy().into_owned(), caps));
    }
    out
}

#[cfg(target_os = "linux")]
fn assert_no_caps(pid: u32, sets: &[&str]) -> usize {
    let threads = thread_caps(pid);
    assert!(!threads.is_empty());
    for (tid, caps) in &threads {
        for set in sets {
            let value = caps.iter().find(|(n, _)| n == set).map(|(_, v)| *v);
            assert_eq!(value, Some(0), "thread {tid}: {set} in {caps:?}");
        }
    }
    threads.len()
}

#[cfg(target_os = "linux")]
fn landlock_abi() -> u8 {
    let abi = anvil_sandbox::detect().landlock_abi.unwrap_or(0);
    assert!(
        abi >= 4,
        "this kernel has Landlock ABI {abi}: the guard cannot be exercised"
    );
    abi
}

/// The capabilities of every thread, those started after a reload and requests included.
/// As non-root this proves only that an unprivileged `anvil run` starts and serves with the
/// drop in place (break: drop the bounding set unconditionally, and startup fails with
/// EPERM); the root variant below proves the drop.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn every_thread_has_no_capabilities() {
    #[cfg(target_os = "linux")]
    every_thread_without_capabilities(false);
}

/// Regression: a capability set (the bounding set above all) left as it was, or a thread
/// created before the drop keeping its capabilities. Needs root: as any other user every
/// set but the bounding one is empty from the start.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
#[cfg_attr(
    target_os = "linux",
    ignore = "needs root: LINUX_ROOT=1 linux-test.sh ... --test sandbox_run -- --include-ignored"
)]
fn every_thread_has_no_capabilities_as_root() {
    #[cfg(target_os = "linux")]
    {
        assert!(
            nix::unistd::geteuid().is_root(),
            "run as root (LINUX_ROOT=1); as any other user this proves nothing"
        );
        every_thread_without_capabilities(true);
    }
}

#[cfg(target_os = "linux")]
fn every_thread_without_capabilities(root: bool) {
    let (_dir, path, admin) = scratch();
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    let mut p = Proc::spawn(&path);
    let addr = p.addr();
    if root {
        // D2: said before the listeners are announced.
        assert!(
            p.seen.iter().any(|l| l.contains("runs as root (uid 0)")),
            "{:?}",
            p.seen
        );
    }
    let mut sets = vec!["CapEff", "CapPrm", "CapInh", "CapAmb"];
    if root {
        sets.push("CapBnd");
    }
    let before = assert_no_caps(p.pid(), &sets);
    assert!(
        before > 1,
        "the runtime's threads are not there yet: {before}"
    );
    assert_eq!(get(&addr), "one");
    std::fs::write(&path, config(&admin, "two", "")).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 0, "{out}{err}");
    for _ in 0..20 {
        assert_eq!(get(&addr), "two");
    }
    // A reload runs on the blocking pool: at least one thread exists now that did not.
    let after = assert_no_caps(p.pid(), &sets);
    assert!(
        after > before,
        "no thread was started: {before} then {after}"
    );
}

/// The thread check of `apply` passes: nothing before it started a thread, or enforce would
/// refuse to start with "the process has N threads".
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn enforce_confines_while_single_threaded() {
    let (_dir, path, admin) = scratch();
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    let mut p = Proc::spawn(&path);
    let skipped = p.wait_err("sandbox: Landlock skipped");
    // Tasks 3 and 4 build the mechanisms; the check before them ran and passed.
    assert!(skipped.contains("not implemented"), "{skipped}");
    assert!(!skipped.contains("threads"), "{skipped}");
    let addr = p.addr();
    assert_eq!(get(&addr), "one");
}

/// Regression: a reload binding a port outside the envelope is let through (D5).
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn reload_with_a_new_port_is_refused() {
    #[cfg(target_os = "linux")]
    landlock_abi();
    let (_dir, path, admin) = scratch();
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    let mut p = Proc::spawn(&path);
    let addr = p.addr();
    let port = free_port();
    let more = format!(
        "{}\n[[listeners]]\nname = \"more\"\nbind = [\"127.0.0.1:{port}\"]\n",
        config(&admin, "two", "")
    );
    std::fs::write(&path, more).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("sandbox"), "{err}");
    assert!(err.contains(&format!("port {port}")), "{err}");
    // Nothing half applied: the running config serves, and the port is not bound.
    assert_eq!(get(&addr), "one");
    assert!(TcpStream::connect(("127.0.0.1", port)).is_err());
    // A reload inside the envelope still works.
    std::fs::write(&path, config(&admin, "three", "")).unwrap();
    assert_eq!(reload(&admin).0, 0);
    assert_eq!(get(&addr), "three");
}

/// Regression: a reload reading a file outside the envelope is let through (D6), or fails
/// with an error that does not say the sandbox refused it.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn reload_with_a_path_outside_is_refused() {
    #[cfg(target_os = "linux")]
    landlock_abi();
    let (_dir, path, admin) = scratch();
    let outside = tempfile::tempdir().unwrap();
    let map = outside.path().join("far.map");
    std::fs::write(&map, "a.test b\n").unwrap();
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    let mut p = Proc::spawn(&path);
    let addr = p.addr();
    let far = format!(
        "[maps.far]\nfile = {:?}\nmatch = \"exact\"\n",
        map.display().to_string()
    );
    std::fs::write(&path, config(&admin, "two", &far)).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("sandbox"), "{err}");
    assert!(err.contains(&map.display().to_string()), "{err}");
    assert_eq!(get(&addr), "one");
}

/// With `mode = "off"` there is no guard: the reload that enforce refuses is applied.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn off_mode_reload_is_not_guarded() {
    let (_dir, path, admin) = scratch();
    let off = "[global.sandbox]\nmode = \"off\"\n";
    std::fs::write(&path, config(&admin, "one", off)).unwrap();
    let mut p = Proc::spawn(&path);
    p.wait_err("mode = \"off\"");
    let addr = p.addr();
    let port = free_port();
    let more = format!(
        "{}\n[[listeners]]\nname = \"more\"\nbind = [\"127.0.0.1:{port}\"]\n",
        config(&admin, "two", off)
    );
    std::fs::write(&path, more).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(get(&addr), "two");
    // The new listener is bound and serves (it has no rules: an empty 404).
    assert!(TcpStream::connect(("127.0.0.1", port)).is_ok());
}

/// Regression: a change of `[global.sandbox]` accepted by a reload, so the running process
/// claims an envelope it does not have.
#[test]
fn reload_changing_the_sandbox_is_refused() {
    let (_dir, path, admin) = scratch();
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    let mut p = Proc::spawn(&path);
    let addr = p.addr();
    let best = "[global.sandbox]\nmode = \"best-effort\"\n";
    std::fs::write(&path, config(&admin, "two", best)).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("[global.sandbox] changed"), "{err}");
    assert_eq!(get(&addr), "one");
}

/// A missing `extra_read` path stops `anvil run` before anything listens.
#[test]
fn missing_sandbox_path_fails_startup() {
    let (dir, path, admin) = scratch();
    let gone = dir.path().join("gone");
    let extra = format!(
        "[global.sandbox]\nextra_read = [{:?}]\n",
        gone.display().to_string()
    );
    std::fs::write(&path, config(&admin, "one", &extra)).unwrap();
    let out = ports::output(Command::new(BIN).arg("run").arg(&path)).unwrap();
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8_lossy(&out.stderr);
    assert!(err.contains("does not exist"), "{err}");
    assert!(!err.contains("anvil: listener"), "{err}");
}
