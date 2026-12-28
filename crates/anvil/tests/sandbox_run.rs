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
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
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
        Proc::spawn_env(config, &[])
    }

    /// With `vars` set. `SSL_CERT_FILE` and `SSL_CERT_DIR` are removed otherwise, so the
    /// trust roots come from the system's default places, as on an edge host.
    fn spawn_env(config: &Path, vars: &[(&str, &std::ffi::OsStr)]) -> Proc {
        let mut c = Command::new(BIN);
        c.arg("run").arg(config);
        for v in [
            "LISTEN_PID",
            "LISTEN_FDS",
            "NOTIFY_SOCKET",
            "SSL_CERT_FILE",
            "SSL_CERT_DIR",
        ] {
            c.env_remove(v);
        }
        for (k, v) in vars {
            c.env(k, v);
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

    /// Takes in what the process wrote meanwhile (half a second's worth).
    fn drain(&mut self) {
        let end = Instant::now() + Duration::from_millis(500);
        while let Ok(l) = self
            .err
            .recv_timeout(end.saturating_duration_since(Instant::now()))
        {
            self.seen.push(l);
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
/// refuse to start with "the process has N threads". Landlock is applied (with
/// `no_new_privs` on every thread), then seccomp, whose two filters every thread carries.
/// Regression: seccomp not applied in an `anvil run` child, or applied to one thread only.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn enforce_confines_while_single_threaded() {
    let (_dir, path, admin) = scratch();
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    let mut p = Proc::spawn(&path);
    p.wait_err("sandbox: Landlock applied");
    #[cfg(target_os = "linux")]
    let filtered = expect_seccomp(&mut p);
    assert!(
        !p.seen.iter().any(|l| l.contains("threads")),
        "{:?}",
        p.seen
    );
    let addr = p.addr();
    assert_eq!(get(&addr), "one");
    #[cfg(target_os = "linux")]
    {
        assert_no_new_privs(p.pid());
        if filtered {
            assert!(assert_seccomp(p.pid()) > 1);
        }
    }
}

/// Regression: no lookup before confinement, so the first one after it loads the name
/// service modules in `/etc/nsswitch.conf`, which seccomp kills on aarch64 with branch
/// protection and glibc before 2.38. The warm-up logs before the capability drop, and not
/// under `mode = "off"` (nothing to protect). glibc only: musl loads no modules.
#[test]
#[cfg_attr(
    not(all(target_os = "linux", target_env = "gnu")),
    ignore = "Linux glibc only"
)]
fn name_service_is_warmed_up_before_confinement() {
    const WARM: &str = "sandbox: name service warmed up before confinement";
    let (_dir, path, admin) = scratch();
    std::fs::write(&path, config(&admin, "one", "")).unwrap();
    let mut p = Proc::spawn(&path);
    p.wait_err("sandbox: capabilities dropped");
    let at = |needle: &str| p.seen.iter().position(|l| l.contains(needle));
    let warm = at(WARM).unwrap_or_else(|| panic!("no warm-up line; saw:\n{}", p.seen.join("\n")));
    assert!(
        warm < at("sandbox: capabilities dropped").unwrap(),
        "{:?}",
        p.seen
    );
    assert!(p.seen[warm].contains("warmup.invalid"), "{:?}", p.seen);
    assert_eq!(get(&p.addr()), "one");
    drop(p);
    let (_dir, path, admin) = scratch();
    std::fs::write(
        &path,
        config(&admin, "off", "[global.sandbox]\nmode = \"off\"\n"),
    )
    .unwrap();
    let mut p = Proc::spawn(&path);
    p.addr();
    assert!(!p.seen.iter().any(|l| l.contains(WARM)), "{:?}", p.seen);
}

/// What the child says about seccomp, from what this kernel offers: applied, or skipped
/// with detect's reason (an emulator such as Rosetta refuses it). Whether it was applied.
#[cfg(target_os = "linux")]
fn expect_seccomp(p: &mut Proc) -> bool {
    match anvil_sandbox::detect().seccomp.reason() {
        None => {
            let line = p.wait_err("sandbox: seccomp applied");
            assert!(line.contains("system calls allowed"), "{line}");
            assert!(line.contains("SIGSYS"), "{line}");
            true
        }
        Some(why) => {
            let line = p.wait_err("sandbox: seccomp skipped");
            assert!(line.contains(&why), "{line}");
            false
        }
    }
}

#[cfg(target_os = "linux")]
fn seccomp_filters(status: &str) -> usize {
    status
        .lines()
        .find_map(|l| l.strip_prefix("Seccomp_filters:"))
        .map_or(0, |n| n.trim().parse().unwrap())
}

/// Every thread of `pid` in seccomp filter mode with this process's filters (a container
/// runtime's, if any) plus anvil's two. The number of threads seen.
#[cfg(target_os = "linux")]
fn assert_seccomp(pid: u32) -> usize {
    let own = seccomp_filters(&std::fs::read_to_string("/proc/self/status").unwrap());
    let mut threads = 0;
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let Ok(status) = std::fs::read_to_string(task.unwrap().path().join("status")) else {
            continue; // the thread ended meanwhile
        };
        assert!(status.lines().any(|l| l == "Seccomp:\t2"), "{status}");
        assert_eq!(seccomp_filters(&status), own + 2, "{status}");
        threads += 1;
    }
    threads
}

/// `NoNewPrivs: 1` on every thread of `pid`, which Landlock sets with its restriction.
#[cfg(target_os = "linux")]
fn assert_no_new_privs(pid: u32) -> usize {
    let mut threads = 0;
    for task in std::fs::read_dir(format!("/proc/{pid}/task")).unwrap() {
        let Ok(status) = std::fs::read_to_string(task.unwrap().path().join("status")) else {
            continue; // the thread ended meanwhile
        };
        assert!(status.lines().any(|l| l == "NoNewPrivs:\t1"), "{status}");
        threads += 1;
    }
    threads
}

/// A verifying TLS upstream, which makes every runtime build (startup, each reload) load
/// the system trust roots. Nothing connects to it.
const VERIFIED: &str = "[upstreams.verified]\nservers = [\"127.0.0.1:9\"]\n\n\
                        [upstreams.verified.tls]\nverify = true\n\n\
                        [sites.verified]\nupstream = \"verified\"\n\n";

/// What `rustls-native-certs` logs when a trust root file cannot be read.
const ROOTS_FAILED: &str = "root certificate failed";

/// Regression: threads created after confinement (the blocking pool a reload runs on) left
/// unconfined, or Landlock not applied by `anvil run`. The trust roots come from
/// `SSL_CERT_FILE`, granted as that file alone (the reload guard does not check system
/// files). After a first reload, the file is replaced by a new one (written beside it,
/// renamed over): the next reload loads the roots on a blocking-pool thread, the kernel
/// rule (bound to the file granted at startup) refuses the read, and the warning says
/// so. With Landlock stubbed out, the new file is read and nothing is logged.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn a_late_thread_cannot_read_outside_the_envelope() {
    let (_dir, path, admin) = scratch();
    // Apart from the config's directory, which is granted as a whole.
    let roots_dir = tempfile::tempdir().unwrap();
    let roots = std::fs::canonicalize(roots_dir.path()).unwrap();
    let bundle = roots.join("ca.pem");
    let pem = |name: &str| {
        rcgen::generate_simple_self_signed(vec![name.to_string()])
            .unwrap()
            .cert
            .pem()
    };
    std::fs::write(&bundle, pem("one.test")).unwrap();
    std::fs::write(&path, config(&admin, "one", VERIFIED)).unwrap();
    let mut p = Proc::spawn_env(&path, &[("SSL_CERT_FILE", bundle.as_os_str())]);
    let addr = p.addr();
    assert_eq!(get(&addr), "one");
    // A first reload: the blocking pool's threads start now, after confinement, and read
    // the roots.
    std::fs::write(&path, config(&admin, "two", VERIFIED)).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(get(&addr), "two");
    p.drain();
    assert!(
        !p.seen.iter().any(|l| l.contains(ROOTS_FAILED)),
        "{:?}",
        p.seen
    );
    #[cfg(target_os = "linux")]
    assert!(assert_no_new_privs(p.pid()) > 1);
    let new = roots.join("ca.pem.new");
    std::fs::write(&new, pem("two.test")).unwrap();
    std::fs::rename(&new, &bundle).unwrap();
    std::fs::write(&path, config(&admin, "three", VERIFIED)).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 0, "{out}{err}");
    p.drain();
    let denied = p
        .seen
        .iter()
        .find(|l| l.contains(ROOTS_FAILED))
        .unwrap_or_else(|| panic!("the new roots file was read: {:?}", p.seen));
    assert!(denied.contains("Permission denied"), "{denied}");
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

/// Regression: `[x402] challenge_key_file` read at startup but not covered by the sandbox,
/// so a key can never be replaced: the reload that should pick the new one up fails.
#[test]
fn a_replaced_challenge_key_file_is_read_on_reload() {
    use std::os::unix::fs::PermissionsExt;
    #[cfg(target_os = "linux")]
    landlock_abi();
    let (_dir, path, admin) = scratch();
    let outside = tempfile::tempdir().unwrap();
    let keys = outside.path().join("challenge.keys");
    // Written beside it and renamed over, as an editor does.
    let write = |text: &str| {
        let new = outside.path().join("new");
        std::fs::write(&new, text).unwrap();
        std::fs::set_permissions(&new, std::fs::Permissions::from_mode(0o600)).unwrap();
        std::fs::rename(&new, &keys).unwrap();
    };
    let key = |c: &str| format!("{}=\n", c.repeat(43));
    let x402 = format!(
        "[x402]\npay_to = \"0x0000000000000000000000000000000000000001\"\n\
         facilitator = \"https://127.0.0.1:9/f\"\npayment_auth = true\n\
         challenge_key_file = {:?}\n",
        keys.display().to_string()
    );
    write(&key("A"));
    std::fs::write(&path, config(&admin, "one", &x402)).unwrap();
    let mut p = Proc::spawn(&path);
    let addr = p.addr();
    write(&(key("E") + &key("A")));
    std::fs::write(&path, config(&admin, "two", &x402)).unwrap();
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 0, "{out}{err}");
    assert_eq!(get(&addr), "two");
    // The file is read each time: one with no key in it is refused for what it holds.
    write("no key");
    let (code, out, err) = reload(&admin);
    assert_eq!(code, 1, "{out}{err}");
    assert!(err.contains("line 1 is not base64"), "{err}");
    assert_eq!(get(&addr), "two");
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

/// An HTTP server on loopback, in a thread: every request gets status 200 and `body`.
/// Returns its IPv4 address and the number of requests seen. It also listens on `::1` with
/// the same port when it can, since `localhost` may resolve there first.
fn fake_http(body: &'static str) -> (String, Arc<AtomicUsize>) {
    let l = ports::locked(|| std::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = l.local_addr().unwrap();
    let seen = Arc::new(AtomicUsize::new(0));
    let mut all = vec![l];
    if let Ok(v6) = ports::locked(|| std::net::TcpListener::bind(("::1", addr.port()))) {
        all.push(v6);
    }
    for l in all {
        serve_http(l, body, seen.clone());
    }
    (addr.to_string(), seen)
}

fn serve_http(l: std::net::TcpListener, body: &'static str, count: Arc<AtomicUsize>) {
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(mut s) = s else { return };
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") && s.read(&mut byte).unwrap_or(0) == 1 {
                head.push(byte[0]);
            }
            count.fetch_add(1, Ordering::SeqCst);
            let _ = write!(
                s,
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\
                 Connection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
}

/// Whether the default trust store (`/etc/ssl/certs`, where `rustls-native-certs` looks on
/// Debian-style systems) holds a certificate this process can read.
fn system_bundle_present() -> bool {
    std::fs::read_dir("/etc/ssl/certs").is_ok_and(|entries| {
        entries.filter_map(Result::ok).any(|e| {
            std::fs::read_to_string(e.path()).is_ok_and(|t| t.contains("BEGIN CERTIFICATE"))
        })
    })
}

/// The whole response to a GET for `path`.
fn get_path(addr: &str, path: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    write!(
        s,
        "GET {path} HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n"
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

/// Real operation under Landlock in enforce, before and after a reload: an upstream named
/// `localhost` with `dns_ttl` (the system resolver: `getaddrinfo` on the blocking pool
/// reads `/etc/hosts`, `nsswitch.conf` and the C library's files), and the click_redirect
/// handler (its client built at startup and again on reload), and the system trust roots
/// a verifying TLS upstream loads (`rustls-native-certs` only warns when one cannot be
/// read, so the warning is checked). Regression:
/// an envelope missing what these read after startup (the start, the DNS wait or a
/// request fails).
#[test]
fn resolver_and_click_redirect_work_confined() {
    let (up, _) = fake_http("up");
    let up_port = up.rsplit(':').next().unwrap().to_owned();
    // A loopback destination is refused by the click client: a 502 after one call to the
    // click server, and nothing else is contacted.
    let (click, clicks) = fake_http(r#"{"destination_url": "http://127.0.0.1/x"}"#);
    let (_dir, path, admin) = scratch();
    let body = |n: u8| {
        format!(
            "[global]\nadmin_socket = {admin:?}\n\n\
             [handlers.click_redirect]\nclick_server_url = \"http://{click}/click\"\n\n\
             [upstreams.app]\n\
             servers = [{{ addr = \"localhost:{up_port}\", dns_ttl = \"5s\" }}]\n\n\
             [sites.app]\nupstream = \"app\"\n\n\
             [upstreams.verified]\nservers = [\"127.0.0.1:9\"]\n\n\
             [upstreams.verified.tls]\nverify = true\n\n\
             [sites.verified]\nupstream = \"verified\"\n\n\
             [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\n\
             default_site = \"app\"\n\n\
             [[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/A{n}\" }} }}\n\
             then = [{{ handler = \"click_redirect\" }}]\n\n\
             [[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/V\" }} }}\n\
             then = [{{ site = \"verified\" }}]\n",
            admin = admin.display().to_string()
        )
    };
    std::fs::write(&path, body(1)).unwrap();
    let mut p = Proc::spawn(&path);
    if cfg!(target_os = "linux") {
        p.wait_err("sandbox: Landlock applied");
    }
    let addr = p.addr();
    // The system trust roots (for the verified upstream; `SSL_CERT_*` removed, so from
    // the default places) were all readable, at startup and on the reload.
    if cfg!(target_os = "linux") {
        assert!(
            system_bundle_present(),
            "no trust roots under /etc/ssl/certs: the check below would prove nothing"
        );
    }
    let no_failure = |p: &Proc| {
        assert!(
            !p.seen.iter().any(|l| l.contains(ROOTS_FAILED)),
            "{:?}",
            p.seen
        );
    };
    no_failure(&p);
    for round in [1u8, 2] {
        if round == 2 {
            std::fs::write(&path, body(2)).unwrap();
            let (code, out, err) = reload(&admin);
            assert_eq!(code, 0, "{out}{err}");
            p.drain();
            no_failure(&p);
        }
        let r = get_path(&addr, "/");
        assert!(r.starts_with("HTTP/1.1 200"), "{r}");
        assert!(r.ends_with("up"), "{r}");
        let before = clicks.load(Ordering::SeqCst);
        let r = get_path(&addr, &format!("/A{round}tok"));
        assert!(r.starts_with("HTTP/1.1 502"), "{r}");
        assert_eq!(clicks.load(Ordering::SeqCst), before + 1);
    }
}

/// An upstream on loopback, in threads: `/h` (the health check, counted) and any other
/// request get 200 `up` on a kept-alive connection; an `Upgrade: websocket` request gets
/// 101 and then everything it sends echoed back.
fn tunnel_upstream() -> (std::net::SocketAddr, Arc<AtomicUsize>) {
    let l = ports::locked(|| std::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = l.local_addr().unwrap();
    let health = Arc::new(AtomicUsize::new(0));
    let seen = health.clone();
    std::thread::spawn(move || {
        for s in l.incoming() {
            let Ok(s) = s else { return };
            let seen = seen.clone();
            std::thread::spawn(move || serve_tunnel(s, &seen));
        }
    });
    (addr, health)
}

fn serve_tunnel(mut s: TcpStream, health: &AtomicUsize) {
    loop {
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            if s.read(&mut byte).unwrap_or(0) != 1 {
                return;
            }
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
        if head.starts_with("get /h ") {
            health.fetch_add(1, Ordering::SeqCst);
        }
        if head.contains("upgrade: websocket") {
            let switch = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                          Upgrade: websocket\r\nSec-WebSocket-Accept: accepted\r\n\r\n";
            if s.write_all(switch.as_bytes()).is_err() {
                return;
            }
            let mut buf = [0u8; 1024];
            while let Ok(n) = s.read(&mut buf) {
                if n == 0 || s.write_all(&buf[..n]).is_err() {
                    return;
                }
            }
            return;
        }
        if s.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nup")
            .is_err()
        {
            return;
        }
    }
}

/// Stick-table peers in a confined `anvil run` (on Linux: Landlock, then seccomp, in
/// enforce). Nothing in the sandbox is granted for `[peers]`, and each node's three files
/// sit in a directory outside its config directory (which is granted, with everything
/// below it), so the confined process cannot read them: they are read, and the listener
/// bound, before confinement. Two nodes link up over mutual TLS; a reload stats the files
/// again; a reload that adds a third node dials it, confined; all end normally on SIGTERM.
/// Regression: the peers listener bound (or the key read, at start or by a reload) after
/// confinement, which Landlock refuses; a system call of the link (`listen` and `connect`
/// come after confinement) missing from the allowlist, which kills the process; or a
/// reload refused because the peers files are outside the envelope.
#[test]
fn peers_link_up_confined() {
    struct Node {
        name: &'static str,
        _dir: tempfile::TempDir,
        _keys: tempfile::TempDir,
        path: PathBuf,
        admin: PathBuf,
        peers: String,
        bind: String,
    }
    impl Node {
        /// The config with `nodes` as the other nodes.
        fn text(&self, nodes: &[&Node], expire: &str) -> String {
            let mut peers = self.peers.clone();
            for n in nodes {
                peers.push_str(&format!(
                    "\n[peers.nodes.{}]\naddr = \"{}\"\n",
                    n.name, n.bind
                ));
            }
            format!(
                "{}\n{peers}\n[stick_tables.per_ip]\nkey = \"src_ip\"\n\
                 store = [\"http_req_rate(1m)\"]\nsize = 100\nexpire = \"{expire}\"\n\
                 shared = true\n",
                config(&self.admin, self.name, "")
            )
        }

        fn start(&self, nodes: &[&Node]) -> Proc {
            std::fs::write(&self.path, self.text(nodes, "2m")).unwrap();
            let mut p = Proc::spawn(&self.path);
            if cfg!(target_os = "linux") {
                p.wait_err("sandbox: Landlock applied");
            }
            let addr = p.addr();
            assert_eq!(get(&addr), self.name);
            p
        }

        /// True when this node's link to `other` is up and they agree on the table.
        fn up(&self, other: &Node) -> bool {
            let (code, out) = admin_cmd(&self.admin, &["show-peers"]);
            assert_eq!(code, 0, "{out}");
            let r: serde_json::Value = serde_json::from_str(&out).expect("not JSON");
            let peers = r["peers"].as_array().expect("no peers");
            peers
                .iter()
                .any(|p| p["node"] == other.name && p["state"] == "up" && p["tables_agreed"] == 1)
        }
    }
    let ca = common::Ca::new();
    let node = |name: &'static str| {
        let (dir, path, admin) = scratch();
        // Outside the config directory: no grant covers the key.
        let keys = tempfile::tempdir().unwrap();
        assert!(!keys.path().starts_with(dir.path()));
        ca.write_peer(keys.path(), name);
        let bind = format!("127.0.0.1:{}", free_port());
        Node {
            name,
            peers: common::Ca::peers_section(keys.path(), name, &bind, &[]),
            _dir: dir,
            _keys: keys,
            path,
            admin,
            bind,
        }
    };
    let linked = |x: &Node, y: &Node| {
        let end = Instant::now() + WAIT;
        while !(x.up(y) && y.up(x)) {
            assert!(
                Instant::now() < end,
                "no link between {} and {}",
                x.name,
                y.name
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    };
    let (a, b, c) = (node("edge-a"), node("edge-b"), node("edge-c"));
    let mut procs = vec![a.start(&[&b]), b.start(&[&a])];
    linked(&a, &b);

    // A reload: the config, and the peers files it names, are checked again, confined.
    // The files are as they were read, and the confined process can still see that (it
    // examines them without opening them): a reload must not call them changed.
    let changed = "changed on disk";
    std::fs::write(&a.path, a.text(&[&b], "3m")).unwrap();
    let (code, out, err) = reload(&a.admin);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        !out.contains(changed) && !err.contains(changed),
        "{out}{err}"
    );
    linked(&a, &b);

    // A node added by a reload: edge-a, the lower name, dials it from inside the sandbox.
    procs.push(c.start(&[&a]));
    assert!(!a.up(&c));
    std::fs::write(&a.path, a.text(&[&b, &c], "3m")).unwrap();
    let (code, out, err) = reload(&a.admin);
    assert_eq!(code, 0, "{out}{err}");
    assert!(
        !out.contains(changed) && !err.contains(changed),
        "{out}{err}"
    );
    linked(&a, &c);
    linked(&a, &b);

    for p in &mut procs {
        let pid = nix::unistd::Pid::from_raw(p.child.id() as i32);
        nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
        let end = Instant::now() + WAIT;
        let status = loop {
            if let Some(status) = p.child.try_wait().unwrap() {
                break status;
            }
            assert!(Instant::now() < end, "anvil did not exit after SIGTERM");
            std::thread::sleep(Duration::from_millis(20));
        };
        p.drain();
        assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
        // Nor did any process log it (a reload logs its warnings on stderr too).
        assert!(
            !p.seen.iter().any(|l| l.contains(changed)),
            "{}",
            p.seen.join("\n")
        );
    }
}

/// `anvil admin <cmd> [fields] --socket admin`: (exit code, stdout and stderr).
fn admin_cmd(admin: &Path, cmd: &[&str]) -> (i32, String) {
    let out = ports::output(
        Command::new(BIN)
            .arg("admin")
            .args(cmd)
            .arg("--socket")
            .arg(admin),
    )
    .unwrap();
    (
        out.status.code().unwrap_or(-1),
        format!(
            "{}{}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        ),
    )
}

/// Normal operation of a confined `anvil run` (on Linux: Landlock, then seccomp, in
/// enforce): HTTPS with HTTP/1.1 and HTTP/2 (ALPN), proxied to an upstream that is health
/// checked every 100ms, a WebSocket tunnel through it, the admin commands that read or
/// reload (show-*, reload, reload-map, drain), then SIGTERM, which must end it normally.
/// Regression: a system call any of these makes missing from the allowlist, which kills
/// the process by SIGSYS: a step fails, and so does the exit status check.
#[test]
fn seccomp_allows_normal_server_operation() {
    use tokio::io::AsyncWriteExt;

    let (up, health) = tunnel_upstream();
    let ca = common::Ca::new();
    let (dir, path, admin) = scratch();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    std::fs::write(dir.path().join("hosts.map"), "a.test app\n").unwrap();
    std::fs::write(
        &path,
        format!(
            "[global]\nadmin_socket = {admin:?}\n\n\
             [tls]\ncert_dir = {certs:?}\ndefault_cert = \"a\"\n\n\
             [maps.hosts]\nfile = \"hosts.map\"\n\n\
             [upstreams.app]\nservers = [\"{up}\"]\ntimeout = \"5s\"\n\
             health = {{ path = \"/h\", interval = \"100ms\", timeout = \"80ms\" }}\n\n\
             [sites.app]\nupstream = \"app\"\n\n\
             [[listeners]]\nname = \"https\"\nbind = [\"127.0.0.1:0\"]\ntls = \"auto\"\n\
             default_site = \"app\"\n",
            admin = admin.display().to_string(),
            certs = certs.display().to_string()
        ),
    )
    .unwrap();
    let mut p = Proc::spawn(&path);
    #[cfg(target_os = "linux")]
    let filtered = expect_seccomp(&mut p);
    let addr: std::net::SocketAddr = p.addr().parse().unwrap();
    let rt = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    rt.block_on(async {
        let http1 = || ca.client_config(&[b"http/1.1"]);
        // HTTP/1.1 over TLS, proxied.
        let mut c = common::tls_connect(addr, http1(), "a.test").await.unwrap();
        c.stream
            .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
            .await
            .unwrap();
        let head = c.read_head().await.unwrap();
        assert!(head.starts_with("HTTP/1.1 200"), "{head}");
        assert_eq!(c.read_body(&head).await.unwrap(), b"up");
        // HTTP/2 over TLS.
        let c = common::tls_connect(addr, ca.client_config(&[b"h2"]), "a.test")
            .await
            .unwrap();
        let (mut send, conn) = h2::client::handshake(c.stream).await.unwrap();
        let driver = tokio::spawn(conn);
        let req = http::Request::get("https://a.test/").body(()).unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let resp = resp.await.unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        let mut got = Vec::new();
        while let Some(chunk) = body.data().await {
            let chunk = chunk.unwrap();
            let _ = body.flow_control().release_capacity(chunk.len());
            got.extend_from_slice(&chunk);
        }
        assert_eq!(got, b"up");
        drop(send);
        driver.abort();
        // A WebSocket tunnel over TLS.
        let mut c = common::tls_connect(addr, http1(), "a.test").await.unwrap();
        c.stream
            .write_all(
                b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\nSec-WebSocket-Key: test-key\r\n\r\n",
            )
            .await
            .unwrap();
        let head = c.read_head().await.unwrap();
        assert!(head.starts_with("HTTP/1.1 101"), "{head}");
        c.stream.write_all(b"through the tunnel").await.unwrap();
        assert_eq!(c.read_exact(18).await.unwrap(), b"through the tunnel");
    });
    // Health checks run on their timer.
    let end = Instant::now() + WAIT;
    while health.load(Ordering::SeqCst) < 3 {
        assert!(Instant::now() < end, "health checks did not run");
        std::thread::sleep(Duration::from_millis(50));
    }
    for cmd in [
        &["show-config"][..],
        &["show-certs"],
        &["show-maps"],
        &["show-server"],
        &["show-stick"],
        &["reload"],
        &["reload-map", "--map", "hosts"],
    ] {
        let (code, out) = admin_cmd(&admin, cmd);
        assert_eq!(code, 0, "{cmd:?}: {out}");
    }
    #[cfg(target_os = "linux")]
    if filtered {
        assert!(assert_seccomp(p.pid()) > 1);
    }
    let (code, out) = admin_cmd(&admin, &["drain"]);
    assert_eq!(code, 0, "drain: {out}");
    let pid = nix::unistd::Pid::from_raw(p.child.id() as i32);
    nix::sys::signal::kill(pid, nix::sys::signal::Signal::SIGTERM).unwrap();
    let end = Instant::now() + WAIT;
    let status = loop {
        if let Some(status) = p.child.try_wait().unwrap() {
            break status;
        }
        assert!(Instant::now() < end, "anvil did not exit after SIGTERM");
        std::thread::sleep(Duration::from_millis(20));
    };
    p.drain();
    assert!(status.success(), "{status:?}\n{}", p.seen.join("\n"));
}
