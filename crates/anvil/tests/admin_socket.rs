//! The admin Unix socket, driven the way an operator drives it: a real `anvil run` child
//! process, the wire protocol over a raw `UnixStream`, and the `anvil admin` command.
//! Loopback and temporary directories only.
//!
//! No assertion here formats a stick table key or a response that could hold one.
#![cfg(unix)]

mod common;

use common::ports;
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Shutdown, TcpStream};
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Output, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(10);
const BIN: &str = env!("CARGO_BIN_EXE_anvil");

/// One listener answering every request itself.
const LISTENER: &str = r#"
[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]

[[listeners.rules]]
then = [{ respond = { status = 200, body = "ok" } }]
"#;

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
struct Anvil {
    child: Child,
    out: Receiver<String>,
    err: Receiver<String>,
    /// Every stderr line seen while waiting.
    seen: Vec<String>,
}

impl Drop for Anvil {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Anvil {
    fn start(config: &Path) -> Anvil {
        let mut child = ports::spawn(
            Command::new(BIN)
                .arg("run")
                .arg(config)
                .stdout(Stdio::piped())
                .stderr(Stdio::piped()),
        )
        .unwrap();
        let out = lines_of(child.stdout.take().unwrap());
        let err = lines_of(child.stderr.take().unwrap());
        Anvil {
            child,
            out,
            err,
            seen: Vec::new(),
        }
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
                Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                    panic!(
                        "no stderr line containing {needle:?}; saw {}",
                        self.seen.join("\n")
                    )
                }
            }
        }
    }

    /// The address of the first listener announced.
    fn listener(&mut self) -> String {
        let line = self.wait_err("anvil: listener");
        line.rsplit(" on ").next().unwrap().trim().to_string()
    }

    /// Waits for the process to exit on its own and returns whether it succeeded, with
    /// everything it wrote to stderr.
    fn exit(mut self) -> (bool, String) {
        let end = Instant::now() + WAIT;
        let status = loop {
            if let Some(s) = self.child.try_wait().unwrap() {
                break s;
            }
            assert!(Instant::now() < end, "anvil kept running");
            std::thread::sleep(Duration::from_millis(20));
        };
        while let Ok(l) = self.err.recv_timeout(Duration::from_secs(2)) {
            self.seen.push(l);
        }
        (status.success(), self.seen.join("\n"))
    }
}

/// A scratch directory with a config whose admin socket is `<dir>/s/admin.sock`: a directory
/// of its own, as the sandbox requires where it confines.
struct Rig {
    dir: tempfile::TempDir,
    config: PathBuf,
    socket: PathBuf,
    /// The socket's directory.
    sock_dir: PathBuf,
}

impl Rig {
    /// `global` is extra lines of `[global]`; `rest` is the rest of the config.
    fn new(global: &str, rest: &str) -> Rig {
        let dir = tempfile::tempdir().unwrap();
        let sock_dir = dir.path().join("s");
        std::fs::create_dir(&sock_dir).unwrap();
        std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let socket = sock_dir.join("admin.sock");
        let config = dir.path().join("anvil.toml");
        let text = format!(
            "[global]\nadmin_socket = \"{}\"\n{global}\n{rest}",
            socket.display()
        );
        std::fs::write(&config, text).unwrap();
        Rig {
            dir,
            config,
            socket,
            sock_dir,
        }
    }

    /// Starts anvil and waits for the admin socket and the first listener.
    fn start(&self) -> (Anvil, String) {
        let mut anvil = Anvil::start(&self.config);
        anvil.wait_err("anvil: admin socket on");
        let addr = anvil.listener();
        (anvil, addr)
    }
}

fn connect(socket: &Path) -> UnixStream {
    let s = ports::locked(|| UnixStream::connect(socket)).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.set_write_timeout(Some(WAIT)).unwrap();
    s
}

/// Everything the server writes until it closes.
fn read_all(s: &mut UnixStream) -> String {
    let mut out = Vec::new();
    // A reset after the response (unread request bytes) still leaves the response read.
    let end = s.read_to_end(&mut out);
    if let Err(e) = end {
        assert!(
            e.kind() == std::io::ErrorKind::ConnectionReset,
            "admin read failed: {}",
            e.kind()
        );
    }
    // The error would hold the bytes, so it is not formatted.
    let Ok(text) = String::from_utf8(out) else {
        panic!("the response is not UTF-8")
    };
    text
}

/// Sends `bytes` and returns the single response line as JSON.
fn exchange(socket: &Path, bytes: &[u8]) -> Value {
    let mut s = connect(socket);
    let _ = s.write_all(bytes);
    one_line(&read_all(&mut s))
}

/// The response is exactly one line, then the connection closes.
fn one_line(text: &str) -> Value {
    assert!(
        text.ends_with('\n') && text.matches('\n').count() == 1,
        "the response is not exactly one line"
    );
    serde_json::from_str(text).expect("the response is not JSON")
}

fn ask(socket: &Path, request: Value) -> Value {
    exchange(socket, format!("{request}\n").as_bytes())
}

fn ok(socket: &Path, cmd: &str) -> Value {
    let r = ask(socket, json!({ "cmd": cmd }));
    assert_eq!(r["ok"], true, "{cmd} failed");
    r
}

fn assert_refused(r: &Value) {
    assert_eq!(r["ok"], false);
    assert!(
        r["error"].as_str().is_some_and(|e| !e.is_empty()),
        "no error text"
    );
}

fn cli(args: &[&str]) -> Output {
    ports::output(Command::new(BIN).args(args)).unwrap()
}

fn http_get(addr: &str, extra: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(WAIT)).unwrap();
    s.write_all(
        format!("GET / HTTP/1.1\r\nHost: x.test\r\n{extra}Connection: close\r\n\r\n").as_bytes(),
    )
    .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out
}

fn mode(path: &Path) -> u32 {
    std::fs::symlink_metadata(path)
        .unwrap()
        .permissions()
        .mode()
        & 0o7777
}

/// The names in `dir` other than the files a test wrote.
fn entries(dir: &Path) -> Vec<String> {
    let mut names: Vec<String> = std::fs::read_dir(dir)
        .unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    names
}

fn id(flag: &str) -> String {
    let out = ports::output(Command::new("id").arg(flag)).unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap().trim().to_string()
}

// Socket creation and permissions.

/// Security. Regression that fails it: the socket's mode is left to the umask (no explicit
/// chmod), or the private staging directory is left behind.
#[test]
fn admin_socket_default_permissions_owner_only() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, _) = rig.start();
    let meta = std::fs::symlink_metadata(&rig.socket).unwrap();
    assert!(meta.file_type().is_socket());
    assert_eq!(mode(&rig.socket), 0o600);
    // `user` is unset: the running uid, which owns the directory the test made.
    assert_eq!(meta.uid(), std::fs::metadata(&rig.sock_dir).unwrap().uid());
    assert_eq!(entries(&rig.sock_dir), ["admin.sock"]);
}

/// Security. Regression that fails it: `admin_group` is ignored (mode stays 0600, or the
/// socket keeps the group it inherited instead of being chowned).
///
/// Needs a user with a second group (`id -G` lists more than `id -g`): without one a new
/// socket has the configured group anyway, so the test fails and does not pass blind.
#[test]
fn admin_socket_group_opt_in() {
    let group = id("-gn");
    let gid: u32 = id("-g").parse().unwrap();
    let rig = Rig::new(&format!("admin_group = \"{group}\""), LISTENER);
    // New files take the directory's group (BSD, or setgid on Linux): give the directory
    // another of this user's groups, so only an explicit chown yields the configured one.
    id("-G")
        .split_whitespace()
        .map(|g| g.parse::<u32>().unwrap())
        .filter(|&g| g != gid)
        .find(|&g| std::os::unix::fs::chown(&rig.sock_dir, None, Some(g)).is_ok())
        .expect(
            "cannot test admin_group: run the tests as a user with a secondary group, \
             otherwise a missing chown is invisible",
        );
    std::fs::set_permissions(&rig.sock_dir, std::fs::Permissions::from_mode(0o2700)).unwrap();
    let probe = rig.sock_dir.join("probe");
    std::fs::write(&probe, "").unwrap();
    assert_ne!(
        std::fs::metadata(&probe).unwrap().gid(),
        gid,
        "cannot test admin_group: new files do not take the directory's group here"
    );
    std::fs::remove_file(&probe).unwrap();
    let (_anvil, _) = rig.start();
    assert_eq!(mode(&rig.socket), 0o660);
    assert_eq!(std::fs::metadata(&rig.socket).unwrap().gid(), gid);
    assert_eq!(ok(&rig.socket, "show-config")["ok"], true);
}

/// Security. Regression that fails it: a default admin socket is created without
/// `[global] admin_socket`.
#[test]
fn admin_socket_absent_without_config() {
    let dir = tempfile::tempdir().unwrap();
    let config = dir.path().join("anvil.toml");
    std::fs::write(&config, LISTENER).unwrap();
    let mut anvil = Anvil::start(&config);
    anvil.listener();
    assert!(
        !anvil.seen.iter().any(|l| l.contains("admin socket")),
        "an admin socket was announced"
    );
    assert_eq!(entries(dir.path()), ["anvil.toml"]);
    let socket = dir.path().join("admin.sock");
    let out = cli(&["admin", "show-config", "--socket", socket.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(err.contains("cannot connect to admin socket"), "{err}");
    assert!(!err.contains("panicked"), "{err}");
}

/// Security. Regression that fails it: the group is only looked up when it is used, or an
/// unknown one is ignored and the socket stays owner-only.
#[test]
fn unknown_admin_group_is_startup_error() {
    let rig = Rig::new("admin_group = \"anvil-no-such-group\"", LISTENER);
    let out = cli(&["validate", rig.config.to_str().unwrap()]);
    assert_eq!(out.status.code(), Some(1));
    let err = String::from_utf8(out.stderr).unwrap();
    assert!(
        err.contains("admin_group") && err.contains("anvil-no-such-group"),
        "{err}"
    );
    let (success, err) = Anvil::start(&rig.config).exit();
    assert!(!success);
    assert!(err.contains("admin_group"), "{err}");
    assert!(std::fs::symlink_metadata(&rig.socket).is_err());
}

/// Security. Regression that fails it: startup replaces whatever holds the path, taking
/// the socket from a running process.
#[test]
fn live_admin_socket_refuses_start() {
    let rig = Rig::new("", LISTENER);
    let other = UnixListener::bind(&rig.socket).unwrap();
    let inode = std::fs::metadata(&rig.socket).unwrap().ino();
    let (success, err) = Anvil::start(&rig.config).exit();
    assert!(!success);
    assert!(err.contains("another process is listening"), "{err}");
    assert_eq!(std::fs::metadata(&rig.socket).unwrap().ino(), inode);
    assert_eq!(entries(&rig.sock_dir), ["admin.sock"]);
    drop(other);
}

/// Regression caught: the socket left by a stopped process blocks the next start.
#[test]
fn stale_admin_socket_is_replaced() {
    let rig = Rig::new("", LISTENER);
    ports::locked(|| drop(UnixListener::bind(&rig.socket).unwrap()));
    std::fs::set_permissions(&rig.socket, std::fs::Permissions::from_mode(0o666)).unwrap();
    let (_anvil, _) = rig.start();
    assert_eq!(mode(&rig.socket), 0o600);
    ok(&rig.socket, "show-config");
}

/// Security. Regression that fails it: startup renames over a path that is not a socket (a
/// file an operator keeps there, or a symlink).
#[test]
fn non_socket_at_admin_path_refuses_start() {
    let rig = Rig::new("", LISTENER);
    std::fs::write(&rig.socket, "keep me").unwrap();
    let (success, err) = Anvil::start(&rig.config).exit();
    assert!(!success);
    assert!(err.contains("is not a socket"), "{err}");
    assert_eq!(std::fs::read_to_string(&rig.socket).unwrap(), "keep me");

    // A symlink to a stale socket is still not a socket.
    std::fs::remove_file(&rig.socket).unwrap();
    let target = rig.dir.path().join("elsewhere");
    ports::locked(|| drop(UnixListener::bind(&target).unwrap()));
    std::os::unix::fs::symlink(&target, &rig.socket).unwrap();
    let (success, err) = Anvil::start(&rig.config).exit();
    assert!(!success);
    assert!(err.contains("is not a socket"), "{err}");
    assert!(
        std::fs::symlink_metadata(&rig.socket)
            .unwrap()
            .file_type()
            .is_symlink()
    );
}

/// Security. Regression that fails it: the socket is created in a directory where other
/// users can swap it for their own, or (sticky) plant the path before anvil does.
#[test]
fn admin_socket_in_a_shared_writable_directory_refuses_start() {
    for bits in [0o777, 0o770, 0o720, 0o702, 0o1777, 0o1770] {
        let rig = Rig::new("", LISTENER);
        std::fs::set_permissions(&rig.sock_dir, std::fs::Permissions::from_mode(bits)).unwrap();
        let (success, err) = Anvil::start(&rig.config).exit();
        assert!(!success, "started in a directory of mode {bits:o}");
        assert!(err.contains("writable by group or others"), "{err}");
        assert!(entries(&rig.sock_dir).is_empty());
    }
}

/// Security. Regression that fails it: only the socket's own directory is checked, so
/// whoever can write a directory above it can move it aside and put their own there.
#[test]
fn admin_socket_below_a_shared_writable_directory_refuses_start() {
    let rig = Rig::new("", LISTENER);
    let open = rig.dir.path().join("open");
    let inner = open.join("inner");
    std::fs::create_dir_all(&inner).unwrap();
    std::fs::set_permissions(&inner, std::fs::Permissions::from_mode(0o700)).unwrap();
    let socket = inner.join("admin.sock");
    let text = std::fs::read_to_string(&rig.config).unwrap();
    std::fs::write(
        &rig.config,
        text.replace(rig.socket.to_str().unwrap(), socket.to_str().unwrap()),
    )
    .unwrap();
    for bits in [0o777, 0o770] {
        std::fs::set_permissions(&open, std::fs::Permissions::from_mode(bits)).unwrap();
        let (success, err) = Anvil::start(&rig.config).exit();
        assert!(!success, "started below a directory of mode {bits:o}");
        assert!(err.contains("open is writable by"), "{err}");
        assert!(entries(&inner).is_empty());
    }
    // Sticky: others cannot move what is not theirs.
    std::fs::set_permissions(&open, std::fs::Permissions::from_mode(0o1777)).unwrap();
    let mut anvil = Anvil::start(&rig.config);
    anvil.wait_err("anvil: admin socket on");
    ok(&socket, "show-config");
}

/// Security. Regression that fails it: a reload accepts a new `admin_socket` or
/// `admin_group` and reports success while the old socket and permissions stay.
#[test]
fn reload_refuses_an_admin_socket_change() {
    let rig = Rig::new("", LISTENER);
    let (mut anvil, _) = rig.start();
    let group = id("-gn");
    let text = std::fs::read_to_string(&rig.config).unwrap();
    std::fs::write(
        &rig.config,
        text.replacen(
            "[global]\n",
            &format!("[global]\nadmin_group = \"{group}\"\n"),
            1,
        ),
    )
    .unwrap();
    let pid = anvil.child.id().to_string();
    assert!(
        ports::status(Command::new("kill").args(["-HUP", &pid]))
            .unwrap()
            .success()
    );
    anvil.wait_err("anvil: reload failed");
    anvil.wait_err("admin_socket or admin_group changed");
}

// Show commands.

const SITES: &str = r#"
[maps.hosts]
file = "hosts.map"

[lists.blocked]
file = "blocked.lst"
kind = "string"

[upstreams.app]
servers = ["127.0.0.1:9", "127.0.0.1:10"]

[upstreams.other]
servers = ["127.0.0.1:11"]

[sites.mapped-site-value]
upstream = "app"

[sites.b]
upstream = "other"
"#;

/// A rig with a map, a list, two upstreams and two sites.
fn data_rig() -> Rig {
    let rig = Rig::new("", &format!("{SITES}\n{LISTENER}"));
    std::fs::write(
        rig.dir.path().join("hosts.map"),
        "mapped-key.test mapped-site-value\nsecond.test b\n",
    )
    .unwrap();
    std::fs::write(
        rig.dir.path().join("blocked.lst"),
        "listed-entry-one\nlisted-entry-two\nlisted-entry-three\n",
    )
    .unwrap();
    rig
}

#[test]
fn show_config_matches_validate_counts() {
    let rig = data_rig();
    let (_anvil, _) = rig.start();
    let r = ok(&rig.socket, "show-config");
    let line = format!(
        "ok: {} listeners, {} sites, {} upstreams, {} maps ({} entries), {} lists ({} entries)\n",
        r["listeners"],
        r["sites"],
        r["upstreams"],
        r["maps"],
        r["map_entries"],
        r["lists"],
        r["list_entries"]
    );
    let out = cli(&["validate", rig.config.to_str().unwrap()]);
    assert_eq!(String::from_utf8(out.stdout).unwrap(), line);
    assert_eq!(r["config"], rig.config.to_str().unwrap());
    assert!(
        r["loaded_at"]
            .as_str()
            .is_some_and(|t| t.len() == 24 && t.ends_with('Z'))
    );
    assert!(
        r["policy_hash"]
            .as_str()
            .is_some_and(|h| h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
    );
}

/// The hash and load time follow the running snapshot, not the file.
#[test]
fn show_config_hash_changes_only_on_reload() {
    let rig = data_rig();
    let (mut anvil, _) = rig.start();
    let before = ok(&rig.socket, "show-config");
    std::fs::write(rig.dir.path().join("blocked.lst"), "other\n").unwrap();
    assert_eq!(ok(&rig.socket, "show-config"), before);
    let pid = anvil.child.id().to_string();
    assert!(
        ports::status(Command::new("kill").args(["-HUP", &pid]))
            .unwrap()
            .success()
    );
    anvil.wait_err("anvil: reloaded");
    let after = ok(&rig.socket, "show-config");
    assert_ne!(after["policy_hash"], before["policy_hash"]);
    assert_eq!(after["list_entries"], 1);
}

fn maps_by_name(r: &Value) -> (Value, Value) {
    (
        r["maps"][0]["entries"].clone(),
        r["lists"][0]["entries"].clone(),
    )
}

/// Regression that fails it: `reload-map` reads every data file again (or the config),
/// so a list changed on disk is swapped in with the map; or what it builds differs from
/// a full load of the same files (the hash would show it).
#[test]
fn reload_map_swaps_only_that_file() {
    let rig = data_rig();
    let (anvil, _) = rig.start();
    let before = ok(&rig.socket, "show-config");
    std::fs::write(
        rig.dir.path().join("hosts.map"),
        "mapped-key.test mapped-site-value\nsecond.test b\nthird.test b\n",
    )
    .unwrap();
    let list = rig.dir.path().join("blocked.lst");
    let original = std::fs::read_to_string(&list).unwrap();
    std::fs::write(&list, "only-one\n").unwrap();
    let r = ask(&rig.socket, json!({ "cmd": "reload-map", "map": "hosts" }));
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["entries"], 3);
    let maps = ok(&rig.socket, "show-maps");
    assert_eq!(
        maps_by_name(&maps),
        (json!(3), json!(3)),
        "the list was read too"
    );
    let after = ok(&rig.socket, "show-config");
    assert_ne!(after["policy_hash"], before["policy_hash"]);
    assert_eq!(after["map_entries"], 3);
    assert_eq!(after["list_entries"], 3);
    // A full reload of the same files builds the same snapshot.
    std::fs::write(&list, original).unwrap();
    assert_eq!(ok(&rig.socket, "reload")["ok"], true);
    assert_eq!(
        ok(&rig.socket, "show-config")["policy_hash"],
        after["policy_hash"]
    );
    // The list alone.
    std::fs::write(&list, "only-one\n").unwrap();
    let r = ask(
        &rig.socket,
        json!({ "cmd": "reload-map", "list": "blocked" }),
    );
    assert_eq!(r["entries"], 1, "{r}");
    assert_eq!(
        maps_by_name(&ok(&rig.socket, "show-maps")),
        (json!(3), json!(1))
    );
    let lines: Vec<Value> = std::iter::from_fn(|| anvil.out.recv_timeout(WAIT).ok())
        .take(3)
        .map(|l| serde_json::from_str(&l).unwrap())
        .collect();
    let commands: Vec<&Value> = lines.iter().map(|l| &l["command"]).collect();
    assert_eq!(commands, ["reload-map", "reload", "reload-map"]);
    assert!(lines.iter().all(|l| l["outcome"] == "ok"));
}

/// Regression that fails it: `reload-map` widens a `[trusted_proxies]` list to the whole
/// Internet without the warning `validate`, startup and `reload` give for it.
#[test]
fn reload_map_warns_on_a_broad_trusted_list() {
    let rig = Rig::new(
        "",
        &format!(
            "[lists.proxies]\nfile = \"proxies.lst\"\nkind = \"cidr\"\n\
             [trusted_proxies.edge]\nlist = \"proxies\"\nheader = \"X-Real\"\n{LISTENER}"
        ),
    );
    let list = rig.dir.path().join("proxies.lst");
    std::fs::write(&list, "192.0.2.0/24\n").unwrap();
    let (_anvil, _) = rig.start();
    let r = ask(
        &rig.socket,
        json!({ "cmd": "reload-map", "list": "proxies" }),
    );
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["diagnostics"], json!([]), "{r}");
    std::fs::write(&list, "0.0.0.0/0\n").unwrap();
    let r = ask(
        &rig.socket,
        json!({ "cmd": "reload-map", "list": "proxies" }),
    );
    assert_eq!(r["ok"], true, "{r}");
    assert_eq!(r["entries"], 1, "{r}");
    assert_eq!(
        r["diagnostics"],
        json!([
            "warning: trusted_proxies list \"proxies\" contains 0.0.0.0/0: every address in it \
             may set its own client address, and is exempt from max_connections_per_ip and \
             max_requests_per_client"
        ]),
        "{r}"
    );
}

/// Regression that fails it: a `reload-map` whose file does not load or compile swaps in
/// part of it (or an empty map), or says nothing about why.
#[test]
fn reload_map_bad_file_keeps_old_data() {
    let rig = data_rig();
    let (_anvil, _) = rig.start();
    let before = ok(&rig.socket, "show-config");
    let map = rig.dir.path().join("hosts.map");
    for (bad, why) in [
        ("good.test b\nonly-one-field\n", "expected 2 fields"),
        ("good.test b\nother.test no-such-site\n", "is not a site"),
    ] {
        std::fs::write(&map, bad).unwrap();
        let r = ask(&rig.socket, json!({ "cmd": "reload-map", "map": "hosts" }));
        assert_refused(&r);
        assert!(r["diagnostics"].to_string().contains(why), "{r}");
        assert_eq!(ok(&rig.socket, "show-config"), before);
    }
    std::fs::remove_file(&map).unwrap();
    let r = ask(&rig.socket, json!({ "cmd": "reload-map", "map": "hosts" }));
    assert_refused(&r);
    assert!(
        r["diagnostics"].to_string().contains("cannot read file"),
        "{r}"
    );
    assert_eq!(ok(&rig.socket, "show-config"), before);
}

/// Regression that fails it: `reload-map` accepts a name the config does not declare (or
/// one of the other kind), takes more than one target, or repeats the name it was sent.
#[test]
fn reload_map_unknown_is_refused() {
    let rig = data_rig();
    let (_anvil, _) = rig.start();
    for (request, error) in [
        (
            json!({ "cmd": "reload-map", "map": "nope-6d1e" }),
            "unknown map",
        ),
        (
            json!({ "cmd": "reload-map", "list": "hosts" }),
            "unknown list",
        ),
        (
            json!({ "cmd": "reload-map", "map": "blocked" }),
            "unknown map",
        ),
        (json!({ "cmd": "reload-map" }), "takes one field"),
        (
            json!({ "cmd": "reload-map", "map": "hosts", "list": "blocked" }),
            "takes one field",
        ),
        (json!({ "cmd": "reload-map", "map": 7 }), "takes one field"),
    ] {
        let r = ask(&rig.socket, request);
        assert_refused(&r);
        assert!(text(&r["error"]).contains(error), "{r}");
        assert!(!r.to_string().contains("nope-6d1e"), "the name is repeated");
    }
}

/// Regression that fails it: `renew-cert` accepts a name the ACME plan does not hold, or
/// claims an attempt when there is no `[acme]` or no running scheduler.
#[test]
fn renew_cert_unknown_or_unavailable_is_refused() {
    let rig = data_rig();
    let (_anvil, _) = rig.start();
    let r = ask(
        &rig.socket,
        json!({ "cmd": "renew-cert", "name": "example.com" }),
    );
    assert_refused(&r);
    assert!(text(&r["error"]).contains("no [acme] section"), "{r}");
    let r = ask(&rig.socket, json!({ "cmd": "renew-cert" }));
    assert!(text(&r["error"]).contains("takes one field"), "{r}");

    // Port 9 never answers: the scheduler never starts.
    let rig = acme_rig();
    let mut anvil = Anvil::start(&rig.config);
    anvil.wait_err("anvil: admin socket on");
    let r = ask(
        &rig.socket,
        json!({ "cmd": "renew-cert", "name": "nope-5c2a.example" }),
    );
    assert_refused(&r);
    assert_eq!(text(&r["error"]), "unknown certificate");
    let r = ask(
        &rig.socket,
        json!({ "cmd": "renew-cert", "name": "example.com" }),
    );
    assert_refused(&r);
    assert!(text(&r["error"]).contains("not started"), "{r}");
}

/// Regression that fails it: the `reload` line leaves out how many diagnostics there were,
/// or counts the wrong list.
#[test]
fn reload_line_counts_diagnostics() {
    let rig = Rig::new("", LISTENER);
    let (anvil, _) = rig.start();
    assert_eq!(ok(&rig.socket, "reload")["diagnostics"], json!([]));
    let line: Value = serde_json::from_str(&anvil.out.recv_timeout(WAIT).unwrap()).unwrap();
    assert_eq!(line["outcome"], "ok");
    assert_eq!(line["diagnostics"], 0);
    let text = std::fs::read_to_string(&rig.config).unwrap();
    std::fs::write(
        &rig.config,
        text + "\n[sites.x]\nupstream = \"nope\"\n[sites.y]\nupstream = \"nope\"\n",
    )
    .unwrap();
    let r = ask(&rig.socket, json!({ "cmd": "reload" }));
    assert_refused(&r);
    let n = r["diagnostics"].as_array().unwrap().len();
    assert_eq!(n, 2, "{r}");
    let line: Value = serde_json::from_str(&anvil.out.recv_timeout(WAIT).unwrap()).unwrap();
    assert_eq!(line["outcome"], "error");
    assert_eq!(line["diagnostics"], n);
}

/// Security. Regression that fails it: `show-maps` reports a map or list entry.
#[test]
fn show_maps_lists_paths_and_counts() {
    let rig = data_rig();
    let (_anvil, _) = rig.start();
    let r = ok(&rig.socket, "show-maps");
    let path = |f: &str| rig.dir.path().join(f).display().to_string();
    assert_eq!(
        r["maps"],
        json!([{ "name": "hosts", "file": path("hosts.map"), "entries": 2 }])
    );
    assert_eq!(
        r["lists"],
        json!([{ "name": "blocked", "file": path("blocked.lst"), "entries": 3 }])
    );
    // Names, paths and counts only: no entry of either file.
    let text = r.to_string();
    for data in ["mapped-key", "mapped-site-value", "listed-entry"] {
        assert!(!text.contains(data), "show-maps holds file data");
    }
}

#[test]
fn show_server_lists_every_server() {
    let rig = data_rig();
    let (_anvil, _) = rig.start();
    let r = ok(&rig.socket, "show-server");
    assert_eq!(
        r["servers"],
        json!([
            { "upstream": "app", "address": "127.0.0.1:9", "state": "up",
              "admin_state": "up", "open_connections": 0, "role": "normal" },
            { "upstream": "app", "address": "127.0.0.1:10", "state": "up",
              "admin_state": "up", "open_connections": 0, "role": "normal" },
            { "upstream": "other", "address": "127.0.0.1:11", "state": "up",
              "admin_state": "up", "open_connections": 0, "role": "normal" },
        ])
    );
}

/// Regression caught: `show-server` does not say which server is a backup, or
/// `show-upstreams` does not say whether an upstream is on its backups (false before any
/// request, true once a request was given to a backup).
#[test]
fn show_server_and_upstreams_report_backups() {
    let rest = "[upstreams.app]\nservers = [\"127.0.0.1:9\", { addr = \"127.0.0.1:10\", backup = true }]\n\n\
                [upstreams.plain]\nservers = [\"127.0.0.1:11\"]\n\n\
                [sites.app]\nupstream = \"app\"\n\n\
                [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n";
    let rig = Rig::new("", rest);
    let (_anvil, addr) = rig.start();
    let r = ok(&rig.socket, "show-server");
    let roles: Vec<(String, String)> = r["servers"]
        .as_array()
        .expect("servers is a list")
        .iter()
        .map(|e| {
            (
                e["address"].as_str().unwrap().to_string(),
                e["role"].as_str().unwrap().to_string(),
            )
        })
        .collect();
    let want = [
        ("127.0.0.1:9", "normal"),
        ("127.0.0.1:10", "backup"),
        ("127.0.0.1:11", "normal"),
    ];
    assert_eq!(
        roles,
        want.map(|(a, b)| (a.to_string(), b.to_string())).to_vec()
    );
    let on_backups = || -> Vec<(String, Value)> {
        let r = ok(&rig.socket, "show-upstreams");
        r["upstreams"]
            .as_array()
            .expect("upstreams is a list")
            .iter()
            .map(|e| {
                (
                    e["name"].as_str().unwrap().to_string(),
                    e["on_backups"].clone(),
                )
            })
            .collect()
    };
    assert_eq!(
        on_backups(),
        vec![
            ("app".to_string(), json!(false)),
            ("plain".to_string(), json!(false))
        ]
    );
    // The normal server drained: the next request is given to the backup. Nothing listens
    // there, which does not matter: being given the request is what puts `app` on it.
    let r = ask(
        &rig.socket,
        json!({ "cmd": "set-server", "upstream": "app", "addr": "127.0.0.1:9", "state": "drain" }),
    );
    assert_eq!(r["ok"], true);
    assert!(http_get(&addr, "").starts_with("HTTP/1.1 "));
    assert_eq!(
        on_backups(),
        vec![
            ("app".to_string(), json!(true)),
            ("plain".to_string(), json!(false))
        ]
    );
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StickResponse {
    ok: bool,
    tables: Vec<StickRow>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StickRow {
    table: String,
    size: u64,
    entries: u64,
    evictions: u64,
    totals: StickCounts,
    /// Only for a `shared` table.
    shared: Option<StickShared>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct StickShared {
    resets: u64,
    too_far_ahead: u64,
    origins_full: u64,
    folds: u64,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StickCounts {
    http_req: Option<u64>,
    http_err: Option<u64>,
    conn_cur: Option<u64>,
    #[serde(default)]
    gpc: Vec<u64>,
}

const STICK: &str = r#"
[stick_tables.per_ip]
key = "src_ip"
store = ["http_req_rate(1m)", "http_err_rate(1m)", "conn_cur"]
size = 100
expire = "2m"

[stick_tables.per_token]
key = { header = "x-token" }
store = ["http_req_rate(1m)"]
size = 1
expire = "2m"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]

[[listeners.rules]]
then = [{ track = "per_ip" }]

[[listeners.rules]]
then = [{ track = "per_token" }]

[[listeners.rules]]
then = [{ respond = { status = 200, body = "ok" } }]
"#;

/// Security. Regression that fails it: `show-stick` reports entries (top keys, a dump) or
/// any other field that holds a table key.
#[test]
fn show_stick_never_contains_raw_key() {
    const KEY: &str = "stick-key-7f3a91c2e5";
    const OTHER: &str = "stick-key-second-40bd";
    let rig = Rig::new("", STICK);
    let (_anvil, addr) = rig.start();
    // `per_token` holds one key: the second evicts the first.
    for key in [KEY, OTHER, KEY] {
        let r = http_get(&addr, &format!("X-Token: {key}\r\n"));
        assert!(r.starts_with("HTTP/1.1 200"), "request not served");
    }
    let mut s = connect(&rig.socket);
    s.write_all(b"{\"cmd\":\"show-stick\"}\n").unwrap();
    let text = read_all(&mut s);
    for secret in [KEY, OTHER, "127.0.0.1", "7f000001", "127,0,0,1"] {
        assert!(!text.contains(secret), "show-stick holds a table key");
    }
    // A field outside these types fails to parse: nothing here can hold a key.
    let Ok(r) = serde_json::from_str::<StickResponse>(&text) else {
        panic!("show-stick has an unexpected shape")
    };
    assert!(r.ok);
    let [ip, token] = &r.tables[..] else {
        panic!("expected two tables")
    };
    assert_eq!(ip.table, "per_ip");
    assert!(
        ip.shared.is_none() && token.shared.is_none(),
        "an unshared table's row has no shared events"
    );
    assert_eq!((ip.size, ip.entries, ip.evictions), (100, 1, 0));
    assert_eq!(ip.totals.http_req, Some(3));
    assert_eq!(ip.totals.http_err, Some(0));
    assert!(ip.totals.conn_cur.is_some());
    assert!(ip.totals.gpc.is_empty());
    assert_eq!(token.table, "per_token");
    assert_eq!((token.size, token.entries, token.evictions), (1, 1, 2));
    assert_eq!(token.totals.http_req, Some(3));
    assert_eq!(token.totals.http_err, None);
    assert_eq!(token.totals.conn_cur, None);
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeersResponse {
    ok: bool,
    node: String,
    incarnation: u64,
    peers: Vec<PeerRow>,
}

/// One node name, one of three states, and numbers: nothing here can hold a table key, an
/// address or a path.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerRow {
    node: String,
    state: PeerState,
    since_last_message_ms: Option<u64>,
    clock_offset_ms: Option<i64>,
    queue: u64,
    resyncs: u64,
    tables_agreed: u64,
    tables_refused: u64,
    updates_ignored: u64,
    disconnects: u64,
}

#[derive(Deserialize, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
enum PeerState {
    Connecting,
    Up,
    Down,
}

fn unix_ms() -> u64 {
    let now = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH);
    u64::try_from(now.unwrap().as_millis()).unwrap()
}

/// Regression that fails it: without `[peers]`, `show-peers` is an unknown command, names
/// a node or an incarnation, or takes fields.
#[test]
fn show_peers_without_a_peers_section_is_empty() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, _) = rig.start();
    assert_eq!(
        ok(&rig.socket, "show-peers"),
        json!({ "ok": true, "peers": [] })
    );
    assert_refused(&ask(
        &rig.socket,
        json!({ "cmd": "show-peers", "node": "edge-b" }),
    ));
    let out = cli(&[
        "admin",
        "show-peers",
        "--socket",
        rig.socket.to_str().unwrap(),
    ]);
    assert!(out.status.success());
    let shown: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(shown, json!({ "ok": true, "peers": [] }));
}

/// Security. Regression that fails it: `show-peers` gains a field that can hold a table
/// key, a peer's address or a file path (it answers with node names and numbers only), or
/// the incarnation changes on reload.
#[test]
fn show_peers_reports_node_names_and_numbers_only() {
    let ca = common::Ca::new();
    let keys = tempfile::tempdir().unwrap();
    ca.write_peer(keys.path(), "edge-a");
    // Nothing listens at edge-b's address: its link never comes up.
    let (bind, other) = (ports::free_port(), ports::free_port());
    let nodes = [("edge-b", format!("127.0.0.1:{other}"))];
    let peers =
        common::Ca::peers_section(keys.path(), "edge-a", &format!("127.0.0.1:{bind}"), &nodes);
    let table = "[stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
                 size = 100\nexpire = \"2m\"\nshared = true\n";
    let rig = Rig::new("", &format!("{peers}\n{table}\n{LISTENER}"));
    let before = unix_ms();
    let (mut anvil, addr) = rig.start();
    let after = unix_ms();
    assert!(http_get(&addr, "").starts_with("HTTP/1.1 200"));

    let mut s = connect(&rig.socket);
    s.write_all(b"{\"cmd\":\"show-peers\"}\n").unwrap();
    let text = read_all(&mut s);
    let keys_dir = keys.path().display().to_string();
    for secret in ["127.0.0.1", "edge-a.key", &keys_dir] {
        assert!(
            !text.contains(secret),
            "show-peers holds an address or a path"
        );
    }
    // A field outside these types fails to parse.
    let Ok(r) = serde_json::from_str::<PeersResponse>(&text) else {
        panic!("show-peers has an unexpected shape")
    };
    assert!(r.ok);
    assert_eq!(r.node, "edge-a");
    assert!(
        (before..=after).contains(&r.incarnation),
        "the incarnation is not the Unix milliseconds of this start"
    );
    let [p] = &r.peers[..] else {
        panic!("expected one peer")
    };
    assert_eq!(p.node, "edge-b");
    assert_ne!(p.state, PeerState::Up);
    assert_eq!((p.since_last_message_ms, p.clock_offset_ms), (None, None));
    assert_eq!((p.queue, p.resyncs, p.disconnects), (0, 0, 0));
    assert_eq!(
        (p.tables_agreed, p.tables_refused, p.updates_ignored),
        (0, 0, 0)
    );

    // The incarnation is this process's, not the config's: a reload keeps it.
    let pid = anvil.child.id().to_string();
    assert!(
        ports::status(Command::new("kill").args(["-HUP", &pid]))
            .unwrap()
            .success()
    );
    anvil.wait_err("anvil: reloaded");
    let again: PeersResponse =
        serde_json::from_value(ok(&rig.socket, "show-peers")).expect("unexpected shape");
    assert_eq!(again.incarnation, r.incarnation);
    assert_eq!(again.peers.len(), 1);
}

/// Port 9 answers nothing, so the ACME account load only ever retries: no order, no DNS
/// query. The `[acme.dns]` provider makes every name issuable by dns-01.
fn acme_rig() -> Rig {
    let dir = tempfile::tempdir().unwrap();
    // The admin socket in a directory of its own (the sandbox refuses one beside the config).
    let socket = {
        let own = dir.path().join("s");
        std::fs::create_dir(&own).unwrap();
        own.join("admin.sock")
    };
    let config = dir.path().join("anvil.toml");
    let creds = dir.path().join("cf");
    std::fs::write(&creds, "not-a-real-token-93ab\n").unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    let store = dir.path().join("store");
    let text = format!(
        r#"[global]
admin_socket = "{socket}"

[upstreams.up]
servers = ["127.0.0.1:9"]

[sites.a]
upstream = "up"

[acme]
email = "ops@example.com"
ca = "https://127.0.0.1:9/dir"
store = "{store}"
http_port = 80
tls_port = 443
dns_resolvers = ["127.0.0.1:9"]

[[listeners]]
name = "https"
bind = ["127.0.0.1:0"]
tls = "auto"

[[listeners.rules]]
match = {{ host = "example.com" }}
then = [{{ site = "a" }}]

[[listeners.rules]]
match = {{ host = {{ suffix = ".example.org" }} }}
then = [{{ site = "a" }}]

[[listeners.rules]]
match = {{ host = "x.y.example.org" }}
then = [{{ site = "a" }}]

[[listeners.rules]]
match = {{ host = {{ suffix = "bare.example.net" }} }}
then = [{{ site = "a" }}]
"#,
        socket = socket.display(),
        store = store.display(),
    );
    let dns = format!(
        "\n[acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = \"{}\"\n\
         endpoint = \"http://127.0.0.1:9\"\n",
        creds.display()
    );
    std::fs::write(&config, text + &dns).unwrap();
    let sock_dir = socket.parent().unwrap().to_path_buf();
    Rig {
        dir,
        config,
        socket,
        sock_dir,
    }
}

fn text(v: &Value) -> &str {
    v.as_str().expect("not a string")
}

/// Security. Regression that fails it: `show-certs` reports the contents of a credential
/// file.
#[test]
fn show_certs_mirrors_validate_verbose() {
    let rig = acme_rig();
    let (_anvil, _) = rig.start();
    let r = ok(&rig.socket, "show-certs");
    let mut want = vec![format!(
        "certificates: {} names in {} certificates, {} cannot be issued",
        r["names"],
        r["planned"],
        r["unissuable"].as_array().unwrap().len()
    )];
    for n in r["issuable"].as_array().unwrap() {
        let how: Vec<&str> = n["challenges"]
            .as_array()
            .unwrap()
            .iter()
            .map(text)
            .collect();
        want.push(format!("  {}: {}", text(&n["name"]), how.join(", ")));
    }
    for n in r["unissuable"].as_array().unwrap() {
        want.push(format!(
            "  {}: cannot be issued: {}",
            text(&n["name"]),
            text(&n["reason"])
        ));
    }
    let out = cli(&["validate", "-v", rig.config.to_str().unwrap()]);
    let printed: Vec<String> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .skip_while(|l| !l.starts_with("certificates:"))
        .take_while(|l| !l.starts_with("sandbox preview"))
        .map(str::to_string)
        .collect();
    assert!(
        printed.len() > 3,
        "the config yields too few lines to compare"
    );
    assert_eq!(want, printed);
    // Nothing issued yet: every planned certificate is listed without one.
    let certs = r["certificates"].as_array().unwrap();
    assert_eq!(certs.len() as u64, r["planned"].as_u64().unwrap());
    for c in certs {
        assert_eq!(c["status"], "error");
        assert_eq!(c["not_after"], Value::Null);
        assert_eq!(c["last_attempt"], Value::Null);
    }
    assert!(
        !r.to_string().contains("not-a-real-token"),
        "show-certs holds a credential"
    );
}

/// Writes `<store>/<name>` with a self-signed certificate expiring at `not_after`.
fn write_cert(store: &Path, name: &str, not_after: time::OffsetDateTime) -> String {
    let dir = store.join(name);
    std::fs::create_dir_all(&dir).unwrap();
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()]).unwrap();
    params.not_before = not_after - time::Duration::days(90);
    params.not_after = not_after;
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = params.self_signed(&key).unwrap();
    std::fs::write(dir.join("fullchain.pem"), cert.pem()).unwrap();
    let key_path = dir.join("privkey.pem");
    std::fs::write(&key_path, key.serialize_pem()).unwrap();
    std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    key.serialize_pem()
}

/// Certificates from `[tls] cert_dir` are reported from the live resolver.
///
/// Security. Regression that fails it: `show-certs` reports private key material.
#[test]
fn show_certs_reports_loaded_certificates() {
    let certs = tempfile::tempdir().unwrap();
    let year = |y: i32| {
        time::Date::from_calendar_date(y, time::Month::March, 5)
            .unwrap()
            .midnight()
            .assume_utc()
    };
    let key = write_cert(certs.path(), "new.test", year(2090));
    write_cert(certs.path(), "old.test", year(2001));
    let rig = Rig::new(
        "",
        &format!(
            "[tls]\ncert_dir = \"{}\"\n{}",
            certs.path().display(),
            LISTENER.replace(
                "bind = [\"127.0.0.1:0\"]",
                "bind = [\"127.0.0.1:0\"]\ntls = \"auto\""
            )
        ),
    );
    let (_anvil, _) = rig.start();
    let r = ok(&rig.socket, "show-certs");
    assert_eq!(r["acme"], false);
    assert_eq!(
        r["certificates"],
        json!([
            { "name": "new.test", "status": "valid",
              "not_after": "2090-03-05T00:00:00.000Z", "last_attempt": null },
            { "name": "old.test", "status": "error",
              "not_after": "2001-03-05T00:00:00.000Z", "last_attempt": null },
        ])
    );
    let body = key.lines().nth(1).unwrap();
    assert!(
        !r.to_string().contains(body),
        "show-certs holds key material"
    );
}

// The wire protocol.

#[test]
fn malformed_request_gets_ok_false_not_a_crash() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, _) = rig.start();
    for line in [
        &b"not json\n"[..],
        b"\n",
        b"[1,2]\n",
        b"\"show-config\"\n",
        b"{\"verb\":\"show-config\"}\n",
        b"{\"cmd\":5}\n",
        b"{\"cmd\":\"no-such-command\"}\n",
        b"{\"cmd\":\"show-config\",\"extra\":1}\n",
        b"{\"cmd\":\"show-config\"} trailing\n",
        b"\xff\xfe\n",
    ] {
        assert_refused(&exchange(&rig.socket, line));
    }
    // A client that stops without ending its line: nothing runs.
    let mut s = connect(&rig.socket);
    s.write_all(b"{\"cmd\":\"show-config\"}").unwrap();
    s.shutdown(Shutdown::Write).unwrap();
    assert_refused(&one_line(&read_all(&mut s)));
    ok(&rig.socket, "show-config");
}

/// Security. Regression that fails it: an error message quotes what the client sent (a
/// serde message, or the unknown command's name).
#[test]
fn admin_errors_never_echo_the_request() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, _) = rig.start();
    for line in [
        "{\"cmd\":\"echo-me-5521\"}\n",
        "\"echo-me-5521\"\n",
        "{\"cmd\":{\"echo-me-5521\":1}}\n",
        "{\"cmd\":\"show-config\",\"echo-me-5521\":\"echo-me-5521\"}\n",
        "{\"cmd\":\"set-server\",\"state\":\"echo-me-5521\"}\n",
    ] {
        let r = exchange(&rig.socket, line.as_bytes());
        assert_refused(&r);
        assert!(!r.to_string().contains("echo-me"), "the request is echoed");
    }
}

/// Security. Regression that fails it: the request line is read without a bound.
#[test]
fn oversize_request_line_is_refused() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, _) = rig.start();
    // A valid command of exactly 64 KiB (newline excluded) is read; one byte more is not.
    let sized = |len: usize| {
        let head = "{\"cmd\":\"show-config\"";
        format!("{head}{}}}\n", " ".repeat(len - head.len() - 1))
    };
    assert_eq!(exchange(&rig.socket, sized(65_536).as_bytes())["ok"], true);
    assert_refused(&exchange(&rig.socket, sized(65_537).as_bytes()));
    // A line that never ends is answered without waiting for more.
    let mut s = connect(&rig.socket);
    let start = Instant::now();
    let _ = s.write_all(&vec![b'a'; 70_000]);
    assert_refused(&one_line(&read_all(&mut s)));
    assert!(
        start.elapsed() < Duration::from_secs(4),
        "waited for the line"
    );
}

/// Security. Regression that fails it: reading the request has no timeout.
#[test]
fn slow_request_times_out() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, _) = rig.start();
    let mut s = connect(&rig.socket);
    s.write_all(b"{\"cmd\":").unwrap();
    assert_refused(&one_line(&read_all(&mut s)));
}

/// Security. Regression that fails it: admin connections are not capped.
#[test]
fn admin_connections_are_capped() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, _) = rig.start();
    let held: Vec<UnixStream> = (0..64)
        .map(|_| {
            let mut s = connect(&rig.socket);
            s.write_all(b"{").unwrap();
            s
        })
        .collect();
    // Over the cap: closed at once, with no answer.
    let mut extra = connect(&rig.socket);
    let _ = extra.write_all(b"{\"cmd\":\"show-config\"}\n");
    let start = Instant::now();
    assert!(read_all(&mut extra).is_empty(), "served over the cap");
    assert!(
        start.elapsed() < Duration::from_secs(3),
        "held over the cap"
    );
    drop(held);
    // The slots come back.
    let end = Instant::now() + WAIT;
    loop {
        let mut s = connect(&rig.socket);
        let _ = s.write_all(b"{\"cmd\":\"show-config\"}\n");
        if !read_all(&mut s).is_empty() {
            break;
        }
        assert!(Instant::now() < end, "no slot was released");
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// Regression caught: connections are served one at a time, so one idle client blocks the
/// operator.
#[test]
fn two_concurrent_admin_connections_both_served() {
    let rig = data_rig();
    let (_anvil, _) = rig.start();
    let mut a = connect(&rig.socket);
    a.write_all(b"{\"cmd\":\"show-maps\"").unwrap();
    // B completes while A's request is still unfinished.
    let start = Instant::now();
    let b = ok(&rig.socket, "show-config");
    assert!(start.elapsed() < Duration::from_secs(3), "B waited for A");
    a.write_all(b"}\n").unwrap();
    let a = one_line(&read_all(&mut a));
    assert_eq!(a["maps"][0]["name"], "hosts");
    assert!(a.get("policy_hash").is_none());
    assert_eq!(b["maps"], 1);
}

const STATE_COMMANDS: [&str; 6] = [
    "reload",
    "reload-map",
    "renew-cert",
    "set-server",
    "drain",
    "upgrade-handoff",
];

/// Security. Regression that fails it: `show-*` commands are logged, a state-changing
/// command is not, or the line holds an argument's value.
#[test]
fn show_commands_not_logged() {
    let rig = Rig::new("", LISTENER);
    let (anvil, _) = rig.start();
    for cmd in [
        "show-config",
        "show-certs",
        "show-maps",
        "show-stick",
        "show-server",
        "show-upstreams",
    ] {
        ok(&rig.socket, cmd);
    }
    // Neither is a command.
    ask(&rig.socket, json!({ "cmd": "nonsense" }));
    exchange(&rig.socket, b"junk\n");
    for cmd in STATE_COMMANDS {
        let r = ask(
            &rig.socket,
            json!({ "cmd": cmd, "name": "argument-value-6c1d" }),
        );
        // Refused (no command here takes a `name` that means anything to it), without
        // repeating it.
        assert_refused(&r);
        assert!(
            !text(&r["error"]).contains("argument-value"),
            "the error repeats an argument"
        );
        // The first line after the show commands belongs to the first state change.
        let line = anvil.out.recv_timeout(WAIT).expect("no log line");
        assert!(!line.contains("argument-value"), "an argument was logged");
        let line: Value = serde_json::from_str(&line).unwrap();
        let mut keys: Vec<&String> = line.as_object().unwrap().keys().collect();
        keys.sort();
        // `reload` also counts its diagnostics (design 4.5).
        if cmd == "reload" {
            assert_eq!(keys, ["command", "diagnostics", "event", "outcome", "ts"]);
            assert_eq!(line["diagnostics"], 0);
        } else {
            assert_eq!(keys, ["command", "event", "outcome", "ts"]);
        }
        assert_eq!(line["event"], "admin");
        assert_eq!(line["command"], cmd);
        assert_eq!(line["outcome"], "error");
    }
    assert!(anvil.out.recv_timeout(Duration::from_millis(300)).is_err());
}

// `anvil admin`.

#[test]
fn admin_command_prints_response_and_exits_by_ok() {
    let rig = Rig::new("", LISTENER);
    let (anvil, _) = rig.start();
    let socket = rig.socket.to_str().unwrap();
    let out = cli(&["admin", "show-config", "--socket", socket]);
    assert_eq!(out.status.code(), Some(0));
    let printed = String::from_utf8(out.stdout).unwrap();
    assert!(printed.lines().count() > 3, "not pretty-printed");
    let r: Value = serde_json::from_str(&printed).unwrap();
    assert_eq!(r["ok"], true);
    assert_eq!(r["listeners"], 1);
    // Fields before and after `--socket`, in both spellings.
    let eq = format!("--socket={socket}");
    for args in [
        &["admin", "drain", "--name", "x", "--socket", socket][..],
        &["admin", "drain", "--socket", socket, "--name=x"],
        &["admin", &eq, "drain", "--name", "x"],
        &["admin", "drain", &eq, "--name", "x"],
    ] {
        let out = cli(args);
        assert_eq!(out.status.code(), Some(1));
        let r: Value = serde_json::from_slice(&out.stdout).unwrap();
        assert_eq!(r["error"], "drain takes no fields");
        anvil
            .out
            .recv_timeout(WAIT)
            .expect("drain did not reach the server");
    }
    // `--field value` pairs become request fields: show commands take none.
    let out = cli(&["admin", "show-config", "--name", "x", "--socket", socket]);
    assert_eq!(out.status.code(), Some(1));
    let r: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(r["error"], "show-config takes no fields");
}

#[test]
fn admin_command_rejects_bad_arguments() {
    for args in [
        &["admin", "drain", "stray"][..],
        &["admin", "drain", "--name"],
        &["admin", "drain", "--name", "a", "--name", "b"],
        &["admin", "drain", "--cmd", "reload"],
        &["admin", "drain", "--socket", "/a", "--socket", "/b"],
    ] {
        let out = cli(args);
        assert_eq!(out.status.code(), Some(2), "{args:?}");
        let err = String::from_utf8(out.stderr).unwrap();
        assert!(err.starts_with("error:"), "{err}");
    }
    let help = cli(&["admin", "--help"]);
    assert!(
        String::from_utf8(help.stdout)
            .unwrap()
            .contains("/run/anvil/admin.sock")
    );
}

/// Regression (fix round 1): with a relative config path (`anvil run conf/anvil.toml`) a
/// relative static root was joined to the config directory twice by the B4 check (which
/// then found nothing there and skipped it) and once by the handler, so a reload to
/// `root = "."` served the config directory, credentials beside the config included.
#[test]
fn a_reload_to_a_static_root_over_a_relative_config_directory_is_refused() {
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let conf = dir.path().join("conf");
    let www = dir.path().join("www");
    let sock_dir = dir.path().join("s");
    for d in [&conf, &www, &sock_dir] {
        std::fs::create_dir(d).unwrap();
    }
    std::fs::set_permissions(&sock_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(www.join("site.txt"), "site").unwrap();
    std::fs::write(conf.join("creds.txt"), "secret").unwrap();
    let socket = sock_dir.join("admin.sock");
    let config = |root: &str| {
        format!(
            "[global]\nadmin_socket = \"{}\"\n\n[handlers.static_files.w]\nroot = \"{root}\"\n\n\
             [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\n\
             [[listeners.rules]]\nthen = [{{ handler = \"w\" }}]\n",
            socket.display()
        )
    };
    std::fs::write(conf.join("anvil.toml"), config("../www")).unwrap();
    let child = ports::spawn(
        Command::new(BIN)
            .current_dir(dir.path())
            .args(["run", "conf/anvil.toml"])
            .stdout(Stdio::piped())
            .stderr(Stdio::piped()),
    )
    .unwrap();
    let mut anvil = {
        let mut child = child;
        let out = lines_of(child.stdout.take().unwrap());
        let err = lines_of(child.stderr.take().unwrap());
        Anvil {
            child,
            out,
            err,
            seen: Vec::new(),
        }
    };
    anvil.wait_err("anvil: admin socket on");
    let addr = anvil.listener();
    let get = |path: &str| {
        let mut s = TcpStream::connect(&addr).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n").as_bytes(),
        )
        .unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    };
    assert!(get("/site.txt").starts_with("HTTP/1.1 200"));
    std::fs::write(conf.join("anvil.toml"), config(".")).unwrap();
    let r = ask(&socket, json!({ "cmd": "reload" }));
    assert_eq!(r["ok"], false, "{r}");
    assert!(r.to_string().contains("the config file's directory"), "{r}");
    let creds = get("/creds.txt");
    assert!(!creds.contains("secret"), "{creds}");
    assert!(get("/site.txt").starts_with("HTTP/1.1 200"));
}

/// `show-capacity` answers the live admission state under `CapacityReport`'s names, plus
/// the configured ceiling. Production startup installs the host's capacity: the child here
/// is a real `anvil run`, so a non-null `fd_limit` shows the unchecked default is not in use.
#[test]
fn show_capacity_reports_the_live_state() {
    let rig = Rig::new("", LISTENER);
    let (_anvil, addr) = rig.start();
    let r = ok(&rig.socket, "show-capacity");
    for field in [
        "fd_limit",
        "fd_reserve",
        "sockets_held",
        "memory_source",
        "memory_limit",
        "memory_available",
        "memory_sample_age_ms",
        "memory_samples",
        "refused_ceiling",
        "refused_descriptors",
        "refused_memory",
        "max_connections",
    ] {
        assert!(r.get(field).is_some(), "show-capacity has no {field}");
    }
    assert!(r["max_connections"].is_null());
    assert!(
        r["fd_limit"].as_u64().is_some_and(|n| n > 0),
        "startup did not install the host capacity: {r}"
    );
    assert!(r["fd_reserve"].as_u64().is_some_and(|n| n >= 64));
    for reason in ["refused_ceiling", "refused_descriptors", "refused_memory"] {
        assert_eq!(r[reason], 0, "{reason}");
    }
    // An open client connection is a held socket.
    let mut client = TcpStream::connect(&addr).unwrap();
    client
        .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        .unwrap();
    let mut seen = [0u8; 1];
    client.set_read_timeout(Some(WAIT)).unwrap();
    client.read_exact(&mut seen).unwrap();
    let r = ok(&rig.socket, "show-capacity");
    assert!(r["sockets_held"].as_u64().is_some_and(|n| n >= 1), "{r}");
    drop(client);
    // The command takes no fields.
    let r = ask(&rig.socket, json!({ "cmd": "show-capacity", "x": "y" }));
    assert_refused(&r);
    assert_eq!(r["error"], "show-capacity takes no fields");
}

#[test]
fn show_capacity_reports_a_set_ceiling() {
    let rig = Rig::new("[global.limits]\nmax_connections = 321\n", LISTENER);
    let (_anvil, _) = rig.start();
    let r = ok(&rig.socket, "show-capacity");
    assert_eq!(r["max_connections"], 321);
}

/// A backend that answers every request with a 200, except `/hold`, which it keeps until
/// `release` is set. One thread per connection; it exits with the test process.
fn holding_backend(release: std::sync::Arc<std::sync::atomic::AtomicBool>) -> std::net::SocketAddr {
    use std::sync::atomic::Ordering;
    let listener = ports::locked(|| std::net::TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    std::thread::spawn(move || {
        for conn in listener.incoming().map_while(Result::ok) {
            let release = release.clone();
            std::thread::spawn(move || {
                let mut conn = conn;
                let mut seen = Vec::new();
                let mut buf = [0u8; 1024];
                while !seen.windows(4).any(|w| w == b"\r\n\r\n") {
                    match conn.read(&mut buf) {
                        Ok(0) | Err(_) => return,
                        Ok(n) => seen.extend_from_slice(&buf[..n]),
                    }
                }
                if seen.starts_with(b"GET /hold ") {
                    while !release.load(Ordering::SeqCst) {
                        std::thread::sleep(Duration::from_millis(10));
                    }
                }
                let _ = conn.write_all(
                    b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                );
            });
        }
    });
    addr
}

/// `show-upstreams` answers one entry per upstream, with every key, the ceiling as a number
/// or null, a known state, and the per-client refusal counted.
#[test]
fn show_upstreams_reports_each_limiter() {
    let release = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let backend = holding_backend(release.clone());
    let rest = format!(
        "[upstreams.fixed]\nservers = [\"{backend}\"]\nadaptive_limit = false\n\
         max_requests_per_client = 1\n\n\
         [upstreams.capped]\nservers = [\"{backend}\"]\nmax_connections = 50\n\n\
         [sites.fixed]\nupstream = \"fixed\"\n\n\
         [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"fixed\"\n"
    );
    let rig = Rig::new("", &rest);
    let (_anvil, addr) = rig.start();
    let entries = |r: &Value| -> Value { r["upstreams"].clone() };
    let find = |r: &Value, name: &str| -> Value {
        entries(r)
            .as_array()
            .expect("upstreams is a list")
            .iter()
            .find(|e| e["name"] == name)
            .unwrap_or_else(|| panic!("no upstream {name}: {r}"))
            .clone()
    };
    let r = ok(&rig.socket, "show-upstreams");
    assert_eq!(entries(&r).as_array().map(Vec::len), Some(2), "{r}");
    for name in ["fixed", "capped"] {
        let e = find(&r, name);
        for key in [
            "limit",
            "in_flight",
            "connections",
            "connection_cap",
            "max_connections",
            "client_share",
            "baseline_ms",
            "last_p50_ms",
            "state",
            "refused_overload",
            "refused_client",
            "refused_connections",
            "overload_signals",
            "probes",
        ] {
            assert!(e.get(key).is_some(), "{name} has no {key}: {e}");
        }
        let state = e["state"].as_str().expect("state is a string");
        assert!(
            ["warmup", "slow_start", "steady", "probing"].contains(&state),
            "unknown state {state}"
        );
    }
    assert!(find(&r, "fixed")["max_connections"].is_null());
    assert_eq!(find(&r, "capped")["max_connections"], 50);
    // The share in effect: a set `max_requests_per_client`, else the default.
    assert_eq!(find(&r, "fixed")["client_share"], 1, "{r}");
    assert_eq!(find(&r, "capped")["client_share"], 6, "{r}");
    assert_eq!(find(&r, "fixed")["refused_client"], 0);
    // One request held, a second from the same client is refused by the share of 1.
    let mut held = TcpStream::connect(&addr).unwrap();
    held.write_all(b"GET /hold HTTP/1.1\r\nhost: x\r\n\r\n")
        .unwrap();
    let deadline = Instant::now() + WAIT;
    while find(&ok(&rig.socket, "show-upstreams"), "fixed")["in_flight"] != 1 {
        assert!(Instant::now() < deadline, "the held request never counted");
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut second = TcpStream::connect(&addr).unwrap();
    second.set_read_timeout(Some(WAIT)).unwrap();
    second
        .write_all(b"GET / HTTP/1.1\r\nhost: x\r\n\r\n")
        .unwrap();
    let mut head = [0u8; 12];
    second.read_exact(&mut head).unwrap();
    assert_ne!(&head, b"HTTP/1.1 200", "the second request was not refused");
    let r = ok(&rig.socket, "show-upstreams");
    assert_eq!(find(&r, "fixed")["refused_client"], 1, "{r}");
    assert_eq!(find(&r, "capped")["refused_client"], 0, "{r}");
    release.store(true, std::sync::atomic::Ordering::SeqCst);
    // The command takes no fields.
    let r = ask(&rig.socket, json!({ "cmd": "show-upstreams", "x": "y" }));
    assert_refused(&r);
    assert_eq!(r["error"], "show-upstreams takes no fields");
}
