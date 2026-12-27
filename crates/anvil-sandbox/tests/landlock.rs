//! Landlock as `apply` builds it, observed in a child process. A confined process stays
//! confined and the libtest harness is never single threaded, so this target has
//! `harness = false`: each test runs this binary again (`--child <scenario>`), which applies
//! the sandbox while it has one thread, tries a fixed list of operations and prints one line
//! per operation (`<op> ok` or `<op> errno <n>`); the parent checks the lines.

#[cfg(not(target_os = "linux"))]
fn main() {
    for name in TESTS {
        println!("test {name} ... ignored, Linux only");
    }
    println!(
        "\ntest result: ok. 0 passed; 0 failed; {} ignored",
        TESTS.len()
    );
}

const TESTS: &[&str] = &[
    "landlock_blocks_path_outside_envelope",
    "landlock_confines_threads_started_later",
    "landlock_allows_read_write_envelope_write",
    "landlock_socket_dir_rights_are_exact",
    "landlock_log_dir_rights_are_exact",
    "landlock_connects_only_to_listed_sockets",
    "landlock_blocks_bind_outside_envelope",
    "landlock_sets_no_new_privs",
    "landlock_abi_3_confines_paths_not_ports",
    "landlock_abi_2_confines_paths",
    "landlock_unavailable_is_skipped_not_fatal",
    "landlock_rule_failure_fails_enforce_names_the_path",
    "landlock_missing_path_is_not_fatal",
    "landlock_granted_dir_swapped_for_a_link_fails",
    "landlock_granted_dir_replaced_fails",
];

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--child") {
        linux::child(&args[2], std::path::Path::new(&args[3]), &args[4], &args[5]);
        return;
    }
    let support = anvil_sandbox::detect();
    println!("detected: {support:?}");
    // A kernel (or an emulator, such as qemu-user) without Landlock ABI 4 cannot exercise
    // these: reported as ignored with the reason, never as passed. Whether `detect` is
    // right about it is checked by `detected_landlock_abi_matches_what_the_kernel_accepts`.
    if support.landlock_abi < Some(4) {
        for name in TESTS {
            println!("test {name} ... ignored, no Landlock ABI 4 here: {support:?}");
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored",
            TESTS.len()
        );
        return;
    }
    let mut failed = Vec::new();
    for name in TESTS {
        let result = std::panic::catch_unwind(|| linux::run(name));
        match result {
            Ok(()) => println!("test {name} ... ok"),
            Err(_) => {
                println!("test {name} ... FAILED");
                failed.push(*name);
            }
        }
    }
    if failed.is_empty() {
        println!(
            "\ntest result: ok. {} passed; 0 failed; 0 ignored",
            TESTS.len()
        );
    } else {
        println!(
            "\nfailures: {failed:?}\ntest result: FAILED. {} passed; {} failed; 0 ignored",
            TESTS.len() - failed.len(),
            failed.len()
        );
        std::process::exit(101);
    }
}

#[cfg(target_os = "linux")]
mod linux {
    use anvil_sandbox::{
        SandboxEnvelope, SandboxMode, SandboxSupport, SeccompSupport, apply_with, detect,
    };
    use std::collections::BTreeMap;
    use std::net::TcpListener;
    use std::os::unix::ffi::OsStringExt;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::net::{UnixListener, UnixStream};
    use std::path::{Path, PathBuf};
    use std::process::Command;

    const EACCES: &str = "errno 13";
    const ELOOP: &str = "errno 40";
    const EXDEV: &str = "errno 18";
    const OK: &str = "ok";

    /// A port free now, below the ephemeral range, so no client takes it meanwhile.
    fn free_port() -> u16 {
        use std::sync::atomic::{AtomicU32, Ordering};
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let seed = std::process::id() % 12000 * 7919;
        for _ in 0..12000 {
            let n = NEXT.fetch_add(1, Ordering::SeqCst);
            let port = 20000 + ((seed + n) % 12000) as u16;
            if TcpListener::bind(("127.0.0.1", port)).is_ok() {
                return port;
            }
        }
        panic!("no free port");
    }

    /// The scratch layout, made by the parent:
    /// `in/f.txt` (read-only dir), `out/f.txt` (outside), `rw/` (read-write dir),
    /// `single.txt` (a read-only single file) beside `beside.txt` (outside), `sock/` (socket
    /// dir) holding `secret.txt`, `conn/ok.sock` (listed) and `other/no.sock` (not listed),
    /// `log/` (log dir) holding `old.log`, the directory `sub/` and `esc.log`, a symbolic
    /// link to `logbeside/esc.log` (which does not exist), beside `logbeside/` (outside).
    fn layout(dir: &Path) {
        for d in [
            "in",
            "out",
            "rw",
            "rw/a",
            "rw/b",
            "sock",
            "conn",
            "other",
            "log",
            "log/sub",
            "logbeside",
        ] {
            std::fs::create_dir(dir.join(d)).unwrap();
        }
        for f in [
            "in/f.txt",
            "out/f.txt",
            "single.txt",
            "beside.txt",
            "sock/secret.txt",
            "log/old.log",
        ] {
            std::fs::write(dir.join(f), "data").unwrap();
        }
        std::os::unix::fs::symlink(dir.join("logbeside/esc.log"), dir.join("log/esc.log")).unwrap();
    }

    /// A handle to the directory `p` as anvil holds its log directory: `O_PATH`, taken
    /// before confinement, to open beneath later.
    fn dir_handle(p: PathBuf) -> std::io::Result<std::os::fd::OwnedFd> {
        use rustix::fs::{Mode, OFlags};
        let flags = OFlags::PATH | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        Ok(rustix::fs::open(p, flags, Mode::empty())?)
    }

    /// Opens `name` beneath `handle` with `flags` (plus `O_CLOEXEC`) and mode 0640, as
    /// anvil opens a log file, and appends a line.
    fn open_beneath(
        handle: &std::io::Result<std::os::fd::OwnedFd>,
        name: &str,
        flags: rustix::fs::OFlags,
    ) -> std::io::Result<()> {
        use rustix::fs::{Mode, OFlags};
        use std::io::Write;
        let handle = handle
            .as_ref()
            .map_err(|e| std::io::Error::from_raw_os_error(e.raw_os_error().unwrap_or(-1)))?;
        let mode = Mode::from_raw_mode(0o640);
        let fd = rustix::fs::openat(handle, name, flags | OFlags::CLOEXEC, mode)?;
        std::fs::File::from(fd).write_all(b"h\n")
    }

    fn envelope(dir: &Path, ports: &[u16]) -> SandboxEnvelope {
        let proc_self = std::fs::canonicalize("/proc/self").unwrap();
        SandboxEnvelope::new(
            vec![dir.join("in"), dir.join("single.txt"), proc_self],
            vec![dir.join("rw")],
            ports.to_vec(),
        )
        .with_socket_dirs(vec![dir.join("sock")])
        .with_connect_sockets(vec![dir.join("conn/ok.sock")])
        .with_log_dirs(vec![dir.join("log")])
    }

    /// Opens `p` with exactly `flags` (plus `O_CLOEXEC`) and, when `line` is given, writes
    /// it where the open left the offset.
    fn open_with(p: PathBuf, flags: rustix::fs::OFlags, line: Option<&str>) -> std::io::Result<()> {
        use rustix::fs::{Mode, OFlags};
        use std::io::Write;
        let fd = rustix::fs::open(p, flags | OFlags::CLOEXEC, Mode::from_raw_mode(0o640))?;
        match line {
            Some(line) => std::fs::File::from(fd).write_all(line.as_bytes()),
            None => Ok(()),
        }
    }

    fn result(r: std::io::Result<()>) -> String {
        match r {
            Ok(()) => OK.to_owned(),
            Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(-1)),
        }
    }

    fn read(p: PathBuf) -> std::io::Result<()> {
        std::fs::read(p).map(drop)
    }

    /// Run in the child: confine as `scenario` says, then try every operation.
    pub fn child(scenario: &str, dir: &Path, port_in: &str, port_out: &str) {
        let port_in: u16 = port_in.parse().unwrap();
        let port_out: u16 = port_out.parse().unwrap();
        let mut env = envelope(dir, &[port_in, 0]);
        // Landlock alone: with seccomp the `exec` operation (a new process) would end the
        // child by SIGSYS before Landlock's own denial could be seen. Seccomp is tested in
        // tests/seccomp.rs, and both together in every `anvil run` child.
        let real = SandboxSupport {
            seccomp: SeccompSupport::Absent,
            ..detect()
        };
        let (support, mode) = match scenario {
            "full" => (real, SandboxMode::Enforce),
            "abi3" => (with_abi(real, Some(3)), SandboxMode::Enforce),
            "abi2" => (with_abi(real, Some(2)), SandboxMode::Enforce),
            "abi1" => (with_abi(real, Some(1)), SandboxMode::Enforce),
            "none" => (with_abi(real, None), SandboxMode::Enforce),
            "badpath-enforce" | "badpath-best" => {
                let mut bad = dir.join("in").into_os_string().into_vec();
                bad.extend_from_slice(b"/x\0y");
                env.read_only
                    .push(PathBuf::from(std::ffi::OsString::from_vec(bad)));
                let mode = if scenario == "badpath-enforce" {
                    SandboxMode::Enforce
                } else {
                    SandboxMode::BestEffort
                };
                (real, mode)
            }
            "missing" => {
                env.read_only.push(dir.join("gone"));
                env.read_write.push(dir.join("gone-rw"));
                (real, SandboxMode::Enforce)
            }
            // After the envelope was built (identities recorded below), `in` is swapped
            // for a link to the scratch root, or for a new directory.
            "swap-link" | "swap-dir" => (real, SandboxMode::Enforce),
            // A log directory entry that is a file, not a directory.
            "log-file" => {
                env.log_dirs.push(dir.join("beside.txt"));
                (real, SandboxMode::Enforce)
            }
            other => panic!("unknown scenario {other}"),
        };
        // Every path's identity as the caller (anvil's `plan`) records it.
        let mut ids = std::collections::BTreeMap::new();
        for p in env
            .read_only
            .iter()
            .chain(&env.read_write)
            .chain(&env.socket_dirs)
            .chain(&env.connect_sockets)
            .chain(&env.log_dirs)
        {
            if let Ok(m) = std::fs::symlink_metadata(p) {
                ids.insert(p.clone(), (m.dev(), m.ino()));
            }
        }
        let env = env.with_identities(ids);
        if scenario.starts_with("swap-") {
            std::fs::rename(dir.join("in"), dir.join("in.old")).unwrap();
            if scenario == "swap-link" {
                std::os::unix::fs::symlink(dir, dir.join("in")).unwrap();
            } else {
                std::fs::create_dir(dir.join("in")).unwrap();
                std::fs::write(dir.join("in/f.txt"), "data").unwrap();
            }
        }
        // Taken before confinement, as anvil takes its log directory's handle.
        let log_handle = dir_handle(dir.join("log"));
        let beside_handle = dir_handle(dir.join("logbeside"));
        match apply_with(&env, mode, support) {
            Ok(report) => println!("report {report:?}"),
            Err(e) => {
                println!("error {e}");
                return;
            }
        }
        let mut out = BTreeMap::new();
        let nnp = std::thread::spawn(|| {
            std::fs::read_to_string("/proc/thread-self/status")
                .map(|s| s.lines().any(|l| l == "NoNewPrivs:\t1"))
        })
        .join()
        .unwrap();
        out.insert(
            "no_new_privs_thread".into(),
            match nnp {
                Ok(true) => OK.into(),
                Ok(false) => "off".into(),
                Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(-1)),
            },
        );
        let d = dir.to_owned();
        let late = std::thread::spawn(move || {
            // A thread started by a thread started after confinement.
            let d2 = d.clone();
            let inner = std::thread::spawn(move || result(read(d2.join("out/f.txt"))))
                .join()
                .unwrap();
            (result(read(d.join("out/f.txt"))), inner)
        })
        .join()
        .unwrap();
        out.insert("thread_read_out".into(), late.0);
        out.insert("nested_thread_read_out".into(), late.1);
        let mut op = |name: &str, r: std::io::Result<()>| {
            out.insert(name.to_owned(), result(r));
        };
        op("read_in", read(dir.join("in/f.txt")));
        op("read_out", read(dir.join("out/f.txt")));
        op("list_out", std::fs::read_dir(dir.join("out")).map(drop));
        op("read_single", read(dir.join("single.txt")));
        op("read_beside_single", read(dir.join("beside.txt")));
        op(
            "write_ro",
            std::fs::OpenOptions::new()
                .write(true)
                .open(dir.join("in/f.txt"))
                .map(drop),
        );
        op("create_in", std::fs::write(dir.join("in/new.txt"), "x"));
        op("write_rw", std::fs::write(dir.join("rw/new.txt"), "x"));
        op("rewrite_rw", std::fs::write(dir.join("rw/new.txt"), "y"));
        op("mkdir_rw", std::fs::create_dir(dir.join("rw/d")));
        op("rename_rw_cross", {
            std::fs::write(dir.join("rw/a/x"), "x")
                .and_then(|()| std::fs::rename(dir.join("rw/a/x"), dir.join("rw/b/x")))
        });
        op("symlink_rw", {
            std::os::unix::fs::symlink("../b/x", dir.join("rw/a/l"))
                .and_then(|()| std::fs::rename(dir.join("rw/a/l"), dir.join("rw/l")))
        });
        op("rmdir_rw", std::fs::remove_dir(dir.join("rw/d")));
        op("exec", Command::new("true").status().map(drop));
        op("sock_stage", {
            let stage = dir.join("sock/.stage");
            std::fs::create_dir(&stage)
                .and_then(|()| UnixListener::bind(stage.join("s")).map(drop))
                .and_then(|()| std::fs::rename(stage.join("s"), dir.join("sock/s")))
                .and_then(|()| std::fs::remove_dir(&stage))
        });
        op("sock_replace", {
            UnixListener::bind(dir.join("sock/s2"))
                .map(drop)
                .and_then(|()| std::fs::rename(dir.join("sock/s2"), dir.join("sock/s")))
        });
        op("sock_remove", std::fs::remove_file(dir.join("sock/s")));
        op("sock_read_secret", read(dir.join("sock/secret.txt")));
        op(
            "sock_make_file",
            std::fs::write(dir.join("sock/new.txt"), "x"),
        );
        op(
            "sock_bind_out",
            UnixListener::bind(dir.join("out/s")).map(drop),
        );
        {
            use rustix::fs::OFlags;
            let log = dir.join("log");
            let append = OFlags::WRONLY | OFlags::APPEND;
            op(
                "log_create_append",
                open_with(log.join("new.log"), append | OFlags::CREATE, Some("a\n")),
            );
            op(
                "log_append_existing",
                open_with(log.join("old.log"), append, Some("b\n")),
            );
            // No O_APPEND: the write lands at offset 0, over what was there.
            op(
                "log_overwrite_at_0",
                open_with(log.join("old.log"), OFlags::WRONLY, Some("XX")),
            );
            op(
                "log_create_in_subdir",
                open_with(
                    log.join("sub/new.log"),
                    append | OFlags::CREATE,
                    Some("c\n"),
                ),
            );
            op("log_read", read(log.join("old.log")));
            op(
                "log_open_read_write",
                open_with(log.join("old.log"), OFlags::RDWR, None),
            );
            op("log_list", std::fs::read_dir(&log).map(drop));
            op(
                "log_truncate",
                open_with(log.join("old.log"), OFlags::WRONLY | OFlags::TRUNC, None),
            );
            op("log_unlink", std::fs::remove_file(log.join("old.log")));
            op(
                "log_rename",
                std::fs::rename(log.join("old.log"), log.join("moved.log")),
            );
            op(
                "log_rename_into_subdir",
                std::fs::rename(log.join("old.log"), log.join("sub/moved.log")),
            );
            op(
                "log_rename_out",
                std::fs::rename(log.join("old.log"), dir.join("rw/moved.log")),
            );
            op("log_mkdir", std::fs::create_dir(log.join("d")));
            op("log_rmdir", std::fs::remove_dir(log.join("sub")));
            op(
                "log_symlink",
                std::os::unix::fs::symlink("/etc/passwd", log.join("l")),
            );
            op(
                "log_make_socket",
                UnixListener::bind(log.join("s")).map(drop),
            );
            // A second name for a file in the directory it is in: Landlock asks for
            // `MakeReg` there and nothing else.
            op(
                "log_hard_link_same_dir",
                std::fs::hard_link(log.join("old.log"), log.join("second.log")),
            );
            op(
                "log_hard_link_from_outside",
                std::fs::hard_link(dir.join("rw/new.txt"), log.join("from-rw.log")),
            );
            op(
                "log_create_beside",
                open_with(
                    dir.join("logbeside/new.log"),
                    append | OFlags::CREATE,
                    Some("d\n"),
                ),
            );
            // As anvil opens a log file after confinement (`LogDir::open_file`): beneath
            // a handle taken before it, with these flags.
            let as_anvil =
                append | OFlags::CREATE | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::NOCTTY;
            op(
                "log_handle_create",
                open_beneath(&log_handle, "handle.log", as_anvil),
            );
            // A link at the name: `O_NOFOLLOW` refuses it before Landlock is asked.
            op(
                "log_handle_link",
                open_beneath(&log_handle, "esc.log", as_anvil),
            );
            // Were `O_NOFOLLOW` lost, the link would lead the create out of the log
            // directory: the kernel refuses that create.
            op(
                "log_handle_link_followed",
                open_beneath(&log_handle, "esc.log", as_anvil - OFlags::NOFOLLOW),
            );
            // A handle held from before confinement gives no right by itself: beneath a
            // directory outside the grant nothing can be made.
            op(
                "log_handle_create_beside",
                open_beneath(&beside_handle, "handle.log", as_anvil),
            );
        }
        op(
            "connect_listed",
            UnixStream::connect(dir.join("conn/ok.sock")).map(drop),
        );
        op(
            "connect_unlisted",
            UnixStream::connect(dir.join("other/no.sock")).map(drop),
        );
        op(
            "bind_in",
            TcpListener::bind(("127.0.0.1", port_in)).map(drop),
        );
        op("bind_zero", TcpListener::bind(("127.0.0.1", 0)).map(drop));
        op(
            "bind_out",
            TcpListener::bind(("127.0.0.1", port_out)).map(drop),
        );
        for (k, v) in out {
            println!("{k} {v}");
        }
    }

    fn with_abi(s: SandboxSupport, abi: Option<u8>) -> SandboxSupport {
        SandboxSupport {
            landlock_abi: abi,
            ..s
        }
    }

    /// The child's report line (or error line) and its operation results.
    struct Seen {
        head: String,
        ops: BTreeMap<String, String>,
        all: String,
        /// `log/old.log` as the child left it, read by the parent (a confined child
        /// cannot); `None` when an unconfined child removed or renamed it.
        old_log: Option<Vec<u8>>,
        /// The names in `logbeside/` (outside every grant) once the child has ended.
        beside: Vec<String>,
    }

    impl Seen {
        fn op(&self, name: &str) -> &str {
            self.ops
                .get(name)
                .unwrap_or_else(|| panic!("no {name} line in:\n{}", self.all))
        }
        fn expect(&self, name: &str, want: &str) {
            assert_eq!(self.op(name), want, "{name}; child said:\n{}", self.all);
        }
    }

    fn spawn_child(scenario: &str) -> Seen {
        let scratch = tempfile::tempdir().unwrap();
        let dir = std::fs::canonicalize(scratch.path()).unwrap();
        layout(&dir);
        // The sockets the child connects to, listening in this process.
        let _ok = UnixListener::bind(dir.join("conn/ok.sock")).unwrap();
        let _no = UnixListener::bind(dir.join("other/no.sock")).unwrap();
        let port_in = free_port();
        let port_out = loop {
            let p = free_port();
            if p != port_in {
                break p;
            }
        };
        let out = Command::new(std::env::current_exe().unwrap())
            .args(["--child", scenario])
            .arg(&dir)
            .args([port_in.to_string(), port_out.to_string()])
            .output()
            .unwrap();
        let all = String::from_utf8_lossy(&out.stdout).into_owned()
            + &String::from_utf8_lossy(&out.stderr);
        assert!(out.status.success(), "child {scenario} failed:\n{all}");
        let mut lines = all.lines();
        let head = lines.next().unwrap_or_default().to_owned();
        let ops = lines
            .filter_map(|l| l.split_once(' '))
            .map(|(k, v)| (k.to_owned(), v.to_owned()))
            .collect();
        let old_log = std::fs::read(dir.join("log/old.log")).ok();
        let mut beside: Vec<String> = std::fs::read_dir(dir.join("logbeside"))
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        beside.sort();
        Seen {
            head,
            ops,
            all,
            old_log,
            beside,
        }
    }

    pub fn run(name: &str) {
        match name {
            // Regression: Landlock rules not built (apply a no-op): the outside read succeeds.
            "landlock_blocks_path_outside_envelope" => {
                let s = spawn_child("full");
                assert!(s.head.contains("applied: [Landlock]"), "{}", s.all);
                s.expect("read_in", OK);
                s.expect("read_out", EACCES);
                s.expect("list_out", EACCES);
                s.expect("read_single", OK);
                // A single-file grant is that file only, not its directory.
                s.expect("read_beside_single", EACCES);
                // Nothing may be executed.
                s.expect("exec", EACCES);
            }
            // Regression: confinement only on the calling thread (for example applied from a
            // thread other than the one that later creates the runtime).
            "landlock_confines_threads_started_later" => {
                let s = spawn_child("full");
                s.expect("thread_read_out", EACCES);
                s.expect("nested_thread_read_out", EACCES);
            }
            // Regression: read-write granted as read-only (writes fail), read-only granted
            // write, or Refer/MakeSym missing (the ACME store's link swap fails with EXDEV
            // or EACCES).
            "landlock_allows_read_write_envelope_write" => {
                let s = spawn_child("full");
                for op in [
                    "write_rw",
                    "rewrite_rw",
                    "mkdir_rw",
                    "rename_rw_cross",
                    "symlink_rw",
                    "rmdir_rw",
                ] {
                    s.expect(op, OK);
                }
                s.expect("write_ro", EACCES);
                s.expect("create_in", EACCES);
            }
            // Regression: the socket directory given read-write rights (its other files
            // readable or writable), or a right it needs for staging and renaming missing.
            "landlock_socket_dir_rights_are_exact" => {
                let s = spawn_child("full");
                s.expect("sock_stage", OK);
                s.expect("sock_replace", OK);
                s.expect("sock_remove", OK);
                s.expect("sock_read_secret", EACCES);
                s.expect("sock_make_file", EACCES);
                s.expect("sock_bind_out", EACCES);
            }
            // Regression: the log directory given a right beyond `WriteFile` and `MakeReg`
            // (its files readable, listed, deleted, renamed or truncated, or anything but a
            // regular file made there), a right it needs missing (a log file cannot be made
            // or appended to), or the grant reaching a directory beside it.
            "landlock_log_dir_rights_are_exact" => {
                let abi = detect().landlock_abi.unwrap_or(0);
                for scenario in ["full", "abi2"] {
                    let s = spawn_child(scenario);
                    assert!(s.head.contains("applied: [Landlock]"), "{}", s.all);
                    s.expect("log_create_append", OK);
                    s.expect("log_append_existing", OK);
                    // Not append-only: Landlock has no such right, so a file there can be
                    // overwritten in place. Asserted so nobody reads the grant as more.
                    s.expect("log_overwrite_at_0", OK);
                    // Where the writes landed: "data", then "b\n" appended, then "XX"
                    // over the first two bytes. Where truncation is not restricted (the
                    // ABI 2 child) the later `O_TRUNC` emptied the file instead.
                    let want: &[u8] = if s.op("log_truncate") == OK {
                        b""
                    } else {
                        b"XXtab\n"
                    };
                    assert_eq!(
                        s.old_log.as_deref(),
                        Some(want),
                        "old.log is {:?}; child said:\n{}",
                        s.old_log.as_deref().map(String::from_utf8_lossy),
                        s.all
                    );
                    // A rule covers everything beneath its directory.
                    s.expect("log_create_in_subdir", OK);
                    for denied in [
                        "log_read",
                        "log_open_read_write",
                        "log_list",
                        "log_unlink",
                        "log_rename",
                        "log_mkdir",
                        "log_rmdir",
                        "log_symlink",
                        "log_make_socket",
                        "log_create_beside",
                        // The kernel refuses a create outside the log directory, also
                        // through a link in it and beneath a handle held from before.
                        "log_handle_link_followed",
                        "log_handle_create_beside",
                    ] {
                        s.expect(denied, EACCES);
                    }
                    // The open anvil makes after confinement works: beneath an `O_PATH`
                    // handle taken before it, with `WriteFile` and `MakeReg` alone.
                    s.expect("log_handle_create", OK);
                    s.expect("log_handle_link", ELOOP);
                    // Nothing was made outside.
                    assert_eq!(s.beside, Vec::<String>::new(), "{}", s.all);
                    // Between directories the kernel answers EXDEV (no `Refer`) or EACCES.
                    for moved in [
                        "log_rename_into_subdir",
                        "log_rename_out",
                        "log_hard_link_from_outside",
                    ] {
                        assert!(
                            [EACCES, EXDEV].contains(&s.op(moved)),
                            "{moved}: {}; child said:\n{}",
                            s.op(moved),
                            s.all
                        );
                    }
                    // Not link-proof either: making a regular file is all Landlock asks
                    // for a second name in the same directory, and no narrower right
                    // exists. Under seccomp `link` and `linkat` kill the process
                    // (`never_allowed_calls_kill`); this child runs Landlock alone.
                    // Asserted so nobody reads the grant as more.
                    s.expect("log_hard_link_same_dir", OK);
                    // `Truncate` exists from ABI 3: below it truncation is not restricted
                    // anywhere (the partial-support note says so) and nothing is asserted.
                    if scenario == "full" && abi >= 3 {
                        s.expect("log_truncate", EACCES);
                    } else {
                        println!(
                            "skipped: log_truncate not asserted for {scenario} (kernel ABI \
                             {abi}): Truncate is not handled below ABI 3; the child said {}",
                            s.op("log_truncate")
                        );
                    }
                }
                // A file is never taken as a log directory.
                let s = spawn_child("log-file");
                assert!(
                    s.head.starts_with("error sandbox: cannot apply Landlock"),
                    "{}",
                    s.all
                );
                assert!(s.head.contains("/beside.txt: not a directory"), "{}", s.all);
            }
            // Regression: ResolveUnix not handled (any reachable socket can be connected), or
            // the listed socket not granted (an upgrade's handoff or sd_notify fails).
            "landlock_connects_only_to_listed_sockets" => {
                if detect().landlock_abi < Some(9) {
                    println!("skipped: Landlock ABI below 9 has no Unix connect rule");
                    return;
                }
                let s = spawn_child("full");
                s.expect("connect_listed", OK);
                s.expect("connect_unlisted", EACCES);
            }
            // Regression: BindTcp not handled, or the listed ports (0 included) not granted.
            "landlock_blocks_bind_outside_envelope" => {
                let s = spawn_child("full");
                s.expect("bind_in", OK);
                s.expect("bind_zero", OK);
                s.expect("bind_out", EACCES);
            }
            // Regression: `no_new_privs` left unset.
            "landlock_sets_no_new_privs" => {
                let s = spawn_child("full");
                s.expect("no_new_privs_thread", OK);
            }
            // Regression: a lower ABI treated as unsupported (no filesystem confinement), or
            // asked for TCP rules it lacks (startup failure), or the partial support hidden.
            "landlock_abi_3_confines_paths_not_ports" => {
                let s = spawn_child("abi3");
                assert!(s.head.contains("applied: [Landlock]"), "{}", s.all);
                assert!(s.head.contains("binding TCP ports (ABI 4)"), "{}", s.all);
                s.expect("read_out", EACCES);
                s.expect("write_rw", OK);
                s.expect("rename_rw_cross", OK);
                s.expect("bind_out", OK);
                // ResolveUnix is ABI 9: not handled at ABI 3.
                s.expect("connect_unlisted", OK);
            }
            "landlock_abi_2_confines_paths" => {
                let s = spawn_child("abi2");
                assert!(s.head.contains("truncating files (ABI 3)"), "{}", s.all);
                s.expect("read_out", EACCES);
                s.expect("rewrite_rw", OK);
                s.expect("rename_rw_cross", OK);
                s.expect("sock_stage", OK);
                s.expect("bind_out", OK);
            }
            // Regression: Landlock attempted, or failing the start, where it is not there.
            "landlock_unavailable_is_skipped_not_fatal" => {
                for (scenario, why) in [
                    ("abi1", "ABI 1 is below the minimum 2"),
                    ("none", "not supported"),
                ] {
                    let s = spawn_child(scenario);
                    assert!(s.head.contains("applied: []"), "{}", s.all);
                    assert!(s.head.contains(why), "{}", s.all);
                    s.expect("read_out", OK);
                    s.expect("bind_out", OK);
                }
            }
            // Regression: a rule that cannot be added silently left out (enforce runs with a
            // path denied, or unconfined), or the error not naming the path.
            "landlock_rule_failure_fails_enforce_names_the_path" => {
                let s = spawn_child("badpath-enforce");
                assert!(
                    s.head.starts_with("error sandbox: cannot apply Landlock"),
                    "{}",
                    s.all
                );
                assert!(s.head.contains("/in/x"), "{}", s.all);
                let s = spawn_child("badpath-best");
                assert!(s.head.contains("applied: []"), "{}", s.all);
                assert!(s.head.contains("/in/x"), "{}", s.all);
                s.expect("read_out", OK);
            }
            // Regression: a path gone between the envelope and the rules fails the start.
            "landlock_missing_path_is_not_fatal" => {
                let s = spawn_child("missing");
                assert!(s.head.contains("applied: [Landlock]"), "{}", s.all);
                s.expect("read_in", OK);
                s.expect("read_out", EACCES);
            }
            // Regression: a rule added for whatever a granted path names when the rules are
            // built (following a final link), so a writer of an ancestor who swaps a granted
            // directory for a link to somewhere wider (`/`) widens the sandbox.
            "landlock_granted_dir_swapped_for_a_link_fails" => {
                let s = spawn_child("swap-link");
                assert!(
                    s.head.starts_with("error sandbox: cannot apply Landlock"),
                    "{}",
                    s.all
                );
                assert!(s.head.contains("/in: is a symbolic link"), "{}", s.all);
            }
            // Regression: identity not checked, so another object at a granted path (an
            // ancestor's link retargeted) is granted.
            "landlock_granted_dir_replaced_fails" => {
                let s = spawn_child("swap-dir");
                assert!(
                    s.head.starts_with("error sandbox: cannot apply Landlock"),
                    "{}",
                    s.all
                );
                assert!(
                    s.head.contains("/in: is not the file or directory it was"),
                    "{}",
                    s.all
                );
            }
            other => panic!("no test {other}"),
        }
    }
}
