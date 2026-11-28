//! Seccomp as `apply` installs it, observed in a child process. A filtered process stays
//! filtered and the libtest harness is never single threaded, so this target has
//! `harness = false`: each test runs this binary again (`--child <scenario>`), which
//! installs the filters while it has one thread (Landlock left out, so only seccomp acts),
//! makes one call and prints `survived <result>` if it is still alive; the parent checks the
//! exit status (killed by SIGSYS, or not) and the output.
//!
//! In a container, run it with `--security-opt seccomp=unconfined` as well: the default
//! container profile already answers clone3 with ENOSYS, which would hide whether ours does.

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
    "seccomp_violation_kills_process",
    "seccomp_kills_a_new_process",
    "seccomp_threads_start_through_the_clone_fallback",
    "seccomp_kills_other_socket_families",
    "seccomp_kills_real_signals_and_allows_the_probe",
    "seccomp_kills_other_prctl_options",
    "seccomp_panic_exits_normally",
    "seccomp_abort_dies_by_sigabrt",
    "seccomp_stack_overflow_dies_as_unfiltered",
    "seccomp_kills_ping_sockets",
    "seccomp_allows_ordinary_work",
    "seccomp_unavailable_is_skipped_not_fatal",
];

#[cfg(target_os = "linux")]
fn main() {
    let args: Vec<String> = std::env::args().collect();
    if args.get(1).map(String::as_str) == Some("--child") {
        linux::child(&args[2], std::path::Path::new(&args[3]));
        return;
    }
    let support = anvil_sandbox::detect();
    println!("detected: {support:?}");
    // An emulator that refuses seccomp (Rosetta under amd64) cannot exercise these: reported
    // as ignored with the reason, never as passed. `detected_seccomp_matches_the_kernel`
    // checks that detect is right about it.
    if let Some(why) = support.seccomp.reason() {
        for name in TESTS {
            println!("test {name} ... ignored, {why}");
        }
        println!(
            "\ntest result: ok. 0 passed; 0 failed; {} ignored",
            TESTS.len()
        );
        return;
    }
    let mut failed = Vec::new();
    for name in TESTS {
        match std::panic::catch_unwind(|| linux::run(name)) {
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
    use std::io::{Read, Write};
    use std::os::unix::process::ExitStatusExt;
    use std::path::Path;
    use std::process::{Command, Stdio};

    const SIGSYS: i32 = 31;
    const SIGABRT: i32 = 6;

    fn shown(r: std::io::Result<()>) -> String {
        match r {
            Ok(()) => "ok".to_owned(),
            Err(e) => format!("errno {}", e.raw_os_error().unwrap_or(-1)),
        }
    }

    /// Seccomp only (no Landlock), in `mode`, from `seccomp`.
    fn confine(mode: SandboxMode, seccomp: SeccompSupport) {
        let support = SandboxSupport {
            landlock_abi: None,
            seccomp,
        };
        match apply_with(&SandboxEnvelope::default(), mode, support) {
            Ok(report) => println!("report {report:?}"),
            Err(e) => {
                println!("error {e}");
                std::process::exit(3);
            }
        }
    }

    /// Run in the child. A scenario ending in `-off` makes the same call unfiltered.
    pub fn child(scenario: &str, dir: &Path) {
        let (op, mode) = match scenario.strip_suffix("-off") {
            Some(op) => (op, SandboxMode::Off),
            None => (scenario, SandboxMode::Enforce),
        };
        let real = detect().seccomp;
        // Before confining: getppid is not in the allowlist.
        let parent = rustix::process::getppid().expect("a parent");
        if op == "unavailable" {
            confine(SandboxMode::Enforce, SeccompSupport::Absent);
        } else {
            confine(mode, real);
        }
        // Everything up to here survived: a kill below is the call's own.
        println!("calling {op}");
        let _ = std::io::stdout().flush();
        let result = match op {
            "chroot" | "unavailable" => shown(std::os::unix::fs::chroot("/nonexistent")),
            // Started, not waited for: waiting (wait4) is not allowed either, and must not be
            // what kills the child here.
            "spawn" => shown(Command::new("true").spawn().map(drop)),
            "threads" => threads(),
            "socket-packet" => shown(
                rustix::net::socket(
                    rustix::net::AddressFamily::PACKET,
                    rustix::net::SocketType::RAW,
                    None,
                )
                .map(drop)
                .map_err(Into::into),
            ),
            "socket-netlink-route" => shown(
                rustix::net::socket(
                    rustix::net::AddressFamily::NETLINK,
                    rustix::net::SocketType::RAW,
                    None, // protocol 0: NETLINK_ROUTE
                )
                .map(drop)
                .map_err(Into::into),
            ),
            "kill-probe" => shown(rustix::process::test_kill_process(parent).map_err(Into::into)),
            "kill-cont" => shown(
                rustix::process::kill_process(parent, rustix::process::Signal::CONT)
                    .map_err(Into::into),
            ),
            "prctl-dumpable" => shown(
                rustix::process::set_dumpable_behavior(
                    rustix::process::DumpableBehavior::NotDumpable,
                )
                .map_err(Into::into),
            ),
            "socket-ping" => shown(
                rustix::net::socket(
                    rustix::net::AddressFamily::INET,
                    rustix::net::SocketType::DGRAM,
                    Some(rustix::net::ipproto::ICMP),
                )
                .map(drop)
                .map_err(Into::into),
            ),
            "overflow" => format!("{}", deep(0)),
            "panic" => panic!("a deliberate panic in the confined child"),
            "abort" => std::process::abort(),
            "double-panic" => {
                // A panic while unwinding from another one: Rust aborts the process.
                struct PanicsOnDrop;
                impl Drop for PanicsOnDrop {
                    fn drop(&mut self) {
                        panic!("a second panic, in a destructor");
                    }
                }
                let _guard = PanicsOnDrop;
                panic!("a first panic")
            }
            "work" => work(dir),
            other => panic!("unknown scenario {other}"),
        };
        println!("survived {result}");
    }

    /// Recurses until the stack's guard page is hit.
    #[allow(unconditional_recursion)]
    fn deep(n: u64) -> u64 {
        let frame = std::hint::black_box([n; 128]);
        deep(n + 1).wrapping_add(frame[7])
    }

    /// Threads started after the filters: each, and one started by one of them, reports its
    /// seccomp mode and filter count. glibc tries clone3 first, gets ENOSYS and falls back
    /// to clone with CLONE_THREAD.
    fn threads() -> String {
        let status = || {
            let s = std::fs::read_to_string("/proc/thread-self/status").unwrap();
            let mode = s
                .lines()
                .find(|l| l.starts_with("Seccomp:"))
                .unwrap()
                .to_owned();
            let filters = s
                .lines()
                .find(|l| l.starts_with("Seccomp_filters:"))
                .unwrap()
                .to_owned();
            format!("{mode} {filters}").replace('\t', " ")
        };
        let mut seen: Vec<String> = (0..4)
            .map(|_| std::thread::spawn(status))
            .map(|t| t.join().unwrap())
            .collect();
        seen.push(
            std::thread::spawn(move || std::thread::spawn(status).join().unwrap())
                .join()
                .unwrap(),
        );
        seen.sort();
        seen.dedup();
        seen.join(",")
    }

    /// What anvil's runtime does with the standard library: files (write, rename, read,
    /// list, remove), TCP on loopback, a Unix socket pair, UDP, the system resolver for
    /// `localhost`, sleeping and the clock.
    fn work(dir: &Path) -> String {
        let r = (|| -> std::io::Result<()> {
            let a = dir.join("a.tmp");
            std::fs::write(&a, "data")?;
            std::fs::rename(&a, dir.join("b"))?;
            assert_eq!(std::fs::read_to_string(dir.join("b"))?, "data");
            std::fs::read_dir(dir)?.count();
            std::fs::create_dir(dir.join("d"))?;
            std::fs::remove_dir(dir.join("d"))?;
            std::os::unix::fs::symlink("b", dir.join("l"))?;
            std::fs::remove_file(dir.join("l"))?;
            std::fs::metadata(dir.join("b"))?;
            std::fs::OpenOptions::new()
                .append(true)
                .open(dir.join("b"))?
                .sync_all()?;
            let l = std::net::TcpListener::bind("127.0.0.1:0")?;
            let mut c = std::net::TcpStream::connect(l.local_addr()?)?;
            let (mut s, _) = l.accept()?;
            c.set_nodelay(true)?;
            c.write_all(b"x")?;
            let mut b = [0u8; 1];
            s.read_exact(&mut b)?;
            c.set_nonblocking(true)?;
            drop((c, s));
            let (mut u1, mut u2) = std::os::unix::net::UnixStream::pair()?;
            u1.write_all(b"y")?;
            u2.read_exact(&mut b)?;
            let udp = std::net::UdpSocket::bind("127.0.0.1:0")?;
            udp.send_to(b"z", udp.local_addr()?)?;
            udp.recv(&mut b)?;
            use std::net::ToSocketAddrs;
            assert!(("localhost", 80).to_socket_addrs()?.next().is_some());
            let t = std::time::Instant::now();
            std::thread::sleep(std::time::Duration::from_millis(5));
            assert!(t.elapsed().as_millis() >= 5);
            let _ = std::time::SystemTime::now();
            Ok(())
        })();
        shown(r)
    }

    struct Seen {
        status: std::process::ExitStatus,
        out: String,
        err: String,
    }

    impl Seen {
        fn killed_by(&self, signal: i32) -> bool {
            self.status.signal() == Some(signal)
        }
        fn survived(&self) -> Option<&str> {
            self.out.lines().find_map(|l| l.strip_prefix("survived "))
        }
    }

    fn spawn(scenario: &str, env: &[(&str, &str)]) -> Seen {
        let dir = tempfile::tempdir().unwrap();
        let mut c = Command::new(std::env::current_exe().unwrap());
        c.args(["--child", scenario])
            .arg(dir.path())
            .stdin(Stdio::null())
            .env_remove("RUST_BACKTRACE");
        for (k, v) in env {
            c.env(k, v);
        }
        let out = c.output().unwrap();
        let seen = Seen {
            status: out.status,
            out: String::from_utf8_lossy(&out.stdout).into_owned(),
            err: String::from_utf8_lossy(&out.stderr).into_owned(),
        };
        println!(
            "  {scenario}: {:?}\n{}{}",
            seen.status,
            seen.out.trim_end(),
            seen.err.trim_end()
        );
        seen
    }

    /// `scenario` dies by SIGSYS, the same call made unfiltered (`-off`) returns.
    fn kills(scenario: &str) {
        let off = spawn(&format!("{scenario}-off"), &[]);
        assert!(
            off.survived().is_some(),
            "unfiltered {scenario} did not return"
        );
        let on = spawn(scenario, &[]);
        assert!(on.killed_by(SIGSYS), "{scenario}: {:?}", on.status);
        assert!(on.survived().is_none());
        assert!(on.out.contains("applied: [Seccomp]"), "{}", on.out);
        // Killed by the call under test, not by something before it.
        assert!(
            on.out.contains(&format!("calling {scenario}")),
            "{}",
            on.out
        );
    }

    pub fn run(name: &str) {
        match name {
            // Regression: no filter installed, or ERRNO/TRAP instead of killing the
            // process: chroot would return an error and the child would go on.
            "seccomp_violation_kills_process" => kills("chroot"),
            // Regression: fork-like clone (no CLONE_THREAD) allowed, or clone3 allowed
            // instead of answering ENOSYS (its flags cannot be checked): spawning a program
            // would start a process.
            "seccomp_kills_a_new_process" => kills("spawn"),
            // Regression: clone3 killed (stacked filter missing, so the allowlist's kill
            // wins) or clone with CLONE_THREAD denied: no thread could start. Also fails if
            // a thread started later is not filtered, or carries other filters than ours.
            "seccomp_threads_start_through_the_clone_fallback" => {
                let own = std::fs::read_to_string("/proc/self/status").unwrap();
                let base: usize = own
                    .lines()
                    .find_map(|l| l.strip_prefix("Seccomp_filters:"))
                    .unwrap()
                    .trim()
                    .parse()
                    .unwrap();
                let s = spawn("threads", &[]);
                assert!(s.status.success(), "{:?}", s.status);
                assert_eq!(
                    s.survived(),
                    Some(format!("Seccomp: 2 Seccomp_filters: {}", base + 2).as_str())
                );
            }
            // Regression: socket families not filtered.
            "seccomp_kills_other_socket_families" => {
                kills("socket-packet");
                // Route netlink, which glibc's getaddrinfo uses, stays allowed.
                let s = spawn("socket-netlink-route", &[]);
                assert_eq!(s.survived(), Some("ok"), "{:?}", s.status);
            }
            // Regression: kill allowed with a real signal, or the upgrade's kill(pid, 0)
            // probe killed.
            "seccomp_kills_real_signals_and_allows_the_probe" => {
                kills("kill-cont");
                let s = spawn("kill-probe", &[]);
                assert_eq!(s.survived(), Some("ok"), "{:?}", s.status);
            }
            // Regression: prctl options not filtered.
            "seccomp_kills_other_prctl_options" => kills("prctl-dumpable"),
            // Regression: the panic path (message, backtrace) needs a call the list lacks,
            // so a panic would look like a seccomp kill.
            "seccomp_panic_exits_normally" => {
                for env in [&[][..], &[("RUST_BACKTRACE", "full")]] {
                    let s = spawn("panic", env);
                    assert_eq!(s.status.code(), Some(101), "{:?}", s.status);
                    assert!(s.err.contains("a deliberate panic"), "{}", s.err);
                }
            }
            // Regression: tgkill to the process itself not allowed: an abort would end by
            // SIGSYS instead of SIGABRT.
            //
            // On musl, tkill (its abort's SIGABRT) answers ENOSYS and no signal is sent: the
            // abort falls through to musl's built-in crash, so the process dies by a fault
            // signal (SIGILL, SIGSEGV, SIGTRAP or SIGBUS) instead. Both an explicit abort and
            // a panic during a panic (Rust aborts) are checked.
            "seccomp_abort_dies_by_sigabrt" => {
                for scenario in ["abort", "double-panic"] {
                    let s = spawn(scenario, &[]);
                    if cfg!(target_env = "musl") {
                        let faults = [4, 5, 7, 11]; // SIGILL, SIGTRAP, SIGBUS, SIGSEGV
                        assert!(
                            s.status.signal().is_some_and(|n| faults.contains(&n)),
                            "{scenario}: {:?}",
                            s.status
                        );
                    } else {
                        assert!(s.killed_by(SIGABRT), "{scenario}: {:?}", s.status);
                    }
                    assert!(!s.killed_by(SIGSYS));
                }
            }
            // Regression: the stack overflow handler (sigaltstack, its message, the abort
            // that follows) needing a call the list lacks, so an overflow would look like a
            // seccomp kill. It must end exactly as the unfiltered overflow does.
            "seccomp_stack_overflow_dies_as_unfiltered" => {
                let off = spawn("overflow-off", &[]);
                let on = spawn("overflow", &[]);
                assert!(off.status.signal().is_some(), "{:?}", off.status);
                assert_eq!(on.status.signal(), off.status.signal(), "{:?}", on.status);
                assert!(!on.killed_by(SIGSYS));
                // glibc builds print Rust's message and abort (SIGABRT); on musl the
                // overflow ends by SIGSEGV with no message, filtered or not.
                let message = "overflowed its stack";
                assert_eq!(
                    on.err.contains(message),
                    off.err.contains(message),
                    "{}",
                    on.err
                );
            }
            // Regression: socket protocols not filtered: an ICMP ping socket (open to
            // unprivileged users where net.ipv4.ping_group_range allows it) reachable.
            "seccomp_kills_ping_sockets" => kills("socket-ping"),
            "seccomp_allows_ordinary_work" => {
                let s = spawn("work", &[]);
                assert!(s.status.success(), "{:?}", s.status);
                assert_eq!(s.survived(), Some("ok"));
            }
            // Regression: seccomp attempted where support is absent, or that turned into a
            // failed start: the child is not filtered and says why.
            "seccomp_unavailable_is_skipped_not_fatal" => {
                let s = spawn("unavailable", &[]);
                assert!(s.status.success(), "{:?}", s.status);
                assert!(s.survived().is_some());
                assert!(
                    s.out
                        .contains("(Seccomp, \"seccomp not supported by this kernel\")"),
                    "{}",
                    s.out
                );
            }
            other => panic!("unknown test {other}"),
        }
    }
}
