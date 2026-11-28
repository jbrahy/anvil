//! The sandbox as an operator meets it: `anvil validate -v`'s preview (which must change
//! nothing and agree with what `anvil run` then logs), the example config, and an
//! enforcing start on a platform that has neither Landlock nor seccomp. A missing sandbox
//! path failing the start is in `sandbox_run`.
#![cfg(unix)]

mod common;

use common::ports;
use std::io::{BufRead, BufReader};
use std::net::TcpListener;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

const BIN: &str = env!("CARGO_BIN_EXE_anvil");
const EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/sandbox/anvil.toml"
);
/// Variables that add to the envelope or change where sockets come from.
const ENV: &[&str] = &[
    "LISTEN_PID",
    "LISTEN_FDS",
    "NOTIFY_SOCKET",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
];

fn command(args: &[&str], config: &Path) -> Command {
    let mut c = Command::new(BIN);
    c.args(args).arg(config);
    for v in ENV {
        c.env_remove(v);
    }
    c
}

/// `anvil validate [-v]`: (exit code, stdout).
fn validate(args: &[&str], config: &Path) -> (Option<i32>, String) {
    let out = ports::output(&mut command(args, config)).unwrap();
    (
        out.status.code(),
        String::from_utf8_lossy(&out.stdout).into_owned(),
    )
}

/// A running `anvil run`, killed when dropped, with its stderr lines.
struct Proc {
    child: Child,
    err: Receiver<String>,
}

impl Drop for Proc {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

impl Proc {
    fn spawn(config: &Path) -> Proc {
        let mut c = command(&["run"], config);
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
        Proc { child, err }
    }

    /// Every stderr line up to and including the first listener line.
    fn started(&mut self) -> Vec<String> {
        let end = Instant::now() + Duration::from_secs(15);
        let mut seen = Vec::new();
        loop {
            let left = end.saturating_duration_since(Instant::now());
            let Ok(line) = self.err.recv_timeout(left) else {
                panic!("no listener line; saw:\n{}", seen.join("\n"));
            };
            let listening = line.contains("anvil: listener");
            seen.push(line);
            if listening {
                return seen;
            }
        }
    }
}

#[cfg(not(target_os = "linux"))]
fn get(addr: &str) -> String {
    use std::io::{Read, Write};
    use std::net::TcpStream;

    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.rsplit("\r\n\r\n").next().unwrap().to_string()
}

/// A config in a scratch directory with an `extra_read` file and one responding listener.
fn scratch(bind: &str, mode: &str) -> (tempfile::TempDir, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let extra = dir.path().join("extra.pem");
    std::fs::write(&extra, "x").unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(
        &path,
        format!(
            "[global.sandbox]\nmode = \"{mode}\"\nextra_read = [{:?}]\n[[listeners]]\nname = \
             \"http\"\nbind = [\"{bind}\"]\n[[listeners.rules]]\nthen = [{{ respond = \
             {{ status = 200, body = \"ok\" }} }}]\n",
            extra.display().to_string()
        ),
    )
    .unwrap();
    (dir, path)
}

#[test]
fn sandbox_example_validates() {
    let (code, out) = validate(&["validate"], Path::new(EXAMPLE));
    assert_eq!(code, Some(0), "{out}");
    assert_eq!(
        out,
        "ok: 1 listeners, 0 sites, 0 upstreams, 0 maps (0 entries), 0 lists (0 entries)\n"
    );
}

/// Regression: no sandbox section under `-v`, one without it (changing the line scripts
/// parse), or a preview that binds the listener (the port is held here, so binding fails).
#[test]
fn validate_v_prints_sandbox_preview() {
    let held = ports::locked(|| TcpListener::bind("127.0.0.1:0")).unwrap();
    let addr = held.local_addr().unwrap();
    let (dir, path) = scratch(&addr.to_string(), "enforce");
    let (code, plain) = validate(&["validate"], &path);
    assert_eq!(code, Some(0), "{plain}");
    assert_eq!(plain.lines().count(), 1, "{plain}");
    let (code, out) = validate(&["validate", "-v"], &path);
    assert_eq!(code, Some(0), "{out}");
    let extra = std::fs::canonicalize(dir.path().join("extra.pem")).unwrap();
    for want in [
        "sandbox preview (validate changes nothing".to_string(),
        "  mode: enforce\n".to_string(),
        "  this host: ".to_string(),
        "  anvil run would log:\n".to_string(),
        "    read-only (".to_string(),
        format!("      file only {}\n", extra.display()),
        format!("    TCP bind ports: {}\n", addr.port()),
        "starts as root (uid 0)".to_string(),
    ] {
        assert!(out.contains(&want), "missing {want:?} in\n{out}");
    }
    let (_, example) = validate(&["validate", "-v"], Path::new(EXAMPLE));
    assert!(example.contains("sandbox preview"), "{example}");
    assert!(!example.contains("would stop"), "{example}");
}

/// Regression: the preview and a real start diverging: a sandbox line `anvil run` logs
/// that `validate -v` did not announce, or the other way round.
#[test]
fn validate_v_announces_what_run_logs() {
    for mode in ["enforce", "best-effort", "off"] {
        let (_dir, path) = scratch("127.0.0.1:0", mode);
        let (_, out) = validate(&["validate", "-v"], &path);
        let announced: Vec<String> = out
            .lines()
            .filter_map(|l| {
                let l = l
                    .strip_prefix("    info ")
                    .or_else(|| l.strip_prefix("    warn "))?;
                Some(l.to_string())
            })
            .collect();
        let mut p = Proc::spawn(&path);
        let logged: Vec<String> = p
            .started()
            .iter()
            // The root warning is a note of its own in the preview.
            .filter(|l| !l.contains("anvil runs as root"))
            .filter_map(|l| l.find(" sandbox: ").map(|i| l[i + 1..].to_string()))
            .collect();
        assert_eq!(announced, logged, "{mode}:\n{out}");
        if cfg!(target_os = "linux") || mode == "off" {
            assert!(!logged.is_empty(), "{mode}");
        }
    }
}

/// Regression: the preview dropping capabilities or confining the process that runs it
/// (checked in this process, where the library function runs). After a confinement this
/// thread could not read a file outside the envelope, and `no_new_privs` or a seccomp
/// filter would show in its status.
#[test]
#[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
fn the_preview_changes_no_process_state() {
    let (_dir, path) = scratch("127.0.0.1:0", "enforce");
    let outside = tempfile::NamedTempFile::new().unwrap();
    let state = || {
        std::fs::read_to_string("/proc/thread-self/status")
            .unwrap()
            .lines()
            .filter(|l| l.starts_with("Cap") || l.starts_with("NoNewPrivs") || l.starts_with("Sec"))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let before = state();
    let loaded = anvil_config::load(&path).unwrap();
    let lines = anvil::sandbox_preview(&loaded);
    assert!(!lines.iter().any(|l| l.contains("would stop")), "{lines:?}");
    assert_eq!(state(), before);
    std::fs::read(outside.path()).unwrap();
}

/// `enforce` means what the platform supports: without Landlock and seccomp anvil starts,
/// serves, and warns naming each thing skipped. Regression: a skip refused as a failure, or
/// logged below `warn`. Not built on Linux, which has both (a Linux kernel without them is
/// covered by `anvil-sandbox`'s tests).
#[cfg(not(target_os = "linux"))]
#[test]
fn enforce_on_unsupported_platform_starts_and_warns() {
    let (_dir, path) = scratch("127.0.0.1:0", "enforce");
    let mut p = Proc::spawn(&path);
    let seen = p.started();
    for want in ["Landlock skipped: not Linux", "seccomp skipped: not Linux"] {
        assert!(
            seen.iter().any(|l| l.contains("WARN") && l.contains(want)),
            "missing {want:?} in {seen:?}"
        );
    }
    let addr = seen.last().unwrap().rsplit(" on ").next().unwrap().trim();
    assert_eq!(get(addr), "ok");
}
