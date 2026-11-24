//! The `run` path installs the SIGHUP handler: a real child process, a real signal sent to
//! the child (never to this process).
#![cfg(unix)]

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

fn config(body: &str) -> String {
    format!(
        r#"[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]

[[listeners.rules]]
then = [{{ respond = {{ status = 200, body = "{body}" }} }}]
"#
    )
}

/// Reads stderr lines until one contains `needle`; returns it.
fn wait_for(rx: &Receiver<String>, needle: &str) -> String {
    let end = Instant::now() + Duration::from_secs(10);
    loop {
        let left = end.saturating_duration_since(Instant::now());
        match rx.recv_timeout(left) {
            Ok(l) if l.contains(needle) => return l,
            Ok(_) => {}
            Err(RecvTimeoutError::Timeout | RecvTimeoutError::Disconnected) => {
                panic!("no stderr line containing {needle:?}")
            }
        }
    }
}

fn body(addr: &str) -> String {
    let mut s = TcpStream::connect(addr).unwrap();
    s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
    s.write_all(b"GET / HTTP/1.1\r\nHost: x.test\r\nConnection: close\r\n\r\n")
        .unwrap();
    let mut out = String::new();
    s.read_to_string(&mut out).unwrap();
    out.rsplit("\r\n\r\n").next().unwrap().to_string()
}

/// Regression caught: nothing proved that `anvil run` itself wires SIGHUP to a reload (the
/// loop was only tested with a fake signal source).
#[test]
fn run_reloads_on_sighup() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, config("one")).unwrap();
    let mut child = Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("run")
        .arg(&path)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let (tx, rx) = channel();
    let err = child.stderr.take().unwrap();
    std::thread::spawn(move || {
        for l in BufReader::new(err).lines().map_while(Result::ok) {
            if tx.send(l).is_err() {
                return;
            }
        }
    });
    let pid = child.id().to_string();
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        let line = wait_for(&rx, "listener");
        let addr = line.rsplit(" on ").next().unwrap().trim().to_string();
        assert_eq!(body(&addr), "one");
        std::fs::write(&path, config("two")).unwrap();
        let st = Command::new("kill").args(["-HUP", &pid]).status().unwrap();
        assert!(st.success());
        wait_for(&rx, "anvil: reloaded");
        assert_eq!(body(&addr), "two");
    }));
    child.kill().unwrap();
    child.wait().unwrap();
    if let Err(e) = result {
        std::panic::resume_unwind(e);
    }
}
