//! Stick-table peers between real `anvil run` processes on loopback: a limit shared by
//! two nodes, restart, reload, shutdown, a binary upgrade's own peers listener, a binary
//! upgrade of either node under a limit, renewed peers files, and a config without
//! `[peers]`. Certificates are generated at run time;
//! temporary directories only.
//!
//! Every wait is on a condition (a stderr line, `show-peers`, or a probe route that reads
//! a count without raising it), never a fixed sleep. Counts live in one-minute wall-clock
//! buckets, so a count read just after a minute boundary is a little lower than what was
//! sent: probes and assertions leave room for that.
//!
//! No assertion formats a table key. Each test prints how long it took.
#![cfg(unix)]

mod common;

use common::Ca;
use common::ports::{self, free_port};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{Receiver, RecvTimeoutError, channel};
use std::time::{Duration, Instant};

const WAIT: Duration = Duration::from_secs(20);
const BIN: &str = env!("CARGO_BIN_EXE_anvil");
/// The route's limit: requests a minute per client.
const LIMIT: u32 = 100;
/// The counts the probe routes can be asked about: `/seen/<n>` answers `yes` once the
/// client's request rate is at least `n`. `/token/<n>` asks the same of `per_token`.
const PROBES: [u32; 6] = [1, 25, 40, 56, 70, 85];
const TOKEN_PROBES: [u32; 4] = [20, 56, 75, 120];
/// A header value used as a table key; it must never reach a log line or an admin answer.
const TOKEN: &str = "peer-key-4f9c2e71ab";

/// Prints the test's name and how long it ran, at its end (also when it fails).
struct Timed(&'static str, Instant);

impl Timed {
    fn start(name: &'static str) -> Timed {
        Timed(name, Instant::now())
    }
}

impl Drop for Timed {
    fn drop(&mut self) {
        eprintln!("time: {} took {:.2?}", self.0, self.1.elapsed());
    }
}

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
    fn spawn(c: &mut Command) -> Proc {
        for v in [
            "LISTEN_PID",
            "LISTEN_FDS",
            "LISTEN_FDNAMES",
            "NOTIFY_SOCKET",
        ] {
            c.env_remove(v);
        }
        let mut child = ports::spawn(c.stdout(Stdio::null()).stderr(Stdio::piped())).unwrap();
        let stderr = child.stderr.take().unwrap();
        let (tx, err) = channel();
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

    fn run(config: &Path) -> Proc {
        Proc::spawn(Command::new(BIN).arg("run").arg(config))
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
                    "no stderr line containing {needle:?}; saw\n{}",
                    self.seen.join("\n")
                ),
            }
        }
    }

    /// A stderr line containing `needle`: one already read, or else the next one.
    fn line(&mut self, needle: &str) -> String {
        match self.seen.iter().find(|l| l.contains(needle)) {
            Some(l) => l.clone(),
            None => self.wait_err(needle),
        }
    }

    /// Everything written to stderr so far; all of it once the process has exited.
    fn stderr(&mut self) -> String {
        if matches!(self.child.try_wait(), Ok(Some(_))) {
            // The reader ends at the end of the pipe.
            while let Ok(l) = self.err.recv_timeout(WAIT) {
                self.seen.push(l);
            }
        }
        self.seen.extend(self.err.try_iter());
        self.seen.join("\n")
    }

    fn signal(&self, signal: nix::sys::signal::Signal) {
        let pid = nix::unistd::Pid::from_raw(self.child.id() as i32);
        nix::sys::signal::kill(pid, signal).unwrap();
    }

    /// Waits for the process to exit; true when it exited with success.
    fn exit(&mut self) -> bool {
        let end = Instant::now() + WAIT;
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                return status.success();
            }
            assert!(
                Instant::now() < end,
                "anvil did not exit; stderr\n{}",
                self.stderr()
            );
            std::thread::sleep(Duration::from_millis(10));
        }
    }

    /// SIGTERM, then the exit: how long it took. The process must end normally.
    fn stop(&mut self) -> Duration {
        let begun = Instant::now();
        self.signal(nix::sys::signal::Signal::SIGTERM);
        assert!(self.exit(), "anvil failed at shutdown\n{}", self.stderr());
        begun.elapsed()
    }
}

/// Polls `f` until it holds; panics with `what` after `WAIT`.
fn until(what: &str, mut f: impl FnMut() -> bool) {
    let end = Instant::now() + WAIT;
    while !f() {
        assert!(Instant::now() < end, "timed out waiting until {what}");
        std::thread::sleep(Duration::from_millis(10));
    }
}

/// One node: its files, its ports and its config.
struct Node {
    name: &'static str,
    dir: tempfile::TempDir,
    http: u16,
    peers: u16,
    socket: PathBuf,
    config: PathBuf,
}

/// What a node's config holds besides its listener.
#[derive(Clone, Copy)]
struct Opts<'a> {
    /// The other nodes; `None` leaves `[peers]` out altogether.
    nodes: Option<&'a [&'a Node]>,
    shared: bool,
    expire: &'a str,
}

impl Node {
    fn new(ca: &Ca, name: &'static str) -> Node {
        let dir = tempfile::tempdir().unwrap();
        // The admin socket and the peer key each in a directory of their own.
        let sock = dir.path().join("s");
        std::fs::create_dir(&sock).unwrap();
        ca.write_peer(&dir.path().join("keys"), name);
        Node {
            name,
            socket: sock.join("admin.sock"),
            config: dir.path().join("anvil.toml"),
            http: free_port(),
            peers: free_port(),
            dir,
        }
    }

    fn peers_addr(&self) -> String {
        format!("127.0.0.1:{}", self.peers)
    }

    fn write(&self, o: Opts) {
        let peers = match o.nodes {
            None => String::new(),
            Some(nodes) => {
                let nodes: Vec<(&str, String)> =
                    nodes.iter().map(|n| (n.name, n.peers_addr())).collect();
                Ca::peers_section(
                    &self.dir.path().join("keys"),
                    self.name,
                    &self.peers_addr(),
                    &nodes,
                )
            }
        };
        let shared = if o.shared { "shared = true\n" } else { "" };
        let mut rules = String::new();
        // The probes come first and end the request: they read a count, never raise one.
        for n in PROBES {
            rules.push_str(&format!(
                "[[listeners.rules]]\nmatch = {{ path = \"/seen/{n}\", rate = {{ table = \
                 \"per_ip\", counter = \"http_req_rate\", above = {} }} }}\n\
                 then = [{{ respond = {{ status = 200, body = \"yes\" }} }}]\n\n",
                n - 1
            ));
        }
        for n in TOKEN_PROBES {
            rules.push_str(&format!(
                "[[listeners.rules]]\nmatch = {{ path = \"/token/{n}\", rate = {{ table = \
                 \"per_token\", counter = \"http_req_rate\", above = {} }} }}\n\
                 then = [{{ respond = {{ status = 200, body = \"yes\" }} }}]\n\n",
                n - 1
            ));
        }
        rules.push_str(
            "[[listeners.rules]]\nmatch = { any = [{ path = { prefix = \"/seen/\" } }, \
             { path = { prefix = \"/token/\" } }] }\n\
             then = [{ respond = { status = 200, body = \"no\" } }]\n\n\
             [[listeners.rules]]\nthen = [{ track = \"per_ip\" }, { track = \"per_token\" }]\n\n",
        );
        rules.push_str(&format!(
            "[[listeners.rules]]\nmatch = {{ rate = {{ table = \"per_ip\", counter = \
             \"http_req_rate\", above = {LIMIT} }} }}\nthen = [{{ deny = 429 }}]\n\n\
             [[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"ok\" }} }}]\n"
        ));
        let text = format!(
            "[global]\nadmin_socket = \"{socket}\"\n\n{peers}\n\
             [stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
             size = 1000\nexpire = \"{expire}\"\n{shared}\n\
             [stick_tables.per_token]\nkey = {{ header = \"X-Token\" }}\n\
             store = [\"http_req_rate(1m)\"]\nsize = 1000\nexpire = \"{expire}\"\n{shared}\n\
             [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:{http}\"]\n\n{rules}",
            socket = self.socket.display(),
            expire = o.expire,
            http = self.http,
        );
        std::fs::write(&self.config, text).unwrap();
    }

    /// Starts the node and waits until it serves (and, with `[peers]`, listens for peers).
    fn start(&self, with_peers: bool) -> Proc {
        let mut p = Proc::run(&self.config);
        self.ready(&mut p, with_peers);
        p
    }

    fn ready(&self, p: &mut Proc, with_peers: bool) {
        // The listener line comes last.
        p.wait_err("anvil: listener");
        let saw = |needle: &str| p.seen.iter().any(|l| l.contains(needle));
        assert!(saw("anvil: admin socket on"), "{:?}", p.seen);
        let peers = format!("anvil: peers listener on {}", self.peers_addr());
        assert_eq!(saw(&peers), with_peers, "{:?}", p.seen);
    }

    /// One request on a new connection: (status, body).
    fn get(&self, path: &str, header: &str) -> (u16, String) {
        let addr = SocketAddr::from(([127, 0, 0, 1], self.http));
        let mut s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(
            format!("GET {path} HTTP/1.1\r\nHost: x.test\r\n{header}Connection: close\r\n\r\n")
                .as_bytes(),
        )
        .unwrap();
        let mut raw = String::new();
        s.read_to_string(&mut raw).unwrap();
        let status = raw.split(' ').nth(1).and_then(|s| s.parse().ok());
        let body = raw.rsplit("\r\n\r\n").next().unwrap_or_default();
        (status.expect("no status line"), body.to_string())
    }

    /// A connection to the client listener with nothing sent on it yet.
    fn connect(&self) -> TcpStream {
        let addr = SocketAddr::from(([127, 0, 0, 1], self.http));
        let s = TcpStream::connect_timeout(&addr, Duration::from_secs(5)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s
    }

    /// One counted request on a connection that asks to be kept open: the status, and
    /// whether the server said it will close the connection.
    fn get_on(&self, s: &mut TcpStream, header: &str) -> (u16, bool) {
        s.write_all(format!("GET / HTTP/1.1\r\nHost: x.test\r\n{header}\r\n").as_bytes())
            .unwrap();
        let mut head = Vec::new();
        let mut byte = [0u8; 1];
        while !head.ends_with(b"\r\n\r\n") {
            assert_eq!(s.read(&mut byte).unwrap(), 1, "closed before an answer");
            head.push(byte[0]);
        }
        let head = String::from_utf8_lossy(&head).to_ascii_lowercase();
        let length: usize = head
            .lines()
            .find_map(|l| l.strip_prefix("content-length:"))
            .map_or(0, |v| v.trim().parse().expect("content-length"));
        s.read_exact(&mut vec![0u8; length]).unwrap();
        let status = head.split(' ').nth(1).and_then(|s| s.parse().ok());
        (
            status.expect("no status line"),
            head.contains("connection: close"),
        )
    }

    /// True when this node counts at least `n` requests a minute for the test token.
    fn token_seen(&self, n: u32) -> bool {
        assert!(TOKEN_PROBES.contains(&n), "no token probe route for {n}");
        let header = format!("X-Token: {TOKEN}\r\n");
        self.get(&format!("/token/{n}"), &header).1 == "yes"
    }

    /// `n` counted requests, one after another: how many were refused by the limit.
    fn send(&self, n: u32) -> u32 {
        let mut refused = 0;
        for _ in 0..n {
            match self.get("/", "").0 {
                200 => {}
                429 => refused += 1,
                other => panic!("unexpected status {other}"),
            }
        }
        refused
    }

    /// True when this node counts at least `n` requests a minute for the test client.
    fn seen(&self, n: u32) -> bool {
        assert!(PROBES.contains(&n), "no probe route for {n}");
        self.get(&format!("/seen/{n}"), "").1 == "yes"
    }

    /// The raw answer to one admin command.
    fn admin_text(&self, request: &Value) -> String {
        let mut s = ports::locked(|| UnixStream::connect(&self.socket)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(format!("{request}\n").as_bytes()).unwrap();
        let mut out = String::new();
        s.read_to_string(&mut out).unwrap();
        out
    }

    fn admin(&self, cmd: &str) -> Value {
        serde_json::from_str(&self.admin_text(&json!({ "cmd": cmd }))).expect("not JSON")
    }

    fn reload(&self) -> Value {
        self.admin("reload")
    }

    /// This node's `show-peers` entry for `other`; null when it lists none.
    fn peer(&self, other: &Node) -> Value {
        let r = self.admin("show-peers");
        assert_eq!(r["ok"], true);
        r["peers"]
            .as_array()
            .unwrap()
            .iter()
            .find(|p| p["node"] == other.name)
            .cloned()
            .unwrap_or(Value::Null)
    }

    /// The `shared` object of table `table` in `show-stick`: null for an unshared table.
    fn shared_events(&self, table: &str) -> Value {
        let r = self.admin("show-stick");
        r["tables"]
            .as_array()
            .and_then(|ts| ts.iter().find(|t| t["table"] == table))
            .expect("no such table")["shared"]
            .clone()
    }

    /// Entries in table `table`, from `show-stick`.
    fn entries(&self, table: &str) -> u64 {
        let r = self.admin("show-stick");
        r["tables"]
            .as_array()
            .unwrap()
            .iter()
            .find(|t| t["table"] == table)
            .and_then(|t| t["entries"].as_u64())
            .expect("no such table")
    }
}

/// Waits until each node reports its link to the other up, agreeing on `tables` tables.
fn linked(a: &Node, b: &Node, tables: u64) {
    for (x, y) in [(a, b), (b, a)] {
        until(
            &format!("{} has a link to {} with {tables} tables", x.name, y.name),
            || {
                let p = x.peer(y);
                p["state"] == "up" && p["tables_agreed"] == tables
            },
        );
    }
}

const SHARED: Opts = Opts {
    nodes: None,
    shared: true,
    expire: "2m",
};

/// Two linked nodes that share both tables, started in this order: `edge-a`, `edge-b`.
fn pair(ca: &Ca) -> (Node, Node, Proc, Proc) {
    let (a, b) = (Node::new(ca, "edge-a"), Node::new(ca, "edge-b"));
    a.write(Opts {
        nodes: Some(&[&b]),
        ..SHARED
    });
    b.write(Opts {
        nodes: Some(&[&a]),
        ..SHARED
    });
    let (pa, pb) = (a.start(true), b.start(true));
    linked(&a, &b, 2);
    (a, b, pa, pb)
}

/// Regression caught: the tables of a `shared` config are built unshared, the mesh is not
/// started, or it is given other tables than the ones requests count in, so each node
/// enforces on its own count alone and a client gets the limit once per node. And the
/// reverse: an unshared table is shared anyway.
#[test]
fn limit_holds_across_two_nodes() {
    let _t = Timed::start("limit_holds_across_two_nodes");
    let ca = Ca::new();
    let (a, b, _pa, _pb) = pair(&ca);
    assert_eq!(a.send(60), 0, "the first 60 are under the limit");
    until("edge-b counts edge-a's requests", || b.seen(56));
    let refused = b.send(60);
    assert!(
        refused >= 15,
        "120 requests against a limit of {LIMIT}: only {refused} refused"
    );
    // The link carried counts and nothing else: no update was refused on either side.
    assert_eq!(a.peer(&b)["updates_ignored"], 0);
    assert_eq!(b.peer(&a)["updates_ignored"], 0);
    // A shared table shows what its merges did, as numbers and nothing else (I4).
    let quiet = json!({ "resets": 0, "too_far_ahead": 0, "origins_full": 0, "folds": 0 });
    for n in [&a, &b] {
        assert_eq!(n.shared_events("per_ip"), quiet);
        assert_eq!(n.shared_events("per_token"), quiet);
    }

    // The same two nodes with `shared = false`: each counts alone.
    let (c, d) = (Node::new(&ca, "edge-a"), Node::new(&ca, "edge-b"));
    let unshared = Opts {
        shared: false,
        ..SHARED
    };
    c.write(Opts {
        nodes: Some(&[&d]),
        ..unshared
    });
    d.write(Opts {
        nodes: Some(&[&c]),
        ..unshared
    });
    let (mut pc, _pd) = (c.start(true), d.start(true));
    linked(&c, &d, 0);
    assert_eq!(c.send(60) + d.send(60), 0, "an unshared table was shared");
    assert_eq!(
        c.shared_events("per_ip"),
        Value::Null,
        "an unshared table's row is as before"
    );
    assert!(c.seen(56) && d.seen(56), "each node counted its own 60");
    assert!(
        pc.stderr()
            .contains("[peers] is set but no stick table is shared"),
        "run did not warn that [peers] shares nothing"
    );
}

/// Regression caught: a restarted node counts from zero (its peer does not send back what
/// it holds for the node, or the restarted process reuses its old origin and its fresh
/// zero wins), so a restart hands every limited client a new allowance. Also: shutdown
/// with a link up waits on the link.
#[test]
fn restart_does_not_reset_the_limit() {
    let _t = Timed::start("restart_does_not_reset_the_limit");
    let ca = Ca::new();
    let (a, b, mut pa, _pb) = pair(&ca);
    assert_eq!(a.send(90), 0);
    // Before it stops, its peer holds the count.
    until("edge-b counts edge-a's 90", || b.seen(85));
    let first = a.admin("show-peers")["incarnation"].as_u64().unwrap();
    let took = pa.stop();
    assert!(
        took < Duration::from_secs(4),
        "shutdown with a link up took {took:?}"
    );
    drop(pa);
    let _pa = a.start(true);
    let second = a.admin("show-peers")["incarnation"].as_u64().unwrap();
    assert!(second > first, "a restart is a new incarnation");
    until("the restarted edge-a has its count back", || a.seen(70));
    let refused = a.send(40);
    assert!(
        refused >= 10,
        "90 before the restart and 40 after, limit {LIMIT}: only {refused} refused"
    );
    // And the peer still enforces it too.
    assert!(b.seen(85));
}

/// Regression caught (I1): a node sends its peer what it counted in this run and what it
/// holds for the peer, never what it counted itself before its own restart. Restarting
/// edge-a and then edge-b inside one window then leaves edge-b without edge-a's earlier
/// count, and a client limited everywhere gets a new allowance on edge-b.
#[test]
fn a_rolling_restart_does_not_reset_the_limit() {
    let _t = Timed::start("a_rolling_restart_does_not_reset_the_limit");
    let ca = Ca::new();
    let (a, b, mut pa, mut pb) = pair(&ca);
    assert_eq!(a.send(90), 0);
    until("edge-b counts edge-a's 90", || b.seen(85));
    pa.stop();
    drop(pa);
    let _pa = a.start(true);
    until("the restarted edge-a has its count back", || a.seen(70));
    // Now edge-b: every request was counted by edge-a's first run, which is gone, so only
    // the restarted edge-a can tell the restarted edge-b.
    pb.stop();
    drop(pb);
    let _pb = b.start(true);
    until(
        "the restarted edge-b has the count of edge-a's first run",
        || b.seen(70),
    );
    let refused = b.send(40);
    assert!(
        refused >= 10,
        "90 before both restarts and 40 after, limit {LIMIT}: only {refused} refused on edge-b"
    );
    assert!(a.seen(70), "edge-a still enforces it too");
}

/// Regression caught: a table whose `shared` flips on reload keeps its entries (wall-clock
/// buckets read on the process clock freeze), or the mesh keeps exchanging a table the
/// config no longer shares.
#[test]
fn reload_flipping_shared_starts_the_table_empty() {
    let _t = Timed::start("reload_flipping_shared_starts_the_table_empty");
    let ca = Ca::new();
    let (a, b, _pa, _pb) = pair(&ca);
    assert_eq!(a.send(90), 0);
    until("edge-b counts edge-a's 90", || b.seen(85));
    assert_eq!(a.entries("per_ip"), 1);

    a.write(Opts {
        nodes: Some(&[&b]),
        shared: false,
        ..SHARED
    });
    assert_eq!(a.reload()["ok"], true);
    assert_eq!(a.entries("per_ip"), 0, "the flipped table kept its entries");
    assert!(!a.seen(1), "the flipped table still counts the client");
    // It counts alone now: 90 before the flip plus these 20 would pass the limit.
    assert_eq!(a.send(20), 0);
    linked(&a, &b, 0);
    assert_eq!(a.entries("per_ip"), 1, "only its own 20 requests");
    // The peer keeps what it had.
    assert!(b.seen(70));

    // Shared again: the nodes agree on both tables again.
    a.write(Opts {
        nodes: Some(&[&b]),
        ..SHARED
    });
    assert_eq!(a.reload()["ok"], true);
    linked(&a, &b, 2);
    // The links feed the table published with the new policy, the one requests are judged
    // by, and not another one of the same name.
    b.send(30);
    until("edge-a's new table takes edge-b's counts", || a.seen(25));
}

/// Regression caught: a node removed from `[peers]` on reload keeps its link (and keeps
/// feeding counts), is let back in when it dials (it does: the higher name dials too once
/// it has no link), or a node added on reload is never dialed.
#[test]
fn reload_removing_a_node_closes_its_link() {
    let _t = Timed::start("reload_removing_a_node_closes_its_link");
    let ca = Ca::new();
    let (a, b, mut pa, _pb) = pair(&ca);
    let before = b.peer(&a)["disconnects"].as_u64().unwrap();

    a.write(Opts {
        nodes: Some(&[]),
        ..SHARED
    });
    assert_eq!(a.reload()["ok"], true);
    let r = a.admin("show-peers");
    assert_eq!(r["peers"], json!([]), "the removed node is still listed");
    assert_eq!(r["node"], "edge-a");
    until("edge-b sees the link to edge-a end", || {
        let p = b.peer(&a);
        p["state"] != "up" && p["disconnects"].as_u64().unwrap() > before
    });
    assert_eq!(a.send(30), 0);
    assert!(a.seen(25));
    // The removed node has no link now, so it dials edge-a itself, which refuses a node
    // it no longer names. No bound on when: that is 3 seconds on if edge-a had dialed the
    // link that ended, and a redial delay on if edge-b had (a slow start can make it so).
    let refusal = pa.wait_err("peer refused");
    assert!(refusal.contains("not a configured node"), "{refusal}");
    assert_eq!(a.admin("show-peers")["peers"], json!([]));
    assert_ne!(b.peer(&a)["state"], "up", "the removed node got a link");
    // Counts did not cross in all that time, where a link carries them in under a second.
    assert!(!b.seen(1), "a removed node still received counts");

    // Added back: the link returns and so do the counts.
    a.write(Opts {
        nodes: Some(&[&b]),
        ..SHARED
    });
    assert_eq!(a.reload()["ok"], true);
    linked(&a, &b, 2);
    until("edge-b counts edge-a's 30", || b.seen(25));
}

/// The TCP sockets process `pid` listens on, by `lsof`; `None` when `lsof` cannot run.
fn listening(pid: u32) -> Option<Vec<String>> {
    let out = ports::output(Command::new("lsof").args([
        "-nP",
        "-a",
        "-p",
        &pid.to_string(),
        "-iTCP",
        "-sTCP:LISTEN",
    ]))
    .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    Some(
        text.lines()
            .filter(|l| l.contains("(LISTEN)"))
            .map(str::to_owned)
            .collect(),
    )
}

/// Regression caught: a config with no `[peers]` and no `shared` opens a peers listener
/// anyway (or any other socket it did not open before this feature).
#[test]
fn no_peers_section_opens_no_extra_socket() {
    let _t = Timed::start("no_peers_section_opens_no_extra_socket");
    let ca = Ca::new();
    let other = Node::new(&ca, "edge-b");
    let n = Node::new(&ca, "edge-a");
    let plain = Opts {
        nodes: None,
        shared: false,
        expire: "2m",
    };
    n.write(plain);
    let mut p = n.start(false);
    assert_eq!(n.send(3), 0);
    assert_eq!(n.admin("show-peers"), json!({ "ok": true, "peers": [] }));
    let err = p.stderr();
    assert!(!err.contains("peers"), "{err}");
    let peers_addr = SocketAddr::from(([127, 0, 0, 1], n.peers));
    let refuses = || match TcpStream::connect_timeout(&peers_addr, Duration::from_secs(2)) {
        Err(e) => assert_eq!(e.kind(), ErrorKind::ConnectionRefused),
        Ok(_) => panic!("something listens on the peers port"),
    };
    refuses();

    // A reload cannot add `[peers]`: it is refused, and still nothing listens for peers.
    n.write(Opts {
        nodes: Some(&[&other]),
        ..plain
    });
    let r = n.reload();
    assert_eq!(r["ok"], false, "a reload added [peers]");
    assert!(
        r["diagnostics"]
            .to_string()
            .contains("[peers] was added; a peers listener change takes a restart"),
        "{r}"
    );
    assert_eq!(n.admin("show-peers"), json!({ "ok": true, "peers": [] }));
    refuses();
    let without = listening(p.child.id());
    drop(p);

    // The same node started with `[peers]`: one more listening socket, the peers listener.
    let p = n.start(true);
    let with = listening(p.child.id());
    match (without, with) {
        (Some(without), Some(with)) => {
            assert_eq!(without.len(), 1, "{without:?}");
            assert!(without[0].contains(&format!(":{}", n.http)), "{without:?}");
            assert_eq!(with.len(), 2, "{with:?}");
        }
        _ => eprintln!("skipped the listening socket count: lsof is not available"),
    }
}

/// Regression caught: a reload that changes no shared table gives the mesh new tables (or
/// restarts its links anyway), so every reload costs a full resync; or a refused reload
/// has already changed the mesh.
#[test]
fn a_reload_that_changes_no_shared_table_keeps_the_links() {
    let _t = Timed::start("a_reload_that_changes_no_shared_table_keeps_the_links");
    let ca = Ca::new();
    let (a, b, _pa, _pb) = pair(&ca);
    let counters = |x: &Node, y: &Node| {
        let p = x.peer(y);
        assert_eq!(p["state"], "up");
        (
            p["resyncs"].as_u64().unwrap(),
            p["disconnects"].as_u64().unwrap(),
        )
    };
    let before = (counters(&a, &b), counters(&b, &a));
    let incarnation = a.admin("show-peers")["incarnation"].clone();

    // `expire` is not part of a table's identity: the table, and so the link, is kept.
    a.write(Opts {
        nodes: Some(&[&b]),
        expire: "3m",
        ..SHARED
    });
    assert_eq!(a.reload()["ok"], true);
    assert_eq!(a.send(30), 0);
    // A link restarted by the reload would have ended and resynced by now.
    until("edge-b counts edge-a's 30", || b.seen(25));
    assert_eq!((counters(&a, &b), counters(&b, &a)), before);
    assert_eq!(a.admin("show-peers")["incarnation"], incarnation);

    // Refused reloads: each fixed `[peers]` setting, and a removed section. Nothing changes.
    let good = std::fs::read_to_string(&a.config).unwrap();
    let keys = a.dir.path().join("keys");
    for (from, to) in [
        ("edge-a.key", "copy.key"),
        ("edge-a.crt", "copy.crt"),
        ("ca.crt", "copy-ca.pem"),
    ] {
        std::fs::copy(keys.join(from), keys.join(to)).unwrap();
    }
    let moved_bind = good.replace(
        &format!("bind = \"{}\"", a.peers_addr()),
        &format!("bind = \"127.0.0.1:{}\"", free_port()),
    );
    let moved_key = good.replace("edge-a.key", "copy.key");
    let moved_cert = good.replace("edge-a.crt", "copy.crt");
    let moved_ca = good.replace("ca.crt", "copy-ca.pem");
    let renamed = good.replace("name = \"edge-a\"", "name = \"edge-c\"");
    for (what, text) in [
        ("bind", moved_bind),
        ("key", moved_key),
        ("cert", moved_cert),
        ("ca", moved_ca),
        ("name", renamed),
    ] {
        assert_ne!(text, good, "{what}");
        std::fs::write(&a.config, text).unwrap();
        let r = a.reload();
        assert_eq!(r["ok"], false, "a changed [peers] {what} was accepted");
        let why = r["diagnostics"].to_string();
        assert!(
            why.contains(
                "[peers] name, bind, cert, key or ca changed; a peers listener change takes \
                 a restart (or a binary upgrade)"
            ),
            "{what}: {why}"
        );
    }
    a.write(Opts {
        nodes: None,
        shared: false,
        expire: "3m",
    });
    let r = a.reload();
    assert_eq!(r["ok"], false, "removing [peers] was accepted");
    assert!(
        r["diagnostics"]
            .to_string()
            .contains("[peers] was removed; a peers listener change takes a restart"),
        "{r}"
    );
    assert_eq!(a.send(30), 0);
    until("edge-b counts more than edge-a's first 30", || b.seen(40));
    assert_eq!((counters(&a, &b), counters(&b, &a)), before);
}

/// Regression caught: a peers certificate, key or CA replaced at the same path looks
/// loaded after a reload that went through (it is not: the files are read once, at
/// start); the reload is refused; or the warning shows a path or what a file holds.
#[test]
fn a_renewed_peers_certificate_is_reported_and_not_loaded() {
    let _t = Timed::start("a_renewed_peers_certificate_is_reported_and_not_loaded");
    let ca = Ca::new();
    let (a, b, mut pa, _pb) = pair(&ca);
    let counters = |x: &Node, y: &Node| {
        let p = x.peer(y);
        assert_eq!(p["state"], "up");
        (p["resyncs"].clone(), p["disconnects"].clone())
    };
    let before = (counters(&a, &b), counters(&b, &a));
    let changed = "changed on disk since anvil started";
    // The files as read: a reload says nothing.
    let r = a.reload();
    assert_eq!(r["ok"], true);
    assert!(!r.to_string().contains(changed), "{r}");

    // A new certificate and key for the node, written over the old ones. The CA stays.
    let keys = a.dir.path().join("keys");
    let renewed = tempfile::tempdir().unwrap();
    ca.write_peer(renewed.path(), "edge-a");
    for f in ["edge-a.crt", "edge-a.key"] {
        std::fs::write(keys.join(f), std::fs::read(renewed.path().join(f)).unwrap()).unwrap();
    }
    let warning = format!(
        "[peers] cert, key {changed}; this process keeps what it read then, and the new \
         files take effect after a restart (or a binary upgrade)"
    );
    // Every reload says so, for as long as it is true; each still goes through.
    for _ in 0..2 {
        let r = a.reload();
        assert_eq!(r["ok"], true, "{r}");
        let said = r["diagnostics"].as_array().unwrap();
        assert!(said.contains(&json!(format!("warning: {warning}"))), "{r}");
        let logged = pa.wait_err(changed);
        assert!(logged.ends_with(&warning), "{logged}");
        assert!(!logged.contains(keys.to_str().unwrap()), "{logged}");
    }
    // The links were not touched, and still carry counts.
    assert_eq!(a.send(30), 0);
    until("edge-b counts edge-a's 30", || b.seen(25));
    assert_eq!((counters(&a, &b), counters(&b, &a)), before);

    // A restart loads the new files, and has nothing left to say.
    assert!(pa.stop() < Duration::from_secs(4));
    drop(pa);
    let _pa = a.start(true);
    linked(&a, &b, 2);
    let r = a.reload();
    assert_eq!(r["ok"], true);
    assert!(!r.to_string().contains(changed), "{r}");
}

/// Regression caught: with a static root, a `[peers]` file rewritten in place or gone for
/// a moment is judged differently than without one, or a key behind a link to nothing
/// passes.
#[test]
fn a_static_root_judges_a_missing_peers_file_as_no_root_does() {
    let _t = Timed::start("a_static_root_judges_a_missing_peers_file_as_no_root_does");
    let ca = Ca::new();
    let (a, b) = (Node::new(&ca, "edge-a"), Node::new(&ca, "edge-b"));
    a.write(Opts {
        nodes: Some(&[&b]),
        ..SHARED
    });
    // Not `tempdir()`: its names are hidden, and a hidden root is refused.
    let site = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let mut config = std::fs::read_to_string(&a.config).unwrap();
    config.push_str(&format!(
        "\n[handlers.static_files.w]\nroot = {:?}\n",
        site.path()
    ));
    std::fs::write(&a.config, config).unwrap();
    let _pa = a.start(true);

    let keys = a.dir.path().join("keys");
    let key = keys.join("edge-a.key");
    let made_up = std::fs::read(&key).unwrap();
    let goes_through_saying = |said: &str| {
        let r = a.reload();
        assert_eq!(r["ok"], true, "{r}");
        assert!(r["diagnostics"].to_string().contains(said), "{said}: {r}");
    };
    // Deleted: refused for what it is, with no word about the root. Written again (the
    // same bytes, a new time): the reload goes through and says so.
    std::fs::remove_file(&key).unwrap();
    let r = a.reload();
    assert_eq!(r["ok"], false, "{r}");
    let said = r["diagnostics"].as_array().unwrap();
    assert_eq!(said.len(), 1, "{r}");
    let said = said[0].as_str().unwrap();
    assert!(
        said.contains("[peers] key") && said.ends_with("cannot read file: entity not found"),
        "{r}"
    );
    std::fs::write(&key, &made_up).unwrap();
    goes_through_saying("[peers] key changed on disk");

    std::fs::remove_file(&key).unwrap();
    std::os::unix::fs::symlink(keys.join("nowhere"), &key).unwrap();
    let r = a.reload();
    assert_eq!(r["ok"], false, "{r}");
    let said = r.to_string();
    assert!(
        said.contains("[peers] key") && said.contains("cannot be resolved"),
        "{r}"
    );
    std::fs::remove_file(&key).unwrap();
    std::fs::write(&key, &made_up).unwrap();
}

/// Regression caught: shutdown waits for a link that never comes up (a dial in its
/// backoff, or a connect to an address that does not answer).
#[test]
fn shutdown_does_not_wait_for_peer_links() {
    let _t = Timed::start("shutdown_does_not_wait_for_peer_links");
    let ca = Ca::new();
    let (a, b) = (Node::new(&ca, "edge-a"), Node::new(&ca, "edge-b"));
    // edge-b never starts: its address refuses connections.
    a.write(Opts {
        nodes: Some(&[&b]),
        ..SHARED
    });
    let mut pa = a.start(true);
    assert_eq!(a.send(5), 0);
    // edge-a, the lower name, has dialed and failed: its dial loop is in its backoff.
    let failed = pa.line("peer dial failed");
    assert!(failed.contains("edge-b"), "{failed}");
    assert_ne!(a.peer(&b)["state"], "up");
    let took = pa.stop();
    assert!(
        took < Duration::from_secs(4),
        "shutdown with a peer down took {took:?}"
    );
}

/// Regression caught: the new process of a binary upgrade cannot bind the peers address
/// the old one still listens on (the upgrade fails), the old process offers its peers
/// listener in the handoff (the new one would take it over by descriptor), or the old
/// process does not exit because of its peer link.
#[test]
fn an_upgrade_binds_its_own_peers_listener() {
    let _t = Timed::start("an_upgrade_binds_its_own_peers_listener");
    let ca = Ca::new();
    let (a, b, mut old, _pb) = pair(&ca);
    assert_eq!(a.send(30), 0);
    until("edge-b counts edge-a's 30", || b.seen(25));
    let first = a.admin("show-peers")["incarnation"].as_u64().unwrap();

    // What the old process hands over: its one client listener, and not the peers one.
    // Asked as a new process would, then left: a handoff that is not completed changes
    // nothing.
    let offer: Value = {
        let mut s = ports::locked(|| UnixStream::connect(&a.socket)).unwrap();
        s.set_read_timeout(Some(WAIT)).unwrap();
        s.write_all(b"{\"cmd\":\"upgrade-handoff\"}\n").unwrap();
        let mut line = String::new();
        BufReader::new(&s).read_line(&mut line).unwrap();
        serde_json::from_str(&line).expect("not JSON")
    };
    assert_eq!(
        (&offer["ok"], &offer["listeners"]),
        (&json!(true), &json!(1))
    );
    old.wait_err("anvil: upgrade handoff failed");

    let mut new = Proc::spawn(
        Command::new(BIN)
            .arg("run")
            .arg(&a.config)
            .arg("--upgrade-from")
            .arg(&a.socket),
    );
    let line = new.wait_err("anvil: peers listener");
    assert!(line.ends_with(&a.peers_addr()), "{line}");
    new.wait_err("anvil: upgrade complete: serving alone");
    assert!(old.exit(), "the old anvil failed\n{}", old.stderr());

    // The new process is its own origin, linked, and has the node's earlier count back.
    let second = a.admin("show-peers")["incarnation"].as_u64().unwrap();
    assert!(second > first, "the new process reused the old incarnation");
    linked(&a, &b, 2);
    until("the new edge-a has the count back", || a.seen(25));
}

/// Connections the old process of an upgrade still owns when it hands over, each good for
/// one more request, which it answers while it drains.
const HELD: u32 = 30;
/// Requests the new process of an upgrade counts while the old one drains.
const DURING: u32 = 40;

/// A binary upgrade of node `upgraded` while the other node stays up, with the client at
/// 90 of the limit of 100 on the upgraded node.
///
/// The old process keeps `HELD` connections and one more across the handoff, so it lives
/// (and counts) until the test has used each once more. The one more is used last, once
/// the other node has the counts: a process that ends does not send its last batch.
///
/// Counts are told apart with the token table, which only this test's requests raise:
/// `HELD` and one by the old process before the upgrade (31), `DURING` by the new one
/// (40), `HELD` more by the old one while it drains (30), and one at the very end: 101,
/// then 102. The node that stays reads the sum only if it holds the two processes as two
/// origins and keeps a link to each: as one origin it reads the larger of the two at most
/// (61), and with the old process's link dropped for the new one's it never hears of the
/// drain's (71). Hence the probe at 75, which also leaves a quarter of the count for a
/// minute boundary to age away. And no node may read more than was sent: the probe at 120
/// is never reached, where an origin counted twice reads 142 or more.
fn upgrade_keeps_shared_counts(upgraded: &'static str) {
    let ca = Ca::new();
    let (a, b, pa, pb) = pair(&ca);
    // `up` is upgraded; `stay` is not touched.
    let (up, stay, mut old, _stays) = if upgraded == a.name {
        (a, b, pa, pb)
    } else {
        (b, a, pb, pa)
    };
    let header = format!("X-Token: {TOKEN}\r\n");
    let mut held: Vec<TcpStream> = (0..=HELD)
        .map(|_| {
            let mut s = up.connect();
            assert_eq!(up.get_on(&mut s, &header), (200, false));
            s
        })
        .collect();
    let mut last = held.pop().unwrap();
    assert_eq!(up.send(90 - HELD - 1), 0, "90 requests are under the limit");
    until("the other node counts the 90", || stay.seen(85));
    until("the other node counts the token", || stay.token_seen(20));
    let first = up.admin("show-peers")["incarnation"].as_u64().unwrap();
    let ended_before = stay.peer(&up)["disconnects"].as_u64().unwrap();

    let begun = Instant::now();
    let mut new = Proc::spawn(
        Command::new(BIN)
            .arg("run")
            .arg(&up.config)
            .arg("--upgrade-from")
            .arg(&up.socket),
    );
    // Its listener lines come once the old process no longer accepts: from here on a new
    // connection, and the admin socket, reach the new process.
    up.ready(&mut new, true);
    old.line("anvil: upgrade handoff committed; draining, then exiting");
    let second = up.admin("show-peers")["incarnation"].as_u64().unwrap();
    assert!(second > first, "the new process reused the old incarnation");

    // The new process links up and gets the node's earlier count back from its peer. The
    // lower name dials at once. The higher name is not dialed (its peer still has a link
    // to the old process), so it dials itself after 3 seconds without a link.
    linked(&up, &stay, 2);
    if up.name > stay.name {
        let took = begun.elapsed();
        assert!(
            took >= Duration::from_secs(3),
            "the higher-named new process had a link after {took:?}"
        );
    }
    // Asked with room: for the higher name this is seconds after the 90 were counted, and
    // a count read past a minute boundary has begun to age.
    until("the new process has the 90 back", || up.seen(70));
    for _ in 0..DURING {
        // Past the limit on the way: the limit is the answer's business, not this loop's.
        let (status, _) = up.get("/", &header);
        assert!(status == 200 || status == 429, "{status}");
    }
    until("the other node counts the new process's requests", || {
        stay.token_seen(56)
    });

    // During the drain: one node, listed once, up; and both its processes alive.
    let listed = |x: &Node, y: &Node| -> Vec<Value> {
        let r = x.admin("show-peers");
        let peers = r["peers"].as_array().unwrap();
        peers
            .iter()
            .filter(|p| p["node"] == y.name)
            .cloned()
            .collect()
    };
    let during = listed(&stay, &up);
    assert_eq!(during.len(), 1, "{during:?}");
    assert_eq!(during[0]["state"], "up");
    assert_eq!(during[0]["tables_agreed"], 2);
    assert!(
        old.child.try_wait().unwrap().is_none(),
        "the old process left before its connections were answered\n{}",
        old.stderr()
    );

    // The old process answers what it still holds, and says it closes each connection.
    let mut drained = |s: &mut TcpStream| {
        let (status, closes) = up.get_on(s, &header);
        assert!(status == 200 || status == 429, "{status}");
        assert!(closes, "a draining process kept a connection open");
    };
    held.iter_mut().for_each(&mut drained);
    // Two origins for the upgraded node: the sum of what its two processes counted.
    until(
        "the other node counts both processes of the upgraded node",
        || stay.token_seen(75),
    );
    // Its last connection answered, the old process has nothing left to wait for.
    drained(&mut last);
    drop((held, last));

    assert!(old.exit(), "the old anvil failed\n{}", old.stderr());
    new.line("anvil: upgrade complete: serving alone");
    // The old process's link ended, once; the new one's is the node's link now.
    until("the other node sees the old process's link end", || {
        stay.peer(&up)["disconnects"].as_u64().unwrap() > ended_before
    });
    linked(&up, &stay, 2);
    let after = listed(&stay, &up);
    assert_eq!(after.len(), 1, "{after:?}");
    assert_eq!(after[0]["disconnects"], ended_before + 1, "{after:?}");

    // The client is still limited on both nodes: neither lost the old process's count.
    assert!(up.seen(85), "the upgraded node forgot the count");
    assert!(stay.seen(85), "the other node forgot the count");
    assert_eq!(
        up.get("/", "").0,
        429,
        "the upgraded node lets the client in"
    );
    assert_eq!(
        stay.get("/", "").0,
        429,
        "the other node lets the client in"
    );
    // And neither counts more than was sent (102): no origin is held, or summed, twice.
    // Asked last, after every count has arrived, and with the old process's origin still
    // within its window on both nodes.
    assert!(stay.token_seen(75), "the other node forgot the token");
    assert!(
        !stay.token_seen(120),
        "the other node counts more than the 102 requests sent"
    );
    assert!(
        !up.token_seen(120),
        "the upgraded node counts more than the 102 requests sent"
    );
    // Nothing either side sent was refused: no origin was taken for a third node's.
    assert_eq!(stay.peer(&up)["updates_ignored"], 0);
    assert_eq!(up.peer(&stay)["updates_ignored"], 0);
}

/// Review focus 5. Regression caught: the old and the new process of an upgraded node
/// count as one origin (they overwrite each other at the peer), the peer keeps a link to
/// only one of them, the peer lists the node twice or as down while it drains, the new
/// process starts from zero and never gets the node's count back, or the old process's
/// count is dropped when its link ends. Any of them hands a limited client a new
/// allowance at every upgrade. Here the lower-named node is upgraded: its new process
/// dials at once.
#[test]
fn binary_upgrade_keeps_shared_counts() {
    let _t = Timed::start("binary_upgrade_keeps_shared_counts");
    upgrade_keeps_shared_counts("edge-a");
}

/// The same for the higher-named node, which does not dial first. Regression caught, on
/// top of the above: its new process waits to be dialed by a peer that already has a link
/// to the node (the old process's) and so never dials, and it serves without the node's
/// count for as long as the old process drains.
#[test]
fn binary_upgrade_of_the_higher_node_keeps_shared_counts() {
    let _t = Timed::start("binary_upgrade_of_the_higher_node_keeps_shared_counts");
    upgrade_keeps_shared_counts("edge-b");
}

/// Security. Regression that fails it: a table key (a client address or a header value)
/// is put in a log line, or in the `show-peers` or `show-stick` answer.
#[test]
fn keys_stay_out_of_logs_and_admin_answers() {
    let _t = Timed::start("keys_stay_out_of_logs_and_admin_answers");
    let ca = Ca::new();
    let (a, b, mut pa, mut pb) = pair(&ca);
    let header = format!("X-Token: {TOKEN}\r\n");
    for _ in 0..20 {
        assert_eq!(a.get("/", &header).0, 200);
    }
    until("edge-b counts the token's requests", || {
        b.get("/token/20", &header).1 == "yes"
    });
    // A reload and a link restart on the way, so their log lines are checked too.
    a.write(Opts {
        nodes: Some(&[&b]),
        shared: false,
        ..SHARED
    });
    assert_eq!(a.reload()["ok"], true);
    linked(&a, &b, 0);
    for n in [&a, &b] {
        for cmd in ["show-peers", "show-stick"] {
            let text = n.admin_text(&json!({ "cmd": cmd }));
            assert!(!text.contains(TOKEN), "{cmd} on {} holds a key", n.name);
        }
    }
    let took = (pa.stop(), pb.stop());
    for (name, p) in [("edge-a", &mut pa), ("edge-b", &mut pb)] {
        let err = p.stderr();
        assert!(err.contains("anvil: peers listener"), "{name}: {err}");
        assert!(!err.contains(TOKEN), "{name} logged a table key");
    }
    assert!(took.0 < Duration::from_secs(4) && took.1 < Duration::from_secs(4));
}
