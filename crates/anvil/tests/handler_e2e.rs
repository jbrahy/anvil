//! The `handler` action through a running server, on HTTP/1 (cleartext) and HTTP/2 (TLS).
//! The handlers live here, in test code: the production build registers none. Everything is
//! on loopback.

mod common;

use anvil::{AccessLog, HandlerSetup, ListenerSpec, ReloadHandle, serve};
use anvil_handlers::{Builder, Handler, HandlerFuture, HandlerRequest, Response};
use anvil_policy::Policy;
use bytes::Bytes;
use common::x402::{self as pay, PROTOS, Proto};
use common::*;
use serde_json::Value;
use std::net::{IpAddr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::AsyncWriteExt;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::Semaphore;

/// What the test handlers saw and did, shared by every snapshot's handlers.
struct Probe {
    seen: Mutex<Vec<Seen>>,
    /// Handler futures that began, and that ended or were dropped.
    started: AtomicUsize,
    ended: AtomicUsize,
    /// One permit lets one `/h/wait` request answer.
    release: Semaphore,
    /// The names the next build registers, each with the tag its answers carry.
    registered: Mutex<Vec<(String, String)>>,
}

impl Default for Probe {
    fn default() -> Probe {
        Probe {
            seen: Mutex::default(),
            started: AtomicUsize::new(0),
            ended: AtomicUsize::new(0),
            release: Semaphore::new(0),
            registered: Mutex::new(vec![("echo".into(), "one".into())]),
        }
    }
}

#[derive(Clone)]
struct Seen {
    method: String,
    path: String,
    client_ip: IpAddr,
    headers: http::HeaderMap,
}

impl Probe {
    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }

    fn started(&self) -> usize {
        self.started.load(Ordering::SeqCst)
    }

    fn ended(&self) -> usize {
        self.ended.load(Ordering::SeqCst)
    }

    fn register(&self, handlers: &[(&str, &str)]) {
        *self.registered.lock().unwrap() = handlers
            .iter()
            .map(|(n, t)| ((*n).to_owned(), (*t).to_owned()))
            .collect();
    }
}

/// Behaves as its request's path says.
struct Echo {
    tag: String,
    probe: Arc<Probe>,
}

struct Ended(Arc<Probe>);

impl Drop for Ended {
    fn drop(&mut self) {
        self.0.ended.fetch_add(1, Ordering::SeqCst);
    }
}

impl Handler for Echo {
    fn largest_body(&self) -> usize {
        32
    }

    fn handle<'a>(&'a self, req: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(async move {
            let _ended = Ended(self.probe.clone());
            self.probe.seen.lock().unwrap().push(Seen {
                method: req.method().to_string(),
                path: req.path().to_owned(),
                client_ip: req.client_ip(),
                headers: req.headers().clone(),
            });
            self.probe.started.fetch_add(1, Ordering::SeqCst);
            let mut status = 200;
            match req.path() {
                "/h/hang" => std::future::pending().await,
                "/h/wait" => self.probe.release.acquire().await.unwrap().forget(),
                "/h/panic" => panic!("handler under test panics"),
                "/h/404" => status = 404,
                "/h/101" => status = 101,
                _ => {}
            }
            let mut response: Response = http::Response::builder()
                .header("x-echo", "yes")
                .header("x-drop", "from-handler")
                .header("connection", "upgrade")
                .header("upgrade", "websocket")
                .header("content-length", "999")
                .header("payment-response", "forged")
                .body(Bytes::from(format!("echo {}", self.tag)))
                .unwrap();
            *response.status_mut() = http::StatusCode::from_u16(status).unwrap();
            response
        })
    }
}

fn builder(probe: &Arc<Probe>) -> Builder {
    let probe = probe.clone();
    Arc::new(move |config| {
        // The built-in handlers too, as `anvil run` registers them.
        let mut registry = anvil_handlers::builtin(config)?;
        for (name, tag) in probe.registered.lock().unwrap().iter() {
            let echo = Echo {
                tag: tag.clone(),
                probe: probe.clone(),
            };
            registry
                .register(name, Arc::new(echo))
                .map_err(|e| e.to_string())?;
        }
        Ok(registry)
    })
}

struct Server {
    addr: SocketAddr,
    log: LogBuf,
    reload: ReloadHandle,
    probe: Arc<Probe>,
    /// The site's upstream: a handled request must never reach it.
    up: Upstream,
    ca: Ca,
    dir: tempfile::TempDir,
}

struct Opts {
    proto: Proto,
    max_in_flight: usize,
    time_limit: Duration,
    /// Prepended to the config.
    top: String,
    /// Appended to the config.
    extra: String,
    /// The listener's send buffer, inherited by its connections.
    send_buffer: Option<u32>,
}

impl Opts {
    fn new(proto: Proto) -> Opts {
        Opts {
            proto,
            max_in_flight: 8,
            time_limit: Duration::from_secs(5),
            top: String::new(),
            extra: String::new(),
            send_buffer: None,
        }
    }
}

/// Site `app`: `/h` goes to handler `echo`, everything else to the upstream.
fn config(up: SocketAddr, certs: &str, proto: Proto, top: &str, extra: &str) -> String {
    let (tls, line) = match proto {
        Proto::H1 => (String::new(), ""),
        Proto::H2 => (
            format!("[tls]\ncert_dir = \"{certs}\"\ndefault_cert = \"a\"\n"),
            "tls = \"auto\"",
        ),
    };
    format!(
        r#"{tls}
{top}
[upstreams.app]
servers = ["{up}"]
timeout = "5s"

[sites.app]
upstream = "app"
response = [
  {{ set_header = {{ name = "x-plain", value = "site" }} }},
  {{ set_header = {{ name = "x-always", value = "site", always = true }} }},
  {{ del_header = "x-drop" }},
]

[[sites.app.rules]]
match = {{ path = {{ prefix = "/h" }} }}
then = [{{ handler = "echo" }}]

[[listeners]]
name = "web"
bind = ["127.0.0.1:0"]
{line}
default_site = "app"
{extra}
"#
    )
}

async fn start(opts: Opts) -> Server {
    start_files(opts, None, &[]).await
}

/// `anvil` serving `config(..)`, with data `files` written beside it; the x402 facilitator
/// trusts only `roots` when set.
async fn start_files(
    opts: Opts,
    roots: Option<rustls::RootCertStore>,
    files: &[(&str, &str)],
) -> Server {
    let up = upstream(|_| ok("upstream")).await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let text = config(
        up.addr,
        &certs.display().to_string(),
        opts.proto,
        &opts.top,
        &opts.extra,
    );
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, text).unwrap();
    for (name, data) in files {
        std::fs::write(dir.path().join(name), data).unwrap();
    }
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let probe = Arc::new(Probe::default());
    let build = builder(&probe);
    let names = build(&loaded.config).unwrap().names();
    let policy = Policy::compile_with_handlers(&loaded, &names).unwrap_or_else(|d| panic!("{d:?}"));
    let setup = HandlerSetup {
        build,
        max_in_flight: opts.max_in_flight,
        time_limit: opts.time_limit,
    };
    let reload = ReloadHandle::with_handlers(&loaded, policy, None, roots, setup).unwrap();
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    if let Some(size) = opts.send_buffer {
        socket.set_send_buffer_size(size).unwrap();
    }
    socket.bind("127.0.0.1:0".parse().unwrap()).unwrap();
    let socket = socket.listen(1024).unwrap();
    let addr = socket.local_addr().unwrap();
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = match opts.proto {
        Proto::H1 => None,
        Proto::H2 => Some(server_tls(&certs, Some("a"))),
    };
    let listeners = vec![ListenerSpec {
        name: "web".into(),
        socket,
        tls,
        http01: None,
    }];
    tokio::spawn(serve(reload.clone(), listeners, access));
    Server {
        addr,
        log,
        reload,
        probe,
        up,
        ca,
        dir,
    }
}

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: http::HeaderMap,
    body: String,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }
}

type H2Send = h2::client::SendRequest<Bytes>;

impl Server {
    async fn h2(&self) -> (H2Send, tokio::task::JoinHandle<()>) {
        let c = tls_connect(self.addr, self.ca.client_config(&[b"h2"]), "a.test")
            .await
            .unwrap();
        let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
        let task = tokio::spawn(async move {
            let _ = conn.await;
        });
        (send, task)
    }

    /// One request on a new connection.
    async fn send(&self, proto: Proto, method: &str, path: &str, headers: &[(&str, &str)]) -> Resp {
        match proto {
            Proto::H1 => {
                let mut req =
                    format!("{method} {path} HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n");
                for (n, v) in headers {
                    req.push_str(&format!("{n}: {v}\r\n"));
                }
                req.push_str("\r\n");
                let mut c = Reader::new(TcpStream::connect(self.addr).await.unwrap());
                c.stream.write_all(req.as_bytes()).await.unwrap();
                let r = read_response(&mut c, method == "HEAD")
                    .await
                    .expect("a response");
                let mut map = http::HeaderMap::new();
                for line in r.head.split("\r\n").skip(1) {
                    if let Some((n, v)) = line.split_once(':') {
                        map.append(
                            http::HeaderName::from_bytes(n.trim().as_bytes()).unwrap(),
                            v.trim().parse().unwrap(),
                        );
                    }
                }
                assert!(c.closed().await, "nothing follows the response");
                Resp {
                    status: r.status,
                    headers: map,
                    body: String::from_utf8(r.body).unwrap(),
                }
            }
            Proto::H2 => {
                let (sr, _conn) = self.h2().await;
                h2_send(sr, method, path, headers).await
            }
        }
    }

    async fn get(&self, proto: Proto, path: &str) -> Resp {
        self.send(proto, "GET", path, &[]).await
    }

    /// The `n`th log line (1-based).
    async fn line(&self, n: usize) -> Value {
        let lines = self.log.lines(n).await;
        assert!(lines.len() >= n, "{} lines", lines.len());
        lines[n - 1].clone()
    }

    async fn rewrite(&self, edit: impl FnOnce(String) -> String) {
        let path = self.dir.path().join("anvil.toml");
        let text = std::fs::read_to_string(&path).unwrap();
        std::fs::write(&path, edit(text)).unwrap();
    }
}

async fn h2_send(sr: H2Send, method: &str, path: &str, headers: &[(&str, &str)]) -> Resp {
    let mut b = http::Request::builder()
        .method(method)
        .uri(format!("https://a.test{path}"));
    for (n, v) in headers {
        b = b.header(*n, *v);
    }
    let mut sr = sr.ready().await.unwrap();
    let (resp, _) = sr.send_request(b.body(()).unwrap(), true).unwrap();
    let resp = tokio::time::timeout(WAIT, resp)
        .await
        .expect("a response")
        .unwrap();
    let (parts, mut body) = resp.into_parts();
    let mut data = Vec::new();
    while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.expect("body") {
        let chunk = chunk.unwrap();
        let _ = body.flow_control().release_capacity(chunk.len());
        data.extend_from_slice(&chunk);
    }
    Resp {
        status: parts.status.as_u16(),
        headers: parts.headers,
        body: String::from_utf8(data).unwrap(),
    }
}

async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: not within {WAIT:?}"));
}

fn get(path: &str) -> String {
    format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n")
}

/// Regression: a handled request also (or instead) goes to the site's upstream; the
/// handler's framing or hop-by-hop headers reach the client; the response ops are not
/// applied to its answer; or the log line does not say which handler answered, or carries
/// the query or a header.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_action_terminates_request_without_upstream_forward() {
    for proto in PROTOS {
        let t = start(Opts::new(proto)).await;
        let r = t
            .send(
                proto,
                "GET",
                "/h/ok?lead=secret-query",
                &[("x-lead", "secret-header")],
            )
            .await;
        assert_eq!((r.status, r.body.as_str()), (200, "echo one"), "{proto:?}");
        assert_eq!(r.header("x-echo"), Some("yes"));
        assert_eq!(r.header("content-length"), Some("8"), "{proto:?}: {r:?}");
        assert!(r.header("upgrade").is_none(), "{r:?}");
        assert_eq!(r.header("x-plain"), Some("site"), "{proto:?}: {r:?}");
        assert_eq!(r.header("x-always"), Some("site"), "{proto:?}: {r:?}");
        assert!(r.header("x-drop").is_none(), "{proto:?}: {r:?}");
        assert!(r.header("date").is_some(), "{proto:?}: {r:?}");
        let line = t.line(1).await;
        assert_eq!(line["outcome"], "handler", "{line}");
        assert_eq!(line["handler"], "echo", "{line}");
        assert_eq!(line["status"], 200);
        assert_eq!(line["bytes"], 8);
        assert_eq!(line["term"], "ok");
        assert_eq!(line["path"], "/h/ok");
        assert!(line["upstream"].is_null(), "{line}");
        assert!(line["upstream_ms"].is_null(), "{line}");
        let text = t.log.text();
        assert!(!text.contains("secret"), "the log carries request data");
        t.up.settle().await;
        assert!(t.up.seen().is_empty(), "{proto:?}: the upstream was dialed");
        // The other requests of the site still go upstream, and their lines are unchanged.
        assert_eq!(t.get(proto, "/other").await.body, "upstream");
        let line = t.line(2).await;
        assert!(line.get("handler").is_none(), "{line}");
    }
}

/// Regression: the handler is given the connection's peer instead of the client IP that
/// rate limits use, the raw path, or a view without the client's headers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_sees_the_resolved_client() {
    for proto in PROTOS {
        let mut opts = Opts::new(proto);
        opts.top = "[trusted_proxies.local]\nheader = \"x-real\"\nlist = \"local\"\n\
                    [lists.local]\nfile = \"local.list\"\nkind = \"cidr\""
            .into();
        opts.extra = "[[listeners.rules]]\nthen = [{ set_real_ip = \"local\" }]".into();
        let t = start_files(opts, None, &[("local.list", "127.0.0.0/8\n")]).await;
        let r = t
            .send(
                proto,
                "GET",
                "/h/a%20b?q=1",
                &[("x-real", "198.51.100.7"), ("user-agent", "ua/1")],
            )
            .await;
        assert_eq!(r.status, 200);
        let seen = &t.probe.seen()[0];
        assert_eq!(seen.method, "GET");
        assert_eq!(seen.path, "/h/a b");
        assert_eq!(seen.client_ip, "198.51.100.7".parse::<IpAddr>().unwrap());
        assert_eq!(seen.headers.get("user-agent").unwrap(), "ua/1");
    }
}

/// Regression: a handled request breaks keep-alive or eats a pipelined next request (the
/// watch for a departed client discards bytes), a request with a body is not closed as for
/// `respond`, or HEAD sends a body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn http1_framing_is_that_of_a_local_answer() {
    let t = start(Opts::new(Proto::H1)).await;
    // Two pipelined requests while the first handler is still running.
    let mut c = Reader::new(TcpStream::connect(t.addr).await.unwrap());
    c.stream.write_all(get("/h/wait").as_bytes()).await.unwrap();
    until("the first handler", || t.probe.started() == 1).await;
    c.stream.write_all(get("/h/ok").as_bytes()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    t.probe.release.add_permits(1);
    for _ in 0..2 {
        let r = read_response(&mut c, false).await.expect("a response");
        assert_eq!((r.status, r.body.as_slice()), (200, &b"echo one"[..]));
    }
    // HEAD: the length, no body; the connection goes on.
    c.stream
        .write_all(b"HEAD /h/ok HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    let r = read_response(&mut c, true).await.unwrap();
    assert_eq!(r.header("content-length").as_deref(), Some("8"));
    // A body nobody reads: answered, then closed.
    c.stream
        .write_all(b"POST /h/ok HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhello")
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.unwrap();
    assert_eq!(r.status, 200);
    assert_eq!(r.header("connection").as_deref(), Some("close"));
    assert!(c.closed().await);
    t.up.settle().await;
    assert!(t.up.seen().is_empty());
}

/// Regression: an upgrade request to a handler becomes a tunnel, or a handler's 101
/// reaches the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_handler_never_upgrades() {
    let t = start(Opts::new(Proto::H1)).await;
    let upgrade = [("upgrade", "websocket")];
    // `send` adds `Connection: close`; `upgrade` is named in a second field.
    let headers = [("connection", "upgrade"), upgrade[0]];
    let r = t.send(Proto::H1, "GET", "/h/ok", &headers).await;
    assert_eq!(r.status, 200);
    assert!(r.header("upgrade").is_none(), "{r:?}");
    let r = t.send(Proto::H1, "GET", "/h/101", &headers).await;
    assert_eq!(r.status, 500, "{r:?}");
    assert!(r.header("upgrade").is_none(), "{r:?}");
    let line = t.line(2).await;
    assert_eq!(line["outcome"], "error", "{line}");
    assert_eq!(line["term"], "internal", "{line}");
    assert_eq!(line["handler"], "echo", "{line}");
}

/// Regression: no cap on handler requests in flight; a panic or a timeout keeps its slot,
/// ends other requests, or gets no answer and no log line; an anvil error carries the
/// ops meant for the handler's own answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cap_panic_and_time_limit() {
    for proto in PROTOS {
        let mut opts = Opts::new(proto);
        opts.max_in_flight = 1;
        opts.time_limit = Duration::from_millis(500);
        let t = start(opts).await;
        // A panic: 500, and the slot is free again.
        for n in 1..=2 {
            let r = t.get(proto, "/h/panic").await;
            assert_eq!(r.status, 500, "{proto:?} {n}: {r:?}");
            assert_eq!(r.header("x-always"), Some("site"), "{r:?}");
            assert!(r.header("x-plain").is_none(), "{r:?}");
            assert!(r.body.is_empty());
            let line = t.line(n).await;
            assert_eq!(line["term"], "internal", "{line}");
            assert_eq!(line["outcome"], "error", "{line}");
        }
        assert_eq!(t.get(proto, "/h/ok").await.status, 200);
        // The time limit: 504, the handler dropped.
        let r = t.get(proto, "/h/hang").await;
        assert_eq!(r.status, 504, "{proto:?}: {r:?}");
        let line = t.line(4).await;
        assert_eq!(line["term"], "handler_timeout", "{line}");
        assert_eq!(line["status"], 504);
        until("the handler dropped", || t.probe.ended() == 4).await;
        assert_eq!(t.get(proto, "/h/ok").await.status, 200);
        // The cap: while one request holds the slot, the next is refused.
        let started = t.probe.started();
        let (first, second) = tokio::join!(t.get(proto, "/h/wait"), async {
            until("the slot taken", || t.probe.started() == started + 1).await;
            let r = t.get(proto, "/h/ok").await;
            t.probe.release.add_permits(1);
            r
        });
        assert_eq!(first.status, 200, "{proto:?}: {first:?}");
        assert_eq!(second.status, 503, "{proto:?}: {second:?}");
        let line = t.line(6).await;
        assert_eq!(line["term"], "handler_limit", "{line}");
        assert_eq!(line["status"], 503);
        assert_eq!(t.probe.started(), started + 1, "a refused request ran");
        // Unaffected: the upstream path takes no slot.
        assert_eq!(t.get(proto, "/other").await.status, 200);
    }
}

/// Regression: a handler keeps running (and keeps its slot) after an HTTP/1 client left.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_departed_http1_client_cancels_its_handler() {
    let mut opts = Opts::new(Proto::H1);
    opts.max_in_flight = 1;
    opts.time_limit = Duration::from_secs(60);
    let t = start(opts).await;
    let mut c = TcpStream::connect(t.addr).await.unwrap();
    c.write_all(get("/h/hang").as_bytes()).await.unwrap();
    until("the handler", || t.probe.started() == 1).await;
    drop(c);
    until("the handler cancelled", || t.probe.ended() == 1).await;
    let line = t.line(1).await;
    assert_eq!(line["outcome"], "handler", "{line}");
    assert_eq!(line["term"], "client_abort", "{line}");
    assert!(line["status"].is_null(), "{line}");
    assert_eq!(t.get(Proto::H1, "/h/ok").await.status, 200);
}

/// Regression: a handler keeps running after its HTTP/2 stream was reset or its
/// connection closed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reset_http2_stream_cancels_its_handler() {
    let mut opts = Opts::new(Proto::H2);
    opts.max_in_flight = 1;
    opts.time_limit = Duration::from_secs(60);
    let t = start(opts).await;
    let (sr, _conn) = t.h2().await;
    let request = || {
        http::Request::get("https://a.test/h/hang")
            .body(())
            .unwrap()
    };
    let mut ready = sr.clone().ready().await.unwrap();
    let (response, mut stream) = ready.send_request(request(), true).unwrap();
    until("the handler", || t.probe.started() == 1).await;
    stream.send_reset(h2::Reason::CANCEL);
    drop(response);
    until("the handler cancelled", || t.probe.ended() == 1).await;
    let line = t.line(1).await;
    assert_eq!(line["outcome"], "handler", "{line}");
    assert_eq!(line["term"], "client_abort", "{line}");
    assert_eq!(line["handler"], "echo", "{line}");
    // The connection goes on, and the slot is free.
    assert_eq!(h2_send(sr.clone(), "GET", "/h/ok", &[]).await.status, 200);
    // The whole connection goes.
    let (sr, conn) = t.h2().await;
    let mut ready = sr.ready().await.unwrap();
    let (response, _stream) = ready.send_request(request(), true).unwrap();
    until("the handler", || t.probe.started() == 3).await;
    conn.abort();
    drop(response);
    until("the handler cancelled", || t.probe.ended() == 3).await;
}

/// Regression: a drain cuts a handler request that would finish in time, or a drain whose
/// cap passes leaves the handler running.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handlers_take_part_in_drain() {
    for proto in PROTOS {
        for finishes in [true, false] {
            let mut opts = Opts::new(proto);
            opts.time_limit = Duration::from_secs(60);
            let t = start(opts).await;
            let cap = if finishes {
                Duration::from_secs(30)
            } else {
                Duration::from_millis(200)
            };
            let client = async {
                match proto {
                    Proto::H1 => {
                        let mut c = Reader::new(TcpStream::connect(t.addr).await.unwrap());
                        c.stream.write_all(get("/h/wait").as_bytes()).await.unwrap();
                        let r = read_response(&mut c, false).await;
                        r.map(|r| (r.status, r.header("connection")))
                    }
                    Proto::H2 => {
                        let (sr, _conn) = t.h2().await;
                        let mut ready = sr.ready().await.unwrap();
                        let request = http::Request::get("https://a.test/h/wait")
                            .body(())
                            .unwrap();
                        let (response, _stream) = ready.send_request(request, true).unwrap();
                        let r = tokio::time::timeout(WAIT, response).await.unwrap();
                        r.ok()
                            .map(|r| (r.status().as_u16(), Some("close".to_owned())))
                    }
                }
            };
            let drain = async {
                until("the handler", || t.probe.started() == 1).await;
                let reload = t.reload.clone();
                let drain = tokio::spawn(async move { reload.graceful_drain(cap).await });
                if finishes {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                    assert!(!drain.is_finished(), "{proto:?}: the drain did not wait");
                    t.probe.release.add_permits(1);
                }
                tokio::time::timeout(WAIT, drain).await.unwrap().unwrap();
            };
            let (answer, ()) = tokio::join!(client, drain);
            if finishes {
                assert_eq!(answer, Some((200, Some("close".to_owned()))), "{proto:?}");
            } else {
                assert_eq!(answer, None, "{proto:?}");
            }
            until("the handler gone", || t.probe.ended() == 1).await;
        }
    }
}

/// Regression: handler answers and anvil's handler errors escape the stick tables' error
/// accounting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_answers_count_in_stick_tables() {
    for proto in PROTOS {
        let mut opts = Opts::new(proto);
        opts.top = "[stick_tables.t]\nkey = \"src_ip\"\nsize = 10\nexpire = \"1m\"\n\
                    store = [\"http_req_rate(60s)\", \"http_err_rate(60s)\"]"
            .into();
        opts.extra = "[[listeners.rules]]\nthen = [{ track = \"t\" }]".into();
        let t = start(opts).await;
        for path in ["/h/ok", "/h/404", "/h/panic"] {
            t.get(proto, path).await;
        }
        t.line(3).await;
        let key = anvil_stick::Key::from(vec![127, 0, 0, 1]);
        let read = |counter| t.reload.stick_read_for_tests("t", &key, counter);
        assert_eq!(read(anvil_stick::Counter::ReqRate), 3, "{proto:?}");
        // The 404 and the 500.
        assert_eq!(read(anvil_stick::Counter::ErrRate), 2, "{proto:?}");
    }
}

/// Regression: reload cannot add, change or remove a handler; a request in flight is moved
/// to the new snapshot's handler; or a config naming a handler the new registry lacks is
/// accepted (a runtime 500). `reload-map` is covered beside it in `runtime.rs`.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_rebuilds_the_registry_per_snapshot() {
    let t = start(Opts::new(Proto::H1)).await;
    let proto = Proto::H1;
    assert_eq!(t.get(proto, "/h/ok").await.body, "echo one");
    let mut held = Reader::new(TcpStream::connect(t.addr).await.unwrap());
    held.stream
        .write_all(get("/h/wait").as_bytes())
        .await
        .unwrap();
    until("the held handler", || t.probe.started() == 2).await;

    // Changed, and a second one added.
    t.probe.register(&[("echo", "two"), ("other", "three")]);
    t.rewrite(|c| {
        c.replace(
            "[[sites.app.rules]]",
            "[[sites.app.rules]]\nmatch = { path = \"/new\" }\n\
             then = [{ handler = \"other\" }]\n[[sites.app.rules]]",
        )
    })
    .await;
    t.reload.reload().await.unwrap();
    assert_eq!(t.get(proto, "/h/ok").await.body, "echo two");
    assert_eq!(t.get(proto, "/new").await.body, "echo three");
    t.probe.release.add_permits(1);
    let r = read_response(&mut held, false).await.unwrap();
    assert_eq!(
        r.body, b"echo one",
        "the old snapshot keeps its own handler"
    );

    // Removed while the config still names it: refused, the running config stays.
    t.probe.register(&[("echo", "four")]);
    let errors = t.reload.reload().await.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("unknown handler \"other\"")),
        "{errors:?}"
    );
    assert_eq!(t.get(proto, "/new").await.body, "echo three");

    // Removed along with the rule that named it.
    t.rewrite(|c| c.replace("{ handler = \"other\" }", "{ deny = 410 }"))
        .await;
    t.reload.reload().await.unwrap();
    assert_eq!(t.get(proto, "/new").await.status, 410);
    assert_eq!(t.get(proto, "/h/ok").await.body, "echo four");
}

/// Regression: a reload of the production server accepts a handler it does not have.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reload_of_the_built_in_handlers_refuses_an_unknown_one() {
    let up = upstream(|_| ok("upstream")).await;
    let anvil = common::start(&common::config(up.addr, "5s", "", "")).await;
    let text = std::fs::read_to_string(&anvil.config_path).unwrap();
    let rule = "[[listeners.rules]]\nthen = [{ handler = \"echo\" }]\n";
    std::fs::write(&anvil.config_path, format!("{text}{rule}")).unwrap();
    let errors = anvil.reload.reload().await.unwrap_err();
    assert!(
        errors
            .iter()
            .any(|e| e.contains("unknown handler \"echo\"")),
        "{errors:?}"
    );
    let r = anvil.roundtrip(&get("/")).await;
    assert_eq!((r.status, r.body.as_slice()), (200, &b"upstream"[..]));
}

/// Regression: a policy compiled against other handler names than the registry holds
/// starts, and its requests fail at run time.
#[tokio::test]
async fn startup_refuses_a_policy_naming_an_unregistered_handler() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    let up: SocketAddr = "127.0.0.1:9".parse().unwrap();
    std::fs::write(&path, config(up, "", Proto::H1, "", "")).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    let names = ["echo".to_owned()].into();
    let policy = Policy::compile_with_handlers(&loaded, &names).unwrap();
    let Err(error) = ReloadHandle::new(&loaded, policy, None) else {
        panic!("started without the handler");
    };
    assert!(error.contains("\"echo\""), "{error}");
}

/// Regression: a payment-gated handler route runs the handler without a payment, answers
/// without settling, sends the answer after a failed settle, settles a failure, lets the
/// handler forge the receipt or see the payment authorization.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_paid_handler_route_is_gated_and_settled_like_a_local_answer() {
    for proto in PROTOS {
        let ca = Ca::new();
        let fake = pay::fake(&ca).await;
        let mut opts = Opts::new(proto);
        opts.top = format!(
            "[x402]\npay_to = \"{}\"\nfacilitator = \"{}\"",
            pay::PAY_TO,
            fake.url
        );
        opts.extra = "[[listeners.rules]]\nmatch = { bot = true }\nthen = [{ x402 = {} }]".into();
        let t = start_files(opts, Some(ca.roots()), &[]).await;
        let bot = ("user-agent", pay::BOT);
        let r = t.send(proto, "GET", "/h/ok", &[bot]).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(t.probe.started(), 0, "{proto:?}: ran unpaid");
        assert!(!r.body.contains("echo"));
        let required: Value = {
            use base64::Engine as _;
            let raw = r.header("payment-required").unwrap();
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(raw)
                .unwrap();
            serde_json::from_slice(&bytes).unwrap()
        };
        let signature = pay::signature(&required);
        let paid = [bot, ("payment-signature", signature.as_str())];
        let r = t.send(proto, "GET", "/h/ok", &paid).await;
        assert_eq!((r.status, r.body.as_str()), (200, "echo one"), "{proto:?}");
        assert_ne!(r.header("payment-response"), Some("forged"), "{r:?}");
        assert!(r.header("payment-response").is_some(), "{r:?}");
        assert_eq!(fake.settles(), 1);
        assert!(
            t.probe.seen()[0].headers.get("payment-signature").is_none(),
            "the handler saw the payment authorization"
        );
        let line = t.line(2).await;
        assert_eq!(line["x402"], "paid", "{line}");
        assert_eq!(line["outcome"], "handler", "{line}");
        // A failure is not charged, and keeps no forged receipt. Each payment is a new
        // authorization: one already charged is refused as a replay.
        for (path, status) in [("/h/404", 404), ("/h/panic", 500)] {
            let signature = pay::signature(&required);
            let paid = [bot, ("payment-signature", signature.as_str())];
            let r = t.send(proto, "GET", path, &paid).await;
            assert_eq!(r.status, status, "{proto:?} {path}: {r:?}");
            assert!(r.header("payment-response").is_none(), "{r:?}");
        }
        assert_eq!(fake.settles(), 1);
        // A refused settle withholds the answer.
        fake.script(vec![pay::valid()], vec![pay::settle_refused("nope")]);
        let signature = pay::signature(&required);
        let paid = [bot, ("payment-signature", signature.as_str())];
        // Another query, so another purchase: `/h/ok` is paid for.
        let r = t.send(proto, "GET", "/h/ok?again", &paid).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.body.contains("echo"), "{r:?}");
        let line = t.line(5).await;
        assert_eq!(line["x402"], "settle_failed", "{line}");
    }
}

/// Regression caught (security): the `Via` loop marker of click_redirect does not reach
/// the handler on one protocol, or is found only when it is the whole value, so a
/// destination that points back at the click route is followed again: the click server
/// is called once per level of the loop. An ordinary proxy's `Via` is not refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn click_redirect_refuses_the_loop_marker_on_both_protocols() {
    // A refused destination (loopback): the click ends in a 502 with no Location, and
    // nothing but the click server is contacted.
    let click = upstream(|_| ok(r#"{"destination_url": "http://127.0.0.1/x"}"#)).await;
    for proto in PROTOS {
        let mut opts = Opts::new(proto);
        opts.top = format!(
            "[handlers.click_redirect]\nclick_server_url = \"http://{}/click\"\n",
            click.addr
        );
        opts.extra = "[[listeners.rules]]\nmatch = { path = { prefix = \"/A\" } }\n\
                      then = [{ handler = \"click_redirect\" }]\n"
            .into();
        let s = start(opts).await;
        let before = click.seen().len();
        let marked: [&[(&str, &str)]; 3] = [
            &[("via", "1.1 anvil-click")],
            &[("via", "1.0 fred, 1.1 Anvil-Click")],
            &[("via", "1.1 cache.example"), ("via", "1.1 ANVIL-CLICK")],
        ];
        for via in marked {
            let r = s.send(proto, "GET", "/Atok1", via).await;
            assert_eq!(r.status, 508, "{proto:?} {via:?}");
            assert!(r.header("location").is_none());
        }
        assert_eq!(
            click.seen().len(),
            before,
            "{proto:?}: a marked request called the click server"
        );
        let r = s
            .send(proto, "GET", "/Atok1", &[("via", "1.1 varnish")])
            .await;
        assert_eq!(r.status, 502, "{proto:?}");
        assert_eq!(click.seen().len(), before + 1, "{proto:?}");
        let line = s.line(4).await;
        assert_eq!(line["outcome"], "handler");
        assert_eq!(line["handler"], "click_redirect");
    }
}

/// Regression (B3): `static_files` served dotfiles, a VCS directory and backup copies, and
/// the percent-encoded spellings (`/%2eenv`, `/.%65nv`, `/%2Egit/config`) reach the handler
/// decoded, so they must be refused the same way, on both protocols, with no SPA fallback.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_files_never_serve_hidden_or_backup_files() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    std::fs::write(p.join(".env"), "SECRET=1").unwrap();
    std::fs::create_dir(p.join(".git")).unwrap();
    std::fs::write(p.join(".git/config"), "[remote]").unwrap();
    std::fs::write(p.join("app.php~"), "old").unwrap();
    std::fs::write(p.join("app.php.bak"), "old").unwrap();
    std::fs::write(p.join("index.html"), "shell").unwrap();
    std::fs::write(p.join("ok.txt"), "fine").unwrap();
    std::fs::create_dir(p.join(".well-known")).unwrap();
    std::fs::write(p.join(".well-known/security.txt"), "Contact: x").unwrap();
    for proto in PROTOS {
        let mut opts = Opts::new(proto);
        opts.top = format!(
            "[handlers.static_files.files]\nroot = {:?}\nfallback = \"index.html\"\n",
            p.display().to_string()
        );
        opts.extra = "[[listeners.rules]]\nmatch = { path = { prefix = \"/\" } }\n\
                      then = [{ handler = \"files\" }]\n"
            .into();
        let s = start(opts).await;
        for path in [
            "/.env",
            "/%2eenv",
            "/%2Eenv",
            "/.%65nv",
            "/.git/config",
            "/%2Egit/config",
            "/%2egit%2fconfig",
            "/app.php~",
            "/app.php%7E",
            "/app.php.bak",
            "/app.php.%62ak",
            // A trailing dot or space, which some filesystems ignore when they open.
            "/app.php.bak.",
            "/app.php.bak%20",
            "/app.php.bak.%20.",
            "/app.php~%2E",
        ] {
            let r = s.get(proto, path).await;
            assert!(
                r.status == 404 || r.status == 400,
                "{proto:?} {path}: {}",
                r.status
            );
            assert!(
                !["SECRET=1", "[remote]", "old", "shell"].contains(&r.body.as_str()),
                "{proto:?} {path}: served {:?}",
                r.body
            );
        }
        for path in ["/%2eenv", "/.%65nv", "/%2Egit/config", "/app.php%7E"] {
            assert_eq!(s.get(proto, path).await.status, 404, "{proto:?} {path}");
        }
        let r = s.get(proto, "/ok.txt").await;
        assert_eq!((r.status, r.body.as_str()), (200, "fine"), "{proto:?}");
        let r = s.get(proto, "/.well-known/security.txt").await;
        assert_eq!(
            (r.status, r.body.as_str()),
            (200, "Contact: x"),
            "{proto:?}"
        );
        let r = s.get(proto, "/some/spa/route").await;
        assert_eq!((r.status, r.body.as_str()), (200, "shell"), "{proto:?}");
    }
}

/// Audit F3: a directory redirect from `static_files` dropped the query string and, for a
/// name a header may not hold (a space, here sent as `%20`), had no `Location` at all.
/// Through the server, on both protocols: the path percent-encoded, the query kept, and
/// `/file/` a 404.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_files_directory_redirect_keeps_the_query_and_encodes_the_path() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    std::fs::create_dir(p.join("sub dir")).unwrap();
    std::fs::write(p.join("ok.txt"), "fine").unwrap();
    for proto in PROTOS {
        let mut opts = Opts::new(proto);
        opts.top = format!(
            "[handlers.static_files.files]\nroot = {:?}\n",
            p.display().to_string()
        );
        opts.extra = "[[listeners.rules]]\nmatch = { path = { prefix = \"/\" } }\n\
                      then = [{ handler = \"files\" }]\n"
            .into();
        let s = start(opts).await;
        let r = s.get(proto, "/sub%20dir?page=2&q=a%20b").await;
        assert_eq!(r.status, 301, "{proto:?}");
        assert_eq!(
            r.header("location"),
            Some("/sub%20dir/?page=2&q=a%20b"),
            "{proto:?}"
        );
        assert_eq!(s.get(proto, "/ok.txt/").await.status, 404, "{proto:?}");
    }
}

/// `anvil` with one `static_files` handler, `files`, over `root`, answering every path; `keys`
/// are further lines of its block.
async fn start_static(proto: Proto, root: &std::path::Path, keys: &str) -> Server {
    let mut opts = Opts::new(proto);
    opts.top = format!(
        "[handlers.static_files.files]\nroot = {:?}\n{keys}\n",
        root.display().to_string()
    );
    opts.extra = "[[listeners.rules]]\nmatch = { path = { prefix = \"/\" } }\n\
                  then = [{ handler = \"files\" }]\n"
        .into();
    start(opts).await
}

/// Sets the modification time of `path` to `secs` seconds before now.
fn age(path: &std::path::Path, secs: u64) {
    let file = std::fs::File::options().write(true).open(path).unwrap();
    file.set_modified(std::time::SystemTime::now() - Duration::from_secs(secs))
        .unwrap();
}

/// An answer that must have no body (to a HEAD, or a 304) had none, and names no length
/// but `len`, the one the GET or the 200 has (RFC 9110 section 8.6).
///
/// What `Server::send` proves about the bytes on the wire: over HTTP/1 the body is exactly
/// `Content-Length` bytes (none are read for a HEAD or a 304) and the connection then
/// closes with nothing more sent; over HTTP/2 `body` is every DATA byte of the stream up
/// to its end. So an empty `body` is an answer without a body on either protocol.
fn bodiless(r: &Resp, len: usize, what: &str) {
    assert_eq!(r.body, "", "{what}: a body arrived");
    let sent = r.header("content-length");
    assert!(
        sent.is_none() || sent == Some(len.to_string().as_str()),
        "{what}: Content-Length {sent:?} for a representation of {len} bytes"
    );
}

/// Regression (found by the 4a-1 end to end tests): `static_files` answered a HEAD and
/// sent a 304 with `Content-Length: 0`, whatever the file's length, because the handler
/// leaves the body out and anvil wrote the length of what it was handed. RFC 9110 section
/// 8.6 forbids a length there that is not the GET's or the 200's (a cache may store it,
/// or drop its copy), and section 9.3.2 asks a HEAD for the headers of the GET.
///
/// A HEAD now carries exactly the `Content-Length` of the GET of the same request, on
/// both protocols: for a file, an empty file, a precompressed copy and an error page. A
/// 304 carries none. The access log counts no body bytes for either.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_static_head_names_the_length_of_the_get_and_a_304_names_none() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    for (name, data, secs) in [
        ("a.txt", "hello static", 60),
        ("empty.txt", "", 60),
        ("app.js", "console.log('the original script');", 60),
        ("app.js.br", "BR-BYTES", 30),
        ("404.html", "<h1>no such page</h1>", 60),
    ] {
        std::fs::write(p.join(name), data).unwrap();
        age(&p.join(name), secs);
    }
    for proto in PROTOS {
        let keys = "error_pages = { 404 = \"404.html\" }\nprecompressed = [\"br\"]";
        let s = start_static(proto, p, keys).await;
        let mut lines = 0;
        for (path, header, status, len) in [
            ("/a.txt", None, 200, "12"),
            ("/empty.txt", None, 200, "0"),
            ("/app.js", None, 200, "35"),
            ("/app.js", Some(("accept-encoding", "br")), 200, "8"),
            ("/missing", None, 404, "21"),
        ] {
            let what = format!("{proto:?} {path} {header:?}");
            let headers: Vec<_> = header.into_iter().collect();
            let get = s.send(proto, "GET", path, &headers).await;
            assert_eq!(get.status, status, "{what}");
            assert_eq!(get.header("content-length"), Some(len), "{what}");
            assert_eq!(get.body.len().to_string(), len, "{what}");
            let head = s.send(proto, "HEAD", path, &headers).await;
            assert_eq!(head.status, status, "{what}");
            assert_eq!(head.body, "", "{what}");
            assert_eq!(head.header("content-length"), Some(len), "{what}");
            lines += 2;
            // The log: the GET's bytes, and none for the HEAD.
            let line = s.line(lines).await;
            assert_eq!(line["method"], "HEAD", "{what}: {line}");
            assert_eq!(line["outcome"], "handler", "{what}: {line}");
            assert_eq!(line["status"], status, "{what}: {line}");
            assert_eq!(line["bytes"], 0, "{what}: {line}");
            let line = s.line(lines - 1).await;
            assert_eq!(line["bytes"].to_string(), len, "{what}: {line}");
        }
        let etag = s
            .get(proto, "/a.txt")
            .await
            .header("etag")
            .unwrap()
            .to_owned();
        lines += 1;
        for method in ["GET", "HEAD"] {
            let what = format!("{proto:?} {method} 304");
            let current = [("if-none-match", etag.as_str())];
            let r = s.send(proto, method, "/a.txt", &current).await;
            assert_eq!(r.status, 304, "{what}");
            assert_eq!(r.body, "", "{what}");
            assert_eq!(r.header("content-length"), None, "{what}");
            lines += 1;
            let line = s.line(lines).await;
            assert_eq!(line["outcome"], "handler", "{what}: {line}");
            assert_eq!(line["status"], 304, "{what}: {line}");
            assert_eq!(line["bytes"], 0, "{what}: {line}");
        }
    }
}

/// HEAD, a 304 and a plain GET on one HTTP/1 connection: a HEAD answer names a length and
/// a 304 names none, and neither is followed by a body, so each next answer starts where
/// it should and the connection stays open.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_head_and_304_keep_an_http1_connection_in_step() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    std::fs::write(www.path().join("a.txt"), "hello static").unwrap();
    let s = start_static(Proto::H1, www.path(), "").await;
    let mut c = Reader::new(TcpStream::connect(s.addr).await.unwrap());

    c.stream
        .write_all(b"HEAD /a.txt HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    let head = read_response(&mut c, true).await.expect("the HEAD answer");
    assert_eq!(head.status, 200);
    assert_eq!(head.header("content-length").as_deref(), Some("12"));
    assert_eq!(head.header("connection"), None);
    let etag = head.header("etag").expect("an ETag");

    let conditional =
        format!("GET /a.txt HTTP/1.1\r\nHost: a.test\r\nIf-None-Match: {etag}\r\n\r\n");
    c.stream.write_all(conditional.as_bytes()).await.unwrap();
    let r = read_response(&mut c, false).await.expect("the 304");
    assert_eq!(r.status, 304);
    assert_eq!(r.header("content-length"), None);
    assert_eq!(r.header("etag"), Some(etag));
    assert_eq!(r.header("connection"), None);

    c.stream.write_all(get("/a.txt").as_bytes()).await.unwrap();
    let r = read_response(&mut c, false).await.expect("the GET answer");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"hello static"[..]));
    assert_eq!(r.header("content-length").as_deref(), Some("12"));

    // Nothing was left over, and nothing more comes.
    c.stream
        .write_all(b"GET /a.txt HTTP/1.1\r\nHost: a.test\r\nConnection: close\r\n\r\n")
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.expect("the last answer");
    assert_eq!((r.status, r.body.as_slice()), (200, &b"hello static"[..]));
    assert!(c.closed().await, "nothing follows the last answer");
}

/// 4a-1 Task 2 through the server: a file is answered with a weak `ETag` and a
/// `Last-Modified`, and a GET or HEAD that names either gets a 304 with the validators and
/// no body, no media type and no `Accept-Ranges`. `If-None-Match` wins over
/// `If-Modified-Since`, and a changed file is sent again in full.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_304_over_http1_and_http2() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    for proto in PROTOS {
        std::fs::write(p.join("a.txt"), "hello static").unwrap();
        age(&p.join("a.txt"), 60);
        let s = start_static(proto, p, "").await;
        let full = s.get(proto, "/a.txt").await;
        assert_eq!(
            (full.status, full.body.as_str()),
            (200, "hello static"),
            "{proto:?}"
        );
        assert_eq!(full.header("content-length"), Some("12"), "{proto:?}");
        assert_eq!(
            full.header("content-type"),
            Some("text/plain; charset=utf-8"),
            "{proto:?}"
        );
        assert_eq!(full.header("accept-ranges"), Some("bytes"), "{proto:?}");
        let etag = full.header("etag").expect("an ETag").to_owned();
        assert!(etag.starts_with("W/\"c-") && etag.ends_with('"'), "{etag}");
        let modified = full.header("last-modified").expect("a date").to_owned();
        assert!(modified.ends_with(" GMT"), "{modified}");

        // HEAD: the same head, and no body on the wire.
        let head = s.send(proto, "HEAD", "/a.txt", &[]).await;
        assert_eq!(head.status, 200, "{proto:?}");
        bodiless(&head, 12, "HEAD");
        for name in ["etag", "last-modified", "content-type", "accept-ranges"] {
            assert_eq!(head.header(name), full.header(name), "{proto:?} {name}");
        }

        let listed = format!("\"other\", {etag}");
        for method in ["GET", "HEAD"] {
            for (name, value) in [
                ("if-none-match", etag.as_str()),
                ("if-none-match", "*"),
                ("if-none-match", listed.as_str()),
                ("if-modified-since", modified.as_str()),
            ] {
                let what = format!("{proto:?} {method} {name}: {value}");
                let r = s.send(proto, method, "/a.txt", &[(name, value)]).await;
                assert_eq!(r.status, 304, "{what}");
                bodiless(&r, 12, &what);
                assert_eq!(r.header("etag"), Some(etag.as_str()), "{what}");
                assert_eq!(r.header("last-modified"), Some(modified.as_str()), "{what}");
                assert_eq!(r.header("content-type"), None, "{what}");
                assert_eq!(r.header("accept-ranges"), None, "{what}");
            }
        }

        // A tag that is not this file's gets the whole file, and outranks a date that would
        // have matched. So do a date before the file's, and one that does not parse.
        for headers in [
            vec![("if-none-match", "W/\"0-0\"")],
            vec![
                ("if-none-match", "W/\"0-0\""),
                ("if-modified-since", modified.as_str()),
            ],
            vec![("if-modified-since", "Thu, 01 Jan 1970 00:00:00 GMT")],
            vec![("if-modified-since", "yesterday")],
        ] {
            let r = s.send(proto, "GET", "/a.txt", &headers).await;
            assert_eq!(
                (r.status, r.body.as_str()),
                (200, "hello static"),
                "{proto:?} {headers:?}"
            );
        }

        // The file changes: the old tag no longer matches and the new bytes are sent.
        std::fs::write(p.join("a.txt"), "hello again, static").unwrap();
        let r = s
            .send(proto, "GET", "/a.txt", &[("if-none-match", etag.as_str())])
            .await;
        assert_eq!(
            (r.status, r.body.as_str()),
            (200, "hello again, static"),
            "{proto:?}"
        );
        assert_ne!(r.header("etag"), Some(etag.as_str()), "{proto:?}");
    }
}

/// Fix wave B through the server: `If-Match` and `If-Unmodified-Since` are judged before
/// `If-None-Match` and before `Range` (RFC 9110 section 13.2.2). A precondition that fails
/// is a 412 with the validators and no body, on both protocols and for GET and HEAD; one
/// that holds leaves the 200, 206 and 304 as they were.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_412_over_http1_and_http2() {
    const EPOCH: &str = "Thu, 01 Jan 1970 00:00:00 GMT";
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    for proto in PROTOS {
        std::fs::write(p.join("a.txt"), "hello static").unwrap();
        age(&p.join("a.txt"), 60);
        let s = start_static(proto, p, "").await;
        let full = s.get(proto, "/a.txt").await;
        assert_eq!(full.status, 200, "{proto:?}");
        let etag = full.header("etag").expect("an ETag").to_owned();
        let modified = full.header("last-modified").expect("a date").to_owned();

        for method in ["GET", "HEAD"] {
            for headers in [
                // Every tag anvil sends is weak, and `If-Match` compares strongly.
                vec![("if-match", etag.as_str())],
                vec![("if-match", "\"x\"")],
                vec![("if-match", etag.as_str()), ("range", "bytes=0-4")],
                vec![("if-match", "\"x\""), ("if-none-match", "*")],
                vec![("if-unmodified-since", EPOCH)],
                vec![("if-unmodified-since", EPOCH), ("range", "bytes=0-4")],
                vec![("if-unmodified-since", EPOCH), ("if-none-match", "*")],
            ] {
                let what = format!("{proto:?} {method} {headers:?}");
                let r = s.send(proto, method, "/a.txt", &headers).await;
                assert_eq!(r.status, 412, "{what}");
                bodiless(&r, 0, &what);
                assert_eq!(r.header("content-length"), Some("0"), "{what}");
                assert_eq!(r.header("etag"), Some(etag.as_str()), "{what}");
                assert_eq!(r.header("last-modified"), Some(modified.as_str()), "{what}");
                for name in ["content-type", "accept-ranges", "content-range", "vary"] {
                    assert_eq!(r.header(name), None, "{what} {name}");
                }
            }
        }

        for (headers, status, body) in [
            (vec![("if-match", "*")], 200, "hello static"),
            (
                vec![("if-match", "*"), ("range", "bytes=0-4")],
                206,
                "hello",
            ),
            (vec![("if-match", "*"), ("if-none-match", "*")], 304, ""),
            (
                vec![("if-match", "*"), ("if-unmodified-since", EPOCH)],
                200,
                "hello static",
            ),
            (
                vec![("if-unmodified-since", modified.as_str())],
                200,
                "hello static",
            ),
            (
                vec![
                    ("if-unmodified-since", modified.as_str()),
                    ("range", "bytes=0-4"),
                ],
                206,
                "hello",
            ),
            (
                vec![("if-unmodified-since", "yesterday")],
                200,
                "hello static",
            ),
        ] {
            let r = s.send(proto, "GET", "/a.txt", &headers).await;
            assert_eq!(
                (r.status, r.body.as_str()),
                (status, body),
                "{proto:?} {headers:?}"
            );
        }

        // The file changes: a range guarded by the old date gets no slice of the new file.
        std::fs::write(p.join("a.txt"), "HELLO AGAIN, STATIC").unwrap();
        let guarded = [
            ("if-unmodified-since", modified.as_str()),
            ("range", "bytes=0-4"),
        ];
        let r = s.send(proto, "GET", "/a.txt", &guarded).await;
        assert_eq!((r.status, r.body.as_str()), (412, ""), "{proto:?}");
    }
}

/// 4a-1 Task 3 through the server: one `bytes` range is a 206 whose body is exactly the
/// slice `Content-Range` names; a start past the end is a 416 with `bytes */len` and no
/// body; several ranges, and any `Range` sent with `If-Range`, get the whole file; the
/// conditional is judged before the range; and the 1 MiB cap is the same with a `Range`
/// as without (a range of a file at the cap is served, one byte over it is a 500).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_206_over_http1_and_http2() {
    const DATA: &str = "0123456789abcdefghij";
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    std::fs::write(p.join("d.txt"), DATA).unwrap();
    std::fs::write(p.join("empty.txt"), "").unwrap();
    std::fs::write(p.join("cap.txt"), vec![b'a'; 1 << 20]).unwrap();
    std::fs::write(p.join("over.txt"), vec![b'a'; (1 << 20) + 1]).unwrap();
    for proto in PROTOS {
        let s = start_static(proto, p, "").await;
        let full = s.get(proto, "/d.txt").await;
        assert_eq!((full.status, full.body.as_str()), (200, DATA), "{proto:?}");
        let etag = full.header("etag").unwrap().to_owned();
        let modified = full.header("last-modified").unwrap().to_owned();

        for (range, body, content_range) in [
            ("bytes=2-5", "2345", "bytes 2-5/20"),
            ("bytes=0-0", "0", "bytes 0-0/20"),
            ("bytes=15-", "fghij", "bytes 15-19/20"),
            ("bytes=-3", "hij", "bytes 17-19/20"),
            ("bytes=5-100", "56789abcdefghij", "bytes 5-19/20"),
            ("bytes=-100", DATA, "bytes 0-19/20"),
        ] {
            let what = format!("{proto:?} {range}");
            let r = s.send(proto, "GET", "/d.txt", &[("range", range)]).await;
            assert_eq!((r.status, r.body.as_str()), (206, body), "{what}");
            assert_eq!(r.header("content-range"), Some(content_range), "{what}");
            assert_eq!(
                r.header("content-length"),
                Some(body.len().to_string().as_str()),
                "{what}"
            );
            assert_eq!(r.header("accept-ranges"), Some("bytes"), "{what}");
            assert_eq!(r.header("etag"), Some(etag.as_str()), "{what}");
            assert_eq!(
                r.header("content-type"),
                Some("text/plain; charset=utf-8"),
                "{what}"
            );
        }

        // `Range` is for GET alone (RFC 9110 section 14.2): a HEAD describes the whole
        // file, whether the range could be satisfied or not.
        for range in ["bytes=2-5", "bytes=20-", "bytes=-0"] {
            let what = format!("{proto:?} HEAD {range}");
            let r = s.send(proto, "HEAD", "/d.txt", &[("range", range)]).await;
            assert_eq!(r.status, 200, "{what}");
            assert_eq!(r.header("content-range"), None, "{what}");
            assert_eq!(r.header("content-length"), Some("20"), "{what}");
            assert_eq!(r.header("accept-ranges"), Some("bytes"), "{what}");
            assert_eq!(r.body, "", "{what}");
        }

        // Not satisfiable: no body, and the length a client needs to ask again.
        for (path, range, content_range) in [
            ("/d.txt", "bytes=20-", "bytes */20"),
            ("/d.txt", "bytes=99-100", "bytes */20"),
            ("/d.txt", "bytes=-0", "bytes */20"),
            ("/empty.txt", "bytes=0-", "bytes */0"),
        ] {
            let what = format!("{proto:?} {path} {range}");
            let r = s.send(proto, "GET", path, &[("range", range)]).await;
            assert_eq!(r.status, 416, "{what}");
            bodiless(&r, 0, &what);
            assert_eq!(r.header("content-range"), Some(content_range), "{what}");
            assert_eq!(r.header("content-type"), None, "{what}");
            assert_eq!(r.header("accept-ranges"), None, "{what}");
        }

        // Anything but one well-formed range of bytes: the whole file.
        for range in ["bytes=0-1,4-5", "bytes=5-2", "items=0-1", "bytes=a-b"] {
            let r = s.send(proto, "GET", "/d.txt", &[("range", range)]).await;
            assert_eq!(
                (r.status, r.body.as_str()),
                (200, DATA),
                "{proto:?} {range}"
            );
            assert_eq!(r.header("content-range"), None, "{proto:?} {range}");
        }

        // `If-Range`: every tag sent is weak and a date is never trusted, so the range is
        // dropped and the whole file answers, also where the range alone would be a 416.
        for (range, if_range) in [
            ("bytes=2-5", etag.as_str()),
            ("bytes=2-5", modified.as_str()),
            ("bytes=2-5", "\"other\""),
            ("bytes=20-", etag.as_str()),
        ] {
            let what = format!("{proto:?} {range} if-range: {if_range}");
            let headers = [("range", range), ("if-range", if_range)];
            let r = s.send(proto, "GET", "/d.txt", &headers).await;
            assert_eq!((r.status, r.body.as_str()), (200, DATA), "{what}");
            assert_eq!(r.header("content-range"), None, "{what}");
        }

        // The conditional comes first: a current copy is a 304, not a 206.
        let headers = [("range", "bytes=2-5"), ("if-none-match", etag.as_str())];
        let r = s.send(proto, "GET", "/d.txt", &headers).await;
        assert_eq!(r.status, 304, "{proto:?}");
        bodiless(&r, 20, "304 with a range");
        assert_eq!(r.header("content-range"), None, "{proto:?}");

        // At the cap a range is served; one byte over it, a range is the same 500 as a GET.
        let r = s
            .send(proto, "GET", "/cap.txt", &[("range", "bytes=-4")])
            .await;
        assert_eq!((r.status, r.body.as_str()), (206, "aaaa"), "{proto:?}");
        assert_eq!(
            r.header("content-range"),
            Some("bytes 1048572-1048575/1048576"),
            "{proto:?}"
        );
        for headers in [vec![], vec![("range", "bytes=0-3")]] {
            let r = s.send(proto, "GET", "/over.txt", &headers).await;
            assert_eq!(r.status, 500, "{proto:?} {headers:?}");
            bodiless(&r, 0, "over the cap");
            assert_eq!(r.header("content-range"), None, "{proto:?} {headers:?}");
        }
    }
}

/// 4a-1 Task 5 through the server: with `precompressed` set, a client that accepts a
/// coding gets the sibling file's bytes with `Content-Encoding`, the original's media type
/// and the sibling's own validators, and every answer about the file carries
/// `Vary: Accept-Encoding`. A 304 and a range are judged against the sibling. A sibling
/// older than its original, a refused coding and a missing sibling leave the original to
/// answer, and a sibling does not lift the 1 MiB cap.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_sidecar_over_http1_and_http2() {
    const JS: &str = "console.log('the original script');";
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    // A sidecar's bytes are never inspected, so text stands in for compressed data.
    for (name, data, secs) in [
        ("app.js", JS, 60),
        ("app.js.br", "BR-BYTES", 30),
        ("app.js.gz", "GZIP-BYTES!", 30),
        // Has no `.br`, and its `.gz` is older than it.
        ("old.js", JS, 60),
        ("old.js.gz", "STALE", 90),
        ("plain.js", JS, 60),
        ("index.html", "<p>home</p>", 60),
        ("index.html.br", "BR-HOME", 30),
        ("over.js.br", "SMALL", 30),
    ] {
        std::fs::write(p.join(name), data).unwrap();
        age(&p.join(name), secs);
    }
    std::fs::write(p.join("over.js"), vec![b'a'; (1 << 20) + 1]).unwrap();
    age(&p.join("over.js"), 60);
    for proto in PROTOS {
        let s = start_static(proto, p, "precompressed = [\"br\", \"gz\"]").await;
        let plain = s.get(proto, "/app.js").await;
        assert_eq!((plain.status, plain.body.as_str()), (200, JS), "{proto:?}");
        assert_eq!(plain.header("content-encoding"), None, "{proto:?}");
        assert_eq!(plain.header("vary"), Some("Accept-Encoding"), "{proto:?}");
        let plain_etag = plain.header("etag").unwrap().to_owned();

        for (accept, coding, body, tag) in [
            ("br", "br", "BR-BYTES", "-br\""),
            ("gzip, br", "br", "BR-BYTES", "-br\""),
            ("gzip, deflate", "gzip", "GZIP-BYTES!", "-gz\""),
            ("br;q=0.5, gzip", "gzip", "GZIP-BYTES!", "-gz\""),
            ("br;q=0, *", "gzip", "GZIP-BYTES!", "-gz\""),
        ] {
            let what = format!("{proto:?} accept-encoding: {accept}");
            let headers = [("accept-encoding", accept)];
            let r = s.send(proto, "GET", "/app.js", &headers).await;
            assert_eq!((r.status, r.body.as_str()), (200, body), "{what}");
            assert_eq!(r.header("content-encoding"), Some(coding), "{what}");
            assert_eq!(
                r.header("content-length"),
                Some(body.len().to_string().as_str()),
                "{what}"
            );
            assert_eq!(r.header("vary"), Some("Accept-Encoding"), "{what}");
            assert_eq!(
                r.header("content-type"),
                Some("text/javascript; charset=utf-8"),
                "{what}"
            );
            let etag = r.header("etag").unwrap().to_owned();
            assert!(etag.ends_with(tag) && etag != plain_etag, "{what}: {etag}");

            // HEAD names the coding GET would send, and sends no body.
            let r = s.send(proto, "HEAD", "/app.js", &headers).await;
            assert_eq!(r.status, 200, "{what}");
            assert_eq!(r.header("content-encoding"), Some(coding), "{what}");
            assert_eq!(r.header("etag"), Some(etag.as_str()), "{what}");
            bodiless(&r, body.len(), &what);

            // The sibling's tag is current for this `Accept-Encoding`: a 304, no body.
            let current = [
                ("accept-encoding", accept),
                ("if-none-match", etag.as_str()),
            ];
            let r = s.send(proto, "GET", "/app.js", &current).await;
            assert_eq!(r.status, 304, "{what}");
            bodiless(&r, body.len(), &what);
            assert_eq!(r.header("etag"), Some(etag.as_str()), "{what}");
            assert_eq!(r.header("vary"), Some("Accept-Encoding"), "{what}");
            assert_eq!(r.header("content-encoding"), None, "{what}");

            // The original's tag is not the sibling's: the sibling is sent.
            let other = [
                ("accept-encoding", accept),
                ("if-none-match", plain_etag.as_str()),
            ];
            let r = s.send(proto, "GET", "/app.js", &other).await;
            assert_eq!((r.status, r.body.as_str()), (200, body), "{what}");
        }

        // A range is cut from the sibling's bytes and counted against its length.
        let headers = [("accept-encoding", "br"), ("range", "bytes=3-7")];
        let r = s.send(proto, "GET", "/app.js", &headers).await;
        assert_eq!((r.status, r.body.as_str()), (206, "BYTES"), "{proto:?}");
        assert_eq!(r.header("content-range"), Some("bytes 3-7/8"), "{proto:?}");
        assert_eq!(r.header("content-encoding"), Some("br"), "{proto:?}");
        assert_eq!(r.header("vary"), Some("Accept-Encoding"), "{proto:?}");
        let r = s.send(proto, "HEAD", "/app.js", &headers).await;
        assert_eq!(r.status, 200, "{proto:?}: a HEAD ignores the range");
        assert_eq!(r.header("content-length"), Some("8"), "{proto:?}");
        assert_eq!(r.header("content-range"), None, "{proto:?}");
        let headers = [("accept-encoding", "br"), ("range", "bytes=8-")];
        let r = s.send(proto, "GET", "/app.js", &headers).await;
        assert_eq!(r.status, 416, "{proto:?}");
        assert_eq!(r.header("content-range"), Some("bytes */8"), "{proto:?}");
        assert_eq!(r.header("vary"), Some("Accept-Encoding"), "{proto:?}");

        // The original answers: nothing accepted, the coding refused, a header that is
        // not understood in full, a coding that is not configured, no sibling on disk, and
        // a sibling older than the original. Each still varies.
        for (path, accept) in [
            ("/app.js", "identity"),
            ("/app.js", "br;q=0, gzip;q=0"),
            ("/app.js", "br;q=2"),
            ("/app.js", "zstd"),
            ("/plain.js", "br, gzip"),
            ("/old.js", "br, gzip"),
        ] {
            let what = format!("{proto:?} {path} accept-encoding: {accept}");
            let r = s
                .send(proto, "GET", path, &[("accept-encoding", accept)])
                .await;
            assert_eq!((r.status, r.body.as_str()), (200, JS), "{what}");
            assert_eq!(r.header("content-encoding"), None, "{what}");
            assert_eq!(r.header("vary"), Some("Accept-Encoding"), "{what}");
        }

        // A directory's index is negotiated like a file named directly.
        let r = s
            .send(proto, "GET", "/", &[("accept-encoding", "br")])
            .await;
        assert_eq!((r.status, r.body.as_str()), (200, "BR-HOME"), "{proto:?}");
        assert_eq!(r.header("content-encoding"), Some("br"), "{proto:?}");
        assert_eq!(
            r.header("content-type"),
            Some("text/html; charset=utf-8"),
            "{proto:?}"
        );

        // A sibling requested by its own name is an ordinary file: no coding is named.
        let r = s.get(proto, "/app.js.br").await;
        assert_eq!((r.status, r.body.as_str()), (200, "BR-BYTES"), "{proto:?}");
        assert_eq!(r.header("content-encoding"), None, "{proto:?}");

        // A small sibling does not make a file over the cap servable.
        let r = s
            .send(proto, "GET", "/over.js", &[("accept-encoding", "br")])
            .await;
        assert_eq!(r.status, 500, "{proto:?}");
        bodiless(&r, 0, "over the cap, with a sibling");
    }
}

/// 4a-1 Task 6 through the server: a 404, 405 and 500 from `static_files` carry the
/// configured page with the error's own status; the page is read again for each answer;
/// it is never revalidated or ranged and carries no validators; a HEAD gets no body; a
/// page that has gone leaves the bare status; and a name `deny` covers (its compressed
/// copy, another letter case and a directory too) is a 404 with the page, never the file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_error_page_over_http1() {
    const PAGE: &str = "<h1>no such page</h1>";
    let proto = Proto::H1;
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    std::fs::create_dir(p.join("errors")).unwrap();
    std::fs::create_dir(p.join("old.sql")).unwrap();
    std::fs::write(p.join("errors/404.html"), PAGE).unwrap();
    std::fs::write(p.join("errors/405.txt"), "read only").unwrap();
    std::fs::write(p.join("errors/500.html"), "<h1>broken</h1>").unwrap();
    std::fs::write(p.join("ok.txt"), "fine").unwrap();
    std::fs::write(p.join("dump.sql"), "SECRET ROWS").unwrap();
    std::fs::write(p.join("dump.sql.gz"), "SECRET ROWS").unwrap();
    std::fs::write(p.join("old.sql/notes.txt"), "SECRET ROWS").unwrap();
    std::fs::write(p.join("over.bin"), vec![b'a'; (1 << 20) + 1]).unwrap();
    let s = start_static(
        proto,
        p,
        "error_pages = { 404 = \"errors/404.html\", 405 = \"errors/405.txt\", \
         500 = \"errors/500.html\" }\ndeny = [\".sql\"]\n",
    )
    .await;

    let r = s.get(proto, "/ok.txt").await;
    assert_eq!((r.status, r.body.as_str()), (200, "fine"));

    let r = s.get(proto, "/missing").await;
    assert_eq!((r.status, r.body.as_str()), (404, PAGE));
    assert_eq!(r.header("content-type"), Some("text/html; charset=utf-8"));
    assert_eq!(r.header("content-length"), Some("21"));
    for name in ["etag", "last-modified", "accept-ranges", "vary"] {
        assert_eq!(r.header(name), None, "{name}");
    }

    // HEAD: the page's media type, and no body on the wire.
    let r = s.send(proto, "HEAD", "/missing", &[]).await;
    assert_eq!(r.status, 404);
    assert_eq!(r.header("content-type"), Some("text/html; charset=utf-8"));
    bodiless(&r, PAGE.len(), "HEAD of a missing file");

    // The page is the body of an error, never a representation of the URL: no 304, no 206.
    for headers in [
        [("if-none-match", "*")],
        [("if-modified-since", "Fri, 31 Dec 9999 23:59:59 GMT")],
        [("range", "bytes=0-3")],
    ] {
        let r = s.send(proto, "GET", "/missing", &headers).await;
        assert_eq!((r.status, r.body.as_str()), (404, PAGE), "{headers:?}");
        assert_eq!(r.header("content-range"), None, "{headers:?}");
    }

    // 405 keeps `Allow`; 500 is a file over the cap.
    let r = s.send(proto, "POST", "/ok.txt", &[]).await;
    assert_eq!((r.status, r.body.as_str()), (405, "read only"));
    assert_eq!(r.header("allow"), Some("GET, HEAD"));
    assert_eq!(r.header("content-type"), Some("text/plain; charset=utf-8"));
    let r = s.get(proto, "/over.bin").await;
    assert_eq!((r.status, r.body.as_str()), (500, "<h1>broken</h1>"));

    // A denied name, its compressed copy, another letter case, an encoded spelling and a
    // file beneath a denied directory: the 404 page, never the file.
    for path in [
        "/dump.sql",
        "/dump.sql.gz",
        "/DUMP.SQL",
        "/dump.%73ql",
        "/old.sql/notes.txt",
    ] {
        let r = s.get(proto, path).await;
        assert_eq!((r.status, r.body.as_str()), (404, PAGE), "{path}");
    }

    // The page is read again for each answer: an edit shows without a reload.
    std::fs::write(p.join("errors/404.html"), "<h1>moved</h1>").unwrap();
    let r = s.get(proto, "/missing").await;
    assert_eq!((r.status, r.body.as_str()), (404, "<h1>moved</h1>"));

    // The page itself is an ordinary file at its own URL.
    let r = s.get(proto, "/errors/404.html").await;
    assert_eq!((r.status, r.body.as_str()), (200, "<h1>moved</h1>"));
    assert!(r.header("etag").is_some());

    // The page goes missing after the start: the status stays, with an empty body, and
    // no other status's page is used.
    std::fs::remove_file(p.join("errors/404.html")).unwrap();
    let r = s.get(proto, "/missing").await;
    assert_eq!((r.status, r.body.as_str()), (404, ""));
    assert_eq!(r.header("content-type"), None);
}

/// The `try_files` example of `docs/running.md` through the server: `/about` is answered by
/// `about.html` and `/blog/` by `blog/index.html`, with the media type of the file found;
/// a directory is not redirected; for `/` the candidate `.html` is a hidden name and is
/// skipped, so `index.html` under the directory template answers; a path no template
/// finds is a 404 with the `error_pages` page; and a hidden path is a 404 before any
/// template.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_try_files_over_http1_and_http2() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    std::fs::create_dir(p.join("blog")).unwrap();
    std::fs::create_dir(p.join("empty")).unwrap();
    for (name, data) in [
        ("about.html", "about"),
        ("blog/index.html", "blog"),
        ("index.html", "home"),
        ("style.css", "css"),
        ("404.html", "lost"),
        (".html", "hidden"),
        (".env.html", "hidden"),
    ] {
        std::fs::write(p.join(name), data).unwrap();
    }
    for proto in PROTOS {
        let s = start_static(
            proto,
            p,
            "try_files = [\"{path}\", \"{path}.html\", \"{path}/index.html\"]\n\
             error_pages = { 404 = \"404.html\" }\n",
        )
        .await;
        for (path, body, media) in [
            ("/style.css", "css", "text/css; charset=utf-8"),
            ("/about", "about", "text/html; charset=utf-8"),
            ("/about/", "about", "text/html; charset=utf-8"),
            ("/blog/", "blog", "text/html; charset=utf-8"),
            ("/blog", "blog", "text/html; charset=utf-8"),
            ("/", "home", "text/html; charset=utf-8"),
        ] {
            let r = s.get(proto, path).await;
            assert_eq!((r.status, r.body.as_str()), (200, body), "{proto:?} {path}");
            assert_eq!(r.header("content-type"), Some(media), "{proto:?} {path}");
            assert_eq!(r.header("location"), None, "{proto:?} {path}");
        }
        // No template finds a file: the 404, with its page. `/.env` would expand to
        // `.env.html`, which exists: refused before any template.
        for path in ["/empty/", "/no/such/page", "/.env"] {
            let r = s.get(proto, path).await;
            assert_eq!(
                (r.status, r.body.as_str()),
                (404, "lost"),
                "{proto:?} {path}"
            );
        }
    }
}

/// The cache-header recipe of `docs/running.md` ("Cache headers"): a listener rule sends a
/// path prefix to a site of its own, and that site's response `set_header` is on every
/// answer of the handler there, whatever the status (200, 206, 304, and a 404 too), while
/// the other site's header is on the rest. One handler serves both.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn static_cache_header_recipe_over_http1_and_http2() {
    const YEAR: &str = "public, max-age=31536000, immutable";
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let p = www.path();
    std::fs::create_dir(p.join("assets")).unwrap();
    std::fs::write(p.join("assets/app.3f9c.js"), "let a = 1;").unwrap();
    std::fs::write(p.join("index.html"), "<p>home</p>").unwrap();
    for proto in PROTOS {
        let mut opts = Opts::new(proto);
        opts.top = format!(
            r#"[handlers.static_files.www]
root = {:?}

[sites.assets]
response = [
  {{ set_header = {{ name = "Cache-Control", value = "{YEAR}" }} }},
]

[[sites.assets.rules]]
then = [{{ handler = "www" }}]

[sites.pages]
response = [
  {{ set_header = {{ name = "Cache-Control", value = "no-cache" }} }},
]

[[sites.pages.rules]]
then = [{{ handler = "www" }}]
"#,
            p.display().to_string()
        );
        opts.extra = "[[listeners.rules]]\nmatch = { path = { prefix = \"/assets/\" } }\n\
                      then = [{ site = \"assets\" }]\n\
                      [[listeners.rules]]\nmatch = { path = { prefix = \"/\" } }\n\
                      then = [{ site = \"pages\" }]\n"
            .into();
        let s = start(opts).await;
        let cache = |r: &Resp| r.header("cache-control").map(str::to_owned);

        let full = s.get(proto, "/assets/app.3f9c.js").await;
        assert_eq!(
            (full.status, full.body.as_str()),
            (200, "let a = 1;"),
            "{proto:?}"
        );
        assert_eq!(cache(&full).as_deref(), Some(YEAR), "{proto:?}");
        let etag = full.header("etag").unwrap().to_owned();
        for (headers, status) in [
            ([("range", "bytes=0-2")], 206),
            ([("if-none-match", etag.as_str())], 304),
        ] {
            let r = s.send(proto, "GET", "/assets/app.3f9c.js", &headers).await;
            assert_eq!(r.status, status, "{proto:?}");
            assert_eq!(cache(&r).as_deref(), Some(YEAR), "{proto:?} {status}");
        }
        // The documented warning: an error under the prefix gets the long lifetime too.
        let r = s.get(proto, "/assets/missing.js").await;
        assert_eq!(r.status, 404, "{proto:?}");
        assert_eq!(cache(&r).as_deref(), Some(YEAR), "{proto:?}");

        let r = s.get(proto, "/").await;
        assert_eq!(
            (r.status, r.body.as_str()),
            (200, "<p>home</p>"),
            "{proto:?}"
        );
        assert_eq!(cache(&r).as_deref(), Some("no-cache"), "{proto:?}");
    }
}

// ---- HTTP/2 response bodies a client does not take ----

/// A server over a `static_files` root holding `/s/big.bin` (1 MiB) and `/s/small.bin`
/// (10 KiB). `/admin` is a bodyless 403, so it completes whatever the window.
async fn start_bodies(limits: &str) -> (Server, tempfile::TempDir) {
    start_bodies_with(limits, "").await
}

/// `start_bodies` with `first` rules before its own.
async fn start_bodies_with(limits: &str, first: &str) -> (Server, tempfile::TempDir) {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    std::fs::create_dir(www.path().join("s")).unwrap();
    std::fs::write(www.path().join("s/big.bin"), pattern(1 << 20)).unwrap();
    std::fs::write(www.path().join("s/small.bin"), pattern(10 << 10)).unwrap();
    let mut opts = Opts::new(Proto::H2);
    // A fixed size: on loopback Linux grows it to megabytes, which a real slow link never has,
    // and then writes nothing for seconds until a third of it is free.
    opts.send_buffer = Some(64 << 10);
    opts.max_in_flight = 1024;
    opts.top = format!(
        "{limits}\n[handlers.static_files.files]\nroot = {:?}\n",
        www.path().display().to_string()
    );
    opts.extra = first.to_owned()
        + "[[listeners.rules]]\nmatch = { path = { prefix = \"/admin\" } }\nthen = [{ deny = 403 }]\n\
                  [[listeners.rules]]\nmatch = { path = { prefix = \"/s/\" } }\nthen = [{ handler = \"files\" }]\n";
    (
        start_files(opts, None, &[("local.list", "127.0.0.0/8\n")]).await,
        www,
    )
}

fn pattern(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

async fn h2_window(s: &Server, window: u32) -> (H2Send, tokio::task::JoinHandle<()>) {
    let c = tls_connect(s.addr, s.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::Builder::new()
        .initial_window_size(window)
        .handshake::<_, Bytes>(c.stream)
        .await
        .unwrap();
    let task = tokio::spawn(async move {
        let _ = conn.await;
    });
    (send, task)
}

async fn h2_get(send: &H2Send, path: &str) -> Result<http::Response<h2::RecvStream>, h2::Error> {
    let req = http::Request::get(format!("https://a.test{path}"))
        .body(())
        .unwrap();
    let (resp, _) = send.clone().ready().await?.send_request(req, true)?;
    resp.await
}

/// Takes `path` with `window` and never grants more, while a neighbour stream keeps the
/// connection busy: the connection must be closed and the line must say `timeout`.
async fn untaken_body_closes(path: &str, window: u32) {
    let (s, _www) =
        start_bodies("[global.limits]\nbody_timeout = \"1s\"\nidle_timeout = \"1s\"\n").await;
    let (send, mut conn) = h2_window(&s, window).await;
    let r = h2_get(&send, path).await.unwrap();
    assert_eq!(r.status(), 200);
    let held = r.into_body();
    let busy = tokio::spawn(async move {
        while h2_get(&send, "/admin").await.is_ok() {
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    });
    let closed = tokio::time::timeout(Duration::from_secs(8), &mut conn).await;
    busy.abort();
    drop(held);
    assert!(closed.is_ok(), "{path} window {window}: still open");
    let text = s.log.text();
    let line = text.lines().find(|l| l.contains(path)).unwrap();
    assert!(line.contains("\"term\":\"timeout\""), "{line}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_untaken_large_body_closes_the_connection() {
    untaken_body_closes("/s/big.bin", 1).await;
}

/// One frame: hyper drops the body while h2 still holds all of it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_untaken_small_body_closes_the_connection() {
    untaken_body_closes("/s/small.bin", 1).await;
}

/// The last frame of a body, after most of it was taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_untaken_tail_closes_the_connection() {
    untaken_body_closes("/s/small.bin", 9_000).await;
}

/// Handler answers wait for room once a connection holds 16 MiB of them.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_untaken_handler_bodies_are_bounded_per_connection() {
    let (s, _www) = start_bodies("").await;
    // Window 1: hyper lets go of each body, and h2 holds it.
    let (send, _conn) = h2_window(&s, 1).await;
    let answered = Arc::new(AtomicUsize::new(0));
    let mut tasks = Vec::new();
    for _ in 0..40 {
        let (send, answered) = (send.clone(), answered.clone());
        tasks.push(tokio::spawn(async move {
            let r = h2_get(&send, "/s/big.bin").await;
            answered.fetch_add(1, Ordering::SeqCst);
            std::future::pending::<()>().await;
            drop(r);
        }));
    }
    tokio::time::sleep(Duration::from_secs(3)).await;
    assert_eq!(answered.load(Ordering::SeqCst), 16);
    tasks.iter().for_each(|t| t.abort());
}

/// The control: a client that takes its answers gets all of them, whole, however many wait.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_taken_handler_bodies_all_arrive() {
    let (s, _www) = start_bodies("").await;
    let (send, _conn) = h2_window(&s, 65_535).await;
    let want = pattern(1 << 20);
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..40 {
        let send = send.clone();
        tasks.spawn(async move {
            let mut body = h2_get(&send, "/s/big.bin").await.unwrap().into_body();
            let mut got = Vec::new();
            while let Some(d) = body.data().await {
                let d = d.unwrap();
                body.flow_control().release_capacity(d.len()).unwrap();
                got.extend_from_slice(&d);
            }
            got
        });
    }
    while let Some(got) = tasks.join_next().await {
        assert!(got.unwrap() == want);
    }
}

/// A client that keeps taking bytes is never cut, however long the whole body takes, and a
/// paced client is sent full frames (handing hyper small pieces made it send 1-byte ones).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_slow_steady_reader_gets_the_whole_body_in_full_frames() {
    let (s, _www) = start_bodies("[global.limits]\nbody_timeout = \"1s\"\n").await;
    let (send, _conn) = h2_window(&s, 65_535).await;
    let mut body = h2_get(&send, "/s/big.bin").await.unwrap().into_body();
    let (mut got, mut frames) = (Vec::new(), 0);
    while let Some(d) = body.data().await {
        let d = d.expect("the stream is not cut");
        got.extend_from_slice(&d);
        frames += 1;
        tokio::time::sleep(Duration::from_millis(60)).await;
        body.flow_control().release_capacity(d.len()).unwrap();
    }
    assert!(got == pattern(1 << 20));
    assert!(frames <= 80, "{frames} frames for 64 full ones");
}

/// A client address past its share gets 503 after `body_timeout`, and keeps its connections.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_untaken_bodies_are_bounded_per_client() {
    let (s, _www) = start_bodies("[global.limits]\nbody_timeout = \"3s\"\n").await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (send, task) = h2_window(&s, 1).await;
        for _ in 0..16 {
            held.push((h2_get(&send, "/s/big.bin").await.unwrap(), send.clone()));
        }
        assert!(!task.is_finished());
    }
    let (send, _conn) = h2_window(&s, 65_535).await;
    let r = h2_get(&send, "/s/small.bin").await.unwrap();
    assert_eq!(r.status(), 503);
    assert_eq!(h2_get(&send, "/admin").await.unwrap().status(), 403);
    let text = s.log.text();
    let line = text.lines().find(|l| l.contains("small.bin")).unwrap();
    assert!(line.contains("\"term\":\"handler_limit\""), "{line}");
}

/// The room is not held for good: a cut answer stays queued in h2 with its room until the
/// stuck connection is dropped (cut, then GOAWAY after `idle_timeout`, then the drop after
/// another). The responses and senders stay held, so that drop, not a client drop, frees the
/// room and a refused client address gets answers again. Catches a room that never returns.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_room_returns_after_untaken_bodies_are_cut() {
    let (s, _www) =
        start_bodies("[global.limits]\nbody_timeout = \"1s\"\nidle_timeout = \"1s\"\n").await;
    let mut held = Vec::new();
    for _ in 0..2 {
        let (send, task) = h2_window(&s, 1).await;
        for _ in 0..16 {
            held.push((h2_get(&send, "/s/big.bin").await.unwrap(), send.clone()));
        }
        assert!(!task.is_finished());
    }
    let (send, _conn) = h2_window(&s, 65_535).await;
    // Refused while the room is held.
    assert_eq!(h2_get(&send, "/s/big.bin").await.unwrap().status(), 503);
    // The stuck rule cuts both connections' streams within 4 x body_timeout.
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (fresh, _c) = h2_window(&s, 65_535).await;
    let r = h2_get(&fresh, "/s/big.bin").await.unwrap();
    assert_eq!(r.status(), 200);
    drop(held);
}

/// A neighbour that keeps taking a little does not shield a stream that takes nothing for
/// longer than a few `body_timeout`s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_trickling_neighbour_does_not_shield_an_untaken_body() {
    let (s, _www) =
        start_bodies("[global.limits]\nbody_timeout = \"1s\"\nidle_timeout = \"1s\"\n").await;
    let (send, mut conn) = h2_window(&s, 16_384).await;
    let stuck = h2_get(&send, "/s/big.bin").await.unwrap();
    let busy = tokio::spawn(async move {
        loop {
            let Ok(r) = h2_get(&send, "/s/big.bin").await else {
                return;
            };
            let mut body = r.into_body();
            while let Some(Ok(d)) = body.data().await {
                tokio::time::sleep(Duration::from_millis(300)).await;
                let _ = body.flow_control().release_capacity(d.len());
            }
        }
    });
    let closed = tokio::time::timeout(Duration::from_secs(12), &mut conn).await;
    busy.abort();
    drop(stuck);
    assert!(closed.is_ok(), "shielded by its neighbour");
}

/// The room is for answers: handlers whose answers are small all run at once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_small_handlers_run_together() {
    let mut opts = Opts::new(Proto::H2);
    opts.max_in_flight = 1024;
    let s = start(opts).await;
    let (send, _conn) = h2_window(&s, 65_535).await;
    let mut tasks = Vec::new();
    for _ in 0..60 {
        let send = send.clone();
        tasks.push(tokio::spawn(async move { h2_get(&send, "/h/wait").await }));
    }
    tokio::time::sleep(Duration::from_secs(1)).await;
    let started = s.probe.started();
    tasks.iter().for_each(|t| t.abort());
    assert_eq!(started, 60);
}

/// A slow link shared by many streams: each waits its turn longer than `body_timeout`, but
/// the client takes data all the time, so none is cut.
///
/// The link's speed puts one turn (a 16 KiB frame for each of 90 streams and the one ahead
/// of them, about 10 s) between 2 and 4 x `body_timeout`: the most a stream may wait is 4 x,
/// and a cap of 2 x fails here. The relay keeps a schedule, so late timers do not slow it.
/// anvil was measured to see this link move in steps of about 256 KiB (why is not known),
/// one in under 2 s, which leaves `body_timeout` room for a pause of about 2 s of every
/// socket of this test at once; a busy host has made pauses of over 1 s. A longer one still
/// cuts the connection.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn h2_slow_link_with_many_streams_is_not_cut() {
    const BODY_TIMEOUT: Duration = Duration::from_secs(4);
    const STREAMS: usize = 90;
    const BODY: usize = 33_000;
    const BYTES_PER_SEC: u64 = 150_000;
    let (s, www) =
        start_bodies("[global.limits]\nbody_timeout = \"4s\"\nidle_timeout = \"4s\"\n").await;
    std::fs::write(www.path().join("s/shared.bin"), pattern(BODY)).unwrap();
    let link = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let (at, to) = (link.local_addr().unwrap(), s.addr);
    tokio::spawn(async move {
        let (client, _) = link.accept().await.unwrap();
        let sock = tokio::net::TcpSocket::new_v4().unwrap();
        sock.set_recv_buffer_size(16 << 10).unwrap();
        let server = sock.connect(to).await.unwrap();
        let (mut cr, mut cw) = client.into_split();
        let (mut sr, mut sw) = server.into_split();
        tokio::spawn(async move { tokio::io::copy(&mut cr, &mut sw).await });
        let mut buf = vec![0; 10_000];
        let (start, mut sent) = (tokio::time::Instant::now(), 0u64);
        while let Ok(n @ 1..) = tokio::io::AsyncReadExt::read(&mut sr, &mut buf).await {
            if cw.write_all(&buf[..n]).await.is_err() {
                return;
            }
            sent += n as u64;
            let due = Duration::from_micros(sent * 1_000_000 / BYTES_PER_SEC);
            tokio::time::sleep_until(start + due).await;
        }
    });
    let c = tls_connect(at, s.ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    let (send, conn) = h2::client::Builder::new()
        .initial_window_size(8 << 20)
        .initial_connection_window_size(64 << 20)
        .handshake::<_, Bytes>(c.stream)
        .await
        .unwrap();
    tokio::spawn(conn);
    // One large body first, so the buffers along the way are full when the rest are asked
    // for: otherwise they take whole bodies at once, how many differs by host and run, and
    // the length of a turn with it.
    let mut filler = h2_get(&send, "/s/big.bin").await.unwrap().into_body();
    let first = filler.data().await.unwrap().expect("not cut").len();
    let filler = tokio::spawn(async move {
        let mut n = first;
        while let Some(d) = filler.data().await {
            n += d.expect("not cut").len();
        }
        n
    });
    let mut tasks = tokio::task::JoinSet::new();
    for _ in 0..STREAMS {
        let send = send.clone();
        tasks.spawn(async move {
            let mut body = h2_get(&send, "/s/shared.bin").await.unwrap().into_body();
            let (mut n, mut last, mut wait) = (0, std::time::Instant::now(), Duration::ZERO);
            while let Some(d) = body.data().await {
                n += d.expect("not cut").len();
                wait = wait.max(last.elapsed());
                last = std::time::Instant::now();
            }
            (n, wait)
        });
    }
    let (mut waited, mut longest) = (0, Duration::ZERO);
    while let Some(done) = tasks.join_next().await {
        let (n, wait) = done.unwrap();
        assert_eq!(n, BODY);
        waited += usize::from(wait > BODY_TIMEOUT);
        longest = longest.max(wait);
    }
    assert_eq!(filler.await.unwrap(), 1 << 20);
    // Without these, a link too fast to make streams wait would pass and prove nothing.
    assert!(
        waited > STREAMS / 2,
        "only {waited} streams waited their turn longer than body_timeout"
    );
    assert!(
        longest > 2 * BODY_TIMEOUT,
        "the longest wait, {longest:?}, would not show a cap of 2 x body_timeout"
    );
    assert!(!s.log.text().contains("\"term\":\"timeout\""));
}

/// A reset with data untaken is the client's doing, and there is one line for it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_reset_with_untaken_data_is_logged_as_abort() {
    for window in [0, 1] {
        let (s, _www) = start_bodies("").await;
        let (send, _conn) = h2_window(&s, window).await;
        let req = http::Request::get("https://a.test/s/big.bin")
            .body(())
            .unwrap();
        let (resp, mut tx) = send
            .clone()
            .ready()
            .await
            .unwrap()
            .send_request(req, true)
            .unwrap();
        let body = resp.await.unwrap();
        tx.send_reset(h2::Reason::CANCEL);
        drop(body);
        tokio::time::sleep(Duration::from_millis(500)).await;
        let text = s.log.text();
        let lines: Vec<_> = text.lines().filter(|l| l.contains("big.bin")).collect();
        assert_eq!(lines.len(), 1, "window {window}: {lines:?}");
        assert!(
            lines[0].contains("\"term\":\"client_abort\""),
            "window {window}: {lines:?}"
        );
    }
}

/// Behind a trusted proxy the share belongs to the client it names, not to the proxy: one
/// client that takes nothing does not get the proxy's others refused.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_room_is_kept_for_the_resolved_client() {
    let limits = "[global.limits]\nbody_timeout = \"3s\"\n\
                  [trusted_proxies.local]\nheader = \"x-real-ip\"\nlist = \"local\"\n\
                  [lists.local]\nfile = \"local.list\"\nkind = \"cidr\"\n";
    let (s, _www) = start_bodies_with(
        limits,
        "[[listeners.rules]]\nthen = [{ set_real_ip = \"local\" }]\n",
    )
    .await;
    let get = |send: H2Send, ip: &'static str, path: &'static str| async move {
        let req = http::Request::get(format!("https://a.test{path}"))
            .header("x-real-ip", ip)
            .body(())
            .unwrap();
        let (resp, _) = send.ready().await.unwrap().send_request(req, true).unwrap();
        resp.await.unwrap()
    };
    let mut held = Vec::new();
    for _ in 0..2 {
        let (send, _task) = h2_window(&s, 1).await;
        for _ in 0..16 {
            held.push((
                get(send.clone(), "192.0.2.1", "/s/big.bin").await,
                send.clone(),
            ));
        }
    }
    // On the connection the first client filled, as a proxy that shares one sends it.
    let on_the_same = held.last().unwrap().1.clone();
    let shared = get(on_the_same, "192.0.2.3", "/s/small.bin");
    let shared = tokio::time::timeout(Duration::from_secs(2), shared).await;
    assert_eq!(shared.expect("not kept waiting").status(), 200);
    let (send, _conn) = h2_window(&s, 65_535).await;
    let other = get(send.clone(), "192.0.2.2", "/s/small.bin").await;
    assert_eq!(other.status(), 200);
    let same = get(send, "192.0.2.1", "/s/small.bin").await;
    assert_eq!(same.status(), 503);
}

/// Options for a server whose listener gates every request with `forward_auth` (`fa` is
/// the inside of its table after `upstream` and `uri`), before `rules`.
fn gated(proto: Proto, auth: SocketAddr, fa: &str, top: &str, rules: &str) -> Opts {
    let mut opts = Opts::new(proto);
    opts.top = format!("{top}\n[upstreams.auth]\nservers = [\"{auth}\"]\n");
    opts.extra = format!(
        "[[listeners.rules]]\n\
         then = [{{ forward_auth = {{ upstream = \"auth\", uri = \"/verify\", {fa} }} }}]\n\n{rules}"
    );
    opts
}

/// A scripted auth answer with no body.
fn auth_answer(status: u16, headers: &[(&str, &str)]) -> Vec<Step> {
    let mut out = format!("HTTP/1.1 {status} Status\r\n");
    for (name, value) in headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("Content-Length: 0\r\n\r\n");
    vec![Step::Write(out.into_bytes())]
}

/// [S] Regression caught: a handler behind a `forward_auth` gate is not given the auth
/// result, or is given the client's own copy of a trusted header beside it. A handler
/// gets the client's headers as sent, `_` names included, so the removal and the `_`
/// fold of `Allowed::apply` are the only protection on this path. On both protocols.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_gets_the_auth_result_and_no_client_copy() {
    for proto in PROTOS {
        let auth = upstream(|_| auth_answer(200, &[("X-User", "alice")])).await;
        let opts = gated(
            proto,
            auth.addr,
            "copy_response = [\"X-User\", \"X-Email\"]",
            "",
            "",
        );
        let t = start(opts).await;
        let sent = [
            ("x-user", "mallory"),
            ("x_user", "mallory"),
            ("x-email", "m@example.test"),
            ("user-agent", "ua/1"),
        ];
        let r = t.send(proto, "GET", "/h/a", &sent).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.body, "echo one", "{proto:?}");

        let seen = t.probe.seen();
        assert_eq!(seen.len(), 1, "{proto:?}");
        let headers = &seen[0].headers;
        let users: Vec<_> = headers.get_all("x-user").iter().collect();
        assert_eq!(users, ["alice"], "{proto:?}: {headers:?}");
        assert!(!headers.contains_key("x_user"), "{proto:?}: {headers:?}");
        assert!(!headers.contains_key("x-email"), "{proto:?}: {headers:?}");
        // The rest of the client's headers are the handler's as before.
        assert_eq!(headers.get("user-agent").unwrap(), "ua/1");
        assert_eq!(auth.seen().len(), 1);
        assert!(t.up.seen().is_empty());
        let line = t.line(1).await;
        assert_eq!(line["auth"], "allowed", "{line}");
        assert_eq!(line["outcome"], "handler", "{line}");
        assert_eq!(line["handler"], "echo", "{line}");
        assert_eq!(line["auth_upstream"], "auth", "{line}");
    }
}

/// Regression caught: a handler's answer (a file of `static_files` here) is served to a
/// client the auth service refused, or is not served to one it allowed; or the log names
/// a handler that never ran. On both protocols.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn handler_outcome_gets_the_auth_result() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    std::fs::write(www.path().join("ok.txt"), "the protected file").unwrap();
    for proto in PROTOS {
        let auth = upstream(|q| match q.header("cookie").as_deref() {
            Some("s=good") => auth_answer(200, &[]),
            Some("s=none") => auth_answer(401, &[("WWW-Authenticate", "Basic")]),
            _ => auth_answer(500, &[]),
        })
        .await;
        let opts = gated(
            proto,
            auth.addr,
            "copy_request = [\"Cookie\"]",
            &format!(
                "[handlers.static_files.files]\nroot = {:?}\n",
                www.path().display().to_string()
            ),
            "[[listeners.rules]]\nmatch = { path = { prefix = \"/\" } }\n\
             then = [{ handler = \"files\" }]\n",
        );
        let t = start(opts).await;

        for (n, (cookie, status)) in [("s=none", 401), ("s=bad", 503)].into_iter().enumerate() {
            let r = t.send(proto, "GET", "/ok.txt", &[("cookie", cookie)]).await;
            assert_eq!(r.status, status, "{proto:?}: {r:?}");
            assert!(r.body.is_empty(), "{proto:?}: {r:?}");
            let line = t.line(n + 1).await;
            assert_eq!(line["status"], status, "{line}");
            assert!(line["handler"].is_null(), "{line}");
            assert!(line["upstream"].is_null(), "{line}");
            assert_ne!(line["outcome"], "handler", "{line}");
        }
        let r = t
            .send(proto, "GET", "/ok.txt", &[("cookie", "s=good")])
            .await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.body, "the protected file", "{proto:?}");
        let line = t.line(3).await;
        assert_eq!(line["auth"], "allowed", "{line}");
        assert_eq!(line["outcome"], "handler", "{line}");
        assert_eq!(line["handler"], "files", "{line}");
        assert_eq!(auth.seen().len(), 3);
        assert!(t.up.seen().is_empty());
    }
}
