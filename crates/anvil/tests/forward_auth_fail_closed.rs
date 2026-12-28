//! `forward_auth` fails closed: every way the auth service can fail to give a verdict ends
//! in anvil's own 503, and neither the app nor a handler sees the request.
//!
//! Each failure is put on the wire four ways: over HTTP/1 (cleartext) and HTTP/2 (TLS), for
//! a request the site proxies and for one a handler answers. Each way gets its own server
//! and its own auth service, all on loopback. Nothing here waits a fixed time: a test waits
//! for a recorded request, a log line or a response, and a time bound is judged against a
//! configured timeout several times smaller or larger than it.

mod common;

use anvil::{AccessLog, HandlerSetup, ListenerSpec, ReloadHandle, serve};
use anvil_handlers::{Builder, Handler, HandlerFuture, HandlerRequest};
use anvil_policy::Policy;
use bytes::Bytes;
use common::forward_auth::{APP_BODY, answer};
use common::x402::Proto;
use common::x402::until;
use common::*;
use serde_json::Value;
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio::sync::watch;

/// What the handler answers when a request reaches it.
const HANDLER_BODY: &str = "the handler's page";

/// The four ways each failure is asked for: the protocol, and a path the site proxies or
/// one its handler answers.
const WAYS: [(Proto, &str); 4] = [
    (Proto::H1, "/account"),
    (Proto::H1, "/h/page"),
    (Proto::H2, "/account"),
    (Proto::H2, "/h/page"),
];

/// How long a response is waited for. Longer than every timeout a test configures and
/// every bound it judges, so a late answer fails on its bound and names its time.
const LONG: Duration = Duration::from_secs(15);

/// Counts the requests that reach it and keeps their headers.
struct Probe(
    Arc<AtomicUsize>,
    Arc<std::sync::Mutex<Vec<http::HeaderMap>>>,
);

impl Handler for Probe {
    fn largest_body(&self) -> usize {
        HANDLER_BODY.len()
    }

    fn handle<'a>(&'a self, req: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(async move {
            self.1.lock().unwrap().push(req.headers().clone());
            self.0.fetch_add(1, Ordering::SeqCst);
            http::Response::new(Bytes::from_static(HANDLER_BODY.as_bytes()))
        })
    }
}

/// The parts of the config a test chooses. Every field may be empty.
#[derive(Default)]
struct Opts {
    /// The inside of the `forward_auth` table after `upstream` and `uri`.
    fa: String,
    /// More keys of `[upstreams.auth]`.
    auth_keys: String,
    /// Prepended to the config.
    top: String,
    /// Listener rules placed before the gate.
    before: String,
    /// Appended to the config.
    extra: String,
    /// The site's upstream is not `app` but `twin`: a second upstream with the auth
    /// upstream's server. (One upstream for both does not load.)
    twin: bool,
}

impl Opts {
    /// A gate with `timeout = <timeout>`.
    fn timeout(timeout: &str) -> Opts {
        Opts {
            fa: format!("timeout = \"{timeout}\""),
            ..Opts::default()
        }
    }
}

/// anvil in front of a recording app, with a handler on `/h` and one listener rule that
/// gates every request.
struct Rig {
    proto: Proto,
    addr: SocketAddr,
    log: LogBuf,
    app: Upstream,
    /// How many requests the handler was given.
    ran: Arc<AtomicUsize>,
    /// The headers of each request the handler was given.
    handled: Arc<std::sync::Mutex<Vec<http::HeaderMap>>>,
    ca: Ca,
    _reload: ReloadHandle,
    _dir: tempfile::TempDir,
}

/// What a client got.
#[derive(Debug)]
struct Got {
    status: u16,
    /// Lower-case names.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Got {
    fn has(&self, name: &str) -> bool {
        self.headers.iter().any(|(n, _)| n == name)
    }
}

/// A request that was sent and not yet answered.
enum Sent {
    H1(Reader),
    H2(
        h2::client::ResponseFuture,
        tokio::task::JoinHandle<Result<(), h2::Error>>,
    ),
}

impl Sent {
    /// The answer, whole.
    async fn answer(self) -> Got {
        match self {
            Sent::H1(mut c) => {
                let head = tokio::time::timeout(LONG, c.read_head())
                    .await
                    .unwrap_or_else(|_| panic!("no response head within {LONG:?}"))
                    .expect("a response, not a closed connection");
                let status = head[9..12].parse().expect("a status");
                let body = tokio::time::timeout(WAIT, c.read_body(&head))
                    .await
                    .expect("the body in time")
                    .expect("a whole body");
                let headers = head
                    .split("\r\n")
                    .skip(1)
                    .filter_map(|line| {
                        let (n, v) = line.split_once(':')?;
                        Some((n.trim().to_ascii_lowercase(), v.trim().to_owned()))
                    })
                    .collect();
                Got {
                    status,
                    headers,
                    body,
                }
            }
            Sent::H2(resp, conn) => {
                let resp = tokio::time::timeout(LONG, resp)
                    .await
                    .unwrap_or_else(|_| panic!("no response within {LONG:?}"))
                    .expect("a response, not a reset");
                let status = resp.status().as_u16();
                let headers = resp
                    .headers()
                    .iter()
                    .map(|(n, v)| {
                        let v = String::from_utf8_lossy(v.as_bytes()).into_owned();
                        (n.as_str().to_owned(), v)
                    })
                    .collect();
                let mut stream = resp.into_body();
                let mut body = Vec::new();
                while let Some(chunk) = tokio::time::timeout(WAIT, stream.data())
                    .await
                    .expect("the body in time")
                {
                    let chunk = chunk.expect("the stream ends without a reset");
                    let _ = stream.flow_control().release_capacity(chunk.len());
                    body.extend_from_slice(&chunk);
                }
                conn.abort();
                Got {
                    status,
                    headers,
                    body,
                }
            }
        }
    }
}

impl Rig {
    /// Sends a GET of `path` on a new connection.
    async fn send(&self, path: &str) -> Sent {
        match self.proto {
            Proto::H1 => {
                let mut c = Reader::new(tokio::net::TcpStream::connect(self.addr).await.unwrap());
                let req = format!("GET {path} HTTP/1.1\r\nHost: a.test\r\n\r\n");
                c.stream.write_all(req.as_bytes()).await.unwrap();
                Sent::H1(c)
            }
            Proto::H2 => {
                let c = tls_connect(self.addr, self.ca.client_config(&[b"h2"]), "a.test")
                    .await
                    .unwrap();
                let (send, conn) = h2::client::handshake(c.stream).await.unwrap();
                let conn = tokio::spawn(conn);
                let req = http::Request::builder()
                    .method("GET")
                    .uri(format!("https://a.test{path}"))
                    .body(())
                    .unwrap();
                let mut send = send.ready().await.unwrap();
                let (resp, _) = send.send_request(req, true).unwrap();
                Sent::H2(resp, conn)
            }
        }
    }

    /// One GET of `path` and its answer, once the request is logged. A request's line is
    /// written after its answer, by its connection's own task, so without the wait the
    /// line of the next request (on another connection) can be written first, and
    /// `line(n)` would then read another request's line.
    async fn get(&self, path: &str) -> Got {
        let logged = self.log.text().lines().count();
        let got = self.send(path).await.answer().await;
        until("the request is logged", || {
            self.log.text().lines().count() > logged
        })
        .await;
        got
    }

    /// How many requests the handler was given.
    fn ran(&self) -> usize {
        self.ran.load(Ordering::SeqCst)
    }

    /// The `n`th access log line, counted from 0, once it is written.
    async fn line(&self, n: usize) -> Value {
        let lines = self.log.lines(n + 1).await;
        assert!(lines.len() > n, "no line {n} in {lines:?}");
        lines[n].clone()
    }

    /// Neither the app nor the handler has seen a request.
    fn assert_nothing_reached(&self, what: &str) {
        let seen = self.app.seen();
        assert!(seen.is_empty(), "{what}: the app saw {seen:?}");
        assert_eq!(self.ran(), 0, "{what}: the handler ran");
        assert_eq!(self.app.live(), 0, "{what}: a connection to the app");
    }

    /// One GET of `path` that must be refused: the answer is anvil's own 503 with no body
    /// and nothing of the auth answer, access log line `n` says the gate failed with one
    /// of `terms` and names neither the app nor the handler, and neither saw anything.
    /// Returns the term.
    async fn refused(&self, path: &str, n: usize, terms: &[&str]) -> String {
        let what = format!("{:?} {path}", self.proto);
        let got = self.get(path).await;
        assert_closed(&got, &what);
        let line = self.line(n).await;
        let term = assert_gate_line(&line, self.proto, terms);
        // The line is written after the answer: the request is over, nothing can follow.
        self.assert_nothing_reached(&what);
        term
    }
}

/// anvil's own refusal: 503, no body, and no header an auth answer could have brought.
fn assert_closed(got: &Got, what: &str) {
    assert_eq!(got.status, 503, "{what}: {got:?}");
    assert!(got.body.is_empty(), "{what}: {got:?}");
    for name in ["location", "www-authenticate", "set-cookie", "x-user"] {
        assert!(!got.has(name), "{what}: {name} in {got:?}");
    }
}

/// The access log line of a request the gate refused for want of a verdict. Returns its
/// `term`, which must be one of `terms`.
fn assert_gate_line(line: &Value, proto: Proto, terms: &[&str]) -> String {
    assert_eq!(line["status"], 503, "{line}");
    assert_eq!(line["outcome"], "error", "{line}");
    assert_eq!(line["auth"], "error", "{line}");
    assert_eq!(line["auth_upstream"], "auth", "{line}");
    assert!(line["auth_ms"].is_u64(), "{line}");
    // The app was never contacted, no handler ran, and the 503 is not a rate limit.
    assert!(line["upstream"].is_null(), "{line}");
    assert!(line["handler"].is_null(), "{line}");
    assert!(line["limited"].is_null(), "{line}");
    let want = match proto {
        Proto::H1 => "http/1.1",
        Proto::H2 => "h2",
    };
    assert_eq!(line["proto"], want, "{line}");
    let term = line["term"].as_str().unwrap_or_default().to_owned();
    assert!(
        terms.contains(&term.as_str()),
        "not one of {terms:?}: {line}"
    );
    term
}

/// A server for `proto` whose gate asks the auth service at `auth`.
async fn rig(proto: Proto, auth: SocketAddr, opts: &Opts) -> Rig {
    rig_at(proto, &format!("\"{auth}\""), opts, None).await
}

/// `rig`, with the auth upstream's one server written as `auth_server` (a TOML value).
/// With `dns`, names that set `dns_ttl` are looked up through it and never through the
/// system's resolver; that constructor takes no handlers, so the site then has none and
/// only the proxied path can be asked for.
async fn rig_at(
    proto: Proto,
    auth_server: &str,
    opts: &Opts,
    dns: Option<Arc<dyn anvil_proxy::Resolve>>,
) -> Rig {
    let app = upstream(|_| ok(APP_BODY)).await;
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let (tls, tls_line) = match proto {
        Proto::H1 => (String::new(), ""),
        Proto::H2 => (
            format!(
                "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n",
                certs.display()
            ),
            "tls = \"auto\"",
        ),
    };
    let Opts {
        fa,
        auth_keys,
        top,
        before,
        extra,
        twin,
    } = opts;
    let (site_upstream, twin) = if *twin {
        (
            "twin",
            format!("\n[upstreams.twin]\nservers = [{auth_server}]\n"),
        )
    } else {
        ("app", String::new())
    };
    let fa = if fa.is_empty() {
        String::new()
    } else {
        format!(", {fa}")
    };
    let handler_rule = if dns.is_some() {
        ""
    } else {
        "\n[[sites.app.rules]]\nmatch = { path = { prefix = \"/h\" } }\n\
         then = [{ handler = \"probe\" }]\n"
    };
    let text = format!(
        r#"{tls}
{top}
[upstreams.app]
servers = ["{app}"]

[upstreams.auth]
servers = [{auth_server}]
{auth_keys}
{twin}
[sites.app]
upstream = "{site_upstream}"
{handler_rule}
[[listeners]]
name = "web"
bind = ["127.0.0.1:0"]
{tls_line}
default_site = "app"
{before}
[[listeners.rules]]
then = [{{ forward_auth = {{ upstream = "auth", uri = "/verify"{fa} }} }}]
{extra}
"#,
        app = app.addr,
    );
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, text).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let ran = Arc::new(AtomicUsize::new(0));
    let counter = ran.clone();
    let handled = Arc::new(std::sync::Mutex::new(Vec::new()));
    let headers = handled.clone();
    let build: Builder = Arc::new(move |config| {
        let mut registry = anvil_handlers::builtin(config)?;
        registry
            .register("probe", Arc::new(Probe(counter.clone(), headers.clone())))
            .map_err(|e| e.to_string())?;
        Ok(registry)
    });
    let reload = match dns {
        None => {
            let names = build(&loaded.config).unwrap().names();
            let policy =
                Policy::compile_with_handlers(&loaded, &names).unwrap_or_else(|d| panic!("{d:?}"));
            let setup = HandlerSetup {
                build,
                max_in_flight: 8,
                time_limit: Duration::from_secs(5),
            };
            ReloadHandle::with_handlers(&loaded, policy, None, None, setup)
        }
        Some(dns) => {
            let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
            ReloadHandle::with_dns_resolver(&loaded, policy, None, dns)
        }
    }
    .unwrap();
    let socket = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = socket.local_addr().unwrap();
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = match proto {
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
    Rig {
        proto,
        addr,
        log,
        app,
        ran,
        handled,
        ca,
        _reload: reload,
        _dir: dir,
    }
}

/// `reply`, except that a question about a URI that ends `?allow` is answered 200.
fn or_allow<F>(reply: F) -> impl Fn(&Recorded) -> Vec<Step> + Clone + Send + Sync + 'static
where
    F: Fn(&Recorded) -> Vec<Step> + Clone + Send + Sync + 'static,
{
    move |q| {
        let allow = q
            .header("x-forwarded-uri")
            .is_some_and(|u| u.ends_with("?allow"));
        if allow {
            answer(200, &[], b"")
        } else {
            reply(q)
        }
    }
}

/// Ends a way: after the refusals, one request the auth service allows (its script is
/// wrapped in `or_allow`) is served, and it is the only request the app or the handler
/// ever saw on this server. So the refusals above were refusals of this gate on this
/// path, and a request that got through would have been seen.
async fn one_allowed_round_trip(rig: &Rig, path: &str) {
    let what = format!("{:?} {path}", rig.proto);
    rig.assert_nothing_reached(&what);
    let got = rig.get(&format!("{path}?allow")).await;
    assert_eq!(got.status, 200, "{what}: {got:?}");
    assert_eq!(got.body, allowed_body(path).as_bytes(), "{what}");
    assert_eq!(reached(rig), one_allowed(path), "{what}");
}

/// The matrix row in its plain form. For each of the four ways: a new auth service that
/// runs `reply`, a new server, and one request for each of `queries` (appended to the
/// path), each of which must be refused with one of `terms`; then one allowed round
/// trip. Returns every term seen.
async fn each_way_refused<F>(reply: F, opts: &Opts, queries: &[&str], terms: &[&str]) -> Vec<String>
where
    F: Fn(&Recorded) -> Vec<Step> + Clone + Send + Sync + 'static,
{
    let mut seen = Vec::new();
    for (proto, path) in WAYS {
        let auth = upstream(or_allow(reply.clone())).await;
        let rig = rig(proto, auth.addr, opts).await;
        for (n, query) in queries.iter().enumerate() {
            seen.push(rig.refused(&format!("{path}{query}"), n, terms).await);
        }
        // One question per request, each a bodyless GET of the fixed URI.
        let asked = auth.seen();
        assert_eq!(asked.len(), queries.len(), "{proto:?} {path}: {asked:?}");
        for q in &asked {
            assert_eq!(q.request_line(), "GET /verify HTTP/1.1");
        }
        one_allowed_round_trip(&rig, path).await;
    }
    seen
}

/// A loopback address where nothing listens and nothing will: the discard port, below
/// the range the system hands out, so no test or other process that asks for "any port"
/// can be given it and start answering there. (A port that was bound and released can be
/// taken at once. A socket that is bound and never listens keeps its port, but is not
/// refused everywhere: macOS drops the connection attempt, which then times out.)
fn nothing_listens() -> SocketAddr {
    "127.0.0.1:9".parse().unwrap()
}

/// A listener rule for `Opts::before`: `/public` goes to the site ungated.
const PUBLIC_RULE: &str =
    "[[listeners.rules]]\nmatch = { path = \"/public\" }\nthen = [{ site = \"app\" }]\n";

/// Ends a way whose auth service cannot answer: after the refusals, a request for the
/// public path (`PUBLIC_RULE`) is served by the app, and it is the only request the app
/// or the handler ever saw. So the server and the app worked all along, and the
/// refusals were the gate's.
async fn public_round_trip(rig: &Rig) {
    let what = format!("{:?}", rig.proto);
    rig.assert_nothing_reached(&what);
    let got = rig.get("/public").await;
    assert_eq!(got.status, 200, "{what}: {got:?}");
    assert_eq!(got.body, APP_BODY.as_bytes(), "{what}");
    assert_eq!(reached(rig), (1, 0), "{what}");
}

/// Options with the public rule before the gate.
fn with_public() -> Opts {
    Opts {
        before: PUBLIC_RULE.into(),
        ..Opts::default()
    }
}

/// A step that holds until the returned sender says `true`, or is dropped.
fn hold() -> (watch::Sender<bool>, watch::Receiver<bool>) {
    watch::channel(false)
}

/// The status an auth script is asked to answer: the `s` of the client's `?s=<status>`.
fn asked_status(q: &Recorded) -> u16 {
    let uri = q.header("x-forwarded-uri").expect("the client's URI");
    let (_, status) = uri.split_once("?s=").expect("a status in the query");
    status.parse().expect("a number")
}

/// The queries that ask an auth script for each of `statuses`.
fn status_queries(statuses: &[u16]) -> Vec<String> {
    statuses.iter().map(|s| format!("?s={s}")).collect()
}

/// Every status of `statuses`, answered by the auth service with headers a client must
/// never get and a body, is refused with term `auth_answer`.
async fn statuses_are_refused(statuses: &[u16]) {
    let queries = status_queries(statuses);
    let queries: Vec<&str> = queries.iter().map(String::as_str).collect();
    let seen = each_way_refused(
        |q| {
            answer(
                asked_status(q),
                &[
                    ("Location", "https://elsewhere.example.test/"),
                    ("WWW-Authenticate", "Basic"),
                    ("Set-Cookie", "s=1"),
                    ("X-User", "ada"),
                ],
                b"the auth service's page",
            )
        },
        &Opts::default(),
        &queries,
        &["auth_answer"],
    )
    .await;
    assert_eq!(seen.len(), 4 * statuses.len());
}

// The matrix: what the auth service does, and the term of the 503.

/// [S] Regression caught: an interim response is taken for the verdict, so a request the
/// auth service never answered reaches the app; or the gate waits for the final answer
/// past its timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_interim_only() {
    let (_keep, held) = hold();
    each_way_refused(
        move |_| {
            vec![
                Step::Write(b"HTTP/1.1 100 Continue\r\n\r\n".to_vec()),
                Step::Until(held.clone()),
            ]
        },
        &Opts::timeout("300ms"),
        &[""],
        &["upstream_timeout"],
    )
    .await;
}

/// [S] Regression caught: a 101 from the auth service is taken for an allow, or the
/// client is switched to a protocol the auth service chose.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_switching_protocols() {
    let seen = each_way_refused(
        |_| {
            vec![Step::Write(
                b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
                  Upgrade: websocket\r\n\r\n"
                    .to_vec(),
            )]
        },
        &Opts::timeout("300ms"),
        &[""],
        &["auth_answer", "upstream_abort"],
    )
    .await;
    // Whichever of the two it is (it is `auth_answer` with the HTTP client in use, which
    // hands a 101 over as a response), it is the same on every way.
    assert!(seen.iter().all(|t| *t == seen[0]), "{seen:?}");
}

/// [S] Regression caught: a redirect from the auth service is followed, relayed to the
/// client (an open redirect the auth service's own bug would give every visitor), or
/// taken for an allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_redirect_3xx() {
    statuses_are_refused(&[301, 302, 303, 307, 308]).await;
}

/// [S] Regression caught: a 4xx that is not 401 or 403 is relayed as if it were a
/// refusal the auth service meant, or is taken for an allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_other_4xx() {
    statuses_are_refused(&[400, 402, 404, 405, 407, 418, 429]).await;
}

/// [S] Regression caught: a failing auth service lets requests through (fail open), or
/// its error page reaches the client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_server_5xx() {
    statuses_are_refused(&[500, 502, 503, 504]).await;
}

/// [S] Regression caught: bytes that are no HTTP answer are read as one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_malformed() {
    each_way_refused(
        |_| vec![Step::Write(b"garbage\r\n\r\n".to_vec())],
        &Opts::timeout("5s"),
        &[""],
        &["upstream_abort"],
    )
    .await;
}

/// [S] Regression caught: a 200 whose head was cut off is taken for an allow.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_truncated_head() {
    each_way_refused(
        |_| {
            vec![
                Step::Write(b"HTTP/1.1 200 OK\r\nContent-Le".to_vec()),
                Step::Close,
            ]
        },
        &Opts::timeout("5s"),
        &[""],
        &["upstream_abort"],
    )
    .await;
}

/// [S] Regression caught: a 200 whose body was cut off is taken for an allow: the head
/// alone is not the answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_truncated_allow_body() {
    each_way_refused(
        |_| {
            vec![
                Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345".to_vec()),
                Step::Close,
            ]
        },
        &Opts::timeout("5s"),
        &[""],
        &["upstream_abort"],
    )
    .await;
}

/// [S] Regression caught: a 401 whose page was cut off is relayed, half a page with a
/// challenge anvil cannot vouch for.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_truncated_deny_body() {
    each_way_refused(
        |_| {
            vec![
                Step::Write(
                    b"HTTP/1.1 401 Unauthorized\r\nWWW-Authenticate: Basic\r\n\
                      Set-Cookie: s=1\r\nContent-Length: 10\r\n\r\n12345"
                        .to_vec(),
                ),
                Step::Close,
            ]
        },
        &Opts::timeout("5s"),
        &[""],
        &["upstream_abort"],
    )
    .await;
}

/// [S] Regression caught: an auth service that takes the question and closes without a
/// byte lets the request through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_reset() {
    each_way_refused(
        |_| vec![Step::Close],
        &Opts::timeout("5s"),
        &[""],
        &["upstream_abort"],
    )
    .await;
}

/// [S] Regression caught: an auth service that cannot be reached lets requests through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_connect_failure() {
    for (proto, path) in WAYS {
        let rig = rig(proto, nothing_listens(), &with_public()).await;
        rig.refused(path, 0, &["upstream_connect"]).await;
        public_round_trip(&rig).await;
    }
}

/// [S] Regression caught: once the auth upstream has no healthy server (three failed
/// connections mark its only one down) the gate has nobody to ask and lets requests
/// through, or answers anything but a 503.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_no_healthy_server() {
    for (proto, path) in WAYS {
        let rig = rig(proto, nothing_listens(), &with_public()).await;
        let mut terms = Vec::new();
        // Three failed connections (`PASSIVE_FAILS`) mark the server down: the fourth
        // request finds no server. Six are allowed for, in case a mark is counted late.
        for n in 0..6 {
            let term = rig
                .refused(path, n, &["upstream_connect", "no_server"])
                .await;
            terms.push(term);
            if terms.last().is_some_and(|t| t == "no_server") {
                break;
            }
        }
        let (last, before) = terms.split_last().unwrap();
        assert_eq!(last, "no_server", "{proto:?} {path}: {terms:?}");
        assert!(
            before.iter().all(|t| t == "upstream_connect"),
            "{proto:?} {path}: {terms:?}"
        );
        assert!(!before.is_empty(), "{proto:?} {path}: {terms:?}");
        public_round_trip(&rig).await;
    }
}

/// An auth service that holds every answer until `release` says `true`, then allows. Its
/// 200 has the largest body the gate reads (65536 bytes): the question's connection is
/// the gate's until all of it is read, and free for the next question after.
async fn held_auth() -> (Upstream, watch::Sender<bool>) {
    let (release, held) = hold();
    let auth = upstream(move |_| {
        let mut steps = vec![Step::Until(held.clone())];
        steps.extend(answer(200, &[], &[b'a'; 65536]));
        steps
    })
    .await;
    (auth, release)
}

/// What a request the gate allowed is answered with on `path`.
fn allowed_body(path: &str) -> &'static str {
    if path.starts_with("/h") {
        HANDLER_BODY
    } else {
        APP_BODY
    }
}

/// With one subrequest held, a second is refused with `term`; the held one, once the
/// auth service answers, is allowed. `opts` sets the limit that refuses.
async fn second_is_refused_while_the_first_is_held(opts: impl Fn() -> Opts, term: &str) {
    for (proto, path) in WAYS {
        let (auth, release) = held_auth().await;
        let rig = rig(proto, auth.addr, &opts()).await;
        let first = rig.send(path).await;
        until("the auth service is asked", || auth.seen().len() == 1).await;
        rig.refused(path, 0, &[term]).await;
        // Refused before the auth service was asked a second time.
        assert_eq!(auth.seen().len(), 1, "{proto:?} {path}");
        release.send(true).unwrap();
        let got = first.answer().await;
        assert_eq!(got.status, 200, "{proto:?} {path}: {got:?}");
        assert_eq!(got.body, allowed_body(path).as_bytes(), "{proto:?} {path}");
        // The held request is the only one the app or the handler ever saw.
        assert_eq!(reached(&rig), one_allowed(path), "{proto:?} {path}");
    }
}

/// [S] Regression caught: a request the auth upstream's connection cap leaves no room to
/// ask about is let through, or waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_connection_cap() {
    let dir = tempfile::tempdir().unwrap();
    // Loopback is a trusted proxy, so the per-client share does not refuse first; with
    // the live limit on, the second request would be refused as `upstream_overload`.
    let top = trusted_loopback(&dir);
    second_is_refused_while_the_first_is_held(
        || Opts {
            fa: "timeout = \"30s\"".into(),
            auth_keys: "max_connections = 1\nadaptive_limit = false".into(),
            top: top.clone(),
            ..Opts::default()
        },
        "upstream_limit",
    )
    .await;
}

/// [S] Regression caught: a client that already holds its share of the auth upstream is
/// let through unasked, or waits.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_client_share() {
    second_is_refused_while_the_first_is_held(
        || Opts {
            fa: "timeout = \"30s\"".into(),
            auth_keys: "max_requests_per_client = 1".into(),
            ..Opts::default()
        },
        "upstream_client_limit",
    )
    .await;
}

/// [S] Regression caught: an auth service that never answers holds the request for
/// ever, or the request is let through when the wait ends.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_head_timeout() {
    let (_keep, held) = hold();
    each_way_refused(
        move |_| vec![Step::Until(held.clone())],
        &Opts::timeout("300ms"),
        &[""],
        &["upstream_timeout"],
    )
    .await;
}

/// [S] Regression caught: the timeout covers the head only, so an auth service that
/// sends a 200 head at once and its body a byte at a time holds the client for the whole
/// body (10 s here) and is then taken for an allow. The 300 ms timeout must refuse it:
/// the bound is half the body's time, sixteen times the timeout.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn timeout_covers_the_body() {
    const BOUND: Duration = Duration::from_secs(5);
    let drip = |_: &Recorded| {
        let mut steps = vec![Step::Write(
            b"HTTP/1.1 200 OK\r\nContent-Length: 100\r\n\r\n".to_vec(),
        )];
        for _ in 0..100 {
            steps.push(Step::Sleep(Duration::from_millis(100)));
            steps.push(Step::Write(b"x".to_vec()));
        }
        steps
    };
    for (proto, path) in WAYS {
        let auth = upstream(or_allow(drip)).await;
        let rig = rig(proto, auth.addr, &Opts::timeout("300ms")).await;
        let asked = Instant::now();
        rig.refused(path, 0, &["upstream_timeout"]).await;
        let took = asked.elapsed();
        assert!(took < BOUND, "{proto:?} {path}: the 503 took {took:?}");
        one_allowed_round_trip(&rig, path).await;
    }
}

/// [S] Regression caught: with no `timeout` key the gate waits as long as the auth
/// upstream's own timeout (60 s by default) or for ever, or gives up at once. The default
/// is 2 s: the 503 comes no sooner than 1.8 s and well before 6 s.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn default_timeout_is_2s() {
    let (_keep, held) = hold();
    for (proto, path) in WAYS {
        let held = held.clone();
        let auth = upstream(or_allow(move |_| vec![Step::Until(held.clone())])).await;
        let rig = rig(proto, auth.addr, &Opts::default()).await;
        // The clock starts before the client connects and sends, so the gate's 2 s
        // cannot end before the lower bound. The time to connect (on HTTP/2 a TLS
        // handshake too) is inside the measurement: it can only add to it, and the upper
        // bound has room for it.
        let asked = Instant::now();
        let sent = rig.send(path).await;
        let got = sent.answer().await;
        let took = asked.elapsed();
        assert_closed(&got, path);
        assert_gate_line(&rig.line(0).await, proto, &["upstream_timeout"]);
        rig.assert_nothing_reached(path);
        assert!(
            took > Duration::from_millis(1800) && took < Duration::from_secs(6),
            "{proto:?} {path}: the 503 took {took:?}"
        );
        one_allowed_round_trip(&rig, path).await;
    }
}

/// [S] Regression caught: `forward_auth.timeout` replaces the auth upstream's own
/// shorter timeout, so the gate waits 5 s for an upstream configured to give up after
/// 200 ms. The bound is under the longer timeout and twenty times the shorter.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn shorter_upstream_timeout_wins() {
    const BOUND: Duration = Duration::from_secs(4);
    let (_keep, held) = hold();
    let opts = Opts {
        fa: "timeout = \"5s\"".into(),
        auth_keys: "timeout = \"200ms\"".into(),
        ..Opts::default()
    };
    for (proto, path) in WAYS {
        let held = held.clone();
        let auth = upstream(or_allow(move |_| vec![Step::Until(held.clone())])).await;
        let rig = rig(proto, auth.addr, &opts).await;
        let asked = Instant::now();
        rig.refused(path, 0, &["upstream_timeout"]).await;
        let took = asked.elapsed();
        assert!(took < BOUND, "{proto:?} {path}: the 503 took {took:?}");
        one_allowed_round_trip(&rig, path).await;
    }
}

// Limits, and what a held question holds.

/// [S] Regression caught: the auth upstream's cap admits one subrequest too many or one
/// too few, or a finished subrequest keeps its slot so the gate refuses everyone after
/// the first few.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn limits_at_the_limit() {
    let dir = tempfile::tempdir().unwrap();
    let opts = Opts {
        fa: "timeout = \"30s\"".into(),
        auth_keys: "max_connections = 2\nadaptive_limit = false".into(),
        top: trusted_loopback(&dir),
        ..Opts::default()
    };
    for (proto, path) in WAYS {
        let (auth, release) = held_auth().await;
        let rig = rig(proto, auth.addr, &opts).await;
        // Two are admitted: both questions reach the auth service.
        let first = rig.send(path).await;
        let second = rig.send(path).await;
        until("both are asked", || auth.seen().len() == 2).await;
        // The third is not.
        rig.refused(path, 0, &["upstream_limit"]).await;
        assert_eq!(auth.seen().len(), 2, "{proto:?} {path}");
        release.send(true).unwrap();
        for held in [first, second] {
            let got = held.answer().await;
            assert_eq!(got.status, 200, "{proto:?} {path}: {got:?}");
        }
        // Each question's connection is closed once it is answered.
        until("the questions' connections close", || auth.live() == 0).await;
        // The slots came back: two more are admitted and allowed, at once.
        let (third, fourth) = (rig.send(path).await, rig.send(path).await);
        for next in [third, fourth] {
            let got = next.answer().await;
            assert_eq!(got.status, 200, "{proto:?} {path}: {got:?}");
            assert_eq!(got.body, allowed_body(path).as_bytes(), "{proto:?} {path}");
        }
        assert_eq!(auth.seen().len(), 4, "{proto:?} {path}");
        // The four allowed requests, and nothing of the refused one.
        let (app, ran) = one_allowed(path);
        assert_eq!(reached(&rig), (4 * app, 4 * ran), "{proto:?} {path}");
    }
}

/// [S] Regression caught: the app is dialed, or the handler started, while the auth
/// service has not yet answered: an unauthenticated client then holds an app connection
/// (or has already been served) for as long as the auth service is slow.
///
/// "Not yet" is judged without a clock: while the first question is held, a second
/// request, whose question is answered at once, goes all the way through. A first request
/// that did not wait for its answer has reached the app or the handler by then.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_held_subrequest_holds_no_app_connection() {
    for (proto, path) in WAYS {
        let (release, held) = hold();
        let auth = upstream(move |q| {
            let free = q
                .header("x-forwarded-uri")
                .is_some_and(|u| u.ends_with("?free"));
            let mut steps = Vec::new();
            if !free {
                steps.push(Step::Until(held.clone()));
            }
            steps.extend(answer(200, &[], b""));
            steps
        })
        .await;
        let rig = rig(proto, auth.addr, &Opts::timeout("30s")).await;
        let handled = path.starts_with("/h");
        let reached = |rig: &Rig| (rig.app.seen().len(), rig.ran());
        let one = if handled { (0, 1) } else { (1, 0) };

        let sent = rig.send(path).await;
        until("the auth service is asked", || auth.seen().len() == 1).await;
        rig.assert_nothing_reached(path);
        // The second request, start to end.
        let got = rig.get(&format!("{path}?free")).await;
        assert_eq!(got.status, 200, "{proto:?} {path}: {got:?}");
        assert_eq!(
            reached(&rig),
            one,
            "{proto:?} {path}: the held request went on"
        );
        if !handled {
            let seen = rig.app.seen();
            assert!(seen[0].request_line().contains("?free"), "{seen:?}");
        }
        // The held request goes on only when its question is answered, and once.
        release.send(true).unwrap();
        let got = sent.answer().await;
        assert_eq!(got.status, 200, "{proto:?} {path}: {got:?}");
        assert_eq!(got.body, allowed_body(path).as_bytes(), "{proto:?} {path}");
        assert_eq!(reached(&rig), (one.0 * 2, one.1 * 2), "{proto:?} {path}");
    }
}

const PER_IP: &str = "[stick_tables.per_ip]\nkey = \"src_ip\"\n\
                      store = [\"http_req_rate(1m)\", \"http_err_rate(1m)\"]\n\
                      size = 1000\nexpire = \"2m\"\n";

/// A track rule before the gate rule, and a rule that denies with 429 once `counter` is
/// above `above`: before the gate rule, or after it when `after` is set.
fn limit(counter: &str, above: u32, after: bool) -> Opts {
    let track = "[[listeners.rules]]\nthen = [{ track = \"per_ip\" }]\n\n";
    let deny = format!(
        "[[listeners.rules]]\n\
         match = {{ rate = {{ table = \"per_ip\", counter = \"{counter}\", above = {above} }} }}\n\
         then = [{{ deny = 429 }}]\n\n"
    );
    if after {
        Opts {
            before: track.into(),
            extra: format!("{deny}{PER_IP}"),
            ..Opts::default()
        }
    } else {
        Opts {
            before: format!("{track}{deny}"),
            extra: PER_IP.into(),
            ..Opts::default()
        }
    }
}

/// The line of a request a rate rule denied before the gate: no auth key at all.
fn assert_limited_line(line: &Value, counter: &str) {
    assert_eq!(line["status"], 429, "{line}");
    assert_eq!(line["limited"], format!("per_ip.{counter}"), "{line}");
    for key in ["auth", "auth_upstream", "auth_ms"] {
        assert!(line.get(key).is_none(), "{key} in {line}");
    }
    assert!(line["upstream"].is_null(), "{line}");
    assert!(line["handler"].is_null(), "{line}");
}

/// [S] (R10) Regression caught: the gate's 503s are not counted as errors, so a client
/// can make a failing auth service be asked without end; or an error limit placed before
/// the gate is checked after it, and the auth service is still asked for a limited client.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn auth_failures_count_as_errors() {
    const ABOVE: usize = 2;
    let opts = limit("http_err_rate", ABOVE as u32, false);
    for (proto, path) in WAYS {
        let auth = upstream(|_| answer(500, &[], b"")).await;
        let rig = rig(proto, auth.addr, &opts).await;
        // An error is counted just after its answer is sent, so the request after the
        // third 503 may still be asked about. It is limited within a few more.
        let mut refused = 0;
        let limited = loop {
            assert!(refused < ABOVE + 8, "{proto:?} {path}: never limited");
            let got = rig.get(path).await;
            if got.status == 429 {
                break got;
            }
            assert_closed(&got, path);
            assert_gate_line(&rig.line(refused).await, proto, &["auth_answer"]);
            refused += 1;
        };
        assert!(refused > ABOVE, "{proto:?} {path}: limited after {refused}");
        assert!(!limited.has("www-authenticate"), "{limited:?}");
        assert_limited_line(&rig.line(refused).await, "http_err_rate");
        // The auth service was asked once for each 503 and is not asked again.
        assert_eq!(auth.seen().len(), refused, "{proto:?} {path}");
        for n in 1..=3 {
            let got = rig.get(path).await;
            assert_eq!(got.status, 429, "{proto:?} {path}: {got:?}");
            assert_limited_line(&rig.line(refused + n).await, "http_err_rate");
        }
        assert_eq!(auth.seen().len(), refused, "{proto:?} {path}");
        rig.assert_nothing_reached(path);
    }
}

/// [S] (R10) Regression caught: the gate runs before the rate rules, or for a request
/// the rules refused, so a client over its request rate still costs the auth service a
/// subrequest for each request it sends. The whole rule walk comes before the gate: the
/// rate rule stops the client whether it is written before the gate rule or after it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_rate_rule_before_the_gate_stops_a_client_before_auth_is_asked() {
    const SENT: usize = 8;
    let ways = WAYS.iter().flat_map(|way| [(*way, false), (*way, true)]);
    for ((proto, path), after) in ways {
        let opts = limit("http_req_rate", 2, after);
        let auth = upstream(|_| answer(200, &[], b"")).await;
        let rig = rig(proto, auth.addr, &opts).await;
        let mut statuses = Vec::new();
        for _ in 0..SENT {
            statuses.push(rig.get(path).await.status);
        }
        // Under the rate the client is asked about and allowed; over it, denied.
        let allowed = statuses.iter().take_while(|s| **s == 200).count();
        assert!(
            (1..SENT).contains(&allowed),
            "{proto:?} {path}: {statuses:?}"
        );
        assert!(
            statuses[allowed..].iter().all(|s| *s == 429),
            "{proto:?} {path}: {statuses:?}"
        );
        // One question for each allowed request, none for a denied one.
        assert_eq!(auth.seen().len(), allowed, "{proto:?} {path}");
        for n in 0..SENT {
            let line = rig.line(n).await;
            if n < allowed {
                assert_eq!(line["auth"], "allowed", "{line}");
            } else {
                assert_limited_line(&line, "http_req_rate");
            }
        }
        let handled = path.starts_with("/h");
        assert_eq!(rig.ran(), if handled { allowed } else { 0 });
        assert_eq!(rig.app.seen().len(), if handled { 0 } else { allowed });
    }
}

// One question per connection: an answer can only be the answer to the one question its
// connection carried.

/// One request as `conn_upstream` saw it: which connection it came on and how many
/// requests that connection had carried before it.
#[derive(Clone, Debug)]
struct OnConn {
    conn: usize,
    nth: usize,
    req: Recorded,
}

/// A scripted upstream that knows its connections.
struct ConnUpstream {
    addr: SocketAddr,
    seen: Arc<std::sync::Mutex<Vec<OnConn>>>,
    /// Requests whose every step has run.
    done: Arc<AtomicUsize>,
    /// Connections accepted, and connections this side is finished with (the peer
    /// closed or reset, or the script closed).
    accepted: Arc<AtomicUsize>,
    ended: Arc<AtomicUsize>,
    /// The port each accepted connection came from.
    peers: Arc<std::sync::Mutex<Vec<u16>>>,
}

impl ConnUpstream {
    fn seen(&self) -> Vec<OnConn> {
        self.seen.lock().unwrap().clone()
    }

    /// The auth questions among the requests seen.
    fn questions(&self) -> Vec<OnConn> {
        let mut seen = self.seen();
        seen.retain(|s| s.req.request_line() == "GET /verify HTTP/1.1");
        seen
    }

    /// Every question came first on a connection of its own, and there are `n` of them.
    fn assert_one_question_per_connection(&self, n: usize, what: &str) {
        let questions = self.questions();
        assert_eq!(questions.len(), n, "{what}: {questions:?}");
        let all = self.seen();
        for q in &questions {
            assert_eq!(q.nth, 0, "{what}: a question on a used connection: {q:?}");
            let on_it = all.iter().filter(|s| s.conn == q.conn).count();
            assert_eq!(on_it, 1, "{what}: a question's connection was used again");
            let close = q.req.header("connection");
            assert_eq!(close.as_deref(), Some("close"), "{what}: {q:?}");
        }
    }
}

/// Like `upstream`, with `reply` told how many requests the connection carried before
/// this one.
async fn conn_upstream<F>(reply: F) -> ConnUpstream
where
    F: Fn(usize, &Recorded) -> Vec<Step> + Send + Sync + 'static,
{
    conn_upstream_on(None, reply).await
}

/// `conn_upstream`, serving TLS when `tls` is set. A connection whose handshake fails is
/// counted and carries no request.
async fn conn_upstream_on<F>(tls: Option<tokio_rustls::TlsAcceptor>, reply: F) -> ConnUpstream
where
    F: Fn(usize, &Recorded) -> Vec<Step> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(std::sync::Mutex::new(Vec::new()));
    let done = Arc::new(AtomicUsize::new(0));
    let reply = Arc::new(reply);
    let (all, all_done) = (seen.clone(), done.clone());
    let accepted = Arc::new(AtomicUsize::new(0));
    let ended = Arc::new(AtomicUsize::new(0));
    let (all_accepted, all_ended) = (accepted.clone(), ended.clone());
    let peers = Arc::new(std::sync::Mutex::new(Vec::new()));
    let all_peers = peers.clone();
    tokio::spawn(async move {
        let mut next = 0;
        loop {
            let Ok((stream, peer)) = listener.accept().await else {
                return;
            };
            let conn = next;
            next += 1;
            // Before the count: whoever sees `accepted` reach a number has the ports too.
            all_peers.lock().unwrap().push(peer.port());
            all_accepted.fetch_add(1, Ordering::SeqCst);
            let (reply, seen, done) = (reply.clone(), all.clone(), all_done.clone());
            let (tls, ended) = (tls.clone(), all_ended.clone());
            tokio::spawn(async move {
                match tls {
                    None => serve_conn(stream, conn, &*reply, &seen, &done).await,
                    Some(tls) => {
                        if let Ok(stream) = tls.accept(stream).await {
                            serve_conn(stream, conn, &*reply, &seen, &done).await;
                        }
                    }
                }
                // The stream is dropped, and so closed, before this is counted.
                ended.fetch_add(1, Ordering::SeqCst);
            });
        }
    });
    ConnUpstream {
        addr,
        seen,
        done,
        accepted,
        ended,
        peers,
    }
}

/// Reads requests from one connection of a `ConnUpstream` and runs `reply` for each.
async fn serve_conn<S, F>(
    stream: S,
    conn: usize,
    reply: &F,
    seen: &std::sync::Mutex<Vec<OnConn>>,
    done: &AtomicUsize,
) where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    F: Fn(usize, &Recorded) -> Vec<Step>,
{
    let mut r = Reader::new(stream);
    let mut nth = 0;
    while let Some(head) = r.read_head().await {
        let req = Recorded {
            head,
            body: Vec::new(),
        };
        seen.lock().unwrap().push(OnConn {
            conn,
            nth,
            req: req.clone(),
        });
        for step in reply(nth, &req) {
            match step {
                Step::Write(b) => {
                    // A stray answer may be written to a connection that anvil has
                    // closed: that is the point of it.
                    let _ = r.stream.write_all(&b).await;
                    let _ = r.stream.flush().await;
                }
                Step::Sleep(d) => tokio::time::sleep(d).await,
                Step::Until(mut open) => {
                    let _ = open.wait_for(|v| *v).await;
                }
                Step::Close => return,
            }
        }
        done.fetch_add(1, Ordering::SeqCst);
        nth += 1;
    }
}

const ALLOW: &[u8] = b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n";
const DENY: &[u8] = b"HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n";

/// The verdict of the scripted auth services below: a question about a URI that ends
/// `?ok` is allowed, any other is refused with a 401.
fn verdict(q: &Recorded) -> &'static [u8] {
    let ok = q
        .header("x-forwarded-uri")
        .is_some_and(|u| u.ends_with("?ok"));
    if ok { ALLOW } else { DENY }
}

/// A GET of `path` that the auth service refuses: the client gets its 401 and the log
/// says `denied`.
async fn assert_denied(rig: &Rig, path: &str, n: usize) {
    let what = format!("{:?} {path}", rig.proto);
    let got = rig.get(path).await;
    assert_eq!(got.status, 401, "{what}: {got:?}");
    let line = rig.line(n).await;
    assert_eq!(line["auth"], "denied", "{what}: {line}");
    assert!(line["upstream"].is_null(), "{what}: {line}");
    assert!(line["handler"].is_null(), "{what}: {line}");
}

/// How many requests reached the app and the handler.
fn reached(rig: &Rig) -> (usize, usize) {
    (rig.app.seen().len(), rig.ran())
}

/// What `reached` is after one allowed request for `path`.
fn one_allowed(path: &str) -> (usize, usize) {
    if path.starts_with("/h") {
        (0, 1)
    } else {
        (1, 0)
    }
}

/// [S] Regression caught: auth questions share keep-alive connections, so an answer the
/// auth service writes twice (a retry in front of it, a proxy that duplicates) is read as
/// the verdict of the next question on that connection: a request whose real answer is
/// 401 reaches the app. Here every question that arrives on a used connection is answered
/// with such a duplicate 200 first and its real verdict after.
///
/// It passes because no question arrives on a used connection any more: each is sent on
/// a connection opened for it (`Upstreams::send_once`), which anvil never uses again, so
/// the script's duplicate branch is never taken and a duplicate written after the
/// verdict has no reader. The assertion that N questions came on N connections, each
/// first on its own, is what holds the design; the 401s alone would also pass if the
/// auth service simply never wrote a duplicate.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_duplicate_answer_is_not_the_next_verdict() {
    for (proto, path) in WAYS {
        let auth = conn_upstream(|nth, q| {
            let mut out = Vec::new();
            if nth > 0 {
                out.extend_from_slice(ALLOW);
            }
            out.extend_from_slice(verdict(q));
            vec![Step::Write(out)]
        })
        .await;
        let rig = rig(proto, auth.addr, &Opts::default()).await;
        let what = format!("{proto:?} {path}");
        let got = rig.get(&format!("{path}?ok")).await;
        assert_eq!(got.status, 200, "{what}: {got:?}");
        assert_eq!(reached(&rig), one_allowed(path), "{what}");
        for n in 1..=3 {
            assert_denied(&rig, path, n).await;
        }
        assert_eq!(
            reached(&rig),
            one_allowed(path),
            "{what}: a refused request went on"
        );
        auth.assert_one_question_per_connection(4, &what);
    }
}

/// [S] Regression caught: an answer the auth service writes on a connection after its
/// question was answered waits there for the next question. The stray 200 is written
/// before the next request is sent.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_stray_answer_on_an_idle_connection_is_not_a_verdict() {
    for (proto, path) in WAYS {
        let (release, held) = hold();
        let auth = conn_upstream(move |_, q| {
            vec![
                Step::Write(verdict(q).to_vec()),
                Step::Until(held.clone()),
                Step::Write(ALLOW.to_vec()),
            ]
        })
        .await;
        let rig = rig(proto, auth.addr, &Opts::default()).await;
        let what = format!("{proto:?} {path}");
        let got = rig.get(&format!("{path}?ok")).await;
        assert_eq!(got.status, 200, "{what}: {got:?}");
        release.send(true).unwrap();
        until("the stray answer is written", || {
            auth.done.load(Ordering::SeqCst) == 1
        })
        .await;
        for n in 1..=3 {
            assert_denied(&rig, path, n).await;
        }
        assert_eq!(
            reached(&rig),
            one_allowed(path),
            "{what}: a refused request went on"
        );
        auth.assert_one_question_per_connection(4, &what);
    }
}

/// [S] Regression caught: a second answer that arrives in the same write as the first is
/// kept for the next question.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_answer_in_the_same_write_is_not_a_verdict() {
    for (proto, path) in WAYS {
        let auth = conn_upstream(|_, q| {
            let mut out = verdict(q).to_vec();
            out.extend_from_slice(ALLOW);
            vec![Step::Write(out)]
        })
        .await;
        let rig = rig(proto, auth.addr, &Opts::default()).await;
        let what = format!("{proto:?} {path}");
        let got = rig.get(&format!("{path}?ok")).await;
        assert_eq!(got.status, 200, "{what}: {got:?}");
        for n in 1..=3 {
            assert_denied(&rig, path, n).await;
        }
        assert_eq!(
            reached(&rig),
            one_allowed(path),
            "{what}: a refused request went on"
        );
        auth.assert_one_question_per_connection(4, &what);
    }
}

/// [S] Regression caught: when the auth service's server also serves the site (two
/// upstreams with one address: one upstream for both does not load), a question is sent
/// on a connection an application request left idle, and what the server writes there
/// next is read as the verdict. Application requests still share connections: only the
/// question has one of its own.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_never_shares_a_connection_with_an_application_request() {
    for (proto, path) in WAYS {
        // The server is the auth service and the app. A question on a used connection
        // gets a stray 200 before its verdict.
        let both = conn_upstream(|nth, q| {
            if q.request_line() != "GET /verify HTTP/1.1" {
                return ok(APP_BODY);
            }
            let mut out = Vec::new();
            if nth > 0 {
                out.extend_from_slice(ALLOW);
            }
            out.extend_from_slice(verdict(q));
            vec![Step::Write(out)]
        })
        .await;
        let opts = Opts {
            twin: true,
            ..Opts::default()
        };
        let rig = rig(proto, both.addr, &opts).await;
        let what = format!("{proto:?} {path}");
        let app_requests = |up: &ConnUpstream| -> Vec<OnConn> {
            let mut seen = up.seen();
            seen.retain(|s| s.req.request_line() != "GET /verify HTTP/1.1");
            seen
        };
        // A proxied request that is allowed, then one the auth service refuses while the
        // first one's connection is idle in the pool; again, until an application request
        // is sent on a connection an earlier one left: they still share connections. (A
        // connection goes back to the pool a moment after its answer is read, so the
        // next request may open another.)
        let mut allowed = 0;
        while !app_requests(&both).iter().any(|s| s.nth > 0) {
            assert!(
                allowed < 20,
                "{what}: application requests share no connection"
            );
            let got = rig.get("/account?ok").await;
            assert_eq!(got.status, 200, "{what}: {got:?}");
            assert_eq!(got.body, APP_BODY.as_bytes(), "{what}");
            assert_denied(&rig, path, 2 * allowed + 1).await;
            allowed += 1;
        }
        let proxied = app_requests(&both);
        assert_eq!(proxied.len(), allowed, "{what}: a refused request went on");
        assert_eq!(rig.ran(), 0, "{what}: the handler ran");
        both.assert_one_question_per_connection(2 * allowed, &what);
    }
}

// The broken answers a login service can give. Each is refused; none is a verdict.

/// Each of `cases` (a name and the bytes the auth service writes in answer to a
/// question) is refused with `term`, on the four ways. `X-User` is a `copy_response`
/// name, so a case that got through would also show what it carried.
async fn answers_are_refused(cases: &[(&str, &str)], term: &str) {
    let opts = Opts {
        fa: "timeout = \"5s\", copy_response = [\"X-User\"]".into(),
        ..Opts::default()
    };
    for (name, bytes) in cases {
        let bytes = bytes.as_bytes().to_vec();
        let seen = each_way_refused(
            move |_| vec![Step::Write(bytes.clone())],
            &opts,
            &[""],
            &[term, "upstream_timeout"],
        )
        .await;
        // Refused for what it is, at once: not by waiting out the timeout.
        assert!(seen.iter().all(|t| t == term), "{name}: {seen:?}");
    }
}

/// [S] Regression caught: an answer that starts with two status lines is read as a 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_two_status_lines() {
    answers_are_refused(
        &[(
            "two status lines",
            "HTTP/1.1 200 OK\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n",
        )],
        "upstream_abort",
    )
    .await;
}

/// [S] Regression caught: a 200 whose header lines are broken is read with the broken
/// line dropped or repaired, and a header anvil would copy to the app (`X-User` here) is
/// taken from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_broken_headers() {
    answers_are_refused(
        &[
            (
                "no colon",
                "HTTP/1.1 200 OK\r\nX-User ada\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "NUL in a value",
                "HTTP/1.1 200 OK\r\nX-User: a\0b\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "space in a name",
                "HTTP/1.1 200 OK\r\nX User: a\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "space before the colon",
                "HTTP/1.1 200 OK\r\nX-User : a\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "a folded line",
                "HTTP/1.1 200 OK\r\nX-User: a\r\n b\r\nContent-Length: 0\r\n\r\n",
            ),
        ],
        "upstream_abort",
    )
    .await;
}

/// [S] Regression caught: a 200 whose `Content-Length` is not one plain number is read
/// with a length anvil guessed.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_bad_content_length() {
    answers_are_refused(
        &[
            (
                "two that differ",
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nContent-Length: 5\r\n\r\n",
            ),
            (
                "not a number",
                "HTTP/1.1 200 OK\r\nContent-Length: abc\r\n\r\n",
            ),
            ("negative", "HTTP/1.1 200 OK\r\nContent-Length: -1\r\n\r\n"),
            ("signed", "HTTP/1.1 200 OK\r\nContent-Length: +0\r\n\r\n"),
        ],
        "upstream_abort",
    )
    .await;
}

/// [S] Regression caught: a chunked 200 whose chunk size is not hexadecimal is read as
/// a whole answer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_bad_chunk_size() {
    answers_are_refused(
        &[(
            "not hexadecimal",
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\nzz\r\n\r\n",
        )],
        "upstream_abort",
    )
    .await;
}

/// [S] Regression caught: a status line with a status that is not three digits, or a
/// version that is not HTTP/1, is read as a 200.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_bad_status_or_version() {
    answers_are_refused(
        &[
            ("no version", "200 OK\r\n\r\n"),
            (
                "HTTP/2.0 in text",
                "HTTP/2.0 200 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            (
                "four digits",
                "HTTP/1.1 2000 OK\r\nContent-Length: 0\r\n\r\n",
            ),
            ("two digits", "HTTP/1.1 20 OK\r\nContent-Length: 0\r\n\r\n"),
            ("below 100", "HTTP/1.1 099 OK\r\nContent-Length: 0\r\n\r\n"),
        ],
        "upstream_abort",
    )
    .await;
}

/// [S] Regression caught: an answer that states its end twice, with a `Content-Length`
/// and a `Transfer-Encoding`, is read by one of them (RFC 9112 section 6.3: such a
/// message may be an attempt at smuggling). Where the answer ends is then a matter of
/// which reader is asked, so anvil takes no verdict from it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_length_and_coding_together() {
    answers_are_refused(
        &[
            (
                "length then coding",
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ),
            (
                "coding then length",
                "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 0\r\n\r\n0\r\n\r\n",
            ),
            (
                "on a 401",
                "HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ),
        ],
        "auth_answer",
    )
    .await;
}

/// [S] Regression caught: the HTTP client is set to read response heads leniently, takes
/// `Content-Length : 0` (a space before the colon) for a length, and reads the answer by
/// the coding beside it, while the check that looks for a length beside a coding
/// compares exact names and sees none: the answer is a verdict. Strict, the client
/// refuses the head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_spaced_length_beside_a_coding() {
    answers_are_refused(
        &[
            (
                "space before the colon",
                "HTTP/1.1 200 OK\r\nContent-Length : 0\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n",
            ),
            (
                "the coding spaced",
                "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nTransfer-Encoding : chunked\r\n\r\n0\r\n\r\n",
            ),
        ],
        "upstream_abort",
    )
    .await;
}

/// [S] Regression caught: a chunked answer that stops between chunks holds the request
/// for ever, or is taken for an allow on the strength of its head.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_stall_between_chunks() {
    let (_keep, held) = hold();
    each_way_refused(
        move |_| {
            vec![
                Step::Write(
                    b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n".to_vec(),
                ),
                Step::Until(held.clone()),
            ]
        },
        &Opts::timeout("300ms"),
        &[""],
        &["upstream_timeout"],
    )
    .await;
}

/// A TLS auth service with a certificate for `a.test` from an authority of its own, which
/// nothing trusts. It answers `verdict`, and a question on a used connection gets a stray
/// 200 first.
async fn tls_auth() -> ConnUpstream {
    let certs = tempfile::tempdir().unwrap();
    Ca::new().write_leaf(certs.path(), "up", &["a.test"]);
    let acceptor = tokio_rustls::TlsAcceptor::from(server_tls(certs.path(), None));
    conn_upstream_on(Some(acceptor), |nth, q| {
        let mut out = Vec::new();
        if nth > 0 {
            out.extend_from_slice(ALLOW);
        }
        out.extend_from_slice(verdict(q));
        vec![Step::Write(out)]
    })
    .await
}

/// [S] Regression caught: an auth service whose certificate anvil cannot verify is
/// asked anyway, or its answer is believed: whoever can answer on that address would
/// then decide who gets in.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_tls_unknown_issuer() {
    let opts = Opts {
        auth_keys: "\n[upstreams.auth.tls]\n".into(),
        before: PUBLIC_RULE.into(),
        ..Opts::default()
    };
    for (proto, path) in WAYS {
        let auth = tls_auth().await;
        let rig = rig(proto, auth.addr, &opts).await;
        // Even a request the auth service would allow.
        rig.refused(&format!("{path}?ok"), 0, &["upstream_connect"])
            .await;
        // The handshake was refused by anvil: no question was ever sent.
        assert!(
            auth.seen().is_empty(),
            "{proto:?} {path}: {:?}",
            auth.seen()
        );
        public_round_trip(&rig).await;
    }
}

/// [S] Regression caught: a TLS auth upstream keeps its connections, so the rule of one
/// question per connection holds for plain auth services only. Also the other half of
/// `fail_closed_tls_unknown_issuer`: the same auth service is asked and believed once
/// the operator turns verification off, so that refusal was about the issuer.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tls_questions_are_one_per_connection() {
    let opts = Opts {
        auth_keys: "\n[upstreams.auth.tls]\nverify = false\n".into(),
        ..Opts::default()
    };
    for (proto, path) in WAYS {
        let auth = tls_auth().await;
        let rig = rig(proto, auth.addr, &opts).await;
        let what = format!("{proto:?} {path}");
        let got = rig.get(&format!("{path}?ok")).await;
        assert_eq!(got.status, 200, "{what}: {got:?}");
        for n in 1..=3 {
            assert_denied(&rig, path, n).await;
        }
        assert_eq!(
            reached(&rig),
            one_allowed(path),
            "{what}: a refused request went on"
        );
        auth.assert_one_question_per_connection(4, &what);
    }
}

/// A resolver that knows no name, and keeps the names it was asked for.
#[derive(Default)]
struct NoSuchName(std::sync::Mutex<Vec<String>>);

impl anvil_proxy::Resolve for NoSuchName {
    fn resolve(&self, host: &str) -> anvil_proxy::Lookup {
        self.0.lock().unwrap().push(host.to_owned());
        Box::pin(async { Err(std::io::Error::other("no such host")) })
    }
}

/// [S] Regression caught: an auth upstream whose name does not resolve lets requests
/// through. The lookup goes to a resolver in the test, never to the system's (which may
/// answer for any name), so this is the proxied path only: the constructor that takes a
/// resolver takes no handlers.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fail_closed_name_does_not_resolve() {
    for proto in [Proto::H1, Proto::H2] {
        let dns = Arc::new(NoSuchName::default());
        let server = "{ addr = \"auth.example.test:8080\", dns_ttl = \"5s\" }";
        let rig = rig_at(proto, server, &with_public(), Some(dns.clone())).await;
        for n in 0..2 {
            rig.refused("/account", n, &["no_server"]).await;
        }
        let asked = dns.0.lock().unwrap().clone();
        assert!(!asked.is_empty(), "{proto:?}: the resolver was not asked");
        assert!(
            asked.iter().all(|name| name == "auth.example.test"),
            "{proto:?}: {asked:?}"
        );
        public_round_trip(&rig).await;
    }
}

/// The `x-user` values of every request the app and the handler were given.
fn users_seen(rig: &Rig) -> Vec<String> {
    let mut users = Vec::new();
    for req in rig.app.seen() {
        users.extend(common::forward_auth::values(&req, "x-user"));
    }
    for headers in rig.handled.lock().unwrap().iter() {
        for value in headers.get_all("x-user") {
            users.push(String::from_utf8_lossy(value.as_bytes()).into_owned());
        }
    }
    users
}

/// [S] Regression caught: an interim response is taken for the answer, or lends its
/// headers to it: a 103 that names a user, before a 200 that names none, makes the app
/// see that user; a 100 before a 401 lets the request through.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interim_responses_are_not_the_answer() {
    let opts = Opts {
        fa: "copy_response = [\"X-User\"]".into(),
        ..Opts::default()
    };
    for (proto, path) in WAYS {
        let auth = conn_upstream(|_, q| {
            let uri = q.header("x-forwarded-uri").unwrap_or_default();
            let (_, case) = uri.split_once('?').expect("a case");
            let bytes: &[u8] = match case {
                "100-200" => {
                    b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                }
                "103-200" => {
                    b"HTTP/1.1 103 Early Hints\r\nX-User: early\r\n\r\n\
                      HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n"
                }
                "100-401" => {
                    b"HTTP/1.1 100 Continue\r\nX-User: early\r\n\r\n\
                      HTTP/1.1 401 Unauthorized\r\nContent-Length: 0\r\n\r\n"
                }
                "named" => b"HTTP/1.1 200 OK\r\nX-User: ada\r\nContent-Length: 0\r\n\r\n",
                other => panic!("no case {other}"),
            };
            vec![Step::Write(bytes.to_vec())]
        })
        .await;
        let rig = rig(proto, auth.addr, &opts).await;
        let what = format!("{proto:?} {path}");
        let (app, ran) = one_allowed(path);

        // A 100, then the 200: allowed, by the 200.
        let got = rig.get(&format!("{path}?100-200")).await;
        assert_eq!(got.status, 200, "{what}: {got:?}");
        // A 103 that names a user, then a 200 that names none: allowed, as nobody.
        let got = rig.get(&format!("{path}?103-200")).await;
        assert_eq!(got.status, 200, "{what}: {got:?}");
        assert_eq!(reached(&rig), (2 * app, 2 * ran), "{what}");
        assert_eq!(
            users_seen(&rig),
            [""; 0],
            "{what}: a user from an interim response"
        );
        // A 100, then the 401: refused, by the 401.
        assert_denied(&rig, &format!("{path}?100-401"), 2).await;
        assert_eq!(reached(&rig), (2 * app, 2 * ran), "{what}");
        // The final answer's own header does reach the app: the check above can see one.
        let got = rig.get(&format!("{path}?named")).await;
        assert_eq!(got.status, 200, "{what}: {got:?}");
        assert_eq!(users_seen(&rig), ["ada"], "{what}");
        auth.assert_one_question_per_connection(4, &what);
    }
}

// No closed connection is left waiting on a port.

impl Sent {
    /// The client gives the request up before it is answered: an HTTP/1 client closes
    /// its connection, an HTTP/2 client resets the stream and keeps the connection.
    fn leave(self) -> Option<tokio::task::JoinHandle<Result<(), h2::Error>>> {
        match self {
            Sent::H1(_) => None,
            Sent::H2(response, conn) => {
                drop(response);
                Some(conn)
            }
        }
    }
}

/// [S] Regression caught: a question's connection is closed in the ordinary way, so
/// whenever anvil is the side that closes first (the auth service keeps connections
/// open, the question timed out, its client left) the connection's local port is held
/// for the TCP wait time, 30 to 60 s. Clients who are not logged in can then use up the
/// local ports towards the auth service, and every gated request is a 503. A question's
/// connection is reset instead: here answered, timed-out and abandoned questions, to a
/// plain and to a TLS auth service that never closes first, leave no socket waiting.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_question_leaves_no_socket_waiting() {
    for tls in [false, true] {
        for (proto, path) in WAYS {
            let what = format!("{proto:?} {path} tls={tls}");
            let (release, held) = hold();
            let script = move |_: usize, q: &Recorded| {
                let uri = q.header("x-forwarded-uri").unwrap_or_default();
                let mut steps = Vec::new();
                if uri.ends_with("?hold") {
                    steps.push(Step::Until(held.clone()));
                }
                steps.push(Step::Write(verdict(q).to_vec()));
                steps
            };
            let (auth, auth_keys) = if tls {
                let certs = tempfile::tempdir().unwrap();
                Ca::new().write_leaf(certs.path(), "up", &["a.test"]);
                let acceptor = tokio_rustls::TlsAcceptor::from(server_tls(certs.path(), None));
                let keys = "\n[upstreams.auth.tls]\nverify = false\n";
                (conn_upstream_on(Some(acceptor), script).await, keys)
            } else {
                (conn_upstream(script).await, "")
            };
            let opts = Opts {
                fa: "timeout = \"300ms\"".into(),
                auth_keys: auth_keys.into(),
                ..Opts::default()
            };
            let rig = rig(proto, auth.addr, &opts).await;
            let asked = |n: usize| {
                let auth = &auth;
                async move {
                    until("the question arrives", || auth.questions().len() == n).await;
                }
            };

            // Timed out: anvil gives the question up.
            rig.refused(&format!("{path}?hold"), 0, &["upstream_timeout"])
                .await;
            // The client leaves while the question is out.
            let left = rig.send(&format!("{path}?hold")).await;
            asked(2).await;
            let conn = left.leave();
            // anvil has dealt with the request: its line is written.
            rig.line(1).await;
            // Answered: allowed, then refused by the auth service.
            let got = rig.get(&format!("{path}?ok")).await;
            assert_eq!(got.status, 200, "{what}: {got:?}");
            assert_denied(&rig, path, 3).await;
            // Now the auth service answers the two it held, to nobody, and sees its
            // connections ended by anvil: it was never the first to close.
            release.send(true).unwrap();
            until("the auth service's connections end", || {
                auth.ended.load(Ordering::SeqCst) == 4
            })
            .await;
            assert_eq!(auth.accepted.load(Ordering::SeqCst), 4, "{what}");
            auth.assert_one_question_per_connection(4, &what);
            match time_wait(auth.addr.port()) {
                Some(waiting) => {
                    // The questions' own sockets: the pairs of the auth port and a port
                    // one of the four accepted connections came from. Any other socket
                    // waiting at this port number is a connection of a listener that had
                    // the number before (the system hands a freed port out again).
                    let peers = auth.peers.lock().unwrap().clone();
                    assert_eq!(peers.len(), 4, "{what}: {peers:?}");
                    let (ours, others): (Vec<_>, Vec<_>) =
                        waiting.into_iter().partition(|(local, remote)| {
                            peers.contains(local) || peers.contains(remote)
                        });
                    if !others.is_empty() {
                        eprintln!(
                            "{what}: not counted, sockets of an earlier listener on port {}: \
                             {others:?} (this one's connections came from {peers:?})",
                            auth.addr.port()
                        );
                    }
                    assert!(ours.is_empty(), "{what}: sockets in TIME_WAIT: {ours:?}");
                }
                // On Linux the table is `/proc/net/tcp`: a run that cannot read it has
                // checked nothing, and says so by failing.
                None if cfg!(target_os = "linux") => {
                    panic!("{what}: /proc/net/tcp cannot be read, so nothing was checked")
                }
                // macOS gives a test binary no TCP sockets to list. The port is printed
                // so that it can be looked up by hand (`netstat -an | grep TIME_WAIT`)
                // within the 30 s such a socket would wait.
                None => eprintln!(
                    "{what}: the socket table cannot be read here; not checked (auth port {})",
                    auth.addr.port()
                ),
            }
            if let Some(conn) = conn {
                conn.abort();
            }
        }
    }
}
