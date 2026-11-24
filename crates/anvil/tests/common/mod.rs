//! Shared helpers for end-to-end tests: a scripted recording upstream, a config writer
//! that starts `serve` on an ephemeral loopback port, and a raw TCP client.
#![allow(dead_code)]

use anvil::{AccessLog, serve};
use anvil_policy::Policy;
use anvil_proxy::Upstreams;
use std::io::Write;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// Upper bound for any single wait in a test.
pub const WAIT: Duration = Duration::from_secs(5);

/// Buffered reader over a socket with just enough HTTP/1 parsing for tests.
pub struct Reader {
    pub stream: TcpStream,
    buf: Vec<u8>,
}

impl Reader {
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            buf: Vec::new(),
        }
    }

    /// Reads more bytes; false on EOF or error.
    async fn fill(&mut self) -> bool {
        let mut tmp = [0u8; 4096];
        match self.stream.read(&mut tmp).await {
            Ok(0) | Err(_) => false,
            Ok(n) => {
                self.buf.extend_from_slice(&tmp[..n]);
                true
            }
        }
    }

    /// The head up to and including the blank line, or None on EOF first.
    pub async fn read_head(&mut self) -> Option<String> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n\r\n") {
                let head: Vec<u8> = self.buf.drain(..i + 4).collect();
                return Some(String::from_utf8_lossy(&head).into_owned());
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    pub async fn read_exact(&mut self, n: usize) -> Option<Vec<u8>> {
        while self.buf.len() < n {
            if !self.fill().await {
                return None;
            }
        }
        Some(self.buf.drain(..n).collect())
    }

    async fn read_line(&mut self) -> Option<String> {
        loop {
            if let Some(i) = find(&self.buf, b"\r\n") {
                let line: Vec<u8> = self.buf.drain(..i + 2).collect();
                return Some(String::from_utf8_lossy(&line[..i]).into_owned());
            }
            if !self.fill().await {
                return None;
            }
        }
    }

    /// Reads a body framed by `head`: chunked (decoded), Content-Length, or none.
    pub async fn read_body(&mut self, head: &str) -> Option<Vec<u8>> {
        if header(head, "transfer-encoding").is_some_and(|v| v.eq_ignore_ascii_case("chunked")) {
            let mut body = Vec::new();
            loop {
                let line = self.read_line().await?;
                let size = usize::from_str_radix(line.trim(), 16).ok()?;
                if size == 0 {
                    self.read_line().await?;
                    return Some(body);
                }
                body.extend(self.read_exact(size).await?);
                self.read_line().await?;
            }
        }
        match header(head, "content-length") {
            Some(n) => self.read_exact(n.parse().ok()?).await,
            None => Some(Vec::new()),
        }
    }

    /// Everything until EOF or `WAIT`, including bytes already buffered, and whether EOF
    /// (or a read error such as a reset) was reached before `WAIT` ran out.
    pub async fn read_until_close(&mut self) -> (Vec<u8>, bool) {
        let eof = tokio::time::timeout(WAIT, async { while self.fill().await {} })
            .await
            .is_ok();
        (std::mem::take(&mut self.buf), eof)
    }

    /// Like `read_until_close`, but only the bytes.
    pub async fn read_to_end(&mut self) -> Vec<u8> {
        self.read_until_close().await.0
    }

    /// True when the peer closed the connection within `WAIT` with no further bytes.
    /// A connection still open after `WAIT` is not closed.
    pub async fn closed(&mut self) -> bool {
        let (rest, eof) = self.read_until_close().await;
        eof && rest.is_empty()
    }
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

/// Case-insensitive lookup of the first header `name` in a raw head.
pub fn header(head: &str, name: &str) -> Option<String> {
    head.split("\r\n").skip(1).find_map(|line| {
        let (n, v) = line.split_once(':')?;
        n.trim()
            .eq_ignore_ascii_case(name)
            .then(|| v.trim().to_owned())
    })
}

/// One request as the fake upstream saw it.
#[derive(Clone, Debug)]
pub struct Recorded {
    pub head: String,
    pub body: Vec<u8>,
}

impl Recorded {
    pub fn header(&self, name: &str) -> Option<String> {
        header(&self.head, name)
    }

    pub fn request_line(&self) -> &str {
        self.head.split("\r\n").next().unwrap_or("")
    }
}

/// What the fake upstream does for one request.
pub enum Step {
    Write(Vec<u8>),
    Sleep(Duration),
    Close,
}

/// A 200 with a Content-Length body.
pub fn ok(body: &str) -> Vec<Step> {
    vec![Step::Write(
        format!(
            "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
            body.len()
        )
        .into_bytes(),
    )]
}

pub struct Upstream {
    pub addr: SocketAddr,
    pub seen: Arc<Mutex<Vec<Recorded>>>,
    /// Requests whose head arrived but whose body was cut off before it completed.
    pub aborted: Arc<Mutex<usize>>,
}

impl Upstream {
    /// Waits briefly so a late upstream log cannot slip past a following assertion.
    pub async fn settle(&self) {
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    pub fn aborted(&self) -> usize {
        *self.aborted.lock().unwrap()
    }

    pub fn seen(&self) -> Vec<Recorded> {
        self.seen.lock().unwrap().clone()
    }
}

/// A recording upstream that reads each whole request, then runs `reply`'s steps.
pub async fn upstream<F>(reply: F) -> Upstream
where
    F: Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
{
    upstream_with(true, reply).await
}

/// Like `upstream`, but with `read_body: false` it answers right after the head.
pub async fn upstream_with<F>(read_body: bool, reply: F) -> Upstream
where
    F: Fn(&Recorded) -> Vec<Step> + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let reply = Arc::new(reply);
    let rec = seen.clone();
    let aborted = Arc::new(Mutex::new(0usize));
    let ab = aborted.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let reply = reply.clone();
            let rec = rec.clone();
            let ab = ab.clone();
            tokio::spawn(async move {
                let mut r = Reader::new(stream);
                'conn: while let Some(head) = r.read_head().await {
                    let body = if read_body {
                        match r.read_body(&head).await {
                            Some(b) => b,
                            None => {
                                *ab.lock().unwrap() += 1;
                                return;
                            }
                        }
                    } else {
                        Vec::new()
                    };
                    let req = Recorded { head, body };
                    rec.lock().unwrap().push(req.clone());
                    for step in reply(&req) {
                        match step {
                            Step::Write(b) => {
                                if r.stream.write_all(&b).await.is_err() {
                                    return;
                                }
                            }
                            Step::Sleep(d) => tokio::time::sleep(d).await,
                            Step::Close => break 'conn,
                        }
                    }
                }
            });
        }
    });
    Upstream {
        addr,
        seen,
        aborted,
    }
}

/// A loopback address with nothing listening on it.
pub async fn closed_port() -> SocketAddr {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    l.local_addr().unwrap()
}

/// Shared in-memory sink for the access log.
#[derive(Clone, Default)]
pub struct LogBuf(Arc<Mutex<Vec<u8>>>);

impl Write for LogBuf {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl LogBuf {
    pub fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }

    /// Waits until at least `n` lines are logged, then parses every line.
    pub async fn lines(&self, n: usize) -> Vec<serde_json::Value> {
        let deadline = tokio::time::Instant::now() + WAIT;
        loop {
            let text = self.text();
            if text.lines().count() >= n || tokio::time::Instant::now() >= deadline {
                return text
                    .lines()
                    .map(|l| serde_json::from_str(l).unwrap())
                    .collect();
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }
}

/// A running server on an ephemeral loopback port.
pub struct Anvil {
    pub addr: SocketAddr,
    pub log: LogBuf,
    pub access: AccessLog,
    _dir: tempfile::TempDir,
}

impl Anvil {
    pub async fn connect(&self) -> Reader {
        Reader::new(TcpStream::connect(self.addr).await.unwrap())
    }

    /// Sends `req` on a new connection and reads one response.
    pub async fn roundtrip(&self, req: &str) -> Response {
        let mut c = self.connect().await;
        c.stream.write_all(req.as_bytes()).await.unwrap();
        read_response(&mut c, false).await.expect("a response")
    }
}

#[derive(Debug)]
pub struct Response {
    pub head: String,
    pub status: u16,
    pub body: Vec<u8>,
}

impl Response {
    pub fn header(&self, name: &str) -> Option<String> {
        header(&self.head, name)
    }
}

/// Reads one response; `head_req` means the request was HEAD (no body follows).
pub async fn read_response(r: &mut Reader, head_req: bool) -> Option<Response> {
    let head = tokio::time::timeout(WAIT, r.read_head()).await.ok()??;
    let status = head.get(9..12)?.parse().ok()?;
    let body = if head_req || status == 204 || status == 304 || status / 100 == 1 {
        Vec::new()
    } else {
        tokio::time::timeout(WAIT, r.read_body(&head))
            .await
            .ok()??
    };
    Some(Response { head, status, body })
}

/// Writes `config` to a temp dir, compiles it and serves every listener on 127.0.0.1:0.
/// Tests use a single listener; its address is `addr`.
pub async fn start(config: &str) -> Anvil {
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    start_with(config, access, log).await
}

/// Like `start`, but with a caller-built access log. `log` is what `Anvil::log` reads.
pub async fn start_with(config: &str, access: AccessLog, log: LogBuf) -> Anvil {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, config).unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|d| panic!("{d:?}"));
    let policy = Policy::compile(&loaded).unwrap_or_else(|d| panic!("{d:?}"));
    let upstreams = Arc::new(Upstreams::from_config(policy.upstreams()));
    let mut listeners = Vec::new();
    for l in &loaded.config.listeners {
        listeners.push((
            l.name.clone(),
            TcpListener::bind("127.0.0.1:0").await.unwrap(),
        ));
    }
    let addr = listeners[0].1.local_addr().unwrap();
    tokio::spawn(serve(
        Arc::new(policy),
        upstreams,
        listeners,
        access.clone(),
    ));
    Anvil {
        addr,
        log,
        access,
        _dir: dir,
    }
}

/// A config with upstream `app` (at `up`, with `timeout`), site `app` as the default site of
/// listener `http`, then `extra` appended (listener rules or response ops), and `global`
/// prepended (for `[global.limits]`).
pub fn config(up: SocketAddr, timeout: &str, global: &str, extra: &str) -> String {
    format!(
        r#"{global}
[upstreams.app]
servers = ["{up}"]
timeout = "{timeout}"

[sites.app]
upstream = "app"

[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"
{extra}
"#
    )
}
