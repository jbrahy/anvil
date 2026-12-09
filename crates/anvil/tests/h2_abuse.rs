//! HTTP/2 abuse against a live anvil over TLS (ALPN h2). The `h2` client crate cannot send
//! these attacks (rapid resets, CONTINUATION floods, unread PING and SETTINGS floods, bad
//! field values), so each test writes raw frames. Every test pins what was observed and
//! names the regression that makes it fail. Certificates are generated at runtime.

mod common;

use anvil::AccessLog;
use common::*;
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

struct H2 {
    anvil: Anvil,
    up: Upstream,
    ca: Ca,
    _dir: tempfile::TempDir,
}

/// An HTTPS listener in front of `up`; certificate `a` (a.test) is the default.
/// `limits` is prepended (for `[global.limits]`).
async fn start_h2(up: Upstream, limits: &str) -> H2 {
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let global = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{limits}\n",
        certs.display()
    );
    // One client holds more requests than the default share (live limit / 8): the 0.5.0 limits.
    let cfg = config(up.addr, "10s", &global, "")
        .replace(
            "bind = [\"127.0.0.1:0\"]",
            "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
        )
        .replace(
            "timeout = \"10s\"",
            "timeout = \"10s\"\nadaptive_limit = false",
        );
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let tls = server_tls(&certs, Some("a"));
    let anvil = start_with_tls(&cfg, access, log, Some(tls)).await;
    H2 {
        anvil,
        up,
        ca,
        _dir: dir,
    }
}

async fn hello() -> Upstream {
    upstream(|_| ok("hello")).await
}

// ---- raw frames ----

const PREFACE: &[u8] = b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n";
const DATA: u8 = 0;
const HEADERS: u8 = 1;
const RST_STREAM: u8 = 3;
const SETTINGS: u8 = 4;
const PING: u8 = 6;
const GOAWAY: u8 = 7;
const CONTINUATION: u8 = 9;
const END_STREAM: u8 = 1;
const END_HEADERS: u8 = 4;

const PROTOCOL_ERROR: u32 = 1;
const REFUSED_STREAM: u32 = 7;
const CANCEL: u32 = 8;
const ENHANCE_YOUR_CALM: u32 = 11;

fn frame(ty: u8, flags: u8, stream: u32, payload: &[u8]) -> Vec<u8> {
    let len = u32::try_from(payload.len()).unwrap().to_be_bytes();
    let mut f = vec![len[1], len[2], len[3], ty, flags];
    f.extend_from_slice(&stream.to_be_bytes());
    f.extend_from_slice(payload);
    f
}

/// An HPACK string literal (no Huffman), with the 7-bit length prefix.
fn hpack_str(s: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    if s.len() < 127 {
        v.push(u8::try_from(s.len()).unwrap());
    } else {
        v.push(0x7f);
        let mut rest = s.len() - 127;
        while rest >= 128 {
            v.push(u8::try_from(rest % 128).unwrap() | 0x80);
            rest /= 128;
        }
        v.push(u8::try_from(rest).unwrap());
    }
    v.extend_from_slice(s);
    v
}

/// A header block for a GET (or POST) of https://a.test/`path` with `extra` fields. Each
/// is a literal without indexing, so no HPACK state is needed.
fn block(post: bool, path: &str, extra: &[(&[u8], &[u8])]) -> Vec<u8> {
    // :method GET (2) or POST (3), :scheme https (7).
    let mut b = vec![if post { 0x83 } else { 0x82 }, 0x87];
    // :path as a literal with the static name 4.
    b.push(0x04);
    b.extend(hpack_str(path.as_bytes()));
    // :authority (static name 1).
    b.push(0x01);
    b.extend(hpack_str(b"a.test"));
    for (n, v) in extra {
        b.push(0x00);
        b.extend(hpack_str(n));
        b.extend(hpack_str(v));
    }
    b
}

/// A complete GET: END_STREAM and END_HEADERS.
fn get(stream: u32, path: &str, extra: &[(&[u8], &[u8])]) -> Vec<u8> {
    frame(
        HEADERS,
        END_STREAM | END_HEADERS,
        stream,
        &block(false, path, extra),
    )
}

/// The `:status` of a response block. anvil answers 200 and 400 with indexed statics
/// (0x88, 0x8c); h2 itself answers an oversized head with a literal 431.
fn status(block: &[u8]) -> u16 {
    match block {
        [0x88, ..] => 200,
        [0x8c, ..] => 400,
        [0x48, 0x83, 0x69, 0x90, 0xff, ..] => 431,
        other => panic!("unknown status block {other:02x?}"),
    }
}

#[derive(Debug, PartialEq, Clone, Copy)]
enum Ev {
    /// A response HEADERS frame and its `:status`.
    Headers(u32, u16),
    Reset(u32, u32),
    GoAway(u32),
    Other(u8),
    Closed,
}

struct Raw {
    s: tokio_rustls::client::TlsStream<tokio::net::TcpStream>,
}

impl Raw {
    async fn open(t: &H2) -> Raw {
        let c = tls_connect(t.anvil.addr, t.ca.client_config(&[b"h2"]), "a.test")
            .await
            .unwrap();
        assert_eq!(c.stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
        let mut raw = Raw { s: c.stream };
        let mut hello = PREFACE.to_vec();
        hello.extend(frame(SETTINGS, 0, 0, &[]));
        raw.s.write_all(&hello).await.unwrap();
        raw
    }

    /// Write errors are ignored: the server may already have closed (the outcome read
    /// that follows says so).
    async fn send(&mut self, bytes: &[u8]) {
        let _ = self.s.write_all(bytes).await;
    }

    /// The next frame, or `None` if nothing arrived within `wait`. SETTINGS and PING are
    /// acknowledged on the way.
    async fn try_next(&mut self, wait: Duration) -> Option<Ev> {
        let mut head = [0u8; 9];
        match tokio::time::timeout(wait, self.s.read_exact(&mut head)).await {
            Ok(Ok(_)) => {}
            Ok(Err(_)) => return Some(Ev::Closed),
            Err(_) => return None,
        }
        let len = u32::from_be_bytes([0, head[0], head[1], head[2]]) as usize;
        let (ty, flags) = (head[3], head[4]);
        let stream = u32::from_be_bytes([head[5], head[6], head[7], head[8]]) & 0x7fff_ffff;
        let mut p = vec![0u8; len];
        if self.s.read_exact(&mut p).await.is_err() {
            return Some(Ev::Closed);
        }
        let word = |i: usize| u32::from_be_bytes([p[i], p[i + 1], p[i + 2], p[i + 3]]);
        Some(match ty {
            SETTINGS if flags & 1 == 0 => {
                self.send(&frame(SETTINGS, 1, 0, &[])).await;
                Ev::Other(SETTINGS)
            }
            PING if flags & 1 == 0 => {
                self.send(&frame(PING, 1, 0, &p)).await;
                Ev::Other(PING)
            }
            HEADERS => Ev::Headers(stream, status(&p)),
            RST_STREAM => Ev::Reset(stream, word(0)),
            GOAWAY => Ev::GoAway(word(4)),
            other => Ev::Other(other),
        })
    }

    /// The first HEADERS or RST_STREAM for `stream`, or a GOAWAY / close.
    async fn outcome(&mut self, stream: u32) -> Ev {
        loop {
            match self.try_next(WAIT).await.expect("a frame within WAIT") {
                e @ (Ev::Headers(s, _) | Ev::Reset(s, _)) if s == stream => return e,
                e @ (Ev::GoAway(_) | Ev::Closed) => return e,
                _ => {}
            }
        }
    }

    /// Reads until the connection closes (or `wait` passes); returns the GOAWAY code seen
    /// and whether it closed.
    async fn until_closed(&mut self, wait: Duration) -> (Option<u32>, bool) {
        let end = Instant::now() + wait;
        let mut goaway = None;
        while let Some(left) = end.checked_duration_since(Instant::now()) {
            match self.try_next(left).await {
                Some(Ev::GoAway(c)) => goaway = goaway.or(Some(c)),
                Some(Ev::Closed) => return (goaway, true),
                Some(_) => {}
                None => break,
            }
        }
        (goaway, false)
    }
}

/// A fresh connection answers a GET with 200: anvil still serves after the abuse.
async fn still_serves(t: &H2) {
    let mut raw = Raw::open(t).await;
    raw.send(&get(1, "/ok", &[])).await;
    assert_eq!(raw.outcome(1).await, Ev::Headers(1, 200));
}

/// An upstream that holds each request for `hold` before answering, so streams stay open.
async fn slow_upstream(hold: Duration) -> Upstream {
    upstream(move |_| {
        vec![
            Step::Sleep(hold),
            Step::Write(b"HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec()),
        ]
    })
    .await
}

// ---- tests ----

/// Rapid Reset (CVE-2023-44487). 300 HEADERS+RST_STREAM pairs go out in one write, faster
/// than the connection hands streams to the service, so far more than
/// `max_pending_accept_reset_streams` (20) resets are pending: GOAWAY ENHANCE_YOUR_CALM, then
/// the connection closes. The burst is one TLS write and the h2 connection reads it whole
/// before the service runs, which is what makes this deterministic (20 runs in a row
/// passed while it was written). The slow upstream means anything that did get accepted
/// would still be open and visible. Nothing reaches the upstream: every stream was reset
/// before it was accepted. Regression caught: `MAX_PENDING_ACCEPT_RESET_STREAMS` raised
/// past the burst (shown with 100_000: no GOAWAY, the connection stays open), or h2/hyper
/// dropping the budget.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn rapid_reset_goaway() {
    let t = start_h2(slow_upstream(Duration::from_secs(2)).await, "").await;
    let mut raw = Raw::open(&t).await;
    let mut burst = Vec::new();
    for i in 0..300u32 {
        let id = 2 * i + 1;
        burst.extend(get(id, "/r", &[]));
        burst.extend(frame(RST_STREAM, 0, id, &CANCEL.to_be_bytes()));
    }
    raw.send(&burst).await;
    let (goaway, closed) = raw.until_closed(WAIT).await;
    assert_eq!(goaway, Some(ENHANCE_YOUR_CALM));
    assert!(closed);
    t.up.settle().await;
    assert!(
        t.up.seen().is_empty(),
        "a reset stream reached the upstream"
    );
    still_serves(&t).await;
}

/// A header list over `max_header_list_size` (here `max_header_bytes` = 1024; the check
/// counts 32 bytes per field on top of the bytes). h2 answers 431 on that stream before
/// anvil sees the request; the connection stays up and a request under the limit is served.
/// The upstream sees only the request under the limit. Regression caught: the setting not
/// applied (shown by raising `max_header_bytes` to 1_000_000: the 2000 byte value is
/// proxied and answered 200), or `max_header_bytes` no longer feeding it.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn header_list_over_limit_rejected() {
    let t = start_h2(hello().await, "[global.limits]\nmax_header_bytes = 1024\n").await;
    let mut raw = Raw::open(&t).await;
    raw.send(&get(1, "/over", &[(b"x-big", &[b'a'; 2000])]))
        .await;
    assert_eq!(raw.outcome(1).await, Ev::Headers(1, 431));
    raw.send(&get(3, "/under", &[(b"x-big", &[b'a'; 400])]))
        .await;
    assert_eq!(raw.outcome(3).await, Ev::Headers(3, 200));
    let seen = t.up.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].request_line(), "GET /under HTTP/1.1");
}

/// A HEADERS frame without END_HEADERS followed by CONTINUATION frames that never end it
/// (CVE-2024-27316 class). h2 counts the frames against a budget derived from
/// `max_header_list_size` and `max_frame_size`: GOAWAY ENHANCE_YOUR_CALM and close, after
/// 50 frames of 16 KiB (800 KiB, so the connection never buffers that much). Empty
/// CONTINUATION frames, which a size budget would not notice, are cut the same way. Nothing
/// reaches the upstream. Regression caught: the CONTINUATION budget removed (an h2 upgrade
/// that stops deriving it, or `max_header_bytes` raised: shown with 1_000_000, where the
/// 16 KiB flood ends in GOAWAY PROTOCOL_ERROR instead of ENHANCE_YOUR_CALM; the empty-frame
/// case was not mutated, its sensitivity rests on reasoning about the same budget).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn continuation_flood_closed() {
    let t = start_h2(hello().await, "").await;
    for frames in [
        vec![frame(CONTINUATION, 0, 1, &[0u8; 16384]); 50],
        vec![frame(CONTINUATION, 0, 1, &[]); 20_000],
    ] {
        let mut raw = Raw::open(&t).await;
        let mut b = frame(HEADERS, END_STREAM, 1, &block(false, "/c", &[]));
        for f in frames {
            b.extend(f);
        }
        raw.send(&b).await;
        let (goaway, closed) = raw.until_closed(WAIT).await;
        assert_eq!(goaway, Some(ENHANCE_YOUR_CALM));
        assert!(closed);
    }
    assert!(t.up.seen().is_empty());
    still_serves(&t).await;
}

/// The most `flood` writes. Well above any loopback socket buffering (a few MB on macOS,
/// up to about 10 MB on Linux), so reaching it means the server never stopped reading.
const FLOOD_CAP_BYTES: usize = 64 * 1024 * 1024;

/// Writes `one` over and over without ever reading, until the server stops taking bytes
/// (a write blocked for a second) or `FLOOD_CAP_BYTES` went out. Returns the bytes taken.
async fn flood(raw: &mut Raw, one: &[u8]) -> usize {
    let chunk = one.repeat(1000);
    let mut sent = 0;
    while sent < FLOOD_CAP_BYTES {
        match tokio::time::timeout(Duration::from_secs(1), raw.s.write_all(&chunk)).await {
            Ok(Ok(())) => sent += chunk.len(),
            _ => break,
        }
    }
    sent
}

/// What a flood that is never read leaves: the server stopped reading (our writes
/// blocked) long before `FLOOD_CAP_BYTES`, the connection is then dropped within two idle
/// periods (idle_timeout = 2s here, so 4s plus slack; GOAWAY cannot be written to a peer that
/// is not reading, so only the close is seen), and a new connection is served.
async fn unread_flood_is_bounded(ty: u8, payload: &[u8]) {
    let t = start_h2(hello().await, "[global.limits]\nidle_timeout = \"2s\"\n").await;
    let mut raw = Raw::open(&t).await;
    let start = Instant::now();
    let sent = flood(&mut raw, &frame(ty, 0, 0, payload)).await;
    eprintln!("unread flood: the server took {sent} bytes before blocking");
    assert!(
        sent < FLOOD_CAP_BYTES,
        "the server read {sent} bytes without ever being read from"
    );
    tokio::time::sleep(Duration::from_secs(6)).await;
    let (_, closed) = raw.until_closed(Duration::from_secs(10)).await;
    assert!(closed, "the flooded connection is still open");
    assert!(start.elapsed() < Duration::from_secs(20));
    still_serves(&t).await;
}

/// PING flood without reading. Observed: anvil answers each PING until its output
/// backs up, then stops reading (h2 holds one pending PONG), so a flooder that never reads
/// blocks its own writes after roughly 100k to 150k frames (about 2 MB, the socket buffers;
/// the figure is specific to macOS loopback)
/// and holds no more server memory than that. The connection has no stream, so it is
/// dropped after two `idle_timeout` periods. Regression caught: unbounded buffering of PONGs
/// or of unread input (the writes would never block), or the idle drop failing on a
/// connection whose peer is not reading (shown with idle_timeout = 60s: still open).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn ping_flood_bounded() {
    unread_flood_is_bounded(PING, &[0u8; 8]).await;
}

/// SETTINGS flood without reading: same bound as the PING flood (each SETTINGS is
/// acknowledged, the acknowledgements back up in the socket, anvil stops reading, the idle
/// connection is dropped). Regression caught: an unbounded queue of SETTINGS
/// acknowledgements, or the idle drop failing for this connection. The idle-drop mutation
/// (idle_timeout = 60s) was run for the PING test only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn settings_flood_bounded() {
    unread_flood_is_bounded(SETTINGS, &[]).await;
}

/// Connection-specific fields and bad values never reach the upstream. h2 refuses them
/// before anvil sees the request: `connection`, `keep-alive`, `proxy-connection`,
/// `transfer-encoding`, `upgrade` and `te: gzip` reset the stream with PROTOCOL_ERROR; a
/// value holding CR, LF or NUL is a connection error (GOAWAY PROTOCOL_ERROR). A `host`
/// that differs from `:authority` gets anvil's own 400 (anvil-message). Each case uses its
/// own connection, and the one clean request at the end proves the upstream is reachable.
/// Regression caught: any of these answered 200 or seen by the upstream (anvil's checks in
/// `validate_h2_request` are the second line, covered by its unit tests).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_forbidden_headers_never_forwarded() {
    let t = start_h2(hello().await, "").await;
    let reset = Ev::Reset(1, PROTOCOL_ERROR);
    let cases: [(&str, &[u8], &[u8], Ev); 10] = [
        ("connection", b"connection", b"close", reset),
        ("keep-alive", b"keep-alive", b"timeout=5", reset),
        (
            "proxy-connection",
            b"proxy-connection",
            b"keep-alive",
            reset,
        ),
        ("transfer-encoding", b"transfer-encoding", b"chunked", reset),
        ("upgrade", b"upgrade", b"websocket", reset),
        ("te gzip", b"te", b"gzip", reset),
        ("CR", b"x-a", b"a\rb", Ev::GoAway(PROTOCOL_ERROR)),
        ("LF", b"x-a", b"a\nb", Ev::GoAway(PROTOCOL_ERROR)),
        ("NUL", b"x-a", b"a\0b", Ev::GoAway(PROTOCOL_ERROR)),
        ("host differs", b"host", b"b.test", Ev::Headers(1, 400)),
    ];
    for (name, n, v, want) in cases {
        let mut raw = Raw::open(&t).await;
        raw.send(&get(1, "/f", &[(n, v)])).await;
        assert_eq!(raw.outcome(1).await, want, "{name}");
    }
    assert!(
        t.up.seen().is_empty(),
        "a forbidden field reached the upstream"
    );
    still_serves(&t).await;
    assert_eq!(t.up.seen().len(), 1);
}

/// A declared Content-Length that differs from the DATA total, short (10 declared, 5 sent)
/// and long (3 declared, 5 sent). h2 resets the stream with PROTOCOL_ERROR; no request
/// reaches the upstream (nothing recorded, nothing aborted). Regression caught: the length
/// check lost, so a mismatched body is forwarded (a smuggling primitive towards an HTTP/1
/// upstream).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_content_length_mismatch() {
    let t = start_h2(hello().await, "").await;
    for (declared, sent) in [("10", 5usize), ("3", 5)] {
        let mut raw = Raw::open(&t).await;
        let h = block(true, "/cl", &[(b"content-length", declared.as_bytes())]);
        raw.send(&frame(HEADERS, END_HEADERS, 1, &h)).await;
        raw.send(&frame(DATA, END_STREAM, 1, &vec![b'x'; sent]))
            .await;
        assert_eq!(raw.outcome(1).await, Ev::Reset(1, PROTOCOL_ERROR));
    }
    t.up.settle().await;
    assert!(t.up.seen().is_empty());
    assert_eq!(t.up.aborted(), 0);
    still_serves(&t).await;
}

/// 101 streams opened with the first 100 held open by a slow upstream: stream 201 (the
/// 101st) is refused with RST_STREAM REFUSED_STREAM, and the upstream saw 100 requests,
/// never that one. Regression caught: `MAX_CONCURRENT_STREAMS` raised or not applied (shown
/// with 1000: the 101st is proxied).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_streams_capped() {
    let t = start_h2(slow_upstream(Duration::from_secs(2)).await, "").await;
    let mut raw = Raw::open(&t).await;
    let mut b = Vec::new();
    for i in 0..101u32 {
        b.extend(get(2 * i + 1, &format!("/s{i}"), &[]));
    }
    raw.send(&b).await;
    assert_eq!(raw.outcome(201).await, Ev::Reset(201, REFUSED_STREAM));
    tokio::time::sleep(Duration::from_millis(500)).await;
    let seen = t.up.seen();
    assert_eq!(seen.len(), 100);
    assert!(seen.iter().all(|r| !r.request_line().contains("/s100")));
}

/// A flooder that reads every reply. With no stream open the idle rule closes it whether or not it
/// reads: observed, GOAWAY NO_ERROR (graceful shutdown) after one `idle_timeout` (2s here)
/// and the close right behind it; a peer that does not read needs the second period. Not bounded: a connection that keeps one stream
/// open (or sends one cheap GET per idle period) is never idle; its cost is symmetric (one
/// PONG per PING, no amplification) but its lifetime is unbounded (see the 1c follow-ups).
/// Regression caught: the idle rule no longer applying to a connection busy with control
/// frames only.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn read_flood_idle_closed() {
    let t = start_h2(hello().await, "[global.limits]\nidle_timeout = \"2s\"\n").await;
    let mut raw = Raw::open(&t).await;
    let ping = frame(PING, 0, 0, &[0u8; 8]);
    let start = Instant::now();
    let mut goaway = None;
    let mut closed = false;
    while start.elapsed() < Duration::from_secs(10) && !closed {
        raw.send(&ping.repeat(50)).await;
        while let Some(ev) = raw.try_next(Duration::from_millis(20)).await {
            match ev {
                Ev::GoAway(c) => goaway = goaway.or(Some(c)),
                Ev::Closed => {
                    closed = true;
                    break;
                }
                _ => {}
            }
        }
    }
    assert!(closed, "a reading flooder was never closed");
    assert_eq!(goaway, Some(0));
    assert!(
        start.elapsed() >= Duration::from_millis(1500),
        "{:?}",
        start.elapsed()
    );
    still_serves(&t).await;
}

/// The size of each upstream write.
const UPSTREAM_WRITE: usize = 16_384;
const WINDOW_UPDATE: u8 = 8;
const MAX_WINDOW: u32 = 0x7fff_ffff;

/// An upstream that answers every request with a 16 MiB body written in 16 KiB pieces, and
/// adds to `sent` each piece its socket accepted (a sanity count only).
async fn streaming_upstream(sent: std::sync::Arc<std::sync::atomic::AtomicUsize>) -> Upstream {
    use std::sync::atomic::Ordering;
    const BODY: usize = 16 * 1024 * 1024;
    const PIECE: usize = UPSTREAM_WRITE;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let Ok((mut s, _)) = listener.accept().await else {
                return;
            };
            let sent = sent.clone();
            tokio::spawn(async move {
                let mut got = Vec::new();
                let mut buf = [0u8; 4096];
                while !got.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut buf).await {
                        Ok(n) if n > 0 => got.extend_from_slice(&buf[..n]),
                        _ => return,
                    }
                }
                let head = format!("HTTP/1.1 200 OK\r\nContent-Length: {BODY}\r\n\r\n");
                if s.write_all(head.as_bytes()).await.is_err() {
                    return;
                }
                let piece = vec![b'x'; PIECE];
                for _ in 0..BODY / PIECE {
                    if s.write_all(&piece).await.is_err() {
                        return;
                    }
                    sent.fetch_add(PIECE, Ordering::SeqCst);
                }
            });
        }
    });
    Upstream {
        addr,
        seen: Default::default(),
        aborted: Default::default(),
        live: Default::default(),
    }
}

/// One HTTP/2 connection must not be able to pin much memory. The client grants the
/// largest stream and connection windows, opens 100 GETs (MAX_CONCURRENT_STREAMS) against
/// an upstream streaming 16 MiB each, and never reads from TCP.
///
/// The observable is in process, with no upstream socket noise: the response body counts
/// the bytes it hands to hyper into each stream's access log line (`bytes`), and hyper
/// stops polling the body once `max_send_buf_size` is buffered for the stream. With
/// `body_timeout` = 1s the write watchdog cuts each stuck stream and writes its line.
/// The sum over the 100 streams is then 100 x `max_send_buf_size` plus what the one client
/// TLS socket and the h2 codec absorbed before blocking (`SLACK`, shared by all streams).
/// A per-stream limit does not work: the streams that fed the socket first hold more.
///
/// Catches: a larger `max_send_buf_size`. The sum cannot fall below
/// 100 x `max_send_buf_size` on any platform (every stream fills its buffer), so 409_600
/// gives at least 40.96 MB against a limit of about 32 MB. Does not catch values below
/// 65_536 (their sum stays inside `SLACK`). `SLACK` is a pinned allowance for one socket
/// pair's buffers; it was sized from macOS runs (about 14 MB total with 65_536, 92 to
/// 97 MB with 409_600), and a platform whose single-connection buffers exceed it would
/// fail the 65_536 case.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn h2_send_buffer_bounded() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    const N: u32 = 100;
    const MAX_SEND_BUF_SIZE: u64 = 65_536;
    const SLACK: u64 = 24 * 1024 * 1024;
    let sent = std::sync::Arc::new(AtomicUsize::new(0));
    let t = start_h2(
        streaming_upstream(sent.clone()).await,
        "[global.limits]\nbody_timeout = \"1s\"\n",
    )
    .await;
    let mut raw = Raw::open(&t).await;
    let mut b = frame(SETTINGS, 0, 0, &[0, 4, 0x7f, 0xff, 0xff, 0xff]);
    b.extend(frame(
        WINDOW_UPDATE,
        0,
        0,
        &(MAX_WINDOW - 65_535).to_be_bytes(),
    ));
    for i in 0..N {
        b.extend(get(2 * i + 1, &format!("/big{i}"), &[]));
    }
    raw.send(&b).await;
    let lines = t.anvil.log.lines(N as usize).await;
    let bytes: Vec<u64> = lines
        .iter()
        .filter(|l| l["term"] == "timeout")
        .map(|l| l["bytes"].as_u64().unwrap())
        .collect();
    let sum: u64 = bytes.iter().sum();
    let limit = u64::from(N) * MAX_SEND_BUF_SIZE + SLACK;
    eprintln!(
        "h2_send_buffer_bounded: {} cut streams, max {}, sum {sum}, limit {limit}",
        bytes.len(),
        bytes.iter().max().unwrap_or(&0)
    );
    assert!(
        sent.load(Ordering::SeqCst) > 0,
        "no stream reached the upstream"
    );
    assert_eq!(
        bytes.len(),
        N as usize,
        "every stream is cut by the watchdog"
    );
    assert!(
        sum <= limit,
        "the streams took {sum} bytes from the upstream before hyper stopped polling \
         (limit {limit})"
    );
}
