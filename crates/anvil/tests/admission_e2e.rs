//! Live connection admission end to end: a client connection is admitted only while the
//! process has descriptor and memory headroom. Its own test binary, because the count of
//! held sockets is process-wide; the tests here take one lock for their whole body.

mod common;

use anvil_capacity::{Capacity, MemorySource, sockets_held};
use common::*;
use std::io::Write;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

/// One test at a time: they all read and move the process-wide count.
static SERIAL: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

/// Everything logged through `tracing` in this binary.
static TRACED: Mutex<Vec<u8>> = Mutex::new(Vec::new());

struct Traced;

impl Write for Traced {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        TRACED
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn traced() -> String {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_writer(|| Traced)
            .with_ansi(false)
            .init();
    });
    String::from_utf8_lossy(&TRACED.lock().unwrap_or_else(|p| p.into_inner())).into_owned()
}

/// The count once it has not moved for 200 ms (connections of an earlier test may still
/// be closing).
async fn settled() -> usize {
    let deadline = Instant::now() + WAIT;
    let mut last = sockets_held();
    loop {
        tokio::time::sleep(Duration::from_millis(200)).await;
        let now = sockets_held();
        if now == last || Instant::now() >= deadline {
            return now;
        }
        last = now;
    }
}

/// Waits until the count is `want`; false if it is not within `bound`.
async fn held_becomes(want: usize, bound: Duration) -> bool {
    let deadline = Instant::now() + bound;
    loop {
        if sockets_held() == want {
            return true;
        }
        if Instant::now() >= deadline {
            return false;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// True when the server closes `c` with no bytes within a second.
async fn refused(c: &mut TcpStream) -> bool {
    let mut buf = [0u8; 64];
    match tokio::time::timeout(Duration::from_secs(1), c.read(&mut buf)).await {
        Ok(Ok(0) | Err(_)) => true,
        Ok(Ok(_)) | Err(_) => false,
    }
}

const LIMITS: &str = "[global.limits]\nheader_timeout = \"60s\"\n";
const GET: &str = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// Regression caught: the accept loop ignores the descriptor headroom (a fourth idle
/// connection is served), or a closed connection never gives its descriptor back.
#[tokio::test]
async fn descriptor_headroom_refuses_then_recovers() {
    let _serial = SERIAL.lock().await;
    let up = upstream(|_| ok("hello")).await;
    let a = start(&config(up.addr, "5s", LIMITS, "")).await;
    let base = settled().await;
    assert!(base < 500, "the reserve must stay 64: {base} held");
    // Admit while held + 2 <= base + 4: three connections.
    a.reload.set_capacity(Arc::new(Capacity::new(
        Some(base + 68),
        MemorySource::none(),
    )));
    let mut open = Vec::new();
    for k in 1..=3 {
        open.push(TcpStream::connect(a.addr).await.unwrap());
        assert!(
            held_becomes(base + k, WAIT).await,
            "connection {k} not admitted: {} held",
            sockets_held()
        );
    }
    let mut fourth = TcpStream::connect(a.addr).await.unwrap();
    assert!(refused(&mut fourth).await, "a fourth connection was served");
    assert_eq!(sockets_held(), base + 3);
    // One closes: its place is free again.
    drop(open.pop());
    assert!(held_becomes(base + 2, WAIT).await, "the close was not seen");
    open.push(TcpStream::connect(a.addr).await.unwrap());
    assert!(
        held_becomes(base + 3, WAIT).await,
        "not admitted after a close"
    );
    drop(open);
    assert!(held_becomes(base, WAIT).await, "{} held", sockets_held());
}

/// Regression caught: the accept loop ignores the memory headroom, or stays refusing once
/// memory is back.
#[tokio::test]
async fn memory_floor_refuses_then_recovers() {
    let _serial = SERIAL.lock().await;
    let up = upstream(|_| ok("hello")).await;
    let a = start(&config(up.addr, "5s", LIMITS, "")).await;
    let base = settled().await;
    let (memory, fixed) = MemorySource::fixed(1 << 30, 64 << 20);
    a.reload.set_capacity(Arc::new(Capacity::new(None, memory)));
    assert_eq!(a.roundtrip(GET).await.status, 200);
    fixed.set_available((64 << 20) - 1);
    tokio::time::sleep(Duration::from_millis(150)).await;
    let mut c = TcpStream::connect(a.addr).await.unwrap();
    assert!(refused(&mut c).await, "served below the memory floor");
    fixed.set_available(64 << 20);
    tokio::time::sleep(Duration::from_millis(150)).await;
    assert_eq!(a.roundtrip(GET).await.status, 200);
    // The upstream connection of the requests stays pooled, and counted.
    assert!(
        held_becomes(base + 1, WAIT).await,
        "{} held",
        sockets_held()
    );
}

/// Regression caught: the count is not raised for an HTTP/2 connection or a tunnel, or
/// is not given back when they close.
#[tokio::test]
async fn held_count_returns_after_h2_and_tunnel() {
    let _serial = SERIAL.lock().await;
    // HTTP/2 over TLS.
    let ca = Ca::new();
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let up = upstream(|_| ok("hello")).await;
    let global = format!(
        "[tls]\ncert_dir = \"{}\"\ndefault_cert = \"a\"\n\n{LIMITS}",
        certs.display()
    );
    let cfg = config(up.addr, "5s", &global, "").replace(
        "bind = [\"127.0.0.1:0\"]",
        "bind = [\"127.0.0.1:0\"]\ntls = \"auto\"",
    );
    let log = LogBuf::default();
    let access = anvil::AccessLog::new(Box::new(log.clone()));
    let h2 = start_with_tls(&cfg, access, log, Some(server_tls(&certs, Some("a")))).await;
    // A plain listener in front of a backend that switches protocols.
    let backend = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let ws = start(&config(backend.local_addr().unwrap(), "5s", LIMITS, "")).await;
    let start = settled().await;

    let c = tls_connect(h2.addr, ca.client_config(&[b"h2"]), "a.test")
        .await
        .unwrap();
    assert_eq!(c.stream.get_ref().1.alpn_protocol(), Some(b"h2".as_slice()));
    let (mut send, conn) = h2::client::handshake(c.stream).await.unwrap();
    let driver = tokio::spawn(conn);
    for _ in 0..2 {
        let req = http::Request::get("https://a.test/").body(()).unwrap();
        let (resp, _) = send.send_request(req, true).unwrap();
        let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
        assert_eq!(resp.status(), 200);
        let mut body = resp.into_body();
        while let Some(chunk) = body.data().await {
            chunk.unwrap();
        }
    }
    // The pooled upstream connection and the HTTP/2 client's.
    assert_eq!(up.live(), 1, "the upstream connection is not pooled");
    assert!(
        sockets_held() >= start + 2,
        "an HTTP/2 connection is not counted: {} held, {start} before",
        sockets_held()
    );
    drop(send);
    driver.abort();
    let _ = driver.await;
    // The connection to the upstream stays pooled, and counted, while `h2` lives.
    let pooled = start + 1;
    assert!(
        held_becomes(pooled, Duration::from_secs(2)).await,
        "after HTTP/2: {} held, {start} before",
        sockets_held()
    );

    let mut c = ws.connect().await;
    c.stream
        .write_all(
            b"GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\nSec-WebSocket-Key: k\r\n\r\n",
        )
        .await
        .unwrap();
    let (u, _) = tokio::time::timeout(WAIT, backend.accept())
        .await
        .unwrap()
        .unwrap();
    let mut u = Reader::new(u);
    tokio::time::timeout(WAIT, u.read_head())
        .await
        .unwrap()
        .unwrap();
    u.stream
        .write_all(
            b"HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
              Upgrade: websocket\r\n\r\n",
        )
        .await
        .unwrap();
    let head = tokio::time::timeout(WAIT, c.read_head())
        .await
        .unwrap()
        .unwrap();
    assert!(head.starts_with("HTTP/1.1 101 "), "{head}");
    c.stream.write_all(b"ping").await.unwrap();
    let got = tokio::time::timeout(WAIT, u.read_exact(4))
        .await
        .unwrap()
        .unwrap();
    assert_eq!(got, b"ping");
    // The tunnel's client and upstream sockets, besides the pooled connection.
    assert!(
        sockets_held() >= pooled + 2,
        "a tunnel is not counted: {} held, {pooled} pooled",
        sockets_held()
    );
    drop(c);
    drop(u);
    assert!(
        held_becomes(pooled, Duration::from_secs(2)).await,
        "after the tunnel: {} held, {pooled} before",
        sockets_held()
    );
}

/// Regression caught: a refusal is not counted, or not logged with its reason.
#[tokio::test]
async fn refusals_are_reported() {
    let _serial = SERIAL.lock().await;
    traced();
    let up = upstream(|_| ok("hello")).await;
    let a = start(&config(up.addr, "5s", LIMITS, "")).await;
    let base = settled().await;
    let (memory, _fixed) = MemorySource::fixed(1 << 30, 1 << 20);
    a.reload.set_capacity(Arc::new(Capacity::new(None, memory)));
    let mut c = TcpStream::connect(a.addr).await.unwrap();
    assert!(refused(&mut c).await, "served below the memory floor");
    assert!(a.reload.capacity().report().refused_memory >= 1);
    let log = traced();
    assert!(
        log.lines()
            .any(|l| l.contains("connections refused:") && l.contains("(memory)")),
        "{log}"
    );
    assert!(held_becomes(base, WAIT).await, "{} held", sockets_held());
}

/// On Linux the host has a memory source (a cgroup limit or /proc/meminfo); a container
/// run with a memory cap confirms detection there.
#[cfg(target_os = "linux")]
#[test]
fn linux_detects_a_memory_source() {
    let (memory, warning) = MemorySource::detect();
    let source = Capacity::new(None, memory).report().memory_source;
    assert_ne!(source, "none", "{warning:?}");
}
