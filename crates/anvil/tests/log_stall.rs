//! A stalled access log writer AND a stalled stderr (the tracing subscriber's writer, shared
//! with a stalled journald under systemd) never stall request handling. This binary installs
//! a global subscriber whose writer blocks forever, so it lives in its own test process.

mod common;

use anvil::AccessLog;
use common::*;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;

const GET: &str = "GET / HTTP/1.1\r\nHost: example.test\r\n\r\n";

/// Set once any thread has entered the blocking stderr writer.
static STDERR_ENTERED: AtomicBool = AtomicBool::new(false);

/// A writer whose `write` never returns, like a stderr whose reader stopped reading.
struct Stuck;

impl std::io::Write for Stuck {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        STDERR_ENTERED.store(true, Ordering::SeqCst);
        loop {
            std::thread::park();
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn block_stderr() {
    static ONCE: std::sync::Once = std::sync::Once::new();
    ONCE.call_once(|| {
        tracing_subscriber::fmt()
            .with_writer(|| Stuck)
            .with_ansi(false)
            .init();
    });
}

/// 50 sequential requests on plain threads (a tokio timer could not fire if the runtime's
/// workers were blocked), each answered before the next starts.
fn fifty_requests(addr: std::net::SocketAddr) -> std::sync::mpsc::Receiver<()> {
    let (done, finished) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        use std::io::{Read, Write};
        for _ in 0..50 {
            let mut s = std::net::TcpStream::connect(addr).unwrap();
            s.write_all(GET.as_bytes()).unwrap();
            let mut got = Vec::new();
            let mut buf = [0u8; 512];
            while !got.ends_with(b"hello") {
                let n = s.read(&mut buf).unwrap();
                assert!(n > 0, "closed before the response ended");
                got.extend_from_slice(&buf[..n]);
            }
        }
        let _ = done.send(());
    });
    finished
}

/// Regression caught: the request path reporting a dropped line through tracing. One worker
/// is enough to show it: the first drop would park it inside the stuck stderr write.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn full_queue_with_stuck_stderr_does_not_stall_requests() {
    block_stderr();
    let up = upstream(|_| ok("hello")).await;
    let access = AccessLog::with_queue(Box::new(StuckLog), 1);
    let anvil = start_with(&config(up.addr, "5s", "", ""), access, LogBuf::default()).await;
    fifty_requests(anvil.addr)
        .recv_timeout(Duration::from_secs(5))
        .expect("50 requests must finish while log and stderr are both stuck");
    assert!(
        anvil.access.dropped_for_tests() > 0,
        "the queue must have overflowed"
    );
}

/// Same, with the reporter forced to report while the requests run: the reporter thread
/// parks in the stuck stderr, the requests and the shutdown still finish.
#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
async fn stuck_reporter_stalls_neither_requests_nor_shutdown() {
    block_stderr();
    let up = upstream(|_| ok("hello")).await;
    let access = AccessLog::with_reporter(
        Box::new(StuckLog),
        1,
        Duration::from_millis(20),
        Box::new(|n| tracing::warn!(dropped = n, "access log queue full, lines dropped")),
    );
    let anvil = start_with(&config(up.addr, "5s", "", ""), access, LogBuf::default()).await;
    fifty_requests(anvil.addr)
        .recv_timeout(Duration::from_secs(5))
        .expect("50 requests must finish while the reporter is stuck in stderr");
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while !STDERR_ENTERED.load(Ordering::SeqCst) && std::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        STDERR_ENTERED.load(Ordering::SeqCst),
        "the reporter must have reached stderr"
    );
    let a = anvil.access.clone();
    let t = std::time::Instant::now();
    let finished = tokio::task::spawn_blocking(move || a.shutdown(Duration::from_millis(300)))
        .await
        .unwrap();
    assert!(!finished);
    assert!(t.elapsed() < Duration::from_secs(3));
}

struct StuckLog;

impl std::io::Write for StuckLog {
    fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
        loop {
            std::thread::park();
        }
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
