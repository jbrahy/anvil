use std::time::Duration;

use anvil_h1::{
    BodyFraming, ConnError, ConnLimits, H1Conn, HeadLimits, ResponseFraming, body_channel,
};
use bytes::Bytes;
use http::{HeaderMap, Method, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Full};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};

/// Regression: watching for a departed client buffers without bound what a client floods
/// meanwhile (or reads past the bound), or loses bytes the next requests need.
#[tokio::test(start_paused = true)]
async fn peer_closed_keeps_at_most_the_head_limit() {
    // Not a multiple of the read size, so an unclamped read overshoots it.
    const BOUND: usize = 2000;
    const PIPE: usize = 4096;
    const REQUESTS: usize = 200;
    let mut l = limits();
    l.head.max_header_bytes = BOUND;
    let (mut client, server) = duplex(PIPE);
    let mut conn = H1Conn::new(server, l);
    let flood: Vec<u8> = (0..REQUESTS)
        .flat_map(|i| format!("GET /{i:04} HTTP/1.1\r\nHost: a.test\r\n\r\n").into_bytes())
        .collect();
    assert!(flood.len() > BOUND + PIPE);
    let mut sent = 0;
    let watched = tokio::time::timeout(Duration::from_secs(60), async {
        let write = async {
            while sent < flood.len() {
                sent += client.write(&flood[sent..]).await.unwrap();
            }
        };
        tokio::join!(conn.peer_closed(), write);
    })
    .await;
    assert!(watched.is_err(), "the watch ended");
    // What the client got rid of is what was kept plus what the pipe holds.
    assert_eq!(sent, BOUND + PIPE, "kept {} bytes", sent - PIPE);
    // The watch is dropped: every request is still there, in order.
    let write = async {
        client.write_all(&flood[sent..]).await.unwrap();
    };
    let read = async {
        for i in 0..REQUESTS {
            let head = conn.next_request().await.unwrap().unwrap();
            assert_eq!(head.valid.path.raw(), format!("/{i:04}"));
        }
    };
    tokio::join!(write, read);
}

/// Regression: a full buffer ends the watch (and cancels the handler) although the
/// client has not gone.
#[tokio::test(start_paused = true)]
async fn peer_closed_stays_pending_once_full() {
    let mut l = limits();
    l.head.max_header_bytes = 100;
    let (mut client, mut conn) = pair(l);
    client.write_all(&[b'a'; 300]).await.unwrap();
    drop(client);
    let watched = tokio::time::timeout(Duration::from_secs(60), conn.peer_closed()).await;
    assert!(watched.is_err(), "the watch ended");
    assert!(conn.has_buffered());
}

fn limits() -> ConnLimits {
    ConnLimits {
        head: HeadLimits::default(),
        header_timeout: Duration::from_secs(5),
        idle_timeout: Duration::from_secs(15),
        body_timeout: Duration::from_secs(30),
        body_min_rate: 0,
        body_rate_grace: Duration::from_secs(10),
    }
}

fn pair(l: ConnLimits) -> (DuplexStream, H1Conn<DuplexStream>) {
    let (client, server) = duplex(65536);
    (client, H1Conn::new(server, l))
}

async fn read_n(client: &mut DuplexStream, n: usize) -> String {
    let mut buf = vec![0u8; n];
    client.read_exact(&mut buf).await.unwrap();
    String::from_utf8(buf).unwrap()
}

#[tokio::test]
async fn simple_get() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(b"GET /x HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    assert_eq!(head.method, Method::GET);
    assert_eq!(head.framing, BodyFraming::None);
    let n = conn
        .write_response(
            StatusCode::OK,
            &HeaderMap::new(),
            ResponseFraming::Length(2),
            Some(2),
            false,
            Full::new(Bytes::from_static(b"hi")),
        )
        .await
        .unwrap();
    assert_eq!(n, 2);
    let want = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nhi";
    assert_eq!(read_n(&mut client, want.len()).await, want);
}

#[tokio::test]
async fn pipelined_requests_in_order() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(
            b"GET /a?1 HTTP/1.1\r\nHost: a.test\r\n\r\nGET /b?2 HTTP/1.1\r\nHost: a.test\r\n\r\n",
        )
        .await
        .unwrap();
    let first = conn.next_request().await.unwrap().unwrap();
    assert_eq!(first.valid.query.as_deref(), Some("1"));
    conn.write_local(
        StatusCode::OK,
        &HeaderMap::new(),
        Bytes::from_static(b"A"),
        false,
    )
    .await
    .unwrap();
    let second = conn.next_request().await.unwrap().unwrap();
    assert_eq!(second.valid.query.as_deref(), Some("2"));
    conn.write_local(
        StatusCode::OK,
        &HeaderMap::new(),
        Bytes::from_static(b"B"),
        false,
    )
    .await
    .unwrap();
    let want = "HTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nAHTTP/1.1 200 OK\r\nContent-Length: 1\r\n\r\nB";
    assert_eq!(read_n(&mut client, want.len()).await, want);
}

#[tokio::test]
async fn length_body_pumped() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 5\r\n\r\nhe")
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    assert_eq!(head.framing, BodyFraming::Length(5));
    let (tx, rx) = body_channel();
    let rx = rx.with_exact_len(5);
    assert_eq!(rx.size_hint().exact(), Some(5));
    let writer = async {
        tokio::task::yield_now().await;
        client.write_all(b"llo").await.unwrap();
    };
    let (pumped, _, collected) =
        tokio::join!(conn.pump_body(head.framing, &tx), writer, rx.collect());
    pumped.unwrap();
    assert_eq!(collected.unwrap().to_bytes(), Bytes::from_static(b"hello"));
}

#[tokio::test]
async fn chunked_body_pumped_and_next_request_parsed() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n0\r\n\r\nGET /next?z HTTP/1.1\r\nHost: a.test\r\n\r\n",
        )
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    assert_eq!(head.framing, BodyFraming::Chunked);
    let (tx, rx) = body_channel();
    let (pumped, collected) = tokio::join!(conn.pump_body(head.framing, &tx), rx.collect());
    pumped.unwrap();
    assert_eq!(collected.unwrap().to_bytes(), Bytes::from_static(b"hello"));
    let next = conn.next_request().await.unwrap().unwrap();
    assert_eq!(next.valid.query.as_deref(), Some("z"));
}

#[tokio::test(start_paused = true)]
async fn body_stall_times_out() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nhello")
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    let (tx, mut rx) = body_channel();
    let (pumped, frames) = tokio::join!(conn.pump_body(head.framing, &tx), async {
        let first = rx.frame().await.unwrap().unwrap().into_data().unwrap();
        let second = rx.frame().await.unwrap();
        (first, second)
    });
    assert!(matches!(pumped, Err(ConnError::BodyTimeout)));
    assert_eq!(frames.0, Bytes::from_static(b"hello"));
    assert!(frames.1.is_err());
    drop(client);
}

#[tokio::test(start_paused = true)]
async fn idle_timeout_returns_none() {
    let (_client, mut conn) = pair(limits());
    assert!(conn.next_request().await.unwrap().is_none());
}

#[tokio::test(start_paused = true)]
async fn header_timeout_after_partial_head() {
    let (mut client, mut conn) = pair(limits());
    client.write_all(b"GET / HT").await.unwrap();
    assert!(matches!(
        conn.next_request().await,
        Err(ConnError::HeaderTimeout)
    ));
}

#[tokio::test]
async fn half_close_after_request_still_writes_response() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    client.shutdown().await.unwrap();
    conn.next_request().await.unwrap().unwrap();
    conn.write_local(
        StatusCode::OK,
        &HeaderMap::new(),
        Bytes::from_static(b"ok"),
        false,
    )
    .await
    .unwrap();
    assert!(conn.next_request().await.unwrap().is_none());
    let want = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    assert_eq!(read_n(&mut client, want.len()).await, want);
}

#[tokio::test]
async fn write_response_chunked_streams_frames() {
    let (mut client, mut conn) = pair(limits());
    let (tx, body) = body_channel();
    let task = tokio::spawn(async move {
        conn.write_response(
            StatusCode::OK,
            &HeaderMap::new(),
            ResponseFraming::Chunked,
            None,
            false,
            body,
        )
        .await
    });
    tx.send_data(Bytes::from_static(b"ab")).await.unwrap();
    // The first frame must reach the client before the second is sent.
    let part = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nab\r\n";
    assert_eq!(read_n(&mut client, part.len()).await, part);
    tx.send_data(Bytes::from_static(b"cde")).await.unwrap();
    assert_eq!(read_n(&mut client, 8).await, "3\r\ncde\r\n");
    tx.finish().await;
    assert_eq!(read_n(&mut client, 5).await, "0\r\n\r\n");
    assert_eq!(task.await.unwrap().unwrap(), 5);
}

#[tokio::test]
async fn length_mismatch_is_upstream_body_error() {
    for body in [&b"abc"[..], &b"abcdefg"[..]] {
        let (_client, mut conn) = pair(limits());
        let r = conn
            .write_response(
                StatusCode::OK,
                &HeaderMap::new(),
                ResponseFraming::Length(5),
                Some(5),
                false,
                Full::new(Bytes::copy_from_slice(body)),
            )
            .await;
        assert!(matches!(r, Err(ConnError::UpstreamBody)), "{body:?}");
    }
}

#[tokio::test]
async fn receiver_dropped_is_body_abandoned() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nhello")
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    let (tx, rx) = body_channel();
    drop(rx);
    assert!(matches!(
        conn.pump_body(head.framing, &tx).await,
        Err(ConnError::BodyAbandoned)
    ));
}

#[tokio::test]
async fn dropped_sender_is_an_error_not_a_clean_end() {
    let (tx, rx) = body_channel();
    drop(tx);
    assert!(rx.collect().await.is_err());
}

#[tokio::test(start_paused = true)]
async fn reject_returns_reject_without_reading_further() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(b"BREW / HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await
        .unwrap();
    match conn.next_request().await {
        Err(ConnError::Reject(r)) => assert_eq!(r.status, StatusCode::NOT_IMPLEMENTED),
        other => panic!("expected reject, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn write_error_is_empty_and_closes() {
    let (mut client, mut conn) = pair(limits());
    conn.write_error(StatusCode::REQUEST_TIMEOUT).await.unwrap();
    let want = "HTTP/1.1 408 Request Timeout\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
    assert_eq!(read_n(&mut client, want.len()).await, want);
}

#[tokio::test(start_paused = true)]
async fn trickled_head_reparses_only_on_line_breaks() {
    let head = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let (mut client, mut conn) = pair(limits());
    let writer = async {
        for b in head {
            client.write_all(&[*b]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let (parsed, _) = tokio::join!(conn.next_request(), writer);
    parsed.unwrap().unwrap();
    // One parse per CR or LF byte (six), not one per byte (33).
    assert_eq!(conn.head_parse_attempts(), 6);
}

/// A head of at least `len` bytes, dense with line breaks: `A: 1` lines up to the size.
fn many_line_head(len: usize) -> Vec<u8> {
    let mut head = b"GET / HTTP/1.1\r\nHost: a.test\r\n".to_vec();
    while head.len() + 2 < len {
        head.extend_from_slice(b"A: 1\r\n");
    }
    head.extend_from_slice(b"\r\n");
    head
}

/// Regression (B13): every CR or LF that arrived made the end-of-head scan start over
/// from the first byte, so a head trickled one byte per read cost quadratic work in its
/// size. The scan must examine each byte a bounded number of times.
#[tokio::test(start_paused = true)]
async fn trickled_head_scan_work_is_linear() {
    const LEN: usize = 64 * 1024;
    let head = many_line_head(LEN);
    let mut l = limits();
    l.head.max_header_bytes = 2 * LEN;
    // A field per 6 bytes, so under a quarter of LEN (and under the 24,576 ceiling).
    l.head.max_headers = LEN / 4;
    // A one-byte pipe: every read sees exactly one new byte.
    let (mut client, server) = duplex(1);
    let mut conn = H1Conn::new(server, l);
    let writer = async {
        client.write_all(&head).await.unwrap();
    };
    let (parsed, ()) = tokio::join!(conn.next_request(), writer);
    parsed.unwrap().unwrap();
    let breaks = head.iter().filter(|b| matches!(b, b'\r' | b'\n')).count();
    // Still one parse per read that brought a CR or LF.
    assert_eq!(conn.head_parse_attempts(), breaks as u64);
    // Each byte once, plus a few bytes of look-behind per parse.
    let bound = (head.len() + 4 * breaks) as u64;
    assert!(
        conn.head_scan_bytes() <= bound,
        "scanned {} bytes for a {}-byte head (bound {bound})",
        conn.head_scan_bytes(),
        head.len()
    );
}

/// What `next_request` answers for `pieces`, each sent as its own read.
async fn answer_in_reads(pieces: &[&[u8]], l: ConnLimits) -> String {
    let (mut client, mut conn) = pair(l);
    let writer = async {
        for p in pieces {
            client.write_all(p).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let (res, ()) = tokio::join!(conn.next_request(), writer);
    match res {
        Ok(Some(head)) => format!("Ok({head:?})"),
        Err(ConnError::Reject(r)) => format!("Err({r:?})"),
        other => panic!("unexpected {other:?}"),
    }
}

/// The end of the head, or a bare CR or LF, is found wherever the reads split it, with the
/// answer the whole head gets in one read.
#[tokio::test(start_paused = true)]
async fn head_split_across_two_reads_at_every_point() {
    let inputs: [&[u8]; 4] = [
        b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\nX: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\rX: 1\r\n\r\n",
        b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\r\n\r\n",
    ];
    for input in inputs {
        let whole = answer_in_reads(&[input], limits()).await;
        for cut in 1..input.len() {
            let (a, b) = input.split_at(cut);
            assert_eq!(
                answer_in_reads(&[a, b], limits()).await,
                whole,
                "{:?} cut at {cut}",
                String::from_utf8_lossy(input)
            );
        }
    }
}

/// `max_header_bytes` is exact for a head trickled one byte per read: a head of exactly
/// the limit is served, one byte more is 431.
#[tokio::test(start_paused = true)]
async fn trickled_head_at_the_limit_and_one_over() {
    let head = b"GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let bytes: Vec<&[u8]> = head.chunks(1).collect();
    let mut l = limits();
    l.head.max_header_bytes = head.len();
    let at = answer_in_reads(&bytes, l).await;
    assert!(at.starts_with("Ok("), "{at}");
    l.head.max_header_bytes = head.len() - 1;
    let over = answer_in_reads(&bytes, l).await;
    assert!(over.contains("431"), "{over}");
}

#[tokio::test(start_paused = true)]
async fn long_head_without_line_breaks_still_gets_431() {
    let mut l = limits();
    l.head.max_header_bytes = 64;
    let (mut client, mut conn) = pair(l);
    let writer = async {
        // "GET /" then filler with no CR or LF, one byte per read.
        client.write_all(b"GET /").await.unwrap();
        for _ in 0..200 {
            if client.write_all(b"a").await.is_err() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
    };
    let (res, _) = tokio::join!(conn.next_request(), writer);
    match res {
        Err(ConnError::Reject(r)) => {
            assert_eq!(r.status, StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
        }
        other => panic!("expected 431, got {other:?}"),
    }
    assert_eq!(conn.head_parse_attempts(), 1);
}

#[tokio::test(start_paused = true)]
async fn body_error_with_full_channel_returns_promptly() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(
            b"POST / HTTP/1.1\r\nHost: a.test\r\nTransfer-Encoding: chunked\r\n\r\n\
              1\r\na\r\n1\r\nb\r\n1\r\nc\r\n1\r\nd\r\nzz\r\n",
        )
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    // The receiver is alive but never read: four data frames fill the channel.
    let (tx, _rx) = body_channel();
    let pumped = tokio::time::timeout(Duration::from_secs(1), conn.pump_body(head.framing, &tx))
        .await
        .expect("pump_body must not block on a full channel after an error");
    match pumped {
        Err(ConnError::Reject(r)) => assert_eq!(r.status, StatusCode::BAD_REQUEST),
        other => panic!("expected reject, got {other:?}"),
    }
}

#[tokio::test(start_paused = true)]
async fn cancelled_pump_leaves_body_open_while_sender_is_held() {
    let (mut client, mut conn) = pair(limits());
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 10\r\n\r\nhello")
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    let (tx, mut rx) = body_channel();
    // Cancel the pump while it waits for the rest of the body.
    let first = tokio::select! {
        r = conn.pump_body(head.framing, &tx) => panic!("pump finished: {r:?}"),
        f = rx.frame() => f.unwrap().unwrap().into_data().unwrap(),
    };
    assert_eq!(first, Bytes::from_static(b"hello"));
    // Sender held: the body neither ends nor fails.
    let pending = tokio::time::timeout(Duration::from_secs(60), rx.frame()).await;
    assert!(
        pending.is_err(),
        "body must stay open while the sender is held"
    );
    drop(tx);
    assert!(rx.frame().await.unwrap().is_err());
    drop(client);
}

/// Regression caught: `close` dropping the connection at once (no half-close) or half-closing
/// without ever reading again. The peer must see EOF while its own writes still succeed.
#[tokio::test(start_paused = true)]
async fn close_half_closes_then_drains() {
    let (mut client, conn) = pair(limits());
    let closer = tokio::spawn(conn.close());
    let mut b = [0u8; 8];
    assert_eq!(client.read(&mut b).await.unwrap(), 0, "peer sees EOF");
    client.write_all(b"late bytes").await.unwrap();
    tokio::task::yield_now().await;
    assert!(
        !closer.is_finished(),
        "close keeps draining until the peer ends"
    );
    client.shutdown().await.unwrap();
    closer.await.unwrap();
}

/// Regression caught: an unbounded drain, which lets a peer that never stops writing hold
/// the connection open forever.
#[tokio::test(start_paused = true)]
async fn close_drain_is_bounded() {
    let (mut client, conn) = pair(limits());
    let writer = tokio::spawn(async move {
        loop {
            if client.write_all(&[0u8; 512]).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
    });
    let t = tokio::time::Instant::now();
    conn.close().await;
    let took = t.elapsed();
    assert!(
        took >= Duration::from_millis(1900) && took <= Duration::from_millis(2500),
        "{took:?}"
    );
    writer.await.unwrap();
}

/// Regression caught: no byte bound on the drain.
#[tokio::test(start_paused = true)]
async fn close_drain_stops_at_256_kib() {
    let (mut client, conn) = pair(limits());
    let writer = tokio::spawn(async move {
        let chunk = vec![0u8; 16 * 1024];
        let mut sent = 0usize;
        while client.write_all(&chunk).await.is_ok() {
            sent += chunk.len();
        }
        sent
    });
    let t = tokio::time::Instant::now();
    conn.close().await;
    assert!(t.elapsed() < Duration::from_secs(1), "{:?}", t.elapsed());
    let sent = writer.await.unwrap();
    assert!(
        (256 * 1024..=256 * 1024 + 128 * 1024).contains(&sent),
        "{sent}"
    );
}

/// Regression caught: the rate is never checked, so a client at 10 bytes per second is
/// held until `body_timeout` per read.
#[tokio::test(start_paused = true)]
async fn slow_body_below_min_rate_is_cut() {
    let mut l = limits();
    l.body_min_rate = 1024;
    l.body_rate_grace = Duration::from_secs(1);
    let (mut client, mut conn) = pair(l);
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 100\r\n\r\n")
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    let (tx, _rx) = body_channel();
    let trickle = tokio::spawn(async move {
        loop {
            if client.write_all(b"0123456789").await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
    });
    let t = tokio::time::Instant::now();
    let r = conn.pump_body(head.framing, &tx).await;
    assert!(matches!(r, Err(ConnError::BodyTooSlow)), "{r:?}");
    assert!(t.elapsed() <= Duration::from_secs(2), "{:?}", t.elapsed());
    trickle.abort();
}

/// Regression caught: a rate rule that also cuts a fast client (or counts time spent
/// waiting on the receiver).
#[tokio::test(start_paused = true)]
async fn fast_body_passes_min_rate() {
    let mut l = limits();
    l.body_min_rate = 1024;
    l.body_rate_grace = Duration::from_secs(1);
    let (mut client, mut conn) = pair(l);
    client
        .write_all(b"POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: 20480\r\n\r\n")
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    let (tx, rx) = body_channel();
    let writer = tokio::spawn(async move {
        for _ in 0..20 {
            client.write_all(&[7u8; 1024]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        client
    });
    let (r, got) = tokio::join!(conn.pump_body(head.framing, &tx), rx.collect());
    r.unwrap();
    assert_eq!(got.unwrap().to_bytes().len(), 20480);
    drop(writer.await.unwrap());
}

/// Regression caught: `RateClock::deadline` not excluding time spent handing data to a slow
/// receiver. The 4-frame body channel fills, so the pump blocks in `send_data` for 30s (far
/// over the 1s grace and over the 11s the bytes received so far would earn). The client then
/// sends its last chunk, within `body_timeout`. Backpressure is not the client's fault, so
/// the body must complete instead of ending in `BodyTooSlow`.
#[tokio::test(start_paused = true)]
async fn receiver_backpressure_does_not_count_against_rate() {
    let mut l = limits();
    l.body_min_rate = 1024;
    l.body_rate_grace = Duration::from_secs(1);
    let (mut client, mut conn) = pair(l);
    const CHUNKS: usize = 12;
    client
        .write_all(
            format!(
                "POST / HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n",
                CHUNKS * 1024
            )
            .as_bytes(),
        )
        .await
        .unwrap();
    let head = conn.next_request().await.unwrap().unwrap();
    let (tx, mut rx) = body_channel();
    let writer = tokio::spawn(async move {
        for _ in 0..CHUNKS - 1 {
            client.write_all(&[1u8; 1024]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        tokio::time::sleep(Duration::from_secs(31)).await;
        client.write_all(&[1u8; 1024]).await.unwrap();
        client
    });
    let reader = async {
        tokio::time::sleep(Duration::from_secs(30)).await;
        let mut n = 0;
        while let Some(f) = rx.frame().await {
            if let Ok(d) = f.unwrap().into_data() {
                n += d.len();
            }
        }
        n
    };
    let (r, n) = tokio::join!(conn.pump_body(head.framing, &tx), reader);
    r.unwrap();
    assert_eq!(n, CHUNKS * 1024);
    drop(writer.await.unwrap());
}
