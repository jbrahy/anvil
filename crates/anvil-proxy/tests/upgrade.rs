//! Upgrade candidates, their headers, and the tunnel loop (in memory, paused time).

use anvil_message::ValidRequest;
use anvil_policy::{Decision, Host, NormalizedPath, Outcome};
use anvil_proxy::tunnel::{self, Meter, TunnelEnd, TunnelStats};
use anvil_proxy::{is_upgrade_request, upstream_request_headers};
use http::{HeaderMap, HeaderName, HeaderValue};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, duplex};
use tokio::task::JoinHandle;
use tokio::time::{Instant, sleep, timeout};

fn hm(pairs: &[(&str, &str)]) -> HeaderMap {
    let mut h = HeaderMap::new();
    for (k, v) in pairs {
        h.append(
            HeaderName::from_bytes(k.as_bytes()).unwrap(),
            HeaderValue::from_str(v).unwrap(),
        );
    }
    h
}

/// Regression caught: `Connection` compared as one literal string (or case-sensitively),
/// so a real browser's `keep-alive, Upgrade` is not an upgrade.
#[test]
fn connection_upgrade_token_matched_case_insensitively() {
    for connection in [
        "Keep-Alive, Upgrade",
        "UPGRADE",
        "upgrade",
        " upgrade ,close",
        "upgrade,,keep-alive",
    ] {
        let h = hm(&[("connection", connection), ("upgrade", "websocket")]);
        assert!(is_upgrade_request(&h), "{connection:?}");
    }
    // Spread over two field lines.
    let h = hm(&[
        ("connection", "keep-alive"),
        ("connection", "Upgrade"),
        ("upgrade", "websocket"),
    ]);
    assert!(is_upgrade_request(&h));
    for connection in ["close", "keep-alive", "upgraded", "keep-alive upgrade"] {
        let h = hm(&[("connection", connection), ("upgrade", "websocket")]);
        assert!(!is_upgrade_request(&h), "{connection:?}");
    }
    assert!(!is_upgrade_request(&hm(&[("connection", "upgrade")])));
    assert!(!is_upgrade_request(&hm(&[("upgrade", "websocket")])));
}

/// Regression caught: an `h2c` upgrade is passed through, which gives a client an HTTP/2
/// connection to the upstream that no rule ever sees (request smuggling past policy); or
/// a `Connection` value that names other headers makes the request a candidate.
#[test]
fn h2c_and_other_connection_tokens_are_not_upgrades() {
    for upgrade in ["h2c", "H2C", "websocket, h2c", "h2C , websocket", "h2c/1"] {
        let h = hm(&[("connection", "upgrade"), ("upgrade", upgrade)]);
        assert!(!is_upgrade_request(&h), "{upgrade:?}");
    }
    let h = hm(&[
        ("connection", "upgrade"),
        ("upgrade", "websocket"),
        ("upgrade", "h2c"),
    ]);
    assert!(!is_upgrade_request(&h));
    for connection in [
        "upgrade, http2-settings",
        "upgrade, x-secret",
        "upgrade, te",
    ] {
        let h = hm(&[("connection", connection), ("upgrade", "websocket")]);
        assert!(!is_upgrade_request(&h), "{connection:?}");
    }
    for upgrade in ["", " , ", "web socket", "a/b/c", "websocket;q=1"] {
        let h = hm(&[("connection", "upgrade"), ("upgrade", upgrade)]);
        assert!(!is_upgrade_request(&h), "{upgrade:?}");
    }
    let h = hm(&[("connection", "upgrade"), ("upgrade", "IRC/6.9, websocket")]);
    assert!(is_upgrade_request(&h));
}

/// Regression caught: the flag is ignored (the upgrade is stripped and can never work),
/// it keeps more than `Connection` and `Upgrade`, or the client's `Connection` goes
/// upstream as sent instead of anvil's own `upgrade`.
#[test]
fn upgrade_headers_forwarded_when_flagged() {
    let client = hm(&[
        ("host", "a.test"),
        ("connection", "keep-alive, Upgrade"),
        ("upgrade", "websocket"),
        ("keep-alive", "5"),
        ("te", "trailers"),
        ("trailer", "x"),
        ("proxy-connection", "keep-alive"),
        ("sec-websocket-key", "abc"),
    ]);
    let valid = ValidRequest {
        host: Host::parse("a.test").unwrap(),
        host_header: HeaderValue::from_static("a.test"),
        path: NormalizedPath::parse("/p").unwrap(),
        query: None,
    };
    let decision = Decision {
        outcome: Outcome::Proxy {
            site: "s".into(),
            upstream: "u".into(),
        },
        payment: None,
        auth: None,
        client_ip: "203.0.113.9".parse().unwrap(),
        request_ops: vec![],
        response_ops: vec![],
        tracks: vec![],
        limited: None,
        ambiguous_path: false,
        real_ip_header: false,
        real_ip_unusable: false,
        site: None,
        skip_log: false,
    };
    let h = upstream_request_headers(&client, &valid, &decision, "http", true).unwrap();
    assert_eq!(
        h.get_all("connection").iter().collect::<Vec<_>>(),
        ["upgrade"]
    );
    assert_eq!(h["upgrade"], "websocket");
    assert_eq!(h["sec-websocket-key"], "abc");
    for n in ["keep-alive", "te", "trailer", "proxy-connection"] {
        assert!(h.get(n).is_none(), "{n}");
    }
    let h = upstream_request_headers(&client, &valid, &decision, "http", false).unwrap();
    for n in ["connection", "upgrade", "keep-alive", "te"] {
        assert!(h.get(n).is_none(), "{n}");
    }
}

const IDLE: Duration = Duration::from_secs(60);

/// A running tunnel between two in-memory peers holding `pipe` bytes each way.
struct Pair {
    client: DuplexStream,
    upstream: DuplexStream,
    meter: Arc<Meter>,
    run: JoinHandle<TunnelStats>,
}

fn pair(pipe: usize, idle: Duration) -> Pair {
    let (client, near_client) = duplex(pipe);
    let (upstream, near_upstream) = duplex(pipe);
    let meter = Arc::new(Meter::default());
    let m = meter.clone();
    let run = tokio::spawn(async move { tunnel::run(near_client, near_upstream, idle, &m).await });
    Pair {
        client,
        upstream,
        meter,
        run,
    }
}

async fn expect(from: &mut DuplexStream, want: &[u8]) {
    let mut got = vec![0; want.len()];
    timeout(Duration::from_secs(5), from.read_exact(&mut got))
        .await
        .expect("bytes in time")
        .expect("bytes");
    assert_eq!(got, want);
}

async fn expect_eof(from: &mut DuplexStream) {
    let mut one = [0u8; 1];
    let n = timeout(Duration::from_secs(5), from.read(&mut one))
        .await
        .expect("the side is closed")
        .unwrap_or(0);
    assert_eq!(n, 0);
}

async fn done(run: JoinHandle<TunnelStats>) -> TunnelStats {
    timeout(Duration::from_secs(600), run)
        .await
        .expect("the tunnel ends")
        .unwrap()
}

/// Regression caught: one direction is not relayed, or one waits for the other to speak.
#[tokio::test(start_paused = true)]
async fn tunnel_relays_both_directions() {
    let mut p = pair(64, IDLE);
    p.client.write_all(b"from client").await.unwrap();
    expect(&mut p.upstream, b"from client").await;
    p.upstream.write_all(b"from upstream!").await.unwrap();
    expect(&mut p.client, b"from upstream!").await;
    p.upstream.write_all(b"u first").await.unwrap();
    expect(&mut p.client, b"u first").await;
    p.client.write_all(b"c").await.unwrap();
    expect(&mut p.upstream, b"c").await;
    drop(p.client);
    drop(p.upstream);
    let stats = done(p.run).await;
    assert_eq!(stats.bytes_client_to_upstream, 12);
    assert_eq!(stats.bytes_upstream_to_client, 21);
    assert_eq!(p.meter.client_to_upstream(), 12);
    assert_eq!(p.meter.upstream_to_client(), 21);
    assert_eq!(stats.end, TunnelEnd::Closed);
}

/// Regression caught: more data than the buffers hold is lost, duplicated or reordered.
#[tokio::test(start_paused = true)]
async fn tunnel_carries_more_than_its_buffers() {
    let p = pair(1000, IDLE);
    let data: Vec<u8> = (0..300_000u32).map(|i| (i % 251) as u8).collect();
    let (mut client, mut upstream) = (p.client, p.upstream);
    let sent = data.clone();
    let writer = tokio::spawn(async move {
        client.write_all(&sent).await.unwrap();
        client.shutdown().await.unwrap();
        client
    });
    let mut got = Vec::new();
    upstream.read_to_end(&mut got).await.unwrap();
    assert!(got == data, "the data arrived changed");
    let _client = writer.await.unwrap();
    drop(upstream);
    assert_eq!(done(p.run).await.bytes_client_to_upstream, 300_000);
}

/// Regression caught: no idle timeout (a quiet tunnel is held for ever), or one that does
/// not restart when bytes cross in either direction.
#[tokio::test(start_paused = true)]
async fn tunnel_idle_timeout_closes() {
    let mut p = pair(64, IDLE);
    let start = Instant::now();
    // Traffic in one direction alone keeps it open past the timeout.
    for _ in 0..3 {
        sleep(IDLE * 2 / 3).await;
        p.upstream.write_all(b"tick").await.unwrap();
        expect(&mut p.client, b"tick").await;
    }
    for _ in 0..3 {
        sleep(IDLE * 2 / 3).await;
        p.client.write_all(b"tock").await.unwrap();
        expect(&mut p.upstream, b"tock").await;
    }
    let quiet = Instant::now();
    assert!(quiet - start >= IDLE * 3);
    let stats = done(p.run).await;
    let after = Instant::now() - quiet;
    assert!(
        after >= IDLE && after < IDLE + Duration::from_secs(2),
        "{after:?}"
    );
    assert_eq!(stats.end, TunnelEnd::Idle);
    expect_eof(&mut p.client).await;
    expect_eof(&mut p.upstream).await;
}

/// Regression caught: only an idle timer shared by both directions, so a client that never
/// reads but keeps sending holds the tunnel (and the stuck bytes) for ever; or the tunnel
/// reads on regardless and takes the whole flood into memory.
#[tokio::test(start_paused = true)]
async fn tunnel_peer_that_stops_reading_is_cut_at_the_idle_timeout() {
    let p = pair(64, IDLE);
    let (client_read, mut client) = tokio::io::split(p.client);
    let (mut upstream_read, mut upstream) = tokio::io::split(p.upstream);
    // The upstream floods a client that never reads.
    let flood = tokio::spawn(async move { upstream.write_all(&vec![7u8; 1 << 20]).await });
    let sink = tokio::spawn(async move {
        let mut b = [0u8; 64];
        while upstream_read.read(&mut b).await.is_ok_and(|n| n > 0) {}
    });
    let start = Instant::now();
    // The client keeps sending, well inside the idle timeout each time.
    let chatter = tokio::spawn(async move {
        while client.write_all(b"x").await.is_ok() {
            sleep(IDLE / 4).await;
        }
    });
    let stats = done(p.run).await;
    let after = Instant::now() - start;
    assert_eq!(stats.end, TunnelEnd::Idle);
    assert!(after >= IDLE && after < IDLE * 2, "{after:?}");
    // Backpressure: only what the pipe holds was taken as delivered.
    assert!(stats.bytes_upstream_to_client <= 64);
    let flooded = timeout(Duration::from_secs(5), flood)
        .await
        .unwrap()
        .unwrap();
    assert!(
        flooded.is_err(),
        "the tunnel took the whole flood into memory"
    );
    chatter.abort();
    sink.abort();
    drop(client_read);
}

/// Regression caught: one side closing leaves the tunnel open until the idle timeout, or
/// cuts it at once and loses what the closing side had sent, or its peer's answer.
#[tokio::test(start_paused = true)]
async fn tunnel_ends_when_either_side_closes() {
    for client_closes in [true, false] {
        let p = pair(64, IDLE);
        let (mut a, mut b) = if client_closes {
            (p.client, p.upstream)
        } else {
            (p.upstream, p.client)
        };
        // Sent before the close, and larger than the pipe.
        let start = Instant::now();
        let closer = tokio::spawn(async move {
            a.write_all(&[1u8; 500]).await.unwrap();
            a.shutdown().await.unwrap();
            // The other side may still answer within the drain bound.
            let mut reply = Vec::new();
            a.read_to_end(&mut reply).await.unwrap();
            reply
        });
        let mut got = Vec::new();
        timeout(Duration::from_secs(5), b.read_to_end(&mut got))
            .await
            .expect("the close is passed on")
            .unwrap();
        assert_eq!(got.len(), 500);
        b.write_all(b"goodbye").await.unwrap();
        // `b` never closes: the tunnel ends on its own, long before the idle timeout.
        let stats = done(p.run).await;
        let took = Instant::now() - start;
        assert!(
            took <= tunnel::CLOSE_DRAIN + Duration::from_secs(1),
            "{took:?}"
        );
        assert!(took < IDLE / 2);
        assert_eq!(stats.end, TunnelEnd::Closed);
        assert_eq!(closer.await.unwrap(), b"goodbye");
        expect_eof(&mut b).await;
    }
}

/// Regression caught: the drain bound after one side closes restarts with every byte, so a
/// peer that keeps sending holds the half-closed tunnel for ever.
#[tokio::test(start_paused = true)]
async fn tunnel_half_closed_is_bounded_however_busy() {
    let mut p = pair(64, IDLE);
    p.client.shutdown().await.unwrap();
    let start = Instant::now();
    let mut upstream = p.upstream;
    let chatter = tokio::spawn(async move {
        while upstream.write_all(b"x").await.is_ok() {
            sleep(Duration::from_millis(100)).await;
        }
    });
    let mut client = p.client;
    let reader = tokio::spawn(async move {
        let mut got = Vec::new();
        let _ = client.read_to_end(&mut got).await;
        got.len()
    });
    let stats = done(p.run).await;
    let took = Instant::now() - start;
    assert!(
        took <= tunnel::CLOSE_DRAIN + Duration::from_secs(1),
        "{took:?}"
    );
    assert_eq!(stats.end, TunnelEnd::Closed);
    assert!(reader.await.unwrap() > 10);
    chatter.abort();
}
