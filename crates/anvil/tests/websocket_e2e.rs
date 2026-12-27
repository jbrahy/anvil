//! WebSocket and HTTP/1 Upgrade pass-through end to end, over loopback: a scripted
//! upstream whose connections the test drives by hand.

mod common;

use common::*;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpListener;

const UPGRADE: &str = "GET /ws?token=query-secret HTTP/1.1\r\nHost: a.test\r\n\
Connection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\
Sec-WebSocket-Key: key-secret\r\n\r\n";

const SWITCH: &str = "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
Upgrade: websocket\r\nSec-WebSocket-Accept: accepted\r\n\r\n";

const GET: &str = "GET / HTTP/1.1\r\nHost: a.test\r\n\r\n";

/// A listening upstream whose connections are accepted by the test.
struct Backend(TcpListener);

impl Backend {
    async fn new() -> Backend {
        Backend(TcpListener::bind("127.0.0.1:0").await.unwrap())
    }

    fn addr(&self) -> std::net::SocketAddr {
        self.0.local_addr().unwrap()
    }

    /// The next new connection and its first request head.
    async fn accept(&self) -> (Reader, String) {
        let (stream, _) = tokio::time::timeout(WAIT, self.0.accept())
            .await
            .expect("a new upstream connection")
            .unwrap();
        let mut r = Reader::new(stream);
        let head = head(&mut r).await;
        (r, head)
    }
}

async fn head<S: AsyncRead + Unpin>(r: &mut Reader<S>) -> String {
    tokio::time::timeout(WAIT, r.read_head())
        .await
        .expect("a head in time")
        .expect("a head")
}

async fn expect<S: AsyncRead + Unpin>(r: &mut Reader<S>, want: &str) {
    let got = tokio::time::timeout(WAIT, r.read_exact(want.len()))
        .await
        .expect("bytes in time")
        .expect("bytes");
    assert!(got == want.as_bytes(), "the bytes arrived changed");
}

async fn send<S: AsyncRead + AsyncWrite + Unpin>(r: &mut Reader<S>, data: &str) {
    r.stream.write_all(data.as_bytes()).await.unwrap();
    r.stream.flush().await.unwrap();
}

/// Nothing arrives (and the connection stays open) for a while.
async fn silent<S: AsyncRead + Unpin>(r: &mut Reader<S>) {
    let got = tokio::time::timeout(Duration::from_millis(300), r.read_exact(1)).await;
    assert!(got.is_err(), "unexpected bytes or a close");
}

/// An open tunnel: the client's and the upstream's ends.
async fn tunnel(a: &Anvil, up: &Backend) -> (Reader, Reader) {
    let mut c = a.connect().await;
    send(&mut c, UPGRADE).await;
    let (mut u, _) = up.accept().await;
    send(&mut u, SWITCH).await;
    let answer = head(&mut c).await;
    assert!(answer.starts_with("HTTP/1.1 101 "), "{answer}");
    (c, u)
}

async fn echo(c: &mut Reader, u: &mut Reader) {
    send(c, "ping").await;
    expect(u, "ping").await;
    send(u, "pong").await;
    expect(c, "pong").await;
}

/// Regression caught: the 101 is refused or loses its headers; bytes read past either head
/// are lost or duplicated; client bytes reach the upstream before it switched; the
/// upstream `timeout` cuts the tunnel; the log lacks the counts or holds payload.
#[tokio::test]
async fn upgrade_outcome_logs_byte_counts_and_duration_not_bytes() {
    let up = Backend::new().await;
    let ops = r#"response = [{ set_header = { name = "x-added", value = "by-op" } }]"#;
    let a = start(&config(up.addr(), "500ms", "", ops)).await;
    let mut c = a.connect().await;
    send(&mut c, &format!("{UPGRADE}early-client-secret;")).await;
    let (mut u, request) = up.accept().await;
    assert!(request.starts_with("GET /ws?token=query-secret HTTP/1.1\r\n"));
    assert_eq!(header(&request, "connection").as_deref(), Some("upgrade"));
    assert_eq!(header(&request, "upgrade").as_deref(), Some("websocket"));
    // Nothing of the tunnel goes upstream before the 101.
    silent(&mut u).await;
    let switch = SWITCH.replacen(
        "\r\n",
        "\r\nKeep-Alive: timeout=5\r\nProxy-Connection: x\r\n",
        1,
    );
    send(&mut u, &format!("{switch}early-server-secret;")).await;
    let answer = head(&mut c).await;
    assert!(
        answer.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{answer}"
    );
    let lower = answer.to_ascii_lowercase();
    assert_eq!(lower.matches("\r\nconnection:").count(), 1, "{answer}");
    assert_eq!(lower.matches("\r\nupgrade:").count(), 1, "{answer}");
    assert_eq!(header(&answer, "connection").as_deref(), Some("upgrade"));
    assert_eq!(header(&answer, "upgrade").as_deref(), Some("websocket"));
    assert_eq!(
        header(&answer, "sec-websocket-accept").as_deref(),
        Some("accepted")
    );
    assert_eq!(header(&answer, "x-added").as_deref(), Some("by-op"));
    for gone in [
        "keep-alive",
        "proxy-connection",
        "content-length",
        "transfer-encoding",
    ] {
        assert!(header(&answer, gone).is_none(), "{gone}");
    }
    expect(&mut c, "early-server-secret;").await;
    expect(&mut u, "early-client-secret;").await;
    // Longer than the upstream `timeout`, which does not apply to a tunnel.
    tokio::time::sleep(Duration::from_millis(900)).await;
    echo(&mut c, &mut u).await;
    // A request line inside the tunnel is just bytes.
    let inner = "GET /next HTTP/1.1\r\n\r\n";
    send(&mut c, inner).await;
    expect(&mut u, inner).await;
    drop(c);
    assert!(u.closed().await, "the upstream side is closed");
    drop(u);
    let lines = a.log.lines(1).await;
    assert_eq!(lines.len(), 1, "{lines:?}");
    let l = &lines[0];
    assert_eq!(l["outcome"], "upgrade");
    assert_eq!(l["status"], 101);
    assert_eq!(l["term"], "ok");
    assert_eq!(l["upstream"], "app");
    assert_eq!(l["path"], "/ws");
    assert_eq!(l["bytes"], 0);
    assert!(l["upstream_ms"].is_u64());
    assert_eq!(
        l["bytes_client_to_upstream"],
        20 + 4 + u64::try_from(inner.len()).unwrap()
    );
    assert_eq!(l["bytes_upstream_to_client"], 20 + 4);
    assert!(l["tunnel_ms"].as_u64().unwrap() >= 900, "{l}");
    assert!(l["dur_ms"].as_u64() >= l["tunnel_ms"].as_u64(), "{l}");
    let text = a.log.text();
    for secret in ["secret", "ping", "pong", "accepted", "/next"] {
        assert!(
            !text.contains(secret),
            "tunneled or header bytes in the log"
        );
    }
}

/// Regression caught: the new log keys appear on ordinary lines.
#[tokio::test]
async fn ordinary_log_lines_have_no_tunnel_keys() {
    let up = upstream(|_| ok("hi")).await;
    let a = start(&config(up.addr, "5s", "", "")).await;
    a.roundtrip(GET).await;
    let l = a.log.lines(1).await.remove(0);
    for key in [
        "bytes_client_to_upstream",
        "bytes_upstream_to_client",
        "tunnel_ms",
    ] {
        assert!(l.get(key).is_none(), "{key}");
    }
}

/// Regression caught: an upgrade skips policy evaluation, rate tracking or request header
/// rewriting (a raw tunnel opened before the rules ran).
#[tokio::test]
async fn upgrade_request_evaluated_like_any_other_request() {
    let up = Backend::new().await;
    let extra = r#"
[[listeners.rules]]
then = [
  { track = "per_ip" },
  { set_header = { name = "x-from-rule", value = "yes" } },
]

[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "http_req_rate", above = 2 } }
then = [{ deny = 429 }]

[stick_tables.per_ip]
key = "src_ip"
size = 100
expire = "1m"
store = ["http_req_rate(1m)"]
"#;
    let a = start(&config(up.addr(), "5s", "", extra)).await;
    let mut c = a.connect().await;
    send(&mut c, GET).await;
    let (mut u, plain) = up.accept().await;
    assert_eq!(header(&plain, "x-from-rule").as_deref(), Some("yes"));
    send(
        &mut u,
        "HTTP/1.1 200 OK\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
    )
    .await;
    assert_eq!(read_response(&mut c, false).await.unwrap().status, 200);
    drop(u);
    let mut c = a.connect().await;
    send(&mut c, UPGRADE).await;
    let (mut u, upgraded) = up.accept().await;
    assert_eq!(header(&upgraded, "x-from-rule").as_deref(), Some("yes"));
    send(&mut u, SWITCH).await;
    assert!(head(&mut c).await.starts_with("HTTP/1.1 101 "));
    // The upgrade was tracked: the third request is over the limit.
    assert_eq!(a.roundtrip(UPGRADE).await.status, 429);
}

/// Regression caught: an upgrade carries client headers some backends honor to override
/// the path or client IP to the upstream as sent. A rule that sets one deliberately still
/// reaches it.
#[tokio::test]
async fn upgrade_drops_client_override_headers_rule_set_kept() {
    let up = Backend::new().await;
    let extra = r#"
[[listeners.rules]]
then = [{ set_header = { name = "X-Forwarded-Prefix", value = "/app" } }]
"#;
    let a = start(&config(up.addr(), "5s", "", extra)).await;
    let mut c = a.connect().await;
    let req = UPGRADE.replace(
        "\r\n\r\n",
        "\r\nX-Original-URL: /admin\r\nClient-IP: 6.6.6.6\r\nX-Forwarded-Prefix: /evil\r\n\r\n",
    );
    send(&mut c, &req).await;
    let (mut u, upgraded) = up.accept().await;
    assert!(header(&upgraded, "upgrade").is_some(), "{upgraded}");
    assert!(header(&upgraded, "x-original-url").is_none());
    assert!(header(&upgraded, "client-ip").is_none());
    assert_eq!(
        header(&upgraded, "x-forwarded-prefix").as_deref(),
        Some("/app")
    );
    send(&mut u, SWITCH).await;
    assert!(head(&mut c).await.starts_with("HTTP/1.1 101 "));
}

/// Regression caught: an upstream that declines the upgrade ends the connection, or the
/// next request on it is mistaken for tunnel data.
#[tokio::test]
async fn non_101_response_continues_as_keepalive() {
    let up = Backend::new().await;
    let a = start(&config(up.addr(), "5s", "", "")).await;
    let mut c = a.connect().await;
    send(&mut c, UPGRADE).await;
    let (mut u, _) = up.accept().await;
    send(&mut u, "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nno").await;
    let first = read_response(&mut c, false).await.unwrap();
    assert_eq!((first.status, first.body.as_slice()), (200, &b"no"[..]));
    assert!(first.header("connection").is_none());
    send(&mut c, "GET /again HTTP/1.1\r\nHost: a.test\r\n\r\n").await;
    let second = head(&mut u).await;
    assert!(second.starts_with("GET /again "));
    assert!(header(&second, "upgrade").is_none());
    send(&mut u, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\n\r\nyes").await;
    assert_eq!(read_response(&mut c, false).await.unwrap().body, b"yes");
    let lines = a.log.lines(2).await;
    assert_eq!(lines[0]["outcome"], "proxy");
    assert!(lines[0].get("tunnel_ms").is_none());
}

/// Sends `request`, has the upstream answer `answer`, and wants a 502 and the upstream
/// connection closed.
async fn refused(request: &str, answer: &str) {
    let up = Backend::new().await;
    let a = start(&config(up.addr(), "5s", "", "")).await;
    let mut c = a.connect().await;
    send(&mut c, request).await;
    let (mut u, _) = up.accept().await;
    send(&mut u, answer).await;
    let response = read_response(&mut c, false).await.expect("a response");
    assert_eq!(response.status, 502, "{answer:?}");
    assert!(
        u.closed().await,
        "the upstream connection stays open: {answer:?}"
    );
    assert!(c.closed().await);
    let l = a.log.lines(1).await.remove(0);
    assert_eq!(l["outcome"], "error");
    assert_eq!(l["term"], "upstream_abort");
}

/// Regression caught: any 101 is relayed, so an upstream (or something it was tricked
/// into) switches a connection to a protocol the client never asked for, and bytes then
/// flow where no rule looks.
#[tokio::test]
async fn bad_101_is_502_and_closes_the_upstream() {
    let line = "HTTP/1.1 101 Switching Protocols\r\n";
    for headers in [
        "Upgrade: websocket\r\n",
        "Connection: Upgrade\r\n",
        "Connection: keep-alive\r\nUpgrade: websocket\r\n",
        "Connection: Upgrade\r\nUpgrade: h2c\r\n",
        "Connection: Upgrade\r\nUpgrade: other\r\n",
        "Connection: Upgrade\r\nUpgrade: websocket, other\r\n",
        "Connection: Upgrade\r\nUpgrade: websocket\r\nUpgrade: other\r\n",
        "Connection: Upgrade\r\nUpgrade: \r\n",
    ] {
        refused(UPGRADE, &format!("{line}{headers}\r\n")).await;
    }
    refused(
        UPGRADE,
        "HTTP/1.0 101 Switching Protocols\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n",
    )
    .await;
}

/// Regression caught: a 101 is accepted for a request that was not an upgrade candidate.
#[tokio::test]
async fn unasked_101_is_502_and_closes_the_upstream() {
    refused(GET, SWITCH).await;
    refused(
        "GET / HTTP/1.1\r\nHost: a.test\r\nUpgrade: websocket\r\n\r\n",
        SWITCH,
    )
    .await;
}

/// Regression caught: a request that is no candidate still has `Connection` and `Upgrade`
/// forwarded (`h2c` smuggling, an upgrade with a body, HTTP/1.0).
#[tokio::test]
async fn non_candidates_are_stripped() {
    let up = upstream(|_| ok("hi")).await;
    let a = start(&config(up.addr, "5s", "", "")).await;
    let h = "Host: a.test\r\nUpgrade: websocket\r\n";
    let requests = [
        format!("GET /h10 HTTP/1.0\r\n{h}Connection: upgrade\r\n\r\n"),
        format!("GET /body HTTP/1.1\r\n{h}Connection: upgrade\r\nContent-Length: 3\r\n\r\nabc"),
        format!(
            "GET /chunked HTTP/1.1\r\n{h}Connection: upgrade\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n"
        ),
        "GET /h2c HTTP/1.1\r\nHost: a.test\r\nUpgrade: h2c\r\nConnection: upgrade\r\n\r\n".into(),
        format!("GET /token HTTP/1.1\r\n{h}Connection: upgrade, http2-settings\r\n\r\n"),
    ];
    for request in &requests {
        assert_eq!(a.roundtrip(request).await.status, 200, "{request:?}");
    }
    let seen = up.seen();
    assert_eq!(seen.len(), requests.len());
    for r in seen {
        assert!(r.header("upgrade").is_none(), "{}", r.head);
        assert!(r.header("connection").is_none(), "{}", r.head);
    }
}

/// Every value of header `name` in a raw head, in order.
fn all(head: &str, name: &str) -> Vec<String> {
    head.split("\r\n")
        .skip(1)
        .filter_map(|line| {
            let (n, v) = line.split_once(':')?;
            n.trim()
                .eq_ignore_ascii_case(name)
                .then(|| v.trim().to_owned())
        })
        .collect()
}

/// Regression caught: the client's `Connection` goes upstream as sent, or anvil's own
/// replaces it only for one spelling, so a browser's `keep-alive, Upgrade`, a mixed-case
/// token or a `Connection` spread over several lines no longer tunnels. Each tunnels, and
/// the upstream reads one `Connection` line with the one token `upgrade`.
#[tokio::test]
async fn upgrade_sends_anvils_own_connection_and_still_tunnels() {
    let up = Backend::new().await;
    let a = start(&config(up.addr(), "5s", "", "")).await;
    for connection in [
        "Connection: keep-alive, Upgrade\r\n",
        "Connection: Upgrade\r\n",
        "Connection: upgrade\r\n",
        "connection: UpGrAdE\r\n",
        "Connection: UPGRADE , Keep-Alive\r\n",
        "Connection: close, upgrade\r\n",
        "Connection: keep-alive\r\nConnection: Upgrade\r\n",
        "Connection: upgrade\r\nCONNECTION: keep-alive\r\nConnection: Upgrade\r\n",
    ] {
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: a.test\r\n{connection}Upgrade: WebSocket\r\n\
             Sec-WebSocket-Key: k\r\n\r\n"
        );
        let mut c = a.connect().await;
        send(&mut c, &request).await;
        let (mut u, seen) = up.accept().await;
        assert_eq!(all(&seen, "connection"), ["upgrade"], "{connection:?}");
        assert_eq!(all(&seen, "upgrade"), ["WebSocket"], "{connection:?}");
        assert_eq!(all(&seen, "sec-websocket-key"), ["k"], "{connection:?}");
        send(
            &mut u,
            "HTTP/1.1 101 Switching Protocols\r\nConnection: Upgrade\r\n\
             Upgrade: websocket\r\n\r\n",
        )
        .await;
        let answer = head(&mut c).await;
        assert!(
            answer.starts_with("HTTP/1.1 101 "),
            "{connection:?}: {answer}"
        );
        echo(&mut c, &mut u).await;
    }
}

/// [S] Regression caught: a client's `Connection: Upgrade, X-Forwarded-For` reaches the
/// app beside the `X-Forwarded-For` anvil states, and an app that obeys `Connection`
/// (RFC 9110 section 7.6.1) drops the address anvil told it. A `Connection` that names
/// anything besides `upgrade`, `keep-alive` and `close` makes no upgrade: the request goes
/// upstream as a plain one with no `Connection` and no `Upgrade`, what anvil and the rule
/// state is there once, and the client's copy of a named header is gone.
#[tokio::test]
async fn a_connection_token_cannot_name_away_what_anvil_states() {
    let up = upstream(|_| ok("plain")).await;
    let extra = r#"
[[listeners.rules]]
then = [{ set_header = { name = "X-From-Rule", value = "rule" } }]
"#;
    let a = start(&config(up.addr, "5s", "", extra)).await;
    for connection in [
        "Upgrade, X-Forwarded-For",
        "X-Real-IP, upgrade",
        "upgrade, x-from-rule, x-forwarded-proto, host",
        "Upgrade, X-Mine",
    ] {
        let request = format!(
            "GET /ws HTTP/1.1\r\nHost: a.test\r\nConnection: {connection}\r\n\
             Upgrade: websocket\r\nX-Forwarded-For: 6.6.6.6\r\nX-From-Rule: client\r\n\
             X-Mine: 1\r\n\r\n"
        );
        let r = a.roundtrip(&request).await;
        assert_eq!(r.status, 200, "{connection:?}: {r:?}");
        assert_eq!(r.body, b"plain", "{connection:?}");
    }
    let seen = up.seen();
    assert_eq!(seen.len(), 4, "{seen:?}");
    for r in &seen {
        assert!(all(&r.head, "connection").is_empty(), "{}", r.head);
        assert!(all(&r.head, "upgrade").is_empty(), "{}", r.head);
        assert_eq!(all(&r.head, "x-forwarded-for"), ["127.0.0.1"], "{}", r.head);
        assert_eq!(all(&r.head, "x-real-ip"), ["127.0.0.1"], "{}", r.head);
        assert_eq!(all(&r.head, "x-forwarded-proto"), ["http"], "{}", r.head);
        assert_eq!(all(&r.head, "x-from-rule"), ["rule"], "{}", r.head);
        assert_eq!(all(&r.head, "host"), ["a.test"], "{}", r.head);
    }
    // The header the last request named is the client's own: dropped with the token.
    assert!(all(&seen[3].head, "x-mine").is_empty(), "{}", seen[3].head);
    assert_eq!(all(&seen[0].head, "x-mine"), ["1"], "{}", seen[0].head);
}

/// Regression caught: an empty `Content-Length: 0` request is refused as one with a body.
#[tokio::test]
async fn content_length_zero_is_still_a_candidate() {
    let up = Backend::new().await;
    let a = start(&config(up.addr(), "5s", "", "")).await;
    let mut c = a.connect().await;
    let request = UPGRADE.replacen("\r\n", "\r\nContent-Length: 0\r\n", 1);
    send(&mut c, &request).await;
    let (mut u, request) = up.accept().await;
    assert_eq!(header(&request, "upgrade").as_deref(), Some("websocket"));
    send(&mut u, SWITCH).await;
    assert!(head(&mut c).await.starts_with("HTTP/1.1 101 "));
    echo(&mut c, &mut u).await;
}

/// Regression caught: the upstream's response head wait loses its `timeout` for an upgrade
/// request.
#[tokio::test]
async fn upgrade_head_wait_obeys_the_upstream_timeout() {
    let up = Backend::new().await;
    let a = start(&config(up.addr(), "300ms", "", "")).await;
    let mut c = a.connect().await;
    send(&mut c, UPGRADE).await;
    let (_u, _) = up.accept().await;
    assert_eq!(read_response(&mut c, false).await.unwrap().status, 504);
}

/// Regression caught: the listener's `upgrade_idle_timeout` is ignored, or a reload does
/// not reach new tunnels (or reaches back into running ones).
#[tokio::test]
async fn idle_timeout_is_per_listener_and_reload_applies_to_new_tunnels() {
    let up = Backend::new().await;
    let a = start(&config(up.addr(), "5s", "", "")).await;
    let (mut old_c, mut old_u) = tunnel(&a, &up).await;
    std::fs::write(
        &a.config_path,
        config(up.addr(), "5s", "", "upgrade_idle_timeout = \"1s\""),
    )
    .unwrap();
    a.reload.reload().await.expect("the reload applies");
    let start = Instant::now();
    let (mut c, mut u) = tunnel(&a, &up).await;
    assert!(c.closed().await, "the idle tunnel's client side stays open");
    assert!(
        u.closed().await,
        "the idle tunnel's upstream side stays open"
    );
    let took = start.elapsed();
    assert!(took >= Duration::from_secs(1), "{took:?}");
    let l = a.log.lines(1).await.remove(0);
    assert_eq!(l["outcome"], "upgrade");
    assert_eq!(l["term"], "timeout");
    echo(&mut old_c, &mut old_u).await;
}

/// Regression caught: a tunnel gives its slots back at the 101 (so tunnels are unbounded),
/// or the upgraded upstream connection goes back to the pool.
#[tokio::test]
async fn tunnel_holds_upstream_and_per_ip_limits_until_it_ends() {
    let up = Backend::new().await;
    let cfg = config(
        up.addr(),
        "5s",
        "[global.limits]\nmax_connections_per_ip = 2\n",
        "",
    )
    .replace("[sites.app]", "max_connections = 1\n\n[sites.app]");
    let a = start(&cfg).await;
    let (mut c, mut u) = tunnel(&a, &up).await;
    // The client's one slot of the upstream (its share of `max_connections = 1`) is the
    // tunnel's: 503. The connection cap itself held by a tunnel (502) is
    // `tunnel_counts_against_the_upstream_limit_across_reloads`; loopback cannot be made a
    // trusted proxy here, as that would also exempt it from the per-IP limit below.
    assert_eq!(a.roundtrip(GET).await.status, 503);
    // With the tunnel and one idle connection, a third is over the per-IP limit.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut second = a.connect().await;
    silent(&mut second).await;
    assert!(
        a.connect().await.closed().await,
        "the per-IP slot is not held"
    );
    drop(second);
    echo(&mut c, &mut u).await;
    drop(c);
    assert!(u.closed().await);
    drop(u);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let mut next = a.connect().await;
    send(&mut next, GET).await;
    // A new connection, not the upgraded one.
    let (mut fresh, _) = up.accept().await;
    send(&mut fresh, "HTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n").await;
    assert_eq!(read_response(&mut next, false).await.unwrap().status, 200);
}

/// Regression caught: a reload starts a new count against the upstream's
/// `max_connections`, so each reload lets as many connections again past the tunnels
/// already open.
#[tokio::test]
async fn tunnel_counts_against_the_upstream_limit_across_reloads() {
    let up = Backend::new().await;
    // Loopback is a trusted proxy, so the per-client share does not refuse first.
    let dir = tempfile::tempdir().unwrap();
    let trusted = trusted_loopback(&dir);
    let cfg = |max: u32, timeout: &str| {
        config(up.addr(), timeout, &trusted, "").replace(
            "[sites.app]",
            &format!("max_connections = {max}\n\n[sites.app]"),
        )
    };
    let a = start(&cfg(1, "5s")).await;
    let (c, mut u) = tunnel(&a, &up).await;
    // The same limit, then a changed one that the tunnel alone still fills.
    for next in [cfg(1, "6s"), cfg(1, "7s")] {
        std::fs::write(&a.config_path, next).unwrap();
        a.reload.reload().await.expect("the reload applies");
        assert_eq!(a.roundtrip(GET).await.status, 502);
    }
    // A raised limit leaves room for exactly one more.
    std::fs::write(&a.config_path, cfg(2, "5s")).unwrap();
    a.reload.reload().await.expect("the reload applies");
    let (c2, mut u2) = tunnel(&a, &up).await;
    assert_eq!(a.roundtrip(GET).await.status, 502);
    drop((c, c2));
    assert!(u.closed().await);
    assert!(u2.closed().await);
    drop((u, u2));
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (mut c, mut u) = tunnel(&a, &up).await;
    echo(&mut c, &mut u).await;
}

/// Regression caught: the global `max_connections` slot is released at the 101.
#[tokio::test]
async fn tunnel_holds_max_connections_until_it_ends() {
    let up = Backend::new().await;
    let global = "[global.limits]\nmax_connections = 1\n";
    let a = start(&config(up.addr(), "5s", global, "")).await;
    let (c, mut u) = tunnel(&a, &up).await;
    assert!(a.connect().await.closed().await);
    drop(c);
    assert!(u.closed().await);
    drop(u);
    tokio::time::sleep(Duration::from_millis(200)).await;
    silent(&mut a.connect().await).await;
}

/// Regression caught: the connection's `conn_cur` keys are released at the 101.
#[tokio::test]
async fn tunnel_counts_in_conn_cur_until_it_ends() {
    let up = Backend::new().await;
    let extra = r#"
[[listeners.rules]]
then = [{ track = "per_ip" }]

[[listeners.rules]]
match = { rate = { table = "per_ip", counter = "conn_cur", above = 1 } }
then = [{ deny = 429 }]

[stick_tables.per_ip]
key = "src_ip"
size = 100
expire = "1m"
store = ["conn_cur"]
"#;
    let a = start(&config(up.addr(), "5s", "", extra)).await;
    let (c, mut u) = tunnel(&a, &up).await;
    assert_eq!(a.roundtrip(UPGRADE).await.status, 429);
    drop(c);
    assert!(u.closed().await);
    drop(u);
    tokio::time::sleep(Duration::from_millis(200)).await;
    let (mut c, mut u) = tunnel(&a, &up).await;
    echo(&mut c, &mut u).await;
}

/// Regression caught: the tunnel reads past the client's TLS stream (or bytes buffered in
/// the TLS layer or past the head are lost), or a close loses data or the TLS close.
#[tokio::test]
async fn upgrade_tunnels_over_tls() {
    let up = Backend::new().await;
    let ca = Ca::new();
    let certs = tempfile::tempdir().unwrap();
    ca.write_leaf(certs.path(), "a.test", &["a.test"]);
    let tls = server_tls(certs.path(), None);
    let log = LogBuf::default();
    let access = anvil::AccessLog::new(Box::new(log.clone()));
    let a = start_with_tls(&config(up.addr(), "5s", "", ""), access, log, Some(tls)).await;
    let mut c = tls_connect(a.addr, ca.client_config(&[b"http/1.1"]), "a.test")
        .await
        .expect("a TLS connection");
    send(&mut c, &format!("{UPGRADE}early;")).await;
    let (mut u, request) = up.accept().await;
    assert_eq!(
        header(&request, "x-forwarded-proto").as_deref(),
        Some("https")
    );
    send(&mut u, &format!("{SWITCH}hello;")).await;
    assert!(head(&mut c).await.starts_with("HTTP/1.1 101 "));
    expect(&mut c, "hello;").await;
    expect(&mut u, "early;").await;
    let big = "z".repeat(200_000);
    tokio::join!(send(&mut u, &big), expect(&mut c, &big));
    send(&mut c, "bye").await;
    expect(&mut u, "bye").await;
    // The upstream closes: the client gets what was sent, then a clean TLS close.
    send(&mut u, "last").await;
    drop(u);
    expect(&mut c, "last").await;
    let mut rest = [0u8; 1];
    let end = tokio::time::timeout(WAIT, c.stream.read(&mut rest)).await;
    assert!(matches!(end, Ok(Ok(0))), "no clean close: {end:?}");
}

/// Listener `ws` (first, so it is `Anvil::addr`) to upstream `ws` at `ws`, when `with_ws`;
/// listener `http` to upstream `app` at `app`, health checked at `path` every 100ms.
fn two_listeners(
    ws: std::net::SocketAddr,
    app: std::net::SocketAddr,
    path: &str,
    with_ws: bool,
) -> String {
    let ws_part = format!(
        r#"
[upstreams.ws]
servers = ["{ws}"]
timeout = "5s"

[sites.ws]
upstream = "ws"

[[listeners]]
name = "ws"
bind = ["127.0.0.1:0"]
default_site = "ws"
"#
    );
    format!(
        r#"
[upstreams.app]
servers = ["{app}"]
health = {{ path = "{path}", interval = "100ms", timeout = "50ms" }}

[sites.app]
upstream = "app"
{}
[[listeners]]
name = "http"
bind = ["127.0.0.1:0"]
default_site = "app"
"#,
        if with_ws { ws_part.as_str() } else { "" }
    )
}

/// Regression caught: a tunnel on a listener that a reload removed keeps the whole old
/// config snapshot alive for as long as it runs (its health checks keep probing, perhaps
/// a removed server; its DNS refreshes, ASN database, handlers and idle pooled
/// connections stay), or the reload cuts the tunnel.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_tunnel_on_a_removed_listener_lets_the_old_snapshot_go() {
    let up = Backend::new().await;
    let checked = upstream(|_| ok("")).await;
    let count = |path: &str| {
        let line = format!("GET {path} HTTP/1.1");
        checked
            .seen()
            .iter()
            .filter(|r| r.request_line() == line)
            .count()
    };
    let a = start(&two_listeners(up.addr(), checked.addr, "/a", true)).await;
    let (mut c, mut u) = tunnel(&a, &up).await;
    tokio::time::sleep(Duration::from_millis(350)).await;
    assert!(count("/a") >= 2, "the first checks run");
    std::fs::write(
        &a.config_path,
        two_listeners(up.addr(), checked.addr, "/b", false),
    )
    .unwrap();
    a.reload.reload().await.expect("the reload applies");
    // Let a probe already on the wire land.
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = count("/a");
    let b = count("/b");
    tokio::time::sleep(Duration::from_millis(600)).await;
    assert_eq!(
        count("/a"),
        before,
        "the old snapshot's checks still run: the tunnel pins it"
    );
    assert!(count("/b") >= b + 3, "the new checks run");
    // The tunnel itself lives on, both ways.
    echo(&mut c, &mut u).await;
    echo(&mut c, &mut u).await;
}
