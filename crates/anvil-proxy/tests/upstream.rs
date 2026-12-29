use anvil_config::Duration;
use anvil_config::schema::Upstream;
use anvil_policy::Host;
use anvil_proxy::{AdminState, ProxyBody, ProxyError, Upstreams, check_upstream_response};
use bytes::Bytes;
use http::{HeaderMap, Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration as StdDuration;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

#[derive(Debug, Clone)]
struct Seen {
    method: Method,
    uri: String,
    headers: HeaderMap,
    body: Vec<u8>,
}

type Log = Arc<Mutex<Vec<Seen>>>;

/// A hyper server on loopback. Returns its address and what it saw.
async fn fake(
    delay: StdDuration,
    resp_headers: Vec<(&'static str, &'static str)>,
) -> (String, Log) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let log: Log = Arc::default();
    let log2 = log.clone();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            let log = log2.clone();
            let rh = resp_headers.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<hyper::body::Incoming>| {
                    let log = log.clone();
                    let rh = rh.clone();
                    async move {
                        let (p, b) = req.into_parts();
                        let body = b.collect().await.unwrap().to_bytes().to_vec();
                        log.lock().unwrap().push(Seen {
                            method: p.method,
                            uri: p.uri.to_string(),
                            headers: p.headers,
                            body,
                        });
                        tokio::time::sleep(delay).await;
                        let mut r = http::Response::new(Full::new(Bytes::from_static(b"ok")));
                        for (k, v) in rh {
                            r.headers_mut().append(k, v.parse().unwrap());
                        }
                        Ok::<_, Infallible>(r)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    (addr, log)
}

fn cfg(servers: Vec<String>, connect_ms: u64, timeout_ms: u64) -> BTreeMap<String, Upstream> {
    let mut m = BTreeMap::new();
    m.insert(
        "u".to_string(),
        Upstream {
            servers: servers.into_iter().map(Into::into).collect(),
            health: None,
            connect_timeout: Some(Duration(StdDuration::from_millis(connect_ms))),
            timeout: Some(Duration(StdDuration::from_millis(timeout_ms))),
            tls: None,
            max_connections: None,
            max_requests_per_client: None,
            adaptive_limit: None,
            all_backups: None,
        },
    );
    m
}

fn host() -> Host {
    Host::parse("site.test").unwrap()
}

fn body(b: &'static str) -> ProxyBody {
    Full::new(Bytes::from_static(b.as_bytes()))
        .map_err(|e: Infallible| match e {})
        .boxed()
}

fn req(method: Method, pq: &str, headers: &[(&str, &str)], b: &'static str) -> Request<ProxyBody> {
    let mut r = Request::builder().method(method).uri(pq);
    for (k, v) in headers {
        r = r.header(*k, *v);
    }
    r.body(body(b)).unwrap()
}

#[tokio::test]
async fn forwards_method_path_query_and_host() {
    let (addr, log) = fake(StdDuration::ZERO, vec![]).await;
    let ups = Upstreams::from_config(&cfg(vec![addr], 1000, 5000));
    let resp = ups
        .send(
            "u",
            &host(),
            req(
                Method::POST,
                "/a/b?x=1&y=2",
                &[("host", "site.test")],
                "hello",
            ),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 200);
    let seen = log.lock().unwrap()[0].clone();
    assert_eq!(seen.method, Method::POST);
    assert_eq!(seen.uri, "/a/b?x=1&y=2");
    assert_eq!(seen.headers["host"], "site.test");
    assert_eq!(seen.body, b"hello");
}

#[tokio::test]
async fn client_content_length_not_forwarded() {
    let (addr, log) = fake(StdDuration::ZERO, vec![]).await;
    let ups = Upstreams::from_config(&cfg(vec![addr], 1000, 5000));
    let c: HeaderMap = [("content-length", "0005"), ("transfer-encoding", "chunked")]
        .iter()
        .map(|(k, v)| (k.parse().unwrap(), v.parse().unwrap()))
        .collect();
    let valid = anvil_message::ValidRequest {
        host: anvil_policy::Host::parse("site.test").unwrap(),
        host_header: "site.test".parse().unwrap(),
        path: anvil_policy::NormalizedPath::parse("/").unwrap(),
        query: None,
    };
    let dec = anvil_policy::Decision {
        outcome: anvil_policy::Outcome::Proxy {
            site: "s".into(),
            upstream: "u".into(),
        },
        payment: None,
        auth: None,
        client_ip: "127.0.0.1".parse().unwrap(),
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
    let hdrs = anvil_proxy::upstream_request_headers(&c, &valid, &dec, "http", false).unwrap();
    let mut r = Request::builder()
        .method("POST")
        .uri("/")
        .body(body("hello"))
        .unwrap();
    *r.headers_mut() = hdrs;
    ups.send("u", &host(), r).await.unwrap();
    let seen = log.lock().unwrap()[0].clone();
    assert_eq!(
        seen.headers
            .get_all("content-length")
            .iter()
            .collect::<Vec<_>>(),
        vec!["5"]
    );
    assert!(seen.headers.get("transfer-encoding").is_none());
    assert_eq!(seen.body, b"hello");
}

#[tokio::test]
async fn round_robin_over_two_servers() {
    let (a1, l1) = fake(StdDuration::from_millis(200), vec![]).await;
    let (a2, l2) = fake(StdDuration::from_millis(200), vec![]).await;
    let ups = Upstreams::from_config(&cfg(vec![a1, a2], 1000, 5000));
    // Round-robin is per request (amended in plan 1d fix round 2; it was per new
    // connection). Concurrent requests alternate servers.
    let h = host();
    let one = || ups.send("u", &h, req(Method::GET, "/", &[], ""));
    let (r1, r2, r3, r4) = tokio::join!(one(), one(), one(), one());
    for r in [r1, r2, r3, r4] {
        r.unwrap();
    }
    assert_eq!(l1.lock().unwrap().len(), 2);
    assert_eq!(l2.lock().unwrap().len(), 2);
}

/// Regression caught: the server is chosen once per connection, so sequential requests
/// on a keep-alive connection all go to one server.
#[tokio::test]
async fn round_robin_is_per_request() {
    let (a1, l1) = fake(StdDuration::ZERO, vec![]).await;
    let (a2, l2) = fake(StdDuration::ZERO, vec![]).await;
    let ups = Upstreams::from_config(&cfg(vec![a1, a2], 1000, 5000));
    let h = host();
    for _ in 0..6 {
        let r = ups
            .send("u", &h, req(Method::GET, "/", &[], ""))
            .await
            .unwrap();
        http_body_util::BodyExt::collect(r.into_body())
            .await
            .unwrap();
    }
    assert_eq!(l1.lock().unwrap().len(), 3);
    assert_eq!(l2.lock().unwrap().len(), 3);
}

/// Regression caught: each `Upstreams` generation keeps its own admin state, so a
/// request still served by the snapshot before a reload (a retired listener's connection)
/// reaches a server the operator has since drained.
#[tokio::test]
async fn admin_state_is_shared_between_generations() {
    let (a, seen) = fake(StdDuration::ZERO, vec![]).await;
    let config = cfg(vec![a.clone()], 1000, 5000);
    let old = Upstreams::from_config(&config);
    let new = Upstreams::replacing(&config, Some(&old));
    new.set_admin_state("u", &a, AdminState::Drain).unwrap();
    let err = old
        .send("u", &host(), req(Method::GET, "/", &[], ""))
        .await
        .err();
    assert_eq!(err, Some(ProxyError::NoServer));
    assert_eq!(seen.lock().unwrap().len(), 0);
    // Built without a predecessor, a server starts up.
    let fresh = Upstreams::from_config(&config);
    assert!(fresh.servers().all(|s| s.admin == AdminState::Up));
}

#[tokio::test]
async fn connect_refused_is_502() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    drop(l);
    let ups = Upstreams::from_config(&cfg(vec![addr], 1000, 5000));
    let e = ups
        .send("u", &host(), req(Method::GET, "/", &[], ""))
        .await
        .unwrap_err();
    assert!(matches!(e, ProxyError::Connect), "{e:?}");
    assert_eq!(e.status(), 502);
}

#[tokio::test]
async fn slow_upstream_is_504() {
    let (addr, _) = fake(StdDuration::from_secs(1), vec![]).await;
    let ups = Upstreams::from_config(&cfg(vec![addr], 1000, 200));
    let e = ups
        .send("u", &host(), req(Method::GET, "/", &[], ""))
        .await
        .unwrap_err();
    assert!(matches!(e, ProxyError::Timeout), "{e:?}");
    assert_eq!(e.status(), 504);
}

#[tokio::test]
async fn upstream_101_is_protocol_error() {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = [0u8; 4096];
                let _ = tokio::io::AsyncReadExt::read(&mut s, &mut buf).await;
                let _ = s
                    .write_all(b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n")
                    .await;
                tokio::time::sleep(StdDuration::from_secs(2)).await;
            });
        }
    });
    let ups = Upstreams::from_config(&cfg(vec![addr], 1000, 5000));
    let mut resp = ups
        .send("u", &host(), req(Method::GET, "/", &[], ""))
        .await
        .unwrap();
    let e = check_upstream_response(&mut resp).unwrap_err();
    assert!(matches!(e, ProxyError::Protocol), "{e:?}");
    assert_eq!(e.status(), 502);
}

#[tokio::test]
async fn response_hop_by_hop_stripped() {
    let (addr, _) = fake(
        StdDuration::ZERO,
        vec![
            ("connection", "x-hop"),
            ("x-hop", "1"),
            ("keep-alive", "timeout=5"),
            ("x-keep", "yes"),
        ],
    )
    .await;
    let ups = Upstreams::from_config(&cfg(vec![addr], 1000, 5000));
    let mut resp = ups
        .send("u", &host(), req(Method::GET, "/", &[], ""))
        .await
        .unwrap();
    check_upstream_response(&mut resp).unwrap();
    for n in ["connection", "x-hop", "keep-alive"] {
        assert!(resp.headers().get(n).is_none(), "{n}");
    }
    assert_eq!(resp.headers()["x-keep"], "yes");
}

fn share_cfg(share: u32) -> BTreeMap<String, Upstream> {
    let mut c = cfg(vec!["127.0.0.1:1".into()], 100, 1000);
    c.get_mut("u").unwrap().max_requests_per_client = Some(share);
    c
}

#[test]
fn client_slots_are_per_client_and_unknown_upstream_is_connect() {
    let ups = Upstreams::from_config(&share_cfg(1));
    let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let _held = ups.client_slot("u", a).unwrap();
    assert!(matches!(
        ups.client_slot("u", a),
        Err(ProxyError::ClientLimit)
    ));
    assert!(ups.client_slot("u", "192.0.2.2".parse().unwrap()).is_ok());
    assert!(matches!(
        ups.client_slot("nope", a),
        Err(ProxyError::Connect)
    ));
    assert_eq!(
        ProxyError::ClientLimit.to_string(),
        "upstream client share reached"
    );
    assert_eq!(
        ProxyError::ClientLimit.status(),
        http::StatusCode::SERVICE_UNAVAILABLE
    );
}

#[test]
fn replacing_keeps_client_counts() {
    let first = Upstreams::from_config(&share_cfg(2));
    let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let held = first.client_slot("u", a).unwrap();
    let second = Upstreams::replacing(&share_cfg(2), Some(&first));
    // Still at 1 of 2: exactly one more fits.
    let _second_slot = second.client_slot("u", a).unwrap();
    assert!(matches!(
        second.client_slot("u", a),
        Err(ProxyError::ClientLimit)
    ));
    drop(held);
    assert!(second.client_slot("u", a).is_ok());
}

#[test]
fn a_lowered_share_refuses_until_the_client_is_under_it() {
    let first = Upstreams::from_config(&share_cfg(3));
    let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let s1 = first.client_slot("u", a).unwrap();
    let s2 = first.client_slot("u", a).unwrap();
    let second = Upstreams::replacing(&share_cfg(1), Some(&first));
    // Nothing in flight is cut, and a new request is refused while 2 are held.
    assert!(matches!(
        second.client_slot("u", a),
        Err(ProxyError::ClientLimit)
    ));
    drop(s1);
    assert!(matches!(
        second.client_slot("u", a),
        Err(ProxyError::ClientLimit)
    ));
    drop(s2);
    assert!(second.client_slot("u", a).is_ok());
}

/// Regression caught: with `max_requests_per_client` unset the share is still derived from
/// `max_connections` (1024 / 8 = 128) instead of following the live limit (64 / 8 = 8).
#[test]
fn unset_client_share_follows_the_limit() {
    let ups = Upstreams::from_config(&cfg(vec!["127.0.0.1:1".into()], 100, 1000));
    let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let held: Vec<_> = (0..8).map(|_| ups.client_slot("u", a).unwrap()).collect();
    assert!(matches!(
        ups.client_slot("u", a),
        Err(ProxyError::ClientLimit)
    ));
    let (name, report, _) = ups.limiter_report().next().unwrap();
    assert_eq!((name, report.limit, report.client_share), ("u", 64, 8));
    drop(held);
}

/// Regression caught: the live limit refuses nothing (or queues), or a refusal is not
/// counted where the status output reads it.
#[test]
fn admit_refuses_with_overload_when_full() {
    let mut c = cfg(vec!["127.0.0.1:1".into()], 100, 1000);
    // The ceiling bounds the live limit: one request at a time.
    c.get_mut("u").unwrap().max_connections = Some(1);
    let ups = Upstreams::from_config(&c);
    let first = ups.admit("u").unwrap();
    assert!(matches!(ups.admit("u"), Err(ProxyError::Overload)));
    assert!(matches!(ups.admit("nope"), Err(ProxyError::Connect)));
    let (_, report, _) = ups.limiter_report().next().unwrap();
    assert_eq!((report.in_flight, report.refused_overload), (1, 1));
    assert_eq!(ups.take_refused_reports(), vec![("u".to_string(), 1)]);
    assert_eq!(ups.take_refused_reports(), vec![]);
    first.finish_neither();
    assert!(ups.admit("u").is_ok());
    assert_eq!(ProxyError::Overload.to_string(), "upstream overloaded");
    assert_eq!(
        ProxyError::Overload.status(),
        http::StatusCode::SERVICE_UNAVAILABLE
    );
}

/// Regression caught: with `adaptive_limit = false` admission still refuses at the
/// adaptive limit.
#[test]
fn adaptive_off_never_refuses() {
    let mut c = cfg(vec!["127.0.0.1:1".into()], 100, 1000);
    c.get_mut("u").unwrap().adaptive_limit = Some(false);
    let ups = Upstreams::from_config(&c);
    let held: Vec<_> = (0..200).map(|_| ups.admit("u").unwrap()).collect();
    let (_, report, _) = ups.limiter_report().next().unwrap();
    assert_eq!((report.limit, report.connection_cap), (1024, 1024));
    assert_eq!(report.in_flight, 200);
    drop(held);
}

/// Regression caught: `ClientLimit` and `Limit` refusals are not counted per upstream, so
/// the status output cannot tell them apart from overload.
#[tokio::test]
async fn client_limit_and_limit_errors_count_in_the_pool_counters() {
    let (addr, _) = fake(StdDuration::from_millis(300), vec![]).await;
    let mut c = cfg(vec![addr], 1000, 5000);
    c.get_mut("u").unwrap().max_connections = Some(1);
    c.get_mut("u").unwrap().max_requests_per_client = Some(1);
    let ups = Upstreams::from_config(&c);
    let a: std::net::IpAddr = "192.0.2.1".parse().unwrap();
    let _slot = ups.client_slot("u", a).unwrap();
    assert!(matches!(
        ups.client_slot("u", a),
        Err(ProxyError::ClientLimit)
    ));
    // One connection is busy, so the second request needs a new one: `Limit`.
    let h = host();
    let (r1, r2) = tokio::join!(ups.send("u", &h, req(Method::GET, "/", &[], "")), async {
        tokio::time::sleep(StdDuration::from_millis(100)).await;
        ups.send("u", &h, req(Method::GET, "/", &[], "")).await
    },);
    assert!(r1.is_ok());
    assert!(matches!(r2, Err(ProxyError::Limit)));
    let (_, _, counters) = ups.limiter_report().next().unwrap();
    assert_eq!(counters.refused_client, 1);
    assert_eq!(counters.refused_connections, 1);
    assert_eq!(counters.connections, 1);
}

/// A raw server: the body of each answer is `<connection>.<requests before it on that
/// connection>`. A request for `/q` gets its answer twice, the second one unasked. The
/// second value is how many connections are open now.
async fn numbered() -> (String, Arc<std::sync::atomic::AtomicUsize>) {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    let open = Arc::new(AtomicUsize::new(0));
    let all = open.clone();
    tokio::spawn(async move {
        let mut next = 0usize;
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let conn = next;
            next += 1;
            let open = all.clone();
            open.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut nth = 0;
                loop {
                    // One bodyless request head.
                    let end = loop {
                        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(i + 4);
                        }
                        let mut chunk = [0u8; 1024];
                        match s.read(&mut chunk).await {
                            Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                            _ => break None,
                        }
                    };
                    let Some(end) = end else { break };
                    let twice = buf.starts_with(b"GET /q ");
                    buf.drain(..end);
                    let body = format!("{conn}.{nth}");
                    let one = format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    let out = if twice { one.repeat(2) } else { one };
                    if s.write_all(out.as_bytes()).await.is_err() {
                        break;
                    }
                    nth += 1;
                }
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    (addr, open)
}

/// [S] Regression caught: `send_once` sends on a connection that carried a request
/// before, or leaves its connection where a later request finds it. Either way an answer
/// the server wrote twice is read as the answer to somebody else's request. Also: the
/// pooled `send` stops sharing connections, or a `send_once` connection stays open after
/// its answer and keeps its place under the connection cap.
#[tokio::test]
async fn send_once_is_alone_on_its_connection() {
    use std::sync::atomic::Ordering;
    let (addr, open) = numbered().await;
    let c = cfg(vec![addr], 1000, 5000);
    let ups = Upstreams::from_config(&c);
    let h = host();
    let text = |r: Result<http::Response<hyper::body::Incoming>, ProxyError>| async {
        let body = r.expect("an answer").into_body().collect().await;
        String::from_utf8(body.unwrap().to_bytes().to_vec()).unwrap()
    };
    let closed_to = |n: usize| {
        let open = open.clone();
        async move {
            tokio::time::timeout(StdDuration::from_secs(5), async {
                while open.load(Ordering::SeqCst) != n {
                    tokio::time::sleep(StdDuration::from_millis(5)).await;
                }
            })
            .await
            .unwrap_or_else(|_| {
                panic!("{} connections open, not {n}", open.load(Ordering::SeqCst))
            });
        }
    };

    // `<connection>.<requests before it>` as numbers.
    let place = |got: String| -> (usize, usize) {
        let (conn, nth) = got.split_once('.').expect("conn.nth");
        (conn.parse().unwrap(), nth.parse().unwrap())
    };
    // A pooled request until one is sent on a connection an earlier one used. (A
    // connection goes back to the pool a moment after its answer is read, so the very
    // next request may still open another.) Returns how many connections that took.
    let pooled_until_shared = || async {
        for sent in 1..=20 {
            let got = text(ups.send("u", &h, req(Method::GET, "/app", &[], "")).await).await;
            let (conn, nth) = place(got);
            if nth > 0 {
                return conn;
            }
            assert!(sent < 20, "the pooled client never shares a connection");
        }
        unreachable!()
    };

    // The pooled client shares connections, as before.
    pooled_until_shared().await;
    let pooled = open.load(Ordering::SeqCst);
    assert!(pooled >= 1);
    // With those idle in the pool, each `send_once` opens its own connection, is first
    // on it, and the answer written twice is read by nobody. `/one` is answered once: a
    // connection kept after it would be whole and ready to be used again. No request
    // here says `Connection: close`: the client alone is what keeps them apart.
    let mut newest = pooled - 1;
    for path in ["/one", "/one", "/q", "/one"] {
        let got = text(
            ups.send_once("u", &h, req(Method::GET, path, &[], ""))
                .await,
        )
        .await;
        let (conn, nth) = place(got);
        assert!(
            conn > newest,
            "{path}: sent on connection {conn}, not a new one"
        );
        assert_eq!(nth, 0, "{path}");
        newest = conn;
        // Closed once answered: only the pooled connections are left.
        closed_to(pooled).await;
    }
    // The pool was not taken from and not disturbed: a pooled request is again sent on
    // a pooled connection, never on one `send_once` opened, and finds no second answer.
    let conn = pooled_until_shared().await;
    assert!(conn < pooled, "a pooled request on connection {conn}");
}

/// A raw server that answers each connection's one request with the bytes `answer` has
/// for its path, then closes.
async fn canned(answer: fn(&str) -> &'static str) -> String {
    use tokio::io::AsyncReadExt;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let mut buf = Vec::new();
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    let mut chunk = [0u8; 1024];
                    match s.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let head = String::from_utf8_lossy(&buf).into_owned();
                let path = head.split(' ').nth(1).unwrap_or_default();
                let _ = s.write_all(answer(path).as_bytes()).await;
            });
        }
    });
    addr
}

/// [S] Regression caught: an answer to `send_once` with both a `Content-Length` and a
/// `Transfer-Encoding` looks like any chunked answer: the HTTP client drops the length,
/// and the response does not say that it was there. Also: an answer that states its end
/// once is reported as stating it twice, or a response comes without the report.
#[tokio::test]
async fn send_once_reports_an_end_stated_twice() {
    let addr = canned(|path| match path {
        "/length" => "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok",
        "/chunked" => "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\n\r\n",
        "/both" => {
            "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n\
             2\r\nok\r\n0\r\n\r\n"
        }
        "/both-reversed" => {
            "HTTP/1.1 200 OK\r\ntransfer-encoding: chunked\r\ncontent-length: 2\r\n\r\n\
             2\r\nok\r\n0\r\n\r\n"
        }
        "/both-after-100" => {
            "HTTP/1.1 100 Continue\r\n\r\n\
             HTTP/1.1 200 OK\r\nContent-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n\
             2\r\nok\r\n0\r\n\r\n"
        }
        // The body only looks like the two fields.
        "/in-body" => {
            "HTTP/1.1 200 OK\r\nContent-Length: 48\r\n\r\n\
             Content-Length: 2\r\nTransfer-Encoding: chunked\r\n\r\n"
        }
        other => panic!("no answer for {other}"),
    })
    .await;
    let c = cfg(vec![addr], 1000, 5000);
    let ups = Upstreams::from_config(&c);
    let h = host();
    for (path, twice) in [
        ("/length", false),
        ("/chunked", false),
        ("/both", true),
        ("/both-reversed", true),
        ("/both-after-100", true),
        ("/in-body", false),
    ] {
        let resp = ups
            .send_once("u", &h, req(Method::GET, path, &[], ""))
            .await
            .unwrap_or_else(|e| panic!("{path}: {e:?}"));
        let end = resp
            .extensions()
            .get::<anvil_proxy::AnswerEnd>()
            .unwrap_or_else(|| panic!("{path}: no report"));
        assert_eq!(end.stated_twice(), twice, "{path}");
        // The client has dropped the length: the headers alone do not show it.
        if twice {
            assert!(!resp.headers().contains_key("content-length"), "{path}");
        }
    }
    // The pooled client is as it was: it reads such an answer by the coding and reports
    // nothing.
    let resp = ups
        .send("u", &h, req(Method::GET, "/both", &[], ""))
        .await
        .unwrap();
    assert!(resp.extensions().get::<anvil_proxy::AnswerEnd>().is_none());
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    assert_eq!(&body[..], b"ok");
}

/// Regression caught: a `send_once` connection is reset when it is dropped, and a
/// request larger than one segment (here about 400 kB of headers, read slowly by the
/// server) is cut by that reset before the server has it all, or its answer is lost.
/// The server never closes first, so every connection here is closed by the reset.
#[tokio::test]
async fn send_once_sends_a_large_request_whole_before_it_resets() {
    use tokio::io::AsyncReadExt;
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                // The head, a few kilobytes at a time, letting other tasks run between.
                let mut buf = Vec::new();
                while !buf.ends_with(b"\r\n\r\n") {
                    let mut chunk = [0u8; 4096];
                    match s.read(&mut chunk).await {
                        Ok(n) if n > 0 => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                    tokio::task::yield_now().await;
                }
                let body = buf.len().to_string();
                let answer = format!(
                    "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n{body}",
                    body.len()
                );
                if s.write_all(answer.as_bytes()).await.is_err() {
                    return;
                }
                // Until the client ends the connection.
                let mut rest = [0u8; 64];
                while matches!(s.read(&mut rest).await, Ok(n) if n > 0) {}
            });
        }
    });
    let c = cfg(vec![addr], 1000, 5000);
    let ups = Upstreams::from_config(&c);
    let h = host();
    let value: &'static str = Box::leak("v".repeat(8000).into_boxed_str());
    let names: Vec<String> = (0..50).map(|i| format!("x-large-{i}")).collect();
    let headers: Vec<(&str, &str)> = names.iter().map(|n| (n.as_str(), value)).collect();
    for i in 0..20 {
        let resp = ups
            .send_once("u", &h, req(Method::GET, "/q", &headers, ""))
            .await
            .unwrap_or_else(|e| panic!("request {i}: {e:?}"));
        let body = resp.into_body().collect().await.unwrap().to_bytes();
        let seen: usize = std::str::from_utf8(&body).unwrap().parse().unwrap();
        // Every header arrived: 50 values of 8000 bytes, plus names and the rest.
        assert!(
            seen > 50 * 8000,
            "request {i}: the server read {seen} bytes"
        );
    }
}
