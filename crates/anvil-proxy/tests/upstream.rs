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
        client_ip: "127.0.0.1".parse().unwrap(),
        request_ops: vec![],
        response_ops: vec![],
        tracks: vec![],
        limited: None,
        ambiguous_path: false,
        real_ip_header: false,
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
