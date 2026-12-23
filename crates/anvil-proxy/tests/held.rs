//! Upstream sockets count in the process-wide socket count. This binary reads that count,
//! so it holds nothing else and its tests take turns.

use anvil_capacity::sockets_held;
use anvil_config::Duration;
use anvil_config::schema::Upstream;
use anvil_policy::Host;
use anvil_proxy::{ProxyBody, Upstreams};
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::{Duration as StdDuration, Instant};
use tokio::net::TcpListener;
use tokio::sync::Mutex;

static TURN: Mutex<()> = Mutex::const_new(());

async fn fake() -> String {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (s, _) = l.accept().await.unwrap();
            tokio::spawn(async move {
                let svc = service_fn(|_req: Request<hyper::body::Incoming>| async {
                    Ok::<_, Infallible>(http::Response::new(Full::new(Bytes::from_static(b"ok"))))
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(s), svc)
                    .await;
            });
        }
    });
    addr
}

fn cfg(addr: String) -> BTreeMap<String, Upstream> {
    let mut m = BTreeMap::new();
    m.insert(
        "u".to_string(),
        Upstream {
            servers: vec![addr.into()],
            health: None,
            connect_timeout: Some(Duration(StdDuration::from_millis(1000))),
            timeout: Some(Duration(StdDuration::from_millis(5000))),
            tls: None,
            max_connections: None,
            max_requests_per_client: None,
            adaptive_limit: None,
            all_backups: None,
        },
    );
    m
}

/// Polls for up to 2 s: some counts drop when a background task notices a close.
async fn settles_at(want: usize) -> bool {
    let end = Instant::now() + StdDuration::from_secs(2);
    while Instant::now() < end {
        if sockets_held() == want {
            return true;
        }
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    sockets_held() == want
}

/// Regression caught: an upstream connection is not counted, so the per-accept
/// descriptor check cannot see the descriptors a pooled connection keeps, or the count
/// outlives the connection.
#[tokio::test]
async fn pooled_upstream_connection_is_counted_until_evicted() {
    let _turn = TURN.lock().await;
    let base = sockets_held();
    let addr = fake().await;
    let ups = Upstreams::from_config(&cfg(addr));
    let body: ProxyBody = Full::new(Bytes::new())
        .map_err(|e: Infallible| match e {})
        .boxed();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .body(body)
        .unwrap();
    let resp = ups
        .send("u", &Host::parse("site.test").unwrap(), req)
        .await
        .unwrap();
    resp.into_body().collect().await.unwrap();
    assert!(settles_at(base + 1).await, "held {}", sockets_held());
    // Still pooled and idle: still counted.
    tokio::time::sleep(StdDuration::from_millis(100)).await;
    assert_eq!(sockets_held(), base + 1);
    drop(ups);
    assert!(settles_at(base).await, "held {}", sockets_held());
}
