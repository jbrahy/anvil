//! An upstream whose TLS handshake fails gives its socket back. This binary reads the
//! process-wide socket count, so it holds one test.

use anvil_capacity::sockets_held;
use anvil_config::Duration;
use anvil_config::schema::{Upstream, UpstreamTls};
use anvil_policy::Host;
use anvil_proxy::{ProxyBody, ProxyError, Upstreams};
use bytes::Bytes;
use http::{Method, Request};
use http_body_util::{BodyExt, Full};
use std::collections::BTreeMap;
use std::convert::Infallible;
use std::time::{Duration as StdDuration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// Regression caught: a connection whose TLS handshake fails is counted but never given
/// back, so every failed handshake lowers the headroom for good.
#[tokio::test]
async fn failed_tls_handshake_gives_the_socket_back() {
    let base = sockets_held();
    // Accepts, answers the ClientHello with garbage, and closes: connect succeeds,
    // the handshake fails.
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap().to_string();
    tokio::spawn(async move {
        loop {
            let (mut s, _) = l.accept().await.unwrap();
            let _ = s.write_all(b"not tls at all\r\n").await;
        }
    });
    let mut m = BTreeMap::new();
    m.insert(
        "u".to_string(),
        Upstream {
            servers: vec![addr.into()],
            health: None,
            connect_timeout: Some(Duration(StdDuration::from_secs(2))),
            timeout: Some(Duration(StdDuration::from_secs(5))),
            tls: Some(UpstreamTls {
                verify: false,
                sni: "host".to_string(),
                ca_file: None,
            }),
            max_connections: None,
            max_requests_per_client: None,
            adaptive_limit: None,
            all_backups: None,
        },
    );
    let ups = Upstreams::from_config(&m);
    let body: ProxyBody = Full::new(Bytes::new())
        .map_err(|e: Infallible| match e {})
        .boxed();
    let req = Request::builder()
        .method(Method::GET)
        .uri("/")
        .header("host", "site.test")
        .body(body)
        .unwrap();
    let e = ups
        .send("u", &Host::parse("site.test").unwrap(), req)
        .await
        .unwrap_err();
    assert_eq!(e, ProxyError::Connect);
    let end = Instant::now() + StdDuration::from_secs(2);
    while sockets_held() != base && Instant::now() < end {
        tokio::time::sleep(StdDuration::from_millis(10)).await;
    }
    assert_eq!(sockets_held(), base, "the failed handshake kept its count");
}
