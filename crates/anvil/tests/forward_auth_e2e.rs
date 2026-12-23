//! `forward_auth` end to end: anvil in front of a recording app and a scripted auth
//! service, both on loopback.

mod common;

use common::forward_auth::*;
use common::*;
use tokio::io::AsyncWriteExt;

/// [S] Regression caught: a gated request reaches the app before an auth service has
/// allowed it. The auth service here would answer 200; the gate does not ask it yet, so
/// every gated request is 503 with no body, whatever its method or body, no interim
/// response is written, and bytes left on the connection are never read as a request.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn gated_request_is_503_and_nothing_reaches_the_app() {
    let t = setup(|_| answer(200, &[("X-User", "ada")], b""), "", "").await;

    let r = t
        .anvil
        .roundtrip("GET /account HTTP/1.1\r\nHost: a.test\r\n\r\n")
        .await;
    assert_eq!(r.status, 503, "{r:?}");
    assert!(r.body.is_empty(), "{r:?}");

    // A body that reads as a second request: it is never read, the connection closes.
    let smuggled = "GET /smuggled HTTP/1.1\r\nHost: a.test\r\n\r\n";
    let mut c = t.anvil.connect().await;
    let req = format!(
        "POST /account HTTP/1.1\r\nHost: a.test\r\nContent-Length: {}\r\n\r\n{smuggled}",
        smuggled.len()
    );
    c.stream.write_all(req.as_bytes()).await.unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 503, "{r:?}");
    assert_eq!(r.header("connection").as_deref(), Some("close"), "{r:?}");
    let next = tokio::time::timeout(WAIT, c.read_head()).await.unwrap();
    assert_eq!(
        next, None,
        "a second answer on a connection that must close"
    );

    // `Expect: 100-continue`: the first and only answer is the 503, never a 100.
    let mut c = t.anvil.connect().await;
    c.stream
        .write_all(
            b"POST /account HTTP/1.1\r\nHost: a.test\r\nContent-Length: 4\r\n\
              Expect: 100-continue\r\n\r\n",
        )
        .await
        .unwrap();
    let r = read_response(&mut c, false).await.expect("a response");
    assert_eq!(r.status, 503, "{r:?}");
    let next = tokio::time::timeout(WAIT, c.read_head()).await.unwrap();
    assert_eq!(next, None, "an answer after the 503");

    t.app.settle().await;
    assert!(t.app.seen().is_empty(), "{:?}", t.app.seen());
    let lines = t.anvil.log.lines(3).await;
    assert_eq!(lines.len(), 3, "{lines:?}");
    for line in &lines {
        assert_eq!(line["status"], 503, "{line}");
    }
}
