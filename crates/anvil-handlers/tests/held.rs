//! A handler's outbound connection counts in the process-wide socket count. This binary
//! reads that count, so its tests take turns. Loopback fakes only (see `click_redirect.rs`).

mod common;

use anvil_capacity::sockets_held;
use anvil_handlers::Handler;
use common::*;
use http::StatusCode;
use std::time::{Duration, Instant};
use tokio::sync::Mutex;

static TURN: Mutex<()> = Mutex::const_new(());

/// Polls for up to 2 s: the count drops when a background task notices a close.
async fn settles_at(want: usize) -> bool {
    let end = Instant::now() + Duration::from_secs(2);
    while Instant::now() < end {
        if sockets_held() == want {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    sockets_held() == want
}

/// Regression caught: a handler's fetch is not counted, so the per-accept descriptor
/// check cannot see the descriptor it uses, or the count outlives the fetch.
#[tokio::test]
async fn handler_fetch_is_counted_while_it_lasts() {
    let _turn = TURN.lock().await;
    let base = sockets_held();
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");

    // An answered request gives its socket back.
    let r = w.handler().handle(&get("/Aabc123")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert!(settles_at(base).await, "held {}", sockets_held());

    // A fetch the click server never answers holds one, until it is dropped.
    w.click.route("/click", Reply::Stall);
    let handler = w.handler();
    let pending = tokio::spawn(async move { handler.handle(&get("/Aabc123")).await });
    assert!(settles_at(base + 1).await, "held {}", sockets_held());
    pending.abort();
    let _ = pending.await;
    assert!(settles_at(base).await, "held {}", sockets_held());
}
