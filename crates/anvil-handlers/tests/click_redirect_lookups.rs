//! The lookup bounds of `GuardedClient`, in a test binary of their own: they are process
//! wide, and this test leaves lookups hanging for the rest of the process. Loopback fakes
//! only, as in `click_redirect.rs`: names under `hang.test` never answer, every other name
//! answers only if the test lists it.

mod common;

use anvil_handlers::Handler;
use anvil_proxy::{Lookup, Resolve};
use common::*;
use http::StatusCode;
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Answers the names it lists, never answers a name under `hang.test`, and records every
/// lookup.
#[derive(Clone, Default)]
struct HangDns(Arc<HangState>);

#[derive(Default)]
struct HangState {
    answers: Mutex<HashMap<String, IpAddr>>,
    calls: Mutex<Vec<String>>,
}

impl HangDns {
    fn answer(&self, name: &str, ip: &str) {
        self.0
            .answers
            .lock()
            .unwrap()
            .insert(name.to_owned(), ip.parse().unwrap());
    }
    fn calls(&self, f: impl Fn(&str) -> bool) -> usize {
        self.0.calls.lock().unwrap().iter().filter(|n| f(n)).count()
    }
}

impl Resolve for HangDns {
    fn resolve(&self, host: &str) -> Lookup {
        self.0.calls.lock().unwrap().push(host.to_owned());
        if host.ends_with(".hang.test") {
            return Box::pin(std::future::pending());
        }
        let found = self.0.answers.lock().unwrap().get(host).copied();
        Box::pin(async move {
            let ip = found.ok_or_else(|| io::Error::other("name not in the fixture"))?;
            Ok(vec![SocketAddr::new(ip, 0)])
        })
    }
}

async fn until(what: &str, f: impl Fn() -> bool) {
    let deadline = std::time::Instant::now() + Duration::from_secs(4);
    while !f() {
        assert!(std::time::Instant::now() < deadline, "never: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// Regression caught, one phase each:
/// 1. concurrent lookups of one name each take a slot (a black-hole name server then fills
///    them all with a few chains);
/// 2. the destination bound is per client, so a reload (a new client) gets fresh slots and
///    stuck lookups pile up without bound;
/// 3. the click server shares the destination slots, so filling them stops every click.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn lookups_are_shared_per_name_bounded_process_wide_and_reserved_for_the_click_server() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.map_addr(SocketAddr::new(PUB1.parse().unwrap(), 80), a.addr);
    let dns = HangDns::default();
    dns.answer("a.test", PUB1);
    let h = Arc::new(w.handler_custom(&w.click_url(), Arc::new(dns.clone())));

    // 1. Three hundred chains to one hung name: one lookup, one slot.
    w.destination("http://same.hang.test/");
    for _ in 0..300 {
        let h = h.clone();
        tokio::spawn(async move { h.handle(&get("/Asame")).await });
    }
    until("the hung lookup started", || {
        dns.calls(|n| n == "same.hang.test") >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(dns.calls(|n| n == "same.hang.test"), 1);
    w.click.json(
        "/click?token=ok1",
        "{\"destination_url\": \"http://a.test/\"}",
    );
    let r = h.handle(&get("/Aok1")).await;
    assert_eq!(
        location(&r),
        Some("http://a.test/"),
        "slots ran out after one hung name"
    );

    // 2. Three hundred distinct hung names: the 255 slots left fill, and no more.
    for i in 0..300 {
        w.click.json(
            &format!("/click?token=t{i}"),
            &format!("{{\"destination_url\": \"http://n{i}.hang.test/\"}}"),
        );
    }
    // In bursts the click server's accept queue can hold. macOS caps a listen backlog at
    // `kern.ipc.somaxconn` (128) whatever `listen` asks for, and a connect it has no room
    // for looks open to the client but is never accepted: that chain then waits for an
    // answer and never reaches its lookup (seen as 128 of 300 accepted on a busy machine).
    let taken = w.click.accepted();
    for i in 0..300 {
        let h = h.clone();
        tokio::spawn(async move { h.handle(&get(&format!("/At{i}"))).await });
        if i % 64 == 63 {
            until("the click server took the burst", || {
                w.click.accepted() > taken + i
            })
            .await;
        }
    }
    let distinct = |n: &str| n.ends_with(".hang.test") && n != "same.hang.test";
    until("the slots filled", || dns.calls(distinct) >= 255).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(dns.calls(distinct), 255);

    // A reload: a new client, its own resolver. Destination lookups still have no slot,
    // but the click server's lookup has its own.
    let w2 = World::new().await;
    let dns2 = HangDns::default();
    dns2.answer("click.test", "127.0.0.1");
    dns2.answer("a.test", PUB1);
    w2.map_addr(SocketAddr::new(PUB1.parse().unwrap(), 80), a.addr);
    w2.destination("http://a.test/");
    let click = format!("http://click.test:{}/click", w2.click.addr.port());
    let h2 = w2.handler_custom(&click, Arc::new(dns2.clone()));
    let r = h2.handle(&get("/Atok42")).await;
    assert_eq!(
        w2.click.seen().len(),
        1,
        "the click server lookup found no slot"
    );
    assert_eq!(
        r.status(),
        StatusCode::BAD_GATEWAY,
        "a new client got fresh destination slots"
    );
    assert!(location(&r).is_none());
    assert_eq!(dns2.calls(|n| n == "a.test"), 0);
}
