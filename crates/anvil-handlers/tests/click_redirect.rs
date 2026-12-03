//! `click_redirect` against loopback fakes only. Nothing here can reach a real host: the
//! fake resolver answers only the names a test lists (anything else is an error), and the
//! dial hook maps only the addresses a test lists (anything else is an error, never passed
//! through). "Public" fixture addresses are global unicast addresses the hook maps to
//! loopback servers. Every private or special address a test can produce is mapped to the
//! `secret` server, which must never see a request.

mod common;

use anvil_handlers::Handler;
use anvil_handlers::click_redirect::ClickRedirectHandler;
use common::*;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use std::net::SocketAddr;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;

// ---------------------------------------------------------------- tests

/// Regression caught: the token is not the path minus the configured prefix (prefix
/// ignored, or only the default honored), or a malformed token still calls the click
/// server.
#[tokio::test]
async fn token_extracted_by_fixed_prefix_strip() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");

    let r = w.handler().handle(&get("/Aabc123")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    let seen = w.click.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].target, "/click?token=abc123");

    let other = w.handler_with("token_prefix = \"/go/\"");
    let r = other.handle(&get("/go/xyz9")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(w.click.seen()[1].target, "/click?token=xyz9");
    // The default prefix is not honored by a handler configured with another one.
    assert_eq!(
        other.handle(&get("/Axyz9")).await.status(),
        StatusCode::NOT_FOUND
    );

    let long = format!("/A{}", "a".repeat(65));
    for bad in [
        "/A",
        "/Aab-c",
        "/Aab/c",
        "/Aab%2Fc",
        "/Bxyz",
        "/",
        long.as_str(),
        "/Aäb",
    ] {
        let r = w.handler().handle(&get(bad)).await;
        assert_eq!(r.status(), StatusCode::NOT_FOUND, "{bad}");
        assert!(location(&r).is_none());
    }
    assert_eq!(
        w.click.seen().len(),
        2,
        "a malformed token reached the click server"
    );
    // 64 alphanumerics is the longest token.
    let max = format!("/A{}", "b".repeat(64));
    assert_eq!(
        w.handler().handle(&get(&max)).await.status(),
        StatusCode::FOUND
    );
}

/// Regression caught: the click server misses the client IP or User-Agent, or gets a
/// client header (cookie, authorization, the client's own forwarding headers).
#[tokio::test]
async fn click_server_called_with_token_xff_and_user_agent() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("TestBrowser/1.0"));
    headers.insert("cookie", HeaderValue::from_static("session=c00kie"));
    headers.insert("authorization", HeaderValue::from_static("Bearer s3cret"));
    headers.insert("x-forwarded-for", HeaderValue::from_static("6.6.6.6"));
    headers.insert("referer", HeaderValue::from_static("http://ref.test/"));
    w.handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    let seen = w.click.seen();
    assert_eq!(seen.len(), 1);
    let s = &seen[0];
    assert_eq!(s.target, "/click?token=tok42");
    assert_eq!(s.header("x-forwarded-for"), Some("198.51.100.77"));
    assert_eq!(s.header("user-agent"), Some("TestBrowser/1.0"));
    let mut names = s.names();
    names.sort();
    assert_eq!(
        names,
        [
            "accept",
            "connection",
            "host",
            "user-agent",
            "x-forwarded-for"
        ]
    );
}

/// Regression caught: `destination_url` is not what the 302 points at, or a destination
/// gets a client header or the client's address.
#[tokio::test]
async fn destination_url_parsed_from_json_and_302_returned() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/landing");
    w.site("a.test", PUB1, 80, &a);
    w.click.json(
        "/click",
        r#"{"first_name": "Zed", "destination_url": "http://a.test/landing?x=1", "n": 3}"#,
    );
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("TestBrowser/1.0"));
    headers.insert("cookie", HeaderValue::from_static("session=c00kie"));
    headers.insert("authorization", HeaderValue::from_static("Bearer s3cret"));
    let r = w
        .handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(location(&r), Some("http://a.test/landing?x=1"));
    assert!(r.body().is_empty());
    let seen = a.seen();
    assert_eq!(seen.len(), 1);
    assert_eq!(seen[0].target, "/landing?x=1");
    assert_eq!(seen[0].header("host"), Some("a.test"));
    assert_eq!(seen[0].header("user-agent"), Some("TestBrowser/1.0"));
    // The loop marker, and nothing that names the deployment.
    assert_eq!(seen[0].header("via"), Some("1.1 anvil-click"));
    let mut names = seen[0].names();
    names.sort();
    assert_eq!(names, ["connection", "host", "user-agent", "via"]);
    // HEAD runs the handler too.
    let r = w
        .handler()
        .handle(&request(Method::HEAD, "/Atok42", HeaderMap::new()))
        .await;
    assert_eq!(r.status(), StatusCode::FOUND);
    w.secret_untouched();
}

/// Regression caught: a method other than GET or HEAD calls the click server.
#[tokio::test]
async fn other_methods_are_405_without_a_call() {
    let w = World::new().await;
    w.destination("http://a.test/");
    for m in [Method::POST, Method::PUT, Method::DELETE, Method::OPTIONS] {
        let r = w
            .handler()
            .handle(&request(m, "/Atok42", HeaderMap::new()))
            .await;
        assert_eq!(r.status(), StatusCode::METHOD_NOT_ALLOWED);
        assert_eq!(r.headers().get("allow").unwrap(), "GET, HEAD");
    }
    assert!(w.click.seen().is_empty());
}

/// A chain `/0 -> /1 -> ... -> /n` on one host.
fn chain(site: &Fake, redirects: usize) {
    for i in 0..redirects {
        site.redirect(&format!("/{i}"), &format!("/{}", i + 1));
    }
    site.ok(&format!("/{redirects}"));
}

/// Regression caught: fewer than ten redirects are followed, or a hop is not resolved
/// (and so not checked) again.
#[tokio::test]
async fn follows_chained_redirects_up_to_ten_hops() {
    let w = World::new().await;
    let h = Fake::start().await;
    w.site("h.test", PUB1, 80, &h);
    chain(&h, 10);
    w.destination("http://h.test/0");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://h.test/10"));
    // Ten redirects followed: eleven requests, one per URL, each resolved again.
    for i in 0..=10 {
        assert_eq!(h.hits(&format!("/{i}")), 1, "/{i}");
    }
    assert_eq!(w.dns.lookups("h.test"), 11);
}

/// Regression caught: an eleventh redirect is followed, or its target is answered.
#[tokio::test]
async fn eleventh_redirect_hop_stopped() {
    let w = World::new().await;
    let h = Fake::start().await;
    w.site("h.test", PUB1, 80, &h);
    chain(&h, 11);
    w.destination("http://h.test/0");
    let r = w.handler().handle(&get("/Atok42")).await;
    // The last URL fetched answered 3xx; its target was never fetched or returned.
    assert_eq!(location(&r), Some("http://h.test/10"));
    assert_eq!(h.hits("/11"), 0);
    assert_eq!(h.seen().len(), 11);
}

/// Regression caught: no total budget (the handler waits for a stalled hop until the
/// runner's limit), or the budget ends in a 5xx instead of the last good URL.
#[tokio::test]
async fn five_second_total_budget_stops_a_slow_chain() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://b.test/");
    let b = Fake::start().await;
    b.route("/", Reply::Stall);
    w.site("a.test", PUB1, 80, &a);
    w.site("b.test", PUB2, 80, &b);
    w.destination("http://a.test/");
    let started = Instant::now();
    let r = w.handler().handle(&get("/Atok42")).await;
    let took = started.elapsed();
    assert_eq!(location(&r), Some("http://a.test/"));
    assert!(took >= Duration::from_millis(4500), "{took:?}");
    assert!(took < Duration::from_secs(7), "{took:?}");
}

/// Regression caught: the budget does not cover the click server (a stalled click server
/// holds the handler until the runner's limit).
#[tokio::test]
async fn the_budget_covers_the_click_server() {
    let w = World::new().await;
    w.click.route("/click", Reply::Stall);
    let started = Instant::now();
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert!(location(&r).is_none());
    assert!(started.elapsed() < Duration::from_secs(7));
    const { assert!(anvil_handlers::TIME_LIMIT.as_secs() > 5 + 1) };
}

/// Regression caught: the TLS handshake (or a hung connect) is not bounded per hop, so
/// one hop takes the whole budget.
#[tokio::test]
async fn a_hop_that_never_handshakes_is_cut_at_one_second() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "https://slow.test/");
    let slow = Fake::start_silent().await;
    w.site("a.test", PUB1, 80, &a);
    w.site("slow.test", PUB2, 443, &slow);
    w.destination("http://a.test/");
    let started = Instant::now();
    let r = w.handler().handle(&get("/Atok42")).await;
    let took = started.elapsed();
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(slow.accepted(), 1);
    assert!(took >= Duration::from_millis(900), "{took:?}");
    assert!(took < Duration::from_secs(3), "{took:?}");
}

/// Regression caught: only the first hop is checked, so a later hop (another name, or the
/// same name resolving anew, DNS rebinding) reaches a private address.
#[tokio::test]
async fn every_hop_rechecked_for_public_ip_not_just_first() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://b.test/");
    w.site("a.test", PUB1, 80, &a);
    w.dns.answer("b.test", &["10.0.0.1"]);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    w.secret_untouched();

    // Rebinding: the same name answers public, then private.
    let w = World::new().await;
    let r1 = Fake::start().await;
    r1.redirect("/", "/next");
    w.site("rebind.test", PUB1, 80, &r1);
    w.dns.answer("rebind.test", &["127.0.0.1"]);
    w.destination("http://rebind.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://rebind.test/"));
    assert_eq!(w.dns.lookups("rebind.test"), 2);
    assert_eq!(r1.hits("/next"), 0);
    w.secret_untouched();
}

/// Regression caught: the address dialed is not the one checked (a second resolution
/// between check and connect, or dialing the first answer after checking another).
#[tokio::test]
async fn the_checked_address_is_the_one_dialed() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    // A second answer that would be private: never asked for, because one lookup serves
    // the check and the connect.
    w.dns.answer("a.test", &["127.0.0.1"]);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(w.dns.lookups("a.test"), 1);
    let dials = w.dials.lock().unwrap().clone();
    let pub1: SocketAddr = format!("{PUB1}:80").parse().unwrap();
    assert!(dials.contains(&pub1));
    assert!(
        dials.iter().all(|d| *d == pub1 || *d == w.click.addr),
        "{dials:?}"
    );
    w.secret_untouched();
}

/// Regression caught: a URL whose name never resolved (so its addresses were never
/// checked) becomes the Location: a lookup error, an empty answer, or a hop error after
/// it. Only a URL whose address check passed may be answered.
#[tokio::test]
async fn an_unresolved_destination_is_never_the_location() {
    let w = World::new().await;
    w.dns.answer("empty.test", &[]);
    for dest in ["http://intranet.corp.test/admin", "http://empty.test/"] {
        w.destination(dest);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{dest}");
        assert!(location(&r).is_none(), "{dest}");
    }
    // Mid-chain: the last URL that answered, never the unresolved one.
    let a = Fake::start().await;
    a.redirect("/", "http://intranet.corp.test/admin");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    w.secret_untouched();
}

/// Regression caught: a host with an empty label inside it is looked up and followed.
#[tokio::test]
async fn hosts_with_empty_labels_are_refused() {
    let w = World::new().await;
    let a = Fake::start().await;
    let other = Fake::start().await;
    other.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    for to in ["http://x..other.test/", "http://.other.test/"] {
        let host = url::Url::parse(to).unwrap().host_str().unwrap().to_owned();
        w.site(&host, PUB2, 80, &other);
        a.redirect("/", to);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some("http://a.test/"), "{to}");
    }
    assert_eq!(other.accepted(), 0);
}

/// Regression caught: a name is accepted when only some of its addresses are public
/// (whichever one the dial uses, an attacker controls the order).
#[tokio::test]
async fn a_name_with_any_refused_address_is_refused() {
    for answer in [[PUB1, "10.0.0.1"], ["10.0.0.1", PUB1], [PUB6, "::1"]] {
        let w = World::new().await;
        let a = Fake::start().await;
        a.ok("/");
        w.dns.answer("mixed.test", &answer);
        w.map_addr(SocketAddr::new(PUB1.parse().unwrap(), 80), a.addr);
        w.map_addr(SocketAddr::new(PUB6.parse().unwrap(), 80), a.addr);
        w.destination("http://mixed.test/");
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{answer:?}");
        assert!(location(&r).is_none());
        assert_eq!(a.accepted(), 0);
        w.secret_untouched();
    }
}

/// Regression caught: an IP literal skips the address check, in any of the forms the URL
/// parser reads as an address.
#[tokio::test]
async fn ip_literal_destinations_are_checked() {
    let literals = [
        "http://127.0.0.1/",
        "http://2130706433/",
        "http://0x7f.1/",
        "http://0x7f000001/",
        "http://017700000001/",
        "http://0177.0.0.1/",
        "http://127.1/",
        "http://10.1/",
        "http://0/",
        "http://169.254.169.254/",
        "http://[::1]/",
        "http://[::ffff:127.0.0.1]/",
        "http://[::ffff:7f00:1]/",
        "http://[fd00::1]/",
        "http://[fe80::1]/",
        "http://[64:ff9b::a00:1]/",
        "http://%31%32%37.0.0.1/",
        "http://127.0.0.1./",
        "http://[::127.0.0.1]/",
        "http://[::ffff:a9fe:a9fe]/",
    ];
    for lit in literals {
        let w = World::new().await;
        w.destination(lit);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{lit}");
        w.secret_untouched();
        assert!(w.dns.all_lookups().is_empty(), "{lit} was looked up");
    }
    // A public literal is fine.
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.map_addr(SocketAddr::new(PUB3.parse().unwrap(), 80), a.addr);
    w.map_addr(SocketAddr::new(PUB6.parse().unwrap(), 80), a.addr);
    for lit in [format!("http://{PUB3}/"), format!("http://[{PUB6}]/")] {
        w.destination(&lit);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some(lit.as_str()));
    }
}

/// Regression caught: a 403 challenge is followed past or treated as a failure (the
/// visitor then misses the challenge), or any 403 counts as a challenge.
#[tokio::test]
async fn cloudflare_challenge_403_stops_the_chain() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://b.test/c");
    let b = Fake::start().await;
    b.answer(
        "/c",
        403,
        &[
            ("cf-mitigated", "challenge"),
            ("location", "http://b.test/d"),
        ],
    );
    w.site("a.test", PUB1, 80, &a);
    w.site("b.test", PUB2, 80, &b);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://b.test/c"));
    assert_eq!(b.hits("/d"), 0);

    // A plain 403 is a failure: the last good URL.
    b.answer("/c", 403, &[("server", "cloudflare")]);
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
}

/// Regression caught: a 4xx or 5xx hop is returned to the visitor, or the fallback is not
/// the last URL that answered well.
#[tokio::test]
async fn status_4xx_5xx_falls_back_to_last_good_url() {
    for status in [404, 410, 500, 503] {
        let w = World::new().await;
        let a = Fake::start().await;
        a.redirect("/", "/two");
        a.redirect("/two", "http://b.test/");
        let b = Fake::start().await;
        b.answer("/", status, &[]);
        w.site("a.test", PUB1, 80, &a);
        w.site("b.test", PUB2, 80, &b);
        w.destination("http://a.test/");
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::FOUND);
        assert_eq!(location(&r), Some("http://a.test/two"), "{status}");
    }
    // The destination itself fails: it passed the guard, so it is the answer.
    let w = World::new().await;
    let a = Fake::start().await;
    a.answer("/", 500, &[]);
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    // Unreachable destination (nothing listening): the same.
    let w = World::new().await;
    w.dns.answer("gone.test", &[PUB1]);
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = closed.local_addr().unwrap();
    drop(closed);
    w.map_addr(SocketAddr::new(PUB1.parse().unwrap(), 80), addr);
    w.destination("http://gone.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://gone.test/"));
}

/// Regression caught: a blocked domain is followed or returned, mid-chain or as the
/// destination; or the label and suffix rules match too much or too little.
#[tokio::test]
async fn blocked_domain_refused() {
    let w = World::new().await;
    let a = Fake::start().await;
    let g = Fake::start().await;
    g.ok("/");
    w.site("a.test", PUB1, 80, &a);
    // The fixture answers for these names, so only the block keeps them out.
    for name in [
        "www.google.co.uk",
        "www.yahoo.com",
        "bing.com",
        "x.ads.example.test",
        "ads.example.test",
        "notads.example.test",
        "googleish.test",
    ] {
        w.site(name, PUB2, 80, &g);
    }
    w.destination("http://a.test/");
    let h = w
        .handler_with("blocked_domains = [\"google\", \"Yahoo.\", \"bing\", \"ads.example.test\"]");
    for to in [
        "http://www.google.co.uk/",
        "http://WWW.YAHOO.COM./",
        "http://bing.com/",
        "http://x.ads.example.test/",
        "http://ads.example.test/",
    ] {
        a.redirect("/", to);
        let r = h.handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some("http://a.test/"), "{to}");
    }
    assert_eq!(g.accepted(), 0, "a blocked domain was dialed");
    // Trailing dots, however many and however written, do not unblock a host.
    for to in [
        "http://x.ads.example.test../",
        "http://x.ads.example.test.%2e/",
        "http://x.ads.example.test.../",
    ] {
        let host = url::Url::parse(to).unwrap().host_str().unwrap().to_owned();
        w.site(&host, PUB2, 80, &g);
        a.redirect("/", to);
        let r = h.handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some("http://a.test/"), "{to}");
    }
    assert_eq!(
        g.accepted(),
        0,
        "a blocked domain with trailing dots was dialed"
    );
    // Not blocked: a label that only contains an entry, a sibling of a suffix entry.
    for to in ["http://googleish.test/", "http://notads.example.test/"] {
        a.redirect("/", to);
        let r = h.handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some(to));
    }

    // A blocked destination: nothing passed, so 502.
    w.destination("http://bing.com/");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    // The defaults are google, bing and yahoo.
    w.destination("http://a.test/");
    a.redirect("/", "http://www.google.co.uk/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
}

/// Regression caught: a scheme other than http or https, userinfo, or an unusual port is
/// followed or returned.
#[tokio::test]
async fn non_http_scheme_refused() {
    let w = World::new().await;
    let a = Fake::start().await;
    w.site("a.test", PUB1, 80, &a);
    let ok = Fake::start().await;
    ok.ok("/");
    w.site("b.test", PUB2, 80, &ok);
    w.map_addr(SocketAddr::new(PUB2.parse().unwrap(), 22), ok.addr);
    w.map_addr(SocketAddr::new(PUB2.parse().unwrap(), 8080), ok.addr);
    w.destination("http://a.test/");
    for to in [
        "ftp://b.test/",
        "file:///etc/passwd",
        "javascript:alert(1)",
        "data:text/html,hi",
        "gopher://b.test/",
        "ws://b.test/",
        "http://user:pw@b.test/",
        "http://user@b.test/",
        "http://b.test:22/",
    ] {
        a.redirect("/", to);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some("http://a.test/"), "{to}");
    }
    assert_eq!(ok.accepted(), 0);
    a.redirect("/", "http://b.test:8080/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://b.test:8080/"));
    for dest in [
        "ftp://b.test/",
        "http://u:p@b.test/",
        "http://b.test:22/",
        "mailto:x@b.test",
    ] {
        w.destination(dest);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{dest}");
    }
}

/// Regression caught: the click server's body or a hop's header block is read without a
/// bound, or an over-long URL is followed or returned.
#[tokio::test]
async fn response_size_cap_enforced() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "http://big.test/");
    let big = Fake::start().await;
    big.answer("/", 200, &[("x-filler", &"f".repeat(20_000))]);
    w.site("a.test", PUB1, 80, &a);
    w.site("big.test", PUB2, 80, &big);

    // A click answer over 64 KiB.
    let padding = "p".repeat(70_000);
    w.click.json(
        "/click",
        &format!("{{\"destination_url\": \"http://a.test/\", \"pad\": \"{padding}\"}}"),
    );
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    assert_eq!(a.accepted(), 0);
    // Just under it is fine; the oversized header block of the next hop is a failure.
    let padding = "p".repeat(60_000);
    w.click.json(
        "/click",
        &format!("{{\"destination_url\": \"http://a.test/\", \"pad\": \"{padding}\"}}"),
    );
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    // An over-long destination or Location. The long path itself answers 200, so only the
    // length guard keeps it out.
    let long = format!("http://a.test/{}", "l".repeat(5000));
    a.ok(&format!("/{}", "l".repeat(5000)));
    w.destination(&long);
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::BAD_GATEWAY);
    w.destination("http://a.test/");
    a.redirect("/", &long);
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    // A Location within the limit that joins to a URL over it: only the URL's own check
    // stops it.
    let rel = "r".repeat(4090);
    a.ok(&format!("/{rel}"));
    a.redirect("/", &rel);
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
}

/// Regression caught: a bad click-server answer is followed or returned anyway.
#[tokio::test]
async fn a_bad_click_server_answer_is_502() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    for body in [
        "not json",
        "[\"http://a.test/\"]",
        "{}",
        "{\"destination_url\": 5}",
        "{\"destination_url\": \"http://a.test/\"",
        "{\"destination_url\": \"http://a.test/\", \"destination_url\": \"http://a.test/\"}",
        "{\"destination_url\": \"\"}",
        "{\"destination_url\": \"/relative\"}",
    ] {
        w.click.json("/click", body);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{body}");
        assert!(location(&r).is_none());
    }
    // A usable body with a status that is not 2xx is still a failure.
    for (status, headers) in [
        (500, vec![]),
        (
            302,
            vec![("location".to_owned(), "http://a.test/".to_owned())],
        ),
    ] {
        w.click.route(
            "/click",
            Reply::Answer {
                status,
                headers,
                body: br#"{"destination_url": "http://a.test/"}"#.to_vec(),
            },
        );
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(r.status(), StatusCode::BAD_GATEWAY, "{status}");
    }
    assert_eq!(a.accepted(), 0);
}

/// Regression caught: TLS verification is off for every host, or off for hosts that only
/// resemble an `insecure_hosts` entry, or on even for listed hosts, or a use is not logged.
#[tokio::test(flavor = "current_thread")]
async fn tls_verification_on_by_default_and_insecure_hosts_allowlisted() {
    let ca = Ca::new();
    let mut w = World::new().await;
    w.roots = vec![ca.der.clone()];
    let a = Fake::start().await;
    w.site("a.test", PUB1, 80, &a);
    let good = Fake::start_tls(ca.leaf("good.test")).await;
    good.ok("/");
    w.site("good.test", PUB2, 443, &good);
    let bad = Fake::start_tls(self_signed("bad.test")).await;
    bad.redirect("/", "http://a.test/end");
    a.ok("/end");
    w.site("bad.test", PUB3, 443, &bad);
    let sub = Fake::start_tls(self_signed("sub.bad.test")).await;
    sub.redirect("/", "http://a.test/end");
    w.dns.answer("sub.bad.test", &[PUB3]);
    w.map_addr(SocketAddr::new(PUB3.parse().unwrap(), 8443), sub.addr);
    w.destination("http://a.test/");

    // Verified against the roots: a good certificate works.
    a.redirect("/", "https://good.test/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("https://good.test/"));

    // A bad certificate fails: the last good URL.
    a.redirect("/", "https://bad.test/");
    let (logs, _guard) = Logs::capture();
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(bad.seen().len(), 0);
    assert_eq!(logs.count("insecure"), 0);

    // Listed: verification off, the chain goes on, and the use is logged.
    let h = w.handler_with("insecure_hosts = [\"bad.test\"]");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/end"));
    assert_eq!(bad.seen().len(), 1);
    assert_eq!(logs.count("insecure"), 1);

    // An exact match only: a subdomain of a listed host is verified.
    a.redirect("/", "https://sub.bad.test:8443/");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(sub.seen().len(), 0);
    assert_eq!(logs.count("insecure"), 1);
}

/// Regression caught: a log line carries the lead's name, phone or email, the click
/// server's JSON, the destination path or query, or a header value.
#[tokio::test(flavor = "current_thread")]
async fn click_redirect_logs_carry_no_pii() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/p/zeb-path", "http://b.test/q/secretseg?phone=5550142");
    let b = Fake::start().await;
    b.answer("/q/secretseg", 404, &[]);
    w.site("a.test", PUB1, 80, &a);
    w.site("b.test", PUB2, 80, &b);
    w.click.json(
        "/click",
        r#"{"first_name": "Zebulon", "last_name": "Quaxley", "phone": "5550142",
            "email": "zeb@lead.test",
            "destination_url": "http://a.test/p/zeb-path?email=zeb%40lead.test"}"#,
    );
    let mut headers = HeaderMap::new();
    headers.insert("user-agent", HeaderValue::from_static("UaMarker/9"));
    headers.insert("cookie", HeaderValue::from_static("cookiemarker"));
    let (logs, _guard) = Logs::capture();
    let r = w
        .handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    assert_eq!(
        location(&r),
        Some("http://a.test/p/zeb-path?email=zeb%40lead.test")
    );
    let text = logs.text();
    // The outcome line is there, with what it may carry.
    let line = text
        .lines()
        .find(|l| l.contains("click_redirect") && l.contains("outcome"))
        .expect("no outcome line");
    for part in [
        "token=tok42",
        "hops=2",
        "final_host=a.test",
        "outcome=fallback",
    ] {
        assert!(line.contains(part), "outcome line lacks {part}");
    }
    for secret in [
        "Zebulon",
        "Quaxley",
        "5550142",
        "zeb@lead.test",
        "zeb%40lead",
        "zeb-path",
        "secretseg",
        "first_name",
        "destination_url",
        "UaMarker",
        "cookiemarker",
        "198.51.100.77",
        "/click",
    ] {
        assert!(
            !text.contains(secret),
            "a log line carries fixture value #{}",
            secret.len()
        );
    }
}

/// Regression caught: `hops` counts a URL that was never sent (unresolved, refused, or
/// whose connection failed).
#[tokio::test(flavor = "current_thread")]
async fn hops_count_only_requests_sent() {
    let w = World::new().await;
    let a = Fake::start().await;
    w.site("a.test", PUB1, 80, &a);
    let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let gone = closed.local_addr().unwrap();
    drop(closed);
    w.dns.answer("gone.test", &[PUB2]);
    w.map_addr(SocketAddr::new(PUB2.parse().unwrap(), 80), gone);
    w.destination("http://a.test/");
    let (logs, _guard) = Logs::capture();
    for (to, hops) in [
        ("http://gone.test/", "hops=1 "),
        ("http://nowhere.test/", "hops=1 "),
        ("ftp://a.test/", "hops=1 "),
    ] {
        a.redirect("/", to);
        let r = w.handler().handle(&get("/Atok42")).await;
        assert_eq!(location(&r), Some("http://a.test/"), "{to}");
        let text = logs.text();
        let line = text.lines().last().expect("no log line");
        assert!(line.contains(hops), "{to}: {line}");
        logs.0.lock().unwrap().clear();
    }
    // The destination never sent: none.
    w.destination("http://gone.test/");
    w.handler().handle(&get("/Atok42")).await;
    let text = logs.text();
    assert!(text.lines().last().unwrap().contains("hops=0 "));
}

/// Regression caught: the client's User-Agent is passed on unbounded or with bytes a
/// header must not carry.
#[tokio::test]
async fn user_agent_sanitized_and_bounded() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let mut headers = HeaderMap::new();
    let long = format!("Mozilla/5.0 {}", "x".repeat(1000));
    headers.insert("user-agent", HeaderValue::from_str(&long).unwrap());
    w.handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    let ua = a.seen()[0].header("user-agent").unwrap().to_owned();
    assert_eq!(ua.len(), 512);
    assert!(long.starts_with(&ua));
    let mut headers = HeaderMap::new();
    headers.insert(
        "user-agent",
        HeaderValue::from_bytes(b"Bad\xffAgent\t/1").unwrap(),
    );
    w.handler()
        .handle(&request(Method::GET, "/Atok42", headers))
        .await;
    assert_eq!(a.seen()[1].header("user-agent"), Some("BadAgent/1"));
    // No User-Agent from the client: none is sent.
    w.handler()
        .handle(&request(Method::GET, "/Atok42", HeaderMap::new()))
        .await;
    assert_eq!(a.seen()[2].header("user-agent"), None);
}

/// Regression caught: the Location answered is not a clean, bounded header value.
#[tokio::test]
async fn the_location_answered_is_normalized() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.redirect("/", "/a b/\u{e9}?q=a b");
    a.ok("/a%20b/%C3%A9");
    w.site("a.test", PUB1, 80, &a);
    w.destination("HTTP://A.TEST/");
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/a%20b/%C3%A9?q=a%20b"));
}

// ---------------------------------------------------------------- config

/// Regression caught: a bad `[handlers.click_redirect]` value is accepted.
#[test]
fn config_is_validated() {
    let ok = "click_server_url = \"http://click.internal:8080/advertorialdata\"";
    assert!(config(ok).is_ok());
    assert!(config(&format!("{ok}\nunknown = 1")).is_err());
    let bad_urls = [
        "ftp://click.internal/",
        "http://user:pw@click.internal/",
        "http://user@click.internal/",
        "not a url",
        "/relative",
        "http://click.internal/#frag",
    ];
    for u in bad_urls {
        let errors = config(&format!("click_server_url = \"{u}\"")).unwrap_err();
        // An error never repeats the URL, which may carry a key.
        assert!(errors.iter().all(|e| !e.contains("click.internal")), "{u}");
    }
    let long = format!("click_server_url = \"http://c.test/{}\"", "a".repeat(2100));
    assert!(config(&long).is_err());
    for prefix in [
        "\"\"",
        "\"A\"",
        "\"/a b\"",
        "\"/a?\"",
        &format!("\"/{}\"", "a".repeat(64)),
    ] {
        assert!(
            config(&format!("{ok}\ntoken_prefix = {prefix}")).is_err(),
            "{prefix}"
        );
    }
    assert!(config(&format!("{ok}\ntoken_prefix = \"/go/\"")).is_ok());
    for list in [
        "[\"\"]",
        "[\"a..b\"]",
        "[\"1.2.3.4\"]",
        "[\"a b\"]",
        "[\"*.x\"]",
    ] {
        assert!(
            config(&format!("{ok}\nblocked_domains = {list}")).is_err(),
            "{list}"
        );
    }
    for list in ["[\"\"]", "[\"a b\"]", "[\"http://x\"]"] {
        assert!(
            config(&format!("{ok}\ninsecure_hosts = {list}")).is_err(),
            "{list}"
        );
    }
    let many: Vec<String> = (0..1025).map(|i| format!("\"d{i}.test\"")).collect();
    let many = many.join(",");
    assert!(config(&format!("{ok}\nblocked_domains = [{many}]")).is_err());
    assert!(config(&format!("{ok}\ninsecure_hosts = [{many}]")).is_err());
    // Unicode entries are compared in the URL parser's ASCII form.
    assert!(config(&format!("{ok}\nblocked_domains = [\"b\u{fc}cher.test\"]")).is_ok());
}

/// Regression caught: an IDNA host escapes a block written in Unicode.
#[tokio::test]
async fn a_unicode_block_matches_the_ascii_host() {
    let w = World::new().await;
    let a = Fake::start().await;
    let g = Fake::start().await;
    g.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.site("xn--bcher-kva.test", PUB2, 80, &g);
    w.destination("http://a.test/");
    a.redirect("/", "http://B\u{dc}CHER.test/");
    let h = w.handler_with("blocked_domains = [\"b\u{fc}cher.test\"]");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(location(&r), Some("http://a.test/"));
    assert_eq!(g.accepted(), 0);
}

/// Regression caught: `Debug` of the validated config or the client shows the click
/// server's URL (which may carry a key).
#[test]
fn debug_hides_the_click_server_url() {
    let cfg = config("click_server_url = \"http://c.test/x?key=k3y\"").unwrap();
    assert!(!format!("{cfg:?}").contains("k3y"));
    let src = "listeners = []\n[handlers.click_redirect]\nclick_server_url = \"http://c.test/x?key=k3y\"\n";
    let parsed = anvil_config::parse_str(src, std::path::Path::new("t.toml")).unwrap();
    assert!(!format!("{parsed:?}").contains("k3y"));
}

// ---------------------------------------------------------------- token_params

/// The query string of the one request the click server got.
fn click_query(w: &World) -> String {
    let seen = w.click.seen();
    assert_eq!(
        seen.len(),
        1,
        "the click server was not called exactly once"
    );
    let (path, query) = seen[0].target.split_once('?').expect("no query");
    assert_eq!(path, "/click");
    query.to_owned()
}

/// A handler whose click server URL is the fixture's plus `suffix`, with `extra` config.
fn handler_at(w: &World, suffix: &str, extra: &str) -> ClickRedirectHandler {
    let cfg = config(&format!(
        "click_server_url = \"{}{suffix}\"\n{extra}",
        w.click_url()
    ))
    .unwrap();
    ClickRedirectHandler::new(cfg, w.client())
}

/// A World whose click server sends every token to a destination that answers 200.
async fn token_world() -> (World, Fake) {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    (w, a)
}

/// Regression caught: without `token_params` the click server gets anything but exactly
/// `token=<token>` (the request every existing config sends).
#[tokio::test]
async fn token_params_default_sends_exactly_token() {
    let (w, _a) = token_world().await;
    let r = w.handler().handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(click_query(&w), "token=tok42");
}

/// Regression caught: `token_params = ["click_id"]` still sends `token`, or not
/// `click_id`.
#[tokio::test]
async fn token_params_click_id_replaces_token() {
    let (w, _a) = token_world().await;
    let h = w.handler_with("token_params = [\"click_id\"]");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(click_query(&w), "click_id=tok42");
}

/// Regression caught: with several names the token is sent under only one, or out of
/// the listed order.
#[tokio::test]
async fn token_params_each_name_in_list_order() {
    let (w, _a) = token_world().await;
    let h = w.handler_with("token_params = [\"click_id\", \"token\"]");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(click_query(&w), "click_id=tok42&token=tok42");
}

/// Regression caught: the click server URL's own query is dropped or reordered when the
/// token is added.
#[tokio::test]
async fn token_params_follow_the_urls_own_query() {
    let (w, _a) = token_world().await;
    let h = handler_at(&w, "?src=sms", "token_params = [\"click_id\"]");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(click_query(&w), "src=sms&click_id=tok42");
}

/// Regression caught: a click server URL ending in an empty query (`?`) sends anything but
/// exactly `token=<token>` (a stray `&`, or the `?` doubled).
#[tokio::test]
async fn token_params_after_an_empty_query() {
    let (w, _a) = token_world().await;
    let h = handler_at(&w, "?", "");
    let r = h.handle(&get("/Atok42")).await;
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(click_query(&w), "token=tok42");
}

/// Regression caught: a `token_params` list that would send a malformed, repeated or
/// shadowed parameter is accepted, or a refusal repeats `click_server_url` (which may
/// carry a key).
#[test]
fn token_params_are_validated() {
    let url = "http://c.test/x?key=SEKRET123";
    let refused = |list: &str, url: &str| -> Vec<String> {
        let errors = config(&format!(
            "click_server_url = \"{url}\"\ntoken_params = {list}"
        ))
        .expect_err(list);
        for e in &errors {
            assert!(!e.contains("SEKRET123"), "{list}: {e}");
            assert!(!e.contains("c.test"), "{list}: {e}");
        }
        errors
    };
    let nine: Vec<String> = (0..9).map(|i| format!("\"p{i}\"")).collect();
    let nine = format!("[{}]", nine.join(", "));
    let long = format!("[\"{}\"]", "a".repeat(65));
    let cases: Vec<(&str, String)> = vec![
        ("[]", "token_params is empty".to_owned()),
        (
            nine.as_str(),
            "token_params has more than 8 entries".to_owned(),
        ),
        (
            "[\"a=b\"]",
            "token_params entry \"a=b\" must be 1 to 64 of A-Z a-z 0-9 - _ .".to_owned(),
        ),
        (
            "[\"a b\"]",
            "token_params entry \"a b\" must be 1 to 64 of A-Z a-z 0-9 - _ .".to_owned(),
        ),
        (
            long.as_str(),
            "token_params entry is longer than 64 bytes".to_owned(),
        ),
        (
            "[\"cl\u{ef}ck\"]",
            "token_params entry \"cl\u{ef}ck\" must be 1 to 64 of A-Z a-z 0-9 - _ .".to_owned(),
        ),
        (
            "[\"\"]",
            "token_params entry \"\" must be 1 to 64 of A-Z a-z 0-9 - _ .".to_owned(),
        ),
        (
            "[\"a&b\"]",
            "token_params entry \"a&b\" must be 1 to 64 of A-Z a-z 0-9 - _ .".to_owned(),
        ),
        (
            "[\"a%62\"]",
            "token_params entry \"a%62\" must be 1 to 64 of A-Z a-z 0-9 - _ .".to_owned(),
        ),
        (
            "[\"click_id\", \"token\", \"click_id\"]",
            "token_params entry \"click_id\" is listed twice (case is ignored)".to_owned(),
        ),
        (
            "[\"Token\", \"token\"]",
            "token_params entry \"token\" is listed twice (case is ignored)".to_owned(),
        ),
    ];
    for (list, message) in &cases {
        assert_eq!(refused(list, url), std::slice::from_ref(message), "{list}");
    }
    // A repeated bad name: one syntax error and one repeat, not the same error twice.
    assert_eq!(
        refused("[\"a b\", \"a b\"]", url),
        [
            "token_params entry \"a b\" must be 1 to 64 of A-Z a-z 0-9 - _ .",
            "token_params entry \"a b\" is listed twice (case is ignored)",
        ]
    );
    // A long name is never echoed, however long.
    let huge = format!("[\"{}\"]", "a".repeat(10_000));
    let errors = refused(&huge, url);
    assert_eq!(errors, ["token_params entry is longer than 64 bytes"]);
    assert!(errors.iter().all(|e| e.len() < 200), "{errors:?}");
    let huge_twice = format!("[\"{0}\", \"{0}\"]", "a".repeat(10_000));
    let errors = refused(&huge_twice, url);
    assert_eq!(
        errors,
        [
            "token_params entry is longer than 64 bytes",
            "token_params entry longer than 64 bytes is listed twice",
        ]
    );
    // A name the URL's own query already has: the click server would get it twice, the
    // first time empty. A click server may split on `;` as well as `&`, decode the name,
    // or ignore its case, so each of those counts.
    let shadowed = |name: &str| {
        format!(
            "token_params entry \"{name}\" is already a parameter in click_server_url's \
             query: remove it from click_server_url"
        )
    };
    for (query, list, name) in [
        ("key=SEKRET123&click_id=", "[\"click_id\"]", "click_id"),
        ("key=SEKRET123&click_id", "[\"click_id\"]", "click_id"),
        ("a=1;click_id=&key=SEKRET123", "[\"click_id\"]", "click_id"),
        ("Click_ID=&key=SEKRET123", "[\"click_id\"]", "click_id"),
        ("key=SEKRET123&tok%65n=1", "[\"token\"]", "token"),
        ("key=SEKRET123", "[\"Key\"]", "Key"),
    ] {
        assert_eq!(
            refused(list, &format!("http://c.test/x?{query}")),
            [shadowed(name)],
            "{query}"
        );
    }
    // The default name counts too.
    let errors = config("click_server_url = \"http://c.test/x?token=1&key=SEKRET123\"")
        .expect_err("the default name in the URL's query");
    assert_eq!(errors, [shadowed("token")]);
    // A name that only contains another is not it.
    assert!(
        config("click_server_url = \"http://c.test/x?my_click_id=1;click_idx=2\"\ntoken_params = [\"click_id\"]")
            .is_ok()
    );
}

/// Regression caught: the limits are off by one, so 8 names or a 64-byte name is refused.
#[test]
fn token_params_at_the_limits_accepted() {
    let url = "click_server_url = \"http://c.test/x?key=SEKRET123\"";
    let eight: Vec<String> = (0..8).map(|i| format!("\"p{i}\"")).collect();
    let eight = format!("[{}]", eight.join(", "));
    assert!(config(&format!("{url}\ntoken_params = {eight}")).is_ok());
    let long = format!("[\"{}\"]", "a".repeat(64));
    assert!(config(&format!("{url}\ntoken_params = {long}")).is_ok());
    let every = "[\"AZaz09-_.\"]";
    let cfg = config(&format!("{url}\ntoken_params = {every}")).unwrap();
    let debug = format!("{cfg:?}");
    assert!(debug.contains("AZaz09-_."), "{debug}");
    assert!(!debug.contains("SEKRET123"), "{debug}");
    let src = format!("listeners = []\n[handlers.click_redirect]\n{url}\ntoken_params = {every}\n");
    let parsed = anvil_config::parse_str(&src, std::path::Path::new("t.toml")).unwrap();
    let debug = format!("{parsed:?}");
    assert!(debug.contains("token_params"), "{debug}");
    assert!(!debug.contains("SEKRET123"), "{debug}");
}

/// Regression caught: a request that already went through a click_redirect (it carries
/// the loop marker) calls the click server again, in any spelling of the marker: one of
/// several `Via` fields, one element of a comma-joined value, another case, the protocol
/// name written out, a comment after it.
#[tokio::test(flavor = "current_thread")]
async fn a_request_carrying_the_loop_marker_is_refused_before_the_click_server() {
    let w = World::new().await;
    w.destination("http://a.test/");
    let marked: &[&[&str]] = &[
        &["1.1 anvil-click"],
        &["1.0 fred, 1.1 ANVIL-Click"],
        &["1.1 cache.example", "1.1 anvil-click"],
        &["HTTP/1.1 anvil-click (edge)"],
        &["1.1 proxy.example,1.1   anvil-click  "],
    ];
    for values in marked {
        let mut headers = HeaderMap::new();
        for v in *values {
            headers.append("via", HeaderValue::from_str(v).unwrap());
        }
        let (logs, _guard) = Logs::capture();
        let r = w
            .handler()
            .handle(&request(Method::GET, "/Atok42", headers))
            .await;
        assert_eq!(r.status(), StatusCode::LOOP_DETECTED, "{values:?}");
        assert!(location(&r).is_none(), "{values:?}");
        let text = logs.text();
        let line = text
            .lines()
            .find(|l| l.contains("click_redirect") && l.contains("outcome"))
            .expect("no outcome line");
        assert!(line.contains("reason=loop"), "{line}");
        assert!(line.contains("outcome=failed"), "{line}");
    }
    assert!(
        w.click.seen().is_empty(),
        "a marked request called the click server"
    );
}

/// Regression caught: the marker check refuses a request that an ordinary proxy (or a
/// name that merely contains the marker's) put a `Via` on.
#[tokio::test]
async fn an_ordinary_via_is_not_a_loop() {
    let w = World::new().await;
    let a = Fake::start().await;
    a.ok("/");
    w.site("a.test", PUB1, 80, &a);
    w.destination("http://a.test/");
    let ordinary = [
        "1.1 varnish",
        "1.1 not-anvil-click",
        "1.1 anvil-click-x",
        "1.1 anvil-clicks, 1.0 fred",
        "anvil-click",
        "1.1 proxy.example (anvil-click)",
    ];
    for v in ordinary {
        let mut headers = HeaderMap::new();
        headers.insert("via", HeaderValue::from_static(v));
        let r = w
            .handler()
            .handle(&request(Method::GET, "/Atok42", headers))
            .await;
        assert_eq!(r.status(), StatusCode::FOUND, "{v}");
        assert_eq!(location(&r), Some("http://a.test/"), "{v}");
    }
    assert_eq!(w.click.seen().len(), ordinary.len());
}

/// A stand-in for the edge on loopback: every request it reads is given, with the
/// headers it arrived with, to `handler`, and the answer is written back. After `cap`
/// requests it answers 200 itself, so a loop the handler does not stop ends.
async fn edge(handler: Arc<ClickRedirectHandler>, cap: usize) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = l.local_addr().unwrap();
    let served = Arc::new(AtomicUsize::new(0));
    let count = served.clone();
    tokio::spawn(async move {
        while let Ok((mut s, _)) = l.accept().await {
            let handler = handler.clone();
            let n = count.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                let mut buf = Vec::new();
                let mut chunk = [0u8; 4096];
                while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    match s.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(k) => buf.extend_from_slice(&chunk[..k]),
                    }
                }
                let text = String::from_utf8_lossy(&buf).into_owned();
                let mut lines = text.split("\r\n");
                let line = lines.next().unwrap().to_owned();
                let mut parts = line.split(' ');
                let method: Method = parts.next().unwrap().parse().unwrap();
                let path = parts.next().unwrap().split('?').next().unwrap().to_owned();
                let mut headers = HeaderMap::new();
                for l in lines.take_while(|l| !l.is_empty()) {
                    if let Some((name, value)) = l.split_once(':') {
                        headers.append(
                            http::HeaderName::from_bytes(name.trim().as_bytes()).unwrap(),
                            HeaderValue::from_str(value.trim()).unwrap(),
                        );
                    }
                }
                let (status, location) = if n >= cap {
                    (200, None)
                } else {
                    let r = handler.handle(&request(method, &path, headers)).await;
                    let loc = location(&r).map(str::to_owned);
                    (r.status().as_u16(), loc)
                };
                let mut out = format!("HTTP/1.1 {status} X\r\n");
                if let Some(loc) = location {
                    out.push_str(&format!("location: {loc}\r\n"));
                }
                out.push_str("content-length: 0\r\nconnection: close\r\n\r\n");
                let _ = s.write_all(out.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });
    (addr, served)
}

/// Regression caught (security): a destination that points back at the click route makes
/// the edge call itself, each level calling the click server again and holding a handler
/// slot, until the budget ends (proved by sending no marker, and separately by skipping
/// the check: both call the click server many times for one click).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_destination_that_loops_back_calls_the_click_server_once() {
    let w = World::new().await;
    let h = Arc::new(w.handler());
    let (addr, served) = edge(h.clone(), 20).await;
    w.dns.answer("loop.test", &[PUB1]);
    w.map_addr(SocketAddr::new(PUB1.parse().unwrap(), 80), addr);
    w.destination("http://loop.test/Aloop");
    let r = h.handle(&get("/Aloop")).await;
    assert_eq!(
        w.click.seen().len(),
        1,
        "one click, more than one click call"
    );
    assert_eq!(
        served.load(Ordering::SeqCst),
        1,
        "the edge was called again"
    );
    // The looped request was refused, so the click falls back to its destination as for
    // any 5xx: the visitor's own next request is a new click.
    assert_eq!(r.status(), StatusCode::FOUND);
    assert_eq!(location(&r), Some("http://loop.test/Aloop"));
    w.secret_untouched();
}
