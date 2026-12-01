//! The handler registry, the read-only request view and the runner's bounds.

use anvil_handlers::{
    Failure, Handler, HandlerFuture, HandlerRegistry, HandlerRequest, MAX_RESPONSE_BODY, Response,
    Runner, builtin,
};
use bytes::Bytes;
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio::sync::Notify;

/// Answers with what `make` returns.
struct Fixed(fn() -> Response);

impl Handler for Fixed {
    fn handle<'a>(&'a self, _: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(async { (self.0)() })
    }
}

/// Never answers; counts the futures dropped.
#[derive(Default)]
struct Hang {
    started: Notify,
    dropped: Arc<AtomicUsize>,
}

struct OnDrop(Arc<AtomicUsize>);

impl Drop for OnDrop {
    fn drop(&mut self) {
        self.0.fetch_add(1, Ordering::SeqCst);
    }
}

impl Handler for Hang {
    fn handle<'a>(&'a self, _: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(async {
            let _guard = OnDrop(self.dropped.clone());
            self.started.notify_one();
            std::future::pending().await
        })
    }
}

struct Panics;

impl Handler for Panics {
    fn handle<'a>(&'a self, _: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(async { panic!("handler under test panics") })
    }
}

fn ok() -> Response {
    http::Response::new(Bytes::from_static(b"ok"))
}

fn request() -> HandlerRequest {
    let mut headers = HeaderMap::new();
    headers.insert("authorization", HeaderValue::from_static("secret-token"));
    HandlerRequest::new(
        Method::GET,
        "/secret-path".to_owned(),
        headers,
        "203.0.113.9".parse().unwrap(),
    )
}

async fn run(runner: &Runner, handler: Arc<dyn Handler>) -> Result<Response, Failure> {
    runner.run(handler, request()).await
}

fn runner(max: usize) -> Runner {
    Runner::new(max, Duration::from_secs(5))
}

/// Regression: a registered handler cannot be found again, or another one is returned.
#[test]
fn registry_resolves_registered_name() {
    let mut registry = HandlerRegistry::new();
    let echo: Arc<dyn Handler> = Arc::new(Fixed(ok));
    registry.register("echo", echo.clone()).unwrap();
    assert!(Arc::ptr_eq(&registry.get("echo").unwrap(), &echo));
    assert_eq!(registry.names().into_iter().collect::<Vec<_>>(), ["echo"]);
}

#[test]
fn registry_missing_name_is_none() {
    let mut registry = HandlerRegistry::new();
    assert!(registry.get("echo").is_none());
    registry.register("echo", Arc::new(Fixed(ok))).unwrap();
    assert!(registry.get("Echo").is_none());
    assert!(registry.get("").is_none());
}

/// Regression: a second registration silently replaces the handler a config names, or an
/// empty name becomes registrable.
#[test]
fn registry_refuses_duplicates_and_empty_names() {
    let mut registry = HandlerRegistry::new();
    let first: Arc<dyn Handler> = Arc::new(Fixed(ok));
    registry.register("echo", first.clone()).unwrap();
    assert!(registry.register("echo", Arc::new(Panics)).is_err());
    assert!(Arc::ptr_eq(&registry.get("echo").unwrap(), &first));
    assert!(registry.register("", Arc::new(Panics)).is_err());
}

/// Regression: this task's production build ships a handler (a test one, or one nobody
/// configured).
#[test]
fn no_handler_is_built_in() {
    let config = anvil_config::parse_str("listeners = []\n", std::path::Path::new("t.toml"));
    let registry = builtin(&config.unwrap()).unwrap();
    assert!(registry.names().is_empty());
}

/// Regression: the view loses or alters what the handler is promised, or its `Debug`
/// prints a header value or the path into a log or an assertion message.
#[test]
fn handler_request_view_is_read_only() {
    let req = request();
    assert_eq!(req.method(), Method::GET);
    assert_eq!(req.path(), "/secret-path");
    assert_eq!(req.headers().get("authorization").unwrap(), "secret-token");
    assert_eq!(
        req.client_ip(),
        "203.0.113.9".parse::<std::net::IpAddr>().unwrap()
    );
    let debug = format!("{req:?}");
    assert!(!debug.contains("secret-token"), "Debug leaks a header");
    assert!(!debug.contains("secret-path"), "Debug leaks the path");
}

/// Regression: no cap on in-flight handler requests, a request over it queues instead of
/// being refused, or a finished one keeps its slot.
#[tokio::test]
async fn over_the_cap_is_busy_and_slots_come_back() {
    let runner = Arc::new(runner(1));
    let hang = Arc::new(Hang::default());
    let first = tokio::spawn({
        let (runner, hang) = (runner.clone(), hang.clone());
        async move { run(&runner, hang).await.map(drop) }
    });
    hang.started.notified().await;
    let second = tokio::time::timeout(Duration::from_secs(1), run(&runner, Arc::new(Fixed(ok))))
        .await
        .expect("refused at once, not queued");
    assert_eq!(second.map(drop), Err(Failure::Busy));
    // The caller goes away: the handler is cancelled and the slot comes back.
    first.abort();
    until(|| hang.dropped.load(Ordering::SeqCst) == 1).await;
    assert!(run(&runner, Arc::new(Fixed(ok))).await.is_ok());
}

/// Regression: a panic unwinds into the connection, or leaks the cap slot so the cap
/// fills with dead requests.
#[tokio::test]
async fn a_panic_is_contained_and_frees_the_slot() {
    let runner = runner(1);
    for _ in 0..3 {
        assert_eq!(
            run(&runner, Arc::new(Panics)).await.map(drop),
            Err(Failure::Panic)
        );
    }
    assert!(run(&runner, Arc::new(Fixed(ok))).await.is_ok());
}

/// Regression: a handler with no time limit, or one that times out but keeps running and
/// keeps its slot.
#[tokio::test]
async fn a_slow_handler_is_stopped_at_the_time_limit() {
    let runner = Runner::new(1, Duration::from_millis(100));
    let hang = Arc::new(Hang::default());
    let got = tokio::time::timeout(Duration::from_secs(2), run(&runner, hang.clone()))
        .await
        .expect("bounded");
    assert_eq!(got.map(drop), Err(Failure::Timeout));
    until(|| hang.dropped.load(Ordering::SeqCst) == 1).await;
    assert!(run(&runner, Arc::new(Fixed(ok))).await.is_ok());
}

/// Regression: a handler answers 101 (a tunnel nobody pumps) or another status that is no
/// final response, and it reaches the client.
#[tokio::test]
async fn interim_and_unknown_statuses_are_refused() {
    let bad: [fn() -> Response; 3] = [
        || status(StatusCode::SWITCHING_PROTOCOLS),
        || status(StatusCode::CONTINUE),
        || status(StatusCode::from_u16(600).unwrap()),
    ];
    for make in bad {
        let got = run(&runner(1), Arc::new(Fixed(make))).await;
        assert_eq!(got.map(drop), Err(Failure::BadResponse));
    }
}

/// Regression: an unbounded body is accepted.
#[tokio::test]
async fn the_response_body_is_capped() {
    let fits = || http::Response::new(Bytes::from(vec![0; MAX_RESPONSE_BODY]));
    assert!(run(&runner(1), Arc::new(Fixed(fits))).await.is_ok());
    let over = || http::Response::new(Bytes::from(vec![0; MAX_RESPONSE_BODY + 1]));
    let got = run(&runner(1), Arc::new(Fixed(over))).await;
    assert_eq!(got.map(drop), Err(Failure::BadResponse));
}

/// Regression: a handler's framing or hop-by-hop headers reach the client, where they
/// contradict the framing anvil writes (response splitting or smuggling).
#[tokio::test]
async fn framing_and_hop_by_hop_headers_are_removed() {
    let make = || {
        http::Response::builder()
            .header("content-length", "999")
            .header("transfer-encoding", "chunked")
            .header("connection", "upgrade, x-named")
            .header("upgrade", "websocket")
            .header("keep-alive", "timeout=5")
            .header("x-named", "v")
            .header("x-kept", "a")
            .header("set-cookie", "a=1")
            .header("set-cookie", "b=2")
            .body(Bytes::from_static(b"ok"))
            .unwrap()
    };
    let got = run(&runner(1), Arc::new(Fixed(make))).await.unwrap();
    let mut names: Vec<&str> = got.headers().keys().map(|n| n.as_str()).collect();
    names.sort_unstable();
    assert_eq!(names, ["set-cookie", "x-kept"]);
    assert_eq!(got.headers().get_all("set-cookie").iter().count(), 2);
    assert_eq!(got.body().as_ref(), b"ok");
}

fn status(status: StatusCode) -> Response {
    let mut r = http::Response::new(Bytes::new());
    *r.status_mut() = status;
    r
}

async fn until(done: impl Fn() -> bool) {
    tokio::time::timeout(Duration::from_secs(2), async {
        while !done() {
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    })
    .await
    .expect("within 2s");
}

struct Declares(usize);

impl Handler for Declares {
    fn handle<'a>(&'a self, _: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(async { http::Response::new(Bytes::from(vec![0; 11])) })
    }

    fn largest_body(&self) -> usize {
        self.0
    }
}

/// Regression caught: room is reserved for what a handler declares, and it answers more.
#[tokio::test]
async fn an_answer_over_the_declared_size_is_refused() {
    let runner = anvil_handlers::Runner::new(1, std::time::Duration::from_secs(5));
    let request = || {
        HandlerRequest::new(
            http::Method::GET,
            "/".to_owned(),
            http::HeaderMap::new(),
            "127.0.0.1".parse().unwrap(),
        )
    };
    let fits = runner
        .run(std::sync::Arc::new(Declares(11)), request())
        .await;
    assert!(fits.is_ok());
    let over = runner
        .run(std::sync::Arc::new(Declares(10)), request())
        .await;
    assert!(matches!(over, Err(Failure::BadResponse)));
}
