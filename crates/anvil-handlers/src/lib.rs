//! Built-in handlers: code that answers a request itself, named by the `handler` policy
//! action. This crate holds the [`Handler`] trait, the per config snapshot
//! [`HandlerRegistry`] and the [`Runner`] that bounds every call. A handler gets a
//! read-only view of the request and nothing of the server: no upstream pools, no
//! connection. A handler that calls out owns a [`GuardedClient`], given to it when it is
//! built.

pub mod click_redirect;
mod client;
pub mod static_files;

#[doc(hidden)]
pub use client::DialHook;
pub use client::GuardedClient;

use anvil_config::Config;
use anvil_message::strip_hop_by_hop;
use bytes::Bytes;
use http::header::CONTENT_LENGTH;
use http::{HeaderMap, Method};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::future::Future;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;

/// Handler requests in flight at most, in the whole process.
pub const MAX_IN_FLIGHT: usize = 1024;

/// The longest one handler call may run.
pub const TIME_LIMIT: Duration = Duration::from_secs(10);

/// The largest response body a handler may answer with.
pub const MAX_RESPONSE_BODY: usize = 1 << 20;

/// What a handler answers: a final status, headers and the whole body. anvil writes the
/// framing itself, so framing and hop-by-hop headers are dropped.
pub type Response = http::Response<Bytes>;

/// The future [`Handler::handle`] returns.
pub type HandlerFuture<'a> = Pin<Box<dyn Future<Output = Response> + Send + 'a>>;

/// Answers a request itself. The future is dropped when the client goes away or the time
/// limit passes, so a handler must be safe to cancel at any await, and must not block its
/// thread (neither can then stop it).
pub trait Handler: Send + Sync {
    fn handle<'a>(&'a self, request: &'a HandlerRequest) -> HandlerFuture<'a>;
}

/// A read-only view of one request: its own copy, so nothing done with it reaches the
/// request or the decision.
///
/// ```
/// fn read(request: &anvil_handlers::HandlerRequest) -> usize {
///     request.headers().len() + request.path().len()
/// }
/// ```
///
/// The fields are private:
///
/// ```compile_fail,E0616
/// fn change(request: &mut anvil_handlers::HandlerRequest) {
///     request.path = "/other".to_owned();
/// }
/// ```
///
/// and the headers are lent immutably:
///
/// ```compile_fail,E0596
/// fn change(request: &anvil_handlers::HandlerRequest) {
///     request.headers().clear();
/// }
/// ```
pub struct HandlerRequest {
    method: Method,
    path: String,
    headers: HeaderMap,
    client_ip: IpAddr,
}

impl HandlerRequest {
    pub fn new(method: Method, path: String, headers: HeaderMap, client_ip: IpAddr) -> Self {
        HandlerRequest {
            method,
            path,
            headers,
            client_ip,
        }
    }

    pub fn method(&self) -> &Method {
        &self.method
    }

    /// Percent-decoded once, runs of `/` collapsed; no query.
    pub fn path(&self) -> &str {
        &self.path
    }

    /// The headers the client sent.
    pub fn headers(&self) -> &HeaderMap {
        &self.headers
    }

    /// The client IP rate limits use: the peer, or what `set_real_ip` resolved.
    pub fn client_ip(&self) -> IpAddr {
        self.client_ip
    }
}

/// The method only: a path, header or address never reaches a log through `Debug`.
impl fmt::Debug for HandlerRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("HandlerRequest")
            .field("method", &self.method)
            .finish_non_exhaustive()
    }
}

/// The handlers of one config snapshot, by name.
#[derive(Default)]
pub struct HandlerRegistry {
    handlers: BTreeMap<String, Arc<dyn Handler>>,
}

impl HandlerRegistry {
    pub fn new() -> HandlerRegistry {
        HandlerRegistry::default()
    }

    /// Adds `handler` as `name`. An empty name and a name already taken are refused.
    pub fn register(&mut self, name: &str, handler: Arc<dyn Handler>) -> Result<(), String> {
        if name.is_empty() {
            return Err("a handler name cannot be empty".to_owned());
        }
        if self.handlers.contains_key(name) {
            return Err(format!("handler {name:?} is registered twice"));
        }
        self.handlers.insert(name.to_owned(), handler);
        Ok(())
    }

    pub fn get(&self, name: &str) -> Option<Arc<dyn Handler>> {
        self.handlers.get(name).cloned()
    }

    /// Every registered name: what a config may name in a `handler` action.
    pub fn names(&self) -> BTreeSet<String> {
        self.handlers.keys().cloned().collect()
    }
}

/// Builds the registry of one config snapshot: at `validate`, startup and every reload.
pub type Builder = Arc<dyn Fn(&Config) -> Result<HandlerRegistry, String> + Send + Sync>;

/// The handlers anvil ships, as `config` configures them: each one whose block is present.
/// Nothing is resolved or dialed here.
pub fn builtin(config: &Config) -> Result<HandlerRegistry, String> {
    let mut registry = HandlerRegistry::new();
    if let Some(block) = &config.handlers.click_redirect {
        let cfg = click_redirect::ClickRedirectConfig::from_schema(block)
            .map_err(|e| format!("[handlers.click_redirect] {}", e.join("; ")))?;
        let handler = click_redirect::ClickRedirectHandler::new(cfg, GuardedClient::system());
        registry.register("click_redirect", Arc::new(handler))?;
    }
    for (name, block) in &config.handlers.static_files {
        let cfg = static_files::StaticFilesConfig::from_schema(name, block)?;
        let handler = static_files::StaticFilesHandler::new(cfg);
        registry.register(name, Arc::new(handler))?;
    }
    Ok(registry)
}

/// Why a handler call produced no usable answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Failure {
    /// Too many handler requests are in flight; the handler was not called.
    Busy,
    /// The time limit passed.
    Timeout,
    /// The handler panicked.
    Panic,
    /// Not a final status (200 to 599), or a body over [`MAX_RESPONSE_BODY`].
    BadResponse,
}

/// Calls handlers within the in-flight cap and the time limit. One per process, so a
/// reload never adds a second cap.
pub struct Runner {
    permits: Arc<Semaphore>,
    limit: Duration,
}

impl Runner {
    pub fn new(max_in_flight: usize, time_limit: Duration) -> Runner {
        Runner {
            permits: Arc::new(Semaphore::new(max_in_flight)),
            limit: time_limit,
        }
    }

    /// Calls `handler` in its own task, so a panic ends only this call. Dropping this
    /// future (the client went away) or passing the time limit cancels the task; the slot
    /// is the task's, freed exactly when the handler's future is gone. Needs a tokio
    /// runtime.
    pub async fn run(
        &self,
        handler: Arc<dyn Handler>,
        request: HandlerRequest,
    ) -> Result<Response, Failure> {
        // Never waits for a slot.
        let permit = self
            .permits
            .clone()
            .try_acquire_owned()
            .map_err(|_| Failure::Busy)?;
        let mut task = Task(tokio::spawn(async move {
            let _slot = permit;
            handler.handle(&request).await
        }));
        match tokio::time::timeout(self.limit, &mut task.0).await {
            Err(_) => Err(Failure::Timeout),
            // Only a panic: nothing else aborts the task while it is awaited.
            Ok(Err(_)) => Err(Failure::Panic),
            Ok(Ok(response)) => checked(response),
        }
    }
}

/// A handler's task, aborted when no one waits for it any more.
struct Task(JoinHandle<Response>);

impl Drop for Task {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The answer anvil may write: a final status, a bounded body, and no framing or
/// hop-by-hop header of the handler's.
fn checked(mut response: Response) -> Result<Response, Failure> {
    let status = response.status().as_u16();
    if !(200..=599).contains(&status) || response.body().len() > MAX_RESPONSE_BODY {
        return Err(Failure::BadResponse);
    }
    strip_hop_by_hop(response.headers_mut());
    response.headers_mut().remove(CONTENT_LENGTH);
    Ok(response)
}
