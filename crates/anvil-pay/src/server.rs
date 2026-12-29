//! The socket anvil calls: `POST /verify` and `POST /settle`, one call to a connection.
//!
//! anvil reads any answer but a 200 as "may have been collected" and makes the customer
//! wait, so every refusal of a well-formed call is a 200 with `success` or `isValid` false.
//! A settle of a payment the engine holds, signed or being signed, goes to the engine
//! whatever this file would refuse: a refusal of its own would say none had been signed.
//! No body and no header of a caller is ever logged.

use crate::engine::{Engine, reason};
use crate::eth::unhex;
use anvil_x402::{
    MAX_IN_FLIGHT, PaymentPayload, PaymentRequirements, SETTLE_RESERVE, SettleResponse,
    VerifyResponse,
};
use http::{Method, Response, StatusCode, header::CONTENT_TYPE};
use http_body_util::{BodyExt, Full, Limited};
use hyper::Request;
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper_util::rt::{TokioIo, TokioTimer};
use serde_json::Value;
use sha3::{Digest, Keccak256};
use std::convert::Infallible;
use std::fs;
use std::io;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Duration;
use tokio::sync::{Semaphore, watch};
use tokio::time::{Instant, sleep, timeout, timeout_at};

/// Calls at once, as many as anvil makes; verify may use all but the last
/// `SETTLE_RESERVE`.
const MAX_CALLS: usize = MAX_IN_FLIGHT;
/// Above the calls, so that one too many is still told `busy`.
const MAX_CONNECTIONS: usize = 2 * MAX_CALLS;
/// Connections of other users being told no. Apart, so that they take no place of anvil's.
const MAX_STRANGERS: usize = 4;
const MAX_BODY: usize = 64 * 1024;
/// The whole request is here within this, or the connection is closed.
const SEND_WITHIN: Duration = Duration::from_secs(5);
/// A connection is one request and one answer, and ends within this.
const CONNECTION: Duration = Duration::from_secs(15);
/// How long a stop waits for the calls that are running.
const STOP_WAIT: Duration = Duration::from_secs(5);
/// A line that a caller or a fault can repeat is written once in this.
const QUIET: Duration = Duration::from_secs(60);

/// When such a line was last written.
#[derive(Default)]
struct Quiet(Option<Instant>);

impl Quiet {
    fn due(&mut self) -> bool {
        let due = self.0.is_none_or(|last| last.elapsed() >= QUIET);
        if due {
            self.0 = Some(Instant::now());
        }
        due
    }
}

/// What every call reads.
pub(crate) struct Server {
    engine: Arc<Engine>,
    calls: Arc<Semaphore>,
    /// The only user served.
    client: u32,
    network: String,
    /// Whether the start is done. Until then verify says no; the engine does for settle.
    pub(crate) started: AtomicBool,
    /// Set while the providers name another chain or token than the config.
    pub(crate) wrong_chain: AtomicBool,
}

impl Server {
    pub(crate) fn new(engine: Arc<Engine>, chain_id: u64, client: u32) -> Server {
        Server {
            engine,
            calls: Arc::new(Semaphore::new(MAX_CALLS)),
            client,
            network: format!("eip155:{chain_id}"),
            started: AtomicBool::new(false),
            wrong_chain: AtomicBool::new(false),
        }
    }
}

/// Makes the socket, mode 660 and of the helper's group (the unit chooses it). A socket nobody
/// answers on is removed first. Before confinement: nothing may be removed after.
pub(crate) fn bind(path: &Path) -> Result<UnixListener, String> {
    let at = |why: &dyn std::fmt::Display| format!("socket {}: {why}", path.display());
    let parent = path.parent().ok_or_else(|| at(&"has no directory"))?;
    let meta = fs::metadata(parent).map_err(|e| at(&e))?;
    let owner = meta.uid();
    if owner != 0 && owner != nix::unistd::geteuid().as_raw() {
        return Err(at(&"its directory is another user's"));
    }
    // Who can write there can put another program in the helper's place.
    if meta.mode() & 0o022 != 0 {
        return Err(at(&"its directory is writable by group or others"));
    }
    match fs::symlink_metadata(path) {
        Ok(found) if !found.file_type().is_socket() => {
            return Err(at(&"the path exists and is not a socket"));
        }
        Ok(_) => match UnixStream::connect(path) {
            Ok(_) => return Err(at(&"another program answers there")),
            Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => {
                fs::remove_file(path).map_err(|e| at(&e))?;
            }
            Err(e) => return Err(at(&e)),
        },
        Err(e) if e.kind() == io::ErrorKind::NotFound => {}
        Err(e) => return Err(at(&e)),
    }
    let listener = UnixListener::bind(path).map_err(|e| at(&e))?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o660)).map_err(|e| at(&e))?;
    listener.set_nonblocking(true).map_err(|e| at(&e))?;
    Ok(listener)
}

/// Serves until `stop`, then takes no new connection and waits for what is running.
pub(crate) async fn serve<T>(
    server: Arc<Server>,
    listener: tokio::net::UnixListener,
    stop: impl Future<Output = T>,
) -> T {
    let connections = Arc::new(Semaphore::new(MAX_CONNECTIONS));
    let strangers = Arc::new(Semaphore::new(MAX_STRANGERS));
    let (stopping, stopped) = watch::channel(());
    let accept = async {
        let (mut refused, mut failed) = (Quiet::default(), Quiet::default());
        loop {
            // At the limit nothing is accepted: a connection closed unanswered would be
            // read as "may have been collected".
            let Ok(mut place) = connections.clone().acquire_owned().await else {
                return;
            };
            let stream = match listener.accept().await {
                Ok((stream, _)) => stream,
                // Out of file descriptors, say.
                Err(e) => {
                    if failed.due() {
                        eprintln!("anvil-pay: ERROR a connection cannot be accepted: {e}");
                    }
                    sleep(Duration::from_millis(100)).await;
                    continue;
                }
            };
            // anvil has been waiting since it connected, however late the head comes.
            let arrived = Instant::now();
            let Ok(uid) = stream.peer_cred().map(|peer| peer.uid()) else {
                continue;
            };
            let stranger = uid != server.client;
            if stranger {
                if refused.due() {
                    eprintln!("anvil-pay: refused a caller of user {uid}");
                }
                let Ok(other) = strangers.clone().try_acquire_owned() else {
                    continue;
                };
                place = other;
            }
            let (server, mut stopped) = (server.clone(), stopped.clone());
            tokio::spawn(async move {
                let _place = place;
                let service = service_fn(move |request| {
                    let server = server.clone();
                    async move { Ok::<_, Infallible>(call(server, request, stranger, arrived).await) }
                });
                // No second call on a connection: an idle one closed under a settle would be
                // read as "may have been collected".
                let connection = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .timer(TokioTimer::new())
                    .header_read_timeout(SEND_WITHIN)
                    .serve_connection(TokioIo::new(stream), service);
                let mut connection = std::pin::pin!(connection);
                let served = async {
                    tokio::select! {
                        done = connection.as_mut() => done,
                        _ = stopped.changed() => {
                            connection.as_mut().graceful_shutdown();
                            connection.await
                        }
                    }
                };
                // How it ended says nothing to anyone.
                let _ = timeout(CONNECTION, served).await;
            });
        }
    };
    let why = tokio::select! {
        why = stop => why,
        () = accept => unreachable!("nothing closes the semaphore"),
    };
    drop(listener);
    eprintln!("anvil-pay: stopping");
    stopping.send_replace(());
    let done = async {
        let _connections = connections.acquire_many(MAX_CONNECTIONS as u32).await;
        // A settle whose caller left is still running.
        let _calls = server.calls.acquire_many(MAX_CALLS as u32).await;
    };
    if timeout(STOP_WAIT, done).await.is_err() {
        eprintln!("anvil-pay: stopping with calls still running, followed up at the next start");
    }
    why
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Route {
    Verify,
    Settle,
}

fn empty(status: StatusCode) -> Response<Full<Bytes>> {
    let mut response = Response::new(Full::default());
    *response.status_mut() = status;
    response
}

/// A 200 with `body`.
fn json(body: serde_json::Result<Vec<u8>>) -> Response<Full<Bytes>> {
    let Ok(body) = body else {
        return empty(StatusCode::INTERNAL_SERVER_ERROR);
    };
    let mut response = Response::new(Full::new(Bytes::from(body)));
    let json = http::HeaderValue::from_static("application/json");
    response.headers_mut().insert(CONTENT_TYPE, json);
    response
}

/// One request, of a connection made at `arrived`.
async fn call(
    server: Arc<Server>,
    request: Request<Incoming>,
    stranger: bool,
    arrived: Instant,
) -> Response<Full<Bytes>> {
    let path = match request.uri().path() {
        "/verify" => Route::Verify,
        "/settle" => Route::Settle,
        _ => return empty(StatusCode::NOT_FOUND),
    };
    if request.method() != Method::POST {
        return empty(StatusCode::NOT_FOUND);
    }
    let instance = instance(&request);
    let body = Limited::new(request.into_body(), MAX_BODY).collect();
    let body = match timeout_at(arrived + SEND_WITHIN, body).await {
        Ok(Ok(body)) => body.to_bytes(),
        Ok(Err(e)) if e.is::<http_body_util::LengthLimitError>() => {
            return empty(StatusCode::PAYLOAD_TOO_LARGE);
        }
        Ok(Err(_)) => return empty(StatusCode::BAD_REQUEST),
        Err(_) => return empty(StatusCode::REQUEST_TIMEOUT),
    };
    let parsed = serde_json::from_slice::<Value>(&body).ok().map(|mut body| {
        // By `get_mut`: indexing what is no object panics.
        let mut take = |name| body.get_mut(name).map(Value::take).unwrap_or_default();
        (
            serde_json::from_value::<PaymentPayload>(take("paymentPayload")),
            serde_json::from_value::<PaymentRequirements>(take("paymentRequirements")),
        )
    });
    if stranger {
        // Of a payment that is held, nothing may say that it was not signed. No
        // transaction is named: a stranger learns none here.
        let held = path == Route::Settle
            && matches!(&parsed, Some((Ok(payment), _)) if server.engine.holds(payment));
        let why = if held {
            reason::PENDING
        } else {
            reason::UNAVAILABLE
        };
        // Without a line of its own for each call: the one above is enough.
        return match path {
            Route::Verify => server.no(path, why),
            Route::Settle => json(serde_json::to_vec(&server.unsigned(why))),
        };
    }
    let Some(parsed) = parsed else {
        return empty(StatusCode::BAD_REQUEST);
    };
    let (Ok(payment), Ok(required)) = parsed else {
        return server.no(path, reason::INVALID_PAYMENT);
    };
    match path {
        Route::Verify => server.verify(payment, required).await,
        Route::Settle => {
            let Some(instance) = instance else {
                return server.no(path, reason::INVALID_PAYMENT);
            };
            server.settle(payment, required, instance, arrived).await
        }
    }
}

/// A hash of the one `anvil-instance` header of 32 hex digits.
fn instance(request: &Request<Incoming>) -> Option<[u8; 32]> {
    let mut values = request.headers().get_all("anvil-instance").iter();
    let (value, None) = (values.next()?, values.next()) else {
        return None;
    };
    let mut id = [0; 16];
    unhex(value.as_bytes(), &mut id).then(|| Keccak256::digest(id).into())
}

impl Server {
    /// A refusal that signed nothing.
    fn no(&self, path: Route, why: &str) -> Response<Full<Bytes>> {
        match path {
            Route::Verify => json(serde_json::to_vec(&VerifyResponse {
                is_valid: false,
                invalid_reason: Some(why.to_owned()),
                payer: None,
            })),
            Route::Settle => {
                let answer = self.unsigned(why);
                log(&answer, None);
                json(serde_json::to_vec(&answer))
            }
        }
    }

    fn unsigned(&self, why: &str) -> SettleResponse {
        SettleResponse {
            success: false,
            error_reason: Some(why.to_owned()),
            payer: None,
            transaction: String::new(),
            network: self.network.clone(),
        }
    }

    async fn verify(
        &self,
        payment: PaymentPayload,
        required: PaymentRequirements,
    ) -> Response<Full<Bytes>> {
        if !self.started.load(Ordering::Relaxed) {
            return self.no(Route::Verify, reason::UNAVAILABLE);
        }
        if self.wrong_chain.load(Ordering::Relaxed) {
            return self.no(Route::Verify, reason::CHAIN_UNAVAILABLE);
        }
        // The places left are counted after taking one, so that verifies arriving together
        // cannot all slip past the reserve.
        let place = self.calls.try_acquire();
        if place.is_err() || self.calls.available_permits() < SETTLE_RESERVE {
            drop(place);
            return self.no(Route::Verify, reason::BUSY);
        }
        json(serde_json::to_vec(
            &self.engine.verify(&payment, &required).await,
        ))
    }

    async fn settle(
        &self,
        payment: PaymentPayload,
        required: PaymentRequirements,
        instance: [u8; 32],
        arrived: Instant,
    ) -> Response<Full<Bytes>> {
        let place = self.calls.clone().try_acquire_owned().ok();
        let refusal = if self.wrong_chain.load(Ordering::Relaxed) {
            Some(reason::CHAIN_UNAVAILABLE)
        } else if place.is_none() {
            Some(reason::BUSY)
        } else {
            None
        };
        if let Some(why) = refusal
            && !self.engine.holds(&payment)
        {
            return self.no(Route::Settle, why);
        }
        let engine = self.engine.clone();
        // A task of its own: a caller that leaves neither frees the place while the engine
        // works nor loses the log line.
        let task = tokio::spawn(async move {
            let _place = place;
            // By the arrival: a slow body does not move the deadlines.
            let answer = engine
                .settle_at(&payment, &required, &instance, arrived)
                .await;
            log(&answer, required.amount.parse().ok());
            answer
        });
        match task.await {
            Ok(answer) => {
                #[cfg(debug_assertions)]
                crate::hooks::before_answer().await;
                json(serde_json::to_vec(&answer))
            }
            Err(_) => empty(StatusCode::INTERNAL_SERVER_ERROR),
        }
    }
}

/// One line for each settle outcome, of fixed text, an address, a number and a hash.
fn log(answer: &SettleResponse, amount: Option<u128>) {
    let outcome = answer.error_reason.as_deref().unwrap_or("paid");
    let amount = amount.map_or_else(|| "-".to_owned(), |a| a.to_string());
    let or_dash = |text: &str| if text.is_empty() { "-" } else { text }.to_owned();
    eprintln!(
        "anvil-pay: settle {outcome} payer={} amount={amount} tx={}",
        or_dash(answer.payer.as_deref().unwrap_or_default()),
        or_dash(&answer.transaction),
    );
}
