//! The HTTP/2 driver for HTTPS listeners: hyper's HTTP/2 server with every limit set
//! explicitly (spec 9.2), over the protocol-neutral rules in `core`. Each stream is
//! validated, checked against the certificate's names, evaluated, and answered locally or
//! sent upstream as HTTP/1.1. One access log line per stream.

use crate::access_log::{AuthLog, Entry, OutcomeKind, PaymentProtocol, Term, X402Log, millis};
use crate::body_room::{ConnRoom, Held};
use crate::core::{ConnGroup, ConnHandle, FrameGap, UpstreamResp};
use crate::core::{
    LocalParts, Shared, UpstreamReq, decide, error_parts, handler_parts, host_covered, local_parts,
    send_upstream, tarpit_delay,
};
use crate::forward_auth::{self, Allowed, AuthAnswer, AuthGate, Gated};
use crate::payment::{self, Gate, SettleNote, Settled, Verified};
use crate::runtime::Runtime;
use crate::site_log::RequestLog;
use crate::stick::{Applied, ConnTables};
use anvil_h1::{BoxError, ConnLimits};
use anvil_message::{expect_continue, strip_hop_by_hop, validate_h2_request};
use anvil_policy::{Decision, Outcome, RequestFacts};
use anvil_proxy::ProxyBody;
use bytes::{Buf, Bytes};
use http::header::{CONTENT_LENGTH, COOKIE};
use http::{HeaderMap, HeaderValue, Method, Request, Response, StatusCode};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use hyper::body::Incoming;
use hyper::server::conn::http2;
use hyper::service::service_fn;
use hyper_util::rt::{TokioExecutor, TokioIo, TokioTimer};
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll, Waker};
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::Notify;
use tokio::time::{Instant, Sleep};

// HTTP/2 settings, pinned in plan 1c's Global Constraints. Never library defaults.
const MAX_CONCURRENT_STREAMS: u32 = 100;
const HEADER_TABLE_SIZE: u32 = 4096;
const MAX_PENDING_ACCEPT_RESET_STREAMS: usize = 20;
const MAX_LOCAL_ERROR_RESET_STREAMS: usize = 100;
const MAX_SEND_BUF_SIZE: usize = 65_536;
/// A stream's receive window is the connection's, up to this.
const MAX_STREAM_WINDOW_SIZE: u32 = 1_048_576;
const MAX_FRAME_SIZE: u32 = 16_384;
/// Response data a client must take for the write watchdog to count it as progress, unless
/// it took all there was.
const PROGRESS: usize = MAX_FRAME_SIZE as usize;
/// A stream's data waits its turn on the connection, so it is not cut while the connection
/// makes progress, for at most this many times the limit.
const TURN_LIMITS: u32 = 4;
const KEEP_ALIVE_INTERVAL: Duration = Duration::from_secs(20);
const KEEP_ALIVE_TIMEOUT: Duration = Duration::from_secs(20);

/// The HTTP/2 server with every value set. `max_header_list_size` is `max_header_bytes`;
/// the connection window is `h2_connection_window`.
fn builder(limits: &ConnLimits, connection_window: u32) -> http2::Builder<TokioExecutor> {
    let mut b = http2::Builder::new(TokioExecutor::new());
    b.timer(TokioTimer::new())
        .max_concurrent_streams(MAX_CONCURRENT_STREAMS)
        .max_header_list_size(u32::try_from(limits.head.max_header_bytes).unwrap_or(u32::MAX))
        .header_table_size(HEADER_TABLE_SIZE)
        .max_pending_accept_reset_streams(MAX_PENDING_ACCEPT_RESET_STREAMS)
        .max_local_error_reset_streams(MAX_LOCAL_ERROR_RESET_STREAMS)
        .max_send_buf_size(MAX_SEND_BUF_SIZE)
        // Adaptive windows would replace the fixed sizes below.
        .adaptive_window(false)
        .initial_stream_window_size(connection_window.min(MAX_STREAM_WINDOW_SIZE))
        .initial_connection_window_size(connection_window)
        .max_frame_size(MAX_FRAME_SIZE)
        .keep_alive_interval(KEEP_ALIVE_INTERVAL)
        .keep_alive_timeout(KEEP_ALIVE_TIMEOUT);
    b
}

/// What every stream on one connection shares.
struct Ctx {
    shared: Arc<Shared>,
    listener: Arc<str>,
    peer: IpAddr,
    /// DNS names of the certificate served on this connection.
    names: Arc<[String]>,
    /// The connection's group: the snapshot each stream evaluates with.
    group: Arc<ConnGroup>,
    open: Arc<Open>,
    /// This connection's room for handler answers.
    room: ConnRoom,
    /// The `conn_cur` keys this connection holds, shared by its streams: closed when the
    /// last stream handler and the connection are gone.
    conn_tables: ConnTables,
}

/// Serves one HTTP/2 connection until it closes. A connection with no open streams for
/// `idle_timeout` is shut down gracefully (GOAWAY); if it is still there after another
/// idle period, it is dropped. Once `group` says to close, it is shut down gracefully the
/// same way: streams in flight finish.
pub(crate) async fn serve<IO>(
    shared: Arc<Shared>,
    listener: Arc<str>,
    io: IO,
    peer: IpAddr,
    names: Arc<[String]>,
    mut group: ConnHandle,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let open = Arc::new(Open::default());
    let idle = shared.limits.idle_timeout;
    let builder = builder(&shared.limits, shared.h2_connection_window);
    let ctx = Arc::new(Ctx {
        room: shared.room.conn_room(peer),
        shared,
        listener,
        peer,
        names,
        group: group.group().clone(),
        open: open.clone(),
        conn_tables: ConnTables::default(),
    });
    let service = service_fn(move |req| stream(ctx.clone(), req));
    let conn = builder.serve_connection(TokioIo::new(io), service);
    tokio::pin!(conn);
    let mut going_away = false;
    let mut retired = false;
    loop {
        tokio::select! {
            _ = conn.as_mut() => return,
            // The listener was retired: GOAWAY; streams in flight finish, then the
            // connection ends (at once when idle).
            () = group.wait_closing(), if !retired => {
                retired = true;
                if !going_away {
                    conn.as_mut().graceful_shutdown();
                    going_away = true;
                }
            }
            // Idle, or cut streams (write watchdog) held by hyper without a break for a
            // whole idle period; the timer is per connection, so any cut stream keeps it
            // running (hyper cannot be told to reset one, and busy neighbours keep the idle
            // rule off): GOAWAY, then drop the connection one period later.
            () = open.idle_for(idle) => {
                if going_away {
                    return;
                }
                conn.as_mut().graceful_shutdown();
                going_away = true;
            }
            () = open.stuck_for(idle) => {
                if going_away {
                    return;
                }
                conn.as_mut().graceful_shutdown();
                going_away = true;
            }
        }
    }
}

/// Open streams on one connection, for the idle rule, and streams cut by the write
/// watchdog that hyper still holds, for the stuck rule.
#[derive(Default)]
struct Open {
    count: AtomicUsize,
    cut: AtomicUsize,
    changed: Notify,
    /// When it last took [`PROGRESS`] more bytes, and what it took since.
    moved: Mutex<(Option<Instant>, usize)>,
}

impl Open {
    fn enter(self: &Arc<Self>) -> OpenGuard {
        self.count.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
        OpenGuard(self.clone())
    }

    fn moved(&self) -> std::sync::MutexGuard<'_, (Option<Instant>, usize)> {
        self.moved.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// The client took `n` bytes of response data.
    fn took(&self, n: usize) {
        let mut m = self.moved();
        m.1 += n;
        if m.1 >= PROGRESS {
            *m = (Some(Instant::now()), 0);
        }
    }

    /// A stream was cut by the write watchdog; `uncut` when hyper drops it.
    fn cut(&self) {
        self.cut.fetch_add(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    fn uncut(&self) {
        self.cut.fetch_sub(1, Ordering::SeqCst);
        self.changed.notify_waiters();
    }

    /// Returns once the connection has held at least one cut stream, any of them, without a
    /// break for `idle`. Per connection, not per stream: the timer starts when the count
    /// leaves zero and resets only when it returns to zero.
    async fn stuck_for(&self, idle: Duration) {
        loop {
            let since = loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.cut.load(Ordering::SeqCst) > 0 {
                    break Instant::now();
                }
                changed.await;
            };
            loop {
                let changed = self.changed.notified();
                tokio::pin!(changed);
                changed.as_mut().enable();
                if self.cut.load(Ordering::SeqCst) == 0 {
                    break;
                }
                tokio::select! {
                    () = tokio::time::sleep_until(since + idle) => return,
                    () = changed => {}
                }
            }
        }
    }

    /// Returns once no stream has been open for `idle`.
    async fn idle_for(&self, idle: Duration) {
        loop {
            let changed = self.changed.notified();
            tokio::pin!(changed);
            changed.as_mut().enable();
            if self.count.load(Ordering::SeqCst) == 0 {
                tokio::select! {
                    () = tokio::time::sleep(idle) => return,
                    () = changed => {}
                }
            } else {
                changed.await;
            }
        }
    }
}

/// One open stream; released when the stream's log line is written.
struct OpenGuard(Arc<Open>);

impl Drop for OpenGuard {
    fn drop(&mut self) {
        self.0.count.fetch_sub(1, Ordering::SeqCst);
        self.0.changed.notify_waiters();
    }
}

/// The access log line for one stream, written when dropped: by the stream's future if
/// it never answered (the client reset it), otherwise by the response body once it is
/// sent or abandoned.
struct StreamLog {
    log: RequestLog,
    listener: Arc<str>,
    peer: IpAddr,
    start: std::time::Instant,
    client_ip: IpAddr,
    real_ip_unusable: bool,
    method: Option<String>,
    host: Option<String>,
    path: Option<String>,
    upstream: Option<String>,
    status: Option<u16>,
    bytes: u64,
    outcome: OutcomeKind,
    term: Term,
    upstream_ms: Option<u64>,
    x402: Option<X402Log>,
    payer: Option<String>,
    payment_protocol: Option<PaymentProtocol>,
    payment_transaction: Option<String>,
    /// `"<table>.<counter>"` of the limit that answered; never a key.
    limited: Option<String>,
    /// The handler the stream was given to.
    handler: Option<String>,
    /// What the `forward_auth` gate did; `None` when the stream was not gated.
    auth: Option<AuthLog>,
    /// The auth upstream's name.
    auth_upstream: Option<String>,
    auth_ms: Option<u64>,
    /// The site the stream was routed to: it picks the line's output, and is not written.
    site: Option<String>,
    /// The site's `access_log.skip` covers the path and the request was not denied.
    skip: bool,
    /// Error accounting owed once the status is known.
    applied: Applied,
    /// A response was handed to hyper.
    responded: bool,
    _open: OpenGuard,
    /// The tarpit permit, dropped after this entry is logged (field drops follow `drop`).
    tarpit: Option<crate::tarpit::Guard>,
    /// A drain waits for this line: the stream runs in its own task.
    _drain: tokio::sync::watch::Receiver<bool>,
}

impl StreamLog {
    fn new(ctx: &Ctx) -> Self {
        StreamLog {
            log: ctx.shared.log.clone(),
            listener: ctx.listener.clone(),
            peer: ctx.peer,
            start: std::time::Instant::now(),
            client_ip: ctx.peer,
            real_ip_unusable: false,
            method: None,
            host: None,
            path: None,
            upstream: None,
            status: None,
            bytes: 0,
            outcome: OutcomeKind::Error,
            term: Term::Ok,
            upstream_ms: None,
            x402: None,
            payer: None,
            payment_protocol: None,
            payment_transaction: None,
            limited: None,
            handler: None,
            auth: None,
            auth_upstream: None,
            auth_ms: None,
            site: None,
            skip: false,
            applied: Applied::default(),
            responded: false,
            _open: ctx.open.enter(),
            tarpit: None,
            _drain: ctx.shared.drain.hold(),
        }
    }

    fn fail(&mut self, term: Term) {
        self.outcome = OutcomeKind::Error;
        self.term = term;
    }

    /// Records a settle result.
    fn settled(&mut self, note: SettleNote) {
        self.x402 = Some(note.x402);
        if note.payer.is_some() {
            self.payer = note.payer;
        }
        self.payment_transaction = note.transaction;
    }
}

impl Drop for StreamLog {
    fn drop(&mut self) {
        if !self.responded && self.term == Term::Ok {
            // A tarpit or a handler the client left keeps its outcome; only the term says it
            // was cut.
            if matches!(self.outcome, OutcomeKind::Tarpit | OutcomeKind::Handler) {
                self.term = Term::ClientAbort;
            } else {
                self.fail(Term::ClientAbort);
            }
        }
        let mut entry = Entry::new(&self.listener, self.peer);
        entry.proto = "h2";
        entry.client_ip = self.client_ip;
        entry.real_ip_unusable = self.real_ip_unusable;
        entry.method = self.method.as_deref();
        entry.host = self.host.as_deref();
        entry.path = self.path.as_deref();
        entry.upstream = self.upstream.as_deref();
        entry.status = self.status;
        entry.bytes = self.bytes;
        entry.outcome = self.outcome;
        entry.term = self.term;
        entry.upstream_ms = self.upstream_ms;
        entry.x402 = self.x402;
        entry.payer = self.payer.take();
        entry.payment_protocol = self.payment_protocol;
        entry.payment_transaction = self.payment_transaction.take();
        entry.limited = self.limited.take();
        entry.handler = self.handler.as_deref();
        entry.auth = self.auth;
        entry.auth_upstream = self.auth_upstream.as_deref();
        entry.auth_ms = self.auth_ms;
        entry.site = self.site.as_deref();
        entry.skip = self.skip;
        self.log.record(entry, self.start);
    }
}

/// One stream. `Err` (a stream reset) only when the client's own body failed, so the
/// stream is already broken; every other outcome is an answer on the stream.
async fn stream(ctx: Arc<Ctx>, req: Request<Incoming>) -> Result<Response<RespBody>, BoxError> {
    // The config snapshot, once per stream: the next stream on this connection sees a reload.
    let rt = ctx.group.runtime(&ctx.shared, &ctx.listener);
    let mut log = StreamLog::new(&ctx);
    let limit = ctx.shared.limits.body_timeout;
    let (parts, body) = req.into_parts();
    let method = parts.method;
    let mut headers = parts.headers;
    let authority = parts.uri.authority().map(|a| a.as_str());
    let path = parts.uri.path_and_query().map_or("", |p| p.as_str());
    // HTTP/1's field count limit; the byte size is bounded by max_header_list_size.
    if field_count(&headers) > ctx.shared.limits.head.max_headers {
        log.term = Term::BadRequest;
        let parts = error_parts(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE, None, None);
        return Ok(local(parts, &method, log, limit));
    }
    let valid = match validate_h2_request(&method, authority, path, &headers) {
        Ok(v) => v,
        Err(r) => {
            log.term = Term::BadRequest;
            return Ok(local(
                error_parts(r.status, None, None),
                &method,
                log,
                limit,
            ));
        }
    };
    // `100-continue` passes (core removes it before the upstream); anything else is 417.
    if let Err(r) = expect_continue(&headers) {
        log.term = Term::BadRequest;
        return Ok(local(
            error_parts(r.status, None, None),
            &method,
            log,
            limit,
        ));
    }
    join_cookies(&mut headers);
    let facts = RequestFacts {
        method: &method,
        host: &valid.host,
        path: &valid.path,
        query: valid.query.as_deref(),
        headers: &headers,
        peer_ip: ctx.peer,
    };
    log.method = Some(method.as_str().to_owned());
    log.host = Some(valid.host.as_str().to_owned());
    log.path = Some(valid.path.raw().to_owned());
    // A declared length over max_body is 413 for every outcome, before any decision (as
    // HTTP/1 does at the head): no rule, no `always` op, no upstream.
    if body.size_hint().lower() > ctx.shared.limits.head.max_body {
        log.term = Term::BadRequest;
        let parts = error_parts(StatusCode::PAYLOAD_TOO_LARGE, None, None);
        return Ok(local(parts, &method, log, limit));
    }
    if !host_covered(Some(&ctx.names), &valid.host) {
        log.term = Term::BadRequest;
        let parts = error_parts(StatusCode::MISDIRECTED_REQUEST, None, None);
        return Ok(local(parts, &method, log, limit));
    }
    // The snapshot's own tables; `Applied` and the guard keep the table `Arc`s they need.
    let (decision, applied) = decide(&rt, &ctx.conn_tables, &ctx.listener, &facts);
    log.applied = applied;
    log.limited = crate::stick::limited_label(&decision);
    log.site.clone_from(&decision.site);
    log.skip = decision.skip_log;
    log.client_ip = decision.client_ip;
    log.real_ip_unusable = decision.real_ip_unusable;
    if decision.ambiguous_path {
        log.term = Term::AmbiguousPath;
    }
    // The names of the upstream and the handler are logged only once the gate has let
    // the stream on: until then neither was reached.
    match &decision.outcome {
        Outcome::Proxy { .. } => log.outcome = OutcomeKind::Proxy,
        Outcome::Handler { .. } => log.outcome = OutcomeKind::Handler,
        _ => {}
    }
    // Nothing below may answer a gated request before this returns: no handler, no upstream,
    // no interim response, and (phase 5) no cache lookup.
    // A reset stream or a closed connection makes hyper drop this future, which abandons
    // the question and closes its connection to the auth service; its line then names
    // whom the stream was waiting for.
    log.auth_upstream = forward_auth::asks(&decision).map(str::to_owned);
    let Gated { gate, note } = forward_auth::gate(&rt, &decision, &facts, &valid, "https").await;
    if let Some(note) = note {
        log.auth = Some(note.log);
        log.auth_upstream = note.upstream.map(str::to_owned);
        log.auth_ms = Some(note.ms);
    }
    let allowed = match gate {
        AuthGate::Open => None,
        AuthGate::Allowed(allowed) => Some(allowed),
        AuthGate::Answer(answer) => {
            let AuthAnswer { parts, term } = *answer;
            log.term = term;
            log.outcome = parts.outcome;
            // A refusal page is whole in memory until the client takes it, and a client
            // can open many streams and take nothing: its room is reserved, without
            // waiting, since a stream that waited would hold the page uncounted. An answer
            // that sends no body (none, or a HEAD's) holds nothing and needs no room.
            if parts.body.is_empty() || bodyless(&method, parts.status) {
                return Ok(local(parts, &method, log, limit));
            }
            let room = &ctx.shared.room;
            let Some(held) = room.try_reserve(&ctx.room, decision.client_ip, parts.body.len())
            else {
                drop(parts);
                log.fail(Term::HandlerLimit);
                let status = StatusCode::SERVICE_UNAVAILABLE;
                let parts = error_parts(status, Some(&decision), Some(&facts));
                return Ok(local(parts, &method, log, limit));
            };
            return Ok(local_held(parts, &method, log, limit, Some(held)));
        }
    };
    match &decision.outcome {
        Outcome::Proxy { upstream, .. } => log.upstream = Some(upstream.clone()),
        Outcome::Handler { name } => log.handler = Some(name.clone()),
        _ => {}
    }
    // Room for a handler's answer, which is whole in memory until it is taken. Before the
    // payment gate: no verified payment waits for it.
    let mut held = None;
    if let Outcome::Handler { name } = &decision.outcome {
        let largest = rt.handlers.get(name).map_or(0, |h| h.largest_body());
        held = ctx
            .shared
            .room
            .reserve(&ctx.room, decision.client_ip, largest, limit)
            .await;
        if held.is_none() {
            log.fail(Term::HandlerLimit);
            let status = StatusCode::SERVICE_UNAVAILABLE;
            let parts = error_parts(status, Some(&decision), Some(&facts));
            return Ok(local(parts, &method, log, limit));
        }
    }
    // The payment gate, before anything is sent upstream.
    let host = &valid.host_header;
    let paid = match payment::gate(&rt, &decision, &facts, "https", host, &ctx.shared.drain).await {
        Gate::Free => None,
        Gate::Challenge(parts, note, protocol) => {
            log.settled(*note);
            log.payment_protocol = protocol;
            // The upstream was never contacted.
            log.upstream = None;
            log.outcome = parts.outcome;
            return Ok(local(parts, &method, log, limit));
        }
        Gate::Verified(v) => {
            // Replaced once the response is settled; an error answer keeps it.
            log.settled(v.note());
            log.payment_protocol = Some(v.via.protocol());
            Some(v)
        }
    };
    // A tarpit holds after the head, before any answer. A reset stream makes hyper drop
    // this future, which releases the permit and logs the stream as `tarpit` with no
    // status. Only this stream waits; the connection's other streams proceed.
    if let Some(delay) = tarpit_delay(&decision) {
        log.outcome = OutcomeKind::Tarpit;
        log.tarpit = ctx
            .shared
            .tarpit
            .hold(delay, std::future::pending())
            .await
            .1;
    }
    match &decision.outcome {
        Outcome::Proxy { upstream, .. } => {
            let req = Proxied {
                valid: &valid,
                facts: &facts,
                decision: &decision,
                upstream,
                paid: paid.as_deref(),
                auth: allowed.as_ref(),
            };
            proxy(&ctx.shared, &rt, req, body, log).await
        }
        // A reset stream or a closed connection makes hyper drop this future, which
        // cancels the handler.
        Outcome::Handler { name } => {
            let handlers = &ctx.shared.handlers;
            match handler_parts(handlers, &rt, name, &decision, &facts, allowed.as_ref()).await {
                Ok(mut p) => {
                    if let Some(v) = &paid {
                        let (settled, note) =
                            payment::settle_local(&rt, v, p, &decision, &facts).await;
                        log.settled(note);
                        p = settled;
                    }
                    log.outcome = p.outcome;
                    if let Some(held) = &mut held {
                        held.shrink(p.body.len());
                    }
                    Ok(local_held(p, &method, log, limit, held))
                }
                Err((status, term)) => {
                    log.fail(term);
                    let parts = error_parts(status, Some(&decision), Some(&facts));
                    Ok(local(parts, &method, log, limit))
                }
            }
        }
        _ => match local_parts(&decision, &facts) {
            Ok(mut p) => {
                if let Some(v) = &paid {
                    let (settled, note) = payment::settle_local(&rt, v, p, &decision, &facts).await;
                    log.settled(note);
                    p = settled;
                }
                log.outcome = p.outcome;
                Ok(local(p, &method, log, limit))
            }
            Err(status) => {
                log.fail(Term::Internal);
                let parts = error_parts(status, Some(&decision), Some(&facts));
                Ok(local(parts, &method, log, limit))
            }
        },
    }
}

/// Header fields as HTTP/1 would count them: split `cookie` fields are one Cookie line.
fn field_count(headers: &HeaderMap) -> usize {
    let cookies = headers.get_all(COOKIE).iter().count();
    headers.len() - cookies.saturating_sub(1)
}

/// RFC 9113 8.2.3: split `cookie` fields are joined with "; " before the request goes to
/// an HTTP/1.1 upstream.
fn join_cookies(headers: &mut HeaderMap) {
    if headers.get_all(COOKIE).iter().count() < 2 {
        return;
    }
    let values: Vec<&[u8]> = headers
        .get_all(COOKIE)
        .iter()
        .map(|v| v.as_bytes())
        .collect();
    // Valid field values joined by "; " are a valid field value.
    let joined = HeaderValue::from_bytes(&values.join(&b"; "[..]))
        .expect("valid values joined with \"; \" form a valid value");
    headers.insert(COOKIE, joined);
}

/// A local or anvil-generated answer. Content-Length is set as
/// [`LocalParts::content_length`] says (none on a 204, none for a handler's HEAD or 304
/// answer without a body); HEAD, 204 and 304 carry no body.
fn local(p: LocalParts, method: &Method, log: StreamLog, limit: Duration) -> Response<RespBody> {
    local_held(p, method, log, limit, None)
}

/// [`local`], keeping `held` until the body was taken or cut.
fn local_held(
    p: LocalParts,
    method: &Method,
    log: StreamLog,
    limit: Duration,
    held: Option<Held>,
) -> Response<RespBody> {
    let length = p.content_length(method);
    let LocalParts {
        status,
        mut headers,
        body,
        ..
    } = p;
    if let Some(n) = length {
        headers.insert(CONTENT_LENGTH, HeaderValue::from(n));
    }
    let body = if bodyless(method, status) {
        Bytes::new()
    } else {
        body
    };
    let inner = if body.is_empty() {
        Inner::Empty
    } else {
        Inner::Full(body, held)
    };
    respond(status, headers, inner, log, None, limit)
}

fn bodyless(method: &Method, status: StatusCode) -> bool {
    method == Method::HEAD || status == StatusCode::NO_CONTENT || status == StatusCode::NOT_MODIFIED
}

/// Hands the response to hyper. Hop-by-hop fields are removed here, last, so none reaches
/// the h2 encoder whatever hyper's own stripping does (h2 refuses to send a
/// connection-specific field and the stream would be reset). A body with frames to send
/// gets a write watchdog bounded by `limit` (`body_timeout`).
fn respond(
    status: StatusCode,
    mut headers: HeaderMap,
    inner: Inner,
    mut log: StreamLog,
    req: Option<Arc<BodyState>>,
    limit: Duration,
) -> Response<RespBody> {
    strip_hop_by_hop(&mut headers);
    log.status = Some(status.as_u16());
    // The final status is known: error accounting for the request's tracked tables.
    log.applied.answered(status.as_u16());
    log.responded = true;
    let open = log._open.0.clone();
    let watch = Arc::new(Watch {
        slot: Mutex::new(Slot {
            inner,
            log: Some(log),
            cut: false,
            dropped: false,
            waker: None,
        }),
        flow: Mutex::default(),
        handed: Notify::new(),
        open,
    });
    let body = RespBody {
        watch,
        req,
        done: false,
    };
    if !body.is_end_stream() {
        tokio::spawn(watchdog(body.watch.clone(), limit));
    }
    let mut resp = Response::new(body);
    *resp.status_mut() = status;
    *resp.headers_mut() = headers;
    resp
}

struct Proxied<'a, 'f> {
    valid: &'a anvil_message::ValidRequest,
    facts: &'a RequestFacts<'f>,
    decision: &'a Decision,
    upstream: &'a str,
    /// A verified payment, settled before the response head is handed to hyper.
    paid: Option<&'a Verified>,
    /// What the `forward_auth` gate allowed: applied to the headers the upstream gets.
    auth: Option<&'a Allowed>,
}

/// Sends the stream upstream as HTTP/1.1. The client body is limited by `max_body` (413,
/// a declared length is refused earlier, in `stream`) and by `body_timeout` and `body_min_rate` (408). After the response head went out, a
/// body failure resets the stream only while the upstream response is still streaming
/// (the upstream client drops the exchange, so the response body fails); an upstream
/// answer that already arrived in full is still delivered.
async fn proxy(
    shared: &Shared,
    rt: &Arc<Runtime>,
    req: Proxied<'_, '_>,
    body: Incoming,
    mut log: StreamLog,
) -> Result<Response<RespBody>, BoxError> {
    let Proxied {
        valid,
        facts,
        decision,
        upstream,
        paid,
        auth,
    } = req;
    let method = facts.method;
    let limits = &shared.limits;
    let error = |status, log| {
        local(
            error_parts(status, Some(decision), Some(facts)),
            method,
            log,
            limits.body_timeout,
        )
    };
    // Header rewrite errors come from here; `send_upstream` itself only fails as a proxy.
    let upstream_req = match UpstreamReq::new(valid, facts, decision, "https", false, auth) {
        Ok(r) => r,
        Err(e) => {
            log.fail(e.term());
            return Ok(error(e.status(), log));
        }
    };
    let state = Arc::new(BodyState::default());
    let req_body = ReqBody::new(body, limits, state.clone()).boxed() as ProxyBody;
    let sent_at = std::time::Instant::now();
    // A client body failure before the response head cancels the upstream exchange.
    let result = tokio::select! {
        biased;
        _ = state.failed() => None,
        r = send_upstream(rt, upstream, upstream_req, req_body) => Some(r),
    };
    log.upstream_ms = Some(millis(sent_at.elapsed()));
    if let Some(fail) = state.get() {
        log.fail(fail.term());
        return match fail {
            Fail::TooLarge => Ok(error(StatusCode::PAYLOAD_TOO_LARGE, log)),
            Fail::Timeout => Ok(error(StatusCode::REQUEST_TIMEOUT, log)),
            Fail::Client => Err("client request body failed".into()),
        };
    }
    let resp = match result {
        Some(Ok(resp)) => resp,
        Some(Err(e)) => {
            log.fail(e.term());
            return Ok(error(e.status(), log));
        }
        None => unreachable!("the select ends without a response only on a body failure"),
    };
    let UpstreamResp {
        status,
        mut headers,
        body,
        ..
    } = resp;
    if let Some(v) = paid {
        payment::strip_upstream(&mut headers, decision);
        let settled = payment::settle(rt, v, status, decision, facts).await;
        log.settled(settled.note());
        match settled {
            Settled::Paid { receipt, .. } | Settled::Repeat { receipt, .. } => {
                payment::mark_paid(&mut headers, receipt);
            }
            Settled::Pending { parts, .. } | Settled::Failed { parts, .. } => {
                // The upstream answer is discarded unsent (its connection is dropped).
                drop(body);
                return Ok(local(parts, method, log, limits.body_timeout));
            }
            Settled::Skipped(_) => payment::guard_alternate(&mut headers, decision, facts),
        }
    }
    // The upstream's Content-Length is kept (none on a 204, removed in core); HEAD and 304
    // send none of the body it describes.
    let inner = if bodyless(method, status) {
        Inner::Empty
    } else {
        Inner::Upstream(body)
    };
    Ok(respond(
        status,
        headers,
        inner,
        log,
        Some(state),
        limits.body_timeout,
    ))
}

/// The response body. Counts bytes for the log; the log line is written once the body is
/// over and the connection has let go of all its data. A client request body that fails
/// after the head went out makes the upstream client drop the exchange, so this body fails
/// (hyper resets the stream) and the log keeps the client-side reason.
struct RespBody {
    watch: Arc<Watch>,
    req: Option<Arc<BodyState>>,
    done: bool,
}

/// What the response body, the data it handed over and its write watchdog share.
struct Watch {
    slot: Mutex<Slot>,
    flow: Mutex<Flow>,
    /// Signalled when data is handed over while none was held, when the last of it is let
    /// go, and when the body is dropped.
    handed: Notify,
    /// The connection's stream counts; a cut stream is counted until its body is dropped
    /// and all its data let go.
    open: Arc<Open>,
}

/// Whoever holds this lock must not enter h2: [`Watch::finish`] takes it inside h2's locks.
struct Slot {
    inner: Inner,
    /// Taken (and so written) by whichever of the body or the watchdog finishes the stream.
    log: Option<StreamLog>,
    /// The watchdog gave up on the client: the source and the log are gone.
    cut: bool,
    /// The body was dropped.
    dropped: bool,
    /// hyper's, while the body waits for its source.
    waker: Option<Waker>,
}

/// The data handed to hyper that it or h2 still holds. Its own lock, held for a few
/// instructions only: data is written and let go inside h2, under h2's locks.
#[derive(Default)]
struct Flow {
    pieces: usize,
    /// When `pieces` last left zero, or [`PROGRESS`] more bytes or a whole piece were taken.
    moved: Option<Instant>,
    /// Taken since then.
    taken: usize,
    /// A piece was given up with data in it.
    lost: bool,
}

impl Flow {
    fn mark(&mut self) {
        self.moved = Some(Instant::now());
        self.taken = 0;
    }

    /// When held data that is not taken any further is cut: `limit` after it last moved, or
    /// after its connection did, up to [`TURN_LIMITS`].
    fn due(&self, open: &Open, limit: Duration) -> Option<Instant> {
        let moved = self.moved.filter(|_| self.pieces > 0)?;
        let last = open.moved().0.map_or(moved, |conn| conn.max(moved));
        Some((last + limit).min(moved + limit * TURN_LIMITS))
    }
}

impl Watch {
    fn slot(&self) -> std::sync::MutexGuard<'_, Slot> {
        self.slot.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn flow(&self) -> std::sync::MutexGuard<'_, Flow> {
        self.flow.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Nothing is left to wait for: the body is gone and so is all its data.
    fn over(&self, s: &Slot) -> bool {
        s.dropped && self.flow().pieces == 0
    }

    /// Ends the stream once the body and its data are gone: undoes its cut and writes its
    /// log line. Called by whichever goes last, so lines come in order; it may be inside h2,
    /// which nothing here enters.
    fn finish(&self) -> bool {
        let log = {
            let mut s = self.slot();
            if !self.over(&s) {
                return false;
            }
            if std::mem::take(&mut s.cut) {
                self.open.uncut();
            }
            let mut log = s.log.take();
            if let Some(log) = log.as_mut()
                && log.term == Term::Ok
                && self.flow().lost
            {
                log.fail(Term::ClientAbort);
            }
            log
        };
        drop(log);
        true
    }

    /// `data` as handed to hyper, watched until it is let go.
    fn piece(self: &Arc<Self>, data: Bytes, held: Option<Held>) -> Piece {
        let first = {
            let mut f = self.flow();
            f.pieces += 1;
            let first = f.pieces == 1;
            if first {
                f.mark();
            }
            first
        };
        if first {
            self.handed.notify_one();
        }
        Piece {
            data,
            watch: self.clone(),
            gone: false,
            _held: held,
        }
    }
}

/// Response data handed to hyper. It stays in h2 until it was written to the connection or
/// given up, which can be long after hyper dropped the body, so it carries the body's room
/// and tells the watch what was taken.
struct Piece {
    data: Bytes,
    watch: Arc<Watch>,
    gone: bool,
    _held: Option<Held>,
}

impl Buf for Piece {
    fn remaining(&self) -> usize {
        self.data.len()
    }

    fn chunk(&self) -> &[u8] {
        &self.data
    }

    fn advance(&mut self, n: usize) {
        self.data.advance(n);
        self.watch.open.took(n);
        {
            let mut f = self.watch.flow();
            f.taken += n;
            if f.taken >= PROGRESS {
                f.mark();
            }
        }
        if self.data.is_empty() {
            self.let_go();
        }
    }
}

impl Piece {
    /// Written whole, or given up.
    fn let_go(&mut self) {
        if std::mem::replace(&mut self.gone, true) {
            return;
        }
        let last = {
            let mut f = self.watch.flow();
            f.pieces -= 1;
            f.lost |= !self.data.is_empty();
            f.mark();
            f.pieces == 0
        };
        if last {
            self.watch.finish();
            self.watch.handed.notify_one();
        }
    }
}

impl Drop for Piece {
    fn drop(&mut self) {
        self.let_go();
    }
}

/// Bounds each response write. A client that never grants window leaves response data in
/// hyper and h2 for good, even after hyper dropped the body; no body timer runs and PINGs
/// are still answered. Once data is held and the client took too little of it for `limit`,
/// the watchdog drops the body's source (closing the upstream connection), writes
/// the log line with term `timeout`, and releases the stream from the idle count. The cut
/// stream is counted on the connection until its body and data are gone; held for a whole
/// `idle_timeout`, the connection is shut down (see `serve`). If hyper polls again, the
/// stream is reset. Ends once the body and its data are gone, writing the log line if no
/// one has.
async fn watchdog(watch: Arc<Watch>, limit: Duration) {
    loop {
        let notified = watch.handed.notified();
        if watch.finish() {
            return;
        }
        let (cut, due) = {
            let mut s = watch.slot();
            let due = if s.cut {
                None
            } else {
                watch.flow().due(&watch.open, limit)
            };
            if due.is_some_and(|d| Instant::now() >= d) && !watch.over(&s) {
                s.cut = true;
                watch.open.cut();
                let inner = std::mem::replace(&mut s.inner, Inner::Empty);
                (Some((inner, s.log.take(), s.waker.take())), None)
            } else {
                (None, due)
            }
        };
        if let Some((inner, log, waker)) = cut {
            drop(inner);
            // An error answer keeps its cause.
            if let Some(mut log) = log
                && log.term == Term::Ok
            {
                log.fail(Term::Timeout);
            }
            // hyper may be waiting for the source, not for window: it must poll to reset.
            if let Some(waker) = waker {
                waker.wake();
            }
            continue;
        }
        match due {
            Some(due) => tokio::select! {
                () = tokio::time::sleep_until(due) => {}
                () = notified => {}
            },
            None => notified.await,
        }
    }
}

enum Inner {
    Full(Bytes, Option<Held>),
    Upstream(FrameGap),
    Empty,
}

impl Inner {
    fn is_end_stream(&self) -> bool {
        match self {
            Inner::Full(..) => false,
            Inner::Upstream(g) => g.is_end_stream(),
            Inner::Empty => true,
        }
    }
}

impl Body for RespBody {
    type Data = Piece;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Piece>, BoxError>>> {
        let this = self.get_mut();
        let mut s = this.watch.slot();
        if s.cut {
            return Poll::Ready(Some(Err("client did not take the response in time".into())));
        }
        loop {
            let frame = match &mut s.inner {
                Inner::Full(body, held) => {
                    let body = std::mem::take(body);
                    let held = held.take();
                    s.inner = Inner::Empty;
                    Some(Ok((body, held)))
                }
                Inner::Empty => None,
                Inner::Upstream(g) => match Pin::new(g).poll_frame(cx) {
                    Poll::Ready(f) => f.map(|f| match f.map(Frame::into_data) {
                        Ok(Ok(data)) => Ok((data, None)),
                        // anvil does not forward trailers.
                        Ok(Err(_)) => Ok((Bytes::new(), None)),
                        Err(e) => Err(e),
                    }),
                    Poll::Pending => {
                        s.waker = Some(cx.waker().clone());
                        return Poll::Pending;
                    }
                },
            };
            match frame {
                Some(Ok((data, _))) if data.is_empty() => continue,
                Some(Ok((data, held))) => {
                    if let Some(log) = s.log.as_mut() {
                        log.bytes += data.len() as u64;
                    }
                    drop(s);
                    let piece = this.watch.piece(data, held);
                    return Poll::Ready(Some(Ok(Frame::data(piece))));
                }
                Some(Err(e)) => {
                    // Read only now: the request body may have failed during this poll.
                    let req_failed = this.req.as_ref().and_then(|r| r.get());
                    let term = req_failed.map_or(Term::UpstreamAbort, Fail::term);
                    if let Some(log) = s.log.as_mut() {
                        log.fail(term);
                    }
                    return Poll::Ready(Some(Err(e)));
                }
                None => {
                    this.done = true;
                    return Poll::Ready(None);
                }
            }
        }
    }

    /// Never true after a cut: the body was truncated, so hyper must not end the stream
    /// cleanly.
    fn is_end_stream(&self) -> bool {
        let s = self.watch.slot();
        !s.cut && s.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        match &self.watch.slot().inner {
            Inner::Full(b, _) => SizeHint::with_exact(b.len() as u64),
            Inner::Upstream(g) => g.size_hint(),
            Inner::Empty => SizeHint::with_exact(0),
        }
    }
}

impl Drop for RespBody {
    /// hyper never polls a body that is already at its end; that is a complete answer, and
    /// its log line waits until its data is let go (the watchdog writes it). Anything else
    /// dropped early was abandoned by the client (a reset) and is logged now, unless the
    /// watchdog already wrote it.
    fn drop(&mut self) {
        let (log, inner, tarpit) = {
            let mut s = self.watch.slot();
            s.dropped = true;
            let end = self.done || s.inner.is_end_stream();
            if let Some(log) = s.log.as_mut()
                && !end
                && log.term == Term::Ok
            {
                log.fail(Term::ClientAbort);
            }
            let lost = self.watch.flow().lost;
            if let Some(log) = s.log.as_mut()
                && lost
                && log.term == Term::Ok
            {
                log.fail(Term::ClientAbort);
            }
            // The answer is over: what is left is the client's to take, not the tarpit's.
            let tarpit = s.log.as_mut().and_then(|l| l.tarpit.take());
            let log = if end && !self.watch.over(&s) {
                None
            } else {
                s.log.take()
            };
            let inner = std::mem::replace(&mut s.inner, Inner::Empty);
            (log, inner, tarpit)
        };
        self.watch.finish();
        self.watch.handed.notify_one();
        drop(inner);
        drop(log);
        drop(tarpit);
    }
}

/// Why the client's request body failed. Mirrors the HTTP/1 driver's mapping: over
/// `max_body` is a bad request (413), too slow or stalled is a timeout (408), anything
/// else is the client going away.
#[derive(Debug, Clone, Copy)]
enum Fail {
    TooLarge,
    Timeout,
    Client,
}

impl Fail {
    fn term(self) -> Term {
        match self {
            Fail::TooLarge => Term::BadRequest,
            Fail::Timeout => Term::Timeout,
            Fail::Client => Term::ClientAbort,
        }
    }
}

/// The request body's failure, shared between the body (owned by the upstream client) and
/// the stream.
#[derive(Default)]
struct BodyState {
    fail: Mutex<Option<Fail>>,
    notify: Notify,
}

impl BodyState {
    fn set(&self, fail: Fail) {
        let mut slot = self.fail.lock().unwrap_or_else(|p| p.into_inner());
        if slot.is_none() {
            *slot = Some(fail);
            drop(slot);
            self.notify.notify_one();
        }
    }

    fn get(&self) -> Option<Fail> {
        *self.fail.lock().unwrap_or_else(|p| p.into_inner())
    }

    async fn failed(&self) -> Fail {
        loop {
            if let Some(f) = self.get() {
                return f;
            }
            self.notify.notified().await;
        }
    }
}

/// The client's request body on its way upstream: data frames counted against
/// `max_body`, each wait for a frame bounded by `body_timeout` and by the minimum average
/// rate after the grace period, trailers discarded. Time the upstream side spends not
/// asking for data is not counted against the client.
struct ReqBody {
    inner: Incoming,
    state: Arc<BodyState>,
    max_body: u64,
    body_timeout: Duration,
    min_rate: u64,
    grace: Duration,
    start: Instant,
    blocked: Duration,
    received: u64,
    /// When the last frame was handed over; the gap until the next poll is not the
    /// client's.
    handed_at: Option<Instant>,
    sleep: Pin<Box<Sleep>>,
    waiting: bool,
}

impl ReqBody {
    fn new(inner: Incoming, limits: &ConnLimits, state: Arc<BodyState>) -> Self {
        let now = Instant::now();
        ReqBody {
            inner,
            state,
            max_body: limits.head.max_body,
            body_timeout: limits.body_timeout,
            min_rate: limits.body_min_rate,
            grace: limits.body_rate_grace,
            start: now,
            blocked: Duration::ZERO,
            received: 0,
            handed_at: None,
            sleep: Box::pin(tokio::time::sleep_until(now)),
            waiting: false,
        }
    }

    /// When the client, sending nothing more, falls below the minimum rate (never before
    /// the grace period ends). `None` when the rule is off.
    fn rate_deadline(&self) -> Option<Instant> {
        anvil_h1::rate_deadline(
            self.min_rate,
            self.grace,
            self.start,
            self.blocked,
            self.received,
        )
    }

    fn fail(&self, fail: Fail, why: &'static str) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        self.state.set(fail);
        Poll::Ready(Some(Err(why.into())))
    }
}

impl Body for ReqBody {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let now = Instant::now();
        if let Some(t) = this.handed_at.take() {
            this.blocked += now.saturating_duration_since(t);
        }
        if !this.waiting {
            let stall_at = now + this.body_timeout;
            let deadline = this.rate_deadline().map_or(stall_at, |d| d.min(stall_at));
            this.sleep.as_mut().reset(deadline);
            this.waiting = true;
        }
        loop {
            match Pin::new(&mut this.inner).poll_frame(cx) {
                Poll::Ready(Some(Ok(frame))) => {
                    let Some(data) = frame.data_ref() else {
                        // Trailers are discarded (plan 1c ruling).
                        continue;
                    };
                    this.received += data.len() as u64;
                    if this.received > this.max_body {
                        return this.fail(Fail::TooLarge, "request body over max_body");
                    }
                    this.waiting = false;
                    this.handed_at = Some(Instant::now());
                    return Poll::Ready(Some(Ok(frame)));
                }
                Poll::Ready(Some(Err(_))) => {
                    return this.fail(Fail::Client, "client request body failed");
                }
                Poll::Ready(None) => {
                    this.waiting = false;
                    return Poll::Ready(None);
                }
                Poll::Pending => {
                    return match this.sleep.as_mut().poll(cx) {
                        Poll::Ready(()) => this.fail(Fail::Timeout, "request body too slow"),
                        Poll::Pending => Poll::Pending,
                    };
                }
            }
        }
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The HTTP/2 settings against plan 1c's Global Constraints table. Changing a value
    /// fails here; dropping one from `builder` leaves its constant unused, which fails
    /// clippy (`-D warnings`, dead code).
    #[test]
    fn settings_match_plan_table() {
        assert_eq!(MAX_CONCURRENT_STREAMS, 100);
        assert_eq!(HEADER_TABLE_SIZE, 4096);
        assert_eq!(MAX_PENDING_ACCEPT_RESET_STREAMS, 20);
        assert_eq!(MAX_LOCAL_ERROR_RESET_STREAMS, 100);
        assert_eq!(MAX_SEND_BUF_SIZE, 65_536);
        assert_eq!(MAX_STREAM_WINDOW_SIZE, 1_048_576);
        assert_eq!(
            anvil_config::schema::Limits::default().h2_connection_window,
            2_097_152
        );
        assert_eq!(MAX_FRAME_SIZE, 16_384);
        assert_eq!(KEEP_ALIVE_INTERVAL, Duration::from_secs(20));
        assert_eq!(KEEP_ALIVE_TIMEOUT, Duration::from_secs(20));
    }

    fn watch(dropped: bool) -> Arc<Watch> {
        Arc::new(Watch {
            slot: Mutex::new(Slot {
                inner: Inner::Empty,
                log: None,
                cut: false,
                dropped,
                waker: None,
            }),
            flow: Mutex::default(),
            handed: Notify::new(),
            open: Arc::new(Open::default()),
        })
    }

    fn overdue(w: &Arc<Watch>) -> Piece {
        let held = w.piece(Bytes::from(vec![0; 3 * PROGRESS]), None);
        w.flow().moved = Some(Instant::now() - Duration::from_secs(5));
        held
    }

    async fn settled(w: &Arc<Watch>, cut: usize) {
        for _ in 0..100 {
            if w.open.cut.load(Ordering::SeqCst) == cut {
                return;
            }
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
        panic!("the cut count never became {cut}");
    }

    /// Once the body and its data are gone the watchdog must not cut, or the connection's
    /// cut count would never come back to zero and the stuck rule would close a healthy
    /// connection. It ends instead.
    #[tokio::test]
    async fn watchdog_never_cuts_a_finished_body() {
        let w = watch(true);
        drop(overdue(&w));
        w.flow().moved = Some(Instant::now() - Duration::from_secs(5));
        watchdog(w.clone(), Duration::from_secs(1)).await;
        assert!(!w.slot().cut);
        assert_eq!(w.open.cut.load(Ordering::SeqCst), 0);
    }

    /// Regression caught: data still held after hyper dropped the body is not watched, or a
    /// cut is never undone. Every cut has exactly one uncut, when both are gone.
    #[tokio::test]
    async fn watchdog_cuts_held_data_until_it_is_let_go() {
        for dropped_first in [true, false] {
            let w = watch(dropped_first);
            let held = overdue(&w);
            let task = tokio::spawn(watchdog(w.clone(), Duration::from_secs(1)));
            settled(&w, 1).await;
            drop(held);
            if !dropped_first {
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(w.open.cut.load(Ordering::SeqCst), 1);
                w.slot().dropped = true;
                w.handed.notify_one();
            }
            settled(&w, 0).await;
            task.await.unwrap();
        }
    }

    /// Regression caught: taking data does not restart the clock, so a slow client that
    /// keeps taking it is cut; or a trickle below `PROGRESS` does, so a client can hold a
    /// body for as long as it likes.
    #[tokio::test]
    async fn only_real_progress_restarts_the_clock() {
        for (taken, cut) in [(PROGRESS, 0), (PROGRESS - 1, 1)] {
            let w = watch(false);
            let mut held = overdue(&w);
            held.advance(taken);
            // Alone: not its connection's progress.
            *w.open.moved() = (None, 0);
            let task = tokio::spawn(watchdog(w.clone(), Duration::from_secs(1)));
            tokio::time::sleep(Duration::from_millis(100)).await;
            assert_eq!(w.open.cut.load(Ordering::SeqCst), cut, "{taken} taken");
            task.abort();
        }
    }

    /// Regression caught: the stream's end (its log line, its cut undone) waits for the
    /// watchdog's task, so lines come out of order under load; or it happens before both
    /// the body and the last byte are gone, or twice. No watchdog runs here.
    #[test]
    fn the_last_byte_or_the_body_ends_the_stream() {
        for body_first in [true, false] {
            let w = watch(false);
            w.slot().cut = true;
            w.open.cut();
            let mut piece = w.piece(Bytes::from_static(b"xy"), None);
            let body = RespBody {
                watch: w.clone(),
                req: None,
                done: true,
            };
            let cut = || w.open.cut.load(Ordering::SeqCst);
            if body_first {
                drop(body);
                piece.advance(1);
                assert_eq!(cut(), 1);
                piece.advance(1);
            } else {
                piece.advance(2);
                assert_eq!(cut(), 1);
                drop(body);
            }
            assert_eq!(cut(), 0);
            drop(piece);
            assert_eq!(cut(), 0);
        }
    }
}
