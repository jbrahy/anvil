//! Protocol-neutral request handling: the rules HTTP/1 and HTTP/2 share. Nothing here
//! names an HTTP/1 connection type; the drivers (`dispatch` today) own the wire.

use crate::access_log::{Entry, OutcomeKind, Term};
use crate::forward_auth::Allowed;
use crate::payment::{guard_alternate, strip_request, strip_upstream};
use crate::runtime::{DEFAULT_UPSTREAM_TIMEOUT, Runtime};
use crate::site_log::RequestLog;
use crate::stick::{Applied, ConnTables, View};
use anvil_h1::{BoxError, ConnLimits};
use anvil_handlers::{Failure, HandlerRequest, HeadLength, Runner};
use anvil_message::ValidRequest;
use anvil_policy::{Decision, Host, Outcome, RequestFacts, ResponseOp};
use anvil_proxy::{
    ClientSlot, PendingUpgrade, ProxyBody, ProxyError, UpstreamTicket, Upstreams, accept_upgrade,
    apply_response_ops, check_upstream_response, is_upgrade_request, upstream_request_headers,
};
use arc_swap::ArcSwap;
use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONTENT_LENGTH, CONTENT_TYPE, DATE, EXPECT, LOCATION, RETRY_AFTER,
};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};

pub(crate) struct Shared {
    /// The config snapshot. A request loads it once (`load_full`) at its start and uses
    /// only that snapshot to its end; a reload stores a new one.
    pub runtime: Arc<ArcSwap<Runtime>>,
    /// Where request lines go: the site's file when it has one, else stdout.
    pub log: RequestLog,
    pub limits: ConnLimits,
    /// The HTTP/2 connection receive window, from `h2_connection_window`.
    pub h2_connection_window: u32,
    /// The tarpit's cap and shutdown release.
    pub tarpit: Arc<crate::tarpit::Tarpit>,
    /// The handlers' in-flight cap and time limit, kept across reloads.
    pub handlers: Arc<Runner>,
    /// Room for handler answers held by HTTP/2 connections, kept across reloads.
    pub room: crate::body_room::Room,
    /// Counts the connections, and cuts them when a drain's cap passes.
    pub drain: Arc<crate::drain::Drain>,
}

/// The connections accepted on one listener address, told together to close once their
/// in-flight requests are answered: a reload retired the listener (removed, renamed,
/// rebound or TLS turned on or off), or the process is draining.
pub(crate) struct ConnGroup {
    /// Set when closing: every HTTP/1 response head written from then on says
    /// `Connection: close`.
    closing: Arc<AtomicBool>,
    /// `true` once closing; each connection holds a receiver while it runs.
    tx: tokio::sync::watch::Sender<bool>,
    /// Who can still send a request, and the snapshot kept for them.
    requesters: std::sync::Mutex<Requesters>,
    /// Set before closing when another process took the socket over (a binary upgrade):
    /// no connection is closed for being idle (one that has not sent its first request,
    /// or an idle keep-alive one, may be sending one now); each next request is answered
    /// with `Connection: close`, within the header or idle timeout and the drain's cap.
    handed_off: AtomicBool,
    /// Set before closing when the listener was retired but its socket stays served (a
    /// reload took it over under another listener, or with TLS turned on or off): a
    /// connection that has not served a request yet (in its TLS handshake, or before its
    /// first request) is not closed for that; it answers its first request, with
    /// `Connection: close`, within the header timeout. Idle served ones close at once.
    taken_over: AtomicBool,
}

impl ConnGroup {
    pub(crate) fn new() -> Arc<ConnGroup> {
        Arc::new(ConnGroup {
            closing: Arc::new(AtomicBool::new(false)),
            tx: tokio::sync::watch::channel(false).0,
            requesters: std::sync::Mutex::default(),
            handed_off: AtomicBool::new(false),
            taken_over: AtomicBool::new(false),
        })
    }

    /// A handle for one connection, held while it runs. Only the accept loop joins, while
    /// it holds its own [`ConnGroup::accepting`] place.
    pub(crate) fn join(self: &Arc<ConnGroup>) -> ConnHandle {
        ConnHandle {
            group: self.clone(),
            rx: self.tx.subscribe(),
            requester: Some(self.requester()),
        }
    }

    /// The accept loop's place among the requesters, held while it runs: until it ends a
    /// new connection can still join, so the kept snapshot stays.
    pub(crate) fn accepting(self: &Arc<ConnGroup>) -> Requester {
        self.requester()
    }

    fn requester(self: &Arc<ConnGroup>) -> Requester {
        self.lock().count += 1;
        Requester(self.clone())
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Requesters> {
        self.requesters.lock().unwrap_or_else(|p| p.into_inner())
    }

    /// Every connection closes once its in-flight requests are answered (idle ones at
    /// once). `keep` serves their remaining requests when the running config lacks their
    /// listener, until no connection of the group can send one any more (each has ended
    /// or become a tunnel, and the accept loop has ended). Set `keep` before a snapshot
    /// without the listener is stored. The first `keep` given stays.
    pub(crate) fn close_after_in_flight(&self, keep: Option<Arc<Runtime>>) {
        {
            let mut r = self.lock();
            if r.count > 0 && r.keep.is_none() {
                r.keep = keep;
            }
        }
        self.closing.store(true, Ordering::SeqCst);
        self.tx.send_replace(true);
    }

    /// `close_after_in_flight` after a handoff: connections still in their TLS handshake
    /// or before their first request are served one request too.
    pub(crate) fn close_handed_off(&self, keep: Option<Arc<Runtime>>) {
        self.mark_handed_off();
        self.close_after_in_flight(keep);
    }

    /// `close_after_in_flight` for a listener whose socket a reload's new listener takes
    /// over: connections that have not served a request yet are served one.
    pub(crate) fn close_taken_over(&self, keep: Option<Arc<Runtime>>) {
        self.taken_over.store(true, Ordering::SeqCst);
        self.close_after_in_flight(keep);
    }

    /// Gives the connections still open the handoff grace from now on (a drain that
    /// began before the handoff committed).
    pub(crate) fn mark_handed_off(&self) {
        self.handed_off.store(true, Ordering::SeqCst);
    }

    /// The snapshot for one request on listener `listener`: the running one, unless the
    /// listener was retired and the running one no longer has it. Never a snapshot that
    /// answers a request 404 because its listener is gone.
    pub(crate) fn runtime(&self, shared: &Shared, listener: &str) -> Arc<Runtime> {
        let rt = shared.runtime.load_full();
        if rt.policy.has_listener(listener) {
            return rt;
        }
        self.lock().keep.clone().unwrap_or(rt)
    }
}

/// The accept loop and the members that can still send a request, counted, and the
/// snapshot kept for their requests. The snapshot goes once the count is 0: a tunnel on a
/// retired listener never sends another request, so it must not keep the old config's
/// health checks, DNS refreshes, handlers and pools alive for as long as it runs.
#[derive(Default)]
struct Requesters {
    count: usize,
    keep: Option<Arc<Runtime>>,
}

/// One place among a group's requesters, given up when dropped.
pub(crate) struct Requester(Arc<ConnGroup>);

impl Drop for Requester {
    fn drop(&mut self) {
        let released = {
            let mut r = self.0.lock();
            r.count -= 1;
            if r.count == 0 { r.keep.take() } else { None }
        };
        // The last reference to an old snapshot may go here: dropped outside the lock.
        drop(released);
    }
}

/// One connection's membership of its `ConnGroup`.
pub(crate) struct ConnHandle {
    group: Arc<ConnGroup>,
    rx: tokio::sync::watch::Receiver<bool>,
    /// `None` once the connection can send no more requests (it became a tunnel).
    requester: Option<Requester>,
}

impl ConnHandle {
    /// The connection became a tunnel: it sends no more requests, so it no longer keeps
    /// a retired listener's snapshot. It stays a member: drain and handoff still cut it.
    pub(crate) fn tunnel(&mut self) {
        self.requester = None;
    }

    pub(crate) fn group(&self) -> &Arc<ConnGroup> {
        &self.group
    }

    /// Whether the connection is to close after its in-flight requests.
    pub(crate) fn closing(&self) -> bool {
        *self.rx.borrow()
    }

    /// The flag an HTTP/1 connection checks as it writes each response head.
    pub(crate) fn closing_flag(&self) -> Arc<AtomicBool> {
        self.group.closing.clone()
    }

    /// Completes once the connection is to close. Cancel-safe.
    pub(crate) async fn wait_closing(&mut self) {
        // The group (and so the sender) lives as long as this handle.
        let _ = self.rx.wait_for(|closing| *closing).await;
    }

    /// Whether the group closes because its socket was handed to another process.
    pub(crate) fn handed_off(&self) -> bool {
        self.group.handed_off.load(Ordering::SeqCst)
    }

    /// Whether the group closes because a reload's new listener took its socket over.
    fn taken_over(&self) -> bool {
        self.group.taken_over.load(Ordering::SeqCst)
    }

    /// Whether a closing connection still reads its next request: after a handoff always,
    /// after a takeover only when it has `served` none yet.
    pub(crate) fn grace(&self, served: bool) -> bool {
        self.handed_off() || (!served && self.taken_over())
    }

    /// Completes once the connection is to close, unless its socket was handed off or
    /// taken over: then never, so a TLS handshake under way finishes (it is bounded on its
    /// own). The flags are read once the closing is seen; a later mark does not reopen a
    /// closed one.
    pub(crate) async fn wait_closing_to_cut(&mut self) {
        self.wait_closing().await;
        if self.grace(false) {
            std::future::pending::<()>().await;
        }
    }
}

/// Evaluates the policy for one request with a read-only view of the live tables of the
/// same snapshot, then applies the decision's tracks to them (`conn` is the connection's
/// guard). The returned `Applied` must be told the final status once it is known.
pub(crate) fn decide(
    rt: &Runtime,
    conn: &ConnTables,
    listener: &str,
    facts: &RequestFacts<'_>,
) -> (Decision, Applied) {
    let tables = &rt.tables;
    let view = View {
        tables,
        conn: Some(conn),
    };
    let decision = rt.policy.evaluate(listener, facts, &view);
    let applied = crate::stick::apply(tables, &rt.policy, &decision, conn);
    (decision, applied)
}

/// On a TLS connection every request's Host must be a name the connection's certificate
/// covers (`tls_names` is that certificate's DNS names); otherwise the answer is 421. A
/// cleartext connection (`None`) has no such rule.
pub(crate) fn host_covered(tls_names: Option<&[String]>, host: &Host) -> bool {
    tls_names.is_none_or(|names| anvil_tls::covers(names, host))
}

/// The delay of a `tarpit` outcome, which the caller holds before answering.
pub(crate) fn tarpit_delay(decision: &Decision) -> Option<Duration> {
    match &decision.outcome {
        Outcome::Tarpit { delay, .. } => Some(*delay),
        _ => None,
    }
}

/// A locally generated response, before any protocol framing.
pub(crate) struct LocalParts {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: Bytes,
    /// What the access log records as the outcome.
    pub outcome: OutcomeKind,
    /// Whether a handler made this answer. Only a handler may hand over an empty `body`
    /// in place of one that is not sent (to a HEAD, on a 304); every other local answer
    /// holds the body a GET gets.
    pub from_handler: bool,
    /// The length a handler stated for the body it left out of its answer to a HEAD
    /// ([`HeadLength`]); `None` when it stated none, and for every other local answer.
    pub head_length: Option<u64>,
}

impl LocalParts {
    /// The `Content-Length` to send when the request's method is `method`: the body's
    /// length, or what stands in for it where the body is not the one a GET gets.
    ///
    /// None on a 204 (RFC 9110 section 8.6). A handler may hand over no body where none
    /// is sent, and the length of nothing is then not the answer's:
    ///
    /// - its 304 without a body names no length (the 200's is not known here);
    /// - its answer to a HEAD without a body names the length it stated for the GET's
    ///   body (`head_length`), and none when it stated nothing. A length that is not the
    ///   GET's must not be sent (section 8.6: a cache may store it, or drop its copy).
    ///
    /// A handler that hands over the GET's body gets that body's length sent, whatever it
    /// stated. Every other local answer is built by anvil with the body a GET gets.
    pub(crate) fn content_length(&self, method: &Method) -> Option<u64> {
        if self.status == StatusCode::NO_CONTENT {
            return None;
        }
        if self.from_handler && self.body.is_empty() {
            if self.status == StatusCode::NOT_MODIFIED {
                return None;
            }
            if method == Method::HEAD {
                return self.head_length;
            }
        }
        Some(self.body.len() as u64)
    }
}

fn date() -> HeaderValue {
    HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now()))
        .expect("an HTTP date is a valid header value")
}

/// Redirect, respond or deny. The decision's ops are already only the `always` ones.
/// `Err(500)` when a redirect location cannot be a header value (log term `internal`).
/// A 204 never carries a body.
pub(crate) fn local_parts(
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> Result<LocalParts, StatusCode> {
    let mut headers = HeaderMap::new();
    headers.insert(DATE, date());
    let (status, body, outcome) = match &decision.outcome {
        Outcome::Redirect { status, location } => {
            let v =
                HeaderValue::from_str(location).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;
            headers.insert(LOCATION, v);
            (*status, Bytes::new(), OutcomeKind::Redirect)
        }
        Outcome::Respond {
            status,
            content_type,
            body,
        } => {
            let ct = content_type
                .as_deref()
                .and_then(|c| HeaderValue::from_str(c).ok())
                .unwrap_or(HeaderValue::from_static("text/plain; charset=utf-8"));
            headers.insert(CONTENT_TYPE, ct);
            (*status, Bytes::from(body.clone()), OutcomeKind::Respond)
        }
        Outcome::Deny { status } => (*status, Bytes::new(), OutcomeKind::Deny),
        Outcome::Tarpit { status, .. } => (*status, Bytes::new(), OutcomeKind::Tarpit),
        Outcome::Proxy { .. } => unreachable!("proxy outcomes are sent upstream"),
        Outcome::Handler { .. } => unreachable!("handler outcomes go to `handler_parts`"),
    };
    // A limit's 429 says when to come back: only a 429 reached through a `rate` match.
    if status == StatusCode::TOO_MANY_REQUESTS
        && let Some(secs) = decision.limited.as_ref().and_then(|l| l.retry_after)
    {
        headers.insert(RETRY_AFTER, HeaderValue::from(secs));
    }
    apply_response_ops(
        &mut headers,
        &decision.response_ops,
        facts,
        decision.client_ip,
    );
    let body = if status == StatusCode::NO_CONTENT {
        Bytes::new()
    } else {
        body
    };
    Ok(LocalParts {
        status,
        headers,
        body,
        outcome,
        from_handler: false,
        head_length: None,
    })
}

/// The headers a handler is given: the client's own, as sent. The auth result is applied
/// last, so nothing the client sent (a name its `Connection` lists included) stands in
/// for, or removes, what the auth service stated.
fn handler_headers(
    facts: &RequestFacts<'_>,
    decision: &Decision,
    auth: Option<&Allowed>,
) -> HeaderMap {
    let mut headers = facts.headers.clone();
    // As for an upstream: on a gated request only anvil sees the payment authorization,
    // and only anvil writes the payment answers.
    strip_request(&mut headers, decision);
    if let Some(auth) = auth {
        auth.apply(&mut headers);
    }
    headers
}

/// Calls the handler `name` of the request's snapshot and prepares its answer, with the
/// decision's response ops. `Err` is the status and log term of anvil's own error: 503
/// over the in-flight cap, 504 past the time limit, 500 for a panic or an answer anvil
/// cannot write. Dropping the future cancels the handler. `auth` is the result of the
/// request's `forward_auth` gate, when it had one and was allowed.
pub(crate) async fn handler_parts(
    runner: &Runner,
    rt: &Runtime,
    name: &str,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    auth: Option<&Allowed>,
) -> Result<LocalParts, (StatusCode, Term)> {
    // Startup and reload refuse a policy naming a handler its registry lacks.
    let Some(handler) = rt.handlers.get(name) else {
        return Err((StatusCode::INTERNAL_SERVER_ERROR, Term::Internal));
    };
    let request = HandlerRequest::new(
        facts.method.clone(),
        facts.path.decoded().to_owned(),
        handler_headers(facts, decision, auth),
        decision.client_ip,
    )
    .with_query(facts.query.map(str::to_owned));
    let response = runner
        .run(handler, request)
        .await
        .map_err(|failure| match failure {
            Failure::Busy => (StatusCode::SERVICE_UNAVAILABLE, Term::HandlerLimit),
            Failure::Timeout => {
                tracing::warn!(handler = name, "handler passed its time limit");
                (StatusCode::GATEWAY_TIMEOUT, Term::HandlerTimeout)
            }
            Failure::Panic | Failure::BadResponse => {
                tracing::warn!(handler = name, ?failure, "handler failed");
                (StatusCode::INTERNAL_SERVER_ERROR, Term::Internal)
            }
        })?;
    let (parts, body) = response.into_parts();
    let status = parts.status;
    let head_length = parts.extensions.get::<HeadLength>().map(|l| l.0);
    let mut headers = parts.headers;
    strip_upstream(&mut headers, decision);
    headers.entry(DATE).or_insert_with(date);
    apply_response_ops(
        &mut headers,
        &decision.response_ops,
        facts,
        decision.client_ip,
    );
    // RFC 9110: no content on a 204.
    let body = if status == StatusCode::NO_CONTENT {
        Bytes::new()
    } else {
        body
    };
    Ok(LocalParts {
        status,
        headers,
        body,
        outcome: OutcomeKind::Handler,
        from_handler: true,
        head_length,
    })
}

/// The HTTP-01 answer: the key authorization as `text/plain`.
pub(crate) fn acme_parts(key_auth: String) -> LocalParts {
    let mut headers = HeaderMap::new();
    headers.insert(DATE, date());
    headers.insert(CONTENT_TYPE, HeaderValue::from_static("text/plain"));
    headers.insert(CACHE_CONTROL, HeaderValue::from_static("no-store"));
    LocalParts {
        status: StatusCode::OK,
        headers,
        body: Bytes::from(key_auth),
        outcome: OutcomeKind::Acme,
        from_handler: false,
        head_length: None,
    }
}

/// An anvil-generated error: empty body, `Date`, and only the decision's `always`
/// set-header ops (none when there is no decision yet).
pub(crate) fn error_parts(
    status: StatusCode,
    decision: Option<&Decision>,
    facts: Option<&RequestFacts<'_>>,
) -> LocalParts {
    let mut headers = HeaderMap::new();
    headers.insert(DATE, date());
    if let (Some(decision), Some(facts)) = (decision, facts) {
        let always: Vec<ResponseOp> = decision
            .response_ops
            .iter()
            .filter(|op| matches!(op, ResponseOp::Set { always: true, .. }))
            .cloned()
            .collect();
        apply_response_ops(&mut headers, &always, facts, decision.client_ip);
        guard_alternate(&mut headers, decision, facts);
    }
    LocalParts {
        status,
        headers,
        body: Bytes::new(),
        outcome: OutcomeKind::Error,
        from_handler: false,
        head_length: None,
    }
}

/// The log entry for a request whose head parsed and was evaluated.
pub(crate) fn log_entry<'a>(
    listener: &'a str,
    peer: IpAddr,
    facts: &RequestFacts<'a>,
    decision: &'a Decision,
    proto: &'static str,
) -> Entry<'a> {
    let mut entry = Entry::new(listener, peer);
    entry.proto = proto;
    entry.client_ip = decision.client_ip;
    entry.real_ip_unusable = decision.real_ip_unusable;
    entry.method = Some(facts.method.as_str());
    entry.host = Some(facts.host.as_str());
    entry.path = Some(facts.path.raw());
    entry.limited = crate::stick::limited_label(decision);
    entry.site = decision.site.as_deref();
    entry.skip = decision.skip_log;
    if decision.ambiguous_path {
        entry.term = Term::AmbiguousPath;
    }
    match &decision.outcome {
        Outcome::Proxy { upstream, .. } => {
            entry.outcome = OutcomeKind::Proxy;
            entry.upstream = Some(upstream);
        }
        Outcome::Handler { name } => {
            entry.outcome = OutcomeKind::Handler;
            entry.handler = Some(name);
        }
        _ => {}
    }
    entry
}

/// Marks a request that ended in an anvil error.
pub(crate) fn fail(entry: &mut Entry<'_>, term: Term) {
    entry.outcome = OutcomeKind::Error;
    entry.term = term;
}

pub(crate) fn proxy_term(e: ProxyError) -> Term {
    match e {
        ProxyError::Connect => Term::UpstreamConnect,
        ProxyError::Timeout => Term::UpstreamTimeout,
        ProxyError::Protocol => Term::UpstreamAbort,
        ProxyError::NoServer => Term::NoServer,
        ProxyError::Limit => Term::UpstreamLimit,
        ProxyError::ClientLimit => Term::UpstreamClientLimit,
        ProxyError::Overload => Term::UpstreamOverload,
    }
}

/// Why a request could not be sent upstream or its answer was refused.
#[derive(Debug, Clone, Copy)]
pub(crate) enum UpstreamError {
    /// The request itself is bad (400) or a request op cannot render (500).
    Reject(StatusCode, Term),
    Proxy(ProxyError),
}

impl UpstreamError {
    pub(crate) fn status(self) -> StatusCode {
        match self {
            UpstreamError::Reject(s, _) => s,
            UpstreamError::Proxy(e) => e.status(),
        }
    }

    pub(crate) fn term(self) -> Term {
        match self {
            UpstreamError::Reject(_, t) => t,
            UpstreamError::Proxy(e) => proxy_term(e),
        }
    }
}

/// A request ready to go upstream, minus its body.
pub(crate) struct UpstreamReq<'a> {
    method: Method,
    uri: Uri,
    headers: HeaderMap,
    decision: &'a Decision,
    facts: &'a RequestFacts<'a>,
    /// The request's validated Host: the upstream TLS SNI when `sni = "host"`.
    host: Host,
    /// An upgrade candidate: the client's `Upgrade` and anvil's own `Connection: upgrade`
    /// go upstream and a matching 101 is accepted.
    upgrade: bool,
}

impl<'a> UpstreamReq<'a> {
    /// Rewrites the client headers (`scheme` is the client-facing `http` or `https`) and
    /// builds the target. Fails before anything is sent. `upgradable` says the request
    /// could carry a tunnel (HTTP/1.1 with no body); it is an upgrade candidate when its
    /// headers also ask for one and no payment is required of it. `auth` is the result of
    /// the request's `forward_auth` gate, when it had one and was allowed.
    pub(crate) fn new(
        valid: &ValidRequest,
        facts: &'a RequestFacts<'a>,
        decision: &'a Decision,
        scheme: &'static str,
        upgradable: bool,
        auth: Option<&Allowed>,
    ) -> Result<Self, UpstreamError> {
        // A payment is settled against a response; a tunnel has none.
        let upgrade = upgradable && decision.payment.is_none() && is_upgrade_request(facts.headers);
        let mut headers = upstream_request_headers(facts.headers, valid, decision, scheme, upgrade)
            .map_err(|r| UpstreamError::Reject(r.status, Term::BadRequest))?;
        // anvil answers `Expect` itself, so the upstream never sees it.
        headers.remove(EXPECT);
        // A payment authorization is a bearer instrument: on a gated request only anvil may
        // submit it, so the upstream (and its logs) never sees it.
        strip_request(&mut headers, decision);
        // Last: after the rule operations, and after the headers the client's `Connection`
        // names were stripped, so neither a rule nor the client decides or removes what
        // the auth service stated. That holds on an upgrade too: the `Connection` that
        // goes upstream is then anvil's own `upgrade`, never the client's.
        if let Some(auth) = auth {
            auth.apply(&mut headers);
        }
        let target = match &valid.query {
            Some(q) => format!("{}?{q}", valid.path.raw()),
            None => valid.path.raw().to_owned(),
        };
        let uri = Uri::try_from(target)
            .map_err(|_| UpstreamError::Reject(StatusCode::BAD_REQUEST, Term::BadRequest))?;
        Ok(Self {
            method: facts.method.clone(),
            uri,
            headers,
            decision,
            facts,
            host: valid.host.clone(),
            upgrade,
        })
    }
}

/// What the response body writer pulled from the upstream body. Shared with the body so
/// the driver can read it after the body was moved into the writer.
#[derive(Default)]
pub(crate) struct Progress {
    /// The writer asked for a frame, so the head had been written.
    polled: AtomicBool,
    /// Data bytes handed to the writer.
    bytes: AtomicU64,
}

impl Progress {
    pub(crate) fn polled(&self) -> bool {
        self.polled.load(Ordering::Relaxed)
    }

    pub(crate) fn bytes(&self) -> u64 {
        self.bytes.load(Ordering::Relaxed)
    }
}

/// The upstream answer after hop-by-hop stripping and the decision's response ops.
pub(crate) struct UpstreamResp {
    pub status: StatusCode,
    pub headers: HeaderMap,
    pub body: FrameGap,
    pub content_length: Option<u64>,
    pub progress: Arc<Progress>,
    /// Set for a 101 that answers an upgrade candidate: `headers` are then the 101
    /// head's, and the body is empty.
    pub upgrade: Option<UpstreamUpgrade>,
}

/// The upstream connection of a 101, and the client's slot of the upstream's share. The
/// tunnel holds the slot until it ends; the empty response body does not have it.
pub(crate) struct UpstreamUpgrade {
    pub pending: PendingUpgrade,
    pub slot: Option<ClientSlot>,
}

/// The client's slot of `upstream`'s requests: one client may hold only its share. A
/// trusted proxy that named no client (its header absent) is many clients, so it takes
/// no slot (`None`). A header that is present but unusable leaves the peer as the client
/// address, so those requests share the peer's slots. `Err` when the client's share is
/// in use.
pub(crate) fn client_slot(
    rt: &Runtime,
    upstream: &str,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> Result<Option<ClientSlot>, ProxyError> {
    let peer = facts.peer_ip.to_canonical();
    if !decision.real_ip_header
        && decision.client_ip.to_canonical() == peer
        && rt.policy.is_trusted_peer(peer)
    {
        return Ok(None);
    }
    rt.upstreams
        .client_slot(upstream, decision.client_ip)
        .map(Some)
}

/// Sends the request upstream and prepares the answer for the client. The response body
/// keeps `rt` alive until it ends.
pub(crate) async fn send_upstream(
    rt: &Arc<Runtime>,
    upstream: &str,
    req: UpstreamReq<'_>,
    body: ProxyBody,
) -> Result<UpstreamResp, UpstreamError> {
    let UpstreamReq {
        method,
        uri,
        headers,
        decision,
        facts,
        host,
        upgrade,
    } = req;
    // The slot is a guard: every return below gives it back, and so does a cancelled
    // exchange.
    let slot = client_slot(rt, upstream, decision, facts).map_err(UpstreamError::Proxy)?;
    // Then the upstream's live limit, before anything is dialed. The ticket counts the
    // request in flight until it is finished at the response head below; every early
    // return, and a cancelled exchange, drops it, which gives no sample and no signal.
    let ticket = match rt.upstreams.admit(upstream) {
        Ok(t) => t,
        Err(e) => {
            if e == ProxyError::Overload {
                log_overload_refusals(&rt.upstreams);
            }
            return Err(UpstreamError::Proxy(e));
        }
    };
    let admitted = Instant::now();
    let (body, body_end) = ReadyAt::wrap(body);
    let mut request = Request::new(body);
    *request.method_mut() = method.clone();
    *request.uri_mut() = uri;
    *request.headers_mut() = headers;
    let sent = rt.upstreams.send(upstream, &host, request).await;
    log_tier_change(&rt.upstreams, upstream);
    // When the request body ended; `None` when it had none to send.
    let body_end = body_end.map(|at| at.get().copied());
    // Every byte of the request went out: no body, or its end was stamped.
    let body_done = !matches!(body_end, Some(None));
    // Ready on the upstream connection: admitted, or the request body's end if later.
    let ready = body_end.flatten().map_or(admitted, |end| end.max(admitted));
    let mut resp = match sent {
        Ok(resp) => resp,
        Err(e) => {
            classify(Err(e), body_done).finish(ticket, ready);
            return Err(UpstreamError::Proxy(e));
        }
    };
    // An error drops the response, and with it the connection of a 101 nobody asked for.
    let upgrade = if upgrade && resp.status() == StatusCode::SWITCHING_PROTOCOLS {
        Some(accept_upgrade(&mut resp, facts.headers).map_err(UpstreamError::Proxy)?)
    } else {
        check_upstream_response(&mut resp).map_err(UpstreamError::Proxy)?;
        None
    };
    // The head is here: the response body is not counted.
    classify(Ok(resp.status()), body_done).finish(ticket, ready);
    let (parts, incoming) = resp.into_parts();
    let status = parts.status;
    let mut headers = parts.headers;
    let content_length = if upgrade.is_some() {
        None
    } else if status == StatusCode::NO_CONTENT {
        // RFC 9110 8.6: no Content-Length on a 204.
        headers.remove(CONTENT_LENGTH);
        None
    } else if method == Method::HEAD || status == StatusCode::NOT_MODIFIED {
        headers
            .get(CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse().ok())
    } else {
        incoming.size_hint().exact()
    };
    apply_response_ops(
        &mut headers,
        &decision.response_ops,
        facts,
        decision.client_ip,
    );
    // After the ops, so none of them changes the switch itself.
    if let Some(up) = &upgrade {
        up.set_switch_headers(&mut headers);
    }
    // The slot lives as long as what the client is sent: the tunnel, or the body.
    let (upgrade, body_slot) = match upgrade {
        Some(pending) => (Some(UpstreamUpgrade { pending, slot }), None),
        None => (None, slot),
    };
    let gap = rt
        .body_gap
        .get(upstream)
        .copied()
        .unwrap_or(DEFAULT_UPSTREAM_TIMEOUT);
    let progress = Arc::new(Progress::default());
    let body = FrameGap::new(
        incoming.map_err(Into::into).boxed(),
        gap,
        Arc::clone(&progress),
        Arc::clone(rt),
        body_slot,
    );
    Ok(UpstreamResp {
        status,
        headers,
        body,
        content_length,
        progress,
        upgrade,
    })
}

/// What an upstream exchange tells the upstream's live limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Class {
    /// A latency sample.
    Answered,
    /// An overload signal.
    Overload,
    /// Neither: it says nothing about queueing at the upstream.
    Neither,
}

impl Class {
    pub(crate) fn finish(self, ticket: UpstreamTicket, ready: Instant) {
        match self {
            Class::Answered => ticket.finish_answered(ready),
            Class::Overload => ticket.finish_overload(),
            Class::Neither => ticket.finish_neither(),
        }
    }
}

/// The upstream's answer (its status) or the failure, as the live limit counts it: 503
/// and anvil's own timeout are overload signals; a 101, a 429 (about one client, RFC
/// 6585, so one client's 429s must not cut the limit for everyone), every other 5xx and
/// every other failure are neither; any other answer is a sample. `body_done` says the
/// whole request went out (it had no body, or its last frame was sent): a timeout before
/// that is the client's slow upload, not the upstream's, and an answer before that (an
/// early answer) would time the upload too; both are neither.
pub(crate) fn classify(result: Result<StatusCode, ProxyError>, body_done: bool) -> Class {
    match result {
        Ok(StatusCode::SERVICE_UNAVAILABLE) => Class::Overload,
        Ok(s)
            if s == StatusCode::SWITCHING_PROTOCOLS
                || s == StatusCode::TOO_MANY_REQUESTS
                || s.is_server_error() =>
        {
            Class::Neither
        }
        Ok(_) if body_done => Class::Answered,
        // An early answer while the client is still uploading: timed from admission, the
        // sample would hold the client's upload time.
        Ok(_) => Class::Neither,
        Err(ProxyError::Timeout) if body_done => Class::Overload,
        Err(_) => Class::Neither,
    }
}

/// Logs the overload refusals of each upstream due a report: at most once a second per
/// upstream, from the refusal path itself (as phase 1 logs refused connections).
pub(crate) fn log_overload_refusals(upstreams: &Upstreams) {
    for (name, n) in upstreams.take_refused_reports() {
        tracing::warn!("upstream {name}: requests refused: {n} since the last report (overload)");
    }
}

/// Logs that `upstream` went to its backup servers (a request was given to one) or came
/// back (a normal server that is still usable answered a request), once per change and at
/// most once a second. Called per request to `upstream`, after its upstream call returns: a
/// change held back by the window is logged with the first request to it after the window.
/// A request refused before a server is chosen changes nothing.
pub(crate) fn log_tier_change(upstreams: &Upstreams, upstream: &str) {
    match upstreams.take_tier_change(upstream) {
        Some(true) => tracing::warn!(
            "upstream \"{upstream}\": no normal server is usable, using backup servers"
        ),
        Some(false) => tracing::warn!(
            "upstream \"{upstream}\": a normal server is usable again, backup servers idle"
        ),
        None => {}
    }
}

/// A request body that records when its last frame was yielded: the request is ready on
/// the upstream connection then, so the client's upload time is not in the sample.
pub(crate) struct ReadyAt {
    inner: ProxyBody,
    at: Arc<OnceLock<Instant>>,
}

impl ReadyAt {
    /// Wraps `body`, with the slot its end is stamped in; a body already at its end is
    /// returned as it is, with none.
    pub(crate) fn wrap(body: ProxyBody) -> (ProxyBody, Option<Arc<OnceLock<Instant>>>) {
        if body.is_end_stream() {
            return (body, None);
        }
        let at = Arc::new(OnceLock::new());
        let wrapped = ReadyAt {
            inner: body,
            at: Arc::clone(&at),
        };
        (wrapped.boxed(), Some(at))
    }

    fn stamp(&self) {
        self.at.get_or_init(Instant::now);
    }
}

impl Body for ReadyAt {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        let polled = Pin::new(&mut this.inner).poll_frame(cx);
        match &polled {
            Poll::Ready(None) => this.stamp(),
            Poll::Ready(Some(Ok(_))) if this.inner.is_end_stream() => this.stamp(),
            _ => {}
        }
        polled
    }

    fn is_end_stream(&self) -> bool {
        let end = self.inner.is_end_stream();
        if end {
            self.stamp();
        }
        end
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}

/// Fails the body when the next frame takes longer than `gap` to arrive, so an upstream
/// that stalls mid-response cannot hold the client connection open. The clock starts
/// each time the writer asks for a frame, so time spent writing to the client is not
/// counted. Also records progress for the access log.
pub(crate) struct FrameGap {
    inner: ProxyBody,
    gap: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
    waiting: bool,
    progress: Arc<Progress>,
    /// The request's snapshot: its upstreams (and their health checks) stay alive until
    /// the body is done, also on HTTP/2 where the body outlives the stream handler.
    _runtime: Arc<Runtime>,
    /// The client's slot of the upstream's share, given back when the body is dropped.
    _slot: Option<ClientSlot>,
}

impl FrameGap {
    fn new(
        inner: ProxyBody,
        gap: Duration,
        progress: Arc<Progress>,
        rt: Arc<Runtime>,
        slot: Option<ClientSlot>,
    ) -> Self {
        Self {
            inner,
            gap,
            sleep: Box::pin(tokio::time::sleep(gap)),
            waiting: false,
            progress,
            _runtime: rt,
            _slot: slot,
        }
    }
}

impl Body for FrameGap {
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        this.progress.polled.store(true, Ordering::Relaxed);
        if !this.waiting {
            let deadline = tokio::time::Instant::now() + this.gap;
            this.sleep.as_mut().reset(deadline);
            this.waiting = true;
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                this.waiting = false;
                Poll::Ready(frame.map(|f| {
                    let f = f?;
                    if let Some(data) = f.data_ref() {
                        this.progress
                            .bytes
                            .fetch_add(data.len() as u64, Ordering::Relaxed);
                    }
                    Ok(f)
                }))
            }
            Poll::Pending => match this.sleep.as_mut().poll(cx) {
                Poll::Ready(()) => Poll::Ready(Some(Err("upstream body stalled".into()))),
                Poll::Pending => Poll::Pending,
            },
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
    use anvil_policy::{HeaderOp, Host, NormalizedPath, Template};
    use http::HeaderName;

    /// Regression caught: a handler's HEAD answer or 304 is sent with `Content-Length: 0`
    /// (the length of the body it left out, not of the one a GET gets); a stated length
    /// is not sent on a HEAD, or is sent where a body is; another local answer loses its
    /// length on a HEAD; a 204 gets one.
    #[test]
    fn content_length_of_a_local_answer() {
        let parts = |status: u16, body: &'static str, from_handler, head_length| LocalParts {
            status: StatusCode::from_u16(status).unwrap(),
            headers: HeaderMap::new(),
            body: Bytes::from_static(body.as_bytes()),
            outcome: OutcomeKind::Respond,
            from_handler,
            head_length,
        };
        let (get, head) = (Method::GET, Method::HEAD);
        for (what, p, method, want) in [
            ("204", parts(204, "", false, None), &get, None),
            (
                "204 from a handler",
                parts(204, "", true, Some(7)),
                &head,
                None,
            ),
            (
                "handler HEAD, length stated",
                parts(200, "", true, Some(12)),
                &head,
                Some(12),
            ),
            (
                "handler HEAD, zero stated",
                parts(200, "", true, Some(0)),
                &head,
                Some(0),
            ),
            (
                "handler HEAD, nothing stated",
                parts(200, "", true, None),
                &head,
                None,
            ),
            (
                "handler HEAD of an error, stated",
                parts(404, "", true, Some(21)),
                &head,
                Some(21),
            ),
            (
                "handler HEAD with the body handed over",
                parts(200, "12345678", true, None),
                &head,
                Some(8),
            ),
            (
                "the body wins over a stated length",
                parts(200, "12345678", true, Some(3)),
                &head,
                Some(8),
            ),
            ("handler 304", parts(304, "", true, None), &get, None),
            (
                "handler 304 to a HEAD, length stated",
                parts(304, "", true, Some(12)),
                &head,
                None,
            ),
            (
                "handler GET, empty body",
                parts(200, "", true, None),
                &get,
                Some(0),
            ),
            (
                "a stated length is for HEAD only",
                parts(200, "", true, Some(12)),
                &get,
                Some(0),
            ),
            ("handler GET", parts(200, "abc", true, None), &get, Some(3)),
            (
                "respond, HEAD",
                parts(200, "abc", false, None),
                &head,
                Some(3),
            ),
            ("deny, HEAD", parts(403, "", false, None), &head, Some(0)),
            (
                "not a handler: a stated length is not read",
                parts(200, "", false, Some(9)),
                &head,
                Some(0),
            ),
            (
                "not a handler, 304",
                parts(304, "", false, None),
                &get,
                Some(0),
            ),
        ] {
            assert_eq!(p.content_length(method), want, "{what}");
        }
    }

    /// Regression caught: an upstream 503 (or anvil's own timeout) is taken as a fast
    /// answer, so a shedding upstream gets more traffic; or another 5xx, a 101 or a
    /// failure that never reached the upstream's queue moves the limit; or one client's
    /// 429s, or a client that uploads slower than the timeout, cut the limit for everyone.
    #[test]
    fn classify_every_outcome() {
        // An answer once the request was all sent is a sample; an early answer while the
        // client is still uploading is neither, since timing it from admission would count
        // the upload. Signals and the rest do not depend on `body_done`.
        for s in [200, 201, 204, 301, 304, 400, 404, 451, 499] {
            let status = StatusCode::from_u16(s).unwrap();
            assert_eq!(classify(Ok(status), true), Class::Answered, "{s}");
            assert_eq!(classify(Ok(status), false), Class::Neither, "{s} early");
        }
        for body_done in [true, false] {
            let status = StatusCode::SERVICE_UNAVAILABLE;
            assert_eq!(classify(Ok(status), body_done), Class::Overload);
            // A 429 is about one client (RFC 6585), not the upstream's queue.
            for s in [101, 429, 500, 501, 502, 504, 599] {
                let status = StatusCode::from_u16(s).unwrap();
                assert_eq!(classify(Ok(status), body_done), Class::Neither, "{s}");
            }
            for e in [
                ProxyError::Connect,
                ProxyError::Protocol,
                ProxyError::NoServer,
                ProxyError::Limit,
                ProxyError::ClientLimit,
                ProxyError::Overload,
            ] {
                assert_eq!(classify(Err(e), body_done), Class::Neither, "{e:?}");
            }
        }
        // A timeout once the request was all sent (or had no body) is the upstream's; one
        // while the client was still uploading is the client's.
        assert_eq!(classify(Err(ProxyError::Timeout), true), Class::Overload);
        assert_eq!(classify(Err(ProxyError::Timeout), false), Class::Neither);
    }

    /// One frame, then the end, which it reports only by yielding `None`.
    struct LateEnd(Option<Bytes>);

    impl Body for LateEnd {
        type Data = Bytes;
        type Error = BoxError;

        fn poll_frame(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
        ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
            Poll::Ready(self.get_mut().0.take().map(|b| Ok(Frame::data(b))))
        }
    }

    /// Regression caught: the upload's end is not stamped (the sample then includes the
    /// client's upload time), it is stamped before the last frame, or a body with nothing
    /// to send is wrapped at all.
    #[tokio::test]
    async fn ready_at_stamps_the_last_frame() {
        let empty = http_body_util::Empty::<Bytes>::new()
            .map_err(Into::into)
            .boxed();
        assert!(ReadyAt::wrap(empty).1.is_none());

        // The end is known as the last frame is yielded.
        let full = http_body_util::Full::new(Bytes::from_static(b"abc"))
            .map_err(Into::into)
            .boxed();
        let (mut body, at) = ReadyAt::wrap(full);
        let at = at.expect("a body to send is wrapped");
        assert!(at.get().is_none());
        let before = Instant::now();
        assert!(body.frame().await.unwrap().is_ok());
        assert!(*at.get().expect("stamped") >= before);

        // The end is known only from `None`.
        let late = LateEnd(Some(Bytes::from_static(b"abc"))).boxed();
        let (mut body, at) = ReadyAt::wrap(late);
        let at = at.unwrap();
        assert!(body.frame().await.unwrap().is_ok());
        assert!(at.get().is_none(), "stamped before the last frame");
        assert!(body.frame().await.is_none());
        assert!(at.get().is_some());
    }

    /// Regression caught: a request the live limit refused is logged as another error, or
    /// answered with something other than 503.
    #[test]
    fn overload_status_and_term() {
        assert_eq!(
            ProxyError::Overload.status(),
            StatusCode::SERVICE_UNAVAILABLE
        );
        assert_eq!(proxy_term(ProxyError::Overload), Term::UpstreamOverload);
        assert_eq!(
            serde_json::to_value(Term::UpstreamOverload).unwrap(),
            "upstream_overload"
        );
    }

    /// Regression caught: a handler or an upstream is handed a client's payment, or loses
    /// the login beside it. Without `payment_auth` a `Payment` credential is the origin's.
    #[test]
    fn a_payment_credential_goes_no_further() {
        let host = Host::parse("a.test").unwrap();
        let path = NormalizedPath::parse("/").unwrap();
        let mut headers = HeaderMap::new();
        for (name, value) in [
            ("authorization", "Payment abc"),
            ("authorization", "Bearer login"),
            ("payment-authorization", "Payment abc"),
            ("payment-signature", "abc"),
        ] {
            headers.append(name, HeaderValue::from_static(value));
        }
        let facts = RequestFacts {
            method: &Method::GET,
            host: &host,
            path: &path,
            query: None,
            headers: &headers,
            peer_ip: "203.0.113.9".parse().unwrap(),
        };
        let valid = ValidRequest {
            host: host.clone(),
            host_header: HeaderValue::from_static("a.test"),
            path: path.clone(),
            query: None,
        };
        for (auth_scheme, left) in [(true, 1), (false, 2)] {
            let mut decision = proxy_decision(vec![]);
            decision.payment = Some(anvil_policy::Payment {
                amount_atomic: 1,
                price: "0.000001".into(),
                auth_scheme,
            });
            let Ok(up) = UpstreamReq::new(&valid, &facts, &decision, "https", false, None) else {
                panic!("the request builds");
            };
            for sent in [handler_headers(&facts, &decision, None), up.headers] {
                let logins = sent.get_all("authorization").iter();
                assert_eq!(logins.count(), left, "{sent:?}");
                assert_eq!(sent.contains_key("payment-authorization"), !auth_scheme);
                assert!(!sent.contains_key("payment-signature"));
            }
        }
    }

    /// Regression caught: a payment-gated request is tunneled (the payment is settled
    /// against a response status, which a tunnel never gives), or a request that cannot
    /// carry a tunnel keeps its upgrade headers.
    #[test]
    fn paid_and_unupgradable_requests_are_no_upgrade_candidates() {
        let host = Host::parse("a.test").unwrap();
        let path = NormalizedPath::parse("/").unwrap();
        let mut headers = HeaderMap::new();
        headers.insert("connection", HeaderValue::from_static("upgrade"));
        headers.insert("upgrade", HeaderValue::from_static("websocket"));
        let facts = RequestFacts {
            method: &Method::GET,
            host: &host,
            path: &path,
            query: None,
            headers: &headers,
            peer_ip: "203.0.113.9".parse().unwrap(),
        };
        let valid = ValidRequest {
            host: host.clone(),
            host_header: HeaderValue::from_static("a.test"),
            path: path.clone(),
            query: None,
        };
        let mut decision = Decision {
            outcome: Outcome::Proxy {
                site: "s".into(),
                upstream: "u".into(),
            },
            payment: None,
            auth: None,
            client_ip: "203.0.113.9".parse().unwrap(),
            request_ops: vec![],
            response_ops: vec![],
            tracks: vec![],
            limited: None,
            ambiguous_path: false,
            real_ip_header: false,
            real_ip_unusable: false,
            site: None,
            skip_log: false,
        };
        let check = |decision: &Decision, upgradable: bool, want: bool| {
            let Ok(req) = UpstreamReq::new(&valid, &facts, decision, "http", upgradable, None)
            else {
                panic!("the request builds");
            };
            assert_eq!(req.upgrade, want);
            assert_eq!(req.headers.contains_key("upgrade"), want);
            assert_eq!(req.headers.contains_key("connection"), want);
        };
        check(&decision, true, true);
        check(&decision, false, false);
        decision.payment = Some(anvil_policy::Payment {
            amount_atomic: 1,
            price: "0.000001".into(),
            auth_scheme: false,
        });
        check(&decision, true, false);
    }

    fn proxy_decision(request_ops: Vec<HeaderOp>) -> Decision {
        Decision {
            outcome: Outcome::Proxy {
                site: "s".into(),
                upstream: "u".into(),
            },
            payment: None,
            auth: None,
            client_ip: "203.0.113.9".parse().unwrap(),
            request_ops,
            response_ops: vec![],
            tracks: vec![],
            limited: None,
            ambiguous_path: false,
            real_ip_header: false,
            real_ip_unusable: false,
            site: Some("s".into()),
            skip_log: false,
        }
    }

    fn client(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (name, value) in pairs {
            h.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        h
    }

    /// The headers the upstream and a handler would get for a GET of `/` with `headers`,
    /// in that order.
    fn built(
        headers: &HeaderMap,
        decision: &Decision,
        auth: Option<&Allowed>,
    ) -> (HeaderMap, HeaderMap) {
        let host = Host::parse("a.test").unwrap();
        let path = NormalizedPath::parse("/").unwrap();
        let facts = RequestFacts {
            method: &Method::GET,
            host: &host,
            path: &path,
            query: None,
            headers,
            peer_ip: "203.0.113.9".parse().unwrap(),
        };
        let valid = ValidRequest {
            host: host.clone(),
            host_header: HeaderValue::from_static("a.test"),
            path: path.clone(),
            query: None,
        };
        let Ok(req) = UpstreamReq::new(&valid, &facts, decision, "http", false, auth) else {
            panic!("the request builds");
        };
        (req.headers, handler_headers(&facts, decision, auth))
    }

    fn all<'a>(headers: &'a HeaderMap, name: &str) -> Vec<&'a str> {
        headers
            .get_all(name)
            .iter()
            .map(|v| v.to_str().unwrap())
            .collect()
    }

    fn set_x_user_rule() -> Vec<HeaderOp> {
        vec![HeaderOp::Set(
            HeaderName::from_static("x-user"),
            Template::parse("rule").unwrap(),
        )]
    }

    /// Regression caught: the auth result is applied before the rule operations, so a
    /// rule's `set_header` (or, with the order reversed, the client's own header) is the
    /// identity the app is told, or a name the auth service did not state reaches the app.
    #[test]
    fn the_auth_result_is_applied_last() {
        let headers = client(&[
            ("x-user", "mallory"),
            ("x-email", "m@example.test"),
            ("x-keep", "1"),
        ]);
        let auth = Allowed::for_tests(&["x-user", "x-email"], &[("x-user", "alice")]);
        let (upstream, _) = built(&headers, &proxy_decision(set_x_user_rule()), Some(&auth));
        assert_eq!(all(&upstream, "x-user"), ["alice"]);
        assert!(upstream.get("x-email").is_none());
        assert_eq!(all(&upstream, "x-keep"), ["1"]);
    }

    /// Regression caught: the auth result is applied before the headers the client's
    /// `Connection` names are stripped, so a client that sends `Connection: x-user` removes
    /// the identity the auth service stated and the app sees an anonymous request.
    #[test]
    fn a_client_connection_header_cannot_remove_the_auth_result() {
        let headers = client(&[("connection", "x-user, x-email"), ("x-user", "mallory")]);
        let auth = Allowed::for_tests(
            &["x-user", "x-email"],
            &[("x-user", "alice"), ("x-email", "a@example.test")],
        );
        let (upstream, handler) = built(&headers, &proxy_decision(vec![]), Some(&auth));
        assert_eq!(all(&upstream, "x-user"), ["alice"]);
        assert_eq!(all(&upstream, "x-email"), ["a@example.test"]);
        assert_eq!(all(&handler, "x-user"), ["alice"]);
        assert_eq!(all(&handler, "x-email"), ["a@example.test"]);
    }

    /// [S] Regression caught: on an upgrade the client's `Connection` goes upstream as
    /// sent, beside the identity the auth service stated, so an app that obeys
    /// `Connection` drops a header the client named there. An upgrade candidate carries
    /// anvil's own `Connection: upgrade` and the auth result; a request whose
    /// `Connection` names anything else is no candidate and carries no `Connection`.
    #[test]
    fn an_upgrade_carries_the_auth_result_and_anvils_own_connection() {
        let host = Host::parse("a.test").unwrap();
        let path = NormalizedPath::parse("/").unwrap();
        let valid = ValidRequest {
            host: host.clone(),
            host_header: HeaderValue::from_static("a.test"),
            path: path.clone(),
            query: None,
        };
        let auth = Allowed::for_tests(&["x-user"], &[("x-user", "alice")]);
        let decision = proxy_decision(vec![]);
        for (connection, candidate) in [
            (&["keep-alive, Upgrade"][..], true),
            (&["UPGRADE"], true),
            (&["keep-alive", "upgrade", "close"], true),
            (&["Upgrade, X-User"], false),
            (&["upgrade", "x-user"], false),
        ] {
            let mut headers = client(&[("upgrade", "websocket"), ("x-user", "mallory")]);
            for value in connection {
                headers.append("connection", HeaderValue::from_static(value));
            }
            let facts = RequestFacts {
                method: &Method::GET,
                host: &host,
                path: &path,
                query: None,
                headers: &headers,
                peer_ip: "203.0.113.9".parse().unwrap(),
            };
            let Ok(req) = UpstreamReq::new(&valid, &facts, &decision, "http", true, Some(&auth))
            else {
                panic!("the request builds");
            };
            assert_eq!(req.upgrade, candidate, "{connection:?}");
            assert_eq!(all(&req.headers, "x-user"), ["alice"], "{connection:?}");
            if candidate {
                assert_eq!(all(&req.headers, "connection"), ["upgrade"]);
                assert_eq!(all(&req.headers, "upgrade"), ["websocket"]);
            } else {
                assert!(all(&req.headers, "connection").is_empty());
                assert!(all(&req.headers, "upgrade").is_empty());
            }
        }
    }

    /// Regression caught: a handler gets the client's raw headers, so without the auth
    /// result applied to its copy it reads the client's `X-User`, or the `X_User` a
    /// CGI-style reader folds into it, as the identity.
    #[test]
    fn the_handler_copy_gets_the_auth_result_last() {
        let headers = client(&[
            ("x-user", "mallory"),
            ("x_user", "mallory"),
            ("x-email", "m@example.test"),
            ("x-keep", "1"),
        ]);
        let auth = Allowed::for_tests(&["x-user", "x-email"], &[("x-user", "alice")]);
        let (_, handler) = built(&headers, &proxy_decision(set_x_user_rule()), Some(&auth));
        assert_eq!(all(&handler, "x-user"), ["alice"]);
        assert!(handler.get("x_user").is_none());
        assert!(handler.get("x-email").is_none());
        assert_eq!(all(&handler, "x-keep"), ["1"]);
    }

    /// With no auth result both header sets are what they were before the slot existed:
    /// the proxy's is `upstream_request_headers` without `Expect`, the handler's is the
    /// client's own, each in the same order.
    #[test]
    fn no_auth_result_changes_nothing() {
        let headers = client(&[
            ("x-user", "mallory"),
            ("x_user", "mallory"),
            ("connection", "x-secret"),
            ("x-secret", "1"),
            ("expect", "100-continue"),
            ("cookie", "a=1"),
            ("x-forwarded-for", "1.2.3.4"),
        ]);
        let decision = proxy_decision(set_x_user_rule());
        let (upstream, handler) = built(&headers, &decision, None);
        let host = Host::parse("a.test").unwrap();
        let valid = ValidRequest {
            host,
            host_header: HeaderValue::from_static("a.test"),
            path: NormalizedPath::parse("/").unwrap(),
            query: None,
        };
        let Ok(mut want) = upstream_request_headers(&headers, &valid, &decision, "http", false)
        else {
            panic!("the headers build");
        };
        want.remove(EXPECT);
        let ordered = |h: &HeaderMap| -> Vec<(HeaderName, HeaderValue)> {
            h.iter().map(|(n, v)| (n.clone(), v.clone())).collect()
        };
        assert_eq!(ordered(&upstream), ordered(&want));
        assert_eq!(all(&upstream, "x-user"), ["rule"]);
        assert_eq!(ordered(&handler), ordered(&headers));
    }

    /// A rendered location that cannot be a header value (a CR or LF, which the request
    /// target never carries) is a 500, never a split header.
    #[test]
    fn redirect_location_with_crlf_is_500() {
        let decision = Decision {
            outcome: Outcome::Redirect {
                status: StatusCode::FOUND,
                location: "/a\r\nSet-Cookie: x=1".into(),
            },
            payment: None,
            auth: None,
            client_ip: "203.0.113.9".parse().unwrap(),
            request_ops: vec![],
            response_ops: vec![],
            tracks: vec![],
            limited: None,
            ambiguous_path: false,
            real_ip_header: false,
            real_ip_unusable: false,
            site: None,
            skip_log: false,
        };
        let host = Host::parse("a.test").unwrap();
        let path = NormalizedPath::parse("/").unwrap();
        let headers = HeaderMap::new();
        let facts = RequestFacts {
            method: &Method::GET,
            host: &host,
            path: &path,
            query: None,
            headers: &headers,
            peer_ip: "203.0.113.9".parse().unwrap(),
        };
        assert_eq!(
            local_parts(&decision, &facts).err(),
            Some(StatusCode::INTERNAL_SERVER_ERROR)
        );
    }

    #[test]
    fn error_parts_applies_only_always_ops() {
        let set = |name: &'static str, value: &str, always| ResponseOp::Set {
            name: HeaderName::from_static(name),
            value: Template::parse(value).unwrap(),
            always,
        };
        let decision = Decision {
            outcome: Outcome::Deny {
                status: StatusCode::FORBIDDEN,
            },
            payment: None,
            auth: None,
            client_ip: "203.0.113.9".parse().unwrap(),
            request_ops: vec![],
            tracks: vec![],
            limited: None,
            ambiguous_path: false,
            real_ip_header: false,
            real_ip_unusable: false,
            site: None,
            skip_log: false,
            response_ops: vec![
                set("x-always", "yes", true),
                set("x-sometimes", "no", false),
                ResponseOp::Del(HeaderName::from_static("date")),
            ],
        };
        let host = Host::parse("a.test").unwrap();
        let path = NormalizedPath::parse("/").unwrap();
        let headers = HeaderMap::new();
        let facts = RequestFacts {
            method: &Method::GET,
            host: &host,
            path: &path,
            query: None,
            headers: &headers,
            peer_ip: "203.0.113.9".parse().unwrap(),
        };
        let p = error_parts(StatusCode::BAD_GATEWAY, Some(&decision), Some(&facts));
        assert_eq!(p.status, StatusCode::BAD_GATEWAY);
        assert!(p.body.is_empty());
        assert_eq!(p.headers.get("x-always").unwrap(), "yes");
        assert!(p.headers.get("x-sometimes").is_none());
        assert!(p.headers.get(DATE).is_some(), "Del ops are not applied");
        let bare = error_parts(StatusCode::BAD_REQUEST, None, None);
        assert!(bare.headers.get("x-always").is_none());
        assert!(bare.headers.get(DATE).is_some());
    }
}
