//! Per-connection request loop: policy evaluation and outcome dispatch.

use crate::access_log::{Entry, OutcomeKind, Term, X402Log, millis};
use crate::acme_challenges::AcmeChallenges;
use crate::core::{
    ConnHandle, LocalParts, Shared, UpstreamReq, UpstreamUpgrade, acme_parts, decide, error_parts,
    fail, handler_parts, host_covered, local_parts, log_entry, proxy_term, send_upstream,
    tarpit_delay,
};
use crate::forward_auth::{self, Allowed, AuthAnswer, AuthGate, Gated};
use crate::payment::{self, Gate, SettleNote, Settled, Verified};
use crate::runtime::Runtime;
use crate::stick::{Applied, ConnTables};
use crate::tarpit::Held;
use anvil_h1::{
    BodyFraming, ConnError, H1Conn, RequestHead, ResponseFraming, body_channel, response_framing,
};
use anvil_policy::{Decision, Outcome, RequestFacts};
use anvil_proxy::tunnel::{self, Meter, TunnelEnd};
use anvil_proxy::{ClientSlot, PendingUpgrade, ProxyBody};
use bytes::Bytes;
use http::{HeaderMap, StatusCode, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};

/// The scheme the client used and, on TLS, the DNS names of the certificate chosen at the
/// handshake.
#[derive(Clone)]
pub(crate) enum Transport {
    /// Cleartext, with the HTTP-01 challenges this listener answers (if any).
    Plain(Option<Arc<AcmeChallenges>>),
    Tls(Arc<[String]>),
}

impl Transport {
    fn scheme(&self) -> &'static str {
        match self {
            Transport::Plain(_) => "http",
            Transport::Tls(_) => "https",
        }
    }

    fn names(&self) -> Option<&[String]> {
        match self {
            Transport::Plain(_) => None,
            Transport::Tls(names) => Some(names),
        }
    }
}

fn proto(version: Version) -> &'static str {
    if version == Version::HTTP_10 {
        "http/1.0"
    } else {
        "http/1.1"
    }
}

/// Serves requests on one connection until it closes. Idle closes are not logged. Once
/// `group` says to close, the request in flight (and one already being read) is answered
/// with `Connection: close` and the connection closes; an idle one closes at once, except
/// after a handoff, when its next request is still answered (with `Connection: close`),
/// and after a reload took its socket over, when its first request still is.
pub(crate) async fn handle_conn<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    shared: Arc<Shared>,
    listener: Arc<str>,
    stream: IO,
    peer: IpAddr,
    transport: Transport,
    mut group: ConnHandle,
) {
    let mut conn = H1Conn::new(stream, shared.limits);
    conn.close_when(group.closing_flag());
    // The `conn_cur` keys this connection holds; closed when it is dropped, on every way
    // out of this function (or when the task is dropped).
    let conn_tables = ConnTables::default();
    // Whether a request was served on this connection.
    let mut served = false;
    loop {
        let next = loop {
            if group.closing() {
                // Idle: nothing of a next request has arrived. After a handoff (or, for its
                // first request, a takeover of its socket) the client may be sending one
                // right now: it is answered (within the header or idle timeout), with
                // `Connection: close`.
                if !conn.has_buffered() && !group.grace(served) {
                    conn.close().await;
                    return;
                }
                break conn.next_request().await;
            }
            // Cancelling `next_request` keeps what it read in the buffer.
            tokio::select! {
                biased;
                next = conn.next_request() => break next,
                () = group.wait_closing() => {}
            }
        };
        let head = match next {
            Ok(Some(head)) => head,
            Ok(None) => return,
            Err(e) => {
                let start = Instant::now();
                let (status, term) = match e {
                    ConnError::Reject(r) => (r.status, Term::BadRequest),
                    ConnError::HeaderTimeout => (StatusCode::REQUEST_TIMEOUT, Term::Timeout),
                    // The peer went away mid-head: there is no request to answer or log.
                    _ => return,
                };
                let mut entry = Entry::new(&listener, peer);
                // The request line's own version when it was complete, else `http/1.1`.
                if let Some(v) = conn.failed_head_version() {
                    entry.proto = proto(v);
                }
                entry.term = term;
                if conn.write_error(status).await.is_ok() {
                    entry.status = Some(status.as_u16());
                }
                shared.log.record(entry, start);
                conn.close().await;
                return;
            }
        };
        let start = Instant::now();
        let close = request(
            &shared,
            &mut group,
            &listener,
            &mut conn,
            &head,
            peer,
            &transport,
            &conn_tables,
            start,
        )
        .await;
        served = true;
        if close || conn.announced_close() {
            conn.close().await;
            return;
        }
    }
}

/// Handles one request and logs it. Returns true when the connection must close. The
/// config snapshot is loaded here, once per request, so the next request on a keep-alive
/// connection sees a reload.
#[allow(clippy::too_many_arguments)]
async fn request<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    shared: &Shared,
    member: &mut ConnHandle,
    listener: &str,
    conn: &mut H1Conn<IO>,
    head: &RequestHead,
    peer: IpAddr,
    transport: &Transport,
    conn_tables: &ConnTables,
    start: Instant,
) -> bool {
    let rt = member.group().runtime(shared, listener);
    let facts = RequestFacts {
        method: &head.method,
        host: &head.valid.host,
        path: &head.valid.path,
        query: head.valid.query.as_deref(),
        headers: &head.headers,
        peer_ip: peer,
    };
    // An ACME HTTP-01 answer, before any policy: only a pending token, only GET and HEAD.
    // Any other request, including another token under the same prefix, takes the normal path.
    if let Transport::Plain(Some(c)) = transport
        && let Some(key_auth) = acme_answer(c, head)
    {
        let mut entry = Entry::new(listener, peer);
        entry.proto = proto(head.version);
        entry.method = Some(facts.method.as_str());
        entry.host = Some(facts.host.as_str());
        // The token is a secret of the order: never logged.
        entry.path = Some("/.well-known/acme-challenge/");
        let close = !head.keep_alive || unread_body(head);
        let close = send_parts(conn, head, acme_parts(key_auth), close, &mut entry).await;
        shared.log.record(entry, start);
        return close;
    }
    if !host_covered(transport.names(), &head.valid.host) {
        let mut entry = Entry::new(listener, peer);
        entry.proto = proto(head.version);
        entry.method = Some(facts.method.as_str());
        entry.host = Some(facts.host.as_str());
        entry.path = Some(facts.path.raw());
        entry.term = Term::BadRequest;
        let close = misdirected(conn, head, &mut entry).await;
        shared.log.record(entry, start);
        return close;
    }
    // The snapshot's own tables; `Applied` and the guard keep the table `Arc`s they need.
    let (decision, mut applied) = decide(&rt, conn_tables, listener, &facts);
    let mut entry = log_entry(listener, peer, &facts, &decision, proto(head.version));
    let scheme = transport.scheme();
    // Nothing below may answer a gated request before this returns: no handler, no upstream,
    // no interim response, and (phase 5) no cache lookup.
    // The question races the client going away: dropping it closes its connection to the
    // auth service. What a client still here sends meanwhile is kept for the request.
    let gated = tokio::select! {
        biased;
        gated = forward_auth::gate(&rt, &decision, &facts, &head.valid, scheme) => Some(gated),
        () = conn.peer_closed() => None,
    };
    let Some(Gated { gate, note }) = gated else {
        // Nothing is written: no status, the client left. Neither the app nor a handler
        // was reached.
        entry.term = Term::ClientAbort;
        entry.upstream = None;
        entry.handler = None;
        entry.auth_upstream = forward_auth::asks(&decision);
        shared.log.record(entry, start);
        return true;
    };
    if let Some(note) = note {
        entry.auth = Some(note.log);
        entry.auth_upstream = note.upstream;
        entry.auth_ms = Some(note.ms);
    }
    let allowed = match gate {
        AuthGate::Open => None,
        AuthGate::Allowed(allowed) => Some(allowed),
        AuthGate::Answer(answer) => {
            let AuthAnswer { parts, term } = *answer;
            entry.term = term;
            // Neither the app nor a handler was reached.
            entry.upstream = None;
            entry.handler = None;
            // A body the client may still send is never read: close after answering, so
            // its bytes are never taken for a new request.
            let close = !head.keep_alive || unread_body(head);
            let close = send_parts(conn, head, parts, close, &mut entry).await;
            answered(&mut applied, &entry);
            shared.log.record(entry, start);
            return close;
        }
    };
    // The payment gate, before anything is sent upstream or `100 Continue` is written.
    let host = &head.valid.host_header;
    let paid = match payment::gate(&rt, &decision, &facts, scheme, host, &shared.drain).await {
        Gate::Free => None,
        Gate::Challenge(parts, x402, protocol) => {
            entry.x402 = Some(x402);
            entry.payment_protocol = protocol;
            // The upstream was never contacted.
            entry.upstream = None;
            // A body the client may still send is never read: close after answering.
            let close = !head.keep_alive || unread_body(head);
            let close = send_parts(conn, head, parts, close, &mut entry).await;
            answered(&mut applied, &entry);
            shared.log.record(entry, start);
            return close;
        }
        Gate::Verified(v) => {
            // Replaced once the response is settled; an error answer keeps it.
            entry.x402 = Some(X402Log::NotSettled);
            entry.payer.clone_from(&v.payer);
            entry.payment_protocol = Some(v.via.protocol());
            Some(v)
        }
    };
    // A tarpit holds after the head, before any answer; the body is never read, so the
    // connection closes after the answer. The hold is its own timer: no idle or body
    // watchdog runs here.
    let mut held = false;
    // Kept until the answer is written and logged, so shutdown waits for it.
    let mut _guard = None;
    if let Some(delay) = tarpit_delay(&decision) {
        entry.outcome = OutcomeKind::Tarpit;
        let (how, guard) = shared.tarpit.hold(delay, conn.peer_gone()).await;
        _guard = guard;
        if how == Held::Gone {
            // Nothing is written: no status, the client left.
            entry.term = Term::ClientAbort;
            shared.log.record(entry, start);
            return true;
        }
        held = true;
    }
    let req = Req {
        conn,
        head,
        facts: &facts,
        decision: &decision,
        paid: paid.as_deref(),
        auth: allowed.as_ref(),
        force_close: held,
    };
    let after = match &decision.outcome {
        Outcome::Proxy { upstream, .. } => {
            proxy(
                &rt,
                req,
                upstream,
                transport.scheme(),
                &mut entry,
                &mut applied,
            )
            .await
        }
        Outcome::Handler { name } => {
            After::Answered(handled(shared, &rt, req, name, &mut entry).await)
        }
        _ => After::Answered(local(&rt, req, &mut entry).await),
    };
    let close = match after {
        After::Answered(close) => close,
        After::Switch(switch) => {
            let idle = rt.policy.upgrade_idle_timeout(listener);
            // A tunnel may run for hours: it holds no snapshot (a reloaded-away one would
            // keep checking its upstreams' health).
            drop(rt);
            let Switch {
                headers,
                pending,
                slot,
            } = *switch;
            // The client's slot of the upstream's share is held until the tunnel ends, or
            // given back when the handover fails. It holds no snapshot.
            match pending.io().await {
                Ok(upstream) => {
                    // A 101 counts as no error: the tunnel owes the tables nothing.
                    applied.answered(StatusCode::SWITCHING_PROTOCOLS.as_u16());
                    // No request follows on this connection: a retired listener's snapshot
                    // is not kept for it.
                    member.tunnel();
                    relay(shared, conn, &headers, upstream, idle, entry, start).await;
                    drop(slot);
                    return true;
                }
                Err(e) => {
                    drop(slot);
                    fail(&mut entry, proxy_term(e));
                    error_response(conn, e.status(), &decision, &facts, &mut entry).await
                }
            }
        }
    };
    answered(&mut applied, &entry);
    shared.log.record(entry, start);
    close
}

/// What is left to do once a request's exchange is over.
enum After {
    /// The answer is written (or never will be); true when the connection must close.
    Answered(bool),
    /// The upstream switched protocols: relay the 101, then run the tunnel.
    Switch(Box<Switch>),
}

struct Switch {
    headers: HeaderMap,
    pending: PendingUpgrade,
    /// The client's slot of the upstream's share: the tunnel holds it.
    slot: Option<ClientSlot>,
}

/// Writes the log line of a tunnel when dropped: when the tunnel ends, or when a drain
/// whose cap passed drops the connection with the tunnel in it.
struct TunnelLog<'a> {
    shared: &'a Shared,
    entry: Option<Entry<'a>>,
    meter: Meter,
    start: Instant,
    began: Instant,
}

impl Drop for TunnelLog<'_> {
    fn drop(&mut self) {
        let Some(mut entry) = self.entry.take() else {
            return;
        };
        entry.bytes_client_to_upstream = Some(self.meter.client_to_upstream());
        entry.bytes_upstream_to_client = Some(self.meter.upstream_to_client());
        entry.tunnel_ms = Some(millis(self.began.elapsed()));
        self.shared.log.record(entry, self.start);
    }
}

/// Relays the 101 and then bytes both ways until the tunnel ends, and logs the request.
/// The connection closes afterwards. Everything the connection holds (its slots, its
/// `conn_cur` keys, its place in a drain) it holds until this returns.
async fn relay<'a, IO, U>(
    shared: &'a Shared,
    conn: &mut H1Conn<IO>,
    headers: &HeaderMap,
    upstream: U,
    idle: Duration,
    mut entry: Entry<'a>,
    start: Instant,
) where
    IO: AsyncRead + AsyncWrite + Unpin + Send,
    U: AsyncRead + AsyncWrite,
{
    if conn.write_switching(headers).await.is_err() {
        entry.term = Term::ClientAbort;
        shared.log.record(entry, start);
        return;
    }
    entry.outcome = OutcomeKind::Upgrade;
    entry.status = Some(StatusCode::SWITCHING_PROTOCOLS.as_u16());
    // What the line says if the tunnel is dropped before it ends: the drain's cap passed.
    entry.term = Term::Timeout;
    let mut log = TunnelLog {
        shared,
        entry: Some(entry),
        meter: Meter::default(),
        start,
        began: Instant::now(),
    };
    let stats = tunnel::run(conn.raw(), upstream, idle, &log.meter).await;
    if let Some(entry) = &mut log.entry {
        entry.term = match stats.end {
            TunnelEnd::Closed => Term::Ok,
            TunnelEnd::Idle => Term::Timeout,
            TunnelEnd::ClientError => Term::ClientAbort,
            TunnelEnd::UpstreamError => Term::UpstreamAbort,
        };
    }
}

/// Error accounting for an answer written whole (a local answer, or a proxied one whose
/// body was never polled): the status the client was sent (`None` when no answer went
/// out, so a client that left first counts nothing). A no-op when a streamed answer was
/// already counted at its head.
fn answered(applied: &mut Applied, entry: &Entry<'_>) {
    if let Some(status) = entry.status {
        applied.answered(status);
    }
}

/// The key authorization when `head` is a GET or HEAD of a pending HTTP-01 token.
fn acme_answer(challenges: &AcmeChallenges, head: &RequestHead) -> Option<String> {
    if head.method != http::Method::GET && head.method != http::Method::HEAD {
        return None;
    }
    let token = head
        .valid
        .path
        .raw()
        .strip_prefix("/.well-known/acme-challenge/")?;
    challenges.http01_get(token)
}

/// 421: the Host is not covered by the connection's certificate. The connection stays open
/// unless the request's body is unread or the client asked to close.
async fn misdirected<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    conn: &mut H1Conn<IO>,
    head: &RequestHead,
    entry: &mut Entry<'_>,
) -> bool {
    let parts = error_parts(StatusCode::MISDIRECTED_REQUEST, None, None);
    let unread_body = !matches!(head.framing, BodyFraming::None | BodyFraming::Length(0));
    let close = !head.keep_alive || unread_body;
    match conn
        .write_local(parts.status, &parts.headers, parts.body, close)
        .await
    {
        Ok(_) => {
            entry.status = Some(parts.status.as_u16());
            close
        }
        Err(_) => {
            entry.term = Term::ClientAbort;
            true
        }
    }
}

struct Req<'a, 'f, IO> {
    conn: &'a mut H1Conn<IO>,
    head: &'a RequestHead,
    facts: &'a RequestFacts<'f>,
    decision: &'a Decision,
    /// A verified payment, settled before the response head is written.
    paid: Option<&'a Verified>,
    /// What the `forward_auth` gate allowed: applied to the headers the upstream or the
    /// handler gets.
    auth: Option<&'a Allowed>,
    /// Close after the answer whatever the request asked (a tarpit answer).
    force_close: bool,
}

fn unread_body(head: &RequestHead) -> bool {
    !matches!(head.framing, BodyFraming::None | BodyFraming::Length(0))
}

/// Records a settle result in the log entry.
fn note_settled(entry: &mut Entry<'_>, note: SettleNote) {
    entry.x402 = Some(note.x402);
    if note.payer.is_some() {
        entry.payer = note.payer;
    }
    entry.payment_transaction = note.transaction;
}

/// Redirect, respond or deny. The decision's ops are already only the `always` ones.
async fn local<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    rt: &Runtime,
    req: Req<'_, '_, IO>,
    entry: &mut Entry<'_>,
) -> bool {
    let Req {
        conn,
        head,
        facts,
        decision,
        paid,
        force_close,
        ..
    } = req;
    let mut parts = match local_parts(decision, facts) {
        Ok(p) => p,
        Err(status) => {
            fail(entry, Term::Internal);
            return error_response(conn, status, decision, facts, entry).await;
        }
    };
    if let Some(v) = paid {
        let (settled, note) = payment::settle_local(rt, v, parts, decision, facts).await;
        note_settled(entry, note);
        parts = settled;
    }
    // A body the client may still send is never read: close after answering.
    let close = force_close || !head.keep_alive || unread_body(head);
    send_parts(conn, head, parts, close, entry).await
}

/// A `handler` outcome: the handler answers, watched for the client going away, and the
/// answer is then framed (and a payment settled) like any local one. Returns true when
/// the connection must close.
async fn handled<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    shared: &Shared,
    rt: &Runtime,
    req: Req<'_, '_, IO>,
    name: &str,
    entry: &mut Entry<'_>,
) -> bool {
    let Req {
        conn,
        head,
        facts,
        decision,
        paid,
        auth,
        force_close,
    } = req;
    let answer = tokio::select! {
        biased;
        answer = handler_parts(&shared.handlers, rt, name, decision, facts, auth) => Some(answer),
        // Dropping the call cancels the handler. What a client still here sends meanwhile
        // is kept for its next request.
        () = conn.peer_closed() => None,
    };
    let mut parts = match answer {
        None => {
            // Nothing is written: no status, the client left.
            entry.term = Term::ClientAbort;
            return true;
        }
        Some(Err((status, term))) => {
            fail(entry, term);
            return error_response(conn, status, decision, facts, entry).await;
        }
        Some(Ok(parts)) => parts,
    };
    if let Some(v) = paid {
        let (settled, note) = payment::settle_local(rt, v, parts, decision, facts).await;
        note_settled(entry, note);
        parts = settled;
    }
    // A body the client may still send is never read: close after answering.
    let close = force_close || !head.keep_alive || unread_body(head);
    send_parts(conn, head, parts, close, entry).await
}

/// Writes a locally generated answer and records it. Returns true when the connection
/// must close.
async fn send_parts<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    conn: &mut H1Conn<IO>,
    head: &RequestHead,
    parts: LocalParts,
    close: bool,
    entry: &mut Entry<'_>,
) -> bool {
    let cl = parts.content_length(&head.method);
    let LocalParts {
        status,
        headers,
        body,
        outcome,
        ..
    } = parts;
    entry.outcome = outcome;
    let len = body.len() as u64;
    let written = match response_framing(&head.method, head.version, status, Some(len)) {
        ResponseFraming::Empty => {
            let empty = http_body_util::Empty::<Bytes>::new();
            conn.write_response(status, &headers, ResponseFraming::Empty, cl, close, empty)
                .await
        }
        _ => conn.write_local(status, &headers, body, close).await,
    };
    // The head and body go out in one write: on failure nothing is counted as written.
    match written {
        Ok(n) => {
            entry.status = Some(status.as_u16());
            entry.bytes = n;
            close
        }
        Err(_) => {
            entry.term = Term::ClientAbort;
            true
        }
    }
}

/// An anvil-generated error after policy: empty body, `Connection: close`, `Date`, and
/// only the decision's `always` set-header ops. Always closes.
async fn error_response<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    conn: &mut H1Conn<IO>,
    status: StatusCode,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    entry: &mut Entry<'_>,
) -> bool {
    let parts = error_parts(status, Some(decision), Some(facts));
    if conn
        .write_local(parts.status, &parts.headers, parts.body, true)
        .await
        .is_ok()
    {
        entry.status = Some(status.as_u16());
    }
    true
}

async fn proxy<IO: AsyncRead + AsyncWrite + Unpin + Send>(
    rt: &Arc<Runtime>,
    req: Req<'_, '_, IO>,
    upstream: &str,
    scheme: &'static str,
    entry: &mut Entry<'_>,
    applied: &mut Applied,
) -> After {
    let Req {
        conn,
        head,
        facts,
        decision,
        paid,
        auth,
        ..
    } = req;
    let upstream_req = match UpstreamReq::new(
        &head.valid,
        facts,
        decision,
        scheme,
        head.version == Version::HTTP_11 && !unread_body(head),
        auth,
    ) {
        Ok(r) => r,
        Err(e) => {
            fail(entry, e.term());
            return After::Answered(error_response(conn, e.status(), decision, facts, entry).await);
        }
    };
    let (tx, rx) = body_channel();
    // An exact length lets hyper send Content-Length (or nothing for a bodyless request)
    // instead of chunked framing.
    let body = match head.framing {
        BodyFraming::None => rx.with_exact_len(0),
        BodyFraming::Length(n) => rx.with_exact_len(n),
        BodyFraming::Chunked => rx,
    };
    let body = body.boxed() as ProxyBody;

    if head.expect_continue && conn.write_continue().await.is_err() {
        fail(entry, Term::ClientAbort);
        return After::Answered(true);
    }

    // The body pump and the upstream exchange run together in this task. Whichever side
    // fails first drops (cancels) the other; nothing outlives the connection. `tx` stays
    // here, so a cancelled pump leaves the upstream body open (neither ended nor failed)
    // until `tx` is dropped: an early upstream answer is then streamed in full.
    let sent_at = Instant::now();
    let send_ran = AtomicBool::new(false);
    let (pump, response) = {
        let pump = conn.pump_body(head.framing, &tx);
        let send = async {
            send_ran.store(true, Ordering::Relaxed);
            send_upstream(rt, upstream, upstream_req, body).await
        };
        tokio::pin!(pump, send);
        let mut pumped: Option<Result<(), ConnError>> = None;
        let response = loop {
            tokio::select! {
                biased;
                r = &mut pump, if pumped.is_none() => {
                    // BodyAbandoned means the upstream side dropped the body; its own
                    // result (bounded by the upstream timeout) decides what happens next.
                    let client_failed = matches!(&r, Err(e) if !matches!(e, ConnError::BodyAbandoned));
                    pumped = Some(r);
                    if client_failed {
                        break None;
                    }
                }
                r = &mut send => break Some(r),
            }
        };
        (pumped, response)
    };
    // Set whenever the upstream exchange ran, including a failed or cancelled one.
    if send_ran.load(Ordering::Relaxed) {
        entry.upstream_ms = Some(millis(sent_at.elapsed()));
    }
    let body_complete = matches!(pump, Some(Ok(())));

    let resp = match response {
        None => {
            // The client side failed first. Answer a Reject (400/413); otherwise close.
            if let Some(Err(ConnError::Reject(r))) = pump {
                fail(entry, Term::BadRequest);
                return After::Answered(
                    error_response(conn, r.status, decision, facts, entry).await,
                );
            }
            if let Some(Err(ConnError::BodyTooSlow)) = pump {
                fail(entry, Term::Timeout);
                let status = StatusCode::REQUEST_TIMEOUT;
                return After::Answered(error_response(conn, status, decision, facts, entry).await);
            }
            fail(entry, Term::ClientAbort);
            return After::Answered(true);
        }
        Some(Err(e)) => {
            fail(entry, e.term());
            return After::Answered(error_response(conn, e.status(), decision, facts, entry).await);
        }
        Some(Ok(resp)) => resp,
    };
    let mut resp = resp;
    if let Some(UpstreamUpgrade { pending, slot }) = resp.upgrade.take() {
        return After::Switch(Box::new(Switch {
            headers: resp.headers,
            pending,
            slot,
        }));
    }
    if let Some(v) = paid {
        payment::strip_upstream(&mut resp.headers, decision);
        let settled = payment::settle(rt, v, resp.status, decision, facts).await;
        note_settled(entry, settled.note());
        match settled {
            Settled::Paid { receipt, .. } | Settled::Repeat { receipt, .. } => {
                payment::mark_paid(&mut resp.headers, receipt);
            }
            Settled::Pending { parts, .. } | Settled::Failed { parts, .. } => {
                // The upstream answer is discarded unsent (its connection is dropped).
                drop(resp);
                let close = !head.keep_alive || !body_complete;
                let close = send_parts(conn, head, parts, close, entry).await;
                drop(tx);
                return After::Answered(close);
            }
            Settled::Skipped => {
                payment::guard_alternate(&mut resp.headers, decision, facts);
            }
        }
    }
    let status = resp.status;
    let framing = response_framing(&head.method, head.version, status, resp.content_length);
    // A body the upstream answered before reading is left unread: close after answering.
    let close = !head.keep_alive || framing == ResponseFraming::Close || !body_complete;
    let written = conn
        .write_response(
            status,
            &resp.headers,
            framing,
            resp.content_length,
            close,
            HeadWritten {
                inner: resp.body,
                owed: Some((applied, status.as_u16())),
            },
        )
        .await;
    // Only now may the upstream request body end (in error, if it was not complete).
    drop(tx);
    match written {
        Ok(n) => {
            entry.status = Some(status.as_u16());
            entry.bytes = n;
            After::Answered(close)
        }
        Err(e) => {
            // `write_response` polls the body only after the head was written.
            if resp.progress.polled() {
                entry.status = Some(status.as_u16());
            }
            entry.bytes = resp.progress.bytes();
            entry.term = match e {
                ConnError::UpstreamBody => Term::UpstreamAbort,
                _ => Term::ClientAbort,
            };
            After::Answered(true)
        }
    }
}

/// The upstream body, counting the request's errors on its first poll: `write_response`
/// polls the body only after the head is written, so the status is known to the client
/// from then on and a long body does not delay the count.
struct HeadWritten<'a, B> {
    inner: B,
    owed: Option<(&'a mut Applied, u16)>,
}

impl<B: Body + Unpin> Body for HeadWritten<'_, B> {
    type Data = B::Data;
    type Error = B::Error;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<B::Data>, B::Error>>> {
        let this = self.get_mut();
        if let Some((applied, status)) = this.owed.take() {
            applied.answered(status);
        }
        Pin::new(&mut this.inner).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.inner.is_end_stream()
    }

    fn size_hint(&self) -> SizeHint {
        self.inner.size_hint()
    }
}
