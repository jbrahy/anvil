//! Per-connection request loop: policy evaluation and outcome dispatch.

use crate::access_log::{Entry, OutcomeKind, Term, X402Log, millis};
use crate::acme_challenges::AcmeChallenges;
use crate::core::{
    ConnGroup, ConnHandle, LocalParts, Shared, UpstreamReq, acme_parts, decide, error_parts, fail,
    host_covered, local_parts, log_entry, send_upstream, tarpit_delay,
};
use crate::payment::{self, Gate, PAYMENT_RESPONSE, Settled, Verified};
use crate::runtime::Runtime;
use crate::stick::{Applied, ConnTables};
use crate::tarpit::Held;
use anvil_h1::{
    BodyFraming, ConnError, H1Conn, RequestHead, ResponseFraming, body_channel, response_framing,
};
use anvil_policy::{Decision, Outcome, RequestFacts};
use anvil_proxy::ProxyBody;
use bytes::Bytes;
use http::{StatusCode, Version};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::Instant;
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
            group.group(),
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
    group: &ConnGroup,
    listener: &str,
    conn: &mut H1Conn<IO>,
    head: &RequestHead,
    peer: IpAddr,
    transport: &Transport,
    conn_tables: &ConnTables,
    start: Instant,
) -> bool {
    let rt = group.runtime(shared, listener);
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
    // After the config: a reload stores the tables first. The map is only read here;
    // `Applied` and the guard keep the table `Arc`s they need.
    let (decision, mut applied) = {
        let tables = shared.tables.load();
        decide(&rt, &tables, conn_tables, listener, &facts)
    };
    let mut entry = log_entry(listener, peer, &facts, &decision, proto(head.version));
    // The payment gate, before anything is sent upstream or `100 Continue` is written.
    let scheme = transport.scheme();
    let paid = match payment::gate(&rt, &decision, &facts, scheme, &head.valid.host_header).await {
        Gate::Free => None,
        Gate::Challenge(parts, x402) => {
            entry.x402 = Some(x402);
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
        paid: paid.as_ref(),
        force_close: held,
    };
    let close = match &decision.outcome {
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
        _ => local(&rt, req, &mut entry).await,
    };
    answered(&mut applied, &entry);
    shared.log.record(entry, start);
    close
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
    /// Close after the answer whatever the request asked (a tarpit answer).
    force_close: bool,
}

fn unread_body(head: &RequestHead) -> bool {
    !matches!(head.framing, BodyFraming::None | BodyFraming::Length(0))
}

/// Records a settle result in the log entry.
fn note_settled(entry: &mut Entry<'_>, x402: X402Log, payer: Option<String>) {
    entry.x402 = Some(x402);
    if payer.is_some() {
        entry.payer = payer;
    }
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
    } = req;
    let mut parts = match local_parts(decision, facts) {
        Ok(p) => p,
        Err(status) => {
            fail(entry, Term::Internal);
            return error_response(conn, status, decision, facts, entry).await;
        }
    };
    if let Some(v) = paid {
        let (settled, x402, payer) = payment::settle_local(rt, v, parts, decision, facts).await;
        note_settled(entry, x402, payer);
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
    let LocalParts {
        status,
        headers,
        body,
        outcome,
    } = parts;
    entry.outcome = outcome;
    let len = body.len() as u64;
    let written = match response_framing(&head.method, head.version, status, Some(len)) {
        ResponseFraming::Empty => {
            let cl = (status != StatusCode::NO_CONTENT).then_some(len);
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
) -> bool {
    let Req {
        conn,
        head,
        facts,
        decision,
        paid,
        ..
    } = req;
    let upstream_req = match UpstreamReq::new(&head.valid, facts, decision, scheme) {
        Ok(r) => r,
        Err(e) => {
            fail(entry, e.term());
            return error_response(conn, e.status(), decision, facts, entry).await;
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
        return true;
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
                return error_response(conn, r.status, decision, facts, entry).await;
            }
            if let Some(Err(ConnError::BodyTooSlow)) = pump {
                fail(entry, Term::Timeout);
                return error_response(conn, StatusCode::REQUEST_TIMEOUT, decision, facts, entry)
                    .await;
            }
            fail(entry, Term::ClientAbort);
            return true;
        }
        Some(Err(e)) => {
            fail(entry, e.term());
            return error_response(conn, e.status(), decision, facts, entry).await;
        }
        Some(Ok(resp)) => resp,
    };
    let mut resp = resp;
    if let Some(v) = paid {
        payment::strip_upstream(&mut resp.headers);
        let settled = payment::settle(rt, v, resp.status, decision, facts).await;
        let (x402, payer) = (settled.log(), settled.payer().map(str::to_owned));
        note_settled(entry, x402, payer);
        match settled {
            Settled::Paid { header, .. } => {
                resp.headers.insert(PAYMENT_RESPONSE, header);
            }
            Settled::Failed { parts, .. } => {
                // The upstream answer is discarded unsent (its connection is dropped).
                drop(resp);
                let close = !head.keep_alive || !body_complete;
                let close = send_parts(conn, head, parts, close, entry).await;
                drop(tx);
                return close;
            }
            Settled::Skipped => {}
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
            close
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
            true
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
