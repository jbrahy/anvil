//! Per-connection request loop: policy evaluation and outcome dispatch.

use crate::access_log::{AccessLog, Entry, OutcomeKind, Term, millis};
use crate::server::DEFAULT_UPSTREAM_TIMEOUT;
use anvil_h1::{
    BodyFraming, BoxError, ConnError, ConnLimits, H1Conn, RequestHead, ResponseFraming,
    body_channel, response_framing,
};
use anvil_policy::{Decision, Outcome, Policy, RequestFacts, ResponseOp};
use anvil_proxy::{
    ProxyBody, ProxyError, Upstreams, apply_response_ops, check_upstream_response,
    upstream_request_headers,
};
use bytes::Bytes;
use http::header::{CONTENT_LENGTH, CONTENT_TYPE, DATE, EXPECT, LOCATION};
use http::{HeaderMap, HeaderValue, Method, Request, StatusCode, Uri};
use http_body::{Body, Frame, SizeHint};
use http_body_util::BodyExt;
use std::collections::BTreeMap;
use std::net::IpAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::task::{Context, Poll};
use std::time::{Duration, Instant, SystemTime};
use tokio::net::TcpStream;

pub(crate) struct Shared {
    pub policy: Arc<Policy>,
    pub upstreams: Arc<Upstreams>,
    pub log: AccessLog,
    pub limits: ConnLimits,
    /// Per upstream: the longest gap allowed between response body frames.
    pub body_gap: BTreeMap<String, Duration>,
}

type Conn = H1Conn<TcpStream>;

/// Serves requests on one connection until it closes. Idle closes are not logged.
pub(crate) async fn handle_conn(
    shared: Arc<Shared>,
    listener: Arc<str>,
    stream: TcpStream,
    peer: IpAddr,
) {
    let mut conn = H1Conn::new(stream, shared.limits);
    loop {
        let head = match conn.next_request().await {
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
        let close = request(&shared, &listener, &mut conn, &head, peer, start).await;
        if close {
            conn.close().await;
            return;
        }
    }
}

/// Handles one request and logs it. Returns true when the connection must close.
async fn request(
    shared: &Shared,
    listener: &str,
    conn: &mut Conn,
    head: &RequestHead,
    peer: IpAddr,
    start: Instant,
) -> bool {
    let facts = RequestFacts {
        method: &head.method,
        host: &head.valid.host,
        path: &head.valid.path,
        query: head.valid.query.as_deref(),
        headers: &head.headers,
        peer_ip: peer,
    };
    let decision = shared.policy.evaluate(listener, &facts);
    let mut entry = Entry::new(listener, peer);
    entry.client_ip = decision.client_ip;
    entry.method = Some(head.method.as_str());
    entry.host = Some(head.valid.host.as_str());
    entry.path = Some(head.valid.path.raw());
    let close = match &decision.outcome {
        Outcome::Proxy { upstream, .. } => {
            entry.outcome = OutcomeKind::Proxy;
            entry.upstream = Some(upstream);
            let req = Req {
                conn,
                head,
                facts: &facts,
                decision: &decision,
            };
            proxy(shared, req, upstream, &mut entry).await
        }
        _ => {
            let req = Req {
                conn,
                head,
                facts: &facts,
                decision: &decision,
            };
            local(req, &mut entry).await
        }
    };
    shared.log.record(entry, start);
    close
}

struct Req<'a, 'f> {
    conn: &'a mut Conn,
    head: &'a RequestHead,
    facts: &'a RequestFacts<'f>,
    decision: &'a Decision,
}

fn date() -> HeaderValue {
    HeaderValue::from_str(&httpdate::fmt_http_date(SystemTime::now()))
        .expect("an HTTP date is a valid header value")
}

/// Redirect, respond or deny. The decision's ops are already only the `always` ones.
async fn local(req: Req<'_, '_>, entry: &mut Entry<'_>) -> bool {
    let Req {
        conn,
        head,
        facts,
        decision,
    } = req;
    let mut headers = HeaderMap::new();
    headers.insert(DATE, date());
    let (status, body) = match &decision.outcome {
        Outcome::Redirect { status, location } => {
            entry.outcome = OutcomeKind::Redirect;
            let Ok(v) = HeaderValue::from_str(location) else {
                entry.outcome = OutcomeKind::Error;
                entry.term = Term::Internal;
                return error_response(
                    conn,
                    StatusCode::INTERNAL_SERVER_ERROR,
                    decision,
                    facts,
                    entry,
                )
                .await;
            };
            headers.insert(LOCATION, v);
            (*status, Bytes::new())
        }
        Outcome::Respond {
            status,
            content_type,
            body,
        } => {
            entry.outcome = OutcomeKind::Respond;
            let ct = content_type
                .as_deref()
                .and_then(|c| HeaderValue::from_str(c).ok())
                .unwrap_or(HeaderValue::from_static("text/plain; charset=utf-8"));
            headers.insert(CONTENT_TYPE, ct);
            (*status, Bytes::from(body.clone()))
        }
        Outcome::Deny { status } => {
            entry.outcome = OutcomeKind::Deny;
            (*status, Bytes::new())
        }
        Outcome::Proxy { .. } => unreachable!("proxy outcomes are dispatched to proxy()"),
    };
    apply_response_ops(
        &mut headers,
        &decision.response_ops,
        facts,
        decision.client_ip,
    );
    // A body the client may still send is never read: close after answering.
    let unread_body = !matches!(head.framing, BodyFraming::None | BodyFraming::Length(0));
    let close = !head.keep_alive || unread_body;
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
async fn error_response(
    conn: &mut Conn,
    status: StatusCode,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    entry: &mut Entry<'_>,
) -> bool {
    let always: Vec<ResponseOp> = decision
        .response_ops
        .iter()
        .filter(|op| matches!(op, ResponseOp::Set { always: true, .. }))
        .cloned()
        .collect();
    let mut headers = HeaderMap::new();
    headers.insert(DATE, date());
    apply_response_ops(&mut headers, &always, facts, decision.client_ip);
    if conn
        .write_local(status, &headers, Bytes::new(), true)
        .await
        .is_ok()
    {
        entry.status = Some(status.as_u16());
    }
    true
}

fn proxy_term(e: ProxyError) -> Term {
    match e {
        ProxyError::Connect => Term::UpstreamConnect,
        ProxyError::Timeout => Term::UpstreamTimeout,
        ProxyError::Protocol => Term::UpstreamAbort,
    }
}

async fn proxy(shared: &Shared, req: Req<'_, '_>, upstream: &str, entry: &mut Entry<'_>) -> bool {
    let Req {
        conn,
        head,
        facts,
        decision,
    } = req;
    let fail = |entry: &mut Entry<'_>, term| {
        entry.outcome = OutcomeKind::Error;
        entry.term = term;
    };
    let mut headers = match upstream_request_headers(&head.headers, &head.valid, decision) {
        Ok(h) => h,
        Err(r) => {
            fail(entry, Term::BadRequest);
            return error_response(conn, r.status, decision, facts, entry).await;
        }
    };
    // anvil answers `Expect` itself, so the upstream never sees it.
    headers.remove(EXPECT);
    let target = match &head.valid.query {
        Some(q) => format!("{}?{q}", head.valid.path.raw()),
        None => head.valid.path.raw().to_owned(),
    };
    let Ok(uri) = Uri::try_from(target) else {
        fail(entry, Term::BadRequest);
        return error_response(conn, StatusCode::BAD_REQUEST, decision, facts, entry).await;
    };
    let (tx, rx) = body_channel();
    // An exact length lets hyper send Content-Length (or nothing for a bodyless request)
    // instead of chunked framing.
    let body = match head.framing {
        BodyFraming::None => rx.with_exact_len(0),
        BodyFraming::Length(n) => rx.with_exact_len(n),
        BodyFraming::Chunked => rx,
    };
    let mut upstream_req = Request::new(body.boxed() as ProxyBody);
    *upstream_req.method_mut() = head.method.clone();
    *upstream_req.uri_mut() = uri;
    *upstream_req.headers_mut() = headers;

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
            shared.upstreams.send(upstream, upstream_req).await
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

    let mut resp = match response {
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
            fail(entry, proxy_term(e));
            return error_response(conn, e.status(), decision, facts, entry).await;
        }
        Some(Ok(resp)) => resp,
    };
    if let Err(e) = check_upstream_response(&mut resp) {
        fail(entry, proxy_term(e));
        return error_response(conn, e.status(), decision, facts, entry).await;
    }
    let (parts, incoming) = resp.into_parts();
    let status = parts.status;
    let mut headers = parts.headers;
    let content_length = if status == StatusCode::NO_CONTENT {
        // RFC 9110 8.6: no Content-Length on a 204.
        headers.remove(CONTENT_LENGTH);
        None
    } else if head.method == Method::HEAD || status == StatusCode::NOT_MODIFIED {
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
    let framing = response_framing(&head.method, head.version, status, content_length);
    // A body the upstream answered before reading is left unread: close after answering.
    let close = !head.keep_alive || framing == ResponseFraming::Close || !body_complete;
    let gap = shared
        .body_gap
        .get(upstream)
        .copied()
        .unwrap_or(DEFAULT_UPSTREAM_TIMEOUT);
    let mut progress = Progress::default();
    let body = FrameGap::new(incoming, gap, &mut progress);
    let written = conn
        .write_response(status, &headers, framing, content_length, close, body)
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
            if progress.polled {
                entry.status = Some(status.as_u16());
            }
            entry.bytes = progress.bytes;
            entry.term = match e {
                ConnError::UpstreamBody => Term::UpstreamAbort,
                _ => Term::ClientAbort,
            };
            true
        }
    }
}

/// Fails the body when the next frame takes longer than `gap` to arrive, so an upstream
/// that stalls mid-response cannot hold the client connection open. The clock starts
/// each time the writer asks for a frame, so time spent writing to the client is not
/// counted. Also records progress for the access log.
struct FrameGap<'a, B> {
    inner: B,
    gap: Duration,
    sleep: Pin<Box<tokio::time::Sleep>>,
    waiting: bool,
    progress: &'a mut Progress,
}

/// What the response writer pulled from the upstream body.
#[derive(Default)]
struct Progress {
    /// The writer asked for a frame, so the head had been written.
    polled: bool,
    /// Data bytes handed to the writer.
    bytes: u64,
}

impl<'a, B> FrameGap<'a, B> {
    fn new(inner: B, gap: Duration, progress: &'a mut Progress) -> Self {
        Self {
            inner,
            gap,
            sleep: Box::pin(tokio::time::sleep(gap)),
            waiting: false,
            progress,
        }
    }
}

impl<B> Body for FrameGap<'_, B>
where
    B: Body<Data = Bytes> + Unpin,
    B::Error: Into<BoxError>,
{
    type Data = Bytes;
    type Error = BoxError;

    fn poll_frame(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<Frame<Bytes>, BoxError>>> {
        let this = self.get_mut();
        this.progress.polled = true;
        if !this.waiting {
            let deadline = tokio::time::Instant::now() + this.gap;
            this.sleep.as_mut().reset(deadline);
            this.waiting = true;
        }
        match Pin::new(&mut this.inner).poll_frame(cx) {
            Poll::Ready(frame) => {
                this.waiting = false;
                Poll::Ready(frame.map(|f| {
                    let f = f.map_err(Into::into)?;
                    if let Some(data) = f.data_ref() {
                        this.progress.bytes += data.len() as u64;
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
