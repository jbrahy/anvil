//! The `forward_auth` gate, shared by the HTTP/1 and HTTP/2 drivers.
//!
//! `gate` runs right after the decision and before the payment gate, the tarpit hold, any
//! handler, any upstream call and any interim response. A request the `forward_auth` action
//! marked is answered here or not at all: nothing after the gate may answer it first.
//!
//! The gate asks the action's auth upstream one question per request and lets the request
//! on only for a clean 2xx. A 401 or a 403 is relayed (or redirected); everything else,
//! a failure to ask included, is anvil's own 503. The question goes straight to
//! `Upstreams::send_once`: it is never given to the policy, a listener or a stick table.
//!
//! Each question is alone on a connection opened for it, which is never used again. On a
//! shared keep-alive connection an answer is matched to a question by order alone, so
//! anything more the auth service wrote there (an answer sent twice, a late one) would
//! be read as the verdict of the next client's question.
//!
//! The parts that do no I/O are tested here: `subrequest` builds the question, `judge`
//! reads the answer, `Allowed::apply` and `deny_parts` build what follows.

use crate::access_log::{AuthLog, OutcomeKind, Term, millis};
use crate::core::{
    LocalParts, classify, client_slot, error_parts, log_overload_refusals, log_tier_change,
    proxy_term,
};
use crate::runtime::Runtime;
use anvil_message::{ValidRequest, strip_hop_by_hop};
use anvil_policy::{AuthDeny, AuthPlan, Decision, ForwardAuth, RequestFacts};
use anvil_proxy::{ProxyBody, ProxyError, forwarded_client_headers};
use bytes::Bytes;
use http::header::{
    CACHE_CONTROL, CONNECTION, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, HOST, LOCATION,
    SET_COOKIE, TRANSFER_ENCODING, WWW_AUTHENTICATE,
};
use http::{HeaderMap, HeaderName, HeaderValue, Method, Request, StatusCode};
use http_body::Body;
use http_body_util::{BodyExt, Empty};
use std::fmt;
use std::sync::Arc;
use std::time::Instant;
use tokio::time::timeout_at;

/// What the gate decided for one request.
pub(crate) enum AuthGate {
    /// No `forward_auth` rule marked the request.
    Open,
    /// The auth service allowed the request: it goes on, carrying these headers.
    Allowed(Allowed),
    /// An answer instead of the resource. Boxed: it is the rare case and the large one.
    Answer(Box<AuthAnswer>),
}

/// The gate's own answer, with the `term` the access log records for it.
pub(crate) struct AuthAnswer {
    pub parts: LocalParts,
    pub term: Term,
}

/// What the access log says of a gated request: the three `auth` keys.
pub(crate) struct AuthNote<'a> {
    pub log: AuthLog,
    /// The auth upstream's name; `None` for a conflict, which asks nobody.
    pub upstream: Option<&'a str>,
    /// How long the gate took.
    pub ms: u64,
}

/// What `gate` returns: the verdict, and what to log when the request was gated at all.
pub(crate) struct Gated<'a> {
    pub gate: AuthGate,
    pub note: Option<AuthNote<'a>>,
}

/// Judges the request against its `forward_auth` mark. A request with no mark is `Open`,
/// with no note. A marked one is `Allowed` only when its auth service answered a clean
/// 2xx; every other end is an `Answer`: the auth service's 401 or 403 (or the fixed
/// redirect), or anvil's own 503 (empty body, only the decision's `always` response ops).
/// A conflict asks nobody and is a 503.
///
/// `valid` and `scheme` (the client-facing `http` or `https`) are what the question is
/// built from. Dropping the future abandons the question and closes its connection.
/// Nothing here logs a header name or value.
pub(crate) async fn gate<'a>(
    rt: &Arc<Runtime>,
    decision: &'a Decision,
    facts: &RequestFacts<'_>,
    valid: &ValidRequest,
    scheme: &'static str,
) -> Gated<'a> {
    let Some(plan) = &decision.auth else {
        return Gated {
            gate: AuthGate::Open,
            note: None,
        };
    };
    let asked = Instant::now();
    let (gate, log, upstream) = match plan {
        AuthPlan::Conflict => (
            unavailable(Term::Internal, decision, facts),
            AuthLog::Conflict,
            None,
        ),
        AuthPlan::Gate(fa) => {
            let (gate, log) = match ask(rt, fa, decision, facts, valid, scheme).await {
                Ok(Verdict::Allow(allowed)) => (AuthGate::Allowed(allowed), AuthLog::Allowed),
                Ok(Verdict::Deny {
                    status,
                    relay,
                    body,
                }) => {
                    let (parts, log) = deny_parts(fa, status, relay, body, decision, facts);
                    // `deny_parts` answers its own 503 for a status that is no refusal.
                    let term = match log {
                        AuthLog::Denied | AuthLog::Redirected => Term::Ok,
                        AuthLog::Allowed | AuthLog::Error | AuthLog::Conflict => Term::Internal,
                    };
                    let answer = AuthAnswer { parts, term };
                    (AuthGate::Answer(Box::new(answer)), log)
                }
                Ok(Verdict::Bad) => (
                    unavailable(Term::AuthAnswer, decision, facts),
                    AuthLog::Error,
                ),
                Err(term) => (unavailable(term, decision, facts), AuthLog::Error),
            };
            (gate, log, Some(fa.upstream.as_str()))
        }
    };
    Gated {
        gate,
        note: Some(AuthNote {
            log,
            upstream,
            ms: millis(asked.elapsed()),
        }),
    }
}

/// The auth upstream a request is about to be asked of, for the log line of a client that
/// leaves while it is asked: [`gate`]'s own note comes only with the answer. None for an
/// ungated request and for a conflict, which asks nobody.
pub(crate) fn asks(decision: &Decision) -> Option<&str> {
    match &decision.auth {
        Some(AuthPlan::Gate(fa)) => Some(&fa.upstream),
        Some(AuthPlan::Conflict) | None => None,
    }
}

/// anvil's own refusal: 503, an empty body, `Date` and the decision's `always` ops.
fn unavailable(term: Term, decision: &Decision, facts: &RequestFacts<'_>) -> AuthGate {
    let status = StatusCode::SERVICE_UNAVAILABLE;
    AuthGate::Answer(Box::new(AuthAnswer {
        parts: error_parts(status, Some(decision), Some(facts)),
        term,
    }))
}

/// The log term of a question the auth upstream did not take or did not answer. Every
/// such failure is a 503 here, whatever status a proxied request would get for it.
fn refused(e: ProxyError) -> Term {
    proxy_term(e)
}

/// Asks the auth service and reads its whole answer. `Err` is the log term of a 503: the
/// question could not be built or sent, the answer did not come inside `fa.timeout`, or it
/// is not one anvil reads. One deadline covers the client's slot, the connection, the
/// request, the response head and the body.
///
/// The question is built from the client's headers as anvil forwards them, with no rule
/// operation applied (a rule's `set_header` must not become every client's credential),
/// and from the client address the policy resolved, never the peer's.
async fn ask(
    rt: &Arc<Runtime>,
    fa: &ForwardAuth,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    valid: &ValidRequest,
    scheme: &'static str,
) -> Result<Verdict, Term> {
    let deadline = tokio::time::Instant::now() + fa.timeout;
    let forwarded = forwarded_client_headers(facts.headers, valid, decision.client_ip, scheme);
    let request = subrequest(fa, &forwarded, facts, valid).ok_or(Term::Internal)?;
    // The client's slot of the auth upstream's share, held until the answer is read.
    let _slot = client_slot(rt, &fa.upstream, decision, facts).map_err(refused)?;
    // Then the auth upstream's live limit. The ticket is finished at the response head;
    // dropped (a cancelled question), it gives no sample and no signal.
    let ticket = match rt.upstreams.admit(&fa.upstream) {
        Ok(ticket) => ticket,
        Err(e) => {
            if e == ProxyError::Overload {
                log_overload_refusals(&rt.upstreams);
            }
            return Err(refused(e));
        }
    };
    let admitted = Instant::now();
    let sent = timeout_at(
        deadline,
        rt.upstreams.send_once(&fa.upstream, &valid.host, request),
    )
    .await;
    log_tier_change(&rt.upstreams, &fa.upstream);
    // The question has no body, so all of it went out: `body_done` is true.
    let response = match sent {
        Err(_) => {
            classify(Err(ProxyError::Timeout), true).finish(ticket, admitted);
            return Err(Term::UpstreamTimeout);
        }
        Ok(Err(e)) => {
            classify(Err(e), true).finish(ticket, admitted);
            return Err(refused(e));
        }
        Ok(Ok(response)) => response,
    };
    let status = response.status();
    classify(Ok(status), true).finish(ticket, admitted);
    // Every return below drops the response, and with it an unread body's connection.
    if !accepted(status) {
        return Err(Term::AuthAnswer);
    }
    let (parts, body) = response.into_parts();
    if !framed_plainly(&parts.headers) || !ends_as_stated(status, &parts.headers) {
        return Err(Term::AuthAnswer);
    }
    // An answer with both a `Content-Length` and a `Transfer-Encoding` states its end
    // twice (RFC 9112 section 6.3): which one holds depends on who reads it, so it is
    // no verdict. The HTTP client drops the length from the headers; the connection
    // reports that it was there. A response without that report is refused too.
    if parts
        .extensions
        .get::<anvil_proxy::AnswerEnd>()
        .is_none_or(|end| end.stated_twice())
    {
        return Err(Term::AuthAnswer);
    }
    // A declared length over the limit is refused unread.
    let stated = body.size_hint().exact();
    if body.size_hint().lower() > MAX_AUTH_BODY as u64 {
        return Err(Term::AuthAnswer);
    }
    let body = read_fitted(body, stated, deadline).await?;
    Ok(judge(fa, status, parts.headers, Bytes::from(body)))
}

/// `read_body`, with the buffer cut down to the body's length. A body with no stated
/// length is read into a buffer that doubles, so it can hold up to twice what was read,
/// and a refusal page is kept until the client takes it: what is kept must be what the
/// page's length says, since that length is what HTTP/2 reserves room for.
async fn read_fitted<B>(
    body: B,
    stated: Option<u64>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, Term>
where
    B: Body<Data = Bytes>,
{
    let mut buf = read_body(body, stated, deadline).await?;
    buf.shrink_to_fit();
    Ok(buf)
}

/// Reads a whole auth answer body into one buffer, by `deadline`. `stated` is the length
/// the answer declared, if it declared one.
///
/// Each data frame is copied and dropped, so what is held is the buffer and the one frame
/// in hand, never the frames (a body sent a byte at a time would otherwise hold a frame's
/// overhead per byte). The buffer starts at the stated length and never has room for more
/// than `MAX_AUTH_BODY` bytes. A body that passes that limit is refused at the frame that
/// passes it (`AuthAnswer`) and the rest is not read. Trailers are dropped. Past the
/// deadline: `UpstreamTimeout`, also when every frame came at once and carried no data.
/// A body that fails: `UpstreamAbort`.
async fn read_body<B>(
    body: B,
    stated: Option<u64>,
    deadline: tokio::time::Instant,
) -> Result<Vec<u8>, Term>
where
    B: Body<Data = Bytes>,
{
    let room = |want: u64| usize::try_from(want).map_or(MAX_AUTH_BODY, |w| w.min(MAX_AUTH_BODY));
    let mut buf = Vec::new();
    buf.reserve_exact(stated.map_or(0, room));
    let mut body = std::pin::pin!(body);
    loop {
        let frame = match timeout_at(deadline, body.frame()).await {
            Err(_) => return Err(Term::UpstreamTimeout),
            Ok(None) => return Ok(buf),
            Ok(Some(Err(_))) => return Err(Term::UpstreamAbort),
            Ok(Some(Ok(frame))) => frame,
        };
        // Not data: trailers, which are no part of the answer.
        let data = frame.into_data().unwrap_or_default();
        // A frame without data brings the end no nearer, and a body that is always ready
        // with one never makes the wait above look at the clock, nor lets another task run.
        if data.is_empty() {
            if tokio::time::Instant::now() >= deadline {
                return Err(Term::UpstreamTimeout);
            }
            tokio::task::yield_now().await;
            continue;
        }
        let total = buf.len() + data.len();
        if total > MAX_AUTH_BODY {
            return Err(Term::AuthAnswer);
        }
        if total > buf.capacity() {
            // Doubling, as `Vec` grows, but never past the limit.
            let want = total.max(buf.capacity() * 2).min(MAX_AUTH_BODY);
            buf.reserve_exact(want - buf.len());
        }
        buf.extend_from_slice(&data);
    }
}

/// True when the answer says where it ends: it has a `Content-Length` or a
/// `Transfer-Encoding`, or it is a 204, which has no body. An answer with neither ends
/// when the auth connection closes, so a whole one cannot be told from one that was cut:
/// anvil takes no verdict from it.
fn ends_as_stated(status: StatusCode, headers: &HeaderMap) -> bool {
    status == StatusCode::NO_CONTENT
        || headers.contains_key(CONTENT_LENGTH)
        || headers.contains_key(TRANSFER_ENCODING)
}

/// True when the answer has no `Transfer-Encoding`, or exactly one: `chunked`. The HTTP
/// client reads any other coding as a body that runs until the connection closes, so
/// where such an answer ends is the connection's word; anvil takes no verdict from it.
fn framed_plainly(headers: &HeaderMap) -> bool {
    let mut codings = headers.get_all(TRANSFER_ENCODING).iter();
    match (codings.next(), codings.next()) {
        (None, _) => true,
        (Some(only), None) => only.as_bytes().eq_ignore_ascii_case(b"chunked"),
        (Some(_), Some(_)) => false,
    }
}

/// The most bytes of an auth response body anvil reads. A longer one is a bad answer.
pub(crate) const MAX_AUTH_BODY: usize = 65536;
/// The most bytes, names plus values, anvil takes from the headers of one auth answer.
pub(crate) const MAX_AUTH_HEADER_BYTES: usize = 8192;

const X_FORWARDED_METHOD: HeaderName = HeaderName::from_static("x-forwarded-method");
const X_FORWARDED_URI: HeaderName = HeaderName::from_static("x-forwarded-uri");
const X_FORWARDED_HOST: HeaderName = HeaderName::from_static("x-forwarded-host");

/// The subrequest: GET `fa.uri`, an empty body. `forwarded` is the client's headers as
/// anvil forwards them, with no rule header operation applied. `None` when a typed value
/// cannot be a header value (the caller answers 503).
///
/// The headers are every value of each `copy_request` name, then the method, the URI and
/// the host of the typed request, and anvil's own `Connection: close` (the connection
/// carries this one question; the client's `Connection` is never copied). Those five are
/// inserted, never appended, so no copied value of the same name survives beside them.
/// Nothing else is sent. Copied values and the client's URI (its query can hold a token)
/// are marked sensitive.
fn subrequest(
    fa: &ForwardAuth,
    forwarded: &HeaderMap,
    facts: &RequestFacts<'_>,
    valid: &ValidRequest,
) -> Option<Request<ProxyBody>> {
    let mut headers = HeaderMap::new();
    for name in &fa.copy_request {
        for value in forwarded.get_all(name) {
            headers.append(name.clone(), sensitive(value));
        }
    }
    let method = HeaderValue::from_str(facts.method.as_str()).ok()?;
    let mut uri = String::from(valid.path.raw());
    if let Some(query) = &valid.query {
        uri.push('?');
        uri.push_str(query);
    }
    let uri = sensitive(&HeaderValue::from_str(&uri).ok()?);
    headers.insert(X_FORWARDED_METHOD, method);
    headers.insert(X_FORWARDED_URI, uri);
    headers.insert(X_FORWARDED_HOST, valid.host_header.clone());
    headers.insert(HOST, valid.host_header.clone());
    // The auth service closes first where it can, so the closed connection does not
    // wait out its time on anvil's side.
    headers.insert(CONNECTION, HeaderValue::from_static("close"));

    let mut req = Request::new(Empty::<Bytes>::new().map_err(Into::into).boxed());
    *req.method_mut() = Method::GET;
    *req.uri_mut() = fa.uri.clone();
    *req.headers_mut() = headers;
    Some(req)
}

/// A copy that `Debug` prints as `Sensitive` and HTTP/2 never indexes.
fn sensitive(value: &HeaderValue) -> HeaderValue {
    let mut value = value.clone();
    value.set_sensitive(true);
    value
}

/// The headers an allowed request carries to the app. `Debug` prints the names only.
pub(crate) struct Allowed {
    /// Every `copy_response` name, whether or not the auth answer had it.
    names: Vec<HeaderName>,
    /// What the auth answer stated: at most one value for a name.
    set: Vec<(HeaderName, HeaderValue)>,
}

impl Allowed {
    /// Removes every header a `copy_response` name covers, then sets what the auth
    /// service stated, by `insert`: no name reaches the app with two values. A name the
    /// auth answer lacked therefore reaches the app absent, whatever the client or a rule
    /// put there. `_` in a header's name counts as `-`: `X_User` and `X-User` are one name
    /// to a CGI-style app.
    pub(crate) fn apply(&self, headers: &mut HeaderMap) {
        let covered: Vec<HeaderName> = headers
            .keys()
            .filter(|name| self.covers(name))
            .cloned()
            .collect();
        for name in covered {
            headers.remove(name);
        }
        for (name, value) in &self.set {
            headers.insert(name.clone(), value.clone());
        }
    }

    /// True when `name`, with `_` read as `-`, is one of the listed names.
    fn covers(&self, name: &HeaderName) -> bool {
        let fold = |b: u8| if b == b'_' { b'-' } else { b };
        self.names.iter().any(|listed| {
            let (listed, name) = (listed.as_str().as_bytes(), name.as_str().as_bytes());
            listed.len() == name.len() && listed.iter().zip(name).all(|(l, n)| *l == fold(*n))
        })
    }

    /// Values as given, not marked sensitive: a test of `Debug` then tests `Debug`.
    #[cfg(test)]
    pub(crate) fn for_tests(names: &[&str], set: &[(&str, &str)]) -> Allowed {
        let name = |n: &str| HeaderName::from_bytes(n.as_bytes()).expect("a header name");
        Allowed {
            names: names.iter().map(|n| name(n)).collect(),
            set: set
                .iter()
                .map(|(n, v)| (name(n), HeaderValue::from_str(v).expect("a header value")))
                .collect(),
        }
    }
}

impl fmt::Debug for Allowed {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let set: Vec<&HeaderName> = self.set.iter().map(|(name, _)| name).collect();
        f.debug_struct("Allowed")
            .field("names", &self.names)
            .field("set", &set)
            .finish()
    }
}

/// What an auth answer means. `Debug` prints no header value and no body.
enum Verdict {
    Allow(Allowed),
    /// The auth service's refusal: its status, the three kinds of header a client may be
    /// sent, and its whole body.
    Deny {
        status: StatusCode,
        relay: HeaderMap,
        body: Bytes,
    },
    /// Not an answer anvil vouches for: 503, term `auth_answer`.
    Bad,
}

impl fmt::Debug for Verdict {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Verdict::Allow(allowed) => f.debug_tuple("Allow").field(allowed).finish(),
            Verdict::Deny {
                status,
                relay,
                body,
            } => f
                .debug_struct("Deny")
                .field("status", status)
                .field("relay", &relay.keys().collect::<Vec<_>>())
                .field("body_len", &body.len())
                .finish(),
            Verdict::Bad => f.write_str("Bad"),
        }
    }
}

/// The statuses the gate takes as a verdict: 2xx, 401 and 403. Every other is a 503.
fn accepted(status: StatusCode) -> bool {
    status.is_success() || status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN
}

/// Judges a whole auth answer. The caller has checked `status` with `accepted` and read
/// `body` to its end within `MAX_AUTH_BODY`; an answer that breaks either is `Bad` here
/// too, so a caller's mistake refuses the request. Only a 2xx is ever `Allow`.
///
/// The hop-by-hop fields go first: a header the auth answer names in its own `Connection`
/// field is not part of the answer. One thing is read before they go: a refusal's
/// `Content-Encoding`. Its body is coded whether or not `Connection` names the header, and
/// anvil relays no coding header, so such a refusal is bad.
fn judge(fa: &ForwardAuth, status: StatusCode, mut headers: HeaderMap, body: Bytes) -> Verdict {
    let coded = headers.contains_key(CONTENT_ENCODING);
    strip_hop_by_hop(&mut headers);
    if body.len() > MAX_AUTH_BODY {
        return Verdict::Bad;
    }
    if status.is_success() {
        allow(fa, &headers)
    } else if status == StatusCode::UNAUTHORIZED || status == StatusCode::FORBIDDEN {
        if coded {
            return Verdict::Bad;
        }
        deny(status, &headers, body)
    } else {
        Verdict::Bad
    }
}

/// A 2xx: of the answer's headers only the `copy_response` names are read, one value
/// each. Two values of one name are two identities, so the answer is bad.
fn allow(fa: &ForwardAuth, headers: &HeaderMap) -> Verdict {
    let mut set = Vec::new();
    let mut bytes = 0usize;
    for name in &fa.copy_response {
        let mut values = headers.get_all(name).iter();
        let Some(value) = values.next() else {
            continue;
        };
        if values.next().is_some() {
            return Verdict::Bad;
        }
        bytes += name.as_str().len() + value.len();
        if bytes > MAX_AUTH_HEADER_BYTES {
            return Verdict::Bad;
        }
        set.push((name.clone(), sensitive(value)));
    }
    Verdict::Allow(Allowed {
        names: fa.copy_response.clone(),
        set,
    })
}

/// A 401 or 403: the challenge, the cookies and the first type of the body are kept for
/// the client. `judge` has already refused a coded body.
fn deny(status: StatusCode, headers: &HeaderMap, body: Bytes) -> Verdict {
    let mut relay = HeaderMap::new();
    let mut bytes = 0usize;
    let mut take = |name: HeaderName, value: &HeaderValue, value_out: HeaderValue| {
        bytes += name.as_str().len() + value.len();
        relay.append(name, value_out);
        bytes <= MAX_AUTH_HEADER_BYTES
    };
    for name in [WWW_AUTHENTICATE, SET_COOKIE] {
        for value in headers.get_all(&name) {
            if !take(name.clone(), value, sensitive(value)) {
                return Verdict::Bad;
            }
        }
    }
    if let Some(value) = headers.get(CONTENT_TYPE)
        && !take(CONTENT_TYPE, value, value.clone())
    {
        return Verdict::Bad;
    }
    Verdict::Deny {
        status,
        relay,
        body,
    }
}

/// The client's answer to a `Deny` verdict, and what the log says of it.
///
/// Both forms start from `error_parts`: `Date` and only the decision's `always` set-header
/// ops, so a rule's `del_header` or `replace_header` never runs on the auth service's
/// cookie. What the gate states is inserted after them and wins over an `always` op of the
/// same name. `Respond` sends the auth service's status, relayed headers and body, never
/// cached and never without a type. `Redirect` sends a 302 to the configured target and
/// nothing of the auth answer.
///
/// Only a 401 or a 403 is a refusal. Any other status is a caller's mistake and is
/// answered 503 with nothing of the auth answer, never relayed and never redirected.
fn deny_parts(
    fa: &ForwardAuth,
    status: StatusCode,
    relay: HeaderMap,
    body: Bytes,
    decision: &Decision,
    facts: &RequestFacts<'_>,
) -> (LocalParts, AuthLog) {
    if status != StatusCode::UNAUTHORIZED && status != StatusCode::FORBIDDEN {
        let parts = error_parts(StatusCode::SERVICE_UNAVAILABLE, Some(decision), Some(facts));
        return (parts, AuthLog::Error);
    }
    let no_store = HeaderValue::from_static("no-store");
    match &fa.on_deny {
        AuthDeny::Respond => {
            let mut parts = error_parts(status, Some(decision), Some(facts));
            let mut typed = false;
            for (name, value) in &relay {
                if name == CONTENT_TYPE {
                    typed = true;
                    parts.headers.insert(CONTENT_TYPE, value.clone());
                } else {
                    parts.headers.append(name.clone(), value.clone());
                }
            }
            if !typed && !body.is_empty() {
                let octets = HeaderValue::from_static("application/octet-stream");
                parts.headers.insert(CONTENT_TYPE, octets);
            }
            parts.headers.insert(CACHE_CONTROL, no_store);
            parts.body = body;
            parts.outcome = OutcomeKind::Deny;
            (parts, AuthLog::Denied)
        }
        AuthDeny::Redirect(target) => {
            let mut parts = error_parts(StatusCode::FOUND, Some(decision), Some(facts));
            parts.headers.insert(LOCATION, target.clone());
            parts.headers.insert(CACHE_CONTROL, no_store);
            parts.outcome = OutcomeKind::Redirect;
            (parts, AuthLog::Redirected)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime::ReloadHandle;
    use anvil_policy::{
        DEFAULT_FORWARD_AUTH_TIMEOUT, Host, NoCounters, NormalizedPath, Outcome, Policy,
        ResponseOp, Template,
    };

    /// A runtime with the upstreams `app` and `auth`. Nothing listens on either port. The
    /// handle is kept so the runtime stays whole.
    fn rig() -> (ReloadHandle, Arc<Runtime>) {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("anvil.toml");
        std::fs::write(
            &path,
            "[upstreams.app]\nservers = [\"127.0.0.1:9\"]\n\
             [upstreams.auth]\nservers = [\"127.0.0.1:9\"]\n\
             [sites.s]\nupstream = \"app\"\n\
             [[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"s\"\n",
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        let handle = ReloadHandle::new(&loaded, Policy::compile(&loaded).unwrap(), None).unwrap();
        let rt = handle.runtime().load_full();
        (handle, rt)
    }

    /// A proxied request with one `always` response op and two that an error answer must
    /// not apply.
    fn decision(auth: Option<AuthPlan>) -> Decision {
        let set = |name: &'static str, value: &str, always| ResponseOp::Set {
            name: HeaderName::from_static(name),
            value: Template::parse(value).unwrap(),
            always,
        };
        Decision {
            outcome: Outcome::Proxy {
                site: "s".into(),
                upstream: "app".into(),
            },
            payment: None,
            auth,
            client_ip: "203.0.113.9".parse().unwrap(),
            request_ops: vec![],
            response_ops: vec![
                set("x-always", "yes", true),
                set("x-sometimes", "no", false),
                ResponseOp::Del(HeaderName::from_static("date")),
            ],
            tracks: vec![],
            limited: None,
            ambiguous_path: false,
            real_ip_header: false,
        }
    }

    fn plan() -> AuthPlan {
        AuthPlan::Gate(Arc::new(ForwardAuth {
            upstream: "auth".into(),
            uri: "/verify".parse().unwrap(),
            copy_request: vec![],
            copy_response: vec![],
            on_deny: AuthDeny::Respond,
            timeout: DEFAULT_FORWARD_AUTH_TIMEOUT,
        }))
    }

    /// Runs the gate for a GET of `/` on `a.test`: the answer if there was one, and the
    /// note's `log` and upstream.
    async fn run(decision: &Decision) -> (AuthGate, Option<(AuthLog, Option<String>)>) {
        let (_handle, rt) = rig();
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
        let valid = ValidRequest {
            host: host.clone(),
            host_header: HeaderValue::from_static("a.test"),
            path: path.clone(),
            query: None,
        };
        let Gated { gate, note } = gate(&rt, decision, &facts, &valid, "http").await;
        let note = note.map(|n| (n.log, n.upstream.map(str::to_owned)));
        (gate, note)
    }

    /// The whole of anvil's own refusal: 503, an error outcome, no body, `Date`, and of
    /// the decision's response ops only the `always` one.
    fn assert_closed(answer: &AuthAnswer) {
        let parts = &answer.parts;
        assert_eq!(parts.status, StatusCode::SERVICE_UNAVAILABLE);
        assert_eq!(parts.outcome, OutcomeKind::Error);
        assert!(parts.body.is_empty(), "{:?}", parts.body);
        assert_eq!(parts.headers.get("x-always").unwrap(), "yes");
        assert!(!parts.headers.contains_key("x-sometimes"));
        assert!(parts.headers.contains_key("date"));
        assert_eq!(parts.headers.len(), 2, "{:?}", parts.headers);
    }

    /// Regression caught: a request no `forward_auth` rule marked is answered by the gate,
    /// or is logged as gated.
    #[tokio::test]
    async fn no_mark_is_open() {
        let (gate, note) = run(&decision(None)).await;
        assert!(matches!(gate, AuthGate::Open));
        assert!(note.is_none());
    }

    /// [S] Regression caught: a marked request passes the gate when its auth service
    /// cannot be reached, and reaches the app unauthenticated.
    #[tokio::test]
    async fn an_unreachable_auth_service_is_503() {
        let (gate, note) = run(&decision(Some(plan()))).await;
        let AuthGate::Answer(answer) = gate else {
            panic!("a marked request passed a gate that got no answer");
        };
        assert_closed(&answer);
        assert_eq!(answer.term, Term::UpstreamConnect);
        assert_eq!(note, Some((AuthLog::Error, Some("auth".to_owned()))));
    }

    /// [S] Regression caught: a request two different `forward_auth` actions marked is
    /// let through, or is judged by one of them.
    #[tokio::test]
    async fn a_conflict_is_503() {
        let (gate, note) = run(&decision(Some(AuthPlan::Conflict))).await;
        let AuthGate::Answer(answer) = gate else {
            panic!("a conflict passed the gate");
        };
        assert_closed(&answer);
        assert_eq!(answer.term, Term::Internal);
        assert_eq!(note, Some((AuthLog::Conflict, None)));
    }

    /// [S] Regression caught: a way the auth upstream can fail to take or answer the
    /// question is not refused, or is logged under another failure's term. The match has
    /// no wildcard: a new `ProxyError` does not compile until it is listed here. This is
    /// also the only test of `Overload`, which is not practical to force end to end.
    #[test]
    fn every_proxy_error_is_a_503() {
        let all = [
            ProxyError::Connect,
            ProxyError::Timeout,
            ProxyError::Protocol,
            ProxyError::NoServer,
            ProxyError::Limit,
            ProxyError::ClientLimit,
            ProxyError::Overload,
        ];
        let mut listed = 0;
        for e in all {
            let term = match e {
                ProxyError::Connect => Term::UpstreamConnect,
                ProxyError::Timeout => Term::UpstreamTimeout,
                ProxyError::Protocol => Term::UpstreamAbort,
                ProxyError::NoServer => Term::NoServer,
                ProxyError::Limit => Term::UpstreamLimit,
                ProxyError::ClientLimit => Term::UpstreamClientLimit,
                ProxyError::Overload => Term::UpstreamOverload,
            };
            listed += 1;
            assert_eq!(refused(e), term, "{e:?}");
            assert_eq!(refused(e), proxy_term(e), "{e:?}");
            // The gate's answer for it: 503, whatever a proxied request would get.
            let decision = decision(Some(plan()));
            let valid = valid("a.test", "/", None);
            let raw = HeaderMap::new();
            let facts = facts(&Method::GET, &valid, &raw);
            let AuthGate::Answer(answer) = unavailable(refused(e), &decision, &facts) else {
                panic!("{e:?} passed the gate");
            };
            assert_closed(&answer);
            assert_eq!(answer.term, term, "{e:?}");
        }
        assert_eq!(listed, 7);
    }

    /// Regression caught: an answer with a `Transfer-Encoding` other than one `chunked` is
    /// read as a verdict.
    #[test]
    fn only_chunked_is_a_plain_framing() {
        let with = |values: &[&str]| {
            let mut map = HeaderMap::new();
            for v in values {
                map.append(TRANSFER_ENCODING, HeaderValue::from_str(v).unwrap());
            }
            framed_plainly(&map)
        };
        assert!(with(&[]));
        assert!(with(&["chunked"]));
        assert!(with(&["Chunked"]));
        for bad in [
            &["gzip"][..],
            &["gzip, chunked"],
            &["chunked, gzip"],
            &["chunked, chunked"],
            &["chunked", "chunked"],
            &["identity"],
            &[""],
            &["chunked "],
        ] {
            assert!(!with(bad), "{bad:?}");
        }
    }

    /// A body that yields scripted frames.
    struct Frames(std::collections::VecDeque<Result<http_body::Frame<Bytes>, &'static str>>);

    impl Body for Frames {
        type Data = Bytes;
        type Error = anvil_proxy::BoxError;

        fn poll_frame(
            mut self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Ready(self.0.pop_front().map(|f| f.map_err(Into::into)))
        }
    }

    fn data(bytes: &'static [u8]) -> Result<http_body::Frame<Bytes>, &'static str> {
        Ok(http_body::Frame::data(Bytes::from_static(bytes)))
    }

    async fn read(
        frames: Vec<Result<http_body::Frame<Bytes>, &'static str>>,
        stated: Option<u64>,
    ) -> Result<Vec<u8>, Term> {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        read_body(Frames(frames.into()), stated, deadline).await
    }

    /// [S] Regression caught: the body read keeps every frame it was given (65536
    /// one-byte frames held megabytes), or its one buffer grows past the limit. Whatever
    /// the frames and whatever length was stated, the buffer never holds more than
    /// `MAX_AUTH_BODY` bytes of capacity.
    #[tokio::test]
    async fn body_is_read_into_one_buffer_no_larger_than_the_limit() {
        let ones = || -> Vec<_> { (0..MAX_AUTH_BODY).map(|_| data(b"x")).collect() };
        // At the limit, one byte a frame, with no length stated: the growth case.
        let body = read(ones(), None).await.unwrap();
        assert_eq!(body.len(), MAX_AUTH_BODY);
        assert!(body.iter().all(|b| *b == b'x'));
        assert_eq!(body.capacity(), MAX_AUTH_BODY);
        // A stated length is the whole allocation.
        let body = read(vec![data(b"abc"), data(b"de")], Some(5))
            .await
            .unwrap();
        assert_eq!(body, b"abcde");
        assert_eq!(body.capacity(), 5);
        // A stated length over the limit, or one that is wrong, never sizes the buffer
        // past the limit.
        let body = read(vec![data(b"abc")], Some(u64::MAX)).await.unwrap();
        assert_eq!(body, b"abc");
        assert_eq!(body.capacity(), MAX_AUTH_BODY);
        let body = read(vec![], None).await.unwrap();
        assert!(body.is_empty());
        assert_eq!(body.capacity(), 0);
        // One byte over: refused at the frame that passes the limit, the rest unread.
        let mut over = ones();
        over.push(data(b"y"));
        over.push(Err("never polled"));
        assert_eq!(read(over, None).await, Err(Term::AuthAnswer));
        static BIG: [u8; MAX_AUTH_BODY + 1] = [0; MAX_AUTH_BODY + 1];
        assert_eq!(read(vec![data(&BIG)], None).await, Err(Term::AuthAnswer));
    }

    /// [S] Regression caught: a refusal page read without a stated length keeps the
    /// spare room its buffer grew by, up to twice the page, while HTTP/2 reserves only the
    /// page's length for it: clients that take nothing then make anvil hold more than
    /// `h2_handler_room`.
    #[tokio::test]
    async fn a_body_that_is_kept_holds_no_more_than_its_length() {
        let deadline = || tokio::time::Instant::now() + std::time::Duration::from_secs(5);
        // One byte past a doubling: the buffer that read it has room for the limit.
        let len = MAX_AUTH_BODY / 2 + 1;
        let ones = || -> Vec<_> { (0..len).map(|_| data(b"x")).collect() };
        let grown = read(ones(), None).await.unwrap();
        assert_eq!(grown.capacity(), MAX_AUTH_BODY);
        let kept = read_fitted(Frames(ones().into()), None, deadline())
            .await
            .unwrap();
        assert_eq!(kept.len(), len);
        assert_eq!(kept.capacity(), len);
        assert!(kept.iter().all(|b| *b == b'x'));
        // A stated length that the body falls short of is not kept either.
        let frames = Frames(vec![data(b"abc")].into());
        let kept = read_fitted(frames, Some(u64::MAX), deadline())
            .await
            .unwrap();
        assert_eq!(kept, b"abc");
        assert_eq!(kept.capacity(), 3);
        // A failure is still a failure.
        let cut = Frames(vec![data(b"ab"), Err("cut")].into());
        let got = read_fitted(cut, None, deadline()).await;
        assert_eq!(got, Err(Term::UpstreamAbort));
    }

    /// Regression caught: trailers are kept or end the read early, or a failed body is
    /// taken as a whole one.
    #[tokio::test]
    async fn body_read_ignores_trailers_and_fails_on_an_error() {
        let mut trailers = HeaderMap::new();
        trailers.insert("x-user", HeaderValue::from_static("root"));
        let frames = vec![
            data(b"ab"),
            Ok(http_body::Frame::trailers(trailers)),
            data(b"cd"),
        ];
        assert_eq!(read(frames, None).await.unwrap(), b"abcd");
        let cut = vec![data(b"ab"), Err("cut")];
        assert_eq!(read(cut, None).await, Err(Term::UpstreamAbort));
    }

    /// Regression caught: a body that never ends holds the request past the deadline.
    #[tokio::test]
    async fn body_read_stops_at_the_deadline() {
        let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
        let got = read_body(Stalled, None, deadline).await;
        assert_eq!(got, Err(Term::UpstreamTimeout));
    }

    /// A body whose next frame never comes.
    struct Stalled;

    impl Body for Stalled {
        type Data = Bytes;
        type Error = anvil_proxy::BoxError;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Pending
        }
    }

    /// Regression caught: a body that is always ready with a frame that carries no data
    /// is read forever: the deadline is only looked at while a frame is awaited, and such
    /// a body never makes the read wait.
    #[tokio::test]
    async fn body_read_stops_at_the_deadline_on_endless_empty_frames() {
        for frame in [Endless::EmptyData, Endless::Trailers] {
            let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(100);
            let got = read_body(frame, None, deadline).await;
            assert_eq!(got, Err(Term::UpstreamTimeout), "{frame:?}");
        }
    }

    /// A body that always has one more frame without data, and never ends.
    #[derive(Debug, Clone, Copy)]
    enum Endless {
        EmptyData,
        Trailers,
    }

    impl Body for Endless {
        type Data = Bytes;
        type Error = anvil_proxy::BoxError;

        fn poll_frame(
            self: std::pin::Pin<&mut Self>,
            _: &mut std::task::Context<'_>,
        ) -> std::task::Poll<Option<Result<http_body::Frame<Bytes>, Self::Error>>> {
            std::task::Poll::Ready(Some(Ok(match *self {
                Endless::EmptyData => http_body::Frame::data(Bytes::new()),
                Endless::Trailers => http_body::Frame::trailers(HeaderMap::new()),
            })))
        }
    }

    /// Regression caught: an answer with no stated end is read as a whole one, or a
    /// normal answer is taken for one.
    #[test]
    fn an_end_is_stated_by_a_length_a_coding_or_a_204() {
        let with = |status: u16, pairs: &[(&str, &str)]| {
            ends_as_stated(StatusCode::from_u16(status).unwrap(), &headers(pairs))
        };
        assert!(with(200, &[("content-length", "0")]));
        assert!(with(401, &[("content-length", "7")]));
        assert!(with(200, &[("transfer-encoding", "chunked")]));
        assert!(with(204, &[]));
        for status in [200, 201, 205, 401, 403] {
            assert!(!with(status, &[]), "{status}");
            assert!(!with(status, &[("connection", "close")]), "{status}");
        }
    }

    // The pure parts: the question, the judgment and the refusal.

    const SECRET: &str = "s3cr3t-value";

    fn names(list: &[&str]) -> Vec<HeaderName> {
        list.iter()
            .map(|n| HeaderName::from_bytes(n.as_bytes()).unwrap())
            .collect()
    }

    /// Built by hand, so a test can list a name the compiler would refuse.
    fn fa(copy_request: &[&str], copy_response: &[&str], on_deny: AuthDeny) -> ForwardAuth {
        ForwardAuth {
            upstream: "auth".into(),
            uri: "/verify".parse().unwrap(),
            copy_request: names(copy_request),
            copy_response: names(copy_response),
            on_deny,
            timeout: DEFAULT_FORWARD_AUTH_TIMEOUT,
        }
    }

    /// Every pair appended, so a name given twice has two values.
    fn headers(pairs: &[(&str, &str)]) -> HeaderMap {
        let mut map = HeaderMap::new();
        for (name, value) in pairs {
            map.append(
                HeaderName::from_bytes(name.as_bytes()).unwrap(),
                HeaderValue::from_str(value).unwrap(),
            );
        }
        map
    }

    fn valid(host: &str, path: &str, query: Option<&str>) -> ValidRequest {
        ValidRequest {
            host: Host::parse(host).unwrap(),
            host_header: HeaderValue::from_str(host).unwrap(),
            path: NormalizedPath::parse(path).unwrap(),
            query: query.map(str::to_owned),
        }
    }

    fn facts<'a>(
        method: &'a Method,
        valid: &'a ValidRequest,
        headers: &'a HeaderMap,
    ) -> RequestFacts<'a> {
        RequestFacts {
            method,
            host: &valid.host,
            path: &valid.path,
            query: valid.query.as_deref(),
            headers,
            peer_ip: "203.0.113.9".parse().unwrap(),
        }
    }

    /// The subrequest for `method` on `a.test/p?q=1` with these forwarded headers.
    fn ask(fa: &ForwardAuth, method: Method, forwarded: &HeaderMap) -> http::Request<ProxyBody> {
        let valid = valid("a.test", "/p", Some("q=1"));
        let raw = HeaderMap::new();
        subrequest(fa, forwarded, &facts(&method, &valid, &raw), &valid).unwrap()
    }

    /// Every value of `name`, as text.
    fn all(map: &HeaderMap, name: &str) -> Vec<String> {
        map.get_all(name)
            .iter()
            .map(|v| String::from_utf8(v.as_bytes().to_vec()).unwrap())
            .collect()
    }

    /// The header names of `map`, sorted, once each.
    fn keys(map: &HeaderMap) -> Vec<&str> {
        let mut keys: Vec<&str> = map.keys().map(HeaderName::as_str).collect();
        keys.sort_unstable();
        keys
    }

    fn allow(verdict: Verdict) -> Allowed {
        match verdict {
            Verdict::Allow(allowed) => allowed,
            other => panic!("not an allow: {other:?}"),
        }
    }

    fn deny(verdict: Verdict) -> (StatusCode, HeaderMap, Bytes) {
        match verdict {
            Verdict::Deny {
                status,
                relay,
                body,
            } => (status, relay, body),
            other => panic!("not a deny: {other:?}"),
        }
    }

    /// A proxied request with no response op.
    fn plain_decision() -> Decision {
        Decision {
            response_ops: vec![],
            ..decision(None)
        }
    }

    /// `deny_parts` for a GET of `host` `path` `query`.
    fn refuse(
        fa: &ForwardAuth,
        verdict: Verdict,
        decision: &Decision,
        (host, path, query): (&str, &str, Option<&str>),
    ) -> (LocalParts, AuthLog) {
        let (status, relay, body) = deny(verdict);
        let valid = valid(host, path, query);
        let raw = HeaderMap::new();
        deny_parts(
            fa,
            status,
            relay,
            body,
            decision,
            &facts(&Method::GET, &valid, &raw),
        )
    }

    const HERE: (&str, &str, Option<&str>) = ("a.test", "/p", Some("q=1"));

    /// Regression caught: the auth service is asked with the client's method or body, or
    /// at a path the request chose, or with a header anvil did not mean to send.
    #[test]
    fn subrequest_is_a_bodyless_get_of_the_fixed_uri() {
        let forwarded = headers(&[
            ("user-agent", "curl"),
            ("content-length", "12"),
            ("connection", "close"),
        ]);
        let req = ask(&fa(&[], &[], AuthDeny::Respond), Method::POST, &forwarded);
        assert_eq!(req.method(), Method::GET);
        assert_eq!(req.uri(), "/verify");
        assert!(req.body().is_end_stream());
        assert_eq!(req.body().size_hint().exact(), Some(0));
        assert_eq!(
            keys(req.headers()),
            [
                "connection",
                "host",
                "x-forwarded-host",
                "x-forwarded-method",
                "x-forwarded-uri"
            ]
        );
        assert_eq!(req.headers().len(), 5, "{:?}", req.headers());
        assert_eq!(all(req.headers(), "connection"), ["close"]);
        assert_eq!(req.headers()["x-forwarded-method"], "POST");
        assert_eq!(req.headers()["x-forwarded-uri"], "/p?q=1");
        assert_eq!(req.headers()["x-forwarded-host"], "a.test");
        assert_eq!(req.headers()["host"], "a.test");
    }

    /// [S] Regression caught: a client header the operator did not list reaches the auth
    /// service, or a listed one loses a value.
    #[test]
    fn subrequest_copies_only_listed_names() {
        let forwarded = headers(&[
            ("cookie", "a=1"),
            ("cookie", "b=2"),
            ("authorization", "Bearer t"),
            ("x-other", "leak"),
        ]);
        let fa = fa(&["cookie", "authorization"], &[], AuthDeny::Respond);
        let req = ask(&fa, Method::GET, &forwarded);
        assert_eq!(all(req.headers(), "cookie"), ["a=1", "b=2"]);
        assert_eq!(all(req.headers(), "authorization"), ["Bearer t"]);
        assert!(!req.headers().contains_key("x-other"));
        assert_eq!(req.headers().len(), 8, "{:?}", req.headers());
    }

    /// [S] Regression caught: a client states the method, URI or host the auth service
    /// judges, by sending the header anvil sets from the typed request.
    #[test]
    fn forwarded_method_uri_host_are_typed() {
        let typed = [
            "x-forwarded-method",
            "x-forwarded-uri",
            "x-forwarded-host",
            "host",
        ];
        let forwarded = headers(&[
            ("x-forwarded-method", "DELETE"),
            ("x-forwarded-uri", "/admin"),
            ("x-forwarded-host", "evil.example.test"),
            ("host", "evil.example.test"),
        ]);
        let req = ask(&fa(&typed, &[], AuthDeny::Respond), Method::GET, &forwarded);
        assert_eq!(all(req.headers(), "x-forwarded-method"), ["GET"]);
        assert_eq!(all(req.headers(), "x-forwarded-uri"), ["/p?q=1"]);
        assert_eq!(all(req.headers(), "x-forwarded-host"), ["a.test"]);
        assert_eq!(all(req.headers(), "host"), ["a.test"]);
        assert_eq!(req.headers().len(), 5, "{:?}", req.headers());
    }

    /// Regression caught: the auth service judges a path without its query, a query is
    /// invented where there was none, or a fragment reaches either URI.
    #[test]
    fn subrequest_uri_keeps_the_query_and_no_fragment() {
        let fixed = ForwardAuth {
            uri: "/verify?realm=a#top".parse().unwrap(),
            ..fa(&[], &[], AuthDeny::Respond)
        };
        let raw = HeaderMap::new();
        let none = HeaderMap::new();

        // As the drivers build it: the query of a parsed target, which has no fragment.
        let target: http::Uri = "/p/a%20b?q=1&r=%2F#frag".parse().unwrap();
        let with = valid("a.test", target.path(), target.query());
        let req = subrequest(&fixed, &none, &facts(&Method::GET, &with, &raw), &with).unwrap();
        assert_eq!(req.uri(), "/verify?realm=a");
        assert_eq!(req.headers()["x-forwarded-uri"], "/p/a%20b?q=1&r=%2F");

        let without = valid("a.test", "/p", None);
        let req = subrequest(
            &fixed,
            &none,
            &facts(&Method::GET, &without, &raw),
            &without,
        )
        .unwrap();
        assert_eq!(req.headers()["x-forwarded-uri"], "/p");

        // An empty query is still a query.
        let empty = valid("a.test", "/p", Some(""));
        let req = subrequest(&fixed, &none, &facts(&Method::GET, &empty, &raw), &empty).unwrap();
        assert_eq!(req.headers()["x-forwarded-uri"], "/p?");
    }

    /// Regression caught: a typed value that cannot be a header value is sent cut or
    /// altered instead of the request being refused.
    #[test]
    fn subrequest_refuses_a_value_that_is_no_header_value() {
        let bad = valid(
            "a.test",
            "/p",
            Some("a\nx-forwarded-host: evil.example.test"),
        );
        let raw = HeaderMap::new();
        let fa = fa(&[], &[], AuthDeny::Respond);
        assert!(subrequest(&fa, &raw, &facts(&Method::GET, &bad, &raw), &bad).is_none());
    }

    /// [S] Regression caught: a client's own value of a header only the auth service may
    /// set reaches the app, beside the auth value or because the auth service sent none.
    #[test]
    fn apply_removes_every_listed_name_then_sets() {
        let mut h = headers(&[
            ("x-user", "mallory"),
            ("accept", "*/*"),
            ("x-user", "mallory2"),
            ("x-email", "m@example.test"),
        ]);
        Allowed::for_tests(&["x-user", "x-email"], &[("x-user", "alice")]).apply(&mut h);
        assert_eq!(all(&h, "x-user"), ["alice"]);
        assert!(!h.contains_key("x-email"));
        assert_eq!(all(&h, "accept"), ["*/*"]);
        assert_eq!(h.len(), 2, "{h:?}");
    }

    /// [S] Regression caught: `X_User` from the client reaches a handler or a CGI-style
    /// app, which reads it as the `X-User` the auth service did not set.
    #[test]
    fn apply_folds_underscores() {
        let mut h = HeaderMap::new();
        h.append("x_user", HeaderValue::from_static("mallory"));
        // `X_USER` parses to the same name as `x_user`: a second value of it, not a
        // second name.
        h.append(
            HeaderName::from_bytes(b"X_USER").unwrap(),
            HeaderValue::from_static("mallory2"),
        );
        h.append("x_long-name", HeaderValue::from_static("mallory3"));
        h.append("x-long_name", HeaderValue::from_static("mallory4"));
        h.append("x_users", HeaderValue::from_static("kept"));
        h.append("xuser", HeaderValue::from_static("kept"));
        Allowed::for_tests(&["x-user", "x-long-name"], &[("x-user", "alice")]).apply(&mut h);
        assert_eq!(all(&h, "x-user"), ["alice"]);
        assert_eq!(keys(&h), ["x-user", "x_users", "xuser"]);
    }

    /// [S] Regression caught: a header the operator did not list is taken from the auth
    /// answer and reaches the app as if the auth service vouched for it.
    #[test]
    fn judge_takes_only_listed_headers() {
        let answer = headers(&[
            ("x-user", "alice"),
            ("x-admin", "1"),
            ("x-forwarded-for", "10.0.0.1"),
        ]);
        let fa = fa(&[], &["x-user", "x-email"], AuthDeny::Respond);
        let allowed = allow(judge(&fa, StatusCode::OK, answer, Bytes::new()));
        assert_eq!(allowed.names, names(&["x-user", "x-email"]));
        assert_eq!(allowed.set.len(), 1);
        assert_eq!(allowed.set[0].0, "x-user");
        assert_eq!(allowed.set[0].1, "alice");
        assert!(allowed.set[0].1.is_sensitive());

        // And on the request: the unlisted names never arrive, the absent one is removed.
        let mut h = headers(&[("x-email", "m@example.test")]);
        allowed.apply(&mut h);
        assert_eq!(keys(&h), ["x-user"]);
    }

    /// [S] Regression caught: an answer with two values of a listed header is allowed,
    /// and the app picks the identity the auth service did not mean (R3).
    #[test]
    fn judge_refuses_a_duplicated_listed_header() {
        let answer = headers(&[("x-user", "alice"), ("x-user", "root")]);
        let fa = fa(&[], &["x-user"], AuthDeny::Respond);
        assert!(matches!(
            judge(&fa, StatusCode::OK, answer, Bytes::new()),
            Verdict::Bad
        ));
        // An unlisted header may repeat.
        let answer = headers(&[("x-user", "alice"), ("via", "a"), ("via", "b")]);
        allow(judge(&fa, StatusCode::NO_CONTENT, answer, Bytes::new()));
    }

    /// [S] Regression caught: a header the auth answer declared hop-by-hop in its own
    /// `Connection` field is taken as part of the answer.
    #[test]
    fn judge_ignores_a_listed_header_named_in_connection() {
        let fa = fa(&[], &["x-user"], AuthDeny::Respond);
        let answer = headers(&[("connection", "X-User"), ("x-user", "alice")]);
        let allowed = allow(judge(&fa, StatusCode::OK, answer, Bytes::new()));
        assert!(allowed.set.is_empty(), "{allowed:?}");
        let mut h = headers(&[("x-user", "mallory")]);
        allowed.apply(&mut h);
        assert!(h.is_empty(), "{h:?}");

        let answer = headers(&[
            ("connection", "close, set-cookie"),
            ("set-cookie", "sid=1"),
            ("www-authenticate", "Basic"),
        ]);
        let (_, relay, _) = deny(judge(&fa, StatusCode::UNAUTHORIZED, answer, Bytes::new()));
        assert_eq!(keys(&relay), ["www-authenticate"]);
    }

    /// Regression caught: the header bytes anvil takes from one auth answer have no bound,
    /// or the bound is off by one.
    #[test]
    fn judge_header_bytes_at_the_limit_and_one_over() {
        let fa = fa(&[], &["x-user", "x-email"], AuthDeny::Respond);
        // "x-user" + "x-email" + "e" leaves this much for the value of x-user.
        let room = MAX_AUTH_HEADER_BYTES - "x-user".len() - "x-email".len() - 1;
        let answer = |n: usize| headers(&[("x-user", &"u".repeat(n)), ("x-email", "e")]);
        let allowed = allow(judge(&fa, StatusCode::OK, answer(room), Bytes::new()));
        let taken: usize = allowed
            .set
            .iter()
            .map(|(n, v)| n.as_str().len() + v.len())
            .sum();
        assert_eq!(taken, MAX_AUTH_HEADER_BYTES);
        assert!(matches!(
            judge(&fa, StatusCode::OK, answer(room + 1), Bytes::new()),
            Verdict::Bad
        ));
        // Bytes anvil does not take do not count.
        let mut big = answer(room);
        big.append(
            "x-unlisted",
            HeaderValue::from_str(&"z".repeat(9000)).unwrap(),
        );
        allow(judge(&fa, StatusCode::OK, big, Bytes::new()));

        // A deny: every relayed name and value counts, each value with its name.
        let fixed = "www-authenticate".len() + "Basic".len() + "content-type".len() + "t/p".len();
        let room = MAX_AUTH_HEADER_BYTES - fixed - 2 * "set-cookie".len() - 1;
        let answer = |n: usize| {
            headers(&[
                ("www-authenticate", "Basic"),
                ("content-type", "t/p"),
                ("set-cookie", &"c".repeat(n)),
                ("set-cookie", "d"),
            ])
        };
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let (_, relay, _) = deny(judge(&fa, status, answer(room), Bytes::new()));
            let taken: usize = relay.iter().map(|(n, v)| n.as_str().len() + v.len()).sum();
            assert_eq!(taken, MAX_AUTH_HEADER_BYTES);
            assert!(matches!(
                judge(&fa, status, answer(room + 1), Bytes::new()),
                Verdict::Bad
            ));
        }
    }

    /// Regression caught: `judge` vouches for a body longer than anvil reads (R4), for an
    /// allow or a deny.
    #[test]
    fn judge_body_at_the_limit_and_one_over() {
        let fa = fa(&[], &[], AuthDeny::Respond);
        let body = |n: usize| Bytes::from(vec![b'x'; n]);
        for status in [
            StatusCode::OK,
            StatusCode::UNAUTHORIZED,
            StatusCode::FORBIDDEN,
        ] {
            let at = judge(&fa, status, HeaderMap::new(), body(MAX_AUTH_BODY));
            assert!(!matches!(at, Verdict::Bad), "{status}");
            let over = judge(&fa, status, HeaderMap::new(), body(MAX_AUTH_BODY + 1));
            assert!(matches!(over, Verdict::Bad), "{status}");
        }
        let (_, _, kept) = deny(judge(
            &fa,
            StatusCode::FORBIDDEN,
            HeaderMap::new(),
            body(MAX_AUTH_BODY),
        ));
        assert_eq!(kept.len(), MAX_AUTH_BODY);
    }

    /// [S] Regression caught: a status the gate does not accept is judged as an allow or
    /// relayed as a deny because a caller forgot to check it.
    #[test]
    fn judge_refuses_every_other_status() {
        let fa = fa(&[], &["x-user"], AuthDeny::Respond);
        for code in 100..=599u16 {
            let status = StatusCode::from_u16(code).unwrap();
            let verdict = judge(
                &fa,
                status,
                headers(&[("x-user", "alice")]),
                Bytes::from_static(b"page"),
            );
            match code {
                200..=299 => assert!(matches!(verdict, Verdict::Allow(_)), "{code}"),
                401 | 403 => assert_eq!(deny(verdict).0, status),
                _ => assert!(matches!(verdict, Verdict::Bad), "{code}"),
            }
        }
    }

    /// [S] Regression caught: a header of the auth service's refusal other than the
    /// challenge, its cookies and the body's type reaches the client (R5).
    #[test]
    fn deny_relays_three_headers_and_no_other() {
        let fa = fa(&[], &["x-user"], AuthDeny::Respond);
        let answer = headers(&[
            ("www-authenticate", "Basic realm=\"a\""),
            ("set-cookie", "a=1"),
            ("set-cookie", "b=2"),
            ("content-type", "text/html"),
            ("content-type", "text/plain"),
            ("location", "https://evil.example.test/"),
            ("x-user", "alice"),
            ("access-control-allow-origin", "*"),
            ("cache-control", "public"),
        ]);
        let verdict = judge(
            &fa,
            StatusCode::UNAUTHORIZED,
            answer,
            Bytes::from_static(b"<p>sign in</p>"),
        );
        let (parts, log) = refuse(&fa, verdict, &plain_decision(), HERE);
        assert_eq!(parts.status, StatusCode::UNAUTHORIZED);
        assert_eq!(parts.outcome, OutcomeKind::Deny);
        assert_eq!(log, AuthLog::Denied);
        assert_eq!(&parts.body[..], b"<p>sign in</p>");
        let h = &parts.headers;
        assert_eq!(all(h, "www-authenticate"), ["Basic realm=\"a\""]);
        assert_eq!(all(h, "set-cookie"), ["a=1", "b=2"]);
        assert_eq!(all(h, "content-type"), ["text/html"]);
        assert_eq!(all(h, "cache-control"), ["no-store"]);
        assert_eq!(
            keys(h),
            [
                "cache-control",
                "content-type",
                "date",
                "set-cookie",
                "www-authenticate"
            ]
        );
        assert_eq!(h.len(), 6, "{h:?}");
    }

    /// Regression caught: a compressed deny page is relayed without the header that says
    /// how to read it (R6).
    #[test]
    fn deny_with_content_encoding_is_bad() {
        let fa = fa(&[], &[], AuthDeny::Respond);
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            let answer = headers(&[("content-encoding", "gzip"), ("content-type", "text/html")]);
            assert!(matches!(
                judge(&fa, status, answer, Bytes::from_static(b"\x1f\x8b")),
                Verdict::Bad
            ));
            // Named hop-by-hop by the answer itself: the body is coded all the same.
            let answer = headers(&[
                ("connection", "content-encoding"),
                ("content-encoding", "gzip"),
                ("content-type", "text/html"),
            ]);
            assert!(matches!(
                judge(&fa, status, answer, Bytes::from_static(b"\x1f\x8b")),
                Verdict::Bad
            ));
            let answer = headers(&[("content-type", "text/html")]);
            deny(judge(&fa, status, answer, Bytes::from_static(b"page")));
        }
    }

    /// Regression caught: a deny body goes out with no type (so a browser sniffs one), or
    /// an empty deny claims a type.
    #[test]
    fn deny_without_a_type_is_octet_stream_and_an_empty_deny_has_no_type() {
        let fa = fa(&[], &[], AuthDeny::Respond);
        let status = StatusCode::FORBIDDEN;
        let run = |answer: HeaderMap, body: &'static [u8]| {
            let verdict = judge(&fa, status, answer, Bytes::from_static(body));
            refuse(&fa, verdict, &plain_decision(), HERE).0
        };
        let untyped = run(HeaderMap::new(), b"no");
        assert_eq!(
            all(&untyped.headers, "content-type"),
            ["application/octet-stream"]
        );
        assert_eq!(&untyped.body[..], b"no");

        let empty = run(HeaderMap::new(), b"");
        assert!(!empty.headers.contains_key("content-type"));
        assert!(empty.body.is_empty());
        assert_eq!(keys(&empty.headers), ["cache-control", "date"]);

        let typed = run(headers(&[("content-type", "text/plain")]), b"no");
        assert_eq!(all(&typed.headers, "content-type"), ["text/plain"]);
    }

    /// [S] Regression caught: the redirect target is built from the request or taken from
    /// the auth answer (an open redirect), or the auth answer's cookies or body ride on it.
    #[test]
    fn redirect_uses_only_the_configured_target() {
        let target = "https://login.example.test/in?next=%2F&a=b";
        let fa = fa(
            &[],
            &[],
            AuthDeny::Redirect(HeaderValue::from_static(target)),
        );
        let requests = [
            HERE,
            ("b.test", "//evil.example.test/x", None),
            ("c.test", "/in", Some("next=https://evil.example.test/")),
        ];
        for status in [StatusCode::UNAUTHORIZED, StatusCode::FORBIDDEN] {
            for request in requests {
                let answer = headers(&[
                    ("location", "https://evil.example.test/"),
                    ("set-cookie", "sid=1"),
                    ("www-authenticate", "Basic"),
                    ("content-type", "text/html"),
                ]);
                let verdict = judge(&fa, status, answer, Bytes::from_static(b"page"));
                let (parts, log) = refuse(&fa, verdict, &plain_decision(), request);
                assert_eq!(parts.status, StatusCode::FOUND);
                assert_eq!(parts.outcome, OutcomeKind::Redirect);
                assert_eq!(log, AuthLog::Redirected);
                assert!(parts.body.is_empty());
                let h = &parts.headers;
                assert_eq!(h["location"].as_bytes(), target.as_bytes());
                assert_eq!(all(h, "cache-control"), ["no-store"]);
                assert_eq!(keys(h), ["cache-control", "date", "location"]);
                assert_eq!(h.len(), 3, "{h:?}");
            }
        }
    }

    /// Regression caught: a rule's response op that is not `always` runs on the gate's
    /// refusal: a `del` or `replace` strips or rewrites the auth service's cookie, or a
    /// plain `set` adds to it. An `always` op that names a header the gate states does
    /// not win over the gate.
    #[test]
    fn deny_parts_apply_only_always_ops() {
        let tmp = tempfile::tempdir().unwrap();
        let path = tmp.path().join("anvil.toml");
        std::fs::write(
            &path,
            r#"
[upstreams.app]
servers = ["127.0.0.1:9"]
[sites.s]
upstream = "app"
[[listeners]]
name = "l"
bind = ["127.0.0.1:0"]
default_site = "s"
[[listeners.response]]
set_header = { name = "X-Always", value = "yes", always = true }
[[listeners.response]]
set_header = { name = "Cache-Control", value = "public", always = true }
[[listeners.response]]
set_header = { name = "Location", value = "https://other.example.test/", always = true }
[[listeners.response]]
set_header = { name = "Set-Cookie", value = "rule=1" }
[[listeners.response]]
del_header = "Set-Cookie"
[[listeners.response]]
replace_header = { name = "Set-Cookie", regex = "sid", replace = "changed" }
"#,
        )
        .unwrap();
        let loaded = anvil_config::load(&path).unwrap();
        let policy = Policy::compile(&loaded).unwrap();
        let valid = valid("a.test", "/p", None);
        let raw = HeaderMap::new();
        let facts = facts(&Method::GET, &valid, &raw);
        let decision = policy.evaluate("l", &facts, &NoCounters);
        assert_eq!(
            decision.response_ops.len(),
            6,
            "the ops reached the decision"
        );

        let respond = fa(&[], &[], AuthDeny::Respond);
        let answer = headers(&[("set-cookie", "sid=1")]);
        let (status, relay, body) = deny(judge(
            &respond,
            StatusCode::UNAUTHORIZED,
            answer.clone(),
            Bytes::new(),
        ));
        let (parts, _) = deny_parts(&respond, status, relay, body, &decision, &facts);
        let h = &parts.headers;
        assert_eq!(all(h, "x-always"), ["yes"]);
        assert_eq!(all(h, "set-cookie"), ["sid=1"]);
        assert_eq!(all(h, "cache-control"), ["no-store"]);

        let target = "/login";
        let redirect = fa(
            &[],
            &[],
            AuthDeny::Redirect(HeaderValue::from_static(target)),
        );
        let (status, relay, body) = deny(judge(
            &redirect,
            StatusCode::UNAUTHORIZED,
            answer,
            Bytes::new(),
        ));
        let (parts, _) = deny_parts(&redirect, status, relay, body, &decision, &facts);
        let h = &parts.headers;
        assert_eq!(all(h, "x-always"), ["yes"]);
        assert_eq!(all(h, "location"), [target]);
        assert_eq!(all(h, "cache-control"), ["no-store"]);
        assert!(!h.contains_key("set-cookie"));
    }

    /// [S] Regression caught: an `Allowed` that holds a name twice hands the app two
    /// values of a header only the auth service may set.
    #[test]
    fn apply_never_sets_a_name_twice() {
        let mut h = headers(&[("x-user", "mallory")]);
        Allowed::for_tests(&["x-user"], &[("x-user", "alice"), ("x-user", "root")]).apply(&mut h);
        assert_eq!(h.get_all("x-user").iter().count(), 1, "{h:?}");
        assert_eq!(h.len(), 1, "{h:?}");
    }

    /// [S] Regression caught: `deny_parts` is handed a status that is no refusal (a 2xx,
    /// a redirect, a 5xx) and sends it to the client with the auth service's headers and
    /// body, or as the configured redirect.
    #[test]
    fn deny_parts_answer_503_for_a_status_that_is_no_refusal() {
        let target = HeaderValue::from_static("/login");
        for on_deny in [AuthDeny::Respond, AuthDeny::Redirect(target)] {
            let fa = fa(&[], &[], on_deny);
            for code in (100..=599u16).filter(|c| ![401, 403].contains(c)) {
                let valid = valid("a.test", "/p", None);
                let raw = HeaderMap::new();
                let (parts, log) = deny_parts(
                    &fa,
                    StatusCode::from_u16(code).unwrap(),
                    headers(&[("set-cookie", "sid=1"), ("content-type", "text/html")]),
                    Bytes::from_static(b"page"),
                    &plain_decision(),
                    &facts(&Method::GET, &valid, &raw),
                );
                assert_eq!(parts.status, StatusCode::SERVICE_UNAVAILABLE, "{code}");
                assert_eq!(parts.outcome, OutcomeKind::Error, "{code}");
                assert_eq!(log, AuthLog::Error, "{code}");
                assert!(parts.body.is_empty(), "{code}");
                assert_eq!(keys(&parts.headers), ["date"], "{code}");
            }
        }
    }

    /// Regression caught: a status other than 2xx, 401 and 403 is taken as a verdict.
    #[test]
    fn accepted_is_2xx_401_403_only() {
        for code in 100..=599u16 {
            let want = (200..=299).contains(&code) || code == 401 || code == 403;
            assert_eq!(
                accepted(StatusCode::from_u16(code).unwrap()),
                want,
                "{code}"
            );
        }
    }

    /// [S] Regression caught: a cookie, a token or an identity the auth service stated is
    /// printed by a `{:?}` in a log line, an error or a panic message.
    #[test]
    fn allowed_debug_shows_no_value() {
        // Values not marked sensitive: only the hand-written `Debug` hides them.
        let allowed = Allowed::for_tests(&["x-user"], &[("x-user", SECRET)]);
        assert!(!allowed.set[0].1.is_sensitive());
        let text = format!("{allowed:?}");
        assert!(!text.contains(SECRET), "{text}");
        assert!(text.contains("x-user"), "{text}");
        let text = format!("{:?}", Verdict::Allow(allowed));
        assert!(!text.contains(SECRET), "{text}");

        let relay = headers(&[("set-cookie", SECRET), ("www-authenticate", SECRET)]);
        let verdict = Verdict::Deny {
            status: StatusCode::UNAUTHORIZED,
            relay,
            body: Bytes::from_static(SECRET.as_bytes()),
        };
        let text = format!("{verdict:?}");
        assert!(!text.contains(SECRET), "{text}");
        assert!(text.contains("401"), "{text}");

        // What `judge` takes is marked, so the maps it ends up in do not print it either.
        let fa = fa(&["cookie", "authorization"], &["x-user"], AuthDeny::Respond);
        let allowed = allow(judge(
            &fa,
            StatusCode::OK,
            headers(&[("x-user", SECRET)]),
            Bytes::new(),
        ));
        let mut app = HeaderMap::new();
        allowed.apply(&mut app);
        assert_eq!(app["x-user"], SECRET);
        assert!(!format!("{app:?}").contains(SECRET));
        let answer = headers(&[
            ("set-cookie", SECRET),
            ("www-authenticate", SECRET),
            ("content-type", "text/plain"),
        ]);
        let (_, relay, _) = deny(judge(&fa, StatusCode::FORBIDDEN, answer, Bytes::new()));
        assert_eq!(relay["set-cookie"], SECRET);
        assert!(!format!("{relay:?}").contains(SECRET));

        // The subrequest: the copied credentials, and the query of the client's URI.
        let forwarded = headers(&[
            ("cookie", "sid=s3cr3t-value"),
            ("authorization", "Bearer s3cr3t-value"),
        ]);
        let valid = valid("a.test", "/p", Some("token=s3cr3t-value"));
        let raw = HeaderMap::new();
        let req = subrequest(&fa, &forwarded, &facts(&Method::GET, &valid, &raw), &valid).unwrap();
        assert_eq!(req.headers()["cookie"], "sid=s3cr3t-value");
        let text = format!("{:?}", req.headers());
        assert!(!text.contains(SECRET), "{text}");
        assert!(text.contains("Sensitive"), "{text}");
    }
}
