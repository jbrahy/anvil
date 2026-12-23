//! The `forward_auth` gate, shared by the HTTP/1 and HTTP/2 drivers.
//!
//! `gate` runs right after the decision and before the payment gate, the tarpit hold, any
//! handler, any upstream call and any interim response. A request the `forward_auth` action
//! marked is answered here or not at all: nothing after the gate may answer it first.
//!
//! The gate is closed: it asks no auth service yet, so every marked request is answered
//! 503 and the app is never contacted.

use crate::access_log::{AuthLog, Term};
use crate::core::{LocalParts, error_parts};
use crate::runtime::Runtime;
use anvil_message::ValidRequest;
use anvil_policy::{AuthPlan, Decision, RequestFacts};
use http::StatusCode;
use std::sync::Arc;

/// What the gate decided for one request.
pub(crate) enum AuthGate {
    /// No `forward_auth` rule marked the request.
    Open,
    /// An answer instead of the resource. Boxed: it is the rare case and the large one.
    Answer(Box<AuthAnswer>),
}

/// The gate's own answer, with what the access log records for it.
pub(crate) struct AuthAnswer {
    pub parts: LocalParts,
    pub log: AuthLog,
    pub term: Term,
}

/// Judges the request against its `forward_auth` mark. A request with no mark is `Open`.
/// A marked one is never `Open`: no auth service is asked yet, so the answer is anvil's
/// own 503 (empty body, only the decision's `always` response ops), for a single gate and
/// for a conflict alike.
///
/// The snapshot, the validated request and the client-facing scheme are what the
/// subrequest is built from; the closed gate reads none of them.
pub(crate) async fn gate(
    _rt: &Arc<Runtime>,
    decision: &Decision,
    facts: &RequestFacts<'_>,
    _valid: &ValidRequest,
    _scheme: &'static str,
) -> AuthGate {
    let Some(plan) = &decision.auth else {
        return AuthGate::Open;
    };
    let log = match plan {
        AuthPlan::Gate(_) => AuthLog::Error,
        AuthPlan::Conflict => AuthLog::Conflict,
    };
    let status = StatusCode::SERVICE_UNAVAILABLE;
    AuthGate::Answer(Box::new(AuthAnswer {
        parts: error_parts(status, Some(decision), Some(facts)),
        log,
        term: Term::Internal,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::access_log::OutcomeKind;
    use crate::runtime::ReloadHandle;
    use anvil_policy::{
        AuthDeny, DEFAULT_FORWARD_AUTH_TIMEOUT, ForwardAuth, Host, NormalizedPath, Outcome, Policy,
        ResponseOp, Template,
    };
    use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode};

    /// A runtime with the upstreams `app` and `auth`. Nothing listens on either port and
    /// the closed gate dials neither. The handle is kept so the runtime stays whole.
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

    /// Runs the gate for a GET of `/` on `a.test`.
    async fn run(decision: &Decision) -> AuthGate {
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
        gate(&rt, decision, &facts, &valid, "http").await
    }

    /// The whole of a closed answer: 503, an error outcome, no body, `Date`, and of the
    /// decision's response ops only the `always` one.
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

    /// Regression caught: a request no `forward_auth` rule marked is answered by the gate.
    #[tokio::test]
    async fn no_mark_is_open() {
        assert!(matches!(run(&decision(None)).await, AuthGate::Open));
    }

    /// [S] Regression caught: a marked request passes a gate that asked no auth service,
    /// and reaches the app unauthenticated.
    #[tokio::test]
    async fn closed_gate_answers_503_for_a_gate() {
        let AuthGate::Answer(answer) = run(&decision(Some(plan()))).await else {
            panic!("a marked request passed the closed gate");
        };
        assert_closed(&answer);
        assert_eq!(answer.log, AuthLog::Error);
        assert_eq!(answer.term, Term::Internal);
    }

    /// [S] Regression caught: a request two different `forward_auth` actions marked is
    /// let through, or is judged by one of them.
    #[tokio::test]
    async fn a_conflict_is_503() {
        let AuthGate::Answer(answer) = run(&decision(Some(AuthPlan::Conflict))).await else {
            panic!("a conflict passed the gate");
        };
        assert_closed(&answer);
        assert_eq!(answer.log, AuthLog::Conflict);
        assert_eq!(answer.term, Term::Internal);
    }
}
