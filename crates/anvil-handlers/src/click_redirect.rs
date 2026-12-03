//! `click_redirect`: asks the click server where a token's visitor should go, follows that
//! URL's redirects through the guarded client, and answers a 302 to where the chain ended.
//!
//! What each request carries, exactly:
//! - to the click server: `GET <click_server_url>` with the token added to its query once
//!   under each name in `token_params` (default `token`), in order, with `Host`,
//!   `Accept: application/json`, `X-Forwarded-For: <client IP>`, the client's
//!   `User-Agent` (cleaned, at most 512 bytes) and `Connection: close`;
//! - to every destination hop: `GET` with `Host`, the same `User-Agent`,
//!   `Via: 1.1 anvil-click` and `Connection: close`. No cookie, authorization, forwarding
//!   header or any other client header goes anywhere.
//!
//! A request whose `Via` names `anvil-click` came from a destination hop of some
//! click_redirect, most likely this one (a destination that points back at the click
//! route): it is refused with 508 before the click server is called.
//!
//! The log line carries the token, hop count, timings, the final host and the outcome:
//! never a path, query, header value, the click server's answer or a lead's details.

use crate::client::{Endpoint, GuardedClient, HopError, LOOP_BY, MAX_URL_LEN, Why, host_key};
use crate::{Handler, HandlerFuture, HandlerRequest, Response};
use anvil_config::schema::ClickRedirect;
use bytes::Bytes;
use http::header::{ACCEPT, ALLOW, LOCATION, USER_AGENT, VIA};
use http::{HeaderMap, HeaderValue, Method, StatusCode};
use serde::Deserialize;
use std::collections::BTreeSet;
use std::fmt;
use std::time::Duration;
use tokio::time::Instant;
use url::{Host, Url};

/// Redirects followed at most: the destination and ten more URLs.
pub const MAX_REDIRECTS: usize = 10;
/// Everything (click server, lookups, every hop) within this.
pub const BUDGET: Duration = Duration::from_secs(5);
/// The largest click server answer read.
pub const MAX_CLICK_BODY: usize = 64 * 1024;
/// The longest token.
pub const MAX_TOKEN_LEN: usize = 64;
/// The longest token prefix.
const MAX_PREFIX_LEN: usize = 64;
/// The longest User-Agent passed on.
const MAX_USER_AGENT: usize = 512;
/// Entries in `blocked_domains` and in `insecure_hosts`, each at most.
const MAX_LIST: usize = 1024;
/// Names in `token_params`, at most.
const MAX_TOKEN_PARAMS: usize = 8;
/// The longest `token_params` name.
const MAX_TOKEN_PARAM_LEN: usize = 64;

const _: () = assert!(BUDGET.as_secs() < crate::TIME_LIMIT.as_secs());

/// A validated `[handlers.click_redirect]`.
pub struct ClickRedirectConfig {
    endpoint: Endpoint,
    prefix: String,
    /// The query parameter names the token is sent under, in order.
    params: Vec<String>,
    blocked: Vec<Blocked>,
    insecure: BTreeSet<String>,
}

/// One `blocked_domains` entry, in the URL parser's ASCII form.
enum Blocked {
    /// No dot: any label of the host.
    Label(String),
    /// That host and its subdomains.
    Domain(String),
}

impl ClickRedirectConfig {
    /// Checks and bounds every value; each problem is one message. A message never
    /// repeats `click_server_url`.
    pub fn from_schema(s: &ClickRedirect) -> Result<ClickRedirectConfig, Vec<String>> {
        let mut errors = Vec::new();
        let endpoint = Endpoint::parse(&s.click_server_url)
            .map_err(|e| errors.push(format!("click_server_url {e}")))
            .ok();
        let prefix_ok = s.token_prefix.starts_with('/')
            && s.token_prefix.len() <= MAX_PREFIX_LEN
            && s.token_prefix
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"/-_.".contains(&b));
        if !prefix_ok {
            errors.push(format!(
                "token_prefix must start with / and have at most {MAX_PREFIX_LEN} of \
                 A-Z a-z 0-9 / - _ ."
            ));
        }
        if s.token_params.is_empty() {
            errors.push("token_params is empty".to_owned());
        }
        if s.token_params.len() > MAX_TOKEN_PARAMS {
            errors.push(format!(
                "token_params has more than {MAX_TOKEN_PARAMS} entries"
            ));
        }
        // Lowercased: a click server may read names without regard to case.
        let mut seen = BTreeSet::new();
        let mut repeated = BTreeSet::new();
        for name in s.token_params.iter().take(MAX_TOKEN_PARAMS) {
            let long = name.len() > MAX_TOKEN_PARAM_LEN;
            let key = name.to_ascii_lowercase();
            if !seen.insert(key.clone()) {
                if repeated.insert(key) {
                    errors.push(if long {
                        format!(
                            "token_params entry longer than {MAX_TOKEN_PARAM_LEN} bytes is \
                             listed twice"
                        )
                    } else {
                        format!("token_params entry {name:?} is listed twice (case is ignored)")
                    });
                }
                continue;
            }
            if long {
                // Not echoed: it can be any length.
                errors.push(format!(
                    "token_params entry is longer than {MAX_TOKEN_PARAM_LEN} bytes"
                ));
                continue;
            }
            let name_ok = !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b));
            if !name_ok {
                errors.push(format!(
                    "token_params entry {name:?} must be 1 to {MAX_TOKEN_PARAM_LEN} of \
                     A-Z a-z 0-9 - _ ."
                ));
            } else if endpoint.as_ref().is_some_and(|e| e.has_param(name)) {
                // The click server would get it twice, the URL's copy first.
                errors.push(format!(
                    "token_params entry {name:?} is already a parameter in \
                     click_server_url's query: remove it from click_server_url"
                ));
            }
        }
        if s.blocked_domains.len() > MAX_LIST {
            errors.push(format!("blocked_domains has more than {MAX_LIST} entries"));
        }
        if s.insecure_hosts.len() > MAX_LIST {
            errors.push(format!("insecure_hosts has more than {MAX_LIST} entries"));
        }
        let mut blocked = Vec::new();
        for entry in s.blocked_domains.iter().take(MAX_LIST) {
            match domain(entry) {
                Some(d) if d.contains('.') => blocked.push(Blocked::Domain(d)),
                Some(d) => blocked.push(Blocked::Label(d)),
                None => errors.push(format!("blocked_domains entry {entry:?} is not a domain")),
            }
        }
        let mut insecure = BTreeSet::new();
        for entry in s.insecure_hosts.iter().take(MAX_LIST) {
            let host = match Host::parse(entry) {
                Ok(Host::Domain(_)) => domain(entry),
                Ok(ip) => Some(ip.to_string()),
                Err(_) => None,
            };
            match host {
                Some(h) => {
                    insecure.insert(h);
                }
                None => errors.push(format!("insecure_hosts entry {entry:?} is not a host")),
            }
        }
        match endpoint {
            Some(endpoint) if errors.is_empty() => Ok(ClickRedirectConfig {
                endpoint,
                prefix: s.token_prefix.clone(),
                params: s.token_params.clone(),
                blocked,
                insecure,
            }),
            _ => Err(errors),
        }
    }

    fn is_blocked(&self, url: &Url) -> bool {
        let Some(Host::Domain(host)) = url.host() else {
            return false;
        };
        let host = host_key(host);
        self.blocked.iter().any(|b| match b {
            Blocked::Label(l) => host.split('.').any(|part| part == l),
            Blocked::Domain(d) => {
                host == d
                    || host
                        .strip_suffix(d.as_str())
                        .is_some_and(|rest| rest.ends_with('.'))
            }
        })
    }

    fn token<'p>(&self, path: &'p str) -> Option<&'p str> {
        let token = path.strip_prefix(self.prefix.as_str())?;
        let ok = !token.is_empty()
            && token.len() <= MAX_TOKEN_LEN
            && token.bytes().all(|b| b.is_ascii_alphanumeric());
        ok.then_some(token)
    }
}

/// A domain in the URL parser's ASCII form (IDNA applied, lowercase), trailing dot
/// removed, every label letters, digits, `-` or `_`. `None` for an IP or anything else.
fn domain(entry: &str) -> Option<String> {
    let Ok(Host::Domain(d)) = Host::parse(entry) else {
        return None;
    };
    let d = host_key(&d).to_owned();
    let labels_ok = d.len() <= 253
        && d.split('.').all(|l| {
            !l.is_empty()
                && l.len() <= 63
                && l.bytes()
                    .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-' || b == b'_')
        });
    labels_ok.then_some(d)
}

/// The click server URL may carry a key, so it is left out.
impl fmt::Debug for ClickRedirectConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ClickRedirectConfig")
            .field("prefix", &self.prefix)
            .field("params", &self.params)
            .field("blocked", &self.blocked.len())
            .field("insecure", &self.insecure)
            .finish_non_exhaustive()
    }
}

/// The handler, with its own client.
pub struct ClickRedirectHandler {
    config: ClickRedirectConfig,
    client: GuardedClient,
}

impl ClickRedirectHandler {
    pub fn new(config: ClickRedirectConfig, client: GuardedClient) -> Self {
        ClickRedirectHandler { config, client }
    }
}

/// Every answer is a status and headers.
const LARGEST_BODY: usize = 0;

impl Handler for ClickRedirectHandler {
    /// Redirects and refusals: no file, nothing of the upstream answer.
    fn largest_body(&self) -> usize {
        LARGEST_BODY
    }

    fn handle<'a>(&'a self, request: &'a HandlerRequest) -> HandlerFuture<'a> {
        Box::pin(self.run(request))
    }
}

/// What the click server answers. Other fields (a lead's details) are skipped unread.
#[derive(Deserialize)]
struct ClickAnswer {
    destination_url: String,
}

/// How a run ended.
#[derive(Clone, Copy)]
enum End {
    /// A 2xx, or a 3xx without a Location.
    Final,
    /// A Cloudflare challenge: the visitor must see it.
    Challenge,
    /// A hop answered 4xx or 5xx.
    Status,
    Hop(HopError),
    Blocked,
    HopLimit,
    BadLocation,
    ClickStatus,
    ClickAnswer,
    Click(HopError),
    /// The request carries the loop marker: nothing was called.
    Loop,
}

impl End {
    fn as_str(self) -> &'static str {
        match self {
            End::Final => "final",
            End::Challenge => "challenge",
            End::Status => "status",
            End::Hop(e) => e.as_str(),
            End::Blocked => "blocked",
            End::HopLimit => "hop_limit",
            End::BadLocation => "bad_location",
            End::ClickStatus => "click_status",
            End::ClickAnswer => "click_answer",
            End::Click(HopError::Unresolved) => "click_unresolved",
            End::Click(HopError::Unreached(Why::Timeout) | HopError::NoAnswer(Why::Timeout)) => {
                "click_timeout"
            }
            End::Click(_) => "click_error",
            End::Loop => "loop",
        }
    }
}

/// Where the chain went.
struct Walk {
    /// The URL to answer with, if any.
    answer: Option<Url>,
    /// Requests sent to destinations.
    hops: usize,
    end: End,
}

impl ClickRedirectHandler {
    async fn run(&self, request: &HandlerRequest) -> Response {
        if !matches!(*request.method(), Method::GET | Method::HEAD) {
            let mut r = status(StatusCode::METHOD_NOT_ALLOWED);
            r.headers_mut()
                .insert(ALLOW, HeaderValue::from_static("GET, HEAD"));
            return r;
        }
        let Some(token) = self.config.token(request.path()) else {
            return status(StatusCode::NOT_FOUND);
        };
        let started = Instant::now();
        let deadline = started + BUDGET;
        let user_agent = user_agent(request.headers());
        let destination = if looped(request.headers()) {
            Err(End::Loop)
        } else {
            self.ask(token, request, user_agent.as_ref(), deadline)
                .await
        };
        let click_ms = started.elapsed().as_millis();
        let walk = match destination {
            Ok(url) => self.walk(url, user_agent.as_ref(), deadline).await,
            Err(end) => Walk {
                answer: None,
                hops: 0,
                end,
            },
        };
        let location = walk
            .answer
            .as_ref()
            .and_then(|u| HeaderValue::from_str(u.as_str()).ok());
        let outcome = match (&location, walk.end) {
            (None, _) => "failed",
            (Some(_), End::Final | End::Challenge) => "redirect",
            (Some(_), _) => "fallback",
        };
        let final_host = match (&location, &walk.answer) {
            (Some(_), Some(u)) => u.host_str().map(host_key).unwrap_or_default(),
            _ => "",
        };
        tracing::info!(
            token = %token,
            hops = walk.hops,
            click_ms = click_ms as u64,
            total_ms = started.elapsed().as_millis() as u64,
            final_host = %final_host,
            outcome = %outcome,
            reason = %walk.end.as_str(),
            "click_redirect"
        );
        match location {
            Some(value) => {
                let mut r = status(StatusCode::FOUND);
                r.headers_mut().insert(LOCATION, value);
                r
            }
            None if matches!(walk.end, End::Loop) => status(StatusCode::LOOP_DETECTED),
            None => status(StatusCode::BAD_GATEWAY),
        }
    }

    /// The click server's `destination_url` for `token`.
    async fn ask(
        &self,
        token: &str,
        request: &HandlerRequest,
        user_agent: Option<&HeaderValue>,
        deadline: Instant,
    ) -> Result<Url, End> {
        let mut headers = HeaderMap::new();
        headers.insert(ACCEPT, HeaderValue::from_static("application/json"));
        if let Some(ua) = user_agent {
            headers.insert(USER_AGENT, ua.clone());
        }
        let xff = HeaderValue::from_str(&request.client_ip().to_string())
            .map_err(|_| End::Click(HopError::Unreached(Why::Error)))?;
        headers.insert("x-forwarded-for", xff);
        let (status, body) = self
            .client
            .call_endpoint(
                &self.config.endpoint,
                (&self.config.params, token),
                headers,
                &self.config.insecure,
                deadline,
                MAX_CLICK_BODY,
            )
            .await
            .map_err(End::Click)?;
        if !status.is_success() {
            return Err(End::ClickStatus);
        }
        // An object, not an array read positionally into the fields. The parse error is
        // dropped unread: it can quote the answer.
        if body.trim_ascii_start().first() != Some(&b'{') {
            return Err(End::ClickAnswer);
        }
        let answer: ClickAnswer = serde_json::from_slice(&body).map_err(|_| End::ClickAnswer)?;
        if answer.destination_url.len() > MAX_URL_LEN {
            return Err(End::Hop(HopError::Refused(crate::client::Refused::Long)));
        }
        Url::parse(&answer.destination_url).map_err(|_| End::ClickAnswer)
    }

    /// Follows `url`'s redirects. Every URL is checked (blocked domains here, the rest in
    /// the client) before anything is dialed for it.
    async fn walk(&self, mut url: Url, ua: Option<&HeaderValue>, deadline: Instant) -> Walk {
        // The last URL that passed every check and answered 2xx or 3xx.
        let mut last_good: Option<Url> = None;
        // The destination, once its address check passed (even if it then failed).
        let mut destination: Option<Url> = None;
        let mut hops = 0;
        let mut redirects = 0;
        let end = loop {
            if self.config.is_blocked(&url) {
                break End::Blocked;
            }
            let head = self
                .client
                .head(&url, ua, &self.config.insecure, deadline)
                .await;
            let head = match head {
                Err(e) => {
                    // Only a URL whose address check passed may become the answer.
                    if e.checked() && redirects == 0 {
                        destination = Some(url.clone());
                    }
                    if e.sent() {
                        hops += 1;
                    }
                    break End::Hop(e);
                }
                Ok(head) => {
                    hops += 1;
                    head
                }
            };
            let status = head.status;
            if status.is_success() {
                return Walk {
                    answer: Some(url),
                    hops,
                    end: End::Final,
                };
            }
            if status == StatusCode::FORBIDDEN && is_challenge(&head.headers) {
                return Walk {
                    answer: Some(url),
                    hops,
                    end: End::Challenge,
                };
            }
            if !status.is_redirection() {
                if redirects == 0 {
                    destination = Some(url.clone());
                }
                break End::Status;
            }
            let Some(location) = head.headers.get(LOCATION) else {
                // Nothing to follow (a 304, a 300 without a choice): this is the page.
                return Walk {
                    answer: Some(url),
                    hops,
                    end: End::Final,
                };
            };
            let next = std::str::from_utf8(location.as_bytes())
                .ok()
                .filter(|l| l.len() <= MAX_URL_LEN)
                .and_then(|l| url.join(l).ok());
            last_good = Some(url);
            let Some(next) = next else {
                break End::BadLocation;
            };
            if redirects == MAX_REDIRECTS {
                break End::HopLimit;
            }
            redirects += 1;
            url = next;
        };
        Walk {
            answer: last_good.or(destination),
            hops,
            end,
        }
    }
}

/// Whether any `Via` element's received-by is [`LOOP_BY`] (any case): every field, every
/// comma-separated element; the protocol before it and a comment after it are ignored.
fn looped(headers: &HeaderMap) -> bool {
    headers
        .get_all(VIA)
        .iter()
        .flat_map(|v| v.as_bytes().split(|b| *b == b','))
        .any(|element| {
            let mut words = element
                .split(|b| b.is_ascii_whitespace())
                .filter(|w| !w.is_empty());
            let _protocol = words.next();
            words
                .next()
                .is_some_and(|by| by.eq_ignore_ascii_case(LOOP_BY.as_bytes()))
        })
}

/// A Cloudflare challenge page: Cloudflare marks every challenge response (managed, JS,
/// interactive) with `cf-mitigated: challenge`. A plain 403 is not one.
fn is_challenge(headers: &HeaderMap) -> bool {
    headers
        .get_all("cf-mitigated")
        .iter()
        .any(|v| v.as_bytes().eq_ignore_ascii_case(b"challenge"))
}

/// The client's User-Agent with every byte outside printable ASCII removed, at most
/// `MAX_USER_AGENT` bytes. `None` when nothing is left.
fn user_agent(headers: &HeaderMap) -> Option<HeaderValue> {
    let raw = headers.get(USER_AGENT)?.as_bytes();
    let clean: Vec<u8> = raw
        .iter()
        .copied()
        .filter(|b| (0x20..0x7f).contains(b))
        .take(MAX_USER_AGENT)
        .collect();
    let clean = clean.trim_ascii();
    if clean.is_empty() {
        return None;
    }
    HeaderValue::from_bytes(clean).ok()
}

fn status(code: StatusCode) -> Response {
    let mut r = http::Response::new(Bytes::new());
    *r.status_mut() = code;
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(blocked: &[&str]) -> ClickRedirectConfig {
        let schema = ClickRedirect {
            click_server_url: "http://click.test/c".to_owned(),
            token_prefix: "/A".to_owned(),
            token_params: vec!["token".to_owned()],
            blocked_domains: blocked.iter().map(|s| (*s).to_owned()).collect(),
            insecure_hosts: Vec::new(),
        };
        ClickRedirectConfig::from_schema(&schema).unwrap()
    }

    /// Regression caught: only one trailing dot is removed before matching, so
    /// `evil.test..` or `evil.test.%2e` escapes a block on `evil.test` (and an
    /// `insecure_hosts` entry matches one spelling of a host but not another).
    #[test]
    fn any_number_of_trailing_dots_still_matches() {
        let c = config(&["ads.example.test", "google"]);
        for u in [
            "http://x.ads.example.test/",
            "http://x.ads.example.test./",
            "http://x.ads.example.test../",
            "http://x.ads.example.test.%2e/",
            "http://x.ads.example.test.../",
            "http://www.google.com../",
        ] {
            assert!(c.is_blocked(&Url::parse(u).unwrap()), "{u}");
        }
        assert!(!c.is_blocked(&Url::parse("http://x.notads.example.test../").unwrap()));
        assert_eq!(host_key("bad.test.."), "bad.test");
        assert_eq!(host_key("bad.test"), "bad.test");
    }

    /// Regression caught: click links wait for, and are refused, room that file downloads
    /// hold. No answer has a body, so none is reserved.
    #[test]
    fn answers_reserve_no_room() {
        assert!(status(StatusCode::FOUND).body().is_empty());
        assert_eq!(LARGEST_BODY, 0);
    }
}
