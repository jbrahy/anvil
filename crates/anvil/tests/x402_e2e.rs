//! The x402 payment gate end to end, on HTTP/1 (cleartext) and HTTP/2 (TLS). A fake
//! facilitator on loopback, behind a throwaway test CA, answers verify and settle as each test
//! scripts. Nothing here contacts a real facilitator, chain, wallet or API, and every address
//! is a placeholder.

mod common;

use anvil::AccessLog;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use bytes::Bytes;
use common::*;
use http::{HeaderMap, HeaderName, HeaderValue, Request};
use serde_json::{Value, json};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

const PAY_TO: &str = "0x0000000000000000000000000000000000000001";
const PAYER: &str = "0x0000000000000000000000000000000000000002";
const UPSTREAM_BODY: &str = "the paid article";
const LOCAL_BODY: &str = "LOCAL-SECRET";
const BOT: &str = "GPTBot/1.0 (+https://openai.com/gptbot)";
const BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
const CURL: &str = "curl/8.5.0";

// ---- fake facilitator ----

/// One scripted facilitator answer.
#[derive(Clone)]
enum Answer {
    /// 200 with this JSON body.
    Json(Value),
    /// Close the connection without answering.
    Drop,
    /// Never answer (the call stays in flight until anvil's timeout).
    Hang,
}

fn valid() -> Answer {
    Answer::Json(json!({"isValid": true, "payer": PAYER}))
}

fn invalid() -> Answer {
    Answer::Json(json!({
        "isValid": false,
        "invalidReason": "invalid_exact_evm_payload_signature",
        "payer": PAYER,
    }))
}

fn settled() -> Answer {
    Answer::Json(json!({
        "success": true,
        "payer": PAYER,
        "transaction": format!("0x{}", "ab".repeat(32)),
        "network": "eip155:8453",
    }))
}

fn settle_refused(reason: &str) -> Answer {
    Answer::Json(json!({
        "success": false,
        "errorReason": reason,
        "payer": PAYER,
        "transaction": "",
        "network": "eip155:8453",
    }))
}

/// Answers in order; the last one repeats.
type Queue = Arc<Mutex<Vec<Answer>>>;

fn next(q: &Queue) -> Answer {
    let mut q = q.lock().unwrap();
    if q.len() > 1 {
        q.remove(0)
    } else {
        q[0].clone()
    }
}

struct Fake {
    url: String,
    verify: Queue,
    settle: Queue,
    /// Request paths seen, in order.
    calls: Arc<Mutex<Vec<String>>>,
}

impl Fake {
    fn script(&self, verify: Vec<Answer>, settle: Vec<Answer>) {
        *self.verify.lock().unwrap() = verify;
        *self.settle.lock().unwrap() = settle;
    }

    fn count(&self, suffix: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|p| p.ends_with(suffix)).count()
    }

    fn verifies(&self) -> usize {
        self.count("/verify")
    }

    fn settles(&self) -> usize {
        self.count("/settle")
    }
}

/// A fake facilitator at `https://127.0.0.1:<port>/base`, its certificate signed by `ca`.
/// It answers verify with "valid" and settle with "settled" until scripted otherwise.
async fn fake(ca: &Ca) -> Fake {
    let (cert, key) = ca.leaf_der(&["127.0.0.1"]);
    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert], key)
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let verify: Queue = Arc::new(Mutex::new(vec![valid()]));
    let settle: Queue = Arc::new(Mutex::new(vec![settled()]));
    let calls: Arc<Mutex<Vec<String>>> = Arc::default();
    let (v, s, c) = (verify.clone(), settle.clone(), calls.clone());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, v, s, c) = (acceptor.clone(), v.clone(), s.clone(), c.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut r = Reader::new(tls);
                while let Some(head) = r.read_head().await {
                    if r.read_body(&head).await.is_none() {
                        return;
                    }
                    let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                    c.lock().unwrap().push(path.clone());
                    let answer = if path.ends_with("/verify") {
                        next(&v)
                    } else {
                        next(&s)
                    };
                    let body = match answer {
                        Answer::Json(body) => body,
                        Answer::Drop => return,
                        Answer::Hang => {
                            tokio::time::sleep(std::time::Duration::from_secs(60)).await;
                            return;
                        }
                    };
                    let body = body.to_string();
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                        body.len()
                    );
                    if r.stream.write_all(resp.as_bytes()).await.is_err() {
                        return;
                    }
                }
            });
        }
    });
    Fake {
        url: format!("https://127.0.0.1:{}/base", addr.port()),
        verify,
        settle,
        calls,
    }
}

// ---- anvil under test ----

#[derive(Clone, Copy, Debug)]
enum Proto {
    H1,
    H2,
}

const PROTOS: [Proto; 2] = [Proto::H1, Proto::H2];

struct T {
    anvil: Anvil,
    up: Upstream,
    fake: Fake,
    ca: Ca,
    proto: Proto,
    _dir: tempfile::TempDir,
}

/// Bots' GETs are payment-gated at the default price (0.25 USD, 250000 atomic); `/cheap`
/// costs 0.05 on the site; `/denied` is denied; `/local` is answered locally; the upstream
/// answers `/broken` with a 500 and everything else with `UPSTREAM_BODY`.
fn config_text(proto: Proto, up: std::net::SocketAddr, facilitator: &str, certs: &str) -> String {
    let (tls_section, tls_line) = match proto {
        Proto::H1 => (String::new(), ""),
        Proto::H2 => (
            format!("[tls]\ncert_dir = \"{certs}\"\ndefault_cert = \"a\"\n"),
            "tls = \"auto\"",
        ),
    };
    format!(
        r#"{tls_section}
[x402]
pay_to = "{PAY_TO}"
facilitator = "{facilitator}"

[upstreams.app]
servers = ["{up}"]
timeout = "5s"

[sites.app]
upstream = "app"

[[sites.app.rules]]
match = {{ path = {{ prefix = "/cheap" }} }}
then = [{{ x402 = {{ price = "0.05" }} }}]

[[listeners]]
name = "web"
bind = ["127.0.0.1:0"]
{tls_line}
default_site = "app"

[[listeners.rules]]
match = {{ bot = true, method = ["GET", "HEAD"] }}
then = [{{ x402 = {{}} }}]

[[listeners.rules]]
match = {{ bot = true, path = {{ prefix = "/any" }} }}
then = [{{ x402 = {{}} }}]

[[listeners.rules]]
match = {{ path = "/denied" }}
then = [{{ deny = 403 }}]

[[listeners.rules]]
match = {{ path = "/local" }}
then = [{{ respond = {{ status = 200, body = "{LOCAL_BODY}" }} }}]
"#
    )
}

async fn setup(proto: Proto) -> T {
    let ca = Ca::new();
    let fake = fake(&ca).await;
    let up = upstream(|r| {
        let line = r.request_line();
        // Payment headers no upstream may set on a gated response.
        let forged = "Payment-Response: forged\r\nPayment-Required: forged\r\n";
        let write = |s: String| vec![Step::Write(s.into_bytes())];
        if line.contains("/broken") {
            write("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\noops".into())
        } else if line.contains("/forged-500") {
            write(format!(
                "HTTP/1.1 500 Internal Server Error\r\n{forged}Content-Length: 4\r\n\r\noops"
            ))
        } else if line.contains("/forged") {
            write(format!(
                "HTTP/1.1 200 OK\r\n{forged}Content-Length: {}\r\n\r\n{UPSTREAM_BODY}",
                UPSTREAM_BODY.len()
            ))
        } else if line.starts_with("HEAD ") {
            write(format!(
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n",
                UPSTREAM_BODY.len()
            ))
        } else {
            ok(UPSTREAM_BODY)
        }
    })
    .await;
    let dir = tempfile::tempdir().unwrap();
    let certs = dir.path().join("certs");
    ca.write_leaf(&certs, "a", &["a.test"]);
    let cfg = config_text(proto, up.addr, &fake.url, &certs.display().to_string());
    let tls = match proto {
        Proto::H1 => None,
        Proto::H2 => Some(server_tls(&certs, Some("a"))),
    };
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let anvil = start_with_roots(&cfg, access, log, tls, Some(ca.roots())).await;
    T {
        anvil,
        up,
        fake,
        ca,
        proto,
        _dir: dir,
    }
}

#[derive(Debug)]
struct Resp {
    status: u16,
    headers: HeaderMap,
    body: Vec<u8>,
}

impl Resp {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }

    fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The base64 JSON header `name`, decoded.
    fn decoded(&self, name: &str) -> Value {
        let v = self
            .header(name)
            .unwrap_or_else(|| panic!("no {name}: {self:?}"));
        serde_json::from_slice(&STANDARD.decode(v).unwrap()).unwrap()
    }
}

impl T {
    /// One request on a new connection, Host `a.test`.
    async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)]) -> Resp {
        self.send_to("a.test", method, path, headers).await
    }

    /// One request on a new connection with Host (or `:authority`) `host`.
    async fn send_to(
        &self,
        host: &str,
        method: &str,
        path: &str,
        headers: &[(&str, &str)],
    ) -> Resp {
        match self.proto {
            Proto::H1 => {
                let mut req =
                    format!("{method} {path} HTTP/1.1\r\nHost: {host}\r\nConnection: close\r\n");
                for (n, v) in headers {
                    req.push_str(&format!("{n}: {v}\r\n"));
                }
                if method == "POST" {
                    req.push_str("Content-Length: 0\r\n");
                }
                req.push_str("\r\n");
                let mut c = self.anvil.connect().await;
                c.stream.write_all(req.as_bytes()).await.unwrap();
                let r = read_response(&mut c, method == "HEAD").await.unwrap();
                let mut map = HeaderMap::new();
                for line in r.head.split("\r\n").skip(1) {
                    if let Some((n, v)) = line.split_once(':') {
                        map.append(
                            HeaderName::from_bytes(n.trim().as_bytes()).unwrap(),
                            HeaderValue::from_str(v.trim()).unwrap(),
                        );
                    }
                }
                Resp {
                    status: r.status,
                    headers: map,
                    body: r.body,
                }
            }
            Proto::H2 => {
                let c = tls_connect(self.anvil.addr, self.ca.client_config(&[b"h2"]), "a.test")
                    .await
                    .unwrap();
                let (sr, conn) = h2::client::handshake(c.stream).await.unwrap();
                tokio::spawn(conn);
                let mut b = Request::builder()
                    .method(method)
                    .uri(format!("https://{host}{path}"));
                for (n, v) in headers {
                    b = b.header(*n, *v);
                }
                let mut sr = sr.ready().await.unwrap();
                let (resp, _) = sr.send_request(b.body(()).unwrap(), true).unwrap();
                let resp = tokio::time::timeout(WAIT, resp).await.unwrap().unwrap();
                let (parts, mut body) = resp.into_parts();
                let mut data = Vec::new();
                while let Some(chunk) = tokio::time::timeout(WAIT, body.data()).await.unwrap() {
                    let chunk: Bytes = chunk.unwrap();
                    let _ = body.flow_control().release_capacity(chunk.len());
                    data.extend_from_slice(&chunk);
                }
                Resp {
                    status: parts.status.as_u16(),
                    headers: parts.headers,
                    body: data,
                }
            }
        }
    }

    /// A bot's unpaid GET: asserts the 402 and returns the decoded `PAYMENT-REQUIRED`.
    async fn challenge(&self, path: &str) -> Value {
        let r = self.send("GET", path, &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 402, "{:?} {path}: {r:?}", self.proto);
        r.decoded("payment-required")
    }

    /// A bot's GET with `signature`.
    async fn paid_get(&self, path: &str, signature: &str) -> Resp {
        self.send(
            "GET",
            path,
            &[("user-agent", BOT), ("payment-signature", signature)],
        )
        .await
    }

    /// Challenge, then pay with a signature built from the offer.
    async fn pay(&self, path: &str) -> Resp {
        let required = self.challenge(path).await;
        self.paid_get(path, &signature(&required)).await
    }

    /// The `n`th log line (1-based), waiting for it.
    async fn line(&self, n: usize) -> Value {
        let lines = self.anvil.log.lines(n).await;
        assert!(lines.len() >= n, "{:?}: {} lines", self.proto, lines.len());
        lines[n - 1].clone()
    }
}

/// A `PAYMENT-SIGNATURE` that passes anvil's local checks for the first offer in `required`:
/// `accepted` is the offer, `value` its amount, `to` its payTo, and the validity window spans
/// now. The signature bytes are a placeholder; the fake facilitator decides validity.
fn signature(required: &Value) -> String {
    let offer = &required["accepts"][0];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let payment = json!({
        "x402Version": 2,
        "resource": required["resource"],
        "accepted": offer,
        "payload": {
            "signature": format!("0x{}", "00".repeat(65)),
            "authorization": {
                "from": PAYER,
                "to": offer["payTo"],
                "value": offer["amount"],
                "validAfter": (now - 60).to_string(),
                "validBefore": (now + 300).to_string(),
                "nonce": format!("0x{}", "00".repeat(32)),
            }
        }
    });
    STANDARD.encode(payment.to_string())
}

fn scheme(proto: Proto) -> &'static str {
    match proto {
        Proto::H1 => "http",
        Proto::H2 => "https",
    }
}

// ---- tests ----

/// Regression: gating every request (or every bot request whatever the method) would charge
/// people and API clients. A browser, a request with no User-Agent, curl and a bot's POST
/// all get the page, and the facilitator is never called.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn people_and_apis_never_challenged() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let cases: [(&str, &[(&str, &str)]); 4] = [
            ("GET", &[("user-agent", BROWSER)]),
            ("GET", &[]),
            ("GET", &[("user-agent", CURL)]),
            ("POST", &[("user-agent", BOT)]),
        ];
        for (method, headers) in cases {
            let r = t.send(method, "/a", headers).await;
            assert_eq!(r.status, 200, "{proto:?} {method} {headers:?}: {r:?}");
            assert_eq!(r.text(), UPSTREAM_BODY, "{proto:?}");
            assert!(r.header("payment-required").is_none(), "{proto:?}");
        }
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
    }
}

/// Regression: a bot served without payment, an offer with the wrong amount, or an offer URL
/// that leaks the query string. The bot gets 402 with a decodable offer for the default
/// price, no upstream contact and no facilitator call.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn bot_gets_402_with_offer() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t
            .send("GET", "/article?utm=secret", &[("user-agent", BOT)])
            .await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(r.header("content-type"), Some("application/json"));
        let body: Value = serde_json::from_slice(&r.body).unwrap();
        assert_eq!(body, json!({"error": "payment required"}), "{proto:?}");
        let required = r.decoded("payment-required");
        assert_eq!(required["x402Version"], 2);
        assert!(required.get("error").is_none(), "{required}");
        assert_eq!(
            required["resource"]["url"],
            format!("{}://a.test/article", scheme(proto)),
            "{proto:?}"
        );
        let offer = &required["accepts"][0];
        assert_eq!(offer["amount"], "250000");
        assert_eq!(offer["scheme"], "exact");
        assert_eq!(offer["payTo"], PAY_TO);
        assert_eq!(offer["network"], "eip155:8453");
        assert!(t.up.seen().is_empty(), "{proto:?}");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        // Regression: the challenge logged as if the upstream had been contacted.
        let line = t.line(1).await;
        assert_eq!(line["outcome"], "proxy", "{line}");
        assert!(line["upstream"].is_null(), "{proto:?}: {line}");
        assert!(line["upstream_ms"].is_null(), "{line}");
    }
}

/// Regression: a verified payment that never settles (resource given away) or a paid response
/// with no receipt. The paid bot gets the page with a `PAYMENT-RESPONSE` holding the settle
/// result; verify and settle each run once.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn paid_bot_gets_page_and_payment_response() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.pay("/a").await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), UPSTREAM_BODY);
        let receipt = r.decoded("payment-response");
        assert_eq!(receipt["success"], true, "{receipt}");
        assert_eq!(receipt["payer"], PAYER);
        assert_eq!(receipt["network"], "eip155:8453");
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");
        // Regression: the bearer payment authorization forwarded upstream, where the
        // upstream (or its logs) could submit it first and make anvil's settle fail.
        let seen = &t.up.seen()[0];
        assert!(
            seen.header("payment-signature").is_none(),
            "{proto:?}: {seen:?}"
        );
        // An ungated request keeps the header (nothing to protect).
        let r = t
            .send(
                "GET",
                "/a",
                &[("user-agent", BROWSER), ("payment-signature", "kept")],
            )
            .await;
        assert_eq!(r.status, 200);
        let seen = &t.up.seen()[1];
        assert_eq!(seen.header("payment-signature").as_deref(), Some("kept"));
        // A paid local answer is settled the same way.
        let r = t.pay("/local").await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), LOCAL_BODY);
        assert_eq!(r.decoded("payment-response")["success"], true);
        assert_eq!(t.fake.settles(), 2, "{proto:?}");
    }
}

/// Regression: any path that lets the resource out without a settled payment. A bad header,
/// a verify that says invalid, a facilitator that is down, and a settle that fails (for a
/// proxied and a local answer) each get a 402 and never the body.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_body_without_settled_payment() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a").await;
        let sig = signature(&required);

        // A header that is not base64: 402 with the reason, no facilitator call.
        let r = t.paid_get("/a", "!!!not-base64").await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY));
        let again = r.decoded("payment-required");
        assert_eq!(again["error"], "invalid payment base64", "{again}");
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");

        // Verify says invalid.
        t.fake.script(vec![invalid()], vec![settled()]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY));
        assert_eq!(
            r.decoded("payment-required")["error"],
            "invalid_exact_evm_payload_signature"
        );
        assert_eq!(t.fake.settles(), 0);

        // The facilitator drops the connection.
        t.fake.script(vec![Answer::Drop], vec![settled()]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY));
        assert!(r.decoded("payment-required")["error"].is_string());
        assert_eq!(t.fake.settles(), 0);
        assert!(
            t.up.seen().is_empty(),
            "{proto:?}: unpaid requests reached the upstream"
        );

        // Settle fails on a proxied answer: the upstream body is discarded.
        t.fake
            .script(vec![valid()], vec![settle_refused("insufficient_funds")]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}: {r:?}");
        assert!(r.header("payment-required").is_none());
        let receipt = r.decoded("payment-response");
        assert_eq!(receipt["success"], false);
        assert_eq!(receipt["errorReason"], "insufficient_funds");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}");

        // Settle fails on a local answer.
        let required = t.challenge("/local").await;
        let r = t.paid_get("/local", &signature(&required)).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(LOCAL_BODY), "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-response")["errorReason"],
            "insufficient_funds"
        );

        // Settle itself fails (the facilitator drops the connection): the outcome on chain
        // is unknown, and the body is still withheld.
        t.fake.script(vec![valid()], vec![Answer::Drop]);
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?}: {r:?}");
        let receipt = r.decoded("payment-response");
        assert_eq!(receipt["success"], false);
        assert_eq!(
            receipt["errorReason"], "settle_outcome_unknown",
            "{receipt}"
        );
        let line = t.line(8).await;
        assert_eq!(line["x402"], "settle_failed", "{proto:?}: {line}");
        assert_eq!(line["status"], 402);
    }
}

/// Regression: trusting verify alone, so a payment replayed after it settled (the facilitator
/// refuses the second settle) still gets the page.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replay_settle_failure_gets_no_body() {
    for proto in PROTOS {
        let t = setup(proto).await;
        t.fake.script(
            vec![valid()],
            vec![settled(), settle_refused("invalid_transaction_state")],
        );
        let sig = signature(&t.challenge("/a").await);
        let first = t.paid_get("/a", &sig).await;
        assert_eq!(first.status, 200, "{proto:?}: {first:?}");
        assert_eq!(first.text(), UPSTREAM_BODY);
        let replay = t.paid_get("/a", &sig).await;
        assert_eq!(replay.status, 402, "{proto:?}: {replay:?}");
        assert!(!replay.text().contains(UPSTREAM_BODY), "{proto:?}");
        assert_eq!(
            replay.decoded("payment-response")["errorReason"],
            "invalid_transaction_state"
        );
        assert_eq!(t.fake.settles(), 2);
    }
}

/// Regression: charging for an error. A verified request whose upstream answers 500 gets
/// the 500 with no settle call and no receipt.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_error_not_settled() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.pay("/broken").await;
        assert_eq!(r.status, 500, "{proto:?}: {r:?}");
        assert_eq!(r.text(), "oops");
        assert!(r.header("payment-response").is_none());
        assert_eq!(t.fake.verifies(), 1, "{proto:?}");
        assert_eq!(t.fake.settles(), 0, "{proto:?}");
    }
}

/// Regression: gating `deny`. A denied bot is denied (403), with or without a payment, and
/// is never offered a price or sent to the facilitator.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn deny_not_charged() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.send("GET", "/denied", &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 403, "{proto:?}: {r:?}");
        assert!(r.header("payment-required").is_none());
        let sig = signature(&t.challenge("/a").await);
        let r = t.paid_get("/denied", &sig).await;
        assert_eq!(r.status, 403, "{proto:?}: {r:?}");
        assert!(r.header("payment-response").is_none());
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
    }
}

/// Regression: the site rule's price ignored (the listener's default offered), or a payment
/// for the default price accepted where the site asks for another.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn site_price_override_in_offer() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let cheap = t.challenge("/cheap/x").await;
        assert_eq!(cheap["accepts"][0]["amount"], "50000", "{proto:?}");
        // A payment built for the default price fails the local amount check.
        let full = signature(&t.challenge("/a").await);
        let r = t.paid_get("/cheap/x", &full).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            "payment amount differs from offer"
        );
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        let r = t.paid_get("/cheap/x", &signature(&cheap)).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
    }
}

/// Regression: the access log missing the gate's result or the payer, on either driver
/// (HTTP/2 writes its line from a separate struct).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn log_fields_x402_and_payer() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let check = async |n: usize, x402: Value, payer: Value| {
            let line = t.line(n).await;
            assert_eq!(line["x402"], x402, "{proto:?} line {n}: {line}");
            assert_eq!(line["payer"], payer, "{proto:?} line {n}: {line}");
            assert!(!line.to_string().contains("authorization"), "{line}");
        };
        t.send("GET", "/a", &[("user-agent", BROWSER)]).await;
        check(1, Value::Null, Value::Null).await;
        let sig = signature(&t.challenge("/a").await);
        check(2, json!("challenged"), Value::Null).await;
        assert!(t.line(2).await["upstream"].is_null());
        t.paid_get("/a", "!!!not-base64").await;
        check(3, json!("invalid"), Value::Null).await;
        t.paid_get("/a", &sig).await;
        check(4, json!("paid"), json!(PAYER)).await;
        assert_eq!(t.line(4).await["upstream"], "app");
        t.fake.script(vec![Answer::Drop], vec![settled()]);
        t.paid_get("/a", &sig).await;
        check(5, json!("facilitator_error"), Value::Null).await;
        t.fake
            .script(vec![valid()], vec![settle_refused("insufficient_funds")]);
        t.paid_get("/a", &sig).await;
        check(6, json!("settle_failed"), json!(PAYER)).await;
        let sig = signature(&t.challenge("/broken").await);
        t.paid_get("/broken", &sig).await;
        check(8, json!("not_settled"), json!(PAYER)).await;
        let line = t.line(8).await;
        assert_eq!(line["status"], 500);
    }
}

/// Regression: the facilitator client built once at startup and kept across reloads, or a
/// reload whose credentials cannot be used replacing the running config anyway (or printing
/// the secret).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn reload_rebuilds_facilitator() {
    for proto in PROTOS {
        let t = setup(proto).await;
        assert_eq!(t.pay("/a").await.status, 200, "{proto:?}");
        assert_eq!(t.fake.verifies(), 1);

        let second = fake(&t.ca).await;
        let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
        let moved = text.replace(&t.fake.url, &second.url);
        std::fs::write(&t.anvil.config_path, &moved).unwrap();
        t.anvil.reload.reload().await.unwrap();
        assert_eq!(t.pay("/a").await.status, 200, "{proto:?}");
        assert_eq!(
            second.verifies(),
            1,
            "{proto:?}: the reload did not move the client"
        );
        assert_eq!(second.settles(), 1);
        assert_eq!(t.fake.verifies(), 1);

        // A CDP secret that compiles (the file is mode 600 with both lines) but cannot be
        // used: the reload fails without echoing it and the running facilitator stays.
        let third = fake(&t.ca).await;
        let secret = "NOT-BASE64-PLACEHOLDER-SECRET";
        let creds = t.anvil.config_path.with_file_name("creds");
        std::fs::write(
            &creds,
            format!("key_id 00000000-0000-0000-0000-000000000000\nkey_secret {secret}\n"),
        )
        .unwrap();
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
        }
        let cdp = moved.replace(
            &format!("facilitator = \"{}\"", second.url),
            &format!(
                "facilitator = \"{}\"\nauth = \"cdp\"\ncredentials_file = \"creds\"",
                third.url
            ),
        );
        std::fs::write(&t.anvil.config_path, &cdp).unwrap();
        let errors = t.anvil.reload.reload().await.unwrap_err();
        assert!(!errors.is_empty());
        assert!(
            errors.iter().all(|e| !e.contains(secret)),
            "secret in {errors:?}"
        );
        assert_eq!(t.pay("/a").await.status, 200, "{proto:?}");
        assert_eq!(
            second.verifies(),
            2,
            "{proto:?}: the old runtime was not kept"
        );
        assert!(third.calls.lock().unwrap().is_empty());
    }
}

/// Regression: a startup whose CDP secret cannot be used serving anyway (with no working
/// facilitator) or naming the secret in its error.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn startup_fails_on_unusable_credentials() {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let secret = "NOT-BASE64-PLACEHOLDER-SECRET";
    let creds = dir.path().join("creds");
    std::fs::write(
        &creds,
        format!("key_id 00000000-0000-0000-0000-000000000000\nkey_secret {secret}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
    let up = closed_port().await;
    let cfg = config_text(Proto::H1, up, "https://127.0.0.1:9/base", "").replace(
        "facilitator = \"https://127.0.0.1:9/base\"",
        "facilitator = \"https://127.0.0.1:9/base\"\nauth = \"cdp\"\ncredentials_file = \"creds\"",
    );
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, cfg).unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    let policy = anvil_policy::Policy::compile(&loaded).unwrap();
    let err = anvil::ReloadHandle::new(&loaded, policy, None)
        .err()
        .expect("startup must fail");
    assert!(err.starts_with("x402 facilitator"), "{err}");
    assert!(!err.contains(secret), "{err}");
}

/// Regression: a rule that marks every method charging a bot's POST (spec 4.2: only GET and
/// HEAD are ever charged). The `/any` rule matches bots with no method test.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn only_get_and_head_are_charged() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.send("POST", "/any/x", &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), UPSTREAM_BODY);
        assert!(r.header("payment-required").is_none());
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        // The same rule does gate a GET.
        assert_eq!(
            t.challenge("/any/x").await["accepts"][0]["amount"],
            "250000"
        );
    }
}

/// Regression: HEAD left ungated (a free peek at the paid headers) or settled with a body.
/// An unpaid HEAD gets 402; a paid one gets 200 with a receipt, no body, and is settled.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn head_is_gated_and_settled() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.send("HEAD", "/a", &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert!(r.body.is_empty());
        let required = r.decoded("payment-required");
        let r = t
            .send(
                "HEAD",
                "/a",
                &[
                    ("user-agent", BOT),
                    ("payment-signature", &signature(&required)),
                ],
            )
            .await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert!(r.body.is_empty(), "{proto:?}: {r:?}");
        assert_eq!(r.decoded("payment-response")["success"], true);
        assert_eq!(t.fake.settles(), 1, "{proto:?}");
    }
}

/// Regression: the offer's resource URL dropping a non-default port (the client then pays
/// for a different resource), or naming the default one.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn offer_url_keeps_non_default_port() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let (other, default) = match proto {
            Proto::H1 => ("8080", "80"),
            Proto::H2 => ("8443", "443"),
        };
        let s = scheme(proto);
        for (port, want) in [
            (other, format!("{s}://a.test:{other}/p")),
            (default, format!("{s}://a.test/p")),
        ] {
            let host = format!("a.test:{port}");
            let r = t
                .send_to(&host, "GET", "/p?q=1", &[("user-agent", BOT)])
                .await;
            assert_eq!(r.status, 402, "{proto:?} {host}: {r:?}");
            assert_eq!(
                r.decoded("payment-required")["resource"]["url"],
                want.as_str()
            );
        }
    }
}

/// Regression: an upstream's own `PAYMENT-RESPONSE` or `PAYMENT-REQUIRED` reaching the client
/// of a gated request (a forged receipt), whether anvil settled or not.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn upstream_payment_headers_stripped() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let r = t.pay("/forged").await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.headers.get_all("payment-response").iter().count(), 1);
        assert_eq!(r.decoded("payment-response")["success"], true, "{r:?}");
        assert!(r.header("payment-required").is_none(), "{proto:?}: {r:?}");
        let r = t.pay("/forged-500").await;
        assert_eq!(r.status, 500, "{proto:?}: {r:?}");
        assert!(r.header("payment-response").is_none(), "{proto:?}: {r:?}");
        assert!(r.header("payment-required").is_none(), "{proto:?}: {r:?}");
    }
}

/// Regression: the facilitator in-flight cap kept per config snapshot, so a reload opens a
/// second set of 64 calls on top of the old snapshot's. With 64 calls hanging on the old
/// facilitator, a paid request after a reload gets 402 at once and never reaches the new one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn in_flight_cap_spans_reloads() {
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let sig = signature(&t.challenge("/a").await);
        t.fake.script(vec![Answer::Hang], vec![settled()]);
        let mut held = Vec::new();
        for _ in 0..anvil_x402::MAX_IN_FLIGHT {
            let (t, sig) = (t.clone(), sig.clone());
            held.push(tokio::spawn(
                async move { t.paid_get("/a", &sig).await.status },
            ));
        }
        let deadline = tokio::time::Instant::now() + WAIT;
        while t.fake.verifies() < anvil_x402::MAX_IN_FLIGHT {
            assert!(
                tokio::time::Instant::now() < deadline,
                "{proto:?}: calls never in flight"
            );
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
        let second = fake(&t.ca).await;
        let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
        std::fs::write(&t.anvil.config_path, text.replace(&t.fake.url, &second.url)).unwrap();
        t.anvil.reload.reload().await.unwrap();
        let r = t.paid_get("/a", &sig).await;
        assert_eq!(r.status, 402, "{proto:?}: {r:?}");
        assert_eq!(
            r.decoded("payment-required")["error"],
            "facilitator calls in flight limit reached"
        );
        assert!(second.calls.lock().unwrap().is_empty(), "{proto:?}");
        for h in held {
            assert_eq!(h.await.unwrap(), 402);
        }
    }
}
