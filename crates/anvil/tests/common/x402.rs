//! Shared x402 test support: a fake facilitator on loopback (TLS, behind a throwaway test CA),
//! anvil started against it, and a client for HTTP/1 and HTTP/2. Nothing here contacts a real
//! facilitator, chain, wallet or API, and every address is a placeholder.
#![allow(dead_code)]

use super::*;
use anvil::AccessLog;
use base64::Engine as _;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::{HeaderMap, HeaderName, HeaderValue, Request};
use serde_json::{Value, json};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{SystemTime, UNIX_EPOCH};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

/// Verify calls in flight at most: the shared permits less the ones kept for settle.
pub const VERIFY_CAP: usize = anvil_x402::MAX_IN_FLIGHT - anvil_x402::SETTLE_RESERVE;

pub const PAY_TO: &str = "0x0000000000000000000000000000000000000001";
pub const PAYER: &str = "0x0000000000000000000000000000000000000002";
pub const UPSTREAM_BODY: &str = "the paid article";
pub const LOCAL_BODY: &str = "LOCAL-SECRET";
pub const BOT: &str = "GPTBot/1.0 (+https://openai.com/gptbot)";
pub const BROWSER: &str = "Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Safari/605.1.15";
pub const CURL: &str = "curl/8.5.0";

// ---- fake facilitator ----

/// One scripted facilitator answer.
#[derive(Clone)]
pub enum Answer {
    /// 200 with this JSON body.
    Json(Value),
    /// Close the connection without answering.
    Drop,
    /// Never answer (the call stays in flight until anvil's timeout).
    Hang,
    /// Wait this long, then answer 200 with this JSON body.
    Slow(std::time::Duration, Value),
}

pub fn valid() -> Answer {
    Answer::Json(json!({"isValid": true, "payer": PAYER}))
}

pub fn invalid() -> Answer {
    Answer::Json(json!({
        "isValid": false,
        "invalidReason": "invalid_exact_evm_payload_signature",
        "payer": PAYER,
    }))
}

pub fn settled() -> Answer {
    Answer::Json(json!({
        "success": true,
        "payer": PAYER,
        "transaction": format!("0x{}", "ab".repeat(32)),
        "network": "eip155:8453",
    }))
}

pub fn settle_refused(reason: &str) -> Answer {
    Answer::Json(json!({
        "success": false,
        "errorReason": reason,
        "payer": PAYER,
        "transaction": "",
        "network": "eip155:8453",
    }))
}

/// Answers in order; the last one repeats.
pub type Queue = Arc<Mutex<Vec<Answer>>>;

pub fn next(q: &Queue) -> Answer {
    let mut q = q.lock().unwrap();
    if q.len() > 1 {
        q.remove(0)
    } else {
        q[0].clone()
    }
}

pub struct Fake {
    pub url: String,
    pub verify: Queue,
    pub settle: Queue,
    /// Request paths seen, in order.
    pub calls: Arc<Mutex<Vec<String>>>,
    /// The request line and headers of each call.
    pub heads: Arc<Mutex<Vec<String>>>,
    /// The `Authorization` header of each call that had one.
    pub auth: Arc<Mutex<Vec<String>>>,
    /// The JSON body of each call, in order.
    pub bodies: Arc<Mutex<Vec<Value>>>,
}

impl Fake {
    pub fn script(&self, verify: Vec<Answer>, settle: Vec<Answer>) {
        *self.verify.lock().unwrap() = verify;
        *self.settle.lock().unwrap() = settle;
    }

    pub fn count(&self, suffix: &str) -> usize {
        let calls = self.calls.lock().unwrap();
        calls.iter().filter(|p| p.ends_with(suffix)).count()
    }

    pub fn verifies(&self) -> usize {
        self.count("/verify")
    }

    pub fn settles(&self) -> usize {
        self.count("/settle")
    }

    /// The JSON body of each call to `suffix`, in order. Never print one: it holds a payment.
    pub fn sent_to(&self, suffix: &str) -> Vec<Value> {
        let calls = self.calls.lock().unwrap();
        let bodies = self.bodies.lock().unwrap();
        let both = calls.iter().zip(bodies.iter());
        let to = both.filter(|(path, _)| path.ends_with(suffix));
        to.map(|(_, body)| body.clone()).collect()
    }

    /// Whether every settle call carried the authorization of `sig`, and there were `n`.
    pub fn settled_only(&self, sig: &str, n: usize) -> bool {
        let nonce = nonce_of(sig);
        let sent = self.sent_to("/settle");
        sent.len() == n
            && sent
                .iter()
                .all(|b| b["paymentPayload"]["payload"]["authorization"]["nonce"] == nonce)
    }
}

/// The decoded payment of a `PAYMENT-SIGNATURE`.
pub fn payment_of(sig: &str) -> Value {
    serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap()
}

pub fn nonce_of(sig: &str) -> Value {
    payment_of(sig)["payload"]["authorization"]["nonce"].clone()
}

/// `sig` with `edit` applied to its payment.
pub fn edited(sig: &str, edit: impl FnOnce(&mut Value)) -> String {
    let mut payment = payment_of(sig);
    edit(&mut payment);
    STANDARD.encode(payment.to_string())
}

/// A fake facilitator at `https://127.0.0.1:<port>/base`, its certificate signed by `ca`.
/// It answers verify with "valid" and settle with "settled" until scripted otherwise.
pub async fn fake(ca: &Ca) -> Fake {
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
    let auth: Arc<Mutex<Vec<String>>> = Arc::default();
    let bodies: Arc<Mutex<Vec<Value>>> = Arc::default();
    let heads: Arc<Mutex<Vec<String>>> = Arc::default();
    let h = heads.clone();
    let (v, s, c, au) = (verify.clone(), settle.clone(), calls.clone(), auth.clone());
    let b = bodies.clone();
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let h = h.clone();
            let (acceptor, v, s, c, au, b) = (
                acceptor.clone(),
                v.clone(),
                s.clone(),
                c.clone(),
                au.clone(),
                b.clone(),
            );
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let mut r = Reader::new(tls);
                while let Some(head) = r.read_head().await {
                    let Some(sent) = r.read_body(&head).await else {
                        return;
                    };
                    if let Ok(sent) = serde_json::from_slice(&sent) {
                        b.lock().unwrap().push(sent);
                    }
                    h.lock().unwrap().push(head.clone());
                    let path = head.split(' ').nth(1).unwrap_or("").to_owned();
                    c.lock().unwrap().push(path.clone());
                    if let Some(a) = header(&head, "authorization") {
                        au.lock().unwrap().push(a);
                    }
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
                        Answer::Slow(wait, body) => {
                            tokio::time::sleep(wait).await;
                            body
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
        heads,
        auth,
        bodies,
    }
}

// ---- anvil under test ----

#[derive(Clone, Copy, Debug)]
pub enum Proto {
    H1,
    H2,
}

pub const PROTOS: [Proto; 2] = [Proto::H1, Proto::H2];

pub struct T {
    pub anvil: Anvil,
    pub up: Upstream,
    pub fake: Fake,
    pub ca: Ca,
    pub proto: Proto,
    /// Always for HTTP/2.
    pub tls: bool,
    pub dir: tempfile::TempDir,
    /// The upstream holds a request for `/held-<n>` until `held[n]` is set to true.
    pub held: [tokio::sync::watch::Sender<bool>; 2],
}

/// Bots' GETs are payment-gated at the default price (0.25 USD, 250000 atomic); `/cheap`
/// costs 0.05 on the site; `/denied` is denied; `/local` is answered locally; the upstream
/// answers `/broken` with a 500 (and `/flaky` with one the second time), holds `/held-<n>` until `T::held[n]` opens, and answers
/// everything else with `UPSTREAM_BODY`.
pub fn config_text(
    proto: Proto,
    up: std::net::SocketAddr,
    facilitator: &str,
    certs: &str,
) -> String {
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
# One client holds more requests than the default share (live limit / 8): the 0.5.0 limits.
adaptive_limit = false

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

pub async fn setup(proto: Proto) -> T {
    setup_with(proto, |cfg, _dir| cfg).await
}

/// `setup`, with `edit` applied to the config text; it gets the temp dir (where `anvil.toml`
/// and any files it names live; relative paths resolve against it).
pub async fn setup_with(proto: Proto, edit: impl FnOnce(String, &std::path::Path) -> String) -> T {
    setup_on(proto, edit).await
}

/// `setup_with`, over TLS for HTTP/1 too.
pub async fn setup_tls(proto: Proto, edit: impl FnOnce(String, &std::path::Path) -> String) -> T {
    let mut t = setup_on(Proto::H2, edit).await;
    t.proto = proto;
    t
}

/// The listener of `proto`: cleartext for HTTP/1, TLS for HTTP/2.
async fn setup_on(proto: Proto, edit: impl FnOnce(String, &std::path::Path) -> String) -> T {
    let ca = Ca::new();
    let fake = fake(&ca).await;
    let held = [
        tokio::sync::watch::channel(false),
        tokio::sync::watch::channel(false),
    ];
    let opens = [held[0].1.clone(), held[1].1.clone()];
    // `/flaky` answers 500 to its second request only.
    let flaky = AtomicUsize::new(0);
    let up = upstream(move |r| {
        let line = r.request_line();
        if let Some(n) = (0..opens.len()).find(|n| line.contains(&format!("/held-{n} "))) {
            let mut steps = vec![Step::Until(opens[n].clone())];
            steps.extend(ok(UPSTREAM_BODY));
            return steps;
        }
        // Payment headers no upstream may set on a gated response.
        let forged = "Payment-Response: forged\r\nPayment-Required: forged\r\n";
        let write = |s: String| vec![Step::Write(s.into_bytes())];
        let failing = line.contains("/flaky") && flaky.fetch_add(1, Ordering::SeqCst) == 1;
        if failing || line.contains("/broken") {
            write("HTTP/1.1 500 Internal Server Error\r\nContent-Length: 4\r\n\r\noops".into())
        } else if line.contains("/cached") {
            write(format!(
                "HTTP/1.1 200 OK\r\nCache-Control: public, max-age=600\r\n\
                 CDN-Cache-Control: public\r\nX-Accel-Expires: 600\r\n\
                 Vendor-CDN-Cache-Control: public\r\nSurrogate-Control: max-age=600\r\n\
                 Content-Length: {}\r\n\r\n{UPSTREAM_BODY}",
                UPSTREAM_BODY.len()
            ))
        } else if line.contains("/forged-500") {
            write(format!(
                "HTTP/1.1 500 Internal Server Error\r\n{forged}Payment-Receipt: forged\r\n\
                 Cache-Control: public, max-age=600\r\nContent-Length: 4\r\n\r\noops"
            ))
        } else if line.contains("/forged") {
            write(format!(
                "HTTP/1.1 200 OK\r\n{forged}Payment-Receipt: forged\r\nContent-Length: {}\r\n\r\n{UPSTREAM_BODY}",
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
    let cfg = edit(cfg, dir.path());
    let tls = match proto {
        Proto::H1 => None,
        Proto::H2 => Some(server_tls(&certs, Some("a"))),
    };
    let log = LogBuf::default();
    let access = AccessLog::new(Box::new(log.clone()));
    let anvil = start_with_roots(&cfg, access, log, tls, Some(ca.roots())).await;
    let [(open0, _), (open1, _)] = held;
    T {
        anvil,
        up,
        fake,
        ca,
        proto,
        tls: matches!(proto, Proto::H2),
        dir,
        held: [open0, open1],
    }
}

#[derive(Debug)]
pub struct Resp {
    pub status: u16,
    pub headers: HeaderMap,
    pub body: Vec<u8>,
}

impl Resp {
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers.get(name).map(|v| v.to_str().unwrap())
    }

    pub fn text(&self) -> String {
        String::from_utf8_lossy(&self.body).into_owned()
    }

    /// The base64 JSON header `name`, decoded.
    pub fn decoded(&self, name: &str) -> Value {
        let v = self
            .header(name)
            .unwrap_or_else(|| panic!("no {name}: {self:?}"));
        serde_json::from_slice(&STANDARD.decode(v).unwrap()).unwrap()
    }
}

async fn exchange<S>(mut c: Reader<S>, req: &str, head: bool) -> Response
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    c.stream.write_all(req.as_bytes()).await.unwrap();
    read_response(&mut c, head).await.unwrap()
}

impl T {
    /// One request on a new connection, Host `a.test`.
    pub async fn send(&self, method: &str, path: &str, headers: &[(&str, &str)]) -> Resp {
        self.send_to("a.test", method, path, headers).await
    }

    /// One request on a new connection with Host (or `:authority`) `host`.
    pub async fn send_to(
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
                let head = method == "HEAD";
                let r = if !self.tls {
                    exchange(self.anvil.connect().await, &req, head).await
                } else {
                    let cfg = self.ca.client_config(&[b"http/1.1"]);
                    let c = tls_connect(self.anvil.addr, cfg, "a.test").await;
                    exchange(c.unwrap(), &req, head).await
                };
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
    pub async fn challenge(&self, path: &str) -> Value {
        let r = self.send("GET", path, &[("user-agent", BOT)]).await;
        assert_eq!(r.status, 402, "{:?} {path}: {r:?}", self.proto);
        r.decoded("payment-required")
    }

    /// A bot's GET with `signature`.
    pub async fn paid_get(&self, path: &str, signature: &str) -> Resp {
        self.send(
            "GET",
            path,
            &[("user-agent", BOT), ("payment-signature", signature)],
        )
        .await
    }

    /// Challenge, then pay with a signature built from the offer.
    pub async fn pay(&self, path: &str) -> Resp {
        let required = self.challenge(path).await;
        self.paid_get(path, &signature(&required)).await
    }

    /// Waits for the `total` lines of the requests made so far, then returns the `count` of
    /// them that have all of `want`'s fields, failing unless there are exactly that many.
    /// A line is written after its answer is sent, so two requests can log in either order:
    /// only a line that no request can overtake may be read by position, with [`T::line`].
    pub async fn found(&self, total: usize, count: usize, want: &[(&str, Value)]) -> Vec<Value> {
        let lines = self.anvil.log.lines(total).await;
        assert_eq!(lines.len(), total, "{:?}: {lines:?}", self.proto);
        let found: Vec<_> = lines
            .iter()
            .filter(|l| want.iter().all(|(key, value)| l[*key] == *value))
            .cloned()
            .collect();
        assert_eq!(found.len(), count, "{:?} {want:?}: {lines:?}", self.proto);
        found
    }

    /// [`T::found`] for exactly one line.
    pub async fn one(&self, total: usize, want: &[(&str, Value)]) -> Value {
        self.found(total, 1, want).await.remove(0)
    }

    /// The `n`th log line (1-based), waiting for it.
    pub async fn line(&self, n: usize) -> Value {
        let lines = self.anvil.log.lines(n).await;
        assert!(lines.len() >= n, "{:?}: {} lines", self.proto, lines.len());
        lines[n - 1].clone()
    }
}

/// A `PAYMENT-SIGNATURE` that passes anvil's local checks for the first offer in `required`:
/// `accepted` is the offer, `value` its amount, `to` its payTo, and the validity window spans
/// now and ends `maxTimeoutSeconds` later, as a client following the spec signs it. Each call
/// has a new nonce, so it is a new authorization; reuse the string to replay one. The signature
/// bytes are a placeholder; the fake facilitator decides validity. The offer's `extensions`
/// are sent back, as clients do.
pub fn signature(required: &Value) -> String {
    use std::sync::atomic::AtomicU64;
    static NONCE: AtomicU64 = AtomicU64::new(1);
    let nonce = NONCE.fetch_add(1, Ordering::Relaxed);
    let offer = &required["accepts"][0];
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let mut payment = json!({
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
                "validBefore": (now + offer["maxTimeoutSeconds"].as_u64().unwrap()).to_string(),
                "nonce": format!("0x{nonce:064x}"),
            }
        }
    });
    if let Some(extensions) = required.get("extensions") {
        payment["extensions"] = extensions.clone();
    }
    STANDARD.encode(payment.to_string())
}

/// `sig` as a client that drops the offer's `extensions` sends it.
pub fn without_ticket(sig: &str) -> String {
    let mut p: Value = serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
    p.as_object_mut().unwrap().remove("extensions");
    STANDARD.encode(p.to_string())
}

pub fn scheme(proto: Proto) -> &'static str {
    match proto {
        Proto::H1 => "http",
        Proto::H2 => "https",
    }
}

/// Polls `done` until it holds, failing after `WAIT`.
pub async fn until(what: &str, done: impl Fn() -> bool) {
    tokio::time::timeout(WAIT, async {
        while !done() {
            tokio::time::sleep(std::time::Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or_else(|_| panic!("{what}: not within {WAIT:?}"));
}

// ---- the `Payment` scheme ----
// No message here prints a whole answer: a 402's offer has a ticket.

/// The one `WWW-Authenticate: Payment` challenge of a 402, as a client echoes it.
pub fn challenge(r: &Resp) -> Value {
    assert_eq!(r.status, 402, "status {}", r.status);
    assert_eq!(r.header("cache-control"), Some("no-store"), "cache-control");
    let all: Vec<_> = r.headers.get_all("www-authenticate").iter().collect();
    let [one] = all[..] else {
        panic!("not one challenge: {}", all.len())
    };
    let params = one.to_str().unwrap().strip_prefix("Payment ").unwrap();
    let pairs = params.split(", ").map(|p| {
        let (k, v) = p.split_once('=').unwrap();
        let v = v.strip_prefix('"').unwrap().strip_suffix('"').unwrap();
        (k.to_owned(), json!(v))
    });
    Value::Object(pairs.collect())
}

/// What a client signs for `challenge`: its own amount and recipient, for a minute.
pub fn credential(challenge: &Value) -> Value {
    let request = challenge["request"].as_str().unwrap();
    let request: Value = serde_json::from_slice(&URL_SAFE_NO_PAD.decode(request).unwrap()).unwrap();
    let text = |k: &str| challenge[k].as_str().unwrap();
    let nonce = &anvil_x402::auth_scheme::nonces(text("id"), text("realm"))[1];
    let now = SystemTime::now().duration_since(UNIX_EPOCH).unwrap();
    json!({
        "challenge": challenge,
        "payload": {
            "type": "authorization",
            "from": PAYER,
            "to": request["recipient"],
            "value": request["amount"],
            "validAfter": "0",
            "validBefore": (now.as_secs() + 60).to_string(),
            "nonce": nonce,
            "signature": format!("0x{}", "00".repeat(65)),
        }
    })
}

/// `credential` as `Authorization` sends it.
pub fn sent(credential: &Value) -> String {
    let token = URL_SAFE_NO_PAD.encode(credential.to_string());
    format!("Payment {token}")
}
