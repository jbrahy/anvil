//! Facilitator client tests against a fake facilitator: a hyper HTTPS server on loopback with a
//! throwaway rcgen test CA. Nothing here contacts a real facilitator, chain, wallet or API.

use anvil_x402::{
    FacError, Facilitator, FacilitatorAuth, FacilitatorConfig, InstanceId, Jwt, MAX_FIELD_BYTES,
    MAX_IN_FLIGHT, PaymentRequirements, SETTLE_RESERVE,
};
use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use hyper::body::Incoming;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::RootCertStore;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use std::convert::Infallible;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, SystemTime};
use tokio::net::TcpListener;
use tokio::sync::Semaphore;
use tokio_rustls::TlsAcceptor;

const KEY_ID: &str = "11111111-2222-3333-4444-555555555555";

#[derive(Clone, Copy)]
enum Mode {
    Ok,
    /// Waits until the test adds permits to `gate`.
    Gated,
    Huge,
    NotJson,
    Status(u16),
    /// A 200 with this exact body.
    Json(&'static str),
}

#[derive(Debug, Clone)]
struct Seen {
    path: String,
    auth: Option<String>,
    instance: Option<String>,
    body: Vec<u8>,
}

struct Fake {
    addr: SocketAddr,
    roots: RootCertStore,
    seen: Arc<Mutex<Vec<Seen>>>,
    gate: Arc<Semaphore>,
}

impl Fake {
    fn url(&self) -> String {
        format!("https://{}/base", self.addr)
    }

    fn facilitator(&self, auth: FacilitatorAuth) -> Facilitator {
        Facilitator::new(
            FacilitatorConfig {
                url: self.url(),
                auth,
            },
            self.roots.clone(),
        )
        .unwrap()
    }

    fn seen(&self) -> Vec<Seen> {
        self.seen.lock().unwrap().clone()
    }
}

async fn fake(mode: Mode) -> Fake {
    fake_on(mode, "127.0.0.1").await
}

/// A fake that listens on, and has its certificate for, the loopback address `ip`.
async fn fake_on(mode: Mode, ip: &str) -> Fake {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let mut leaf = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    let ip: std::net::IpAddr = ip.parse().unwrap();
    leaf.subject_alt_names = vec![rcgen::SanType::IpAddress(ip)];
    let leaf_key = rcgen::KeyPair::generate().unwrap();
    let leaf_cert = leaf.signed_by(&leaf_key, &issuer).unwrap();

    let server = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(
        vec![leaf_cert.der().clone()],
        PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(leaf_key.serialize_der())),
    )
    .unwrap();
    let acceptor = TlsAcceptor::from(Arc::new(server));
    let listener = TcpListener::bind((ip, 0)).await.unwrap();
    let addr = listener.local_addr().unwrap();
    let seen: Arc<Mutex<Vec<Seen>>> = Arc::default();
    let gate = Arc::new(Semaphore::new(0));
    let (seen2, gate2) = (seen.clone(), gate.clone());
    tokio::spawn(async move {
        loop {
            let Ok((tcp, _)) = listener.accept().await else {
                return;
            };
            let (acceptor, seen, gate) = (acceptor.clone(), seen2.clone(), gate2.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let svc = service_fn(move |req: Request<Incoming>| {
                    let (seen, gate) = (seen.clone(), gate.clone());
                    async move { Ok::<_, Infallible>(handle(req, mode, seen, gate).await) }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    Fake {
        addr,
        roots,
        seen,
        gate,
    }
}

async fn handle(
    req: Request<Incoming>,
    mode: Mode,
    seen: Arc<Mutex<Vec<Seen>>>,
    gate: Arc<Semaphore>,
) -> Response<String> {
    use http_body_util::BodyExt;
    let path = req.uri().path().to_owned();
    let auth = req
        .headers()
        .get("authorization")
        .map(|v| v.to_str().unwrap().to_owned());
    let instance = req
        .headers()
        .get("anvil-instance")
        .map(|v| v.to_str().unwrap().to_owned());
    let body = req.into_body().collect().await.unwrap().to_bytes().to_vec();
    seen.lock().unwrap().push(Seen {
        path: path.clone(),
        auth,
        instance,
        body,
    });
    let answer = if path.ends_with("/verify") {
        json!({"isValid": true, "payer": "0x1111111111111111111111111111111111111111"})
    } else {
        json!({"success": true, "payer": "0x1111111111111111111111111111111111111111",
               "transaction": "0xabc", "network": "eip155:8453"})
    };
    match mode {
        Mode::Ok => Response::new(answer.to_string()),
        Mode::Gated => {
            let _ = gate.acquire().await.map(|p| p.forget());
            Response::new(answer.to_string())
        }
        Mode::Huge => Response::new(format!(
            "{{\"isValid\":true,\"pad\":\"{}\"}}",
            "a".repeat(70_000)
        )),
        Mode::Json(body) => Response::new(body.to_owned()),
        Mode::NotJson => Response::new("<html>not json</html>".to_owned()),
        Mode::Status(code) => Response::builder()
            .status(code)
            .body(answer.to_string())
            .unwrap(),
    }
}

fn requirements() -> PaymentRequirements {
    PaymentRequirements {
        scheme: "exact".to_owned(),
        network: "eip155:8453".to_owned(),
        amount: "250000".to_owned(),
        asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".to_owned(),
        pay_to: "0xabcdefabcdefabcdefabcdefabcdefabcdefabcd".to_owned(),
        max_timeout_seconds: 60,
        extra: json!({"name": "USD Coin", "version": "2"}),
    }
}

/// The client's original payment, with a field this crate does not model.
fn client_payment() -> Value {
    json!({
        "x402Version": 2,
        "accepted": requirements(),
        "payload": {"signature": "0xSIGNATURE-SECRET", "authorization": {"value": "250000"}},
        "extensions": {"future": {"nested": [1, 2, 3], "flag": true}}
    })
}

/// A locally generated CDP-style secret: base64 of seed then public key.
fn cdp_key() -> (String, VerifyingKey) {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed).unwrap();
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let mut both = seed.to_vec();
    both.extend_from_slice(key.verifying_key().as_bytes());
    (STANDARD.encode(both), key.verifying_key())
}

fn cdp_auth(secret: &str) -> FacilitatorAuth {
    FacilitatorAuth::Cdp {
        key_id: KEY_ID.to_owned(),
        key_secret: secret.to_owned(),
    }
}

fn part(token: &str, i: usize) -> Value {
    serde_json::from_slice(
        &URL_SAFE_NO_PAD
            .decode(token.split('.').nth(i).unwrap())
            .unwrap(),
    )
    .unwrap()
}

/// Regression caught: the request body is not `{x402Version, paymentPayload,
/// paymentRequirements}` or the facilitator is posted to the wrong path; and a re-serialized
/// typed payload drops unknown client fields such as `extensions` before the facilitator sees them.
#[tokio::test]
async fn verify_and_settle_roundtrip() {
    let f = fake(Mode::Ok).await;
    let fac = f.facilitator(FacilitatorAuth::None);
    let v = fac
        .verify(&client_payment(), &requirements())
        .await
        .unwrap();
    assert!(v.is_valid);
    assert_eq!(
        v.payer.as_deref(),
        Some("0x1111111111111111111111111111111111111111")
    );
    let s = fac
        .settle(&client_payment(), &requirements())
        .await
        .unwrap();
    assert!(s.success);
    assert_eq!(s.transaction, "0xabc");

    let seen = f.seen();
    assert_eq!(seen.len(), 2);
    assert_eq!(seen[0].path, "/base/verify");
    assert_eq!(seen[1].path, "/base/settle");
    for call in &seen {
        let body: Value = serde_json::from_slice(&call.body).unwrap();
        assert_eq!(body["x402Version"], 2);
        assert_eq!(body["paymentPayload"], client_payment());
        assert_eq!(
            body["paymentPayload"]["extensions"]["future"]["nested"],
            json!([1, 2, 3])
        );
        assert_eq!(
            body["paymentRequirements"],
            serde_json::to_value(requirements()).unwrap()
        );
    }
}

/// Regression caught: the JWT has a wrong header or claim, a wrong `uri` (scheme, port or query
/// included), a wrong lifetime, a reused nonce, or a signature the public key does not verify.
#[test]
fn cdp_jwt_fields_and_signature() {
    let (secret, public) = cdp_key();
    let jwt = Jwt::new(KEY_ID, &secret).unwrap();
    let now = SystemTime::UNIX_EPOCH + Duration::from_secs(1_700_000_000);
    let token = jwt
        .sign(
            "POST",
            &"https://api.example.test:8443/platform/v2/x402/verify?x=1"
                .parse()
                .unwrap(),
            now,
        )
        .unwrap();

    let header = part(&token, 0);
    assert_eq!(header["alg"], "EdDSA");
    assert_eq!(header["typ"], "JWT");
    assert_eq!(header["kid"], KEY_ID);
    assert!(header["nonce"].as_str().unwrap().len() >= 16);

    let claims = part(&token, 1);
    assert_eq!(
        claims,
        json!({
            "iss": "cdp",
            "sub": KEY_ID,
            "aud": ["cdp_service"],
            "nbf": 1_700_000_000u64,
            "exp": 1_700_000_120u64,
            "uris": ["POST api.example.test/platform/v2/x402/verify"],
        })
    );

    let (input, sig) = token.rsplit_once('.').unwrap();
    let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap();
    public.verify(input.as_bytes(), &sig).unwrap();
    let mut tampered = input.to_owned();
    tampered.push('x');
    assert!(public.verify(tampered.as_bytes(), &sig).is_err());

    let again = jwt
        .sign(
            "POST",
            &"https://api.example.test/platform/v2/x402/verify"
                .parse()
                .unwrap(),
            now,
        )
        .unwrap();
    assert_ne!(part(&again, 0)["nonce"], header["nonce"]);
}

/// Regression caught: the client sends the JWT in the wrong scheme or header, or signs for a
/// different path than the one it calls, so the facilitator rejects every request.
#[tokio::test]
async fn cdp_jwt_sent_as_bearer() {
    let f = fake(Mode::Ok).await;
    let (secret, public) = cdp_key();
    let fac = f.facilitator(cdp_auth(&secret));
    fac.verify(&client_payment(), &requirements())
        .await
        .unwrap();
    fac.settle(&client_payment(), &requirements())
        .await
        .unwrap();
    let seen = f.seen();
    for (call, path) in seen.iter().zip(["/base/verify", "/base/settle"]) {
        let token = call
            .auth
            .as_deref()
            .unwrap()
            .strip_prefix("Bearer ")
            .unwrap();
        let claims = part(token, 1);
        assert_eq!(
            claims["uris"].as_array().unwrap(),
            &vec![json!(format!("POST 127.0.0.1{path}"))],
            "uris is an array of exactly one entry"
        );
        assert!(claims.get("uri").is_none(), "no singular uri claim");
        let (input, sig) = token.rsplit_once('.').unwrap();
        let sig = Signature::from_slice(&URL_SAFE_NO_PAD.decode(sig).unwrap()).unwrap();
        public.verify(input.as_bytes(), &sig).unwrap();
    }
    assert_ne!(seen[0].auth, seen[1].auth, "a fresh token per call");
}

/// Regression caught: an Authorization header is sent when no auth is configured.
#[tokio::test]
async fn auth_none_sends_no_authorization() {
    let f = fake(Mode::Ok).await;
    f.facilitator(FacilitatorAuth::None)
        .verify(&client_payment(), &requirements())
        .await
        .unwrap();
    assert_eq!(f.seen()[0].auth, None);
}

/// Regression caught: a stalled facilitator holds a request past the verify timeout.
#[tokio::test]
async fn verify_timeout_is_fac_error() {
    let f = fake(Mode::Gated).await;
    let fac = f
        .facilitator(FacilitatorAuth::None)
        .with_timeouts(Duration::from_millis(150), Duration::from_secs(30));
    let started = std::time::Instant::now();
    assert_eq!(
        fac.verify(&client_payment(), &requirements())
            .await
            .unwrap_err(),
        FacError::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Regression caught: a stalled facilitator holds a request past the settle timeout, or settle
/// uses the verify timeout.
#[tokio::test]
async fn settle_timeout_is_fac_error() {
    let f = fake(Mode::Gated).await;
    let fac = f
        .facilitator(FacilitatorAuth::None)
        .with_timeouts(Duration::from_secs(30), Duration::from_millis(150));
    let started = std::time::Instant::now();
    assert_eq!(
        fac.settle(&client_payment(), &requirements())
            .await
            .unwrap_err(),
        FacError::Timeout
    );
    assert!(started.elapsed() < Duration::from_secs(5));
}

/// Regression caught: no cap on facilitator calls, so a flood of bot requests opens unbounded
/// connections; or the cap waits instead of failing at once.
#[tokio::test]
async fn busy_when_64_in_flight() {
    let f = fake(Mode::Gated).await;
    let fac = Arc::new(f.facilitator(FacilitatorAuth::None));
    let mut calls = Vec::new();
    for _ in 0..MAX_IN_FLIGHT {
        let fac = fac.clone();
        calls.push(tokio::spawn(async move {
            fac.settle(&client_payment(), &requirements()).await
        }));
    }
    while f.seen().len() < MAX_IN_FLIGHT {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let extra = tokio::time::timeout(
        Duration::from_millis(500),
        fac.settle(&client_payment(), &requirements()),
    )
    .await
    .expect("the 65th call must fail at once, not wait");
    assert_eq!(extra.unwrap_err(), FacError::Busy);
    assert_eq!(
        f.seen().len(),
        MAX_IN_FLIGHT,
        "no 65th request reached the facilitator"
    );

    f.gate.add_permits(MAX_IN_FLIGHT);
    for call in calls {
        assert!(call.await.unwrap().unwrap().success);
    }
    f.gate.add_permits(1);
    assert!(
        fac.verify(&client_payment(), &requirements()).await.is_ok(),
        "permits are released"
    );
}

/// Regression caught: forged but well-formed payloads fill every shared permit with verify
/// calls, so an honest settle gets Busy and a paid request is served unsettled. Verify stops
/// at `MAX_IN_FLIGHT - SETTLE_RESERVE`; a settle still gets through.
#[tokio::test]
async fn verify_leaves_permits_for_settle() {
    let f = fake(Mode::Gated).await;
    let fac = Arc::new(f.facilitator(FacilitatorAuth::None));
    let cap = MAX_IN_FLIGHT - SETTLE_RESERVE;
    let mut calls = Vec::new();
    for _ in 0..cap {
        let fac = fac.clone();
        calls.push(tokio::spawn(async move {
            fac.verify(&client_payment(), &requirements()).await
        }));
    }
    while f.seen().len() < cap {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let extra = tokio::time::timeout(
        Duration::from_millis(500),
        fac.verify(&client_payment(), &requirements()),
    )
    .await
    .expect("a verify past the cap must fail at once");
    assert_eq!(extra.unwrap_err(), FacError::Busy);
    assert_eq!(f.seen().len(), cap, "the refused verify made no request");

    let settle = {
        let fac = fac.clone();
        tokio::spawn(async move { fac.settle(&client_payment(), &requirements()).await })
    };
    while !f.seen().iter().any(|s| s.path.ends_with("/settle")) {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    f.gate.add_permits(MAX_IN_FLIGHT);
    assert!(settle.await.unwrap().unwrap().success);
    for call in calls {
        assert!(call.await.unwrap().unwrap().is_valid);
    }
}

/// Regression caught: a facilitator that returns a huge or non-header-safe reason or payer has
/// it copied into the response header, body and log.
#[tokio::test]
async fn oversized_or_unsafe_strings_are_bounded() {
    let long = "r".repeat(5000);
    let body: &'static str = Box::leak(
        format!(r#"{{"isValid":false,"invalidReason":"{long}","payer":"bad\u0001payer"}}"#)
            .into_boxed_str(),
    );
    let f = fake(Mode::Json(body)).await;
    let v = f
        .facilitator(FacilitatorAuth::None)
        .verify(&client_payment(), &requirements())
        .await
        .unwrap();
    assert_eq!(v.invalid_reason.unwrap().len(), MAX_FIELD_BYTES);
    assert_eq!(v.payer.as_deref(), Some("invalid"));

    let body: &'static str = Box::leak(
        format!(r#"{{"success":false,"errorReason":"{long}","payer":"0xabc"}}"#).into_boxed_str(),
    );
    let f = fake(Mode::Json(body)).await;
    let s = f
        .facilitator(FacilitatorAuth::None)
        .settle(&client_payment(), &requirements())
        .await
        .unwrap();
    assert_eq!(s.error_reason.unwrap().len(), MAX_FIELD_BYTES);
    assert_eq!(s.payer.as_deref(), Some("0xabc"));
}

/// Regression caught: each client keeping its own cap, so a client rebuilt on reload adds a
/// second set of in-flight calls on top of the old one's. Two clients given one semaphore
/// share it.
#[tokio::test]
async fn shared_permits_cap_both_clients() {
    let f = fake(Mode::Gated).await;
    let permits = Arc::new(Semaphore::new(1));
    let old = Arc::new(
        f.facilitator(FacilitatorAuth::None)
            .with_permits(permits.clone()),
    );
    let new = f.facilitator(FacilitatorAuth::None).with_permits(permits);
    let held = {
        let old = old.clone();
        tokio::spawn(async move { old.settle(&client_payment(), &requirements()).await })
    };
    while f.seen().is_empty() {
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let extra = new.settle(&client_payment(), &requirements()).await;
    assert_eq!(extra.unwrap_err(), FacError::Busy);
    assert_eq!(f.seen().len(), 1);
    f.gate.add_permits(1);
    assert!(held.await.unwrap().unwrap().success);
}

/// Regression caught: a hostile or broken facilitator streams a huge body into memory.
#[tokio::test]
async fn oversized_response_rejected() {
    let f = fake(Mode::Huge).await;
    let fac = f.facilitator(FacilitatorAuth::None);
    assert_eq!(
        fac.verify(&client_payment(), &requirements())
            .await
            .unwrap_err(),
        FacError::Bad
    );
}

/// Regression caught: an error page, or any non-2xx answer carrying a valid-looking body, is
/// accepted as a verification.
#[tokio::test]
async fn non_2xx_is_fac_error() {
    for mode in [
        Mode::Status(500),
        Mode::Status(401),
        Mode::Status(302),
        Mode::NotJson,
    ] {
        let f = fake(mode).await;
        let fac = f.facilitator(FacilitatorAuth::None);
        assert_eq!(
            fac.verify(&client_payment(), &requirements())
                .await
                .unwrap_err(),
            FacError::Bad
        );
        assert_eq!(
            fac.settle(&client_payment(), &requirements())
                .await
                .unwrap_err(),
            FacError::Bad
        );
    }
}

/// Regression caught: the token, the key or the payment (with its signature) shows up in the
/// text of an error, or in `Debug` of the client, the config, the auth or the JWT signer.
#[tokio::test]
async fn credentials_never_in_error_text() {
    let (secret, _) = cdp_key();
    let f = fake(Mode::Status(500)).await;
    let auth = cdp_auth(&secret);
    let cfg = FacilitatorConfig {
        url: f.url(),
        auth: auth.clone(),
    };
    let fac = Facilitator::new(cfg.clone(), f.roots.clone()).unwrap();
    let jwt = Jwt::new(KEY_ID, &secret).unwrap();

    let err = fac
        .verify(&client_payment(), &requirements())
        .await
        .unwrap_err();
    let token = f.seen()[0].auth.clone().unwrap();
    let token = token.strip_prefix("Bearer ").unwrap().to_owned();
    let secret_bytes = STANDARD.decode(&secret).unwrap();
    let seed_b64url = URL_SAFE_NO_PAD.encode(&secret_bytes[..32]);

    let texts = [
        format!("{err} {err:?}"),
        format!("{fac:?} {cfg:?} {auth:?} {jwt:?}"),
        format!(
            "{:?}",
            Facilitator::new(
                FacilitatorConfig {
                    url: "http://x".into(),
                    auth: auth.clone()
                },
                f.roots.clone()
            )
            .err()
        ),
        format!("{:?}", Jwt::new(KEY_ID, "not base64 !!").err()),
        format!("{:?}", Jwt::new(KEY_ID, &STANDARD.encode([7u8; 10])).err()),
    ];
    for text in &texts {
        for needle in [
            secret.as_str(),
            seed_b64url.as_str(),
            token.as_str(),
            "SIGNATURE-SECRET",
            KEY_ID,
        ] {
            assert!(!text.contains(needle), "leaked {needle:?} in {text:?}");
        }
    }
}

/// Regression caught: a non-https facilitator URL is accepted, sending the CDP token in clear.
#[test]
fn https_only() {
    let roots = RootCertStore::empty();
    for url in [
        "http://example.test",
        "ftp://example.test",
        "example.test",
        "https://h/x?q=1",
    ] {
        let cfg = FacilitatorConfig {
            url: url.to_owned(),
            auth: FacilitatorAuth::None,
        };
        assert!(Facilitator::new(cfg, roots.clone()).is_err(), "{url}");
    }
}

/// Regression caught: the connector has no bound of its own. hyper-util can finish a connect in
/// the background after the call that wanted it has given up and released its permit, so a
/// facilitator that accepts TCP and stalls the TLS handshake piles up tasks and sockets. The
/// verify timeout here is 30s, so only the connect bound can end this call quickly and close
/// the socket.
#[tokio::test]
async fn stalled_tls_handshake_is_bounded_and_closed() {
    use std::sync::atomic::{AtomicUsize, Ordering};
    use tokio::io::AsyncReadExt;
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let open = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::new(AtomicUsize::new(0));
    let (open2, accepted2) = (open.clone(), accepted.clone());
    tokio::spawn(async move {
        loop {
            let Ok((mut tcp, _)) = listener.accept().await else {
                return;
            };
            accepted2.fetch_add(1, Ordering::SeqCst);
            open2.fetch_add(1, Ordering::SeqCst);
            let open = open2.clone();
            tokio::spawn(async move {
                // Never answers the ClientHello; ends only when the client closes.
                let mut buf = [0u8; 4096];
                while matches!(tcp.read(&mut buf).await, Ok(n) if n > 0) {}
                open.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    let fac = Facilitator::new(
        FacilitatorConfig {
            url: format!("https://127.0.0.1:{port}"),
            auth: FacilitatorAuth::None,
        },
        RootCertStore::empty(),
    )
    .unwrap()
    .with_timeouts(Duration::from_secs(30), Duration::from_secs(30))
    .with_connect_timeout(Duration::from_millis(150));
    let started = std::time::Instant::now();
    let err = fac
        .verify(&client_payment(), &requirements())
        .await
        .unwrap_err();
    assert_eq!(err, FacError::Transport);
    assert!(
        started.elapsed() < Duration::from_secs(3),
        "{:?}",
        started.elapsed()
    );
    assert!(accepted.load(Ordering::SeqCst) >= 1);
    for _ in 0..50 {
        if open.load(Ordering::SeqCst) == 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!(
        "a connect task outlived its bound: {} sockets open",
        open.load(Ordering::SeqCst)
    );
}

/// Regression caught: the TLS certificate is not verified (a no-verify verifier or a bad root
/// store is accepted), so a man in the middle could answer verify and settle.
#[tokio::test]
async fn untrusted_certificate_rejected() {
    let f = fake(Mode::Ok).await;
    let fac = Facilitator::new(
        FacilitatorConfig {
            url: f.url(),
            auth: FacilitatorAuth::None,
        },
        RootCertStore::empty(),
    )
    .unwrap();
    assert_eq!(
        fac.verify(&client_payment(), &requirements())
            .await
            .unwrap_err(),
        FacError::Transport
    );
    assert!(
        f.seen().is_empty(),
        "no request may be sent over an unverified connection"
    );
}

/// Regression caught: a malformed CDP secret is accepted at startup and fails (or signs with the
/// wrong key) on the first paid request. The format is base64 of 64 bytes, seed then public key.
#[test]
fn bad_cdp_secrets_rejected() {
    let (good, _) = cdp_key();
    assert!(Jwt::new(KEY_ID, &good).is_ok());
    let raw = STANDARD.decode(&good).unwrap();
    let mut corrupted = raw.clone();
    corrupted[40] ^= 1;
    for (name, secret) in [
        ("not base64", "not base64 !!".to_owned()),
        ("10 bytes", STANDARD.encode([7u8; 10])),
        ("seed only", STANDARD.encode(&raw[..32])),
        (
            "public half does not match seed",
            STANDARD.encode(corrupted),
        ),
    ] {
        assert!(Jwt::new(KEY_ID, &secret).is_err(), "{name}");
    }
    assert!(Jwt::new("", &good).is_err());
}

/// Regression caught: sign silently falls back to a `POST /` target when the URL has no host.
#[test]
fn sign_without_host_is_error() {
    let (secret, _) = cdp_key();
    let jwt = Jwt::new(KEY_ID, &secret).unwrap();
    let uri: http::Uri = "/just/a/path".parse().unwrap();
    assert!(jwt.sign("POST", &uri, SystemTime::now()).is_err());
}

/// Regression caught: a facilitator's negative answer (isValid false, or a failed settle that
/// omits `transaction` and `network`) is treated as a facilitator fault instead of reaching the
/// caller with its reason.
#[tokio::test]
async fn negative_answers_reach_the_caller() {
    let f = fake(Mode::Json(
        r#"{"isValid":false,"invalidReason":"insufficient_funds"}"#,
    ))
    .await;
    let v = f
        .facilitator(FacilitatorAuth::None)
        .verify(&client_payment(), &requirements())
        .await
        .unwrap();
    assert!(!v.is_valid);
    assert_eq!(v.invalid_reason.as_deref(), Some("insufficient_funds"));

    let f = fake(Mode::Json(
        r#"{"success":false,"errorReason":"nonce_already_used"}"#,
    ))
    .await;
    let s = f
        .facilitator(FacilitatorAuth::None)
        .settle(&client_payment(), &requirements())
        .await
        .unwrap();
    assert!(!s.success);
    assert_eq!(s.error_reason.as_deref(), Some("nonce_already_used"));
}

/// Regression caught: a facilitator's `transaction` or `network` of any length reaching a
/// response header and the replay record; or a named transaction cut to nothing, which would
/// make a payment that may have been collected read as refused.
#[tokio::test]
async fn a_long_transaction_and_network_are_cut() {
    let long = "a".repeat(60_000);
    let cases = [
        (long.clone(), long[..MAX_FIELD_BYTES].to_owned()),
        ("0x\\u00e9".to_owned(), "invalid".to_owned()),
        (String::new(), String::new()),
    ];
    for (sent, want) in cases {
        // One field at a time: two this long would pass the response cap.
        for field in ["transaction", "network"] {
            for success in [false, true] {
                let body = format!(r#"{{"success":{success},"{field}":"{sent}"}}"#);
                let f = fake(Mode::Json(body.leak())).await;
                let s = f
                    .facilitator(FacilitatorAuth::None)
                    .settle(&client_payment(), &requirements())
                    .await
                    .unwrap();
                assert_eq!(s.success, success);
                let got = match field {
                    "transaction" => s.transaction,
                    _ => s.network,
                };
                assert!(got == want, "{field}: {} bytes", got.len());
            }
        }
    }
}

/// Regression caught: the brackets of an IPv6 address in a URL handed to the certificate
/// check and the connect, neither of which takes them.
#[tokio::test]
async fn an_ipv6_literal_url_connects() {
    let fake = fake_on(Mode::Ok, "::1").await;
    assert!(fake.url().starts_with("https://[::1]:"));
    let answer = fake
        .facilitator(FacilitatorAuth::None)
        .verify(&client_payment(), &requirements())
        .await;
    assert!(answer.unwrap().is_valid);
}

// ---- a payment helper on a Unix socket ----

/// What the helper's socket was sent: the request line, the headers and the body.
type Heads = Arc<Mutex<Vec<(String, hyper::HeaderMap, Vec<u8>)>>>;

#[derive(Clone, Copy)]
enum Helper {
    Ok,
    /// Takes the request and closes without a word.
    Cut,
    Hang,
    Status(u16),
    Huge,
}

/// A directory of its own under the target directory: a socket path has little room.
fn socket_dir() -> std::path::PathBuf {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let n = NEXT.fetch_add(1, Ordering::Relaxed);
    let name = format!("u{}-{n}", std::process::id());
    let dir = std::path::Path::new(env!("CARGO_TARGET_TMPDIR")).join(name);
    let _ = std::fs::create_dir(&dir);
    let _ = std::fs::remove_file(dir.join("s"));
    dir
}

fn unix_fake(mode: Helper) -> (String, Heads) {
    let socket = socket_dir().join("s");
    let listener = tokio::net::UnixListener::bind(&socket).unwrap();
    let heads: Heads = Arc::default();
    let seen = heads.clone();
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let seen = seen.clone();
            tokio::spawn(async move {
                let svc = service_fn(move |req: Request<Incoming>| {
                    let seen = seen.clone();
                    async move {
                        use http_body_util::BodyExt;
                        let line = format!("{} {}", req.method(), req.uri());
                        let headers = req.headers().clone();
                        let body = req.into_body().collect().await.unwrap().to_bytes();
                        seen.lock().unwrap().push((line, headers, body.to_vec()));
                        let answer = r#"{"isValid":true,"success":true,"transaction":"0x1",
                            "network":"n"}"#;
                        let mut response = Response::new(answer.to_owned());
                        match mode {
                            Helper::Ok => {}
                            Helper::Cut => return Err(std::io::Error::other("cut")),
                            Helper::Hang => std::future::pending().await,
                            Helper::Status(s) => *response.status_mut() = s.try_into().unwrap(),
                            Helper::Huge => *response.body_mut() = " ".repeat(65 * 1024),
                        }
                        Ok(response)
                    }
                });
                let _ = hyper::server::conn::http1::Builder::new()
                    .keep_alive(false)
                    .serve_connection(TokioIo::new(stream), svc)
                    .await;
            });
        }
    });
    (format!("unix:{}", socket.display()), heads)
}

fn helper(url: &str, instance: InstanceId) -> Facilitator {
    let cfg = FacilitatorConfig {
        url: url.to_owned(),
        auth: FacilitatorAuth::None,
    };
    Facilitator::new(cfg, RootCertStore::empty())
        .unwrap()
        .with_instance(instance)
}

fn instances(heads: &Heads) -> Vec<String> {
    let heads = heads.lock().unwrap();
    heads
        .iter()
        .map(|(_, h, _)| h["anvil-instance"].to_str().unwrap().to_owned())
        .collect()
}

/// Regression caught: a `unix:` facilitator not reached over its socket, or without the id
/// the helper binds each payment to, or an id that changes from call to call, so that a
/// customer who asks again is refused what they paid for.
#[tokio::test]
async fn a_unix_facilitator_is_called_over_its_socket_with_the_instance() {
    let (url, heads) = unix_fake(Helper::Ok);
    let id = InstanceId::random().unwrap();
    let client = helper(&url, id);
    let payment = json!({"x402Version": 2});
    let v = client.verify(&payment, &requirements()).await.unwrap();
    assert!(v.is_valid);
    let s = client.settle(&payment, &requirements()).await.unwrap();
    assert!(s.success);
    // A client rebuilt on a reload is given the same id.
    let again = helper(&url, id);
    again.settle(&payment, &requirements()).await.unwrap();
    let lines: Vec<String> = heads.lock().unwrap().iter().map(|h| h.0.clone()).collect();
    assert_eq!(lines, ["POST /verify", "POST /settle", "POST /settle"]);
    let body: Value = serde_json::from_slice(&heads.lock().unwrap()[1].2).unwrap();
    assert_eq!(body["paymentPayload"], payment);
    let ids = instances(&heads);
    let hex = |i: &String| i.len() == 32 && i.bytes().all(|b| b.is_ascii_hexdigit());
    assert!(ids.iter().all(hex), "not 32 hex digits");
    assert!(ids.iter().all(|i| *i == ids[0]), "the id changed");
    // Never printed: whoever holds it can have a paid page answered again.
    assert!(!format!("{client:?} {id:?}").contains(&ids[0]), "printed");
    let other = helper(&url, InstanceId::random().unwrap());
    other.settle(&payment, &requirements()).await.unwrap();
    assert!(instances(&heads)[3] != ids[0], "two processes, one id");
}

/// Regression caught: the id of this process sent to an outside company.
#[tokio::test]
async fn an_https_facilitator_gets_no_instance() {
    let f = fake(Mode::Ok).await;
    let id = InstanceId::random().unwrap();
    let client = f.facilitator(FacilitatorAuth::None).with_instance(id);
    let payment = json!({"x402Version": 2});
    client.verify(&payment, &requirements()).await.unwrap();
    client.settle(&payment, &requirements()).await.unwrap();
    assert!(f.seen().iter().all(|s| s.instance.is_none()), "it was sent");
    assert_eq!(f.seen().len(), 2);
}

/// Regression caught: a helper that is down, hangs, is cut off or answers nonsense taken as
/// an answer.
#[tokio::test]
async fn a_unix_facilitator_that_gives_no_answer_is_an_error() {
    let id = InstanceId::random().unwrap();
    let payment = json!({"x402Version": 2});
    let quick = Duration::from_millis(500);
    for (mode, error) in [
        (Helper::Cut, FacError::Transport),
        (Helper::Hang, FacError::Timeout),
        (Helper::Status(404), FacError::Bad),
        (Helper::Huge, FacError::Bad),
    ] {
        let (url, _) = unix_fake(mode);
        let client = helper(&url, id).with_timeouts(quick, quick);
        let got = client.settle(&payment, &requirements()).await;
        assert_eq!(got.unwrap_err(), error);
    }
    let gone = format!("unix:{}", socket_dir().join("s").display());
    let got = helper(&gone, id).settle(&payment, &requirements()).await;
    assert_eq!(got.unwrap_err(), FacError::Transport);
}

/// Regression caught: a socket path read as something else, or a CDP key put to use on a
/// socket, where its token names no host.
#[test]
fn a_unix_url_is_an_absolute_path_without_credentials() {
    let refused = |url: &str, auth| {
        let cfg = FacilitatorConfig {
            url: url.to_owned(),
            auth,
        };
        Facilitator::new(cfg, RootCertStore::empty()).is_err()
    };
    assert!(!refused("unix:/run/pay/s", FacilitatorAuth::None));
    for url in [
        "unix:",
        "unix:pay.sock",
        "unix:./pay.sock",
        "http://f.invalid",
    ] {
        assert!(refused(url, FacilitatorAuth::None), "{url}");
    }
    let cdp = FacilitatorAuth::Cdp {
        key_id: KEY_ID.to_owned(),
        key_secret: String::new(),
    };
    assert!(refused("unix:/run/pay/s", cdp));
}
