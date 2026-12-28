//! Abuse cases for the x402 payment gate: a dead or hanging facilitator, a flood of bot
//! requests, secrets in logs, hostile `PAYMENT-SIGNATURE` values. The fake facilitator and the
//! client are shared with `x402_e2e` (`common::x402`). Nothing here contacts a real
//! facilitator, chain, wallet or API; the CDP key is generated at run time.

mod common;

use base64::{Engine as _, engine::general_purpose::STANDARD};
use common::x402::*;
use common::*;
use serde_json::{Value, json};
use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::AsyncWriteExt;
use tokio::net::TcpListener;

/// Points the running anvil at facilitator `url` (a reload of the edited config).
async fn repoint(t: &T, url: &str) {
    let text = std::fs::read_to_string(&t.anvil.config_path).unwrap();
    std::fs::write(&t.anvil.config_path, text.replace(&t.fake.url, url)).unwrap();
    t.anvil.reload.reload().await.unwrap();
}

/// A facilitator that accepts TCP connections and never speaks: the TLS handshake stalls.
async fn stalled_listener() -> (String, tokio::task::JoinHandle<()>) {
    let l = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let url = format!("https://127.0.0.1:{}/base", l.local_addr().unwrap().port());
    let task = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((s, _)) = l.accept().await {
            held.push(s);
        }
    });
    (url, task)
}

fn error_of(r: &Resp) -> String {
    r.decoded("payment-required")["error"]
        .as_str()
        .unwrap_or_default()
        .to_owned()
}

/// Regression: a facilitator that is down (connection refused), stalls its TLS handshake, or
/// accepts the request and never answers holding a bot's request open (or the worker) for
/// longer than the verify timeout. Each gives the bot a 402 with `facilitator_error` in about
/// 2s at most, and nothing is served. Guard: `VERIFY_TIMEOUT` and `CONNECT_TIMEOUT`; with
/// the verify timeout raised to 30s the hang case fails here (recorded in the task report).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn facilitator_down_or_slow_bounded() {
    for proto in PROTOS {
        for kind in ["refused", "tls_stall", "http_hang"] {
            let t = setup(proto).await;
            let sig = signature(&t.challenge("/a").await);
            // The challenge logged before the next request: a line is written after its
            // response, so it could otherwise come second.
            t.line(1).await;
            let mut keep = None;
            match kind {
                "refused" => {
                    let dead = closed_port().await;
                    repoint(&t, &format!("https://127.0.0.1:{}/base", dead.port())).await;
                }
                "tls_stall" => {
                    let (url, task) = stalled_listener().await;
                    keep = Some(task);
                    repoint(&t, &url).await;
                }
                _ => t.fake.script(vec![Answer::Hang], vec![settled()]),
            }
            let start = Instant::now();
            let r = t.paid_get("/a", &sig).await;
            let took = start.elapsed();
            assert_eq!(r.status, 402, "{proto:?} {kind}: {r:?}");
            assert!(
                took < Duration::from_millis(3500),
                "{proto:?} {kind}: took {took:?}"
            );
            assert!(r.header("payment-response").is_none());
            assert!(!r.text().contains(UPSTREAM_BODY));
            assert!(t.up.seen().is_empty(), "{proto:?} {kind}");
            let line = t.line(2).await;
            assert_eq!(
                line["x402"], "facilitator_error",
                "{proto:?} {kind}: {line}"
            );
            if let Some(task) = keep {
                task.abort();
            }
        }
    }
}

/// Regression: no bound on concurrent facilitator calls, so a flood of paid retries against a
/// hanging facilitator ties up unbounded connections and tasks; or a flood starving
/// people. 200 concurrent bot retries keep at most 56 facilitator calls in flight (the fake
/// sees exactly 56), the other 144 get 402 at once, and a browser request in the middle of it
/// is served normally. Guard: the shared semaphore of `MAX_IN_FLIGHT`; with it raised to 1000
/// this test fails (recorded in the task report).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn flood_bounded_and_browsers_served() {
    const FLOOD: usize = 200;
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let required = t.challenge("/a").await;
        t.fake.script(vec![Answer::Hang], vec![settled()]);
        let start = Instant::now();
        let mut tasks = Vec::new();
        for i in 0..FLOOD {
            // Connect in waves: the OS listen backlog (128 on macOS) is the test machine's
            // limit, not anvil's.
            if i % 16 == 15 {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            // One authorization each: a repeated one is refused before the facilitator.
            let (t, sig) = (t.clone(), signature(&required));
            tasks.push(tokio::spawn(async move {
                let r = t.paid_get("/a", &sig).await;
                (r.status, error_of(&r), start.elapsed())
            }));
        }
        let deadline = Instant::now() + WAIT;
        while t.fake.verifies() < VERIFY_CAP {
            assert!(
                Instant::now() < deadline,
                "{proto:?}: calls never in flight"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let browser = Instant::now();
        let r = t.send("GET", "/a", &[("user-agent", BROWSER)]).await;
        assert_eq!(r.status, 200, "{proto:?}: {r:?}");
        assert_eq!(r.text(), UPSTREAM_BODY);
        assert!(browser.elapsed() < Duration::from_secs(1), "{proto:?}");

        let mut fast = 0;
        for task in tasks {
            let (status, error, took) = task.await.unwrap();
            assert_eq!(status, 402, "{proto:?}");
            if error == "facilitator calls in flight limit reached" {
                assert!(took < Duration::from_millis(1800), "{proto:?}: {took:?}");
                fast += 1;
            }
        }
        assert_eq!(fast, FLOOD - VERIFY_CAP, "{proto:?}");
        assert_eq!(t.fake.verifies(), VERIFY_CAP, "{proto:?}");
        assert_eq!(t.fake.settles(), 0, "{proto:?}");
        assert_eq!(t.up.seen().len(), 1, "{proto:?}: only the browser's");
    }
}

/// A payment whose `payload.signature` carries `marker` (so a log can be searched for it).
fn marked_signature(required: &Value, marker: &str) -> String {
    let mut payment: Value =
        serde_json::from_slice(&STANDARD.decode(signature(required)).unwrap()).unwrap();
    payment["payload"]["signature"] = json!(marker);
    STANDARD.encode(payment.to_string())
}

/// A CDP key as the credentials file holds it: base64 of seed then public key, from a key
/// generated now. Returns (base64 secret, seed bytes).
fn cdp_key() -> (String, [u8; 32]) {
    let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
    let der = key.serialize_der();
    let mut seed = [0u8; 32];
    seed.copy_from_slice(&der[16..48]);
    let mut both = seed.to_vec();
    both.extend_from_slice(key.public_key_raw());
    (STANDARD.encode(&both), seed)
}

fn write_creds(dir: &std::path::Path, secret: &str) {
    let creds = dir.join("creds");
    std::fs::write(
        &creds,
        format!("key_id 11111111-2222-3333-4444-555555555555\nkey_secret {secret}\n"),
    )
    .unwrap();
    std::fs::set_permissions(&creds, std::fs::Permissions::from_mode(0o600)).unwrap();
}

fn cdp_lines(dir: &std::path::Path) -> String {
    format!(
        "auth = \"cdp\"\ncredentials_file = \"{}\"",
        dir.join("creds").display()
    )
}

/// Everything that must never appear in a log: the base64 secret, the seed (raw as hex and
/// base64), any Bearer token and its parts, and the payment signature value.
fn forbidden(secret: &str, seed: &[u8; 32], extra: &[String]) -> Vec<String> {
    let mut v = vec![
        secret.to_owned(),
        STANDARD.encode(seed),
        seed.iter().map(|b| format!("{b:02x}")).collect(),
        "Bearer ".to_owned(),
        "bearer ".to_owned(),
    ];
    v.extend(extra.iter().cloned());
    v
}

/// Regression: the CDP secret, a signed JWT or the client's payment signature reaching the
/// access log or stderr (for example through a debug print of the request or an error that
/// echoes the Authorization header). In process, over a fake facilitator that records the
/// tokens it receives (so the test proves a JWT was in play): paid, refused and settle-failed
/// requests leave none of the secrets in the access log. Guard: none besides the code never
/// printing them; `no_secrets_in_binary_output` covers stderr, and with an `eprintln!` of the
/// token added to `Jwt::sign` it fails (recorded in the task report).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secrets_in_logs() {
    for proto in PROTOS {
        let (secret, seed) = cdp_key();
        let t = setup_with(proto, |cfg, dir| {
            write_creds(dir, &secret);
            cfg.replace("pay_to = ", &format!("{}\npay_to = ", cdp_lines(dir)))
        })
        .await;
        let required = t.challenge("/a").await;
        let marker = format!("0xSIGMARKER{}", "7f".repeat(30));
        // A new authorization each time (a repeated one is refused before the facilitator).
        let sigs: Vec<String> = (0..4)
            .map(|_| marked_signature(&required, &marker))
            .collect();
        // Paid, invalid, settle-failed and replayed, so every logging path runs with a
        // token in hand.
        assert_eq!(t.paid_get("/a", &sigs[0]).await.status, 200, "{proto:?}");
        t.fake.script(vec![invalid()], vec![settled()]);
        assert_eq!(t.paid_get("/a", &sigs[1]).await.status, 402);
        t.fake
            .script(vec![valid()], vec![settle_refused("insufficient_funds")]);
        // Another path: `/a` is paid for.
        assert_eq!(t.paid_get("/b", &sigs[2]).await.status, 402);
        assert_eq!(t.paid_get("/a", &sigs[0]).await.status, 402);
        let tokens = t.fake.auth.lock().unwrap().clone();
        assert!(tokens.len() >= 3, "{proto:?}: no JWT sent: {tokens:?}");
        assert!(
            tokens.iter().all(|a| a.starts_with("Bearer ")),
            "{tokens:?}"
        );

        let mut extra = sigs.clone();
        extra.push(marker.clone());
        // The authorization nonces (the replay record's keys) stay out of the log too.
        for sig in &sigs {
            let p: Value = serde_json::from_slice(&STANDARD.decode(sig).unwrap()).unwrap();
            let nonce = p["payload"]["authorization"]["nonce"].as_str().unwrap();
            extra.push(nonce.trim_start_matches("0x").to_owned());
        }
        for token in &tokens {
            let jwt = token.strip_prefix("Bearer ").unwrap();
            extra.push(jwt.to_owned());
            extra.extend(jwt.split('.').map(str::to_owned));
        }
        let lines = t.anvil.log.lines(5).await;
        assert_eq!(lines.len(), 5, "{proto:?}");
        let log = t.anvil.log.text();
        for needle in forbidden(&secret, &seed, &extra) {
            assert!(!needle.is_empty());
            assert!(!log.contains(&needle), "{proto:?}: the log has {needle:?}");
        }
    }
}

/// The same check for the real binary's stdout (access log) and stderr, with the facilitator
/// refusing connections so the error path runs. The key is a runtime key in a mode 600 file.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn no_secrets_in_binary_output() {
    let dir = tempfile::tempdir().unwrap();
    let (secret, seed) = cdp_key();
    write_creds(dir.path(), &secret);
    let up = upstream(|_| ok("page")).await;
    let dead = closed_port().await;
    let cfg = format!(
        r#"[x402]
pay_to = "{PAY_TO}"
facilitator = "https://127.0.0.1:{}/base"
{}

[upstreams.app]
servers = ["{}"]

[sites.app]
upstream = "app"

[[listeners]]
name = "web"
bind = ["127.0.0.1:0"]
default_site = "app"

[[listeners.rules]]
match = {{ bot = true }}
then = [{{ x402 = {{}} }}]
"#,
        dead.port(),
        cdp_lines(dir.path()),
        up.addr
    );
    let path = dir.path().join("anvil.toml");
    std::fs::write(&path, cfg).unwrap();
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_anvil"))
        .arg("run")
        .arg(&path)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    // Each stream is read on its own thread; stderr lines also reach the test as they come,
    // so it can learn the listener's port.
    let (tx, rx) = std::sync::mpsc::channel::<String>();
    let err = child.stderr.take().unwrap();
    let err_thread = std::thread::spawn(move || {
        use std::io::BufRead;
        let mut all = String::new();
        for line in std::io::BufReader::new(err).lines().map_while(Result::ok) {
            all.push_str(&line);
            all.push('\n');
            let _ = tx.send(line);
        }
        all
    });
    let out = child.stdout.take().unwrap();
    let out_thread = std::thread::spawn(move || {
        use std::io::Read;
        let mut all = String::new();
        let _ = { out }.read_to_string(&mut all);
        all
    });
    let port = loop {
        let line = rx
            .recv_timeout(WAIT)
            .expect("anvil never announced its listener");
        if let Some(addr) = line.split(" on ").nth(1) {
            break addr.trim().rsplit(':').next().unwrap().to_owned();
        }
    };
    let marker = format!("0xSIGMARKER{}", "7f".repeat(30));
    let offer_sig = {
        // Any offer-shaped payment passes the local checks; the facilitator is unreachable.
        let url = format!("http://a.test:{port}/a");
        let offer = anvil_x402::offer(
            &anvil_x402::OfferSettings {
                network: "eip155:8453".into(),
                asset: "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913".into(),
                pay_to: PAY_TO.into(),
                max_timeout_seconds: 60,
                asset_name: "USD Coin".into(),
                asset_version: "2".into(),
            },
            250_000,
            &url,
        );
        marked_signature(&serde_json::to_value(&offer).unwrap(), &marker)
    };
    let mut c = tokio::net::TcpStream::connect(format!("127.0.0.1:{port}"))
        .await
        .unwrap();
    let req = format!(
        "GET /a HTTP/1.1\r\nHost: a.test:{port}\r\nUser-Agent: GPTBot/1.0\r\nPayment-Signature: {offer_sig}\r\nConnection: close\r\n\r\n"
    );
    c.write_all(req.as_bytes()).await.unwrap();
    let mut reply = Reader::new(c);
    let r = read_response(&mut reply, false).await.unwrap();
    assert_eq!(r.status, 402, "{r:?}");
    assert!(up.seen().is_empty());

    // Let the access line flush, then stop it and read everything it printed.
    tokio::time::sleep(Duration::from_millis(500)).await;
    child.kill().unwrap();
    child.wait().unwrap();
    let stdout = out_thread.join().unwrap();
    let stderr = err_thread.join().unwrap();
    assert!(stdout.contains("\"facilitator_error\""), "{stdout}");
    for needle in forbidden(
        &secret,
        &seed,
        &[offer_sig.clone(), marker.clone(), "eyJ".to_owned()],
    ) {
        assert!(!stdout.contains(&needle), "stdout has {needle:?}");
        assert!(!stderr.contains(&needle), "stderr has {needle:?}");
    }
}

/// Regression: an oversized `PAYMENT-SIGNATURE` (over 8192 bytes) or a garbage one reaching
/// the facilitator or the upstream, or being served. Every case gets 402 with an error, logs
/// `invalid`, and causes no facilitator call and no upstream contact. The oversized case is a
/// payment that is otherwise valid, so only the size limit stops it. Guard:
/// `MAX_SIGNATURE_HEADER_BYTES`; with it raised the oversized case is served (recorded in
/// the task report).
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn oversized_and_garbage_signatures_402() {
    for proto in PROTOS {
        let t = setup(proto).await;
        let required = t.challenge("/a").await;
        let valid_json: Value =
            serde_json::from_slice(&STANDARD.decode(signature(&required)).unwrap()).unwrap();
        let mut padded = valid_json.clone();
        padded["pad"] = json!("x".repeat(9000));
        let mut v1 = valid_json.clone();
        v1["x402Version"] = json!(1);
        let mut wrong_amount = valid_json.clone();
        wrong_amount["accepted"]["amount"] = json!("1");
        let mut expired = valid_json.clone();
        expired["payload"]["authorization"]["validBefore"] = json!("1");
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        let mut ten_years = valid_json.clone();
        ten_years["payload"]["authorization"]["validBefore"] =
            json!((now + 10 * 365 * 24 * 3600).to_string());
        let mut too_soon = valid_json.clone();
        too_soon["payload"]["authorization"]["validBefore"] = json!((now + 3).to_string());
        let enc = |v: &Value| STANDARD.encode(v.to_string());
        let cases: Vec<(&str, String)> = vec![
            ("oversized valid payment", enc(&padded)),
            ("oversized base64 junk", "A".repeat(8193)),
            ("large base64 junk", "A".repeat(12000)),
            ("not base64", "!!!not base64!!!".to_owned()),
            ("base64 of non-json", STANDARD.encode("hello")),
            ("json array", enc(&json!([1, 2, 3]))),
            ("json null", enc(&Value::Null)),
            ("empty object", enc(&json!({}))),
            ("version 1", enc(&v1)),
            ("wrong amount", enc(&wrong_amount)),
            ("expired authorization", enc(&expired)),
            ("ten-year authorization", enc(&ten_years)),
            ("authorization about to expire", enc(&too_soon)),
            ("single character", "x".to_owned()),
        ];
        // The challenge logged before the cases: a line is written after its response, so
        // it could otherwise come after the first case's.
        t.line(1).await;
        for (name, header) in &cases {
            let r = t.paid_get("/a", header).await;
            assert_eq!(r.status, 402, "{proto:?} {name}: {r:?}");
            assert!(!error_of(&r).is_empty(), "{proto:?} {name}");
            assert!(!r.text().contains(UPSTREAM_BODY), "{proto:?} {name}");
        }
        assert!(
            error_of(&t.paid_get("/a", &cases[0].1).await).contains("too large"),
            "{proto:?}"
        );
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
        assert!(t.up.seen().is_empty(), "{proto:?}");
        // The first line is the setup challenge; every case after it is `invalid`.
        let lines = t.anvil.log.lines(cases.len() + 1).await;
        for l in &lines[1..=cases.len()] {
            assert_eq!(l["x402"], "invalid", "{proto:?}: {l}");
        }
    }
}

/// Regression: a bot request reaching the upstream when it has not paid (a gate bypass by
/// method, path shape, query, header casing or a stray payment header). 150 unpaid bot
/// requests of varied shape, some carrying junk payment headers, all get 402 and the
/// upstream sees zero requests and the facilitator zero calls. Guard: the gate itself (the
/// gate that returns `Free` fails this test; recorded in the task report).
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn many_bot_requests_no_upstream_contact_when_unpaid() {
    for proto in PROTOS {
        let t = Arc::new(setup(proto).await);
        let paths = [
            "/",
            "/a",
            "/a/b/c.html",
            "/a?x=1&y=2",
            "/cheap/x",
            "/a//b",
            "/index.php?id=1",
        ];
        // At most 32 connecting at once: the OS listen backlog (128 on macOS) is the test
        // machine's limit, not anvil's.
        let gate = Arc::new(tokio::sync::Semaphore::new(32));
        let mut tasks = Vec::new();
        for i in 0..150usize {
            let (t, gate) = (t.clone(), gate.clone());
            tasks.push(tokio::spawn(async move {
                let _permit = gate.acquire().await.unwrap();
                let path = paths[i % paths.len()];
                let method = if i % 5 == 0 { "HEAD" } else { "GET" };
                let junk = ["not-a-payment", "", "e30="][i % 3];
                let bot = ["GPTBot/1.0", "ClaudeBot/1.0", "Bytespider", "CCBot/2.0"][i % 4];
                let mut headers = vec![("user-agent", bot)];
                if i % 2 == 0 {
                    headers.push(("payment-signature", junk));
                }
                let r = t.send(method, path, &headers).await;
                (r.status, r.header("payment-required").is_some())
            }));
        }
        for (i, task) in tasks.into_iter().enumerate() {
            let (status, offered) = task.await.unwrap_or_else(|e| panic!("case {i}: {e}"));
            assert_eq!(status, 402, "{proto:?}");
            assert!(offered, "{proto:?}");
        }
        assert!(
            t.up.seen().is_empty(),
            "{proto:?}: the upstream was reached"
        );
        assert!(t.fake.calls.lock().unwrap().is_empty(), "{proto:?}");
    }
}
