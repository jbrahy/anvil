//! The program itself: the real binary, its socket, against the stand-in chain.
//!
//! Waits are for a state, never for a time to have been short, but where a test says why.

mod common {
    pub mod chain;
    pub mod wallet;
}

use anvil_pay::engine::reason::NOTHING_SIGNED;
use anvil_pay::eth::{Address, Authorization, PayerSignature};
use anvil_x402::{OfferSettings, PaymentRequirements, offer};
use common::chain::{CHAIN_ID, Payer, SHOP, StandIn, TOKEN, hex, keccak, now};
use common::wallet::{dir, key};
use serde_json::{Value, json};
use std::fs;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::sleep;

const BIN: &str = env!("CARGO_BIN_EXE_anvil-pay");
const PRICE: u128 = 10_000;
const ANVIL: &str = "000102030405060708090a0b0c0d0e0f";
const ANOTHER: &str = "ffffffffffffffffffffffffffffffff";

struct Shop {
    stand: StandIn,
    payer: Payer,
    /// Holds `k` (the key), `s` (the state), `r` (the socket's directory), `c` (the config)
    /// and `a` (the CA).
    dir: TempDir,
}

fn me() -> nix::unistd::User {
    let uid = nix::unistd::geteuid();
    nix::unistd::User::from_uid(uid).unwrap().unwrap()
}

fn private(path: &Path, mode: u32) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

async fn shop() -> Shop {
    shop_of(2).await
}

async fn shop_of(providers: usize) -> Shop {
    let stand = StandIn::start(providers).await;
    let payer = Payer::new(7);
    let dir = dir();
    private(&dir.path().join("s"), 0o700);
    private(&dir.path().join("r"), 0o750);
    let wallet = key(dir.path()).address();
    fs::rename(dir.path().join("gas.key"), dir.path().join("k")).unwrap();
    fs::write(dir.path().join("a"), &stand.ca_pem).unwrap();
    stand.state().tokens.insert(payer.address, 100 * PRICE);
    stand.state().eth.insert(wallet, 1_000_000_000_000_000);
    let shop = Shop { stand, payer, dir };
    shop.configure(&me().name);
    shop
}

impl Shop {
    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn socket(&self) -> PathBuf {
        self.path("r/p")
    }

    fn configure(&self, client: &str) {
        let urls: Vec<String> = self
            .stand
            .rpc()
            .iter()
            .map(|u| u.uri().to_string())
            .collect();
        let at = |name: &str| self.path(name).display().to_string();
        let text = format!(
            r#"network = "eip155:{CHAIN_ID}"
pay_to = ["{SHOP}"]
asset = "{TOKEN}"
asset_name = "USDC"
asset_version = "2"
rpc = {urls:?}
key_file = "{}"
state_dir = "{}"
socket = "{}"
client_user = "{client}"
max_fee_per_payment_eth = "0.000005"
max_gas_per_day_eth = "0.0005"
low_gas_eth = "0.0002"
"#,
            at("k"),
            at("s"),
            at("r/p"),
        );
        fs::write(self.path("c"), text).unwrap();
    }

    fn wallet(&self) -> Address {
        anvil_pay::key::GasKey::read(&self.path("k"))
            .unwrap()
            .address()
    }

    fn command(&self, command: &str) -> Command {
        let mut run = Command::new(BIN);
        run.arg(command)
            .arg(self.path("c"))
            // The trust roots the program loads: the stand-in's CA alone.
            .env("SSL_CERT_FILE", self.path("a"))
            .env_remove("SSL_CERT_DIR");
        run
    }

    /// The helper, listening.
    async fn helper(&self, env: &[(&str, &str)]) -> Helper {
        let mut run = self.command("run");
        run.envs(env.iter().copied());
        let helper = Helper::spawn(run);
        helper.says("listening on").await;
        helper
    }

    /// The helper, started: new payments are taken.
    async fn started(&self, env: &[(&str, &str)]) -> Helper {
        let helper = self.helper(env).await;
        helper.says("anvil-pay: started").await;
        helper
    }

    fn holds(&self) -> u128 {
        self.stand.state().tokens.get(&SHOP).copied().unwrap_or(0)
    }

    fn mined(&self) -> u64 {
        let wallet = self.wallet();
        let numbers = &self.stand.state().numbers;
        numbers.get(&wallet).copied().unwrap_or(0)
    }

    fn pool(&self) -> usize {
        self.stand.state().pool.len()
    }

    fn asked(&self, method: &str) -> usize {
        self.stand.asked(0).iter().filter(|m| *m == method).count()
    }

    /// The whole journal as written.
    fn journal(&self) -> String {
        let mut names: Vec<_> = fs::read_dir(self.path("s"))
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|x| x == "jsonl"))
            .collect();
        names.sort();
        names
            .iter()
            .map(|p| fs::read_to_string(p).unwrap())
            .collect()
    }

    /// How many journal lines of this event there are.
    fn lines(&self, event: &str) -> usize {
        let wanted = format!("\"e\":\"{event}\"");
        self.journal()
            .lines()
            .filter(|l| l.contains(&wanted))
            .count()
    }
}

struct Helper {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Drop for Helper {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn collect(from: impl Read + Send + 'static, into: Arc<Mutex<String>>) {
    std::thread::spawn(move || {
        for line in BufReader::new(from).lines().map_while(Result::ok) {
            let mut log = into.lock().unwrap();
            log.push_str(&line);
            log.push('\n');
        }
    });
}

async fn until(what: &str, mut done: impl FnMut() -> bool) {
    let by = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < by, "never: {what}");
        sleep(Duration::from_millis(20)).await;
    }
}

impl Helper {
    fn spawn(mut run: Command) -> Helper {
        let mut child = run
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let log = Arc::new(Mutex::new(String::new()));
        collect(child.stdout.take().unwrap(), log.clone());
        collect(child.stderr.take().unwrap(), log.clone());
        Helper { child, log }
    }

    fn log(&self) -> String {
        self.log.lock().unwrap().clone()
    }

    async fn says(&self, text: &str) {
        let by = Instant::now() + Duration::from_secs(30);
        while !self.log().contains(text) {
            assert!(Instant::now() < by, "never said {text:?}: {}", self.log());
            sleep(Duration::from_millis(20)).await;
        }
    }

    async fn exit(&mut self) -> ExitStatus {
        let by = Instant::now() + Duration::from_secs(30);
        loop {
            if let Some(status) = self.child.try_wait().unwrap() {
                // The reading threads get the last lines.
                sleep(Duration::from_millis(100)).await;
                return status;
            }
            assert!(Instant::now() < by, "still running: {}", self.log());
            sleep(Duration::from_millis(20)).await;
        }
    }

    /// SIGKILL: nothing of it runs any more.
    fn kill(mut self) -> String {
        self.child.kill().unwrap();
        self.child.wait().unwrap();
        self.log()
    }
}

/// One request as written, and all that came back; `None` when nothing did.
async fn exchange(socket: &Path, request: &[u8]) -> Option<(u16, String)> {
    let mut stream = UnixStream::connect(socket).await.ok()?;
    // A refusal may come before all of a large body is taken.
    let _ = stream.write_all(request).await;
    let mut answer = Vec::new();
    let read = stream.read_to_end(&mut answer);
    let _ = tokio::time::timeout(Duration::from_secs(20), read)
        .await
        .expect("the connection was left open");
    let answer = String::from_utf8(answer).unwrap();
    let status = answer.get(9..12)?.parse().ok()?;
    let body = answer.split_once("\r\n\r\n")?.1.to_owned();
    Some((status, body))
}

fn request(line: &str, headers: &[(&str, &str)], body: &str) -> Vec<u8> {
    let mut text = format!(
        "{line} HTTP/1.1\r\nhost: pay\r\ncontent-length: {}\r\n",
        body.len()
    );
    for (name, value) in headers {
        text.push_str(&format!("{name}: {value}\r\n"));
    }
    text.push_str("\r\n");
    text.push_str(body);
    text.into_bytes()
}

fn required() -> PaymentRequirements {
    let settings = OfferSettings {
        network: "eip155:84532".to_owned(),
        asset: TOKEN.to_string(),
        pay_to: SHOP.to_string(),
        max_timeout_seconds: 60,
        asset_name: "USDC".to_owned(),
        asset_version: "2".to_owned(),
    };
    let mut offered = offer(&settings, PRICE as u64, "https://a.test/page");
    offered.accepts.remove(0)
}

/// What anvil sends for this authorization.
fn body(auth: &Authorization, s: &PayerSignature) -> String {
    let mut signature = [s.r, s.s].concat();
    signature.push(s.v);
    json!({
        "x402Version": 2,
        "paymentPayload": {
            "x402Version": 2,
            "accepted": required(),
            "payload": {
                "signature": hex(&signature),
                "authorization": {
                    "from": auth.from.to_string(),
                    "to": auth.to.to_string(),
                    "value": auth.value.to_string(),
                    "validAfter": auth.valid_after.to_string(),
                    "validBefore": auth.valid_before.to_string(),
                    "nonce": hex(&auth.nonce),
                },
            },
        },
        "paymentRequirements": required(),
    })
    .to_string()
}

fn pay(payer: &Payer, nonce: u8) -> String {
    let (auth, signature) = payer.pay(PRICE, nonce);
    body(&auth, &signature)
}

/// Valid for `seconds` only; at least 7, or verify has too little time left.
fn brief(payer: &Payer, nonce: u8, seconds: u64) -> String {
    let (mut auth, _) = payer.pay(PRICE, nonce);
    auth.valid_before = now() + seconds;
    body(&auth, &payer.sign(&auth))
}

fn parsed(answer: Option<(u16, String)>) -> Value {
    let (status, body) = answer.expect("no answer");
    assert_eq!(status, 200, "{body}");
    serde_json::from_str(&body).unwrap()
}

async fn verify(socket: &Path, body: &str) -> Value {
    parsed(exchange(socket, &request("POST /verify", &[], body)).await)
}

fn settle_request(instance: &str, body: &str) -> Vec<u8> {
    request("POST /settle", &[("anvil-instance", instance)], body)
}

async fn settle_as(socket: &Path, instance: &str, body: &str) -> Value {
    parsed(exchange(socket, &settle_request(instance, body)).await)
}

async fn settle(socket: &Path, body: &str) -> Value {
    settle_as(socket, ANVIL, body).await
}

/// A settle in a task of its own, for the ones that are waited for.
fn start(socket: &Path, body: &str) -> tokio::task::JoinHandle<Option<(u16, String)>> {
    let (socket, request) = (socket.to_owned(), settle_request(ANVIL, body));
    tokio::spawn(async move { exchange(&socket, &request).await })
}

#[track_caller]
fn refused(answer: &Value, why: &str) {
    assert_eq!(answer["success"], false, "{answer}");
    assert_eq!(answer["errorReason"], why, "{answer}");
    assert_eq!(answer["transaction"], "", "{answer}");
}

#[track_caller]
fn paid(answer: &Value) -> String {
    assert_eq!(answer["success"], true, "{answer}");
    answer["transaction"].as_str().unwrap().to_owned()
}

/// Regression caught: the program not doing over its socket what the engine does.
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_is_verified_and_collected_over_the_socket() {
    let shop = shop().await;
    let helper = shop.started(&[]).await;
    let mode = fs::metadata(shop.socket()).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o660, "{mode:o}");
    shop.stand.mine_every(Duration::from_millis(200));
    let payment = pay(&shop.payer, 1);
    let answer = verify(&shop.socket(), &payment).await;
    assert_eq!(answer["isValid"], true, "{answer}");
    let hash = paid(&settle(&shop.socket(), &payment).await);
    assert_eq!(paid(&settle(&shop.socket(), &payment).await), hash);
    let other = settle_as(&shop.socket(), ANOTHER, &payment).await;
    assert_eq!(other["success"], false, "{other}");
    assert_eq!((shop.holds(), shop.mined()), (PRICE, 1));
    let line = format!(
        "anvil-pay: settle paid payer={} amount={PRICE} tx={hash}",
        shop.payer.address
    );
    helper.says(&line).await;
}

/// Regression caught: any local user that reaches the socket spending the gas money.
#[tokio::test(flavor = "multi_thread")]
async fn another_user_is_refused() {
    let shop = shop().await;
    let other = if me().uid.is_root() { "nobody" } else { "root" };
    shop.configure(other);
    let helper = shop.started(&[]).await;
    let payment = pay(&shop.payer, 1);
    let answer = verify(&shop.socket(), &payment).await;
    assert_eq!(answer["isValid"], false, "{answer}");
    assert_eq!(answer["invalidReason"], "helper_unavailable", "{answer}");
    refused(
        &settle(&shop.socket(), &payment).await,
        "helper_unavailable",
    );
    helper.says("refused a caller").await;
    for _ in 0..5 {
        verify(&shop.socket(), &payment).await;
        settle(&shop.socket(), &payment).await;
    }
    sleep(Duration::from_millis(200)).await;
    let lines = helper.log().matches("refused a caller").count();
    assert_eq!(lines, 1, "{}", helper.log());
    // Nor any other line for each of a stranger's calls.
    assert!(
        !helper.log().contains("anvil-pay: settle"),
        "{}",
        helper.log()
    );
    assert_eq!(
        (shop.asked("eth_sendRawTransaction"), shop.lines("signed")),
        (0, 0)
    );
}

/// Regression caught [money]: a `client_user` changed under a payment already collected, and
/// its anvil told that nothing was signed.
#[tokio::test(flavor = "multi_thread")]
async fn a_strangers_settle_of_a_held_payment_says_pending() {
    let shop = shop().await;
    let first = shop.started(&[]).await;
    shop.stand.mine_every(Duration::from_millis(200));
    let payment = pay(&shop.payer, 1);
    paid(&settle(&shop.socket(), &payment).await);
    first.kill();
    let other = if me().uid.is_root() { "nobody" } else { "root" };
    shop.configure(other);
    let _helper = shop.started(&[]).await;
    let held = settle(&shop.socket(), &payment).await;
    assert_eq!(held["errorReason"], "settlement_pending", "{held}");
    // No transaction: a stranger learns none from the helper.
    assert_eq!(held["transaction"], "", "{held}");
    let new = settle(&shop.socket(), &pay(&shop.payer, 2)).await;
    refused(&new, "helper_unavailable");
}

/// Regression caught [money]: a refusal of the server's own for a payment whose journal line
/// is still being written, which is then sent.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_payment_being_signed_is_not_called_unsigned() {
    for busy in [false, true] {
        let shop = shop().await;
        let env = [
            ("ANVIL_PAY_TEST_SLOW_WRITE", "10000"),
            ("ANVIL_PAY_TEST_CHECK_MS", "200"),
        ];
        let helper = shop.started(&env).await;
        let payment = pay(&shop.payer, 1);
        let _first = start(&shop.socket(), &payment);
        let by = Instant::now() + Duration::from_secs(20);
        while verify(&shop.socket(), &payment).await["invalidReason"]
            != anvil_pay::engine::reason::ALREADY_USED
        {
            assert!(Instant::now() < by, "never signed");
            sleep(Duration::from_millis(20)).await;
        }
        let mut again = Vec::new();
        if busy {
            again.extend((0..63).map(|_| start(&shop.socket(), &payment)));
            sleep(Duration::from_millis(700)).await;
            refused(&settle(&shop.socket(), &pay(&shop.payer, 2)).await, "busy");
        } else {
            for provider in 0..2 {
                shop.stand
                    .fault(provider, |f| f.say("eth_chainId", json!("0x1")));
            }
            helper.says("ERROR the providers name another chain").await;
        }
        let held = settle(&shop.socket(), &payment).await;
        assert_eq!(held["errorReason"], "settlement_pending", "{busy}: {held}");
        assert_eq!(held["transaction"].as_str().unwrap().len(), 66, "{held}");
        assert_eq!(shop.lines("signed"), 0, "the line was written too soon");
        shop.stand.heal();
        until("sent", || shop.pool() == 1).await;
    }
}

/// Regression caught: a body that is JSON and no object ending the call with no answer.
#[tokio::test(flavor = "multi_thread")]
async fn a_body_of_another_shape_is_answered() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let wrong_type = json!({"paymentPayload": 1, "paymentRequirements": required()}).to_string();
    for body in ["[]", "\"x\"", "1", "null", &wrong_type] {
        let answer = verify(&shop.socket(), body).await;
        assert_eq!(
            answer["invalidReason"], "invalid_payment",
            "{body}: {answer}"
        );
        refused(&settle(&shop.socket(), body).await, "invalid_payment");
    }
}

/// Regression caught: a payment collected for nobody, so that no anvil can ask for it again.
#[tokio::test(flavor = "multi_thread")]
async fn a_settle_without_an_instance_is_refused() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let payment = pay(&shop.payer, 1);
    let short = &ANVIL[..30];
    let odd = format!("{}zz", &ANVIL[..30]);
    let signs = format!("+{}", &ANVIL[..31]);
    let headers: [&[(&str, &str)]; 5] = [
        &[],
        &[("anvil-instance", short)],
        &[("anvil-instance", &odd)],
        &[("anvil-instance", &signs)],
        &[("anvil-instance", ANVIL), ("anvil-instance", ANOTHER)],
    ];
    for headers in headers {
        let request = request("POST /settle", headers, &payment);
        let answer = parsed(exchange(&shop.socket(), &request).await);
        refused(&answer, "invalid_payment");
    }
    assert_eq!(
        (shop.asked("eth_sendRawTransaction"), shop.lines("signed")),
        (0, 0)
    );
}

/// Regression caught: more of HTTP answered than the two calls, a body read without bound,
/// and a well-formed call refused by a status, which anvil reads as "may be collected".
#[tokio::test(flavor = "multi_thread")]
async fn other_paths_and_large_bodies_are_refused() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let status = async |line: &str, body: &str| {
        let answer = exchange(&shop.socket(), &request(line, &[], body)).await;
        answer.map_or(0, |a| a.0)
    };
    assert_eq!(status("GET /verify", "").await, 404);
    assert_eq!(status("PUT /settle", "{}").await, 404);
    assert_eq!(status("POST /other", "{}").await, 404);
    assert_eq!(status("POST /verify/x", "{}").await, 404);
    assert_eq!(status("POST /verify", "not json").await, 400);
    let large = format!("{{\"a\":\"{}\"}}", "a".repeat(64 * 1024));
    assert_eq!(status("POST /verify", &large).await, 413);
    assert_eq!(status("POST /settle", &large).await, 413);
    let answer = verify(&shop.socket(), "{}").await;
    assert_eq!(answer["invalidReason"], "invalid_payment", "{answer}");
    let answer = settle(&shop.socket(), "{}").await;
    refused(&answer, "invalid_payment");
}

/// Regression caught: a connection that says nothing, or half of something, held for ever.
/// The times are the point: 5 s to send a request.
#[tokio::test(flavor = "multi_thread")]
async fn a_slow_request_is_cut_off() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let half = b"POST /verify HTTP/1.1\r\nhost: pay\r\ncontent-length: 9\r\n\r\n{";
    for sent in [&b""[..], b"POST /verify HT", half] {
        let since = Instant::now();
        let answer = exchange(&shop.socket(), sent).await;
        assert!(answer.is_none_or(|a| a.0 >= 400), "{sent:?}");
        let taken = since.elapsed();
        assert!(taken > Duration::from_secs(4), "{taken:?}");
        assert!(taken < Duration::from_secs(12), "{taken:?}");
    }
}

/// Regression caught: verifies taking every place, so that no payment can be collected.
#[tokio::test(flavor = "multi_thread")]
async fn settle_gets_through_when_verify_is_full() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let payment = pay(&shop.payer, 1);
    let first = start(&shop.socket(), &payment);
    until("sent", || shop.pool() == 1).await;
    // More than the 56 places a verify may have, fewer than all 64: each follows the one
    // transaction, which is not mined, until its time is up.
    let again: Vec<_> = (0..58).map(|_| start(&shop.socket(), &payment)).collect();
    let new = pay(&shop.payer, 2);
    let by = Instant::now() + Duration::from_secs(20);
    while verify(&shop.socket(), &new).await["invalidReason"] != "busy" {
        assert!(Instant::now() < by, "a verify is never refused");
        sleep(Duration::from_millis(50)).await;
    }
    let answer = settle(&shop.socket(), &new).await;
    assert_eq!(answer["errorReason"], "settlement_pending", "{answer}");
    assert_eq!(shop.lines("signed"), 2);
    parsed(first.await.unwrap());
    for task in again {
        parsed(task.await.unwrap());
    }
}

/// Regression caught [money]: a full helper answering by a status, which anvil reads as "may
/// be collected"; a new payment signed beyond the limit; or a payment already signed
/// answered as if nothing was.
#[tokio::test(flavor = "multi_thread")]
async fn a_full_helper_answers_busy_with_200() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let payment = pay(&shop.payer, 1);
    let first = start(&shop.socket(), &payment);
    until("sent", || shop.pool() == 1).await;
    // Each of these follows the one transaction until its time is up, and holds a place.
    let again: Vec<_> = (0..63).map(|_| start(&shop.socket(), &payment)).collect();
    sleep(Duration::from_millis(700)).await;
    let new = pay(&shop.payer, 2);
    refused(&settle(&shop.socket(), &new).await, "busy");
    let answer = verify(&shop.socket(), &new).await;
    assert_eq!(answer["invalidReason"], "busy", "{answer}");
    let held = settle(&shop.socket(), &payment).await;
    assert_eq!(held["errorReason"], "settlement_pending", "{held}");
    assert_eq!(held["transaction"].as_str().unwrap().len(), 66, "{held}");
    assert_eq!(shop.lines("signed"), 1);
    parsed(first.await.unwrap());
    for task in again {
        parsed(task.await.unwrap());
    }
}

/// Regression caught: a request head that came late counted as if it had just arrived, so
/// that it is signed after anvil stopped waiting.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_head_does_not_start_the_clock_again() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let mut stream = UnixStream::connect(shop.socket()).await.unwrap();
    sleep(Duration::from_millis(2700)).await;
    let request = settle_request(ANVIL, &pay(&shop.payer, 1));
    stream.write_all(&request).await.unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).await.unwrap();
    let body = answer.split_once("\r\n\r\n").unwrap().1;
    let answer: Value = serde_json::from_str(body).unwrap();
    let why = answer["errorReason"].as_str().unwrap_or_default();
    assert!(NOTHING_SIGNED.contains(&why), "{answer}");
    assert_eq!(shop.lines("signed"), 0);
}

/// Regression caught: a settle whose body came late counted as if it had just arrived, so
/// that it is signed after anvil stopped waiting; and one already signed told nothing was.
#[tokio::test(flavor = "multi_thread")]
async fn a_late_body_does_not_start_the_clock_again() {
    let shop = shop().await;
    let _helper = shop.started(&[]).await;
    let late = async |payment: &str| {
        let request = settle_request(ANVIL, payment);
        let (head, rest) = request.split_at(request.len() - payment.len());
        let mut stream = UnixStream::connect(shop.socket()).await.unwrap();
        stream.write_all(head).await.unwrap();
        sleep(Duration::from_millis(2700)).await;
        stream.write_all(rest).await.unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).await.unwrap();
        let body = answer.split_once("\r\n\r\n").unwrap().1;
        serde_json::from_str::<Value>(body).unwrap()
    };
    let answer = late(&pay(&shop.payer, 1)).await;
    let why = answer["errorReason"].as_str().unwrap_or_default();
    assert!(NOTHING_SIGNED.contains(&why), "{answer}");
    assert_eq!(answer["transaction"], "", "{answer}");
    assert_eq!(shop.lines("signed"), 0);
    let held = pay(&shop.payer, 2);
    let first = start(&shop.socket(), &held);
    until("sent", || shop.pool() == 1).await;
    shop.stand.mine_every(Duration::from_millis(200));
    paid(&parsed(first.await.unwrap()));
    paid(&late(&held).await);
}

/// Regression caught [money]: a caller that goes away taking the collecting with it.
#[tokio::test(flavor = "multi_thread")]
async fn a_caller_that_leaves_changes_nothing() {
    let shop = shop().await;
    let helper = shop.started(&[]).await;
    let payment = pay(&shop.payer, 1);
    let mut stream = UnixStream::connect(shop.socket()).await.unwrap();
    let request = settle_request(ANVIL, &payment);
    stream.write_all(&request).await.unwrap();
    until("sent", || shop.pool() == 1).await;
    drop(stream);
    shop.stand.mine_every(Duration::from_millis(200));
    helper.says("anvil-pay: settle paid").await;
    paid(&settle(&shop.socket(), &payment).await);
    assert_eq!((shop.holds(), shop.mined()), (PRICE, 1));
}

/// Regression caught: the socket not there until the providers answer, or payments taken
/// before the start has looked at what is open.
#[tokio::test(flavor = "multi_thread")]
async fn it_listens_and_refuses_until_started() {
    let shop = shop().await;
    for provider in 0..2 {
        shop.stand.fault(provider, |f| f.hang = true);
    }
    let helper = shop.helper(&[]).await;
    let payment = pay(&shop.payer, 1);
    let answer = verify(&shop.socket(), &payment).await;
    assert_eq!(answer["invalidReason"], "helper_unavailable", "{answer}");
    let answer = settle(&shop.socket(), &payment).await;
    assert_eq!(answer["transaction"], "", "{answer}");
    let why = answer["errorReason"].as_str().unwrap();
    assert!(NOTHING_SIGNED.contains(&why), "{answer}");
    assert!(!helper.log().contains("anvil-pay: started"));
    // R14: the providers that do not answer are named, by host.
    helper.says("provider 127.0.0.1: ").await;
    helper.says("provider localhost: ").await;
    shop.stand.heal();
    helper.says("anvil-pay: started").await;
    shop.stand.mine_every(Duration::from_millis(200));
    paid(&settle(&shop.socket(), &payment).await);
    assert!(!helper.log().contains("SECRET-KEY"), "{}", helper.log());
}

/// Regression caught: a start that cannot work going on for ever, or saying nothing of which
/// provider is wrong.
#[tokio::test(flavor = "multi_thread")]
async fn a_wrong_chain_at_the_start_stops_the_program() {
    let shop = shop().await;
    for provider in 0..2 {
        shop.stand
            .fault(provider, |f| f.say("eth_chainId", json!("0x1")));
    }
    let mut helper = Helper::spawn(shop.command("run"));
    // A node that is catching up answers like this and then stops: to be tried again.
    assert_eq!(helper.exit().await.code(), Some(1), "{}", helper.log());
    let log = helper.log();
    assert!(log.contains("cannot run"), "{log}");
    assert!(log.contains("provider 127.0.0.1: "), "{log}");
    assert!(
        !log.contains("SECRET-KEY") && !log.contains("/v2/"),
        "{log}"
    );
}

/// Regression caught [money]: providers that turn to another chain or token while the helper
/// runs, and payments still taken; or a paid one no longer answered.
#[cfg(debug_assertions)]
#[tokio::test(flavor = "multi_thread")]
async fn a_chain_that_changes_stops_new_payments_until_it_agrees_again() {
    let shop = shop().await;
    let helper = shop.started(&[("ANVIL_PAY_TEST_CHECK_MS", "200")]).await;
    shop.stand.mine_every(Duration::from_millis(200));
    let old = pay(&shop.payer, 1);
    let hash = paid(&settle(&shop.socket(), &old).await);
    for provider in 0..2 {
        shop.stand
            .fault(provider, |f| f.say("eth_chainId", json!("0x1")));
    }
    helper.says("ERROR the providers name another chain").await;
    let new = pay(&shop.payer, 2);
    refused(&settle(&shop.socket(), &new).await, "chain_unavailable");
    let answer = verify(&shop.socket(), &new).await;
    assert_eq!(answer["invalidReason"], "chain_unavailable", "{answer}");
    assert_eq!(paid(&settle(&shop.socket(), &old).await), hash);
    assert_eq!(shop.lines("signed"), 1);
    shop.stand.heal();
    helper.says("agree again, payments are taken").await;
    paid(&settle(&shop.socket(), &new).await);
}

/// Regression caught: a second helper taking the socket of a running one, a file there
/// removed, or a socket made where others could replace it.
#[tokio::test(flavor = "multi_thread")]
async fn a_live_socket_is_not_taken() {
    let shop = shop().await;
    let first = shop.started(&[]).await;
    // Another state directory, so that the journal's lock is not what stops it.
    let text = fs::read_to_string(shop.path("c")).unwrap();
    private(&shop.path("t"), 0o700);
    let state = |name: &str| format!("state_dir = \"{}\"", shop.path(name).display());
    fs::write(shop.path("c"), text.replace(&state("s"), &state("t"))).unwrap();
    let refused_for = async |why: &str| {
        let mut second = Helper::spawn(shop.command("run"));
        // What the socket is in the way of may pass: systemd is to try again.
        assert_eq!(second.exit().await.code(), Some(1), "{}", second.log());
        assert!(second.log().contains(why), "{}", second.log());
    };
    refused_for("another program answers").await;
    let answer = verify(&shop.socket(), &pay(&shop.payer, 1)).await;
    assert_eq!(answer["isValid"], true, "{answer}");
    // Killed, it leaves the socket behind, which the next one removes.
    first.kill();
    assert!(shop.socket().exists());
    drop(shop.started(&[]).await);
    fs::remove_file(shop.socket()).unwrap();
    fs::write(shop.socket(), "mine").unwrap();
    refused_for("not a socket").await;
    assert_eq!(fs::read_to_string(shop.socket()).unwrap(), "mine");
    fs::remove_file(shop.socket()).unwrap();
    let shared = fs::Permissions::from_mode(0o770);
    fs::set_permissions(shop.path("r"), shared).unwrap();
    refused_for("writable by group or others").await;
    assert!(!shop.socket().exists());
}

async fn stops(run: Command, code: i32, why: &str) {
    let mut helper = Helper::spawn(run);
    assert_eq!(helper.exit().await.code(), Some(code), "{}", helper.log());
    assert!(helper.log().contains(why), "{}", helper.log());
}

/// Regression caught: a unit that is never started again after a fault that would have
/// passed, or one started for ever over what only its owner can put right.
#[tokio::test(flavor = "multi_thread")]
async fn the_exit_code_says_whether_a_restart_can_help() {
    let shop = shop().await;
    let first = shop.started(&[]).await;
    shop.stand.mine_every(Duration::from_millis(200));
    paid(&settle(&shop.socket(), &pay(&shop.payer, 1)).await);
    // Another socket, so that the journal's lock is what stops it.
    let text = fs::read_to_string(shop.path("c")).unwrap();
    let socket = |name: &str| format!("socket = \"{}\"", shop.path(name).display());
    let elsewhere = text.replace(&socket("r/p"), &socket("r/q"));
    fs::write(shop.path("c"), &elsewhere).unwrap();
    stops(shop.command("run"), 1, "another anvil-pay is using it").await;
    first.kill();

    #[cfg(debug_assertions)]
    {
        let mut run = shop.command("run");
        run.env("ANVIL_PAY_TEST_PANIC", "1");
        stops(run, 1, "as the test asks").await;
    }

    // Not mounted yet, say.
    fs::rename(shop.path("s"), shop.path("away")).unwrap();
    stops(shop.command("run"), 1, "cannot run").await;
    fs::rename(shop.path("away"), shop.path("s")).unwrap();

    shop.configure("no-such-user-anywhere");
    stops(shop.command("run"), 78, "no such user").await;
    shop.configure(&me().name);

    // Another program has used the key, and no restart takes that back.
    let wallet = shop.wallet();
    let number = shop.stand.state().numbers.insert(wallet, 5).unwrap();
    stops(shop.command("run"), 78, "another program uses this key").await;
    shop.stand.state().numbers.insert(wallet, number);

    let journal = fs::read_dir(shop.path("s")).unwrap();
    let journal = journal
        .map(|e| e.unwrap().path())
        .find(|p| p.extension().is_some_and(|x| x == "jsonl"))
        .unwrap();
    let written = fs::read_to_string(&journal).unwrap();
    fs::write(&journal, format!("not a line\n{written}")).unwrap();
    stops(shop.command("run"), 78, "is damaged").await;
    fs::remove_file(shop.path("c")).unwrap();
    stops(shop.command("run"), 78, "cannot run").await;
}

/// Regression caught: a key or the config reached through a link into the one directory the
/// confined helper may write in.
#[tokio::test(flavor = "multi_thread")]
async fn a_key_or_config_inside_state_dir_is_refused() {
    let shop = shop().await;
    fs::copy(shop.path("c"), shop.path("s/c")).unwrap();
    let mut run = Command::new(BIN);
    run.arg("run")
        .arg(shop.path("s/c"))
        .env("SSL_CERT_FILE", shop.path("a"))
        .env_remove("SSL_CERT_DIR");
    stops(run, 78, "the config file is inside state_dir").await;
    fs::remove_file(shop.path("s/c")).unwrap();

    std::os::unix::fs::symlink(shop.path("s"), shop.path("l")).unwrap();
    fs::copy(shop.path("k"), shop.path("s/k")).unwrap();
    let text = fs::read_to_string(shop.path("c")).unwrap();
    let key = |name: &str| format!("key_file = \"{}\"", shop.path(name).display());
    fs::write(shop.path("c"), text.replace(&key("k"), &key("l/k"))).unwrap();
    stops(
        shop.command("run"),
        78,
        "key_file must not be inside state_dir",
    )
    .await;
}

/// Regression caught: a stop that drops a settle half way, so that anvil does not learn
/// whether the money moved; or one that goes on taking calls.
#[tokio::test(flavor = "multi_thread")]
async fn sigterm_finishes_a_settle() {
    let shop = shop().await;
    let mut helper = shop.started(&[]).await;
    let settling = start(&shop.socket(), &pay(&shop.payer, 1));
    until("sent", || shop.pool() == 1).await;
    let pid = helper.child.id().to_string();
    let killed = Command::new("kill").args(["-TERM", &pid]).status();
    assert!(killed.unwrap().success());
    helper.says("stopping").await;
    assert!(UnixStream::connect(shop.socket()).await.is_err());
    shop.stand.mine_every(Duration::from_millis(100));
    paid(&parsed(settling.await.unwrap()));
    assert_eq!(helper.exit().await.code(), Some(0), "{}", helper.log());
}

fn status(shop: &Shop) -> (Option<i32>, String) {
    let done = shop.command("status").output().unwrap();
    let text = [done.stdout, done.stderr].concat();
    (done.status.code(), String::from_utf8(text).unwrap())
}

/// The stand-in answers on the test's runtime, which a waiting `status` must not hold.
async fn status_of(shop: &Arc<Shop>) -> (Option<i32>, String) {
    let shop = shop.clone();
    tokio::task::spawn_blocking(move || status(&shop))
        .await
        .unwrap()
}

/// Regression caught: a monitor told all is well when the gas is nearly gone, when the
/// providers do not agree or a number is stuck; or `status` changing the journal.
#[tokio::test(flavor = "multi_thread")]
async fn status_exits_1_when_gas_is_low() {
    let shop = Arc::new(shop().await);
    let helper = shop.started(&[]).await;
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("payments today: 0"), "{text}");
    shop.stand.mine_every(Duration::from_millis(200));
    paid(&settle(&shop.socket(), &pay(&shop.payer, 1)).await);
    helper.says("anvil-pay: settle paid").await;
    let before = shop.journal();
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(0), "{text}");
    for want in [
        "gas balance: 0.0009",
        "payments today: 1",
        "gas today: 0.000000",
        "provider 127.0.0.1: ok",
        "provider localhost: ok",
        "open payments: 0",
    ] {
        assert!(text.contains(want), "{want:?}: {text}");
    }
    assert!(!text.contains("SECRET-KEY"), "{text}");
    assert_eq!(shop.journal(), before);

    shop.stand.fault(1, |f| f.garbage = true);
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("provider localhost: no answer"), "{text}");
    shop.stand.heal();

    shop.stand
        .state()
        .eth
        .insert(shop.wallet(), 100_000_000_000_000);
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("gas balance: 0.0001 ETH (LOW"), "{text}");
}

/// Regression caught: a stuck number, which stops all sales, not told to the monitor.
#[tokio::test(flavor = "multi_thread")]
async fn status_exits_1_when_a_number_is_stuck() {
    let shop = Arc::new(shop().await);
    let helper = shop.started(&[]).await;
    // Offered below what the chain asks from now on: never mined.
    let settling = start(&shop.socket(), &brief(&shop.payer, 1, 8));
    until("sent", || shop.pool() == 1).await;
    shop.stand.state().base_fee = 4_000_000_000;
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("open payments: 1"), "{text}");
    assert!(text.contains(&shop.payer.address.to_string()), "{text}");
    sleep(Duration::from_secs(9)).await;
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("STUCK"), "{text}");
    parsed(settling.await.unwrap());
    drop(helper);
}

/// Regression caught: a monitor told all is well while the day's gas is used up, so that
/// new payments are refused.
#[tokio::test(flavor = "multi_thread")]
async fn status_exits_1_when_the_days_gas_is_used() {
    let shop = Arc::new(shop().await);
    let helper = shop.started(&[]).await;
    // A day's budget of one payment at its cap: nothing spent leaves room for that one.
    let config = fs::read_to_string(shop.path("c")).unwrap();
    let small = config.replace(
        "max_gas_per_day_eth = \"0.0005\"",
        "max_gas_per_day_eth = \"0.000005\"",
    );
    assert_ne!(small, config);
    fs::write(shop.path("c"), small).unwrap();
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(0), "{text}");

    shop.stand.mine_every(Duration::from_millis(200));
    paid(&settle(&shop.socket(), &pay(&shop.payer, 1)).await);
    helper.says("anvil-pay: settle paid").await;
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("DAILY LIMIT"), "{text}");
}

/// Regression caught: a monitor told all is well while a payment is open and no helper runs
/// to follow it.
#[tokio::test(flavor = "multi_thread")]
async fn status_exits_1_when_nothing_follows_an_open_payment() {
    let shop = Arc::new(shop().await);
    let mut helper = shop.started(&[]).await;
    let settling = start(&shop.socket(), &pay(&shop.payer, 1));
    until("sent", || shop.pool() == 1).await;
    // Followed: a young open payment is nothing to act on.
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(0), "{text}");
    assert!(text.contains("not yet final: 0"), "{text}");

    helper.child.kill().unwrap();
    helper.exit().await;
    let (code, text) = status_of(&shop).await;
    assert_eq!(code, Some(1), "{text}");
    assert!(text.contains("NOT FOLLOWED"), "{text}");
    assert!(!text.contains("STUCK"), "{text}");
    settling.abort();
}

/// Regression caught: the key, a provider's key, a payment's signature or anvil's id in the
/// program's output.
#[tokio::test(flavor = "multi_thread")]
async fn no_secret_in_any_output() {
    let shop = Arc::new(shop().await);
    let key = fs::read_to_string(shop.path("k")).unwrap();
    let key = key.trim().trim_start_matches("0x").to_owned();
    let (auth, signature) = shop.payer.pay(PRICE, 1);
    let payment = body(&auth, &signature);
    let mut helper = shop.started(&[]).await;
    verify(&shop.socket(), &payment).await;
    let settling = start(&shop.socket(), &payment);
    until("sent", || shop.pool() == 1).await;
    let raw_of_a_refused = pay(&shop.payer, 2);
    shop.stand.mine_every(Duration::from_millis(200));
    paid(&parsed(settling.await.unwrap()));
    settle_as(&shop.socket(), ANOTHER, &payment).await;
    settle_as(&shop.socket(), "not-an-id", &raw_of_a_refused).await;
    exchange(
        &shop.socket(),
        &request("POST /verify", &[], &payment[..90]),
    )
    .await;
    let (_, status) = status_of(&shop).await;
    let pid = helper.child.id().to_string();
    Command::new("kill").args(["-TERM", &pid]).status().unwrap();
    helper.exit().await;
    let text = format!("{}{status}", helper.log()).to_lowercase();
    let instance = hex(&keccak(&[&[
        0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15,
    ]]));
    let secrets = [
        key.clone(),
        "secret-key".to_owned(),
        "/v2/".to_owned(),
        hex(&signature.r)[2..].to_owned(),
        hex(&signature.s)[2..].to_owned(),
        hex(&auth.nonce)[2..].to_owned(),
        ANVIL.to_owned(),
        instance[2..].to_owned(),
    ];
    for secret in secrets {
        assert!(!text.contains(&secret.to_lowercase()), "a secret: {text}");
    }
    assert!(text.contains("anvil-pay: settle paid"), "{text}");
}

const TEST_HOOKS: &[u8] = b"ANVIL_PAY_TEST_";

fn holds_the_hooks() -> bool {
    let bytes = fs::read(BIN).unwrap();
    bytes.windows(TEST_HOOKS.len()).any(|w| w == TEST_HOOKS)
}

/// Regression caught: a released program that an environment variable can stop, rush or
/// make read its own key. Run with `cargo test --release -p anvil-pay --test program`; the
/// debug half shows that the search finds what is there.
#[test]
fn the_test_hooks_are_in_debug_builds_only() {
    assert_eq!(holds_the_hooks(), cfg!(debug_assertions));
}

/// Where the helper is stopped dead: what it is, and what has happened when it has.
#[cfg(debug_assertions)]
mod kills {
    use super::*;

    /// What brings the helper to the step it is killed at.
    #[derive(Clone, Copy, PartialEq)]
    enum Course {
        /// One transaction, mined.
        Plain,
        /// Not mined, so replaced, then mined.
        Replaced,
        /// Not mined and expired, so cancelled.
        Cancelled,
    }

    /// The step the helper dies at.
    #[derive(Clone, Copy)]
    enum At {
        /// The journal write of this number is not made.
        BeforeWrite(usize),
        /// Written, and the transaction of this number not yet with a provider.
        BeforeSend(usize),
        /// The providers have it.
        AfterSend(usize),
        /// The answer to the settle is made and not sent.
        BeforeAnswer,
        /// anvil has the answer.
        AfterAnswer,
    }

    impl Course {
        /// When to replace and, once expired, to cancel, in seconds: only what the course
        /// is about.
        fn timing(self) -> (&'static str, &'static str) {
            let waits = match self {
                Course::Plain => "3600,3600",
                Course::Replaced => "3,3600",
                Course::Cancelled => "3600,3",
            };
            ("ANVIL_PAY_TEST_TIMING", waits)
        }
    }

    const EVENTS: [&str; 5] = ["signed", "ended", "final", "replaced", "cancelled"];

    fn raise_fees(shop: &Shop) {
        shop.stand.state().base_fee = 12_000_000;
        shop.stand.mine();
    }

    fn slow_sends(shop: &Shop) {
        for provider in 0..2 {
            shop.stand.fault(provider, |f| {
                let for_ever = Duration::from_secs(3600);
                f.slow.insert("eth_sendRawTransaction".to_owned(), for_ever);
            });
        }
    }

    fn pooled(shop: &Shop) -> Vec<[u8; 32]> {
        shop.stand.state().pool.iter().map(|t| t.hash).collect()
    }

    /// Runs the helper to `at` and kills it. Returns what was in the journal then.
    async fn die(shop: &Shop, payment: &str, course: Course, at: At) -> String {
        let stop = match at {
            At::BeforeWrite(n) => format!("write:{n}"),
            At::BeforeAnswer => "answer".to_owned(),
            _ => String::new(),
        };
        let mut env = vec![course.timing()];
        if !stop.is_empty() {
            env.push(("ANVIL_PAY_TEST_STOP", &stop));
        }
        let helper = shop.started(&env).await;
        // A send that a provider is slow to take is never taken: the caller is gone first.
        if matches!(at, At::BeforeSend(0)) {
            slow_sends(shop);
        }
        let call = start(&shop.socket(), payment);
        // What the providers have before the step that is not to send.
        let mut sent = Vec::new();
        match at {
            At::BeforeWrite(0) => {}
            At::BeforeSend(0) => until("written", || shop.lines("signed") == 1).await,
            _ => until("sent", || shop.pool() == 1).await,
        }
        match course {
            Course::Plain => {
                if matches!(
                    at,
                    At::BeforeWrite(1 | 2) | At::BeforeAnswer | At::AfterAnswer
                ) {
                    shop.stand.mine();
                }
                if matches!(at, At::BeforeWrite(2)) {
                    until("ended", || shop.lines("ended") == 1).await;
                    let mut state = shop.stand.state();
                    state.finalized = state.head;
                }
            }
            Course::Replaced | Course::Cancelled => {
                let first = pooled(shop);
                sent = first.clone();
                if matches!(at, At::BeforeSend(1)) {
                    slow_sends(shop);
                }
                raise_fees(shop);
                let line = match course {
                    Course::Replaced => "replaced",
                    _ => "cancelled",
                };
                match at {
                    At::BeforeSend(1) => until("written", || shop.lines(line) == 1).await,
                    At::AfterSend(1) => until("sent again", || pooled(shop) != first).await,
                    _ => {}
                }
            }
        }
        // What shows that the step was reached.
        match at {
            At::BeforeWrite(n) => {
                helper.says("anvil-pay: test stop").await;
                // No line, no send: nothing at the first, and no replacement or cancel.
                if n == 0 || course != Course::Plain {
                    assert_eq!(pooled(shop), sent);
                }
            }
            At::BeforeAnswer => helper.says("anvil-pay: test stop").await,
            At::AfterAnswer => {
                paid(&parsed(call.await.unwrap()));
                helper.kill();
                return shop.journal();
            }
            // No provider has taken the one of this number.
            At::BeforeSend(n) => assert_eq!(pooled(shop).len(), n),
            At::AfterSend(_) => {}
        }
        helper.kill();
        call.abort();
        shop.journal()
    }

    /// Restarts, and asks as the same anvil and as another.
    async fn after(shop: &Shop, payment: &str, course: Course, what: &str) {
        shop.stand.heal();
        if course == Course::Replaced {
            shop.stand.state().base_fee = 5_000_000;
        }
        let _helper = shop.started(&[course.timing()]).await;
        shop.stand.mine_every(Duration::from_millis(200));
        let by = Instant::now() + Duration::from_secs(30);
        if course == Course::Cancelled {
            until("the number taken", || shop.mined() == 1).await;
            until("recorded", || shop.lines("ended") == 1).await;
            let answer = settle(&shop.socket(), payment).await;
            assert_eq!(answer["success"], false, "{what}: {answer}");
            assert_eq!((shop.holds(), shop.mined()), (0, 1), "{what}");
            // Sales go on, under the next number.
            shop.stand.state().base_fee = 5_000_000;
            sleep(Duration::from_millis(2100)).await;
            paid(&settle(&shop.socket(), &pay(&shop.payer, 9)).await);
            assert_eq!((shop.holds(), shop.mined()), (PRICE, 2), "{what}");
            return;
        }
        let hash = loop {
            let answer = settle(&shop.socket(), payment).await;
            if answer["success"] == true {
                break paid(&answer);
            }
            assert_eq!(
                answer["errorReason"], "settlement_pending",
                "{what}: {answer}"
            );
            assert!(Instant::now() < by, "{what}: never paid");
        };
        let other = settle_as(&shop.socket(), ANOTHER, payment).await;
        assert_eq!(other["success"], false, "{what}: {other}");
        assert_eq!(paid(&settle(&shop.socket(), payment).await), hash, "{what}");
        assert_eq!((shop.holds(), shop.mined()), (PRICE, 1), "{what}");
    }

    /// Regression caught [money]: a helper that dies at some step and afterwards charges
    /// twice, forgets that it charged, or gives the success to someone else.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_kill_at_every_step() {
        use At::*;
        use Course::*;
        let steps: [(&str, Course, At); 14] = [
            ("before the signed line", Plain, BeforeWrite(0)),
            ("before the first send", Plain, BeforeSend(0)),
            ("after the first send", Plain, AfterSend(0)),
            ("before the ended line", Plain, BeforeWrite(1)),
            ("before the answer", Plain, BeforeAnswer),
            ("after the answer", Plain, AfterAnswer),
            ("before the final line", Plain, BeforeWrite(2)),
            ("before the replaced line", Replaced, BeforeWrite(1)),
            ("before the replacement's send", Replaced, BeforeSend(1)),
            ("after the replacement's send", Replaced, AfterSend(1)),
            ("before the cancelled line", Cancelled, BeforeWrite(1)),
            ("before the cancel's send", Cancelled, BeforeSend(1)),
            ("after the cancel's send", Cancelled, AfterSend(1)),
            ("after the first send, expiring", Cancelled, AfterSend(0)),
        ];
        for (what, course, at) in steps {
            eprintln!("kill: {what}");
            let shop = shop().await;
            let payment = match course {
                Cancelled => brief(&shop.payer, 1, 8),
                _ => pay(&shop.payer, 1),
            };
            let journal = die(&shop, &payment, course, at).await;
            // The line the kill was to prevent is not there, the ones before it are.
            let has = |event: &str| journal.contains(&format!("\"e\":\"{event}\""));
            let written: Vec<&str> = EVENTS.iter().copied().filter(|e| has(e)).collect();
            let second = match course {
                Replaced => "replaced",
                Cancelled => "cancelled",
                Plain => "ended",
            };
            let expected: Vec<&str> = match at {
                BeforeWrite(0) => vec![],
                BeforeWrite(1) | BeforeSend(0) | AfterSend(0) => vec!["signed"],
                BeforeWrite(_) | BeforeAnswer => vec!["signed", "ended"],
                AfterAnswer => vec!["signed", "ended"],
                BeforeSend(_) | AfterSend(_) => vec!["signed", second],
            };
            assert_eq!(written, expected, "{what}");
            assert!(shop.holds() <= PRICE, "{what}");
            after(&shop, &payment, course, what).await;
        }
    }
}

/// Linux only: what the sandbox lets the helper do, and what not.
mod confined {
    use super::*;
    use anvil_pay::journal::Journal;

    /// Regression caught: a rule missing for what the helper does after it is confined: the
    /// journal, a new month's file, a thread, a name lookup, TLS to the providers.
    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
    async fn the_confined_helper_pays() {
        let shop = shop().await;
        // A journal of an earlier month, so that the first write makes this month's file.
        let month = 40 * 86_400;
        drop(Journal::open(&shop.path("s"), shop.wallet(), CHAIN_ID, now() - month).unwrap());
        let files = || fs::read_dir(shop.path("s")).unwrap().count();
        let before = files();
        let mut helper = shop.started(&[]).await;
        let log = helper.log();
        for applied in ["sandbox: Landlock applied", "sandbox: seccomp applied"] {
            assert!(log.contains(applied), "{applied}: {log}");
        }
        shop.stand.mine_every(Duration::from_millis(200));
        for nonce in 1..4 {
            let payment = pay(&shop.payer, nonce);
            assert_eq!(verify(&shop.socket(), &payment).await["isValid"], true);
            paid(&settle(&shop.socket(), &payment).await);
        }
        assert_eq!(files(), before + 1);
        assert_eq!(shop.holds(), 3 * PRICE);
        let pid = helper.child.id().to_string();
        Command::new("kill").args(["-TERM", &pid]).status().unwrap();
        assert_eq!(helper.exit().await.code(), Some(0), "{}", helper.log());
    }

    /// Regression caught: a rule wide enough for a helper that is broken into to read its
    /// key, its config or a file beside its state.
    #[cfg(debug_assertions)]
    #[tokio::test(flavor = "multi_thread")]
    #[cfg_attr(not(target_os = "linux"), ignore = "Linux only")]
    async fn the_confined_helper_cannot_read_its_key() {
        let shop = shop().await;
        let helper = shop.started(&[("ANVIL_PAY_TEST_PROBE", "1")]).await;
        helper.says("test probe: state written").await;
        let log = helper.log();
        for what in ["key", "config", "socket directory"] {
            let denied = format!("test probe: {what}: PermissionDenied");
            assert!(log.contains(&denied), "{denied}: {log}");
        }
    }
}
