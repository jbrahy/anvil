//! anvil and the payment helper together, both real, on the helper's stand-in chain: bots buy
//! pages over HTTP/1 and HTTP/2 with both payment schemes. Nothing here reaches the network,
//! and no message prints a payment or the id anvil sends the helper.
//!
//! The helper is this test binary started again with `HELPER` set, so that it is the whole
//! program, confined on Linux as in production. It confines itself only while it has one
//! thread, which the libtest harness never is: hence `harness = false` and `main` below.

#[path = "../../anvil-pay/tests/common/chain.rs"]
mod chain;
mod common;

use anvil_pay::eth::{Address, Authorization};
use anvil_pay::key::GasKey;
use chain::{Payer, SHOP, StandIn, TOKEN, hex, unhex};
use common::ports::{free_port, spawn};
use common::x402::*;
use common::*;
use serde_json::{Value, json};
use std::fs;
use std::future::Future;
use std::io::{BufRead, BufReader, Read};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::pin::Pin;
use std::process::{Child, Command, ExitCode, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tempfile::TempDir;
use tokio::io::AsyncWriteExt;
use tokio::net::{UnixListener, UnixStream};
use tokio::time::sleep;

/// Holds the helper's config when this binary is to be the helper.
const HELPER: &str = "ANVIL_PAY_E2E_HELPER";

/// anvil's default price, 0.25 of a 6 decimal token.
const PRICE: u128 = 250_000;

type Test = fn() -> Pin<Box<dyn Future<Output = ()>>>;

macro_rules! tests {
    ($($name:ident),* $(,)?) => {
        &[$((stringify!($name), (|| Box::pin($name())) as Test)),*]
    };
}

fn main() -> ExitCode {
    // Before anything starts a thread.
    if let Some(config) = std::env::var_os(HELPER) {
        return anvil_pay::cli(["run".into(), config].into_iter());
    }
    // So that the fixtures shared with the other tests write under the target directory too.
    let target = env!("CARGO_TARGET_TMPDIR");
    tempfile::env::override_temp_dir(Path::new(target)).expect("set once");
    let all: &[(&str, Test)] = tests![
        a_bot_pays_through_the_helper,
        a_lost_answer_still_gives_the_page,
        a_customer_returns_when_the_day_budget_is_spent,
        a_slow_payment_is_pending_then_served,
        the_helper_restarts_and_paid_pages_return,
        the_helper_down_refuses_and_free_pages_work,
        an_outside_facilitator_gets_no_instance_header,
        the_runner_refuses_what_it_cannot_do,
    ];
    // The harness's arguments: names to run, and the options that change nothing here. Any
    // other would run tests that were not asked for, so it stops the run.
    let mut names = Vec::new();
    let mut args = std::env::args().skip(1);
    while let Some(arg) = args.next() {
        match arg.as_str() {
            "--nocapture" | "--include-ignored" | "-q" | "--quiet" => {}
            "--test-threads" => drop(args.next()),
            a if a.starts_with("--test-threads=") => {}
            a if a.starts_with('-') => {
                eprintln!("error: this test target does not know the option {a}");
                return ExitCode::FAILURE;
            }
            _ => names.push(arg),
        }
    }
    let wanted = |name: &str| names.is_empty() || names.iter().any(|n| name.contains(n.as_str()));
    if !all.iter().any(|(name, _)| wanted(name)) {
        eprintln!("error: no test here is named like {names:?}");
        return ExitCode::FAILURE;
    }
    let (mut passed, mut failed) = (0, 0);
    for (name, test) in all.iter().filter(|(name, _)| wanted(name)) {
        let run = || {
            let runtime = tokio::runtime::Builder::new_multi_thread()
                .worker_threads(2)
                .enable_all()
                .build()
                .unwrap();
            runtime.block_on(test());
        };
        if std::panic::catch_unwind(run).is_ok() {
            passed += 1;
            println!("test {name} ... ok");
        } else {
            failed += 1;
            println!("test {name} ... FAILED");
        }
    }
    let result = if failed == 0 { "ok" } else { "FAILED" };
    println!("\ntest result: {result}. {passed} passed; {failed} failed; 0 ignored");
    ExitCode::from(u8::from(failed != 0))
}

/// Regression caught: an option of the usual harness passed over, so that other tests run
/// than the ones asked for, or none, and it says ok.
async fn the_runner_refuses_what_it_cannot_do() {
    for args in [
        &["--skip", "a_bot"][..],
        &["--format", "json"],
        &["--list"],
        &["--ignored"],
        &["no_test_has_this_name"],
    ] {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command.args(args).env_remove(HELPER);
        let done = spawn(command.stdout(Stdio::piped()).stderr(Stdio::piped())).unwrap();
        let done = done.wait_with_output().unwrap();
        assert!(!done.status.success(), "{args:?} was taken");
        let said = String::from_utf8_lossy(&done.stdout);
        assert!(!said.contains("... ok"), "{args:?}: tests ran");
    }
}

// ---- the helper and its chain ----

/// The stand-in chain and the helper's files: `k` its key, `s` its state, `r` its socket's
/// directory, `c` its config and `a` the CA of the providers. Names are short because a
/// socket's path may be about 100 bytes.
struct Shop {
    stand: StandIn,
    dir: TempDir,
}

struct Running {
    child: Child,
    log: Arc<Mutex<String>>,
}

impl Drop for Running {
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

/// Starts `command` and waits until it says `ready`.
async fn running(mut command: Command, ready: &str) -> Running {
    let mut child = spawn(command.stdout(Stdio::piped()).stderr(Stdio::piped())).unwrap();
    let log = Arc::new(Mutex::new(String::new()));
    collect(child.stdout.take().unwrap(), log.clone());
    collect(child.stderr.take().unwrap(), log.clone());
    let started = Running { child, log };
    let by = Instant::now() + Duration::from_secs(30);
    while !started.log.lock().unwrap().contains(ready) {
        let log = started.log.lock().unwrap().clone();
        assert!(Instant::now() < by, "never said {ready:?}: {log}");
        sleep(Duration::from_millis(20)).await;
    }
    started
}

fn private(path: &Path, mode: u32) {
    fs::create_dir(path).unwrap();
    fs::set_permissions(path, fs::Permissions::from_mode(mode)).unwrap();
}

async fn shop() -> Shop {
    shop_with("0.000005", "0.0005").await
}

/// A shop whose helper pays at most `per_payment` and `per_day` of gas, in ETH.
async fn shop_with(per_payment: &str, per_day: &str) -> Shop {
    let stand = StandIn::start(2).await;
    let dir = tempfile::tempdir().unwrap();
    let at = |name: &str| dir.path().join(name).display().to_string();
    private(&dir.path().join("s"), 0o700);
    private(&dir.path().join("r"), 0o750);
    let wallet = GasKey::create(&dir.path().join("k")).unwrap();
    fs::write(dir.path().join("a"), &stand.ca_pem).unwrap();
    stand.state().eth.insert(wallet, 1_000_000_000_000_000);
    let urls: Vec<String> = stand.rpc().iter().map(|u| u.uri().to_string()).collect();
    let me = nix::unistd::User::from_uid(nix::unistd::geteuid());
    let me = me.unwrap().unwrap().name;
    let config = format!(
        r#"network = "eip155:84532"
pay_to = ["{SHOP}"]
asset = "{TOKEN}"
asset_name = "USDC"
asset_version = "2"
rpc = {urls:?}
key_file = "{}"
state_dir = "{}"
socket = "{}"
client_user = "{me}"
max_fee_per_payment_eth = "{per_payment}"
max_gas_per_day_eth = "{per_day}"
low_gas_eth = "0.0002"
"#,
        at("k"),
        at("s"),
        at("r/p"),
    );
    fs::write(dir.path().join("c"), config).unwrap();
    Shop { stand, dir }
}

impl Shop {
    /// The helper's socket.
    fn socket(&self) -> PathBuf {
        self.dir.path().join("r/p")
    }

    async fn helper(&self) -> Running {
        let mut command = Command::new(std::env::current_exe().unwrap());
        command
            .env(HELPER, self.dir.path().join("c"))
            // The trust roots the helper loads: the stand-in's CA alone.
            .env("SSL_CERT_FILE", self.dir.path().join("a"))
            .env_remove("SSL_CERT_DIR");
        running(command, "anvil-pay: started").await
    }

    /// A customer with money for a hundred pages.
    fn payer(&self, seed: u8) -> Payer {
        let payer = Payer::new(seed);
        self.stand.state().tokens.insert(payer.address, 100 * PRICE);
        payer
    }

    fn mine(&self) {
        self.stand.mine_every(Duration::from_millis(200));
    }

    /// What the shop has been paid, the transactions mined, and those not mined yet.
    fn chain(&self) -> (u128, u64, usize) {
        let wallet = GasKey::read(&self.dir.path().join("k")).unwrap().address();
        let state = self.stand.state();
        let paid = state.tokens.get(&SHOP).copied().unwrap_or(0);
        let mined = state.numbers.get(&wallet).copied().unwrap_or(0);
        (paid, mined, state.pool.len())
    }
}

// ---- a relay between the two ----

/// Between anvil and the helper: counts the calls, keeps the id each came with and can lose
/// an answer.
#[derive(Default)]
struct Seen {
    /// The path and the `anvil-instance` header of each call.
    calls: Vec<(String, Option<String>)>,
    /// Answers of `/settle` still to be lost.
    lose: usize,
}

struct Relay {
    socket: PathBuf,
    seen: Arc<Mutex<Seen>>,
}

fn relay(shop: &Shop) -> Relay {
    let socket = shop.dir.path().join("r/a");
    let listener = UnixListener::bind(&socket).unwrap();
    let seen: Arc<Mutex<Seen>> = Arc::default();
    let (seen2, helper) = (seen.clone(), shop.socket());
    tokio::spawn(async move {
        while let Ok((stream, _)) = listener.accept().await {
            tokio::spawn(carry(stream, helper.clone(), seen2.clone()));
        }
    });
    Relay { socket, seen }
}

/// One call, whole, to the helper and its answer back.
async fn carry(anvil: UnixStream, helper: PathBuf, seen: Arc<Mutex<Seen>>) {
    let mut anvil = Reader::new(anvil);
    let Some(head) = anvil.read_head().await else {
        return;
    };
    let Some(body) = anvil.read_body(&head).await else {
        return;
    };
    let path = head.split(' ').nth(1).unwrap_or_default().to_owned();
    let instance = header(&head, "anvil-instance");
    seen.lock().unwrap().calls.push((path.clone(), instance));
    let Ok(mut to) = UnixStream::connect(helper).await else {
        return;
    };
    if to.write_all(head.as_bytes()).await.is_err() || to.write_all(&body).await.is_err() {
        return;
    }
    let answer = Reader::new(to).read_to_end().await;
    let lost = path == "/settle" && {
        let mut seen = seen.lock().unwrap();
        let lost = seen.lose > 0;
        seen.lose = seen.lose.saturating_sub(1);
        lost
    };
    if !lost {
        let _ = anvil.stream.write_all(&answer).await;
    }
}

impl Relay {
    fn settles(&self) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.calls.iter().filter(|c| c.0 == "/settle").count()
    }

    /// Every call came with 32 hex digits, the same ones.
    fn one_instance(&self) -> bool {
        let seen = self.seen.lock().unwrap();
        let first = seen.calls.first().and_then(|c| c.1.as_deref());
        first.is_some_and(|id| id.len() == 32 && id.bytes().all(|b| b.is_ascii_hexdigit()))
            && seen.calls.iter().all(|c| c.1.as_deref() == first)
    }
}

// ---- anvil and the customers ----

#[derive(Clone, Copy, Debug)]
enum Scheme {
    X402,
    Payment,
}

const SCHEMES: [Scheme; 2] = [Scheme::X402, Scheme::Payment];

/// anvil paying through the socket at `facilitator`. The `Payment` scheme is offered over
/// TLS only.
async fn anvil(proto: Proto, scheme: Scheme, facilitator: &Path) -> T {
    let edit = |config: String, _: &Path| {
        let terms = format!(
            "pay_to = \"{SHOP}\"\nnetwork = \"eip155:84532\"\nasset = \"{TOKEN}\"\n\
             asset_name = \"USDC\"\npayment_auth = {}",
            matches!(scheme, Scheme::Payment)
        );
        let lines: Vec<String> = config
            .lines()
            .map(|line| match line {
                l if l.starts_with("pay_to = ") => terms.clone(),
                l if l.starts_with("facilitator = ") => {
                    format!("facilitator = \"unix:{}\"", facilitator.display())
                }
                l => l.to_owned(),
            })
            .collect();
        lines.join("\n")
    };
    match scheme {
        Scheme::X402 => setup_with(proto, edit).await,
        Scheme::Payment => setup_tls(proto, edit).await,
    }
}

/// Fills in `fields`, an authorization, as `payer` would sign it.
fn sign(fields: &mut Value, payer: &Payer) -> String {
    fields["from"] = json!(payer.address.to_string());
    let text = |name: &str| fields[name].as_str().unwrap().to_owned();
    let nonce = unhex(&text("nonce"));
    let authorization = Authorization {
        from: payer.address,
        to: Address(unhex(&text("to")).try_into().unwrap()),
        value: text("value").parse().unwrap(),
        valid_after: text("validAfter").parse().unwrap(),
        valid_before: text("validBefore").parse().unwrap(),
        nonce: nonce.try_into().unwrap(),
    };
    let signature = payer.sign(&authorization);
    let mut bytes = [signature.r, signature.s].concat();
    bytes.push(signature.v);
    hex(&bytes)
}

/// A payment as the request header that carries it.
type Paying = (&'static str, String);

/// Asks for `path`, and signs what the answer asks.
async fn new_payment(t: &T, scheme: Scheme, path: &str, payer: &Payer) -> Paying {
    let first = t.send("GET", path, &[("user-agent", BOT)]).await;
    assert_eq!(first.status, 402, "{scheme:?}: status {}", first.status);
    match scheme {
        Scheme::X402 => {
            let sig = signature(&first.decoded("payment-required"));
            let sig = edited(&sig, |payment| {
                let payload = &mut payment["payload"];
                payload["signature"] = json!(sign(&mut payload["authorization"], payer));
            });
            ("payment-signature", sig)
        }
        Scheme::Payment => {
            let mut given = credential(&challenge(&first));
            let signature = sign(&mut given["payload"], payer);
            given["payload"]["signature"] = json!(signature);
            ("authorization", sent(&given))
        }
    }
}

async fn send(t: &T, path: &str, payment: &Paying) -> Resp {
    let headers = [("user-agent", BOT), (payment.0, payment.1.as_str())];
    t.send("GET", path, &headers).await
}

#[track_caller]
fn assert_page(r: &Resp, what: &str) {
    assert_eq!(r.status, 200, "{what}: status {}", r.status);
    assert_eq!(r.text(), UPSTREAM_BODY, "{what}");
}

/// The answer of a payment that may have gone through: no page, nothing to pay.
#[track_caller]
fn assert_pending(r: &Resp, scheme: Scheme, what: &str) {
    let status = match scheme {
        Scheme::X402 => 402,
        Scheme::Payment => 500,
    };
    assert_eq!(r.status, status, "{what}: status {}", r.status);
    assert_eq!(r.header("retry-after"), Some("5"), "{what}");
    assert!(r.header("payment-required").is_none(), "{what}: an offer");
    assert!(!r.text().contains(UPSTREAM_BODY), "{what}: the page");
}

/// A customer who returns as a pending answer asks them to, until it is another answer: the
/// helper may not have read the receipt yet when the chain has the transfer.
async fn come_back(t: &T, path: &str, payment: &Paying) -> Resp {
    let by = Instant::now() + Duration::from_secs(30);
    loop {
        let r = send(t, path, payment).await;
        if r.header("retry-after").is_none() || Instant::now() > by {
            return r;
        }
        // anvil asks about a payment once a second at most.
        sleep(Duration::from_millis(1100)).await;
    }
}

/// Why a payment was refused at settle.
fn reason(r: &Resp, scheme: Scheme) -> Value {
    match scheme {
        Scheme::X402 => r.decoded("payment-response")["errorReason"].clone(),
        Scheme::Payment => serde_json::from_slice::<Value>(&r.body).unwrap()["detail"].clone(),
    }
}

/// Waits until `done`.
async fn wait_for(what: &str, done: impl Fn() -> bool) {
    let by = Instant::now() + Duration::from_secs(30);
    while !done() {
        assert!(Instant::now() < by, "never: {what}");
        sleep(Duration::from_millis(20)).await;
    }
}

// ---- the tests ----

/// Regression caught: the two programs not speaking the same: a path, a header, the terms,
/// a signature or an answer read differently; or a second charge for a page already paid,
/// also after a reload.
async fn a_bot_pays_through_the_helper() {
    for proto in PROTOS {
        for scheme in SCHEMES {
            let what = format!("{proto:?} {scheme:?}");
            let shop = shop().await;
            let _helper = shop.helper().await;
            let relay = relay(&shop);
            shop.mine();
            let t = anvil(proto, scheme, &relay.socket).await;
            let payer = shop.payer(7);
            let payment = new_payment(&t, scheme, "/a", &payer).await;
            assert_page(&send(&t, "/a", &payment).await, &what);
            assert_eq!(shop.chain(), (PRICE, 1, 0), "{what}");
            assert_page(&send(&t, "/a", &payment).await, &what);
            t.anvil.reload.reload().await.unwrap();
            assert_page(&send(&t, "/a", &payment).await, &what);
            assert_eq!(relay.settles(), 1, "{what}");
            let payment = new_payment(&t, scheme, "/b", &payer).await;
            assert_page(&send(&t, "/b", &payment).await, &what);
            assert_eq!(shop.chain(), (2 * PRICE, 2, 0), "{what}");
            assert!(relay.one_instance(), "{what}: not one id across a reload");
        }
    }
}

/// **[money]** Regression caught: the helper's answer lost on the way, and the customer who
/// paid refused the page, or charged again.
async fn a_lost_answer_still_gives_the_page() {
    for proto in PROTOS {
        for scheme in SCHEMES {
            let what = format!("{proto:?} {scheme:?}");
            let shop = shop().await;
            let _helper = shop.helper().await;
            let relay = relay(&shop);
            relay.seen.lock().unwrap().lose = 1;
            shop.mine();
            let t = anvil(proto, scheme, &relay.socket).await;
            let payment = new_payment(&t, scheme, "/a", &shop.payer(7)).await;
            assert_pending(&send(&t, "/a", &payment).await, scheme, &what);
            // The money moved, and only the word of it was lost.
            assert_eq!(shop.chain(), (PRICE, 1, 0), "{what}");
            assert_page(&send(&t, "/a", &payment).await, &what);
            assert_eq!(shop.chain(), (PRICE, 1, 0), "{what}: charged again");
            assert_eq!(relay.settles(), 2, "{what}");
        }
    }
}

/// Regression caught: a customer who paid losing the free page because the helper will not
/// pay for another transaction today, or anything sent for them.
async fn a_customer_returns_when_the_day_budget_is_spent() {
    for proto in PROTOS {
        for scheme in SCHEMES {
            let what = format!("{proto:?} {scheme:?}");
            // Room for one payment's reserve, and not for a second after the first one's cost.
            let shop = shop_with("0.000002", "0.000002").await;
            let _helper = shop.helper().await;
            let relay = relay(&shop);
            shop.mine();
            let t = anvil(proto, scheme, &relay.socket).await;
            let customer = shop.payer(7);
            let payment = new_payment(&t, scheme, "/a", &customer).await;
            assert_page(&send(&t, "/a", &payment).await, &what);
            let other = new_payment(&t, scheme, "/a", &shop.payer(9)).await;
            let r = send(&t, "/a", &other).await;
            assert_eq!(r.status, 402, "{what}: status {}", r.status);
            assert_eq!(
                reason(&r, scheme),
                "daily_limit",
                "{what}: the budget is not spent"
            );
            let again = new_payment(&t, scheme, "/a", &customer).await;
            assert_page(&send(&t, "/a", &again).await, &what);
            assert_eq!(shop.chain(), (PRICE, 1, 0), "{what}: something was sent");
            assert_eq!(relay.settles(), 2, "{what}: asked to settle again");
        }
    }
}

/// Regression caught: a payment not mined in time told it failed, or lost: by the wait, or
/// by a reload in the middle that changed the id the helper knows anvil by.
async fn a_slow_payment_is_pending_then_served() {
    for proto in PROTOS {
        for scheme in SCHEMES {
            let what = format!("{proto:?} {scheme:?}");
            let shop = shop().await;
            let _helper = shop.helper().await;
            let relay = relay(&shop);
            let t = anvil(proto, scheme, &relay.socket).await;
            let payment = new_payment(&t, scheme, "/a", &shop.payer(7)).await;
            assert_pending(&send(&t, "/a", &payment).await, scheme, &what);
            assert_eq!(shop.chain(), (0, 0, 1), "{what}");
            t.anvil.reload.reload().await.unwrap();
            shop.mine();
            wait_for("the transfer", || shop.chain().0 == PRICE).await;
            assert_page(&come_back(&t, "/a", &payment).await, &what);
            assert_eq!(shop.chain(), (PRICE, 1, 0), "{what}");
            assert!(relay.one_instance(), "{what}: not one id across a reload");
        }
    }
}

/// Regression caught: a restarted helper, with its new socket, out of reach of a running
/// anvil (on Linux, the confined anvil's rule tied to the old socket), or a payment from
/// before the restart forgotten. anvil is the real binary here, to be confined.
async fn the_helper_restarts_and_paid_pages_return() {
    for proto in PROTOS {
        for scheme in SCHEMES {
            let what = format!("{proto:?} {scheme:?}");
            let shop = shop().await;
            let helper = shop.helper().await;
            // The in-process server writes the config and the certificates; the binary serves.
            let mut t = anvil(proto, scheme, &shop.socket()).await;
            let port = free_port();
            let config = fs::read_to_string(&t.anvil.config_path).unwrap();
            let config = config.replace("127.0.0.1:0", &format!("127.0.0.1:{port}"));
            let file = t.anvil.config_path.with_file_name("run.toml");
            fs::write(&file, config).unwrap();
            let mut command = Command::new(env!("CARGO_BIN_EXE_anvil"));
            command.arg("run").arg(&file);
            for var in ["LISTEN_PID", "LISTEN_FDS", "NOTIFY_SOCKET"] {
                command.env_remove(var);
            }
            // The port is bound by then: a connection waits until it is accepted.
            let binary = running(command, "anvil: listener \"web\" on").await;
            t.anvil.addr = ([127, 0, 0, 1], port).into();
            if cfg!(target_os = "linux") {
                let log = binary.log.lock().unwrap().clone();
                assert!(log.contains("sandbox: Landlock applied"), "{what}: {log}");
            }
            let customer = shop.payer(7);
            let payment = new_payment(&t, scheme, "/a", &customer).await;
            let r = send(&t, "/a", &payment).await;
            assert_pending(&r, scheme, &what);
            drop(helper);
            let _helper = shop.helper().await;
            shop.mine();
            wait_for("the transfer", || shop.chain().0 == PRICE).await;
            assert_page(&come_back(&t, "/a", &payment).await, &what);
            let second = new_payment(&t, scheme, "/b", &customer).await;
            assert_page(&send(&t, "/b", &second).await, &what);
            assert_eq!(shop.chain(), (2 * PRICE, 2, 0), "{what}");
        }
    }
}

/// Regression caught: a helper that is down letting a bot through, stopping the free pages,
/// or using up the payment of a customer whom nothing was asked of.
async fn the_helper_down_refuses_and_free_pages_work() {
    for proto in PROTOS {
        for scheme in SCHEMES {
            let what = format!("{proto:?} {scheme:?}");
            let shop = shop().await;
            shop.mine();
            let t = anvil(proto, scheme, &shop.socket()).await;
            let customer = shop.payer(7);
            let payment = new_payment(&t, scheme, "/a", &customer).await;
            let r = send(&t, "/a", &payment).await;
            assert_eq!(r.status, 402, "{what}: status {}", r.status);
            let error = r.decoded("payment-required")["error"].clone();
            assert_eq!(error, "facilitator connection failed", "{what}");
            let free = t.send("GET", "/a", &[("user-agent", BROWSER)]).await;
            assert_page(&free, &what);
            // Nothing was asked of anybody: the same payment buys the page once it is back.
            let helper = shop.helper().await;
            assert_page(&send(&t, "/a", &payment).await, &what);

            // Gone between verify and settle: anvil cannot say that nothing was collected, so
            // the customer asks again, which sends the same payment.
            let held = new_payment(&t, scheme, "/held-0", &customer).await;
            let kill = async {
                wait_for("the site asked", || {
                    let seen = t.up.seen();
                    seen.iter().any(|r| r.request_line().contains("/held-0"))
                })
                .await;
                drop(helper);
                t.held[0].send(true).unwrap();
            };
            let (r, ()) = tokio::join!(send(&t, "/held-0", &held), kill);
            assert_pending(&r, scheme, &what);
            assert_eq!(shop.chain(), (PRICE, 1, 0), "{what}");
            let _helper = shop.helper().await;
            assert_page(&send(&t, "/held-0", &held).await, &what);
            assert_eq!(shop.chain(), (2 * PRICE, 2, 0), "{what}");
        }
    }
}

/// Regression caught: the id a page can be had again with, sent to an outside company.
async fn an_outside_facilitator_gets_no_instance_header() {
    for proto in PROTOS {
        let t = setup(proto).await;
        assert_page(&t.pay("/a").await, &format!("{proto:?}"));
        let heads = t.fake.heads.lock().unwrap();
        assert_eq!(heads.len(), 2, "{proto:?}: verify and settle");
        let named = |h: &String| h.to_ascii_lowercase().contains("anvil-instance");
        assert!(!heads.iter().any(named), "{proto:?}: it was sent");
    }
}
