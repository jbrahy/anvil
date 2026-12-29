//! A stand-in chain for the tests: one shared state, served by several providers over https on
//! loopback with a throwaway CA. It reads raw transactions with its own decoder, so a fault in
//! the helper's encoder shows. Nothing here reaches the network.

// Each test binary uses its own part of this.
#![allow(dead_code)]

use anvil_pay::chain::Chain;
use anvil_pay::config::{Config, RpcUrl};
use anvil_pay::eth::{Address, Authorization, Domain, Hash, PayerSignature, recover_payer};
use http_body_util::{BodyExt, Full};
use hyper::body::{Bytes, Incoming};
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use k256::ecdsa::{RecoveryId, Signature, SigningKey, VerifyingKey};
use rustls::RootCertStore;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer};
use serde_json::{Value, json};
use sha3::{Digest, Keccak256};
use std::collections::{HashMap, HashSet};
use std::convert::Infallible;
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;

pub const CHAIN_ID: u64 = 84532;
pub const TOKEN: Address = Address([0x70; 20]);
pub const SHOP: Address = Address([0x51; 20]);
const ORACLE: [u8; 20] = [
    0x42, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0f,
];
/// What the stand-in's transactions use.
pub const TRANSFER_GAS: u64 = 85_720;
pub const REVERT_GAS: u64 = 40_000;
pub const PLAIN_GAS: u64 = 21_000;

pub fn keccak(parts: &[&[u8]]) -> Hash {
    let mut hasher = Keccak256::new();
    for part in parts {
        hasher.update(part);
    }
    hasher.finalize().into()
}

pub fn hex(bytes: &[u8]) -> String {
    let digits: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    format!("0x{digits}")
}

pub fn unhex(text: &str) -> Vec<u8> {
    let text = text.strip_prefix("0x").unwrap();
    (0..text.len() / 2)
        .map(|i| u8::from_str_radix(&text[2 * i..2 * i + 2], 16).unwrap())
        .collect()
}

fn quantity(n: impl std::fmt::LowerHex) -> Value {
    Value::String(format!("{n:#x}"))
}

fn word(n: u128) -> Value {
    Value::String(format!("0x{n:064x}"))
}

pub fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
}

pub fn domain() -> Domain {
    Domain {
        name: "USDC".to_owned(),
        version: "2".to_owned(),
        chain_id: CHAIN_ID,
        token: TOKEN,
    }
}

fn address_of(key: &VerifyingKey) -> Address {
    let hash = keccak(&[&key.to_sec1_point(false).as_bytes()[1..]]);
    Address(hash[12..].try_into().unwrap())
}

/// Someone who holds the token and signs authorizations.
pub struct Payer {
    key: SigningKey,
    pub address: Address,
}

impl Payer {
    pub fn new(seed: u8) -> Payer {
        let key = SigningKey::from_slice(&[seed.max(1); 32]).unwrap();
        let address = address_of(key.verifying_key());
        Payer { key, address }
    }

    /// An authorization to pay [`SHOP`] for an hour, and its signature.
    pub fn pay(&self, value: u128, nonce: u8) -> (Authorization, PayerSignature) {
        let auth = Authorization {
            from: self.address,
            to: SHOP,
            value,
            valid_after: 0,
            valid_before: now() + 3600,
            nonce: [nonce; 32],
        };
        let signature = self.sign(&auth);
        (auth, signature)
    }

    pub fn sign(&self, a: &Authorization) -> PayerSignature {
        let kind = keccak(&[b"TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"]);
        let pad = |address: Address| {
            let mut out = [0; 32];
            out[12..].copy_from_slice(&address.0);
            out
        };
        let uint = |n: u128| {
            let mut out = [0; 32];
            out[16..].copy_from_slice(&n.to_be_bytes());
            out
        };
        let message = keccak(&[
            &kind,
            &pad(a.from),
            &pad(a.to),
            &uint(a.value),
            &uint(a.valid_after.into()),
            &uint(a.valid_before.into()),
            &a.nonce,
        ]);
        let digest = keccak(&[&[0x19, 0x01], &domain().separator(), &message]);
        let (signature, id) = self.key.sign_prehash_recoverable(&digest);
        let bytes = signature.to_bytes();
        PayerSignature {
            v: 27 + u8::from(id.is_y_odd()),
            r: bytes[..32].try_into().unwrap(),
            s: bytes[32..].try_into().unwrap(),
        }
    }
}

/// A raw transaction, as the chain reads it.
#[derive(Clone)]
pub struct Tx {
    pub from: Address,
    pub number: u64,
    pub tip: u128,
    pub max_fee: u128,
    pub gas: u64,
    pub to: Address,
    pub data: Vec<u8>,
    pub hash: Hash,
}

/// One RLP item at the start of `bytes`: whether it is a list, its payload, its whole length.
fn item(bytes: &[u8]) -> Option<(bool, &[u8], usize)> {
    let first = *bytes.first()?;
    let (list, short) = match first {
        0..=0x7f => return Some((false, &bytes[..1], 1)),
        0x80..=0xbf => (false, first - 0x80),
        _ => (true, first - 0xc0),
    };
    let (start, len) = if short <= 55 {
        (1, usize::from(short))
    } else {
        let n = usize::from(short - 55);
        (1 + n, number(bytes.get(1..1 + n)?)?.try_into().ok()?)
    };
    let end = start.checked_add(len)?;
    Some((list, bytes.get(start..end)?, end))
}

fn number(bytes: &[u8]) -> Option<u128> {
    (bytes.len() <= 16).then(|| bytes.iter().fold(0, |n, &b| n << 8 | u128::from(b)))
}

fn decode(raw: &[u8]) -> Option<Tx> {
    let (&2, rest) = raw.split_first()? else {
        return None;
    };
    let (true, mut list, len) = item(rest)? else {
        return None;
    };
    if len != rest.len() {
        return None;
    }
    let start = list;
    let mut fields = Vec::new();
    let mut signed_len = 0;
    while !list.is_empty() {
        let (_, payload, len) = item(list)?;
        fields.push(payload);
        list = &list[len..];
        if fields.len() == 9 {
            signed_len = start.len() - list.len();
        }
    }
    let [
        chain,
        nonce,
        tip,
        max_fee,
        gas,
        to,
        value,
        data,
        access,
        parity,
        r,
        s,
    ] = fields[..]
    else {
        return None;
    };
    if number(chain)? != u128::from(CHAIN_ID) || !value.is_empty() || !access.is_empty() {
        return None;
    }
    // What was signed is the first nine items under a header of their own.
    let mut unsigned = vec![0x02];
    if signed_len <= 55 {
        unsigned.push(0xc0 + signed_len as u8);
    } else {
        let size = signed_len.to_be_bytes();
        let size = &size[size.iter().take_while(|&&b| b == 0).count()..];
        unsigned.push(0xf7 + size.len() as u8);
        unsigned.extend_from_slice(size);
    }
    unsigned.extend_from_slice(&start[..signed_len]);
    let mut both = [0u8; 64];
    both[32 - r.len()..32].copy_from_slice(r);
    both[64 - s.len()..].copy_from_slice(s);
    let signature = Signature::from_slice(&both).ok()?;
    let id = RecoveryId::from_byte(number(parity)?.try_into().ok()?)?;
    let key = VerifyingKey::recover_from_prehash(&keccak(&[&unsigned]), &signature, id).ok()?;
    Some(Tx {
        from: address_of(&key),
        number: number(nonce)?.try_into().ok()?,
        tip: number(tip)?,
        max_fee: number(max_fee)?,
        gas: number(gas)?.try_into().ok()?,
        to: Address(to.try_into().ok()?),
        data: data.to_vec(),
        hash: keccak(&[raw]),
    })
}

/// The chain itself. Tests set what they need directly.
#[derive(Default)]
pub struct State {
    pub head: u64,
    pub finalized: u64,
    pub base_fee: u128,
    pub tip: u128,
    /// What the fee oracle answers, and each receipt's `l1Fee`.
    pub l1_fee: u128,
    pub operator_fee: u128,
    /// Put into each receipt when either is set.
    pub operator_scalar: u64,
    pub operator_constant: u64,
    pub eth: HashMap<Address, u128>,
    pub tokens: HashMap<Address, u128>,
    pub used: HashSet<(Address, Hash)>,
    /// The code of the accounts that have any.
    pub code: HashMap<Address, Vec<u8>>,
    pub numbers: HashMap<Address, u64>,
    /// Changes what a receipt says was moved.
    pub tamper: Option<fn(&mut Vec<Value>)>,
    /// Sent and not mined.
    pub pool: Vec<Tx>,
    /// Block and receipt, by transaction.
    receipts: HashMap<Hash, (u64, Value)>,
    /// When each mined block was made. A test may set one, the final block's too.
    pub times: HashMap<u64, u64>,
    /// Taken out of the pool by a replacement.
    pub displaced: Vec<Tx>,
    /// Each wallet's next number as it was after each block.
    counts_at: HashMap<u64, HashMap<Address, u64>>,
    /// Who paid what in it.
    moved: Vec<(Address, u128)>,
    /// The newest block that holds any, and its transactions.
    last_block: u64,
    last_mined: Vec<Tx>,
}

/// What a `transferWithAuthorization` call would move, or why the token reverts.
struct Move {
    from: Address,
    to: Address,
    value: u128,
    nonce: Hash,
}

impl State {
    /// What the token would do at a block of `time`.
    fn transfer(&self, data: &[u8], time: u64) -> Result<Move, &'static str> {
        if data.len() != 292 || data[..4] != [0xe3, 0xee, 0x16, 0x0e] {
            return Err("unknown function");
        }
        let at = |i: usize| -> Hash { data[4 + 32 * i..36 + 32 * i].try_into().unwrap() };
        // The bytes above an address, a number this small or `v` must be zero.
        for (word, unused) in [(0, 12), (1, 12), (2, 16), (3, 24), (4, 24), (6, 31)] {
            if at(word)[..unused].iter().any(|&b| b != 0) {
                return Err("dirty call data");
            }
        }
        let address = |i: usize| Address(at(i)[12..].try_into().unwrap());
        let uint = |i: usize| u128::from_be_bytes(at(i)[16..].try_into().unwrap());
        let authorization = Authorization {
            from: address(0),
            to: address(1),
            value: uint(2),
            valid_after: uint(3) as u64,
            valid_before: uint(4) as u64,
            nonce: at(5),
        };
        let signature = PayerSignature {
            v: at(6)[31],
            r: at(7),
            s: at(8),
        };
        let a = authorization;
        if time <= a.valid_after {
            return Err("authorization is not yet valid");
        }
        if time >= a.valid_before {
            return Err("authorization is expired");
        }
        if self.used.contains(&(a.from, a.nonce)) {
            return Err("authorization is used or canceled");
        }
        if recover_payer(&a, &signature, &domain()) != Some(a.from) {
            return Err("invalid signature");
        }
        if self.tokens.get(&a.from).copied().unwrap_or(0) < a.value {
            return Err("transfer amount exceeds balance");
        }
        Ok(Move {
            from: a.from,
            to: a.to,
            value: a.value,
            nonce: a.nonce,
        })
    }

    /// The operator fee for `gas`, as the receipt's two terms give it.
    fn operator_charge(&self, gas: u64) -> u128 {
        if self.operator_scalar == 0 && self.operator_constant == 0 {
            return 0;
        }
        u128::from(gas) * u128::from(self.operator_scalar) * 100
            + u128::from(self.operator_constant)
    }

    /// Takes a transaction into the pool, by a node's rules.
    fn accept(&mut self, raw: &[u8]) -> Result<Hash, &'static str> {
        let tx = decode(raw).ok_or("invalid transaction")?;
        if self.pool.iter().any(|p| p.hash == tx.hash) {
            return Err("already known");
        }
        if tx.number < self.numbers.get(&tx.from).copied().unwrap_or(0) {
            return Err("nonce too low");
        }
        if tx.gas < PLAIN_GAS {
            return Err("intrinsic gas too low");
        }
        let balance = self.eth.get(&tx.from).copied().unwrap_or(0);
        // All it may cost: its whole gas limit, the L1 fee and the operator fee.
        let most = u128::from(tx.gas) * tx.max_fee + self.l1_fee + self.operator_charge(tx.gas);
        if balance < most {
            return Err("insufficient funds for gas * price + value");
        }
        let same = |p: &Tx| p.from == tx.from && p.number == tx.number;
        if let Some(old) = self.pool.iter().find(|p| same(p))
            && (tx.tip < old.tip + old.tip / 10 || tx.max_fee < old.max_fee + old.max_fee / 10)
        {
            return Err("replacement transaction underpriced");
        }
        self.displaced
            .extend(self.pool.iter().filter(|p| same(p)).cloned());
        self.pool.retain(|p| !same(p));
        let hash = tx.hash;
        self.pool.push(tx);
        Ok(hash)
    }

    /// Makes one block of every transaction that is next for its sender and pays the fee.
    pub fn mine(&mut self) {
        self.head += 1;
        self.times.insert(self.head, now());
        while let Some(at) = self.pool.iter().position(|p| {
            p.number == self.numbers.get(&p.from).copied().unwrap_or(0)
                && p.max_fee >= self.base_fee
        }) {
            let tx = self.pool.remove(at);
            self.execute(tx);
        }
        self.counts_at.insert(self.head, self.numbers.clone());
    }

    /// Puts a replaced transaction back in place of what took its number, as when the block
    /// is made by a node that never saw the replacement.
    pub fn restore(&mut self, hash: Hash) {
        let at = self.displaced.iter().position(|p| p.hash == hash).unwrap();
        let tx = self.displaced.remove(at);
        self.pool
            .retain(|p| !(p.from == tx.from && p.number == tx.number));
        self.pool.push(tx);
    }

    /// The block that held it is dropped.
    pub fn forget(&mut self, hash: Hash) {
        self.receipts.remove(&hash).unwrap();
    }

    /// The newest block with a transaction, which held only `hash`, is dropped: the number is free again, and
    /// what it moved is back.
    pub fn reorg(&mut self, hash: Hash, from: Address) {
        self.forget(hash);
        *self.numbers.get_mut(&from).unwrap() -= 1;
        for (holder, value) in std::mem::take(&mut self.moved) {
            *self.tokens.entry(holder).or_default() += value;
            *self.tokens.get_mut(&SHOP).unwrap() -= value;
        }
        self.used.clear();
        // What the block held can be put back.
        self.displaced.append(&mut self.last_mined);
    }

    fn execute(&mut self, tx: Tx) {
        // Of the newest block that holds any: empty ones after it change nothing.
        if self.last_block != self.head {
            self.last_block = self.head;
            self.moved.clear();
            self.last_mined.clear();
        }
        self.last_mined.push(tx.clone());
        let mut logs = Vec::new();
        let (needed, moved) = if tx.data.is_empty() {
            (PLAIN_GAS, Ok(None))
        } else if tx.to == TOKEN {
            (TRANSFER_GAS, self.transfer(&tx.data, now()).map(Some))
        } else {
            (PLAIN_GAS, Ok(None))
        };
        let (ok, used) = match moved {
            Ok(moved) if tx.gas >= needed => {
                if let Some(m) = moved {
                    *self.tokens.entry(m.from).or_default() -= m.value;
                    *self.tokens.entry(m.to).or_default() += m.value;
                    self.used.insert((m.from, m.nonce));
                    self.moved.push((m.from, m.value));
                    logs.push(transfer_log(TOKEN, m.from, m.to, m.value));
                }
                (true, needed)
            }
            Ok(_) => (false, tx.gas),
            Err(_) => (false, REVERT_GAS.min(tx.gas)),
        };
        if let Some(tamper) = self.tamper {
            tamper(&mut logs);
        }
        let price = tx.max_fee.min(self.base_fee + tx.tip);
        let cost = u128::from(used) * price + self.l1_fee + self.operator_charge(used);
        let balance = self.eth.entry(tx.from).or_default();
        *balance = balance.saturating_sub(cost);
        *self.numbers.entry(tx.from).or_default() += 1;
        let mut receipt = json!({
            "transactionHash": hex(&tx.hash),
            "status": if ok { "0x1" } else { "0x0" },
            "blockNumber": quantity(self.head),
            "gasUsed": quantity(used),
            "effectiveGasPrice": quantity(price),
            "l1Fee": quantity(self.l1_fee),
            "logs": logs,
        });
        if self.operator_scalar != 0 || self.operator_constant != 0 {
            receipt["operatorFeeScalar"] = quantity(self.operator_scalar);
            receipt["operatorFeeConstant"] = quantity(self.operator_constant);
        }
        self.receipts.insert(tx.hash, (self.head, receipt));
    }
}

pub fn transfer_log(token: Address, from: Address, to: Address, value: u128) -> Value {
    let pad = |address: Address| {
        let mut out = [0; 32];
        out[12..].copy_from_slice(&address.0);
        hex(&out)
    };
    json!({
        "address": hex(&token.0),
        "topics": [hex(&keccak(&[b"Transfer(address,address,uint256)"])), pad(from), pad(to)],
        "data": word(value),
    })
}

/// What a provider says in place of the truth.
#[derive(Clone)]
pub enum Say {
    Result(Value),
    Error(i64, String),
}

/// How one provider misbehaves.
#[derive(Default)]
pub struct Faults {
    /// By method, or for `eth_call` by the 4 byte selector in hex (`0x70a08231`).
    pub says: HashMap<String, Say>,
    /// Blocks behind the chain.
    pub lag: u64,
    /// Seconds by which its head is older than it should be.
    pub stale: u64,
    /// Its own idea of the fees.
    pub base_fee: Option<u128>,
    pub tip: Option<u128>,
    /// No answer comes. What was asked for is still done: a transaction sent to it is in the
    /// pool, and only the word of that is lost.
    pub hang: bool,
    /// It acts on a call, and answers, only this much later; a caller gone by then has had
    /// nothing done.
    pub delay: Duration,
    /// Longer for one method, or for `eth_call` by selector, on top of nothing else.
    pub slow: HashMap<String, Duration>,
    /// `eth_sendRawTransaction` is refused.
    pub refuse_sends: bool,
    /// Receipts of these are not answered.
    pub deaf: HashSet<Hash>,
    /// The answer is not JSON.
    pub garbage: bool,
    /// The true answer, followed by this many spaces.
    pub padding: usize,
}

impl Faults {
    pub fn say(&mut self, method: &str, result: Value) {
        self.says.insert(method.to_owned(), Say::Result(result));
    }
}

#[derive(Default)]
struct Provider {
    faults: Faults,
    /// Each method asked for, in order.
    asked: Vec<String>,
    /// And each call's parameters.
    params: Vec<Value>,
    /// Token balances asked for and not yet answered, and the most there were at once.
    balances_open: usize,
    balances_most: usize,
}

/// A token balance call while it is open: given back also when the caller goes away.
struct OpenBalance<'a>(&'a Mutex<Provider>);

impl Drop for OpenBalance<'_> {
    fn drop(&mut self) {
        self.0.lock().unwrap().balances_open -= 1;
    }
}

#[derive(Default)]
struct Shared {
    chain: Mutex<State>,
    providers: Vec<Mutex<Provider>>,
}

pub struct StandIn {
    shared: Arc<Shared>,
    urls: Vec<String>,
    pub roots: RootCertStore,
    /// The same CA, for a program that reads `SSL_CERT_FILE`.
    pub ca_pem: String,
}

/// The loopback names the providers go by: distinct hosts, as the config asks.
const HOSTS: [(&str, &str); 3] = [
    ("127.0.0.1", "127.0.0.1"),
    ("localhost", "127.0.0.1"),
    ("[::1]", "[::1]"),
];

impl StandIn {
    /// `providers` is 1 to 3.
    pub async fn start(providers: usize) -> StandIn {
        let (acceptor, roots, ca_pem) = certificate();
        let shared = Arc::new(Shared {
            chain: Mutex::new(State {
                head: 100,
                base_fee: 5_000_000,
                tip: 1_000_000,
                l1_fee: 141_313,
                ..State::default()
            }),
            providers: (0..providers).map(|_| Mutex::default()).collect(),
        });
        let mut urls = Vec::new();
        let mut ports = HashSet::new();
        for (i, (host, bind)) in HOSTS.iter().take(providers).enumerate() {
            // Distinct ports, so `localhost` tried over IPv6 cannot reach another provider.
            let (listener, port) = loop {
                let listener = TcpListener::bind(format!("{bind}:0")).await.unwrap();
                let port = listener.local_addr().unwrap().port();
                if ports.insert(port) {
                    break (listener, port);
                }
            };
            urls.push(format!("https://{host}:{port}/v2/SECRET-KEY-{i}"));
            tokio::spawn(serve(listener, acceptor.clone(), shared.clone(), i));
        }
        StandIn {
            shared,
            urls,
            roots,
            ca_pem,
        }
    }

    /// The providers' URLs as the config reads them.
    pub fn rpc(&self) -> Vec<RpcUrl> {
        self.config().rpc
    }

    /// A config of these providers, for [`SHOP`] and [`TOKEN`].
    pub fn config(&self) -> Config {
        let dir = tempfile::Builder::new()
            .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
            .unwrap();
        let path = dir.path().join("anvil-pay.toml");
        let text = format!(
            r#"network = "eip155:{CHAIN_ID}"
pay_to = ["{SHOP}"]
asset = "{TOKEN}"
asset_name = "USDC"
asset_version = "2"
rpc = {:?}
key_file = "/nonexistent/gas.key"
state_dir = "/nonexistent/state"
socket = "/nonexistent/pay.sock"
max_fee_per_payment_eth = "0.000005"
max_gas_per_day_eth = "0.0005"
low_gas_eth = "0.0002"
"#,
            self.urls
        );
        std::fs::write(&path, text).unwrap();
        Config::load(&path).unwrap()
    }

    pub fn chain(&self) -> Chain {
        Chain::new(&self.rpc(), self.roots.clone()).unwrap()
    }

    pub fn state(&self) -> MutexGuard<'_, State> {
        self.shared.chain.lock().unwrap()
    }

    pub fn fault(&self, provider: usize, change: impl FnOnce(&mut Faults)) {
        change(&mut self.shared.providers[provider].lock().unwrap().faults);
    }

    /// The most token balance calls the provider had open at one moment.
    pub fn balances_at_once(&self, provider: usize) -> usize {
        self.shared.providers[provider]
            .lock()
            .unwrap()
            .balances_most
    }

    /// Every provider tells the truth again.
    pub fn heal(&self) {
        for provider in &self.shared.providers {
            provider.lock().unwrap().faults = Faults::default();
        }
    }

    /// What the provider has been asked for.
    pub fn asked(&self, provider: usize) -> Vec<String> {
        self.shared.providers[provider]
            .lock()
            .unwrap()
            .asked
            .clone()
    }

    /// The parameters of each call, as [`StandIn::asked`] names them.
    pub fn params(&self, provider: usize) -> Vec<Value> {
        self.shared.providers[provider]
            .lock()
            .unwrap()
            .params
            .clone()
    }

    /// Calls made to all providers together.
    pub fn calls(&self) -> usize {
        (0..self.urls.len()).map(|i| self.asked(i).len()).sum()
    }

    pub fn mine(&self) {
        self.state().mine();
    }

    /// Mines on a timer until the test's runtime ends.
    pub fn mine_every(&self, period: Duration) {
        let shared = self.shared.clone();
        tokio::spawn(async move {
            loop {
                tokio::time::sleep(period).await;
                shared.chain.lock().unwrap().mine();
            }
        });
    }
}

fn certificate() -> (TlsAcceptor, RootCertStore, String) {
    let mut ca_params = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    ca_params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![rcgen::KeyUsagePurpose::KeyCertSign];
    let ca_key = rcgen::KeyPair::generate().unwrap();
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let issuer = rcgen::Issuer::new(ca_params, ca_key);
    let mut leaf = rcgen::CertificateParams::new(Vec::<String>::new()).unwrap();
    leaf.subject_alt_names = vec![
        rcgen::SanType::DnsName("localhost".try_into().unwrap()),
        rcgen::SanType::IpAddress("127.0.0.1".parse().unwrap()),
        rcgen::SanType::IpAddress("::1".parse().unwrap()),
    ];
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
    let mut roots = RootCertStore::empty();
    roots.add(ca_cert.der().clone()).unwrap();
    (TlsAcceptor::from(Arc::new(server)), roots, ca_cert.pem())
}

async fn serve(listener: TcpListener, acceptor: TlsAcceptor, shared: Arc<Shared>, i: usize) {
    while let Ok((tcp, _)) = listener.accept().await {
        let (acceptor, shared) = (acceptor.clone(), shared.clone());
        tokio::spawn(async move {
            let Ok(tls) = acceptor.accept(tcp).await else {
                return;
            };
            let service = service_fn(move |request: Request<Incoming>| {
                let shared = shared.clone();
                async move { Ok::<_, Infallible>(answer(request, &shared, i).await) }
            });
            let _ = hyper::server::conn::http1::Builder::new()
                .serve_connection(TokioIo::new(tls), service)
                .await;
        });
    }
}

async fn answer(request: Request<Incoming>, shared: &Shared, i: usize) -> Response<Full<Bytes>> {
    let body = request.into_body().collect().await.unwrap().to_bytes();
    let call: Value = serde_json::from_slice(&body).unwrap();
    let method = call["method"].as_str().unwrap().to_owned();
    let params = &call["params"];
    let balance = params[0]["data"]
        .as_str()
        .is_some_and(|data| data.starts_with("0x70a08231"));
    let _open = balance.then(|| {
        let mut provider = shared.providers[i].lock().unwrap();
        provider.balances_open += 1;
        provider.balances_most = provider.balances_most.max(provider.balances_open);
        OpenBalance(&shared.providers[i])
    });
    // Outside the lock, so the others are not held up.
    let delay = {
        let provider = shared.providers[i].lock().unwrap();
        let selector = params[0]["data"].as_str().and_then(|data| data.get(..10));
        let named = selector.filter(|_| method == "eth_call");
        let slow = provider.faults.slow.get(named.unwrap_or(&method));
        slow.copied().unwrap_or(provider.faults.delay)
    };
    tokio::time::sleep(delay).await;
    // `None` hangs.
    let text = {
        let mut provider = shared.providers[i].lock().unwrap();
        provider.asked.push(method.clone());
        provider.params.push(params.clone());
        let faults = &provider.faults;
        let selector = params[0]["data"].as_str().and_then(|data| data.get(..10));
        let said = selector
            .filter(|_| method == "eth_call")
            .and_then(|s| faults.says.get(s))
            .or_else(|| faults.says.get(&method));
        let answer = match said {
            Some(say) => say.clone(),
            None => truth(&mut shared.chain.lock().unwrap(), faults, &method, params),
        };
        let mut text = match answer {
            Say::Result(result) => json!({"jsonrpc": "2.0", "id": 1, "result": result}),
            Say::Error(code, message) => {
                json!({"jsonrpc": "2.0", "id": 1, "error": {"code": code, "message": message}})
            }
        }
        .to_string();
        if faults.garbage {
            text = "<html>\u{1b}[2J not json</html>".to_owned();
        }
        text.push_str(&" ".repeat(faults.padding));
        (!faults.hang).then_some(text)
    };
    let Some(text) = text else {
        return std::future::pending().await;
    };
    Response::new(Full::new(Bytes::from(text)))
}

fn refusal(message: &str) -> Say {
    Say::Error(-32000, message.to_owned())
}

fn truth(chain: &mut State, faults: &Faults, method: &str, params: &Value) -> Say {
    let address = |v: &Value| Address(unhex(v.as_str().unwrap()).try_into().unwrap());
    let hash = |v: &Value| -> Hash { unhex(v.as_str().unwrap()).try_into().unwrap() };
    let chain_head = chain.head;
    let head = chain_head.saturating_sub(faults.lag);
    // The head's timestamp: two seconds a block, and as stale as the provider is.
    let time = |number: u64| now() - 2 * (chain_head - number).min(faults.lag) - faults.stale;
    Say::Result(match method {
        "eth_chainId" => quantity(CHAIN_ID),
        "eth_getBlockByNumber" => {
            let asked = params[0].as_str().unwrap();
            let number = match asked {
                "finalized" => chain.finalized.min(head),
                "latest" => head,
                _ => u64::from_str_radix(&asked[2..], 16).unwrap().min(head),
            };
            // The head is as fresh as the provider is; an older block keeps its time.
            let recorded = chain.times.get(&number).filter(|_| asked != "latest");
            json!({
                "number": quantity(number),
                "timestamp": quantity(recorded.copied().unwrap_or_else(|| time(number))),
                "baseFeePerGas": quantity(faults.base_fee.unwrap_or(chain.base_fee)),
            })
        }
        "eth_getBalance" => quantity(chain.eth.get(&address(&params[0])).copied().unwrap_or(0)),
        "eth_maxPriorityFeePerGas" => quantity(faults.tip.unwrap_or(chain.tip)),
        "eth_getCode" => {
            let code = chain.code.get(&address(&params[0]));
            Value::String(code.map_or_else(|| "0x".to_owned(), |code| hex(code)))
        }
        "eth_getTransactionCount" => {
            let from = address(&params[0]);
            let mut number = chain.numbers.get(&from).copied().unwrap_or(0);
            let final_at = chain.finalized;
            if params[1] == "finalized" && final_at < chain_head {
                let before = chain.counts_at.keys().filter(|&&b| b <= final_at).max();
                let counts = before.and_then(|b| chain.counts_at[b].get(&from));
                number = counts.copied().unwrap_or(0);
            }
            if params[1] == "pending" {
                while chain
                    .pool
                    .iter()
                    .any(|p| p.from == from && p.number == number)
                {
                    number += 1;
                }
            }
            quantity(number)
        }
        "eth_sendRawTransaction" => {
            if faults.refuse_sends {
                return refusal("transaction refused");
            }
            match chain.accept(&unhex(params[0].as_str().unwrap())) {
                Ok(hash) => Value::String(hex(&hash)),
                Err(why) => return refusal(why),
            }
        }
        "eth_getTransactionReceipt" if faults.deaf.contains(&hash(&params[0])) => {
            return refusal("try later");
        }
        "eth_getTransactionReceipt" => match chain.receipts.get(&hash(&params[0])) {
            Some((block, receipt)) if *block <= head => receipt.clone(),
            _ => Value::Null,
        },
        "eth_call" => {
            let to = address(&params[0]["to"]);
            let data = unhex(params[0]["data"].as_str().unwrap());
            let selector: [u8; 4] = data[..4].try_into().unwrap();
            let arg = |i: usize| -> Hash { data[4 + 32 * i..36 + 32 * i].try_into().unwrap() };
            let holder = |i: usize| Address(arg(i)[12..].try_into().unwrap());
            match (to, selector) {
                (TOKEN, [0x36, 0x44, 0xe5, 0x15]) => Value::String(hex(&domain().separator())),
                (TOKEN, [0x70, 0xa0, 0x82, 0x31]) => {
                    word(chain.tokens.get(&holder(0)).copied().unwrap_or(0))
                }
                (TOKEN, [0xe9, 0x4a, 0x01, 0x02]) => {
                    word(u128::from(chain.used.contains(&(holder(0), arg(1)))))
                }
                (TOKEN, _) => {
                    let outcome = chain.transfer(&data, time(head));
                    let needed = if outcome.is_ok() {
                        TRANSFER_GAS
                    } else {
                        REVERT_GAS
                    };
                    let gas = params[0]["gas"].as_str();
                    if gas.is_some_and(|g| u64::from_str_radix(&g[2..], 16).unwrap() < needed) {
                        return refusal("out of gas");
                    }
                    match outcome {
                        Ok(_) => Value::String("0x".to_owned()),
                        Err(why) => {
                            return Say::Error(3, format!("execution reverted: {why}"));
                        }
                    }
                }
                (Address(ORACLE), [0xf1, 0xc7, 0xa5, 0x8b]) => word(chain.l1_fee),
                (Address(ORACLE), [0x27, 0x5a, 0xed, 0xd2]) => word(chain.operator_fee),
                // No code there.
                _ => Value::String("0x".to_owned()),
            }
        }
        _ => return Say::Error(-32601, "method not found".to_owned()),
    })
}
