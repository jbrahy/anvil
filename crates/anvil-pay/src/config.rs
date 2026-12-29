//! The config file. Every problem is found in one pass, and none quotes a value, except an
//! RPC URL's host and the path of an `rpc_file` that cannot be read: a value may be an API
//! key, or a secret pasted into the wrong line.

use crate::eth::{Address, Domain};
use crate::key::open_private;
use http::Uri;
use http::uri::Scheme;
use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use toml::{Table, Value};

/// The gas every payment's transaction is given; real ones used 85,720 and 102,820.
pub const GAS_LIMIT: u64 = 150_000;

/// Base Sepolia. No other network is accepted, so no config mistake can reach real money.
const CHAIN_ID: u64 = 84532;

const WEI_PER_ETH: u128 = 1_000_000_000_000_000_000;

/// The longest path the system binds a socket to is a little over this.
const MAX_SOCKET: usize = 100;

/// The longest unknown key that is named: a longer one may be a secret.
const MAX_NAME: usize = 40;

/// A provider's address. It often holds an API key, so only its host is ever shown.
#[derive(Clone)]
pub struct RpcUrl(Uri);

impl RpcUrl {
    /// The error shows the host at most, and nothing of what has none.
    fn parse(url: &str) -> Result<RpcUrl, String> {
        const NOT_A_URL: &str = ": not an https URL";
        // Asked of the text: a `/` or `?` in a password ends the authority before the `@`,
        // and what stands before it then parses as the host.
        if url.contains('@') {
            return Err(": must not hold a user name or password (no @)".to_owned());
        }
        // The parser drops a `#` and all after it, which would cut a key short.
        if url.contains('#') {
            return Err(": must not hold a #".to_owned());
        }
        let uri: Uri = url.parse().map_err(|_| NOT_A_URL)?;
        // Without a scheme a bare word parses as a host, and the word may be the key.
        let host = match (uri.scheme(), uri.host()) {
            (Some(_), Some(host)) if !host.is_empty() => host,
            _ => return Err(NOT_A_URL.to_owned()),
        };
        if uri.scheme() != Some(&Scheme::HTTPS) {
            return Err(format!(" ({host}): must be https"));
        }
        // The parser also takes what is no port, and gives none for it.
        let after = uri
            .authority()
            .and_then(|a| a.as_str().strip_prefix(host))
            .unwrap_or_default();
        let port = after.strip_prefix(':').filter(|p| !p.starts_with('+'));
        if !after.is_empty() && !port.is_some_and(|p| p.parse::<u16>().is_ok_and(|p| p != 0)) {
            return Err(format!(" ({host}): the port must be 1 to 65535"));
        }
        Ok(RpcUrl(uri))
    }

    /// The whole URL, for connecting. Never log it.
    pub fn uri(&self) -> &Uri {
        &self.0
    }

    fn host(&self) -> &str {
        self.0.host().unwrap_or_default()
    }
}

impl fmt::Display for RpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.host())
    }
}

impl fmt::Debug for RpcUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(self, f)
    }
}

/// A checked config. Amounts are in wei.
#[derive(Debug)]
pub struct Config {
    pub chain_id: u64,
    pub pay_to: Vec<Address>,
    pub asset: Address,
    pub asset_name: String,
    pub asset_version: String,
    /// From `rpc` or from `rpc_file`; their hosts differ.
    pub rpc: Vec<RpcUrl>,
    pub key_file: PathBuf,
    pub state_dir: PathBuf,
    pub socket: PathBuf,
    pub client_user: String,
    pub max_fee_per_payment: u128,
    pub max_gas_per_day: u128,
    pub low_gas: u128,
}

impl Config {
    /// The token's EIP-712 domain.
    pub(crate) fn domain(&self) -> Domain {
        Domain {
            name: self.asset_name.clone(),
            version: self.asset_version.clone(),
            chain_id: self.chain_id,
            token: self.asset,
        }
    }

    /// Reads the config and the `rpc_file` it names, and nothing else: not the key, not the
    /// state directory, not the network.
    pub fn load(path: &Path) -> Result<Config, Vec<String>> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| vec![format!("cannot read {}: {e}", path.display())])?;
        // The parser's own message quotes the line it stopped at.
        let table: Table = toml::from_str(&text).map_err(|e: toml::de::Error| {
            let at = e.span().map_or(0, |span| span.start);
            let line = 1 + text.bytes().take(at).filter(|&b| b == b'\n').count();
            vec![format!("{}: not valid TOML at line {line}", path.display())]
        })?;
        Keys {
            table,
            problems: Vec::new(),
        }
        .config()
    }
}

/// The keys not yet read, and what was wrong with those that were.
struct Keys {
    table: Table,
    problems: Vec<String>,
}

impl Keys {
    fn config(mut self) -> Result<Config, Vec<String>> {
        let chain_id = self.string("network").and_then(|network| {
            if network == format!("eip155:{CHAIN_ID}") {
                return Some(CHAIN_ID);
            }
            self.problem(format!(
                "network must be \"eip155:{CHAIN_ID}\" (Base Sepolia): this version is for \
                 the test network only"
            ))
        });
        let pay_to = self.pay_to();
        let asset = self
            .string("asset")
            .and_then(|asset| self.address("asset", &asset));
        let asset_name = self.filled("asset_name");
        let asset_version = self.filled("asset_version");
        let rpc_file = self.table.get("rpc_file").and_then(Value::as_str);
        let rpc_file = rpc_file.map(PathBuf::from);
        let rpc = self.rpc();
        let key_file = self.path("key_file");
        let state_dir = self.path("state_dir");
        // The helper may write in its state directory, so no secret belongs there, by the
        // path as written or by where it leads.
        let real = |path: &Path| std::fs::canonicalize(path).unwrap_or_else(|_| path.to_owned());
        for (key, secret) in [("key_file", &key_file), ("rpc_file", &rpc_file)] {
            if let (Some(secret), Some(state_dir)) = (secret, &state_dir)
                && (secret.starts_with(state_dir) || real(secret).starts_with(real(state_dir)))
            {
                self.problems.push(format!(
                    "{key} must not be inside state_dir: the helper may write there"
                ));
            }
        }
        let socket = self.socket();
        let client_user = if self.table.contains_key("client_user") {
            self.filled("client_user")
        } else {
            Some("anvil".to_owned())
        };
        let max_fee_per_payment = self.amount("max_fee_per_payment_eth").and_then(|wei| {
            // At one wei a gas, the least a gas price can be.
            let least = u128::from(GAS_LIMIT);
            if wei >= least {
                return Some(wei);
            }
            self.problem(format!(
                "max_fee_per_payment_eth must be at least 0.{least:018} (the gas limit of \
                 {GAS_LIMIT} at 1 wei a gas)"
            ))
        });
        let max_gas_per_day = self.amount("max_gas_per_day_eth");
        let low_gas = self.amount("low_gas_eth");
        if let (Some(fee), Some(day)) = (max_fee_per_payment, max_gas_per_day)
            && day < fee
        {
            self.problems
                .push("max_gas_per_day_eth must be at least max_fee_per_payment_eth".to_owned());
        }
        for key in std::mem::take(&mut self.table).keys() {
            let plain = (1..=MAX_NAME).contains(&key.len())
                && key
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
            self.problems.push(if plain {
                format!("unknown key \"{key}\"")
            } else {
                "unknown key (its name is not shown)".to_owned()
            });
        }

        match (
            chain_id,
            pay_to,
            asset,
            asset_name,
            asset_version,
            rpc,
            key_file,
            state_dir,
            socket,
            client_user,
            max_fee_per_payment,
            max_gas_per_day,
            low_gas,
        ) {
            (
                Some(chain_id),
                Some(pay_to),
                Some(asset),
                Some(asset_name),
                Some(asset_version),
                Some(rpc),
                Some(key_file),
                Some(state_dir),
                Some(socket),
                Some(client_user),
                Some(max_fee_per_payment),
                Some(max_gas_per_day),
                Some(low_gas),
            ) if self.problems.is_empty() => Ok(Config {
                chain_id,
                pay_to,
                asset,
                asset_name,
                asset_version,
                rpc,
                key_file,
                state_dir,
                socket,
                client_user,
                max_fee_per_payment,
                max_gas_per_day,
                low_gas,
            }),
            _ => Err(self.problems),
        }
    }

    /// Notes a problem; `None` so that it can end an `and_then`.
    fn problem<T>(&mut self, problem: String) -> Option<T> {
        self.problems.push(problem);
        None
    }

    fn required(&mut self, key: &str) -> Option<Value> {
        self.table
            .remove(key)
            .or_else(|| self.problem(format!("{key} is required")))
    }

    fn string(&mut self, key: &str) -> Option<String> {
        match self.required(key)? {
            Value::String(value) => Some(value),
            _ => self.problem(format!("{key} must be a string")),
        }
    }

    fn filled(&mut self, key: &str) -> Option<String> {
        let value = self.string(key)?;
        if value.is_empty() {
            return self.problem(format!("{key} must not be empty"));
        }
        Some(value)
    }

    fn strings(&mut self, key: &str) -> Option<Vec<String>> {
        let not_strings = format!("{key} must be a list of strings");
        let Value::Array(values) = self.required(key)? else {
            return self.problem(not_strings);
        };
        let strings: Option<Vec<String>> = values
            .into_iter()
            .map(|value| match value {
                Value::String(value) => Some(value),
                _ => None,
            })
            .collect();
        strings.or_else(|| self.problem(not_strings))
    }

    fn path(&mut self, key: &str) -> Option<PathBuf> {
        let path = PathBuf::from(self.string(key)?);
        if !path.is_absolute() {
            return self.problem(format!("{key} must be an absolute path"));
        }
        // Paths are compared as written, which `..` would defeat.
        if path.components().any(|c| c == Component::ParentDir) {
            return self.problem(format!("{key} must not hold \"..\""));
        }
        Some(path)
    }

    fn socket(&mut self) -> Option<PathBuf> {
        let socket = self.path("socket")?;
        if socket.as_os_str().len() > MAX_SOCKET {
            return self.problem(format!("socket must be at most {MAX_SOCKET} bytes"));
        }
        // anvil is let into the socket's whole directory.
        if socket.file_name().is_none() || socket.parent() == Some(Path::new("/")) {
            return self.problem("socket must name a file in a directory below /".to_owned());
        }
        // `Path` hides a trailing `/` or `/.`, and the system would read a directory.
        let written = socket.as_os_str().as_encoded_bytes();
        if written.ends_with(b"/") || written.ends_with(b"/.") {
            return self.problem("socket must not end in \"/\" or \"/.\"".to_owned());
        }
        Some(socket)
    }

    /// The zero address is nobody's: money sent there is gone.
    fn address(&mut self, name: &str, written: &str) -> Option<Address> {
        match Address::parse(written) {
            None => self.problem(format!("{name} must be 0x followed by 40 hex digits")),
            Some(Address(bytes)) if bytes == [0; 20] => {
                self.problem(format!("{name} must not be the zero address"))
            }
            address => address,
        }
    }

    fn pay_to(&mut self) -> Option<Vec<Address>> {
        let written = self.strings("pay_to")?;
        if written.is_empty() {
            return self.problem("pay_to must not be empty".to_owned());
        }
        let mut addresses = Vec::new();
        for (i, address) in written.iter().enumerate() {
            addresses.extend(self.address(&format!("pay_to entry {}", i + 1), address));
        }
        Some(addresses)
    }

    /// An amount of ETH, as wei.
    fn amount(&mut self, key: &str) -> Option<u128> {
        let wei = match self.required(key)? {
            Value::String(written) => wei(&written),
            // A TOML number is a float, which does not hold these amounts exactly.
            _ => None,
        };
        let Some(wei) = wei else {
            return self.problem(format!(
                "{key} must be a quoted amount of ETH such as \"0.000005\", with at most 18 \
                 decimal places"
            ));
        };
        // A guard against a typing slip; none of these is near it.
        if wei > WEI_PER_ETH {
            return self.problem(format!("{key} must not be above 1 ETH"));
        }
        Some(wei)
    }

    fn rpc(&mut self) -> Option<Vec<RpcUrl>> {
        let written = match (
            self.table.contains_key("rpc"),
            self.table.contains_key("rpc_file"),
        ) {
            (true, false) => self
                .strings("rpc")?
                .into_iter()
                .enumerate()
                .map(|(i, url)| (format!("rpc entry {}", i + 1), url))
                .collect(),
            (false, true) => self.rpc_file()?,
            (both, _) => {
                self.table.remove("rpc");
                self.table.remove("rpc_file");
                return self.problem(if both {
                    "rpc and rpc_file are both set: use one".to_owned()
                } else {
                    "rpc or rpc_file is required".to_owned()
                });
            }
        };
        if written.is_empty() {
            return self.problem("rpc names no URL".to_owned());
        }
        let mut urls: Vec<RpcUrl> = Vec::new();
        for (place, url) in written {
            match RpcUrl::parse(&url) {
                // Two that agree must be two providers.
                Ok(url)
                    if urls
                        .iter()
                        .any(|u| u.host().eq_ignore_ascii_case(url.host())) =>
                {
                    self.problems.push(format!(
                        "{place}: two URLs name the host {url}; each provider needs its own"
                    ));
                }
                Ok(url) => urls.push(url),
                Err(why) => self.problems.push(format!("{place}{why}")),
            }
        }
        Some(urls)
    }

    /// The URLs of `rpc_file`, each with where it stands.
    fn rpc_file(&mut self) -> Option<Vec<(String, String)>> {
        let path = self.path("rpc_file")?;
        let text = open_private(&path).and_then(|mut file| {
            let mut text = String::new();
            file.read_to_string(&mut text).map_err(|e| e.to_string())?;
            Ok(text)
        });
        match text {
            Ok(text) => Some(
                text.lines()
                    .enumerate()
                    .map(|(i, line)| (format!("rpc_file line {}", i + 1), line.trim().to_owned()))
                    .filter(|(_, line)| !line.is_empty())
                    .collect(),
            ),
            Err(why) => self.problem(format!("rpc_file {}: {why}", path.display())),
        }
    }
}

/// Digits, then optionally a point and 1 to 18 digits: exactly what was written, or nothing.
fn wei(eth: &str) -> Option<u128> {
    let digits = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit());
    let (whole, part) = match eth.split_once('.') {
        Some((whole, part)) if digits(part) && part.len() <= 18 => (whole, part),
        Some(_) => return None,
        None => (eth, ""),
    };
    if !digits(whole) {
        return None;
    }
    let part: u128 = format!("{part:0<18}").parse().ok()?;
    whole
        .parse::<u128>()
        .ok()?
        .checked_mul(WEI_PER_ETH)?
        .checked_add(part)
}
