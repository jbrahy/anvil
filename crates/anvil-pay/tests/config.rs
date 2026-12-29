//! The config file. Integration tests, for `CARGO_TARGET_TMPDIR`: nothing is written to the
//! system's temporary directory.

use anvil_pay::config::{Config, GAS_LIMIT};
use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::process::{Command, Output};
use tempfile::TempDir;

const EXAMPLE: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/anvil-pay/anvil-pay.toml"
);

/// A config with every required key and nothing else.
const GOOD: &str = r#"network = "eip155:84532"
pay_to = ["0x0000000000000000000000000000000000000001"]
asset = "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
asset_name = "USDC"
asset_version = "2"
rpc = ["https://one.example/", "https://two.example/"]
key_file = "/nonexistent/gas.key"
state_dir = "/nonexistent/state"
socket = "/nonexistent/pay.sock"
max_fee_per_payment_eth = "0.000005"
max_gas_per_day_eth = "0.0005"
low_gas_eth = "0.0002"
"#;

fn dir() -> TempDir {
    tempfile::Builder::new()
        .tempdir_in(env!("CARGO_TARGET_TMPDIR"))
        .unwrap()
}

/// `GOOD` with the line of `key` replaced by `line`; an empty `line` removes it.
fn with(key: &str, line: &str) -> String {
    let start = format!("{key} = ");
    assert!(GOOD.lines().any(|l| l.starts_with(&start)), "no {key}");
    GOOD.lines()
        .map(|l| if l.starts_with(&start) { line } else { l })
        .map(|l| format!("{l}\n"))
        .collect()
}

fn load(text: &str) -> Result<Config, Vec<String>> {
    let dir = dir();
    let path = dir.path().join("anvil-pay.toml");
    fs::write(&path, text).unwrap();
    Config::load(&path)
}

fn problems(text: &str) -> Vec<String> {
    load(text).expect_err("accepted")
}

/// Exactly one problem, holding `part`.
fn one_problem(text: &str, part: &str) {
    let found = problems(text);
    assert!(
        found.len() == 1 && found[0].contains(part),
        "want one problem with {part:?}, got {found:?}"
    );
}

/// `GOOD` with `rpc_file` in place of `rpc`, naming a file of this content and mode.
fn with_rpc_file(content: &str, mode: u32) -> (TempDir, String) {
    let dir = dir();
    let path: PathBuf = dir.path().join("rpc");
    fs::write(&path, content).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(mode)).unwrap();
    let text = with("rpc", &format!("rpc_file = \"{}\"", path.display()));
    (dir, text)
}

fn hosts(config: &Config) -> Vec<String> {
    config.rpc.iter().map(ToString::to_string).collect()
}

/// Regression caught: the example drifting from what is accepted.
#[test]
fn the_example_is_valid() {
    let config = Config::load(EXAMPLE.as_ref()).expect("the example");
    assert_eq!(config.chain_id, 84532);
    assert_eq!(config.client_user, "anvil");
    assert_eq!(config.max_fee_per_payment, 5_000_000_000_000);
    assert_eq!(config.max_gas_per_day, 500_000_000_000_000);
    assert_eq!(config.low_gas, 200_000_000_000_000);
}

#[test]
fn the_keys_are_read_as_written() {
    let config = load(GOOD).unwrap();
    assert_eq!(config.pay_to.len(), 1);
    assert_eq!(config.pay_to[0].0[19], 1);
    assert_eq!(
        config.asset.to_string(),
        "0x036CbD53842c5426634e7929541eC2318f3dCF7e"
    );
    assert_eq!(config.asset_name, "USDC");
    assert_eq!(config.asset_version, "2");
    assert_eq!(hosts(&config), ["one.example", "two.example"]);
    assert_eq!(config.key_file, PathBuf::from("/nonexistent/gas.key"));
    assert_eq!(config.state_dir, PathBuf::from("/nonexistent/state"));
    assert_eq!(config.socket, PathBuf::from("/nonexistent/pay.sock"));
    let other = load(&format!("{GOOD}client_user = \"web\"\n")).unwrap();
    assert_eq!(other.client_user, "web");
}

/// Regression caught: a config that reaches real money.
#[test]
fn base_mainnet_is_refused() {
    for network in ["eip155:8453", "eip155:1", "base-sepolia"] {
        one_problem(
            &with("network", &format!("network = \"{network}\"")),
            "this version is for the test network only",
        );
    }
}

/// Regression caught: a misspelled or retired setting that the operator believes is in force.
#[test]
fn unknown_keys_are_refused() {
    one_problem(
        &format!("{GOOD}real_money = true\n"),
        "unknown key \"real_money\"",
    );
    one_problem(
        &format!("{GOOD}[limits]\nx = 1\n"),
        "unknown key \"limits\"",
    );
}

/// Regression caught: a loss the operator did not choose.
#[test]
fn the_three_amounts_are_required() {
    for key in [
        "max_fee_per_payment_eth",
        "max_gas_per_day_eth",
        "low_gas_eth",
    ] {
        one_problem(&with(key, ""), &format!("{key} is required"));
    }
}

/// Regression caught: a fix-one-run-again loop.
#[test]
fn every_problem_is_listed_at_once() {
    let text = with("max_gas_per_day_eth", "");
    let text = text
        .replace("low_gas_eth = \"0.0002\"\n", "")
        .replace("eip155:84532", "eip155:8453")
        .replace("asset_name = \"USDC\"", "asset_name = 3");
    let found = problems(&format!("{text}one = 1\ntwo = 2\n")).join("\n");
    for part in [
        "max_gas_per_day_eth is required",
        "low_gas_eth is required",
        "test network only",
        "asset_name must be a string",
        "unknown key \"one\"",
        "unknown key \"two\"",
    ] {
        assert!(found.contains(part), "no {part:?} in {found}");
    }
    assert_eq!(found.lines().count(), 6, "{found}");
}

#[test]
fn every_key_but_client_user_is_required() {
    for key in [
        "network",
        "pay_to",
        "asset",
        "asset_name",
        "asset_version",
        "key_file",
        "state_dir",
        "socket",
    ] {
        one_problem(&with(key, ""), &format!("{key} is required"));
    }
    one_problem(&with("rpc", ""), "rpc or rpc_file is required");
    for key in ["asset_name", "asset_version"] {
        one_problem(&with(key, &format!("{key} = \"\"")), "must not be empty");
    }
    one_problem(&format!("{GOOD}client_user = \"\"\n"), "must not be empty");
}

fn amount(written: &str) -> Result<u128, Vec<String>> {
    load(&with("low_gas_eth", &format!("low_gas_eth = {written}"))).map(|c| c.low_gas)
}

/// Regression caught: an amount rounded, or read as another one than was written.
#[test]
fn amounts_parse_exactly() {
    for (written, wei) in [
        ("0.000005", 5_000_000_000_000),
        ("0.000000000000000001", 1),
        ("1", 1_000_000_000_000_000_000),
        ("0.5", 500_000_000_000_000_000),
        ("0", 0),
    ] {
        assert_eq!(amount(&format!("\"{written}\"")), Ok(wei), "{written}");
    }
    for written in [
        "\"0.0000000000000000001\"",
        "\"+1\"",
        "\"-1\"",
        "\"1e3\"",
        "\"0.1e1\"",
        "\"\"",
        "\".5\"",
        "\"1.\"",
        "\" 1\"",
        "\"1_000\"",
        "\"1.2.3\"",
        "\"340282366920938463464\"",
        "\"999999999999999999999999999999999999999999\"",
        "0.000005",
        "1",
    ] {
        let found = amount(written).expect_err(written);
        assert!(
            found.len() == 1 && found[0].starts_with("low_gas_eth must be"),
            "{written}: {found:?}"
        );
    }
}

/// Regression caught: a cap under which no payment could ever be sent.
#[test]
fn the_cap_must_cover_the_gas_limit_at_one_wei() {
    let cap = |wei: u64| {
        with(
            "max_fee_per_payment_eth",
            &format!("max_fee_per_payment_eth = \"0.{wei:018}\""),
        )
    };
    assert_eq!(GAS_LIMIT, 150_000);
    assert_eq!(load(&cap(150_000)).unwrap().max_fee_per_payment, 150_000);
    one_problem(&cap(149_999), "max_fee_per_payment_eth must be at least");
}

#[test]
fn empty_pay_to_is_refused() {
    one_problem(&with("pay_to", "pay_to = []"), "pay_to must not be empty");
    for bad in [
        "pay_to = \"0x0000000000000000000000000000000000000001\"",
        "pay_to = [1]",
    ] {
        one_problem(&with("pay_to", bad), "pay_to must be a list of strings");
    }
    for bad in ["0x01", "0000000000000000000000000000000000000001aa"] {
        one_problem(
            &with("pay_to", &format!("pay_to = [\"{bad}\"]")),
            "pay_to entry 1",
        );
    }
    one_problem(&with("asset", "asset = \"USDC\""), "asset must be 0x");
}

/// Regression caught: a file that means another thing under another working directory.
#[test]
fn relative_paths_are_refused() {
    for key in ["key_file", "state_dir", "socket"] {
        for path in ["gas.key", "./x", ""] {
            one_problem(
                &with(key, &format!("{key} = \"{path}\"")),
                &format!("{key} must be an absolute path"),
            );
        }
    }
    one_problem(
        &with("rpc", "rpc_file = \"rpc\""),
        "rpc_file must be an absolute path",
    );
}

#[test]
fn rpc_and_rpc_file_exclude_each_other() {
    let (_dir, text) = with_rpc_file("https://one.example/\n", 0o600);
    one_problem(
        &format!("{text}rpc = [\"https://two.example/\"]\n"),
        "rpc and rpc_file are both set",
    );
    let (_dir, text) = with_rpc_file(
        "\n  https://one.example/v2/abc  \r\n\nhttps://two.example/?key=abc\n\n",
        0o600,
    );
    let config = load(&text).unwrap();
    assert_eq!(hosts(&config), ["one.example", "two.example"]);
    assert_eq!(config.rpc[1].uri().query(), Some("key=abc"));
}

/// Regression caught: a provider spoken to in the clear, or one asked twice and counted as
/// two that agree.
#[test]
fn rpc_needs_https_and_distinct_hosts() {
    let rpc = |list: &str| with("rpc", &format!("rpc = [{list}]"));
    assert!(load(&rpc("\"https://one.example/\"")).is_ok(), "one");
    assert!(
        load(&rpc(
            "\"https://localhost:1/\", \"https://127.0.0.1:1/\", \"https://[::1]:1/\""
        ))
        .is_ok()
    );
    one_problem(&rpc(""), "names no URL");
    one_problem(
        &rpc("\"http://one.example/\""),
        "(one.example): must be https",
    );
    one_problem(&rpc("\"one.example\""), "not an https URL");
    one_problem(&rpc("\"https:///x\""), "not an https URL");
    one_problem(
        &rpc("\"https://me@one.example/\""),
        "1: must not hold a user name",
    );
    for second in ["https://ONE.example/other", "https://one.example:8443/"] {
        one_problem(
            &rpc(&format!("\"https://one.example/\", \"{second}\"")),
            "two URLs name the host",
        );
    }
    let (_dir, text) = with_rpc_file("\n\n", 0o600);
    one_problem(&text, "names no URL");
}

/// Regression caught: API keys that another account on the box can copy.
#[test]
fn rpc_file_others_can_read_is_refused() {
    for mode in [0o640, 0o604, 0o644] {
        let (_dir, text) = with_rpc_file("https://one.example/\n", mode);
        one_problem(&text, "group or others have access");
    }
    let (_dir, text) = with_rpc_file("https://one.example/\n", 0o400);
    assert!(load(&text).is_ok());
    one_problem(
        &with("rpc", "rpc_file = \"/nonexistent/rpc\""),
        "rpc_file /nonexistent/rpc",
    );
}

/// Regression caught: an API key, or a secret pasted into the wrong line, reaching a log.
#[test]
fn an_rpc_key_is_never_shown() {
    const KEY: &str = "SECRETkey";
    let config = load(&with(
        "rpc",
        &format!("rpc = [\"https://one.example/v2/{KEY}\", \"https://two.example/?k={KEY}\"]"),
    ))
    .unwrap();
    assert!(!format!("{config:?}").contains(KEY), "Debug");
    assert_eq!(format!("{:?}", config.rpc[0]), "one.example");
    assert_eq!(config.rpc[0].to_string(), "one.example");

    let mut texts = vec![
        with("rpc", &format!("rpc = [\"http://one.example/{KEY}\"]")),
        with("rpc", &format!("rpc = [\"{KEY}\"]")),
        with("rpc", &format!("rpc = [\"https//one.example/{KEY}\"]")),
        with("rpc", &format!("rpc = [\"https://{KEY}@one.example/\"]")),
        // A `/` or `?` in a password ends the authority before the `@`, so the user name
        // parses as the host.
        with(
            "rpc",
            &format!("rpc = [\"https://{KEY}user:pa/ss@host.example/\"]"),
        ),
        with(
            "rpc",
            &format!("rpc = [\"https://{KEY}user:pa?ss@host.example/\"]"),
        ),
        with(
            "rpc",
            &format!("rpc = [\"https://{KEY}user:123/ss@host.example/\"]"),
        ),
        with(
            "rpc",
            &format!(
                "rpc = [\"https://{KEY}user:pa/ss@host.example/\", \
                 \"https://{KEY}user:pa/ss@host.example/\"]"
            ),
        ),
        with("rpc", &format!("rpc = [\"https://one.example/{KEY}#x\"]")),
        format!("{GOOD}\"https://one.example/{KEY}\" = 1\n"),
        format!("{GOOD}{KEY}{} = 1\n", "a".repeat(32)),
        with("rpc", &format!("rpc = \"https://one.example/{KEY}\"")),
        with(
            "rpc",
            &format!("rpc = [\"https://one.example/{KEY}\", \"https://one.example/{KEY}2\"]"),
        ),
        // Not TOML: the parser's own message would quote the line.
        with(
            "rpc",
            &format!("rpc = [\"https://one.example/{KEY}\" \"x\"]"),
        ),
        with("rpc", &format!("rpc = [\"https://one.example/{KEY}")),
        with("rpc", &format!("rpc_file = \"https://one.example/{KEY}\"")),
        with("key_file", &format!("key_file = \"{KEY}\"")),
        with("pay_to", &format!("pay_to = [\"{KEY}\"]")),
        with("asset", &format!("asset = \"{KEY}\"")),
        with("network", &format!("network = \"{KEY}\"")),
        with("low_gas_eth", &format!("low_gas_eth = \"{KEY}\"")),
    ];
    let mut keep = Vec::new();
    for line in [KEY.to_owned(), format!("http://one.example/{KEY}")] {
        let (dir, text) = with_rpc_file(&format!("https://two.example/\n\n{line}\n"), 0o600);
        one_problem(&text, "line 3");
        keep.push(dir);
        texts.push(text);
    }
    for (i, text) in texts.iter().enumerate() {
        for problem in problems(text) {
            assert!(!problem.contains(KEY), "case {i}: {problem}");
        }
    }
}

#[test]
fn a_file_that_is_not_toml_is_named_by_its_line() {
    one_problem(&format!("{GOOD}nonsense\n"), "not valid TOML at line 13");
    let missing = Config::load("/nonexistent/anvil-pay.toml".as_ref()).expect_err("read");
    assert!(missing.len() == 1 && missing[0].contains("/nonexistent/anvil-pay.toml"));
}

/// Regression caught: a password's `/` or `?` hiding the `@`, so that the user name is taken
/// for the host, accepted, and shown.
#[test]
fn an_at_sign_anywhere_is_refused() {
    for url in [
        "https://user:pa/ss@host.example/",
        "https://user:pa?ss@host.example/",
        "https://user:123/ss@host.example/",
        "https://one.example/?mail=a@b",
    ] {
        let found = problems(&with("rpc", &format!("rpc = [\"{url}\"]")));
        assert_eq!(
            found,
            ["rpc entry 1: must not hold a user name or password (no @)"],
            "{url}"
        );
    }
}

/// Regression caught: a port that is not one, which a connector would replace with 443, or
/// a `#` and all after it dropped from a key without a word.
#[test]
fn a_bad_port_or_a_fragment_is_refused() {
    let rpc = |url: &str| with("rpc", &format!("rpc = [\"{url}\"]"));
    for port in [":99999", ":65536", ":abc", ":", ":0", ":+80"] {
        for host in ["one.example", "[::1]"] {
            let found = problems(&rpc(&format!("https://{host}{port}/x")));
            assert!(
                found.len() == 1
                    && (found[0].contains("port must be 1 to 65535")
                        || found[0].contains("not an https URL")),
                "{host}{port}: {found:?}"
            );
        }
    }
    one_problem(
        &rpc("https://one.example:99999/"),
        "(one.example): the port",
    );
    for url in [
        "https://one.example:1/",
        "https://[::1]:65535",
        "https://[::1]",
    ] {
        assert!(load(&rpc(url)).is_ok(), "{url}");
    }
    one_problem(&rpc("https://one.example/key#rest"), "must not hold a #");
}

/// Regression caught: a day budget under which the dearest payment allowed never fits.
#[test]
fn the_day_must_cover_one_payment() {
    let day = |eth: &str| {
        with(
            "max_gas_per_day_eth",
            &format!("max_gas_per_day_eth = \"{eth}\""),
        )
    };
    assert!(load(&day("0.000005")).is_ok(), "equal");
    one_problem(
        &day("0.000004999999999999"),
        "max_gas_per_day_eth must be at least max_fee_per_payment_eth",
    );
}

/// Regression caught: a typing slip that puts far more at stake than was meant.
#[test]
fn an_amount_above_one_eth_is_refused() {
    for key in [
        "max_fee_per_payment_eth",
        "max_gas_per_day_eth",
        "low_gas_eth",
    ] {
        let text = [
            "max_fee_per_payment_eth",
            "max_gas_per_day_eth",
            "low_gas_eth",
        ]
        .iter()
        .fold(GOOD.to_owned(), |text, k| {
            let eth = if *k == key {
                "1.000000000000000001"
            } else {
                "1"
            };
            text.lines()
                .map(|l| {
                    if l.starts_with(k) {
                        format!("{k} = \"{eth}\"\n")
                    } else {
                        format!("{l}\n")
                    }
                })
                .collect()
        });
        one_problem(&text, &format!("{key} must not be above 1 ETH"));
    }
}

/// Regression caught: a socket path the system cannot bind, or a socket in `/`, whose whole
/// directory anvil would be let into.
#[test]
fn a_socket_path_that_cannot_serve_is_refused() {
    let socket = |path: &str| with("socket", &format!("socket = \"{path}\""));
    let of = |len: usize| format!("/run/{}", "s".repeat(len - 5));
    assert!(load(&socket(&of(100))).is_ok());
    one_problem(&socket(&of(101)), "socket must be at most 100 bytes");
    for path in ["/", "/pay.sock", "//pay.sock"] {
        one_problem(
            &socket(path),
            "socket must name a file in a directory below /",
        );
    }
}

/// Regression caught: a trailing `/` that `Path` hides, so that the directory checked is not
/// the one the socket is made in.
#[test]
fn a_socket_written_as_a_directory_is_refused() {
    for path in ["/run/a/pay.sock/", "/run/a/pay.sock/.", "/run/a/b//"] {
        let text = with("socket", &format!("socket = \"{path}\""));
        one_problem(&text, "socket must not end in \"/\" or \"/.\"");
    }
}

/// Regression caught: a payment to, or in, the address nobody holds.
#[test]
fn the_zero_address_is_refused() {
    let zero = format!("0x{}", "0".repeat(40));
    one_problem(
        &with("pay_to", &format!("pay_to = [\"{zero}\"]")),
        "pay_to entry 1 must not be the zero address",
    );
    one_problem(
        &with("asset", &format!("asset = \"{zero}\"")),
        "asset must not be the zero address",
    );
}

/// Regression caught: a secret where the confined helper may read and write.
#[test]
fn a_secret_inside_state_dir_is_refused() {
    let key = |path: &str| with("key_file", &format!("key_file = \"{path}\""));
    for path in [
        "/nonexistent/state/gas.key",
        "/nonexistent//state/./sub/gas.key",
        "/nonexistent/state",
    ] {
        one_problem(&key(path), "key_file must not be inside state_dir");
    }
    assert!(load(&key("/nonexistent/state-keys/gas.key")).is_ok());
    for name in ["key_file", "state_dir", "socket"] {
        one_problem(
            &with(name, &format!("{name} = \"/nonexistent/x/../y\"")),
            &format!("{name} must not hold \"..\""),
        );
    }
    one_problem(
        &with("rpc", "rpc_file = \"/nonexistent/x/../rpc\""),
        "rpc_file must not hold \"..\"",
    );

    let dir = dir();
    let rpc = dir.path().join("rpc");
    fs::write(&rpc, "https://one.example/\n").unwrap();
    fs::set_permissions(&rpc, fs::Permissions::from_mode(0o600)).unwrap();
    let text = with("rpc", &format!("rpc_file = \"{}\"", rpc.display()))
        .replace("/nonexistent/state", &dir.path().display().to_string());
    one_problem(&text, "rpc_file must not be inside state_dir");

    // Reached through a link, it is there all the same.
    let state = dir.path().join("state");
    fs::create_dir(&state).unwrap();
    fs::rename(&rpc, state.join("rpc")).unwrap();
    let link = dir.path().join("link");
    std::os::unix::fs::symlink(&state, &link).unwrap();
    let linked = link.join("rpc").display().to_string();
    let text = with("rpc", &format!("rpc_file = \"{linked}\""))
        .replace("/nonexistent/state", &state.display().to_string());
    one_problem(&text, "rpc_file must not be inside state_dir");
}

/// Regression caught: a secret written as a key's name reaching a log.
#[test]
fn only_a_plain_unknown_key_is_named() {
    let long = "a".repeat(40);
    one_problem(
        &format!("{GOOD}{long} = 1\n"),
        &format!("unknown key \"{long}\""),
    );
    for name in [
        format!("{long}a"),
        "\"a b\"".to_owned(),
        "\"a.b\"".to_owned(),
        "\"\"".to_owned(),
    ] {
        assert_eq!(
            problems(&format!("{GOOD}{name} = 1\n")),
            ["unknown key (its name is not shown)"],
            "{name}"
        );
    }
}

fn validate(text: &str, dir: &TempDir) -> Output {
    let path = dir.path().join("anvil-pay.toml");
    fs::write(&path, text).unwrap();
    Command::new(env!("CARGO_BIN_EXE_anvil-pay"))
        .arg("validate")
        .arg(path)
        .output()
        .unwrap()
}

/// Regression caught: `validate` needing the key or making the state directory, so it cannot
/// run before the box is set up.
#[test]
fn validate_checks_the_config_and_nothing_else() {
    let dir = dir();
    let state = dir.path().join("state");
    let text = with("state_dir", &format!("state_dir = \"{}\"", state.display()));
    let good = validate(&text, &dir);
    assert_eq!(good.status.code(), Some(0));
    assert_eq!(good.stdout, b"ok\n");
    assert!(good.stderr.is_empty());
    assert!(!state.exists());

    let bad = validate(&format!("{text}one = 1\ntwo = 2\n"), &dir);
    assert_eq!(bad.status.code(), Some(1));
    assert!(bad.stdout.is_empty());
    assert_eq!(
        String::from_utf8(bad.stderr).unwrap(),
        "error: unknown key \"one\"\nerror: unknown key \"two\"\n"
    );
}

/// Regression caught: the unit letting a crash write the helper's memory, the key in it, to
/// disk.
#[test]
fn the_shipped_unit_writes_no_core_dump() {
    let path = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../examples/anvil-pay/anvil-pay.service"
    );
    let unit = fs::read_to_string(path).unwrap();
    let service = unit.split("[Service]").nth(1).unwrap();
    let service = service.split("\n[").next().unwrap();
    assert!(service.lines().any(|line| line == "LimitCORE=0"));
}
