use assert_cmd::Command;
use predicates::prelude::PredicateBooleanExt;
use std::path::Path;

const DIR: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../../examples/edge-subset");
const CFG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/edge-subset/anvil.toml"
);

fn anvil() -> Command {
    Command::cargo_bin("anvil").unwrap()
}

/// Runs `anvil explain CFG --listener https ...args` and returns stdout.
fn explain(args: &[&str]) -> String {
    let out = anvil()
        .args(["explain", CFG, "--listener", "https"])
        .args(args)
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(out).unwrap()
}

const BOT_UA: &str = "User-Agent: Mozilla/5.0 (compatible; GoogleBot/2.1)";

#[test]
fn validate_edge_subset_ok() {
    anvil()
        .args(["validate", CFG])
        .assert()
        .success()
        .stdout(predicates::str::starts_with("ok: 1 listeners, 5 sites,"));
}

#[test]
fn validate_prints_exact_summary_line() {
    anvil()
        .args(["validate", CFG])
        .assert()
        .success()
        .stdout("ok: 1 listeners, 5 sites, 5 upstreams, 2 maps (4 entries), 3 lists (6 entries)\n");
}

/// A `var` fed from `{path}` and checked by a deny rule draws a warning on stderr; the
/// config is still valid. A path matcher for the same check draws none.
#[test]
fn validate_warns_about_a_var_set_from_the_raw_path() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    let base = "[upstreams.up]\nservers = [\"127.0.0.1:9\"]\n[sites.app]\nupstream = \"up\"\n\
                [[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n";
    std::fs::write(
        &path,
        format!(
            "{base}[[listeners.rules]]\nthen = [{{ set_var = {{ name = \"p\", value = \"{{path}}\" }} }}]\n\
             [[listeners.rules]]\nmatch = {{ var = {{ name = \"p\", equals = \"/admin\" }} }}\n\
             then = [{{ deny = 403 }}]\n"
        ),
    )
    .unwrap();
    anvil()
        .args(["validate", path.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicates::str::starts_with("ok: 1 listeners"))
        .stderr(
            "warning: listener \"web\" rule 2: var \"p\" is set from {path}, the raw request \
             path (`/admin;x`, `/%61dmin` and `//admin` are not `/admin`); use a path matcher \
             for access control\n",
        );
    std::fs::write(
        &path,
        format!("{base}[[listeners.rules]]\nmatch = {{ path = \"/admin\" }}\nthen = [{{ deny = 403 }}]\n"),
    )
    .unwrap();
    anvil()
        .args(["validate", path.to_str().unwrap()])
        .assert()
        .success()
        .stderr("");
}

/// Regression: `validate`, `explain` or `run` accepts a `handler` action naming a
/// handler this build does not register, which would only fail when a request came.
#[test]
fn an_unregistered_handler_is_refused_by_validate_explain_and_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(
        &path,
        "[[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\n\
         [[listeners.rules]]\nthen = [{ handler = \"echo\" }]\n",
    )
    .unwrap();
    let path = path.to_str().unwrap();
    let explain = ["--listener", "web", "--host", "a.test", "--path", "/"];
    for (command, rest) in [
        ("validate", &[][..]),
        ("explain", &explain[..]),
        ("run", &[][..]),
    ] {
        anvil()
            .args([command, path])
            .args(rest)
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicates::str::contains("unknown handler \"echo\""));
    }
}

/// Regression caught: `anvil run` starts although a site's log file cannot be opened
/// safely (here an existing file readable by everyone), and logs somewhere else or into a
/// file it should have refused; or the error does not name the file and the reason.
/// `validate` and `explain` accept the same config: they open no log file.
#[test]
fn run_refuses_a_log_file_it_cannot_open_safely() {
    use std::os::unix::fs::PermissionsExt;
    // Not a hidden directory: the log directory may not be beneath one.
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let root = std::fs::canonicalize(dir.path()).unwrap();
    let conf = root.join("conf");
    let logs = root.join("logs");
    std::fs::create_dir(&conf).unwrap();
    std::fs::create_dir(&logs).unwrap();
    std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750)).unwrap();
    let file = logs.join("b.log");
    std::fs::write(&file, "kept\n").unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    let path = conf.join("anvil.toml");
    std::fs::write(
        &path,
        format!(
            "[sites.b]\naccess_log = {{ file = {:?}, skip = [{{ path_prefix = \"/healthz\" }}] }}\n\
             [[sites.b.rules]]\nthen = [{{ respond = {{ status = 200, body = \"ok\" }} }}]\n\
             [[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"b\"\n",
            file.to_str().unwrap()
        ),
    )
    .unwrap();
    let path = path.to_str().unwrap();
    anvil().args(["validate", path]).assert().success();
    anvil()
        .args(["explain", path, "--listener", "web", "--host", "a.test"])
        .args(["--path", "/"])
        .assert()
        .success()
        .stdout(predicates::str::contains(format!(
            "access log: {}",
            file.display()
        )));
    anvil()
        .args(["run", path])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .code(1)
        .stdout("")
        .stderr(predicates::str::contains(format!(
            "error: log file {} has mode 0644, wider than 0640",
            file.display()
        )));
    // Refused as it stood: not truncated, not appended to, its mode not changed.
    assert_eq!(std::fs::read_to_string(&file).unwrap(), "kept\n");
    let mode = std::fs::metadata(&file).unwrap().permissions().mode();
    assert_eq!(mode & 0o7777, 0o644);
}

/// Regression: `click_redirect` is registered without its `[handlers.click_redirect]`
/// block (so it would run with no click server), or not registered with it, or a bad block
/// validates. An error never repeats the click server URL.
#[test]
fn click_redirect_needs_its_block_and_a_valid_one() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    let rules = "[[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\n\
                 [[listeners.rules]]\nthen = [{ handler = \"click_redirect\" }]\n";
    let validate = |config: &str| {
        std::fs::write(&path, config).unwrap();
        anvil()
            .args(["validate", path.to_str().unwrap()])
            .timeout(std::time::Duration::from_secs(10))
            .assert()
    };
    validate(rules).code(1).stderr(predicates::str::contains(
        "unknown handler \"click_redirect\"",
    ));
    let block = "[handlers.click_redirect]\nclick_server_url = \"http://click.internal:8080/c\"\n";
    validate(&format!("{block}{rules}"))
        .code(0)
        .stdout(predicates::str::starts_with("ok:"));
    let bad = "[handlers.click_redirect]\nclick_server_url = \"ftp://k3y.internal/c\"\n";
    validate(&format!("{bad}{rules}"))
        .code(1)
        .stderr(predicates::str::contains(
            "click_server_url must be http or https",
        ))
        .stderr(predicates::str::contains("k3y").not());
}

/// Regression: the 3c example stops validating, for one because its relative path to the
/// synthetic ASN fixture no longer resolves from the config's directory.
#[test]
fn validate_websocket_and_handlers_example_ok() {
    anvil()
        .args([
            "validate",
            concat!(
                env!("CARGO_MANIFEST_DIR"),
                "/../../examples/websocket-and-handlers/anvil.toml"
            ),
        ])
        .assert()
        .success()
        .stdout(predicates::str::starts_with("ok: 1 listeners, 2 sites,"));
}

#[test]
fn ai_crawler_goes_to_x402() {
    let out = explain(&[
        "--host",
        "rd.sms-one.example",
        "--path",
        "/Sabc123",
        "--header",
        BOT_UA,
    ]);
    assert!(
        out.contains("decision: proxy site=x402 upstream=x402"),
        "{out}"
    );
}

#[test]
fn sms_host_goes_to_sms_proxy() {
    let out = explain(&[
        "--host",
        "rd.sms-one.example",
        "--path",
        "/Sabc123",
        "--header",
        "User-Agent: Mozilla/5.0",
    ]);
    assert!(out.contains("decision: proxy site=sms_proxy"), "{out}");
}

#[test]
fn parked_root_redirects() {
    let out = explain(&["--host", "parked-one.example", "--path", "/"]);
    assert!(
        out.contains(
            "decision: redirect 301 https://parking.example.net/?domain=parked-one.example"
        ),
        "{out}"
    );
}

#[test]
fn suffix_map_routes_subdomain() {
    let out = explain(&["--host", "a.appstack.example", "--path", "/"]);
    assert!(out.contains("site=be_nvm"), "{out}");
}

#[test]
fn cloudflare_real_ip() {
    let out = explain(&[
        "--host",
        "a.example",
        "--path",
        "/",
        "--peer-ip",
        "173.245.48.7",
        "--header",
        "CF-Connecting-IP: 198.51.100.4",
    ]);
    assert!(out.ends_with("client_ip: 198.51.100.4\n"), "{out}");
}

/// Regression caught: `explain` shows the peer's address for a real-IP header it could
/// not read, and does not say why.
#[test]
fn explain_notes_a_real_ip_header_it_could_not_read() {
    let out = explain(&[
        "--host",
        "a.example",
        "--path",
        "/",
        "--peer-ip",
        "173.245.48.7",
        "--header",
        "CF-Connecting-IP: unknown",
    ]);
    assert!(
        out.ends_with(
            "note: the real-IP header holds an entry that is not an address\n\
             client_ip: 173.245.48.7\n"
        ),
        "{out}"
    );
}

/// Regression caught: `validate` passes a secret file it cannot reach with a static
/// root, and does not say that where it leads was not checked.
#[test]
fn validate_warns_about_a_secret_file_out_of_reach() {
    use std::os::unix::fs::PermissionsExt;
    // Not `tempdir()`: its names are hidden, and a hidden root is refused.
    let tmp = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let dir = tmp.path();
    for d in ["conf", "site", "locked", "store"] {
        std::fs::create_dir(dir.join(d)).unwrap();
    }
    let secret = dir.join("locked/token");
    std::fs::write(&secret, "made up").unwrap();
    let config = dir.join("conf/anvil.toml");
    std::fs::write(
        &config,
        format!(
            "[acme]\nemail = \"a@example.test\"\nstore = {:?}\n\
             [acme.dns.cf]\nprovider = \"cloudflare\"\ncredentials_file = {secret:?}\n\
             [handlers.static_files.w]\nroot = {:?}\n\
             [[listeners]]\nname = \"http\"\nbind = [\"127.0.0.1:8080\"]\n\
             [[listeners.rules]]\nthen = [{{ deny = 404 }}]\n",
            dir.join("store"),
            dir.join("site"),
        ),
    )
    .unwrap();
    let mode = |m| {
        std::fs::set_permissions(dir.join("locked"), std::fs::Permissions::from_mode(m)).unwrap()
    };
    mode(0);
    // As root nothing is out of reach.
    let reached = std::fs::metadata(&secret).is_ok();
    let out = anvil().arg("validate").arg(&config).output().unwrap();
    mode(0o700);
    let said = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "{said}");
    if !reached {
        assert!(
            said.contains(
                "warning: [acme.dns.cf] credentials_file cannot be reached (permission denied)"
            ),
            "{said}"
        );
    }
}

#[test]
fn default_peer_ip_is_reported_last() {
    let out = explain(&["--host", "a.example", "--path", "/healthz"]);
    assert!(out.contains("decision: respond 200"), "{out}");
    assert!(out.ends_with("client_ip: 203.0.113.9\n"), "{out}");
}

#[test]
fn query_is_split_from_path() {
    let out = explain(&["--host", "a.example", "--path", "/healthz?x=1"]);
    assert!(out.contains("decision: respond 200"), "{out}");
}

#[test]
fn traversal_path_is_rejected() {
    anvil()
        .args([
            "explain",
            CFG,
            "--listener",
            "https",
            "--host",
            "a.example",
            "--path",
            "/%2e%2e/x",
        ])
        .assert()
        .code(2)
        .stdout(predicates::str::contains("error: DotSegment"));
}

#[test]
fn invalid_host_is_rejected() {
    anvil()
        .args([
            "explain",
            CFG,
            "--listener",
            "https",
            "--host",
            "",
            "--path",
            "/",
        ])
        .assert()
        .code(2)
        .stdout(predicates::str::contains("error: Empty"));
}

#[test]
fn malformed_header_is_a_usage_error() {
    anvil()
        .args([
            "explain",
            CFG,
            "--listener",
            "https",
            "--host",
            "a.example",
            "--path",
            "/",
            "--header",
            "NoColon",
        ])
        .assert()
        .code(2);
}

fn copy_dir(from: &Path, to: &Path) {
    for entry in std::fs::read_dir(from).unwrap() {
        let entry = entry.unwrap();
        std::fs::copy(entry.path(), to.join(entry.file_name())).unwrap();
    }
}

#[test]
fn broken_config_exits_1_with_all_errors() {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(Path::new(DIR), tmp.path());
    let cfg = tmp.path().join("anvil.toml");
    let src = std::fs::read_to_string(&cfg).unwrap();
    let broken = src
        .replace("upstream = \"x402\"", "upstream = \"nope_one\"")
        .replace("upstream = \"be_nvm\"", "upstream = \"nope_two\"");
    std::fs::write(&cfg, broken).unwrap();

    let out = anvil()
        .arg("validate")
        .arg(&cfg)
        .assert()
        .code(1)
        .get_output()
        .stderr
        .clone();
    let stderr = String::from_utf8(out).unwrap();
    let lines: Vec<&str> = stderr.lines().collect();
    assert_eq!(lines.len(), 2, "{stderr}");
    assert!(lines.iter().all(|l| l.starts_with("error: ")), "{stderr}");
}

/// Regression caught: `validate` (plain or `-v`), `explain`, or a refusal prints a
/// health header value, which is often a token.
#[test]
fn health_header_values_are_never_printed() {
    const SECRET: &str = "s3cr3t-health-token";
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(Path::new(DIR), tmp.path());
    let cfg = tmp.path().join("anvil.toml");
    let src = std::fs::read_to_string(&cfg).unwrap();
    let with = |value: &str| {
        src.replace(
            "[upstreams.sms_proxy]\nservers = [\"127.0.0.1:8080\"]\n",
            &format!(
                "[upstreams.sms_proxy]\nservers = [\"127.0.0.1:8080\"]\nhealth = {{ path = \"/h\", headers = {{ \"X-Check-Token\" = {value:?} }} }}\n"
            ),
        )
    };
    assert_ne!(with(SECRET), src, "the upstream was not found");
    std::fs::write(&cfg, with(SECRET)).unwrap();
    let text = |o: &std::process::Output| {
        format!(
            "{}{}",
            String::from_utf8_lossy(&o.stdout),
            String::from_utf8_lossy(&o.stderr)
        )
    };
    for args in [vec!["validate"], vec!["validate", "-v"]] {
        let out = anvil().args(&args).arg(&cfg).assert().success();
        let out = text(out.get_output());
        assert!(!out.contains(SECRET), "{args:?}: {out}");
    }
    let out = anvil()
        .arg("explain")
        .arg(&cfg)
        .args(["--listener", "https", "--host", "a.example", "--path", "/"])
        .assert()
        .success();
    let out = text(out.get_output());
    assert!(!out.contains(SECRET), "{out}");

    // Refused values: too long, and a control character.
    for bad in [
        format!("{SECRET}{}", "a".repeat(1024)),
        format!("{SECRET}\t"),
    ] {
        std::fs::write(&cfg, with(&bad)).unwrap();
        for cmd in ["validate", "explain"] {
            let mut c = anvil();
            c.arg(cmd).arg(&cfg);
            if cmd == "explain" {
                c.args(["--listener", "https", "--host", "a.example", "--path", "/"]);
            }
            let out = c.assert().code(1);
            let out = text(out.get_output());
            assert!(out.contains("X-Check-Token"), "{cmd}: {out}");
            assert!(!out.contains(SECRET), "{cmd}: {out}");
        }
    }
}

#[test]
fn explain_with_broken_config_exits_1() {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(Path::new(DIR), tmp.path());
    let cfg = tmp.path().join("anvil.toml");
    let src = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(
        &cfg,
        src.replace("upstream = \"x402\"", "upstream = \"nope\""),
    )
    .unwrap();
    anvil()
        .arg("explain")
        .arg(&cfg)
        .args(["--listener", "https", "--host", "a.example", "--path", "/"])
        .assert()
        .code(1)
        .stderr(predicates::str::starts_with("error: "));
}

#[test]
fn explain_unknown_listener_exits_2() {
    anvil()
        .args([
            "explain",
            CFG,
            "--listener",
            "nope",
            "--host",
            "a.example",
            "--path",
            "/",
        ])
        .assert()
        .code(2)
        .stdout("error: unknown listener \"nope\"\n");
}

#[test]
fn explain_prints_header_changes() {
    let out = explain(&["--host", "nomap.example", "--path", "/cmpabcdef/ghijkl"]);
    let lines: Vec<&str> = out.lines().collect();
    let n = lines.len();
    assert_eq!(
        lines[n - 4..],
        [
            "decision: proxy site=affiliate_sms upstream=affiliate_sms",
            "request: set host: www.landing.example.net",
            "response: set strict-transport-security: max-age=63072000 (always)",
            "client_ip: 203.0.113.9",
        ],
        "{out}"
    );
}

#[test]
fn explain_prints_response_replace_and_del() {
    let out = explain(&["--host", "listicle-one.example", "--path", "/"]);
    assert!(
        out.contains("response: replace location ^http://(.*)$ -> https://${1}\n"),
        "{out}"
    );
    let out = explain(&[
        "--host",
        "rd.sms-one.example",
        "--path",
        "/Sabc123",
        "--header",
        "User-Agent: Mozilla/5.0",
    ]);
    assert!(out.contains("response: del server\n"), "{out}");
}

#[test]
fn explain_marks_map_miss_as_skipped() {
    let out = explain(&["--host", "nomap.example", "--path", "/x"]);
    assert!(
        out.contains("listener https rule 5: matched, map miss, skipped\n"),
        "{out}"
    );
    assert!(
        out.contains("listener https rule 6: matched, map miss, skipped\n"),
        "{out}"
    );
}

#[test]
fn bad_regex_is_one_stderr_line() {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(Path::new(DIR), tmp.path());
    let cfg = tmp.path().join("anvil.toml");
    let src = std::fs::read_to_string(&cfg).unwrap();
    std::fs::write(
        &cfg,
        src.replace("regex = \"^/(cmp|J)", "regex = \"(^/(cmp|J)"),
    )
    .unwrap();
    let out = anvil()
        .arg("validate")
        .arg(&cfg)
        .assert()
        .code(1)
        .get_output()
        .stderr
        .clone();
    let stderr = String::from_utf8(out).unwrap();
    assert_eq!(stderr.lines().count(), 1, "{stderr}");
    assert!(stderr.starts_with("error: "), "{stderr}");
}

#[test]
fn explain_shows_payment() {
    // Regression: explain dropping the payment line hides that a request is gated.
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("anvil.toml");
    std::fs::write(
        &cfg,
        r#"
[upstreams.up]
servers = ["127.0.0.1:9"]
[sites.a]
upstream = "up"
[x402]
pay_to = "0x0000000000000000000000000000000000000001"
facilitator = "https://facilitator.invalid"
[[listeners]]
name = "https"
bind = ["127.0.0.1:0"]
default_site = "a"
[[listeners.rules]]
match = { bot = true, method = ["GET", "HEAD"] }
then = [{ x402 = { price = "0.10" } }]
"#,
    )
    .unwrap();
    let run = |ua: &str| {
        let out = anvil()
            .args(["explain", cfg.to_str().unwrap(), "--listener", "https"])
            .args(["--host", "a.example", "--path", "/", "--header", ua])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(out).unwrap()
    };
    let out = run("User-Agent: GPTBot/1.1");
    assert!(out.contains("\npayment: x402 0.10 USD\n"), "{out}");
    assert!(out.ends_with("client_ip: 203.0.113.9\n"), "{out}");
    let out = run("User-Agent: Mozilla/5.0 Safari/605");
    assert!(!out.contains("payment:"), "{out}");
}

/// Writes an `[acme]` config with one tls listener on 443 and one cleartext on 80.
fn acme_config(dir: &Path) -> std::path::PathBuf {
    let path = dir.join("anvil.toml");
    std::fs::write(
        &path,
        r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.a]
upstream = "up"
[acme]
email = "ops@example.com"
store = "/var/lib/anvil"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"
[[listeners.rules]]
match = { host = "b.example.com" }
then = [{ site = "a" }]
[[listeners.rules]]
match = { host = "a.example.com" }
then = [{ site = "a" }]
[[listeners.rules]]
match = { host = { suffix = "wild.example.com" } }
then = [{ site = "a" }]
[[listeners]]
name = "http"
bind = ["0.0.0.0:80"]
"#,
    )
    .unwrap();
    path
}

#[test]
fn validate_prints_cert_summary() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = acme_config(tmp.path());
    anvil()
        .args(["validate"])
        .arg(&cfg)
        .assert()
        .success()
        .stdout(predicates::str::contains(
            "certificates: 2 names in 2 certificates, 2 cannot be issued\n",
        ))
        .stdout(predicates::str::contains("a.example.com").not());
    anvil()
        .args(["validate", "-v"])
        .arg(&cfg)
        .assert()
        .success()
        .stdout(predicates::str::contains(
            "a.example.com: tls-alpn-01, http-01\n",
        ))
        .stdout(predicates::str::contains(
            "*.wild.example.com: cannot be issued: needs DNS-01: no [acme.dns] provider\n",
        ));
}

#[test]
fn explain_shows_certificate() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = acme_config(tmp.path());
    let run = |listener: &str, host: &str| {
        let out = anvil()
            .args(["explain"])
            .arg(&cfg)
            .args(["--listener", listener, "--host", host, "--path", "/"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(out).unwrap()
    };
    assert!(run("https", "a.example.com").contains("certificate: a.example.com (managed)\n"));
    assert!(run("https", "zzz.example.com").contains("certificate: (served from store)\n"));
    assert!(run("http", "a.example.com").contains("certificate: none\n"));
    // Without [acme] the output is unchanged.
    assert!(!explain(&["--host", "a.example", "--path", "/"]).contains("certificate:"));
}

/// Regression caught: `validate` stays silent about planned names Let's Encrypt refuses
/// (a suffix outside the Public Suffix List), warns for a private CA that may issue them,
/// or `validate -v` says nothing about a managed certificate holding a wildcard anvil
/// cannot renew in 2a (it would expire unnoticed). Warnings never fail validation.
#[test]
fn validate_warns_about_private_suffixes_and_unrenewable_lineages() {
    let tmp = tempfile::tempdir().unwrap();
    let store = tmp.path().join("store");
    let lineage = store.join("certs").join("wild.example.com");
    std::fs::create_dir_all(&lineage).unwrap();
    std::fs::write(
        lineage.join("meta.toml"),
        "names = [\"wild.example.com\", \"*.wild.example.com\"]\nissuer = \"x\"\n\
         not_before = \"2026-01-01T00:00:00Z\"\nnot_after = \"2026-04-01T00:00:00Z\"\n\
         challenge = \"http-01\"\naccount = \"\"\n",
    )
    .unwrap();
    // A planned name under the suffix: anvil renews it, so no warning.
    let planned = store.join("certs").join("www.wild.example.com");
    std::fs::create_dir_all(&planned).unwrap();
    std::fs::write(
        planned.join("meta.toml"),
        "names = [\"www.wild.example.com\"]\nissuer = \"x\"\n\
         not_before = \"2026-01-01T00:00:00Z\"\nnot_after = \"2026-04-01T00:00:00Z\"\n\
         challenge = \"http-01\"\naccount = \"\"\n",
    )
    .unwrap();
    let write = |ca: &str| {
        let path = tmp.path().join("anvil.toml");
        std::fs::write(
            &path,
            format!(
                r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.a]
upstream = "up"
[acme]
email = "ops@example.com"
store = "{}"
{ca}
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"
[[listeners.rules]]
match = {{ any = [{{ host = "a.example.com" }}, {{ host = "nas.lan" }}, {{ host = "db.internal" }}, {{ host = "www.wild.example.com" }}] }}
then = [{{ site = "a" }}]
[[listeners.rules]]
match = {{ host = {{ suffix = "wild.example.com" }} }}
then = [{{ site = "a" }}]
"#,
                store.display()
            ),
        )
        .unwrap();
        path
    };
    let lan = "warning: nas.lan: its suffix is not in the Public Suffix List";
    let internal = "warning: db.internal: its suffix is not in the Public Suffix List";
    // The apex is routed only by the suffix matcher, so it needs DNS-01 too.
    let lineage_warning = "warning: certificate wild.example.com: anvil cannot renew \
                           wild.example.com (needs DNS-01: no [acme.dns] provider), *.wild.example.com \
                           (needs DNS-01: no [acme.dns] provider); it is served until it expires";
    for ca in [
        "",
        "ca = \"letsencrypt-staging\"",
        "ca = \"https://acme-v02.api.letsencrypt.org/directory\"",
    ] {
        anvil()
            .args(["validate"])
            .arg(write(ca))
            .assert()
            .success()
            .stderr(predicates::str::contains(lan))
            .stderr(predicates::str::contains(internal))
            .stderr(predicates::str::contains("a.example.com").not())
            .stderr(predicates::str::contains(lineage_warning).not());
    }
    anvil()
        .args(["validate"])
        .arg(write("ca = \"https://ca.internal/dir\""))
        .assert()
        .success()
        .stderr(predicates::str::contains("Public Suffix List").not());
    anvil()
        .args(["validate", "-v"])
        .arg(write(""))
        .assert()
        .success()
        .stderr(predicates::str::contains(lineage_warning))
        .stderr(predicates::str::contains("certificate www.wild.example.com").not());
    assert!(
        !store.join("accounts").exists(),
        "validate created part of the store"
    );
}

/// Regression caught: `validate -v` omits dns-01 or the shared wildcard certificate with a
/// provider configured, or does not say that names two labels under the suffix are not
/// covered.
#[test]
fn validate_lists_dns01_and_wildcards() {
    let tmp = tempfile::tempdir().unwrap();
    let path = tmp.path().join("anvil.toml");
    std::fs::write(
        &path,
        format!(
            r#"
[upstreams.up]
servers = ["10.0.0.1:80"]
[sites.a]
upstream = "up"
[acme]
email = "ops@example.com"
store = "{}"
[acme.dns.cf]
provider = "cloudflare"
credentials_file = "/nonexistent/token"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"
[[listeners.rules]]
match = {{ host = "a.example.net" }}
then = [{{ site = "a" }}]
[[listeners.rules]]
match = {{ host = {{ suffix = "example.com" }} }}
then = [{{ site = "a" }}]
"#,
            tmp.path().join("store").display()
        ),
    )
    .unwrap();
    anvil()
        .args(["validate", "-v"])
        .arg(&path)
        .assert()
        .success()
        .stdout(predicates::str::contains(
            "certificates: 3 names in 2 certificates, 1 cannot be issued\n",
        ))
        .stdout(predicates::str::contains(
            "  *.*.example.com: cannot be issued: two or more labels under a wildcard: no \
             wildcard covers it\n",
        ))
        .stdout(predicates::str::contains(
            "  a.example.net: dns-01, tls-alpn-01\n",
        ))
        .stdout(predicates::str::contains("  *.example.com: dns-01\n"))
        .stdout(predicates::str::contains("  example.com: dns-01\n"));
}

/// `validate -v` prints each table's worst-case memory from a fixed per-entry estimate;
/// plain `validate` keeps the `ok:` line alone. Regression: printing table lines without
/// `-v` would change the line scripts parse.
#[test]
fn validate_prints_table_memory() {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(Path::new(DIR), tmp.path());
    let cfg = tmp.path().join("anvil.toml");
    let mut src = std::fs::read_to_string(&cfg).unwrap();
    src.push_str(
        "\n[stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\", \"conn_cur\"]\nsize = 1000\nexpire = \"2m\"\n",
    );
    std::fs::write(&cfg, src).unwrap();
    let plain = anvil().arg("validate").arg(&cfg).assert().success();
    let plain = String::from_utf8(plain.get_output().stdout.clone()).unwrap();
    assert!(!plain.contains("table "), "{plain}");
    assert_eq!(plain.lines().count(), 1, "{plain}");
    let verbose = anvil()
        .args(["validate", "-v"])
        .arg(&cfg)
        .assert()
        .success();
    let verbose = String::from_utf8(verbose.get_output().stdout.clone()).unwrap();
    // 1000 entries of (320 base + 16 key header + 16 key + 24 rate + 8 conn) bytes.
    assert!(
        verbose.contains("table per_ip: up to 1000 entries, about 384000 bytes\n"),
        "{verbose}"
    );
}

/// `validate -v` costs a `shared` table with one set of windows per configured node, and
/// says what it comes to at the 16 origins an entry can hold. Regression: a shared table
/// printed at the unshared figure (it holds several times that), a figure that does not
/// grow with the node count, or an unshared table's line changed by `[peers]`.
#[test]
fn validate_prints_shared_table_memory_at_the_node_count() {
    let tmp = tempfile::tempdir().unwrap();
    copy_dir(Path::new(DIR), tmp.path());
    let cfg = tmp.path().join("anvil.toml");
    let base = std::fs::read_to_string(&cfg).unwrap();
    // `validate` asks only that the three files exist.
    let keys = tmp.path().join("keys");
    std::fs::create_dir(&keys).unwrap();
    for f in ["edge-a.crt", "edge-a.key", "ca.crt"] {
        std::fs::write(keys.join(f), "").unwrap();
    }
    let table = |name: &str, shared: bool| {
        format!(
            "\n[stick_tables.{name}]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\", \
             \"conn_cur\"]\nsize = 1000\nexpire = \"2m\"\nshared = {shared}\n"
        )
    };
    let verbose = |nodes: &[&str]| {
        let k = keys.display();
        let mut src = format!(
            "{base}\n[peers]\nname = \"edge-a\"\nbind = \"127.0.0.1:7946\"\n\
             cert = \"{k}/edge-a.crt\"\nkey = \"{k}/edge-a.key\"\nca = \"{k}/ca.crt\"\n"
        );
        for (i, n) in nodes.iter().enumerate() {
            src.push_str(&format!(
                "\n[peers.nodes.{n}]\naddr = \"127.0.0.1:{}\"\n",
                7947 + i
            ));
        }
        src.push_str(&table("alone", false));
        src.push_str(&table("per_ip", true));
        std::fs::write(&cfg, src).unwrap();
        let out = anvil()
            .args(["validate", "-v"])
            .arg(&cfg)
            .assert()
            .success();
        String::from_utf8(out.get_output().stdout.clone()).unwrap()
    };
    // Unshared: 1000 x (320 base + 16 key header + 16 key + 24 rate + 8 conn) = 384000.
    // Shared adds, per entry, 80 and per origin 80 + 32 for its one shared window: with
    // two nodes 80 + 2 x 112, with three 80 + 3 x 112, at 16 origins 80 + 16 x 112.
    let two = verbose(&["edge-b"]);
    assert!(
        two.contains(
            "table per_ip: up to 1000 entries, about 688000 bytes (shared by 2 nodes; at \
             most 2256000 bytes with 16 origins an entry)\n"
        ),
        "{two}"
    );
    assert!(
        two.contains("table alone: up to 1000 entries, about 384000 bytes\n"),
        "{two}"
    );
    // M1: with a node listed, one line says what `validate` cannot check.
    let mesh = |others: &str| {
        format!(
            "peers: edge-a and {others}; the node list must be a full mesh (every node lists \
             every other node), which validate cannot check from one node's config\n"
        )
    };
    assert_eq!(two.matches("full mesh").count(), 1, "{two}");
    assert!(two.contains(&mesh("1 other node")), "{two}");
    let plain = anvil().arg("validate").arg(&cfg).assert().success();
    let plain = String::from_utf8(plain.get_output().stdout.clone()).unwrap();
    assert!(
        plain.contains(&mesh("1 other node")),
        "also without -v: {plain}"
    );
    let three = verbose(&["edge-b", "edge-c"]);
    assert!(three.contains(&mesh("2 other nodes")), "{three}");
    assert!(
        three.contains(
            "table per_ip: up to 1000 entries, about 800000 bytes (shared by 3 nodes; at \
             most 2256000 bytes with 16 origins an entry)\n"
        ),
        "{three}"
    );
    // No other node yet: this process's origin alone.
    let one = verbose(&[]);
    assert!(!one.contains("full mesh"), "no node is listed: {one}");
    assert!(
        one.contains("about 576000 bytes (shared by 1 node; at most 2256000 bytes"),
        "{one}"
    );
    // The most nodes a config can name: this one and 7 others.
    let eight = verbose(&["b", "c", "d", "e", "f", "g", "h"]);
    assert!(
        eight.contains("about 1360000 bytes (shared by 8 nodes; at most 2256000 bytes"),
        "{eight}"
    );
}

const HAPROXY: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../anvil-haproxy/tests/fixtures"
);

/// `anvil import haproxy <cfg> --out <out> [extra]`.
fn import(cfg: &Path, out: &Path, extra: &[&str]) -> assert_cmd::assert::Assert {
    anvil()
        .args(["import", "haproxy"])
        .arg(cfg)
        .arg("--out")
        .arg(out)
        .args(extra)
        .assert()
}

fn fixture(name: &str) -> std::path::PathBuf {
    Path::new(HAPROXY).join(name)
}

const INCOMPLETE_REFUSAL: &str = "this config has an `# INCOMPLETE:` line in its first 10 \
                                  lines (written by anvil import when a config is not fully \
                                  translated); review unsupported.txt, then delete the line";

/// `config` is an import marked INCOMPLETE on line 2: `validate`, `run` and `explain`
/// refuse it, naming the file and line. Then the line is deleted and `validate` runs
/// again, its result returned.
fn refused_until_reviewed(config: &Path) -> assert_cmd::assert::Assert {
    let explain = ["--listener", "web", "--host", "example.com", "--path", "/"];
    for (command, extra) in [
        ("validate", &[][..]),
        ("run", &[][..]),
        ("explain", &explain[..]),
    ] {
        anvil()
            .arg(command)
            .arg(config)
            .args(extra)
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .code(1)
            .stdout("")
            .stderr(format!(
                "error: {}:2: {INCOMPLETE_REFUSAL}\n",
                config.display()
            ));
    }
    let text = std::fs::read_to_string(config).unwrap();
    assert!(
        text.lines().nth(1).unwrap().starts_with("# INCOMPLETE: "),
        "{text}"
    );
    let reviewed: String = text
        .lines()
        .enumerate()
        .filter(|(n, _)| *n != 1)
        .map(|(_, l)| format!("{l}\n"))
        .collect();
    std::fs::write(config, reviewed).unwrap();
    anvil().arg("validate").arg(config).assert()
}

#[test]
fn exit_code_matches_report_state() {
    let tmp = tempfile::tempdir().unwrap();
    for name in ["chain.cfg", "tls.cfg"] {
        let out = tmp.path().join(name);
        import(&fixture(name), &out, &[]).code(0);
        anvil()
            .arg("validate")
            .arg(out.join("anvil.toml"))
            .assert()
            .code(0);
    }
    // Regression: an approximate translation exits 0.
    for name in ["stick.cfg", "maps.cfg", "health.cfg"] {
        let out = tmp.path().join(name);
        let run = import(&fixture(name), &out, &[])
            .code(1)
            .stdout(predicates::str::contains("APPROXIMATE"))
            // The marker line belongs to the files, not the summary.
            .stdout(predicates::str::contains("# generated by").not());
        let shown = String::from_utf8(run.get_output().stdout.clone()).unwrap();
        let last = shown.lines().last().unwrap();
        let report = std::fs::read_to_string(out.join("unsupported.txt")).unwrap();
        let count = report
            .lines()
            .filter(|l| l.contains("APPROXIMATE: "))
            .count();
        assert!(
            count > 0 && last.contains(&format!("{count} APPROXIMATE")),
            "{last}"
        );
        refused_until_reviewed(&out.join("anvil.toml")).code(0);
    }
    // Regression: the printed report shows a password from the config.
    import(&fixture("unsupported.cfg"), &tmp.path().join("u"), &[])
        .code(1)
        .stdout(predicates::str::contains("SECURITY"))
        .stdout(predicates::str::contains("frobnicate"))
        .stdout(predicates::str::contains("not-a-real-password").not());
    // A missing input, an unparsable one and a directory are fatal.
    let missing = tmp.path().join("missing");
    import(&fixture("no-such.cfg"), &missing, &[]).code(2);
    assert!(!missing.exists());
    // Regression: a parse error echoes the line, which may hold a credential.
    let bad = tmp.path().join("bad.cfg");
    std::fs::write(&bad, "global\n  log \"unterminated-example\n").unwrap();
    import(&bad, &missing, &[])
        .code(2)
        .stderr(predicates::str::contains("line 2"))
        .stderr(predicates::str::contains("unterminated-example").not());
    import(tmp.path(), &missing, &[]).code(2);
    assert!(!missing.exists());
    // An output directory that cannot be made, and the input's own directory.
    let file = tmp.path().join("file");
    std::fs::write(&file, "x").unwrap();
    import(&fixture("chain.cfg"), &file.join("out"), &[]).code(2);
    let src = tmp.path().join("src");
    std::fs::create_dir(&src).unwrap();
    std::fs::write(
        src.join("a.cfg"),
        "defaults\n mode http\nfrontend f\n bind 127.0.0.1:1\n",
    )
    .unwrap();
    import(&src.join("a.cfg"), &src, &[]).code(2);
    assert_eq!(std::fs::read_dir(&src).unwrap().count(), 1);
}

/// A compile error of the output names what is wrong past the quoted values it hides.
#[test]
fn an_output_compile_error_is_printed_past_its_quotes() {
    let tmp = tempfile::tempdir().unwrap();
    let ca = tmp.path().join("ca.pem");
    std::fs::write(
        &ca,
        "-----BEGIN CERTIFICATE-----\n!!!!\n-----END CERTIFICATE-----\n",
    )
    .unwrap();
    let cfg = tmp.path().join("a.cfg");
    std::fs::write(
        &cfg,
        format!(
            "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
             default_backend app\nbackend app\n server s1 192.0.2.1:443 ssl verify \
             required ca-file {} sni str(app.example.com)\n",
            ca.display()
        ),
    )
    .unwrap();
    import(&cfg, &tmp.path().join("out"), &[])
        .code(2)
        .stderr(predicates::str::contains(format!(
            "tls.ca_file {}",
            ca.display()
        )));
}

#[test]
fn nothing_translatable_is_fatal_but_reported() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("tcp.cfg");
    std::fs::write(&cfg, "frontend f\n bind 127.0.0.1:1\n").unwrap();
    let out = tmp.path().join("out");
    import(&cfg, &out, &["--dry-run"]).code(2);
    assert!(!out.exists());
    import(&cfg, &out, &[])
        .code(2)
        .stderr(predicates::str::contains("no listener"));
    assert!(out.join("unsupported.txt").exists());
    assert!(!out.join("anvil.toml").exists());
}

/// Regression: the anvil.toml of an earlier run stays beside the new report and passes
/// for the current output.
#[test]
fn a_failed_import_removes_the_config_of_an_earlier_run() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("tcp.cfg");
    std::fs::write(&cfg, "frontend f\n bind 127.0.0.1:1\n").unwrap();
    let out = tmp.path().join("out");
    let config = out.join("anvil.toml");
    import(&fixture("chain.cfg"), &out, &[]).code(0);
    import(&cfg, &out, &["--dry-run"])
        .code(2)
        .stderr(predicates::str::contains("would be removed"));
    assert!(config.exists());
    import(&cfg, &out, &[])
        .code(2)
        .stderr(predicates::str::contains("earlier run was removed"));
    assert!(!config.exists());
    std::fs::write(&config, "# hand written\n").unwrap();
    import(&cfg, &out, &[])
        .code(2)
        .stderr(predicates::str::contains("left alone"));
    assert!(config.exists());
}

#[test]
fn output_written_even_with_unsupported_directives() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    import(&fixture("unsupported.cfg"), &out, &[]).code(1);
    let report = std::fs::read_to_string(out.join("unsupported.txt")).unwrap();
    assert!(report.contains("frobnicate"), "{report}");
    // Regression: unsupported.txt holds a password from the config.
    assert!(!report.contains("not-a-real-password"), "{report}");
    refused_until_reviewed(&out.join("anvil.toml"))
        .success()
        .stdout(predicates::str::starts_with("ok: 1 listeners"));
}

/// End to end: an import with one directive it cannot translate is refused by `validate`
/// and `run` until the operator deletes the INCOMPLETE line, and then loads.
#[test]
fn an_incomplete_import_is_refused_until_its_marker_is_deleted() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("one.cfg");
    std::fs::write(
        &cfg,
        "defaults\n    mode http\nfrontend web\n    bind 127.0.0.1:18080\n    \
         frobnicate the widget\n    default_backend app\nbackend app\n    \
         server a 127.0.0.1:19001\n",
    )
    .unwrap();
    let out = tmp.path().join("out");
    import(&cfg, &out, &[]).code(1);
    let report = std::fs::read_to_string(out.join("unsupported.txt")).unwrap();
    assert!(report.contains("frobnicate"), "{report}");
    let toml = std::fs::read_to_string(out.join("anvil.toml")).unwrap();
    assert!(
        toml.lines()
            .nth(1)
            .unwrap()
            .starts_with("# INCOMPLETE: 1 items "),
        "{toml}"
    );
    refused_until_reviewed(&out.join("anvil.toml"))
        .success()
        .stdout(predicates::str::starts_with("ok: 1 listeners"));
}

/// A config with one Lua service, `lua.follow`, ahead of a `use_backend`.
const SERVICE_CFG: &str = "defaults\n mode http\nfrontend web\n bind 127.0.0.1:18080\n \
                           http-request use-service lua.follow if { path_beg /A }\n \
                           use_backend other if { path_beg /b }\n default_backend app\n\
                           backend app\n server a 192.0.2.10:80\nbackend other\n \
                           server b 192.0.2.11:80\n";

/// `--service follow=click_redirect`: the handler stub is refused for the INCOMPLETE
/// line, then for its empty key, and loads once it is filled.
#[test]
fn a_service_stub_is_refused_until_it_is_filled() {
    let tmp = tempfile::tempdir().unwrap();
    let cfg = tmp.path().join("svc.cfg");
    std::fs::write(&cfg, SERVICE_CFG).unwrap();
    let out = tmp.path().join("out");
    import(&cfg, &out, &["--service", "follow=click_redirect"])
        .code(1)
        .stdout(predicates::str::contains("click_server_url"));
    let config = out.join("anvil.toml");
    refused_until_reviewed(&config)
        .code(1)
        .stderr(predicates::str::contains("click_server_url"));
    let text = std::fs::read_to_string(&config).unwrap();
    assert!(text.contains("click_server_url = \"\""), "{text}");
    let filled = text.replace(
        "click_server_url = \"\"",
        "click_server_url = \"http://click.example.com/c\"",
    );
    std::fs::write(&config, filled).unwrap();
    anvil().arg("validate").arg(&config).assert().success();
    for (path, outcome) in [("/Atoken", "handler click_redirect"), ("/b", "site=other")] {
        anvil()
            .arg("explain")
            .arg(&config)
            .args(["--listener", "web", "--host", "example.com", "--path", path])
            .assert()
            .success()
            .stdout(predicates::str::contains(outcome));
    }
    // A static_files stub's empty root is refused too.
    let out = tmp.path().join("static");
    import(&cfg, &out, &["--service", "follow=static_files"]).code(1);
    refused_until_reviewed(&out.join("anvil.toml"))
        .code(1)
        .stderr(predicates::str::contains(
            "[handlers.static_files.follow] root",
        ));
}

/// Every `--service` mistake is an error naming the flag, and nothing is written.
#[test]
fn service_flag_errors_name_the_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    let long = format!("{}=static_files", "a".repeat(65));
    for bad in [
        "follow=nope",
        "fol low=click_redirect",
        long.as_str(),
        "follow",
    ] {
        import(&fixture("chain.cfg"), &out, &["--service", bad])
            .code(2)
            .stderr(predicates::str::contains("--service"));
        assert!(!out.exists(), "{bad}");
    }
    let many: Vec<String> = (0..17).map(|i| format!("s{i}=static_files")).collect();
    let args = |n: usize| -> Vec<&str> {
        many[..n]
            .iter()
            .flat_map(|s| ["--service", s.as_str()])
            .collect()
    };
    import(&fixture("chain.cfg"), &out, &args(17))
        .code(2)
        .stderr(predicates::str::contains("--service"))
        .stderr(predicates::str::contains("16"));
    import(
        &fixture("chain.cfg"),
        &out,
        &[
            "--service",
            "a=static_files",
            "--service",
            "a=click_redirect",
        ],
    )
    .code(2)
    .stderr(predicates::str::contains("--service"));
    assert!(!out.exists());
    // Sixteen are accepted; one no rule uses is said, not silent.
    let long = format!("{}=static_files", "b".repeat(64));
    let mut sixteen = args(15);
    sixteen.extend(["--service", long.as_str()]);
    import(&fixture("chain.cfg"), &out, &sixteen)
        .code(0)
        .stdout(predicates::str::contains("--service s0=static_files"));
}

#[test]
fn dry_run_writes_nothing() {
    let tmp = tempfile::tempdir().unwrap();
    let out = tmp.path().join("out");
    import(&fixture("chain.cfg"), &out, &["--dry-run"])
        .code(0)
        .stdout(predicates::str::contains("dry run, nothing written"));
    import(&fixture("unsupported.cfg"), &out, &["--dry-run"]).code(1);
    assert!(!out.exists());
    assert_eq!(std::fs::read_dir(tmp.path()).unwrap().count(), 0);
}

const CONFD_CFG: &str = concat!(
    env!("CARGO_MANIFEST_DIR"),
    "/../../examples/conf-d/anvil.toml"
);

/// `examples/conf-d`: one site per `conf.d` file, merged with the shared `anvil.toml`.
/// See docs/running.md, "Splitting config across files (conf.d)".
#[test]
fn validate_merges_conf_d_examples() {
    anvil()
        .args(["validate", CONFD_CFG])
        .assert()
        .success()
        .stdout(predicates::str::starts_with(
            "ok: 1 listeners, 2 sites, 2 upstreams,",
        ));
}

#[test]
fn conf_d_sites_route_and_the_catch_all_still_runs_last() {
    let explain = |host: &str| {
        let out = anvil()
            .args(["explain", CONFD_CFG, "--listener", "https"])
            .args(["--host", host, "--path", "/"])
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(out).unwrap()
    };
    assert!(
        explain("alpha.example.com").contains("decision: proxy site=alpha_api upstream=alpha_api"),
    );
    assert!(
        explain("beta.example.com").contains("decision: proxy site=beta_api upstream=beta_api"),
    );
    // Neither conf.d file matches this host: the catch-all from zz-default.toml, sorted
    // in after both of them, is what answers.
    assert!(explain("nobody.example.com").contains("decision: deny 404"));
}

/// A main config with listener `https` and a `conf.d` beside it, both mode 755/644.
#[cfg(unix)]
fn confd_layout(member: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    use std::os::unix::fs::PermissionsExt;
    let dir = tempfile::tempdir().unwrap();
    let main = dir.path().join("anvil.toml");
    std::fs::write(
        &main,
        "[[listeners]]\nname = \"https\"\nbind = [\"127.0.0.1:0\"]\n",
    )
    .unwrap();
    let confd = dir.path().join("conf.d");
    std::fs::create_dir(&confd).unwrap();
    std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o755)).unwrap();
    let file = confd.join("10-a.toml");
    std::fs::write(&file, member).unwrap();
    std::fs::set_permissions(&file, std::fs::Permissions::from_mode(0o644)).unwrap();
    (dir, main)
}

/// Audit M1: with `$HOME` set to the config's directory, `conf.d` was not read, so the
/// same files validated differently for different users. `$HOME` no longer decides it.
#[test]
#[cfg(unix)]
fn conf_d_is_read_whatever_home_is() {
    let (dir, main) =
        confd_layout("[sites.a]\n[[sites.a.rules]]\nthen = [{ respond = { status = 200 } }]\n");
    let out = anvil()
        .args(["validate", main.to_str().unwrap()])
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    assert!(stdout.starts_with("ok: 1 listeners, 1 sites,"), "{stdout}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(!stderr.contains("conf.d"), "{stderr}");
}

/// Audit M1, the sandbox side: a config directly in `$HOME` now merges its `conf.d`, and
/// `$HOME` is too broad for the sandbox to grant, so `conf.d` must be granted read-only on
/// its own or every reload under Landlock would fail to read it. The config's directory
/// stays out of the envelope.
#[test]
#[cfg(unix)]
fn the_sandbox_grants_conf_d_beside_a_config_in_home() {
    let (dir, main) =
        confd_layout("[sites.a]\n[[sites.a.rules]]\nthen = [{ respond = { status = 200 } }]\n");
    let out = anvil()
        .args(["validate", "-v", main.to_str().unwrap()])
        .env("HOME", dir.path())
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
    let stdout = String::from_utf8(out.stdout).unwrap();
    let home = std::fs::canonicalize(dir.path()).unwrap();
    let confd = home.join("conf.d").display().to_string();
    let config = home.join("anvil.toml").display().to_string();
    let listed = |line: String| stdout.lines().any(|l| l.trim() == line);
    assert!(listed(format!("directory {confd}")), "{stdout}");
    assert!(listed(format!("file only {config}")), "{stdout}");
    assert!(!listed(format!("directory {}", home.display())), "{stdout}");
}

/// Regression (B1): `validate` took a `conf.d` it could not read for no `conf.d`, and
/// passed with every rule in it dropped.
#[test]
#[cfg(unix)]
fn validate_fails_when_conf_d_cannot_be_read() {
    use std::os::unix::fs::PermissionsExt;
    let (dir, main) = confd_layout(
        "[[listeners]]\nname = \"https\"\n[[listeners.rules]]\nthen = [{ deny = 404 }]\n",
    );
    let confd = dir.path().join("conf.d");
    std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o000)).unwrap();
    let readable = std::fs::read_dir(&confd).is_ok();
    let out = anvil()
        .args(["validate", main.to_str().unwrap()])
        .output()
        .unwrap();
    std::fs::set_permissions(&confd, std::fs::Permissions::from_mode(0o755)).unwrap();
    if readable {
        return; // root: the mode does not stop the read
    }
    assert_eq!(out.status.code(), Some(1), "{out:?}");
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains(&confd.display().to_string()), "{stderr}");
    assert!(stderr.contains("cannot read conf.d directory"), "{stderr}");
}

/// Regression (B2): a `conf.d` file turned the sandbox off (or set any other server key
/// the main file left unset), and `validate` passed.
#[test]
#[cfg(unix)]
fn validate_refuses_a_conf_d_file_that_configures_the_server() {
    let (dir, main) = confd_layout("[global.sandbox]\nmode = \"off\"\n");
    anvil()
        .args(["validate", main.to_str().unwrap()])
        .assert()
        .code(1)
        .stderr(predicates::str::contains(
            dir.path().join("conf.d/10-a.toml").display().to_string(),
        ))
        .stderr(predicates::str::contains(
            "`global` cannot be set in a conf.d file",
        ));
}

/// Regression: a relative static root resolved against the working directory `validate`
/// ran in, not the config file's directory, so the same config passed or failed
/// depending on where it was run from.
#[test]
fn a_relative_static_root_validates_from_any_directory() {
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let conf = dir.path().join("conf");
    std::fs::create_dir(&conf).unwrap();
    std::fs::create_dir(dir.path().join("www")).unwrap();
    let path = conf.join("anvil.toml");
    std::fs::write(
        &path,
        "[handlers.static_files.w]\nroot = \"../www\"\n\n[[listeners]]\nname = \"a\"\n\
         bind = [\"127.0.0.1:0\"]\n[[listeners.rules]]\nthen = [{ handler = \"w\" }]\n",
    )
    .unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    anvil()
        .current_dir(elsewhere.path())
        .args(["validate", path.to_str().unwrap()])
        .assert()
        .success();
}

/// Fix wave E (attacker AT2): on a filesystem that ignores letter case `/MEMBERS/` opens
/// `members/` while a path rule on `/members/` does not match it, and `validate` said
/// nothing. It now warns, on stderr and with exit 0, when a root's own entries show the
/// filesystem folds case; it stays silent when it keeps case and when nothing can be told
/// (an empty root). The truth is taken from the filesystem this test runs on.
#[test]
fn validate_warns_about_a_static_root_that_ignores_letter_case() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(
        &path,
        format!(
            "[handlers.static_files.w]\nroot = {:?}\n\n[[listeners]]\nname = \"a\"\n\
             bind = [\"127.0.0.1:0\"]\n[[listeners.rules]]\nthen = [{{ handler = \"w\" }}]\n",
            www.path().display().to_string()
        ),
    )
    .unwrap();
    let stderr = || {
        let out = anvil()
            .args(["validate", path.to_str().unwrap()])
            .assert()
            .success();
        String::from_utf8(out.get_output().stderr.clone()).unwrap()
    };
    assert_eq!(stderr(), "", "an empty root says nothing either way");
    std::fs::create_dir(www.path().join("Members")).unwrap();
    let folds = www.path().join("mEMBERS").exists();
    let said = stderr();
    if folds {
        assert!(
            said.starts_with("warning: [handlers.static_files.w] root ")
                && said.contains("ignores letter case")
                && said.contains("path rules do not protect"),
            "{said}"
        );
        assert_eq!(said.lines().count(), 1, "{said}");
    } else {
        assert_eq!(said, "");
    }
}

/// Regression (B4): a static root that is the config directory (or the ACME store, the
/// certificate directory, the admin socket's directory, a credentials file's directory, `/`)
/// passed `validate` and `run`, so `GET /anvil.toml` served the config.
#[test]
fn a_static_root_over_the_config_directory_is_refused_by_validate_and_run() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(
        &path,
        "[handlers.static_files.w]\nroot = \".\"\n\n[[listeners]]\nname = \"a\"\n\
         bind = [\"127.0.0.1:0\"]\n[[listeners.rules]]\nthen = [{ handler = \"w\" }]\n",
    )
    .unwrap();
    for command in ["validate", "run"] {
        anvil()
            .args([command, path.to_str().unwrap()])
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .code(1)
            .stdout("")
            .stderr(predicates::str::contains("[handlers.static_files.w] root "))
            .stderr(predicates::str::contains("the config file's directory"));
    }
}

/// Regression (fix round 1): with a relative config path, a relative static root was joined
/// to the config directory twice by the B4 check (which then found nothing there and
/// skipped it) but once by the handler, so `validate conf/anvil.toml` with `root = "."`
/// passed and `run` served the config directory.
#[test]
fn a_static_root_over_a_relative_config_directory_is_refused() {
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let conf = dir.path().join("conf");
    std::fs::create_dir(&conf).unwrap();
    std::fs::write(
        conf.join("anvil.toml"),
        "[handlers.static_files.w]\nroot = \".\"\n\n[[listeners]]\nname = \"a\"\n\
         bind = [\"127.0.0.1:0\"]\n[[listeners.rules]]\nthen = [{ handler = \"w\" }]\n",
    )
    .unwrap();
    for command in ["validate", "run"] {
        anvil()
            .current_dir(dir.path())
            .args([command, "conf/anvil.toml"])
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .code(1)
            .stderr(predicates::str::contains("[handlers.static_files.w] root"))
            .stderr(predicates::str::contains("the config file's directory"));
    }
}

/// Regression (fix round 1): a static root that did not resolve was skipped by the B4
/// check. It is refused, naming the root.
#[test]
fn a_static_root_that_does_not_exist_is_refused() {
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(
        &path,
        "[handlers.static_files.w]\nroot = \"../nope-anvil-missing\"\n\n[[listeners]]\n\
         name = \"a\"\nbind = [\"127.0.0.1:0\"]\n",
    )
    .unwrap();
    anvil()
        .args(["validate", path.to_str().unwrap()])
        .timeout(std::time::Duration::from_secs(10))
        .assert()
        .code(1)
        .stderr(predicates::str::contains("[handlers.static_files.w] root"))
        .stderr(predicates::str::contains("nope-anvil-missing"));
}

/// Regression (fix round 1): with a `conf.d` member present, two `[[listeners]]` entries of
/// one name in the main file were merged into one and `validate` passed, where the main
/// file alone is refused for it.
#[test]
#[cfg(unix)]
fn validate_refuses_duplicate_main_listeners_with_a_conf_d_member() {
    let (_dir, main) = confd_layout("[sites.a]\n");
    std::fs::write(
        &main,
        "[[listeners]]\nname = \"https\"\nbind = [\"127.0.0.1:0\"]\n\
         [[listeners]]\nname = \"https\"\nbind = [\"127.0.0.1:0\"]\n\
         [[listeners.rules]]\nthen = [{ deny = 403 }]\n",
    )
    .unwrap();
    anvil()
        .args(["validate", main.to_str().unwrap()])
        .assert()
        .code(1)
        .stderr(predicates::str::contains("used more than once"));
}

/// `anvil validate anvil.toml`, run from the config's own directory, with `config` in it.
fn validate_bare(config: &str, files: &[&str]) -> assert_cmd::assert::Assert {
    // Not hidden (a default temp name starts with `.`, which is refused for another reason).
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    std::fs::write(dir.path().join("anvil.toml"), config).unwrap();
    for f in files {
        std::fs::create_dir_all(dir.path().join(f)).unwrap();
    }
    Command::cargo_bin("anvil")
        .unwrap()
        .current_dir(dir.path())
        .args(["validate", "anvil.toml"])
        .assert()
}

const BARE_LISTENER: &str = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n";

/// Regression: with a bare config filename its parent is the empty path, which did not
/// resolve, so the config directory was not guarded.
#[test]
fn bare_config_filename_still_guards_the_config_directory() {
    for root in [".", "www"] {
        validate_bare(
            &format!("[handlers.static_files.w]\nroot = {root:?}\n{BARE_LISTENER}"),
            &["www"],
        )
        .failure()
        .stderr(predicates::str::contains("the config file's directory"));
    }
}

/// The same for a credentials file named without a directory. The store is elsewhere, so
/// only the credentials file's own directory is asserted.
#[test]
fn bare_credentials_filename_still_guards_its_directory() {
    let acme = "[acme]\nemail = \"a@example.test\"\nstore = \"/nonexistent/anvil-store\"\n\
                [acme.dns.x]\nprovider = \"cloudflare\"\ncredentials_file = \"cf.cred\"\n";
    validate_bare(
        &format!("{acme}[handlers.static_files.w]\nroot = \"www\"\n{BARE_LISTENER}"),
        &["www"],
    )
    .failure()
    .stderr(predicates::str::contains(
        "the directory of [acme.dns.x] credentials_file",
    ));
}

/// The control: a bare filename with a root elsewhere is accepted.
#[test]
fn bare_config_filename_accepts_a_root_elsewhere() {
    let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    validate_bare(
        &format!(
            "[handlers.static_files.w]\nroot = {:?}\n{BARE_LISTENER}",
            www.path().display().to_string()
        ),
        &[],
    )
    .success();
}

/// A trusted proxy list holding `0.0.0.0/0` draws a warning on stderr; the config is
/// still valid and `validate` exits 0.
#[test]
fn validate_warns_about_a_very_broad_trusted_proxy_list_and_exits_zero() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(dir.path().join("proxies.txt"), "0.0.0.0/0\n").unwrap();
    std::fs::write(
        &path,
        "[upstreams.up]\nservers = [\"127.0.0.1:9\"]\n[sites.app]\nupstream = \"up\"\n\
         [lists.proxies]\nfile = \"proxies.txt\"\nkind = \"cidr\"\n\
         [trusted_proxies.edge]\nlist = \"proxies\"\nheader = \"X-Real\"\n\
         [[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n",
    )
    .unwrap();
    anvil()
        .args(["validate", path.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicates::str::starts_with("ok: 1 listeners"))
        .stderr(
            "warning: trusted_proxies list \"proxies\" contains 0.0.0.0/0: every address in it \
             may set its own client address, and is exempt from max_connections_per_ip and \
             max_requests_per_client\n",
        );
}

/// A `max_connections` the open-file limit of this shell cannot reach draws a warning
/// naming both numbers on stderr; the config is still valid.
#[test]
fn validate_warns_when_max_connections_cannot_be_reached() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("anvil.toml");
    std::fs::write(
        &path,
        "[global.limits]\nmax_connections = 1000000\n\
         [upstreams.up]\nservers = [\"127.0.0.1:9\"]\n[sites.app]\nupstream = \"up\"\n\
         [[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n",
    )
    .unwrap();
    // The child inherits this process's hard limit.
    let limit = anvil_capacity::hard_fd_limit().unwrap();
    let room = anvil_capacity::room_for(limit);
    if room >= 1_000_000 {
        eprintln!("skipped: this host's hard limit {limit} allows 1000000 connections");
        return;
    }
    anvil()
        .args(["validate", path.to_str().unwrap()])
        .assert()
        .success()
        .stdout(predicates::str::starts_with("ok: 1 listeners"))
        .stderr(format!(
            "warning: max_connections 1000000 cannot be reached: the open-file limit {limit} \
             of this shell leaves room for about {room} connections\n"
        ));
}

/// Two upstreams (`app`, `auth`), site `app` as the default site of listener `web`, then
/// `rules`: `[[listeners.rules]]` and `[[sites.app.rules]]` tables, and anything else.
fn forward_auth_config(rules: &str) -> (tempfile::TempDir, std::path::PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("anvil.toml");
    std::fs::write(
        &cfg,
        format!(
            "[upstreams.app]\nservers = [\"127.0.0.1:9\"]\n[upstreams.auth]\n\
             servers = [\"127.0.0.1:9\"]\n[sites.app]\nupstream = \"app\"\n[[listeners]]\n\
             name = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n{rules}\n"
        ),
    )
    .unwrap();
    (dir, cfg)
}

/// stdout of `anvil explain <cfg> --listener web --host a.example.test --path <path>`.
fn explain_path(cfg: &Path, path: &str) -> String {
    let out = anvil()
        .arg("explain")
        .arg(cfg)
        .args(["--listener", "web", "--host", "a.example.test"])
        .args(["--path", path])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(out).unwrap()
}

/// The lines of `out` that start with `auth:`.
fn auth_lines(out: &str) -> Vec<&str> {
    out.lines().filter(|l| l.starts_with("auth:")).collect()
}

const FA_GATE: &str = r#"{ forward_auth = { upstream = "auth", uri = "/verify" } }"#;

/// Regression caught: `explain` not saying that a request is gated, or by which auth
/// service, so an operator cannot tell a gated path from an open one.
#[test]
fn explain_names_the_auth_gate() {
    let (_dir, cfg) = forward_auth_config(&format!("[[listeners.rules]]\nthen = [{FA_GATE}]"));
    assert_eq!(
        explain_path(&cfg, "/account"),
        "listener web rule 1: matched\n\
         decision: proxy site=app upstream=app\n\
         auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond\n\
         client_ip: 203.0.113.9\n"
    );

    // Every key set, the redirect form: the line names no header and no target.
    let (_dir, cfg) = forward_auth_config(
        "[[listeners.rules]]\nthen = [{ forward_auth = { upstream = \"auth\", \
         uri = \"/verify?realm=a\", copy_request = [\"Cookie\", \"Authorization\"], \
         copy_response = [\"X-User\"], on_deny = { redirect = \"https://login.example.test/in\" }, \
         timeout = \"750ms\" } }]",
    );
    let out = explain_path(&cfg, "/account");
    assert_eq!(
        auth_lines(&out),
        ["auth: forward_auth upstream=auth uri=/verify?realm=a timeout=750ms on_deny=redirect"],
        "{out}"
    );
    for hidden in ["cookie", "authorization", "x-user", "login.example.test"] {
        assert!(
            !out.to_ascii_lowercase().contains(hidden),
            "{hidden}: {out}"
        );
    }

    // The ends of the timeout's range are written as the config writes them.
    for timeout in ["100ms", "30s"] {
        let (_dir, cfg) = forward_auth_config(&format!(
            "[[listeners.rules]]\nthen = [{{ forward_auth = {{ upstream = \"auth\", \
             uri = \"/verify\", timeout = \"{timeout}\" }} }}]"
        ));
        let out = explain_path(&cfg, "/");
        let want = format!(
            "auth: forward_auth upstream=auth uri=/verify timeout={timeout} on_deny=respond"
        );
        assert_eq!(auth_lines(&out), [want.as_str()], "{out}");
    }

    // A gate in a site rule, and an answer that is not the app: a `respond` body behind
    // the gate waits for the auth service like a proxied request.
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[sites.app.rules]]\nthen = [{FA_GATE}, {{ respond = {{ status = 200, body = \"in\" }} }}]"
    ));
    assert_eq!(
        explain_path(&cfg, "/account"),
        "site app rule 1: matched\n\
         decision: respond 200\n\
         auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond\n\
         client_ip: 203.0.113.9\n"
    );

    // With a payment the gate is named first: it is asked first.
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nthen = [{{ x402 = {{ price = \"0.10\" }} }}, {FA_GATE}]\n[x402]\n\
         pay_to = \"0x0000000000000000000000000000000000000001\"\n\
         facilitator = \"https://facilitator.invalid\""
    ));
    let out = explain_path(&cfg, "/account");
    assert!(
        out.contains(
            "\nauth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond\n\
             payment: x402 0.10 USD\n"
        ),
        "{out}"
    );
}

/// Regression caught: `explain` naming one of two different gates, when the request is
/// refused with 503 and neither auth service is asked.
#[test]
fn explain_names_a_conflict() {
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nthen = [{FA_GATE}]\n[[sites.app.rules]]\n\
         then = [{{ forward_auth = {{ upstream = \"auth\", uri = \"/other\" }} }}]"
    ));
    assert_eq!(
        explain_path(&cfg, "/account"),
        "listener web rule 1: matched\n\
         site app rule 1: matched\n\
         decision: proxy site=app upstream=app\n\
         auth: conflict (two different forward_auth actions matched): refused with 503\n\
         client_ip: 203.0.113.9\n"
    );

    // The same action in the listener and the site is one gate, not a conflict.
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nthen = [{FA_GATE}]\n[[sites.app.rules]]\nthen = [{FA_GATE}]"
    ));
    let out = explain_path(&cfg, "/account");
    assert_eq!(
        auth_lines(&out),
        ["auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond"],
        "{out}"
    );
}

/// [S] Regression caught: `explain` printing an `auth:` line for a path a terminal rule
/// answers before the gate rule is reached. That path is not gated; the absence of the
/// line is how an operator sees it, so a line there hides an open path.
#[test]
fn a_terminal_rule_before_the_gate_is_not_gated_and_explain_shows_it() {
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/public\" }} }}\n\
         then = [{{ respond = {{ status = 200, body = \"open\" }} }}]\n\
         [[listeners.rules]]\nthen = [{FA_GATE}]"
    ));
    // The whole output: nothing in it says `auth`.
    assert_eq!(
        explain_path(&cfg, "/public/x"),
        "listener web rule 1: matched\n\
         decision: respond 200\n\
         client_ip: 203.0.113.9\n"
    );
    assert_eq!(
        explain_path(&cfg, "/private"),
        "listener web rule 1: no match\n\
         listener web rule 2: matched\n\
         decision: proxy site=app upstream=app\n\
         auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond\n\
         client_ip: 203.0.113.9\n"
    );

    // A listener rule that picks the site ends the listener's rules too: a gate after it
    // in the listener is not reached.
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/public\" }} }}\n\
         then = [{{ site = \"app\" }}]\n[[listeners.rules]]\nthen = [{FA_GATE}]"
    ));
    let out = explain_path(&cfg, "/public/x");
    assert!(auth_lines(&out).is_empty(), "{out}");
    assert!(
        out.contains("\ndecision: proxy site=app upstream=app\n"),
        "{out}"
    );
    assert_eq!(auth_lines(&explain_path(&cfg, "/private")).len(), 1);
}

/// Regression caught: `explain` naming a gate for a request that is refused. A `deny`, a
/// `tarpit` or a refused `;` path asks no auth service.
#[test]
fn explain_has_no_auth_line_for_a_denied_request() {
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nthen = [{FA_GATE}]\n\
         [[listeners.rules]]\nmatch = {{ path = \"/blocked\" }}\nthen = [{{ deny = 403 }}]\n\
         [[listeners.rules]]\nmatch = {{ path = \"/empty\" }}\nthen = [{{ deny = 204 }}]\n\
         [[listeners.rules]]\nmatch = {{ path = \"/slow\" }}\nthen = [{{ tarpit = {{}} }}]"
    ));
    // The gate rule matched every one of these requests.
    for (path, decision) in [
        ("/blocked", "decision: deny 403"),
        ("/empty", "decision: deny 204"),
        ("/slow", "decision: tarpit "),
        ("/blocked;x", "decision: deny 400"),
    ] {
        let out = explain_path(&cfg, path);
        assert!(
            out.starts_with("listener web rule 1: matched\n"),
            "{path}: {out}"
        );
        assert!(out.contains(&format!("\n{decision}")), "{path}: {out}");
        assert!(auth_lines(&out).is_empty(), "{path}: {out}");
        assert!(!out.contains("forward_auth"), "{path}: {out}");
    }
    // The same config, a request no rule refuses.
    let out = explain_path(&cfg, "/account");
    assert_eq!(
        auth_lines(&out),
        ["auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond"],
        "{out}"
    );
}

/// `validate -v` has one line per `forward_auth` action, with counts and no header name.
/// Regression caught: the line missing, a header name printed, or any change to the
/// output of plain `validate` or of a config with no `forward_auth`.
#[test]
fn validate_v_lists_forward_auth() {
    let gates = "[[listeners.rules]]\nthen = [{ forward_auth = { upstream = \"auth\", \
         uri = \"/verify\", copy_request = [\"Cookie\", \"Authorization\", \"X-Forwarded-For\"], \
         copy_response = [\"X-User\", \"X-Email\"], on_deny = \"respond\" } }]\n\
         [[sites.app.rules]]\nmatch = { path = { prefix = \"/admin\" } }\n\
         then = [{ set_header = { name = \"X-Area\", value = \"admin\" } }]\n\
         [[sites.app.rules]]\nmatch = { path = { prefix = \"/admin\" } }\n\
         then = [{ forward_auth = { upstream = \"auth\", uri = \"/check?area=admin\", \
         copy_response = [\"X-User\"], on_deny = { redirect = \"https://login.example.test/in\" }, \
         timeout = \"750ms\" } }]";
    let (_dir, cfg) = forward_auth_config(gates);
    let run = |cfg: &Path, flags: &[&str]| {
        let a = anvil()
            .arg("validate")
            .args(flags)
            .arg(cfg)
            .assert()
            .success();
        let out = a.get_output();
        (
            String::from_utf8(out.stdout.clone()).unwrap(),
            String::from_utf8(out.stderr.clone()).unwrap(),
        )
    };
    let (verbose, stderr) = run(&cfg, &["-v"]);
    let lines: Vec<&str> = verbose
        .lines()
        .filter(|l| l.starts_with("forward_auth "))
        .collect();
    assert_eq!(
        lines,
        [
            "forward_auth listener \"web\" rule 1: GET /verify on upstream \"auth\", timeout 2s, \
             copies 3 request and 2 response headers, on deny: respond",
            "forward_auth site \"app\" rule 2: GET /check?area=admin on upstream \"auth\", \
             timeout 750ms, copies 0 request and 1 response headers, on deny: redirect to \
             https://login.example.test/in",
            // 3/4 of the shorter gate's 750 ms.
            "forward_auth upstream \"auth\": connect_timeout 562ms, adaptive_limit false",
        ],
        "{verbose}"
    );
    // Counts only: no header name of either list, on either stream.
    for name in [
        "cookie",
        "authorization",
        "x-forwarded-for",
        "x-user",
        "x-email",
    ] {
        assert!(
            !verbose.to_ascii_lowercase().contains(name),
            "{name}: {verbose}"
        );
        assert!(
            !stderr.to_ascii_lowercase().contains(name),
            "{name}: {stderr}"
        );
    }

    // Plain `validate` keeps its one line.
    let (plain, _) = run(&cfg, &[]);
    assert_eq!(
        plain,
        "ok: 1 listeners, 1 sites, 2 upstreams, 0 maps (0 entries), 0 lists (0 entries)\n"
    );

    // The same config without the two actions: `validate -v` prints what it printed for
    // the config with them, less their two lines, and nothing about `forward_auth`.
    let (_dir, bare) = forward_auth_config(
        "[[sites.app.rules]]\nmatch = { path = { prefix = \"/admin\" } }\n\
         then = [{ set_header = { name = \"X-Area\", value = \"admin\" } }]",
    );
    let (without, _) = run(&bare, &["-v"]);
    assert!(!without.contains("forward_auth"), "{without}");
    let rest: Vec<&str> = verbose
        .lines()
        .filter(|l| !l.starts_with("forward_auth "))
        .collect();
    let dir_of = |p: &Path| p.parent().unwrap().to_str().unwrap().to_owned();
    // On Linux the sandbox preview grants the process's own `/proc` directory, whose
    // number differs between the two runs.
    let without_pid = |out: String| -> Vec<String> {
        out.lines()
            .map(|l| match l.split_once("/proc/") {
                Some((head, pid)) if pid.bytes().all(|b| b.is_ascii_digit()) => {
                    format!("{head}/proc/<pid>")
                }
                _ => l.to_owned(),
            })
            .collect()
    };
    assert_eq!(
        without_pid(rest.join("\n").replace(&dir_of(&cfg), "<dir>")),
        without_pid(without.trim_end().replace(&dir_of(&bare), "<dir>")),
    );
}

/// R20: a gate behind a rule that answers every request does not load, so the one
/// mis-ordering that can be proven is an error, not a warning.
#[test]
fn validate_refuses_a_gate_behind_a_match_all_terminal_rule() {
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nthen = [{{ respond = {{ status = 200, body = \"open\" }} }}]\n\
         [[listeners.rules]]\nthen = [{FA_GATE}]"
    ));
    for cmd in [
        &["validate"][..],
        &[
            "explain",
            "--listener",
            "web",
            "--host",
            "a.example.test",
            "--path",
            "/",
        ][..],
    ] {
        let a = anvil()
            .arg(cmd[0])
            .arg(&cfg)
            .args(&cmd[1..])
            .assert()
            .code(1);
        let stderr = String::from_utf8(a.get_output().stderr.clone()).unwrap();
        assert!(
            stderr.contains(
                "listener \"web\" rule 2: unreachable: rule 1 always handles every request \
                 this rule matches"
            ),
            "{stderr}"
        );
        assert!(
            a.get_output().stdout.is_empty(),
            "{:?}",
            a.get_output().stdout
        );
    }
}

/// No control character but the line ends, and no line that reads as a gate: what stderr
/// must look like whatever a config name, a path or a request value holds.
#[track_caller]
fn assert_no_forgery(text: &str) {
    assert!(
        !text.chars().any(|c| c.is_control() && c != '\n'),
        "{text:?}"
    );
    assert!(
        !text
            .lines()
            .any(|l| l.starts_with("auth:") || l.starts_with("forward_auth ")),
        "{text}"
    );
}

/// The text a forged gate line would be made of.
const FORGED: &str = "auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond";

/// [S] Regression caught: a config name or a request value holding a newline makes
/// `explain` print a line of its own, so an ungated path shows an `auth:` line; one
/// holding ESC writes to the terminal. Control characters are escaped, nothing else is.
#[test]
fn explain_escapes_control_characters() {
    // No `forward_auth` anywhere. The upstream, the site and the listener each carry a
    // newline followed by a gate line, and an ESC.
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("anvil.toml");
    std::fs::write(
        &cfg,
        format!(
            "[upstreams.\"up\\n{FORGED}\\u001b[31m\"]\nservers = [\"127.0.0.1:9\"]\n\
             [sites.\"caf\\u00e9\\n{FORGED}\\u001b[31m\"]\nupstream = \"up\\n{FORGED}\\u001b[31m\"\n\
             [[sites.\"caf\\u00e9\\n{FORGED}\\u001b[31m\".rules]]\n\
             then = [{{ set_header = {{ name = \"X-Uri\", value = \"{{uri}}\" }} }}]\n\
             [[listeners]]\nname = \"web\\n{FORGED}\\u001b[31m\"\nbind = [\"127.0.0.1:0\"]\n\
             default_site = \"caf\\u00e9\\n{FORGED}\\u001b[31m\"\n\
             [[listeners.rules]]\nmatch = {{ path = {{ prefix = \"/moved\" }} }}\n\
             then = [{{ redirect = {{ status = 302, location = \"https://b.example.test{{uri}}\" }} }}]\n"
        ),
    )
    .unwrap();
    let listener = format!("web\n{FORGED}\u{1b}[31m");
    let run = |path: &str| {
        let a = anvil()
            .arg("explain")
            .arg(&cfg)
            .args(["--listener", &listener, "--host", "a.example.test"])
            .args(["--path", path])
            .assert()
            .success();
        assert_no_forgery(&String::from_utf8(a.get_output().stderr.clone()).unwrap());
        let out = String::from_utf8(a.get_output().stdout.clone()).unwrap();
        assert_no_forgery(&out);
        out
    };
    // The query is a request value from the command line, printed through `{uri}`.
    let query = format!("q=1\n{FORGED}\u{1b}[31m");
    let esc = format!("\\n{FORGED}\\u{{1b}}[31m");

    let out = run(&format!("/account?{query}"));
    assert!(auth_lines(&out).is_empty(), "{out}");
    assert!(!out.contains('\u{1b}'), "{out:?}");
    // Everything else, a non-ASCII letter included, is printed as it is.
    assert_eq!(
        out,
        format!(
            "listener web{esc} rule 1: no match\n\
             site café{esc} rule 1: matched\n\
             decision: proxy site=café{esc} upstream=up{esc}\n\
             request: set x-uri: /account?q=1{esc}\n\
             client_ip: 203.0.113.9\n"
        )
    );

    let out = run(&format!("/moved?{query}"));
    assert!(auth_lines(&out).is_empty(), "{out}");
    assert!(!out.contains('\u{1b}'), "{out:?}");
    assert_eq!(
        out,
        format!(
            "listener web{esc} rule 1: matched\n\
             decision: redirect 302 https://b.example.test/moved?q=1{esc}\n\
             client_ip: 203.0.113.9\n"
        )
    );

    // A gated config whose auth upstream has such a name: one `auth:` line, the true one.
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nthen = [{{ forward_auth = {{ upstream = \"a\\n{FORGED}\\u001b[31m\", \
         uri = \"/check\" }} }}]\n[upstreams.\"a\\n{FORGED}\\u001b[31m\"]\nservers = [\"127.0.0.1:9\"]"
    ));
    let out = explain_path(&cfg, "/account");
    assert_eq!(
        auth_lines(&out),
        [
            format!("auth: forward_auth upstream=a{esc} uri=/check timeout=2s on_deny=respond")
                .as_str()
        ],
        "{out}"
    );
    assert!(!out.contains('\u{1b}'), "{out:?}");
}

/// [S] The same for `validate -v`: a listener, upstream, site or table name with a newline
/// adds no line starting `forward_auth `, and no ESC reaches the terminal.
#[test]
fn validate_v_escapes_control_characters_in_names() {
    let forged = "forward_auth listener \\\"web\\\" rule 9: GET /x on upstream \\\"auth\\\", \
                  timeout 2s, copies 0 request and 0 response headers, on deny: respond";
    let bad = format!("n\\n{forged}\\u001b[31m");
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("anvil.toml");
    std::fs::write(
        &cfg,
        format!(
            "[upstreams.\"{bad}\"]\nservers = [\"127.0.0.1:9\"]\n\
             [upstreams.app]\nservers = [\"127.0.0.1:9\"]\n\
             [sites.\"{bad}\"]\nupstream = \"app\"\n\
             [[sites.\"{bad}\".rules]]\nmatch = {{ path = \"/s\" }}\n\
             then = [{{ forward_auth = {{ upstream = \"{bad}\", uri = \"/verify\" }} }}]\n\
             [stick_tables.\"{bad}\"]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
             size = 1000\nexpire = \"2m\"\n\
             [[listeners]]\nname = \"{bad}\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"{bad}\"\n\
             [[listeners.rules]]\nmatch = {{ path = \"/l\" }}\n\
             then = [{{ forward_auth = {{ upstream = \"{bad}\", uri = \"/verify\" }} }}]\n"
        ),
    )
    .unwrap();
    let a = anvil()
        .args(["validate", "-v"])
        .arg(&cfg)
        .assert()
        .success();
    assert_no_forgery(&String::from_utf8(a.get_output().stderr.clone()).unwrap());
    let out = String::from_utf8(a.get_output().stdout.clone()).unwrap();
    assert!(!out.chars().any(|c| c.is_control() && c != '\n'), "{out:?}");
    let lines: Vec<&str> = out
        .lines()
        .filter(|l| l.starts_with("forward_auth "))
        .collect();
    assert_eq!(lines.len(), 3, "{out}");
    assert!(
        lines[0].starts_with("forward_auth listener \"n\\n"),
        "{out}"
    );
    assert!(lines[1].starts_with("forward_auth site \"n\\n"), "{out}");
    assert!(
        lines[2].starts_with("forward_auth upstream \"n\\n"),
        "{out}"
    );
    assert!(
        lines
            .iter()
            .all(|l| !l.contains("rule 9: GET /x on upstream \"auth\"")),
        "{out}"
    );
    assert!(out.contains("\ntable n\\nforward_auth listener "), "{out}");
}

/// Regression caught: `explain` runs with no traffic counted, so a `rate` matcher sees
/// only the request itself; a rule with one that would send a busy client around the gate
/// goes unnoticed and the path shows as gated. `explain` names the rules it judged so.
#[test]
fn explain_notes_a_rate_matcher_it_assumed_away() {
    const TABLE: &str = "[stick_tables.per_ip]\nkey = \"src_ip\"\nstore = [\"http_req_rate(1m)\"]\n\
                         size = 1000\nexpire = \"2m\"";
    const RATE: &str = "rate = { table = \"per_ip\", counter = \"http_req_rate\", above = 1 }";
    let around =
        format!("[[listeners.rules]]\nmatch = {{ {RATE} }}\nthen = [{{ site = \"app\" }}]");
    let (_dir, cfg) = forward_auth_config(&format!(
        "{around}\n[[listeners.rules]]\nthen = [{FA_GATE}]\n{TABLE}"
    ));
    assert_eq!(
        explain_path(&cfg, "/account"),
        "listener web rule 1: no match\n\
         listener web rule 2: matched\n\
         decision: proxy site=app upstream=app\n\
         note: listener web rule 1 has a rate matcher; explain evaluates it with no traffic counted, \
         so a busy client may be handled differently\n\
         auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond\n\
         client_ip: 203.0.113.9\n"
    );

    // The same config without the gate prints what it always printed: no note.
    let (_dir, cfg) = forward_auth_config(&format!("{around}\n{TABLE}"));
    assert_eq!(
        explain_path(&cfg, "/account"),
        "listener web rule 1: no match\n\
         decision: proxy site=app upstream=app\n\
         client_ip: 203.0.113.9\n"
    );

    // The request's own pending `track` counts, so a rate matcher can match here too:
    // rule 2 matches, the path is not gated, and the note is still true.
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nthen = [{{ track = \"per_ip\" }}]\n\
         [[listeners.rules]]\nmatch = {{ rate = {{ table = \"per_ip\", \
         counter = \"http_req_rate\", above = 0 }} }}\nthen = [{{ site = \"app\" }}]\n\
         [[listeners.rules]]\nthen = [{FA_GATE}]\n{TABLE}"
    ));
    let out = explain_path(&cfg, "/account");
    assert_eq!(
        out,
        "listener web rule 1: matched\n\
         listener web rule 2: matched\n\
         decision: proxy site=app upstream=app\n\
         note: listener web rule 2 has a rate matcher; explain evaluates it with no traffic \
         counted, so a busy client may be handled differently\n\
         client_ip: 203.0.113.9\n"
    );
    assert!(auth_lines(&out).is_empty(), "{out}");

    // At any depth, in listener and site rules, once per rule the walk reached, in walk
    // order. A rule the walk never reached (site rule 3, behind a rule that answers) and a
    // rule with no rate matcher draw no note.
    let (_dir, cfg) = forward_auth_config(&format!(
        "[[listeners.rules]]\nmatch = {{ not = {{ any = [{{ path = \"/x\" }}, {{ {RATE} }}] }} }}\n\
         then = [{{ set_header = {{ name = \"X-A\", value = \"1\" }} }}]\n\
         [[listeners.rules]]\nmatch = {{ path = \"/nope\" }}\nthen = [{{ deny = 403 }}]\n\
         [[sites.app.rules]]\nmatch = {{ all = [{{ {RATE} }}, {{ path = \"/account\" }}] }}\n\
         then = [{{ deny = 429 }}]\n\
         [[sites.app.rules]]\nmatch = {{ path = \"/account\" }}\n\
         then = [{FA_GATE}, {{ respond = {{ status = 200, body = \"in\" }} }}]\n\
         [[sites.app.rules]]\nmatch = {{ {RATE} }}\nthen = [{{ deny = 429 }}]\n{TABLE}"
    ));
    assert_eq!(
        explain_path(&cfg, "/account"),
        "listener web rule 1: matched\n\
         listener web rule 2: no match\n\
         site app rule 1: no match\n\
         site app rule 2: matched\n\
         decision: respond 200\n\
         note: listener web rule 1 has a rate matcher; explain evaluates it with no traffic counted, \
         so a busy client may be handled differently\n\
         note: site app rule 1 has a rate matcher; explain evaluates it with no traffic counted, \
         so a busy client may be handled differently\n\
         request: set x-a: 1\n\
         auth: forward_auth upstream=auth uri=/verify timeout=2s on_deny=respond\n\
         client_ip: 203.0.113.9\n"
    );
}

/// A TOML basic string holding `s`.
fn toml_string(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' | '\\' => {
                out.push('\\');
                out.push(c);
            }
            c if c.is_control() => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

/// What a hostile name is made of here: a line end, a forged gate line of each kind, ESC.
/// No `/`, so it is also a directory name.
const HOSTILE: &str =
    "x\nforward_auth listener \"web\" rule 9: forged\nauth: forward_auth forged\u{1b}[31m";

/// [S] Regression caught: `validate -v` printing a path raw. A list file in a directory
/// whose name holds a line end put a forged `forward_auth` line and an ESC on stdout,
/// through the sandbox preview.
#[test]
fn validate_v_escapes_paths_in_its_output() {
    let dir = tempfile::tempdir().unwrap();
    let hostile = dir.path().join(HOSTILE);
    std::fs::create_dir(&hostile).unwrap();
    std::fs::write(hostile.join("hosts.list"), "a.example.test\n").unwrap();
    let cfg = dir.path().join("anvil.toml");
    std::fs::write(
        &cfg,
        format!(
            "[upstreams.app]\nservers = [\"127.0.0.1:9\"]\n[sites.app]\nupstream = \"app\"\n\
             [lists.l]\nfile = {}\nkind = \"host\"\n\
             [[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n",
            toml_string(hostile.join("hosts.list").to_str().unwrap())
        ),
    )
    .unwrap();
    let a = anvil()
        .args(["validate", "-v"])
        .arg(&cfg)
        .assert()
        .success();
    let out = String::from_utf8(a.get_output().stdout.clone()).unwrap();
    // The path is in the output, on one line.
    assert!(out.contains("x\\nforward_auth listener "), "{out}");
    assert_no_forgery(&out);
    assert_no_forgery(&String::from_utf8(a.get_output().stderr.clone()).unwrap());
}

/// [S] Regression caught: a diagnostic or a warning on stderr printing config text raw, so
/// a name or a path with a line end adds lines of its own to what `validate`, `explain`
/// and `run` report, and an ESC reaches the terminal.
#[test]
fn diagnostics_and_warnings_escape_config_text() {
    let dir = tempfile::tempdir().unwrap();
    let cfg = dir.path().join("anvil.toml");
    let hostile = toml_string(HOSTILE);
    // Three refusals, each quoting the hostile text: an `extra_read` path, a static root
    // under a handler of that name, and a rule's handler.
    std::fs::write(
        &cfg,
        format!(
            "[global.sandbox]\nextra_read = [{}]\n\
             [handlers.static_files.{hostile}]\nroot = {}\n\
             [[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\n\
             [[listeners.rules]]\nthen = [{{ handler = {hostile} }}]\n",
            toml_string(&format!("/nonexistent/{HOSTILE}")),
            toml_string(&format!("/nonexistent/{HOSTILE}")),
        ),
    )
    .unwrap();
    let explain = ["--listener", "web", "--host", "a.test", "--path", "/"];
    for (command, rest) in [
        ("validate", &[][..]),
        ("explain", &explain[..]),
        ("run", &[][..]),
    ] {
        let a = anvil()
            .arg(command)
            .arg(&cfg)
            .args(rest)
            .timeout(std::time::Duration::from_secs(10))
            .assert()
            .code(1)
            .stdout("");
        let stderr = String::from_utf8(a.get_output().stderr.clone()).unwrap();
        assert_no_forgery(&stderr);
        // Every line is a diagnostic of its own, and the hostile text is in them.
        assert!(stderr.lines().count() >= 2, "{command}: {stderr}");
        assert!(
            stderr.lines().all(|l| l.starts_with("error: ")),
            "{command}: {stderr}"
        );
        assert!(
            stderr.contains("x\\nforward_auth listener "),
            "{command}: {stderr}"
        );
    }

    // A warning: a very broad trusted-proxy list under a hostile name. The config loads.
    std::fs::write(dir.path().join("proxies.txt"), "0.0.0.0/0\n").unwrap();
    std::fs::write(
        &cfg,
        format!(
            "[upstreams.up]\nservers = [\"127.0.0.1:9\"]\n[sites.app]\nupstream = \"up\"\n\
             [lists.{hostile}]\nfile = \"proxies.txt\"\nkind = \"cidr\"\n\
             [trusted_proxies.edge]\nlist = {hostile}\nheader = \"X-Real\"\n\
             [[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"app\"\n"
        ),
    )
    .unwrap();
    for flags in [&[][..], &["-v"][..]] {
        let a = anvil()
            .arg("validate")
            .args(flags)
            .arg(&cfg)
            .assert()
            .success();
        let stderr = String::from_utf8(a.get_output().stderr.clone()).unwrap();
        assert_no_forgery(&stderr);
        assert_eq!(stderr.lines().count(), 1, "{stderr}");
        assert!(
            stderr.starts_with("warning: trusted_proxies list \"x\\nforward_auth listener "),
            "{stderr}"
        );
        let out = String::from_utf8(a.get_output().stdout.clone()).unwrap();
        assert_no_forgery(&out);
    }

    // An ordinary diagnostic, non-ASCII letter included, is printed as it is.
    std::fs::write(
        &cfg,
        "[[listeners]]\nname = \"café\"\nbind = [\"127.0.0.1:0\"]\n\
         [[listeners.rules]]\nthen = [{ handler = \"echo\" }]\n",
    )
    .unwrap();
    let a = anvil().arg("validate").arg(&cfg).assert().code(1);
    assert_eq!(
        String::from_utf8(a.get_output().stderr.clone()).unwrap(),
        format!(
            "error: {}: listener \"caf\u{e9}\" rule 1: unknown handler \"echo\": it is not built in or \
             not configured\n",
            cfg.display()
        )
    );
}

/// A scratch tree for site log files: `conf/anvil.toml` and `parent/logs` (0750), in a
/// directory that is not hidden (a log directory may not be beneath one).
struct LogTree {
    _tmp: tempfile::TempDir,
    root: std::path::PathBuf,
    logs: std::path::PathBuf,
    config: std::path::PathBuf,
}

const LOG_LISTENER: &str =
    "[[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\ndefault_site = \"a\"\n";

fn chmod(path: &Path, mode: u32) {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
}

impl LogTree {
    fn new() -> LogTree {
        let tmp = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
        let root = std::fs::canonicalize(tmp.path()).unwrap();
        let logs = root.join("parent/logs");
        std::fs::create_dir(root.join("conf")).unwrap();
        std::fs::create_dir_all(&logs).unwrap();
        chmod(&root.join("parent"), 0o755);
        chmod(&logs, 0o750);
        let config = root.join("conf/anvil.toml");
        LogTree {
            _tmp: tmp,
            root,
            logs,
            config,
        }
    }

    /// Writes the config: `top`, then each site logging to its file, then the listener.
    fn write(&self, top: &str, sites: &[(&str, &Path)]) -> &str {
        let mut text = top.to_string();
        for (site, file) in sites {
            text.push_str(&format!(
                "[sites.{site}]\naccess_log = {{ file = {:?}, skip = [{{ path_prefix = \"/healthz\" }}] }}\n",
                file.to_str().unwrap()
            ));
        }
        text.push_str(LOG_LISTENER);
        std::fs::write(&self.config, text).unwrap();
        self.config.to_str().unwrap()
    }
}

fn stderr_of(assert: &assert_cmd::assert::Assert) -> String {
    String::from_utf8(assert.get_output().stderr.clone()).unwrap()
}

const AS_THAT_USER: &str =
    "warning: anvil run checks this as the user it runs as; validate as that user\n";

#[test]
fn validate_refuses_a_log_file_outside_one_directory() {
    let tree = LogTree::new();
    let other = tree.root.join("other");
    std::fs::create_dir(&other).unwrap();
    chmod(&other, 0o750);
    let (a, b) = (tree.logs.join("a.log"), other.join("b.log"));
    let path = tree.write("", &[("a", &a), ("b", &b)]);
    let out = anvil().args(["validate", path]).assert().code(1).stdout("");
    let why = stderr_of(&out);
    let want = format!(
        "site \"b\" access_log file {}: is in the directory {}, but site \"a\" logs to {}; \
         put every site's log file in one directory",
        b.display(),
        other.display(),
        tree.logs.display()
    );
    assert!(why.contains(&want), "{why}");
}

#[test]
fn validate_refuses_dot_dot_in_a_log_path() {
    let tree = LogTree::new();
    let file = tree.logs.join("../logs/a.log");
    let path = tree.write("", &[("a", &file)]);
    let out = anvil().args(["validate", path]).assert().code(1).stdout("");
    let why = stderr_of(&out);
    let want = format!("site \"a\" access_log file {}: ", file.display());
    assert!(why.contains(&want), "{why}");
    assert!(why.contains("`..`"), "{why}");
}

/// Plain `validate`, no `-v`: the overlap is a refusal of the config itself.
#[test]
fn validate_refuses_a_log_directory_inside_extra_read_write() {
    let tree = LogTree::new();
    let parent = tree.root.join("parent");
    let top = format!(
        "[global.sandbox]\nextra_read_write = [{:?}]\n",
        parent.to_str().unwrap()
    );
    let path = tree.write(&top, &[("a", &tree.logs.join("a.log"))]);
    let out = anvil().args(["validate", path]).assert().code(1).stdout("");
    let why = stderr_of(&out);
    let want = format!(
        "is inside [global.sandbox] extra_read_write {}",
        parent.display()
    );
    assert!(why.contains(&want), "{why}");
}

#[test]
fn validate_v_prints_the_log_directory_grant() {
    let tree = LogTree::new();
    let file = tree.logs.join("a.log");
    let path = tree.write("", &[("a", &file), ("b", &file)]);
    let out = anvil().args(["validate", "-v", path]).assert().success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    let want = format!("log {}: sites a, b; skip 2 prefixes\n", file.display());
    assert!(text.contains(&want), "{text}");
    let at = text
        .find("access log directory (create and write; no read, list, delete or rename) (1):")
        .unwrap_or_else(|| panic!("{text}"));
    let entry = text[at..].lines().nth(1).unwrap();
    assert!(
        entry.trim_start().starts_with("directory") && entry.ends_with(tree.logs.to_str().unwrap()),
        "{entry}"
    );
    // Without `-v` neither is printed.
    let out = anvil().args(["validate", path]).assert().success();
    let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
    assert!(!text.contains("log "), "{text}");
    // Nothing was made: `validate` only looks.
    assert!(!file.exists());
}

#[test]
fn validate_warns_about_a_group_writable_log_directory() {
    let tree = LogTree::new();
    chmod(&tree.logs, 0o770);
    let path = tree.write("", &[("a", &tree.logs.join("a.log"))]);
    let out = anvil().args(["validate", path]).assert().success();
    let why = stderr_of(&out);
    let want = format!(
        "warning: log directory {} is writable by group or others: chmod it to 0750",
        tree.logs.display()
    );
    assert!(why.contains(&want), "{why}");
    // Said once, after the lines it is about.
    assert_eq!(why.matches(AS_THAT_USER).count(), 1, "{why}");
    assert!(
        why.find(&want).unwrap() < why.find(AS_THAT_USER).unwrap(),
        "{why}"
    );
    assert!(!tree.logs.join("a.log").exists());
}

/// A group-writable directory above is a warning, and `anvil run` on the same tree starts.
#[test]
fn validate_warns_about_a_group_writable_ancestor() {
    use std::io::{BufRead, BufReader};
    let tree = LogTree::new();
    let parent = tree.root.join("parent");
    chmod(&parent, 0o775);
    let file = tree.logs.join("a.log");
    let path = tree.write("", &[("a", &file)]);
    let warning = format!(
        "access log directory: {} is writable by its group",
        parent.display()
    );
    let out = anvil().args(["validate", path]).assert().success();
    let why = stderr_of(&out);
    assert!(why.contains(&format!("warning: {warning}")), "{why}");
    assert!(!file.exists());

    let mut run = std::process::Command::new(assert_cmd::cargo::cargo_bin("anvil"))
        .args(["run", path])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = run.stderr.take().unwrap();
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let mut seen = Vec::new();
    let serving = loop {
        match rx.recv_timeout(std::time::Duration::from_secs(20)) {
            Ok(line) => {
                let listening = line.starts_with("anvil: listener");
                seen.push(line);
                if listening {
                    break true;
                }
            }
            Err(_) => break false,
        }
    };
    let _ = run.kill();
    let _ = run.wait();
    assert!(serving, "{seen:?}");
    assert!(seen.iter().any(|l| l.contains(&warning)), "{seen:?}");
    assert!(file.exists());
}

/// A user who cannot search the log directory is told that the file was not looked at,
/// and the config is still valid.
#[test]
fn validate_warns_about_a_log_file_it_cannot_look_at() {
    if nix::unistd::geteuid().is_root() {
        return; // root searches every directory
    }
    let tree = LogTree::new();
    let file = tree.logs.join("a.log");
    std::fs::write(&file, "").unwrap();
    let path = tree.write("", &[("a", &file)]);
    chmod(&tree.logs, 0o600);
    let out = anvil().args(["validate", path]).assert();
    chmod(&tree.logs, 0o750);
    let out = out.success();
    let why = stderr_of(&out);
    let want = format!("warning: log file {} cannot be looked at (", file.display());
    assert!(why.contains(&want), "{why}");
    assert!(why.contains(AS_THAT_USER), "{why}");
}

/// A config with nothing wrong draws no line about logs.
#[test]
fn validate_says_nothing_about_good_log_files() {
    let tree = LogTree::new();
    let path = tree.write("", &[("a", &tree.logs.join("a.log"))]);
    let out = anvil().args(["validate", path]).assert().success();
    let why = stderr_of(&out);
    let base = tree.root.to_str().unwrap();
    assert!(
        !why.contains(base) && !why.contains("validate as that user"),
        "{why}"
    );
}

#[test]
fn explain_names_the_log_file() {
    let tree = LogTree::new();
    let file = tree.logs.join("a.log");
    let path = tree.write("", &[("a", &file)]);
    let explain = |request: &str| {
        let out = anvil()
            .args(["explain", path, "--listener", "web", "--host", "a.test"])
            .args(["--path", request])
            .assert()
            .success();
        String::from_utf8(out.get_output().stdout.clone()).unwrap()
    };
    let want = format!(
        "access log: {}; not written when {} (path_prefix \"/healthz\")\n",
        file.display(),
        anvil_policy::SKIP_WHEN
    );
    let text = explain("/healthz");
    assert!(text.contains(&want), "{text}");
    let text = explain("/");
    assert!(
        text.contains(&format!("access log: {}\n", file.display())),
        "{text}"
    );
}

/// Every config example in the operator docs' section on log files loads: its directory is
/// swapped for a real one, and a listener is added.
#[test]
fn the_log_file_examples_in_running_md_validate() {
    let doc = std::fs::read_to_string(concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../docs/running.md"
    ))
    .unwrap();
    let section = doc
        .split_once("\n## Per-site access log files\n")
        .expect("the section")
        .1;
    let section = section.split_once("\n## ").map_or(section, |(s, _)| s);
    let examples: Vec<&str> = section
        .split("\n```toml\n")
        .skip(1)
        .map(|rest| rest.split_once("\n```").expect("a closed block").0)
        .collect();
    assert!(!examples.is_empty());
    for example in examples {
        let tree = LogTree::new();
        let text = format!(
            "{}\n[[listeners]]\nname = \"web\"\nbind = [\"127.0.0.1:0\"]\n",
            example.replace("/var/log/anvil", tree.logs.to_str().unwrap())
        );
        std::fs::write(&tree.config, text).unwrap();
        let out = anvil()
            .args(["validate", "-v", tree.config.to_str().unwrap()])
            .assert()
            .success();
        let why = stderr_of(&out);
        assert!(!why.contains("validate as that user"), "{example}: {why}");
        let text = String::from_utf8(out.get_output().stdout.clone()).unwrap();
        assert!(text.contains("\nlog "), "{example}: {text}");
    }
}
