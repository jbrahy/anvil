//! `anvil-log-sample` end to end, plus the shared sample format it writes. Every log line here
//! is synthetic and uses example hosts.

use std::collections::BTreeMap;
use std::process::{Command, Stdio};

use anvil_migrate::sample::{self, MAX_SAMPLE_LINE, Request, SampleReader};

/// A default `option httplog` line up to and including the queue counters.
const HEAD: &str = "Feb  6 12:14:14 localhost haproxy[14389]: 192.0.2.10:33317 \
    [06/Feb/2009:12:14:14.655] http-in~ static/srv1 10/0/30/69/109 200 2750 - - ---- 1/1/1/1/0 0/0";

/// A line with the given brace blocks (empty, or like `{a|b} {c}`) and request line.
fn line(captures: &str, request: &str) -> String {
    if captures.is_empty() {
        format!("{HEAD} \"{request}\"")
    } else {
        format!("{HEAD} {captures} \"{request}\"")
    }
}

/// An HTTP/2 style line, which carries its Host in the request line.
fn h2(path: &str) -> String {
    line("", &format!("GET https://www.example.com{path} HTTP/2.0"))
}

struct Output {
    ok: bool,
    stdout: String,
    stderr: String,
}

impl Output {
    fn requests(&self) -> Vec<Request> {
        SampleReader::new(self.stdout.as_bytes())
            .map(|r| r.expect("the tool writes only readable lines"))
            .collect()
    }

    /// The number on the `label: N` line of stderr.
    #[track_caller]
    fn count(&self, label: &str) -> u64 {
        let prefix = format!("{label}: ");
        self.stderr
            .lines()
            .find_map(|l| l.trim().strip_prefix(&prefix))
            .unwrap_or_else(|| panic!("no {label:?} count in {}", self.stderr))
            .parse()
            .unwrap()
    }
}

fn tool() -> Command {
    Command::new(env!("CARGO_BIN_EXE_anvil-log-sample"))
}

fn run_bytes(log: &[u8], args: &[&str]) -> Output {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("access.log");
    std::fs::write(&path, log).unwrap();
    let out = tool().arg(&path).args(args).output().unwrap();
    Output {
        ok: out.status.success(),
        stdout: String::from_utf8(out.stdout).unwrap(),
        stderr: String::from_utf8(out.stderr).unwrap(),
    }
}

fn run(lines: &[String], args: &[&str]) -> Output {
    let mut log = lines.join("\n");
    log.push('\n');
    run_bytes(log.as_bytes(), args)
}

fn request(method: &str, host: &str, path: &str) -> Request {
    Request {
        method: method.into(),
        path: path.into(),
        host: host.into(),
        headers: BTreeMap::new(),
    }
}

/// Asserts that `bad` is skipped and counted while the good line after it still comes out.
#[track_caller]
fn assert_skipped(bad: &str, args: &[&str]) {
    let mut all = vec!["--count", "10"];
    all.extend_from_slice(args);
    let out = run(&[bad.to_owned(), h2("/good")], &all);
    assert!(out.ok, "{bad:?}: {}", out.stderr);
    assert_eq!(
        out.requests(),
        [request("GET", "www.example.com", "/good")],
        "{bad:?}"
    );
    assert_eq!(out.count("skipped"), 1, "{bad:?}: {}", out.stderr);
}

#[test]
fn parses_default_httplog_format() {
    let lines = [
        line("{www.example.com}", "GET /index.html?a=1&b=%20 HTTP/1.1"),
        // No syslog prefix, an IPv6 client, no milliseconds, aborted timers, CRLF.
        "2001:db8::1:40000 [06/Feb/2009:12:14:14] fe be/<NOSRV> -1/-1/-1/-1/+5 -1 +0 a=b c=d \
         SD-- 1/1/0/0/+3 0/0 {api.example.com:8443} \"HEAD / HTTP/1.0\"\r"
            .to_owned(),
        h2("/h2?x=y"),
        line("", "OPTIONS http://[2001:db8::2]:8080 HTTP/2.0"),
        line("", "GET https://other.example.com?q=1 HTTP/3.0"),
    ];
    let out = run(
        &lines,
        &[
            "--count",
            "10",
            "--host-capture",
            "1",
            "--request-captures-only",
        ],
    );
    assert!(out.ok, "{}", out.stderr);
    assert_eq!(
        out.requests(),
        [
            request("GET", "www.example.com", "/index.html?a=1&b=%20"),
            request("HEAD", "api.example.com:8443", "/"),
            request("GET", "www.example.com", "/h2?x=y"),
            request("OPTIONS", "[2001:db8::2]:8080", "/"),
            request("GET", "other.example.com", "/?q=1"),
        ],
        "{}",
        out.stderr
    );
    assert_eq!(out.count("skipped"), 0);
}

/// Regression: dropping the version, byte, escape or Host mismatch check emits a guessed or
/// damaged request.
#[test]
fn unparseable_line_skipped_and_counted() {
    let args = ["--host-capture", "1", "--request-captures-only"];
    let good = "GET /x HTTP/1.1";
    let host = "{www.example.com}";
    let cases = [
        String::new(),
        "not a log line".to_owned(),
        // Truncated: no closing quote.
        format!("{HEAD} {host} \"GET /x HTT"),
        // The URI was cut by HAProxy: closing quote present, no whole version.
        line(host, "GET /very/long/pa"),
        line(host, "GET /x HTTP/1."),
        line(host, "<BADREQ>"),
        line(host, "CONNECT www.example.com:443 HTTP/1.1"),
        line(host, "CONNECT /x HTTP/1.1"),
        line(host, "OPTIONS * HTTP/1.1"),
        line(host, "GET x HTTP/1.1"),
        line(host, "GET ftp://www.example.com/x HTTP/1.1"),
        line("", "GET https://user@www.example.com/x HTTP/2.0"),
        line("", "GET https:///x HTTP/2.0"),
        line(host, "GET  /x HTTP/1.1"),
        line(host, "GET /x HTTP/1.1 extra"),
        line(host, "G(T /x HTTP/1.1"),
        // Escapes that are malformed or do not decode to something sendable.
        line(host, "GET /a#2 HTTP/1.1"),
        line(host, "GET /a#zz HTTP/1.1"),
        line(host, "GET /a#+1 HTTP/1.1"),
        line(host, "GET /a#0D HTTP/1.1"),
        line(host, "GET /a#C3#A9 HTTP/1.1"),
        line(host, "GET /a#23 HTTP/1.1"),
        line(host, "GET /a#20b HTTP/1.1"),
        line("{www.example#0A.com}", good),
        line("{www.example#.com}", good),
        line("{www.example.com|bad#}", good),
        // Hosts that are not hosts.
        line("{}", good),
        line("{bad host}", good),
        line("{www.example.com/x}", good),
        line("{a} {b} {c}", good),
        // The request line names one host and the capture another.
        line(host, "GET https://other.example.com/x HTTP/2.0"),
        // Control characters.
        line(host, "GET /x\u{1} HTTP/1.1"),
        line(host, "GET /x\t HTTP/1.1"),
        // Raw bytes HAProxy would have escaped, in fields the request does not use.
        line("{www.example.com|a\u{1}b}", good),
        line(host, good).replace(" - - ", " \u{1b}[2J - "),
        line(host, good).replace("localhost", "caf\u{e9}"),
        // Trailing fields after the request line (not httplog), and a stray quote.
        format!("{} 0/0/0/0/0", line(host, good)),
        line(host, "GET /a\"b HTTP/1.1"),
        // Custom formats that lack or change the fixed fields.
        format!("192.0.2.10:1 {host} \"{good}\""),
        line(host, good).replace("10/0/30/69/109", "10/0/30"),
        line(host, good).replace(" 200 ", " abc "),
        line(host, good).replace("[06/Feb/2009:12:14:14.655]", "[yesterday]"),
        line(host, good).replace("192.0.2.10:33317", "192.0.2.10"),
        line(host, good).replace(" ---- ", " -- "),
        line(host, good).replace(" 0/0 {", " 0 {"),
    ];
    for bad in &cases {
        assert_skipped(bad, &args);
    }
}

/// Regression: an unbounded line read, or failing on bad bytes, lets one line exhaust memory
/// or end the run.
#[test]
fn invalid_utf8_and_overlong_lines_are_counted_not_fatal() {
    let mut log = format!("{HEAD} \"GET /").into_bytes();
    log.extend_from_slice(b"\xff\xfe HTTP/1.1\"\n");
    log.extend_from_slice(h2(&format!("/{}", "a".repeat(2 * MAX_SAMPLE_LINE))).as_bytes());
    log.push(b'\n');
    // A final line without a newline is still read.
    log.extend_from_slice(h2("/good").as_bytes());
    let out = run_bytes(&log, &["--count", "10"]);
    assert!(out.ok, "{}", out.stderr);
    assert_eq!(out.requests(), [request("GET", "www.example.com", "/good")]);
    assert_eq!(out.count("read"), 3);
    assert_eq!(out.count("skipped"), 2);
    assert_eq!(out.count("skipped (line too long)"), 1);
}

#[test]
fn host_is_never_taken_from_a_capture_without_the_flag() {
    // Regression: defaulting --host-capture to a position makes this emit a request.
    let lines = [line("{www.example.com}", "GET /x HTTP/1.1")];
    for args in [
        &["--count", "10"][..],
        &[
            "--count",
            "10",
            "--request-captures-only",
            "--user-agent-capture",
            "1",
        ],
    ] {
        let out = run(&lines, args);
        assert!(out.ok, "{}", out.stderr);
        assert_eq!(out.stdout, "", "{}", out.stderr);
        assert_eq!(out.count("skipped"), 1);
    }
}

#[test]
fn host_capture_selects_the_declared_position_of_the_request_block() {
    // Two blocks: the first is the request block.
    let lines = [line(
        "{curl/8.0|www.example.com} {server|response.example.com}",
        "GET /x HTTP/1.1",
    )];
    let out = run(&lines, &["--count", "10", "--host-capture", "2"]);
    assert_eq!(
        out.requests(),
        [request("GET", "www.example.com", "/x")],
        "{}",
        out.stderr
    );
    assert_skipped(&lines[0], &["--host-capture", "3"]);
}

/// Regression: treating a lone block as the request block takes the Host (and replayed
/// User-Agent) from a response header.
#[test]
fn a_single_brace_block_is_ambiguous_unless_declared() {
    let single = line("{www.example.com}", "GET /x HTTP/1.1");
    assert_skipped(&single, &["--host-capture", "1"]);
    assert_skipped(
        &line("{curl/8.0}", "GET https://www.example.com/x HTTP/2.0"),
        &["--user-agent-capture", "1"],
    );
    let out = run(
        &[single],
        &[
            "--count",
            "1",
            "--host-capture",
            "1",
            "--request-captures-only",
        ],
    );
    assert_eq!(out.requests(), [request("GET", "www.example.com", "/x")]);
}

#[test]
fn user_agent_capture_fills_the_header_and_decodes_escapes() {
    let lines = [
        line(
            "{www.example.com|Agent/1.0 (a#7Cb #7Bc#7D #22d#22 #23)} {}",
            "GET /a#22b#7B HTTP/1.1",
        ),
        // An absent header is logged empty: the request is kept without it.
        line("{www.example.com|} {}", "GET /none HTTP/1.1"),
        // No captures at all on this frontend.
        h2("/h2"),
    ];
    let out = run(
        &lines,
        &[
            "--count",
            "10",
            "--host-capture",
            "1",
            "--user-agent-capture",
            "2",
        ],
    );
    let got = out.requests();
    assert_eq!(got.len(), 3, "{}", out.stderr);
    assert_eq!(got[0].path, "/a\"b{");
    assert_eq!(
        got[0].headers,
        BTreeMap::from([(
            "User-Agent".to_owned(),
            "Agent/1.0 (a|b {c} \"d\" #)".to_owned()
        )])
    );
    assert!(got[1].headers.is_empty());
    assert!(got[2].headers.is_empty());
    assert_skipped(
        &line("{www.example.com|a#0Ab} {}", "GET /x HTTP/1.1"),
        &["--host-capture", "1", "--user-agent-capture", "2"],
    );
    // Without the flag the second capture is never replayed.
    let out = run(&lines, &["--count", "1", "--host-capture", "1"]);
    assert!(out.requests()[0].headers.is_empty());
}

/// Regression: ignoring the length replays a cut Host as if it were the real one.
#[test]
fn host_capture_len_skips_possibly_truncated_hosts() {
    // "www.example.co" is 14 bytes: with `len 14` it may be a cut "www.example.com".
    let cut = line("{www.example.co} {}", "GET /x HTTP/1.1");
    assert_skipped(&cut, &["--host-capture", "1", "--host-capture-len", "14"]);
    let out = run(
        &[cut],
        &[
            "--count",
            "1",
            "--host-capture",
            "1",
            "--host-capture-len",
            "15",
        ],
    );
    assert_eq!(out.requests().len(), 1, "{}", out.stderr);
}

/// Regression: dropping the method filter replays writes against a live server.
#[test]
fn only_safe_methods_are_sampled_unless_all_methods_is_passed() {
    let methods = ["POST", "PUT", "PATCH", "DELETE", "PURGE"];
    let mut lines: Vec<String> = methods
        .iter()
        .map(|m| line("", &format!("{m} https://www.example.com/x HTTP/2.0")))
        .collect();
    lines.push(h2("/good"));
    let out = run(&lines, &["--count", "10"]);
    assert_eq!(out.requests(), [request("GET", "www.example.com", "/good")]);
    assert_eq!(out.count("skipped (method not GET, HEAD or OPTIONS)"), 5);
    assert_eq!(out.count("skipped"), 0);
    let out = run(&lines, &["--count", "10", "--all-methods"]);
    assert_eq!(out.requests().len(), 6, "{}", out.stderr);
}

#[test]
fn count_caps_output_lines() {
    let lines: Vec<String> = (0..20).map(|i| h2(&format!("/{i}"))).collect();
    let out = run(&lines, &["--count", "3"]);
    assert!(out.ok);
    let paths: Vec<String> = out.requests().into_iter().map(|r| r.path).collect();
    assert_eq!(paths, ["/0", "/1", "/2"]);
    assert_eq!(out.count("emitted"), 3);
    assert_eq!(out.count("read"), 3);
}

#[test]
fn sample_rate_is_reproducible_with_seeded_rng() {
    let lines: Vec<String> = (0..1000).map(|i| h2(&format!("/{i}"))).collect();
    let sample = |extra: &[&str]| {
        let mut args = vec!["--count", "1000", "--sample-rate", "0.5"];
        args.extend_from_slice(extra);
        let out = run(&lines, &args);
        assert!(out.ok, "{}", out.stderr);
        assert_eq!(
            out.count("emitted") + out.count("not sampled"),
            1000,
            "{}",
            out.stderr
        );
        out.stdout
    };
    let default = sample(&[]);
    assert_eq!(default, sample(&[]));
    let kept = default.lines().count();
    assert!((400..600).contains(&kept), "{kept}");
    let seven = sample(&["--seed", "7"]);
    assert_eq!(seven, sample(&["--seed", "7"]));
    assert_ne!(default, seven);
    let all = run(&lines, &["--count", "1000", "--sample-rate", "1"]);
    assert_eq!(all.requests().len(), 1000);
}

/// Regression: an unbounded --count, or a rate check that lets NaN through.
#[test]
fn bad_arguments_are_rejected() {
    let lines = [h2("/x")];
    let cases: &[&[&str]] = &[
        &[],
        &["--count", "0"],
        &["--count", "1000001"],
        &["--count=-1"],
        &["--count", "1", "--sample-rate", "0"],
        &["--count", "1", "--sample-rate=-0.5"],
        &["--count", "1", "--sample-rate", "1.01"],
        &["--count", "1", "--sample-rate", "NaN"],
        &["--count", "1", "--sample-rate", "inf"],
        &["--count", "1", "--host-capture", "0"],
        &["--count", "1", "--user-agent-capture", "0"],
        &["--count", "1", "--host-capture-len", "5"],
        &["--count", "1", "--request-captures-only", "--bogus"],
    ];
    for args in cases {
        let out = run(&lines, args);
        assert!(!out.ok, "{args:?} was accepted");
        assert_eq!(out.stdout, "", "{args:?}");
        assert!(out.stderr.contains("error"), "{args:?}: {}", out.stderr);
    }
    assert!(run(&lines, &["--count", "1000000"]).ok);
}

/// Regression: echoing a skipped line, an emitted request or the log's path on stderr leaks
/// query strings (which carry tokens) into terminals and job logs.
#[test]
fn stderr_carries_only_counts() {
    const MARK: &str = "s3cretmarker";
    let lines = [
        line(
            &format!("{{{MARK}.example.com|{MARK}}} {{}}"),
            &format!("GET /{MARK}?t={MARK} HTTP/1.1"),
        ),
        line(
            &format!("{{{MARK} bad}} {{}}"),
            &format!("GET /{MARK} HTTP/1.1"),
        ),
        line("", &format!("POST https://{MARK}.example.com/ HTTP/2.0")),
        format!("garbage {MARK}"),
    ];
    let out = run(
        &lines,
        &[
            "--count",
            "10",
            "--host-capture",
            "1",
            "--user-agent-capture",
            "2",
        ],
    );
    assert!(out.ok);
    assert!(out.stdout.contains(MARK));
    assert_eq!(out.count("emitted"), 1);
    assert_eq!(out.count("skipped"), 2);
    assert!(!out.stderr.contains(MARK), "{}", out.stderr);

    // IO errors name neither the file nor its content. One path cannot be opened, the other
    // (a directory) cannot be read.
    let dir = tempfile::tempdir().unwrap();
    let missing = dir.path().join(MARK);
    let unreadable = dir.path().join(format!("{MARK}-dir"));
    std::fs::create_dir(&unreadable).unwrap();
    for path in [missing, unreadable] {
        let out = tool().arg(path).args(["--count", "1"]).output().unwrap();
        assert!(!out.status.success());
        let stderr = String::from_utf8(out.stderr).unwrap();
        assert!(stderr.contains("error"), "{stderr}");
        assert!(!stderr.contains(MARK), "{stderr}");
    }
}

#[test]
fn closed_stdout_is_an_error_not_a_panic() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("access.log");
    let lines: String = (0..5000).map(|i| h2(&format!("/{i}")) + "\n").collect();
    std::fs::write(&path, lines).unwrap();
    let mut child = tool()
        .arg(&path)
        .args(["--count", "5000"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(child.stdout.take());
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(1));
    let stderr = String::from_utf8(out.stderr).unwrap();
    assert!(stderr.contains("cannot write output"), "{stderr}");
}

/// Regression: the help stops warning that the output holds query strings.
#[test]
fn help_says_the_sample_is_sensitive() {
    let out = tool().arg("--help").output().unwrap();
    let help = String::from_utf8(out.stdout).unwrap();
    assert!(help.contains("SENSITIVE"), "{help}");
    assert!(help.contains("query string"), "{help}");
    assert!(help.contains("truncate"), "{help}");
}

#[test]
fn sample_format_is_line_delimited_json_with_documented_fields() {
    let lines = [
        line("{www.example.com|curl/8.0} {}", "GET /a?b=\\c HTTP/1.1"),
        h2("/b"),
    ];
    let out = run(
        &lines,
        &[
            "--count",
            "10",
            "--host-capture",
            "1",
            "--user-agent-capture",
            "2",
        ],
    );
    assert_eq!(
        out.stdout,
        concat!(
            r#"{"method":"GET","path":"/a?b=\\c","host":"www.example.com","headers":{"User-Agent":"curl/8.0"}}"#,
            "\n",
            r#"{"method":"GET","path":"/b","host":"www.example.com","headers":{}}"#,
            "\n",
        )
    );
    let mut written = Vec::new();
    for r in out.requests() {
        sample::write_request(&mut written, &r).unwrap();
    }
    assert_eq!(written, out.stdout.as_bytes());
}

fn read_one(line: &str) -> Result<Request, String> {
    SampleReader::new(line.as_bytes())
        .next()
        .expect("one line")
        .map_err(|e| e.to_string())
}

/// Regression: removing `deny_unknown_fields` (or adding a body field, or allowing framing
/// headers) lets a request body travel through the sample.
#[test]
fn no_request_body_field_exists_in_the_format() {
    let value = serde_json::to_value(request("GET", "www.example.com", "/")).unwrap();
    let mut keys: Vec<&str> = value
        .as_object()
        .unwrap()
        .keys()
        .map(String::as_str)
        .collect();
    keys.sort_unstable();
    assert_eq!(keys, ["headers", "host", "method", "path"]);

    let good = r#"{"method":"GET","path":"/","host":"www.example.com","headers":{}}"#;
    assert!(read_one(good).is_ok());
    for extra in ["body", "Body", "s3cretmarker"] {
        let bad = good.replace("\"headers\"", &format!("\"{extra}\":\"x\",\"headers\""));
        let err = read_one(&bad).unwrap_err();
        assert!(err.contains("line 1"), "{err}");
        assert!(!err.contains("s3cretmarker"), "{err}");
    }
    // Headers that frame a body are refused too, on read and on write.
    for name in ["Content-Length", "transfer-encoding", "Expect"] {
        let bad = good.replace("{}", &format!("{{\"{name}\":\"5\"}}"));
        assert!(read_one(&bad).is_err(), "{name}");
        let mut r = request("GET", "www.example.com", "/");
        r.headers.insert(name.to_owned(), "5".to_owned());
        let mut written = Vec::new();
        assert!(sample::write_request(&mut written, &r).is_err());
        assert!(written.is_empty());
    }
}

/// Regression: the derived struct also reads a JSON array of the four values, a second
/// form of the format that names no field.
#[test]
fn a_sample_line_must_be_an_object() {
    for bad in [
        r#"["GET","/","www.example.com",{}]"#,
        r#"  ["GET","/s3cretmarker","www.example.com",{}]"#,
        "\t\r[\"GET\",\"/\",\"www.example.com\",{}]",
    ] {
        let err = read_one(bad).unwrap_err();
        assert!(err.contains("not a request object"), "{err}");
        assert!(!err.contains("s3cretmarker"), "{err}");
    }
    let good = r#" {"method":"GET","path":"/","host":"www.example.com","headers":{}}"#;
    assert!(read_one(good).is_ok());
}

/// Regression: skipping a check on read (refused headers, CR LF, duplicate keys) lets an
/// edited sample inject or override headers.
#[test]
fn reader_validates_every_field_and_reports_no_content() {
    let good = r#"{"method":"GET","path":"/","host":"www.example.com","headers":{"X-A":"1"}}"#;
    assert!(read_one(good).is_ok());
    let cases = [
        good.replace("GET", "G T"),
        good.replace("GET", ""),
        good.replace("GET", "CONNECT"),
        good.replace("\"/\"", "\"s3cretmarker\""),
        good.replace("\"/\"", "\"/a b\""),
        good.replace("\"/\"", "\"/a#b\""),
        good.replace("\"/\"", "\"/a\\r\\nX: y\""),
        good.replace("www.example.com", "s3cretmarker bad"),
        good.replace("X-A", "X A"),
        good.replace("X-A", ""),
        good.replace("X-A", "Host"),
        good.replace("X-A", "Connection"),
        good.replace("\"1\"", "\"1\\r\\n\""),
        good.replace("\"1\"", "1"),
        good.replace("\"X-A\":\"1\"", "\"X-A\":\"1\",\"x-a\":\"2\""),
        good.replace("\"X-A\":\"1\"", "\"X-A\":\"1\",\"X-A\":\"2\""),
        good.replace(",\"headers\":{\"X-A\":\"1\"}", ""),
        "s3cretmarker".to_owned(),
        "\n".to_owned(),
        good.replace("\"/\"", &format!("\"/{}\"", "a".repeat(MAX_SAMPLE_LINE))),
    ];
    for bad in &cases {
        let err = read_one(bad).unwrap_err();
        assert!(!err.contains("s3cretmarker"), "{err}");
    }
    // A bad line does not stop the reader, and line numbers keep counting.
    let two = format!("nope\n{good}\nnope\n");
    let got: Vec<_> = SampleReader::new(two.as_bytes()).collect();
    assert_eq!(got.len(), 3);
    assert!(got[1].is_ok());
    assert_eq!(got[2].as_ref().unwrap_err().line, 3);
}
