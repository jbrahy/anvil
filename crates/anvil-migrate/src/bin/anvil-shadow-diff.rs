//! `anvil-shadow-diff`: replays a request sample against a baseline and a candidate server
//! and reports where their responses differ.

use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;
use std::time::Duration;

use anvil_migrate::diff::{self, BaseUrl, Options};
use clap::Parser;
use clap::builder::RangedU64ValueParser;
use clap::error::{ContextKind, ErrorKind};
use http::HeaderName;

/// Exit status for bad arguments, an unreadable sample and any other failure of the run.
const FATAL: u8 = 2;

/// Replay a request sample against two servers and report where their responses differ.
///
/// Sends only GET and HEAD requests (other sampled methods are skipped and counted), over
/// HTTP/1.1 only, with no body, to the --baseline and --candidate servers and nowhere else.
/// Redirects are not followed. For each request the baseline is asked first, then the
/// candidate (not asked if the baseline failed). Status, Location and the compared headers
/// are compared; response bodies are never read.
///
/// At most --concurrency requests are in flight at once. That bounds requests in flight, not
/// requests per second: start low against a server that carries live traffic.
///
/// With an https base URL, the TLS server name (SNI) and certificate verification use the
/// Host name of each sampled request, without its port, not the host of the base URL: a
/// loopback base URL verifies the real name. Verification is on for both sides unless
/// --insecure-candidate turns it off for the candidate.
///
/// Output shows method, Host and path without the query. Location is compared in full and
/// printed without user information, query and fragment. Compared header values are printed,
/// except those of Authorization, Cookie, Proxy-Authorization, Set-Cookie, Link and Refresh:
/// name a header with --compare-header only if its values may appear in the report.
///
/// Exit status: 0 when at least one request was compared, all compared requests matched and
/// none failed; 1 for any mismatch or error, or when nothing was compared; 2 for bad
/// arguments, an unreadable sample or a report that cannot be written. Skipped lines do not
/// change the status.
#[derive(Parser)]
#[command(name = "anvil-shadow-diff", version)]
struct Args {
    /// The request sample, as written by anvil-log-sample. At most 1000000 lines are used.
    sample: PathBuf,

    /// The server in use now: http://host[:port] or https://host[:port].
    #[arg(long, value_name = "URL")]
    baseline: String,

    /// The server to compare with it, in the same form.
    #[arg(long, value_name = "URL")]
    candidate: String,

    /// Requests in flight at once (1 to 64).
    #[arg(long, value_name = "N", default_value_t = diff::DEFAULT_CONCURRENCY as u64,
          value_parser = RangedU64ValueParser::<u64>::new().range(1..=diff::MAX_CONCURRENCY as u64))]
    concurrency: u64,

    /// Limit for one request to one server, connect to response head (1s to 60s, as 5s or
    /// 1500ms).
    #[arg(long, value_name = "T", default_value = "5s", value_parser = limit)]
    timeout: Duration,

    /// Accept any certificate from the candidate. The baseline is still verified.
    #[arg(long)]
    insecure_candidate: bool,

    /// Also compare this response header (Content-Type is always compared). Its values are
    /// printed. Repeatable.
    #[arg(long, value_name = "NAME")]
    compare_header: Vec<String>,

    /// Also replay this sampled request header (User-Agent is always replayed). Credentials,
    /// Host, framing and connection headers are refused. Repeatable.
    #[arg(long, value_name = "NAME")]
    replay_header: Vec<String>,

    /// Also report every request that matched.
    #[arg(long)]
    verbose: bool,
}

fn limit(s: &str) -> Result<Duration, &'static str> {
    const WRONG: &str = "expected 1s to 60s, written as 5s or 1500ms";
    let (number, unit) = match s.strip_suffix("ms") {
        Some(number) => (number, 1),
        None => (s.strip_suffix('s').ok_or(WRONG)?, 1000),
    };
    let millis = number.parse::<u64>().ok().and_then(|n| n.checked_mul(unit));
    millis
        .filter(|ms| (1000..=60_000).contains(ms))
        .map(Duration::from_millis)
        .ok_or(WRONG)
}

/// Header names from the command line. A refused one is not repeated: it may hold a value.
fn names(flag: &str, given: &[String]) -> Result<Vec<HeaderName>, String> {
    given
        .iter()
        .map(|name| {
            HeaderName::from_bytes(name.as_bytes())
                .map_err(|_| format!("{flag} takes a header name"))
        })
        .collect()
}

fn options(args: &Args) -> Result<Options, String> {
    let url = |flag: &str, url: &str| {
        BaseUrl::parse(url).ok_or_else(|| {
            format!(
                "{flag} must be http://host[:port] or https://host[:port], \
                 with no user information, path, query or fragment"
            )
        })
    };
    let replay = names("--replay-header", &args.replay_header)?;
    if !replay.iter().all(diff::replayable) {
        return Err(
            "--replay-header refuses Authorization, Cookie, Set-Cookie, Host, Expect, \
             Proxy- headers and framing or connection headers"
                .to_owned(),
        );
    }
    Ok(Options {
        baseline: url("--baseline", &args.baseline)?,
        candidate: url("--candidate", &args.candidate)?,
        concurrency: args.concurrency as usize,
        timeout: args.timeout,
        insecure_candidate: args.insecure_candidate,
        replay,
        compare: names("--compare-header", &args.compare_header)?,
        verbose: args.verbose,
        max_lines: diff::MAX_LINES,
    })
}

/// Reports a command line error without any argument value, as one may be a URL holding a
/// password. Help and version are printed as usual.
fn usage(e: clap::Error) -> ExitCode {
    if !e.use_stderr() {
        let _ = e.print();
        return ExitCode::SUCCESS;
    }
    let what = match e.kind() {
        // Here the named argument is the flag's own definition, not something typed.
        ErrorKind::ValueValidation | ErrorKind::InvalidValue | ErrorKind::ArgumentConflict => {
            match e.get(ContextKind::InvalidArg) {
                Some(flag) => format!("invalid or repeated value for {flag}"),
                None => "invalid value".to_owned(),
            }
        }
        ErrorKind::MissingRequiredArgument => "a required argument is missing".to_owned(),
        ErrorKind::UnknownArgument => "unknown argument".to_owned(),
        _ => "invalid arguments".to_owned(),
    };
    let _ = writeln!(io::stderr(), "error: {what}; run with --help");
    ExitCode::from(FATAL)
}

fn execute(args: &Args) -> Result<bool, String> {
    let options = options(args)?;
    let unreadable = |e: io::Error| format!("cannot read the sample: {}", e.kind());
    // Checked before opening: opening a pipe would block.
    if !std::fs::metadata(&args.sample)
        .map_err(unreadable)?
        .is_file()
    {
        return Err("cannot read the sample: not a regular file".to_owned());
    }
    let sample = BufReader::new(File::open(&args.sample).map_err(unreadable)?);
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|e| format!("cannot start: {}", e.kind()))?;
    let report = runtime
        .block_on(diff::run(&options, sample, &mut io::stdout().lock()))
        .map_err(|e| e.to_string())?;
    Ok(report.clean())
}

fn main() -> ExitCode {
    let args = match Args::try_parse() {
        Ok(args) => args,
        Err(e) => return usage(e),
    };
    match execute(&args) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(message) => {
            let _ = writeln!(io::stderr(), "error: {message}");
            ExitCode::from(FATAL)
        }
    }
}
