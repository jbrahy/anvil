//! `anvil-log-sample`: turns a HAProxy `httplog` access log into a request sample.
//!
//! The line shape is HAProxy's default HTTP log format, after any syslog prefix:
//! `%ci:%cp [%tr] %ft %b/%s %TR/%Tw/%Tc/%Tr/%Ta %ST %B %CC %CS %tsc %ac/%fc/%bc/%sc/%rc
//! %sq/%bq %hr %hs %{+Q}r`. `%hr` and `%hs` are each logged only when the frontend captures
//! request or response headers.

use std::collections::BTreeMap;
use std::fs::File;
use std::io::{self, BufReader, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use anvil_migrate::sample::{self, LineRead, Request, WriteError};
use clap::Parser;
use clap::builder::RangedU64ValueParser;

/// HAProxy caps a log message at 65535 bytes; this leaves room for any syslog prefix.
const MAX_LOG_LINE: usize = 128 * 1024;
const DEFAULT_SEED: u64 = 1;
const SAFE_METHODS: [&str; 3] = ["GET", "HEAD", "OPTIONS"];

/// Extract a request sample from a HAProxy httplog access log.
///
/// Writes one JSON request per line (method, path, host, headers) to standard output, and only
/// counts to standard error. A line that cannot be read exactly is skipped and counted, never
/// guessed at. Reading stops once --count requests are written.
///
/// The output is SENSITIVE: each path keeps its query string, which can carry tokens and
/// personal data. Redirect it to a file only you can read (for example after `umask 077`) and
/// delete it when the shadow run is done.
///
/// The default httplog line has no Host. It is taken from an absolute request URI (as HTTP/2
/// requests are logged), or from the captured request header named with --host-capture. HAProxy
/// cuts a captured value at the `len` of its `capture request header` line and does not mark the
/// cut: make `len` long enough to never truncate, or pass it as --host-capture-len. All
/// frontends in the log must declare their captures in the same order.
#[derive(Parser)]
#[command(name = "anvil-log-sample", version)]
struct Args {
    /// The access log to read.
    log: PathBuf,

    /// Stop after writing this many requests (1 to 1000000).
    #[arg(long, value_parser = RangedU64ValueParser::<u64>::new().range(1..=1_000_000))]
    count: u64,

    /// Keep each usable line with this probability, above 0 and at most 1.
    #[arg(long, value_name = "R", default_value = "1", value_parser = rate)]
    sample_rate: f64,

    /// Seed for --sample-rate: the same log, rate and seed give the same sample.
    #[arg(long, default_value_t = DEFAULT_SEED)]
    seed: u64,

    /// Position (from 1) of the Host header in the captured request headers.
    #[arg(long, value_name = "N", value_parser = position())]
    host_capture: Option<usize>,

    /// The `len` of the Host capture: skip a captured Host that long, as it may be cut short.
    #[arg(long, value_name = "LEN", requires = "host_capture", value_parser = position())]
    host_capture_len: Option<usize>,

    /// Position (from 1) of the User-Agent header in the captured request headers.
    #[arg(long, value_name = "N", value_parser = position())]
    user_agent_capture: Option<usize>,

    /// The log has no captured response headers, so a lone {...} block holds request headers.
    /// Without this a lone block is ambiguous and a line needing it is skipped.
    #[arg(long)]
    request_captures_only: bool,

    /// Also sample methods other than GET, HEAD and OPTIONS. Replaying them can change data.
    #[arg(long)]
    all_methods: bool,
}

fn position() -> RangedU64ValueParser<usize> {
    RangedU64ValueParser::new().range(1..)
}

fn rate(s: &str) -> Result<f64, &'static str> {
    // NaN fails both comparisons.
    s.parse()
        .ok()
        .filter(|&r: &f64| r > 0.0 && r <= 1.0)
        .ok_or("expected a number above 0 and at most 1")
}

#[derive(Default)]
struct Counts {
    read: u64,
    emitted: u64,
    not_sampled: u64,
    unsafe_method: u64,
    /// Unusable lines, by a fixed reason that never quotes the line.
    skipped: BTreeMap<&'static str, u64>,
}

impl Counts {
    fn report(&self, out: &mut impl Write) -> io::Result<()> {
        writeln!(out, "read: {}", self.read)?;
        writeln!(out, "emitted: {}", self.emitted)?;
        writeln!(out, "not sampled: {}", self.not_sampled)?;
        writeln!(
            out,
            "skipped (method not GET, HEAD or OPTIONS): {}",
            self.unsafe_method
        )?;
        writeln!(out, "skipped: {}", self.skipped.values().sum::<u64>())?;
        for (reason, n) in &self.skipped {
            writeln!(out, "  skipped ({reason}): {n}")?;
        }
        Ok(())
    }
}

fn main() -> ExitCode {
    let args = Args::parse();
    let mut counts = Counts::default();
    let result = run(&args, &mut counts);
    // Writes to standard error are best effort: there is nowhere else to report their failure.
    let mut err = io::stderr().lock();
    let _ = counts.report(&mut err);
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(message) => {
            let _ = writeln!(err, "error: {message}");
            ExitCode::FAILURE
        }
    }
}

/// The error text names the failed step and the IO error kind only, never a path or a line.
fn run(args: &Args, counts: &mut Counts) -> Result<(), String> {
    let file = File::open(&args.log).map_err(|e| format!("cannot open the log: {}", e.kind()))?;
    let mut input = BufReader::new(file);
    let mut out = io::BufWriter::new(io::stdout().lock());
    let cannot_write = |kind: io::ErrorKind| format!("cannot write output: {kind}");
    let mut rng = fastrand::Rng::with_seed(args.seed);
    let mut line = Vec::new();
    while counts.emitted < args.count {
        let read = sample::read_bounded_line(&mut input, &mut line, MAX_LOG_LINE)
            .map_err(|e| format!("cannot read the log: {}", e.kind()))?;
        if read == LineRead::Eof {
            break;
        }
        counts.read += 1;
        let parsed = match read {
            LineRead::TooLong => Err("line too long"),
            _ => parse_line(&line, args),
        };
        let request = match parsed {
            Ok(request) => request,
            Err(reason) => {
                *counts.skipped.entry(reason).or_default() += 1;
                continue;
            }
        };
        if !args.all_methods && !SAFE_METHODS.contains(&request.method.as_str()) {
            counts.unsafe_method += 1;
        } else if rng.f64() >= args.sample_rate {
            counts.not_sampled += 1;
        } else {
            match sample::write_request(&mut out, &request) {
                Ok(()) => counts.emitted += 1,
                Err(WriteError::Io(e)) => return Err(cannot_write(e.kind())),
                Err(_) => *counts.skipped.entry("request too long").or_default() += 1,
            }
        }
    }
    out.flush().map_err(|e| cannot_write(e.kind()))
}

/// The captured header blocks of one line, as logged between the braces.
enum RequestBlock<'a> {
    None,
    Known(&'a str),
    /// One block, which could hold request or response headers.
    Ambiguous,
}

impl RequestBlock<'_> {
    /// The decoded value at `position` (from 1). `None` when no position was asked for or the
    /// line has no captures.
    fn capture(&self, position: Option<usize>) -> Result<Option<String>, &'static str> {
        match (position, self) {
            (None, _) | (_, Self::None) => Ok(None),
            (_, Self::Ambiguous) => Err("one capture block, request or response unknown"),
            (Some(n), Self::Known(block)) => {
                let field = block
                    .split('|')
                    .nth(n - 1)
                    .ok_or("capture position beyond the request block")?;
                decode(field).map(Some)
            }
        }
    }
}

fn parse_line(line: &[u8], args: &Args) -> Result<Request, &'static str> {
    let line = line.trim_ascii_end();
    // HAProxy escapes every other byte, so this is damage or another format.
    if !line.iter().all(|b| (0x20..=0x7e).contains(b)) {
        return Err("control or non-ASCII byte");
    }
    let line = std::str::from_utf8(line).map_err(|_| "control or non-ASCII byte")?;
    // The request line is last, quoted, and the only quoted field.
    let (head, request) = line
        .strip_suffix('"')
        .and_then(|l| l.split_once('"'))
        .filter(|(_, request)| !request.contains('"'))
        .ok_or("no single quoted request line at the end")?;
    let (head, blocks) = split_captures(head).ok_or("not the httplog format")?;
    if !has_httplog_fields(head) {
        return Err("not the httplog format");
    }
    // An escape cut or damaged anywhere in the captures makes the line suspect.
    if !blocks.iter().all(|b| escapes_ok(b)) {
        return Err("bad escape");
    }
    let block = match blocks[..] {
        [] => RequestBlock::None,
        [request, _] => RequestBlock::Known(request),
        [only] if args.request_captures_only => RequestBlock::Known(only),
        _ => RequestBlock::Ambiguous,
    };

    let mut parts = request.split(' ');
    let (Some(method), Some(target), Some(version), None) =
        (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err("bad or truncated request line");
    };
    // A URI that HAProxy cut at tune.http.logurilen has lost its version.
    if !["HTTP/1.0", "HTTP/1.1", "HTTP/2.0", "HTTP/3.0"].contains(&version) {
        return Err("bad or truncated request line");
    }
    let method = decode(method)?;
    if !sample::valid_method(&method) {
        return Err("method is invalid or CONNECT");
    }
    let target = decode(target)?;
    let (authority, path) = split_target(&target).ok_or("target is not a path or http URI")?;

    let host = match authority {
        Some(authority) => {
            // The URI names the host. A capture that says otherwise leaves it in doubt.
            if !matches!(block, RequestBlock::Ambiguous)
                && let Some(captured) = block.capture(args.host_capture)?
                && !captured.is_empty()
                && !captured.eq_ignore_ascii_case(authority)
            {
                return Err("captured Host differs from the request URI");
            }
            authority.to_owned()
        }
        None => {
            let captured = block
                .capture(args.host_capture)?
                .filter(|h| !h.is_empty())
                .ok_or("no Host")?;
            if args
                .host_capture_len
                .is_some_and(|len| captured.len() >= len)
            {
                return Err("captured Host may be truncated");
            }
            captured
        }
    };
    let mut headers = BTreeMap::new();
    if let Some(agent) = block.capture(args.user_agent_capture)?
        && !agent.is_empty()
    {
        headers.insert("User-Agent".to_owned(), agent);
    }
    let request = Request {
        method,
        path,
        host,
        headers,
    };
    request.validate().map_err(|e| match e {
        sample::Invalid::Host => "invalid Host",
        sample::Invalid::Path => "invalid path",
        _ => "invalid request",
    })?;
    Ok(request)
}

/// Takes up to two `{...}` blocks off the end of the text before the request line, returned in
/// logged order. Braces and bars inside a value are escaped, so literal ones delimit.
fn split_captures(head: &str) -> Option<(&str, Vec<&str>)> {
    let mut head = head.strip_suffix(' ')?;
    let mut blocks = Vec::new();
    while blocks.len() < 2
        && let Some(open) = head.strip_suffix('}')
    {
        let (rest, block) = open.rsplit_once('{')?;
        if block.contains('}') {
            return None;
        }
        head = rest.strip_suffix(' ')?;
        blocks.insert(0, block);
    }
    Some((head, blocks))
}

/// Checks the twelve fields from the client address to the queue counters. Whatever precedes
/// them is a syslog prefix and is ignored.
fn has_httplog_fields(head: &str) -> bool {
    let mut fields: Vec<&str> = head.rsplit(' ').take(12).collect();
    fields.reverse();
    let [
        client,
        date,
        frontend,
        server,
        timers,
        status,
        bytes,
        request_cookie,
        response_cookie,
        termination,
        connections,
        queues,
    ] = fields[..]
    else {
        return false;
    };
    client
        .rsplit_once(':')
        .is_some_and(|(ip, port)| !ip.is_empty() && is_digits(port))
        && is_date(date)
        && !frontend.is_empty()
        && server.contains('/')
        && is_counters(timers, 5)
        && (status == "-1" || (status.len() == 3 && is_digits(status)))
        && is_counters(bytes, 1)
        && !request_cookie.is_empty()
        && !response_cookie.is_empty()
        && termination.len() == 4
        && is_counters(connections, 5)
        && is_counters(queues, 2)
}

fn is_digits(s: &str) -> bool {
    !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
}

/// `n` slash-separated numbers, each with an optional sign.
fn is_counters(s: &str, n: usize) -> bool {
    s.split('/').count() == n
        && s.split('/')
            .all(|v| is_digits(v.strip_prefix(['+', '-']).unwrap_or(v)))
}

/// `[06/Feb/2009:12:14:14.655]`, with or without the milliseconds.
fn is_date(s: &str) -> bool {
    let Some(date) = s.strip_prefix('[').and_then(|s| s.strip_suffix(']')) else {
        return false;
    };
    let shape: String = date
        .chars()
        .map(|c| match c {
            '0'..='9' => '0',
            'a'..='z' | 'A'..='Z' => 'a',
            other => other,
        })
        .collect();
    shape == "00/aaa/0000:00:00:00" || shape == "00/aaa/0000:00:00:00.000"
}

/// The authority (for an absolute `http` or `https` URI) and the origin-form path.
fn split_target(target: &str) -> Option<(Option<&str>, String)> {
    if target.starts_with('/') {
        return Some((None, target.to_owned()));
    }
    let (scheme, rest) = target.split_once("://")?;
    if !scheme.eq_ignore_ascii_case("http") && !scheme.eq_ignore_ascii_case("https") {
        return None;
    }
    let end = rest.find(['/', '?']).unwrap_or(rest.len());
    let (authority, path) = rest.split_at(end);
    let slash = if path.starts_with('/') { "" } else { "/" };
    Some((Some(authority), format!("{slash}{path}")))
}

/// Whether every `#` starts a two-digit hexadecimal escape.
fn escapes_ok(s: &str) -> bool {
    s.split('#')
        .skip(1)
        .all(|after| matches!(after.as_bytes(), [a, b, ..] if a.is_ascii_hexdigit() && b.is_ascii_hexdigit()))
}

/// Undoes HAProxy's `#XX` escapes. A byte outside printable ASCII is refused: a sample cannot
/// carry it exactly.
fn decode(s: &str) -> Result<String, &'static str> {
    if !escapes_ok(s) {
        return Err("bad escape");
    }
    let mut parts = s.split('#');
    let mut out = parts.next().unwrap_or_default().to_owned();
    for part in parts {
        let (hex, rest) = part.split_at_checked(2).ok_or("bad escape")?;
        let byte = u8::from_str_radix(hex, 16).map_err(|_| "bad escape")?;
        if !(0x20..=0x7e).contains(&byte) {
            return Err("escaped control or non-ASCII byte");
        }
        out.push(char::from(byte));
        out.push_str(rest);
    }
    Ok(out)
}
