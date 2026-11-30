//! The request sample: line-delimited JSON, one [`Request`] per line, with exactly the fields
//! `method`, `path` (origin-form, query included), `host` and `headers`. There is no body field,
//! and unknown fields are refused, so a body cannot travel through the format.
//!
//! A sample holds query strings and header values from real traffic: treat it as sensitive.
//! No error here repeats anything read from a line.

use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::io::{self, BufRead, Write};

use anvil_policy::Host;
use serde::de::{Deserializer, Error as _, MapAccess, Visitor};
use serde::{Deserialize, Serialize};

/// The longest sample line read or written, newline excluded.
pub const MAX_SAMPLE_LINE: usize = 512 * 1024;
const MAX_METHOD: usize = 32;
const MAX_HEADERS: usize = 64;

/// Headers the format refuses: Host has its own field, and the rest frame a body or belong to
/// one connection.
const REFUSED_HEADERS: [&str; 10] = [
    "host",
    "content-length",
    "transfer-encoding",
    "expect",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
];

/// One request to replay.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Request {
    pub method: String,
    pub path: String,
    pub host: String,
    #[serde(deserialize_with = "unique_keys")]
    pub headers: BTreeMap<String, String>,
}

/// A query and header values can be secrets or personal data: `Debug` shows neither.
impl fmt::Debug for Request {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let path = &self.path[..self.path.find('?').unwrap_or(self.path.len())];
        let headers: Vec<&String> = self.headers.keys().collect();
        f.debug_struct("Request")
            .field("method", &self.method)
            .field("host", &self.host)
            .field("path", &path)
            .field("headers", &headers)
            .finish_non_exhaustive()
    }
}

/// Which part of a [`Request`] cannot be sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Invalid {
    #[error("invalid method")]
    Method,
    #[error("invalid path")]
    Path,
    #[error("invalid host")]
    Host,
    #[error("too many headers")]
    TooManyHeaders,
    #[error("invalid header name")]
    HeaderName,
    #[error("header not allowed in a sample")]
    RefusedHeader,
    #[error("duplicate header name")]
    DuplicateHeader,
    #[error("invalid header value")]
    HeaderValue,
}

impl Request {
    /// Syntax checks only. A path that a proxy may refuse (dot segments, `//`) is kept, because
    /// a difference in how two servers answer it is what a shadow run looks for.
    pub fn validate(&self) -> Result<(), Invalid> {
        if !valid_method(&self.method) {
            return Err(Invalid::Method);
        }
        if !valid_path(&self.path) {
            return Err(Invalid::Path);
        }
        if !valid_host(&self.host) {
            return Err(Invalid::Host);
        }
        if self.headers.len() > MAX_HEADERS {
            return Err(Invalid::TooManyHeaders);
        }
        let mut seen = HashSet::new();
        for (name, value) in &self.headers {
            if !is_token(name) {
                return Err(Invalid::HeaderName);
            }
            let lower = name.to_ascii_lowercase();
            if REFUSED_HEADERS.contains(&lower.as_str()) {
                return Err(Invalid::RefusedHeader);
            }
            if !seen.insert(lower) {
                return Err(Invalid::DuplicateHeader);
            }
            if !valid_header_value(value) {
                return Err(Invalid::HeaderValue);
            }
        }
        Ok(())
    }
}

/// An HTTP token of at most 32 bytes, other than `CONNECT`.
pub fn valid_method(method: &str) -> bool {
    method.len() <= MAX_METHOD && is_token(method) && !method.eq_ignore_ascii_case("CONNECT")
}

/// Origin-form: starts with `/`, visible ASCII only, no `#`. A path may start with `//`, so
/// append it to a base URL as text; resolving it as a relative reference would change the host.
pub fn valid_path(path: &str) -> bool {
    path.starts_with('/') && path.bytes().all(|b| b.is_ascii_graphic() && b != b'#')
}

/// A host name or bracketed IPv6 address with an optional port.
pub fn valid_host(host: &str) -> bool {
    Host::parse(host).is_ok()
}

/// Printable ASCII, space included.
pub fn valid_header_value(value: &str) -> bool {
    value.bytes().all(|b| (0x20..=0x7e).contains(&b))
}

fn is_token(s: &str) -> bool {
    !s.is_empty()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b))
}

/// A JSON object that repeats a key is refused instead of keeping the last value.
fn unique_keys<'de, D: Deserializer<'de>>(d: D) -> Result<BTreeMap<String, String>, D::Error> {
    struct Unique;
    impl<'de> Visitor<'de> for Unique {
        type Value = BTreeMap<String, String>;

        fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            f.write_str("an object of header names to values")
        }

        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
            let mut out = BTreeMap::new();
            while let Some((name, value)) = map.next_entry::<String, String>()? {
                if out.insert(name, value).is_some() {
                    return Err(A::Error::custom("duplicate header name"));
                }
            }
            Ok(out)
        }
    }
    d.deserialize_map(Unique)
}

/// Why a [`Request`] was not written.
#[derive(Debug, thiserror::Error)]
pub enum WriteError {
    #[error(transparent)]
    Invalid(#[from] Invalid),
    #[error("request is too long for one sample line")]
    TooLong,
    #[error("cannot write: {}", .0.kind())]
    Io(#[from] io::Error),
}

/// Writes one sample line. Nothing is written when the request is refused.
pub fn write_request<W: Write>(out: &mut W, request: &Request) -> Result<(), WriteError> {
    request.validate()?;
    let mut line = serde_json::to_vec(request).map_err(io::Error::from)?;
    if line.len() > MAX_SAMPLE_LINE {
        return Err(WriteError::TooLong);
    }
    line.push(b'\n');
    out.write_all(&line)?;
    Ok(())
}

/// What [`read_bounded_line`] found.
#[derive(Debug, PartialEq, Eq)]
pub enum LineRead {
    Eof,
    Line,
    /// Longer than the limit. The whole line was consumed and the buffer is empty.
    TooLong,
}

/// Reads the next line into `buf`, without its `\n`, never holding more than `max` bytes of it.
/// A last line without a newline counts as a line.
pub fn read_bounded_line<R: BufRead>(
    input: &mut R,
    buf: &mut Vec<u8>,
    max: usize,
) -> io::Result<LineRead> {
    buf.clear();
    let (mut any, mut too_long) = (false, false);
    loop {
        let chunk = match input.fill_buf() {
            Ok(chunk) => chunk,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if chunk.is_empty() {
            break;
        }
        any = true;
        let newline = chunk.iter().position(|&b| b == b'\n');
        let take = newline.unwrap_or(chunk.len());
        if !too_long {
            if take > max - buf.len() {
                too_long = true;
                buf.clear();
            } else {
                buf.extend_from_slice(&chunk[..take]);
            }
        }
        input.consume(take + usize::from(newline.is_some()));
        if newline.is_some() {
            break;
        }
    }
    Ok(match (any, too_long) {
        (false, _) => LineRead::Eof,
        (true, false) => LineRead::Line,
        (true, true) => LineRead::TooLong,
    })
}

/// Why a sample line could not be read.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum SampleErrorKind {
    #[error("cannot read: {0}")]
    Io(io::ErrorKind),
    #[error("line is too long")]
    TooLong,
    #[error("not a request object with exactly the fields method, path, host and headers")]
    Format,
    #[error(transparent)]
    Invalid(Invalid),
}

/// A refused sample line, numbered from 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("sample line {line}: {kind}")]
pub struct SampleError {
    pub line: u64,
    pub kind: SampleErrorKind,
}

/// Reads a sample line by line. Every line must be a valid request (an empty line is not one).
/// Reading goes on after a refused line and stops after an IO error.
pub struct SampleReader<R> {
    input: R,
    buf: Vec<u8>,
    line: u64,
    done: bool,
}

impl<R: BufRead> SampleReader<R> {
    pub fn new(input: R) -> Self {
        Self {
            input,
            buf: Vec::new(),
            line: 0,
            done: false,
        }
    }
}

impl<R: BufRead> Iterator for SampleReader<R> {
    type Item = Result<Request, SampleError>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.done {
            return None;
        }
        let read = read_bounded_line(&mut self.input, &mut self.buf, MAX_SAMPLE_LINE);
        self.line += 1;
        let result = match read {
            Ok(LineRead::Eof) => {
                self.done = true;
                return None;
            }
            Ok(LineRead::Line) => parse(&self.buf),
            Ok(LineRead::TooLong) => Err(SampleErrorKind::TooLong),
            Err(e) => {
                self.done = true;
                Err(SampleErrorKind::Io(e.kind()))
            }
        };
        let line = self.line;
        Some(result.map_err(|kind| SampleError { line, kind }))
    }
}

fn parse(line: &[u8]) -> Result<Request, SampleErrorKind> {
    // The derived struct would also read an array of the values.
    if line.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return Err(SampleErrorKind::Format);
    }
    // The serde error is dropped: it can quote field names and values from the line.
    let request: Request = serde_json::from_slice(line).map_err(|_| SampleErrorKind::Format)?;
    request.validate().map_err(SampleErrorKind::Invalid)?;
    Ok(request)
}
