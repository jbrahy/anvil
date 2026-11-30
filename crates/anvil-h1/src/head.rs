//! Request head parsing. anvil owns this instead of hyper's HTTP/1 server so
//! that CL+TE, bare LF and duplicate Content-Length are rejected, not tolerated.

use anvil_message::{Reject, ValidRequest, header_value_ok, validate_request};
use http::header::{CONNECTION, CONTENT_LENGTH, TRANSFER_ENCODING};
use http::{HeaderMap, HeaderName, HeaderValue, Method, StatusCode, Version};

/// Limits applied while reading a request head.
#[derive(Debug, Clone, Copy)]
pub struct HeadLimits {
    pub max_header_bytes: usize,
    /// Most header fields a head may carry; more is 431 "too many headers". An
    /// `http::HeaderMap` holds at most 24,576 fields, so a head with more is refused the
    /// same way whatever this is set to.
    pub max_headers: usize,
    pub max_body: u64,
}

impl Default for HeadLimits {
    fn default() -> Self {
        Self {
            max_header_bytes: 16384,
            max_headers: 100,
            max_body: 10_485_760,
        }
    }
}

/// How the request body is delimited.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum BodyFraming {
    None,
    Length(u64),
    Chunked,
}

/// A fully validated request head.
#[derive(Debug)]
pub struct RequestHead {
    pub method: Method,
    pub version: Version,
    pub headers: HeaderMap,
    pub valid: ValidRequest,
    pub framing: BodyFraming,
    pub expect_continue: bool,
    pub keep_alive: bool,
}

#[derive(Debug)]
pub enum HeadError {
    /// No complete head yet and the size limit is not reached.
    Incomplete,
    Reject(Reject),
}

fn rej(status: StatusCode, reason: &'static str) -> HeadError {
    HeadError::Reject(Reject { status, reason })
}

/// More fields than `max_headers`, or than an `http::HeaderMap` holds.
fn too_many_headers() -> HeadError {
    rej(
        StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
        "too many headers",
    )
}

fn bad(reason: &'static str) -> HeadError {
    rej(StatusCode::BAD_REQUEST, reason)
}

/// The end of the first CRLFCRLF that starts at or after `from`.
fn find_head_end(buf: &[u8], from: usize) -> Option<usize> {
    buf[from..]
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .map(|i| from + i + 4)
}

/// Any LF without a preceding CR, or CR without a following LF, at index `from` or
/// later (the bytes before `from` are still looked at to decide). A CR that is the last
/// byte received is not yet decidable and waits for more data.
fn bad_line_ending(region: &[u8], from: usize) -> bool {
    region.iter().enumerate().skip(from).any(|(i, &b)| match b {
        b'\n' => i == 0 || region[i - 1] != b'\r',
        b'\r' => region.get(i + 1).is_some_and(|&n| n != b'\n'),
        _ => false,
    })
}

fn trim_ows(b: &[u8]) -> &[u8] {
    let is_ows = |c: &u8| *c == b' ' || *c == b'\t';
    let start = b.iter().position(|c| !is_ows(c)).unwrap_or(b.len());
    let end = b.iter().rposition(|c| !is_ows(c)).map_or(start, |i| i + 1);
    &b[start..end]
}

/// The version token of the request line at the start of `buf`, when the line is complete
/// and the token is `HTTP/1.0` or `HTTP/1.1`. For logging a head that was rejected before
/// it was parsed far enough to know its version; never used to decide anything.
pub fn request_line_version(buf: &[u8]) -> Option<Version> {
    let line_end = buf.iter().position(|&b| b == b'\r' || b == b'\n')?;
    let token = buf[..line_end].rsplit(|&b| b == b' ').next()?;
    match token {
        b"HTTP/1.0" => Some(Version::HTTP_10),
        b"HTTP/1.1" => Some(Version::HTTP_11),
        _ => None,
    }
}

/// Parses one request head from the start of `buf`. On success the `usize` is
/// the number of bytes the head used.
pub fn parse_head(buf: &[u8], limits: &HeadLimits) -> Result<(RequestHead, usize), HeadError> {
    HeadScan::new().parse(buf, limits)
}

/// A parse answer: the head and the bytes it used.
type Parsed = Result<(RequestHead, usize), HeadError>;

/// Feeds `data` to one incremental scan as the reads a connection would see: the buffer
/// ends at each offset in `cuts` (those outside `1..data.len()`, or not above the one
/// before, are skipped), then at `data.len()`. Stops at the first answer that is not
/// `Incomplete`. Returns each buffer length with its answer. Every answer equals what
/// `parse_head` gives for the same bytes. For tests and the fuzz target: the scan itself is
/// not public, as reusing one on unrelated bytes would skip checks.
///
/// ```compile_fail
/// // The incremental scan cannot be reached from outside the crate.
/// let _ = anvil_h1::HeadScan::new();
/// ```
#[doc(hidden)]
pub fn parse_head_in_pieces(
    data: &[u8],
    cuts: &[usize],
    limits: &HeadLimits,
) -> Vec<(usize, Parsed)> {
    let mut scan = HeadScan::new();
    let mut out = Vec::new();
    let mut last = 0;
    let cuts = cuts.iter().copied().filter(|&c| c > 0 && c < data.len());
    for end in cuts.chain(std::iter::once(data.len())) {
        if end < data.len() && end <= last {
            continue;
        }
        last = end;
        let r = scan.parse(&data[..end], limits);
        let done = !matches!(r, Err(HeadError::Incomplete));
        out.push((end, r));
        if done {
            break;
        }
    }
    out
}

/// `parse_head` for a buffer that grows between calls, as a head arriving over several
/// reads does. Each call looks for the end of the head (and for bare CR or LF) only in the
/// bytes that are new since the last call, plus the three bytes before them, so feeding a
/// head in any number of pieces costs work linear in its size. The full parse runs once,
/// when the end of the head is found.
///
/// Between answers, every call must see the buffer of the previous call with bytes
/// appended (nothing consumed or changed). Under that rule each call returns exactly what
/// `parse_head` returns for the same buffer. Any answer other than `Incomplete` starts the
/// scan over. Crate-private: a scan reused on unrelated bytes skips checks, so it stays
/// next to the buffer it reads.
#[derive(Debug, Default)]
pub(crate) struct HeadScan {
    /// `buf[..scanned]` holds no CRLFCRLF and no bare CR or LF, except that its last byte
    /// may be a CR whose next byte was not there yet.
    scanned: usize,
    /// Buffer bytes examined over all calls.
    examined: u64,
}

impl HeadScan {
    pub(crate) fn new() -> Self {
        Self::default()
    }

    /// How many buffer bytes the scans so far have examined.
    pub(crate) fn examined(&self) -> u64 {
        self.examined
    }

    /// See the type: the result of `parse_head(buf, limits)`.
    pub(crate) fn parse(
        &mut self,
        buf: &[u8],
        limits: &HeadLimits,
    ) -> Result<(RequestHead, usize), HeadError> {
        let r = self.scan(buf, limits);
        if !matches!(r, Err(HeadError::Incomplete)) {
            self.scanned = 0;
        }
        r
    }

    fn scan(&mut self, buf: &[u8], limits: &HeadLimits) -> Result<(RequestHead, usize), HeadError> {
        if buf.starts_with(b"\r\n") {
            return Err(bad("blank line before request line"));
        }
        // A shorter buffer breaks the rule; scanning it all is still correct.
        let scanned = if self.scanned <= buf.len() {
            self.scanned
        } else {
            0
        };
        // A terminator not wholly in the scanned bytes starts at most three bytes back.
        let find_from = scanned.saturating_sub(3);
        // Only the scanned bytes' last one, a CR, can have been undecided.
        let check_from = scanned.saturating_sub(1);
        self.examined += (buf.len() - find_from) as u64;
        let end = find_head_end(buf, find_from);
        if bad_line_ending(&buf[..end.unwrap_or(buf.len())], check_from) {
            return Err(bad("bare CR or LF"));
        }
        let too_large = || {
            rej(
                StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                "head too large",
            )
        };
        let end = match end {
            Some(e) if e > limits.max_header_bytes => return Err(too_large()),
            Some(e) => e,
            None if buf.len() >= limits.max_header_bytes => return Err(too_large()),
            None => {
                self.scanned = buf.len();
                return Err(HeadError::Incomplete);
            }
        };
        parse_complete(buf, end, limits)
    }
}

/// The full parse of a head that ends at `end` (just past its CRLFCRLF), already checked
/// for bare CR or LF and for size.
fn parse_complete(
    buf: &[u8],
    end: usize,
    limits: &HeadLimits,
) -> Result<(RequestHead, usize), HeadError> {
    let mut storage = vec![httparse::EMPTY_HEADER; limits.max_headers];
    let mut parsed = httparse::Request::new(&mut storage);
    match parsed.parse(&buf[..end]) {
        Ok(httparse::Status::Complete(n)) if n == end => {}
        Ok(_) => return Err(bad("malformed request head")),
        Err(httparse::Error::TooManyHeaders) => {
            return Err(too_many_headers());
        }
        Err(httparse::Error::Version) => {
            return Err(rej(
                StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "unsupported http version",
            ));
        }
        Err(_) => return Err(bad("malformed request head")),
    }

    let version = match parsed.version {
        Some(0) => Version::HTTP_10,
        Some(1) => Version::HTTP_11,
        _ => {
            return Err(rej(
                StatusCode::HTTP_VERSION_NOT_SUPPORTED,
                "unsupported http version",
            ));
        }
    };
    let method = Method::from_bytes(parsed.method.unwrap_or("").as_bytes())
        .map_err(|_| bad("invalid method"))?;
    let target = parsed.path.unwrap_or("");

    let mut headers =
        HeaderMap::try_with_capacity(parsed.headers.len()).map_err(|_| too_many_headers())?;
    for h in parsed.headers.iter() {
        let name =
            HeaderName::from_bytes(h.name.as_bytes()).map_err(|_| bad("invalid header name"))?;
        if !header_value_ok(h.value) {
            return Err(bad("invalid header value"));
        }
        let value = HeaderValue::from_bytes(h.value).map_err(|_| bad("invalid header value"))?;
        // Unreachable once try_with_capacity has succeeded (it sized the map for every
        // field); kept as a guard so a change there cannot bring the panic back.
        headers
            .try_append(name, value)
            .map_err(|_| too_many_headers())?;
    }

    let valid = validate_request(&method, target, &headers).map_err(HeadError::Reject)?;
    let framing = framing(version, &headers, limits)?;
    let expect_continue = expect(version, &headers)?;
    let keep_alive = version == Version::HTTP_11
        && !headers.get_all(CONNECTION).iter().any(|v| {
            v.as_bytes()
                .split(|&b| b == b',')
                .any(|t| trim_ows(t).eq_ignore_ascii_case(b"close"))
        });

    Ok((
        RequestHead {
            method,
            version,
            headers,
            valid,
            framing,
            expect_continue,
            keep_alive,
        },
        end,
    ))
}

fn framing(
    version: Version,
    headers: &HeaderMap,
    limits: &HeadLimits,
) -> Result<BodyFraming, HeadError> {
    let te_count = headers.get_all(TRANSFER_ENCODING).iter().count();
    let cl_count = headers.get_all(CONTENT_LENGTH).iter().count();
    if te_count > 0 {
        if version == Version::HTTP_10 {
            return Err(bad("transfer-encoding on http/1.0"));
        }
        if te_count > 1 {
            return Err(bad("duplicate transfer-encoding"));
        }
        if cl_count > 0 {
            return Err(bad("content-length with transfer-encoding"));
        }
        let value = headers[TRANSFER_ENCODING].as_bytes();
        if trim_ows(value).eq_ignore_ascii_case(b"chunked") {
            return Ok(BodyFraming::Chunked);
        }
        return Err(rej(
            StatusCode::NOT_IMPLEMENTED,
            "unsupported transfer-encoding",
        ));
    }
    match cl_count {
        0 => Ok(BodyFraming::None),
        1 => {
            let digits = trim_ows(headers[CONTENT_LENGTH].as_bytes());
            if digits.is_empty() || digits.len() > 19 || !digits.iter().all(u8::is_ascii_digit) {
                return Err(bad("invalid content-length"));
            }
            let n = std::str::from_utf8(digits)
                .ok()
                .and_then(|d| d.parse::<u64>().ok())
                .ok_or_else(|| bad("invalid content-length"))?;
            if n > limits.max_body {
                return Err(rej(StatusCode::PAYLOAD_TOO_LARGE, "body too large"));
            }
            Ok(BodyFraming::Length(n))
        }
        _ => Err(bad("duplicate content-length")),
    }
}

fn expect(version: Version, headers: &HeaderMap) -> Result<bool, HeadError> {
    if version == Version::HTTP_10 {
        return Ok(false);
    }
    anvil_message::expect_continue(headers).map_err(HeadError::Reject)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bare_lf(r: Result<(RequestHead, usize), HeadError>) -> bool {
        matches!(r, Err(HeadError::Reject(r)) if r.reason == "bare CR or LF")
    }

    /// Regression (review of B13): a scan that has answered kept its cursor, so reused on
    /// another buffer it skipped the bare LF check for the bytes before the cursor, and
    /// served a head that `parse_head` refuses.
    #[test]
    fn scan_starts_over_after_serving_a_head() {
        let l = HeadLimits::default();
        let first = b"GET /a HTTP/1.1\r\nHost: a.example\r\n\r\n";
        let mut scan = HeadScan::new();
        assert!(matches!(
            scan.parse(&first[..30], &l),
            Err(HeadError::Incomplete)
        ));
        assert!(scan.parse(first, &l).is_ok());
        let second = b"GET /b HTTP/1.1\nHost: a.example\r\n\r\n";
        assert!(bare_lf(parse_head(second, &l)));
        assert!(bare_lf(scan.parse(second, &l)));
    }

    #[test]
    fn scan_starts_over_after_a_rejection() {
        let l = HeadLimits::default();
        let first = b"GET /a HTTP/1.1\r\nHost: a.example\r\nX\0: 1\r\n\r\n";
        let mut scan = HeadScan::new();
        assert!(matches!(
            scan.parse(&first[..30], &l),
            Err(HeadError::Incomplete)
        ));
        assert!(matches!(scan.parse(first, &l), Err(HeadError::Reject(_))));
        let second = b"GET /b HTTP/1.1\nHost: a.example\r\n\r\n";
        assert!(bare_lf(scan.parse(second, &l)));
    }
}
