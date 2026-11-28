//! HTTP/1 response head encoding and framing choice.

use bytes::{BufMut, BytesMut};
use http::{HeaderMap, Method, StatusCode, Version, header};

/// How the response body is delimited toward the client.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResponseFraming {
    Empty,
    Length(u64),
    Chunked,
    Close,
}

pub const LAST_CHUNK: &[u8] = b"0\r\n\r\n";

pub fn response_framing(
    req_method: &Method,
    req_version: Version,
    status: StatusCode,
    content_length: Option<u64>,
) -> ResponseFraming {
    if req_method == Method::HEAD
        || status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::NOT_MODIFIED
    {
        return ResponseFraming::Empty;
    }
    if let Some(n) = content_length {
        return ResponseFraming::Length(n);
    }
    if req_version == Version::HTTP_10 {
        ResponseFraming::Close
    } else {
        ResponseFraming::Chunked
    }
}

/// Writes the status line and headers. Content-Length, Transfer-Encoding and Connection in
/// `headers` are skipped; anvil writes the framing headers itself.
pub fn encode_head(
    status: StatusCode,
    headers: &HeaderMap,
    framing: ResponseFraming,
    content_length: Option<u64>,
    close: bool,
    out: &mut BytesMut,
) {
    out.put_slice(b"HTTP/1.1 ");
    out.put_slice(status.as_str().as_bytes());
    out.put_u8(b' ');
    out.put_slice(status.canonical_reason().unwrap_or("").as_bytes());
    out.put_slice(b"\r\n");
    for (name, value) in headers {
        if name == header::CONTENT_LENGTH
            || name == header::TRANSFER_ENCODING
            || name == header::CONNECTION
        {
            continue;
        }
        out.put_slice(name.as_str().as_bytes());
        out.put_slice(b": ");
        out.put_slice(value.as_bytes());
        out.put_slice(b"\r\n");
    }
    match framing {
        ResponseFraming::Length(n) => {
            out.put_slice(format!("Content-Length: {n}\r\n").as_bytes());
        }
        ResponseFraming::Chunked => out.put_slice(b"Transfer-Encoding: chunked\r\n"),
        ResponseFraming::Empty => {
            // RFC 9110 8.6: no Content-Length on 1xx or 204.
            if let Some(n) = content_length
                && !status.is_informational()
                && status != StatusCode::NO_CONTENT
            {
                out.put_slice(format!("Content-Length: {n}\r\n").as_bytes());
            }
        }
        ResponseFraming::Close => {}
    }
    if close || framing == ResponseFraming::Close {
        out.put_slice(b"Connection: close\r\n");
    }
    out.put_slice(b"\r\n");
}

/// Writes the head of a 101: every header in `headers`, `Connection` included, except the
/// framing fields. The caller sets `Connection` and `Upgrade`.
pub fn encode_switching_head(headers: &HeaderMap, out: &mut BytesMut) {
    out.put_slice(b"HTTP/1.1 101 Switching Protocols\r\n");
    for (name, value) in headers {
        if name == header::CONTENT_LENGTH || name == header::TRANSFER_ENCODING {
            continue;
        }
        out.put_slice(name.as_str().as_bytes());
        out.put_slice(b": ");
        out.put_slice(value.as_bytes());
        out.put_slice(b"\r\n");
    }
    out.put_slice(b"\r\n");
}

/// Appends one chunk. Empty data writes nothing, since a zero-size chunk would end the body.
pub fn encode_chunk(data: &[u8], out: &mut BytesMut) {
    if data.is_empty() {
        return;
    }
    out.put_slice(format!("{:x}\r\n", data.len()).as_bytes());
    out.put_slice(data);
    out.put_slice(b"\r\n");
}
