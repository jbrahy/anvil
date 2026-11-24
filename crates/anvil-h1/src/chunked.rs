//! Strict chunked request-body decoder. Extensions and trailers are rejected.

use anvil_message::Reject;
use bytes::{Buf, Bytes, BytesMut};
use http::StatusCode;

const MAX_SIZE_DIGITS: usize = 16;

/// One step of decoding.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Chunk {
    Data(Bytes),
    NeedMore,
    End,
}

#[derive(Debug, Clone, Copy)]
enum State {
    Size,
    Data(u64),
    DataCrlf,
    LastCrlf,
    Done,
}

/// Incremental decoder: consumes from the caller's buffer as it goes.
#[derive(Debug)]
pub struct ChunkedDecoder {
    state: State,
    total: u64,
    max_body: u64,
}

fn bad(reason: &'static str) -> Reject {
    Reject {
        status: StatusCode::BAD_REQUEST,
        reason,
    }
}

impl ChunkedDecoder {
    pub fn new(max_body: u64) -> Self {
        Self {
            state: State::Size,
            total: 0,
            max_body,
        }
    }

    /// Decodes what is available in `buf`, removing consumed bytes from it.
    pub fn decode(&mut self, buf: &mut BytesMut) -> Result<Chunk, Reject> {
        loop {
            match self.state {
                State::Size => {
                    let Some(size) = parse_size_line(buf)? else {
                        return Ok(Chunk::NeedMore);
                    };
                    if size == 0 {
                        self.state = State::LastCrlf;
                        continue;
                    }
                    match self.total.checked_add(size) {
                        Some(t) if t <= self.max_body => self.total = t,
                        _ => {
                            return Err(Reject {
                                status: StatusCode::PAYLOAD_TOO_LARGE,
                                reason: "chunked body too large",
                            });
                        }
                    }
                    self.state = State::Data(size);
                }
                State::Data(rem) => {
                    if buf.is_empty() {
                        return Ok(Chunk::NeedMore);
                    }
                    let n = usize::try_from(rem).map_or(buf.len(), |r| r.min(buf.len()));
                    let data = buf.split_to(n).freeze();
                    let left = rem - n as u64;
                    self.state = if left == 0 {
                        State::DataCrlf
                    } else {
                        State::Data(left)
                    };
                    return Ok(Chunk::Data(data));
                }
                State::DataCrlf => {
                    if !take_crlf(buf, "chunk data not followed by CRLF")? {
                        return Ok(Chunk::NeedMore);
                    }
                    self.state = State::Size;
                }
                State::LastCrlf => {
                    if !take_crlf(buf, "chunked trailers not allowed")? {
                        return Ok(Chunk::NeedMore);
                    }
                    self.state = State::Done;
                }
                State::Done => return Ok(Chunk::End),
            }
        }
    }
}

/// Parses `1*16HEXDIG CRLF`, consuming it. `None` means more bytes are needed.
/// Looks at no more than 18 bytes, so repeated calls stay linear.
fn parse_size_line(buf: &mut BytesMut) -> Result<Option<u64>, Reject> {
    let mut size: u64 = 0;
    let mut digits = 0usize;
    for (i, &b) in buf.iter().enumerate() {
        match b {
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                if digits == MAX_SIZE_DIGITS {
                    return Err(bad("chunk size too long"));
                }
                let v = (b as char).to_digit(16).map_or(0, u64::from);
                size = (size << 4) | v;
                digits += 1;
            }
            b'\r' => {
                if digits == 0 {
                    return Err(bad("empty chunk size"));
                }
                return match buf.get(i + 1) {
                    None => Ok(None),
                    Some(b'\n') => {
                        buf.advance(i + 2);
                        Ok(Some(size))
                    }
                    Some(_) => Err(bad("chunk size line not CRLF")),
                };
            }
            _ => return Err(bad("invalid chunk size line")),
        }
    }
    Ok(None)
}

/// Consumes exactly CRLF. `false` means more bytes are needed.
fn take_crlf(buf: &mut BytesMut, reason: &'static str) -> Result<bool, Reject> {
    match (buf.first(), buf.get(1)) {
        (None, _) => Ok(false),
        (Some(b'\r'), None) => Ok(false),
        (Some(b'\r'), Some(b'\n')) => {
            buf.advance(2);
            Ok(true)
        }
        _ => Err(bad(reason)),
    }
}
