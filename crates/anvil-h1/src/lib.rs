//! Strict HTTP/1 request head parsing, chunked body decoding and response encoding.

mod body;
mod chunked;
mod conn;
mod head;
mod response;

pub use body::{BodyClosed, BodySender, BoxError, RequestBody, body_channel};
pub use chunked::{Chunk, ChunkedDecoder};
pub use conn::{ConnError, ConnLimits, H1Conn, rate_deadline};
pub use head::{
    BodyFraming, HeadError, HeadLimits, RequestHead, parse_head, parse_head_in_pieces,
    request_line_version,
};
pub use response::{LAST_CHUNK, ResponseFraming, encode_chunk, encode_head, response_framing};
