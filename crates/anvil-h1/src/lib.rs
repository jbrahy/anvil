//! Strict HTTP/1 request head parsing, chunked body decoding and response encoding.

mod chunked;
mod head;
mod response;

pub use chunked::{Chunk, ChunkedDecoder};
pub use head::{BodyFraming, HeadError, HeadLimits, RequestHead, parse_head};
pub use response::{LAST_CHUNK, ResponseFraming, encode_chunk, encode_head, response_framing};
