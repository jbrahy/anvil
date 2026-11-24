//! Strict HTTP/1 request head parsing and framing rules.

mod head;

pub use head::{BodyFraming, HeadError, HeadLimits, RequestHead, parse_head};
