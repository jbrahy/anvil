//! Parser for haproxy.cfg. It reads no file and opens no connection, and it does not
//! depend on anvil's own configuration schema.

mod model;
mod parse;
mod token;

pub use model::{
    ConditionalBlock, Directive, FileKind, HaproxyConfig, ReferencedFile, Section, SectionKind,
};
pub use parse::{MAX_CONDITIONAL_DEPTH, MAX_INPUT_BYTES, parse};
pub use token::{ParseError, ParseErrorKind};
