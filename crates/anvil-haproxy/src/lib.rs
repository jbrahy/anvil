//! Parser for haproxy.cfg, and the mapping of the parsed form to anvil's configuration.
//! The parser reads no file and opens no connection. The mapping reads only the map and
//! list files beneath the config's directory. Nothing here opens a connection.

mod map;
mod model;
mod parse;
mod token;
mod write;

pub use map::{
    CopiedFile, CopiedKind, HandlerKind, MAX_SERVICES, MapError, MapResult, Note, Options, Service,
    Unsupported, map, map_with,
};
pub use model::{
    ConditionalBlock, Directive, FileKind, HaproxyConfig, ReferencedFile, Section, SectionKind,
};
pub use parse::{MAX_CONDITIONAL_DEPTH, MAX_INPUT_BYTES, parse};
pub use token::{ParseError, ParseErrorKind};
pub use write::{WriteSummary, write_output, write_report};
