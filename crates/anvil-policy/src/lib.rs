//! Request policy primitives: strict host and path normalization.

mod host;
mod path;

pub use host::{Host, HostError};
pub use path::{NormalizedPath, PathError};
