//! Request policy primitives: strict host and path normalization, compiled
//! matchers and normalized map and list data.

mod compile;
mod host;
mod matcher;
mod path;

pub use compile::{CompiledList, Data, HostMap, compile_data};
pub use host::{Host, HostError};
pub use matcher::{EvalState, Matcher, RequestFacts};
pub use path::{NormalizedPath, PathError};
