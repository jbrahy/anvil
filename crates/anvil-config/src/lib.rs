//! Typed configuration schema for anvil.

pub mod confd;
pub mod data;
pub mod diag;
pub mod duration;
pub mod schema;

use serde::Deserialize;
use std::path::Path;

pub use data::{
    BinaryFile, DataSet, LoadedConfig, MAX_ASN_DATABASE_BYTES, RawEntry, RawFile, load,
    read_asn_database, read_list_file, read_map_file,
};
pub use diag::Diagnostic;
pub use duration::{Duration, LongDuration};
pub use schema::Config;

/// Parse a TOML config. On a syntax or schema error the diagnostic carries the
/// 1-based line of the error span when one is available.
pub fn parse_str(src: &str, file: &Path) -> Result<Config, Diagnostic> {
    toml::from_str(src).map_err(|e| {
        let line = e
            .span()
            .map(|span| src[..span.start.min(src.len())].matches('\n').count() + 1);
        Diagnostic {
            file: file.to_path_buf(),
            line,
            message: e.message().to_string(),
        }
    })
}

/// Parse an already-merged table (from a single file or a `conf.d` merge) into `Config`.
/// Schema errors have no line: the table may no longer match any one file's text.
fn parse_table(table: toml::Table, file: &Path) -> Result<Config, Diagnostic> {
    Config::deserialize(toml::Value::Table(table)).map_err(|e| Diagnostic {
        file: file.to_path_buf(),
        line: None,
        message: e.to_string(),
    })
}
