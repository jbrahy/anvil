//! Typed configuration schema for anvil.

pub mod confd;
pub mod data;
pub mod diag;
pub mod duration;
pub mod paths;
pub mod schema;

use serde::Deserialize;
use std::path::{Path, PathBuf};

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

/// Parse the merged table of the main config file and its `conf.d` members into `Config`.
/// Each file was already schema-checked on its own (with lines), so an error here comes
/// from the merge itself: it names the main file and says so.
fn parse_table(table: toml::Table, file: &Path) -> Result<Config, Diagnostic> {
    Config::deserialize(toml::Value::Table(table)).map_err(|e| Diagnostic {
        file: file.to_path_buf(),
        line: None,
        message: format!(
            "in the config merged from this file and its conf.d files: {}",
            e.message()
        ),
    })
}

/// A `[handlers.static_files]` root, already joined to the config file's directory,
/// resolved once for everything that uses it (the B4 check, the sandbox, the handler):
/// canonical when it resolves, else made absolute (against the working directory, as the
/// config path itself is), so a root that does not resolve is still refused by name.
fn resolve_root(joined: &Path) -> PathBuf {
    std::fs::canonicalize(joined)
        .or_else(|_| std::path::absolute(joined))
        .unwrap_or_else(|_| joined.to_path_buf())
}

/// The config at `config_path` with its `conf.d` files merged in (see [`confd`]), parsed,
/// with each `[handlers.static_files]` root joined to the config file's directory (so a
/// relative one resolves there, as map, list and `[asn]` paths do; an absolute one is
/// kept) and resolved once, canonical when it exists. Everything after this (the B4
/// check, the sandbox, the handler) takes the root as it is here and never joins it
/// again. No data file is read.
pub fn parse_config(config_path: &Path) -> Result<Config, Diagnostic> {
    parse_config_sourced(config_path).map(|(config, _)| config)
}

/// [`parse_config`], with which file defined each site, upstream, map, list and static
/// root (empty with no `conf.d` file: the config file defined them all).
pub fn parse_config_sourced(config_path: &Path) -> Result<(Config, confd::Sources), Diagnostic> {
    let files = confd::member_files(config_path)?;
    let (mut config, sources) = if files.len() == 1 {
        let src = std::fs::read_to_string(config_path).map_err(|e| Diagnostic {
            file: config_path.to_path_buf(),
            line: None,
            message: format!("cannot read file: {e}"),
        })?;
        (parse_str(&src, config_path)?, confd::Sources::new())
    } else {
        let (table, sources) = confd::merge_files_sourced(&files)?;
        (parse_table(table, config_path)?, sources)
    };
    let base = config_path.parent().unwrap_or_else(|| Path::new(""));
    for s in config.handlers.static_files.values_mut() {
        s.root = resolve_root(&base.join(&s.root));
    }
    Ok((config, sources))
}
