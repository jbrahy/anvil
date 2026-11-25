//! Raw map and list file reading. Keys and values stay exactly as written;
//! normalizing them is the policy crate's job.

use crate::{Config, Diagnostic, parse_str};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

/// One data line. `value` is `None` for list files.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEntry {
    pub line: usize,
    pub key: String,
    pub value: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawFile {
    pub path: PathBuf,
    pub entries: Vec<RawEntry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DataSet {
    pub maps: BTreeMap<String, RawFile>,
    pub lists: BTreeMap<String, RawFile>,
    /// `[x402].bot_list`, when set.
    pub bot_list: Option<RawFile>,
    /// `[x402].bot_list_extra`, when set.
    pub bot_list_extra: Option<RawFile>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct LoadedConfig {
    pub config: Config,
    pub config_path: PathBuf,
    pub data: DataSet,
}

fn read_fields(path: &Path, want: usize) -> Result<RawFile, Vec<Diagnostic>> {
    let diag = |line, message: String| Diagnostic {
        file: path.to_path_buf(),
        line,
        message,
    };
    let text = std::fs::read_to_string(path)
        .map_err(|e| vec![diag(None, format!("cannot read file: {e}"))])?;
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let mut entries = Vec::new();
    let mut errors = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = i + 1;
        let trimmed = raw.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let fields: Vec<&str> = trimmed.split_whitespace().collect();
        if fields.len() != want {
            let noun = if want == 1 { "field" } else { "fields" };
            errors.push(diag(
                Some(line),
                format!("expected {want} {noun}, found {}", fields.len()),
            ));
            continue;
        }
        entries.push(RawEntry {
            line,
            key: fields[0].to_string(),
            value: fields.get(1).map(|v| (*v).to_string()),
        });
    }
    if errors.is_empty() {
        Ok(RawFile {
            path: path.to_path_buf(),
            entries,
        })
    } else {
        Err(errors)
    }
}

/// Read a map file: each line is `key value`.
pub fn read_map_file(path: &Path) -> Result<RawFile, Vec<Diagnostic>> {
    read_fields(path, 2)
}

/// Read a list file: each line is a single `key`.
pub fn read_list_file(path: &Path) -> Result<RawFile, Vec<Diagnostic>> {
    read_fields(path, 1)
}

/// Load a config file and every map and list it references. Relative `file`
/// paths resolve against the config file's directory. A config that does not
/// parse yields its single diagnostic and no data files are read; otherwise
/// every data file diagnostic is collected.
pub fn load(config_path: &Path) -> Result<LoadedConfig, Vec<Diagnostic>> {
    let src = std::fs::read_to_string(config_path).map_err(|e| {
        vec![Diagnostic {
            file: config_path.to_path_buf(),
            line: None,
            message: format!("cannot read file: {e}"),
        }]
    })?;
    let config = parse_str(&src, config_path).map_err(|d| vec![d])?;
    let base = config_path.parent().unwrap_or_else(|| Path::new(""));
    let mut data = DataSet::default();
    let mut errors = Vec::new();
    for (name, def) in &config.maps {
        match read_map_file(&base.join(&def.file)) {
            Ok(f) => {
                data.maps.insert(name.clone(), f);
            }
            Err(e) => errors.extend(e),
        }
    }
    for (name, def) in &config.lists {
        match read_list_file(&base.join(&def.file)) {
            Ok(f) => {
                data.lists.insert(name.clone(), f);
            }
            Err(e) => errors.extend(e),
        }
    }
    if let Some(x) = &config.x402 {
        for (path, slot) in [
            (&x.bot_list, &mut data.bot_list),
            (&x.bot_list_extra, &mut data.bot_list_extra),
        ] {
            if let Some(p) = path {
                match read_list_file(&base.join(p)) {
                    Ok(f) => *slot = Some(f),
                    Err(e) => errors.extend(e),
                }
            }
        }
    }
    if errors.is_empty() {
        Ok(LoadedConfig {
            config,
            config_path: config_path.to_path_buf(),
            data,
        })
    } else {
        Err(errors)
    }
}
