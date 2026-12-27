//! Raw map and list file reading. Keys and values stay exactly as written;
//! normalizing them is the policy crate's job. The `[asn]` database is read as bytes;
//! parsing it is the policy crate's job too.

use crate::{Config, Diagnostic};
use std::collections::BTreeMap;
use std::fmt;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::Arc;

/// The largest `[asn]` database read: 256 MiB. A GeoLite2-ASN file is around 10 MB; a
/// reload holds a second copy until requests on the old config finish.
pub const MAX_ASN_DATABASE_BYTES: u64 = 256 * 1024 * 1024;

/// A file read whole as bytes. `Debug` shows the path and the size, never the bytes.
#[derive(Clone, PartialEq, Eq)]
pub struct BinaryFile {
    pub path: PathBuf,
    pub bytes: Arc<[u8]>,
}

impl fmt::Debug for BinaryFile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "BinaryFile({:?}, {} bytes)", self.path, self.bytes.len())
    }
}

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
    /// `[asn].database`, when `[asn]` is set.
    pub asn: Option<BinaryFile>,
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

/// Read an `[asn]` database: a regular file (a symlink to one is followed) of at most
/// `MAX_ASN_DATABASE_BYTES`. A directory, device, FIFO or socket is refused without being
/// opened, so a FIFO or `/dev/zero` cannot stall the read.
pub fn read_asn_database(path: &Path) -> Result<BinaryFile, Vec<Diagnostic>> {
    let diag = |message: String| {
        vec![Diagnostic {
            file: path.to_path_buf(),
            line: None,
            message,
        }]
    };
    let too_big = || diag("is larger than 256 MiB; that is not an ASN database".to_string());
    let meta = std::fs::metadata(path).map_err(|e| diag(format!("cannot read file: {e}")))?;
    if !meta.is_file() {
        return Err(diag("is not a regular file".to_string()));
    }
    if meta.len() > MAX_ASN_DATABASE_BYTES {
        return Err(too_big());
    }
    let file = std::fs::File::open(path).map_err(|e| diag(format!("cannot read file: {e}")))?;
    // The path may have been replaced between the two checks: check what was opened.
    let meta = file
        .metadata()
        .map_err(|e| diag(format!("cannot read file: {e}")))?;
    if !meta.is_file() {
        return Err(diag("is not a regular file".to_string()));
    }
    let mut bytes = Vec::with_capacity(usize::try_from(meta.len()).unwrap_or(0));
    // One byte past the cap tells a file that grew since the check from one that fits.
    file.take(MAX_ASN_DATABASE_BYTES + 1)
        .read_to_end(&mut bytes)
        .map_err(|e| diag(format!("cannot read file: {e}")))?;
    if bytes.len() as u64 > MAX_ASN_DATABASE_BYTES {
        return Err(too_big());
    }
    Ok(BinaryFile {
        path: path.to_path_buf(),
        bytes: Arc::from(bytes),
    })
}

/// Load a config file and every map and list it references. Relative `file`
/// paths resolve against the config file's directory. A config that does not
/// parse yields its single diagnostic and no data files are read; otherwise
/// every data file diagnostic is collected.
///
/// When a `conf.d` directory sits next to `config_path`, every `*.toml` file in it is
/// merged in too (sorted by filename); see [`crate::confd`] for the merge rules. Without
/// one, this reads exactly `config_path`, with the same diagnostics as always. A
/// `[handlers.static_files]` root that would serve anvil's own files is refused (see
/// [`crate::paths::static_root_problems`]), and so is a `[sites.<name>] access_log` file
/// outside one dedicated log directory (see [`crate::paths::access_log_problems`]).
pub fn load(config_path: &Path) -> Result<LoadedConfig, Vec<Diagnostic>> {
    let (mut config, sources) = crate::parse_config_sourced(config_path).map_err(|d| vec![d])?;
    let base = config_path.parent().unwrap_or_else(|| Path::new(""));
    let mut data = DataSet::default();
    let mut errors: Vec<Diagnostic> = config
        .global
        .sandbox
        .problems()
        .into_iter()
        .map(|message| Diagnostic {
            file: config_path.to_path_buf(),
            line: None,
            message,
        })
        .collect();
    errors.extend(crate::paths::static_root_problems(
        &config,
        config_path,
        &sources,
    ));
    let (log_problems, log_dir) = crate::paths::access_log_problems(&config, config_path, &sources);
    errors.extend(log_problems);
    config.resolved_log_dir = log_dir;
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
    if let Some(a) = &config.asn {
        match read_asn_database(&base.join(&a.database)) {
            Ok(f) => data.asn = Some(f),
            Err(e) => errors.extend(e),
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
