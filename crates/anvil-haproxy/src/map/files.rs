//! The map and list files a config names: read from beneath the config's directory only,
//! and rewritten in anvil's format.

use super::report::MARKER;
use anvil_policy::Host;
use ipnet::IpNet;
use std::io::Read;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

/// Largest map or list file read.
const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// How anvil reads a copied file.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CopiedKind {
    Map,
    HostList,
    CidrList,
}

/// A file to write beside the config.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CopiedFile {
    /// The file it was made from, canonicalized.
    pub source: PathBuf,
    /// Its file name in the output directory.
    pub target: String,
    pub contents: String,
    pub kind: CopiedKind,
    /// Its name under `[maps]` or `[lists]`.
    pub name: String,
}

pub(crate) struct Files {
    /// The config's directory, canonicalized; `None` when no file may be read.
    base: Option<PathBuf>,
    pub copied: Vec<CopiedFile>,
}

impl Files {
    pub fn new(base: Option<PathBuf>) -> Files {
        Files {
            base,
            copied: Vec::new(),
        }
    }

    /// The canonical path and text of the file `written` names, relative to the config's
    /// directory. Anything resolving outside it, symlinks included, is refused.
    pub fn read(&self, written: &str) -> Result<(PathBuf, String), &'static str> {
        const UNREADABLE: &str = "the referenced file cannot be read";
        let base = self
            .base
            .as_ref()
            .ok_or("referenced files are not read (default-path moves them)")?;
        if written.starts_with("virt@") || written.starts_with("ref@") {
            return Err("the reference does not name a file");
        }
        let written = written
            .strip_prefix("file@")
            .or_else(|| written.strip_prefix("opt@"))
            .unwrap_or(written);
        if Path::new(written).is_absolute() {
            return Err("an absolute file path is not copied; put the file beside the config");
        }
        let path = std::fs::canonicalize(base.join(written)).map_err(|_| UNREADABLE)?;
        if !path.starts_with(base) {
            return Err("the file is outside the config's directory and is not copied");
        }
        let check = |m: std::fs::Metadata| {
            if !m.is_file() {
                Err("the referenced path is not a regular file")
            } else if m.len() > MAX_FILE_BYTES {
                Err("the referenced file is larger than 4 MiB")
            } else {
                Ok(())
            }
        };
        // Checked before opening, so a FIFO is never opened, and again on what was.
        check(std::fs::metadata(&path).map_err(|_| UNREADABLE)?)?;
        let file = std::fs::File::open(&path).map_err(|_| UNREADABLE)?;
        check(file.metadata().map_err(|_| UNREADABLE)?)?;
        let mut text = String::new();
        file.take(MAX_FILE_BYTES + 1)
            .read_to_string(&mut text)
            .map_err(|_| "the referenced file is not UTF-8 text")?;
        if text.len() as u64 > MAX_FILE_BYTES {
            return Err("the referenced file is larger than 4 MiB");
        }
        Ok((path, text))
    }

    /// The `[lists]` name of a list file whose every entry anvil reads as HAProxy does.
    /// One bad entry rejects the file: a partial list matches something else.
    pub fn list(&mut self, written: &str, kind: CopiedKind) -> Result<String, String> {
        let (source, text) = self.read(written)?;
        let mut entries = Vec::new();
        for (line, entry) in data_lines(&text) {
            let ok = !entry.contains(char::is_whitespace)
                && match kind {
                    CopiedKind::CidrList => cidr(entry).is_some(),
                    _ => plain_host(entry),
                };
            if !ok {
                return Err(format!(
                    "list file line {line} is not one {} anvil can hold",
                    match kind {
                        CopiedKind::CidrList => "address or CIDR",
                        _ => "host name without port",
                    }
                ));
            }
            entries.push(entry.to_string());
        }
        Ok(self.add(source, kind, &entries))
    }

    /// Record a rewritten file and return its config name. The same source read the same
    /// way is one file; different sources never share a name.
    pub fn add(&mut self, source: PathBuf, kind: CopiedKind, entries: &[String]) -> String {
        let mut contents = MARKER.to_string();
        for e in entries {
            contents.push_str(e);
            contents.push('\n');
        }
        if let Some(f) = self
            .copied
            .iter()
            .find(|f| f.source == source && f.kind == kind && f.contents == contents)
        {
            return f.name.clone();
        }
        let part = |s: Option<&std::ffi::OsStr>| -> String {
            let clean: String = s
                .and_then(|s| s.to_str())
                .unwrap_or("data")
                .chars()
                .map(|c| {
                    if c.is_ascii_alphanumeric() || "._-".contains(c) {
                        c
                    } else {
                        '_'
                    }
                })
                .take(100)
                .collect();
            clean.trim_start_matches('.').to_string()
        };
        let (stem, file) = (part(source.file_stem()), part(source.file_name()));
        let name = unique(&stem, |n| {
            self.copied.iter().any(|f| f.name.eq_ignore_ascii_case(n))
        });
        let target = unique(&file, |n| {
            ["anvil.toml", "unsupported.txt", "anvil-store", ""]
                .iter()
                .any(|r| r.eq_ignore_ascii_case(n))
                || self.copied.iter().any(|f| f.target.eq_ignore_ascii_case(n))
        });
        self.copied.push(CopiedFile {
            source,
            target,
            contents,
            kind,
            name: name.clone(),
        });
        name
    }
}

/// `name`, or the first `name-N` that is free.
pub(crate) fn unique(name: &str, taken: impl Fn(&str) -> bool) -> String {
    let mut candidate = name.to_string();
    let mut n = 1;
    while taken(&candidate) {
        n += 1;
        candidate = format!("{name}-{n}");
    }
    candidate
}

/// The numbered, trimmed lines holding data: HAProxy and anvil both skip empty lines
/// and lines starting with `#`.
pub(crate) fn data_lines(text: &str) -> impl Iterator<Item = (usize, &str)> {
    text.lines()
        .enumerate()
        .map(|(i, l)| (i + 1, l.trim()))
        .filter(|(_, l)| !l.is_empty() && !l.starts_with('#'))
}

/// An address or CIDR, as a network.
pub(crate) fn cidr(text: &str) -> Option<IpNet> {
    text.parse::<IpNet>()
        .ok()
        .or_else(|| text.parse::<IpAddr>().ok().map(IpNet::from))
}

/// A host name anvil compares as written, but for letter case: no port, no trailing dot.
pub(crate) fn plain_host(text: &str) -> bool {
    !text.starts_with('@')
        && Host::parse(text).is_ok_and(|h| h.as_str() == text.to_ascii_lowercase())
}
