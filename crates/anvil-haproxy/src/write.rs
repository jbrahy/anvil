//! Writing a conversion's output.
//!
//! Only the converter's own earlier output (a regular file starting with its marker
//! line) is overwritten; a symlink or any other file at a destination refuses the whole
//! write. Each file is written to a new temporary file and renamed into place, readable
//! by its owner only, since the config can hold values the HAProxy config kept secret.

use crate::MapResult;
use crate::map::MARKER;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::{Path, PathBuf};

/// The files written, or with a dry run those that would be.
#[derive(Debug, Default, PartialEq, Eq)]
pub struct WriteSummary {
    pub written: Vec<PathBuf>,
}

/// Write the config, its map and list files and `unsupported.txt` into `dir`. Without a
/// listener there is no usable config, and only the report is written. A dry run makes
/// the same checks and writes nothing.
pub fn write_output(result: &MapResult, dir: &Path, dry_run: bool) -> io::Result<WriteSummary> {
    if result.config.listeners.is_empty() {
        return write_report(result, dir, dry_run);
    }
    let mut files: Vec<(&str, &str)> = result
        .copied_files
        .iter()
        .map(|f| (f.target.as_str(), f.contents.as_str()))
        .collect();
    let report = result.report_text();
    files.push(("unsupported.txt", &report));
    // Last, so a config is never newer than what it names.
    files.push(("anvil.toml", &result.toml));
    write(result, dir, &files, dry_run)
}

/// Write `unsupported.txt` alone.
pub fn write_report(result: &MapResult, dir: &Path, dry_run: bool) -> io::Result<WriteSummary> {
    let report = result.report_text();
    write(result, dir, &[("unsupported.txt", &report)], dry_run)
}

fn refused(why: String) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, why)
}

/// `dir` may be missing, but nothing on the way to it may be anything but a directory,
/// and it may not be the input's own directory.
fn check_dir(result: &MapResult, dir: &Path) -> io::Result<()> {
    for ancestor in dir.ancestors().filter(|a| !a.as_os_str().is_empty()) {
        match std::fs::metadata(ancestor) {
            Ok(m) if m.is_dir() => break,
            Ok(_) => {
                return Err(refused(format!(
                    "{} is not a directory",
                    ancestor.display()
                )));
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {}
            Err(e) => return Err(e),
        }
    }
    let here = if dir.as_os_str().is_empty() {
        Path::new(".")
    } else {
        dir
    };
    match std::fs::canonicalize(here) {
        Ok(c) if result.base_dir.as_ref() == Some(&c) => Err(refused(
            "the output directory is the input's own directory".to_string(),
        )),
        _ => Ok(()),
    }
}

fn check_destination(path: &Path) -> io::Result<()> {
    let meta = match std::fs::symlink_metadata(path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(e) => return Err(e),
    };
    let mut head = Vec::new();
    if meta.is_file() {
        std::fs::File::open(path)?
            .take(MARKER.len() as u64)
            .read_to_end(&mut head)?;
    }
    if head == MARKER.as_bytes() {
        Ok(())
    } else {
        Err(refused(format!(
            "{} exists and was not written by this converter; it is left alone",
            path.display()
        )))
    }
}

fn write(
    result: &MapResult,
    dir: &Path,
    files: &[(&str, &str)],
    dry_run: bool,
) -> io::Result<WriteSummary> {
    check_dir(result, dir)?;
    for (name, _) in files {
        check_destination(&dir.join(name))?;
    }
    let summary = WriteSummary {
        written: files.iter().map(|(name, _)| dir.join(name)).collect(),
    };
    if dry_run {
        return Ok(summary);
    }
    std::fs::create_dir_all(dir)?;
    check_dir(result, dir)?;
    for (i, (name, contents)) in files.iter().enumerate() {
        let temporary = dir.join(format!(".anvil-import.{}.{i}", std::process::id()));
        // `create_new` never follows a link or reuses a file.
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&temporary)?;
        let placed = file
            .write_all(contents.as_bytes())
            .and_then(|()| file.sync_all())
            // A rename replaces a link itself, never what it points to.
            .and_then(|()| std::fs::rename(&temporary, dir.join(name)));
        if let Err(e) = placed {
            let _ = std::fs::remove_file(&temporary);
            return Err(e);
        }
    }
    Ok(summary)
}
