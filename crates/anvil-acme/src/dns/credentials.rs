//! Reading provider credentials files. A file with group or other permission bits is refused,
//! and so is a symlink to one: the target's mode counts.

use std::fmt;
use std::fs::File;
use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

/// Why a credentials file could not be used. Never carries file content.
#[derive(Debug)]
pub enum CredentialsError {
    Io {
        path: PathBuf,
        kind: std::io::ErrorKind,
    },
    /// The file (or a symlink's target) has group or other permission bits.
    Permissions { path: PathBuf, mode: u32 },
    /// The content is not in the provider's format.
    Format { path: PathBuf, what: &'static str },
}

impl fmt::Display for CredentialsError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io { path, kind } => write!(f, "{}: {kind}", path.display()),
            Self::Permissions { path, mode } => write!(
                f,
                "{}: mode {:03o} lets group or others read it; run chmod 600",
                path.display(),
                mode & 0o777
            ),
            Self::Format { path, what } => write!(f, "{}: {what}", path.display()),
        }
    }
}

impl std::error::Error for CredentialsError {}

/// The content of the file at `path`, held zeroizing. Fails when the file, or the target of a
/// symlink, has any group or other permission bit.
pub fn read_owner_only(path: &Path) -> Result<Zeroizing<String>, CredentialsError> {
    let io = |e: std::io::Error| CredentialsError::Io {
        path: path.to_path_buf(),
        kind: e.kind(),
    };
    // Opening follows a symlink, and the mode is read from the open file: the target's mode,
    // with no gap between the check and the read.
    let file = File::open(path).map_err(io)?;
    let meta = file.metadata().map_err(io)?;
    if !meta.is_file() {
        return Err(CredentialsError::Format {
            path: path.to_path_buf(),
            what: "not a regular file",
        });
    }
    let mode = meta.permissions().mode();
    if mode & 0o077 != 0 {
        return Err(CredentialsError::Permissions {
            path: path.to_path_buf(),
            mode,
        });
    }
    let mut text = Zeroizing::new(String::new());
    file.take(64 * 1024).read_to_string(&mut text).map_err(io)?;
    Ok(text)
}

/// A Cloudflare token file: one line, the token. Surrounding whitespace is trimmed.
pub fn parse_token(text: &str, path: &Path) -> Result<Zeroizing<String>, CredentialsError> {
    let token = text.trim();
    let bad = |what| CredentialsError::Format {
        path: path.to_path_buf(),
        what,
    };
    if token.is_empty() {
        return Err(bad("the token file is empty"));
    }
    if token.contains(char::is_whitespace) {
        return Err(bad("the token file must hold one line, the token"));
    }
    Ok(Zeroizing::new(token.to_string()))
}

/// A Route53 credentials file: lines `access_key_id <id>` and `secret_access_key <secret>`.
/// Unknown keys, duplicates and missing keys are errors.
pub fn parse_access_keys(
    text: &str,
    path: &Path,
) -> Result<(String, Zeroizing<String>), CredentialsError> {
    let bad = |what| CredentialsError::Format {
        path: path.to_path_buf(),
        what,
    };
    let mut id: Option<String> = None;
    let mut secret: Option<Zeroizing<String>> = None;
    for line in text.lines().map(str::trim).filter(|l| !l.is_empty()) {
        let mut parts = line.split_whitespace();
        let (Some(key), Some(value), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(bad("each line must be a key and a value"));
        };
        match key {
            "access_key_id" if id.is_none() => id = Some(value.to_string()),
            "secret_access_key" if secret.is_none() => {
                secret = Some(Zeroizing::new(value.to_string()))
            }
            "access_key_id" | "secret_access_key" => return Err(bad("a key is given twice")),
            _ => {
                return Err(bad(
                    "unknown key (expected access_key_id, secret_access_key)",
                ));
            }
        }
    }
    match (id, secret) {
        (Some(id), Some(secret)) => Ok((id, secret)),
        _ => Err(bad("access_key_id and secret_access_key are both required")),
    }
}
