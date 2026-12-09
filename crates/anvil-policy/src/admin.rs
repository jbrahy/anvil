//! What the admin API needs from a compiled config: checks of `[global] admin_socket` and
//! `admin_group`, the loaded data files and a digest of what was loaded.

use anvil_config::LoadedConfig;
use anvil_config::schema::Global;
use aws_lc_rs::digest::{Context, SHA256};
use std::fmt::{self, Write};
use std::os::unix::net::SocketAddr;
use std::path::{Path, PathBuf};

/// The longest path, relative to the socket's directory, used while the socket is being
/// created: a private directory `.a<6 random>` holding the socket `s`.
const STAGING: &str = ".aXXXXXX/s";

/// One loaded map or list: names, the path and a count, never an entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataFile {
    pub name: String,
    pub file: PathBuf,
    pub entries: usize,
}

/// The gid of the group `name`, from the host's group database.
pub fn group_id(name: &str) -> Result<u32, String> {
    if name.is_empty() || name.len() > 256 || name.chars().any(char::is_control) {
        return Err(format!("admin_group {name:?} is not a group name"));
    }
    match nix::unistd::Group::from_name(name) {
        Ok(Some(g)) => Ok(g.gid.as_raw()),
        Ok(None) => Err(format!("admin_group {name:?}: no such group on this host")),
        Err(e) => Err(format!("admin_group {name:?} cannot be looked up: {e}")),
    }
}

/// Every problem with the admin fields of `[global]`.
pub(crate) fn problems(global: &Global) -> Vec<String> {
    let mut out = Vec::new();
    if let Some(path) = &global.admin_socket
        && let Some(why) = socket_problem(path)
    {
        out.push(format!("admin_socket {path:?} {why}"));
    }
    if let Some(group) = &global.admin_group {
        if global.admin_socket.is_none() {
            out.push("admin_group needs admin_socket".to_string());
        }
        if let Err(e) = group_id(group) {
            out.push(e);
        }
    }
    out
}

fn socket_problem(path: &Path) -> Option<&'static str> {
    if !path.is_absolute() {
        return Some("must be an absolute path");
    }
    let text = path.as_os_str().as_encoded_bytes();
    let (Some(parent), Some(_)) = (path.parent(), path.file_name()) else {
        return Some("must name a file");
    };
    if text.ends_with(b"/") || text.ends_with(b"/.") {
        return Some("must name a file");
    }
    if !parent.is_dir() {
        return Some("has no parent directory: create it first");
    }
    let fits = |p: &Path| SocketAddr::from_pathname(p).is_ok();
    if !fits(path) || !fits(&parent.join(STAGING)) {
        return Some("is too long for a Unix socket path");
    }
    None
}

/// A SHA-256 fed as text.
struct Sha(Context);

impl Write for Sha {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        self.0.update(s.as_bytes());
        Ok(())
    }
}

/// SHA-256 (hex) of the loaded config and every map and list entry. It identifies what is
/// running, for one anvil version; it covers no certificate or credential file.
pub(crate) fn digest(loaded: &LoadedConfig) -> String {
    let mut sha = Sha(Context::new(&SHA256));
    // Hashed as it is written: the text of every map and list is never held at once.
    // Writing to the hash cannot fail.
    let _ = write!(sha, "{:?}\n{:?}", loaded.config, loaded.data);
    // The data's Debug shows the database's size only: its bytes are hashed as they are.
    if let Some(db) = &loaded.data.asn {
        sha.0.update(&db.bytes);
    }
    // The config's Debug leaves the click server URL out (it may carry a key): hashed here,
    // tagged and length-prefixed so that it cannot run into the bytes around it.
    if let Some(click) = &loaded.config.handlers.click_redirect {
        let url = click.click_server_url.as_bytes();
        sha.0.update(b"\nclick_server_url ");
        sha.0.update(&(url.len() as u64).to_be_bytes());
        sha.0.update(url);
    }
    // Health header values are hidden from the Debug too (they may be secrets): each is
    // hashed with its upstream and name, in name order, every part length-prefixed.
    for (upstream, u) in &loaded.config.upstreams {
        let Some(headers) = u.health.as_ref().and_then(|h| h.headers.as_ref()) else {
            continue;
        };
        for (name, value) in headers.iter() {
            sha.0.update(b"\nhealth_header ");
            for part in [upstream.as_str(), name, value] {
                sha.0.update(&(part.len() as u64).to_be_bytes());
                sha.0.update(part.as_bytes());
            }
        }
    }
    let hash = sha.0.finish();
    hash.as_ref().iter().fold(String::new(), |mut s, b| {
        let _ = write!(s, "{b:02x}");
        s
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Regression caught: the hash fed piece by piece leaves part of the text out.
    #[test]
    fn digest_covers_the_whole_text() {
        let src = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n";
        let loaded = LoadedConfig {
            config: anvil_config::parse_str(src, Path::new("t.toml")).unwrap(),
            config_path: PathBuf::from("t.toml"),
            data: Default::default(),
        };
        let text = format!("{:?}\n{:?}", loaded.config, loaded.data);
        let whole = aws_lc_rs::digest::digest(&SHA256, text.as_bytes());
        let whole: String = whole.as_ref().iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(digest(&loaded), whole);
    }

    /// Regression caught: `click_server_url` is left out of the hash (the config's Debug
    /// omits it, as it may carry a key), so two configs calling different click servers
    /// report the same `policy_hash`.
    #[test]
    fn digest_covers_the_click_server_url() {
        let loaded = |url: &str| LoadedConfig {
            config: anvil_config::parse_str(
                &format!(
                    "listeners = []\n[handlers.click_redirect]\nclick_server_url = \"{url}\"\n"
                ),
                Path::new("t.toml"),
            )
            .unwrap(),
            config_path: PathBuf::from("t.toml"),
            data: Default::default(),
        };
        let a = loaded("http://10.0.0.1/click");
        assert_ne!(digest(&a), digest(&loaded("http://10.0.0.2/click")));
        assert_eq!(digest(&a), digest(&loaded("http://10.0.0.1/click")));
    }

    /// Regression caught: a health header value is left out of the hash (the config's
    /// Debug hides it, as it may be a secret), so a config changed only there reports the
    /// old hash as still running.
    #[test]
    fn digest_covers_health_header_values() {
        let loaded = |name: &str, value: &str| {
            LoadedConfig {
            config: anvil_config::parse_str(
                &format!(
                    "listeners = []\n[upstreams.up]\nservers = [\"10.0.0.1:80\"]\nhealth = {{ path = \"/h\", headers = {{ \"{name}\" = \"{value}\" }} }}\n"
                ),
                Path::new("t.toml"),
            )
            .unwrap(),
            config_path: PathBuf::from("t.toml"),
            data: Default::default(),
        }
        };
        let a = loaded("X-Token", "one");
        assert_ne!(digest(&a), digest(&loaded("X-Token", "two")));
        assert_ne!(digest(&a), digest(&loaded("X-Token", "on")));
        assert_ne!(digest(&a), digest(&loaded("X-Tokeno", "ne")));
        assert_eq!(digest(&a), digest(&loaded("X-Token", "one")));
    }
}
