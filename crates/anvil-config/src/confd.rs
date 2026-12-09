//! `conf.d/`: an optional sibling directory of extra TOML files, merged into the main
//! config before the schema is applied. Lets one site own one file instead of every site
//! sharing the same `anvil.toml`.
//!
//! Files merge in this order: the main config file, then every `*.toml` file under
//! `conf.d/` next to it whose name does not start with `.`, sorted by filename. conf.d is
//! for sites, not for the server: a member file may hold only `[sites.*]`,
//! `[upstreams.*]`, `[maps.*]`, `[lists.*]`, `[handlers.static_files.*]`, and
//! `[[listeners]]` entries holding only `name` and `rules`, for a listener the main file
//! defines; anything else is refused, naming the member file and the key. A key may be set
//! by only one file, and each site, upstream, map, list and static root belongs to the file
//! that defines it: naming it again anywhere else, even to add a field, is a validate-time
//! error naming both files. A listener's `rules` are the one thing that merges: each `conf.d` file's rules
//! are appended to the main file's listener of that `name`, in file order, so a rule that
//! must run last (a catch-all `deny`) belongs in a `conf.d` file whose name sorts last
//! (`zz-default.toml`, say) rather than in the main file.
//!
//! A missing `conf.d` (nothing at that path, not even a link) is the only "no conf.d"; a
//! `conf.d` link that does not resolve is an error. Any other error on the directory, on one of
//! its entries or on a member file is fatal, as is a member that is not a regular file and
//! (unix) a directory or member file its group or everyone may write or that neither root
//! nor the user anvil runs as owns: `validate`, startup and reload all fail, and a reload
//! keeps the running config.

use crate::Diagnostic;
use crate::schema::{ListDef, MapDef, Rule, Site, StaticFiles, Upstream};
use serde::Deserialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::io::Read;
use std::path::{Path, PathBuf};
use toml::{Table, Value};

/// Most entries read from a `conf.d` directory (every entry counts: dotfiles, non-TOML
/// files and subdirectories too). Past it the directory is refused.
pub const MAX_CONFD_ENTRIES: usize = 1024;

/// The largest `conf.d` member file read: 1 MiB. A larger one is refused unread.
pub const MAX_CONFD_FILE_BYTES: u64 = 1024 * 1024;

/// The top-level keys a `conf.d` file may hold, as said in a refusal.
const ALLOWED: &str = "[sites.*], [upstreams.*], [maps.*], [lists.*], \
                       [handlers.static_files.*], and [[listeners]] entries holding only \
                       `name` and `rules` for a listener the main file defines";

fn diag(path: &Path, message: String) -> Diagnostic {
    Diagnostic {
        file: path.to_path_buf(),
        line: None,
        message,
    }
}

/// Why a `conf.d` directory or file with `mode`, owned by `owner`, is not trusted like the
/// main config, if it is not: its group or everyone may write it, or its owner is neither
/// root nor `euid` (the user anvil runs as).
#[cfg(unix)]
fn trust_problem(mode: u32, owner: u32, euid: u32) -> Option<String> {
    if mode & 0o022 != 0 {
        return Some(format!(
            "is writable by its group or by everyone (mode {:o})",
            mode & 0o7777
        ));
    }
    if owner != 0 && owner != euid {
        return Some(format!(
            "is owned by uid {owner}, neither root nor the user anvil runs as (uid {euid})"
        ));
    }
    None
}

/// Refuses `path` (`what`, for the message) unless [`trust_problem`] finds nothing wrong
/// with `meta` (for a link, the metadata of what it leads to).
#[cfg(unix)]
fn trusted(path: &Path, meta: &std::fs::Metadata, what: &str) -> Result<(), Diagnostic> {
    use std::os::unix::fs::MetadataExt;
    let euid = rustix::process::geteuid().as_raw();
    match trust_problem(meta.mode(), meta.uid(), euid) {
        None => Ok(()),
        Some(problem) => Err(diag(
            path,
            format!(
                "{what} {problem}; conf.d is trusted like the main config, so it must be \
                 owned by root or by the user anvil runs as, and only its owner may write it \
                 (chown, chmod go-w)"
            ),
        )),
    }
}

#[cfg(not(unix))]
fn trusted(_: &Path, _: &std::fs::Metadata, _: &str) -> Result<(), Diagnostic> {
    Ok(())
}

/// The `conf.d` directory beside `config_path`, or `None` when the config file's directory
/// is one of the [fixed broad directories](crate::paths::system_broad_dirs): a `conf.d`
/// there is not anvil's (`/etc/conf.d` holds OpenRC's service settings), so
/// `/etc/anvil.toml` never merges it. No environment variable (`$HOME` included) changes
/// the answer. `conf.d` itself need not exist.
pub fn confd_dir(config_path: &Path) -> Option<PathBuf> {
    confd_dir_with(config_path, &crate::paths::system_broad_dirs())
}

/// The config file's directory, `.` for a bare file name.
pub(crate) fn config_dir(config_path: &Path) -> &Path {
    match config_path.parent() {
        Some(p) if !p.as_os_str().is_empty() => p,
        _ => Path::new("."),
    }
}

/// [`confd_dir`] judged against `broad` (resolved paths) rather than the broad directories.
pub fn confd_dir_with(config_path: &Path, broad: &[PathBuf]) -> Option<PathBuf> {
    let parent = config_dir(config_path);
    let resolved = std::fs::canonicalize(parent).unwrap_or_else(|_| parent.to_path_buf());
    (!broad.contains(&resolved)).then(|| config_path.with_file_name("conf.d"))
}

/// The `conf.d` beside `config_path` that is not read because the config file's directory
/// is a broad one (see [`confd_dir`]), when something (a link included) is there.
pub fn skipped_confd(config_path: &Path) -> Option<PathBuf> {
    skipped_confd_with(config_path, &crate::paths::system_broad_dirs())
}

/// [`skipped_confd`] judged against `broad` (resolved paths).
pub fn skipped_confd_with(config_path: &Path, broad: &[PathBuf]) -> Option<PathBuf> {
    if confd_dir_with(config_path, broad).is_some() {
        return None;
    }
    let confd = config_dir(config_path).join("conf.d");
    std::fs::symlink_metadata(&confd).is_ok().then_some(confd)
}

/// The warning `validate`, startup and reload give for a [skipped](skipped_confd)
/// `conf.d`, naming it and the fix. A warning, not a refusal: such a `conf.d` is usually
/// not anvil's (`/etc/conf.d` on OpenRC hosts).
pub fn skipped_confd_warning(config_path: &Path) -> Option<String> {
    skipped_confd_warning_with(config_path, &crate::paths::system_broad_dirs())
}

/// [`skipped_confd_warning`] judged against `broad` (resolved paths).
pub fn skipped_confd_warning_with(config_path: &Path, broad: &[PathBuf]) -> Option<String> {
    let confd = skipped_confd_with(config_path, broad)?;
    Some(format!(
        "{} is not read: the config file is directly in {}, a broad directory, and conf.d \
         is merged only beside a config file in a directory of its own; if it holds anvil \
         site files, keep anvil.toml in its own directory (such as /etc/anvil/) with conf.d \
         beside it",
        confd.display(),
        std::fs::canonicalize(config_dir(config_path))
            .unwrap_or_else(|_| config_dir(config_path).to_path_buf())
            .display()
    ))
}

/// The main config file, then every `conf.d/*.toml` file beside it (dotfiles skipped),
/// sorted by filename. Just `[config_path]` when there is no `conf.d` directory, or when
/// the config file's directory is a broad one (see [`confd_dir`]). Any error
/// other than nothing at all at `conf.d` is fatal: a link there that does not resolve, one
/// that cannot be listed, an entry that cannot be read, more than [`MAX_CONFD_ENTRIES`]
/// entries, and (unix) a directory that is not [trusted](trust_problem). Each member is
/// checked when it is read (see [`read_member`]).
pub fn member_files(config_path: &Path) -> Result<Vec<PathBuf>, Diagnostic> {
    member_files_with(config_path, &crate::paths::system_broad_dirs())
}

/// [`member_files`] with `broad` as the broad directories (see [`confd_dir_with`]).
pub fn member_files_with(
    config_path: &Path,
    broad: &[PathBuf],
) -> Result<Vec<PathBuf>, Diagnostic> {
    let mut files = vec![config_path.to_path_buf()];
    let Some(dir) = confd_dir_with(config_path, broad) else {
        return Ok(files);
    };
    let cannot = |e: std::io::Error| diag(&dir, format!("cannot read conf.d directory: {e}"));
    // Only nothing at all at `conf.d` is "no conf.d": a link there that does not resolve
    // (dangling, a loop, a target that cannot be reached) is fatal like any other error.
    match std::fs::symlink_metadata(&dir) {
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(files),
        Err(e) => return Err(cannot(e)),
    }
    let meta = std::fs::metadata(&dir).map_err(cannot)?;
    if !meta.is_dir() {
        return Err(diag(&dir, "conf.d is not a directory".to_string()));
    }
    trusted(&dir, &meta, "the conf.d directory")?;
    let read = std::fs::read_dir(&dir).map_err(cannot)?;
    let mut extra = Vec::new();
    for (n, entry) in read.enumerate() {
        if n >= MAX_CONFD_ENTRIES {
            return Err(diag(
                &dir,
                format!("conf.d holds more than {MAX_CONFD_ENTRIES} entries"),
            ));
        }
        let entry = entry.map_err(|e| diag(&dir, format!("cannot read a conf.d entry: {e}")))?;
        if entry.file_name().as_encoded_bytes().first() == Some(&b'.') {
            continue;
        }
        let path = entry.path();
        if path.extension().is_some_and(|e| e == "toml") {
            extra.push(path);
        }
    }
    extra.sort();
    files.extend(extra);
    Ok(files)
}

/// Opens `path` for reading without blocking on open, so a FIFO (or a device) there is
/// refused by the checks after it rather than waiting forever for a writer.
#[cfg(unix)]
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(rustix::fs::OFlags::NONBLOCK.bits() as i32)
        .open(path)
}

#[cfg(not(unix))]
fn open_nonblocking(path: &Path) -> std::io::Result<std::fs::File> {
    std::fs::File::open(path)
}

/// The `conf.d` member `path` read whole, at most [`MAX_CONFD_FILE_BYTES`]. It is opened
/// without blocking, and the open handle (what a link leads to) must be a regular file,
/// trusted (see [`trust_problem`]) and within the cap before a byte is read.
fn read_member(path: &Path) -> Result<String, Diagnostic> {
    let cap = MAX_CONFD_FILE_BYTES;
    let cannot = |e: std::io::Error| diag(path, format!("cannot read file: {e}"));
    let too_big = || diag(path, format!("is larger than {cap} bytes"));
    let file = open_nonblocking(path).map_err(cannot)?;
    let meta = file.metadata().map_err(cannot)?;
    if !meta.is_file() {
        return Err(diag(path, "is not a regular file".to_string()));
    }
    trusted(path, &meta, "this conf.d file")?;
    if meta.len() > cap {
        return Err(too_big());
    }
    let mut src = String::new();
    // One byte past the cap tells a file that grew since the check from one that fits.
    file.take(cap + 1)
        .read_to_string(&mut src)
        .map_err(cannot)?;
    if src.len() as u64 > cap {
        return Err(too_big());
    }
    Ok(src)
}

fn line_of(src: &str, e: &toml::de::Error) -> Option<usize> {
    e.span()
        .map(|span| src[..span.start.min(src.len())].matches('\n').count() + 1)
}

fn parse_src(src: &str, path: &Path) -> Result<Table, Diagnostic> {
    src.parse::<Table>().map_err(|e| Diagnostic {
        file: path.to_path_buf(),
        line: line_of(src, &e),
        message: e.message().to_string(),
    })
}

/// What a `conf.d` file may hold, with the main schema's own types: a schema error in a
/// member is reported against that file, with its line.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct Member {
    #[serde(default)]
    sites: BTreeMap<String, Site>,
    #[serde(default)]
    upstreams: BTreeMap<String, Upstream>,
    #[serde(default)]
    maps: BTreeMap<String, MapDef>,
    #[serde(default)]
    lists: BTreeMap<String, ListDef>,
    #[serde(default)]
    handlers: MemberHandlers,
    #[serde(default)]
    listeners: Vec<MemberListener>,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct MemberHandlers {
    #[serde(default)]
    static_files: BTreeMap<String, StaticFiles>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
#[allow(dead_code)]
struct MemberListener {
    name: String,
    #[serde(default)]
    rules: Vec<Rule>,
}

/// Refuses any key of `table` (the member file `file`) that a `conf.d` file may not set,
/// naming it; `listeners` are the names the main file defines.
fn check_member(
    table: &Table,
    file: &Path,
    main: &Path,
    listeners: &BTreeSet<String>,
) -> Result<(), Diagnostic> {
    let refuse = |key: &str| {
        diag(
            file,
            format!(
                "`{key}` cannot be set in a conf.d file; conf.d files may hold only {ALLOWED}. \
                 Set it in the main config file {}",
                main.display()
            ),
        )
    };
    for (key, value) in table {
        match key.as_str() {
            "sites" | "upstreams" | "maps" | "lists" => {}
            "handlers" => {
                let Value::Table(handlers) = value else {
                    return Err(refuse("handlers"));
                };
                if let Some(other) = handlers.keys().find(|k| *k != "static_files") {
                    return Err(refuse(&format!("handlers.{other}")));
                }
            }
            "listeners" => {
                let Value::Array(entries) = value else {
                    return Err(refuse("listeners"));
                };
                for entry in entries {
                    let Value::Table(entry) = entry else {
                        return Err(refuse("listeners"));
                    };
                    let Some(name) = entry.get("name").and_then(Value::as_str) else {
                        return Err(diag(
                            file,
                            "a [[listeners]] entry in a conf.d file needs the `name` of a \
                             listener the main file defines"
                                .to_string(),
                        ));
                    };
                    if let Some(other) = entry.keys().find(|k| *k != "name" && *k != "rules") {
                        return Err(diag(
                            file,
                            format!(
                                "listener \"{name}\": `{other}` cannot be set in a conf.d \
                                 file; a conf.d [[listeners]] entry may hold only `name` and \
                                 `rules`. Set it in the main config file {}",
                                main.display()
                            ),
                        ));
                    }
                    if !listeners.contains(name) {
                        return Err(diag(
                            file,
                            format!(
                                "listener \"{name}\" is not defined in the main config file {}; \
                                 a conf.d file cannot add a listener, only `rules` for one the \
                                 main file defines",
                                main.display()
                            ),
                        ));
                    }
                }
            }
            other => return Err(refuse(other)),
        }
    }
    Ok(())
}

/// Which file defined each entry of a merged config: `(section, name)` to the file, where
/// `section` is one of [`ENTRY_SECTIONS`]. A file's entries are its own: no other file may
/// name them again.
pub type Sources = BTreeMap<(String, String), PathBuf>;

/// The tables whose entries each belong to one file.
pub const ENTRY_SECTIONS: [&str; 5] = [
    "sites",
    "upstreams",
    "maps",
    "lists",
    "handlers.static_files",
];

/// The table at the dotted `section` of `table`, if there is one.
fn section<'a>(table: &'a Table, section: &str) -> Option<&'a Table> {
    let mut t = table;
    for key in section.split('.') {
        t = t.get(key)?.as_table()?;
    }
    Some(t)
}

/// Records `file` as the definer of each entry it holds, refusing one an earlier file (in
/// `sources`) already defines: a file cannot add to or override another's entry.
fn claim(table: &Table, file: &Path, sources: &mut Sources) -> Result<(), Diagnostic> {
    for sec in ENTRY_SECTIONS {
        for name in section(table, sec).into_iter().flat_map(|t| t.keys()) {
            let key = (sec.to_string(), name.clone());
            if let Some(prev) = sources.get(&key) {
                return Err(diag(
                    file,
                    format!(
                        "[{sec}.{name}] is already defined in {}; each entry belongs to the \
                         one file that defines it, so another file cannot add to or override \
                         it",
                        prev.display()
                    ),
                ));
            }
            sources.insert(key, file.to_path_buf());
        }
    }
    Ok(())
}

/// Read and merge every file in `files` (in order: the main config file, then the
/// `conf.d` members) into one table. The main file is schema-checked alone and each
/// member against what a member may hold, so an error names its own file and line; the
/// caller still runs the result through the normal schema deserialize step.
pub fn merge_files(files: &[PathBuf]) -> Result<Table, Diagnostic> {
    merge_files_sourced(files).map(|(table, _)| table)
}

/// [`merge_files`], with which file defined each entry.
pub fn merge_files_sourced(files: &[PathBuf]) -> Result<(Table, Sources), Diagnostic> {
    let mut sources = Sources::new();
    let Some((main, members)) = files.split_first() else {
        return Ok((Table::new(), sources));
    };
    let src =
        std::fs::read_to_string(main).map_err(|e| diag(main, format!("cannot read file: {e}")))?;
    crate::refuse_incomplete(&src, main)?;
    let mut table = parse_src(&src, main)?;
    let config = crate::parse_str(&src, main)?;
    let listeners: BTreeSet<String> = config.listeners.into_iter().map(|l| l.name).collect();
    claim(&table, main, &mut sources)?;
    let mut merged = Table::new();
    // The main file's listeners as written: two of one name stay two, and are refused
    // as they would be with no conf.d, never merged into one.
    if let Some(own) = table.remove("listeners") {
        merged.insert("listeners".to_string(), own);
    }
    let mut owners: HashMap<String, PathBuf> = HashMap::new();
    merge_top_level(&mut merged, table, main, &mut owners)?;
    for file in members {
        let src = read_member(file)?;
        crate::refuse_incomplete(&src, file)?;
        let table = parse_src(&src, file)?;
        check_member(&table, file, main, &listeners)?;
        toml::from_str::<Member>(&src).map_err(|e| Diagnostic {
            file: file.to_path_buf(),
            line: line_of(&src, &e),
            message: e.message().to_string(),
        })?;
        claim(&table, file, &mut sources)?;
        merge_top_level(&mut merged, table, file, &mut owners)?;
    }
    Ok((merged, sources))
}

fn merge_top_level(
    base: &mut Table,
    incoming: Table,
    file: &Path,
    owners: &mut HashMap<String, PathBuf>,
) -> Result<(), Diagnostic> {
    for (key, value) in incoming {
        if key == "listeners" {
            merge_listeners(base, value, file)?;
            continue;
        }
        match base.get_mut(&key) {
            None => {
                owners.insert(key.clone(), file.to_path_buf());
                base.insert(key, value);
            }
            Some(existing) => merge_value(existing, value, &key, file, owners)?,
        }
    }
    Ok(())
}

/// Recursively merge `incoming` into `existing` at `path`. Tables merge key by key;
/// anything else (a second file setting the same scalar, array or inline table) is a
/// conflict, since only `[[listeners]]` has merge-by-name semantics.
fn merge_value(
    existing: &mut Value,
    incoming: Value,
    path: &str,
    file: &Path,
    owners: &mut HashMap<String, PathBuf>,
) -> Result<(), Diagnostic> {
    match (existing, incoming) {
        (Value::Table(existing), Value::Table(incoming)) => {
            for (key, value) in incoming {
                let full = format!("{path}.{key}");
                match existing.get_mut(&key) {
                    None => {
                        owners.insert(full, file.to_path_buf());
                        existing.insert(key, value);
                    }
                    Some(existing_value) => {
                        merge_value(existing_value, value, &full, file, owners)?
                    }
                }
            }
            Ok(())
        }
        (_, _) => {
            // The file that set `path`, or the nearest table above it.
            let mut key = path;
            let prev = loop {
                if let Some(p) = owners.get(key) {
                    break p.display().to_string();
                }
                match key.rsplit_once('.') {
                    Some((up, _)) => key = up,
                    None => break "an earlier file".to_string(),
                }
            };
            Err(Diagnostic {
                file: file.to_path_buf(),
                line: None,
                message: format!(
                    "`{path}` is already set in {prev}; a conf.d file cannot repeat or override it"
                ),
            })
        }
    }
}

fn merge_listeners(base: &mut Table, incoming: Value, file: &Path) -> Result<(), Diagnostic> {
    let bad_shape = |what: &str| Diagnostic {
        file: file.to_path_buf(),
        line: None,
        message: format!("`listeners` {what}"),
    };
    let Value::Array(incoming) = incoming else {
        return Err(bad_shape("must be an array of tables"));
    };
    let base_value = base
        .entry("listeners".to_string())
        .or_insert_with(|| Value::Array(Vec::new()));
    let Value::Array(base_array) = base_value else {
        return Err(bad_shape("must be an array of tables"));
    };
    for entry in incoming {
        let Value::Table(entry) = entry else {
            return Err(bad_shape("entries must be tables"));
        };
        let Some(name) = entry.get("name").and_then(Value::as_str) else {
            return Err(bad_shape(
                "entries need a `name` so conf.d files can merge rules onto them",
            ));
        };
        let name = name.to_owned();
        let existing = base_array.iter_mut().find_map(|v| match v {
            Value::Table(t) if t.get("name").and_then(Value::as_str) == Some(name.as_str()) => {
                Some(t)
            }
            _ => None,
        });
        match existing {
            None => base_array.push(Value::Table(entry)),
            Some(existing) => merge_listener_fields(existing, entry, &name, file)?,
        }
    }
    Ok(())
}

fn merge_listener_fields(
    existing: &mut Table,
    incoming: Table,
    name: &str,
    file: &Path,
) -> Result<(), Diagnostic> {
    for (key, value) in incoming {
        if key == "name" {
            continue;
        }
        if key == "rules" || key == "response" {
            let Value::Array(incoming_array) = value else {
                return Err(Diagnostic {
                    file: file.to_path_buf(),
                    line: None,
                    message: format!("listener \"{name}\": `{key}` must be an array"),
                });
            };
            match existing.get_mut(&key) {
                Some(Value::Array(existing_array)) => existing_array.extend(incoming_array),
                _ => {
                    existing.insert(key, Value::Array(incoming_array));
                }
            }
            continue;
        }
        match existing.get(&key) {
            None => {
                existing.insert(key, value);
            }
            Some(current) if *current == value => {}
            Some(_) => {
                return Err(Diagnostic {
                    file: file.to_path_buf(),
                    line: None,
                    message: format!(
                        "listener \"{name}\": `{key}` is set differently than where this listener was first defined; only `rules` and `response` may be added to from another file"
                    ),
                });
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    /// Writes `name` in `dir`, mode 644 on unix whatever the umask.
    fn write(dir: impl AsRef<Path>, name: &str, contents: &str) {
        let path = dir.as_ref().join(name);
        fs::write(&path, contents).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        }
    }

    #[test]
    fn no_conf_d_is_just_the_main_file() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(dir.path(), "anvil.toml", MAIN);
        assert_eq!(member_files(&main).unwrap(), vec![main.clone()]);
        let merged = merge_files(&member_files(&main).unwrap()).unwrap();
        assert!(merged.contains_key("listeners"));
    }

    #[test]
    fn conf_d_files_merge_in_sorted_order() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(dir.path(), "anvil.toml", MAIN);
        mkdir(&dir.path().join("conf.d"));
        write(dir.path().join("conf.d"), "20-b.toml", "[sites.b]\n");
        write(dir.path().join("conf.d"), "10-a.toml", "[sites.a]\n");
        let files = member_files(&main).unwrap();
        assert_eq!(
            files,
            vec![
                main.clone(),
                dir.path().join("conf.d/10-a.toml"),
                dir.path().join("conf.d/20-b.toml"),
            ]
        );
        let merged = merge_files(&files).unwrap();
        let sites = merged["sites"].as_table().unwrap();
        assert!(sites.contains_key("a"));
        assert!(sites.contains_key("b"));
    }

    #[test]
    fn duplicate_site_across_files_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(
            dir.path(),
            "anvil.toml",
            &format!("{MAIN}[sites.a]\nupstream = \"x\"\n"),
        );
        mkdir(&dir.path().join("conf.d"));
        write(
            dir.path().join("conf.d"),
            "10-a.toml",
            "[sites.a]\nupstream = \"y\"\n",
        );
        let err = merge_files(&member_files(&main).unwrap()).unwrap_err();
        assert!(
            err.message.contains("[sites.a] is already defined"),
            "{err:?}"
        );
    }

    #[test]
    fn listener_rules_merge_by_name_in_file_order() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(
            dir.path(),
            "anvil.toml",
            r#"
[[listeners]]
name = "https"
bind = ["0.0.0.0:443"]
tls = "auto"

[[listeners.rules]]
match = { path = "/healthz" }
then = [{ respond = { status = 200, body = "ok" } }]
"#,
        );
        mkdir(&dir.path().join("conf.d"));
        write(
            dir.path().join("conf.d"),
            "10-a.toml",
            r#"
[[listeners]]
name = "https"

[[listeners.rules]]
match = { host = "a.example.com" }
then = [{ site = "a" }]
"#,
        );
        write(
            dir.path().join("conf.d"),
            "zz-default.toml",
            r#"
[[listeners]]
name = "https"

[[listeners.rules]]
then = [{ deny = 404 }]
"#,
        );
        let merged = merge_files(&member_files(&main).unwrap()).unwrap();
        let listeners = merged["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 1);
        let https = listeners[0].as_table().unwrap();
        assert_eq!(https["bind"].as_array().unwrap().len(), 1);
        let rules = https["rules"].as_array().unwrap();
        assert_eq!(rules.len(), 3);
        // healthz first (main file), then the site rule, then the catch-all last.
        assert!(rules[2]["then"][0].get("deny").is_some());
    }

    #[test]
    fn conflicting_listener_field_is_an_error() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(
            dir.path(),
            "anvil.toml",
            "[[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:443\"]\n",
        );
        mkdir(&dir.path().join("conf.d"));
        write(
            dir.path().join("conf.d"),
            "10-a.toml",
            "[[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:8443\"]\n",
        );
        let err = merge_files(&member_files(&main).unwrap()).unwrap_err();
        assert!(err.message.contains("https"));
        assert!(err.message.contains("bind"));
    }

    /// Makes `dir`, mode 755 on unix whatever the umask.
    fn mkdir(dir: &Path) {
        fs::create_dir(dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(dir, fs::Permissions::from_mode(0o755)).unwrap();
        }
    }

    const MAIN: &str = "[[listeners]]\nname = \"https\"\nbind = [\"127.0.0.1:0\"]\n";

    /// A main config with one listener and a `conf.d` directory beside it.
    fn layout() -> (tempfile::TempDir, PathBuf, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(dir.path(), "anvil.toml", MAIN);
        let confd = dir.path().join("conf.d");
        mkdir(&confd);
        (dir, main, confd)
    }

    /// Regression (B1): a `conf.d` directory that cannot be read (as under the Landlock
    /// sandbox on a reload) was taken for "no conf.d", silently dropping every rule in it,
    /// a catch-all deny included.
    #[test]
    #[cfg(unix)]
    fn an_unreadable_conf_d_is_fatal_not_absent() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, main, confd) = layout();
        write(
            &confd,
            "zz-default.toml",
            "[[listeners]]\nname = \"https\"\n[[listeners.rules]]\nthen = [{ deny = 404 }]\n",
        );
        assert!(crate::load(&main).is_ok());
        fs::set_permissions(&confd, fs::Permissions::from_mode(0o000)).unwrap();
        let readable = fs::read_dir(&confd).is_ok();
        let result = crate::load(&main);
        fs::set_permissions(&confd, fs::Permissions::from_mode(0o755)).unwrap();
        if readable {
            // Running as root: the mode does not stop the read, nothing to prove here.
            return;
        }
        let errs = result.unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].file, confd, "{errs:?}");
        assert!(errs[0].message.contains("cannot read"), "{errs:?}");
    }

    /// Regression (B2): a `conf.d` file could set any key the main file left unset, the
    /// sandbox mode, the admin group, trusted proxies, a new listener or a listener's other
    /// fields among them. Each is refused, naming the member file and the key.
    #[test]
    fn a_conf_d_file_may_not_configure_the_server() {
        let cases: &[(&str, &str)] = &[
            ("[global.sandbox]\nmode = \"off\"\n", "global"),
            ("[global]\nadmin_group = \"staff\"\n", "global"),
            ("[global.limits]\nmax_connections = 1\n", "global"),
            (
                "[trusted_proxies.cf]\nlist = \"x\"\nheader = \"X-Real-IP\"\n",
                "trusted_proxies",
            ),
            (
                "[stick_tables.t]\nkey = \"src_ip\"\nsize = 10\nexpire = \"1m\"\nstore = [\"conn_cur\"]\n",
                "stick_tables",
            ),
            ("[tls]\ncert_dir = \"/tmp\"\n", "tls"),
            ("[acme]\nemail = \"a@b.c\"\nstore = \"/tmp/s\"\n", "acme"),
            ("[x402]\npay_to = \"0x0\"\n", "x402"),
            ("[asn]\ndatabase = \"a.mmdb\"\n", "asn"),
            (
                "[handlers.click_redirect]\nclick_server_url = \"http://c.internal/\"\n",
                "handlers.click_redirect",
            ),
            (
                "[[listeners]]\nname = \"extra\"\nbind = [\"0.0.0.0:8080\"]\n",
                "extra",
            ),
            (
                "[[listeners]]\nname = \"https\"\ndefault_site = \"a\"\n",
                "default_site",
            ),
            (
                "[[listeners]]\nname = \"https\"\n[[listeners.response]]\ndel_header = \"x\"\n",
                "response",
            ),
        ];
        for (text, key) in cases {
            let (_dir, main, confd) = layout();
            write(&confd, "10-a.toml", text);
            let errs = crate::load(&main).expect_err(text);
            assert!(
                errs.iter().any(|e| e.file == confd.join("10-a.toml")
                    && e.message.contains(key)
                    && e.message.contains("conf.d")),
                "{text}: {errs:?}"
            );
        }
    }

    /// Regression (B2): `.x.toml` and editor files such as `.#x.toml` were merged.
    #[test]
    fn dotfiles_in_conf_d_are_skipped() {
        let (_dir, main, confd) = layout();
        write(&confd, ".x.toml", "[global.sandbox]\nmode = \"off\"\n");
        write(&confd, ".#x.toml", "not toml at all [");
        write(&confd, "10-a.toml", "[sites.a]\n");
        let loaded = crate::load(&main).unwrap();
        assert_eq!(
            loaded.config.global.sandbox,
            crate::schema::Sandbox::default()
        );
        assert!(loaded.config.sites.contains_key("a"));
    }

    /// Regression (B2): a `conf.d` file or directory others may write was trusted like the
    /// main config.
    #[test]
    #[cfg(unix)]
    fn a_group_or_world_writable_conf_d_or_member_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        for mode in [0o664, 0o646] {
            let (_dir, main, confd) = layout();
            let file = confd.join("10-a.toml");
            write(&confd, "10-a.toml", "[sites.a]\n");
            fs::set_permissions(&file, fs::Permissions::from_mode(mode)).unwrap();
            let errs = crate::load(&main).unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.file == file && e.message.contains("writable")),
                "{mode:o}: {errs:?}"
            );
        }
        for mode in [0o775, 0o757] {
            let (_dir, main, confd) = layout();
            write(&confd, "10-a.toml", "[sites.a]\n");
            fs::set_permissions(&confd, fs::Permissions::from_mode(mode)).unwrap();
            let errs = crate::load(&main).unwrap_err();
            assert!(
                errs.iter()
                    .any(|e| e.file == confd && e.message.contains("writable")),
                "{mode:o}: {errs:?}"
            );
        }
    }

    /// A schema error in a `conf.d` file names that file and its line, not the main file.
    #[test]
    fn a_schema_error_in_a_member_names_the_member_and_line() {
        let (_dir, main, confd) = layout();
        write(
            &confd,
            "10-a.toml",
            "[upstreams.a]\nservers = [\"127.0.0.1:1\"]\n\n[sites.a]\nupstreem = \"a\"\n",
        );
        let errs = crate::load(&main).unwrap_err();
        assert_eq!(errs.len(), 1, "{errs:?}");
        assert_eq!(errs[0].file, confd.join("10-a.toml"), "{errs:?}");
        assert_eq!(errs[0].line, Some(5), "{errs:?}");
        assert!(errs[0].message.contains("upstreem"), "{errs:?}");
    }

    /// Allowed: sites, upstreams, maps, lists, static roots, and rules for a main-file
    /// listener, appended in file order.
    #[test]
    fn a_conf_d_file_may_add_sites_and_listener_rules() {
        let (dir, main, confd) = layout();
        write(dir.path(), "m.map", "a.test a\n");
        write(dir.path(), "l.list", "a.test\n");
        let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
        write(
            &confd,
            "10-a.toml",
            &format!(
                "[upstreams.a]\nservers = [\"127.0.0.1:1\"]\n[sites.a]\nupstream = \"a\"\n\
                 [maps.m]\nfile = \"m.map\"\n[lists.l]\nfile = \"l.list\"\nkind = \"host\"\n\
                 [handlers.static_files.www]\nroot = {:?}\n\
                 [[listeners]]\nname = \"https\"\n[[listeners.rules]]\n\
                 match = {{ host = \"a.test\" }}\nthen = [{{ site = \"a\" }}]\n",
                www.path().display().to_string()
            ),
        );
        let loaded = crate::load(&main).unwrap_or_else(|e| panic!("{e:?}"));
        let c = &loaded.config;
        assert!(c.sites.contains_key("a") && c.upstreams.contains_key("a"));
        assert!(c.maps.contains_key("m") && c.lists.contains_key("l"));
        assert!(c.handlers.static_files.contains_key("www"));
        assert_eq!(c.listeners.len(), 1);
        assert_eq!(c.listeners[0].rules.len(), 1);
    }

    /// Bounded: at most `MAX_CONFD_ENTRIES` entries are read; one more is refused.
    #[test]
    fn conf_d_entries_are_bounded() {
        let (_dir, main, confd) = layout();
        write(&confd, "10-a.toml", "[sites.a]\n");
        for n in 1..MAX_CONFD_ENTRIES {
            write(&confd, &format!("note-{n}.txt"), "");
        }
        assert_eq!(member_files(&main).unwrap().len(), 2);
        write(&confd, "one-too-many.txt", "");
        let err = member_files(&main).unwrap_err();
        assert_eq!(err.file, confd);
        assert!(err.message.contains("more than 1024 entries"), "{err:?}");
    }

    /// Bounded: a member over `MAX_CONFD_FILE_BYTES` is refused without being read.
    #[test]
    fn a_conf_d_file_over_the_size_cap_is_refused() {
        let (_dir, main, confd) = layout();
        let file = confd.join("10-a.toml");
        let mut text = String::from("[sites.a]\n");
        text.push_str(&"#".repeat(MAX_CONFD_FILE_BYTES as usize - text.len()));
        fs::write(&file, &text).unwrap();
        assert!(crate::load(&main).is_ok());
        fs::File::options()
            .write(true)
            .open(&file)
            .unwrap()
            .set_len(MAX_CONFD_FILE_BYTES + 1)
            .unwrap();
        let errs = crate::load(&main).unwrap_err();
        assert_eq!(errs[0].file, file, "{errs:?}");
        assert!(errs[0].message.contains("larger than"), "{errs:?}");
    }

    /// A member that cannot be read is fatal and named, never skipped.
    #[test]
    #[cfg(unix)]
    fn an_unreadable_member_is_fatal() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, main, confd) = layout();
        let file = confd.join("10-a.toml");
        write(&confd, "10-a.toml", "[sites.a]\n");
        fs::set_permissions(&file, fs::Permissions::from_mode(0o000)).unwrap();
        if fs::read(&file).is_ok() {
            return; // root
        }
        let errs = crate::load(&main).unwrap_err();
        assert_eq!(errs[0].file, file, "{errs:?}");
        assert!(errs[0].message.contains("cannot read"), "{errs:?}");
    }

    /// A conflict names the file that set the key first, even when it set a table above.
    #[test]
    fn a_conflict_names_the_first_file() {
        let (dir, main, confd) = layout();
        write(
            dir.path(),
            "anvil.toml",
            &format!("{MAIN}[upstreams.a]\nservers = [\"127.0.0.1:1\"]\n"),
        );
        write(
            &confd,
            "10-a.toml",
            "[upstreams.a]\nservers = [\"127.0.0.1:2\"]\n",
        );
        let errs = crate::load(&main).unwrap_err();
        assert_eq!(errs[0].file, confd.join("10-a.toml"));
        assert!(
            errs[0].message.contains(&main.display().to_string()),
            "{errs:?}"
        );
    }

    /// Regression: a `conf.d` file could add to an entry another file defined (rules for a
    /// site the main file defines, run for that site; a field that file left unset). Each
    /// site, upstream, map, list and static root belongs to the one file that defines it;
    /// naming it again in a later file is refused, naming both files.
    #[test]
    fn a_conf_d_file_may_not_add_to_an_entry_another_file_defines() {
        let www = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
        let root = format!("root = {:?}\n", www.path().display().to_string());
        let cases: Vec<(String, String, &str)> = vec![
            (
                "[sites.a]\nupstream = \"u\"\n".into(),
                "[[sites.a.rules]]\nthen = [{ deny = 403 }]\n".into(),
                "[sites.a]",
            ),
            (
                "[sites.a]\n".into(),
                "[sites.a]\nupstream = \"u\"\n".into(),
                "[sites.a]",
            ),
            (
                "[upstreams.u]\nservers = [\"127.0.0.1:1\"]\n".into(),
                "[upstreams.u]\nservers = [\"127.0.0.1:1\"]\nconnect_timeout = \"1s\"\n".into(),
                "[upstreams.u]",
            ),
            (
                "[maps.m]\nfile = \"m.map\"\n".into(),
                "[maps.m]\nfile = \"other.map\"\n".into(),
                "[maps.m]",
            ),
            (
                "[lists.l]\nfile = \"l.list\"\nkind = \"host\"\n".into(),
                "[lists.l]\nfile = \"l.list\"\nkind = \"cidr\"\n".into(),
                "[lists.l]",
            ),
            (
                format!("[handlers.static_files.w]\n{root}"),
                format!("[handlers.static_files.w]\n{root}fallback = \"index.html\"\n"),
                "[handlers.static_files.w]",
            ),
        ];
        for (first, second, entry) in &cases {
            // The main file then a member, and one member then a later one.
            for in_main in [true, false] {
                let (dir, main, confd) = layout();
                let first_file = if in_main {
                    write(dir.path(), "anvil.toml", &format!("{MAIN}{first}"));
                    main.clone()
                } else {
                    write(&confd, "10-a.toml", first);
                    confd.join("10-a.toml")
                };
                write(&confd, "20-b.toml", second);
                let err = merge_files(&member_files(&main).unwrap())
                    .expect_err(&format!("{entry} in_main={in_main}"));
                assert_eq!(err.file, confd.join("20-b.toml"), "{err:?}");
                assert!(
                    err.message.contains(entry)
                        && err.message.contains("already defined")
                        && err.message.contains(&first_file.display().to_string()),
                    "{entry} in_main={in_main}: {err:?}"
                );
            }
        }
    }

    /// Regression: with a `conf.d` member present, two `[[listeners]]` entries of the same
    /// name in the main file were merged into one, where the main file alone is refused
    /// for it. The main file's listeners are taken as written.
    #[test]
    fn duplicate_listener_names_in_the_main_file_are_not_merged() {
        let (dir, main, confd) = layout();
        write(
            dir.path(),
            "anvil.toml",
            &format!("{MAIN}{MAIN}[[listeners.rules]]\nthen = [{{ deny = 403 }}]\n"),
        );
        write(&confd, "10-a.toml", "[sites.a]\n");
        let merged = merge_files(&member_files(&main).unwrap()).unwrap();
        let listeners = merged["listeners"].as_array().unwrap();
        assert_eq!(listeners.len(), 2, "{listeners:?}");
    }

    /// Regression: a static root refused for a root set in a `conf.d` file named the main
    /// file. The refusal names the file that set it.
    #[test]
    fn a_refused_static_root_names_the_file_that_set_it() {
        let (dir, main, confd) = layout();
        let root = format!("root = {:?}\n", dir.path().display().to_string());
        write(
            &confd,
            "10-a.toml",
            &format!("[handlers.static_files.w]\n{root}"),
        );
        let errs = crate::load(&main).unwrap_err();
        assert!(!errs.is_empty());
        for e in &errs {
            assert_eq!(e.file, confd.join("10-a.toml"), "{errs:?}");
        }
        fs::remove_file(confd.join("10-a.toml")).unwrap();
        write(
            dir.path(),
            "anvil.toml",
            &format!("{MAIN}[handlers.static_files.w]\n{root}"),
        );
        write(&confd, "10-a.toml", "[sites.a]\n");
        let errs = crate::load(&main).unwrap_err();
        assert!(!errs.is_empty());
        for e in &errs {
            assert_eq!(e.file, main, "{errs:?}");
        }
    }

    /// Regression: a `conf.d` that is a dangling link was taken for "no conf.d", silently
    /// dropping every rule it was meant to hold. A link that does not resolve is fatal.
    #[test]
    #[cfg(unix)]
    fn a_dangling_conf_d_link_is_fatal() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(dir.path(), "anvil.toml", MAIN);
        let confd = dir.path().join("conf.d");
        std::os::unix::fs::symlink(dir.path().join("gone"), &confd).unwrap();
        let err = member_files(&main).unwrap_err();
        assert_eq!(err.file, confd, "{err:?}");
        assert!(err.message.contains("cannot read"), "{err:?}");
        assert!(crate::load(&main).is_err());
    }

    /// Regression: a FIFO in `conf.d` blocked `validate`, startup or a reload forever on
    /// open. It is opened without blocking and refused as not a regular file.
    #[test]
    #[cfg(unix)]
    fn a_fifo_member_is_refused_without_hanging() {
        let (_dir, main, confd) = layout();
        let fifo = confd.join("10-a.toml");
        let made = std::process::Command::new("mkfifo")
            .arg(&fifo)
            .status()
            .unwrap();
        assert!(made.success());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let _ = tx.send(crate::load(&main));
        });
        let result = rx
            .recv_timeout(std::time::Duration::from_secs(10))
            .expect("loading a config with a FIFO in conf.d hung");
        let errs = result.unwrap_err();
        assert_eq!(errs[0].file, fifo, "{errs:?}");
        assert!(errs[0].message.contains("not a regular file"), "{errs:?}");
    }

    /// Regression: a `conf.d` directory or file another user owns was trusted like the main
    /// config. It must be owned by root or by the user anvil runs as, as well as writable
    /// by its owner only.
    #[test]
    #[cfg(unix)]
    fn conf_d_must_be_owned_by_root_or_anvils_user() {
        assert_eq!(trust_problem(0o644, 0, 1000), None);
        assert_eq!(trust_problem(0o755, 1000, 1000), None);
        assert_eq!(trust_problem(0o600, 0, 0), None);
        for (owner, euid) in [(1001, 1000), (1001, 0)] {
            let problem = trust_problem(0o644, owner, euid).expect("another user's file");
            assert!(problem.contains("owned by uid 1001"), "{problem}");
        }
        for (mode, owner) in [(0o664, 1000), (0o646, 0), (0o775, 0)] {
            let problem = trust_problem(mode, owner, 1000).expect("writable");
            assert!(problem.contains("writable"), "{problem}");
        }
    }

    /// Ruling R7: `conf.d` is looked for only beside a config file whose directory is not
    /// a broad one, so `/etc/anvil.toml` never merges OpenRC's `/etc/conf.d`.
    #[test]
    fn conf_d_beside_a_config_in_a_broad_directory_is_not_read() {
        let (dir, main, confd) = layout();
        write(&confd, "10-a.toml", "[sites.a]\n");
        let resolved = fs::canonicalize(dir.path()).unwrap();
        assert_eq!(member_files_with(&main, &[]).unwrap().len(), 2);
        assert_eq!(
            member_files_with(&main, std::slice::from_ref(&resolved)).unwrap(),
            vec![main.clone()]
        );
        assert_eq!(confd_dir_with(&main, std::slice::from_ref(&resolved)), None);
        // With the real list: /etc is one, so /etc/anvil.toml has no conf.d.
        assert_eq!(confd_dir(Path::new("/etc/anvil.toml")), None);
        assert_eq!(confd_dir(&main), Some(confd));
    }

    /// Audit M1: whether `conf.d` is read depended on `$HOME`, so the same files merged for
    /// one user and not for another (a `sudo anvil validate` against the service's run).
    /// Only the fixed broad directories decide it now.
    #[test]
    fn the_conf_d_decision_does_not_depend_on_home() {
        let fixed: Vec<PathBuf> = std::iter::once(PathBuf::from("/"))
            .chain(
                crate::paths::BROAD_DIRS
                    .iter()
                    .filter_map(|d| fs::canonicalize(d).ok()),
            )
            .collect();
        assert_eq!(crate::paths::system_broad_dirs(), fixed);
        let Some(home) = std::env::var_os("HOME").and_then(|h| fs::canonicalize(h).ok()) else {
            return;
        };
        if fixed.contains(&home) {
            return; // `/root` for root: broad by the fixed list
        }
        let main = home.join("anvil.toml");
        assert_eq!(confd_dir(&main), Some(home.join("conf.d")));
        assert_eq!(skipped_confd(&main), None);
    }

    /// Audit M1: a `conf.d` beside a config in a broad directory is skipped without a
    /// word, so an operator who put `anvil.toml` in `/etc` lost every site in it. The
    /// skip is now named, with the fix.
    #[test]
    fn a_conf_d_skipped_beside_a_config_in_a_broad_directory_is_named() {
        let (dir, main, confd) = layout();
        let broad = [fs::canonicalize(dir.path()).unwrap()];
        assert_eq!(skipped_confd_with(&main, &broad), Some(confd.clone()));
        let w = skipped_confd_warning_with(&main, &broad).expect("a warning");
        assert!(w.contains(&confd.display().to_string()), "{w}");
        assert!(w.contains("/etc/anvil/"), "{w}");
        // A link at `conf.d`, even one leading nowhere, is an entry there too.
        fs::remove_dir(&confd).unwrap();
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(dir.path().join("nowhere"), &confd).unwrap();
            assert_eq!(skipped_confd_with(&main, &broad), Some(confd));
        }
    }

    /// The warning names the config's directory resolved, not as spelled: a relative or
    /// dotted path printed "directly in ., a broad directory".
    #[test]
    fn the_skipped_conf_d_warning_names_the_resolved_directory() {
        let (dir, _main, _confd) = layout();
        fs::create_dir(dir.path().join("sub")).unwrap();
        let resolved = fs::canonicalize(dir.path()).unwrap();
        let dotted = dir.path().join("sub").join("..").join("anvil.toml");
        let w = skipped_confd_warning_with(&dotted, std::slice::from_ref(&resolved))
            .expect("a warning");
        assert!(
            w.contains(&format!("directly in {}, a broad", resolved.display())),
            "{w}"
        );
    }

    /// No warning when nothing is at `conf.d`, or when the config's directory is not broad.
    #[test]
    fn no_conf_d_warning_without_a_skipped_conf_d() {
        let (dir, main, confd) = layout();
        let broad = [fs::canonicalize(dir.path()).unwrap()];
        assert_eq!(skipped_confd_with(&main, &[]), None);
        assert_eq!(skipped_confd_warning_with(&main, &[]), None);
        fs::remove_dir(&confd).unwrap();
        assert_eq!(skipped_confd_with(&main, &broad), None);
        assert_eq!(skipped_confd_warning_with(&main, &broad), None);
    }

    /// Edge: a directory named like a member (`x.toml/`) is refused as not a regular file,
    /// not skipped.
    #[test]
    fn a_directory_named_like_a_member_is_refused() {
        let (_dir, main, confd) = layout();
        mkdir(&confd.join("10-a.toml"));
        let errs = crate::load(&main).unwrap_err();
        assert_eq!(errs[0].file, confd.join("10-a.toml"), "{errs:?}");
        assert!(errs[0].message.contains("not a regular file"), "{errs:?}");
    }

    /// Edge: a member that is a link is judged by the file it leads to, so a link with a
    /// trusted mode to a file its group may write is refused.
    #[test]
    #[cfg(unix)]
    fn a_linked_member_is_judged_by_its_target() {
        use std::os::unix::fs::PermissionsExt;
        let (dir, main, confd) = layout();
        write(dir.path(), "target.toml", "[sites.a]\n");
        let target = dir.path().join("target.toml");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o664)).unwrap();
        std::os::unix::fs::symlink(&target, confd.join("10-a.toml")).unwrap();
        let errs = crate::load(&main).unwrap_err();
        assert_eq!(errs[0].file, confd.join("10-a.toml"), "{errs:?}");
        assert!(errs[0].message.contains("writable"), "{errs:?}");
        fs::set_permissions(&target, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(crate::load(&main).is_ok());
    }
}
