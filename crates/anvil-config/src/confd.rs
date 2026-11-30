//! `conf.d/`: an optional sibling directory of extra TOML files, merged into the main
//! config before the schema is applied. Lets one site own one file instead of every site
//! sharing the same `anvil.toml`.
//!
//! Files merge in this order: the main config file, then every `*.toml` file under
//! `conf.d/` next to it, sorted by filename. A top-level key may be set by only one file;
//! setting it again anywhere else is a validate-time error naming both files. The one
//! exception is `[[listeners]]`: entries merge by `name`, so a listener's `bind`/`tls` can
//! be declared once in the main file while each `conf.d` file appends its own `rules` (and
//! `response`) to that same listener. Because rules are appended in file order, a rule
//! that must run last (a catch-all `deny`) belongs in a `conf.d` file whose name sorts last
//! (`zz-default.toml`, say) rather than in the main file.

use crate::Diagnostic;
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use toml::{Table, Value};

/// The main config file, then every `conf.d/*.toml` file beside it, sorted by filename.
/// Just `[config_path]` when there is no `conf.d` directory.
pub fn member_files(config_path: &Path) -> Vec<PathBuf> {
    let mut files = vec![config_path.to_path_buf()];
    let dir = config_path.with_file_name("conf.d");
    let Ok(read) = std::fs::read_dir(&dir) else {
        return files;
    };
    let mut extra: Vec<PathBuf> = read
        .filter_map(|e| e.ok())
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|e| e == "toml"))
        .collect();
    extra.sort();
    files.extend(extra);
    files
}

fn read_table(path: &Path) -> Result<Table, Diagnostic> {
    let src = std::fs::read_to_string(path).map_err(|e| Diagnostic {
        file: path.to_path_buf(),
        line: None,
        message: format!("cannot read file: {e}"),
    })?;
    src.parse::<Table>().map_err(|e| {
        let line = e
            .span()
            .map(|span| src[..span.start.min(src.len())].matches('\n').count() + 1);
        Diagnostic {
            file: path.to_path_buf(),
            line,
            message: e.message().to_string(),
        }
    })
}

/// Read and merge every file in `files` (in order) into one table. The caller still runs
/// the result through the normal schema deserialize step.
pub fn merge_files(files: &[PathBuf]) -> Result<Table, Diagnostic> {
    let mut merged = Table::new();
    let mut owners: HashMap<String, PathBuf> = HashMap::new();
    for file in files {
        let table = read_table(file)?;
        merge_top_level(&mut merged, table, file, &mut owners)?;
    }
    Ok(merged)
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
            let prev = owners
                .get(path)
                .map(|p| p.display().to_string())
                .unwrap_or_else(|| "an earlier file".to_string());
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

    fn write(dir: impl AsRef<Path>, name: &str, contents: &str) {
        fs::write(dir.as_ref().join(name), contents).unwrap();
    }

    #[test]
    fn no_conf_d_is_just_the_main_file() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(dir.path(), "anvil.toml", "[global]\n");
        assert_eq!(member_files(&main), vec![main.clone()]);
        let merged = merge_files(&member_files(&main)).unwrap();
        assert!(merged.contains_key("global"));
    }

    #[test]
    fn conf_d_files_merge_in_sorted_order() {
        let dir = tempfile::tempdir().unwrap();
        let main = dir.path().join("anvil.toml");
        write(dir.path(), "anvil.toml", "[global]\n");
        fs::create_dir(dir.path().join("conf.d")).unwrap();
        write(dir.path().join("conf.d"), "20-b.toml", "[sites.b]\n");
        write(dir.path().join("conf.d"), "10-a.toml", "[sites.a]\n");
        let files = member_files(&main);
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
        write(dir.path(), "anvil.toml", "[sites.a]\nupstream = \"x\"\n");
        fs::create_dir(dir.path().join("conf.d")).unwrap();
        write(
            dir.path().join("conf.d"),
            "10-a.toml",
            "[sites.a]\nupstream = \"y\"\n",
        );
        let err = merge_files(&member_files(&main)).unwrap_err();
        assert!(err.message.contains("sites.a.upstream"));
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
        fs::create_dir(dir.path().join("conf.d")).unwrap();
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
        let merged = merge_files(&member_files(&main)).unwrap();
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
        fs::create_dir(dir.path().join("conf.d")).unwrap();
        write(
            dir.path().join("conf.d"),
            "10-a.toml",
            "[[listeners]]\nname = \"https\"\nbind = [\"0.0.0.0:8443\"]\n",
        );
        let err = merge_files(&member_files(&main)).unwrap_err();
        assert!(err.message.contains("https"));
        assert!(err.message.contains("bind"));
    }
}
