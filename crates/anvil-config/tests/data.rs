use anvil_config::{read_list_file, read_map_file};
use std::fs;
use tempfile::tempdir;

#[test]
fn crlf_bom_and_whitespace_are_tolerated() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("m.map");
    fs::write(
        &p,
        "\u{feff}# c\r\nA.example.com  site_a  \r\n\r\nb.example.com\tsite_b\r\n",
    )
    .unwrap();
    let f = read_map_file(&p).unwrap();
    assert_eq!(f.entries.len(), 2);
    assert_eq!(
        (
            f.entries[0].line,
            f.entries[0].key.as_str(),
            f.entries[0].value.as_deref()
        ),
        (2, "A.example.com", Some("site_a"))
    );
    assert_eq!(f.entries[1].line, 4);
}

#[test]
fn map_line_with_three_fields_is_an_error() {
    let dir = tempdir().unwrap();
    let p = dir.path().join("m.map");
    fs::write(&p, "a b c\n").unwrap();
    let errs = read_map_file(&p).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].line, Some(1));
    assert!(errs[0].message.contains("2 fields"), "{}", errs[0].message);
}

#[test]
fn list_lines_have_no_value_and_reject_extra_fields() {
    let dir = tempdir().unwrap();
    let ok = dir.path().join("ok.lst");
    fs::write(&ok, "# c\n10.0.0.0/8\n").unwrap();
    let f = read_list_file(&ok).unwrap();
    assert_eq!(f.entries.len(), 1);
    assert_eq!(f.entries[0].value, None);
    assert_eq!(f.entries[0].line, 2);

    let bad = dir.path().join("bad.lst");
    fs::write(&bad, "a b\n").unwrap();
    let errs = read_list_file(&bad).unwrap_err();
    assert_eq!(errs[0].line, Some(1));
    assert!(errs[0].message.contains("1 field"), "{}", errs[0].message);
}

#[test]
fn load_resolves_paths_relative_to_config_and_collects_all_errors() {
    let dir = tempdir().unwrap();
    let conf = dir.path().join("conf");
    fs::create_dir_all(conf.join("lists")).unwrap();
    fs::write(conf.join("lists/y.lst"), "ok\nbad line\n").unwrap();
    let cfg = conf.join("anvil.toml");
    fs::write(
        &cfg,
        r#"
[maps.x]
file = "maps/x.map"

[lists.y]
file = "lists/y.lst"
kind = "string"

[[listeners]]
name = "main"
bind = ["0.0.0.0:80"]
"#,
    )
    .unwrap();
    let errs = anvil_config::load(&cfg).unwrap_err();
    assert_eq!(errs.len(), 2);
    assert!(errs.iter().any(|d| d.file == conf.join("maps/x.map")));
    assert!(errs.iter().any(|d| d.line == Some(2)));
}

#[test]
fn load_returns_data_and_a_single_diagnostic_on_bad_config() {
    let dir = tempdir().unwrap();
    fs::write(dir.path().join("m.map"), "a.example.com site_a\n").unwrap();
    let cfg = dir.path().join("anvil.toml");
    fs::write(
        &cfg,
        "[maps.m]\nfile = \"m.map\"\n[[listeners]]\nname = \"l\"\nbind = []\n",
    )
    .unwrap();
    let loaded = anvil_config::load(&cfg).unwrap();
    assert_eq!(loaded.config_path, cfg);
    assert_eq!(loaded.data.maps["m"].entries.len(), 1);
    assert_eq!(loaded.data.maps["m"].path, dir.path().join("m.map"));

    // A config syntax error returns that one diagnostic and reads no data files.
    let broken = dir.path().join("broken.toml");
    fs::write(&broken, "[maps.m\nfile = \"missing.map\"\n").unwrap();
    let errs = anvil_config::load(&broken).unwrap_err();
    assert_eq!(errs.len(), 1);
    assert_eq!(errs[0].file, broken);
}

/// Regression: a relative `[handlers.static_files]` root resolved against the process's
/// working directory, unlike every other relative path in the config (maps, lists,
/// `[asn]`), which resolve against the config file's directory.
#[test]
fn a_relative_static_root_resolves_against_the_config_directory() {
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let conf = dir.path().join("conf");
    fs::create_dir(&conf).unwrap();
    fs::create_dir(dir.path().join("www")).unwrap();
    let path = conf.join("anvil.toml");
    fs::write(
        &path,
        "[handlers.static_files.w]\nroot = \"../www\"\n\n[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n",
    )
    .unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|e| panic!("{e:?}"));
    // Resolved once, canonical: nothing after the load joins it again.
    let www = fs::canonicalize(dir.path().join("www")).unwrap();
    assert_eq!(loaded.config.handlers.static_files["w"].root, www);
    // An absolute root resolves to the same place.
    let abs = dir.path().join("www");
    fs::write(
        &path,
        format!(
            "[handlers.static_files.w]\nroot = {:?}\n\n[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n",
            abs.display().to_string()
        ),
    )
    .unwrap();
    let loaded = anvil_config::load(&path).unwrap();
    assert_eq!(loaded.config.handlers.static_files["w"].root, www);
}

/// Regression caught: the default `index` changes (an old two-key config stops serving
/// `index.html`), or the new keys fail to parse (`error_pages` integer keys, the
/// `precompressed` names) or an unknown key is accepted.
#[test]
fn static_files_new_keys_parse_and_default_to_todays_behaviour() {
    let dir = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    fs::create_dir(dir.path().join("www")).unwrap();
    fs::create_dir(dir.path().join("conf")).unwrap();
    let path = dir.path().join("conf/anvil.toml");
    let tail = "\n[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n";
    fs::write(
        &path,
        format!("[handlers.static_files.w]\nroot = \"../www\"\n{tail}"),
    )
    .unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|e| panic!("{e:?}"));
    let w = &loaded.config.handlers.static_files["w"];
    assert_eq!(w.index, vec!["index.html".to_owned()]);
    assert!(w.try_files.is_empty() && w.precompressed.is_empty());
    assert!(w.error_pages.is_empty() && w.deny.is_empty());

    fs::write(
        &path,
        format!(
            "[handlers.static_files.w]\nroot = \"../www\"\nindex = [\"a.html\", \"b.html\"]\n\
             try_files = [\"{{path}}\", \"{{path}}.html\"]\nprecompressed = [\"br\", \"gz\"]\n\
             error_pages = {{ 404 = \"404.html\", 500 = \"500.html\" }}\ndeny = [\".map\"]\n{tail}"
        ),
    )
    .unwrap();
    let loaded = anvil_config::load(&path).unwrap_or_else(|e| panic!("{e:?}"));
    let w = &loaded.config.handlers.static_files["w"];
    assert_eq!(w.index, ["a.html", "b.html"]);
    assert_eq!(w.try_files, ["{path}", "{path}.html"]);
    assert_eq!(
        w.precompressed,
        [
            anvil_config::schema::Precompressed::Br,
            anvil_config::schema::Precompressed::Gz
        ]
    );
    assert_eq!(w.error_pages[&404], "404.html");
    assert_eq!(w.error_pages[&500], "500.html");
    assert_eq!(w.deny, [".map"]);

    fs::write(
        &path,
        format!("[handlers.static_files.w]\nroot = \"../www\"\nbogus = 1\n{tail}"),
    )
    .unwrap();
    assert!(anvil_config::load(&path).is_err());
}
