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
