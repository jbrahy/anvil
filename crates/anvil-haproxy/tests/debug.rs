//! `Debug` output of anything holding config text must not show it. All hosts are examples.

use anvil_haproxy::{map, parse};
use std::fmt::Debug;

const SECRET: &str = "pl4nteds3cret";

/// Neither form of `Debug` holds the secret, and both hold every word of `wanted`, so an
/// empty impl does not pass.
#[track_caller]
fn hidden(value: &impl Debug, wanted: &[&str]) {
    for text in [format!("{value:?}"), format!("{value:#?}")] {
        assert!(!text.contains(SECRET), "{text}");
        for w in wanted {
            assert!(text.contains(w), "no {w:?} in {text}");
        }
    }
}

/// The secret in directive arguments, header words, preprocessor lines, a file path, a
/// value the output copies, a value the report lists and a map file.
fn config() -> String {
    format!(
        "global\n .notice \"{SECRET}\"\n setenv A {SECRET}\n\
         userlist ops\n user a insecure-password {SECRET}\n\
         defaults\n mode http\n\
         frontend web\n bind 127.0.0.1:1\n \
         http-request set-header x-plain {SECRET}\n \
         frobnicate {SECRET}\n \
         acl a src -f {SECRET}.lst\n \
         use_backend %[req.hdr(host),lower,map(hosts.map)]\n default_backend app\n\
         backend app\n server a 127.0.0.1:2\n\
         listen extra {SECRET}:1\n"
    )
}

/// Regression: a derived `Debug` on the parser's model prints arguments, which hold
/// passwords and tokens.
#[test]
fn the_parser_model_shows_names_lines_and_counts_only() {
    let cfg = parse(&config()).unwrap();
    hidden(&cfg, &["Frontend", "web", "http-request", "setenv"]);
    let user = &cfg.sections[1];
    hidden(user, &["ops", "line: 4"]);
    hidden(&user.directives[0], &["user", "line: 5", "args: 3"]);
    let listen = cfg.sections.last().unwrap();
    assert!(!listen.extra_args.is_empty());
    hidden(listen, &["extra", "extra_args: 1"]);
    hidden(&cfg.preprocessor[0], &[".notice", "args: 1"]);
    assert_eq!(cfg.referenced_files.len(), 2);
    hidden(&cfg.referenced_files[0], &["ListFile", "line"]);
    hidden(&cfg.referenced_files, &["MapFile"]);
}

/// Regression: a derived `Debug` on the result prints the output config, the copied files
/// or the arguments of the report's entries.
#[test]
fn the_map_result_shows_neither_the_config_nor_file_contents() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("hosts.map"), format!("{SECRET}.test app\n")).unwrap();
    let r = map(&parse(&config()).unwrap(), dir.path()).unwrap();
    // The secret is really in what is hidden.
    assert!(r.toml.contains(SECRET));
    assert!(format!("{:?}", r.config).contains(SECRET));
    assert_eq!(r.copied_files.len(), 1);
    assert!(r.copied_files[0].contents.contains(SECRET));
    assert!(r.report_text().contains(SECRET));
    hidden(&r, &["MapResult", "hosts.map", "unsupported"]);
    hidden(&r.copied_files[0], &["hosts.map", "Map"]);
    hidden(&r.unsupported, &["frobnicate", "args: 1", "reason"]);
    hidden(&r.notes, &["line"]);
}
