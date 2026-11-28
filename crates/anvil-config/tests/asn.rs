//! `[asn]` and the `asn` matcher: parsing, bounds and reading the database file.
//! The bytes written here are placeholders: whether they are a valid database is the
//! policy crate's check.

use anvil_config::schema::{Asn, AsnMatch};
use anvil_config::{MAX_ASN_DATABASE_BYTES, load, parse_str, read_asn_database};
use std::path::Path;
use std::time::Duration;

fn parse(src: &str) -> Result<anvil_config::Config, String> {
    parse_str(src, Path::new("t.toml")).map_err(|d| d.message)
}

const LISTENER: &str = "[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:0\"]\n";

#[test]
fn asn_section_defaults() {
    let c = parse(&format!("[asn]\ndatabase = \"a.mmdb\"\n{LISTENER}")).unwrap();
    let a: &Asn = c.asn.as_ref().unwrap();
    assert_eq!(a.database, Path::new("a.mmdb"));
    assert_eq!(a.cache_size(), 10_000);
    assert_eq!(a.cache_ttl(), Duration::from_secs(600));
    assert!(a.problems().is_empty());
    assert!(parse(LISTENER).unwrap().asn.is_none());
}

/// Regression caught: an unbounded or zero cache size, or a sub-second TTL, is accepted.
#[test]
fn asn_section_bounds() {
    let p = |extra: &str| {
        parse(&format!(
            "[asn]\ndatabase = \"a.mmdb\"\n{extra}\n{LISTENER}"
        ))
        .map(|c| c.asn.unwrap().problems())
    };
    assert_eq!(p("asn_cache_size = 1").unwrap(), Vec::<String>::new());
    assert_eq!(p("asn_cache_size = 1000000").unwrap(), Vec::<String>::new());
    assert!(p("asn_cache_size = 0").unwrap()[0].contains("1 to 1000000"));
    assert!(p("asn_cache_size = 1000001").unwrap()[0].contains("1 to 1000000"));
    assert!(p("asn_cache_size = -1").is_err());
    assert_eq!(p("asn_cache_ttl = \"1s\"").unwrap(), Vec::<String>::new());
    assert_eq!(p("asn_cache_ttl = \"24h\"").unwrap(), Vec::<String>::new());
    assert!(p("asn_cache_ttl = \"999ms\"").unwrap()[0].contains("1s to 24h"));
    assert!(p("asn_cache_ttl = \"25h\"").is_err());
    assert!(p("asn_cache_ttl = \"0s\"").is_err());
    assert!(p("cache_size = 5").unwrap_err().contains("unknown field"));
    assert!(
        parse(&format!("[asn]\n{LISTENER}")).is_err(),
        "database is required"
    );
}

#[test]
fn asn_match_shape() {
    let m = |v: &str| {
        parse(&format!(
            "{LISTENER}[[listeners.rules]]\nmatch = {{ asn = {v} }}\nthen = [{{ deny = 403 }}]\n"
        ))
        .map(|c| c.listeners[0].rules[0].matcher.asn.clone().unwrap())
    };
    assert_eq!(
        m("{ in = [1, 4294967295] }").unwrap(),
        AsnMatch {
            r#in: Some(vec![1, 4_294_967_295]),
            not_in: None
        }
    );
    assert_eq!(m("{ not_in = [7] }").unwrap().not_in, Some(vec![7]));
    assert!(m("{ in = [4294967296] }").is_err());
    assert!(m("{ in = [-3] }").is_err());
    assert!(m("{ in = [\"AS13335\"] }").is_err());
    assert!(
        m("{ in = [1], other = [2] }")
            .unwrap_err()
            .contains("unknown field")
    );
}

fn write_config(dir: &Path, database: &str) -> std::path::PathBuf {
    let path = dir.join("anvil.toml");
    std::fs::write(&path, format!("[asn]\ndatabase = {database:?}\n{LISTENER}")).unwrap();
    path
}

/// Regression caught: the database path resolves against the working directory instead of
/// the config's, or the bytes are not what the file holds.
#[test]
fn load_reads_the_database_relative_to_the_config() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("db.mmdb"), b"placeholder bytes").unwrap();
    let loaded = load(&write_config(dir.path(), "db.mmdb")).unwrap();
    let file = loaded.data.asn.as_ref().unwrap();
    assert_eq!(&file.bytes[..], b"placeholder bytes");
    assert_eq!(file.path, dir.path().join("db.mmdb"));
    // Debug shows the path and size, never the bytes.
    let text = format!("{:?}", loaded.data);
    assert!(text.contains("17 bytes"), "{text}");
    assert!(!text.contains("112, 108"), "{text}");
}

/// Regression caught: a missing database is skipped (no `data.asn`) instead of failing the
/// load with the path named.
#[test]
fn load_fails_on_a_missing_database() {
    let dir = tempfile::tempdir().unwrap();
    let errs = load(&write_config(dir.path(), "missing.mmdb")).unwrap_err();
    assert_eq!(errs.len(), 1, "{errs:?}");
    assert_eq!(errs[0].file, dir.path().join("missing.mmdb"));
    assert!(errs[0].to_string().contains("missing.mmdb"));
    assert!(
        errs[0].message.contains("cannot read file"),
        "{}",
        errs[0].message
    );
}

/// Regression caught: a directory, a device or a FIFO is opened and read (a FIFO or
/// `/dev/zero` never ends), instead of being refused as not a regular file.
#[test]
fn non_regular_files_are_refused() {
    let dir = tempfile::tempdir().unwrap();
    let e = read_asn_database(dir.path()).unwrap_err();
    assert!(e[0].message.contains("is not a regular file"), "{e:?}");
    for dev in ["/dev/null", "/dev/zero"] {
        let e = read_asn_database(Path::new(dev)).unwrap_err();
        assert!(e[0].message.contains("is not a regular file"), "{e:?}");
    }
    // A FIFO: opening one for reading would block until a writer comes.
    let fifo = dir.path().join("fifo");
    let made = std::process::Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap();
    assert!(made.success());
    let e = read_asn_database(&fifo).unwrap_err();
    assert!(e[0].message.contains("is not a regular file"), "{e:?}");
    // A symlink to a regular file is read.
    let real = dir.path().join("real.mmdb");
    std::fs::write(&real, b"x").unwrap();
    let link = dir.path().join("link.mmdb");
    std::os::unix::fs::symlink(&real, &link).unwrap();
    assert_eq!(&read_asn_database(&link).unwrap().bytes[..], b"x");
}

/// Regression caught: an oversized file is read into memory whole.
#[test]
fn oversized_database_is_refused() {
    assert_eq!(MAX_ASN_DATABASE_BYTES, 256 * 1024 * 1024);
    let dir = tempfile::tempdir().unwrap();
    let big = dir.path().join("big.mmdb");
    let f = std::fs::File::create(&big).unwrap();
    // Sparse: no disk used.
    f.set_len(MAX_ASN_DATABASE_BYTES + 1).unwrap();
    let e = read_asn_database(&big).unwrap_err();
    assert!(e[0].message.contains("larger than 256 MiB"), "{e:?}");
}
