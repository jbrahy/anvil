//! `anvil validate` accepts `examples/kitchen-sink/anvil.toml`. Which options it holds is
//! checked in `crates/anvil-config/tests/kitchen_sink.rs`.

use assert_cmd::Command;
use std::path::Path;

/// The directory the example keeps its socket, store and writable path in.
const RUN_DIR: &str = "/tmp/anvil-kitchen-sink";

/// Regression caught: the example stops validating (a bad rule or reference, or a data file
/// or relative path that no longer resolves). It is validated in a copy of the same layout,
/// with its `/tmp` directory moved into a scratch directory.
#[test]
fn validate_kitchen_sink_example_ok() {
    let repo = Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let scratch = tempfile::Builder::new().prefix("anvil").tempdir().unwrap();
    let root = scratch.path();
    let copy = |rel: &Path| {
        let to = root.join(rel);
        std::fs::create_dir_all(to.parent().unwrap()).unwrap();
        std::fs::copy(repo.join(rel), to).unwrap();
    };
    let example = Path::new("examples/kitchen-sink");
    for entry in std::fs::read_dir(repo.join(example)).unwrap() {
        copy(&example.join(entry.unwrap().file_name()));
    }
    copy(Path::new("examples/acme-demo/pebble.minica.pem"));
    copy(Path::new(
        "crates/anvil-policy/tests/fixtures/test-asn.mmdb",
    ));

    let run = root.join("run");
    for dir in ["admin", "extra", "www", "peers"] {
        std::fs::create_dir_all(run.join(dir)).unwrap();
    }
    std::fs::write(run.join("www/404.html"), "not found").unwrap();
    // `[peers]` names its certificate, key and CA; `validate` checks they exist. The
    // repository holds no key, so these are empty placeholders.
    for file in ["edge-a.crt", "edge-a.key", "ca.crt"] {
        std::fs::write(run.join("peers").join(file), "").unwrap();
    }
    // The log directory the example's `access_log` names: made for the logs, mode 0750.
    let logs = run.join("logs");
    std::fs::create_dir(&logs).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&logs, std::fs::Permissions::from_mode(0o750)).unwrap();
    }
    let config = root.join(example).join("anvil.toml");
    let text = std::fs::read_to_string(&config).unwrap();
    std::fs::write(&config, text.replace(RUN_DIR, run.to_str().unwrap())).unwrap();

    Command::cargo_bin("anvil")
        .unwrap()
        .current_dir(root)
        .args(["validate", "examples/kitchen-sink/anvil.toml"])
        .assert()
        .success()
        .stdout(predicates::str::starts_with("ok: 2 listeners, 4 sites,"));
}
