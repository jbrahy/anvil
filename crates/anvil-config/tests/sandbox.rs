//! `[global.sandbox]`: its defaults and the checks `load` makes in every mode.

use anvil_config::schema::{Sandbox, SandboxMode};
use anvil_config::{load, parse_str};
use std::path::Path;
use tempfile::tempdir;

const LISTENER: &str = "[[listeners]]\nname = \"a\"\nbind = [\"127.0.0.1:0\"]\n";

fn with_sandbox(body: &str) -> String {
    format!("[global.sandbox]\n{body}\n{LISTENER}")
}

#[test]
fn sandbox_config_defaults() {
    let cfg = parse_str(LISTENER, Path::new("t.toml")).unwrap();
    assert_eq!(
        cfg.global.sandbox,
        Sandbox {
            mode: SandboxMode::Enforce,
            extra_read: Vec::new(),
            extra_read_write: Vec::new(),
        }
    );
    // An empty section is the same.
    let cfg = parse_str(&with_sandbox(""), Path::new("t.toml")).unwrap();
    assert_eq!(cfg.global.sandbox, Sandbox::default());
}

#[test]
fn every_mode_parses() {
    for (text, mode) in [
        ("enforce", SandboxMode::Enforce),
        ("best-effort", SandboxMode::BestEffort),
        ("off", SandboxMode::Off),
    ] {
        let cfg = parse_str(&with_sandbox(&format!("mode = \"{text}\"")), Path::new("t")).unwrap();
        assert_eq!(cfg.global.sandbox.mode, mode);
    }
}

#[test]
fn invalid_mode_string_rejected() {
    for bad in ["Enforce", "best_effort", "bestEffort", "on", ""] {
        let e =
            parse_str(&with_sandbox(&format!("mode = \"{bad}\"")), Path::new("t")).expect_err(bad);
        assert!(
            e.message.contains("mode") || e.message.contains("variant"),
            "{e}"
        );
    }
}

#[test]
fn unknown_sandbox_field_rejected() {
    let e = parse_str(&with_sandbox("extra_exec = []"), Path::new("t")).unwrap_err();
    assert!(e.message.contains("extra_exec"), "{e}");
}

/// Regression: a missing path accepted in some mode, so a sandbox that cannot grant it starts
/// anyway (or `off` hides a typo that `enforce` would hit at the next restart).
#[test]
fn missing_extra_path_is_validation_error() {
    let dir = tempdir().unwrap();
    let missing = dir.path().join("not-there");
    for mode in ["enforce", "best-effort", "off"] {
        for field in ["extra_read", "extra_read_write"] {
            let conf = dir.path().join("anvil.toml");
            std::fs::write(
                &conf,
                with_sandbox(&format!(
                    "mode = \"{mode}\"\n{field} = [{:?}]",
                    missing.display().to_string()
                )),
            )
            .unwrap();
            let errors = load(&conf).expect_err(mode);
            assert_eq!(errors.len(), 1, "{errors:?}");
            let text = errors[0].to_string();
            assert!(text.contains(field), "{text}");
            assert!(text.contains(&missing.display().to_string()), "{text}");
            assert!(text.contains("does not exist"), "{text}");
        }
    }
}

#[test]
fn existing_extra_paths_load() {
    let dir = tempdir().unwrap();
    let file = dir.path().join("bundle.pem");
    std::fs::write(&file, "x").unwrap();
    let conf = dir.path().join("anvil.toml");
    std::fs::write(
        &conf,
        with_sandbox(&format!(
            "extra_read = [{:?}]\nextra_read_write = [{:?}]",
            file.display().to_string(),
            dir.path().display().to_string()
        )),
    )
    .unwrap();
    let loaded = load(&conf).unwrap();
    assert_eq!(loaded.config.global.sandbox.extra_read, [file]);
}

/// Regression: a relative path accepted; it would mean whatever the working directory is.
#[test]
fn relative_extra_path_rejected() {
    let dir = tempdir().unwrap();
    std::fs::write(dir.path().join("rel"), "x").unwrap();
    let conf = dir.path().join("anvil.toml");
    std::fs::write(&conf, with_sandbox("extra_read = [\"rel\"]")).unwrap();
    let text = load(&conf).unwrap_err()[0].to_string();
    assert!(text.contains("absolute"), "{text}");
}

/// Regression: `/` accepted, granting everything.
#[test]
fn root_extra_path_rejected() {
    let dir = tempdir().unwrap();
    for field in ["extra_read", "extra_read_write"] {
        let conf = dir.path().join("anvil.toml");
        std::fs::write(&conf, with_sandbox(&format!("{field} = [\"/\"]"))).unwrap();
        let text = load(&conf).unwrap_err()[0].to_string();
        assert!(text.contains("never granted"), "{text}");
    }
}

/// Regression: an unbounded list accepted.
#[test]
fn too_many_extra_paths_rejected() {
    let dir = tempdir().unwrap();
    let one = format!("{:?}", dir.path().display().to_string());
    let list = vec![one; Sandbox::MAX_EXTRA_PATHS + 1].join(", ");
    let conf = dir.path().join("anvil.toml");
    std::fs::write(&conf, with_sandbox(&format!("extra_read = [{list}]"))).unwrap();
    let text = load(&conf).unwrap_err()[0].to_string();
    assert!(text.contains("at most"), "{text}");
}

/// Every problem is reported, not only the first.
#[test]
fn every_bad_path_is_reported() {
    let dir = tempdir().unwrap();
    let a = dir.path().join("a");
    let b = dir.path().join("b");
    let conf = dir.path().join("anvil.toml");
    std::fs::write(
        &conf,
        with_sandbox(&format!(
            "extra_read = [{:?}]\nextra_read_write = [{:?}]",
            a.display().to_string(),
            b.display().to_string()
        )),
    )
    .unwrap();
    assert_eq!(load(&conf).unwrap_err().len(), 2);
}
