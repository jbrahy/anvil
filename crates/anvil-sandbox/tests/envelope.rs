use std::path::PathBuf;

use anvil_sandbox::SandboxEnvelope;

fn paths(list: &[&str]) -> Vec<PathBuf> {
    list.iter().map(PathBuf::from).collect()
}

// Compared as text: Path equality ignores trailing slashes and `.`, the stored form must not.
fn text(list: &[PathBuf]) -> Vec<&str> {
    list.iter().map(|p| p.to_str().unwrap()).collect()
}

#[test]
fn envelope_dedup_and_order_independent() {
    let a = SandboxEnvelope::new(
        paths(&["/srv/b", "/etc/a/", "/etc/a", "/etc/./a", "/var/x"]),
        paths(&["/var/x/", "/var/log", "/var/log"]),
        vec![443, 80, 443],
    );
    let b = SandboxEnvelope::new(
        paths(&["/var/x", "/etc/a", "/srv/b/", "/etc/a/"]),
        paths(&["/var/log/", "/var/x"]),
        vec![80, 443, 80],
    );
    for e in [&a, &b] {
        // `/var/x` was asked for both ways: read and write covers read.
        assert_eq!(text(&e.read_only), ["/etc/a", "/srv/b"]);
        assert_eq!(text(&e.read_write), ["/var/log", "/var/x"]);
        assert_eq!(e.bind_ports, [80, 443]);
    }
    assert_eq!(a, b);
}

/// A nested path may be a symlink that leads outside its parent, so it needs its own rule.
/// Fails if paths covered lexically by a parent are dropped.
#[test]
fn nested_paths_are_kept() {
    let e = SandboxEnvelope::new(
        paths(&["/etc/anvil/certs", "/etc/anvil", "/var/lib/anvil/ro"]),
        paths(&["/var/lib/anvil"]),
        vec![],
    );
    assert_eq!(
        text(&e.read_only),
        ["/etc/anvil", "/etc/anvil/certs", "/var/lib/anvil/ro"]
    );
    assert_eq!(text(&e.read_write), ["/var/lib/anvil"]);
}

/// `..` is left for the kernel to resolve: removing it lexically is wrong across a symlink.
#[test]
fn parent_components_are_not_rewritten() {
    let e = SandboxEnvelope::new(paths(&["/a/link/../b"]), vec![], vec![]);
    assert_eq!(text(&e.read_only), ["/a/link/../b"]);
}

/// Regression: log directories kept in the order given, kept twice, or folded into
/// `read_only` or `read_write` (which would give them those wider rights).
#[test]
fn log_dirs_are_sorted_and_deduplicated() {
    let a = SandboxEnvelope::new(paths(&["/etc/a"]), paths(&["/var/x"]), vec![]).with_log_dirs(
        paths(&["/var/log/b/", "/var/log/a", "/var/log/b", "/var/log/./a"]),
    );
    let b = SandboxEnvelope::new(paths(&["/etc/a"]), paths(&["/var/x"]), vec![])
        .with_log_dirs(paths(&["/var/log/a", "/var/log/b"]));
    assert_eq!(text(&a.log_dirs), ["/var/log/a", "/var/log/b"]);
    assert_eq!(a, b);
    // A category of its own: nothing is added to the wider ones.
    assert_eq!(text(&a.read_only), ["/etc/a"]);
    assert_eq!(text(&a.read_write), ["/var/x"]);
    // None unless asked for.
    let none = SandboxEnvelope::new(paths(&["/etc/a"]), paths(&["/var/x"]), vec![]);
    assert!(none.log_dirs.is_empty());
}
