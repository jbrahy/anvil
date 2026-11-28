//! The real capability drop. Capabilities belong to threads and the drop refuses a process with
//! more than one, which the libtest harness always is, so this target has `harness = false` and
//! prints its own result lines. Run as root for the full check (`LINUX_ROOT=1`).

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("test unprivileged_drop_succeeds ... ignored, Linux only");
    println!("test capabilities_dropped_after_bind ... ignored, Linux only");
    println!("\ntest result: ok. 0 passed; 0 failed; 2 ignored");
}

#[cfg(target_os = "linux")]
fn main() {
    use anvil_sandbox::drop_capabilities;
    use std::net::TcpListener;

    /// The `Cap*` lines of a thread's status, as numbers.
    fn caps_of(status: &str) -> Vec<(String, u64)> {
        status
            .lines()
            .filter_map(|l| {
                let (name, hex) = l.split_once(':')?;
                name.starts_with("Cap").then(|| {
                    (
                        name.to_owned(),
                        u64::from_str_radix(hex.trim(), 16).unwrap(),
                    )
                })
            })
            .collect()
    }
    fn this_thread() -> Vec<(String, u64)> {
        caps_of(&std::fs::read_to_string("/proc/thread-self/status").unwrap())
    }
    fn get(caps: &[(String, u64)], name: &str) -> u64 {
        caps.iter().find(|(n, _)| n == name).unwrap().1
    }
    const CAP_SETPCAP: u64 = 1 << 8;

    let before = this_thread();
    let root = get(&before, "CapEff") != 0;
    let held_setpcap = get(&before, "CapEff") & CAP_SETPCAP != 0;

    // A bind before the drop, as `anvil run` does. Whether a port is privileged proves nothing
    // in a container whose ip_unprivileged_port_start is 0, so the proof is the status (D3).
    let early = TcpListener::bind("127.0.0.1:0").unwrap();

    // Regression: the drop errors in an unprivileged process (nothing to clear, no
    // CAP_SETPCAP for the bounding set), which would stop every non-root `anvil run`.
    let dropped = drop_capabilities();
    assert_eq!(dropped, Ok(()), "{before:?}");
    let after = this_thread();
    for set in ["CapEff", "CapPrm", "CapInh", "CapAmb"] {
        assert_eq!(get(&after, set), 0, "{set} after the drop: {after:?}");
    }
    if root {
        // Regression: the effective set is cleared before the bounding set, losing the
        // CAP_SETPCAP the bounding drop needs, or the bounding set is never touched.
        assert!(held_setpcap, "root without CAP_SETPCAP: {before:?}");
        assert_eq!(get(&after, "CapBnd"), 0, "CapBnd after the drop: {after:?}");
        // A thread started after the drop inherits the empty sets.
        let child = std::thread::spawn(this_thread).join().unwrap();
        for set in ["CapEff", "CapPrm", "CapInh", "CapAmb", "CapBnd"] {
            assert_eq!(get(&child, set), 0, "{set} of a later thread: {child:?}");
        }
        // The socket bound with the capabilities is still open and usable.
        assert!(early.local_addr().is_ok());
        println!("test unprivileged_drop_succeeds ... ignored, run as root");
        println!("test capabilities_dropped_after_bind ... ok");
        println!("\ntest result: ok. 1 passed; 0 failed; 1 ignored");
    } else {
        // Nothing to drop: the bounding set is left as it was (no CAP_SETPCAP to lower it).
        assert_eq!(get(&after, "CapBnd"), get(&before, "CapBnd"));
        assert!(early.local_addr().is_ok());
        println!("test unprivileged_drop_succeeds ... ok");
        println!("test capabilities_dropped_after_bind ... ignored, needs root (LINUX_ROOT=1)");
        println!("\ntest result: ok. 1 passed; 0 failed; 1 ignored");
    }
}
