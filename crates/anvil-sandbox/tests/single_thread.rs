//! The real thread check. It needs a process with exactly one thread, which the libtest harness
//! never is, so this target has `harness = false` and prints its own result lines.

#[cfg(not(target_os = "linux"))]
fn main() {
    println!("test single_threaded_process ... ignored, Linux only");
    println!("\ntest result: ok. 0 passed; 0 failed; 1 ignored");
}

#[cfg(target_os = "linux")]
fn main() {
    use std::sync::mpsc;

    use anvil_sandbox::{
        SandboxCapability, SandboxEnvelope, SandboxError, SandboxMode, apply, apply_with, detect,
    };

    let support = detect();
    let mut expected = Vec::new();
    if support.landlock_abi >= Some(2) {
        expected.push(SandboxCapability::Landlock);
    }
    if support.seccomp.is_available() {
        expected.push(SandboxCapability::Seccomp);
    }
    // An emulator (Rosetta under amd64) offers neither: reported, never passed.
    if expected.is_empty() {
        println!("test single_threaded_process ... ignored, nothing to apply here: {support:?}");
        println!("\ntest result: ok. 0 passed; 0 failed; 1 ignored");
        return;
    }
    // Once Landlock applies, the thread count is read from /proc/self/task: keep it readable.
    let proc_self = std::fs::canonicalize("/proc/self").unwrap();
    let envelope = SandboxEnvelope::new(vec![proc_self], Vec::new(), Vec::new());

    // One thread, checked first: it must be accepted. Once seccomp is applied, `detect`
    // (its Landlock probe) would be killed, so the later calls pass the support found here.
    let alone = apply(&envelope, SandboxMode::Enforce);
    assert!(alone.is_ok(), "{alone:?}");
    assert_eq!(alone.unwrap().applied, expected);

    let (release, parked) = mpsc::channel::<()>();
    let (started, ready) = mpsc::channel::<()>();
    let worker = std::thread::spawn(move || {
        started.send(()).unwrap();
        let _ = parked.recv();
    });
    ready.recv().unwrap();

    // Fails if the real thread count is not consulted.
    assert_eq!(
        apply_with(&envelope, SandboxMode::Enforce, support),
        Err(SandboxError::MultipleThreads { threads: 2 })
    );
    let report = apply_with(&envelope, SandboxMode::BestEffort, support).unwrap();
    assert!(report.applied.is_empty(), "{report:?}");
    assert_eq!(report.skipped.len(), 2, "{report:?}");
    // Off mode asks nothing of the process.
    assert!(apply_with(&envelope, SandboxMode::Off, support).is_ok());

    release.send(()).unwrap();
    worker.join().unwrap();
    println!("test single_threaded_process ... ok");
    println!("\ntest result: ok. 1 passed; 0 failed; 0 ignored");
}
