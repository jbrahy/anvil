//! For `tests/program.rs`, in debug builds only: variables that stop the program dead at a
//! step, shorten its waits or try its sandbox. A release build has none of this.

use crate::config::Config;
use crate::engine::Timing;
use crate::journal::{Journal, Sabotage};
use std::env::var;
use std::time::Duration;

/// Says that the step is reached; the test kills the process here.
fn say() {
    eprintln!("anvil-pay: test stop");
}

/// `ANVIL_PAY_TEST_SLOW_WRITE=ms`: every write of the journal takes that much longer.
/// `ANVIL_PAY_TEST_STOP=write:N`: the journal's write number N is never made, and the
/// thread that was to make it stays where it is.
pub(crate) fn journal_faults(journal: &mut Journal) {
    if let Some(Ok(ms)) = var("ANVIL_PAY_TEST_SLOW_WRITE").ok().map(|ms| ms.parse()) {
        journal.sabotage(0, Sabotage::Slow(Duration::from_millis(ms)));
    }
    let stop = var("ANVIL_PAY_TEST_STOP").unwrap_or_default();
    let Some(Ok(n)) = stop.strip_prefix("write:").map(str::parse) else {
        return;
    };
    std::panic::set_hook(Box::new(|_| {
        say();
        loop {
            std::thread::park();
        }
    }));
    journal.sabotage(n, Sabotage::Panic);
}

/// `ANVIL_PAY_TEST_PANIC`: a start that hits a fault.
pub(crate) fn panic_at_start() {
    assert!(var("ANVIL_PAY_TEST_PANIC").is_err(), "as the test asks");
}

/// `ANVIL_PAY_TEST_STOP=answer`: a settle's answer is never sent.
pub(crate) async fn before_answer() {
    if var("ANVIL_PAY_TEST_STOP").is_ok_and(|s| s == "answer") {
        say();
        std::future::pending::<()>().await;
    }
}

/// `ANVIL_PAY_TEST_TIMING=replace,cancel`, in seconds, with the follow-up's other waits
/// short.
pub(crate) fn timing() -> Option<Timing> {
    let written = var("ANVIL_PAY_TEST_TIMING").ok()?;
    let (replace, cancel) = written.split_once(',')?;
    Some(Timing {
        replace_after: Duration::from_secs(replace.parse().ok()?),
        cancel_after: Duration::from_secs(cancel.parse().ok()?),
        tick: Duration::from_millis(100),
        young: Duration::ZERO,
        final_every: Duration::from_millis(200),
        retry: Duration::from_millis(100),
    })
}

/// `ANVIL_PAY_TEST_CHECK_MS`: how often chain, token and gas are looked at.
pub(crate) fn check_every() -> Option<Duration> {
    let ms = var("ANVIL_PAY_TEST_CHECK_MS").ok()?.parse().ok()?;
    Some(Duration::from_millis(ms))
}

/// `ANVIL_PAY_TEST_PROBE`: after confinement, what can still be opened.
pub(crate) fn probe(config: &Config) {
    if var("ANVIL_PAY_TEST_PROBE").is_err() {
        return;
    }
    let denied = |what: &str, tried: std::io::Result<()>| {
        let how = tried.map_or_else(|e| format!("{:?}", e.kind()), |()| "OPENED".to_owned());
        eprintln!("anvil-pay: test probe: {what}: {how}");
    };
    denied("key", std::fs::File::open(&config.key_file).map(drop));
    let beside = config.key_file.with_file_name("c");
    denied("config", std::fs::File::open(beside).map(drop));
    let sockets = config.socket.parent().unwrap_or(&config.socket);
    denied("socket directory", std::fs::read_dir(sockets).map(drop));
    if std::fs::write(config.state_dir.join("probe"), "").is_ok() {
        eprintln!("anvil-pay: test probe: state written");
    }
}
