//! `anvil-pay status`: what the owner and a monitor want to know. It reads the journal
//! without taking it from its owner and changes nothing, so it works beside a running helper.

use crate::chain::{Chain, ChainError};
use crate::config::{Config, RpcUrl};
use crate::engine::{REPLACE_AFTER, hex};
use crate::eth::{Address, Domain};
use crate::journal::{self, Payment, State};
use crate::key::GasKey;
use crate::sender::now;
use rustls::RootCertStore;
use serde_json::Value;
use std::fs;
use std::path::Path;
use std::process::ExitCode;

const DAY: u64 = 86_400;

/// An amount of wei, written as ETH.
pub(crate) fn eth(wei: u128) -> String {
    let unit = 1_000_000_000_000_000_000;
    let text = format!("{}.{:018}", wei / unit, wei % unit);
    let text = text.trim_end_matches('0').trim_end_matches('.');
    text.to_owned()
}

/// Each provider asked on its own: its host, and the block it is at or why it will not do.
pub(crate) async fn providers(
    rpc: &[RpcUrl],
    roots: &RootCertStore,
    domain: &Domain,
    wallet: Address,
) -> Vec<(String, Result<u64, String>)> {
    let mut seen = Vec::new();
    for url in rpc {
        let answer = async {
            let one = Chain::new(std::slice::from_ref(url), roots.clone())?;
            let why = |e| match e {
                ChainError::NoAnswer => "no answer".to_owned(),
                ChainError::NoAgreement => "no fresh block".to_owned(),
                other => other.to_string(),
            };
            one.check(domain).await.map_err(why)?;
            Ok(one.view(wallet).await.map_err(why)?.head)
        };
        seen.push((url.to_string(), answer.await));
    }
    seen
}

/// What stops new sales as the journal shows it: an open payment that can no longer pay, or
/// the lowest one replaced or long not mined.
fn stuck(state: &State, now: u64) -> bool {
    let expired = state.open().any(|p| p.auth.valid_before <= now);
    // It counts from when it became the lowest: when the one before it ended.
    let slow = state.open().next().is_some_and(|lowest| {
        let freed = state
            .unchecked()
            .filter(|p| p.number < lowest.number)
            .filter_map(|p| p.end.map(|end| end.time))
            .max()
            .unwrap_or(0);
        let waited = now.saturating_sub(lowest.time.max(freed));
        lowest.sent.len() > 1 || waited >= REPLACE_AFTER.as_secs()
    });
    expired || slow
}

/// Whether a helper holds the journal, and so follows what is open. Asked by a shared lock,
/// let go at once.
fn followed(dir: &Path) -> bool {
    let lock = fs::File::open(dir.join("lock"));
    lock.is_ok_and(|lock| matches!(lock.try_lock_shared(), Err(fs::TryLockError::WouldBlock)))
}

/// Payments collected today (UTC), counted in the newest journal file: the state forgets
/// payments, and a new month's file starts with the first write of its first day.
fn paid_today(dir: &Path, now: u64) -> Result<usize, String> {
    let at = |e: std::io::Error| format!("journal {}: {e}", dir.display());
    let mut newest = None;
    for entry in fs::read_dir(dir).map_err(at)? {
        let name = entry.map_err(at)?.file_name();
        let text = name.to_string_lossy();
        if text.starts_with("payments-") && text.ends_with(".jsonl") {
            newest = newest.max(Some(name));
        }
    }
    let Some(newest) = newest else {
        return Ok(0);
    };
    let text = fs::read_to_string(dir.join(newest)).map_err(at)?;
    let lines = text
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok());
    let today = |line: &Value| {
        let body = &line["body"];
        body["e"] == "ended"
            && body["how"] == "paid"
            && body["t"].as_u64().is_some_and(|t| t / DAY == now / DAY)
    };
    Ok(lines.filter(today).count())
}

fn line(payment: &Payment, now: u64) -> String {
    let own = payment.sent.iter().rev().find(|s| !s.cancel);
    format!(
        "  number {} payer {} amount {} age {} s tx {}",
        payment.number,
        payment.auth.from,
        payment.auth.value,
        now.saturating_sub(payment.time),
        own.map(|s| hex(s.hash)).unwrap_or_default()
    )
}

/// Prints the report; whether all is well.
fn report(path: &Path) -> Result<bool, String> {
    let config = Config::load(path).map_err(|problems| problems.join("; "))?;
    // For its address, which is also how a journal of another wallet is told.
    let wallet = GasKey::read(&config.key_file)?.address();
    let roots = anvil_x402::system_roots();
    let chain = Chain::new(&config.rpc, roots.clone())?;
    let domain = config.domain();
    let now = now();
    let state = match journal::read(&config.state_dir, now)? {
        Some((of, id, state)) if of == wallet && id == config.chain_id => state,
        Some((of, id, _)) => {
            return Err(format!(
                "the journal is of wallet {of} on chain {id}, not of this config"
            ));
        }
        None => State::default(),
    };
    let paid = paid_today(&config.state_dir, now)?;

    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| e.to_string())?;
    let (view, seen) = runtime.block_on(async {
        let view = async {
            chain.check(&domain).await?;
            chain.view(wallet).await
        };
        let seen = providers(&config.rpc, &roots, &domain, wallet);
        tokio::join!(view, seen)
    });

    let mut well = true;
    println!("wallet {wallet}");
    match view {
        Ok(view) => {
            let low = view.balance < config.low_gas;
            let note = if low {
                format!(" (LOW, below {} ETH)", eth(config.low_gas))
            } else {
                String::new()
            };
            println!("gas balance: {} ETH{note}", eth(view.balance));
            well &= !low;
        }
        Err(e) => {
            println!("gas balance: unknown, {e}");
            well = false;
        }
    }
    println!("payments today: {paid}");
    let spent = state.spent_today(now);
    println!(
        "gas today: {} ETH of {} ETH",
        eth(spent),
        eth(config.max_gas_per_day)
    );
    // What the next payment may cost is not known here, so its cap stands for it.
    if spent.saturating_add(config.max_fee_per_payment) > config.max_gas_per_day {
        println!("DAILY LIMIT: new payments are refused until midnight UTC, or soon will be");
        well = false;
    }
    for (host, seen) in seen {
        match seen {
            Ok(head) => println!("provider {host}: ok, block {head}"),
            Err(why) => println!("provider {host}: {why}"),
        }
    }
    println!("open payments: {}", state.open().count());
    for payment in state.open() {
        println!("{}", line(payment, now));
    }
    println!("not yet final: {}", state.unchecked().count());
    if state.open().next().is_some() && !followed(&config.state_dir) {
        println!("NOT FOLLOWED: no running helper holds the journal of these open payments");
        well = false;
    }
    if stuck(&state, now) {
        println!("STUCK: new payments wait until the lowest open number is taken");
        well = false;
    }
    Ok(well)
}

pub(crate) fn status(path: &Path) -> ExitCode {
    match report(path) {
        Ok(true) => ExitCode::SUCCESS,
        Ok(false) => ExitCode::FAILURE,
        Err(why) => {
            eprintln!("anvil-pay: {why}");
            ExitCode::FAILURE
        }
    }
}
