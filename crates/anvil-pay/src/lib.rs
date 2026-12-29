//! `anvil-pay` verifies and collects x402 EIP-3009 payments on Base Sepolia for the sites
//! anvil hosts. So far: the config, the encodings, the signatures, the gas key that pays
//! for sending, the providers that must agree, the journal of what was signed, verify and
//! settle, and the follow-up of what was sent.

pub mod chain;
pub mod config;
pub mod engine;
pub mod eth;
mod follow;
pub mod journal;
pub mod key;
pub mod rpc;
mod sender;

use std::ffi::OsString;
use std::path::Path;
use std::process::ExitCode;

/// The whole program. `args` are the arguments after the program's name.
pub fn cli(args: impl Iterator<Item = OsString>) -> ExitCode {
    let args: Vec<OsString> = args.collect();
    match args.as_slice() {
        [command, file] if command == "new-key" => match key::GasKey::create(Path::new(file)) {
            Ok(address) => {
                println!("{address}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("anvil-pay: {}: {e}", Path::new(file).display());
                ExitCode::FAILURE
            }
        },
        [command, file] if command == "validate" => match config::Config::load(Path::new(file)) {
            Ok(_) => {
                println!("ok");
                ExitCode::SUCCESS
            }
            Err(problems) => {
                for problem in problems {
                    eprintln!("error: {problem}");
                }
                ExitCode::FAILURE
            }
        },
        _ => {
            eprintln!("usage: anvil-pay new-key <file> | validate <config>");
            ExitCode::from(2)
        }
    }
}
