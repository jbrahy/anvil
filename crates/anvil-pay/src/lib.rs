//! `anvil-pay` verifies and collects x402 EIP-3009 payments on Base Sepolia for the sites
//! anvil hosts. So far: the config, the encodings, the signatures, the gas key that pays
//! for sending, the providers that must agree, the journal of what was signed, verify and
//! settle, the follow-up of what was sent, and the program around them: its socket, its
//! sandbox and `status`.

pub mod chain;
pub mod config;
mod confine;
pub mod engine;
pub mod eth;
mod follow;
#[cfg(debug_assertions)]
mod hooks;
pub mod journal;
pub mod key;
pub mod rpc;
mod run;
mod sender;
mod server;
mod status;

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
        [command, file] if command == "run" => run::run(Path::new(file)),
        [command, file] if command == "status" => status::status(Path::new(file)),
        _ => {
            eprintln!("usage: anvil-pay new-key <file> | (validate | run | status) <config>");
            ExitCode::from(2)
        }
    }
}
