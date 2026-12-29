//! `anvil-pay`: everything it does is in the library, so tests can run it from their own binary.

use std::process::ExitCode;

fn main() -> ExitCode {
    anvil_pay::cli(std::env::args_os().skip(1))
}
