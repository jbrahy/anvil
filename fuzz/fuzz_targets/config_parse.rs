#![no_main]
use libfuzzer_sys::fuzz_target;
use std::path::Path;

fuzz_target!(|data: &str| {
    let _ = anvil_config::parse_str(data, Path::new("fuzz.toml"));
});
