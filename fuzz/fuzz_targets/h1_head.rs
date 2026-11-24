#![no_main]
use anvil_h1::{HeadLimits, parse_head};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok((_, consumed)) = parse_head(data, &HeadLimits::default()) {
        assert!(consumed <= data.len());
    }
});
