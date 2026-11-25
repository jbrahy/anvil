#![no_main]
use http::HeaderValue;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(header) = HeaderValue::from_bytes(data) {
        let _ = anvil_x402::decode_signature(&header);
    }
});
