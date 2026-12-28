#![no_main]
use anvil_x402::auth_scheme::{credentials, decode, strip_credentials};
use http::{HeaderMap, HeaderValue, header::AUTHORIZATION};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(value) = HeaderValue::from_bytes(data) else {
        return;
    };
    let _ = decode(&value, false);
    let mut headers = HeaderMap::new();
    headers.insert(AUTHORIZATION, value);
    strip_credentials(&mut headers);
    assert_eq!(credentials(&headers).count(), 0);
});
