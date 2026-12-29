#![no_main]
//! What a provider of `anvil-pay` sends back is a stranger's bytes: reading them as any of the
//! answers the client asks for never panics, and keeps what it promises.
use anvil_pay::rpc;
use libfuzzer_sys::fuzz_target;
use serde_json::Value;

fn read(value: &Value) {
    let _ = rpc::quantity(value);
    let _ = rpc::uint(value);
    if rpc::word(value).is_some() {
        assert!(rpc::is_data(value));
    }
    let _ = rpc::head(value);
    let _ = rpc::block_number(value);
    // The hash the receipt names, so that the rest of it is read.
    let mut hash = [0; 32];
    if let Some(named) = rpc::word(&value["transactionHash"]) {
        hash = named;
    }
    if let Some(receipt) = rpc::receipt(value, &hash) {
        assert_eq!(receipt == rpc::Receipt::Unknown, value.is_null());
    }
}

fuzz_target!(|data: &[u8]| {
    if let rpc::Answer::Result(value) = rpc::answer(data) {
        read(&value);
    }
});
