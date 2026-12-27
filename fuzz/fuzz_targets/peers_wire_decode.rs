#![no_main]
use anvil_peers::{MAX_WIRE, check, decode, encode};
use libfuzzer_sys::fuzz_target;

// What a peer link's reader does with the bytes of a peer that holds a valid
// certificate: decode frame after frame until the bytes run out or one is
// refused. Whatever decodes is within every wire bound and survives a round
// trip.
fuzz_target!(|data: &[u8]| {
    let mut rest = data;
    while let Ok(Some((frame, used))) = decode(rest) {
        assert!(used > 0 && used <= rest.len() && used <= MAX_WIRE);
        assert!(check(&frame).is_ok(), "a decoded frame breaks a wire bound");
        let mut again = Vec::new();
        encode(&frame, &mut again);
        assert!(again.len() <= MAX_WIRE);
        match decode(&again) {
            Ok(Some((same, n))) => assert!(same == frame && n == again.len()),
            _ => panic!("a decoded frame does not decode again"),
        }
        rest = &rest[used..];
    }
});
