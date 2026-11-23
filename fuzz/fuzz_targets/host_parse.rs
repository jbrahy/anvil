#![no_main]
use anvil_policy::Host;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    if let Ok(h) = Host::parse(data) {
        let s = h.as_str();
        assert!(
            s.chars().all(|c| matches!(c, 'a'..='z' | '0'..='9' | '.' | '_' | '-' | '[' | ']' | ':')),
            "unexpected char in {s:?}"
        );
        assert_eq!(Host::parse(s), Ok(h));
    }
});
