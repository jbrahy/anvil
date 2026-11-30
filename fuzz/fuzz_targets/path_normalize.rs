#![no_main]
use anvil_policy::NormalizedPath;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &str| {
    if let Ok(p) = NormalizedPath::parse(data) {
        let d = p.decoded();
        assert!(!d.contains("/../"));
        assert!(!d.contains("/./"));
        assert!(!d.contains('\\'));
        assert!(!d.contains('\0'));
        assert!(!d.ends_with("/.."));
        assert!(!d.ends_with("/."));
        assert_eq!(p.raw(), data);
        assert_eq!(p.unparamed().is_some(), d.contains(';'));
        if let Some(u) = p.unparamed() {
            assert!(u.starts_with('/'));
            assert!(!u.contains(';'));
            assert!(!u.contains("//"));
            assert!(!u.split('/').any(|seg| seg == "." || seg == ".."));
        }
    }
});
