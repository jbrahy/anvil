#![no_main]
use anvil_h1::{HeadError, HeadLimits, HeadScan, parse_head};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = HeadLimits::default();
    if let Ok((_, consumed)) = parse_head(data, &limits) {
        assert!(consumed <= data.len());
    }
    // The incremental scan answers as parse_head does, wherever the reads are cut. The cut
    // points come from the first two bytes.
    let (Some(&a), Some(&b)) = (data.first(), data.get(1)) else {
        return;
    };
    let len = data.len();
    let mut cuts = [usize::from(a) % len, usize::from(b) % len, len];
    cuts.sort_unstable();
    let mut scan = HeadScan::new();
    for end in cuts {
        let want = parse_head(&data[..end], &limits);
        let done = !matches!(want, Err(HeadError::Incomplete));
        assert_eq!(
            format!("{:?}", scan.parse(&data[..end], &limits)),
            format!("{want:?}")
        );
        if done {
            break;
        }
    }
});
