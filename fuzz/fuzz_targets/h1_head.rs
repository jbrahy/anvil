#![no_main]
use anvil_h1::{HeadLimits, parse_head, parse_head_in_pieces};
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
    let mut cuts = [usize::from(a) % len, usize::from(b) % len];
    cuts.sort_unstable();
    for (end, got) in parse_head_in_pieces(data, &cuts, &limits) {
        let want = parse_head(&data[..end], &limits);
        assert_eq!(format!("{got:?}"), format!("{want:?}"));
    }
});
