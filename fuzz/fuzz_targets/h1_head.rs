#![no_main]
use anvil_h1::{HeadLimits, parse_head, parse_head_in_pieces};
use libfuzzer_sys::fuzz_target;

#[path = "../../crates/anvil-h1/tests/reference/mod.rs"]
mod reference;

/// Longest input fed one byte per read (that mode costs work quadratic in the length,
/// in the checks).
const TRICKLE_MAX: usize = 1024;

// `reads` is not parsed: it says where the reads of `data` end. Empty, or starting with 0,
// feeds `data` one byte per read; otherwise each byte is the length of the next read
// (0 counts as 1), and whatever is left arrives in one last read.
fuzz_target!(|input: (Vec<u8>, Vec<u8>)| {
    let (reads, data) = input;
    if let Ok((_, consumed)) = parse_head(&data, &HeadLimits::default()) {
        assert!(consumed <= data.len());
    }
    let cuts: Vec<usize> = if reads.first().is_none_or(|&n| n == 0) && data.len() <= TRICKLE_MAX {
        (1..data.len()).collect()
    } else {
        reads
            .iter()
            .scan(0usize, |at, &n| {
                *at += usize::from(n).max(1);
                Some(*at)
            })
            .collect()
    };
    let small = HeadLimits {
        max_header_bytes: (data.len() / 2).max(1),
        ..HeadLimits::default()
    };
    for limits in [HeadLimits::default(), small] {
        for (end, got) in parse_head_in_pieces(&data, &cuts, &limits) {
            reference::assert_agrees(&data[..end], &limits, &got);
            let want = parse_head(&data[..end], &limits);
            assert_eq!(format!("{got:?}"), format!("{want:?}"));
        }
    }
});
