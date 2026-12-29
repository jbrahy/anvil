#![no_main]
//! The journal of `anvil-pay` as a file: reading it never panics, and what is accepted writes
//! out as a first line that reads back the same.
use anvil_pay::journal::{frame, header, replay};
use libfuzzer_sys::fuzz_target;

fn read(file: &[u8]) {
    // At time 0 nothing is old enough to be forgotten.
    let Ok(Some((wallet, chain, state))) = replay(file, 0) else {
        return;
    };
    let written = header(wallet, chain, &state);
    let Ok(Some((wallet, chain, again))) = replay(&written, 0) else {
        panic!("what was accepted is refused once written");
    };
    assert!(header(wallet, chain, &again) == written);
}

fuzz_target!(|data: &[u8]| {
    read(data);
    // No mutation finds a checksum: put the right one on each line, to reach what is behind
    // it.
    let framed: Vec<u8> = data
        .split(|&b| b == b'\n')
        // A final newline leaves an empty piece, which would refuse the whole file.
        .filter(|line| !line.is_empty())
        .flat_map(frame)
        .collect();
    read(&framed);
});
