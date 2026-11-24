#![no_main]
use anvil_h1::{Chunk, ChunkedDecoder};
use bytes::BytesMut;
use libfuzzer_sys::fuzz_target;

const MAX_BODY: u64 = 1024;

// First byte seeds the split size; the rest is the stream, fed in pieces of that size.
fuzz_target!(|data: &[u8]| {
    let Some((&split, stream)) = data.split_first() else {
        return;
    };
    let step = usize::from(split) % 16 + 1;
    let mut dec = ChunkedDecoder::new(MAX_BODY);
    let mut buf = BytesMut::new();
    let mut total: u64 = 0;
    for piece in stream.chunks(step) {
        buf.extend_from_slice(piece);
        loop {
            match dec.decode(&mut buf) {
                Ok(Chunk::Data(b)) => {
                    total += b.len() as u64;
                    assert!(total <= MAX_BODY);
                }
                Ok(Chunk::NeedMore) => break,
                Ok(Chunk::End) | Err(_) => return,
            }
        }
    }
});
