use anvil_h1::{Chunk, ChunkedDecoder};
use bytes::BytesMut;

fn status(res: Result<Chunk, anvil_message::Reject>) -> u16 {
    match res {
        Err(r) => r.status.as_u16(),
        Ok(c) => panic!("expected reject, got {c:?}"),
    }
}

/// Feeds `parts` in order, collecting data. Returns the data, whether End was seen, and the leftover.
fn run(max: u64, parts: &[&[u8]]) -> Result<(Vec<u8>, bool, BytesMut), anvil_message::Reject> {
    let mut d = ChunkedDecoder::new(max);
    let mut buf = BytesMut::new();
    let mut out = Vec::new();
    for p in parts {
        buf.extend_from_slice(p);
        loop {
            match d.decode(&mut buf)? {
                Chunk::Data(b) => out.extend_from_slice(&b),
                Chunk::NeedMore => break,
                Chunk::End => return Ok((out, true, buf)),
            }
        }
    }
    Ok((out, false, buf))
}

fn reject(raw: &[u8]) -> u16 {
    match run(1000, &[raw]) {
        Err(r) => r.status.as_u16(),
        Ok(v) => panic!("expected reject for {raw:?}, got data {:?}", v.0),
    }
}

#[test]
fn chunked_roundtrip() {
    let raw = b"5\r\nhello\r\nA\r\n0123456789\r\n0\r\n\r\n";
    let (whole, end, left) = run(1000, &[raw]).unwrap();
    assert!(end);
    assert!(left.is_empty());
    assert_eq!(whole, b"hello0123456789");
    for i in 0..=raw.len() {
        let (data, end, left) = run(1000, &[&raw[..i], &raw[i..]]).unwrap();
        assert!(end, "split at {i}");
        assert!(left.is_empty());
        assert_eq!(data, whole, "split at {i}");
    }
    // byte at a time
    let parts: Vec<&[u8]> = raw.chunks(1).collect();
    let (data, end, _) = run(1000, &parts).unwrap();
    assert!(end);
    assert_eq!(data, whole);
}

#[test]
fn chunk_extension_400() {
    assert_eq!(reject(b"5;ext=1\r\nhello\r\n0\r\n\r\n"), 400);
    assert_eq!(reject(b"5;\r\nhello\r\n0\r\n\r\n"), 400);
}

#[test]
fn chunk_size_space_400() {
    assert_eq!(reject(b"5 \r\nhello\r\n0\r\n\r\n"), 400);
    assert_eq!(reject(b" 5\r\nhello\r\n0\r\n\r\n"), 400);
}

#[test]
fn chunk_size_bare_lf_400() {
    assert_eq!(reject(b"5\nhello\r\n0\r\n\r\n"), 400);
    assert_eq!(reject(b"5\rX"), 400);
}

#[test]
fn chunk_data_without_crlf_400() {
    assert_eq!(reject(b"5\r\nhelloXX0\r\n\r\n"), 400);
    assert_eq!(reject(b"5\r\nhello\n0\r\n\r\n"), 400);
    assert_eq!(reject(b"5\r\nhello\r0\r\n\r\n"), 400);
}

#[test]
fn chunk_17_hex_digits_400() {
    assert_eq!(reject(b"00000000000000005\r\nhello\r\n"), 400);
    // detected without waiting for a CRLF
    assert_eq!(reject(b"11111111111111111"), 400);
    assert_eq!(reject(b"\r\n"), 400);
    assert_eq!(reject(b"g\r\n"), 400);
}

#[test]
fn trailer_400() {
    assert_eq!(reject(b"0\r\nX-Trailer: 1\r\n\r\n"), 400);
    assert_eq!(reject(b"0\r\n\n"), 400);
}

#[test]
fn chunk_over_max_body_413() {
    // The size line alone is enough: no data has arrived.
    let mut d = ChunkedDecoder::new(10);
    let mut buf = BytesMut::from(&b"b\r\n"[..]);
    assert_eq!(status(d.decode(&mut buf)), 413);
    // Running total across chunks.
    let r = run(10, &[b"6\r\nabcdef\r\n5\r\n"]);
    assert_eq!(r.unwrap_err().status.as_u16(), 413);
    // Exactly max_body is fine.
    let (data, end, _) = run(10, &[b"6\r\nabcdef\r\n4\r\nabcd\r\n0\r\n\r\n"]).unwrap();
    assert!(end);
    assert_eq!(data.len(), 10);
    // Huge declared size.
    let mut d = ChunkedDecoder::new(10);
    let mut buf = BytesMut::from(&b"ffffffffffffffff\r\n"[..]);
    assert_eq!(status(d.decode(&mut buf)), 413);
}

#[test]
fn end_leaves_pipelined_bytes() {
    let (data, end, left) = run(1000, &[b"3\r\nabc\r\n0\r\n\r\nGET / HTTP/1.1\r\n"]).unwrap();
    assert!(end);
    assert_eq!(data, b"abc");
    assert_eq!(&left[..], b"GET / HTTP/1.1\r\n");
}
