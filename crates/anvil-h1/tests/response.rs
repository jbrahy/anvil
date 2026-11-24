use anvil_h1::{LAST_CHUNK, ResponseFraming, encode_chunk, encode_head, response_framing};
use bytes::BytesMut;
use http::{HeaderMap, HeaderValue, Method, StatusCode, Version};

#[test]
fn framing_head_is_empty() {
    let f = response_framing(&Method::HEAD, Version::HTTP_11, StatusCode::OK, Some(10));
    assert_eq!(f, ResponseFraming::Empty);
    let f = response_framing(&Method::GET, Version::HTTP_11, StatusCode::CONTINUE, None);
    assert_eq!(f, ResponseFraming::Empty);
}

#[test]
fn framing_204_304_empty() {
    for s in [StatusCode::NO_CONTENT, StatusCode::NOT_MODIFIED] {
        let f = response_framing(&Method::GET, Version::HTTP_11, s, None);
        assert_eq!(f, ResponseFraming::Empty);
    }
}

#[test]
fn framing_length() {
    let f = response_framing(&Method::GET, Version::HTTP_11, StatusCode::OK, Some(42));
    assert_eq!(f, ResponseFraming::Length(42));
    let f = response_framing(&Method::GET, Version::HTTP_10, StatusCode::OK, Some(0));
    assert_eq!(f, ResponseFraming::Length(0));
}

#[test]
fn framing_chunked_11() {
    let f = response_framing(&Method::POST, Version::HTTP_11, StatusCode::OK, None);
    assert_eq!(f, ResponseFraming::Chunked);
}

#[test]
fn framing_close_10() {
    let f = response_framing(&Method::GET, Version::HTTP_10, StatusCode::OK, None);
    assert_eq!(f, ResponseFraming::Close);
}

#[test]
fn encode_head_skips_owned_headers() {
    let mut h = HeaderMap::new();
    h.append("content-type", HeaderValue::from_static("text/plain"));
    h.append("content-length", HeaderValue::from_static("999"));
    h.append("transfer-encoding", HeaderValue::from_static("gzip"));
    h.append("connection", HeaderValue::from_static("keep-alive"));
    h.append("set-cookie", HeaderValue::from_static("a=1"));
    h.append("set-cookie", HeaderValue::from_static("b=2"));

    let mut out = BytesMut::new();
    encode_head(
        StatusCode::OK,
        &h,
        ResponseFraming::Length(5),
        Some(5),
        false,
        &mut out,
    );
    let s = String::from_utf8(out.to_vec()).unwrap();
    assert!(s.starts_with("HTTP/1.1 200 OK\r\n"), "{s}");
    assert!(s.ends_with("\r\n\r\n"));
    assert!(s.contains("content-type: text/plain\r\n"));
    assert!(s.contains("set-cookie: a=1\r\n"));
    assert!(s.contains("set-cookie: b=2\r\n"));
    assert_eq!(s.to_lowercase().matches("content-length:").count(), 1);
    assert!(s.contains("Content-Length: 5\r\n"));
    assert!(!s.to_lowercase().contains("transfer-encoding"));
    assert!(!s.to_lowercase().contains("connection"));

    let mut out = BytesMut::new();
    encode_head(
        StatusCode::OK,
        &h,
        ResponseFraming::Chunked,
        None,
        true,
        &mut out,
    );
    let s = String::from_utf8(out.to_vec()).unwrap();
    assert!(s.contains("Transfer-Encoding: chunked\r\n"));
    assert!(!s.to_lowercase().contains("content-length"));
    assert!(s.contains("Connection: close\r\n"));
    assert_eq!(s.to_lowercase().matches("connection:").count(), 1);

    let mut out = BytesMut::new();
    encode_head(
        StatusCode::NOT_FOUND,
        &HeaderMap::new(),
        ResponseFraming::Close,
        None,
        false,
        &mut out,
    );
    let s = String::from_utf8(out.to_vec()).unwrap();
    assert!(s.starts_with("HTTP/1.1 404 Not Found\r\n"));
    assert!(s.contains("Connection: close\r\n"));
}

#[test]
fn encode_head_head_request_keeps_length() {
    let mut out = BytesMut::new();
    encode_head(
        StatusCode::OK,
        &HeaderMap::new(),
        ResponseFraming::Empty,
        Some(1234),
        false,
        &mut out,
    );
    let s = String::from_utf8(out.to_vec()).unwrap();
    assert!(s.contains("Content-Length: 1234\r\n"), "{s}");
    assert!(!s.contains("Transfer-Encoding"));

    let mut out = BytesMut::new();
    encode_head(
        StatusCode::NO_CONTENT,
        &HeaderMap::new(),
        ResponseFraming::Empty,
        None,
        false,
        &mut out,
    );
    assert!(
        !String::from_utf8(out.to_vec())
            .unwrap()
            .to_lowercase()
            .contains("content-length")
    );
}

#[test]
fn chunk_encoding() {
    let mut out = BytesMut::new();
    encode_chunk(b"hello world!", &mut out);
    assert_eq!(&out[..], b"c\r\nhello world!\r\n");
    assert_eq!(LAST_CHUNK, b"0\r\n\r\n");
    let mut out = BytesMut::new();
    encode_chunk(b"", &mut out);
    assert!(out.is_empty());
}

/// Regression caught: `Empty` framing echoing a Content-Length on 1xx/204 (RFC 9110 8.6).
#[test]
fn empty_framing_204_drops_content_length() {
    for status in [StatusCode::NO_CONTENT, StatusCode::CONTINUE] {
        let mut out = BytesMut::new();
        encode_head(
            status,
            &HeaderMap::new(),
            ResponseFraming::Empty,
            Some(5),
            false,
            &mut out,
        );
        let text = String::from_utf8(out.to_vec()).unwrap();
        assert!(
            !text.to_ascii_lowercase().contains("content-length"),
            "{text}"
        );
    }
    let mut out = BytesMut::new();
    encode_head(
        StatusCode::OK,
        &HeaderMap::new(),
        ResponseFraming::Empty,
        Some(5),
        false,
        &mut out,
    );
    assert!(
        String::from_utf8(out.to_vec())
            .unwrap()
            .contains("Content-Length: 5\r\n")
    );
}
