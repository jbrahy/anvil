use anvil_policy::{Host, HostError, NormalizedPath, PathError};
use proptest::prelude::*;

#[test]
fn host_normalization_cases() {
    for (raw, want) in [
        ("Example.COM", "example.com"),
        ("example.com:8443", "example.com"),
        ("example.com.", "example.com"),
        ("[::1]:8443", "[::1]"),
        ("[::1]", "[::1]"),
        ("10.0.0.1:80", "10.0.0.1"),
        ("a_b.example.com", "a_b.example.com"),
    ] {
        assert_eq!(Host::parse(raw).unwrap().as_str(), want, "{raw}");
    }
    for (raw, err) in [
        ("", HostError::Empty),
        ("a..b", HostError::EmptyLabel),
        ("a b", HostError::BadChar(' ')),
        ("ex.com:99999", HostError::BadPort),
        ("ex.com:", HostError::BadPort),
        ("[::zz]", HostError::BadIpv6),
        ("::1", HostError::BadChar(':')),
    ] {
        assert_eq!(Host::parse(raw).unwrap_err(), err, "{raw}");
    }
    assert_eq!(
        Host::parse(&"a".repeat(64)).unwrap_err(),
        HostError::LabelTooLong
    );
}

#[test]
fn host_edge_cases() {
    assert_eq!(Host::parse("a..").unwrap_err(), HostError::EmptyLabel);
    assert_eq!(Host::parse(".").unwrap_err(), HostError::Empty);
    assert_eq!(Host::parse(":80").unwrap_err(), HostError::Empty);
    assert_eq!(Host::parse("ex.com:65535").unwrap().as_str(), "ex.com");
    assert_eq!(Host::parse("ex.com:65536").unwrap_err(), HostError::BadPort);
    assert_eq!(Host::parse("ex.com:80a").unwrap_err(), HostError::BadPort);
    assert_eq!(
        Host::parse("ex.com:123456").unwrap_err(),
        HostError::BadPort
    );
    assert_eq!(Host::parse("[::1]x").unwrap_err(), HostError::BadIpv6);
    assert_eq!(Host::parse("[::1").unwrap_err(), HostError::BadIpv6);
    assert_eq!(Host::parse("[::1]:").unwrap_err(), HostError::BadPort);
    assert_eq!(Host::parse("a:1:2").unwrap_err(), HostError::BadChar(':'));
    assert_eq!(
        Host::parse("caf\u{e9}.com").unwrap_err(),
        HostError::BadChar('\u{e9}')
    );
    assert_eq!(Host::parse("a/b").unwrap_err(), HostError::BadChar('/'));
    let long = format!("{0}.{0}.{0}.{0}", "a".repeat(63));
    assert_eq!(Host::parse(&long).unwrap_err(), HostError::TooLong);
    let ok = format!("{0}.{0}.{0}.{1}", "a".repeat(63), "a".repeat(61));
    assert_eq!(ok.len(), 253);
    assert!(Host::parse(&ok).is_ok());
}

#[test]
fn path_attack_cases() {
    use PathError::*;
    for (raw, err) in [
        ("/%2e%2e/etc", DotSegment),
        ("/%2E%2E/", DotSegment),
        ("/a/../b", DotSegment),
        ("/./a", DotSegment),
        ("/a%2fb", EncodedSlash),
        ("/a%3Bb", EncodedSemicolon),
        ("/a%3bb", EncodedSemicolon),
        ("/a%5Cb", EncodedBackslash),
        ("/a\\b", Backslash),
        ("/%00", Nul),
        ("/%c0%ae%c0%ae/", InvalidUtf8),
        ("/%zz", BadEscape),
        ("/%2", BadEscape),
        ("relative", NotAbsolute),
        ("/a%0ab", ControlChar),
    ] {
        assert_eq!(NormalizedPath::parse(raw).unwrap_err(), err, "{raw}");
    }
    let p = NormalizedPath::parse("/%252e%252e/x").unwrap();
    assert_eq!(p.decoded(), "/%2e%2e/x");
    assert_eq!(p.raw(), "/%252e%252e/x");
    assert_eq!(
        NormalizedPath::parse("/caf%C3%A9//x").unwrap().decoded(),
        "/café/x"
    );
}

#[test]
fn path_edge_cases() {
    use PathError::*;
    for (raw, err) in [
        ("", NotAbsolute),
        ("/a%2Fb", EncodedSlash),
        ("/a%5cb", EncodedBackslash),
        ("/a\tb", ControlChar),
        ("/a\x7fb", ControlChar),
        ("/a%7fb", ControlChar),
        ("/..", DotSegment),
        ("/a/.", DotSegment),
        ("/%2e", DotSegment),
        ("/%", BadEscape),
        ("/%0", BadEscape),
        ("/%g0", BadEscape),
        // Scan order: the first offending byte wins.
        ("/\\%zz", Backslash),
        ("/%zz\\", BadEscape),
        ("/%2f%00", EncodedSlash),
    ] {
        assert_eq!(NormalizedPath::parse(raw).unwrap_err(), err, "{raw:?}");
    }
    assert_eq!(NormalizedPath::parse("/...").unwrap().decoded(), "/...");
    assert_eq!(NormalizedPath::parse("/").unwrap().decoded(), "/");
    assert_eq!(NormalizedPath::parse("//a//").unwrap().decoded(), "/a/");
}

#[test]
fn semicolon_dot_segments_rejected() {
    for p in [
        "/a/..;/b",
        "/a/.;/b",
        "/a/..;x=1/b",
        "/..;",
    ] {
        assert_eq!(NormalizedPath::parse(p), Err(PathError::DotSegment), "{p}");
    }
    for p in ["/a/.%3b/b", "/a/..%3B/b"] {
        assert_eq!(
            NormalizedPath::parse(p),
            Err(PathError::EncodedSemicolon),
            "{p}"
        );
    }
    for p in ["/a/b;c/d", "/a;b/", "/a/...;/b", "/a/.x;/b"] {
        assert!(NormalizedPath::parse(p).is_ok(), "{p}");
    }
}

proptest! {
    #[test]
    fn decoded_never_contains_dot_segment_or_backslash(
        s in prop_oneof![any::<String>(), "/[a-zA-Z0-9%./\\\\]{0,24}"]
    ) {
        if let Ok(p) = NormalizedPath::parse(&s) {
            let d = p.decoded();
            prop_assert!(!d.contains("/../"));
            prop_assert!(!d.contains("/./"));
            prop_assert!(!d.contains('\\'));
            prop_assert!(!d.contains('\0'));
            prop_assert!(!d.ends_with("/.."));
            prop_assert!(!d.ends_with("/."));
        }
    }

    #[test]
    fn unparamed_has_no_params_no_double_slash_and_no_dot_segment(
        s in prop_oneof![any::<String>(), "/[a-z.;=%3bB/]{0,24}"]
    ) {
        if let Ok(p) = NormalizedPath::parse(&s) {
            prop_assert_eq!(p.unparamed().is_some(), p.decoded().contains(';'));
            prop_assert_eq!(p.views().count(), 1 + usize::from(p.unparamed().is_some()));
            if let Some(u) = p.unparamed() {
                prop_assert!(u.starts_with('/'));
                prop_assert!(!u.contains(';'));
                prop_assert!(!u.contains("//"));
                prop_assert!(!u.split('/').any(|seg| seg == "." || seg == ".."));
            }
        }
    }

    #[test]
    fn views_start_with_decoded(
        s in prop_oneof![any::<String>(), "/[a-z.;=%3bB/]{0,24}"]
    ) {
        if let Ok(p) = NormalizedPath::parse(&s) {
            prop_assert_eq!(p.views().next(), Some(p.decoded()));
            prop_assert_eq!(p.views().nth(1), p.unparamed());
        }
    }

    /// The stripped view equals the plain recipe: cut each segment of `decoded` at its
    /// first `;`, join with `/`, then squeeze runs of `/` to one.
    #[test]
    fn unparamed_is_a_per_segment_strip(
        s in prop_oneof![any::<String>(), "/[a-z.;=%3bB/]{0,24}"]
    ) {
        if let Ok(p) = NormalizedPath::parse(&s) {
            let mut want = p
                .decoded()
                .split('/')
                .map(|seg| seg.split(';').next().unwrap_or(seg))
                .collect::<Vec<_>>()
                .join("/");
            while want.contains("//") {
                want = want.replace("//", "/");
            }
            let got = p.unparamed().unwrap_or(p.decoded());
            prop_assert_eq!(got, want.as_str());
        }
    }

    /// The stripped view is what Tomcat, Spring and Jetty route: they cut each segment
    /// of the raw path at its first `;`, then percent-decode. That only equals cutting
    /// after decoding because an encoded `;` is refused.
    #[test]
    fn unparamed_is_what_a_java_router_sees(
        s in prop::collection::vec(
            prop_oneof![
                Just("a"), Just("b"), Just(";"), Just("x=1"), Just("/"), Just("."),
                Just("%3B"), Just("%3b"), Just("%41"), Just("%25"),
            ],
            0..12,
        )
        .prop_map(|t| format!("/{}", t.concat()))
    ) {
        if let Ok(p) = NormalizedPath::parse(&s) {
            let cut = s
                .split('/')
                .map(|seg| seg.split(';').next().unwrap_or(seg))
                .collect::<Vec<_>>()
                .join("/");
            let mut want = percent_decode(&cut);
            while want.contains("//") {
                want = want.replace("//", "/");
            }
            prop_assert_eq!(p.unparamed().unwrap_or(p.decoded()), want.as_str());
        }
    }

    #[test]
    fn host_parse_is_idempotent(
        s in prop_oneof![any::<String>(), "[a-zA-Z0-9._:\\[\\]-]{0,40}"]
    ) {
        if let Ok(h) = Host::parse(&s) {
            prop_assert_eq!(Host::parse(h.as_str()), Ok(h));
        }
    }
}

#[test]
fn ipv6_literals_are_canonical() {
    for (raw, want) in [
        ("[0:0::1]", "[::1]"),
        ("[0000:0000:0000:0000:0000:0000:0000:0001]:443", "[::1]"),
        ("[2001:DB8:0::1]", "[2001:db8::1]"),
        ("[::FFFF:1.2.3.4]", "[::ffff:1.2.3.4]"),
    ] {
        let h = Host::parse(raw).unwrap();
        assert_eq!(h.as_str(), want, "{raw}");
        assert_eq!(Host::parse(h.as_str()).unwrap(), h, "{raw}");
    }
}

#[test]
fn port_zero_is_rejected() {
    assert_eq!(Host::parse("ex.com:0").unwrap_err(), HostError::BadPort);
    assert_eq!(Host::parse("ex.com:00").unwrap_err(), HostError::BadPort);
    assert_eq!(Host::parse("[::1]:0").unwrap_err(), HostError::BadPort);
    assert!(Host::parse("ex.com:1").is_ok());
}

#[test]
fn repeated_slashes_collapse_in_decoded_only() {
    for (raw, decoded) in [("//admin", "/admin"), ("/a//b///c", "/a/b/c"), ("///", "/")] {
        let p = NormalizedPath::parse(raw).unwrap();
        assert_eq!(p.decoded(), decoded, "{raw}");
        assert_eq!(p.raw(), raw);
    }
}

#[test]
fn unparamed_drops_each_segments_params_after_normalization() {
    for (raw, decoded, unparamed) in [
        ("/manager;x/html", "/manager;x/html", Some("/manager/html")),
        ("/actuator/env;", "/actuator/env;", Some("/actuator/env")),
        ("/a;/b", "/a;/b", Some("/a/b")),
        ("/a;x;y/b", "/a;x;y/b", Some("/a/b")),
        ("/a;x=1,2/b;y", "/a;x=1,2/b;y", Some("/a/b")),
        // A segment that is only parameters leaves an empty segment, collapsed.
        ("/a/;x/b", "/a/;x/b", Some("/a/b")),
        ("//a;x//;y//b", "/a;x/;y/b", Some("/a/b")),
        ("/;x", "/;x", Some("/")),
        ("/a;x/", "/a;x/", Some("/a/")),
        ("/a/b", "/a/b", None),
        ("/a%20b", "/a b", None),
    ] {
        let p = NormalizedPath::parse(raw).unwrap();
        assert_eq!(p.decoded(), decoded, "{raw}");
        assert_eq!(p.unparamed(), unparamed, "{raw}");
        assert_eq!(p.raw(), raw, "the forwarded path is unchanged");
        let views: Vec<&str> = p.views().collect();
        assert_eq!(views[0], decoded, "{raw}");
        assert_eq!(views.get(1).copied(), unparamed, "{raw}");
    }
}

/// Percent-decodes once; the input already parsed, so every escape is valid.
fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' {
            out.push(u8::from_str_radix(&s[i + 1..i + 3], 16).unwrap());
            i += 3;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    String::from_utf8(out).unwrap()
}

/// Regression: mixing a raw `;` with `%3B` read as a public path to anvil and as a
/// private one to Tomcat. Tomcat cuts `/admin;a/public%3Bx/secret` at the raw `;` only,
/// so it routes `/admin/public;x/secret`, while cutting after decoding gave
/// `/admin/public/secret`. An encoded `;` is refused, in either case.
#[test]
fn encoded_semicolon_is_refused() {
    for p in [
        "/admin;a/public%3Bx/secret",
        "/admin/public%3bx/secret",
        "/a%3B",
        "/%3b",
        "/a%3Bb%2F",
    ] {
        assert_eq!(
            NormalizedPath::parse(p),
            Err(PathError::EncodedSemicolon),
            "{p}"
        );
    }
    // `%253B` is a literal `%3B` once decoded, not a `;`.
    let p = NormalizedPath::parse("/a%253Bb").unwrap();
    assert_eq!(p.decoded(), "/a%3Bb");
    assert_eq!(p.unparamed(), None);
}
