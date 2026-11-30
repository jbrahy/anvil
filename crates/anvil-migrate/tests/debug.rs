//! `Debug` output of a sampled request must show no query and no header value.

use anvil_migrate::sample::Request;

/// Regression: a derived `Debug` prints the query string and the header values of real
/// traffic.
#[test]
fn a_request_shows_no_query_and_no_header_value() {
    let request = Request {
        method: "GET".to_string(),
        path: "/account?token=pl4ntedquery".to_string(),
        host: "shadow.example".to_string(),
        headers: [
            ("cookie", "sid=pl4ntedcookie"),
            ("user-agent", "pl4ntedagent"),
        ]
        .map(|(n, v)| (n.to_string(), v.to_string()))
        .into(),
    };
    request.validate().unwrap();
    for text in [format!("{request:?}"), format!("{request:#?}")] {
        assert!(!text.contains("pl4nted"), "{text}");
        for wanted in ["GET", "shadow.example", "/account", "cookie", "user-agent"] {
            assert!(text.contains(wanted), "no {wanted:?} in {text}");
        }
    }
}
