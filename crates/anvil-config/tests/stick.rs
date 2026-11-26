//! Bounds of `[stick_tables]` and `[global.limits] max_tarpit`.

use anvil_config::schema::{Config, StickTable};
use std::path::Path;

/// Parse a config holding one table; `Err` is a load-time (parse) error message.
fn table(fields: &str) -> Result<StickTable, String> {
    let src = format!(
        "[stick_tables.t]\n{fields}\n[[listeners]]\nname = \"l\"\nbind = [\"127.0.0.1:1\"]\n"
    );
    let cfg: Config = anvil_config::parse_str(&src, Path::new("t.toml")).map_err(|d| d.message)?;
    Ok(cfg.stick_tables["t"].clone())
}

/// Parse and then validate: `Ok` only when no bound is violated.
fn accepted(fields: &str) -> bool {
    table(fields).is_ok_and(|t| t.problems().is_empty())
}

fn with(key: &str, store: &str, size: &str, expire: &str, extra: &str) -> String {
    format!("key = {key}\nstore = {store}\nsize = {size}\nexpire = \"{expire}\"\n{extra}\n")
}

#[test]
fn config_bounds() {
    // Regression: each bound removed lets a config allocate unboundedly or mean nothing.
    let ok = |store: &str, size: &str, expire: &str, extra: &str| {
        accepted(&with("\"src_ip\"", store, size, expire, extra))
    };
    assert!(ok("[\"http_req_rate(1m)\"]", "1", "1m", ""));
    assert!(ok("[\"http_req_rate(1s)\"]", "10000000", "1s", ""));
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"http_req_rate(24h)\", \"http_err_rate(1m)\", \"conn_cur\", \"gpc(8)\"]",
            "10",
            "24h",
            ""
        ))
        .is_ok_and(|t| t.problems().is_empty())
    );
    // size
    assert!(!ok("[\"conn_cur\"]", "0", "1m", ""));
    assert!(!ok("[\"conn_cur\"]", "10000001", "1m", ""));
    // store
    assert!(!ok("[]", "10", "1m", ""));
    assert!(!ok(
        "[\"http_req_rate(1m)\", \"http_req_rate(2m)\"]",
        "10",
        "5m",
        ""
    ));
    assert!(!ok("[\"conn_cur\", \"conn_cur\"]", "10", "1m", ""));
    assert!(!ok(
        "[\"gpc(1)\", \"gpc(2)\", \"http_req_rate(1m)\"]",
        "10",
        "5m",
        ""
    ));
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"http_req_rate(500ms)\"]",
            "10",
            "1m",
            ""
        ))
        .is_err()
    );
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"http_req_rate(25h)\"]",
            "10",
            "1m",
            ""
        ))
        .is_err()
    );
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"http_req_rate(0s)\"]",
            "10",
            "1m",
            ""
        ))
        .is_err()
    );
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"http_err_rate(1440m)\"]",
            "10",
            "1440m",
            ""
        ))
        .is_ok()
    );
    assert!(table(&with("\"src_ip\"", "[\"gpc(0)\"]", "10", "1m", "")).is_err());
    assert!(table(&with("\"src_ip\"", "[\"gpc(9)\"]", "10", "1m", "")).is_err());
    assert!(table(&with("\"src_ip\"", "[\"bogus\"]", "10", "1m", "")).is_err());
    // gpc needs a rate window beside it
    assert!(!ok("[\"gpc(2)\"]", "10", "1m", ""));
    assert!(!ok("[\"gpc(2)\", \"conn_cur\"]", "10", "1m", ""));
    assert!(ok("[\"gpc(8)\", \"http_err_rate(1m)\"]", "10", "1m", ""));
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"gpc(8)\", \"http_err_rate(1m)\"]",
            "10",
            "1m",
            ""
        ))
        .is_ok()
    );
    // expire: at least the longest window, at most 7 days
    assert!(!ok(
        "[\"http_req_rate(2m)\", \"http_err_rate(1m)\"]",
        "10",
        "119s",
        ""
    ));
    assert!(ok(
        "[\"http_req_rate(2m)\", \"http_err_rate(1m)\"]",
        "10",
        "120s",
        ""
    ));
    assert!(table(&with("\"src_ip\"", "[\"conn_cur\"]", "10", "168h", "")).is_ok());
    assert!(table(&with("\"src_ip\"", "[\"conn_cur\"]", "10", "169h", "")).is_err());
    assert!(table(&with("\"src_ip\"", "[\"conn_cur\"]", "10", "0s", "")).is_err());
    // ipv6_prefix: 32..=128, src_ip only
    for (p, good) in [
        (31, false),
        (32, true),
        (64, true),
        (128, true),
        (129, false),
    ] {
        assert_eq!(
            ok("[\"conn_cur\"]", "10", "1m", &format!("ipv6_prefix = {p}")),
            good,
            "prefix {p}"
        );
    }
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"conn_cur\"]",
            "10",
            "1m",
            "ipv6_prefix = 256"
        ))
        .is_err()
    );
    assert!(!accepted(&with(
        "{ header = \"X-A\" }",
        "[\"conn_cur\"]",
        "10",
        "1m",
        "ipv6_prefix = 64"
    )));
    assert!(!accepted(&with(
        "{ var = \"v\" }",
        "[\"conn_cur\"]",
        "10",
        "1m",
        "ipv6_prefix = 64"
    )));
    // key forms
    assert!(accepted(&with(
        "{ header = \"X-A\" }",
        "[\"conn_cur\"]",
        "10",
        "1m",
        ""
    )));
    assert!(accepted(&with(
        "{ var = \"v\" }",
        "[\"conn_cur\"]",
        "10",
        "1m",
        ""
    )));
    assert!(table(&with("\"dst_ip\"", "[\"conn_cur\"]", "10", "1m", "")).is_err());
    assert!(
        table(&with(
            "{ header = \"X\", var = \"y\" }",
            "[\"conn_cur\"]",
            "10",
            "1m",
            ""
        ))
        .is_err()
    );
    // unknown field
    assert!(
        table(&with(
            "\"src_ip\"",
            "[\"conn_cur\"]",
            "10",
            "1m",
            "bogus = 1"
        ))
        .is_err()
    );
    // missing required
    assert!(table("key = \"src_ip\"\nstore = [\"conn_cur\"]\nsize = 1").is_err());
}

#[test]
fn no_key_appears_in_messages() {
    // Regression: bound messages must name the bound only; one that echoed the key
    // configuration (a header or variable name) would start the habit of echoing keys.
    let t = table(&with(
        "{ header = \"X-Secret\" }",
        "[]",
        "0",
        "1m",
        "ipv6_prefix = 1",
    ))
    .unwrap();
    for m in t.problems() {
        assert!(!m.contains("X-Secret"), "{m}");
    }
}
