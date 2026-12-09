//! Checks on single values, and small TOML builders.

use toml::{Table, Value};

pub(crate) fn string(s: impl Into<String>) -> Value {
    Value::String(s.into())
}

pub(crate) fn int(n: u64) -> Value {
    Value::Integer(i64::try_from(n).unwrap_or(i64::MAX))
}

pub(crate) fn table<const N: usize>(entries: [(&str, Value); N]) -> Table {
    entries
        .into_iter()
        .map(|(k, v)| (k.to_string(), v))
        .collect()
}

/// `{ <key> = <value> }`.
pub(crate) fn one(key: &str, value: Value) -> Table {
    table([(key, value)])
}

pub(crate) fn strings(items: impl IntoIterator<Item = String>) -> Value {
    Value::Array(items.into_iter().map(Value::String).collect())
}

/// An HTTP token, lower-cased: a header name.
pub(crate) fn header_name(name: &str) -> Option<String> {
    let token = !name.is_empty()
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"!#$%&'*+-.^_`|~".contains(&b));
    token.then(|| name.to_ascii_lowercase())
}

/// Headers anvil refuses to let a rule set or delete.
pub(crate) const PROXY_OWNED: [&str; 9] = [
    "content-length",
    "transfer-encoding",
    "connection",
    "keep-alive",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

/// A value that means the same text to HAProxy (which reads `%` as a log-format
/// variable) and to anvil (which reads `{...}` as a placeholder and a leading `@` as a
/// list).
pub(crate) fn literal(value: &str) -> Result<&str, &'static str> {
    if value.contains('%') {
        Err("the value holds a log-format expression, which anvil cannot evaluate")
    } else if value.contains(['{', '}']) || value.starts_with('@') {
        Err("anvil would read part of the value as a placeholder or a list reference")
    } else if value.is_empty() || value.trim() != value || value.chars().any(char::is_control) {
        Err("the value is empty, has surrounding space or holds control characters")
    } else {
        Ok(value)
    }
}

/// An HAProxy time: digits with an optional unit (`us`, `ms`, `s`, `m`, `h`, `d`), in
/// milliseconds without one. Whole milliseconds above zero only.
pub(crate) fn millis(value: &str) -> Option<u64> {
    let digits = value.bytes().take_while(u8::is_ascii_digit).count();
    let (number, unit) = value.split_at(digits);
    let n: u64 = number.parse().ok()?;
    let ms = match unit {
        "us" => n.is_multiple_of(1000).then_some(n / 1000)?,
        "" | "ms" => n,
        "s" => n.checked_mul(1000)?,
        "m" => n.checked_mul(60_000)?,
        "h" => n.checked_mul(3_600_000)?,
        "d" => n.checked_mul(86_400_000)?,
        _ => return None,
    };
    (ms > 0).then_some(ms)
}

pub(crate) fn duration(ms: u64) -> Value {
    string(format!("{ms}ms"))
}

/// `ms` in the largest of anvil's units (`h`, `m`, `s`, `ms`) that holds it exactly.
pub(crate) fn exact_duration(ms: u64) -> Value {
    let unit = [(3_600_000, "h"), (60_000, "m"), (1000, "s")]
        .into_iter()
        .find(|(size, _)| ms.is_multiple_of(*size));
    match unit {
        Some((size, name)) => string(format!("{}{name}", ms / size)),
        None => duration(ms),
    }
}

/// A plain decimal number.
pub(crate) fn number(value: &str) -> Option<u64> {
    value
        .bytes()
        .all(|b| b.is_ascii_digit())
        .then(|| value.parse().ok())
        .flatten()
}
