use serde::{Deserialize, Deserializer, de};

/// A positive duration written `<digits><unit>` with unit `ms`, `s`, `m` or `h`,
/// at most 24h.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Duration(pub std::time::Duration);

const MAX_SECS: u64 = 24 * 3600;

fn parse(s: &str) -> Result<std::time::Duration, String> {
    parse_within(s, MAX_SECS, "24h")
}

/// Like `Duration`'s syntax, with a caller-chosen cap (`label` names it in the error).
pub fn parse_within(s: &str, max_secs: u64, label: &str) -> Result<std::time::Duration, String> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    let (num, unit) = s.split_at(digits);
    if num.is_empty() {
        return Err(format!("duration {s:?} must start with digits"));
    }
    let n: u64 = num
        .parse()
        .map_err(|_| format!("duration {s:?} is out of range"))?;
    let d = match unit {
        "ms" => std::time::Duration::from_millis(n),
        "s" => std::time::Duration::from_secs(n),
        "m" => std::time::Duration::from_secs(n.saturating_mul(60)),
        "h" => std::time::Duration::from_secs(n.saturating_mul(3600)),
        _ => {
            return Err(format!(
                "duration {s:?} needs a unit of ms, s, m or h right after the digits"
            ));
        }
    };
    if d.is_zero() {
        return Err(format!("duration {s:?} must not be zero"));
    }
    if d.as_secs() > max_secs || (d.as_secs() == max_secs && d.subsec_nanos() > 0) {
        return Err(format!("duration {s:?} is over {label}"));
    }
    Ok(d)
}

/// A duration of the same syntax as `Duration` but up to 7 days (`expire` of a stick table).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LongDuration(pub std::time::Duration);

impl<'de> Deserialize<'de> for LongDuration {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let s = String::deserialize(de)?;
        parse_within(&s, 7 * 24 * 3600, "7 days")
            .map(LongDuration)
            .map_err(de::Error::custom)
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let s = String::deserialize(de)?;
        parse(&s).map(Duration).map_err(de::Error::custom)
    }
}

/// `dns_ttl` of a server: the syntax of `Duration` plus `d` for days, and any value is
/// clamped to 5s..1h instead of refused.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsTtl(pub std::time::Duration);

const DNS_TTL_MIN: std::time::Duration = std::time::Duration::from_secs(5);
const DNS_TTL_MAX: std::time::Duration = std::time::Duration::from_secs(3600);

fn parse_dns_ttl(s: &str) -> Result<std::time::Duration, String> {
    let digits = s.bytes().take_while(u8::is_ascii_digit).count();
    let (num, unit) = s.split_at(digits);
    if num.is_empty() {
        return Err(format!("duration {s:?} must start with digits"));
    }
    // Only digits, so the one way to fail is being too large, which the ceiling covers.
    let n: u64 = num.parse().unwrap_or(u64::MAX);
    let d = match unit {
        "ms" => std::time::Duration::from_millis(n),
        "s" => std::time::Duration::from_secs(n),
        "m" => std::time::Duration::from_secs(n.saturating_mul(60)),
        "h" => std::time::Duration::from_secs(n.saturating_mul(3600)),
        "d" => std::time::Duration::from_secs(n.saturating_mul(24 * 3600)),
        _ => {
            return Err(format!(
                "duration {s:?} needs a unit of ms, s, m, h or d right after the digits"
            ));
        }
    };
    Ok(d.clamp(DNS_TTL_MIN, DNS_TTL_MAX))
}

impl<'de> Deserialize<'de> for DnsTtl {
    fn deserialize<D: Deserializer<'de>>(de: D) -> Result<Self, D::Error> {
        let s = String::deserialize(de)?;
        parse_dns_ttl(&s).map(DnsTtl).map_err(de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn d(s: &str) -> Result<Duration, toml::de::Error> {
        #[derive(Deserialize)]
        struct W {
            v: Duration,
        }
        toml::from_str::<W>(&format!("v = {s:?}")).map(|w| w.v)
    }

    #[test]
    fn duration_parses() {
        assert_eq!(d("500ms").unwrap().0, std::time::Duration::from_millis(500));
        assert_eq!(d("5s").unwrap().0, std::time::Duration::from_secs(5));
        assert_eq!(d("2m").unwrap().0, std::time::Duration::from_secs(120));
        assert_eq!(d("1h").unwrap().0, std::time::Duration::from_secs(3600));
        assert_eq!(d("24h").unwrap().0, std::time::Duration::from_secs(86400));
    }

    #[test]
    fn duration_rejects() {
        for bad in [
            "0s", "5", "5 s", "5d", "25h", "", " 5s", "5s ", "-5s", "1441m",
        ] {
            assert!(d(bad).is_err(), "{bad:?} should be rejected");
        }
    }
}
