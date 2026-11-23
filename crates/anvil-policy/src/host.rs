use std::net::Ipv6Addr;

const MAX_HOST_LEN: usize = 253;
const MAX_LABEL_LEN: usize = 63;

/// A normalized request host: lowercase, no port, no trailing dot.
/// IPv6 literals keep their brackets and are written in canonical form.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Host(String);

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum HostError {
    #[error("host is empty")]
    Empty,
    #[error("host is longer than 253 bytes")]
    TooLong,
    #[error("host port is not a number from 1 to 65535")]
    BadPort,
    #[error("host contains the disallowed character {0:?}")]
    BadChar(char),
    #[error("host contains an empty label")]
    EmptyLabel,
    #[error("host label is longer than 63 bytes")]
    LabelTooLong,
    #[error("host is not a valid bracketed IPv6 literal")]
    BadIpv6,
}

impl Host {
    pub fn parse(raw: &str) -> Result<Host, HostError> {
        if raw.is_empty() {
            return Err(HostError::Empty);
        }
        let lower = raw.to_ascii_lowercase();
        if lower.starts_with('[') {
            return parse_ipv6(&lower);
        }
        let name = match lower.split_once(':') {
            None => lower.as_str(),
            Some((name, port)) => {
                if port.contains(':') {
                    return Err(HostError::BadChar(':'));
                }
                check_port(port)?;
                name
            }
        };
        let name = name.strip_suffix('.').unwrap_or(name);
        if name.is_empty() {
            return Err(HostError::Empty);
        }
        if let Some(c) = name
            .chars()
            .find(|c| !matches!(c, 'a'..='z' | '0'..='9' | '-' | '_' | '.'))
        {
            return Err(HostError::BadChar(c));
        }
        if name.len() > MAX_HOST_LEN {
            return Err(HostError::TooLong);
        }
        for label in name.split('.') {
            if label.is_empty() {
                return Err(HostError::EmptyLabel);
            }
            if label.len() > MAX_LABEL_LEN {
                return Err(HostError::LabelTooLong);
            }
        }
        Ok(Host(name.to_owned()))
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }
}

fn parse_ipv6(lower: &str) -> Result<Host, HostError> {
    let end = lower.find(']').ok_or(HostError::BadIpv6)?;
    let addr = lower[1..end]
        .parse::<Ipv6Addr>()
        .map_err(|_| HostError::BadIpv6)?;
    match &lower[end + 1..] {
        "" => {}
        rest => check_port(rest.strip_prefix(':').ok_or(HostError::BadIpv6)?)?,
    }
    // Rebuilt from the address so every spelling of it compares equal.
    Ok(Host(format!("[{addr}]")))
}

fn check_port(port: &str) -> Result<(), HostError> {
    let digits = (1..=5).contains(&port.len()) && port.bytes().all(|b| b.is_ascii_digit());
    match port.parse::<u32>() {
        Ok(n) if digits && (1..=65535).contains(&n) => Ok(()),
        _ => Err(HostError::BadPort),
    }
}
