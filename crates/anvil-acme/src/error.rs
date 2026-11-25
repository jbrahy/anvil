use crate::store::StoreError;
use std::fmt;

/// An ACME failure. Nothing here carries a key, a token, a key authorization, an account
/// credential, or the CA's free-text `detail`: those can echo challenge URLs and tokens.
/// Only the problem type and HTTP status survive from a CA's problem document.
#[derive(Debug)]
pub enum AcmeError {
    /// The CA answered a request with a problem document.
    Server {
        problem_type: Option<String>,
        status: Option<u16>,
    },
    /// The CA could not validate a challenge.
    Challenge {
        problem_type: Option<String>,
    },
    /// The order became invalid without saying why.
    OrderInvalid,
    /// An authorization offers no challenge of the type asked for.
    ChallengeUnavailable,
    /// The challenge responder refused to publish the answer, so the CA was never asked to
    /// validate.
    ChallengeRefused,
    /// A connection, TLS or request failure, or an unreadable response.
    Transport(String),
    Timeout,
    /// A malformed or unsupported exchange, or a cryptographic failure.
    Protocol(&'static str),
    /// The account file exists but cannot be used.
    Credentials(&'static str),
    /// The account file could not be read.
    AccountIo(std::io::ErrorKind),
    Roots(String),
    Certificate(&'static str),
    Store(StoreError),
    /// A failure inside anvil (for example an order task that stopped early).
    Internal(&'static str),
}

impl AcmeError {
    /// The CA's problem type URN (for example `urn:ietf:params:acme:error:rateLimited`),
    /// when the CA gave one.
    pub fn problem_type(&self) -> Option<&str> {
        match self {
            AcmeError::Server { problem_type, .. } | AcmeError::Challenge { problem_type } => {
                problem_type.as_deref()
            }
            _ => None,
        }
    }
}

impl AcmeError {
    /// The round ends here (an internal failure also ends it). The CA (or the way to it) is
    /// not taking orders now: rate limited (a `rateLimited`
    /// problem or a bare HTTP 429), a server error, a
    /// connection failure or a timeout. Another challenge would fail the same way, so the
    /// round ends.
    pub fn ca_unavailable(&self) -> bool {
        match self {
            AcmeError::Server {
                problem_type,
                status,
            } => {
                problem_type
                    .as_deref()
                    .is_some_and(|t| t.ends_with(":rateLimited"))
                    || status.is_some_and(|s| s == 429 || s >= 500)
            }
            AcmeError::Transport(_) | AcmeError::Timeout | AcmeError::Internal(_) => true,
            _ => false,
        }
    }
}

impl fmt::Display for AcmeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            AcmeError::Server {
                problem_type,
                status,
            } => {
                write!(f, "the ACME server refused the request")?;
                if let Some(t) = problem_type {
                    write!(f, ": {t}")?;
                }
                if let Some(s) = status {
                    write!(f, " (HTTP {s})")?;
                }
                Ok(())
            }
            AcmeError::Challenge { problem_type } => {
                write!(f, "the CA could not validate the challenge")?;
                if let Some(t) = problem_type {
                    write!(f, ": {t}")?;
                }
                Ok(())
            }
            AcmeError::OrderInvalid => write!(f, "the order became invalid"),
            AcmeError::ChallengeUnavailable => {
                write!(f, "the CA offers no challenge of the requested type")
            }
            AcmeError::ChallengeRefused => {
                write!(f, "the challenge responder refused to publish the answer")
            }
            AcmeError::Transport(m) => write!(f, "ACME request failed: {m}"),
            AcmeError::Timeout => write!(f, "timed out waiting for the CA"),
            AcmeError::Protocol(m) => write!(f, "ACME protocol error: {m}"),
            AcmeError::AccountIo(k) => write!(f, "ACME account file: {k}"),
            AcmeError::Credentials(m) => write!(f, "ACME account file: {m}"),
            AcmeError::Roots(m) => write!(f, "trust roots: {m}"),
            AcmeError::Certificate(m) => write!(f, "issued certificate: {m}"),
            AcmeError::Store(e) => write!(f, "{e}"),
            AcmeError::Internal(m) => write!(f, "internal error: {m}"),
        }
    }
}

impl std::error::Error for AcmeError {}

impl From<StoreError> for AcmeError {
    fn from(e: StoreError) -> Self {
        AcmeError::Store(e)
    }
}

impl From<instant_acme::Error> for AcmeError {
    fn from(e: instant_acme::Error) -> Self {
        use instant_acme::Error as E;
        match e {
            E::Api(p) => AcmeError::Server {
                problem_type: p.r#type,
                status: p.status,
            },
            E::Timeout(_) => AcmeError::Timeout,
            E::Other(e) => AcmeError::Transport(e.to_string()),
            E::Crypto | E::KeyRejected => AcmeError::Protocol("cryptographic operation failed"),
            E::Unsupported(m) => AcmeError::Protocol(m),
            _ => AcmeError::Protocol("malformed ACME exchange"),
        }
    }
}
