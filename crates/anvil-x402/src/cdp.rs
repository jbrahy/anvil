//! Coinbase CDP JWT signing: one fresh EdDSA token per facilitator call.

use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use ed25519_dalek::{Signer, SigningKey};
use http::Uri;
use serde_json::json;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// Token lifetime in seconds.
const LIFETIME_SECONDS: u64 = 120;

/// A CDP API key. The secret is held only as the derived signing key.
pub struct Jwt {
    key_id: String,
    key: SigningKey,
}

impl fmt::Debug for Jwt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Jwt { .. }")
    }
}

impl Jwt {
    /// `key_secret` is base64 of 64 bytes (seed then public key); the first 32 are the seed.
    /// Errors never include the secret.
    pub fn new(key_id: &str, key_secret: &str) -> Result<Jwt, String> {
        if key_id.is_empty() {
            return Err("CDP key id is empty".to_owned());
        }
        let bytes = STANDARD
            .decode(key_secret.trim())
            .map_err(|_| "CDP key secret is not valid base64".to_owned())?;
        if bytes.len() != 64 {
            return Err("CDP key secret must decode to 64 bytes".to_owned());
        }
        let seed: [u8; 32] = bytes[..32].try_into().expect("slice is 32 bytes");
        Ok(Jwt {
            key_id: key_id.to_owned(),
            key: SigningKey::from_bytes(&seed),
        })
    }

    /// Signs a token for `<method> <url>`. The `uri` claim is the method, the host and the
    /// path, with no scheme, port or query.
    ///
    /// Panics only if the operating system cannot supply random bytes.
    pub fn sign(&self, method: &str, url: &str, now: SystemTime) -> String {
        let uri: Uri = url.parse().unwrap_or_default();
        let target = format!("{method} {}{}", uri.host().unwrap_or_default(), uri.path());
        let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).expect("operating system random source failed");
        let header = json!({
            "alg": "EdDSA",
            "typ": "JWT",
            "kid": self.key_id,
            "nonce": nonce.iter().map(|b| format!("{b:02x}")).collect::<String>(),
        });
        let claims = json!({
            "iss": "cdp",
            "sub": self.key_id,
            "aud": ["cdp_service"],
            "nbf": now,
            "exp": now + LIFETIME_SECONDS,
            "uri": target,
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self.key.sign(signing_input.as_bytes());
        format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        )
    }
}
