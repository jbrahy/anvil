//! Coinbase CDP JWT signing: one fresh EdDSA token per facilitator call.

use base64::{
    Engine as _, engine::general_purpose::STANDARD, engine::general_purpose::URL_SAFE_NO_PAD,
};
use ed25519_dalek::{Signer, SigningKey};
use http::Uri;
use serde_json::json;
use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};
use zeroize::Zeroizing;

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
        // Decoded bytes and the seed copy are wiped when they drop.
        let bytes = Zeroizing::new(
            STANDARD
                .decode(key_secret.trim())
                .map_err(|_| "CDP key secret is not valid base64".to_owned())?,
        );
        if bytes.len() != 64 {
            return Err("CDP key secret must decode to 64 bytes".to_owned());
        }
        let mut seed = Zeroizing::new([0u8; 32]);
        seed.copy_from_slice(&bytes[..32]);
        let key = SigningKey::from_bytes(&seed);
        if key.verifying_key().as_bytes() != &bytes[32..] {
            return Err("CDP key secret public half does not match its seed".to_owned());
        }
        Ok(Jwt {
            key_id: key_id.to_owned(),
            key,
        })
    }

    /// Signs a token for `<method> <url>`. The `uris` claim is an array of one entry, the
    /// method, the host and the path, with no scheme, port or query. There is no `uri` claim.
    ///
    /// Fails, with fixed text, if `uri` has no host or the operating system cannot supply
    /// random bytes.
    pub fn sign(&self, method: &str, uri: &Uri, now: SystemTime) -> Result<String, &'static str> {
        let host = uri.host().ok_or("CDP token target has no host")?;
        let target = format!("{method} {host}{}", uri.path());
        let now = now.duration_since(UNIX_EPOCH).map_or(0, |d| d.as_secs());
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).map_err(|_| "random source failed")?;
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
            "uris": [target],
        });
        let signing_input = format!(
            "{}.{}",
            URL_SAFE_NO_PAD.encode(header.to_string()),
            URL_SAFE_NO_PAD.encode(claims.to_string())
        );
        let signature = self.key.sign(signing_input.as_bytes());
        Ok(format!(
            "{signing_input}.{}",
            URL_SAFE_NO_PAD.encode(signature.to_bytes())
        ))
    }
}
