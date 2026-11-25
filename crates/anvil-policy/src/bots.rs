//! The built-in bot list and the User-Agent test behind `match = { bot = true }`.

use http::HeaderMap;

/// Lowercase User-Agent substrings. Generic tokens first, then named agents that lack them.
/// HTTP libraries (curl, wget, python-requests, go-http-client, okhttp) are deliberately absent.
const BUILTIN: [&str; 19] = [
    "bot",
    "crawler",
    "spider",
    "slurp",
    "scraper",
    "headlesschrome",
    "phantomjs",
    "chatgpt-user",
    "claude-user",
    "claude-web",
    "anthropic-ai",
    "perplexity-user",
    "ccbot",
    "bytespider",
    "diffbot",
    "timpibot",
    "meta-externalagent",
    "facebookexternalhit",
    "cohere-ai",
];

/// The tokens a request's User-Agent is tested against.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BotTokens(Vec<Vec<u8>>);

impl Default for BotTokens {
    fn default() -> Self {
        BotTokens(BUILTIN.iter().map(|t| t.as_bytes().to_vec()).collect())
    }
}

impl BotTokens {
    /// Tokens from list-file keys, lowercased. Empty keys are skipped.
    pub(crate) fn from_keys<'a>(keys: impl Iterator<Item = &'a str>) -> BotTokens {
        BotTokens(
            keys.filter(|k| !k.is_empty())
                .map(|k| k.to_ascii_lowercase().into_bytes())
                .collect(),
        )
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    pub(crate) fn extend(&mut self, other: BotTokens) {
        self.0.extend(other.0);
    }

    /// True when any User-Agent value, lowercased, contains a token. No User-Agent is not a bot.
    pub fn is_bot(&self, headers: &HeaderMap) -> bool {
        headers.get_all(http::header::USER_AGENT).iter().any(|v| {
            let ua = v.as_bytes().to_ascii_lowercase();
            self.0
                .iter()
                .any(|t| ua.windows(t.len()).any(|w| w == t.as_slice()))
        })
    }
}
