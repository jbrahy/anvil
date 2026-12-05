//! `--service <lua-name>=<handler kind>`: the operator names the anvil handler that answers
//! in place of a Lua service (spec 4.16). The Lua is never read.

use std::collections::BTreeSet;
use std::fmt;
use std::str::FromStr;

/// The most `--service` values one import takes.
pub const MAX_SERVICES: usize = 16;

/// The longest Lua service name taken.
const MAX_NAME: usize = 64;

/// A handler anvil has, which a Lua service can be mapped to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HandlerKind {
    /// `[handlers.click_redirect]`: one per config, registered as `click_redirect`.
    ClickRedirect,
    /// `[handlers.static_files.<name>]`, registered as `<name>`.
    StaticFiles,
}

impl HandlerKind {
    const ALL: [(&'static str, HandlerKind); 2] = [
        ("click_redirect", HandlerKind::ClickRedirect),
        ("static_files", HandlerKind::StaticFiles),
    ];

    pub fn name(self) -> &'static str {
        match self {
            HandlerKind::ClickRedirect => "click_redirect",
            HandlerKind::StaticFiles => "static_files",
        }
    }

    /// The key a stub leaves empty, which the operator must fill.
    pub(crate) fn required(self) -> &'static str {
        match self {
            HandlerKind::ClickRedirect => "click_server_url",
            HandlerKind::StaticFiles => "root",
        }
    }
}

/// One `--service <lua-name>=<handler kind>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Service {
    /// The name after `lua.` in `use-service lua.<name>`.
    pub lua: String,
    pub kind: HandlerKind,
}

impl Service {
    /// What a `handler` action names: the registry name anvil gives the handler.
    pub fn handler(&self) -> &str {
        match self.kind {
            HandlerKind::ClickRedirect => "click_redirect",
            HandlerKind::StaticFiles => &self.lua,
        }
    }
}

impl fmt::Display for Service {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}={}", self.lua, self.kind.name())
    }
}

impl FromStr for Service {
    type Err = String;

    fn from_str(s: &str) -> Result<Service, String> {
        let (lua, kind) = s
            .split_once('=')
            .ok_or("expected <lua-name>=<handler kind>, as in follow=click_redirect")?;
        if lua.is_empty()
            || lua.len() > MAX_NAME
            || !lua
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || "_.-".contains(c))
        {
            return Err(format!(
                "the Lua service name must be 1 to {MAX_NAME} of A-Z a-z 0-9 _ . -"
            ));
        }
        let kinds: Vec<&str> = HandlerKind::ALL.iter().map(|(n, _)| *n).collect();
        let kind = HandlerKind::ALL
            .iter()
            .find(|(n, _)| *n == kind)
            .map(|(_, k)| *k)
            .ok_or_else(|| {
                format!(
                    "anvil has no handler kind {kind:?}; the kinds are {}",
                    kinds.join(", ")
                )
            })?;
        Ok(Service {
            lua: lua.to_string(),
            kind,
        })
    }
}

/// What the operator adds to a conversion.
#[derive(Debug, Clone, Default)]
pub struct Options {
    services: Vec<Service>,
}

impl Options {
    /// At most [`MAX_SERVICES`], each Lua name once, and no two handlers anvil would
    /// register under one name. Each error names `--service`.
    pub fn new(services: Vec<Service>) -> Result<Options, String> {
        if services.len() > MAX_SERVICES {
            return Err(format!(
                "--service is given {} times; at most {MAX_SERVICES} are taken",
                services.len()
            ));
        }
        let mut lua = BTreeSet::new();
        let mut handlers = BTreeSet::new();
        for s in &services {
            if !lua.insert(s.lua.as_str()) {
                return Err(format!(
                    "--service names the Lua service {:?} more than once",
                    s.lua
                ));
            }
            if !handlers.insert(s.handler()) {
                let clicks = services
                    .iter()
                    .filter(|o| o.kind == HandlerKind::ClickRedirect)
                    .count();
                return Err(if clicks > 1 {
                    "--service maps more than one Lua service to click_redirect; anvil has \
                     one click_redirect handler"
                        .to_string()
                } else {
                    "--service would register two handlers named click_redirect: a \
                     static_files handler takes its Lua service's name, and click_redirect \
                     is the name of the click_redirect handler"
                        .to_string()
                });
            }
        }
        Ok(Options { services })
    }

    pub fn services(&self) -> &[Service] {
        &self.services
    }

    /// The mapping for `use-service lua.<lua>`.
    pub(crate) fn service(&self, lua: &str) -> Option<&Service> {
        self.services.iter().find(|s| s.lua == lua)
    }
}
