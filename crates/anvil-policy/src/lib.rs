//! Request policy primitives: strict host and path normalization, compiled
//! matchers and normalized map and list data.

mod admin;
mod asn_cache;
mod bots;
mod certnames;
mod compile;
mod eval;
mod forward_auth;
mod forwarding;
mod host;
mod lint;
mod matcher;
mod path;
mod stick;
mod template;

pub use admin::{DataFile, group_id};
pub use asn_cache::{AsnCache, AsnLookup, AsnSource};
pub use bots::BotTokens;
pub use certnames::{CertPlan, Challenge, PlannedCert, cert_names};
pub use compile::PaymentAuth;
pub use compile::{
    CompiledList, CompiledX402, DEFAULT_UPSTREAM_MAX_CONNECTIONS, Data, HostMap, MAX_SKIP,
    MAX_SKIP_PREFIX, X402_SECONDS, X402Auth, check_replace_header, compile_data, duration_text,
    upstream_client_share,
};
pub use eval::{
    Decision, HeaderOp, Outcome, Payment, Policy, ResponseOp, SKIP_WHEN, Summary, skip_applies,
};
pub use forward_auth::{
    AuthDeny, AuthPlan, DEFAULT_FORWARD_AUTH_TIMEOUT, ForwardAuth, MAX_FORWARD_AUTH_NAME,
    MAX_FORWARD_AUTH_NAMES, MAX_FORWARD_AUTH_REDIRECT, MAX_FORWARD_AUTH_URI,
};
pub use forwarding::CLIENT_FORWARDING_HEADERS;
pub use host::{Host, HostError};
pub use lint::{path_var_warnings, peers_warnings};
pub use matcher::{EvalState, Matcher, RequestFacts, check_header_regex, check_path_regex};
pub use path::{NormalizedPath, PathError};
pub use stick::{
    Counters, KeyKind, Limited, MAX_SHARED_TABLE_NAME, MAX_SHARED_TABLES, NoCounters, StickSpec,
    Track, TrackKind,
};
pub use template::Template;
