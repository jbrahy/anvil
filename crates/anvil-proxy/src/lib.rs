//! HTTP/1.1 upstream client (cleartext or TLS) and header rewriting, shared by the
//! HTTP/1 and (later) HTTP/2 front ends. It does not depend on `anvil-h1`.

mod adaptive;
mod client_share;
mod connector;
mod dns;
mod headers;
mod health;
mod outbound;
mod select;
pub mod tunnel;
mod upstream;

pub use adaptive::{UpstreamCounters, UpstreamTicket};
pub use anvil_limiter::LimiterReport;
pub use client_share::{ClientSlot, client_share};
pub use connector::{AnswerEnd, Stream};
pub use dns::{Lookup, Resolve, SystemResolver};
pub use headers::{
    PendingUpgrade, accept_upgrade, apply_response_ops, check_upstream_response,
    forwarded_client_headers, is_upgrade_request, upstream_request_headers,
};
pub use health::AdminState;
pub use outbound::OutboundTls;
pub use upstream::{BoxError, ProxyBody, ProxyError, ServerStatus, UnknownServer, Upstreams};
