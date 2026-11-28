//! HTTP/1.1 upstream client (cleartext or TLS) and header rewriting, shared by the
//! HTTP/1 and (later) HTTP/2 front ends. It does not depend on `anvil-h1`.

mod connector;
mod headers;
mod health;
mod upstream;

pub use headers::{apply_response_ops, check_upstream_response, upstream_request_headers};
pub use health::AdminState;
pub use upstream::{BoxError, ProxyBody, ProxyError, ServerStatus, UnknownServer, Upstreams};
