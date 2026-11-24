//! One pooled HTTP/1.1 client per upstream, round-robin over its servers.

use anvil_config::schema::Upstream;
use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::client::legacy::connect::HttpConnector;
use hyper_util::rt::TokioExecutor;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;

const DEFAULT_CONNECT: Duration = Duration::from_secs(3);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    Connect,
    Timeout,
    Protocol,
}

impl ProxyError {
    pub fn status(&self) -> StatusCode {
        match self {
            ProxyError::Connect | ProxyError::Protocol => StatusCode::BAD_GATEWAY,
            ProxyError::Timeout => StatusCode::GATEWAY_TIMEOUT,
        }
    }
}

struct Pool {
    servers: Vec<String>,
    next: AtomicUsize,
    timeout: Duration,
    client: Client<HttpConnector, ProxyBody>,
}

pub struct Upstreams {
    pools: BTreeMap<String, Pool>,
}

impl Upstreams {
    pub fn from_config(upstreams: &BTreeMap<String, Upstream>) -> Upstreams {
        let pools = upstreams
            .iter()
            .map(|(name, u)| {
                let mut conn = HttpConnector::new();
                conn.enforce_http(true);
                conn.set_connect_timeout(Some(u.connect_timeout.map_or(DEFAULT_CONNECT, |d| d.0)));
                let client = Client::builder(TokioExecutor::new())
                    // The one retry anvil allows (John, 2026-11-24): hyper-util
                    // resends only a request that was never written because a
                    // pooled connection had already closed, so the upstream
                    // cannot have seen it. Avoids false 502s on idle-closed
                    // keep-alive connections; no other retries.
                    .retry_canceled_requests(true)
                    .build(conn);
                let pool = Pool {
                    servers: u.servers.clone(),
                    next: AtomicUsize::new(0),
                    timeout: u.timeout.map_or(DEFAULT_TIMEOUT, |d| d.0),
                    client,
                };
                (name.clone(), pool)
            })
            .collect();
        Upstreams { pools }
    }

    /// Sends `req` (origin-form URI) to the next server of upstream `name`.
    /// The whole call is bounded by the upstream's `timeout`. No retries.
    pub async fn send(
        &self,
        name: &str,
        mut req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let pool = self.pools.get(name).ok_or(ProxyError::Connect)?;
        if pool.servers.is_empty() {
            return Err(ProxyError::Connect);
        }
        let i = pool.next.fetch_add(1, Ordering::Relaxed) % pool.servers.len();
        let pq = req
            .uri()
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        let uri: Uri = format!("http://{}{}", pool.servers[i], pq)
            .parse()
            .map_err(|_| ProxyError::Protocol)?;
        *req.uri_mut() = uri;
        match tokio::time::timeout(pool.timeout, pool.client.request(req)).await {
            Err(_) => Err(ProxyError::Timeout),
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) if e.is_connect() => Err(ProxyError::Connect),
            Ok(Err(_)) => Err(ProxyError::Protocol),
        }
    }
}
