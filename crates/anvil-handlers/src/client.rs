//! The outbound HTTP client of handlers. The public-address guard is inside it: every URL
//! a handler fetches is checked (scheme, userinfo, port, length), resolved once, every
//! answer checked, and the connection goes to the checked address, so there is no second
//! resolution an attacker could rebind between the check and the connect. One request per
//! connection (no pool), no proxy (environment variables are never read), no ALPN.
//!
//! The one unguarded call is to an [`Endpoint`], which only operator config makes.

use anvil_proxy::{OutboundTls, Resolve, Stream, SystemResolver};
use bytes::Bytes;
use http::header::{CONNECTION, HOST};
use http::{HeaderMap, HeaderValue, Request, StatusCode};
use http_body_util::{BodyExt, Empty, Limited};
use hyper::body::Incoming;
use hyper_util::rt::TokioIo;
use rustls::pki_types::ServerName;
use std::collections::BTreeSet;
use std::fmt;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpStream;
use tokio::sync::Semaphore;
use tokio::task::JoinHandle;
use tokio::time::{Instant, timeout_at};
use url::{Host, Position, Url};

/// TCP connect and TLS handshake together, per request.
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(1);
/// The largest response head read (status line and headers).
pub const MAX_HEAD_BYTES: usize = 16 * 1024;
/// The most response headers read.
pub const MAX_HEADERS: usize = 64;
/// The longest URL fetched (and so the longest a handler can answer with).
pub const MAX_URL_LEN: usize = 4096;
/// The only ports a guarded request may go to.
pub const PORTS: [u16; 4] = [80, 443, 8080, 8443];
/// Lookups outstanding at most. A system lookup that timed out keeps its thread (and its
/// slot) until the resolver answers, so this bounds those threads.
const MAX_LOOKUPS: usize = 256;

/// Maps the address the guard checked to the one dialed. Tests only.
pub type DialHook = Arc<dyn Fn(SocketAddr) -> io::Result<SocketAddr> + Send + Sync>;

/// The outbound client. Every constructor has the guard: it is in the request path, not
/// a setting.
#[derive(Clone)]
pub struct GuardedClient {
    inner: Arc<Inner>,
}

struct Inner {
    resolver: Arc<dyn Resolve>,
    dial: Option<DialHook>,
    tls: OutboundTls,
    lookups: Arc<Semaphore>,
}

impl GuardedClient {
    /// The system resolver, the system roots, and the checked address dialed as it is.
    pub fn system() -> GuardedClient {
        GuardedClient::build(Arc::new(SystemResolver), None, OutboundTls::system())
    }

    /// Another resolver, a hook that maps each checked address to the one dialed, and
    /// these trust roots instead of the system's. The guard runs before the hook, on the
    /// resolver's answers. Tests only: the feature is on only for this crate's tests.
    #[cfg(feature = "test-seam")]
    #[doc(hidden)]
    pub fn with_test_seam(
        resolver: Arc<dyn Resolve>,
        dial: DialHook,
        roots: Vec<rustls::pki_types::CertificateDer<'static>>,
    ) -> GuardedClient {
        GuardedClient::build(resolver, Some(dial), OutboundTls::with_test_roots(roots))
    }

    fn build(resolver: Arc<dyn Resolve>, dial: Option<DialHook>, tls: OutboundTls) -> Self {
        GuardedClient {
            inner: Arc::new(Inner {
                resolver,
                dial,
                tls,
                lookups: Arc::new(Semaphore::new(MAX_LOOKUPS)),
            }),
        }
    }
}

impl fmt::Debug for GuardedClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GuardedClient").finish_non_exhaustive()
    }
}

/// Why a URL was refused before anything was dialed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Refused {
    Long,
    Scheme,
    Userinfo,
    NoHost,
    Port,
    Address,
}

impl Refused {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Refused::Long => "refused_length",
            Refused::Scheme => "refused_scheme",
            Refused::Userinfo => "refused_userinfo",
            Refused::NoHost => "refused_host",
            Refused::Port => "refused_port",
            Refused::Address => "refused_address",
        }
    }
}

/// Why a request produced no response. Carries no URL, address or error text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum HopError {
    /// Nothing was dialed.
    Refused(Refused),
    /// The connect timeout or the caller's deadline passed.
    Timeout,
    /// Resolution, connect, TLS or HTTP failed.
    Failed,
}

/// A response head. The body is never read.
pub(crate) struct Head {
    pub(crate) status: StatusCode,
    pub(crate) headers: HeaderMap,
}

/// An operator-configured URL: the only kind the client calls without the guard.
#[derive(Clone)]
pub(crate) struct Endpoint(Url);

/// The longest endpoint URL.
pub(crate) const MAX_ENDPOINT_LEN: usize = 2048;

impl Endpoint {
    /// An http or https URL with a host, no userinfo and no fragment. The error never
    /// repeats the URL, which may carry a key.
    pub(crate) fn parse(raw: &str) -> Result<Endpoint, &'static str> {
        if raw.len() > MAX_ENDPOINT_LEN {
            return Err("is longer than 2048 bytes");
        }
        let url = Url::parse(raw).map_err(|_| "is not an absolute URL")?;
        if !matches!(url.scheme(), "http" | "https") {
            return Err("must be http or https");
        }
        if !url.username().is_empty() || url.password().is_some() {
            return Err("must not carry userinfo");
        }
        if url.host().is_none() {
            return Err("has no host");
        }
        if url.fragment().is_some() {
            return Err("must not have a fragment");
        }
        Ok(Endpoint(url))
    }

    /// The endpoint with `name=value` added to its query.
    fn with_param(&self, name: &str, value: &str) -> Url {
        let mut url = self.0.clone();
        url.query_pairs_mut().append_pair(name, value);
        url
    }
}

/// A host as config and requests are compared: the URL parser's ASCII form, trailing dot
/// removed.
pub(crate) fn host_key(host: &str) -> &str {
    host.strip_suffix('.').unwrap_or(host)
}

impl GuardedClient {
    /// The head of `GET url`, after every check. Sends `Host`, `Connection: close`, and
    /// `user_agent` if given: nothing else. TLS is verified unless the host is exactly one
    /// of `insecure`.
    pub(crate) async fn head(
        &self,
        url: &Url,
        user_agent: Option<&HeaderValue>,
        insecure: &BTreeSet<String>,
        deadline: Instant,
    ) -> Result<Head, HopError> {
        let port = checked_target(url).map_err(HopError::Refused)?;
        let ip = match url.host().ok_or(HopError::Refused(Refused::NoHost))? {
            Host::Ipv4(a) => IpAddr::V4(a),
            Host::Ipv6(a) => IpAddr::V6(a),
            Host::Domain(name) => {
                let ips = self.resolve(name, deadline).await?;
                // Every answer, not just the one dialed: the order is the resolver's.
                if !ips.iter().all(|ip| is_public(*ip)) {
                    return Err(HopError::Refused(Refused::Address));
                }
                *ips.first().ok_or(HopError::Failed)?
            }
        };
        if !is_public(ip) {
            return Err(HopError::Refused(Refused::Address));
        }
        let mut headers = HeaderMap::new();
        if let Some(ua) = user_agent {
            headers.insert(http::header::USER_AGENT, ua.clone());
        }
        let exchange = self
            .exchange(SocketAddr::new(ip, port), url, headers, insecure, deadline)
            .await?;
        Ok(Head {
            status: exchange.response.status(),
            headers: exchange.response.headers().clone(),
        })
    }

    /// `GET endpoint?param=value` with `headers`, without the address guard (the operator
    /// chose the endpoint). The status, and for a 2xx the body up to `cap` bytes; a longer
    /// body is a failure.
    pub(crate) async fn call_endpoint(
        &self,
        endpoint: &Endpoint,
        param: (&str, &str),
        headers: HeaderMap,
        insecure: &BTreeSet<String>,
        deadline: Instant,
        cap: usize,
    ) -> Result<(StatusCode, Bytes), HopError> {
        let url = endpoint.with_param(param.0, param.1);
        let port = url.port_or_known_default().ok_or(HopError::Failed)?;
        let ip = match url.host().ok_or(HopError::Failed)? {
            Host::Ipv4(a) => IpAddr::V4(a),
            Host::Ipv6(a) => IpAddr::V6(a),
            Host::Domain(name) => *self
                .resolve(name, deadline)
                .await?
                .first()
                .ok_or(HopError::Failed)?,
        };
        let Exchange { response, _driver } = self
            .exchange(SocketAddr::new(ip, port), &url, headers, insecure, deadline)
            .await?;
        let status = response.status();
        if !status.is_success() {
            return Ok((status, Bytes::new()));
        }
        let body = timeout_at(deadline, Limited::new(response.into_body(), cap).collect())
            .await
            .map_err(|_| HopError::Timeout)?
            .map_err(|_| HopError::Failed)?;
        Ok((status, body.to_bytes()))
    }

    /// One lookup, bounded by the deadline and by `MAX_LOOKUPS`.
    async fn resolve(&self, name: &str, deadline: Instant) -> Result<Vec<IpAddr>, HopError> {
        let permit = self
            .inner
            .lookups
            .clone()
            .try_acquire_owned()
            .map_err(|_| HopError::Failed)?;
        let lookup = self.inner.resolver.resolve(name);
        // The slot is the lookup's, not the caller's: it is freed when the resolver
        // answers, even after the caller gave up.
        let task = tokio::spawn(async move {
            let _slot = permit;
            lookup.await
        });
        match timeout_at(deadline, task).await {
            Err(_) => Err(HopError::Timeout),
            Ok(Ok(Ok(addrs))) => Ok(addrs.into_iter().map(|a| a.ip()).collect()),
            Ok(_) => Err(HopError::Failed),
        }
    }

    /// Connects to `addr` (through the test hook, if any), and sends `GET url`.
    async fn exchange(
        &self,
        addr: SocketAddr,
        url: &Url,
        mut headers: HeaderMap,
        insecure: &BTreeSet<String>,
        deadline: Instant,
    ) -> Result<Exchange, HopError> {
        let addr = match &self.inner.dial {
            Some(hook) => hook(addr).map_err(|_| HopError::Failed)?,
            None => addr,
        };
        let connect_by = deadline.min(Instant::now() + CONNECT_TIMEOUT);
        let tcp = timeout_at(connect_by, TcpStream::connect(addr))
            .await
            .map_err(|_| HopError::Timeout)?
            .map_err(|_| HopError::Failed)?;
        let host = url.host_str().ok_or(HopError::Failed)?;
        let stream = if url.scheme() == "https" {
            let name = server_name(url).ok_or(HopError::Failed)?;
            let key = host_key(host);
            let verify = !insecure.contains(key);
            if !verify {
                tracing::warn!(
                    host = key,
                    "outbound TLS not verified: host is in insecure_hosts"
                );
            }
            timeout_at(connect_by, self.inner.tls.connect(tcp, name, verify))
                .await
                .map_err(|_| HopError::Timeout)?
                .map_err(|_| HopError::Failed)?
        } else {
            Stream::Plain(tcp)
        };
        let (mut sender, conn) = hyper::client::conn::http1::Builder::new()
            .max_buf_size(MAX_HEAD_BYTES)
            .max_headers(MAX_HEADERS)
            .handshake::<_, Empty<Bytes>>(TokioIo::new(stream))
            .await
            .map_err(|_| HopError::Failed)?;
        let driver = Driver(tokio::spawn(async move {
            let _ = conn.await;
        }));
        let authority = match url.port() {
            Some(port) => format!("{host}:{port}"),
            None => host.to_owned(),
        };
        headers.insert(
            HOST,
            HeaderValue::from_str(&authority).map_err(|_| HopError::Failed)?,
        );
        headers.insert(CONNECTION, HeaderValue::from_static("close"));
        let mut request = Request::get(&url[Position::BeforePath..Position::AfterQuery])
            .body(Empty::new())
            .map_err(|_| HopError::Failed)?;
        *request.headers_mut() = headers;
        let response = timeout_at(deadline, sender.send_request(request))
            .await
            .map_err(|_| HopError::Timeout)?
            .map_err(|_| HopError::Failed)?;
        Ok(Exchange {
            response,
            _driver: driver,
        })
    }
}

/// A response and the task driving its connection, which ends with it.
struct Exchange {
    response: http::Response<Incoming>,
    _driver: Driver,
}

struct Driver(JoinHandle<()>);

impl Drop for Driver {
    fn drop(&mut self) {
        self.0.abort();
    }
}

/// The TLS name of the URL's host: a DNS name, or an IP address (no SNI is sent).
fn server_name(url: &Url) -> Option<ServerName<'static>> {
    match url.host()? {
        Host::Domain(d) => ServerName::try_from(host_key(d).to_owned()).ok(),
        Host::Ipv4(a) => Some(ServerName::IpAddress(IpAddr::V4(a).into())),
        Host::Ipv6(a) => Some(ServerName::IpAddress(IpAddr::V6(a).into())),
    }
}

/// The checks a URL passes before any lookup: its length, http or https, no userinfo, a
/// host, and one of `PORTS`. The port is returned.
fn checked_target(url: &Url) -> Result<u16, Refused> {
    if url.as_str().len() > MAX_URL_LEN {
        return Err(Refused::Long);
    }
    if !matches!(url.scheme(), "http" | "https") {
        return Err(Refused::Scheme);
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(Refused::Userinfo);
    }
    if url.host().is_none() {
        return Err(Refused::NoHost);
    }
    let port = url.port_or_known_default().ok_or(Refused::Port)?;
    if !PORTS.contains(&port) {
        return Err(Refused::Port);
    }
    Ok(port)
}

/// Globally routable unicast only. IPv6 is an allowlist: 2000::/3 less the special ranges
/// inside it, so every mapped, compatible, NAT64, local and multicast form is out.
pub(crate) fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(a) => v4_public(a),
        IpAddr::V6(a) => v6_public(a),
    }
}

fn v4_public(a: Ipv4Addr) -> bool {
    let [b0, b1, b2, _] = a.octets();
    let refused = b0 == 0 // 0.0.0.0/8, this network
        || b0 == 10 // RFC 1918
        || (b0 == 100 && (b1 & 0xc0) == 64) // 100.64.0.0/10, CGNAT
        || b0 == 127 // loopback
        || (b0 == 169 && b1 == 254) // link-local, cloud metadata
        || (b0 == 172 && (b1 & 0xf0) == 16) // RFC 1918
        || (b0 == 192 && b1 == 0 && b2 == 0) // 192.0.0.0/24, IETF protocol assignments
        || (b0 == 192 && b1 == 0 && b2 == 2) // TEST-NET-1
        || (b0 == 192 && b1 == 88 && b2 == 99) // 6to4 relay anycast
        || (b0 == 192 && b1 == 168) // RFC 1918
        || (b0 == 198 && (b1 & 0xfe) == 18) // 198.18.0.0/15, benchmarking
        || (b0 == 198 && b1 == 51 && b2 == 100) // TEST-NET-2
        || (b0 == 203 && b1 == 0 && b2 == 113) // TEST-NET-3
        || b0 >= 224; // multicast, 240/4 reserved, broadcast
    !refused
}

fn v6_public(a: Ipv6Addr) -> bool {
    let s = a.segments();
    if s[0] & 0xe000 != 0x2000 {
        // Outside 2000::/3: ::, ::1, mapped, compatible, NAT64, ULA, link-local,
        // site-local, multicast, and everything unassigned.
        return false;
    }
    let refused = (s[0] == 0x2001 && s[1] < 0x0200) // 2001::/23: Teredo, benchmarking, ORCHID
        || (s[0] == 0x2001 && s[1] == 0x0db8) // documentation
        || s[0] == 0x2002 // 6to4
        || (s[0] == 0x3fff && s[1] < 0x1000); // 3fff::/20, documentation
    !refused
}

#[cfg(test)]
mod tests {
    use super::*;

    fn public(s: &str) -> bool {
        is_public(s.parse().unwrap())
    }

    /// Regression caught: any one class of non-public address is let through (each entry
    /// is the edge of its range, so a mask that is too narrow fails here too).
    #[test]
    fn every_refused_class_is_refused() {
        let refused = [
            // IPv4
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.0",
            "10.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "127.255.255.255",
            "169.254.0.1",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.0",
            "192.0.0.255",
            "192.0.2.1",
            "192.88.99.1",
            "192.168.0.0",
            "192.168.255.255",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "239.255.255.255",
            "240.0.0.1",
            "255.255.255.255",
            // IPv6
            "::",
            "::1",
            "::127.0.0.1",
            "::8.8.8.8",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "::ffff:8.8.8.8",
            "64:ff9b::7f00:1",
            "64:ff9b::808:808",
            "64:ff9b:1::1",
            "100::1",
            "fc00::1",
            "fdff:ffff::1",
            "fe80::1",
            "febf::1",
            "fec0::1",
            "feff::1",
            "ff02::1",
            "ff0e::1",
            "2001::1",
            "2001:0:4136:e378:8000:63bf:3fff:fdd2",
            "2001:2::1",
            "2001:10::1",
            "2001:1ff:ffff::1",
            "2001:db8::1",
            "2001:db8:ffff::1",
            "2002::1",
            "2002:7f00:1::1",
            "2002:ffff::1",
            "3fff::1",
            "3fff:fff::1",
            "4000::1",
            "5f00::1",
        ];
        for ip in refused {
            assert!(!public(ip), "{ip} let through");
        }
    }

    /// Regression caught: the guard refuses ordinary public addresses (every edge just
    /// outside a refused range), so nothing works.
    #[test]
    fn public_addresses_pass() {
        let public_ips = [
            "1.0.0.1",
            "8.8.8.8",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "126.255.255.255",
            "128.0.0.1",
            "169.253.255.255",
            "169.255.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.0.3.0",
            "192.88.98.255",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "198.51.101.0",
            "203.0.114.0",
            "223.255.255.255",
            "2000::1",
            "2001:200::1",
            "2001:db9::1",
            "2003::1",
            "2600:1::5",
            "2a00:1450::1",
            "3ffe::1",
            "3fff:1000::1",
        ];
        for ip in public_ips {
            assert!(public(ip), "{ip} refused");
        }
    }

    /// Regression caught: a URL with another scheme, userinfo or port gets past the
    /// pre-lookup checks.
    #[test]
    fn urls_are_checked_before_lookup() {
        let check = |u: &str| checked_target(&Url::parse(u).unwrap());
        assert_eq!(check("http://a.test/"), Ok(80));
        assert_eq!(check("https://a.test/"), Ok(443));
        assert_eq!(check("http://a.test:8080/"), Ok(8080));
        assert_eq!(check("https://a.test:8443/"), Ok(8443));
        assert_eq!(check("http://a.test:443/"), Ok(443));
        assert_eq!(check("ftp://a.test/"), Err(Refused::Scheme));
        assert_eq!(check("file:///etc/passwd"), Err(Refused::Scheme));
        assert_eq!(check("http://u@a.test/"), Err(Refused::Userinfo));
        assert_eq!(check("http://:p@a.test/"), Err(Refused::Userinfo));
        assert_eq!(check("http://a.test:22/"), Err(Refused::Port));
        assert_eq!(check("http://a.test:6379/"), Err(Refused::Port));
        let long = format!("http://a.test/{}", "x".repeat(MAX_URL_LEN));
        assert_eq!(check(&long), Err(Refused::Long));
    }
}
