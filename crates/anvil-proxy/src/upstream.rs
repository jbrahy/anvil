//! One pooled HTTP/1.1 client per upstream. Servers are chosen by the connector (see
//! `connector.rs`); this module builds the clients and the request URIs, which serve
//! only as pool keys.

use crate::connector::{Sni, UpstreamConnector};
use crate::health::{AdminState, Checks, Operator, ServerState, spawn_checks};
use anvil_config::schema::{Upstream, UpstreamTls};
use anvil_policy::Host;
use bytes::Bytes;
use http::{Request, Response, StatusCode, Uri};
use http_body_util::combinators::BoxBody;
use hyper::body::Incoming;
use hyper_util::client::legacy::Client;
use hyper_util::rt::{TokioExecutor, TokioTimer};
use rustls::RootCertStore;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::{CryptoProvider, aws_lc_rs};
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, SignatureScheme};
use std::collections::BTreeMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::Duration;
use tokio_rustls::TlsConnector;

pub type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub type ProxyBody = BoxBody<Bytes, BoxError>;

const DEFAULT_CONNECT: Duration = Duration::from_secs(3);
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(60);
const DEFAULT_MAX_CONNECTIONS: usize = 1024;
const MAX_IDLE_PER_KEY: usize = 32;
const IDLE_TIMEOUT: Duration = Duration::from_secs(90);
/// Pool key authority for cleartext upstreams. Never dialed, never sent.
const CLEARTEXT_HOST: &str = "upstream.invalid";

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProxyError {
    Connect,
    Timeout,
    Protocol,
    /// No server of the upstream takes new requests (each is unhealthy, or set down or
    /// draining). Nothing was dialed.
    NoServer,
    /// The upstream's `max_connections` cap is reached. Nothing was dialed.
    Limit,
}

impl std::fmt::Display for ProxyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            ProxyError::Connect => "upstream connect failed",
            ProxyError::Timeout => "upstream timed out",
            ProxyError::Protocol => "upstream protocol error",
            ProxyError::NoServer => "no upstream server is up",
            ProxyError::Limit => "upstream connection limit reached",
        })
    }
}

impl std::error::Error for ProxyError {}

impl ProxyError {
    pub fn status(&self) -> StatusCode {
        match self {
            ProxyError::Connect | ProxyError::Protocol | ProxyError::Limit => {
                StatusCode::BAD_GATEWAY
            }
            ProxyError::Timeout => StatusCode::GATEWAY_TIMEOUT,
            ProxyError::NoServer => StatusCode::SERVICE_UNAVAILABLE,
        }
    }
}

struct Pool {
    timeout: Duration,
    /// A fixed SNI name, which is also the pool key; `None` keys the pool by the
    /// request Host. Meaningful only when `tls`.
    fixed_sni: Option<String>,
    tls: bool,
    servers: Vec<Arc<ServerState>>,
    /// Connections open to the upstream, for `max_connections` (see the connector).
    live: Arc<AtomicUsize>,
    /// Round-robin position, per request.
    next: AtomicUsize,
    client: Client<UpstreamConnector, ProxyBody>,
}

pub struct Upstreams {
    pools: BTreeMap<String, Pool>,
    /// Dropping `Upstreams` stops every active check (a reload relies on this).
    _checks: Vec<Checks>,
}

/// One server as `Upstreams::servers` reports it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerStatus<'a> {
    pub upstream: &'a str,
    pub address: &'a str,
    /// What health checks and connect failures say.
    pub healthy: bool,
    /// What `set_admin_state` last set.
    pub admin: AdminState,
    /// Connections open to it now, pooled idle ones included, whichever generation of
    /// `Upstreams` opened them.
    pub open_connections: usize,
}

/// Why `set_admin_state` changed nothing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnknownServer {
    Upstream,
    Address,
}

impl Upstreams {
    pub fn from_config(upstreams: &BTreeMap<String, Upstream>) -> Upstreams {
        Upstreams::replacing(upstreams, None)
    }

    /// Like `from_config`, for a reload: a server that `previous` also has, by upstream
    /// name and address, keeps its admin state and open connection count (shared, so a
    /// later change reaches both). Others start `Up`. An upstream that `previous` also
    /// has, by name, keeps its count against `max_connections`.
    pub fn replacing(
        upstreams: &BTreeMap<String, Upstream>,
        previous: Option<&Upstreams>,
    ) -> Upstreams {
        let provider = Arc::new(aws_lc_rs::default_provider());
        // The system roots are read once per build, and only if an upstream verifies.
        let system_roots = upstreams
            .values()
            .any(|u| u.tls.as_ref().is_some_and(|t| t.verify))
            .then(system_roots);
        let mut checks = Vec::new();
        let pools = upstreams
            .iter()
            .map(|(name, u)| {
                let connect_timeout = u.connect_timeout.map_or(DEFAULT_CONNECT, |d| d.0);
                let tls = u.tls.as_ref().map(|t| {
                    let cfg = client_config(t, &provider, system_roots.as_ref());
                    let sni = match fixed_name(t) {
                        Some(n) => Sni::Fixed(n),
                        None => Sni::FromUri,
                    };
                    (TlsConnector::from(Arc::new(cfg)), sni)
                });
                // By address: entries that repeat one share it.
                let mut operators: BTreeMap<&str, Arc<Operator>> = previous
                    .and_then(|p| p.pools.get(name))
                    .into_iter()
                    .flat_map(|p| &p.servers)
                    .map(|s| (s.addr.as_str(), s.operator.clone()))
                    .collect();
                let servers: Vec<Arc<ServerState>> = u
                    .servers
                    .iter()
                    .map(|a| {
                        let mut server = ServerState::new(a.clone(), u.health.is_some());
                        server.operator = operators.entry(a).or_default().clone();
                        Arc::new(server)
                    })
                    .collect();
                if let Some(hc) = &u.health {
                    checks.push(spawn_checks(&servers, hc, tls.clone()));
                }
                let live = previous
                    .and_then(|p| p.pools.get(name))
                    .map(|p| p.live.clone())
                    .unwrap_or_default();
                let conn = UpstreamConnector::new(
                    servers.clone(),
                    connect_timeout,
                    u.max_connections
                        .map_or(DEFAULT_MAX_CONNECTIONS, |n| n as usize),
                    live.clone(),
                    tls,
                );
                let client = Client::builder(TokioExecutor::new())
                    .pool_timer(TokioTimer::new())
                    .pool_max_idle_per_host(MAX_IDLE_PER_KEY)
                    .pool_idle_timeout(IDLE_TIMEOUT)
                    // The one retry anvil allows (John, 2026-11-24): hyper-util
                    // resends only a request that was never written because a
                    // pooled connection had already closed, so the upstream
                    // cannot have seen it. Avoids false 502s on idle-closed
                    // keep-alive connections; no other retries.
                    .retry_canceled_requests(true)
                    .build(conn);
                let pool = Pool {
                    timeout: u.timeout.map_or(DEFAULT_TIMEOUT, |d| d.0),
                    fixed_sni: u
                        .tls
                        .as_ref()
                        .filter(|t| t.sni != "host")
                        .map(|t| t.sni.clone()),
                    tls: u.tls.is_some(),
                    servers,
                    live,
                    next: AtomicUsize::new(0),
                    client,
                };
                (name.clone(), pool)
            })
            .collect();
        Upstreams {
            pools,
            _checks: checks,
        }
    }

    /// Every server, by upstream name and then config order. Reading changes nothing.
    pub fn servers(&self) -> impl Iterator<Item = ServerStatus<'_>> {
        self.pools.iter().flat_map(|(name, pool)| {
            pool.servers.iter().map(move |s| ServerStatus {
                upstream: name,
                address: &s.addr,
                healthy: s.looks_up(),
                admin: s.operator.state(),
                open_connections: s.operator.open(),
            })
        })
    }

    /// Sets the admin state of server `address` (as written in the config) of
    /// `upstream`, from the next request on. Health is not touched.
    pub fn set_admin_state(
        &self,
        upstream: &str,
        address: &str,
        state: AdminState,
    ) -> Result<(), UnknownServer> {
        let pool = self.pools.get(upstream).ok_or(UnknownServer::Upstream)?;
        let server = pool.servers.iter().find(|s| s.addr == address);
        server.ok_or(UnknownServer::Address)?.operator.set(state);
        Ok(())
    }

    /// Sends `req` (origin-form URI) to a server of upstream `name`, chosen by the
    /// connector. `host` is the request's validated Host: for a TLS upstream with
    /// `sni = "host"` it is the SNI name and the pool key, and it has no other effect.
    /// The caller sets the Host header. The whole call is bounded by the upstream's
    /// `timeout`. No retries.
    pub async fn send(
        &self,
        name: &str,
        host: &Host,
        mut req: Request<ProxyBody>,
    ) -> Result<Response<Incoming>, ProxyError> {
        let pool = self.pools.get(name).ok_or(ProxyError::Connect)?;
        let pq = req
            .uri()
            .path_and_query()
            .map_or("/", |p| p.as_str())
            .to_owned();
        // The pool does not call the connector for an idle connection, so the server is
        // chosen here, per request, among those that are up. Its index is the URI port,
        // part of the pool key: the connections of a server that takes no new requests
        // are simply not chosen and the others are untouched. None left: answer at once,
        // before the pool. The connector checks health only, so a request already given
        // to a server still reaches it after the operator drains it.
        let n = pool.servers.len();
        let start = pool.next.fetch_add(1, Ordering::Relaxed);
        let idx = (0..n)
            .map(|k| start.wrapping_add(k) % n)
            .find(|&i| pool.servers[i].takes_new_requests())
            .ok_or(ProxyError::NoServer)?;
        // `+ 1`: compile caps servers at 1000, so this fits a port. Never dialed.
        let port = idx + 1;
        let uri: Uri = if pool.tls {
            let sni = pool.fixed_sni.as_deref().unwrap_or_else(|| host.as_str());
            format!("https://{sni}:{port}{pq}")
        } else {
            format!("http://{CLEARTEXT_HOST}:{port}{pq}")
        }
        .parse()
        .map_err(|_| ProxyError::Protocol)?;
        *req.uri_mut() = uri;
        match tokio::time::timeout(pool.timeout, pool.client.request(req)).await {
            Err(_) => Err(ProxyError::Timeout),
            Ok(Ok(resp)) => Ok(resp),
            Ok(Err(e)) if e.is_connect() => Err(connect_error(&e)),
            Ok(Err(_)) => Err(ProxyError::Protocol),
        }
    }
}

/// A connect error is `NoServer` or `Limit` when the connector said so, else `Connect`.
fn connect_error(e: &(dyn std::error::Error + 'static)) -> ProxyError {
    let mut cur = Some(e);
    while let Some(err) = cur {
        if let Some(p) = err.downcast_ref::<ProxyError>() {
            return *p;
        }
        cur = err.source();
    }
    ProxyError::Connect
}

fn fixed_name(t: &UpstreamTls) -> Option<ServerName<'static>> {
    (t.sni != "host")
        .then(|| ServerName::try_from(t.sni.clone()).ok())
        .flatten()
}

fn system_roots() -> RootCertStore {
    let mut roots = RootCertStore::empty();
    let found = rustls_native_certs::load_native_certs();
    for e in &found.errors {
        tracing::warn!(error = %e, "loading a system root certificate failed");
    }
    let (added, ignored) = roots.add_parsable_certificates(found.certs);
    tracing::debug!(added, ignored, "system roots loaded");
    roots
}

/// TLS 1.2 and 1.3 with aws-lc-rs, HTTP/1.1 only (no ALPN).
fn client_config(
    t: &UpstreamTls,
    provider: &Arc<CryptoProvider>,
    system_roots: Option<&RootCertStore>,
) -> ClientConfig {
    let builder = ClientConfig::builder_with_provider(provider.clone())
        .with_safe_default_protocol_versions()
        .expect("aws-lc-rs supports the default protocol versions");
    if !t.verify {
        return builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAnyCert(provider.clone())))
            .with_no_client_auth();
    }
    let mut roots = system_roots.cloned().unwrap_or_else(RootCertStore::empty);
    if let Some(path) = &t.ca_file {
        // Compile already checked the file. If it changed since, trust less, not more.
        match CertificateDer::pem_file_iter(path).and_then(|it| it.collect::<Result<Vec<_>, _>>()) {
            Ok(certs) => {
                roots.add_parsable_certificates(certs);
            }
            Err(e) => tracing::error!(error = %e, "upstream tls ca_file could not be read"),
        }
    }
    builder.with_root_certificates(roots).with_no_client_auth()
}

/// `verify = false`: accepts any certificate chain and name, but still checks that the
/// handshake signature was made by the certificate's key, with the provider's algorithms.
#[derive(Debug)]
struct AcceptAnyCert(Arc<CryptoProvider>);

impl ServerCertVerifier for AcceptAnyCert {
    fn verify_server_cert(
        &self,
        _: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &self.0.signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.0.signature_verification_algorithms.supported_schemes()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::SignatureScheme::ECDSA_NISTP256_SHA256;
    use rustls::internal::msgs::codec::{Codec, Reader};

    const MSG: &[u8] = b"handshake transcript";

    /// A certificate, and a genuine ECDSA P-256 signature over MSG made by its key.
    fn signed() -> (CertificateDer<'static>, Vec<u8>) {
        let key = rcgen::KeyPair::generate().unwrap();
        let cert = rcgen::CertificateParams::new(vec!["a.test".to_string()])
            .unwrap()
            .self_signed(&key)
            .unwrap();
        let der = rustls::pki_types::PrivatePkcs8KeyDer::from(key.serialize_der());
        let signer = aws_lc_rs::default_provider()
            .key_provider
            .load_private_key(der.into())
            .unwrap()
            .choose_scheme(&[ECDSA_NISTP256_SHA256])
            .unwrap();
        (cert.der().clone(), signer.sign(MSG).unwrap())
    }

    /// `DigitallySignedStruct::new` is private; decode the wire form (scheme, u16 length,
    /// signature), which is its `Codec` encoding.
    fn dss(sig: &[u8]) -> DigitallySignedStruct {
        let mut wire = 0x0403u16.to_be_bytes().to_vec(); // ecdsa_secp256r1_sha256
        wire.extend_from_slice(&u16::try_from(sig.len()).unwrap().to_be_bytes());
        wire.extend_from_slice(sig);
        DigitallySignedStruct::read(&mut Reader::init(&wire)).unwrap()
    }

    fn verifier() -> AcceptAnyCert {
        AcceptAnyCert(Arc::new(aws_lc_rs::default_provider()))
    }

    /// Regression caught: the `verify = false` verifier skips handshake signature
    /// checks (returns Ok unconditionally), so a peer that does not hold the
    /// certificate's key is accepted.
    #[test]
    fn verify_false_still_checks_handshake_signatures() {
        let (cert, sig) = signed();
        let v = verifier();
        let good = dss(&sig);
        assert!(v.verify_tls13_signature(MSG, &cert, &good).is_ok());
        assert!(v.verify_tls12_signature(MSG, &cert, &good).is_ok());
        let mut bad = sig;
        let last = bad.len() - 1;
        bad[last] ^= 0xff;
        let bad = dss(&bad);
        assert!(v.verify_tls13_signature(MSG, &cert, &bad).is_err());
        assert!(v.verify_tls12_signature(MSG, &cert, &bad).is_err());
        // A valid signature over other data is also refused.
        assert!(v.verify_tls13_signature(b"other", &cert, &good).is_err());
    }
}
