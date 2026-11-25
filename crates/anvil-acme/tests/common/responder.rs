//! A challenge responder for tests: a loopback HTTP-01 server and a TLS-ALPN-01 server
//! that answer from whatever `Challenges` has been told, and a log of every put and
//! remove so tests can prove cleanup happened.

use anvil_acme::Challenges;
use rcgen::{CertificateParams, CustomExtension, KeyPair};
use rustls::crypto::aws_lc_rs;
use rustls::pki_types::PrivateKeyDer;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::task::JoinHandle;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    PutHttp { token: String, key_auth: String },
    PutAlpn { name: String },
    Remove(String),
}

#[derive(Default)]
struct State {
    http: HashMap<String, String>,
    alpn: HashMap<String, (Arc<CertifiedKey>, [u8; 32])>,
    log: Vec<Event>,
}

#[derive(Clone, Default)]
pub struct TestResponder {
    state: Arc<Mutex<State>>,
    /// When set, HTTP-01 answers are corrupted so the CA's validation fails.
    sabotage: bool,
    /// When set, every put is refused.
    refuse: bool,
    /// Notified after every HTTP-01 put.
    put_signal: Option<Arc<tokio::sync::Notify>>,
}

impl std::fmt::Debug for ResolverImpl {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ResolverImpl")
    }
}

struct ResolverImpl(Arc<Mutex<State>>);

impl ResolvesServerCert for ResolverImpl {
    fn resolve(&self, hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        let name = hello.server_name()?.to_ascii_lowercase();
        self.0
            .lock()
            .unwrap()
            .alpn
            .get(&name)
            .map(|(c, _)| c.clone())
    }
}

impl TestResponder {
    pub fn new() -> Self {
        Self::default()
    }

    /// A responder whose HTTP-01 answers are wrong.
    pub fn sabotaged() -> Self {
        Self {
            sabotage: true,
            ..Self::default()
        }
    }

    /// A responder that refuses every put.
    pub fn refusing() -> Self {
        Self {
            refuse: true,
            ..Self::default()
        }
    }

    /// A responder that notifies `signal` each time an HTTP-01 challenge is put.
    pub fn with_put_signal(signal: Arc<tokio::sync::Notify>) -> Self {
        Self {
            put_signal: Some(signal),
            ..Self::default()
        }
    }

    pub fn log(&self) -> Vec<Event> {
        self.state.lock().unwrap().log.clone()
    }

    /// Challenges still being served.
    pub fn outstanding(&self) -> usize {
        let s = self.state.lock().unwrap();
        s.http.len() + s.alpn.len()
    }

    pub fn serve_http(&self, listener: std::net::TcpListener) -> JoinHandle<()> {
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let state = self.state.clone();
        tokio::spawn(async move {
            loop {
                let Ok((mut conn, _)) = listener.accept().await else {
                    return;
                };
                let state = state.clone();
                tokio::spawn(async move {
                    let mut buf = vec![0u8; 4096];
                    let mut n = 0;
                    while n < buf.len() {
                        let Ok(r) = conn.read(&mut buf[n..]).await else {
                            return;
                        };
                        if r == 0 {
                            break;
                        }
                        n += r;
                        if buf[..n].windows(4).any(|w| w == b"\r\n\r\n") {
                            break;
                        }
                    }
                    let head = String::from_utf8_lossy(&buf[..n]);
                    let path = head.split_whitespace().nth(1).unwrap_or("");
                    let token = path.strip_prefix("/.well-known/acme-challenge/");
                    let answer = token.and_then(|t| state.lock().unwrap().http.get(t).cloned());
                    let resp = match answer {
                        Some(body) => format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\n\
                             Content-Length: {}\r\nConnection: close\r\n\r\n{body}",
                            body.len()
                        ),
                        None => "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\
                                 Connection: close\r\n\r\n"
                            .to_string(),
                    };
                    let _ = conn.write_all(resp.as_bytes()).await;
                    let _ = conn.shutdown().await;
                });
            }
        })
    }

    pub fn serve_alpn(&self, listener: std::net::TcpListener) -> JoinHandle<()> {
        listener.set_nonblocking(true).unwrap();
        let listener = tokio::net::TcpListener::from_std(listener).unwrap();
        let mut cfg =
            rustls::ServerConfig::builder_with_provider(Arc::new(aws_lc_rs::default_provider()))
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_no_client_auth()
                .with_cert_resolver(Arc::new(ResolverImpl(self.state.clone())));
        cfg.alpn_protocols = vec![b"acme-tls/1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(cfg));
        tokio::spawn(async move {
            loop {
                let Ok((conn, _)) = listener.accept().await else {
                    return;
                };
                let acceptor = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acceptor.accept(conn).await {
                        let _ = tls.shutdown().await;
                    }
                });
            }
        })
    }
}

impl Challenges for TestResponder {
    fn http01_put(&self, token: &str, key_auth: &str) -> bool {
        if self.refuse {
            return false;
        }
        let mut s = self.state.lock().unwrap();
        s.log.push(Event::PutHttp {
            token: token.to_string(),
            key_auth: key_auth.to_string(),
        });
        let served = if self.sabotage {
            format!("{key_auth}-wrong")
        } else {
            key_auth.to_string()
        };
        s.http.insert(token.to_string(), served);
        if let Some(n) = &self.put_signal {
            n.notify_one();
        }
        true
    }

    fn tls_alpn01_put(&self, name: &str, digest: [u8; 32]) -> bool {
        if self.refuse {
            return false;
        }
        let mut params = CertificateParams::new(vec![name.to_string()]).unwrap();
        params
            .custom_extensions
            .push(CustomExtension::new_acme_identifier(&digest));
        let key = KeyPair::generate().unwrap();
        let cert = params.self_signed(&key).unwrap();
        let der = PrivateKeyDer::try_from(key.serialize_der()).unwrap();
        let signer = aws_lc_rs::sign::any_ecdsa_type(&der).unwrap();
        let certified = Arc::new(CertifiedKey::new(vec![cert.der().clone()], signer));
        let mut s = self.state.lock().unwrap();
        s.log.push(Event::PutAlpn {
            name: name.to_string(),
        });
        s.alpn
            .insert(name.to_ascii_lowercase(), (certified, digest));
        true
    }

    fn remove_http01(&self, token: &str) {
        let mut s = self.state.lock().unwrap();
        s.log.push(Event::Remove(token.to_string()));
        s.http.remove(token);
    }

    fn remove_tls_alpn01(&self, name: &str, digest: &[u8; 32]) {
        let mut s = self.state.lock().unwrap();
        s.log.push(Event::Remove(name.to_string()));
        let name = name.to_ascii_lowercase();
        if s.alpn.get(&name).is_some_and(|(_, d)| d == digest) {
            s.alpn.remove(&name);
        }
    }
}
