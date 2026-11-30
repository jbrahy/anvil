//! OCI DNS: publishes challenge TXT records through the DNS API, authenticated as an instance
//! principal.
//!
//! The instance's certificate, key and intermediate come from the metadata service. They are
//! exchanged at the auth service for a security token bound to a fresh RSA-2048 session key;
//! DNS requests are signed with that key and key id `ST$<token>`. The token and session key
//! live in memory only. The token is refreshed at half its lifetime, or once when the DNS API
//! answers 401.

use super::oci_sign;
use super::{DnsError, DnsProvider, TXT_TTL, endpoint_url, safe_code};
use crate::ProviderKind;
use crate::http::{ApiClient, ApiResponse};
use crate::scheduler::BoxFuture;
use aws_lc_rs::digest;
use aws_lc_rs::encoding::AsDer;
use aws_lc_rs::rsa::{KeyPair, KeySize};
use aws_lc_rs::signature::KeyPair as _;
use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, HeaderMap};
use http_body_util::Full;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use serde_json::{Value, json};
use std::fmt;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use url::Url;
use zeroize::Zeroizing;

const API: &str = "20180115";

/// The OCI DNS API with instance principal authentication.
pub struct Oci {
    metadata: Url,
    auth: Option<Url>,
    dns: Option<Url>,
    compartment: Option<String>,
    http: ApiClient,
    metadata_http: ApiClient,
    state: tokio::sync::Mutex<State>,
}

impl fmt::Debug for Oci {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Oci")
            .field("metadata", &self.metadata.as_str())
            .field("auth", &self.auth.as_ref().map(Url::as_str))
            .field("dns", &self.dns.as_ref().map(Url::as_str))
            .field("compartment", &self.compartment)
            .finish_non_exhaustive()
    }
}

#[derive(Default)]
struct State {
    endpoints: Option<Endpoints>,
    session: Option<Arc<Session>>,
}

#[derive(Clone)]
struct Endpoints {
    auth: Url,
    dns: Url,
}

/// A security token and the session key it is bound to.
struct Session {
    token: Zeroizing<String>,
    key: KeyPair,
    refresh_at: SystemTime,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Session")
            .field("refresh_at", &self.refresh_at)
            .finish_non_exhaustive()
    }
}

fn fail(status: Option<u16>, code: Option<String>) -> DnsError {
    DnsError::Provider {
        provider: ProviderKind::Oci,
        status,
        code,
    }
}

/// The error for a refused response: its status, and OCI's error `code` when it is a short
/// identifier. Never the message.
fn refused(rsp: &ApiResponse) -> DnsError {
    let code = serde_json::from_slice::<Value>(&rsp.body)
        .ok()
        .and_then(|j| j["code"].as_str().and_then(safe_code));
    fail(Some(rsp.status), code)
}

/// A canonical region name (`us-ashburn-1`): lowercase letters, digits and hyphens, with at
/// least one hyphen. It becomes part of a host name, so nothing else is accepted.
fn valid_region(region: &str) -> bool {
    !region.is_empty()
        && region.len() <= 64
        && region.contains('-')
        && region
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

/// The default auth and DNS endpoints for a region.
fn region_endpoints(region: &str) -> Option<(Url, Url)> {
    if !valid_region(region) {
        return None;
    }
    let auth = Url::parse(&format!("https://auth.{region}.oraclecloud.com")).ok()?;
    let dns = Url::parse(&format!("https://dns.{region}.oraclecloud.com")).ok()?;
    Some((auth, dns))
}

/// The tenancy OCID from an instance certificate's subject: an OU (or O) of the form
/// `opc-tenant:<ocid>`.
fn tenancy(cert: &[u8]) -> Option<String> {
    let (_, cert) = x509_parser::parse_x509_certificate(cert).ok()?;
    let subject = cert.subject();
    let ou = subject.iter_organizational_unit();
    let o = subject.iter_organization();
    ou.chain(o)
        .filter_map(|a| a.as_str().ok())
        .filter_map(|v| v.strip_prefix("opc-tenant:"))
        .find(|id| {
            id.starts_with("ocid1.tenancy.")
                && id.len() <= 255
                && id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        })
        .map(str::to_string)
}

/// The SHA-1 fingerprint of a certificate, uppercase hex pairs joined by colons.
fn fingerprint(cert: &[u8]) -> String {
    digest::digest(&digest::SHA1_FOR_LEGACY_USE_ONLY, cert)
        .as_ref()
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// The instance key from its PEM, PKCS#1 or PKCS#8, decoded by `anvil_tls::PemKey` so the
/// base64 and DER copies are wiped.
fn instance_key(pem: &[u8]) -> Option<KeyPair> {
    let key = anvil_tls::PemKey::parse(pem).ok()?;
    match key.key() {
        PrivateKeyDer::Pkcs1(k) => KeyPair::from_der(k.secret_pkcs1_der()).ok(),
        PrivateKeyDer::Pkcs8(k) => KeyPair::from_pkcs8(k.secret_pkcs8_der()).ok(),
        _ => None,
    }
}

/// A security token is a JWT: base64url segments joined by dots. Anything else could not go
/// into a header safely.
fn valid_token(token: &str) -> bool {
    !token.is_empty()
        && token.len() <= 16 * 1024
        && token
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'='))
}

/// The `exp` claim of a JWT, read without verifying the token (the auth service issued it to
/// us over TLS; only its lifetime is needed).
fn token_expiry(token: &str) -> Option<SystemTime> {
    let payload = token.split('.').nth(1)?;
    let json = URL_SAFE_NO_PAD.decode(payload.trim_end_matches('=')).ok()?;
    let claims: Value = serde_json::from_slice(&json).ok()?;
    let exp = claims["exp"].as_u64()?;
    Some(UNIX_EPOCH + Duration::from_secs(exp))
}

/// A TXT value as the API may return it: with or without surrounding quotes.
fn unquote(rdata: &str) -> &str {
    rdata
        .strip_prefix('"')
        .and_then(|c| c.strip_suffix('"'))
        .unwrap_or(rdata)
}

impl Oci {
    /// `metadata` is the instance metadata service (`http://169.254.169.254/opc/v2`). Without
    /// `auth` or `dns`, those endpoints are derived from the instance's region, read on first
    /// use. `compartment` is sent as `compartmentId` when set.
    pub fn new(
        metadata: Url,
        auth: Option<Url>,
        dns: Option<Url>,
        compartment: Option<String>,
    ) -> Oci {
        Oci {
            metadata,
            auth,
            dns,
            compartment,
            http: ApiClient::new(),
            metadata_http: ApiClient::for_metadata(),
            state: tokio::sync::Mutex::new(State::default()),
        }
    }

    /// One metadata document.
    async fn metadata(&self, path: &[&str]) -> Result<Zeroizing<Vec<u8>>, DnsError> {
        let url = endpoint_url(&self.metadata, path);
        let req = http::Request::get(url.as_str())
            .header(AUTHORIZATION, "Bearer Oracle")
            .body(Full::new(Bytes::new()))
            .map_err(|_| fail(None, None))?;
        let rsp = self
            .metadata_http
            .send(req)
            .await
            .map_err(|()| fail(None, None))?;
        if !(200..300).contains(&rsp.status) {
            return Err(fail(Some(rsp.status), None));
        }
        Ok(Zeroizing::new(rsp.body.to_vec()))
    }

    async fn endpoints(&self, state: &mut State) -> Result<Endpoints, DnsError> {
        if let Some(e) = &state.endpoints {
            return Ok(e.clone());
        }
        let found = match (&self.auth, &self.dns) {
            (Some(auth), Some(dns)) => Endpoints {
                auth: auth.clone(),
                dns: dns.clone(),
            },
            (auth, dns) => {
                let mut region = self.metadata(&["instance", "region"]).await?;
                if !valid_region(String::from_utf8_lossy(&region).trim()) {
                    // An older instance answers with a short code such as `iad`.
                    region = self.metadata(&["instance", "canonicalRegionName"]).await?;
                }
                let (default_auth, default_dns) =
                    region_endpoints(String::from_utf8_lossy(&region).trim())
                        .ok_or_else(|| fail(None, None))?;
                Endpoints {
                    auth: auth.clone().unwrap_or(default_auth),
                    dns: dns.clone().unwrap_or(default_dns),
                }
            }
        };
        state.endpoints = Some(found.clone());
        Ok(found)
    }

    /// The current session and DNS endpoint, federating when there is no session or it is past
    /// half its lifetime. Refreshes are serialized.
    async fn session(&self) -> Result<(Arc<Session>, Url), DnsError> {
        let mut state = self.state.lock().await;
        let endpoints = self.endpoints(&mut state).await?;
        if let Some(s) = &state.session
            && SystemTime::now() < s.refresh_at
        {
            return Ok((s.clone(), endpoints.dns));
        }
        state.session = None;
        let session = Arc::new(self.federate(&endpoints.auth).await?);
        state.session = Some(session.clone());
        Ok((session, endpoints.dns))
    }

    /// Drop `used` after a 401, unless another request already replaced it.
    async fn invalidate(&self, used: &Arc<Session>) {
        let mut state = self.state.lock().await;
        if state.session.as_ref().is_some_and(|s| Arc::ptr_eq(s, used)) {
            state.session = None;
        }
    }

    /// Exchange the instance identity for a security token bound to a new session key.
    async fn federate(&self, auth: &Url) -> Result<Session, DnsError> {
        let cert_pem = self.metadata(&["identity", "cert.pem"]).await?;
        let key_pem = self.metadata(&["identity", "key.pem"]).await?;
        let inter_pem = self.metadata(&["identity", "intermediate.pem"]).await?;

        let leaf = CertificateDer::from_pem_slice(&cert_pem).map_err(|_| fail(None, None))?;
        let intermediates = CertificateDer::pem_slice_iter(&inter_pem)
            .collect::<Result<Vec<_>, _>>()
            .map_err(|_| fail(None, None))?;
        let tenancy = tenancy(&leaf).ok_or_else(|| fail(None, None))?;
        let instance_key = instance_key(&key_pem).ok_or_else(|| fail(None, None))?;
        drop(key_pem);

        let session_key = tokio::task::spawn_blocking(|| KeyPair::generate(KeySize::Rsa2048))
            .await
            .map_err(|_| fail(None, None))?
            .map_err(|_| fail(None, None))?;
        let public = session_key
            .public_key()
            .as_der()
            .map_err(|_| fail(None, None))?;

        let body = json!({
            "certificate": STANDARD.encode(&leaf),
            "publicKey": STANDARD.encode(public.as_ref()),
            "intermediateCertificates":
                intermediates.iter().map(|c| STANDARD.encode(c)).collect::<Vec<_>>(),
        })
        .to_string();
        let key_id = format!("{tenancy}/fed-x509/{}", fingerprint(&leaf));
        let url = endpoint_url(auth, &["v1", "x509"]);
        let rsp = self
            .signed(
                "POST",
                &url,
                Some(body.into_bytes()),
                &key_id,
                &instance_key,
            )
            .await?;
        if !(200..300).contains(&rsp.status) {
            return Err(refused(&rsp));
        }
        let json: Value = serde_json::from_slice(&rsp.body).map_err(|_| fail(None, None))?;
        let token = Zeroizing::new(
            json["token"]
                .as_str()
                .filter(|t| valid_token(t))
                .ok_or_else(|| fail(None, None))?
                .to_string(),
        );
        let now = SystemTime::now();
        let exp = token_expiry(&token).ok_or_else(|| fail(None, None))?;
        let life = exp.duration_since(now).map_err(|_| fail(None, None))?;
        Ok(Session {
            token,
            key: session_key,
            refresh_at: now + life / 2,
        })
    }

    /// Send one request signed with `key`.
    async fn signed(
        &self,
        method: &str,
        url: &Url,
        body: Option<Vec<u8>>,
        key_id: &str,
        key: &KeyPair,
    ) -> Result<ApiResponse, DnsError> {
        let body = body.unwrap_or_default();
        let headers = oci_sign::sign(method, url, &HeaderMap::new(), &body, key_id, key);
        let mut req = http::Request::builder()
            .method(method)
            .uri(url.as_str())
            .header(ACCEPT, "application/json");
        for (name, value) in &headers {
            req = req.header(name, value);
        }
        let req = req
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| fail(None, None))?;
        self.http.send(req).await.map_err(|()| fail(None, None))
    }

    /// One DNS API call, with the session token; on a 401 the token is replaced and the call
    /// made once more. Returns the JSON answer, or null for an empty one.
    async fn dns_call(
        &self,
        method: &str,
        path: &[&str],
        query: &[(&str, &str)],
        body: Option<Value>,
    ) -> Result<Value, DnsError> {
        let body = body.map(|b| b.to_string().into_bytes());
        let mut retried = false;
        loop {
            let (session, dns) = self.session().await?;
            let mut url = endpoint_url(&dns, path);
            {
                let mut pairs = url.query_pairs_mut();
                for (k, v) in query {
                    pairs.append_pair(k, v);
                }
                if let Some(c) = &self.compartment {
                    pairs.append_pair("compartmentId", c);
                }
            }
            if url.query() == Some("") {
                url.set_query(None);
            }
            let key_id = Zeroizing::new(format!("ST${}", session.token.as_str()));
            let rsp = self
                .signed(method, &url, body.clone(), &key_id, &session.key)
                .await?;
            if rsp.status == 401 && !retried {
                retried = true;
                self.invalidate(&session).await;
                continue;
            }
            if !(200..300).contains(&rsp.status) {
                return Err(refused(&rsp));
            }
            if rsp.body.is_empty() {
                return Ok(Value::Null);
            }
            return serde_json::from_slice(&rsp.body).map_err(|_| fail(Some(rsp.status), None));
        }
    }

    async fn patch(&self, zone: &str, fqdn: &str, items: Vec<Value>) -> Result<(), DnsError> {
        self.dns_call(
            "PATCH",
            &[API, "zones", zone, "records", fqdn],
            &[],
            Some(json!({ "items": items })),
        )
        .await?;
        Ok(())
    }
}

impl DnsProvider for Oci {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Oci
    }

    fn has_zone<'a>(&'a self, zone: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
        Box::pin(async move {
            match self.dns_call("GET", &[API, "zones", zone], &[], None).await {
                Ok(_) => Ok(true),
                Err(DnsError::Provider {
                    status: Some(404), ..
                }) => Ok(false),
                Err(e) => Err(e),
            }
        })
    }

    fn add_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(async move {
            let item = json!({
                "operation": "ADD",
                "domain": fqdn,
                "rtype": "TXT",
                "rdata": value,
                "ttl": TXT_TTL,
            });
            self.patch(zone, fqdn, vec![item]).await
        })
    }

    fn remove_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(async move {
            // OCI holds TXT rdata quoted; REMOVE needs it as held.
            let held = self
                .dns_call(
                    "GET",
                    &[API, "zones", zone, "records", fqdn],
                    &[("rtype", "TXT"), ("limit", "100")],
                    None,
                )
                .await?;
            let items: Vec<Value> = held["items"]
                .as_array()
                .into_iter()
                .flatten()
                .filter(|r| r["rtype"].as_str().is_none_or(|t| t == "TXT"))
                .filter(|r| r["rdata"].as_str().is_some_and(|d| unquote(d) == value))
                .map(|r| {
                    json!({
                        "operation": "REMOVE",
                        "domain": fqdn,
                        "rtype": "TXT",
                        "rdata": r["rdata"],
                        "ttl": r["ttl"].as_u64().unwrap_or(u64::from(TXT_TTL)),
                    })
                })
                .collect();
            if items.is_empty() {
                return Ok(());
            }
            self.patch(zone, fqdn, items).await
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pem(label: &str, der: &[u8]) -> String {
        format!(
            "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
            STANDARD.encode(der)
        )
    }

    /// The privateKey OCTET STRING of a PKCS#8 PrivateKeyInfo (for RSA, the PKCS#1 key).
    fn pkcs8_inner(der: &[u8]) -> Vec<u8> {
        // SEQUENCE { INTEGER version, SEQUENCE algorithm, OCTET STRING privateKey }, each
        // with a short, 0x81 or 0x82 length, as an RSA 2048 key has.
        let element = |d: &[u8]| -> (usize, usize) {
            match d[1] {
                0x82 => (4, (usize::from(d[2]) << 8) | usize::from(d[3])),
                0x81 => (3, usize::from(d[2])),
                n => (2, usize::from(n)),
            }
        };
        let (h, _) = element(der);
        let mut rest = &der[h..];
        for _ in 0..2 {
            let (h, l) = element(rest);
            rest = &rest[h + l..];
        }
        let (h, l) = element(rest);
        rest[h..h + l].to_vec()
    }

    /// The instance key is decoded by `anvil_tls::PemKey` (which wipes its copies): a PKCS#1
    /// `RSA PRIVATE KEY`, as the metadata service serves it, and a PKCS#8 `PRIVATE KEY` both
    /// give the RSA signer; an EC key or broken armor gives none.
    #[test]
    fn instance_key_reads_pkcs1_and_pkcs8_rsa() {
        let kp = KeyPair::generate(KeySize::Rsa2048).unwrap();
        let pkcs8 = AsDer::<aws_lc_rs::encoding::Pkcs8V1Der>::as_der(&kp).unwrap();
        let pkcs8 = pkcs8.as_ref();
        let spki = kp.public_key().as_ref().to_vec();
        for pem in [
            pem("PRIVATE KEY", pkcs8),
            pem("RSA PRIVATE KEY", &pkcs8_inner(pkcs8)),
        ] {
            let key = instance_key(pem.as_bytes()).expect("an RSA key");
            assert_eq!(key.public_key().as_ref(), &spki[..]);
        }
        let ec = rcgen::KeyPair::generate().unwrap();
        assert!(instance_key(ec.serialize_pem().as_bytes()).is_none());
        let broken = pem("RSA PRIVATE KEY", &pkcs8_inner(pkcs8)).replace("-----END", "--END");
        assert!(instance_key(broken.as_bytes()).is_none());
    }

    /// Regression caught: a region from the metadata service is put into a host name as is, so
    /// a bad answer sends the instance certificate and token to another host.
    #[test]
    fn region_must_be_canonical() {
        let (auth, dns) = region_endpoints("us-ashburn-1").unwrap();
        assert_eq!(auth.as_str(), "https://auth.us-ashburn-1.oraclecloud.com/");
        assert_eq!(dns.as_str(), "https://dns.us-ashburn-1.oraclecloud.com/");
        for bad in [
            "",
            "iad",
            "US-ASHBURN-1",
            "evil.example/x-1",
            "us-ashburn-1.attacker.com",
            "us ashburn-1",
            "us-ashburn-1\n",
        ] {
            assert!(region_endpoints(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn token_expiry_reads_exp() {
        let payload = URL_SAFE_NO_PAD.encode(br#"{"exp":2000000000,"sub":"x"}"#);
        let token = format!("eyJhbGciOiJSUzI1NiJ9.{payload}.c2ln");
        assert_eq!(
            token_expiry(&token),
            Some(UNIX_EPOCH + Duration::from_secs(2_000_000_000))
        );
        assert_eq!(token_expiry("not-a-jwt"), None);
        assert!(!valid_token("a.b\r\nX-Evil: 1"));
        assert!(valid_token(&token));
    }
}
