//! Cloudflare DNS: publishes challenge TXT records through the v4 API.

use super::{DnsError, DnsProvider, TXT_TTL, endpoint_url, safe_code, safe_id};
use crate::ProviderKind;
use crate::http::ApiClient;
use crate::scheduler::BoxFuture;
use bytes::Bytes;
use http::header::{ACCEPT, AUTHORIZATION, CONTENT_TYPE, HeaderValue};
use http_body_util::Full;
use serde_json::{Value, json};
use std::collections::HashMap;
use std::fmt;
use std::sync::Mutex;
use url::Url;
use zeroize::Zeroizing;

/// Cloudflare's API, with an API token (Zone Read and DNS Edit).
pub struct Cloudflare {
    token: Zeroizing<String>,
    endpoint: Url,
    http: ApiClient,
    zones: Mutex<HashMap<String, String>>,
}

impl fmt::Debug for Cloudflare {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Cloudflare")
            .field("endpoint", &self.endpoint.as_str())
            .finish_non_exhaustive()
    }
}

impl Cloudflare {
    pub fn new(token: Zeroizing<String>, endpoint: Url) -> Cloudflare {
        Cloudflare {
            token,
            endpoint,
            http: ApiClient::new(),
            zones: Mutex::new(HashMap::new()),
        }
    }

    fn fail(status: Option<u16>, code: Option<String>) -> DnsError {
        DnsError::Provider {
            provider: ProviderKind::Cloudflare,
            status,
            code,
        }
    }

    /// One API call; returns the `result` member of a successful answer.
    async fn call(&self, method: &str, url: Url, body: Option<Value>) -> Result<Value, DnsError> {
        let mut auth = HeaderValue::from_str(&format!("Bearer {}", self.token.as_str()))
            .map_err(|_| Self::fail(None, None))?;
        auth.set_sensitive(true);
        let req = http::Request::builder()
            .method(method)
            .uri(url.as_str())
            .header(AUTHORIZATION, auth)
            .header(ACCEPT, "application/json")
            .header(CONTENT_TYPE, "application/json")
            .body(Full::new(Bytes::from(
                body.map(|b| b.to_string()).unwrap_or_default(),
            )))
            .map_err(|_| Self::fail(None, None))?;
        let rsp = self
            .http
            .send(req)
            .await
            .map_err(|()| Self::fail(None, None))?;
        let json: Option<Value> = serde_json::from_slice(&rsp.body).ok();
        let ok = (200..300).contains(&rsp.status)
            && json.as_ref().is_some_and(|j| j["success"] == json!(true));
        if !ok {
            let code = json
                .as_ref()
                .and_then(|j| j["errors"].get(0))
                .and_then(|e| match &e["code"] {
                    Value::Number(n) => Some(n.to_string()),
                    Value::String(s) => Some(s.clone()),
                    _ => None,
                })
                .and_then(|c| safe_code(&c));
            return Err(Self::fail(Some(rsp.status), code));
        }
        Ok(json.map(|mut j| j["result"].take()).unwrap_or(Value::Null))
    }

    /// The id of the zone named `zone`, or `None` when the account holds no such zone.
    async fn find_zone(&self, zone: &str) -> Result<Option<String>, DnsError> {
        if let Some(id) = self
            .zones
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(zone)
        {
            return Ok(Some(id.clone()));
        }
        let mut url = endpoint_url(&self.endpoint, &["zones"]);
        url.query_pairs_mut().append_pair("name", zone);
        let result = self.call("GET", url, None).await?;
        let Some(found) = result.as_array().into_iter().flatten().find(|z| {
            z["name"]
                .as_str()
                .is_some_and(|n| n.trim_end_matches('.').eq_ignore_ascii_case(zone))
        }) else {
            return Ok(None);
        };
        let id = found["id"]
            .as_str()
            .and_then(safe_id)
            .map(str::to_string)
            .ok_or_else(|| Self::fail(None, None))?;
        self.zones
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .insert(zone.to_string(), id.clone());
        Ok(Some(id))
    }

    async fn zone_id(&self, zone: &str) -> Result<String, DnsError> {
        self.find_zone(zone)
            .await?
            .ok_or_else(|| Self::fail(None, Some("zone_not_found".into())))
    }
}

/// A TXT record's content as the API may return it: with or without surrounding quotes.
fn unquote(content: &str) -> &str {
    content
        .strip_prefix('"')
        .and_then(|c| c.strip_suffix('"'))
        .unwrap_or(content)
}

impl DnsProvider for Cloudflare {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Cloudflare
    }

    fn has_zone<'a>(&'a self, zone: &'a str) -> BoxFuture<'a, Result<bool, DnsError>> {
        Box::pin(async move { Ok(self.find_zone(zone).await?.is_some()) })
    }

    fn add_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(async move {
            let id = self.zone_id(zone).await?;
            let url = endpoint_url(&self.endpoint, &["zones", &id, "dns_records"]);
            let body = json!({"type": "TXT", "name": fqdn, "content": value, "ttl": TXT_TTL});
            self.call("POST", url, Some(body)).await?;
            Ok(())
        })
    }

    fn remove_txt<'a>(
        &'a self,
        zone: &'a str,
        fqdn: &'a str,
        value: &'a str,
    ) -> BoxFuture<'a, Result<(), DnsError>> {
        Box::pin(async move {
            let id = self.zone_id(zone).await?;
            let mut url = endpoint_url(&self.endpoint, &["zones", &id, "dns_records"]);
            url.query_pairs_mut()
                .append_pair("type", "TXT")
                .append_pair("name", fqdn)
                .append_pair("per_page", "100");
            let records = self.call("GET", url, None).await?;
            for rec in records.as_array().into_iter().flatten() {
                let same = rec["content"].as_str().is_some_and(|c| unquote(c) == value)
                    && rec["type"].as_str().is_none_or(|t| t == "TXT");
                if !same {
                    continue;
                }
                let rid = rec["id"]
                    .as_str()
                    .and_then(safe_id)
                    .ok_or_else(|| Self::fail(None, None))?;
                let url = endpoint_url(&self.endpoint, &["zones", &id, "dns_records", rid]);
                self.call("DELETE", url, None).await?;
            }
            Ok(())
        })
    }
}
