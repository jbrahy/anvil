//! Route53: publishes challenge TXT records through the REST API, signed with SigV4.
//!
//! Route53 replaces whole record sets, so a change reads the set at the name, merges, and
//! writes it back. Changes to one name are serialized so two orders cannot overwrite each
//! other's value.

use super::sigv4;
use super::{DnsError, DnsProvider, TXT_TTL, endpoint_url, safe_code, safe_id};
use crate::ProviderKind;
use crate::http::ApiClient;
use crate::scheduler::BoxFuture;
use bytes::Bytes;
use http::header::{CONTENT_TYPE, HeaderMap, HeaderValue};
use http_body_util::Full;
use std::collections::HashMap;
use std::fmt;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use url::Url;
use zeroize::Zeroizing;

const REGION: &str = "us-east-1";
const SERVICE: &str = "route53";
const API: &str = "2013-04-01";
const XMLNS: &str = "https://route53.amazonaws.com/doc/2013-04-01/";

/// Route53, with an IAM access key (session tokens are not supported).
pub struct Route53 {
    access_key_id: String,
    secret: Zeroizing<String>,
    endpoint: Url,
    http: ApiClient,
    zones: Mutex<HashMap<String, String>>,
    locks: Mutex<HashMap<String, Arc<tokio::sync::Mutex<()>>>>,
}

impl fmt::Debug for Route53 {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route53")
            .field("endpoint", &self.endpoint.as_str())
            .finish_non_exhaustive()
    }
}

/// The TXT record set at one name: its TTL and each value as Route53 holds it (quoted).
struct RrSet {
    ttl: u32,
    values: Vec<String>,
}

impl Route53 {
    pub fn new(access_key_id: String, secret: Zeroizing<String>, endpoint: Url) -> Route53 {
        Route53 {
            access_key_id,
            secret,
            endpoint,
            http: ApiClient::new(),
            zones: Mutex::new(HashMap::new()),
            locks: Mutex::new(HashMap::new()),
        }
    }

    fn fail(status: Option<u16>, code: Option<String>) -> DnsError {
        DnsError::Provider {
            provider: ProviderKind::Route53,
            status,
            code,
        }
    }

    /// One signed API call; returns the body of a 2xx answer.
    async fn call(&self, method: &str, url: Url, body: Option<String>) -> Result<String, DnsError> {
        let body = body.unwrap_or_default();
        let mut headers = HeaderMap::new();
        if !body.is_empty() {
            headers.insert(CONTENT_TYPE, HeaderValue::from_static("application/xml"));
        }
        let signed = sigv4::sign(
            method,
            &url,
            &headers,
            body.as_bytes(),
            &self.access_key_id,
            &self.secret,
            REGION,
            SERVICE,
            OffsetDateTime::now_utc(),
        );
        headers.extend(signed);
        let mut req = http::Request::builder().method(method).uri(url.as_str());
        *req.headers_mut().expect("a fresh builder has headers") = headers;
        let req = req
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Self::fail(None, None))?;
        let rsp = self
            .http
            .send(req)
            .await
            .map_err(|()| Self::fail(None, None))?;
        let text = String::from_utf8_lossy(&rsp.body).into_owned();
        if !(200..300).contains(&rsp.status) {
            let code = first(&text, "Code").and_then(|c| safe_code(&unescape(c)));
            return Err(Self::fail(Some(rsp.status), code));
        }
        Ok(text)
    }

    /// The id of the public hosted zone named exactly `zone`, or `None` when the account has
    /// no such zone.
    async fn find_zone(&self, zone: &str) -> Result<Option<String>, DnsError> {
        if let Some(id) = self
            .zones
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .get(zone)
        {
            return Ok(Some(id.clone()));
        }
        let mut url = endpoint_url(&self.endpoint, &[API, "hostedzonesbyname"]);
        url.query_pairs_mut()
            .append_pair("dnsname", zone)
            .append_pair("maxitems", "100");
        let xml = self.call("GET", url, None).await?;
        let want = format!("{zone}.");
        let Some(found) = elements(&xml, "HostedZone").into_iter().find(|z| {
            first(z, "Name").is_some_and(|n| unescape(n).eq_ignore_ascii_case(&want))
                && first(z, "PrivateZone").is_none_or(|p| p.trim() != "true")
        }) else {
            return Ok(None);
        };
        let id = first(found, "Id")
            .map(unescape)
            .and_then(|id| id.rsplit('/').next().and_then(safe_id).map(str::to_string))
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

    async fn read_set(&self, zone_id: &str, fqdn: &str) -> Result<Option<RrSet>, DnsError> {
        let mut url = endpoint_url(&self.endpoint, &[API, "hostedzone", zone_id, "rrset"]);
        url.query_pairs_mut()
            .append_pair("name", &format!("{fqdn}."))
            .append_pair("type", "TXT")
            .append_pair("maxitems", "1");
        let xml = self.call("GET", url, None).await?;
        let want = format!("{fqdn}.");
        let set = elements(&xml, "ResourceRecordSet").into_iter().find(|s| {
            first(s, "Name").is_some_and(|n| unescape(n).eq_ignore_ascii_case(&want))
                && first(s, "Type").is_some_and(|t| t.trim() == "TXT")
        });
        Ok(set.map(|s| RrSet {
            ttl: first(s, "TTL")
                .and_then(|t| t.trim().parse().ok())
                .unwrap_or(TXT_TTL),
            values: elements(s, "Value").into_iter().map(unescape).collect(),
        }))
    }

    async fn change(
        &self,
        zone_id: &str,
        action: &str,
        fqdn: &str,
        set: &RrSet,
    ) -> Result<(), DnsError> {
        let records: String = set
            .values
            .iter()
            .map(|v| {
                format!(
                    "<ResourceRecord><Value>{}</Value></ResourceRecord>",
                    escape(v)
                )
            })
            .collect();
        let body = format!(
            "<?xml version=\"1.0\" encoding=\"UTF-8\"?>\
             <ChangeResourceRecordSetsRequest xmlns=\"{XMLNS}\"><ChangeBatch><Changes><Change>\
             <Action>{action}</Action><ResourceRecordSet><Name>{}.</Name><Type>TXT</Type>\
             <TTL>{}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>\
             </Change></Changes></ChangeBatch></ChangeResourceRecordSetsRequest>",
            escape(fqdn),
            set.ttl
        );
        let url = endpoint_url(&self.endpoint, &[API, "hostedzone", zone_id, "rrset"]);
        self.call("POST", url, Some(body)).await?;
        Ok(())
    }

    fn lock_for(&self, fqdn: &str) -> Arc<tokio::sync::Mutex<()>> {
        self.locks
            .lock()
            .unwrap_or_else(|p| p.into_inner())
            .entry(fqdn.to_ascii_lowercase())
            .or_default()
            .clone()
    }
}

impl DnsProvider for Route53 {
    fn kind(&self) -> ProviderKind {
        ProviderKind::Route53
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
            let lock = self.lock_for(fqdn);
            let _held = lock.lock().await;
            let mut set = self.read_set(&id, fqdn).await?.unwrap_or(RrSet {
                ttl: TXT_TTL,
                values: Vec::new(),
            });
            if set.values.iter().any(|v| unquote(v) == value) {
                return Ok(());
            }
            set.values.push(quote(value));
            self.change(&id, "UPSERT", fqdn, &set).await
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
            let lock = self.lock_for(fqdn);
            let _held = lock.lock().await;
            let Some(set) = self.read_set(&id, fqdn).await? else {
                return Ok(());
            };
            let kept: Vec<String> = set
                .values
                .iter()
                .filter(|v| unquote(v) != value)
                .cloned()
                .collect();
            if kept.len() == set.values.len() {
                return Ok(());
            }
            if kept.is_empty() {
                // A DELETE must match the existing set exactly.
                self.change(&id, "DELETE", fqdn, &set).await
            } else {
                let merged = RrSet {
                    ttl: set.ttl,
                    values: kept,
                };
                self.change(&id, "UPSERT", fqdn, &merged).await
            }
        })
    }
}

/// A TXT value as Route53 writes it: in double quotes, `"` and `\` escaped.
fn quote(value: &str) -> String {
    let mut out = String::with_capacity(value.len() + 2);
    out.push('"');
    for c in value.chars() {
        if matches!(c, '"' | '\\') {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('"');
    out
}

/// A TXT value as Route53 returns it: one or more quoted strings (a long value is split into
/// 255-byte parts), joined. Backslash escapes `\"`, `\\` and `\ddd` are undone. A value with
/// no quotes is taken as it is.
fn unquote(raw: &str) -> String {
    if !raw.contains('"') {
        return raw.trim().to_string();
    }
    let mut out = Vec::new();
    let mut chars = raw.chars().peekable();
    let mut inside = false;
    while let Some(c) = chars.next() {
        match (inside, c) {
            (false, '"') => inside = true,
            (true, '"') => inside = false,
            (true, '\\') => match chars.peek().copied() {
                Some(d) if d.is_ascii_digit() => {
                    let digits: String = (0..3)
                        .filter_map(|_| chars.next_if(char::is_ascii_digit))
                        .collect();
                    out.push(digits.parse::<u8>().unwrap_or(b'?'));
                }
                Some(e) => {
                    chars.next();
                    let mut b = [0u8; 4];
                    out.extend_from_slice(e.encode_utf8(&mut b).as_bytes());
                }
                None => {}
            },
            (true, c) => {
                let mut b = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut b).as_bytes());
            }
            (false, _) => {}
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// The text of each `<tag>...</tag>` in `xml`, in order. Tags here never nest in themselves.
fn elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut out = Vec::new();
    let mut rest = xml;
    while let Some(at) = rest.find(&open) {
        let after = &rest[at + open.len()..];
        // `<HostedZone>` must not match `<HostedZones>`; a self-closing tag has no text.
        let Some(end) = after.find('>') else { break };
        let head = &after[..end];
        if !(head.is_empty() || head.starts_with(char::is_whitespace)) || head.ends_with('/') {
            rest = &after[end..];
            continue;
        }
        let body = &after[end + 1..];
        let Some(stop) = body.find(&close) else { break };
        out.push(&body[..stop]);
        rest = &body[stop + close.len()..];
    }
    out
}

fn first<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    elements(xml, tag).into_iter().next()
}

fn escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

fn unescape(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut rest = s;
    while let Some(at) = rest.find('&') {
        out.push_str(&rest[..at]);
        let tail = &rest[at..];
        let Some(semi) = tail.find(';') else { break };
        let ent = &tail[1..semi];
        let ch = match ent {
            "amp" => Some('&'),
            "lt" => Some('<'),
            "gt" => Some('>'),
            "quot" => Some('"'),
            "apos" => Some('\''),
            _ => ent.strip_prefix('#').and_then(|n| {
                match n.strip_prefix('x') {
                    Some(h) => u32::from_str_radix(h, 16).ok(),
                    None => n.parse().ok(),
                }
                .and_then(char::from_u32)
            }),
        };
        match ch {
            Some(c) => {
                out.push(c);
                rest = &tail[semi + 1..];
            }
            None => {
                out.push('&');
                rest = &tail[1..];
            }
        }
    }
    out.push_str(rest);
    out
}
