//! Loopback fakes of the Cloudflare v4 and Route53 REST APIs. Both check their credentials and
//! write TXT values into a `FakeDns`, so a test (or an end-to-end run) sees what a real provider
//! would publish.

use super::fakedns::{FakeDns, TxtHandle};
use anvil_acme::dns::sigv4;
use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use time::OffsetDateTime;
use time::PrimitiveDateTime;
use time::macros::format_description;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::task::JoinHandle;
use url::Url;

struct Req {
    method: String,
    /// Path and query, as sent.
    target: String,
    /// Lowercase names.
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl Req {
    fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(n, _)| n == name)
            .map(|(_, v)| v.as_str())
    }

    fn url(&self) -> Url {
        Url::parse(&format!("http://fake{}", self.target)).unwrap()
    }
}

struct Resp {
    status: u16,
    content_type: &'static str,
    body: String,
}

impl Resp {
    fn json(status: u16, body: serde_json::Value) -> Resp {
        Resp {
            status,
            content_type: "application/json",
            body: body.to_string(),
        }
    }

    fn xml(status: u16, body: String) -> Resp {
        Resp {
            status,
            content_type: "text/xml",
            body,
        }
    }
}

/// Serve `handler` on a free loopback port, one request per connection.
async fn serve<F>(handler: F) -> (SocketAddr, JoinHandle<()>)
where
    F: Fn(Req) -> Resp + Send + Sync + 'static,
{
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let handler = Arc::new(handler);
    let task = tokio::spawn(async move {
        loop {
            let Ok((mut conn, _)) = listener.accept().await else {
                return;
            };
            let handler = handler.clone();
            tokio::spawn(async move {
                let Some(req) = read_request(&mut conn).await else {
                    return;
                };
                let rsp = handler(req);
                let head = format!(
                    "HTTP/1.1 {} X\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    rsp.status,
                    rsp.content_type,
                    rsp.body.len()
                );
                let _ = conn.write_all(head.as_bytes()).await;
                let _ = conn.write_all(rsp.body.as_bytes()).await;
                let _ = conn.shutdown().await;
            });
        }
    });
    (addr, task)
}

async fn read_request(conn: &mut tokio::net::TcpStream) -> Option<Req> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    let head_end = loop {
        if let Some(at) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break at;
        }
        let n = conn.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        buf.extend_from_slice(&chunk[..n]);
    };
    let head = String::from_utf8_lossy(&buf[..head_end]).into_owned();
    let mut lines = head.split("\r\n");
    let mut first = lines.next()?.split(' ');
    let method = first.next()?.to_string();
    let target = first.next()?.to_string();
    let headers: Vec<(String, String)> = lines
        .filter_map(|l| l.split_once(':'))
        .map(|(n, v)| (n.trim().to_ascii_lowercase(), v.trim().to_string()))
        .collect();
    let len: usize = headers
        .iter()
        .find(|(n, _)| n == "content-length")
        .and_then(|(_, v)| v.parse().ok())
        .unwrap_or(0);
    let mut body = buf[head_end + 4..].to_vec();
    while body.len() < len {
        let n = conn.read(&mut chunk).await.ok()?;
        if n == 0 {
            return None;
        }
        body.extend_from_slice(&chunk[..n]);
    }
    Some(Req {
        method,
        target,
        headers,
        body,
    })
}

// ---- Cloudflare ----

#[derive(Default)]
struct CfState {
    zones: Vec<String>,
    /// (record id, zone id, fqdn, content)
    records: Vec<(String, String, String, String)>,
    next: u32,
    echo_auth: bool,
    quote_content: bool,
    log: Vec<String>,
}

/// A fake Cloudflare v4 API. Any zone name is served; a zone's id is assigned on first lookup.
pub struct FakeCloudflare {
    addr: SocketAddr,
    state: Arc<Mutex<CfState>>,
    task: JoinHandle<()>,
}

impl FakeCloudflare {
    /// Serve the API for `token`: any other bearer token gets 403 and a Cloudflare error body.
    pub async fn start(dns: &FakeDns, token: &str) -> FakeCloudflare {
        let state = Arc::new(Mutex::new(CfState::default()));
        let (txt, st, token) = (dns.txt_handle(), state.clone(), token.to_string());
        let (addr, task) = serve(move |req| cf_handle(&st, &txt, &token, req)).await;
        FakeCloudflare { addr, state, task }
    }

    /// The base URL, for `Cloudflare::new` or an `[acme.dns.<x>] endpoint`.
    pub fn endpoint(&self) -> String {
        format!("http://{}/client/v4", self.addr)
    }

    /// Answer every refusal with a body that echoes the request's `Authorization` header.
    pub fn set_echo_auth(&self, on: bool) {
        self.state.lock().unwrap().echo_auth = on;
    }

    /// Return TXT record contents wrapped in double quotes, as some API versions do.
    pub fn set_quote_content(&self, on: bool) {
        self.state.lock().unwrap().quote_content = on;
    }

    /// Every request seen, as `METHOD path`.
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }

    /// The (fqdn, content) of every record held.
    pub fn records(&self) -> Vec<(String, String)> {
        let st = self.state.lock().unwrap();
        st.records
            .iter()
            .map(|(_, _, n, c)| (n.clone(), c.clone()))
            .collect()
    }
}

impl Drop for FakeCloudflare {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn cf_handle(state: &Mutex<CfState>, dns: &TxtHandle, token: &str, req: Req) -> Resp {
    let mut st = state.lock().unwrap();
    let url = req.url();
    st.log.push(format!("{} {}", req.method, url.path()));
    let auth = req.header("authorization").unwrap_or_default().to_string();
    if auth != format!("Bearer {token}") {
        let message = if st.echo_auth {
            format!("bad credentials: Authorization: {auth}")
        } else {
            "Authentication error".to_string()
        };
        return Resp::json(
            403,
            serde_json::json!({"success": false, "errors": [{"code": 10000, "message": message}], "result": null}),
        );
    }
    let ok = |result: serde_json::Value| {
        Resp::json(
            200,
            serde_json::json!({"success": true, "errors": [], "result": result}),
        )
    };
    let bad = |status, code, message: &str| {
        Resp::json(
            status,
            serde_json::json!({"success": false, "errors": [{"code": code, "message": message}], "result": null}),
        )
    };
    let query = |key: &str| {
        url.query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    };
    let segs: Vec<&str> = url
        .path()
        .strip_prefix("/client/v4/")
        .unwrap_or("")
        .split('/')
        .collect();
    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["zones"]) => {
            let name = query("name").unwrap_or_default();
            let at = match st.zones.iter().position(|z| *z == name) {
                Some(at) => at,
                None => {
                    st.zones.push(name.clone());
                    st.zones.len() - 1
                }
            };
            ok(serde_json::json!([{"id": format!("zone{at}"), "name": name}]))
        }
        ("GET", ["zones", zid, "dns_records"]) => {
            let (name, kind) = (query("name"), query("type"));
            if kind.as_deref().is_some_and(|k| k != "TXT") {
                return ok(serde_json::json!([]));
            }
            let quote = st.quote_content;
            let found: Vec<_> = st
                .records
                .iter()
                .filter(|(_, z, n, _)| z == zid && name.as_deref().is_none_or(|w| w == n))
                .map(|(id, _, n, c)| {
                    let content = if quote { format!("\"{c}\"") } else { c.clone() };
                    serde_json::json!({"id": id, "type": "TXT", "name": n, "content": content})
                })
                .collect();
            ok(serde_json::Value::Array(found))
        }
        ("POST", ["zones", zid, "dns_records"]) => {
            let Ok(body) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                return bad(400, 9207, "bad body");
            };
            if body["type"] != "TXT" || body["ttl"] != 60 {
                return bad(400, 9004, "need a TXT record with ttl 60");
            }
            let (Some(name), Some(content)) = (body["name"].as_str(), body["content"].as_str())
            else {
                return bad(400, 9207, "bad body");
            };
            st.next += 1;
            let id = format!("rec{}", st.next);
            st.records.push((
                id.clone(),
                zid.to_string(),
                name.to_string(),
                content.to_string(),
            ));
            dns.add_txt(name, content);
            ok(serde_json::json!({"id": id}))
        }
        ("DELETE", ["zones", zid, "dns_records", rid]) => {
            let Some(at) = st
                .records
                .iter()
                .position(|(id, z, _, _)| id == rid && z == zid)
            else {
                return bad(404, 81044, "Record does not exist");
            };
            let (_, _, name, content) = st.records.remove(at);
            // Another record may hold the same value at the name; the DNS keeps it then.
            if !st
                .records
                .iter()
                .any(|(_, _, n, c)| *n == name && *c == content)
            {
                dns.remove_txt(&name, &content);
            }
            ok(serde_json::json!({"id": rid}))
        }
        _ => bad(404, 7003, "no route"),
    }
}

// ---- Route53 ----

struct R53Zone {
    id: String,
    name: String,
    private: bool,
}

#[derive(Default)]
struct R53State {
    zones: Vec<R53Zone>,
    /// Lowercase fqdn with a trailing dot -> (ttl, values as written, quoted).
    sets: BTreeMap<String, (u32, Vec<String>)>,
    echo_auth: bool,
    log: Vec<String>,
}

/// A fake Route53 API that verifies the SigV4 signature of every request.
pub struct FakeRoute53 {
    addr: SocketAddr,
    state: Arc<Mutex<R53State>>,
    task: JoinHandle<()>,
}

impl FakeRoute53 {
    pub async fn start(dns: &FakeDns, access_key_id: &str, secret: &str) -> FakeRoute53 {
        let state = Arc::new(Mutex::new(R53State::default()));
        let (txt, st) = (dns.txt_handle(), state.clone());
        let (id, secret) = (access_key_id.to_string(), secret.to_string());
        let (addr, task) = serve(move |req| r53_handle(&st, &txt, &id, &secret, req)).await;
        FakeRoute53 { addr, state, task }
    }

    pub fn endpoint(&self) -> String {
        format!("http://{}", self.addr)
    }

    /// Add a hosted zone (`name` without a trailing dot); returns its id.
    pub fn add_zone(&self, name: &str, private: bool) -> String {
        let mut st = self.state.lock().unwrap();
        let id = format!("ZONE{}", st.zones.len() + 1);
        st.zones.push(R53Zone {
            id: id.clone(),
            name: format!("{}.", name.to_ascii_lowercase()),
            private,
        });
        id
    }

    /// Put a TXT value at `fqdn` as if someone else made it, and publish it in the DNS too.
    pub fn seed_txt(&self, dns: &FakeDns, fqdn: &str, value: &str) {
        let key = format!("{}.", fqdn.to_ascii_lowercase());
        let mut st = self.state.lock().unwrap();
        st.sets
            .entry(key)
            .or_insert((300, Vec::new()))
            .1
            .push(format!("\"{value}\""));
        dns.add_txt(fqdn, value);
    }

    /// The values (unquoted) of the TXT set at `fqdn`; empty when there is no set.
    pub fn values(&self, fqdn: &str) -> Vec<String> {
        let st = self.state.lock().unwrap();
        st.sets
            .get(&format!("{}.", fqdn.to_ascii_lowercase()))
            .map(|(_, v)| v.iter().map(|v| v.trim_matches('"').to_string()).collect())
            .unwrap_or_default()
    }

    pub fn set_echo_auth(&self, on: bool) {
        self.state.lock().unwrap().echo_auth = on;
    }

    /// Every request seen, as `METHOD path`.
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }
}

impl Drop for FakeRoute53 {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn between<'a>(s: &'a str, open: &str, close: &str) -> Option<&'a str> {
    let from = s.find(open)? + open.len();
    let to = from + s[from..].find(close)?;
    Some(&s[from..to])
}

fn all_between<'a>(s: &'a str, open: &str, close: &str) -> Vec<&'a str> {
    let mut out = Vec::new();
    let mut rest = s;
    while let Some(v) = between(rest, open, close) {
        out.push(v);
        let end = rest.find(close).unwrap() + close.len();
        rest = &rest[end..];
    }
    out
}

fn xml_unescape(s: &str) -> String {
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&apos;", "'")
        .replace("&amp;", "&")
}

fn r53_error(status: u16, code: &str, message: &str) -> Resp {
    Resp::xml(
        status,
        format!(
            "<ErrorResponse xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><Error><Type>Sender</Type><Code>{code}</Code><Message>{message}</Message></Error><RequestId>req-1</RequestId></ErrorResponse>"
        ),
    )
}

/// Verify the request's signature by recomputing it. Err is the error response to send.
fn r53_verify(req: &Req, key_id: &str, secret: &str, echo: bool) -> Result<(), Resp> {
    let auth = req.header("authorization").unwrap_or_default();
    let deny = |code: &str| {
        let msg = if echo {
            format!("rejected request with Authorization: {auth}")
        } else {
            "The request signature we calculated does not match".to_string()
        };
        Err(r53_error(403, code, &msg))
    };
    let Some(rest) = auth.strip_prefix("AWS4-HMAC-SHA256 ") else {
        return deny("IncompleteSignature");
    };
    let part = |name: &str| {
        rest.split(", ")
            .find_map(|p| p.strip_prefix(name))
            .map(str::to_string)
    };
    let (Some(cred), Some(signed)) = (part("Credential="), part("SignedHeaders=")) else {
        return deny("IncompleteSignature");
    };
    let cred: Vec<&str> = cred.split('/').collect();
    if cred.len() != 5 || cred[0] != key_id || cred[2] != "us-east-1" || cred[3] != "route53" {
        return deny("InvalidClientTokenId");
    }
    let signed: Vec<&str> = signed.split(';').collect();
    if !signed.contains(&"host") || !signed.contains(&"x-amz-date") {
        return deny("IncompleteSignature");
    }
    if !req.body.is_empty() && !signed.contains(&"content-type") {
        return deny("IncompleteSignature");
    }
    let Some(date) = req.header("x-amz-date") else {
        return deny("IncompleteSignature");
    };
    let Ok(date) = PrimitiveDateTime::parse(
        date,
        format_description!("[year][month][day]T[hour][minute][second]Z"),
    ) else {
        return deny("IncompleteSignature");
    };
    let date = date.assume_utc();
    if (OffsetDateTime::now_utc() - date).abs() > time::Duration::minutes(5) {
        return deny("RequestTimeTooSkewed");
    }
    let mut headers = http::HeaderMap::new();
    for name in &signed {
        if matches!(*name, "host" | "x-amz-date") {
            continue;
        }
        if let Some(v) = req.header(name) {
            headers.insert(
                http::HeaderName::from_bytes(name.as_bytes()).unwrap(),
                http::HeaderValue::from_str(v).unwrap(),
            );
        }
    }
    let host = req.header("host").unwrap_or_default();
    let url = Url::parse(&format!("http://{host}{}", req.target)).unwrap();
    let want = sigv4::sign(
        &req.method,
        &url,
        &headers,
        &req.body,
        key_id,
        secret,
        "us-east-1",
        "route53",
        date,
    );
    if want.get("authorization").and_then(|v| v.to_str().ok()) == Some(auth) {
        Ok(())
    } else {
        deny("SignatureDoesNotMatch")
    }
}

fn set_xml(name: &str, ttl: u32, kind: &str, values: &[String]) -> String {
    let records: String = values
        .iter()
        .map(|v| {
            let v = v
                .replace('&', "&amp;")
                .replace('<', "&lt;")
                .replace('"', "&quot;");
            format!("<ResourceRecord><Value>{v}</Value></ResourceRecord>")
        })
        .collect();
    format!(
        "<ResourceRecordSet><Name>{name}</Name><Type>{kind}</Type><TTL>{ttl}</TTL><ResourceRecords>{records}</ResourceRecords></ResourceRecordSet>"
    )
}

fn r53_handle(
    state: &Mutex<R53State>,
    dns: &TxtHandle,
    key_id: &str,
    secret: &str,
    req: Req,
) -> Resp {
    let mut st = state.lock().unwrap();
    let url = req.url();
    st.log.push(format!("{} {}", req.method, url.path()));
    if let Err(rsp) = r53_verify(&req, key_id, secret, st.echo_auth) {
        return rsp;
    }
    let query = |key: &str| {
        url.query_pairs()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.into_owned())
    };
    let segs: Vec<&str> = url.path().trim_start_matches('/').split('/').collect();
    match (req.method.as_str(), segs.as_slice()) {
        ("GET", ["2013-04-01", "hostedzonesbyname"]) => {
            let from = query("dnsname").unwrap_or_default().to_ascii_lowercase() + ".";
            let max: usize = query("maxitems")
                .and_then(|m| m.parse().ok())
                .unwrap_or(100);
            let zones: String = st
                .zones
                .iter()
                .filter(|z| z.name >= from)
                .take(max)
                .map(|z| {
                    format!(
                        "<HostedZone><Id>/hostedzone/{}</Id><Name>{}</Name><Config><PrivateZone>{}</PrivateZone></Config></HostedZone>",
                        z.id, z.name, z.private
                    )
                })
                .collect();
            Resp::xml(
                200,
                format!(
                    "<ListHostedZonesByNameResponse xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><HostedZones>{zones}</HostedZones><IsTruncated>false</IsTruncated><MaxItems>{max}</MaxItems></ListHostedZonesByNameResponse>"
                ),
            )
        }
        ("GET", ["2013-04-01", "hostedzone", zid, "rrset"]) => {
            let Some(zone) = st.zones.iter().find(|z| z.id == *zid) else {
                return r53_error(404, "NoSuchHostedZone", "no such zone");
            };
            let name = query("name").unwrap_or_default().to_ascii_lowercase();
            let body = match st.sets.get(&name) {
                Some((ttl, values)) if query("type").as_deref() == Some("TXT") => {
                    set_xml(&name, *ttl, "TXT", values)
                }
                // Like Route53: the next record in order, not an error.
                _ => set_xml(
                    &zone.name,
                    172800,
                    "NS",
                    &["ns-1.awsdns-01.org.".to_string()],
                ),
            };
            Resp::xml(
                200,
                format!(
                    "<ListResourceRecordSetsResponse xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ResourceRecordSets>{body}</ResourceRecordSets><IsTruncated>false</IsTruncated></ListResourceRecordSetsResponse>"
                ),
            )
        }
        ("POST", ["2013-04-01", "hostedzone", zid, "rrset"]) => {
            if !st.zones.iter().any(|z| z.id == *zid) {
                return r53_error(404, "NoSuchHostedZone", "no such zone");
            }
            let xml = String::from_utf8_lossy(&req.body).into_owned();
            let invalid = |why: &str| r53_error(400, "InvalidChangeBatch", why);
            let (Some(action), Some(name), Some(ttl)) = (
                between(&xml, "<Action>", "</Action>"),
                between(&xml, "<Name>", "</Name>"),
                between(&xml, "<TTL>", "</TTL>").and_then(|t| t.parse::<u32>().ok()),
            ) else {
                return invalid("malformed");
            };
            if between(&xml, "<Type>", "</Type>") != Some("TXT") {
                return invalid("only TXT");
            }
            let name = xml_unescape(name).to_ascii_lowercase();
            let values: Vec<String> = all_between(&xml, "<Value>", "</Value>")
                .into_iter()
                .map(xml_unescape)
                .collect();
            if values.is_empty() || values.iter().any(|v| !v.starts_with('"')) {
                return invalid("values must be quoted");
            }
            let old = st.sets.get(&name).cloned();
            match action {
                "UPSERT" => {
                    st.sets.insert(name.clone(), (ttl, values.clone()));
                }
                "DELETE" => {
                    // Route53 requires the set to match what exists.
                    if old.as_ref() != Some(&(ttl, values.clone())) {
                        return invalid("the set to delete does not match");
                    }
                    st.sets.remove(&name);
                }
                _ => return invalid("unknown action"),
            }
            let bare = name.trim_end_matches('.');
            let strip = |v: &String| v.trim_matches('"').to_string();
            let before: Vec<String> = old
                .map(|(_, v)| v.iter().map(strip).collect())
                .unwrap_or_default();
            let after: Vec<String> = st
                .sets
                .get(&name)
                .map(|(_, v)| v.iter().map(strip).collect())
                .unwrap_or_default();
            for gone in before.iter().filter(|v| !after.contains(v)) {
                dns.remove_txt(bare, gone);
            }
            for new in after.iter().filter(|v| !before.contains(v)) {
                dns.add_txt(bare, new);
            }
            Resp::xml(200, "<ChangeResourceRecordSetsResponse xmlns=\"https://route53.amazonaws.com/doc/2013-04-01/\"><ChangeInfo><Id>/change/C1</Id><Status>PENDING</Status></ChangeInfo></ChangeResourceRecordSetsResponse>".to_string())
        }
        _ => r53_error(404, "NoSuchResource", "no route"),
    }
}
