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
    /// When set, only these zones exist; a lookup of another finds nothing, as the real
    /// API answers for a zone outside the account.
    only: Option<Vec<String>>,
    /// (record id, zone id, fqdn, content)
    records: Vec<(String, String, String, String)>,
    next: u32,
    echo_auth: bool,
    quote_content: bool,
    log: Vec<String>,
    /// How long a record deletion takes before it is done and answered.
    delete_delay: std::time::Duration,
}

/// A fake Cloudflare v4 API. Any zone name is served (unless `set_zones` limits them); a zone's
/// id is assigned on first lookup.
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

    /// Hold only `zones`: a lookup of any other zone answers an empty list.
    pub fn set_zones(&self, zones: &[&str]) {
        self.state.lock().unwrap().only = Some(zones.iter().map(|z| z.to_string()).collect());
    }

    /// Return TXT record contents wrapped in double quotes, as some API versions do.
    pub fn set_quote_content(&self, on: bool) {
        self.state.lock().unwrap().quote_content = on;
    }

    /// Every request seen, as `METHOD path`.
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }

    /// Make each record deletion take `delay` before the record goes and the answer is
    /// sent. Needs a multi-thread runtime.
    pub fn set_delete_delay(&self, delay: std::time::Duration) {
        self.state.lock().unwrap().delete_delay = delay;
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
    if req.method == "DELETE" {
        let delay = state.lock().unwrap().delete_delay;
        if !delay.is_zero() {
            // Hands this thread's other work to the rest of the (multi-thread) runtime.
            tokio::task::block_in_place(|| std::thread::sleep(delay));
        }
    }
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
            if st.only.as_ref().is_some_and(|z| !z.contains(&name)) {
                return ok(serde_json::json!([]));
            }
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

// ---- OCI ----

/// The tenancy the fake instance belongs to.
pub const OCI_TENANCY: &str = "ocid1.tenancy.oc1..aaaafaketenancy0001";

/// A held TXT record: its fqdn and rdata as the fake stores it.
type OciRecord = (String, String);

struct OciState {
    /// Lowercase hex SHA-1 fingerprint parts, uppercase colon form, of the leaf.
    fingerprint: String,
    leaf_der: Vec<u8>,
    inter_der: Vec<u8>,
    /// PKCS#1 `RSAPublicKey` of the instance key.
    instance_public: Vec<u8>,
    /// Issued tokens and the PKCS#1 session public key each is bound to.
    tokens: Vec<(String, Vec<u8>)>,
    token_lifetime: u64,
    /// Answer the next this-many signed DNS requests 401, whatever their token.
    fail_dns: u32,
    records: Vec<OciRecord>,
    quote_rdata: bool,
    echo_auth: bool,
    /// Metadata requests that lacked `Authorization: Bearer Oracle`.
    metadata_unauthorized: u32,
    refuse_federation: bool,
    federations: u32,
    /// When set, only these zones exist (`GET zones/<zone>` answers 404 for another).
    zones: Option<Vec<String>>,
    /// Every request seen, as `METHOD target`.
    log: Vec<String>,
}

/// A fake OCI: instance metadata under `/opc/v2`, the auth service under `/auth` and the DNS
/// API under `/dns`, all on one loopback port. Federation and DNS signatures are verified with
/// the instance's and the session's public keys, from a signing string the fake builds itself.
pub struct FakeOci {
    addr: SocketAddr,
    state: Arc<Mutex<OciState>>,
    task: JoinHandle<()>,
    key_pem: String,
}

/// The `RSAPrivateKey` inside a PKCS#8 `PrivateKeyInfo`: SEQUENCE { INTEGER, SEQUENCE,
/// OCTET STRING <key> }.
fn pkcs8_to_pkcs1(der: &[u8]) -> Vec<u8> {
    fn tlv(b: &[u8]) -> (u8, &[u8], &[u8]) {
        let tag = b[0];
        let (len, at) = if b[1] < 0x80 {
            (b[1] as usize, 2)
        } else {
            let n = (b[1] & 0x7f) as usize;
            let len = b[2..2 + n]
                .iter()
                .fold(0usize, |a, x| (a << 8) | *x as usize);
            (len, 2 + n)
        };
        (tag, &b[at..at + len], &b[at + len..])
    }
    let (_, inner, _) = tlv(der);
    let (_, _, rest) = tlv(inner); // version
    let (_, _, rest) = tlv(rest); // algorithm
    let (tag, key, _) = tlv(rest);
    assert_eq!(tag, 0x04);
    key.to_vec()
}

fn pem(label: &str, der: &[u8]) -> String {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD.encode(der);
    let lines: Vec<&str> = b64
        .as_bytes()
        .chunks(64)
        .map(|c| std::str::from_utf8(c).unwrap())
        .collect();
    format!(
        "-----BEGIN {label}-----\n{}\n-----END {label}-----\n",
        lines.join("\n")
    )
}

/// The PKCS#1 key inside a DER `SubjectPublicKeyInfo`.
fn spki_to_pkcs1(spki: &[u8]) -> Option<Vec<u8>> {
    use x509_parser::prelude::FromDer;
    let (_, info) = x509_parser::x509::SubjectPublicKeyInfo::from_der(spki).ok()?;
    Some(info.subject_public_key.data.to_vec())
}

/// The parts of an OCI `Signature` authorization header.
fn oci_auth_params(auth: &str) -> Option<BTreeMap<String, String>> {
    let rest = auth.strip_prefix("Signature ")?;
    let mut out = BTreeMap::new();
    for part in rest.split(',') {
        let (k, v) = part.split_once('=')?;
        out.insert(
            k.trim().to_string(),
            v.trim().strip_prefix('"')?.strip_suffix('"')?.to_string(),
        );
    }
    Some(out)
}

/// Verify an OCI v1 signature: the signing string is rebuilt here from the request as
/// received. Returns the key id when the signature is good for `public` (PKCS#1), or the
/// reason it is not.
fn oci_verify(
    req: &Req,
    public_for: impl Fn(&str) -> Option<Vec<u8>>,
) -> Result<String, &'static str> {
    use aws_lc_rs::{digest, signature};
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let auth = req.header("authorization").ok_or("no authorization")?;
    let p = oci_auth_params(auth).ok_or("malformed authorization")?;
    if p.get("version").map(String::as_str) != Some("1")
        || p.get("algorithm").map(String::as_str) != Some("rsa-sha256")
    {
        return Err("wrong version or algorithm");
    }
    let names = p.get("headers").ok_or("no headers")?;
    let want = if matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        "date (request-target) host content-length content-type x-content-sha256"
    } else {
        "date (request-target) host"
    };
    if names != want {
        return Err("wrong signed headers");
    }
    let mut lines = Vec::new();
    for name in names.split(' ') {
        if name == "(request-target)" {
            lines.push(format!(
                "(request-target): {} {}",
                req.method.to_ascii_lowercase(),
                req.target
            ));
        } else {
            lines.push(format!(
                "{name}: {}",
                req.header(name).ok_or("missing header")?
            ));
        }
    }
    if matches!(req.method.as_str(), "POST" | "PUT" | "PATCH") {
        let hash = b64.encode(digest::digest(&digest::SHA256, &req.body));
        if req.header("x-content-sha256") != Some(hash.as_str()) {
            return Err("body hash mismatch");
        }
        if req.header("content-length") != Some(req.body.len().to_string().as_str()) {
            return Err("content length mismatch");
        }
    }
    let date = req.header("date").ok_or("no date")?;
    let date = httpdate::parse_http_date(date).map_err(|_| "bad date")?;
    let skew = match std::time::SystemTime::now().duration_since(date) {
        Ok(d) => d,
        Err(e) => e.duration(),
    };
    if skew > std::time::Duration::from_secs(300) {
        return Err("date skew");
    }
    let key_id = p.get("keyId").ok_or("no key id")?;
    let public = public_for(key_id).ok_or("unknown key id")?;
    let sig = b64
        .decode(p.get("signature").ok_or("no signature")?)
        .map_err(|_| "bad signature encoding")?;
    signature::UnparsedPublicKey::new(&signature::RSA_PKCS1_2048_8192_SHA256, &public)
        .verify(lines.join("\n").as_bytes(), &sig)
        .map_err(|_| "bad signature")?;
    Ok(key_id.clone())
}

impl FakeOci {
    pub async fn start(dns: &FakeDns) -> FakeOci {
        use aws_lc_rs::encoding::AsDer;
        use aws_lc_rs::signature::KeyPair as _;
        use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, KeyPair};

        // The instance key is RSA, served in PKCS#1 form like OCI's.
        let rsa = aws_lc_rs::rsa::KeyPair::generate(aws_lc_rs::rsa::KeySize::Rsa2048).unwrap();
        let pkcs8 = rsa.as_der().unwrap();
        let instance_public = rsa.public_key().as_ref().to_vec();
        let leaf_key = KeyPair::try_from(pkcs8.as_ref()).unwrap();

        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        ca_params
            .distinguished_name
            .push(DnType::CommonName, "Fake OCI intermediate");
        let ca = ca_params.self_signed(&ca_key).unwrap();
        let issuer = rcgen::Issuer::new(ca_params, ca_key);
        let mut leaf_params = CertificateParams::new(Vec::new()).unwrap();
        let dn = &mut leaf_params.distinguished_name;
        dn.push(DnType::CommonName, "ocid1.instance.oc1.iad.fakeinstance");
        dn.push(DnType::OrganizationalUnitName, "opc-certtype:instance");
        dn.push(
            DnType::OrganizationalUnitName,
            format!("opc-tenant:{OCI_TENANCY}"),
        );
        let leaf = leaf_params.signed_by(&leaf_key, &issuer).unwrap();

        let fingerprint =
            aws_lc_rs::digest::digest(&aws_lc_rs::digest::SHA1_FOR_LEGACY_USE_ONLY, leaf.der())
                .as_ref()
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(":");

        let state = Arc::new(Mutex::new(OciState {
            fingerprint,
            leaf_der: leaf.der().to_vec(),
            inter_der: ca.der().to_vec(),
            instance_public,
            tokens: Vec::new(),
            token_lifetime: 3600,
            fail_dns: 0,
            records: Vec::new(),
            quote_rdata: true,
            echo_auth: false,
            metadata_unauthorized: 0,
            refuse_federation: false,
            federations: 0,
            zones: None,
            log: Vec::new(),
        }));
        let cert_pem = leaf.pem();
        let key_pem = pem("RSA PRIVATE KEY", &pkcs8_to_pkcs1(pkcs8.as_ref()));
        let inter_pem = ca.pem();
        let (txt, st) = (dns.txt_handle(), state.clone());
        let docs = (cert_pem.clone(), key_pem.clone(), inter_pem.clone());
        let (addr, task) = serve(move |req| oci_handle(&st, &txt, &docs, req)).await;
        FakeOci {
            addr,
            state,
            task,
            key_pem,
        }
    }

    pub fn metadata(&self) -> Url {
        Url::parse(&format!("http://{}/opc/v2", self.addr)).unwrap()
    }

    pub fn auth(&self) -> Url {
        Url::parse(&format!("http://{}/auth", self.addr)).unwrap()
    }

    pub fn dns(&self) -> Url {
        Url::parse(&format!("http://{}/dns", self.addr)).unwrap()
    }

    /// The instance private key PEM the fake serves.
    pub fn instance_key_pem(&self) -> &str {
        &self.key_pem
    }

    /// Lifetime of the tokens issued from now on.
    pub fn set_token_lifetime(&self, secs: u64) {
        self.state.lock().unwrap().token_lifetime = secs;
    }

    /// Answer the next `n` DNS requests 401 whatever their token.
    pub fn fail_next_dns(&self, n: u32) {
        self.state.lock().unwrap().fail_dns = n;
    }

    /// Hold TXT rdata quoted (as OCI does; the default) or bare.
    pub fn set_quote_rdata(&self, on: bool) {
        self.state.lock().unwrap().quote_rdata = on;
    }

    /// Refuse every federation request (after checking it), as for an instance outside any
    /// dynamic group.
    pub fn set_refuse_federation(&self, on: bool) {
        self.state.lock().unwrap().refuse_federation = on;
    }

    /// Answer every refusal with a message echoing the request's `Authorization` header.
    pub fn set_echo_auth(&self, on: bool) {
        self.state.lock().unwrap().echo_auth = on;
    }

    /// Hold only `zones`: `GET zones/<zone>` answers 404 for any other.
    pub fn set_zones(&self, zones: &[&str]) {
        self.state.lock().unwrap().zones = Some(zones.iter().map(|z| z.to_string()).collect());
    }

    /// Put a TXT value at `fqdn` as if someone else made it, and publish it in the DNS too.
    pub fn seed_txt(&self, dns: &FakeDns, fqdn: &str, value: &str) {
        self.state
            .lock()
            .unwrap()
            .records
            .push((fqdn.to_string(), format!("\"{value}\"")));
        dns.add_txt(fqdn, value);
    }

    /// The (fqdn, rdata as held) of every record.
    pub fn records(&self) -> Vec<(String, String)> {
        self.state.lock().unwrap().records.clone()
    }

    /// The tokens issued so far.
    pub fn tokens(&self) -> Vec<String> {
        let st = self.state.lock().unwrap();
        st.tokens.iter().map(|(t, _)| t.clone()).collect()
    }

    pub fn federations(&self) -> u32 {
        self.state.lock().unwrap().federations
    }

    pub fn metadata_unauthorized(&self) -> u32 {
        self.state.lock().unwrap().metadata_unauthorized
    }

    /// Every request seen, as `METHOD target`.
    pub fn requests(&self) -> Vec<String> {
        self.state.lock().unwrap().log.clone()
    }
}

impl Drop for FakeOci {
    fn drop(&mut self) {
        self.task.abort();
    }
}

fn oci_error(status: u16, code: &str, message: &str) -> Resp {
    Resp::json(
        status,
        serde_json::json!({"code": code, "message": message}),
    )
}

fn oci_handle(
    state: &Mutex<OciState>,
    dns: &TxtHandle,
    docs: &(String, String, String),
    req: Req,
) -> Resp {
    use base64::Engine;
    let b64 = base64::engine::general_purpose::STANDARD;
    let mut st = state.lock().unwrap();
    st.log.push(format!("{} {}", req.method, req.target));
    let url = req.url();
    let auth = req.header("authorization").unwrap_or_default().to_string();
    let deny = |st: &OciState, status: u16, code: &str, why: &str| {
        let msg = if st.echo_auth {
            format!("{why}; request had Authorization: {auth}")
        } else {
            why.to_string()
        };
        oci_error(status, code, &msg)
    };

    if let Some(doc) = url.path().strip_prefix("/opc/v2/") {
        if auth != "Bearer Oracle" {
            st.metadata_unauthorized += 1;
            return oci_error(401, "NotAuthorized", "missing metadata header");
        }
        let text = match doc {
            "instance/region" => "us-ashburn-1".to_string(),
            "instance/canonicalRegionName" => "us-ashburn-1".to_string(),
            "identity/cert.pem" => docs.0.clone(),
            "identity/key.pem" => docs.1.clone(),
            "identity/intermediate.pem" => docs.2.clone(),
            _ => return oci_error(404, "NotFound", "no such document"),
        };
        return Resp {
            status: 200,
            content_type: "text/plain",
            body: text,
        };
    }

    if req.method == "POST" && url.path() == "/auth/v1/x509" {
        let want_id = format!("{OCI_TENANCY}/fed-x509/{}", st.fingerprint);
        let instance = st.instance_public.clone();
        if let Err(why) = oci_verify(&req, |id| (id == want_id).then(|| instance.clone())) {
            return deny(&st, 401, "NotAuthenticated", why);
        }
        if st.refuse_federation {
            return deny(&st, 401, "NotAuthenticated", "refused");
        }
        let Ok(body) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
            return deny(&st, 400, "InvalidParameter", "bad body");
        };
        if body["certificate"] != b64.encode(&st.leaf_der)
            || body["intermediateCertificates"] != serde_json::json!([b64.encode(&st.inter_der)])
        {
            return deny(&st, 401, "NotAuthenticated", "certificate mismatch");
        }
        let Some(session) = body["publicKey"]
            .as_str()
            .and_then(|k| b64.decode(k).ok())
            .and_then(|k| spki_to_pkcs1(&k))
        else {
            return deny(&st, 400, "InvalidParameter", "bad public key");
        };
        st.federations += 1;
        let exp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs()
            + st.token_lifetime;
        let url_b64 = base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let token = format!(
            "{}.{}.{}",
            url_b64.encode(br#"{"alg":"RS256","typ":"JWT"}"#),
            url_b64.encode(
                serde_json::json!({"exp": exp, "jti": format!("fake-jti-{}", st.federations)})
                    .to_string()
            ),
            url_b64.encode(format!("fake-token-signature-{}", st.federations)),
        );
        st.tokens.push((token.clone(), session));
        return Resp::json(200, serde_json::json!({ "token": token }));
    }

    let Some(rest) = url.path().strip_prefix("/dns/20180115/zones/") else {
        return oci_error(404, "NotFound", "no route");
    };
    let tokens = st.tokens.clone();
    let verified = oci_verify(&req, |id| {
        let token = id.strip_prefix("ST$")?;
        tokens
            .iter()
            .find(|(t, _)| t == token)
            .map(|(_, k)| k.clone())
    });
    if let Err(why) = verified {
        return deny(&st, 401, "NotAuthenticated", why);
    }
    if st.fail_dns > 0 {
        st.fail_dns -= 1;
        return deny(&st, 401, "NotAuthenticated", "token expired");
    }
    let segs: Vec<String> = rest.split('/').map(percent_decode).collect();
    if let [zone] = segs.as_slice() {
        if req.method != "GET" {
            return oci_error(405, "MethodNotAllowed", "method");
        }
        if st.zones.as_ref().is_some_and(|z| !z.contains(zone)) {
            return oci_error(404, "NotAuthorizedOrNotFound", "zone not found");
        }
        return Resp::json(
            200,
            serde_json::json!({"name": zone, "zoneType": "PRIMARY"}),
        );
    }
    let [_zone, records, fqdn] = segs.as_slice() else {
        return oci_error(404, "NotFound", "no route");
    };
    if records != "records" {
        return oci_error(404, "NotFound", "no route");
    }
    let quote = st.quote_rdata;
    match req.method.as_str() {
        "GET" => {
            let items: Vec<_> = st
                .records
                .iter()
                .filter(|(n, _)| n == fqdn)
                .enumerate()
                .map(|(i, (n, r))| {
                    serde_json::json!({"domain": n, "rdata": r, "rtype": "TXT", "ttl": 60, "recordHash": format!("h{i}")})
                })
                .collect();
            Resp::json(200, serde_json::json!({ "items": items }))
        }
        "PATCH" => {
            let Ok(body) = serde_json::from_slice::<serde_json::Value>(&req.body) else {
                return oci_error(400, "InvalidParameter", "bad body");
            };
            for item in body["items"].as_array().into_iter().flatten() {
                let (Some(op), Some(domain), Some(rdata)) = (
                    item["operation"].as_str(),
                    item["domain"].as_str(),
                    item["rdata"].as_str(),
                ) else {
                    return oci_error(400, "InvalidParameter", "bad item");
                };
                if domain != fqdn || item["rtype"] != "TXT" {
                    return oci_error(400, "InvalidParameter", "domain or rtype");
                }
                let bare = rdata.trim_matches('"').to_string();
                match op {
                    "ADD" => {
                        if item["ttl"] != 60 {
                            return oci_error(400, "InvalidParameter", "ttl");
                        }
                        let held = if quote {
                            format!("\"{bare}\"")
                        } else {
                            bare.clone()
                        };
                        st.records.push((fqdn.clone(), held));
                        dns.add_txt(fqdn, &bare);
                    }
                    "REMOVE" => {
                        // Strict: the rdata must be exactly as held.
                        let Some(at) = st.records.iter().position(|(n, r)| n == fqdn && r == rdata)
                        else {
                            return oci_error(400, "InvalidParameter", "no such record");
                        };
                        st.records.remove(at);
                        if !st
                            .records
                            .iter()
                            .any(|(n, r)| n == fqdn && r.trim_matches('"') == bare)
                        {
                            dns.remove_txt(fqdn, &bare);
                        }
                    }
                    _ => return oci_error(400, "InvalidParameter", "operation"),
                }
            }
            Resp::json(200, serde_json::json!({"items": []}))
        }
        _ => oci_error(405, "MethodNotAllowed", "method"),
    }
}

fn percent_decode(s: &str) -> String {
    url::form_urlencoded::parse(format!("x={}", s.replace('+', "%2B")).as_bytes())
        .next()
        .map(|(_, v)| v.into_owned())
        .unwrap_or_default()
}
