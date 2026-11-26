use super::{DnsError, NameServer, Zone};
use hickory_proto::op::{Message, MessageType, OpCode, Query, ResponseCode};
use hickory_proto::rr::{Name, RData, RecordType};
use std::collections::HashMap;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::task::JoinHandle;
use tokio::time::timeout;

const ZONE_TTL: Duration = Duration::from_secs(3600);
const QUERY_TIMEOUT: Duration = Duration::from_secs(3);
const RETRIES: usize = 2;
const MAX_CNAMES: usize = 8;

type ZoneCache = Arc<Mutex<HashMap<String, (Instant, Zone)>>>;

/// A small DNS client: recursive lookups for zone discovery, authoritative lookups (recursion off,
/// `aa` required) against a zone's own nameservers.
#[derive(Clone)]
pub struct Resolver {
    recursive: Arc<[SocketAddr]>,
    nameserver_port: u16,
    query_timeout: Duration,
    cache: ZoneCache,
}

impl Resolver {
    pub fn new(recursive: Vec<SocketAddr>, nameserver_port: u16) -> Resolver {
        Resolver {
            recursive: recursive.into(),
            nameserver_port,
            query_timeout: QUERY_TIMEOUT,
            cache: ZoneCache::default(),
        }
    }

    /// The resolvers named in `/etc/resolv.conf`, on port 53.
    pub fn from_system(nameserver_port: u16) -> io::Result<Resolver> {
        let text = std::fs::read_to_string("/etc/resolv.conf")?;
        Resolver::from_resolv_conf(&text, nameserver_port)
    }

    /// The resolvers from the text of a `resolv.conf`, on port 53.
    pub fn from_resolv_conf(text: &str, nameserver_port: u16) -> io::Result<Resolver> {
        let servers = parse_resolv_conf(text);
        if servers.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "resolv.conf names no nameserver",
            ));
        }
        Ok(Resolver::new(servers, nameserver_port))
    }

    /// The recursive resolvers in use.
    pub fn recursive(&self) -> &[SocketAddr] {
        &self.recursive
    }

    /// A shorter per-query timeout, for tests.
    pub fn with_query_timeout(mut self, query_timeout: Duration) -> Resolver {
        self.query_timeout = query_timeout;
        self
    }

    /// The zone `name` belongs to: the first name from `name` toward the root with NS records.
    pub async fn zone_of(&self, name: &str) -> Result<Zone, DnsError> {
        let name = normalize(name);
        if let Some((at, zone)) = self.cache.lock().expect("zone cache").get(&name)
            && at.elapsed() < ZONE_TTL
        {
            return Ok(zone.clone());
        }
        let mut candidate = name.as_str();
        loop {
            let hosts = self.recursive_ns(candidate).await?;
            if !hosts.is_empty() {
                let mut nameservers = Vec::new();
                for host in hosts {
                    let addrs = self.recursive_addrs(&host).await?;
                    nameservers.push(NameServer { host, addrs });
                }
                let zone = Zone {
                    name: candidate.to_string(),
                    nameservers,
                };
                // Every name walked past has no NS records, so it is in the same zone: a
                // later lookup of `<base>` after `_acme-challenge.<base>` (the address check
                // after DNS-01's provider lookup) is answered from the cache.
                let now = Instant::now();
                let mut cache = self.cache.lock().expect("zone cache");
                let mut walked = name.as_str();
                loop {
                    cache.insert(walked.to_string(), (now, zone.clone()));
                    if walked == candidate {
                        break;
                    }
                    match walked.split_once('.') {
                        Some((_, parent)) => walked = parent,
                        None => break,
                    }
                }
                return Ok(zone);
            }
            match candidate.split_once('.') {
                Some((_, parent)) if !parent.is_empty() => candidate = parent,
                _ => return Err(DnsError::NoZone),
            }
        }
    }

    /// The TXT values at `name` on every nameserver host of `zone`, one entry per host. A host
    /// reports `Ok` when any of its addresses gave an authoritative answer.
    pub async fn authoritative_txt(
        &self,
        zone: &Zone,
        name: &str,
    ) -> Vec<(String, Result<Vec<String>, DnsError>)> {
        let name = normalize(name);
        let mut handles = Vec::new();
        let mut hosts = Vec::new();
        for ns in &zone.nameservers {
            let this = self.clone();
            let ns = ns.clone();
            let name = name.clone();
            let host = ns.host.clone();
            handles.push(tokio::spawn(async move {
                let mut values = None;
                let mut error = DnsError::NoAddress;
                for addr in &ns.addrs {
                    let server = SocketAddr::new(*addr, this.nameserver_port);
                    match this.authoritative(server, &name, RecordType::TXT).await {
                        Ok(msg) => {
                            let found = values.get_or_insert_with(Vec::new);
                            found.extend(txt_values(&msg, &name));
                        }
                        Err(e) => error = e,
                    }
                }
                values.ok_or(error)
            }));
            hosts.push(host);
        }
        join_per_host(hosts, handles).await
    }

    /// A and AAAA of `name` from its zone's nameservers, following CNAMEs (at most 8) across
    /// zones. A name with no address gives an empty list.
    pub async fn authoritative_addrs(&self, name: &str) -> Result<Vec<IpAddr>, DnsError> {
        let mut current = normalize(name);
        let mut hops = 0;
        loop {
            let zone = self.zone_of(&current).await?;
            let answers = self.address_answers(&zone, &current).await?;
            let mut at = current.clone();
            // A server may chase the chain itself within the answer.
            while let Some(next) = cname_of(&answers, &at) {
                hops += 1;
                if hops > MAX_CNAMES {
                    return Err(DnsError::CnameChain);
                }
                at = next;
            }
            let addrs = address_records(&answers, &at);
            if !addrs.is_empty() || at == current {
                return Ok(addrs);
            }
            current = at;
        }
    }

    /// The A and AAAA answers for `name` from the first nameserver that answers both.
    async fn address_answers(
        &self,
        zone: &Zone,
        name: &str,
    ) -> Result<Vec<(String, RData)>, DnsError> {
        let mut error = DnsError::NoAddress;
        for ns in &zone.nameservers {
            for addr in &ns.addrs {
                let server = SocketAddr::new(*addr, self.nameserver_port);
                let a = self.authoritative(server, name, RecordType::A).await;
                let aaaa = self.authoritative(server, name, RecordType::AAAA).await;
                match (a, aaaa) {
                    (Ok(a), Ok(aaaa)) => {
                        return Ok(records_of(&[a, aaaa]));
                    }
                    (Err(e), _) | (_, Err(e)) => error = e,
                }
            }
        }
        Err(error)
    }

    async fn authoritative(
        &self,
        server: SocketAddr,
        name: &str,
        qtype: RecordType,
    ) -> Result<Message, DnsError> {
        let msg = self.query(server, name, qtype, false).await?;
        if !msg.authoritative {
            return Err(DnsError::NotAuthoritative {
                qtype: type_name(qtype),
            });
        }
        Ok(msg)
    }

    /// NS hosts at exactly `name`, asked of the recursive resolvers in turn.
    async fn recursive_ns(&self, name: &str) -> Result<Vec<String>, DnsError> {
        let msg = self.recursive_query(name, RecordType::NS).await?;
        let mut hosts = Vec::new();
        for (owner, data) in records_of(&[msg]) {
            if let RData::NS(ns) = data
                && owner == name
            {
                let host = normalize(&ns.0.to_ascii());
                if !hosts.contains(&host) {
                    hosts.push(host);
                }
            }
        }
        Ok(hosts)
    }

    async fn recursive_addrs(&self, host: &str) -> Result<Vec<IpAddr>, DnsError> {
        let mut addrs = Vec::new();
        for qtype in [RecordType::A, RecordType::AAAA] {
            let msg = self.recursive_query(host, qtype).await?;
            addrs.extend(address_records(&records_of(&[msg]), host));
        }
        Ok(addrs)
    }

    async fn recursive_query(&self, name: &str, qtype: RecordType) -> Result<Message, DnsError> {
        let mut error = DnsError::Timeout {
            qtype: type_name(qtype),
        };
        for server in self.recursive.iter() {
            match self.query(*server, name, qtype, true).await {
                Ok(msg) => return Ok(msg),
                Err(e) => error = e,
            }
        }
        Err(error)
    }

    /// One question with retries: UDP, then TCP when the answer is truncated. NOERROR and
    /// NXDOMAIN come back as messages; any other response code is an error.
    async fn query(
        &self,
        server: SocketAddr,
        name: &str,
        qtype: RecordType,
        recurse: bool,
    ) -> Result<Message, DnsError> {
        let tname = type_name(qtype);
        let fqdn = Name::from_ascii(format!("{name}."))
            .map_err(|_| DnsError::Malformed { qtype: tname })?;
        let mut last = DnsError::Timeout { qtype: tname };
        for _ in 0..=RETRIES {
            let id = random_id().map_err(|kind| DnsError::Io { qtype: tname, kind })?;
            let mut request = Message::new(id, MessageType::Query, OpCode::Query);
            request.metadata.recursion_desired = recurse;
            request.add_query(Query::query(fqdn.clone(), qtype));
            let bytes = request
                .to_vec()
                .map_err(|_| DnsError::Malformed { qtype: tname })?;
            let attempt = timeout(self.query_timeout, async {
                let reply = udp_exchange(server, &bytes, &request).await?;
                if reply.truncation {
                    tcp_exchange(server, &bytes, &request).await
                } else {
                    Ok(reply)
                }
            })
            .await;
            match attempt {
                Err(_) => last = DnsError::Timeout { qtype: tname },
                Ok(Err(kind)) => last = DnsError::Io { qtype: tname, kind },
                Ok(Ok(reply)) => {
                    return match reply.response_code {
                        ResponseCode::NoError | ResponseCode::NXDomain => Ok(reply),
                        other => Err(DnsError::Rcode {
                            qtype: tname,
                            rcode: other.to_string(),
                        }),
                    };
                }
            }
        }
        Err(last)
    }
}

/// Send over UDP and wait for the matching answer. Anything else that arrives from the server
/// (a wrong ID, a wrong question, garbage) is dropped; the caller's timeout ends the wait.
async fn udp_exchange(
    server: SocketAddr,
    bytes: &[u8],
    request: &Message,
) -> Result<Message, io::ErrorKind> {
    let bind: SocketAddr = if server.is_ipv4() {
        ([0, 0, 0, 0], 0).into()
    } else {
        ([0u16; 8], 0).into()
    };
    let socket = UdpSocket::bind(bind).await.map_err(|e| e.kind())?;
    socket.connect(server).await.map_err(|e| e.kind())?;
    socket.send(bytes).await.map_err(|e| e.kind())?;
    let mut buf = vec![0u8; 4096];
    loop {
        let n = socket.recv(&mut buf).await.map_err(|e| e.kind())?;
        if let Ok(reply) = Message::from_vec(&buf[..n])
            && matches_request(&reply, request)
        {
            return Ok(reply);
        }
    }
}

async fn tcp_exchange(
    server: SocketAddr,
    bytes: &[u8],
    request: &Message,
) -> Result<Message, io::ErrorKind> {
    let len = u16::try_from(bytes.len()).map_err(|_| io::ErrorKind::InvalidInput)?;
    let mut stream = TcpStream::connect(server).await.map_err(|e| e.kind())?;
    let mut framed = len.to_be_bytes().to_vec();
    framed.extend_from_slice(bytes);
    stream.write_all(&framed).await.map_err(|e| e.kind())?;
    let mut prefix = [0u8; 2];
    stream.read_exact(&mut prefix).await.map_err(|e| e.kind())?;
    let mut buf = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
    stream.read_exact(&mut buf).await.map_err(|e| e.kind())?;
    match Message::from_vec(&buf) {
        Ok(reply) if matches_request(&reply, request) => Ok(reply),
        _ => Err(io::ErrorKind::InvalidData),
    }
}

/// A reply answers `request` only when it is a response with the same ID and the same question.
fn matches_request(reply: &Message, request: &Message) -> bool {
    reply.message_type == MessageType::Response
        && reply.id == request.id
        && reply.queries.len() == 1
        && request.queries.len() == 1
        && reply.queries[0].query_type() == request.queries[0].query_type()
        && reply.queries[0].query_class() == request.queries[0].query_class()
        && normalize(&reply.queries[0].name().to_ascii())
            == normalize(&request.queries[0].name().to_ascii())
}

fn random_id() -> Result<u16, io::ErrorKind> {
    let mut id = [0u8; 2];
    aws_lc_rs::rand::fill(&mut id).map_err(|_| io::ErrorKind::Other)?;
    Ok(u16::from_be_bytes(id))
}

fn normalize(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

fn type_name(qtype: RecordType) -> &'static str {
    match qtype {
        RecordType::A => "A",
        RecordType::AAAA => "AAAA",
        RecordType::NS => "NS",
        RecordType::TXT => "TXT",
        RecordType::CNAME => "CNAME",
        _ => "other",
    }
}

/// Every record in the answer section as (lowercase owner, data).
fn records_of(msgs: &[Message]) -> Vec<(String, RData)> {
    msgs.iter()
        .flat_map(|m| m.answers.iter())
        .map(|r| (normalize(&r.name.to_ascii()), r.data.clone()))
        .collect()
}

fn address_records(records: &[(String, RData)], owner: &str) -> Vec<IpAddr> {
    records
        .iter()
        .filter(|(name, _)| name == owner)
        .filter_map(|(_, data)| match data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .collect()
}

fn cname_of(records: &[(String, RData)], owner: &str) -> Option<String> {
    records.iter().find_map(|(name, data)| match data {
        RData::CNAME(target) if name == owner => Some(normalize(&target.0.to_ascii())),
        _ => None,
    })
}

fn txt_values(msg: &Message, owner: &str) -> Vec<String> {
    records_of(std::slice::from_ref(msg))
        .into_iter()
        .filter(|(name, _)| name == owner)
        .filter_map(|(_, data)| match data {
            RData::TXT(txt) => Some(
                txt.txt_data
                    .iter()
                    .map(|part| String::from_utf8_lossy(part).into_owned())
                    .collect::<String>(),
            ),
            _ => None,
        })
        .collect()
}

/// The `nameserver` addresses of a `resolv.conf`, each on port 53. Comments, other keywords and
/// scoped link-local addresses are skipped.
fn parse_resolv_conf(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| {
            let line = line.split(['#', ';']).next().unwrap_or("");
            let mut words = line.split_whitespace();
            if words.next()? != "nameserver" {
                return None;
            }
            let ip: IpAddr = words.next()?.parse().ok()?;
            Some(SocketAddr::new(ip, 53))
        })
        .collect()
}

/// One entry per host, in order. A task that panicked or was cancelled still gets its entry, as
/// an error, so a caller checking "every host serves the value" can never skip a host.
async fn join_per_host(
    hosts: Vec<String>,
    handles: Vec<JoinHandle<Result<Vec<String>, DnsError>>>,
) -> Vec<(String, Result<Vec<String>, DnsError>)> {
    let mut out = Vec::with_capacity(hosts.len());
    for (host, handle) in hosts.into_iter().zip(handles) {
        let result = handle.await.unwrap_or(Err(DnsError::Io {
            qtype: "TXT",
            kind: io::ErrorKind::Other,
        }));
        out.push((host, result));
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    // Regression that fails it: dropping a host whose task failed to join, which would let an
    // "all nameservers serve the value" check pass without that host.
    #[tokio::test]
    async fn failed_task_still_gets_an_entry() {
        let hosts = vec!["ns1".to_string(), "ns2".to_string(), "ns3".to_string()];
        let handles = vec![
            tokio::spawn(async { Ok(vec!["v".to_string()]) }),
            tokio::spawn(async { panic!("task failure") }),
            tokio::spawn(async { Err(DnsError::NoAddress) }),
        ];
        let out = join_per_host(hosts, handles).await;
        assert_eq!(out.len(), 3);
        assert_eq!(out[0], ("ns1".to_string(), Ok(vec!["v".to_string()])));
        assert!(out[1].0 == "ns2" && out[1].1.is_err());
        assert_eq!(out[2], ("ns3".to_string(), Err(DnsError::NoAddress)));
    }
}
