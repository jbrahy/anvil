//! An in-process DNS server for tests: authoritative and recursive on loopback UDP and TCP.
//!
//! One shared table answers NS, A, AAAA, TXT and CNAME. A query with recursion desired is the
//! recursive role (no `aa`); a query without it is the authoritative role and gets `aa`.
//!
//! Every nameserver host in a test is queried on the same port, so the fake tells hosts apart by
//! the loopback address a query arrives on: each nameserver host added with `add_nameserver` gets
//! its own address. 127.0.0.1 and ::1 bind everywhere; 127.0.0.2 and up bind on Linux only (macOS
//! refuses them), so a test portable to macOS uses at most two hosts.

use hickory_proto::op::{Message, OpCode, Query, ResponseCode};
use hickory_proto::rr::rdata::{A, AAAA, CNAME, NS, SOA, TXT};
use hickory_proto::rr::{Name, RData, Record, RecordType};
use std::collections::{BTreeMap, HashMap};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::task::JoinHandle;

/// One query the server saw.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Seen {
    /// The nameserver host the query arrived as, when its address belongs to one.
    pub host: Option<String>,
    pub name: String,
    pub qtype: RecordType,
    pub recursion_desired: bool,
    pub tcp: bool,
    /// When the query arrived.
    pub at: Instant,
}

#[derive(Default)]
struct Table {
    ns: BTreeMap<String, Vec<String>>,
    addrs: BTreeMap<String, Vec<IpAddr>>,
    cnames: BTreeMap<String, String>,
    txt: BTreeMap<String, Vec<(String, Instant)>>,
    host_by_ip: HashMap<IpAddr, String>,
    txt_lag: HashMap<String, Duration>,
    delay: HashMap<String, Duration>,
    no_aa: bool,
    truncate_udp: bool,
    spoof: bool,
    seen: Vec<Seen>,
}

struct Shared {
    table: Mutex<Table>,
    tasks: Mutex<Vec<JoinHandle<()>>>,
    port: u16,
}

pub struct FakeDns {
    shared: Arc<Shared>,
}

fn norm(name: &str) -> String {
    name.trim_end_matches('.').to_ascii_lowercase()
}

impl FakeDns {
    /// Start on 127.0.0.1 with a free port, UDP and TCP on the same number.
    pub async fn start() -> FakeDns {
        let (udp, tcp) = bind_any_port(IpAddr::V4(Ipv4Addr::LOCALHOST)).await;
        let port = udp.local_addr().unwrap().port();
        let shared = Arc::new(Shared {
            table: Mutex::new(Table::default()),
            tasks: Mutex::new(Vec::new()),
            port,
        });
        shared.serve(udp, tcp);
        FakeDns { shared }
    }

    /// Where a resolver or `nameserver_port` points: 127.0.0.1 and the shared port.
    pub fn addr(&self) -> SocketAddr {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), self.shared.port)
    }

    pub fn port(&self) -> u16 {
        self.shared.port
    }

    fn table(&self) -> std::sync::MutexGuard<'_, Table> {
        self.shared.table.lock().unwrap()
    }

    /// Declare NS records at `zone` without giving the hosts addresses.
    pub fn set_ns(&self, zone: &str, hosts: &[&str]) {
        self.table()
            .ns
            .insert(norm(zone), hosts.iter().map(|h| norm(h)).collect());
    }

    /// Add `host` as a nameserver of `zone` on an address of its own, and publish its A or AAAA.
    /// Returns that address. Panics when no loopback address is left to bind.
    pub async fn add_nameserver(&self, zone: &str, host: &str) -> IpAddr {
        let host = norm(host);
        let existing = {
            let t = self.table();
            t.host_by_ip
                .iter()
                .find(|(_, h)| **h == host)
                .map(|(ip, _)| *ip)
        };
        let ip = match existing {
            Some(ip) => ip,
            None => self.bind_host(&host).await,
        };
        let mut t = self.table();
        let hosts = t.ns.entry(norm(zone)).or_default();
        if !hosts.contains(&host) {
            hosts.push(host.clone());
        }
        let addrs = t.addrs.entry(host).or_default();
        if !addrs.contains(&ip) {
            addrs.push(ip);
        }
        ip
    }

    async fn bind_host(&self, host: &str) -> IpAddr {
        let port = self.shared.port;
        let mut candidates: Vec<IpAddr> =
            vec![Ipv4Addr::LOCALHOST.into(), Ipv6Addr::LOCALHOST.into()];
        candidates.extend((2..=9).map(|n| IpAddr::V4(Ipv4Addr::new(127, 0, 0, n))));
        for ip in candidates {
            if self.table().host_by_ip.contains_key(&ip) {
                continue;
            }
            if ip == IpAddr::V4(Ipv4Addr::LOCALHOST) {
                // Already listening from `start`.
                self.table().host_by_ip.insert(ip, host.to_string());
                return ip;
            }
            let Ok(udp) = UdpSocket::bind((ip, port)).await else {
                continue;
            };
            let Ok(tcp) = TcpListener::bind((ip, port)).await else {
                continue;
            };
            self.table().host_by_ip.insert(ip, host.to_string());
            self.shared.serve(udp, tcp);
            return ip;
        }
        panic!("no free loopback address for nameserver host {host}");
    }

    /// Set the A or AAAA records at `name`.
    pub fn set_addrs(&self, name: &str, addrs: &[IpAddr]) {
        self.table().addrs.insert(norm(name), addrs.to_vec());
    }

    pub fn set_cname(&self, name: &str, target: &str) {
        self.table().cnames.insert(norm(name), norm(target));
    }

    pub fn add_txt(&self, name: &str, value: &str) {
        let mut t = self.table();
        let values = t.txt.entry(norm(name)).or_default();
        if !values.iter().any(|(v, _)| v == value) {
            values.push((value.to_string(), Instant::now()));
        }
    }

    /// A handle that adds and removes TXT values, for a fake provider API to hold.
    pub fn txt_handle(&self) -> TxtHandle {
        TxtHandle {
            shared: self.shared.clone(),
        }
    }

    pub fn remove_txt(&self, name: &str, value: &str) {
        if let Some(values) = self.table().txt.get_mut(&norm(name)) {
            values.retain(|(v, _)| v != value);
        }
    }

    pub fn txt_values(&self, name: &str) -> Vec<String> {
        self.table()
            .txt
            .get(&norm(name))
            .map(|v| v.iter().map(|(v, _)| v.clone()).collect())
            .unwrap_or_default()
    }

    /// Hide each TXT value on `host` until `lag` after it was added. `Duration::MAX` hides every
    /// value on that host until the lag is changed. Simulates slow propagation.
    pub fn set_txt_lag(&self, host: &str, lag: Duration) {
        self.table().txt_lag.insert(norm(host), lag);
    }

    /// Hold every answer from `host` for `delay` before sending it.
    pub fn set_response_delay(&self, host: &str, delay: Duration) {
        self.table().delay.insert(norm(host), delay);
    }

    /// When false, authoritative answers carry no `aa` flag.
    pub fn set_aa(&self, aa: bool) {
        self.table().no_aa = !aa;
    }

    /// When true, UDP answers are empty with the TC flag; TCP answers are complete.
    pub fn set_truncate_udp(&self, on: bool) {
        self.table().truncate_udp = on;
    }

    /// When true, each UDP answer is preceded by two forged ones: one with another ID and one with
    /// the right ID but another question. Both carry a bogus TXT.
    pub fn set_spoof(&self, on: bool) {
        self.table().spoof = on;
    }

    /// Every query seen so far.
    pub fn seen(&self) -> Vec<Seen> {
        self.table().seen.clone()
    }
}

/// A handle on a `FakeDns`'s TXT records for the fake provider APIs. Answers stop when the
/// `FakeDns` is dropped.
#[derive(Clone)]
pub struct TxtHandle {
    shared: Arc<Shared>,
}

impl TxtHandle {
    pub fn add_txt(&self, name: &str, value: &str) {
        let mut t = self.shared.table.lock().unwrap();
        let values = t.txt.entry(norm(name)).or_default();
        if !values.iter().any(|(v, _)| v == value) {
            values.push((value.to_string(), Instant::now()));
        }
    }

    pub fn remove_txt(&self, name: &str, value: &str) {
        if let Some(values) = self.shared.table.lock().unwrap().txt.get_mut(&norm(name)) {
            values.retain(|(v, _)| v != value);
        }
    }
}

impl Drop for FakeDns {
    fn drop(&mut self) {
        for task in self.shared.tasks.lock().unwrap().drain(..) {
            task.abort();
        }
    }
}

async fn bind_any_port(ip: IpAddr) -> (UdpSocket, TcpListener) {
    for _ in 0..50 {
        let udp = UdpSocket::bind((ip, 0)).await.unwrap();
        let port = udp.local_addr().unwrap().port();
        if let Ok(tcp) = TcpListener::bind((ip, port)).await {
            return (udp, tcp);
        }
    }
    panic!("no port free for both UDP and TCP");
}

impl Shared {
    fn serve(self: &Arc<Self>, udp: UdpSocket, tcp: TcpListener) {
        let local = udp.local_addr().unwrap().ip();
        let me = self.clone();
        let udp_task = tokio::spawn(async move {
            let udp = Arc::new(udp);
            let mut buf = vec![0u8; 4096];
            while let Ok((n, peer)) = udp.recv_from(&mut buf).await {
                let Ok(req) = Message::from_vec(&buf[..n]) else {
                    continue;
                };
                let me = me.clone();
                let udp = udp.clone();
                tokio::spawn(async move {
                    let (spoofs, reply, delay) = me.handle(&req, local, false);
                    for spoof in spoofs {
                        let _ = udp.send_to(&spoof.to_vec().unwrap(), peer).await;
                    }
                    if let Some(reply) = reply {
                        tokio::time::sleep(delay).await;
                        let _ = udp.send_to(&reply.to_vec().unwrap(), peer).await;
                    }
                });
            }
        });
        let me = self.clone();
        let tcp_task = tokio::spawn(async move {
            while let Ok((mut stream, _)) = tcp.accept().await {
                let me = me.clone();
                tokio::spawn(async move {
                    loop {
                        let mut prefix = [0u8; 2];
                        if stream.read_exact(&mut prefix).await.is_err() {
                            return;
                        }
                        let mut buf = vec![0u8; usize::from(u16::from_be_bytes(prefix))];
                        if stream.read_exact(&mut buf).await.is_err() {
                            return;
                        }
                        let Ok(req) = Message::from_vec(&buf) else {
                            return;
                        };
                        let (_, reply, delay) = me.handle(&req, local, true);
                        let Some(reply) = reply else { return };
                        tokio::time::sleep(delay).await;
                        let bytes = reply.to_vec().unwrap();
                        let mut framed = (bytes.len() as u16).to_be_bytes().to_vec();
                        framed.extend_from_slice(&bytes);
                        if stream.write_all(&framed).await.is_err() {
                            return;
                        }
                    }
                });
            }
        });
        let mut tasks = self.tasks.lock().unwrap();
        tasks.push(udp_task);
        tasks.push(tcp_task);
    }

    /// Forged answers to send first, the real answer, and how long to hold the real one.
    fn handle(
        &self,
        req: &Message,
        local: IpAddr,
        tcp: bool,
    ) -> (Vec<Message>, Option<Message>, Duration) {
        let mut t = self.table.lock().unwrap();
        let Some(query) = req.queries.first() else {
            return (vec![], None, Duration::ZERO);
        };
        let name = norm(&query.name().to_ascii());
        let qtype = query.query_type();
        let rd = req.recursion_desired;
        let host = t.host_by_ip.get(&local).cloned();
        t.seen.push(Seen {
            host: host.clone(),
            name: name.clone(),
            qtype,
            recursion_desired: rd,
            tcp,
            at: Instant::now(),
        });

        let mut reply = Message::response(req.id, OpCode::Query);
        reply.add_query(query.clone());
        reply.metadata.recursion_desired = rd;
        let delay = host
            .as_ref()
            .and_then(|h| t.delay.get(h))
            .copied()
            .unwrap_or_default();

        if !rd && host.is_none() {
            reply.metadata.response_code = ResponseCode::Refused;
            return (vec![], Some(reply), delay);
        }
        let zone = t.zone_for(&name, if rd { None } else { host.as_deref() });
        if zone.is_none() {
            reply.metadata.response_code = if rd {
                ResponseCode::NXDomain
            } else {
                ResponseCode::Refused
            };
            reply.metadata.recursion_available = rd;
            return (vec![], Some(reply), delay);
        }
        let zone = zone.unwrap();
        if rd {
            reply.metadata.recursion_available = true;
        } else {
            reply.metadata.authoritative = !t.no_aa;
        }

        let answers = t.answers(&name, qtype, if rd { None } else { host.as_deref() });
        let exists = !answers.is_empty() || t.name_exists(&name);
        if answers.is_empty() {
            if !exists {
                reply.metadata.response_code = ResponseCode::NXDomain;
            }
            reply.add_authority(soa(&zone));
        }
        let spoofs = if t.spoof && !tcp {
            let mut wrong_id = reply.clone();
            wrong_id.metadata.id = req.id.wrapping_add(1);
            wrong_id.add_answer(bogus_txt(&name));
            let mut wrong_question = Message::response(req.id, OpCode::Query);
            wrong_question.metadata.authoritative = true;
            wrong_question.add_query(Query::query(
                Name::from_ascii("other.invalid.").unwrap(),
                qtype,
            ));
            wrong_question.add_answer(bogus_txt("other.invalid"));
            vec![wrong_id, wrong_question]
        } else {
            vec![]
        };
        if t.truncate_udp && !tcp {
            reply.metadata.truncation = true;
        } else {
            reply.add_answers(answers);
        }
        (spoofs, Some(reply), delay)
    }
}

fn txt_data(value: &str) -> RData {
    RData::TXT(TXT::try_new(std::iter::once(value.as_bytes().to_vec())).unwrap())
}

fn bogus_txt(name: &str) -> Record {
    Record::from_rdata(
        Name::from_ascii(format!("{name}.")).unwrap(),
        60,
        txt_data("spoofed"),
    )
}

fn soa(zone: &str) -> Record {
    let apex = Name::from_ascii(format!("{zone}.")).unwrap();
    Record::from_rdata(
        apex.clone(),
        60,
        RData::SOA(SOA::new(apex.clone(), apex, 1, 3600, 600, 86400, 60)),
    )
}

impl Table {
    /// The zone `name` lies in: the longest zone apex that is a suffix of it. For an
    /// authoritative query, only zones the answering host serves count.
    fn zone_for(&self, name: &str, host: Option<&str>) -> Option<String> {
        self.ns
            .iter()
            .filter(|(zone, hosts)| {
                (name == zone.as_str() || name.ends_with(&format!(".{zone}")))
                    && host.is_none_or(|h| hosts.iter().any(|x| x == h))
            })
            .map(|(zone, _)| zone.clone())
            .max_by_key(|zone| zone.len())
    }

    fn name_exists(&self, name: &str) -> bool {
        self.addrs.contains_key(name)
            || self.cnames.contains_key(name)
            || self.txt.get(name).is_some_and(|v| !v.is_empty())
            || self.ns.contains_key(name)
    }

    fn answers(&self, name: &str, qtype: RecordType, host: Option<&str>) -> Vec<Record> {
        let owner = Name::from_ascii(format!("{name}.")).unwrap();
        let record = |data: RData| Record::from_rdata(owner.clone(), 60, data);
        if let Some(target) = self.cnames.get(name)
            && qtype != RecordType::CNAME
        {
            return vec![record(RData::CNAME(CNAME(
                Name::from_ascii(format!("{target}.")).unwrap(),
            )))];
        }
        let mut out = Vec::new();
        match qtype {
            RecordType::NS => {
                for h in self.ns.get(name).into_iter().flatten() {
                    out.push(record(RData::NS(NS(
                        Name::from_ascii(format!("{h}.")).unwrap()
                    ))));
                }
            }
            RecordType::A | RecordType::AAAA => {
                for ip in self.addrs.get(name).into_iter().flatten() {
                    match (qtype, ip) {
                        (RecordType::A, IpAddr::V4(v4)) => out.push(record(RData::A(A(*v4)))),
                        (RecordType::AAAA, IpAddr::V6(v6)) => {
                            out.push(record(RData::AAAA(AAAA(*v6))))
                        }
                        _ => {}
                    }
                }
            }
            RecordType::TXT => {
                let lag = host
                    .and_then(|h| self.txt_lag.get(h))
                    .copied()
                    .unwrap_or_default();
                for (value, added) in self.txt.get(name).into_iter().flatten() {
                    if added.elapsed() >= lag {
                        out.push(record(txt_data(value)));
                    }
                }
            }
            _ => {}
        }
        out
    }
}
