//! Resolvers for tests, shared by `anvil-proxy` and `anvil`: one asks the in-process fake
//! DNS server, one answers from memory. Both record every lookup. Neither ever touches
//! the system resolver.
#![allow(dead_code)]

use anvil_proxy::{Lookup, Resolve};
use hickory_proto::op::{Message, MessageType, OpCode, Query};
use hickory_proto::rr::{Name, RData, RecordType};
use std::collections::HashMap;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::net::UdpSocket;
use tokio::time::Instant;

/// The lookups made, as `(name, when)`, and switches that make new ones slow or hang.
#[derive(Default)]
pub struct Calls {
    seen: Mutex<Vec<(String, Instant)>>,
    hang: Mutex<bool>,
    delay: Mutex<Duration>,
}

impl Calls {
    pub fn count(&self, name: &str) -> usize {
        let seen = self.seen.lock().unwrap();
        seen.iter().filter(|(n, _)| n == name).count()
    }

    pub fn total(&self) -> usize {
        self.seen.lock().unwrap().len()
    }

    pub fn last(&self, name: &str) -> Option<Instant> {
        let seen = self.seen.lock().unwrap();
        seen.iter().rev().find(|(n, _)| n == name).map(|(_, t)| *t)
    }

    pub fn hang(&self, on: bool) {
        *self.hang.lock().unwrap() = on;
    }

    pub fn delay(&self, by: Duration) {
        *self.delay.lock().unwrap() = by;
    }

    /// Records a lookup; the returned future holds its answer back as switched.
    fn record(&self, name: &str) -> impl Future<Output = ()> + Send + use<> {
        let mut seen = self.seen.lock().unwrap();
        seen.push((name.to_string(), Instant::now()));
        let hang = *self.hang.lock().unwrap();
        let delay = *self.delay.lock().unwrap();
        async move {
            if hang {
                std::future::pending::<()>().await;
            }
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
    }
}

/// Asks the fake DNS server at `server` for A, then AAAA.
pub struct FakeResolver {
    pub server: SocketAddr,
    pub calls: Arc<Calls>,
}

impl Resolve for FakeResolver {
    fn resolve(&self, host: &str) -> Lookup {
        let held = self.calls.record(host);
        let (server, host) = (self.server, host.to_string());
        Box::pin(async move {
            held.await;
            let mut out = Vec::new();
            for qtype in [RecordType::A, RecordType::AAAA] {
                out.extend(query(server, &host, qtype).await?);
            }
            Ok(out)
        })
    }
}

async fn query(server: SocketAddr, host: &str, qtype: RecordType) -> io::Result<Vec<SocketAddr>> {
    let name =
        Name::from_ascii(format!("{}.", host.trim_end_matches('.'))).map_err(io::Error::other)?;
    let mut request = Message::new(7, MessageType::Query, OpCode::Query);
    request.metadata.recursion_desired = true;
    request.add_query(Query::query(name, qtype));
    let socket = UdpSocket::bind("127.0.0.1:0").await?;
    socket.connect(server).await?;
    socket
        .send(&request.to_vec().map_err(io::Error::other)?)
        .await?;
    let mut buf = [0u8; 2048];
    let n = socket.recv(&mut buf).await?;
    let reply = Message::from_vec(&buf[..n]).map_err(io::Error::other)?;
    Ok(reply
        .answers
        .iter()
        .filter_map(|r| match &r.data {
            RData::A(a) => Some(IpAddr::V4(a.0)),
            RData::AAAA(a) => Some(IpAddr::V6(a.0)),
            _ => None,
        })
        .map(|ip| SocketAddr::new(ip, 0))
        .collect())
}

/// Answers from a table; a name that is absent or empty fails.
#[derive(Default)]
pub struct MemResolver {
    table: Mutex<HashMap<String, Vec<IpAddr>>>,
    pub calls: Arc<Calls>,
}

impl MemResolver {
    pub fn set(&self, name: &str, ips: &[&str]) {
        let ips = ips.iter().map(|ip| ip.parse().unwrap()).collect();
        self.table.lock().unwrap().insert(name.to_string(), ips);
    }

    pub fn remove(&self, name: &str) {
        self.table.lock().unwrap().remove(name);
    }
}

impl Resolve for MemResolver {
    fn resolve(&self, host: &str) -> Lookup {
        let held = self.calls.record(host);
        let found = self.table.lock().unwrap().get(host).cloned();
        Box::pin(async move {
            held.await;
            match found {
                Some(ips) => Ok(ips.into_iter().map(|ip| SocketAddr::new(ip, 0)).collect()),
                None => Err(io::Error::other("no such host")),
            }
        })
    }
}
