//! Links between `Mesh`es on loopback, with a test CA made by `rcgen`.
//!
//! Every test runs on a current-thread runtime, so the mesh tasks run on the
//! test's own thread and the thread-local log capture sees their lines.
//! Tests that depend on real time poll with generous deadlines.

use anvil_peers::{
    Frame, LinkState, MAX_WIRE, Mesh, MeshConfig, PeerStatus, PeerTls, SharedTable, TableOffer,
    VERSION, WireUpdate, decode, encode,
};
use anvil_stick::{Clock, Counter, CounterSpec, FakeClock, Key, NodeId, Origin, Table, TableSpec};
use rcgen::{
    BasicConstraints, CertificateParams, CertifiedIssuer, ExtendedKeyUsagePurpose, IsCa, KeyPair,
    KeyUsagePurpose,
};
use std::cell::RefCell;
use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicI64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsConnector;
use tokio_rustls::client::TlsStream;
use tokio_rustls::rustls;

/// A fixed wall-clock time in the middle of a 60 s bucket, so no read in a
/// test ever crosses a bucket boundary.
const T0: u64 = 1_800_000_000_000 + 30_000;
const WINDOW: u64 = 60_000;

// ---------------------------------------------------------------- logs

#[derive(Clone, Default)]
struct Logs(Arc<Mutex<Vec<u8>>>);

thread_local! {
    static CAPTURE: RefCell<Option<Logs>> = const { RefCell::new(None) };
}

struct ThreadWriter;

impl io::Write for ThreadWriter {
    fn write(&mut self, b: &[u8]) -> io::Result<usize> {
        CAPTURE.with(|c| {
            if let Some(logs) = c.borrow().as_ref() {
                logs.0.lock().unwrap().extend_from_slice(b);
            }
        });
        Ok(b.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl Logs {
    fn capture() -> Logs {
        static GLOBAL: std::sync::Once = std::sync::Once::new();
        GLOBAL.call_once(|| {
            let subscriber = tracing_subscriber::fmt()
                .with_max_level(tracing::Level::TRACE)
                .with_ansi(false)
                .with_writer(|| ThreadWriter)
                .finish();
            tracing::subscriber::set_global_default(subscriber).unwrap();
        });
        let logs = Logs::default();
        CAPTURE.with(|c| *c.borrow_mut() = Some(logs.clone()));
        logs
    }
    fn text(&self) -> String {
        String::from_utf8(self.0.lock().unwrap().clone()).unwrap()
    }
    /// Lines holding every one of `parts`.
    fn count(&self, parts: &[&str]) -> usize {
        self.text()
            .lines()
            .filter(|l| parts.iter().all(|p| l.contains(p)))
            .count()
    }
}

// ---------------------------------------------------------------- certificates

struct Pki {
    ca: CertifiedIssuer<'static, KeyPair>,
}

struct NodeCert {
    cert: String,
    key: String,
}

impl Pki {
    fn new() -> Pki {
        let mut p = CertificateParams::new(Vec::<String>::new()).unwrap();
        p.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        p.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
        p.distinguished_name
            .push(rcgen::DnType::CommonName, "test peers ca");
        Pki {
            ca: CertifiedIssuer::self_signed(p, KeyPair::generate().unwrap()).unwrap(),
        }
    }

    fn ca_pem(&self) -> String {
        self.ca.pem()
    }

    fn node(&self, san: &str) -> NodeCert {
        self.make(san, false)
    }

    fn expired(&self, san: &str) -> NodeCert {
        self.make(san, true)
    }

    fn make(&self, san: &str, expired: bool) -> NodeCert {
        let mut p = CertificateParams::new(vec![san.to_string()]).unwrap();
        p.extended_key_usages = vec![
            ExtendedKeyUsagePurpose::ServerAuth,
            ExtendedKeyUsagePurpose::ClientAuth,
        ];
        if expired {
            p.not_before = rcgen::date_time_ymd(2020, 1, 1);
            p.not_after = rcgen::date_time_ymd(2021, 1, 1);
        }
        let key = KeyPair::generate().unwrap();
        let cert = p.signed_by(&key, &self.ca).unwrap();
        NodeCert {
            cert: cert.pem(),
            key: key.serialize_pem(),
        }
    }

    fn tls(&self, name: &str) -> PeerTls {
        let c = self.node(name);
        PeerTls::load(
            c.cert.as_bytes(),
            c.key.as_bytes(),
            self.ca_pem().as_bytes(),
            name,
        )
        .unwrap()
    }
}

// ---------------------------------------------------------------- nodes

/// A wall clock the test moves: a base plus an offset.
struct OffsetClock {
    base: u64,
    offset: AtomicI64,
}

impl Clock for OffsetClock {
    fn now_ms(&self) -> u64 {
        self.base
            .saturating_add_signed(self.offset.load(Ordering::SeqCst))
    }
}

fn spec(size: usize, window: u64) -> TableSpec {
    TableSpec {
        size,
        expire_ms: 10 * window,
        counters: vec![CounterSpec::ReqRate { window_ms: window }],
    }
}

fn table_with(clock: Arc<dyn Clock>, incarnation: u64, size: usize, window: u64) -> Arc<Table> {
    Arc::new(Table::new_shared(
        spec(size, window),
        clock,
        Origin {
            node: NodeId(0),
            incarnation,
        },
    ))
}

fn table(incarnation: u64) -> Arc<Table> {
    table_with(Arc::new(FakeClock::new(T0)), incarnation, 1_000, WINDOW)
}

fn shared(t: &Arc<Table>, digest: u8) -> SharedTable {
    SharedTable {
        table: t.clone(),
        digest: [digest; 32],
        shortest_window_ms: WINDOW,
    }
}

fn one_table(t: &Arc<Table>) -> BTreeMap<String, SharedTable> {
    BTreeMap::from([("t".to_string(), shared(t, 1))])
}

fn nodes(list: &[(&str, SocketAddr)]) -> BTreeMap<String, SocketAddr> {
    list.iter().map(|(n, a)| (n.to_string(), *a)).collect()
}

fn config(
    me: &str,
    incarnation: u64,
    tls: PeerTls,
    nodes: BTreeMap<String, SocketAddr>,
    tables: BTreeMap<String, SharedTable>,
    clock: Arc<dyn Clock>,
) -> MeshConfig {
    let mut cfg = MeshConfig::new(me.to_string(), incarnation, tls, nodes, tables);
    cfg.clock = clock;
    cfg
}

fn fixed() -> Arc<dyn Clock> {
    Arc::new(FakeClock::new(T0))
}

async fn bind() -> TcpListener {
    TcpListener::bind("127.0.0.1:0").await.unwrap()
}

/// An address nothing listens on.
async fn dead_addr() -> SocketAddr {
    let l = bind().await;
    l.local_addr().unwrap()
}

fn key(s: &str) -> Key {
    Key::from(s.as_bytes())
}

fn track(t: &Table, k: &str, n: usize) {
    let k = key(k);
    for _ in 0..n {
        t.track(&k);
    }
}

fn read(t: &Table, k: &str) -> u64 {
    t.read(&key(k), Counter::ReqRate)
}

fn peer(m: &Mesh, name: &str) -> PeerStatus {
    m.status()
        .into_iter()
        .find(|p| p.node == name)
        .unwrap_or_else(|| panic!("no status row for {name}"))
}

fn has_peer(m: &Mesh, name: &str) -> bool {
    m.status().iter().any(|p| p.node == name)
}

fn is_up(m: &Mesh, name: &str) -> bool {
    m.status()
        .iter()
        .any(|p| p.node == name && p.state == LinkState::Up)
}

/// Polls `f` every 20 ms for up to `secs` seconds.
async fn eventually(secs: u64, what: &str, mut f: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(secs);
    loop {
        if f() {
            return;
        }
        if tokio::time::Instant::now() > deadline {
            panic!("timed out waiting for: {what}");
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

/// A TCP forwarder that counts the connections it is given.
async fn counting_proxy(target: SocketAddr) -> (SocketAddr, Arc<AtomicUsize>) {
    let l = bind().await;
    let addr = l.local_addr().unwrap();
    let count = Arc::new(AtomicUsize::new(0));
    let c = count.clone();
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = l.accept().await {
            c.fetch_add(1, Ordering::SeqCst);
            tokio::spawn(async move {
                if let Ok(mut out) = TcpStream::connect(target).await {
                    let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                }
            });
        }
    });
    (addr, count)
}

// ---------------------------------------------------------------- raw client

fn client_config(
    pki: &Pki,
    cert: Option<&NodeCert>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Arc<rustls::ClientConfig> {
    use rustls::pki_types::pem::PemObject;
    use rustls::pki_types::{CertificateDer, PrivateKeyDer};
    let mut roots = rustls::RootCertStore::empty();
    roots
        .add(CertificateDer::from_pem_slice(pki.ca_pem().as_bytes()).unwrap())
        .unwrap();
    let b = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_protocol_versions(versions)
    .unwrap()
    .with_root_certificates(roots);
    let cfg = match cert {
        Some(c) => b
            .with_client_auth_cert(
                vec![CertificateDer::from_pem_slice(c.cert.as_bytes()).unwrap()],
                PrivateKeyDer::from_pem_slice(c.key.as_bytes()).unwrap(),
            )
            .unwrap(),
        None => b.with_no_client_auth(),
    };
    Arc::new(cfg)
}

async fn raw_tls(
    addr: SocketAddr,
    server: &str,
    cfg: Arc<rustls::ClientConfig>,
    small_recv_buffer: bool,
) -> io::Result<TlsStream<TcpStream>> {
    let sock = tokio::net::TcpSocket::new_v4()?;
    if small_recv_buffer {
        sock.set_recv_buffer_size(4096)?;
    }
    let name = rustls::pki_types::ServerName::try_from(server.to_string()).unwrap();
    tokio::time::timeout(Duration::from_secs(10), async move {
        let tcp = sock.connect(addr).await?;
        TlsConnector::from(cfg).connect(name, tcp).await
    })
    .await
    .unwrap_or_else(|_| Err(io::Error::other("tls handshake timed out")))
}

struct Raw {
    s: TlsStream<TcpStream>,
    buf: Vec<u8>,
}

impl Raw {
    async fn send(&mut self, f: &Frame) {
        let mut b = Vec::new();
        encode(f, &mut b);
        // The mesh may already have closed the link; the test checks that.
        let _ = self.s.write_all(&b).await;
        let _ = self.s.flush().await;
    }

    /// The next frame, or `None` when the stream ends or fails.
    async fn next(&mut self) -> Option<Frame> {
        loop {
            match decode(&self.buf) {
                Ok(Some((f, used))) => {
                    self.buf.drain(..used);
                    return Some(f);
                }
                Ok(None) => {}
                Err(_) => return None,
            }
            let mut chunk = vec![0; MAX_WIRE];
            match self.s.read(&mut chunk).await {
                Ok(0) | Err(_) => return None,
                Ok(n) => self.buf.extend_from_slice(&chunk[..n]),
            }
        }
    }

    /// True once the peer has closed the stream (within `secs`).
    async fn closed_within(&mut self, secs: u64) -> bool {
        tokio::time::timeout(Duration::from_secs(secs), async {
            while self.next().await.is_some() {}
        })
        .await
        .is_ok()
    }
}

/// Dials `addr` as `claim` with certificate `cert`, reads the mesh's Hello,
/// answers with the same table offers and a HelloAck, and reads its HelloAck.
async fn raw_peer(
    addr: SocketAddr,
    server: &str,
    pki: &Pki,
    cert: &NodeCert,
    claim: &str,
    small_recv_buffer: bool,
) -> Raw {
    let cfg = client_config(pki, Some(cert), &[&rustls::version::TLS13]);
    let s = raw_tls(addr, server, cfg, small_recv_buffer).await.unwrap();
    let mut raw = Raw { s, buf: Vec::new() };
    let hello = tokio::time::timeout(Duration::from_secs(10), raw.next()).await;
    let Ok(Some(Frame::Hello { tables, .. })) = hello else {
        panic!("expected the mesh's Hello");
    };
    raw.send(&Frame::Hello {
        version: VERSION,
        node: claim.to_string(),
        incarnation: 7,
        unix_ms: T0,
        tables: tables
            .iter()
            .map(|t| TableOffer {
                name: t.name.clone(),
                digest: t.digest,
            })
            .collect(),
    })
    .await;
    raw.send(&Frame::HelloAck { unix_ms: T0 }).await;
    raw
}

fn wire_update(k: &str, origin: &str, cur: u64) -> WireUpdate {
    WireUpdate {
        key: k.as_bytes().to_vec(),
        origin_node: origin.to_string(),
        incarnation: 1,
        counter: 0,
        bucket: T0 / WINDOW,
        cur,
        prev: 0,
    }
}

// ---------------------------------------------------------------- a pair

struct Pair {
    a: Mesh,
    b: Mesh,
    ta: Arc<Table>,
    tb: Arc<Table>,
}

async fn pair(pki: &Pki) -> Pair {
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let (ta, tb) = (table(1), table(2));
    let a = Mesh::start(
        la,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab)]),
            one_table(&ta),
            fixed(),
        ),
    );
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", aa)]),
            one_table(&tb),
            fixed(),
        ),
    );
    eventually(10, "a and b up", || {
        is_up(&a, "edge-b") && is_up(&b, "edge-a")
    })
    .await;
    Pair { a, b, ta, tb }
}

// ---------------------------------------------------------------- tests

#[tokio::test]
async fn two_nodes_converge() {
    let pki = Pki::new();
    let p = pair(&pki).await;
    track(&p.ta, "k1", 100);
    eventually(10, "b reads a's 100", || read(&p.tb, "k1") == 100).await;
    track(&p.tb, "k2", 100);
    eventually(10, "a reads b's 100", || read(&p.ta, "k2") == 100).await;
    // Both sides' own counts are unchanged by what came back.
    assert_eq!(read(&p.ta, "k1"), 100);
    assert_eq!(read(&p.tb, "k2"), 100);
    assert_eq!(peer(&p.a, "edge-b").tables_agreed, 1);
    p.a.shutdown().await;
    p.b.shutdown().await;
}

#[tokio::test]
async fn lower_name_dials() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (pa, to_a) = counting_proxy(la.local_addr().unwrap()).await;
    let (pb, to_b) = counting_proxy(lb.local_addr().unwrap()).await;
    let (ta, tb) = (table(1), table(2));
    let a = Mesh::start(
        la,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", pb)]),
            one_table(&ta),
            fixed(),
        ),
    );
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", pa)]),
            one_table(&tb),
            fixed(),
        ),
    );
    eventually(10, "a and b up", || {
        is_up(&a, "edge-b") && is_up(&b, "edge-a")
    })
    .await;
    tokio::time::sleep(Duration::from_millis(1_500)).await;
    assert_eq!(to_b.load(Ordering::SeqCst), 1, "a dialed b exactly once");
    assert_eq!(to_a.load(Ordering::SeqCst), 0, "b never dialed a");
    assert!(is_up(&a, "edge-b") && is_up(&b, "edge-a"));
    assert_eq!(peer(&a, "edge-b").disconnects, 0);
    assert_eq!(peer(&b, "edge-a").disconnects, 0);
    a.shutdown().await;
    b.shutdown().await;
}

/// `edge-b` is a good mesh; a mesh named `a_name` with `a_tls` dials it
/// through a counting proxy. The link must never come up, `edge-b`'s table
/// must not change, and `edge-b` logs one refusal line however often `a`
/// retries.
async fn refused_dialer(pki: &Pki, a_name: &str, a_tls: PeerTls, b_nodes: &[(&str, SocketAddr)]) {
    let logs = Logs::capture();
    let (la, lb) = (bind().await, bind().await);
    let (pb, to_b) = counting_proxy(lb.local_addr().unwrap()).await;
    let (ta, tb) = (table(1), table(2));
    track(&ta, "k", 5);
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(b_nodes),
            one_table(&tb),
            fixed(),
        ),
    );
    let a = Mesh::start(
        la,
        config(
            a_name,
            1,
            a_tls,
            nodes(&[("edge-b", pb)]),
            one_table(&ta),
            fixed(),
        ),
    );
    eventually(10, "b refused an attempt", || {
        logs.count(&["node=edge-b", "peer refused"]) >= 1
    })
    .await;
    eventually(10, "a retried", || to_b.load(Ordering::SeqCst) >= 3).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        logs.count(&["node=edge-b", "peer refused"]),
        1,
        "{}",
        logs.text()
    );
    assert!(!is_up(&a, "edge-b"));
    if has_peer(&b, a_name) {
        assert_eq!(peer(&b, a_name).state, LinkState::Down);
    }
    assert_eq!(tb.len(), 0, "b's table must not change");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn wrong_ca_is_refused() {
    let (pki, other) = (Pki::new(), Pki::new());
    let c = other.node("edge-a");
    // a trusts the right CA, but its own certificate is from another one.
    let a_tls = PeerTls::load(
        c.cert.as_bytes(),
        c.key.as_bytes(),
        pki.ca_pem().as_bytes(),
        "edge-a",
    )
    .unwrap();
    let dead = dead_addr().await;
    refused_dialer(&pki, "edge-a", a_tls, &[("edge-a", dead)]).await;
}

#[tokio::test]
async fn expired_certificate_is_refused() {
    let pki = Pki::new();
    let c = pki.expired("edge-a");
    let a_tls = PeerTls::load(
        c.cert.as_bytes(),
        c.key.as_bytes(),
        pki.ca_pem().as_bytes(),
        "edge-a",
    )
    .unwrap();
    let dead = dead_addr().await;
    refused_dialer(&pki, "edge-a", a_tls, &[("edge-a", dead)]).await;
}

#[tokio::test]
async fn a_node_not_in_the_list_is_refused() {
    let pki = Pki::new();
    let dead = dead_addr().await;
    // edge-b knows only edge-c; edge-a holds a valid certificate.
    refused_dialer(&pki, "edge-a", pki.tls("edge-a"), &[("edge-c", dead)]).await;
}

/// A mesh named `edge-d` that knows `edge-b` and `edge-c`, for raw clients.
async fn acceptor(pki: &Pki) -> (Mesh, Arc<Table>, SocketAddr) {
    let l = bind().await;
    let addr = l.local_addr().unwrap();
    let dead = dead_addr().await;
    let t = table(4);
    let m = Mesh::start(
        l,
        config(
            "edge-d",
            4,
            pki.tls("edge-d"),
            nodes(&[("edge-b", dead), ("edge-c", dead)]),
            one_table(&t),
            fixed(),
        ),
    );
    (m, t, addr)
}

#[tokio::test]
async fn san_must_match_the_claimed_name() {
    let logs = Logs::capture();
    let pki = Pki::new();
    let c = pki.node("edge-c");
    // A mesh cannot even be built claiming a name its certificate lacks.
    assert!(
        PeerTls::load(
            c.cert.as_bytes(),
            c.key.as_bytes(),
            pki.ca_pem().as_bytes(),
            "edge-b"
        )
        .is_err()
    );
    let (d, t, addr) = acceptor(&pki).await;
    for _ in 0..3 {
        let mut raw = raw_peer(addr, "edge-d", &pki, &c, "edge-b", false).await;
        raw.send(&Frame::Updates {
            table: 0,
            updates: vec![wire_update("k", "edge-b", 9)],
        })
        .await;
        assert!(raw.closed_within(10).await, "the mesh must close the link");
    }
    assert_eq!(
        logs.count(&["node=edge-d", "peer refused"]),
        1,
        "{}",
        logs.text()
    );
    assert_eq!(peer(&d, "edge-b").state, LinkState::Down);
    assert_eq!(peer(&d, "edge-c").state, LinkState::Down);
    assert_eq!(t.len(), 0);
    d.shutdown().await;
}

#[tokio::test]
async fn tls12_is_refused() {
    let logs = Logs::capture();
    let pki = Pki::new();
    let c = pki.node("edge-b");
    let (d, t, addr) = acceptor(&pki).await;
    for _ in 0..3 {
        let cfg = client_config(&pki, Some(&c), &[&rustls::version::TLS12]);
        assert!(raw_tls(addr, "edge-d", cfg, false).await.is_err());
    }
    eventually(10, "a refusal line", || {
        logs.count(&["node=edge-d", "peer refused"]) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        logs.count(&["node=edge-d", "peer refused"]),
        1,
        "{}",
        logs.text()
    );
    assert_eq!(peer(&d, "edge-b").state, LinkState::Down);
    assert_eq!(t.len(), 0);
    d.shutdown().await;
}

#[tokio::test]
async fn no_client_certificate_is_refused() {
    let logs = Logs::capture();
    let pki = Pki::new();
    let (d, t, addr) = acceptor(&pki).await;
    for _ in 0..3 {
        let cfg = client_config(&pki, None, &[&rustls::version::TLS13]);
        // With TLS 1.3 the client's handshake can finish before the server
        // refuses; the refusal shows on the next read.
        if let Ok(s) = raw_tls(addr, "edge-d", cfg, false).await {
            let mut raw = Raw { s, buf: Vec::new() };
            assert!(raw.closed_within(10).await);
        }
    }
    eventually(10, "a refusal line", || {
        logs.count(&["node=edge-d", "peer refused"]) >= 1
    })
    .await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        logs.count(&["node=edge-d", "peer refused"]),
        1,
        "{}",
        logs.text()
    );
    assert_eq!(peer(&d, "edge-b").state, LinkState::Down);
    assert_eq!(t.len(), 0);
    d.shutdown().await;
}

#[tokio::test]
async fn third_node_origin_is_ignored() {
    let pki = Pki::new();
    let (d, t, addr) = acceptor(&pki).await;
    let mut raw = raw_peer(addr, "edge-d", &pki, &pki.node("edge-b"), "edge-b", false).await;
    eventually(10, "d up with b", || is_up(&d, "edge-b")).await;
    raw.send(&Frame::Updates {
        table: 0,
        updates: vec![
            wire_update("third", "edge-c", 5),
            wire_update("own", "edge-b", 7),
        ],
    })
    .await;
    eventually(10, "b's own update applied", || read(&t, "own") == 7).await;
    assert_eq!(read(&t, "third"), 0);
    assert_eq!(peer(&d, "edge-b").updates_ignored, 1);
    assert!(
        is_up(&d, "edge-b"),
        "an ignored update does not drop the link"
    );
    d.shutdown().await;
}

#[tokio::test]
async fn mismatched_table_is_not_exchanged() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let (a1, a2, b1, b2) = (table(1), table(1), table(2), table(2));
    let ta = BTreeMap::from([
        ("t1".to_string(), shared(&a1, 1)),
        ("t2".to_string(), shared(&a2, 2)),
    ]);
    // Same name, a different definition (window) on b.
    let tb = BTreeMap::from([
        ("t1".to_string(), shared(&b1, 1)),
        ("t2".to_string(), shared(&b2, 3)),
    ]);
    let a = Mesh::start(
        la,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab)]),
            ta,
            fixed(),
        ),
    );
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", aa)]),
            tb,
            fixed(),
        ),
    );
    eventually(10, "up", || is_up(&a, "edge-b") && is_up(&b, "edge-a")).await;
    for (m, other) in [(&a, "edge-b"), (&b, "edge-a")] {
        let s = peer(m, other);
        assert_eq!((s.tables_agreed, s.tables_refused), (1, 1), "{s:?}");
    }
    track(&a2, "k", 4);
    track(&a1, "k", 3);
    eventually(10, "t1 flows", || read(&b1, "k") == 3).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(read(&b2, "k"), 0, "t2 is not exchanged");
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn restart_gets_its_counts_back() {
    let pki = Pki::new();
    let lb = bind().await;
    let ab = lb.local_addr().unwrap();
    let dead = dead_addr().await;
    let tb = table(2);
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", dead)]),
            one_table(&tb),
            fixed(),
        ),
    );
    let ta = table(1);
    let a = Mesh::start(
        bind().await,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab)]),
            one_table(&ta),
            fixed(),
        ),
    );
    track(&ta, "client", 90);
    eventually(10, "b holds a's 90", || read(&tb, "client") == 90).await;
    a.shutdown().await;
    drop(ta);

    // The restarted process: a new table, a new incarnation.
    let ta = table(1_000);
    assert_eq!(read(&ta, "client"), 0);
    let a = Mesh::start(
        bind().await,
        config(
            "edge-a",
            1_000,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab)]),
            one_table(&ta),
            fixed(),
        ),
    );
    eventually(10, "a reads its 90 again", || read(&ta, "client") == 90).await;
    track(&ta, "client", 1);
    assert_eq!(read(&ta, "client"), 91);
    eventually(10, "b reads 91", || read(&tb, "client") == 91).await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn queue_overflow_resyncs() {
    const KEYS: usize = 100_000;
    const QUEUE: usize = 65_536;
    let logs = Logs::capture();
    let pki = Pki::new();
    let lb = bind().await;
    let ab = lb.local_addr().unwrap();
    let dead = dead_addr().await;
    let tb = table_with(fixed(), 2, 120_000, WINDOW);
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", dead)]),
            one_table(&tb),
            fixed(),
        ),
    );
    // A peer that completes the hello, keeps pinging, and never reads.
    let raw = raw_peer(ab, "edge-b", &pki, &pki.node("edge-a"), "edge-a", true).await;
    eventually(10, "b up with the stalled peer", || is_up(&b, "edge-a")).await;
    let (_rd, mut wr) = tokio::io::split(raw.s);
    let pinger = tokio::spawn(async move {
        let mut ping = Vec::new();
        encode(&Frame::Ping, &mut ping);
        loop {
            if wr.write_all(&ping).await.is_err() || wr.flush().await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(300)).await;
        }
    });
    let resyncs_before = peer(&b, "edge-a").resyncs;
    let mut most = 0;
    for i in 0..KEYS {
        tb.track(&key(&format!("key-{i}")));
        if i % 1_000 == 0 {
            most = most.max(peer(&b, "edge-a").queue);
            tokio::task::yield_now().await;
        }
    }
    eventually(10, "the queue overflowed", || {
        most = most.max(peer(&b, "edge-a").queue);
        logs.count(&["node=edge-b", "queue overflow"]) >= 1
    })
    .await;
    assert!(most <= QUEUE, "queue reached {most}");
    assert!(most > 1_000, "the queue never filled ({most})");

    // The stalled peer goes away; the real edge-a comes up.
    pinger.abort();
    let ta = table_with(fixed(), 1, 120_000, WINDOW);
    let a = Mesh::start(
        bind().await,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab)]),
            one_table(&ta),
            fixed(),
        ),
    );
    eventually(60, "a converges on every key", || {
        if let Some(p) = b.status().into_iter().find(|p| p.node == "edge-a") {
            assert!(p.queue <= QUEUE, "queue reached {}", p.queue);
        }
        ta.len() == KEYS
    })
    .await;
    for i in (0..KEYS).step_by(997) {
        assert_eq!(read(&ta, &format!("key-{i}")), 1);
    }
    assert!(peer(&b, "edge-a").resyncs > resyncs_before);
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn flood_is_disconnected() {
    let logs = Logs::capture();
    let pki = Pki::new();
    let (d, _t, addr) = acceptor(&pki).await;
    let mut raw = raw_peer(addr, "edge-d", &pki, &pki.node("edge-b"), "edge-b", false).await;
    eventually(10, "up", || is_up(&d, "edge-b")).await;
    let before = peer(&d, "edge-b").disconnects;
    let mut burst = Vec::new();
    for _ in 0..1_000 {
        encode(&Frame::Ping, &mut burst);
    }
    // The mesh may close before taking every byte.
    let _ = raw.s.write_all(&burst).await;
    let _ = raw.s.flush().await;
    assert!(raw.closed_within(10).await, "a flooding peer is closed");
    eventually(10, "disconnect counted", || {
        peer(&d, "edge-b").disconnects > before
    })
    .await;
    assert!(
        logs.count(&["node=edge-d", "peer=edge-b", "flood"]) >= 1,
        "{}",
        logs.text()
    );
    d.shutdown().await;
}

#[tokio::test]
async fn clock_offset_is_measured_and_warned() {
    let logs = Logs::capture();
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let b_clock = Arc::new(OffsetClock {
        base: T0,
        offset: AtomicI64::new(300_000),
    });
    let ta = table(1);
    let tb = table_with(b_clock.clone(), 2, 1_000, WINDOW);
    let a = Mesh::start(
        la,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab)]),
            one_table(&ta),
            fixed(),
        ),
    );
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", aa)]),
            one_table(&tb),
            b_clock.clone(),
        ),
    );
    eventually(10, "up", || is_up(&a, "edge-b") && is_up(&b, "edge-a")).await;
    let off = peer(&a, "edge-b").clock_offset_ms.expect("offset measured");
    assert!((299_000..=301_000).contains(&off), "offset {off}");
    let back = peer(&b, "edge-a").clock_offset_ms.expect("offset measured");
    assert!((-301_000..=-299_000).contains(&back), "offset {back}");

    // B counts five minutes ahead: A ignores it rather than freeze an entry.
    track(&tb, "k", 10);
    track(&ta, "m", 3);
    eventually(10, "a saw b's future update", || {
        ta.shared_stats().too_far_ahead >= 1
    })
    .await;
    assert_eq!(read(&ta, "k"), 0);

    // B's clock steps back; its count of k resets and flows again.
    b_clock.offset.store(0, Ordering::SeqCst);
    track(&tb, "k", 5);
    eventually(10, "a reads b's count after the step", || {
        read(&ta, "k") == 5
    })
    .await;
    // A's own count was never frozen; what it sent while B was ahead was
    // aged on B's clock, and its next change carries the whole window.
    assert_eq!(read(&ta, "m"), 3);
    track(&ta, "m", 1);
    eventually(10, "b reads a's m", || read(&tb, "m") == 4).await;
    assert_eq!(
        logs.count(&["node=edge-a", "peer=edge-b", "clock"]),
        1,
        "{}",
        logs.text()
    );
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn reconfigure_removes_a_node_and_keeps_the_other_link() {
    let pki = Pki::new();
    let (la, lb, lc) = (bind().await, bind().await, bind().await);
    let (aa, ab, ac) = (
        la.local_addr().unwrap(),
        lb.local_addr().unwrap(),
        lc.local_addr().unwrap(),
    );
    let (ta, tb, tc) = (table(1), table(2), table(3));
    let a = Mesh::start(
        la,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab), ("edge-c", ac)]),
            one_table(&ta),
            fixed(),
        ),
    );
    let b = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", aa), ("edge-c", ac)]),
            one_table(&tb),
            fixed(),
        ),
    );
    let c = Mesh::start(
        lc,
        config(
            "edge-c",
            3,
            pki.tls("edge-c"),
            nodes(&[("edge-a", aa), ("edge-b", ab)]),
            one_table(&tc),
            fixed(),
        ),
    );
    eventually(10, "full mesh up", || {
        is_up(&a, "edge-b") && is_up(&a, "edge-c") && is_up(&b, "edge-c")
    })
    .await;
    let before = peer(&a, "edge-b").disconnects;

    a.reconfigure(nodes(&[("edge-b", ab)]), one_table(&ta));
    assert!(!has_peer(&a, "edge-c"));
    eventually(10, "c sees a's link close", || !is_up(&c, "edge-a")).await;
    assert!(is_up(&a, "edge-b"));
    assert_eq!(peer(&a, "edge-b").disconnects, before);

    track(&ta, "k", 6);
    eventually(10, "b still gets a's counts", || read(&tb, "k") == 6).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(read(&tc, "k"), 0, "a no longer sends to c");
    assert!(is_up(&a, "edge-b"));
    assert_eq!(peer(&a, "edge-b").disconnects, before);
    a.shutdown().await;
    b.shutdown().await;
    c.shutdown().await;
}

#[tokio::test]
async fn silence_for_five_seconds_marks_the_link_down() {
    let pki = Pki::new();
    let (d, _t, addr) = acceptor(&pki).await;
    let raw = raw_peer(addr, "edge-d", &pki, &pki.node("edge-b"), "edge-b", false).await;
    eventually(10, "up", || is_up(&d, "edge-b")).await;
    // From here the raw peer says nothing (and is kept open).
    tokio::time::pause();
    let start = tokio::time::Instant::now();
    tokio::time::advance(Duration::from_millis(3_000)).await;
    assert!(is_up(&d, "edge-b"), "three seconds of silence is not dead");
    loop {
        if peer(&d, "edge-b").state != LinkState::Up {
            break;
        }
        tokio::time::sleep(Duration::from_millis(100)).await;
        assert!(
            start.elapsed() < Duration::from_secs(30),
            "never marked down"
        );
    }
    let silent = start.elapsed();
    assert!(
        silent >= Duration::from_millis(4_900),
        "down after only {silent:?}"
    );
    assert!(
        silent <= Duration::from_millis(7_000),
        "down only after {silent:?}"
    );
    let s = peer(&d, "edge-b");
    assert_eq!(s.state, LinkState::Down);
    assert!(s.since_last_message_ms.unwrap() >= 5_000, "{s:?}");
    assert_eq!(s.disconnects, 1);
    drop(raw);
    tokio::time::resume();
    d.shutdown().await;
}
