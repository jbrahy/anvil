//! Links between `Mesh`es on loopback, with a test CA made by `rcgen`.
//!
//! Every test runs on a current-thread runtime, so the mesh tasks run on the
//! test's own thread and the thread-local log capture sees their lines.
//! Tests that depend on real time poll with generous deadlines.
//!
//! One test may skip: `strangers_cannot_block_a_node` needs a dual-stack
//! loopback (127.0.0.1 and ::1); without it the test prints a skip message on
//! stderr and passes.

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
use std::time::{Duration, Instant};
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

/// A shared table whose digest is `table_digest` of its real definition.
fn defined(t: &Arc<Table>, window: u64) -> SharedTable {
    let spec = anvil_policy::StickSpec {
        table: spec(1_000, window),
        key: anvil_policy::KeyKind::SrcIp,
        ipv6_prefix: 64,
        shared: true,
    };
    SharedTable {
        table: t.clone(),
        digest: anvil_peers::table_digest(&spec),
        shortest_window_ms: window,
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
    let p = proxy(target, Duration::ZERO).await;
    (p.addr, p.total)
}

struct Proxy {
    addr: SocketAddr,
    /// Connections accepted.
    total: Arc<AtomicUsize>,
    /// Connections still open.
    active: Arc<AtomicUsize>,
    /// The cut switch: while true, every connection through the proxy is
    /// closed and a new one is closed as soon as it is accepted.
    cut: tokio::sync::watch::Sender<bool>,
}

/// A TCP forwarder that waits `hold` before connecting each connection on.
async fn proxy(target: SocketAddr, hold: Duration) -> Proxy {
    let l = bind().await;
    let addr = l.local_addr().unwrap();
    let (total, active) = (Arc::new(AtomicUsize::new(0)), Arc::new(AtomicUsize::new(0)));
    let (t, a) = (total.clone(), active.clone());
    let (cut, is_cut) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        while let Ok((mut inbound, _)) = l.accept().await {
            t.fetch_add(1, Ordering::SeqCst);
            if *is_cut.borrow() {
                continue;
            }
            a.fetch_add(1, Ordering::SeqCst);
            let a = a.clone();
            let mut is_cut = is_cut.clone();
            tokio::spawn(async move {
                let forward = async {
                    tokio::time::sleep(hold).await;
                    if let Ok(mut out) = TcpStream::connect(target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut out).await;
                    }
                };
                // A proxy whose switch was dropped can never be cut.
                let cut = async {
                    if is_cut.wait_for(|cut| *cut).await.is_err() {
                        std::future::pending::<()>().await;
                    }
                };
                // Dropping `forward` closes both of its sockets.
                tokio::select! {
                    () = forward => {}
                    () = cut => {}
                }
                a.fetch_sub(1, Ordering::SeqCst);
            });
        }
    });
    Proxy {
        addr,
        total,
        active,
        cut,
    }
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
) -> io::Result<TlsStream<TcpStream>> {
    let sock = tokio::net::TcpSocket::new_v4()?;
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

/// Dials `addr` as `claim` with certificate `cert` and sends its Hello with
/// `incarnation` and `offers`. The mesh (the accepting side) answers only if
/// it accepts the claim.
async fn raw_claim(
    addr: SocketAddr,
    server: &str,
    pki: &Pki,
    cert: &NodeCert,
    claim: &str,
    incarnation: u64,
    offers: Vec<TableOffer>,
) -> Raw {
    let cfg = client_config(pki, Some(cert), &[&rustls::version::TLS13]);
    let s = raw_tls(addr, server, cfg).await.unwrap();
    let mut raw = Raw { s, buf: Vec::new() };
    raw.send(&Frame::Hello {
        version: VERSION,
        node: claim.to_string(),
        incarnation,
        unix_ms: T0,
        tables: offers,
    })
    .await;
    raw
}

fn offer(name: &str, digest: u8) -> TableOffer {
    TableOffer {
        name: name.to_string(),
        digest: [digest; 32],
    }
}

/// `raw_claim` with incarnation 7 and the tables' usual offer, then the
/// mesh's Hello and the HelloAck exchange.
async fn raw_peer(addr: SocketAddr, server: &str, pki: &Pki, cert: &NodeCert, claim: &str) -> Raw {
    raw_peer_as(addr, server, pki, cert, claim, 7, vec![offer("t", 1)]).await
}

async fn raw_peer_as(
    addr: SocketAddr,
    server: &str,
    pki: &Pki,
    cert: &NodeCert,
    claim: &str,
    incarnation: u64,
    offers: Vec<TableOffer>,
) -> Raw {
    let mut raw = raw_claim(addr, server, pki, cert, claim, incarnation, offers).await;
    let hello = tokio::time::timeout(Duration::from_secs(10), raw.next()).await;
    let Ok(Some(Frame::Hello { .. })) = hello else {
        panic!("expected the mesh's Hello");
    };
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
        let mut raw = raw_claim(addr, "edge-d", &pki, &c, "edge-b", 7, vec![offer("t", 1)]).await;
        raw.send(&Frame::Updates {
            table: 0,
            updates: vec![wire_update("k", "edge-b", 9)],
        })
        .await;
        // The mesh says nothing (no Hello: not its tables, not its
        // incarnation) and closes.
        let first = tokio::time::timeout(Duration::from_secs(10), raw.next()).await;
        assert!(
            matches!(first, Ok(None)),
            "the mesh must close without a frame"
        );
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
        assert!(raw_tls(addr, "edge-d", cfg).await.is_err());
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
        if let Ok(s) = raw_tls(addr, "edge-d", cfg).await {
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
    let mut raw = raw_peer(addr, "edge-d", &pki, &pki.node("edge-b"), "edge-b").await;
    eventually(10, "d up with b", || is_up(&d, "edge-b")).await;
    raw.send(&Frame::Updates {
        table: 0,
        updates: vec![
            wire_update("third", "edge-c", 5),
            // Newer than the process on this link (incarnation 7).
            WireUpdate {
                incarnation: 8,
                ..wire_update("later", "edge-b", 4)
            },
            wire_update("own", "edge-b", 7),
        ],
    })
    .await;
    eventually(10, "b's own update applied", || read(&t, "own") == 7).await;
    assert_eq!(read(&t, "third"), 0);
    assert_eq!(read(&t, "later"), 0);
    assert_eq!(peer(&d, "edge-b").updates_ignored, 2);
    assert!(
        is_up(&d, "edge-b"),
        "an ignored update does not drop the link"
    );
    d.shutdown().await;
}

/// `wire_update` for another incarnation.
fn minted(k: &str, origin: &str, incarnation: u64, cur: u64) -> WireUpdate {
    WireUpdate {
        incarnation,
        ..wire_update(k, origin, cur)
    }
}

/// Security (AT1): edge-b, with its valid certificate, sends incarnations
/// of itself and of the receiver for one key until an entry would be full.
/// Break-and-prove: with `ORIGINS_PER_NODE` in anvil-stick raised to 16 (no
/// quota) and the passed-on rule in `apply` off, edge-c's real 500 is
/// refused and the read stays 15.
#[tokio::test]
async fn minted_incarnations_do_not_crowd_out_a_third_node() {
    let pki = Pki::new();
    let (d, t, addr) = acceptor(&pki).await;
    let cert = pki.node("edge-b");
    let mut bad = raw_peer_as(
        addr,
        "edge-d",
        &pki,
        &cert,
        "edge-b",
        100,
        vec![offer("t", 1)],
    )
    .await;
    eventually(10, "d up with b", || is_up(&d, "edge-b")).await;
    // Twelve runs of itself and three earlier runs of edge-d (which is 4).
    let mut updates: Vec<WireUpdate> = (1..=12)
        .map(|inc| minted("victim", "edge-b", inc, 1))
        .collect();
    updates.extend((1..=3).map(|inc| minted("victim", "edge-d", inc, 1)));
    updates.push(minted("sent", "edge-b", 100, 1));
    bad.send(&Frame::Updates { table: 0, updates }).await;
    eventually(10, "the minted origins applied", || read(&t, "sent") == 1).await;
    // Edge-b's twelve are below the incarnation on its link, so they are
    // taken as one passed-on place of earlier runs; edge-d's three hold one.
    assert_eq!(read(&t, "victim"), 2);

    let mut c = raw_peer(addr, "edge-d", &pki, &pki.node("edge-c"), "edge-c").await;
    eventually(10, "d up with c", || is_up(&d, "edge-c")).await;
    c.send(&Frame::Updates {
        table: 0,
        updates: vec![wire_update("victim", "edge-c", 500)],
    })
    .await;
    eventually(10, "c's 500 is counted", || read(&t, "victim") == 502).await;
    assert_eq!(t.shared_stats().origins_full, 0);
    assert_eq!(peer(&d, "edge-c").updates_ignored, 0);
    d.shutdown().await;
}

/// The same attack spread over reconnects: a bound kept per link would
/// start again with each one. Break-and-prove: as the test above.
#[tokio::test]
async fn minting_across_reconnects_does_not_crowd_out_a_third_node() {
    let pki = Pki::new();
    let (d, t, addr) = acceptor(&pki).await;
    let cert = pki.node("edge-b");
    for round in 0..5u64 {
        let run = 100 + round;
        let mut bad = raw_peer_as(
            addr,
            "edge-d",
            &pki,
            &cert,
            "edge-b",
            run,
            vec![offer("t", 1)],
        )
        .await;
        eventually(10, "d up with b", || is_up(&d, "edge-b")).await;
        let sent = format!("sent-{round}");
        let mut updates: Vec<WireUpdate> = (1..=3)
            .map(|n| minted("victim", "edge-b", 10 * round + n, 1))
            .collect();
        updates.push(minted("victim", "edge-d", round % 4, 1));
        updates.push(minted(&sent, "edge-b", run, 1));
        bad.send(&Frame::Updates { table: 0, updates }).await;
        eventually(10, "the round applied", || read(&t, &sent) == 1).await;
        drop(bad);
        eventually(10, "the link ended", || {
            peer(&d, "edge-b").disconnects == round + 1
        })
        .await;
    }
    // Twenty minted origins in all, read as two places.
    assert_eq!(read(&t, "victim"), 2);
    let mut c = raw_peer(addr, "edge-d", &pki, &pki.node("edge-c"), "edge-c").await;
    eventually(10, "d up with c", || is_up(&d, "edge-c")).await;
    c.send(&Frame::Updates {
        table: 0,
        updates: vec![wire_update("victim", "edge-c", 500)],
    })
    .await;
    eventually(10, "c's 500 is counted", || read(&t, "victim") == 502).await;
    assert_eq!(t.shared_stats().origins_full, 0);
    d.shutdown().await;
}

/// Security: a peer may return this node's own counts, of this process or
/// an earlier one, never of a later one: no such process sent them here.
/// Break-and-prove: without the incarnation check on this node's own name
/// in `apply`, "later" reads 9 and nothing is counted as ignored.
#[tokio::test]
async fn an_update_for_a_later_run_of_this_node_is_refused() {
    let pki = Pki::new();
    let (d, t, addr) = acceptor(&pki).await;
    let mut raw = raw_peer(addr, "edge-d", &pki, &pki.node("edge-b"), "edge-b").await;
    eventually(10, "d up with b", || is_up(&d, "edge-b")).await;
    // Edge-d runs as incarnation 4.
    raw.send(&Frame::Updates {
        table: 0,
        updates: vec![
            minted("later", "edge-d", 5, 9),
            minted("later", "edge-d", u64::MAX, 9),
            minted("earlier", "edge-d", 3, 7),
            minted("now", "edge-d", 4, 6),
        ],
    })
    .await;
    eventually(10, "this process's own count applied", || {
        read(&t, "now") == 6
    })
    .await;
    assert_eq!(read(&t, "earlier"), 7);
    assert_eq!(read(&t, "later"), 0);
    assert_eq!(peer(&d, "edge-b").updates_ignored, 2);
    assert!(
        is_up(&d, "edge-b"),
        "a refused update does not drop the link"
    );
    d.shutdown().await;
}

#[tokio::test]
async fn an_upgrades_two_processes_are_counted_apart() {
    let pki = Pki::new();
    let (d, t, addr) = acceptor(&pki).await;
    let cert = pki.node("edge-b");
    let mut old = raw_peer_as(
        addr,
        "edge-d",
        &pki,
        &cert,
        "edge-b",
        7,
        vec![offer("t", 1)],
    )
    .await;
    eventually(10, "the old process is up", || is_up(&d, "edge-b")).await;
    let mut new = raw_peer_as(
        addr,
        "edge-d",
        &pki,
        &cert,
        "edge-b",
        8,
        vec![offer("t", 1)],
    )
    .await;
    for (old_n, new_n) in [(30, 40), (31, 45), (60, 46)] {
        old.send(&Frame::Updates {
            table: 0,
            updates: vec![minted("client", "edge-b", 7, old_n)],
        })
        .await;
        new.send(&Frame::Updates {
            table: 0,
            updates: vec![minted("client", "edge-b", 8, new_n)],
        })
        .await;
        eventually(10, "both processes' counts, summed", || {
            read(&t, "client") == old_n + new_n
        })
        .await;
    }
    let s = t.shared_stats();
    assert_eq!((s.folds, s.origins_full), (0, 0));
    assert_eq!(peer(&d, "edge-b").disconnects, 0);
    d.shutdown().await;
}

#[tokio::test]
async fn mismatched_table_is_not_exchanged() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    // t1 is the same on both; t2 has a 60 s window on a and 120 s on b, and
    // the digests come from the real definitions.
    let (a1, a2, b1) = (table(1), table(1), table(2));
    let b2 = table_with(fixed(), 2, 1_000, 2 * WINDOW);
    let ta = BTreeMap::from([
        ("t1".to_string(), defined(&a1, WINDOW)),
        ("t2".to_string(), defined(&a2, WINDOW)),
    ]);
    let tb = BTreeMap::from([
        ("t1".to_string(), defined(&b1, WINDOW)),
        ("t2".to_string(), defined(&b2, 2 * WINDOW)),
    ]);
    assert_ne!(ta["t2"].digest, tb["t2"].digest);
    assert_eq!(ta["t1"].digest, tb["t1"].digest);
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

/// A mesh for `name` on `listener` with one fresh table, its peers `others`.
fn node(
    pki: &Pki,
    name: &str,
    incarnation: u64,
    listener: TcpListener,
    others: &[(&str, SocketAddr)],
) -> (Mesh, Arc<Table>) {
    let t = table(incarnation);
    let m = Mesh::start(
        listener,
        config(
            name,
            incarnation,
            pki.tls(name),
            nodes(others),
            one_table(&t),
            fixed(),
        ),
    );
    (m, t)
}

/// A listener on `addr` again, once the process that held it has gone.
async fn rebind(addr: SocketAddr) -> TcpListener {
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        match TcpListener::bind(addr).await {
            Ok(l) => return l,
            Err(e) => assert!(Instant::now() < deadline, "cannot bind {addr} again: {e}"),
        }
        tokio::task::yield_now().await;
    }
}

/// Regression (I1): a resync carried this process's origin and the
/// receiver's, never this node's own earlier incarnations. Restarting
/// edge-a and then edge-b inside one window lost what edge-a had counted
/// before its restart: edge-b read 5 where the truth was 95.
#[tokio::test]
async fn a_rolling_restart_keeps_the_first_nodes_earlier_counts() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let (a, ta) = node(&pki, "edge-a", 1, la, &[("edge-b", ab)]);
    let (b, tb) = node(&pki, "edge-b", 2, lb, &[("edge-a", aa)]);
    track(&ta, "client", 90);
    eventually(10, "b holds a's 90", || read(&tb, "client") == 90).await;

    // Edge-a restarts and has its 90 back from edge-b.
    a.shutdown().await;
    drop(ta);
    let (a, ta) = node(&pki, "edge-a", 1_000, rebind(aa).await, &[("edge-b", ab)]);
    eventually(10, "a reads its 90 again", || read(&ta, "client") == 90).await;
    track(&ta, "client", 5);
    eventually(10, "b reads 95", || read(&tb, "client") == 95).await;

    // Then edge-b restarts, inside the same window: only edge-a can tell it.
    b.shutdown().await;
    drop(tb);
    let (b, tb) = node(&pki, "edge-b", 2_000, rebind(ab).await, &[("edge-a", aa)]);
    eventually(10, "the restarted b reads all 95", || {
        read(&tb, "client") == 95
    })
    .await;
    assert_eq!(read(&ta, "client"), 95);
    assert_eq!(peer(&b, "edge-a").updates_ignored, 0);
    assert_eq!(peer(&a, "edge-b").updates_ignored, 0);
    a.shutdown().await;
    b.shutdown().await;
}

/// The quota and the rolling restart together: edge-a restarts twice and
/// then edge-b once, all inside one window. Edge-a's two earlier runs are
/// kept as the larger of the two (90, not 110), and every process, however
/// it learned of them, reads the same.
#[tokio::test]
async fn a_rolling_restart_after_two_restarts_reads_the_same_everywhere() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let (mut a, mut ta) = node(&pki, "edge-a", 1, la, &[("edge-b", ab)]);
    let (b, tb) = node(&pki, "edge-b", 2, lb, &[("edge-a", aa)]);
    track(&ta, "client", 90);
    eventually(10, "b holds a's 90", || read(&tb, "client") == 90).await;
    // The second run counts 20 (b reads the sum, 110), the third 5.
    for (incarnation, more, on_a, on_b) in [(1_000, 20, 110, 110), (2_000, 5, 95, 95)] {
        a.shutdown().await;
        drop(ta);
        (a, ta) = node(
            &pki,
            "edge-a",
            incarnation,
            rebind(aa).await,
            &[("edge-b", ab)],
        );
        track(&ta, "client", more);
        eventually(10, "a has its earlier runs back", || {
            read(&ta, "client") == on_a
        })
        .await;
        eventually(10, "b has a's new run", || read(&tb, "client") == on_b).await;
    }
    assert_eq!(tb.shared_stats().folds, 1);
    b.shutdown().await;
    drop(tb);
    let (b, tb) = node(&pki, "edge-b", 3_000, rebind(ab).await, &[("edge-a", aa)]);
    eventually(10, "the restarted b reads what a reads", || {
        read(&tb, "client") == 95
    })
    .await;
    assert_eq!(read(&ta, "client"), 95);
    // Counting goes on from there on both.
    track(&tb, "client", 3);
    eventually(10, "a reads b's 3", || read(&ta, "client") == 98).await;
    assert_eq!(read(&tb, "client"), 98);
    a.shutdown().await;
    b.shutdown().await;
}

/// Regression (I3): nothing tested a partition. Both nodes count while
/// they cannot reach each other; when the link returns, each reads the sum
/// of both, exactly: nothing lost, nothing counted twice by the resync.
#[tokio::test]
async fn a_partition_heals_to_the_exact_sum() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    // Each node reaches the other only through a proxy with a cut switch.
    let to_a = proxy(la.local_addr().unwrap(), Duration::ZERO).await;
    let to_b = proxy(lb.local_addr().unwrap(), Duration::ZERO).await;
    let (a, ta) = node(&pki, "edge-a", 1, la, &[("edge-b", to_b.addr)]);
    let (b, tb) = node(&pki, "edge-b", 2, lb, &[("edge-a", to_a.addr)]);
    let both_up = || is_up(&a, "edge-b") && is_up(&b, "edge-a");
    eventually(10, "a and b up", both_up).await;
    track(&ta, "client", 10);
    track(&tb, "client", 20);
    eventually(10, "both read 30", || {
        read(&ta, "client") == 30 && read(&tb, "client") == 30
    })
    .await;
    let resyncs = (peer(&a, "edge-b").resyncs, peer(&b, "edge-a").resyncs);

    // The cut: every connection between them is closed and none gets through.
    for p in [&to_a, &to_b] {
        p.cut.send_replace(true);
    }
    eventually(10, "both see the link down", || {
        !is_up(&a, "edge-b") && !is_up(&b, "edge-a")
    })
    .await;
    eventually(10, "no connection is left open", || {
        to_a.active.load(Ordering::SeqCst) + to_b.active.load(Ordering::SeqCst) == 0
    })
    .await;
    // Both count during the cut, on a key they share and on one of their own.
    track(&ta, "client", 7);
    track(&tb, "client", 9);
    track(&ta, "only-a", 4);
    track(&tb, "only-b", 6);
    // Each enforces on its own count plus the last it received.
    assert_eq!(read(&ta, "client"), 37);
    assert_eq!(read(&tb, "client"), 39);
    // A batch interval passes with the link down: the changes are taken
    // and have no link to go to, so only the resync can carry them.
    let attempts = to_a.total.load(Ordering::SeqCst) + to_b.total.load(Ordering::SeqCst);
    eventually(20, "a redial was refused during the cut", || {
        to_a.total.load(Ordering::SeqCst) + to_b.total.load(Ordering::SeqCst) > attempts
    })
    .await;
    assert_eq!(
        (ta.shared_stats().changed_pending, read(&tb, "only-a")),
        (0, 0)
    );
    assert_eq!(read(&ta, "only-b"), 0);
    assert!(!is_up(&a, "edge-b") && !is_up(&b, "edge-a"));

    // The heal.
    for p in [&to_a, &to_b] {
        p.cut.send_replace(false);
    }
    eventually(30, "a and b up again", both_up).await;
    eventually(10, "both read the exact sum", || {
        read(&ta, "client") == 46 && read(&tb, "client") == 46
    })
    .await;
    for t in [&ta, &tb] {
        assert_eq!((read(t, "only-a"), read(t, "only-b")), (4, 6));
    }
    assert!(peer(&a, "edge-b").resyncs > resyncs.0);
    assert!(peer(&b, "edge-a").resyncs > resyncs.1);
    // And no more: after a later batch each way, the sums have not moved.
    track(&ta, "after-a", 1);
    track(&tb, "after-b", 1);
    eventually(10, "a later batch arrived each way", || {
        read(&tb, "after-a") == 1 && read(&ta, "after-b") == 1
    })
    .await;
    for t in [&ta, &tb] {
        assert_eq!(read(t, "client"), 46);
        assert_eq!((read(t, "only-a"), read(t, "only-b")), (4, 6));
        assert_eq!(t.shared_stats().folds, 0);
    }
    assert_eq!(peer(&a, "edge-b").updates_ignored, 0);
    assert_eq!(peer(&b, "edge-a").updates_ignored, 0);
    a.shutdown().await;
    b.shutdown().await;
}

/// Regression (N1), through two real meshes: edge-a restarts twice inside
/// the window while edge-b stays up. Edge-a's third process holds runs 1
/// and 2 as one place (the larger, 90) and passes it on; edge-b, which
/// held them apart (93), stored it as run 2 beside run 1 and read 180.
/// At no step may either node read above the truth or under the largest
/// run. Break-and-prove: without `aggregate` set in `apply`, edge-b reads
/// 180.
#[tokio::test]
async fn a_double_restart_is_never_counted_twice_by_a_peer_that_stayed_up() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    // Through proxies with a cut switch, to make the link resync again.
    let to_a = proxy(aa, Duration::ZERO).await;
    let to_b = proxy(ab, Duration::ZERO).await;
    let (a, ta) = node(&pki, "edge-a", 1, la, &[("edge-b", to_b.addr)]);
    let (b, tb) = node(&pki, "edge-b", 2, lb, &[("edge-a", to_a.addr)]);
    // Polls until `done`, checking the bounds on edge-b at every look.
    // From then on edge-b holds run 1, the largest run there will be.
    async fn within(what: &str, tb: &Table, truth: u64, mut done: impl FnMut() -> bool) {
        eventually(30, what, || {
            let read = read(tb, "client");
            assert!(
                read <= truth,
                "{what}: b reads {read}, the truth is {truth}"
            );
            assert!(read >= 90, "{what}: b reads {read}, under run 1's 90");
            done()
        })
        .await;
    }
    track(&ta, "client", 90);
    eventually(10, "b holds run 1", || read(&tb, "client") == 90).await;

    a.shutdown().await;
    drop(ta);
    let (a, ta) = node(
        &pki,
        "edge-a",
        1_000,
        rebind(aa).await,
        &[("edge-b", to_b.addr)],
    );
    track(&ta, "client", 3);
    within("both read 93", &tb, 93, || {
        read(&ta, "client") == 93 && read(&tb, "client") == 93
    })
    .await;

    // The third process counts nothing on the key: it holds runs 1 and 2
    // as one place, the larger of them.
    a.shutdown().await;
    drop(ta);
    let (a, ta) = node(
        &pki,
        "edge-a",
        2_000,
        rebind(aa).await,
        &[("edge-b", to_b.addr)],
    );
    within("a has its earlier runs back, as one", &tb, 93, || {
        read(&ta, "client") == 90
    })
    .await;
    // Whether its first resync left before it had them is a race. A second
    // resync, after a cut, certainly passes the place on. "seen" follows the
    // resync on the link, so once edge-b has it, it has merged the resync.
    for p in [&to_a, &to_b] {
        p.cut.send_replace(true);
    }
    within("the link is down", &tb, 93, || {
        !is_up(&a, "edge-b") && !is_up(&b, "edge-a")
    })
    .await;
    for p in [&to_a, &to_b] {
        p.cut.send_replace(false);
    }
    within("the link is back", &tb, 93, || {
        is_up(&a, "edge-b") && is_up(&b, "edge-a")
    })
    .await;
    track(&ta, "seen", 1);
    within("b merged a's second resync", &tb, 93, || {
        read(&tb, "seen") == 1
    })
    .await;
    assert_eq!(
        read(&tb, "client"),
        90,
        "the larger run, not both and not 180"
    );
    assert_eq!(tb.shared_stats().folds, 1);

    track(&ta, "client", 1);
    within("both read 91", &tb, 94, || {
        read(&ta, "client") == 91 && read(&tb, "client") == 91
    })
    .await;
    track(&tb, "client", 2);
    within("both read 93", &tb, 96, || {
        read(&ta, "client") == 93 && read(&tb, "client") == 93
    })
    .await;
    assert_eq!(peer(&a, "edge-b").updates_ignored, 0);
    assert_eq!(peer(&b, "edge-a").updates_ignored, 0);
    a.shutdown().await;
    b.shutdown().await;
}

/// Every update of the first resync on a raw link, up to its `ResyncDone`.
async fn first_resync(raw: &mut Raw) -> Vec<WireUpdate> {
    let mut got = Vec::new();
    loop {
        let frame = tokio::time::timeout(Duration::from_secs(10), raw.next()).await;
        match frame.expect("no ResyncDone within 10 s") {
            Some(Frame::Updates { updates, .. }) => got.extend(updates),
            Some(Frame::ResyncDone { .. }) => return got,
            Some(_) => {}
            None => panic!("the link closed before ResyncDone"),
        }
    }
}

/// A folded place labelled with a process's own incarnation exists on a
/// peer once a later process of that node has linked (a binary upgrade).
/// Returned to the old, draining process under that label it would be
/// taken as that process's own count, and the earlier runs in it, which the
/// old process also holds apart, would be counted twice there. It is sent to
/// the later process only. Break-and-prove: without the check on
/// `aggregate` in `send_updates`, the old process is sent 50.
#[tokio::test]
async fn a_folded_place_is_not_returned_to_the_process_it_is_named_for() {
    let pki = Pki::new();
    let (d, t, addr) = acceptor(&pki).await;
    let cert = pki.node("edge-b");
    let offers = || vec![offer("t", 1)];
    // The old process (7) counts 20; the new one (8) passes on its place
    // for earlier runs, labelled 7, holding an earlier run's 50.
    let mut old = raw_peer_as(addr, "edge-d", &pki, &cert, "edge-b", 7, offers()).await;
    eventually(10, "the old process is up", || is_up(&d, "edge-b")).await;
    old.send(&Frame::Updates {
        table: 0,
        updates: vec![minted("client", "edge-b", 7, 20)],
    })
    .await;
    eventually(10, "d holds the old process's 20", || {
        read(&t, "client") == 20
    })
    .await;
    let mut new = raw_peer_as(addr, "edge-d", &pki, &cert, "edge-b", 8, offers()).await;
    new.send(&Frame::Updates {
        table: 0,
        updates: vec![minted("client", "edge-b", 7, 50)],
    })
    .await;
    eventually(10, "d holds the passed-on 50", || read(&t, "client") == 50).await;
    drop(old);
    drop(new);
    eventually(10, "both links ended", || {
        peer(&d, "edge-b").disconnects == 2
    })
    .await;

    // The old process links again (its link dropped during the drain).
    let named_7 = |got: &[WireUpdate]| -> Vec<u64> {
        got.iter()
            .filter(|u| u.origin_node == "edge-b" && u.incarnation == 7)
            .map(|u| u.cur)
            .collect()
    };
    let mut old = raw_peer_as(addr, "edge-d", &pki, &cert, "edge-b", 7, offers()).await;
    let got = first_resync(&mut old).await;
    assert_eq!(
        named_7(&got),
        Vec::<u64>::new(),
        "sent to the process it names"
    );
    // A later process is sent it: for that one it is an earlier run.
    let mut new = raw_peer_as(addr, "edge-d", &pki, &cert, "edge-b", 8, offers()).await;
    let got = first_resync(&mut new).await;
    assert_eq!(named_7(&got), vec![50]);
    d.shutdown().await;
}

/// What a raw peer has read from the mesh.
#[derive(Default)]
struct Seen {
    keys: std::collections::HashSet<Vec<u8>>,
    resync_done: usize,
}

#[tokio::test]
async fn queue_overflow_resyncs() {
    // The queue bound is lowered for the test so the overflow does not
    // depend on how fast this machine inserts keys: all KEYS changes are
    // made without yielding, so one batch takes them all and queues them in
    // one synchronous pass, past QUEUE whatever the writer has drained.
    const KEYS: usize = 10_000;
    const QUEUE: usize = 2_000;
    let logs = Logs::capture();
    let pki = Pki::new();
    let lb = bind().await;
    let ab = lb.local_addr().unwrap();
    let dead = dead_addr().await;
    let tb = table_with(fixed(), 2, 20_000, WINDOW);
    let mut cfg = config(
        "edge-b",
        2,
        pki.tls("edge-b"),
        nodes(&[("edge-a", dead)]),
        one_table(&tb),
        fixed(),
    );
    cfg.queue_max = QUEUE;
    let b = Mesh::start(lb, cfg);
    // A peer that reads every frame and keeps pinging.
    let raw = raw_peer(ab, "edge-b", &pki, &pki.node("edge-a"), "edge-a").await;
    eventually(10, "b up with the peer", || is_up(&b, "edge-a")).await;
    let Raw { s, buf } = raw;
    let (mut rd, mut wr) = tokio::io::split(s);
    let seen = Arc::new(Mutex::new(Seen::default()));
    let reader = {
        let seen = seen.clone();
        tokio::spawn(async move {
            let mut buf = buf;
            let mut chunk = vec![0; MAX_WIRE];
            loop {
                while let Ok(Some((f, used))) = decode(&buf) {
                    buf.drain(..used);
                    let mut seen = seen.lock().unwrap();
                    match f {
                        Frame::Updates { updates, .. } => {
                            seen.keys.extend(updates.into_iter().map(|u| u.key));
                        }
                        Frame::ResyncDone { .. } => seen.resync_done += 1,
                        _ => {}
                    }
                }
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        })
    };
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
    eventually(10, "the first resync is done", || {
        seen.lock().unwrap().resync_done == 1
    })
    .await;
    let before = peer(&b, "edge-a");
    assert_eq!(before.resyncs, 1);

    let mut most = 0;
    for i in 0..KEYS {
        tb.track(&key(&format!("key-{i}")));
    }
    eventually(10, "the queue overflowed", || {
        most = most.max(peer(&b, "edge-a").queue);
        logs.count(&["node=edge-b", "queue overflow"]) >= 1
    })
    .await;

    // On the same link, the overflow is caught up by a full resync.
    eventually(60, "the peer has every key and a second ResyncDone", || {
        most = most.max(peer(&b, "edge-a").queue);
        let s = seen.lock().unwrap();
        s.keys.len() == KEYS && s.resync_done >= 2
    })
    .await;
    assert!(most <= QUEUE, "queue reached {most}");
    let after = peer(&b, "edge-a");
    assert!(after.resyncs > before.resyncs, "{after:?}");
    assert_eq!(
        after.disconnects, before.disconnects,
        "the same link throughout"
    );
    assert_eq!(after.state, LinkState::Up);
    reader.abort();
    pinger.abort();
    b.shutdown().await;
}

/// Regression (I2): a resync never sent what was queued while it ran. A
/// resync long enough for the queue to pass its bound was started over when
/// it ended, and the next one the same, for ever: every change reached the
/// peer only by a resync that was already out of date.
///
/// The queue bound is lowered so that the resync outlasts it at a rate of
/// changes a tenth of what a link carries (about 5,000 updates a second
/// against 51,200).
#[tokio::test]
async fn a_resync_under_load_sends_the_queue_and_is_not_started_over() {
    const KEYS: usize = 150_000;
    const QUEUE: usize = 2_000;
    /// Keys changed in each batch interval while the resync runs.
    const BATCH: usize = 500;
    let logs = Logs::capture();
    let pki = Pki::new();
    let lb = bind().await;
    let ab = lb.local_addr().unwrap();
    let dead = dead_addr().await;
    let tb = table_with(fixed(), 2, 4 * KEYS, WINDOW);
    for i in 0..KEYS {
        tb.track(&key(&format!("key-{i}")));
    }
    // Taken here, so the queue starts empty whatever the pump saw.
    let mut taken = Vec::new();
    while {
        taken.clear();
        tb.take_changed(512, &mut taken);
        !taken.is_empty()
    } {}
    let mut cfg = config(
        "edge-b",
        2,
        pki.tls("edge-b"),
        nodes(&[("edge-a", dead)]),
        one_table(&tb),
        fixed(),
    );
    cfg.queue_max = QUEUE;
    let b = Mesh::start(lb, cfg);
    let raw = raw_peer(ab, "edge-b", &pki, &pki.node("edge-a"), "edge-a").await;
    let Raw { s, buf } = raw;
    let (mut rd, mut wr) = tokio::io::split(s);
    // The peer: reads every frame, remembers the highest count per key of
    // the keys under load, and keeps pinging.
    let seen = Arc::new(Mutex::new((0usize, std::collections::HashMap::new())));
    let reader = {
        let seen = seen.clone();
        tokio::spawn(async move {
            let mut buf = buf;
            let mut chunk = vec![0; MAX_WIRE];
            loop {
                while let Ok(Some((f, used))) = decode(&buf) {
                    buf.drain(..used);
                    let mut seen = seen.lock().unwrap();
                    match f {
                        Frame::Updates { updates, .. } => {
                            for u in updates {
                                if u.key.starts_with(b"load-") {
                                    let cur: &mut u64 = seen.1.entry(u.key).or_default();
                                    *cur = (*cur).max(u.cur);
                                }
                            }
                        }
                        Frame::ResyncDone { .. } => seen.0 += 1,
                        _ => {}
                    }
                }
                match rd.read(&mut chunk).await {
                    Ok(0) | Err(_) => return,
                    Ok(n) => buf.extend_from_slice(&chunk[..n]),
                }
            }
        })
    };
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
    eventually(10, "b up with the peer", || is_up(&b, "edge-a")).await;

    // The steady load: BATCH keys change every batch interval, until the
    // resync that began with the link is done.
    let load: Vec<Key> = (0..BATCH).map(|i| key(&format!("load-{i}"))).collect();
    let mut rounds = 0u64;
    let mut most = 0;
    let deadline = Instant::now() + Duration::from_secs(120);
    while seen.lock().unwrap().0 == 0 {
        assert!(Instant::now() < deadline, "the resync never finished");
        for k in &load {
            tb.track(k);
        }
        rounds += 1;
        most = most.max(peer(&b, "edge-a").queue);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let queued = usize::try_from(rounds).unwrap() * BATCH;
    assert!(
        queued > 2 * QUEUE,
        "the resync did not outlast the queue ({queued} changes against {QUEUE}): \
         the test checks nothing"
    );
    // Everything queued arrives, and nothing was dropped on the way.
    eventually(20, "the peer has every change", || {
        most = most.max(peer(&b, "edge-a").queue);
        let seen = seen.lock().unwrap();
        seen.1.len() == BATCH && seen.1.values().all(|&cur| cur == rounds)
    })
    .await;
    eventually(10, "the queue is empty", || peer(&b, "edge-a").queue == 0).await;
    let after = peer(&b, "edge-a");
    assert_eq!(after.resyncs, 1, "the resync was started over: {after:?}");
    assert_eq!(seen.lock().unwrap().0, 1, "one ResyncDone");
    assert_eq!(logs.count(&["node=edge-b", "queue overflow"]), 0);
    assert!(most <= QUEUE, "queue reached {most}");
    assert_eq!((after.disconnects, after.state), (0, LinkState::Up));
    reader.abort();
    pinger.abort();
    b.shutdown().await;
}

/// Whether a `[::]` listener takes both 127.0.0.1 and ::1 here.
async fn dual_stack() -> bool {
    let Ok(l) = TcpListener::bind("[::]:0").await else {
        return false;
    };
    let Ok(addr) = l.local_addr() else {
        return false;
    };
    let port = addr.port();
    let quick = |a: SocketAddr| async move {
        matches!(
            tokio::time::timeout(Duration::from_secs(2), TcpStream::connect(a)).await,
            Ok(Ok(_))
        )
    };
    quick(SocketAddr::from(([127, 0, 0, 1], port))).await
        && quick(SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))).await
}

#[tokio::test]
async fn strangers_cannot_block_a_node() {
    // Strangers and the node must come from different addresses. Loopback
    // gives two only on a dual-stack host (127.0.0.1 and ::1). Elsewhere
    // (IPv6 off, or bindv6only) this test proves nothing and is skipped; the
    // admission rule itself is proven by the unit test
    // `mesh::tests::strangers_never_take_a_nodes_handshake_slots`.
    if !dual_stack().await {
        eprintln!("skipping strangers_cannot_block_a_node: no dual-stack loopback on this host");
        return;
    }
    let pki = Pki::new();
    // B listens on both families. Node a is configured at ::1; strangers
    // come from 127.0.0.1, so they are not a configured node's address.
    let lb = TcpListener::bind("[::]:0").await.unwrap();
    let port = lb.local_addr().unwrap().port();
    let la = TcpListener::bind("[::1]:0").await.unwrap();
    let aa = la.local_addr().unwrap();
    let ab: SocketAddr = format!("[::1]:{port}").parse().unwrap();
    let tb = table(2);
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
    // Strangers keep idle connections open, more than any shared pool.
    let mut idle = Vec::new();
    for _ in 0..32 {
        idle.push(TcpStream::connect(("127.0.0.1", port)).await.unwrap());
    }
    // ... and keep opening more, never closing one (a closed one would free
    // its slot at once).
    let flood = tokio::spawn(async move {
        while idle.len() < 200 {
            if let Ok(c) = TcpStream::connect(("127.0.0.1", port)).await {
                idle.push(c);
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        std::future::pending::<()>().await;
    });
    tokio::time::sleep(Duration::from_millis(200)).await;
    let ta = table(1);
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
    // Well inside the 5 s the strangers' handshakes may hold their slots.
    eventually(4, "a's link is up despite the strangers", || {
        is_up(&a, "edge-b") && is_up(&b, "edge-a")
    })
    .await;
    track(&ta, "k", 2);
    eventually(10, "b reads a", || read(&tb, "k") == 2).await;
    flood.abort();
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn two_links_report_the_newest_process() {
    let pki = Pki::new();
    let (d, _t, addr) = acceptor(&pki).await;
    let c = pki.node("edge-b");
    // The newer process (8) agrees on t; the older (7), connecting second,
    // offers a different definition.
    let _new = raw_peer_as(addr, "edge-d", &pki, &c, "edge-b", 8, vec![offer("t", 1)]).await;
    eventually(10, "first link up", || is_up(&d, "edge-b")).await;
    let _old = raw_peer_as(addr, "edge-d", &pki, &c, "edge-b", 7, vec![offer("t", 9)]).await;
    tokio::time::sleep(Duration::from_millis(300)).await;
    let s = peer(&d, "edge-b");
    assert_eq!(s.state, LinkState::Up);
    assert_eq!((s.tables_agreed, s.tables_refused), (1, 0), "{s:?}");
    assert_eq!(s.disconnects, 0, "two processes of one node keep two links");
    d.shutdown().await;
}

#[tokio::test]
async fn flood_is_disconnected() {
    let logs = Logs::capture();
    let pki = Pki::new();
    let (d, _t, addr) = acceptor(&pki).await;
    let mut raw = raw_peer(addr, "edge-d", &pki, &pki.node("edge-b"), "edge-b").await;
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
        [(&a, "edge-b"), (&a, "edge-c"), (&b, "edge-a")]
            .into_iter()
            .chain([(&b, "edge-c"), (&c, "edge-a"), (&c, "edge-b")])
            .all(|(m, other)| is_up(m, other))
    })
    .await;
    // Three nodes count one key: each reads the sum of all three, exactly.
    // No node relays, so a sum above it would be a count taken twice.
    let all = [&ta, &tb, &tc];
    track(&ta, "sum", 3);
    track(&tb, "sum", 5);
    track(&tc, "sum", 11);
    eventually(10, "every node reads 3 + 5 + 11", || {
        all.iter().all(|t| read(t, "sum") == 19)
    })
    .await;
    // And it stays the sum once every node has sent a later batch.
    for (n, t) in all.iter().enumerate() {
        track(t, &format!("later-{n}"), 1);
    }
    eventually(10, "a later batch from every node arrived", || {
        all.iter()
            .all(|t| (0..3).all(|n| read(t, &format!("later-{n}")) == 1))
    })
    .await;
    for t in all {
        assert_eq!(read(t, "sum"), 19);
    }
    for (m, others) in [
        (&a, ["edge-b", "edge-c"]),
        (&b, ["edge-a", "edge-c"]),
        (&c, ["edge-a", "edge-b"]),
    ] {
        for other in others {
            assert_eq!(peer(m, other).updates_ignored, 0);
        }
    }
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
    let raw = raw_peer(addr, "edge-d", &pki, &pki.node("edge-b"), "edge-b").await;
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

#[tokio::test]
async fn higher_named_new_process_links_during_a_drain() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    let (ta, ua, tb1) = (table(1), table(1), table(2));
    let a = Mesh::start(
        la,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", ab)]),
            BTreeMap::from([
                ("t".to_string(), shared(&ta, 1)),
                ("u".to_string(), shared(&ua, 5)),
            ]),
            fixed(),
        ),
    );
    // The old edge-b process owns the configured address.
    let b1 = Mesh::start(
        lb,
        config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", aa)]),
            one_table(&tb1),
            fixed(),
        ),
    );
    eventually(10, "a and the old b up", || {
        is_up(&a, "edge-b") && is_up(&b1, "edge-a")
    })
    .await;
    track(&ta, "x", 5);
    track(&tb1, "y", 4);
    eventually(10, "counts flow with the old b", || {
        read(&tb1, "x") == 5 && read(&ta, "y") == 4
    })
    .await;
    assert_eq!(peer(&a, "edge-b").tables_refused, 0);

    // The new edge-b process: a new incarnation. edge-a stays linked to the
    // old one and has a single address for edge-b, so it does not dial the
    // new one; the new process has its own listener nobody dials and reaches
    // edge-a by the fallback dial. It also offers a table `u` that differs
    // from a's, so a's status shows which process it reports.
    let (tb2, ub2) = (table(3), table(3));
    let b2 = Mesh::start(
        bind().await,
        config(
            "edge-b",
            3,
            pki.tls("edge-b"),
            nodes(&[("edge-a", aa)]),
            BTreeMap::from([
                ("t".to_string(), shared(&tb2, 1)),
                ("u".to_string(), shared(&ub2, 6)),
            ]),
            fixed(),
        ),
    );
    eventually(10, "the new b links to a", || is_up(&b2, "edge-a")).await;
    eventually(
        10,
        "the new b gets a's counts and its old process's back",
        || read(&tb2, "x") == 5 && read(&tb2, "y") == 4,
    )
    .await;
    // Two links on a, one per process: both carry a's counts, and a's status
    // shows the newest process (3), which refuses `u`.
    track(&ta, "w", 2);
    track(&tb2, "z", 3);
    eventually(10, "both b processes read a, a reads the new b", || {
        read(&tb1, "w") == 2 && read(&tb2, "w") == 2 && read(&ta, "z") == 3
    })
    .await;
    let s = peer(&a, "edge-b");
    assert_eq!(
        (s.state, s.tables_agreed, s.tables_refused),
        (LinkState::Up, 1, 1),
        "{s:?}"
    );
    let b2_before = peer(&b2, "edge-a");

    // The old process exits: the new link stays, with no reconnect.
    b1.shutdown().await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    track(&ta, "v", 1);
    eventually(10, "the new b still reads a", || read(&tb2, "v") == 1).await;
    let b2_after = peer(&b2, "edge-a");
    assert_eq!(b2_after.state, LinkState::Up);
    assert_eq!(b2_after.disconnects, b2_before.disconnects, "no reconnect");
    assert!(is_up(&a, "edge-b"));
    a.shutdown().await;
    b2.shutdown().await;
}

#[tokio::test]
async fn simultaneous_dials_keep_one_connection() {
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let (aa, ab) = (la.local_addr().unwrap(), lb.local_addr().unwrap());
    // a's first dial to b is held past the fallback delay, so b (the higher
    // name, no link for that long) dials a as well: one connection each way
    // for the same pair of processes. The test shortens the fallback delay to
    // 300 ms and lengthens the handshake timeout to 20 s, so the 4 s hold is
    // far from both whatever the machine's load.
    let to_a = proxy(aa, Duration::ZERO).await;
    let to_b = proxy(ab, Duration::from_millis(4_000)).await;
    let (ta, tb) = (table(1), table(2));
    let quick = |mut cfg: MeshConfig| {
        cfg.fallback_dial_after = Duration::from_millis(300);
        cfg.handshake_timeout = Duration::from_secs(20);
        cfg
    };
    let b = Mesh::start(
        lb,
        quick(config(
            "edge-b",
            2,
            pki.tls("edge-b"),
            nodes(&[("edge-a", to_a.addr)]),
            one_table(&tb),
            fixed(),
        )),
    );
    let a = Mesh::start(
        la,
        quick(config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", to_b.addr)]),
            one_table(&ta),
            fixed(),
        )),
    );
    eventually(10, "b's fallback dial reached a", || {
        to_a.total.load(Ordering::SeqCst) == 1 && is_up(&a, "edge-b") && is_up(&b, "edge-a")
    })
    .await;
    // a's held dial completes; it was dialed by the lower name and wins on
    // both sides; b's fallback connection is closed quietly after the grace.
    eventually(15, "only a's connection is left", || {
        to_a.active.load(Ordering::SeqCst) == 0
    })
    .await;
    assert_eq!(to_b.total.load(Ordering::SeqCst), 1, "a dialed once");
    assert_eq!(
        to_b.active.load(Ordering::SeqCst),
        1,
        "a's connection is the link"
    );
    assert_eq!(to_a.total.load(Ordering::SeqCst), 1, "b dialed once");
    for (m, other) in [(&a, "edge-b"), (&b, "edge-a")] {
        let s = peer(m, other);
        assert_eq!((s.state, s.disconnects), (LinkState::Up, 0), "{s:?}");
    }
    track(&ta, "k", 2);
    eventually(10, "counts flow on the remaining link", || {
        read(&tb, "k") == 2
    })
    .await;
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(to_b.active.load(Ordering::SeqCst), 1);
    assert_eq!(to_a.total.load(Ordering::SeqCst), 1, "no new fallback dial");
    a.shutdown().await;
    b.shutdown().await;
}

/// Regression caught: a higher-named process waits the fallback time again
/// after a link it dialed itself has ended (the pair would be without counts
/// for that long at every reconnect), or never redials it.
#[tokio::test]
async fn a_higher_name_redials_its_own_link_at_once() {
    // Long against the redial delay (at most 250 ms here), short against the
    // 3 s default, so the first link does not take long to come up.
    const FALLBACK: Duration = Duration::from_secs(2);
    let pki = Pki::new();
    let (la, lb) = (bind().await, bind().await);
    let aa = la.local_addr().unwrap();
    // a, the lower name, has an address for b that nothing listens on: every
    // link of the pair is one b dialed.
    let dead = dead_addr().await;
    let (to_a, dials) = counting_proxy(aa).await;
    let (ta, tb) = (table(1), table(2));
    let begun = Instant::now();
    let a = Mesh::start(
        la,
        config(
            "edge-a",
            1,
            pki.tls("edge-a"),
            nodes(&[("edge-b", dead)]),
            one_table(&ta),
            fixed(),
        ),
    );
    let mut cfg = config(
        "edge-b",
        2,
        pki.tls("edge-b"),
        nodes(&[("edge-a", to_a)]),
        one_table(&tb),
        fixed(),
    );
    cfg.fallback_dial_after = FALLBACK;
    let b = Mesh::start(lb, cfg);
    eventually(10, "b's fallback dial is the link", || {
        is_up(&a, "edge-b") && is_up(&b, "edge-a")
    })
    .await;
    // The first dial did wait: the delay is in force for this mesh.
    assert!(begun.elapsed() >= FALLBACK, "b dialed before its fallback");
    assert_eq!(dials.load(Ordering::SeqCst), 1);
    let before = peer(&b, "edge-a").disconnects;

    // a drops the link (b removed and added back): b's own dialed link ends.
    let ended = Instant::now();
    a.reconfigure(nodes(&[]), one_table(&ta));
    a.reconfigure(nodes(&[("edge-b", dead)]), one_table(&ta));
    eventually(10, "b dials again and the link is back", || {
        dials.load(Ordering::SeqCst) >= 2
            && peer(&b, "edge-a").disconnects > before
            && is_up(&a, "edge-b")
            && is_up(&b, "edge-a")
    })
    .await;
    let took = ended.elapsed();
    assert!(
        took < FALLBACK,
        "b waited its fallback again before redialing: {took:?}"
    );
    track(&tb, "k", 3);
    eventually(10, "counts flow on the redialed link", || {
        read(&ta, "k") == 3
    })
    .await;
    a.shutdown().await;
    b.shutdown().await;
}

#[tokio::test]
async fn retired_links_are_capped_and_get_no_data() {
    let pki = Pki::new();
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
    track(&ta, "k", 3);
    eventually(10, "honest link up with data", || {
        is_up(&a, "edge-b") && read(&tb, "k") == 3
    })
    .await;
    let before = peer(&a, "edge-b");
    // 20 connections dialed "by edge-b" (the higher name) with b's live
    // incarnation: each loses the tie-break to a's lower-dialed link.
    let cert = pki.node("edge-b");
    let mut most = 0;
    let burst = async {
        let mut out = Vec::new();
        for _ in 0..20 {
            out.push(
                raw_peer_as(aa, "edge-a", &pki, &cert, "edge-b", 2, vec![offer("t", 1)]).await,
            );
        }
        out
    };
    let sample = async {
        for _ in 0..300 {
            most = most.max(a.retired_links());
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    };
    let ((), raws) = tokio::join!(sample, burst);
    assert!(most >= 1, "the burst retired a link");
    assert!(most <= 1, "at most one retired link at a time, saw {most}");
    // New data while the losers are open: none of it may reach them.
    track(&ta, "k", 2);
    eventually(10, "honest link carries the new data", || {
        read(&tb, "k") == 5
    })
    .await;
    for mut raw in raws {
        let _ = tokio::time::timeout(Duration::from_millis(200), async {
            while let Some(f) = raw.next().await {
                assert!(
                    !matches!(f, Frame::Updates { .. } | Frame::ResyncDone { .. }),
                    "table data sent on a retired link: {f:?}"
                );
            }
        })
        .await;
    }
    let after = peer(&a, "edge-b");
    assert_eq!(after.state, LinkState::Up);
    assert_eq!(after.disconnects, before.disconnects, "{after:?}");
    assert_eq!(after.resyncs, before.resyncs, "{after:?}");
    assert!(a.retired_links() <= 1);
    a.shutdown().await;
    b.shutdown().await;
}
