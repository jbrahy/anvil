//! The `[asn]` database and the lookup cache in front of it.
//!
//! The database is a MaxMind DB file already read into memory (no mmap). The cache is
//! sharded like `anvil-stick`'s tables: a lock per shard over an LRU list, bounded in
//! total to the configured size, each entry an AS number or "none" with the time it was
//! looked up. No lock is held while the database is read. Nothing here prints an address:
//! the `Debug` output shows sizes only.

use anvil_stick::Clock;
use maxminddb::{PathElement, Reader};
use parking_lot::Mutex;
use std::collections::HashMap;
use std::collections::hash_map::RandomState;
use std::fmt;
use std::hash::BuildHasher;
use std::net::IpAddr;
use std::sync::Arc;
use std::time::Duration;

const MAX_SHARDS: usize = 64;
const NIL: usize = usize::MAX;
/// The longest database error text kept in a diagnostic.
const MAX_ERROR_LEN: usize = 200;
/// Data records read at load, at most, looking for one with an AS number.
const MAX_PROBE_RECORDS: usize = 1_000;
const NUMBER_FIELD: &str = "autonomous_system_number";

/// Where the cache gets an answer it does not hold. An IPv4-mapped IPv6 address is
/// already folded to IPv4 when it gets here.
pub trait AsnSource: Send + Sync {
    /// The AS number of `ip`, or `None` when the source has none for it.
    fn lookup(&self, ip: IpAddr) -> Option<u32>;
}

/// An opened ASN database.
pub struct AsnLookup {
    reader: Reader<Arc<[u8]>>,
}

impl fmt::Debug for AsnLookup {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsnLookup")
            .field("database_type", &self.reader.metadata().database_type)
            .field("nodes", &self.reader.metadata().node_count)
            .finish_non_exhaustive()
    }
}

/// `text` on one line, cut to `MAX_ERROR_LEN` characters.
fn short(text: String) -> String {
    text.chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(MAX_ERROR_LEN)
        .collect()
}

impl AsnLookup {
    /// Opens `bytes` as an ASN database: it must parse, pass the reader's full
    /// verification (every tree node and data record), say in its `database_type` that it
    /// is an ASN database, and have a `u32` `autonomous_system_number` in one of its first
    /// records (`probe`). The error is one line and names no address.
    pub fn from_bytes(bytes: Arc<[u8]>) -> Result<AsnLookup, String> {
        let invalid =
            |e: maxminddb::MaxMindDbError| short(format!("is not a valid MaxMind DB file: {e}"));
        let reader = Reader::from_source(bytes).map_err(invalid)?;
        reader.verify().map_err(invalid)?;
        let kind = &reader.metadata().database_type;
        if !kind.to_ascii_lowercase().contains("asn") {
            return Err(short(format!(
                "is not an ASN database (its database_type is {kind:?})"
            )));
        }
        probe(&reader)?;
        Ok(AsnLookup { reader })
    }

    /// The database's `database_type`.
    pub fn database_type(&self) -> &str {
        &self.reader.metadata().database_type
    }
}

/// Reads data records in tree order, at most `MAX_PROBE_RECORDS`, until one holds a `u32`
/// `autonomous_system_number`. A record without the field is skipped (real databases have
/// some); one whose field is not a `u32` refuses the database, as does reaching the end or
/// the bound without a number: such a database would answer `None` for every client.
/// Only `decode_path` is called on each record (`network()` can panic).
fn probe(reader: &Reader<Arc<[u8]>>) -> Result<(), String> {
    let networks = reader
        .networks(Default::default())
        .map_err(|e| short(format!("is not a valid MaxMind DB file: {e}")))?;
    for item in networks.take(MAX_PROBE_RECORDS) {
        let found = item.map_err(|e| short(format!("is not a valid MaxMind DB file: {e}")))?;
        match found.decode_path::<u32>(&[PathElement::Key(NUMBER_FIELD)]) {
            Ok(Some(_)) => return Ok(()),
            Ok(None) => {}
            Err(_) => {
                return Err(format!(
                    "is not an ASN database the asn matcher can read: a record has an \
                     {NUMBER_FIELD} that is not an unsigned 32-bit number"
                ));
            }
        }
    }
    Err(format!(
        "is not an ASN database the asn matcher can read: it has no record with an \
         {NUMBER_FIELD} (unsigned 32-bit) in its first {MAX_PROBE_RECORDS} records"
    ))
}

impl AsnSource for AsnLookup {
    /// The record's `autonomous_system_number`. No record, a record without the field,
    /// an IPv6 address in an IPv4 database and a record that does not decode are all
    /// `None`; nothing here panics on a bad record.
    fn lookup(&self, ip: IpAddr) -> Option<u32> {
        let found = self.reader.lookup(ip.to_canonical()).ok()?;
        found
            .decode_path::<u32>(&[PathElement::Key("autonomous_system_number")])
            .ok()
            .flatten()
    }
}

struct Node {
    key: IpAddr,
    asn: Option<u32>,
    at: u64,
    prev: usize,
    next: usize,
}

/// One shard: a map into a node list ordered most recently used first. Nodes are never
/// freed, only reused, so the list never holds more than `cap` nodes.
struct Shard {
    cap: usize,
    map: HashMap<IpAddr, usize>,
    nodes: Vec<Node>,
    head: usize,
    tail: usize,
}

impl Shard {
    fn new(cap: usize) -> Shard {
        Shard {
            cap,
            map: HashMap::new(),
            nodes: Vec::new(),
            head: NIL,
            tail: NIL,
        }
    }

    fn unlink(&mut self, i: usize) {
        let (p, n) = (self.nodes[i].prev, self.nodes[i].next);
        if p == NIL {
            self.head = n;
        } else {
            self.nodes[p].next = n;
        }
        if n == NIL {
            self.tail = p;
        } else {
            self.nodes[n].prev = p;
        }
    }

    fn push_front(&mut self, i: usize) {
        self.nodes[i].prev = NIL;
        self.nodes[i].next = self.head;
        if self.head == NIL {
            self.tail = i;
        } else {
            let h = self.head;
            self.nodes[h].prev = i;
        }
        self.head = i;
    }

    /// The cached answer for `key` when it is younger than `ttl`; `touch` marks it used.
    fn fresh(&mut self, key: &IpAddr, now: u64, ttl: u64, touch: bool) -> Option<Option<u32>> {
        let i = *self.map.get(key)?;
        if now.saturating_sub(self.nodes[i].at) >= ttl {
            return None;
        }
        if touch && self.head != i {
            self.unlink(i);
            self.push_front(i);
        }
        Some(self.nodes[i].asn)
    }

    /// Stores an answer: in place when the key is held, else in a new node while there
    /// is room, else in the least recently used node.
    fn put(&mut self, key: IpAddr, asn: Option<u32>, now: u64) {
        if let Some(&i) = self.map.get(&key) {
            self.nodes[i].asn = asn;
            self.nodes[i].at = now;
            if self.head != i {
                self.unlink(i);
                self.push_front(i);
            }
            return;
        }
        if self.cap == 0 {
            return;
        }
        let i = if self.nodes.len() < self.cap {
            self.nodes.push(Node {
                key,
                asn,
                at: now,
                prev: NIL,
                next: NIL,
            });
            self.nodes.len() - 1
        } else {
            let i = self.tail;
            self.unlink(i);
            let old = self.nodes[i].key;
            self.map.remove(&old);
            let n = &mut self.nodes[i];
            n.key = key;
            n.asn = asn;
            n.at = now;
            i
        };
        self.push_front(i);
        self.map.insert(key, i);
    }
}

/// The lookup cache, bounded to its size in total across shards.
pub struct AsnCache {
    shards: Box<[Mutex<Shard>]>,
    hasher: RandomState,
    capacity: usize,
    ttl_ms: u64,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for AsnCache {
    /// Sizes only, never a key.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsnCache")
            .field("shards", &self.shards.len())
            .field("capacity", &self.capacity)
            .field("ttl_ms", &self.ttl_ms)
            .finish_non_exhaustive()
    }
}

impl AsnCache {
    /// At most `size` entries, each used for `ttl` after its lookup. Shards split `size`
    /// exactly (the first `size % shards` get one more), so their sum is `size`.
    pub fn new(size: usize, ttl: Duration, clock: Arc<dyn Clock>) -> AsnCache {
        let n = size.clamp(1, MAX_SHARDS);
        let (base, rem) = (size / n, size % n);
        let shards = (0..n)
            .map(|i| Mutex::new(Shard::new(base + usize::from(i < rem))))
            .collect();
        AsnCache {
            shards,
            hasher: RandomState::new(),
            capacity: size,
            ttl_ms: u64::try_from(ttl.as_millis()).unwrap_or(u64::MAX),
            clock,
        }
    }

    fn shard(&self, ip: &IpAddr) -> &Mutex<Shard> {
        let h = self.hasher.hash_one(ip);
        let n = u64::try_from(self.shards.len()).unwrap_or(1);
        &self.shards[usize::try_from(h % n).unwrap_or(0)]
    }

    /// The AS number of `ip`: the cached answer while it is fresh (a cached "none"
    /// included), else `source`'s, which is then cached. IPv4-mapped IPv6 addresses are
    /// the IPv4 address. Two requests missing the same address at once may both ask
    /// `source`; neither holds a lock while it does.
    pub fn get_or_lookup(&self, ip: IpAddr, source: &dyn AsnSource) -> Option<u32> {
        let ip = ip.to_canonical();
        let shard = self.shard(&ip);
        let now = self.clock.now_ms();
        if let Some(hit) = shard.lock().fresh(&ip, now, self.ttl_ms, true) {
            return hit;
        }
        let asn = source.lookup(ip);
        shard.lock().put(ip, asn, now);
        asn
    }

    /// Like `get_or_lookup`, but changes nothing: a fresh entry is read without being
    /// marked used, and a miss is looked up without being stored. For `explain`.
    pub fn peek(&self, ip: IpAddr, source: &dyn AsnSource) -> Option<u32> {
        let ip = ip.to_canonical();
        let now = self.clock.now_ms();
        if let Some(hit) = self.shard(&ip).lock().fresh(&ip, now, self.ttl_ms, false) {
            return hit;
        }
        source.lookup(ip)
    }

    /// Entries held now, fresh or not.
    pub fn len(&self) -> usize {
        self.shards.iter().map(|s| s.lock().map.len()).sum()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// The most entries the cache holds.
    pub fn capacity(&self) -> usize {
        self.capacity
    }
}

/// A compiled `[asn]`: the database and the cache of one config snapshot. A reload makes
/// a new one, so answers never outlive the database they came from.
pub(crate) struct AsnData {
    pub(crate) lookup: AsnLookup,
    pub(crate) cache: AsnCache,
}

impl fmt::Debug for AsnData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AsnData")
            .field("lookup", &self.lookup)
            .field("cache", &self.cache)
            .finish()
    }
}

impl AsnData {
    /// The AS number of `ip`; `read_only` (for `explain`) leaves the cache as it is.
    pub(crate) fn get(&self, ip: IpAddr, read_only: bool) -> Option<u32> {
        if read_only {
            self.cache.peek(ip, &self.lookup)
        } else {
            self.cache.get_or_lookup(ip, &self.lookup)
        }
    }
}
