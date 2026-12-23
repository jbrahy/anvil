//! The peer wire format: hand-written big-endian frames, no serde.
//!
//! Layout of every frame: a 4-byte big-endian length `L` (the bytes that
//! follow, `1 <= L <= MAX_FRAME`), a 1-byte type, then the body (`L - 1`
//! bytes). The body is consumed exactly: bytes left over are an error.
//!
//! | type | frame        | body |
//! |------|--------------|------|
//! | 1    | `Hello`      | version u8, node (u8 len + bytes), incarnation u64, unix_ms u64, count u16, then per table: name (u8 len + bytes), digest 32 bytes |
//! | 2    | `HelloAck`   | unix_ms u64 |
//! | 3    | `Updates`    | table u16, count u16, then per update: key (u16 len + bytes), origin node (u8 len + bytes), incarnation u64, counter u8, bucket u64, cur u64, prev u64 |
//! | 4    | `ResyncDone` | table u16 |
//! | 5    | `Ping`       | empty |
//! | 6    | `Pong`       | empty |
//!
//! The decoder reads bytes from a peer that may be hostile. Every length is
//! read and checked against what remains of the frame before anything is
//! allocated, what is allocated is bounded by constants and the frame's own
//! length, and nothing here can panic. Errors carry no payload bytes.
//!
//! `encode` does not validate. A sender calls [`check`] on every frame first:
//! a frame that passes `check` is one `decode` returns unchanged.
#![deny(
    clippy::indexing_slicing,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::arithmetic_side_effects
)]

use anvil_policy::{KeyKind, StickSpec};
use anvil_stick::{CounterSpec, SharedCounter};
use aws_lc_rs::digest;
use std::fmt;

/// Protocol version carried in `Hello`.
pub const VERSION: u8 = 1;
/// Largest length field accepted (type byte plus body). It bounds the length
/// field only, so a frame on the wire is at most [`MAX_WIRE`] bytes.
pub const MAX_FRAME: usize = 65_536;
/// Most bytes one frame takes on the wire: the 4-byte length plus [`MAX_FRAME`].
/// Size a read buffer with this.
pub const MAX_WIRE: usize = MAX_FRAME + 4;
/// Wire bytes of an `Updates` frame besides its updates: length 4, type 1,
/// table 2, count 2.
pub const UPDATES_OVERHEAD: usize = 4 + 1 + 2 + 2;
/// Most the [`WireUpdate::encoded_len`] of one `Updates` frame's updates may
/// sum to. Start a new frame before the sum would pass it, and before the
/// count reaches `MAX_UPDATES + 1`.
pub const UPDATES_BUDGET: usize = MAX_FRAME - (UPDATES_OVERHEAD - 4);
/// Most updates in one `Updates` frame.
pub const MAX_UPDATES: usize = 512;
/// Largest key on the wire.
pub const MAX_KEY: usize = 256;
/// Most tables offered in one `Hello`.
pub const MAX_TABLES: usize = 64;
/// Longest table name offered in a `Hello`.
const MAX_TABLE_NAME: usize = 64;

const T_HELLO: u8 = 1;
const T_HELLO_ACK: u8 = 2;
const T_UPDATES: u8 = 3;
const T_RESYNC_DONE: u8 = 4;
const T_PING: u8 = 5;
const T_PONG: u8 = 6;

/// Smallest an encoded update can be: empty key, 1-byte node, five numbers.
const MIN_UPDATE: usize = 2 + 2 + 8 + 1 + 8 + 8 + 8;
/// Smallest an encoded table offer can be: 1-byte name and the digest.
const MIN_OFFER: usize = 2 + 32;

/// A frame as sent between peers.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum Frame {
    Hello {
        version: u8,
        node: String,
        incarnation: u64,
        unix_ms: u64,
        tables: Vec<TableOffer>,
    },
    /// The receiver's clock, for the offset.
    HelloAck {
        unix_ms: u64,
    },
    /// `table` is an index into the agreed list.
    Updates {
        table: u16,
        updates: Vec<WireUpdate>,
    },
    ResyncDone {
        table: u16,
    },
    Ping,
    Pong,
}

/// A table a node offers to share: its name and the digest of its shape.
#[derive(Clone, PartialEq, Eq, Debug)]
pub struct TableOffer {
    pub name: String,
    pub digest: [u8; 32],
}

/// One origin's window for one counter of one key. `counter` is the wire
/// byte; see [`counter_from_wire`]. Decoding does not validate it.
#[derive(Clone, PartialEq, Eq)]
pub struct WireUpdate {
    pub key: Vec<u8>,
    pub origin_node: String,
    pub incarnation: u64,
    pub counter: u8,
    pub bucket: u64,
    pub cur: u64,
    pub prev: u64,
}

impl fmt::Debug for WireUpdate {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WireUpdate")
            .field("key_len", &self.key.len())
            .field("origin_node", &self.origin_node)
            .field("incarnation", &self.incarnation)
            .field("counter", &self.counter)
            .field("bucket", &self.bucket)
            .field("cur", &self.cur)
            .field("prev", &self.prev)
            .finish()
    }
}

impl WireUpdate {
    /// Bytes this update takes inside an `Updates` frame body, so a sender
    /// can keep a frame under [`MAX_FRAME`].
    pub fn encoded_len(&self) -> usize {
        self.key
            .len()
            .saturating_add(self.origin_node.len())
            .saturating_add(2 + 1 + 8 + 1 + 8 + 8 + 8)
    }
}

/// Why a frame was refused. No variant carries bytes from the peer.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum WireError {
    /// The length field is over [`MAX_FRAME`].
    FrameTooLarge,
    /// The length field is 0, so there is no type byte.
    EmptyFrame,
    UnknownType,
    /// The body ends before its fields do, or a count cannot fit in it.
    Truncated,
    /// Bytes left in the frame after its fields.
    TrailingBytes,
    TooManyUpdates,
    TooManyTables,
    KeyTooLong,
    /// Not a DNS label (1 to 63 of `a-z 0-9 -`, no leading or trailing `-`).
    BadNodeName,
    /// Empty, over 64 bytes, not UTF-8, or holding a control character.
    BadTableName,
}

impl fmt::Display for WireError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            WireError::FrameTooLarge => "frame length over the limit",
            WireError::EmptyFrame => "frame length is zero",
            WireError::UnknownType => "unknown frame type",
            WireError::Truncated => "frame body is shorter than its fields",
            WireError::TrailingBytes => "bytes left after the frame's fields",
            WireError::TooManyUpdates => "too many updates in one frame",
            WireError::TooManyTables => "too many tables in one hello",
            WireError::KeyTooLong => "key over the limit",
            WireError::BadNodeName => "node name is not a DNS label",
            WireError::BadTableName => "table name is not valid",
        })
    }
}

impl std::error::Error for WireError {}

/// Wire byte for a shared counter: `Req` 0, `Err` 1, `Gpc(g)` is `2 + g`.
/// `g` is the 0-based index `anvil_stick` uses (config `gpc(n)` is `g = n - 1`).
pub fn counter_to_wire(c: SharedCounter) -> u8 {
    match c {
        SharedCounter::Req => 0,
        SharedCounter::Err => 1,
        SharedCounter::Gpc(g) => g.saturating_add(2),
    }
}

/// The counter for a wire byte; `None` for anything outside 0 to 9 (at most
/// eight gpcs).
pub fn counter_from_wire(b: u8) -> Option<SharedCounter> {
    match b {
        0 => Some(SharedCounter::Req),
        1 => Some(SharedCounter::Err),
        2..=9 => Some(SharedCounter::Gpc(b.saturating_sub(2))),
        _ => None,
    }
}

fn is_dns_label(s: &str) -> bool {
    (1..=63).contains(&s.len())
        && !s.starts_with('-')
        && !s.ends_with('-')
        && s.bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
}

fn is_table_name(s: &str) -> bool {
    (1..=MAX_TABLE_NAME).contains(&s.len()) && !s.chars().any(char::is_control)
}

// Encoding. The caller keeps fields within the bounds above; a field over its
// length prefix's range is cut to fit so the output is always well framed.

fn put_u16(out: &mut Vec<u8>, v: usize) {
    out.extend_from_slice(&u16::try_from(v).unwrap_or(u16::MAX).to_be_bytes());
}

fn put_str(out: &mut Vec<u8>, s: &str) {
    let b = s.as_bytes();
    let n = b.len().min(255);
    out.push(u8::try_from(n).unwrap_or(u8::MAX));
    out.extend_from_slice(b.get(..n).unwrap_or_default());
}

/// Check a frame about to be sent against the bounds `decode` enforces: key
/// length, node and table names, update and table counts, and the frame size.
/// If this returns `Ok`, `decode(encode(frame))` returns the same frame.
pub fn check(frame: &Frame) -> Result<(), WireError> {
    let body = match frame {
        Frame::Hello { node, tables, .. } => {
            if !is_dns_label(node) {
                return Err(WireError::BadNodeName);
            }
            if tables.len() > MAX_TABLES {
                return Err(WireError::TooManyTables);
            }
            let mut n = node.len().saturating_add(1 + 1 + 1 + 8 + 8 + 2);
            for t in tables {
                if !is_table_name(&t.name) {
                    return Err(WireError::BadTableName);
                }
                n = n.saturating_add(t.name.len().saturating_add(1 + 32));
            }
            n
        }
        Frame::Updates { updates, .. } => {
            if updates.len() > MAX_UPDATES {
                return Err(WireError::TooManyUpdates);
            }
            let mut n = 1 + 2 + 2usize;
            for u in updates {
                if u.key.len() > MAX_KEY {
                    return Err(WireError::KeyTooLong);
                }
                if !is_dns_label(&u.origin_node) {
                    return Err(WireError::BadNodeName);
                }
                n = n.saturating_add(u.encoded_len());
            }
            n
        }
        Frame::HelloAck { .. } => 1 + 8,
        Frame::ResyncDone { .. } => 1 + 2,
        Frame::Ping | Frame::Pong => 1,
    };
    if body > MAX_FRAME {
        return Err(WireError::FrameTooLarge);
    }
    Ok(())
}

/// Append `frame` to `out`.
///
/// This does not validate: a field over its limit is cut to its length
/// prefix's range and the result is a frame the peer will refuse. Call
/// [`check`] first and never send a frame it rejects.
pub fn encode(frame: &Frame, out: &mut Vec<u8>) {
    let start = out.len();
    out.extend_from_slice(&[0; 4]);
    match frame {
        Frame::Hello {
            version,
            node,
            incarnation,
            unix_ms,
            tables,
        } => {
            out.push(T_HELLO);
            out.push(*version);
            put_str(out, node);
            out.extend_from_slice(&incarnation.to_be_bytes());
            out.extend_from_slice(&unix_ms.to_be_bytes());
            let n = tables.len().min(usize::from(u16::MAX));
            put_u16(out, n);
            for t in tables.iter().take(n) {
                put_str(out, &t.name);
                out.extend_from_slice(&t.digest);
            }
        }
        Frame::HelloAck { unix_ms } => {
            out.push(T_HELLO_ACK);
            out.extend_from_slice(&unix_ms.to_be_bytes());
        }
        Frame::Updates { table, updates } => {
            out.push(T_UPDATES);
            out.extend_from_slice(&table.to_be_bytes());
            let n = updates.len().min(usize::from(u16::MAX));
            put_u16(out, n);
            for u in updates.iter().take(n) {
                let k = u.key.len().min(usize::from(u16::MAX));
                put_u16(out, k);
                out.extend_from_slice(u.key.get(..k).unwrap_or_default());
                put_str(out, &u.origin_node);
                out.extend_from_slice(&u.incarnation.to_be_bytes());
                out.push(u.counter);
                out.extend_from_slice(&u.bucket.to_be_bytes());
                out.extend_from_slice(&u.cur.to_be_bytes());
                out.extend_from_slice(&u.prev.to_be_bytes());
            }
        }
        Frame::ResyncDone { table } => {
            out.push(T_RESYNC_DONE);
            out.extend_from_slice(&table.to_be_bytes());
        }
        Frame::Ping => out.push(T_PING),
        Frame::Pong => out.push(T_PONG),
    }
    let len = out.len().saturating_sub(start).saturating_sub(4);
    let len = u32::try_from(len).unwrap_or(u32::MAX);
    if let Some(h) = out.get_mut(start..start.saturating_add(4)) {
        h.copy_from_slice(&len.to_be_bytes());
    }
}

/// A cursor over one frame's body. Every read is checked against what is left.
struct Reader<'a> {
    rest: &'a [u8],
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], WireError> {
        if n > self.rest.len() {
            return Err(WireError::Truncated);
        }
        let (a, b) = self.rest.split_at(n);
        self.rest = b;
        Ok(a)
    }

    fn u8(&mut self) -> Result<u8, WireError> {
        self.take(1)?.first().copied().ok_or(WireError::Truncated)
    }

    fn u16(&mut self) -> Result<u16, WireError> {
        let b: [u8; 2] = self.take(2)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u16::from_be_bytes(b))
    }

    fn u64(&mut self) -> Result<u64, WireError> {
        let b: [u8; 8] = self.take(8)?.try_into().map_err(|_| WireError::Truncated)?;
        Ok(u64::from_be_bytes(b))
    }

    fn digest(&mut self) -> Result<[u8; 32], WireError> {
        self.take(32)?.try_into().map_err(|_| WireError::Truncated)
    }

    /// A u8-length string, copied only after the length is checked.
    fn str(&mut self) -> Result<Option<&'a str>, WireError> {
        let n = usize::from(self.u8()?);
        Ok(std::str::from_utf8(self.take(n)?).ok())
    }

    fn node(&mut self) -> Result<String, WireError> {
        match self.str()? {
            Some(s) if is_dns_label(s) => Ok(s.to_string()),
            _ => Err(WireError::BadNodeName),
        }
    }

    fn done(&self) -> Result<(), WireError> {
        if self.rest.is_empty() {
            Ok(())
        } else {
            Err(WireError::TrailingBytes)
        }
    }
}

/// Decode one frame from the front of `buf`: the frame and the bytes it used.
///
/// `Ok(None)` means more bytes are needed; every strict prefix of a valid
/// frame gives it. A length field over [`MAX_FRAME`] (or zero) is an error as
/// soon as its 4 bytes are present, which cannot conflict with that rule
/// because no valid frame has such a length. A malformed body is reported only
/// once the whole frame has arrived.
pub fn decode(buf: &[u8]) -> Result<Option<(Frame, usize)>, WireError> {
    let Some(head) = buf.get(..4) else {
        return Ok(None);
    };
    let head: [u8; 4] = head.try_into().map_err(|_| WireError::Truncated)?;
    let len = usize::try_from(u32::from_be_bytes(head)).map_err(|_| WireError::FrameTooLarge)?;
    if len > MAX_FRAME {
        return Err(WireError::FrameTooLarge);
    }
    if len == 0 {
        return Err(WireError::EmptyFrame);
    }
    let Some(total) = len.checked_add(4) else {
        return Err(WireError::FrameTooLarge);
    };
    let Some(body) = buf.get(4..total) else {
        return Ok(None);
    };
    let Some((&ty, rest)) = body.split_first() else {
        return Err(WireError::EmptyFrame);
    };
    let mut r = Reader { rest };
    let frame = match ty {
        T_HELLO => {
            let version = r.u8()?;
            let node = r.node()?;
            let incarnation = r.u64()?;
            let unix_ms = r.u64()?;
            let count = usize::from(r.u16()?);
            if count > MAX_TABLES {
                return Err(WireError::TooManyTables);
            }
            if count.saturating_mul(MIN_OFFER) > r.rest.len() {
                return Err(WireError::Truncated);
            }
            let mut tables = Vec::with_capacity(count);
            for _ in 0..count {
                let name = match r.str()? {
                    Some(s) if is_table_name(s) => s.to_string(),
                    _ => return Err(WireError::BadTableName),
                };
                tables.push(TableOffer {
                    name,
                    digest: r.digest()?,
                });
            }
            Frame::Hello {
                version,
                node,
                incarnation,
                unix_ms,
                tables,
            }
        }
        T_HELLO_ACK => Frame::HelloAck { unix_ms: r.u64()? },
        T_UPDATES => {
            let table = r.u16()?;
            let count = usize::from(r.u16()?);
            if count > MAX_UPDATES {
                return Err(WireError::TooManyUpdates);
            }
            if count.saturating_mul(MIN_UPDATE) > r.rest.len() {
                return Err(WireError::Truncated);
            }
            let mut updates = Vec::with_capacity(count);
            for _ in 0..count {
                let k = usize::from(r.u16()?);
                if k > MAX_KEY {
                    return Err(WireError::KeyTooLong);
                }
                let key = r.take(k)?.to_vec();
                let origin_node = r.node()?;
                updates.push(WireUpdate {
                    key,
                    origin_node,
                    incarnation: r.u64()?,
                    counter: r.u8()?,
                    bucket: r.u64()?,
                    cur: r.u64()?,
                    prev: r.u64()?,
                });
            }
            Frame::Updates { table, updates }
        }
        T_RESYNC_DONE => Frame::ResyncDone { table: r.u16()? },
        T_PING => Frame::Ping,
        T_PONG => Frame::Pong,
        _ => return Err(WireError::UnknownType),
    };
    r.done()?;
    Ok(Some((frame, total)))
}

/// SHA-256 over a canonical text of the key kind, `ipv6_prefix` (only for
/// `src_ip` keys, where it applies), the shared counters and their windows.
/// Not `size`, not `expire`, not `shared`, and not `conn_cur` (never shared).
/// Counters are listed in a fixed order, and a kind listed twice counts once
/// (the first wins, as in the table).
pub fn table_digest(spec: &StickSpec) -> [u8; 32] {
    let mut text = String::from("anvil-peers-table-v1\n");
    match &spec.key {
        KeyKind::SrcIp => text.push_str(&format!("key src_ip {}\n", spec.ipv6_prefix)),
        KeyKind::Header(h) => text.push_str(&format!("key header {}\n", h.as_str())),
        KeyKind::Var(v) => text.push_str(&format!("key var {v}\n")),
    }
    let (mut req, mut err, mut gpc) = (None, None, None);
    for c in &spec.table.counters {
        match *c {
            CounterSpec::ReqRate { window_ms } => {
                req.get_or_insert(window_ms);
            }
            CounterSpec::ErrRate { window_ms } => {
                err.get_or_insert(window_ms);
            }
            CounterSpec::Gpc { n, window_ms } => {
                gpc.get_or_insert((n, window_ms));
            }
            CounterSpec::ConnCur => {}
        }
    }
    if let Some(w) = req {
        text.push_str(&format!("req {w}\n"));
    }
    if let Some(w) = err {
        text.push_str(&format!("err {w}\n"));
    }
    if let Some((n, w)) = gpc {
        text.push_str(&format!("gpc {n} {w}\n"));
    }
    let d = digest::digest(&digest::SHA256, text.as_bytes());
    let mut out = [0u8; 32];
    if d.as_ref().len() == 32 {
        out.copy_from_slice(d.as_ref());
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `anvil validate` refuses a config whose shared tables would not fit a hello, by
    /// these two bounds: they must not drift from the ones the wire enforces.
    #[test]
    fn the_policy_bounds_on_shared_tables_are_the_wire_bounds() {
        assert_eq!(anvil_policy::MAX_SHARED_TABLES, MAX_TABLES);
        assert_eq!(anvil_policy::MAX_SHARED_TABLE_NAME, MAX_TABLE_NAME);
        let fits = "t".repeat(anvil_policy::MAX_SHARED_TABLE_NAME);
        assert!(is_table_name(&fits));
        assert!(!is_table_name(&format!("{fits}t")));
        assert!(!is_table_name("") && !is_table_name("a\tb"));
    }

    #[test]
    fn digest_is_stable() {
        // A fixed input must keep its digest: peers on different builds compare it.
        let spec = StickSpec {
            table: anvil_stick::TableSpec {
                size: 1,
                expire_ms: 1,
                counters: vec![CounterSpec::ReqRate { window_ms: 10_000 }],
            },
            key: KeyKind::SrcIp,
            ipv6_prefix: 64,
            shared: true,
        };
        let d = digest::digest(
            &digest::SHA256,
            b"anvil-peers-table-v1\nkey src_ip 64\nreq 10000\n",
        );
        assert_eq!(table_digest(&spec).as_slice(), d.as_ref());
    }

    #[test]
    fn dns_label_rule() {
        assert!(is_dns_label("edge-a"));
        assert!(is_dns_label("a"));
        assert!(!is_dns_label(""));
        assert!(!is_dns_label("-a"));
        assert!(!is_dns_label("A"));
        assert!(!is_dns_label(&"a".repeat(64)));
    }

    #[test]
    fn encoded_len_matches_encode() {
        let u = WireUpdate {
            key: vec![1; 10],
            origin_node: "edge-b".into(),
            incarnation: 1,
            counter: 0,
            bucket: 2,
            cur: 3,
            prev: 4,
        };
        let mut b = Vec::new();
        encode(
            &Frame::Updates {
                table: 0,
                updates: vec![u.clone()],
            },
            &mut b,
        );
        // length(4) + type(1) + table(2) + count(2) + update
        assert_eq!(b.len(), 4 + 1 + 2 + 2 + u.encoded_len());
    }

    #[test]
    fn max_length_with_no_body_waits() {
        assert_eq!(decode(&(MAX_FRAME as u32).to_be_bytes()), Ok(None));
    }
}
