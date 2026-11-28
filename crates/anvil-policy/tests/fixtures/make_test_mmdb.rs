//! Writes the synthetic MaxMind DB (`.mmdb`) ASN fixture the `asn` tests use.
//!
//! Nothing here comes from a real database: every network is a documentation range
//! (RFC 5737, RFC 3849) and every AS number is a private-use one (RFC 6996). The output is
//! deterministic, so `tests/fixtures/test-asn.mmdb` can be checked against it byte for
//! byte (`committed_fixture_matches_generator` in `tests/asn.rs`). To write the file again:
//!
//! ```text
//! ANVIL_WRITE_ASN_FIXTURE=1 cargo test -p anvil-policy --test asn committed_fixture
//! ```
//!
//! The tree is an IPv6 tree with record size 24. IPv4 networks sit under `::/96` only:
//! there is deliberately no `::ffff:0:0/96` alias, so an IPv4-mapped address finds its
//! IPv4 network only if the caller folds it to IPv4 first.

#![allow(dead_code)]

use std::net::IpAddr;

/// What one network's data record holds.
#[derive(Clone, Copy)]
pub enum Record {
    /// `autonomous_system_number` and `autonomous_system_organization`.
    Asn(u32, &'static str),
    /// `autonomous_system_organization` only: a record with no AS number.
    OrgOnly(&'static str),
    /// A number under another field name (another vendor's shape): `{ <name>: <n> }`.
    OtherName(&'static str, u32),
    /// `autonomous_system_number` written as a string, not an unsigned integer.
    NumberAsText(&'static str),
}

/// The networks of the committed fixture.
pub const NETWORKS: &[(&str, u8, Record)] = &[
    ("192.0.2.0", 24, Record::Asn(64500, "Anvil Test Network A")),
    (
        "198.51.100.0",
        24,
        Record::Asn(64501, "Anvil Test Network B"),
    ),
    ("203.0.113.0", 25, Record::OrgOnly("Anvil Test No Number")),
    (
        "203.0.113.128",
        25,
        Record::Asn(64502, "Anvil Test Network C"),
    ),
    ("2001:db8::", 32, Record::Asn(64503, "Anvil Test Network D")),
];

/// The networks of the second database a test swaps in: 192.0.2.0/24 moved to AS 64510.
pub const NETWORKS_B: &[(&str, u8, Record)] =
    &[("192.0.2.0", 24, Record::Asn(64510, "Anvil Test Network E"))];

pub const DATABASE_TYPE: &str = "Anvil-Test-ASN";

/// The committed fixture's bytes.
pub fn fixture() -> Vec<u8> {
    build(DATABASE_TYPE, NETWORKS)
}

/// The second database's bytes.
pub fn fixture_b() -> Vec<u8> {
    build(DATABASE_TYPE, NETWORKS_B)
}

#[derive(Clone, Copy)]
enum Child {
    Empty,
    Node(usize),
    Data(usize),
}

/// A whole `.mmdb` file: search tree, separator, data section, metadata.
pub fn build(database_type: &str, networks: &[(&str, u8, Record)]) -> Vec<u8> {
    let mut data = Vec::new();
    let mut nodes: Vec<[Child; 2]> = vec![[Child::Empty, Child::Empty]];
    for (addr, prefix, record) in networks {
        let (bits, len) = match addr.parse::<IpAddr>().expect("fixture address") {
            IpAddr::V4(v4) => (u128::from(u32::from(v4)), 96 + u32::from(*prefix)),
            IpAddr::V6(v6) => (u128::from(v6), u32::from(*prefix)),
        };
        assert!(len > 0 && len <= 128, "fixture prefix");
        let offset = data.len();
        encode_record(&mut data, *record);
        let mut node = 0;
        for i in 0..len {
            let bit = ((bits >> (127 - i)) & 1) as usize;
            if i == len - 1 {
                assert!(matches!(nodes[node][bit], Child::Empty), "fixture overlap");
                nodes[node][bit] = Child::Data(offset);
            } else {
                node = match nodes[node][bit] {
                    Child::Node(n) => n,
                    Child::Empty => {
                        nodes.push([Child::Empty, Child::Empty]);
                        let n = nodes.len() - 1;
                        nodes[node][bit] = Child::Node(n);
                        n
                    }
                    Child::Data(_) => panic!("fixture overlap"),
                };
            }
        }
    }
    let count = nodes.len();
    let value = |c: Child| -> u32 {
        let v = match c {
            Child::Empty => count,
            Child::Node(n) => n,
            Child::Data(off) => count + 16 + off,
        };
        let v = u32::try_from(v).expect("fixture size");
        assert!(v < 1 << 24, "fixture record overflow");
        v
    };
    let mut out = Vec::new();
    for [left, right] in &nodes {
        out.extend_from_slice(&value(*left).to_be_bytes()[1..]);
        out.extend_from_slice(&value(*right).to_be_bytes()[1..]);
    }
    out.extend_from_slice(&[0u8; 16]);
    out.extend_from_slice(&data);
    out.extend_from_slice(b"\xAB\xCD\xEFMaxMind.com");
    // Metadata: keys in a fixed order, so the bytes never change.
    control(&mut out, 7, 9);
    string(&mut out, "binary_format_major_version");
    uint(&mut out, 5, 2);
    string(&mut out, "binary_format_minor_version");
    uint(&mut out, 5, 0);
    string(&mut out, "build_epoch");
    uint(&mut out, 9, 1_767_225_600);
    string(&mut out, "database_type");
    string(&mut out, database_type);
    string(&mut out, "description");
    control(&mut out, 7, 1);
    string(&mut out, "en");
    string(&mut out, "Synthetic ASN test fixture for anvil");
    string(&mut out, "ip_version");
    uint(&mut out, 5, 6);
    string(&mut out, "languages");
    control(&mut out, 11, 1);
    string(&mut out, "en");
    string(&mut out, "node_count");
    uint(&mut out, 6, u64::try_from(count).expect("fixture size"));
    string(&mut out, "record_size");
    uint(&mut out, 5, 24);
    out
}

fn encode_record(out: &mut Vec<u8>, record: Record) {
    match record {
        Record::Asn(n, org) => {
            control(out, 7, 2);
            string(out, "autonomous_system_number");
            uint(out, 6, u64::from(n));
            string(out, "autonomous_system_organization");
            string(out, org);
        }
        Record::OrgOnly(org) => {
            control(out, 7, 1);
            string(out, "autonomous_system_organization");
            string(out, org);
        }
        Record::OtherName(name, n) => {
            control(out, 7, 1);
            string(out, name);
            uint(out, 6, u64::from(n));
        }
        Record::NumberAsText(text) => {
            control(out, 7, 1);
            string(out, "autonomous_system_number");
            string(out, text);
        }
    }
}

/// A control byte for `kind` (1 to 15) and `size` (below 285).
fn control(out: &mut Vec<u8>, kind: u8, size: usize) {
    let (low, extra) = if size < 29 {
        (u8::try_from(size).expect("size"), None)
    } else {
        (
            29,
            Some(u8::try_from(size - 29).expect("fixture field too long")),
        )
    };
    if kind <= 7 {
        out.push(kind << 5 | low);
    } else {
        out.push(low);
        out.push(kind - 7);
    }
    out.extend(extra);
}

fn string(out: &mut Vec<u8>, s: &str) {
    control(out, 2, s.len());
    out.extend_from_slice(s.as_bytes());
}

/// An unsigned integer of type `kind` (5 uint16, 6 uint32, 9 uint64) in its fewest bytes.
fn uint(out: &mut Vec<u8>, kind: u8, v: u64) {
    let bytes = v.to_be_bytes();
    let skip = bytes.iter().take_while(|b| **b == 0).count();
    control(out, kind, bytes.len() - skip);
    out.extend_from_slice(&bytes[skip..]);
}
