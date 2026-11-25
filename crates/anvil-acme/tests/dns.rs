mod common;

use anvil_acme::ProviderKind;
use anvil_acme::dns::{DnsError, NameServer, Resolver, Zone, provider_for};
use common::fakedns::FakeDns;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::time::Duration;

fn resolver(fake: &FakeDns) -> Resolver {
    Resolver::new(vec![fake.addr()], fake.port()).with_query_timeout(Duration::from_millis(300))
}

fn zone_with_hosts(hosts: &[&str]) -> Zone {
    Zone {
        name: "example.com".to_string(),
        nameservers: hosts
            .iter()
            .map(|h| NameServer {
                host: h.to_string(),
                addrs: Vec::new(),
            })
            .collect(),
    }
}

#[tokio::test]
async fn zone_found_by_ns_walk() {
    let fake = FakeDns::start().await;
    let ip = fake
        .add_nameserver("example.test", "ns1.example.test")
        .await;
    let r = resolver(&fake);
    let zone = r.zone_of("a.b.example.test").await.unwrap();
    assert_eq!(zone.name, "example.test");
    assert_eq!(
        zone.nameservers,
        vec![NameServer {
            host: "ns1.example.test".to_string(),
            addrs: vec![ip]
        }]
    );
    // Cached: a second ask sends nothing.
    let before = fake.seen().len();
    r.zone_of("a.b.example.test").await.unwrap();
    assert_eq!(fake.seen().len(), before);
}

// Regression that fails it: counting any answer or authority record (a CNAME or an SOA) as
// proof of a zone, which would return `x.example.test` for the CNAME below.
#[tokio::test]
async fn cname_and_soa_do_not_make_a_zone() {
    let fake = FakeDns::start().await;
    fake.add_nameserver("example.test", "ns1.example.test")
        .await;
    fake.set_cname("x.example.test", "y.example.test");
    let r = resolver(&fake);
    assert_eq!(
        r.zone_of("x.example.test").await.unwrap().name,
        "example.test"
    );
    assert_eq!(
        r.zone_of("nothing.example.test").await.unwrap().name,
        "example.test"
    );
}

#[tokio::test]
async fn no_zone_when_nothing_has_ns() {
    let fake = FakeDns::start().await;
    let r = resolver(&fake);
    assert_eq!(
        r.zone_of("a.example.test").await.unwrap_err(),
        DnsError::NoZone
    );
}

#[test]
fn provider_by_nameserver_host() {
    let kind = |hosts: &[&str]| provider_for(&zone_with_hosts(hosts));
    assert_eq!(
        kind(&["ns-1.awsdns-01.org.", "NS-2.AWSDNS-02.com"]),
        Some(ProviderKind::Route53)
    );
    assert_eq!(
        kind(&["amy.ns.cloudflare.com", "bob.ns.cloudflare.com."]),
        Some(ProviderKind::Cloudflare)
    );
    assert_eq!(
        kind(&[
            "ns1.p68.dns.oraclecloud.net.",
            "ns2.p68.dns.oraclecloud.com"
        ]),
        Some(ProviderKind::Oci)
    );
    assert_eq!(kind(&["amy.ns.cloudflare.com", "ns-1.awsdns-01.org"]), None);
    assert_eq!(kind(&["ns1.example.net"]), None);
    assert_eq!(kind(&["amy.ns.cloudflare.com", "ns1.example.net"]), None);
    assert_eq!(kind(&[]), None);
}

// Regression that fails it: reporting one answer for the zone (the first host, or a union)
// instead of one entry per nameserver host.
#[tokio::test]
async fn txt_per_nameserver() {
    let fake = FakeDns::start().await;
    fake.add_nameserver("example.test", "ns1.example.test")
        .await;
    fake.add_nameserver("example.test", "ns2.example.test")
        .await;
    fake.add_txt("_acme-challenge.example.test", "value-one");
    fake.set_txt_lag("ns2.example.test", Duration::MAX);
    let r = resolver(&fake);
    let zone = r.zone_of("example.test").await.unwrap();
    let got = r
        .authoritative_txt(&zone, "_acme-challenge.example.test")
        .await;
    assert_eq!(
        got,
        vec![
            (
                "ns1.example.test".to_string(),
                Ok(vec!["value-one".to_string()])
            ),
            ("ns2.example.test".to_string(), Ok(vec![])),
        ]
    );
    fake.set_txt_lag("ns2.example.test", Duration::ZERO);
    let got = r
        .authoritative_txt(&zone, "_acme-challenge.example.test")
        .await;
    assert!(
        got.iter()
            .all(|(_, v)| v == &Ok(vec!["value-one".to_string()]))
    );
    // Authoritative lookups ask with recursion off.
    assert!(
        fake.seen()
            .iter()
            .filter(|s| s.name.starts_with("_acme-challenge"))
            .all(|s| !s.recursion_desired)
    );
}

// Regression that fails it: accepting an answer without the aa flag (a cache's answer), which
// would let a stale resolver say a TXT value is published.
#[tokio::test]
async fn non_aa_answer_rejected() {
    let fake = FakeDns::start().await;
    fake.add_nameserver("example.test", "ns1.example.test")
        .await;
    fake.add_txt("_acme-challenge.example.test", "value-one");
    let r = resolver(&fake);
    let zone = r.zone_of("example.test").await.unwrap();
    fake.set_aa(false);
    let got = r
        .authoritative_txt(&zone, "_acme-challenge.example.test")
        .await;
    assert_eq!(got.len(), 1);
    assert_eq!(got[0].1, Err(DnsError::NotAuthoritative { qtype: "TXT" }));
    assert!(r.authoritative_addrs("example.test").await.is_err());
}

// Regression that fails it: following more than 8 CNAMEs, or giving up before 8.
#[tokio::test]
async fn addrs_follow_cname_chain_and_stop_at_8() {
    let fake = FakeDns::start().await;
    fake.add_nameserver("a.test", "ns1.a.test").await;
    fake.add_nameserver("b.test", "ns1.a.test").await;
    let target = IpAddr::V4(Ipv4Addr::new(192, 0, 2, 7));
    // c0 -> c1 -> ... -> c9, alternating zones, with the address at c9 (9 CNAMEs) and c8 (8).
    let name = |i: usize| format!("c{i}.{}.test", if i.is_multiple_of(2) { "a" } else { "b" });
    for i in 0..9 {
        fake.set_cname(&name(i), &name(i + 1));
    }
    fake.set_addrs(&name(8), &[target]);
    fake.set_addrs(&name(9), &[target]);
    let r = resolver(&fake);

    // c1 -> ... -> c9 is 8 CNAMEs: allowed.
    assert_eq!(r.authoritative_addrs(&name(1)).await.unwrap(), vec![target]);
    // c0 -> ... -> c9 is 9 CNAMEs: refused.
    assert_eq!(
        r.authoritative_addrs(&name(0)).await.unwrap_err(),
        DnsError::CnameChain
    );
    // c8 has an address of its own but is also a CNAME here: the chain wins, and a plain name
    // with only an address answers directly.
    fake.set_addrs("plain.a.test", &[target]);
    assert_eq!(
        r.authoritative_addrs("plain.a.test").await.unwrap(),
        vec![target]
    );
    assert_eq!(
        r.authoritative_addrs("none.a.test").await.unwrap(),
        Vec::<IpAddr>::new()
    );
}

// Regression that fails it: treating a truncated UDP answer as complete, which would report an
// empty TXT set.
#[tokio::test]
async fn truncated_udp_retries_over_tcp() {
    let fake = FakeDns::start().await;
    fake.add_nameserver("example.test", "ns1.example.test")
        .await;
    fake.add_txt("_acme-challenge.example.test", "value-one");
    fake.set_truncate_udp(true);
    let r = resolver(&fake);
    let zone = r.zone_of("example.test").await.unwrap();
    let got = r
        .authoritative_txt(&zone, "_acme-challenge.example.test")
        .await;
    assert_eq!(got[0].1, Ok(vec!["value-one".to_string()]));
    assert!(
        fake.seen()
            .iter()
            .any(|s| s.tcp && s.name.starts_with("_acme-challenge"))
    );
}

// Regression that fails it: accepting a forged answer. The fake sends two before the real one:
// one with another ID, one with the right ID and another question. Dropping either check lets
// a forged TXT through.
#[tokio::test]
async fn mismatched_id_ignored() {
    let fake = FakeDns::start().await;
    fake.add_nameserver("example.test", "ns1.example.test")
        .await;
    fake.add_txt("_acme-challenge.example.test", "value-one");
    let r = resolver(&fake);
    let zone = r.zone_of("example.test").await.unwrap();
    fake.set_spoof(true);
    let got = r
        .authoritative_txt(&zone, "_acme-challenge.example.test")
        .await;
    assert_eq!(got[0].1, Ok(vec!["value-one".to_string()]));
}

#[test]
fn resolv_conf_parsed() {
    let text = "# generated\nsearch example.com\nnameserver 192.0.2.1\n  nameserver\t2001:db8::53 # inline\n; note\nnameserver fe80::1%en0\nnameserver bogus\noptions edns0\nnameserver 192.0.2.2\n";
    let r = Resolver::from_resolv_conf(text, 53).unwrap();
    let expect: Vec<SocketAddr> = ["192.0.2.1:53", "[2001:db8::53]:53", "192.0.2.2:53"]
        .iter()
        .map(|s| s.parse().unwrap())
        .collect();
    assert_eq!(r.recursive(), expect.as_slice());
    assert!(Resolver::from_resolv_conf("search example.com\n", 53).is_err());
}

#[test]
fn error_display_names_type_and_code_only() {
    let e = DnsError::Rcode {
        qtype: "TXT",
        rcode: "Server Failure".to_string(),
    };
    assert_eq!(e.to_string(), "TXT query answered Server Failure");
    assert_eq!(
        DnsError::NotAuthoritative { qtype: "A" }.to_string(),
        "A answer was not authoritative"
    );
}
