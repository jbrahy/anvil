use anvil_peers::*;
use anvil_policy::{KeyKind, StickSpec};
use anvil_stick::{CounterSpec, SharedCounter, TableSpec};

fn upd(i: u8) -> WireUpdate {
    WireUpdate {
        key: vec![i; 4],
        origin_node: "edge-a".to_string(),
        incarnation: 1_700_000_000_000,
        counter: counter_to_wire(SharedCounter::Gpc(i % 8)),
        bucket: 42 + u64::from(i),
        cur: 7,
        prev: 3,
    }
}

fn frames() -> Vec<Frame> {
    vec![
        Frame::Hello {
            version: VERSION,
            node: "edge-a".into(),
            incarnation: 9,
            unix_ms: 10,
            tables: vec![
                TableOffer {
                    name: "abuse".into(),
                    digest: [1; 32],
                },
                TableOffer {
                    name: "login".into(),
                    digest: [2; 32],
                },
            ],
        },
        Frame::Hello {
            version: 1,
            node: "a".into(),
            incarnation: 0,
            unix_ms: 0,
            tables: vec![],
        },
        Frame::HelloAck { unix_ms: u64::MAX },
        Frame::Updates {
            table: 3,
            updates: vec![upd(0), upd(1), upd(2)],
        },
        Frame::Updates {
            table: 0,
            updates: vec![],
        },
        Frame::ResyncDone { table: 65535 },
        Frame::Ping,
        Frame::Pong,
    ]
}

fn enc(f: &Frame) -> Vec<u8> {
    let mut v = Vec::new();
    encode(f, &mut v);
    v
}

#[test]
fn round_trip_every_frame() {
    for f in frames() {
        let b = enc(&f);
        let (g, n) = decode(&b).unwrap().unwrap();
        assert_eq!(g, f);
        assert_eq!(n, b.len());
    }
}

#[test]
fn two_frames_back_to_back() {
    let mut b = enc(&Frame::Ping);
    encode(&Frame::ResyncDone { table: 2 }, &mut b);
    let (f, n) = decode(&b).unwrap().unwrap();
    assert_eq!(f, Frame::Ping);
    let (g, m) = decode(&b[n..]).unwrap().unwrap();
    assert_eq!(g, Frame::ResyncDone { table: 2 });
    assert_eq!(n + m, b.len());
}

#[test]
fn every_prefix_is_need_more() {
    for f in frames() {
        let b = enc(&f);
        for i in 0..b.len() {
            assert!(matches!(decode(&b[..i]), Ok(None)), "prefix {i} of {f:?}");
        }
    }
}

#[test]
fn length_over_max_is_error_with_only_the_length() {
    let b = ((MAX_FRAME as u32) + 1).to_be_bytes();
    assert_eq!(decode(&b), Err(WireError::FrameTooLarge));
    assert_eq!(
        decode(&u32::MAX.to_be_bytes()),
        Err(WireError::FrameTooLarge)
    );
}

#[test]
fn zero_length_is_error() {
    assert_eq!(decode(&[0, 0, 0, 0]), Err(WireError::EmptyFrame));
}

#[test]
fn unknown_type_is_error() {
    assert_eq!(decode(&[0, 0, 0, 1, 99]), Err(WireError::UnknownType));
    assert_eq!(decode(&[0, 0, 0, 1, 0]), Err(WireError::UnknownType));
}

#[test]
fn trailing_bytes_inside_a_frame_are_an_error() {
    // Ping with one extra body byte.
    assert_eq!(decode(&[0, 0, 0, 2, 5, 0]), Err(WireError::TrailingBytes));
    // A valid ResyncDone with an extra byte, length adjusted.
    let mut b = enc(&Frame::ResyncDone { table: 1 });
    b.push(0);
    let n = (b.len() - 4) as u32;
    b[..4].copy_from_slice(&n.to_be_bytes());
    assert_eq!(decode(&b), Err(WireError::TrailingBytes));
}

#[test]
fn body_shorter_than_its_fields_is_error() {
    // Complete frame whose body is too short for a ResyncDone.
    assert_eq!(decode(&[0, 0, 0, 2, 4, 0]), Err(WireError::Truncated));
}

fn reframe(mut b: Vec<u8>) -> Vec<u8> {
    let n = (b.len() - 4) as u32;
    b[..4].copy_from_slice(&n.to_be_bytes());
    b
}

#[test]
fn count_over_max_updates() {
    // type 3, table 0, count 513, no entries: rejected on the count alone.
    let mut b = vec![0, 0, 0, 0, 3, 0, 0];
    b.extend_from_slice(&((MAX_UPDATES as u16) + 1).to_be_bytes());
    assert_eq!(decode(&reframe(b)), Err(WireError::TooManyUpdates));
}

#[test]
fn count_larger_than_the_frame_can_hold_is_error_without_allocating() {
    let mut b = vec![0, 0, 0, 0, 3, 0, 0];
    b.extend_from_slice(&(MAX_UPDATES as u16).to_be_bytes());
    assert_eq!(decode(&reframe(b)), Err(WireError::Truncated));
}

#[test]
fn key_over_max_key() {
    let mut u = upd(1);
    u.key = vec![7; MAX_KEY + 1];
    let b = enc(&Frame::Updates {
        table: 0,
        updates: vec![u],
    });
    assert_eq!(decode(&b), Err(WireError::KeyTooLong));
    let mut u = upd(1);
    u.key = vec![7; MAX_KEY];
    let b = enc(&Frame::Updates {
        table: 0,
        updates: vec![u.clone()],
    });
    assert_eq!(
        decode(&b).unwrap().unwrap().0,
        Frame::Updates {
            table: 0,
            updates: vec![u]
        }
    );
}

#[test]
fn bad_node_names() {
    for bad in [
        "",
        "-a",
        "a-",
        "Edge",
        "a_b",
        "a.b",
        "a b",
        &"a".repeat(64),
        "é",
    ] {
        let mut u = upd(1);
        u.origin_node = bad.to_string();
        let b = enc(&Frame::Updates {
            table: 0,
            updates: vec![u],
        });
        assert_eq!(decode(&b), Err(WireError::BadNodeName), "{bad:?}");
        let h = Frame::Hello {
            version: 1,
            node: bad.to_string(),
            incarnation: 0,
            unix_ms: 0,
            tables: vec![],
        };
        assert_eq!(decode(&enc(&h)), Err(WireError::BadNodeName), "{bad:?}");
    }
    let mut u = upd(1);
    u.origin_node = "a".repeat(63);
    let b = enc(&Frame::Updates {
        table: 0,
        updates: vec![u],
    });
    assert!(decode(&b).unwrap().is_some());
}

#[test]
fn invalid_utf8_node_name_is_error() {
    let mut b = enc(&Frame::Hello {
        version: 1,
        node: "ab".into(),
        incarnation: 0,
        unix_ms: 0,
        tables: vec![],
    });
    // type at 4, version at 5, name len at 6, name at 7..9
    b[7] = 0xff;
    assert_eq!(decode(&b), Err(WireError::BadNodeName));
}

#[test]
fn too_many_tables() {
    let tables = (0..=MAX_TABLES)
        .map(|i| TableOffer {
            name: format!("t{i}"),
            digest: [0; 32],
        })
        .collect();
    let h = Frame::Hello {
        version: 1,
        node: "a".into(),
        incarnation: 0,
        unix_ms: 0,
        tables,
    };
    assert_eq!(decode(&enc(&h)), Err(WireError::TooManyTables));
}

#[test]
fn debug_never_shows_key_bytes() {
    let u = WireUpdate {
        key: b"SECRETKEY".to_vec(),
        ..upd(0)
    };
    let s = format!(
        "{u:?} {:?}",
        Frame::Updates {
            table: 0,
            updates: vec![u.clone()]
        }
    );
    assert!(!s.contains("SECRET"), "{s}");
    assert!(!s.contains("83, 69"), "{s}");
    assert!(s.contains("key_len: 9"), "{s}");
}

#[test]
fn noise_never_panics() {
    let mut x: u64 = 0x9E37_79B9_7F4A_7C15;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for _ in 0..10_000 {
        let len = (next() % 600) as usize;
        let mut b: Vec<u8> = (0..len).map(|_| next() as u8).collect();
        // Often make the length field plausible so bodies are parsed.
        if len >= 5 && next() % 2 == 0 {
            let n = (len - 4) as u32;
            b[..4].copy_from_slice(&n.to_be_bytes());
            b[4] = (next() % 7) as u8;
        }
        let _ = decode(&b);
    }
}

#[test]
fn mutated_valid_frames_never_panic() {
    let mut x: u64 = 0x1234_5678_9ABC_DEF1;
    let mut next = || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    for f in frames() {
        let b = enc(&f);
        for _ in 0..2000 {
            let mut m = b.clone();
            let i = (next() as usize) % m.len();
            m[i] = next() as u8;
            let _ = decode(&m);
        }
    }
}

#[test]
fn counter_mapping_round_trips() {
    let all = [
        SharedCounter::Req,
        SharedCounter::Err,
        SharedCounter::Gpc(0),
        SharedCounter::Gpc(7),
    ];
    for c in all {
        assert_eq!(counter_from_wire(counter_to_wire(c)), Some(c));
    }
    assert_eq!(counter_to_wire(SharedCounter::Req), 0);
    assert_eq!(counter_to_wire(SharedCounter::Err), 1);
    assert_eq!(counter_to_wire(SharedCounter::Gpc(0)), 2);
    assert_eq!(counter_from_wire(10), None);
    assert_eq!(counter_from_wire(255), None);
}

fn spec() -> StickSpec {
    StickSpec {
        table: TableSpec {
            size: 1000,
            expire_ms: 60_000,
            counters: vec![
                CounterSpec::ReqRate { window_ms: 10_000 },
                CounterSpec::Gpc {
                    n: 2,
                    window_ms: 60_000,
                },
            ],
        },
        key: KeyKind::SrcIp,
        ipv6_prefix: 64,
        shared: true,
    }
}

#[test]
fn digest_ignores_size_expire_shared_and_order() {
    let a = spec();
    let mut b = spec();
    b.table.size = 5;
    b.table.expire_ms = 1;
    b.shared = false;
    b.table.counters.reverse();
    assert_eq!(table_digest(&a), table_digest(&b));
    let mut c = spec();
    c.table.counters.push(CounterSpec::ConnCur);
    assert_eq!(table_digest(&a), table_digest(&c));
}

#[test]
fn digest_differs_on_what_matters() {
    let base = table_digest(&spec());
    let mut w = spec();
    w.table.counters[0] = CounterSpec::ReqRate { window_ms: 20_000 };
    assert_ne!(table_digest(&w), base);
    let mut c = spec();
    c.table.counters[0] = CounterSpec::ErrRate { window_ms: 10_000 };
    assert_ne!(table_digest(&c), base);
    let mut g = spec();
    g.table.counters[1] = CounterSpec::Gpc {
        n: 3,
        window_ms: 60_000,
    };
    assert_ne!(table_digest(&g), base);
    let mut gw = spec();
    gw.table.counters[1] = CounterSpec::Gpc {
        n: 2,
        window_ms: 30_000,
    };
    assert_ne!(table_digest(&gw), base);
    let mut k = spec();
    k.key = KeyKind::Var("x".into());
    assert_ne!(table_digest(&k), base);
    let mut k2 = spec();
    k2.key = KeyKind::Var("y".into());
    assert_ne!(table_digest(&k2), table_digest(&k));
    let mut p = spec();
    p.ipv6_prefix = 48;
    assert_ne!(table_digest(&p), base);
    let mut none = spec();
    none.table.counters.remove(1);
    assert_ne!(table_digest(&none), base);
}

fn max_frame_updates(extra_key: usize) -> Vec<WireUpdate> {
    // 184 largest updates (355 bytes each) plus one of 211 bytes fill a body of
    // 65,531 bytes; with the 5 bytes of type, table and count the length
    // field is exactly MAX_FRAME. `extra_key` grows the last key.
    let mut v: Vec<WireUpdate> = (0..184)
        .map(|i| WireUpdate {
            key: vec![i as u8; MAX_KEY],
            origin_node: "a".repeat(63),
            ..upd(0)
        })
        .collect();
    v.push(WireUpdate {
        key: vec![1; 174 + extra_key],
        origin_node: "a".into(),
        ..upd(0)
    });
    v
}

#[test]
fn budget_constants_agree_with_encoding() {
    assert_eq!(
        UPDATES_OVERHEAD,
        enc(&Frame::Updates {
            table: 0,
            updates: vec![]
        })
        .len()
    );
    assert_eq!(MAX_WIRE, MAX_FRAME + 4);
    let ups = max_frame_updates(0);
    assert_eq!(
        ups.iter().map(WireUpdate::encoded_len).sum::<usize>(),
        UPDATES_BUDGET
    );
}

#[test]
fn frame_of_exactly_max_frame_round_trips() {
    let f = Frame::Updates {
        table: 1,
        updates: max_frame_updates(0),
    };
    assert_eq!(check(&f), Ok(()));
    let b = enc(&f);
    assert_eq!(b.len(), MAX_WIRE);
    assert_eq!(
        u32::from_be_bytes([b[0], b[1], b[2], b[3]]) as usize,
        MAX_FRAME
    );
    assert_eq!(decode(&b).unwrap().unwrap(), (f, MAX_WIRE));
}

#[test]
fn one_byte_over_max_frame_is_rejected_by_check_and_decode() {
    let f = Frame::Updates {
        table: 1,
        updates: max_frame_updates(1),
    };
    assert_eq!(check(&f), Err(WireError::FrameTooLarge));
    assert_eq!(decode(&enc(&f)), Err(WireError::FrameTooLarge));
}

#[test]
fn check_rejects_each_over_bound_case() {
    let ups = |u: WireUpdate| Frame::Updates {
        table: 0,
        updates: vec![u],
    };
    assert_eq!(
        check(&ups(WireUpdate {
            key: vec![0; MAX_KEY + 1],
            ..upd(0)
        })),
        Err(WireError::KeyTooLong)
    );
    assert_eq!(
        check(&ups(WireUpdate {
            origin_node: "Bad_Name".into(),
            ..upd(0)
        })),
        Err(WireError::BadNodeName)
    );
    assert_eq!(
        check(&Frame::Updates {
            table: 0,
            updates: vec![
                WireUpdate {
                    key: vec![],
                    ..upd(0)
                };
                MAX_UPDATES + 1
            ]
        }),
        Err(WireError::TooManyUpdates)
    );
    let offer = |name: &str| TableOffer {
        name: name.into(),
        digest: [0; 32],
    };
    let hello = |node: &str, tables| Frame::Hello {
        version: 1,
        node: node.into(),
        incarnation: 0,
        unix_ms: 0,
        tables,
    };
    assert_eq!(
        check(&hello(
            "a",
            (0..=MAX_TABLES).map(|i| offer(&format!("t{i}"))).collect()
        )),
        Err(WireError::TooManyTables)
    );
    assert_eq!(
        check(&hello("a", vec![offer("")])),
        Err(WireError::BadTableName)
    );
    assert_eq!(
        check(&hello("a", vec![offer(&"t".repeat(65))])),
        Err(WireError::BadTableName)
    );
    assert_eq!(check(&hello("A", vec![])), Err(WireError::BadNodeName));
}

#[test]
fn check_ok_implies_decode_of_encode_is_the_frame() {
    let mut x: u64 = 0xDEAD_BEEF_CAFE_F00D;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let names = ["a", "edge-a", "Bad", "", "-x", "é", "n1", "a-b"];
    let (mut ok, mut bad) = (0, 0);
    for _ in 0..3000 {
        let n = (next() % 700) as usize;
        let updates = (0..n)
            .map(|_| WireUpdate {
                key: vec![next() as u8; (next() % 300) as usize],
                origin_node: names[(next() % 8) as usize].to_string(),
                incarnation: next(),
                counter: next() as u8,
                bucket: next(),
                cur: next(),
                prev: next(),
            })
            .collect::<Vec<_>>();
        let f = if next() % 4 == 0 {
            Frame::Hello {
                version: next() as u8,
                node: names[(next() % 8) as usize].to_string(),
                incarnation: next(),
                unix_ms: next(),
                tables: (0..next() % 70)
                    .map(|i| TableOffer {
                        name: if next() % 20 == 0 {
                            String::new()
                        } else {
                            format!("t{i}")
                        },
                        digest: [next() as u8; 32],
                    })
                    .collect(),
            }
        } else {
            // Mostly small batches so many frames are valid.
            let take = if next() % 3 == 0 { n } else { n.min(40) };
            Frame::Updates {
                table: next() as u16,
                updates: updates.into_iter().take(take).collect(),
            }
        };
        match check(&f) {
            Ok(()) => {
                ok += 1;
                assert_eq!(decode(&enc(&f)).unwrap().unwrap().0, f);
            }
            Err(_) => bad += 1,
        }
    }
    assert!(ok > 100 && bad > 100, "ok {ok} bad {bad}");
}
