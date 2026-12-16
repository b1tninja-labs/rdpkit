//! Rows `rdp.gcc.cluster_monitor`: the client cluster, monitor, monitor extended, message channel and
//! unused1 data blocks (MS-RDPBCGR 2.2.1.3.5, 2.2.1.3.6, 2.2.1.3.6.1, 2.2.1.3.7, 2.2.1.3.9, 2.2.1.3.10,
//! 2.2.1.3.10.1). The specification prints one octet example for these, the cluster block inside
//! the 4.1.3 dump (`04 c0 0c 00 0d 00 00 00 00 00 00 00`); the other vectors are derived from the field
//! tables.

use rdpkit::Error;
use rdpkit::gcc::{
    CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID, CLUSTER_REDIRECTION_SUPPORTED, ClientBlock,
    ClientClusterData, ClientMonitorData, ClientMonitorExData, ConferenceCreateRequest,
    MAX_MONITORS, MONITOR_PRIMARY, MonitorAttributes, MonitorDef, decode_client_blocks,
    encode_client_blocks, requests_message_channel,
};
use rdpkit::mcs::ConnectInitial;
use rdpkit::session::{Config, Session};
use rdpkit::x224::{ConnectionRequest, NegReq};

fn le(vals: &[u32]) -> Vec<u8> {
    vals.iter().flat_map(|v| v.to_le_bytes()).collect()
}

fn block(ty: u16, body: &[u8]) -> Vec<u8> {
    let mut v = ty.to_le_bytes().to_vec();
    v.extend_from_slice(&u16::try_from(body.len() + 4).unwrap().to_le_bytes());
    v.extend_from_slice(body);
    v
}

fn def(l: i32, t: i32, r: i32, b: i32, flags: u32) -> MonitorDef {
    MonitorDef {
        left: l,
        top: t,
        right: r,
        bottom: b,
        flags,
    }
}

fn two_monitors() -> ClientMonitorData {
    ClientMonitorData {
        monitors: vec![
            def(0, 0, 1919, 1079, MONITOR_PRIMARY),
            def(-1280, 0, -1, 1023, 0),
        ],
    }
}

fn attrs() -> MonitorAttributes {
    MonitorAttributes {
        physical_width: 527,
        physical_height: 296,
        orientation: 0,
        desktop_scale_factor: 100,
        device_scale_factor: 100,
    }
}

#[test]
fn cluster_monitor_and_monitor_ex_blocks_round_trip() {
    // Spec example (4.1.3): the cluster block of the annotated dump.
    let dump = [0x04, 0xC0, 0x0C, 0x00, 0x0D, 0, 0, 0, 0, 0, 0, 0];
    let got = decode_client_blocks(&dump).unwrap();
    let want = ClientBlock::Cluster(ClientClusterData {
        flags: 0x0D,
        redirected_session_id: 0,
    });
    assert_eq!(got, vec![want.clone()]);
    assert_eq!(encode_client_blocks(&[want]).unwrap(), dump);
    let ClientBlock::Cluster(c) = &got[0] else {
        panic!()
    };
    assert_eq!(c.redirection_version(), Some(3));
    assert_eq!(c.requested_session_id(), None);

    // Session id request, hand-built from 2.2.1.3.5.
    let flags = CLUSTER_REDIRECTION_SUPPORTED | CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID | (5 << 2);
    let bytes = block(0xC004, &le(&[flags, 7]));
    let blocks = decode_client_blocks(&bytes).unwrap();
    let ClientBlock::Cluster(c) = &blocks[0] else {
        panic!()
    };
    assert_eq!(c.requested_session_id(), Some(7));
    assert_eq!(c.redirection_version(), Some(5));
    assert_eq!(encode_client_blocks(&blocks).unwrap(), bytes);

    // Monitor block: flags 0, count 2, two 20-octet definitions (negative left is two's complement).
    let mon = two_monitors();
    let mut body = le(&[0, 2]);
    body.extend(le(&[0, 0, 1919, 1079, 1]));
    body.extend(le(&[u(-1280), 0, u(-1), 1023, 0]));
    let mon_bytes = block(0xC005, &body);
    // Monitor extended: flags 0, size 20, count 2, two attribute records.
    let mut body = le(&[0, 20, 2]);
    body.extend(le(&[527, 296, 0, 100, 100]));
    body.extend(le(&[600, 340, 90, 250, 140]));
    let ex_bytes = block(0xC008, &body);
    let ex = ClientMonitorExData {
        attributes: vec![
            attrs(),
            MonitorAttributes {
                physical_width: 600,
                physical_height: 340,
                orientation: 90,
                desktop_scale_factor: 250,
                device_scale_factor: 140,
            },
        ],
    };
    let mut all = mon_bytes.clone();
    all.extend(&ex_bytes);
    all.extend(block(0xC006, &le(&[0])));
    all.extend(block(0xC00C, &[0x34, 0x12]));
    let blocks = decode_client_blocks(&all).unwrap();
    assert_eq!(
        blocks,
        vec![
            ClientBlock::Monitor(mon.clone()),
            ClientBlock::MonitorEx(ex),
            ClientBlock::MessageChannel,
            ClientBlock::Unused1(0x1234),
        ]
    );
    assert_eq!(encode_client_blocks(&blocks).unwrap(), all);
    assert!(requests_message_channel(&blocks));
    assert_eq!(mon.virtual_desktop_size(), (3200, 1080));
}

#[test]
fn cluster_rejects_undefined_flags_and_versions() {
    for flags in [0x80, 0x0001 | (6 << 2)] {
        let bytes = block(0xC004, &le(&[flags, 0]));
        assert!(matches!(
            decode_client_blocks(&bytes),
            Err(Error::Invalid(_))
        ));
        let c = ClientBlock::Cluster(ClientClusterData {
            flags,
            redirected_session_id: 0,
        });
        assert!(encode_client_blocks(&[c]).is_err());
    }
    // A version field without REDIRECTION_SUPPORTED is not a version.
    let c = ClientClusterData {
        flags: 6 << 2,
        redirected_session_id: 0,
    };
    assert_eq!(c.redirection_version(), None);
    assert_eq!(
        decode_client_blocks(&block(0xC004, &le(&[0]))),
        Err(Error::Truncated)
    );
    assert!(matches!(
        decode_client_blocks(&block(0xC004, &le(&[0, 0, 0]))),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn monitor_block_limits() {
    let enc = |monitors: Vec<MonitorDef>| {
        encode_client_blocks(&[ClientBlock::Monitor(ClientMonitorData { monitors })])
    };
    // 16 monitors pass, 17 and 0 do not.
    let row = |n: usize| -> Vec<MonitorDef> {
        (0..n)
            .map(|i| {
                let x = i32::try_from(i).unwrap() * 300;
                def(x, 0, x + 299, 299, if i == 0 { MONITOR_PRIMARY } else { 0 })
            })
            .collect()
    };
    assert_eq!(row(MAX_MONITORS).len(), 16);
    let bytes = enc(row(16)).unwrap();
    assert_eq!(decode_client_blocks(&bytes).unwrap().len(), 1);
    assert!(enc(row(17)).is_err());
    assert!(enc(vec![]).is_err());
    // The same limits on the decode side: count 17 with a matching length, and count 0.
    let mut body = le(&[0, 17]);
    for d in row(17) {
        body.extend(le(&[u(d.left), 0, u(d.right), 299, d.flags]));
    }
    assert!(matches!(
        decode_client_blocks(&block(0xC005, &body)),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        decode_client_blocks(&block(0xC005, &le(&[0, 0]))),
        Err(Error::Invalid(_))
    ));
    // Virtual desktop: 32,766 passes, 32,767 and 199 do not (2.2.1.3.6).
    assert!(enc(vec![def(0, 0, 32_765, 299, MONITOR_PRIMARY)]).is_ok());
    assert!(enc(vec![def(0, 0, 32_766, 299, MONITOR_PRIMARY)]).is_err());
    assert!(enc(vec![def(0, 0, 198, 299, MONITOR_PRIMARY)]).is_err());
    assert!(enc(vec![def(0, 0, 199, 199, MONITOR_PRIMARY)]).is_ok());
    // The minimum is 200 x 200 in each dimension on its own: a height of 199 is refused although the
    // width is fine, and a width of 199 although the height is fine; 200 passes in both.
    assert!(enc(vec![def(0, 0, 299, 198, MONITOR_PRIMARY)]).is_err());
    assert!(enc(vec![def(0, 0, 198, 299, MONITOR_PRIMARY)]).is_err());
    assert!(enc(vec![def(0, 0, 299, 199, MONITOR_PRIMARY)]).is_ok());
    assert!(enc(vec![def(0, 0, 199, 299, MONITOR_PRIMARY)]).is_ok());
    // The union, not a single monitor, is measured; extreme coordinates do not overflow.
    assert!(enc(vec![def(i32::MIN, 0, 0, 299, 0)]).is_err());
    assert!(enc(vec![def(0, 0, i32::MAX, i32::MAX, 0)]).is_err());
    // Inverted rectangle, undefined flag, primary monitor away from the origin.
    assert!(enc(vec![def(10, 0, 9, 299, 0)]).is_err());
    assert!(enc(vec![def(0, 0, 299, 299, 2)]).is_err());
    assert!(enc(vec![def(5, 0, 304, 299, MONITOR_PRIMARY)]).is_err());
    // Nonzero reserved flags, truncated and over-long arrays.
    let mut body = le(&[1, 1]);
    body.extend(le(&[0, 0, 299, 299, 1]));
    assert!(matches!(
        decode_client_blocks(&block(0xC005, &body)),
        Err(Error::Invalid(_))
    ));
    let mut body = le(&[0, 2]);
    body.extend(le(&[0, 0, 299, 299, 1]));
    assert_eq!(
        decode_client_blocks(&block(0xC005, &body)),
        Err(Error::Truncated)
    );
    let mut body = le(&[0, 1]);
    body.extend(le(&[0, 0, 299, 299, 1, 0]));
    assert!(matches!(
        decode_client_blocks(&block(0xC005, &body)),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn monitor_extended_checks() {
    let mon = ClientBlock::Monitor(two_monitors());
    let ex = |n: usize| {
        ClientBlock::MonitorEx(ClientMonitorExData {
            attributes: vec![attrs(); n],
        })
    };
    assert!(encode_client_blocks(&[mon.clone(), ex(2)]).is_ok());
    // Counts must match, and the extension needs the base block (2.2.1.3.10).
    assert!(encode_client_blocks(&[mon.clone(), ex(1)]).is_err());
    assert!(encode_client_blocks(&[ex(2)]).is_err());
    let mut bytes = encode_client_blocks(&[mon, ex(2)]).unwrap();
    let ex_at = 4 + 8 + 40;
    // Decode side: monitorAttributeSize other than 20.
    let mut bad = bytes.clone();
    bad[ex_at + 8] = 24;
    assert!(matches!(decode_client_blocks(&bad), Err(Error::Invalid(_))));
    // Count mismatch on decode: shrink the extended block to one record.
    bytes.truncate(ex_at + 4 + 12 + 20);
    bytes[ex_at + 2] = 36;
    bytes[ex_at + 12] = 1;
    assert!(matches!(
        decode_client_blocks(&bytes),
        Err(Error::Invalid(_))
    ));
    // Out-of-range values are carried, and the accessors say they are to be ignored.
    let odd = MonitorAttributes {
        physical_width: 5,
        physical_height: 296,
        orientation: 45,
        desktop_scale_factor: 99,
        device_scale_factor: 100,
    };
    let enc = encode_client_blocks(&[
        ClientBlock::Monitor(ClientMonitorData {
            monitors: vec![def(0, 0, 299, 299, MONITOR_PRIMARY)],
        }),
        ClientBlock::MonitorEx(ClientMonitorExData {
            attributes: vec![odd],
        }),
    ])
    .unwrap();
    let back = decode_client_blocks(&enc).unwrap();
    let ClientBlock::MonitorEx(m) = &back[1] else {
        panic!()
    };
    assert_eq!(m.attributes[0], odd);
    assert_eq!(odd.physical_size_mm(), None);
    assert_eq!(odd.valid_orientation(), None);
    assert_eq!(odd.valid_scale_factors(), None);
    assert_eq!(attrs().physical_size_mm(), Some((527, 296)));
    assert_eq!(attrs().valid_orientation(), Some(0));
    assert_eq!(attrs().valid_scale_factors(), Some((100, 100)));
    // Reserved flags and a zero count.
    assert!(matches!(
        decode_client_blocks(&block(0xC008, &le(&[1, 20, 0]))),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn message_channel_and_unused1_are_strict() {
    assert!(matches!(
        decode_client_blocks(&block(0xC006, &le(&[1]))),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        decode_client_blocks(&block(0xC006, &[0, 0])),
        Err(Error::Truncated)
    );
    assert!(matches!(
        decode_client_blocks(&block(0xC00C, &[0, 0, 0])),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        encode_client_blocks(&[ClientBlock::MessageChannel]).unwrap(),
        [0x06, 0xC0, 0x08, 0x00, 0, 0, 0, 0]
    );
    assert_eq!(
        encode_client_blocks(&[ClientBlock::Unused1(0)]).unwrap(),
        [0x0C, 0xC0, 0x06, 0x00, 0, 0]
    );
}

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// MS-RDPBCGR 4.1.3, 416 octets.
fn initial_dump() -> Vec<u8> {
    hex("03 00 01 a0 02 f0 80 7f 65 82 01 94 04 01 01 04
         01 01 01 01 ff 30 19 02 01 22 02 01 02 02 01 00
         02 01 01 02 01 00 02 01 01 02 02 ff ff 02 01 02
         30 19 02 01 01 02 01 01 02 01 01 02 01 01 02 01
         00 02 01 01 02 02 04 20 02 01 02 30 1c 02 02 ff
         ff 02 02 fc 17 02 02 ff ff 02 01 01 02 01 00 02
         01 01 02 02 ff ff 02 01 02 04 82 01 33 00 05 00
         14 7c 00 01 81 2a 00 08 00 10 00 01 c0 00 44 75
         63 61 81 1c 01 c0 d8 00 04 00 08 00 00 05 00 04
         01 ca 03 aa 09 04 00 00 ce 0e 00 00 45 00 4c 00
         54 00 4f 00 4e 00 53 00 2d 00 44 00 45 00 56 00
         32 00 00 00 00 00 00 00 00 00 00 00 04 00 00 00
         00 00 00 00 0c 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 01 ca 01 00 00 00 00 00
         18 00 07 00 01 00 36 00 39 00 37 00 31 00 32 00
         2d 00 37 00 38 00 33 00 2d 00 30 00 33 00 35 00
         37 00 39 00 37 00 34 00 2d 00 34 00 32 00 37 00
         31 00 34 00 00 00 00 00 00 00 00 00 00 00 00 00
         00 00 00 00 00 00 00 00 00 00 00 00 04 c0 0c 00
         0d 00 00 00 00 00 00 00 02 c0 0c 00 1b 00 00 00
         00 00 00 00 03 c0 2c 00 03 00 00 00 72 64 70 64
         72 00 00 00 00 00 80 80 63 6c 69 70 72 64 72 00
         00 00 a0 c0 72 64 70 73 6e 64 00 00 00 00 00 c0")
}

// ---- the Session asks for a multi-monitor desktop (MS-RDPBCGR 2.2.1.3.5, 2.2.1.3.6, 2.2.1.3.10) ----

/// MS-RDPBCGR 4.1.2, the Connection Confirm with `RDP_NEG_RSP.flags` set to `flags`.
fn confirm(flags: u8) -> Vec<u8> {
    let mut v = vec![
        0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00,
        0x00, 0x00, 0x00, 0x00,
    ];
    v[12] = flags;
    v
}

fn session() -> Session {
    Session::new(Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: 0,
            }),
            correlation_id: None,
        },
        connect_initial: ConnectInitial::decode(&initial_dump()).unwrap(),
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    })
    .unwrap()
}

/// Feeds the confirm and returns the blocks of the Connect Initial the session queued.
fn connect_initial_blocks(s: &mut Session, neg_flags: u8) -> Vec<ClientBlock> {
    s.feed(&confirm(neg_flags)).unwrap();
    let mut sent = Vec::new();
    while let Some(p) = s.poll_transmit() {
        sent.push(p);
    }
    assert_eq!(sent.len(), 2, "Connection Request and Connect Initial");
    let ci = ConnectInitial::decode(&sent[1]).unwrap();
    ConferenceCreateRequest::decode(&ci.user_data)
        .unwrap()
        .blocks
}

fn desk() -> Vec<MonitorDef> {
    two_monitors().monitors
}

#[test]
fn session_config_requests_multi_monitor_desktop() {
    // The server advertises EXTENDED_CLIENT_DATA_SUPPORTED (flags 0x01, 2.2.1.2.1): the Connect
    // Initial carries CS_MONITOR and CS_MONITOR_EX and the cluster block of a session-ID reconnect.
    let mut s = session();
    s.set_monitors(&desk(), Some(&[attrs(), attrs()])).unwrap();
    s.set_reconnect_session_id(0x0102_0304, 3, false).unwrap();
    let blocks = connect_initial_blocks(&mut s, 0x01);
    assert!(s.monitor_blocks_sent());
    let monitors: Vec<_> = blocks
        .iter()
        .filter(|b| matches!(b, ClientBlock::Monitor(_)))
        .collect();
    assert_eq!(monitors, [&ClientBlock::Monitor(two_monitors())]);
    assert!(
        blocks.contains(&ClientBlock::MonitorEx(ClientMonitorExData {
            attributes: vec![attrs(), attrs()],
        }))
    );
    // REDIRECTION_SUPPORTED | REDIRECTED_SESSIONID_FIELD_VALID | version value 3 in bits 2..5; the
    // dump's own cluster block (flags 0x0D) is replaced, not duplicated.
    let clusters: Vec<_> = blocks
        .iter()
        .filter(|b| matches!(b, ClientBlock::Cluster(_)))
        .collect();
    assert_eq!(
        clusters,
        [&ClientBlock::Cluster(ClientClusterData {
            flags: 0x01 | 0x02 | (3 << 2),
            redirected_session_id: 0x0102_0304,
        })]
    );
    // The basic blocks of the caller's request are untouched, and the cluster block stays among them.
    assert!(matches!(blocks[0], ClientBlock::Core(_)));
    assert!(matches!(blocks[1], ClientBlock::Security(_)));
    assert!(matches!(blocks[2], ClientBlock::Network(_)));
    assert!(matches!(blocks[3], ClientBlock::Cluster(_)));

    // A server that did not set EXTENDED_CLIENT_DATA_SUPPORTED must not get the extended blocks
    // (2.2.1.3.6: "MUST NOT be sent"); the cluster block is a basic block and still goes.
    let mut s = session();
    s.set_monitors(&desk(), Some(&[attrs(), attrs()])).unwrap();
    s.set_reconnect_session_id(7, 0, true).unwrap();
    let blocks = connect_initial_blocks(&mut s, 0x00);
    assert!(!s.monitor_blocks_sent());
    assert!(
        !blocks
            .iter()
            .any(|b| matches!(b, ClientBlock::Monitor(_) | ClientBlock::MonitorEx(_)))
    );
    assert!(blocks.contains(&ClientBlock::Cluster(ClientClusterData {
        flags: 0x01 | 0x02 | 0x40,
        redirected_session_id: 7,
    })));

    // Without a request nothing is added: monitors and cluster are the caller's own.
    let mut s = session();
    let blocks = connect_initial_blocks(&mut s, 0x01);
    assert!(
        !blocks
            .iter()
            .any(|b| matches!(b, ClientBlock::Monitor(_) | ClientBlock::MonitorEx(_)))
    );
    assert!(blocks.contains(&ClientBlock::Cluster(ClientClusterData {
        flags: 0x0D,
        redirected_session_id: 0,
    })));

    // CS_MONITOR alone (no attributes) is allowed.
    let mut s = session();
    s.set_monitors(&desk(), None).unwrap();
    let blocks = connect_initial_blocks(&mut s, 0x01);
    assert!(blocks.contains(&ClientBlock::Monitor(two_monitors())));
    assert!(
        !blocks
            .iter()
            .any(|b| matches!(b, ClientBlock::MonitorEx(_)))
    );
}

#[test]
fn session_refuses_bad_monitor_requests_with_an_error() {
    let mut s = session();
    let primary = def(0, 0, 1919, 1079, MONITOR_PRIMARY);
    let other = def(1920, 0, 3839, 1079, 0);
    // none, empty, two primaries
    assert!(s.set_monitors(&[], None).is_err());
    assert!(s.set_monitors(&[other], None).is_err());
    assert!(
        s.set_monitors(&[primary, def(1920, 0, 3839, 1079, MONITOR_PRIMARY)], None)
            .is_err()
    );
    // primary not at the origin, inverted rectangle, undefined flag
    assert!(
        s.set_monitors(&[def(5, 0, 1924, 1079, MONITOR_PRIMARY)], None)
            .is_err()
    );
    assert!(
        s.set_monitors(&[def(0, 0, -1, 1079, MONITOR_PRIMARY)], None)
            .is_err()
    );
    assert!(s.set_monitors(&[def(0, 0, 1919, 1079, 3)], None).is_err());
    // more than 16 monitors
    let mut many = vec![primary];
    for i in 1..=16 {
        many.push(def(1920 * i, 0, 1920 * i + 99, 1079, 0));
    }
    assert!(s.set_monitors(&many, None).is_err());
    // virtual desktop below 200 or above 32,766
    assert!(
        s.set_monitors(&[def(0, 0, 99, 99, MONITOR_PRIMARY)], None)
            .is_err()
    );
    assert!(
        s.set_monitors(&[primary, def(1920, 0, 1920 + 32_766, 1079, 0)], None)
            .is_err()
    );
    // extreme coordinates cannot wrap
    assert!(
        s.set_monitors(&[primary, def(i32::MIN, 0, i32::MIN + 10, 5, 0)], None)
            .is_err()
    );
    // attribute count differs from the monitor count
    assert!(s.set_monitors(&desk(), Some(&[attrs()])).is_err());
    // cluster version above 5
    assert!(s.set_reconnect_session_id(1, 6, false).is_err());

    // After the Connect Initial is queued the request can no longer be made.
    s.feed(&confirm(0x01)).unwrap();
    assert!(s.set_monitors(&desk(), None).is_err());
    assert!(s.set_reconnect_session_id(1, 0, false).is_err());
}

fn u(v: i32) -> u32 {
    u32::from_le_bytes(v.to_le_bytes())
}

// ---- multitransport channel data (MS-RDPBCGR 2.2.1.3.8, 2.2.1.4.6) ----

#[test]
fn multitransport_blocks_round_trip_and_keep_unknown_bits() {
    use rdpkit::gcc::{ServerBlock, decode_server_blocks, encode_server_blocks};
    // TS_UD_HEADER type 0xC00A, length 8, then flags: UDPFECR 0x01 | UDPFECL 0x04 |
    // UDP_PREFERRED 0x100 | SOFTSYNC_TCP_TO_UDP 0x200 = 0x305 (derived from the 2.2.1.3.8 table).
    let client = [0x0a, 0xc0, 0x08, 0x00, 0x05, 0x03, 0x00, 0x00];
    let blocks = decode_client_blocks(&client).unwrap();
    assert_eq!(blocks, [ClientBlock::Multitransport(0x305)]);
    assert_eq!(encode_client_blocks(&blocks).unwrap(), client);
    // Bits the table does not name are kept.
    let odd = [0x0a, 0xc0, 0x08, 0x00, 0x01, 0x03, 0x00, 0x80];
    let blocks = decode_client_blocks(&odd).unwrap();
    assert_eq!(blocks, [ClientBlock::Multitransport(0x8000_0301)]);
    assert_eq!(encode_client_blocks(&blocks).unwrap(), odd);

    // SC_MULTITRANSPORT is type 0x0C08, same layout (2.2.1.4.6).
    let server = [0x08, 0x0c, 0x08, 0x00, 0x00, 0x03, 0x00, 0x00];
    let blocks = decode_server_blocks(&server).unwrap();
    assert_eq!(blocks, [ServerBlock::Multitransport(0x300)]);
    assert_eq!(encode_server_blocks(&blocks).unwrap(), server);
}

#[test]
fn multitransport_blocks_reject_a_wrong_length_with_an_error() {
    use rdpkit::gcc::decode_server_blocks;
    // Three octets of flags, a trailing word and no flags at all.
    for body in [&[1u8, 3, 0][..], &[1, 3, 0, 0, 0, 0, 0, 0], &[]] {
        assert!(decode_client_blocks(&block(0xC00A, body)).is_err());
        assert!(decode_server_blocks(&block(0x0C08, body)).is_err());
    }
}

#[test]
fn session_sends_cs_multitransport_only_to_a_server_with_extended_client_data() {
    // The caller's dump carries no multitransport block; the request adds one, flags as given.
    let mut s = session();
    s.set_multitransport_request(0x305).unwrap();
    let blocks = connect_initial_blocks(&mut s, 0x01);
    assert!(s.multitransport_sent());
    let found: Vec<_> = blocks
        .iter()
        .filter(|b| matches!(b, ClientBlock::Multitransport(_)))
        .collect();
    assert_eq!(found, [&ClientBlock::Multitransport(0x305)]);

    // 2.2.1.3.8: MUST NOT be sent without EXTENDED_CLIENT_DATA_SUPPORTED.
    let mut s = session();
    s.set_multitransport_request(0x305).unwrap();
    let blocks = connect_initial_blocks(&mut s, 0x00);
    assert!(!s.multitransport_sent());
    assert!(
        !blocks
            .iter()
            .any(|b| matches!(b, ClientBlock::Multitransport(_)))
    );

    // After the Connect Initial the setter is an error, not a panic.
    assert!(s.set_multitransport_request(0x305).is_err());
}
