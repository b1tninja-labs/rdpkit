//! Rows `rdp.gcc.cluster_monitor`: the client cluster, monitor, monitor extended, message channel and
//! unused1 data blocks (MS-RDPBCGR 2.2.1.3.5, 2.2.1.3.6, 2.2.1.3.6.1, 2.2.1.3.7, 2.2.1.3.9, 2.2.1.3.10,
//! 2.2.1.3.10.1). The specification prints one octet example for these, the cluster block inside
//! the 4.1.3 dump (`04 c0 0c 00 0d 00 00 00 00 00 00 00`); the other vectors are derived from the field
//! tables.

use rdpkit::Error;
use rdpkit::gcc::{
    CLUSTER_REDIRECTED_SESSIONID_FIELD_VALID, CLUSTER_REDIRECTION_SUPPORTED, ClientBlock,
    ClientClusterData, ClientMonitorData, ClientMonitorExData, MAX_MONITORS, MONITOR_PRIMARY,
    MonitorAttributes, MonitorDef, decode_client_blocks, encode_client_blocks,
    requests_message_channel,
};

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

#[test]
#[ignore = "not implemented: Config cannot request a multi-monitor desktop; session.rs is owned by another change (docs/notes/gcc.md follow-ups)"]
fn session_config_requests_multi_monitor_desktop() {
    unreachable!(
        "stub: client Config monitors field, CS_MONITOR and CS_MONITOR_EX in the Connect Initial"
    );
}

fn u(v: i32) -> u32 {
    u32::from_le_bytes(v.to_le_bytes())
}
