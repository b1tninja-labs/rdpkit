//! Row `rdp.share`: share control and data headers, Demand/Confirm Active, slow-path input and the
//! finalization Data PDUs. Vectors are the decrypted PDUs of the annotated dumps in MS-RDPBCGR
//! 4.1.12 (Demand Active), 4.1.13 (Confirm Active), 4.1.14 to 4.1.16, 4.1.18 to 4.1.22.

use rdpkit::Error;
use rdpkit::caps::CapabilitySet;
use rdpkit::input::{InputEvent, InputPduData, PointerEvent, SlowPathEvent};
use rdpkit::share::{
    ConfirmActive, Control, ControlAction, DataBody, DataPdu, DemandActive, FontEntries,
    PDUTYPE_DATAPDU, SERVER_CHANNEL_ID, STREAM_LOW, ShareControlHeader, SharePdu, Synchronize,
    TS_PROTOCOL_VERSION,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

const CLIENT_SYNC: &str = "16 00 17 00 ef 03 ea 03 01 00 00 01 08 00 1f 00 00 00 01 00 ea 03";
const CLIENT_COOPERATE: &str =
    "1a 00 17 00 ef 03 ea 03 01 00 00 01 0c 00 14 00 00 00 04 00 00 00 00 00 00 00";
const CLIENT_REQUEST: &str =
    "1a 00 17 00 ef 03 ea 03 01 00 00 01 0c 00 14 00 00 00 01 00 00 00 00 00 00 00";
const CLIENT_FONTLIST: &str =
    "1a 00 17 00 ef 03 ea 03 01 00 00 01 3b da 27 00 00 00 00 00 00 00 03 00 32 00";
const SERVER_SYNC: &str = "16 00 17 00 ea 03 ea 03 01 00 14 00 16 00 1f 00 00 00 01 00 63 44";
const SERVER_COOPERATE: &str =
    "1a 00 17 00 ea 03 ea 03 01 00 b5 02 1a 00 14 00 00 00 04 00 00 00 00 00 00 00";
const SERVER_GRANTED: &str =
    "1a 00 17 00 ea 03 ea 03 01 00 12 02 1a 00 14 00 00 00 02 00 ef 03 ea 03 00 00";
const SERVER_FONTMAP: &str =
    "1a 00 17 00 ea 03 ea 03 01 00 45 02 1a 00 28 00 00 00 00 00 00 00 03 00 04 00";

const DEMAND_ACTIVE: &str = "
67 01 11 00 ea 03 ea 03 01 00 04 00 51 01 52 44 50 00 0d 00 00 00 09 00 08 00 ea 03 dc e2 01 00
18 00 01 00 03 00 00 02 00 00 00 00 1d 04 00 00 00 00 00 00 01 01 14 00 08 00 02 00 00 00 16 00
28 00 00 00 00 00 70 f6 13 f3 01 00 00 00 01 00 00 00 18 00 00 00 9c f6 13 f3 61 a6 82 80 00 00
00 00 00 50 91 bf 0e 00 04 00 02 00 1c 00 18 00 01 00 01 00 01 00 00 05 00 04 00 00 01 00 01 00
00 00 01 00 00 00 03 00 58 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 40 42 0f 00 01 00
14 00 00 00 01 00 00 00 22 00 01 01 01 01 01 00 00 01 01 01 01 01 00 00 00 01 01 01 01 01 01 01
01 00 01 01 01 01 00 00 00 00 a1 06 00 00 40 42 0f 00 40 42 0f 00 01 00 00 00 00 00 00 00 0a 00
08 00 06 00 00 00 12 00 08 00 01 00 00 00 08 00 0a 00 01 00 19 00 19 00 0d 00 58 00 35 00 00 00
a1 06 00 00 40 42 0f 00 0c f6 13 f3 93 5a 37 f3 00 90 30 e1 34 1c 38 f3 40 f6 13 f3 04 00 00 00
4c 54 dc e2 08 50 dc e2 01 00 00 00 08 50 dc e2 00 00 00 00 38 f6 13 f3 2e 05 38 f3 08 50 dc e2
2c f6 13 f3 00 00 00 00 08 00 0a 00 01 00 19 00 17 00 08 00 00 00 00 00 18 00 0b 00 00 00 00 00
00 00 00 00 00 00 00";

const CONFIRM_ACTIVE: &str = "
ec 01 13 00 ef 03 ea 03 01 00 ea 03 06 00 d6 01 4d 53 54 53 43 00 12 00 00 00 01 00 18 00 01 00
03 00 00 02 00 00 00 00 1d 04 00 00 00 00 00 00 00 00 02 00 1c 00 18 00 01 00 01 00 01 00 00 05
00 04 00 00 01 00 01 00 00 00 01 00 00 00 03 00 58 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 01 00 14 00 00 00 01 00 00 00 2a 00 01 01 01 01 01 00 00 01 01 01 00 01 00 00
00 01 01 01 01 01 01 01 01 00 01 01 01 00 00 00 00 00 a1 06 00 00 00 00 00 00 00 84 03 00 00 00
00 00 e4 04 00 00 13 00 28 00 03 00 00 03 78 00 00 00 78 00 00 00 fb 09 00 80 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 0a 00 08 00 06 00 00 00 07 00 0c 00 00 00 00 00 00 00
00 00 05 00 0c 00 00 00 00 00 02 00 02 00 08 00 0a 00 01 00 14 00 15 00 09 00 08 00 00 00 00 00
0d 00 58 00 15 00 20 00 09 04 00 00 04 00 00 00 00 00 00 00 0c 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 0c 00 08 00 01 00 00 00 0e 00 08 00 01 00 00 00 10 00 34 00 fe 00 04 00
fe 00 04 00 fe 00 08 00 fe 00 08 00 fe 00 10 00 fe 00 20 00 fe 00 40 00 fe 00 80 00 fe 00 00 01
40 00 00 08 00 01 00 01 03 00 00 00 0f 00 08 00 01 00 00 00 11 00 0c 00 01 00 00 00 00 1e 64 00
14 00 08 00 01 00 00 00 15 00 0c 00 02 00 00 00 00 0a 00 01 16 00 28 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00
00 00 00 00 00 00 00 00 00 00 00 00";

#[test]
fn share_control_header_byte_order_and_version_bits() {
    // 0x0013 on the wire is [0x13, 0x00]: type 3 in the low nibble, version 1 above it.
    let wire = hex("06 00 13 00 ef 03");
    let (h, body) = ShareControlHeader::decode(&wire).unwrap();
    assert_eq!(h.total_length, 6);
    assert_eq!(h.pdu_type, 3);
    assert_eq!(h.pdu_version, TS_PROTOCOL_VERSION);
    assert_eq!(h.pdu_source, 0x03ef);
    assert_eq!(body, [0u8; 0]);

    let mut out = Vec::new();
    ShareControlHeader {
        total_length: 0x01ec,
        pdu_type: PDUTYPE_DATAPDU,
        pdu_version: TS_PROTOCOL_VERSION,
        pdu_source: 0x03ea,
    }
    .encode_into(&mut out)
    .unwrap();
    assert_eq!(out, hex("ec 01 17 00 ea 03"));

    // A version other than 1 is rejected by the PDU decoders, and bits do not leak into the type.
    let mut sync = hex(CLIENT_SYNC);
    sync[2] = 0x07; // version 0, type 7
    assert_eq!(
        DataPdu::decode(&sync),
        Err(Error::Invalid("share control PDUVersion"))
    );
    sync[2] = 0x27; // version 2, type 7
    assert_eq!(
        DataPdu::decode(&sync),
        Err(Error::Invalid("share control PDUVersion"))
    );
    // Swapped octets (0x1700) would read as type 0, version 0x170.
    sync[2] = 0x00;
    sync[3] = 0x17;
    assert_eq!(
        DataPdu::decode(&sync),
        Err(Error::Invalid("share control pduType"))
    );
    // Out-of-range subfields are refused on encode.
    let bad = ShareControlHeader {
        total_length: 6,
        pdu_type: 0x10,
        pdu_version: 1,
        pdu_source: 0,
    };
    assert!(bad.encode_into(&mut Vec::new()).is_err());
}

#[test]
fn data_pdu_dumps_decode_and_reencode_exactly() {
    let sync = |target_user| DataBody::Synchronize(Synchronize { target_user });
    let control = |action, grant_id, control_id| {
        DataBody::Control(Control {
            action,
            grant_id,
            control_id,
        })
    };
    let cases: [(&str, DataBody, u16, u8, u16); 8] = [
        (CLIENT_SYNC, sync(0x03ea), 8, STREAM_LOW, 0x03ef),
        (
            CLIENT_COOPERATE,
            control(ControlAction::Cooperate, 0, 0),
            12,
            1,
            0x03ef,
        ),
        (
            CLIENT_REQUEST,
            control(ControlAction::RequestControl, 0, 0),
            12,
            1,
            0x03ef,
        ),
        (
            CLIENT_FONTLIST,
            DataBody::FontList(FontEntries::FONT_LIST_DEFAULT),
            0xda3b,
            1,
            0x03ef,
        ),
        (SERVER_SYNC, sync(0x4463), 22, 0, 0x03ea),
        (
            SERVER_COOPERATE,
            control(ControlAction::Cooperate, 0, 0),
            26,
            2,
            0x03ea,
        ),
        (
            SERVER_GRANTED,
            control(ControlAction::GrantedControl, 0x03ef, 0x03ea),
            26,
            2,
            0x03ea,
        ),
        (
            SERVER_FONTMAP,
            DataBody::FontMap(FontEntries::FONT_MAP_DEFAULT),
            26,
            2,
            0x03ea,
        ),
    ];
    for (dump, body, ulen, stream, source) in cases {
        let bytes = hex(dump);
        let pdu = DataPdu::decode(&bytes).unwrap();
        assert_eq!(pdu.share_id, 0x0001_03ea);
        assert_eq!(pdu.pdu_source, source);
        assert_eq!(pdu.stream_id, stream);
        assert_eq!(pdu.uncompressed_length, Some(ulen));
        assert_eq!(pdu.body, body);
        // pad1 is kept, so even the garbage in the server dumps survives.
        assert_eq!(pdu.encode().unwrap(), bytes, "{dump}");
        assert_eq!(SharePdu::decode(&bytes).unwrap(), SharePdu::Data(pdu));
    }
}

#[test]
fn uncompressed_length_defaults_to_the_client_dump_value() {
    let pdu = DataPdu {
        pdu_source: 0x03ef,
        share_id: 0x0001_03ea,
        pad1: 0,
        stream_id: STREAM_LOW,
        uncompressed_length: None,
        body: DataBody::Synchronize(Synchronize {
            target_user: 0x03ea,
        }),
    };
    assert_eq!(pdu.encode().unwrap(), hex(CLIENT_SYNC));
}

#[test]
fn demand_active_dump() {
    let bytes = hex(DEMAND_ACTIVE);
    assert_eq!(bytes.len(), 359);
    let pdu = DemandActive::decode(&bytes).unwrap();
    assert_eq!(pdu.pdu_source, 0x03ea);
    assert_eq!(pdu.share_id, 0x0001_03ea);
    assert_eq!(pdu.source_descriptor, b"RDP\0");
    assert_eq!(pdu.capabilities.len(), 13);
    assert_eq!(pdu.session_id, 0);
    assert!(matches!(pdu.capabilities[1], CapabilitySet::General(_)));
    // The typed sets drop the server's uninitialised padding, so the bytes differ inside the
    // sets only; the lengths and everything outside the list are exact.
    let out = pdu.encode().unwrap();
    assert_eq!(out.len(), bytes.len());
    assert_eq!(out[..26], bytes[..26]);
    assert_eq!(out[out.len() - 4..], bytes[bytes.len() - 4..]);
    assert_eq!(DemandActive::decode(&out).unwrap(), pdu);
    assert_eq!(
        SharePdu::decode(&bytes).unwrap(),
        SharePdu::DemandActive(pdu)
    );
}

#[test]
fn confirm_active_dump() {
    let bytes = hex(CONFIRM_ACTIVE);
    assert_eq!(bytes.len(), 492);
    let pdu = ConfirmActive::decode(&bytes).unwrap();
    assert_eq!(pdu.pdu_source, 0x03ef);
    assert_eq!(pdu.share_id, 0x0001_03ea);
    assert_eq!(pdu.originator_id, SERVER_CHANNEL_ID);
    assert_eq!(pdu.source_descriptor, b"MSTSC\0");
    assert_eq!(pdu.capabilities.len(), 18);
    let out = pdu.encode().unwrap();
    assert_eq!(out.len(), 492);
    assert_eq!(out[..22], bytes[..22]); // header, ids, lengths, descriptor
    assert_eq!(ConfirmActive::decode(&out).unwrap(), pdu);
    // The General set (24 octets after the 4-octet list header) re-encodes exactly.
    assert_eq!(out[26..50], bytes[26..50]);
}

#[test]
fn confirm_active_rejects_wrong_originator_and_type() {
    let mut bytes = hex(CONFIRM_ACTIVE);
    bytes[10] = 0xeb;
    assert_eq!(
        ConfirmActive::decode(&bytes),
        Err(Error::Invalid("originatorID"))
    );
    assert_eq!(
        DemandActive::decode(&hex(CONFIRM_ACTIVE)),
        Err(Error::Invalid("share control pduType"))
    );
    let pdu = ConfirmActive {
        pdu_source: 1,
        share_id: 2,
        originator_id: 1,
        source_descriptor: vec![],
        capabilities: vec![],
    };
    assert_eq!(pdu.encode(), Err(Error::Invalid("originatorID")));
}

#[test]
fn input_pdu_round_trip() {
    let events = InputPduData {
        events: vec![SlowPathEvent {
            event_time: 0,
            event: InputEvent::Mouse(PointerEvent {
                flags: 0x0800,
                x: 0x0123,
                y: 0x0456,
            }),
        }],
    };
    let pdu = DataPdu {
        pdu_source: 0x03ef,
        share_id: 0x0001_03ea,
        pad1: 0,
        stream_id: STREAM_LOW,
        uncompressed_length: None,
        body: DataBody::Input(events),
    };
    let bytes = pdu.encode().unwrap();
    assert_eq!(bytes.len(), 18 + 4 + 12);
    assert_eq!(u16::from_le_bytes([bytes[0], bytes[1]]), 34);
    assert_eq!(bytes[14], 0x1c); // pduType2 = PDUTYPE2_INPUT
    assert_eq!(bytes[18..22], [1, 0, 0, 0]); // numEvents, pad
    assert_eq!(bytes[26..28], [0x01, 0x80]); // INPUT_EVENT_MOUSE, little-endian
    let back = DataPdu::decode(&bytes).unwrap();
    assert_eq!(back.body, pdu.body);
    // One octet of trailing garbage in the event list is rejected by the input layer.
    let mut longer = bytes.clone();
    longer.push(0);
    longer[0] += 1;
    assert!(DataPdu::decode(&longer).is_err());
}

#[test]
fn unknown_data_pdu_is_carried_opaque() {
    let mut bytes = hex(CLIENT_SYNC);
    bytes[14] = 0x2f; // PDUTYPE2_SET_ERROR_INFO_PDU
    let pdu = DataPdu::decode(&bytes).unwrap();
    assert_eq!(
        pdu.body,
        DataBody::Other {
            pdu_type2: 0x2f,
            data: hex("01 00 ea 03")
        }
    );
    assert_eq!(pdu.encode().unwrap(), bytes);
}

#[test]
fn length_checks() {
    let good = hex(CLIENT_SYNC);
    // Every proper prefix is truncated or inconsistent, never a panic or a success.
    for n in 0..good.len() {
        assert!(DataPdu::decode(&good[..n]).is_err(), "prefix {n}");
        assert!(SharePdu::decode(&good[..n]).is_err(), "prefix {n}");
    }
    // totalLength larger than the buffer.
    let mut b = good.clone();
    b[0] = 0x17;
    assert_eq!(DataPdu::decode(&b), Err(Error::Truncated));
    // totalLength smaller than the buffer.
    let mut b = good.clone();
    b[0] = 0x15;
    assert_eq!(
        DataPdu::decode(&b),
        Err(Error::Invalid("share control totalLength"))
    );
    // Trailing octets after a consistent totalLength.
    let mut b = good.clone();
    b.push(0);
    assert!(DataPdu::decode(&b).is_err());
    // totalLength below the header size.
    assert_eq!(
        ShareControlHeader::decode(&hex("05 00 17 00 ef 03")),
        Err(Error::Invalid("share control totalLength"))
    );
    // The T.128 FlowPDU marker.
    assert_eq!(
        ShareControlHeader::decode(&hex("00 80 17 00 ef 03")),
        Err(Error::Unsupported("T.128 FlowPDU"))
    );
    // Body one octet short or long for a fixed layout.
    let mut short = good.clone();
    short.pop();
    short[0] -= 1;
    assert_eq!(DataPdu::decode(&short), Err(Error::Truncated));
    let mut long = good.clone();
    long.push(0);
    long[0] += 1;
    assert_eq!(
        DataPdu::decode(&long),
        Err(Error::Invalid("octets after the data PDU body"))
    );
}

#[test]
fn compression_and_bad_fields_are_refused() {
    for flags in [0x20u8, 0x40, 0x80, 0x01, 0x21] {
        let mut b = hex(CLIENT_SYNC);
        b[15] = flags; // compressedType
        assert_eq!(
            DataPdu::decode(&b),
            Err(Error::Unsupported("compressed share data PDU"))
        );
    }
    let mut b = hex(CLIENT_SYNC);
    b[16] = 1; // compressedLength
    assert!(matches!(DataPdu::decode(&b), Err(Error::Invalid(_))));
    let mut b = hex(CLIENT_SYNC);
    b[18] = 2; // messageType
    assert_eq!(
        DataPdu::decode(&b),
        Err(Error::Invalid("synchronize messageType"))
    );
    let mut b = hex(CLIENT_COOPERATE);
    b[18] = 9; // action
    assert_eq!(DataPdu::decode(&b), Err(Error::Invalid("control action")));
}

#[test]
fn caps_part_length_checks() {
    // lengthCombinedCapabilities larger than what remains.
    let mut b = hex(CONFIRM_ACTIVE);
    b[14] = 0xd7;
    assert_eq!(ConfirmActive::decode(&b), Err(Error::Truncated));
    // lengthSourceDescriptor larger than what remains.
    let mut b = hex(CONFIRM_ACTIVE);
    b[12] = 0xff;
    b[13] = 0xff;
    assert!(ConfirmActive::decode(&b).is_err());
    // lengthCombinedCapabilities short: the list no longer ends where it should.
    let mut b = hex(CONFIRM_ACTIVE);
    b[14] = 0xd5;
    assert!(ConfirmActive::decode(&b).is_err());
    // Demand Active without its sessionId.
    let mut b = hex(DEMAND_ACTIVE);
    b.truncate(b.len() - 4);
    b[0] = 0x63;
    assert_eq!(DemandActive::decode(&b), Err(Error::Truncated));
    // numberCapabilities larger than the sets present.
    let mut b = hex(DEMAND_ACTIVE);
    b[18] = 14;
    assert!(DemandActive::decode(&b).is_err());
    // A set whose length is below its header.
    let mut b = hex(CONFIRM_ACTIVE);
    b[28] = 2;
    assert!(ConfirmActive::decode(&b).is_err());
}

#[test]
fn truncation_and_mutation_never_panic() {
    for dump in [
        DEMAND_ACTIVE,
        CONFIRM_ACTIVE,
        CLIENT_FONTLIST,
        SERVER_GRANTED,
    ] {
        let good = hex(dump);
        for n in 0..good.len() {
            assert!(SharePdu::decode(&good[..n]).is_err());
        }
        for i in 0..good.len() {
            for v in [0x00, 0x01, 0x7f, 0x80, 0xff] {
                let mut b = good.clone();
                b[i] = v;
                let _ = SharePdu::decode(&b);
            }
        }
    }
}

#[test]
fn deactivate_all_and_redirection_are_unsupported() {
    assert_eq!(
        SharePdu::decode(&hex("06 00 16 00 ea 03")),
        Err(Error::Unsupported("Deactivate All PDU"))
    );
    assert_eq!(
        SharePdu::decode(&hex("06 00 1a 00 ea 03")),
        Err(Error::Unsupported("Server Redirection PDU"))
    );
    assert_eq!(
        SharePdu::decode(&hex("06 00 12 00 ea 03")),
        Err(Error::Invalid("share control pduType"))
    );
}

#[test]
fn encode_too_long() {
    let pdu = DataPdu {
        pdu_source: 0,
        share_id: 0,
        pad1: 0,
        stream_id: 0,
        uncompressed_length: None,
        body: DataBody::Other {
            pdu_type2: 0x2f,
            data: vec![0; 70_000],
        },
    };
    assert!(matches!(pdu.encode(), Err(Error::TooLong(_))));
}
