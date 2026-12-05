//! The `Session` as a connection driver: Client Info, licensing, typed capability exchange, the
//! typed update stream (slow path and fast path), channels, redirection and reactivation.
//!
//! The server stream is ASSEMBLED here, not captured from a server. Its parts: the MS-RDPBCGR
//! 4.1.2, 4.1.4 (security block set to none), 4.1.7, 4.1.8.x vectors for the handshake; the 4.1.11
//! decrypted licensing packet and the 4.1.12 and 4.1.19 to 4.1.22 decrypted share PDUs, wrapped in
//! Send Data Indications without encryption; the 4.3.1 Save Session Info dump; the MS-RDPEGDI
//! 4.1.10 Mem3Blt order; MS-RDPEDYC-shaped dynamic channel PDUs built with `dvc.rs`. DERIVED
//! (hand-built from the layouts, no dump): the License Request-like packet, Set Error Info, the
//! pointer, bitmap and heartbeat PDUs, the redirection PDU, the fast-path wrappers and the
//! channel chunking. The client side is checked against PDUs the other modules encode.

#![allow(
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names
)]

use rdpkit::caps::CapabilitySet;
use rdpkit::channel;
use rdpkit::display::parse_bitmap_update;
use rdpkit::dvc::{self, CapsRequest, DvcPdu};
use rdpkit::fastpath::{
    FipsInfo, Fragmentation, InputPdu as FastInputPdu, OutputPdu, Security, Update, UpdateCode,
    fragment,
};
use rdpkit::gcc::{
    CS_MCS_MSGCHANNEL, ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse,
    SC_MCS_MSGCHANNEL, ServerBlock, ServerSecurityData, UnknownBlock,
};
use rdpkit::info::{
    ClientInfoPdu, InfoPacket, LicenseErrorMessage, LicensePdu, Password, SEC_INFO_PKT,
    SEC_LICENSE_PKT, SecurityHeader,
};
use rdpkit::input::{FastPathEvent, PTRFLAGS_MOVE, PointerEvent};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, McsResult};
use rdpkit::orders::{Order, PrimaryOrder};
use rdpkit::redirect::{
    AutoDetectRequest, AutoDetectResponse, DeactivateAll, EnhancedServerRedirection, HeartbeatPdu,
    InitiateMultitransportRequest, InitiateMultitransportResponse, MultitransportResult,
    RequestedProtocol, SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP, SEC_HEARTBEAT, SEC_REDIRECTION_PKT,
    SEC_TRANSPORT_REQ, SEC_TRANSPORT_RSP, Secret, SecurityCookie, ServerRedirectionPacket,
    encode_unicode_string,
};
use rdpkit::session::{
    CapabilityProfile, CodecSelection, Config, Event, LargePointerSize, McsPdu, Session, State,
    client_info, default_capabilities,
};
use rdpkit::share::{ConfirmActive, DataBody, DataPdu, DemandActive, SERVER_CHANNEL_ID, SharePdu};
use rdpkit::update::{
    ErrorInfo, PDUTYPE2_POINTER, PDUTYPE2_SET_ERROR_INFO, PDUTYPE2_UPDATE, Point, PointerUpdate,
    SaveSessionInfo,
};
use rdpkit::x224::{ConnectionRequest, NegReq};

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

/// MS-RDPBCGR 4.1.4, 337 octets.
fn response_dump() -> Vec<u8> {
    hex("03 00 01 51 02 f0 80 7f 66 82 01 45 0a 01 00 02
         01 00 30 1a 02 01 22 02 01 03 02 01 00 02 01 01
         02 01 00 02 01 01 02 03 00 ff f8 02 01 02 04 82
         01 1f 00 05 00 14 7c 00 01 2a 14 76 0a 01 01 00
         01 c0 00 4d 63 44 6e 81 08 01 0c 0c 00 04 00 08
         00 00 00 00 00 03 0c 10 00 eb 03 03 00 ec 03 ed
         03 ee 03 00 00 02 0c ec 00 02 00 00 00 02 00 00
         00 20 00 00 00 b8 00 00 00 10 11 77 20 30 61 0a
         12 e4 34 a1 1e f2 c3 9f 31 7d a4 5f 01 89 34 96
         e0 ff 11 08 69 7f 1a c3 d2 01 00 00 00 01 00 00
         00 01 00 00 00 06 00 5c 00 52 53 41 31 48 00 00
         00 00 02 00 00 3f 00 00 00 01 00 01 00 cb 81 fe
         ba 6d 61 c3 55 05 d5 5f 2e 87 f8 71 94 d6 f1 a5
         cb f1 5f 0c 3d f8 70 02 96 c4 fb 9b c8 3c 2d 55
         ae e8 ff 32 75 ea 68 79 e5 a2 01 fd 31 a0 b1 1f
         55 a6 1f c1 f6 d1 83 88 63 26 56 12 bc 00 00 00
         00 00 00 00 00 08 00 48 00 e9 e1 d6 28 46 8b 4e
         f5 0a df fd ee 21 99 ac b4 e1 8f 5f 81 57 82 ef
         9d 96 52 63 27 18 29 db b3 4a fd 9a da 42 ad b5
         69 21 89 0e 1d c0 4c 1a a8 aa 71 3e 0f 54 b9 9a
         e4 99 68 3f 6c d6 76 84 61 00 00 00 00 00 00 00
         00")
}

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

/// MS-RDPBCGR 4.1.2, 19 octets.
const CONNECTION_CONFIRM: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00,
];
/// MS-RDPBCGR 4.1.5.
const ERECT_DOMAIN: [u8; 12] = [
    0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x04, 0x01, 0x00, 0x01, 0x00,
];
/// MS-RDPBCGR 4.1.6.
const ATTACH_USER: [u8; 8] = [0x03, 0x00, 0x00, 0x08, 0x02, 0xf0, 0x80, 0x28];
/// MS-RDPBCGR 4.1.7.
const ATTACH_CONFIRM: [u8; 11] = [
    0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
];
/// MS-RDPBCGR 4.1.8.1.1 (Join Request) and 4.1.8.1.2 (Join Confirm), channel 1007.
const JOIN_REQ_1007: [u8; 12] = [
    0x03, 0x00, 0x00, 0x0c, 0x02, 0xf0, 0x80, 0x38, 0x00, 0x06, 0x03, 0xef,
];
const JOIN_CONF_1007: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xef, 0x03, 0xef,
];
/// MS-RDPBCGR 4.1.8.2.2, channel 1003.
const JOIN_CONF_1003: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xeb, 0x03, 0xeb,
];

const USER: u16 = 1007;
const SERVER: u16 = 1002;
const IO: u16 = 1003;
const SHARE_ID: u32 = 0x0001_03ea;

const LICENSE_DECRYPTED: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";
/// MS-RDPBCGR 4.3.1, decrypted: Share Control and Share Data Headers (18 octets), then
/// `infoType` through `cbUserName` (22 octets), 558 zero octets, then the two strings.
const V2_HEADER: &str = "70 02 17 00 ea 03 ea 03 02 00 00 01 70 02 26 00 00 00";
const V2_FIXED: &str = "01 00 00 00 01 00 12 00 00 00 02 00 00 00 0c 00 00 00 0e 00 00 00";
const V2_STRINGS: &str = "4e 00 54 00 44 00 45 00 56 00 00 00 \
                          65 00 6c 00 74 00 6f 00 6e 00 73 00 00 00";
/// MS-RDPEGDI 4.1.10, the Mem3Blt order alone (22 octets).
const MEM3BLT: &str = "49 0e 3f 8e 01 00 3c 01 1f 01 40 00 0c 00 b8 ff ff 00 3b 1e ff 7f";
const PASSWORD: &str = "hunter2-not-a-real-secret";
/// The MCS message channel the assembled server grants (SC_MCS_MSGCHANNEL, 2.2.1.4.5).
const MSG: u16 = 1008;
const DRDYNVC_CHANNEL: u16 = 1004;
const PLAIN_CHANNEL: u16 = 1005;

fn x224_request() -> ConnectionRequest {
    ConnectionRequest {
        src_ref: 0,
        routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
        neg_req: Some(NegReq {
            flags: 0,
            requested_protocols: 0,
        }),
        correlation_id: None,
    }
}

/// The 4.1.3 Connect Initial with the first requested channel renamed `drdynvc` and a
/// `CS_MCS_MSGCHANNEL` block added (2.2.1.3.7: flags, zero).
fn connect_initial() -> ConnectInitial {
    let ci = ConnectInitial::decode(&initial_dump()).unwrap();
    let mut req = ConferenceCreateRequest::decode(&ci.user_data).unwrap();
    for b in &mut req.blocks {
        if let ClientBlock::Network(n) = b {
            n.channels[0].name = *b"drdynvc\0";
        }
    }
    req.blocks.push(ClientBlock::Unknown(UnknownBlock {
        block_type: CS_MCS_MSGCHANNEL,
        data: vec![0; 4],
    }));
    ConnectInitial {
        user_data: req.encode().unwrap(),
        ..ci
    }
}

fn config() -> Config {
    Config {
        connection_request: x224_request(),
        connect_initial: connect_initial(),
        // Empty: the session answers with `default_capabilities`.
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

fn credentials() -> InfoPacket {
    client_info("NTDEV", "eltons", Password::new(PASSWORD))
}

fn indication(channel_id: u16, data: &[u8]) -> Vec<u8> {
    McsPdu::SendData {
        indication: true,
        initiator: SERVER,
        channel_id,
        data_priority: 1,
        segmentation: 3,
        user_data: data.to_vec(),
    }
    .to_packet()
    .unwrap()
}

fn request_on(channel_id: u16, data: &[u8]) -> Vec<u8> {
    McsPdu::SendData {
        indication: false,
        initiator: USER,
        channel_id,
        data_priority: 1,
        segmentation: 3,
        user_data: data.to_vec(),
    }
    .to_packet()
    .unwrap()
}

fn join_confirm(channel: u16) -> Vec<u8> {
    McsPdu::ChannelJoinConfirm {
        result: McsResult::Successful,
        initiator: USER,
        requested: channel,
        channel_id: Some(channel),
    }
    .to_packet()
    .unwrap()
}

fn connect_response() -> Vec<u8> {
    connect_response_with(Some(MSG))
}

/// The 4.1.4 response with security none and, when given, an `SC_MCS_MSGCHANNEL` block.
fn connect_response_with(message_channel: Option<u16>) -> Vec<u8> {
    let rsp = ConnectResponse::decode(&response_dump()).unwrap();
    let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    for b in &mut gcc.blocks {
        if let ServerBlock::Security(_) = b {
            *b = ServerBlock::Security(ServerSecurityData {
                encryption_method: 0,
                encryption_level: 0,
                server_random: Vec::new(),
                server_certificate: Vec::new(),
            });
        }
    }
    if let Some(id) = message_channel {
        gcc.blocks.push(ServerBlock::Unknown(UnknownBlock {
            block_type: SC_MCS_MSGCHANNEL,
            data: id.to_le_bytes().to_vec(),
        }));
    }
    ConnectResponse {
        user_data: gcc.encode().unwrap(),
        ..rsp
    }
    .encode()
    .unwrap()
}

fn data_pdu(pdu_type2: u8, body: Vec<u8>) -> Vec<u8> {
    DataPdu {
        pdu_source: SERVER_CHANNEL_ID,
        share_id: SHARE_ID,
        pad1: 0,
        stream_id: 1,
        uncompressed_length: None,
        body: DataBody::Other {
            pdu_type2,
            data: body,
        },
    }
    .encode()
    .unwrap()
}

fn security_pdu(flags: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    SecurityHeader::basic(flags).encode_into(&mut v);
    v.extend_from_slice(body);
    v
}

fn fast_path(updates: &[(UpdateCode, Fragmentation, &[u8])]) -> Vec<u8> {
    let mut buf = Vec::new();
    for (code, fragmentation, data) in updates {
        Update {
            code: *code,
            fragmentation: *fragmentation,
            compression_flags: None,
            data,
        }
        .encode_into(&mut buf)
        .unwrap();
    }
    OutputPdu {
        security: Security::default(),
        updates: buf,
    }
    .encode()
    .unwrap()
}

fn slow_orders_update() -> Vec<u8> {
    let mut body = vec![0, 0, 0, 0, 1, 0, 0, 0];
    body.extend(hex(MEM3BLT));
    body
}

fn fast_orders_update() -> Vec<u8> {
    let mut body = vec![1, 0];
    body.extend(hex(MEM3BLT));
    body
}

fn redirection() -> Vec<u8> {
    EnhancedServerRedirection {
        pdu_source: SERVER_CHANNEL_ID,
        pad2: [0, 0],
        packet: ServerRedirectionPacket {
            session_id: 5,
            target_net_address: Some(encode_unicode_string("10.0.0.2")),
            password: Some(Secret::new(PASSWORD.as_bytes().to_vec())),
            ..ServerRedirectionPacket::default()
        },
        pad1: None,
    }
    .encode()
    .unwrap()
}

fn dvc_wire(pdu: &DvcPdu) -> Vec<Vec<u8>> {
    channel::encode_chunks(&pdu.encode().unwrap(), 1600).unwrap()
}

/// A Bitmap Update with one 2x1, 16-bit rectangle (derived).
fn bitmap_update() -> Vec<u8> {
    let mut b = Vec::new();
    for w in [1u16, 1, 0, 0, 1, 0, 2, 1, 16, 0x0400, 4] {
        b.extend(w.to_le_bytes());
    }
    b.extend([0xAA, 0xBB, 0xCC, 0xDD]);
    b
}

/// The assembled server stream, one element per packet (not captured from a server).
fn server_packets() -> Vec<Vec<u8>> {
    let io = IO;
    let mut v = vec![
        CONNECTION_CONFIRM.to_vec(),
        connect_response(),
        ATTACH_CONFIRM.to_vec(),
        JOIN_CONF_1007.to_vec(),
        JOIN_CONF_1003.to_vec(),
    ];
    // The message channel is joined after the I/O channel and before the static channels
    // (3.2.5.3.8).
    v.extend([MSG, 1004, 1005, 1006].map(join_confirm));
    // Licensing: a License Request-like message the caller must handle, then the 4.1.11 alert.
    let request = LicensePdu {
        msg_type: 0x01,
        flags: 3,
        body: vec![1, 2, 3, 4],
    };
    v.push(indication(
        io,
        &security_pdu(SEC_LICENSE_PKT, &request.encode().unwrap()),
    ));
    v.push(indication(
        io,
        &security_pdu(SEC_LICENSE_PKT, &hex(LICENSE_DECRYPTED)),
    ));
    // First activation.
    let finalization = [
        SERVER_SYNC,
        SERVER_COOPERATE,
        SERVER_GRANTED,
        SERVER_FONTMAP,
    ];
    v.push(indication(io, &hex(DEMAND_ACTIVE)));
    v.extend(finalization.map(|s| indication(io, &hex(s))));
    // Slow path after Active.
    let mut v2 = hex(V2_HEADER);
    v2.extend(hex(V2_FIXED));
    v2.extend(vec![0; 558]);
    v2.extend(hex(V2_STRINGS));
    v.push(indication(io, &v2));
    v.push(indication(
        io,
        &data_pdu(PDUTYPE2_SET_ERROR_INFO, ErrorInfo(0x10CB).encode()),
    ));
    v.push(indication(
        io,
        &data_pdu(
            PDUTYPE2_POINTER,
            PointerUpdate::Position(Point {
                x: 0x0102,
                y: 0x0304,
            })
            .encode()
            .unwrap(),
        ),
    ));
    v.push(indication(
        io,
        &data_pdu(PDUTYPE2_UPDATE, slow_orders_update()),
    ));
    v.push(indication(io, &data_pdu(PDUTYPE2_UPDATE, bitmap_update())));
    v.push(indication(
        MSG,
        &security_pdu(
            SEC_HEARTBEAT,
            &HeartbeatPdu {
                period: 5,
                count1: 3,
                count2: 2,
            }
            .encode(),
        ),
    ));
    v.push(indication(io, &redirection()));
    // Fast path: orders in three fragments, a pointer, a bitmap, in one PDU and in separate ones.
    let orders = fast_orders_update();
    let pieces = fragment(&orders, 9).unwrap();
    assert_eq!(pieces.len(), 3);
    v.push(fast_path(&[(UpdateCode::Orders, pieces[0].0, pieces[0].1)]));
    v.push(fast_path(&[
        (UpdateCode::Orders, pieces[1].0, pieces[1].1),
        (UpdateCode::Orders, pieces[2].0, pieces[2].1),
    ]));
    v.push(fast_path(&[
        (
            UpdateCode::PointerPosition,
            Fragmentation::Single,
            &[0x02, 0x01, 0x04, 0x03],
        ),
        (UpdateCode::Bitmap, Fragmentation::Single, &bitmap_update()),
    ]));
    // Static channel traffic: a plain channel (chunked) and the dynamic channel transport.
    let plain = channel::encode_chunks(b"hello, channel", 6).unwrap();
    assert!(plain.len() > 1);
    v.extend(plain.iter().map(|c| indication(PLAIN_CHANNEL, c)));
    let caps = DvcPdu::CapsRequest(CapsRequest::V2([0x3333, 0x1111, 0x0a3d, 0x04a7]));
    let create = DvcPdu::CreateRequest {
        channel_id: 3,
        priority: 0,
        name: b"testdvc".to_vec(),
    };
    for pdu in [caps, create] {
        v.extend(
            dvc_wire(&pdu)
                .iter()
                .map(|c| indication(DRDYNVC_CHANNEL, c)),
        );
    }
    for pdu in dvc::fragment(3, &[0x71; 40], 16).unwrap() {
        v.extend(
            dvc_wire(&pdu)
                .iter()
                .map(|c| indication(DRDYNVC_CHANNEL, c)),
        );
    }
    v.extend(
        dvc_wire(&DvcPdu::Close { channel_id: 3 })
            .iter()
            .map(|c| indication(DRDYNVC_CHANNEL, c)),
    );
    // Deactivation-Reactivation.
    v.push(indication(
        io,
        &DeactivateAll::new(SERVER_CHANNEL_ID, SHARE_ID)
            .encode()
            .unwrap(),
    ));
    v.push(indication(io, &hex(DEMAND_ACTIVE)));
    v.extend(finalization.map(|s| indication(io, &hex(s))));
    v
}

const ACTIVE_AT: usize = 15;

fn drain(s: &mut Session) -> (Vec<Event>, Vec<Vec<u8>>) {
    let mut events = Vec::new();
    while let Some(e) = s.poll_event() {
        events.push(e);
    }
    let mut out = Vec::new();
    while let Some(p) = s.poll_transmit() {
        out.push(p);
    }
    (events, out)
}

fn new_session() -> Session {
    let mut s = Session::new(config()).unwrap();
    s.set_client_info(credentials()).unwrap();
    s
}

fn run(stream: &[u8], cuts: &[usize]) -> (Vec<Event>, Vec<Vec<u8>>, State) {
    let mut s = new_session();
    let (mut events, mut out) = (Vec::new(), Vec::new());
    let (mut pos, mut round) = (0, 0);
    while pos < stream.len() {
        let n = cuts[round % cuts.len()].min(stream.len() - pos);
        s.feed(&stream[pos..pos + n]).unwrap();
        pos += n;
        round += 1;
        let (e, o) = drain(&mut s);
        events.extend(e);
        out.extend(o);
    }
    (events, out, s.state())
}

#[test]
fn assembled_connection_runs_to_active_and_reactivates() {
    let stream: Vec<u8> = server_packets().concat();
    let total = stream.len();
    let (events, out, state) = run(&stream, &[total]);
    assert_eq!(state, State::Active);

    // The handshake replies are the section 4 dumps.
    let expected_start = [
        x224_request().encode().unwrap(),
        config().connect_initial.encode().unwrap(),
        ERECT_DOMAIN.to_vec(),
        ATTACH_USER.to_vec(),
        JOIN_REQ_1007.to_vec(),
        join_req(1003),
        join_req(MSG),
        join_req(1004),
    ];
    assert_eq!(out[..8], expected_start);

    // Client Info: sent once, right after the last channel join, and equal to the PDU built here.
    let info_packet = request_on(
        IO,
        &ClientInfoPdu {
            header: SecurityHeader::basic(SEC_INFO_PKT),
            info: credentials(),
        }
        .encode()
        .unwrap(),
    );
    let at = out.iter().position(|p| *p == info_packet).unwrap();
    assert_eq!(out[at - 1], join_req(1006));
    assert_eq!(out.iter().filter(|p| **p == info_packet).count(), 1);
    assert_eq!(
        events
            .iter()
            .filter(|e| **e == Event::ClientInfoSent)
            .count(),
        1
    );

    // Two Confirm Active PDUs (activation and reactivation), both typed and with the default
    // capability list.
    let confirms: Vec<ConfirmActive> = out
        .iter()
        .filter_map(|p| {
            let McsPdu::SendData { user_data, .. } = McsPdu::decode(p.get(7..)?).ok()? else {
                return None;
            };
            match SharePdu::decode(&user_data).ok()? {
                SharePdu::ConfirmActive(c) => Some(c),
                _ => None,
            }
        })
        .collect();
    assert_eq!(confirms.len(), 2);
    for c in &confirms {
        // The Bitmap set names the desktop of the Demand Active (MS-RDPBCGR 2.2.7.1.2): 1280 by 1024 here.
        assert_eq!(c.capabilities, default_capabilities(1280, 1024));
        assert_eq!(c.share_id, SHARE_ID);
        assert_eq!(c.source_descriptor, b"MSTSC\0");
    }

    // Licensing.
    let license_at = events
        .iter()
        .position(|e| matches!(e, Event::License(_)))
        .unwrap();
    let Event::License(l) = &events[license_at] else {
        unreachable!()
    };
    assert_eq!((l.msg_type, l.body.as_slice()), (1, &[1, 2, 3, 4][..]));
    assert_eq!(events[license_at + 1], Event::LicensingComplete);

    // The Demand Active, typed.
    let da = DemandActive::decode(&hex(DEMAND_ACTIVE)).unwrap();
    assert!(events.contains(&Event::ServerCapabilities {
        capabilities: da.capabilities,
        session_id: da.session_id,
    }));

    // After the first Active: the typed updates, in order.
    let first_active = events.iter().position(|e| *e == Event::Active).unwrap();
    let typed: Vec<&Event> = events[first_active + 1..]
        .iter()
        .filter(|e| !matches!(e, Event::Dvc(_)))
        .collect();
    assert!(matches!(
        typed[0],
        Event::SessionInfo(SaveSessionInfo::LogonLong(v2)) if v2.session_id == 2
    ));
    assert_eq!(*typed[1], Event::ErrorInfo(ErrorInfo(0x10CB)));
    assert_eq!(
        *typed[2],
        Event::Pointer(PointerUpdate::Position(Point {
            x: 0x0102,
            y: 0x0304
        }))
    );
    let Event::Orders(slow) = typed[3] else {
        panic!("{:?}", typed[3])
    };
    assert_eq!(slow.len(), 1);
    assert!(matches!(
        &slow[0],
        Order::Primary {
            order: PrimaryOrder::Mem3Blt(m),
            ..
        } if m.cache_id == 1 && m.rop == 0xb8
    ));
    let Event::Bitmap(b) = typed[4] else {
        panic!("{:?}", typed[4])
    };
    let rects = parse_bitmap_update(b).unwrap();
    assert_eq!(
        (rects.len(), rects[0].width, rects[0].bits_per_pixel),
        (1, 2, 16)
    );
    assert_eq!(
        *typed[5],
        Event::Heartbeat(HeartbeatPdu {
            period: 5,
            count1: 3,
            count2: 2
        })
    );
    let Event::Redirect(r) = typed[6] else {
        panic!("{:?}", typed[6])
    };
    assert_eq!(r.session_id, 5);
    // Fast path: the same order through three fragments gives the same typed order.
    assert_eq!(*typed[7], Event::Orders(slow.clone()));
    assert_eq!(
        *typed[8],
        Event::Pointer(PointerUpdate::Position(Point {
            x: 0x0102,
            y: 0x0304
        }))
    );
    assert_eq!(*typed[9], Event::Bitmap(bitmap_update()));
    // Static channel: reassembled once.
    assert_eq!(
        *typed[10],
        Event::ChannelData {
            channel_id: PLAIN_CHANNEL,
            data: b"hello, channel".to_vec()
        }
    );
    // Dynamic channel: the Create Request is an event of its own, then one 40-octet message.
    assert_eq!(
        events.iter().filter(|e| matches!(e, Event::Dvc(_))).count(),
        3
    );
    assert!(events.contains(&Event::Dvc(DvcPdu::Close { channel_id: 3 })));
    assert_eq!(
        *typed[11],
        Event::DvcMessage {
            channel_id: 3,
            data: vec![0x71; 40]
        }
    );
    // Reactivation: Deactivate All, then a second Active.
    assert_eq!(*typed[12], Event::DeactivateAll);
    assert_eq!(events.iter().filter(|e| **e == Event::Active).count(), 2);
    assert_eq!(events.last(), Some(&Event::Active));

    // No credential in any Debug output, events included.
    let all = format!("{events:?} {:?}", new_session());
    assert!(!all.contains(PASSWORD), "password leaked");

    // Every split gives identical events and replies.
    let splits: [&[usize]; 6] = [
        &[1],
        &[2],
        &[3, 5, 7],
        &[13, 1, 200],
        &[total - 1, 1],
        &[4096],
    ];
    for cuts in splits {
        let (e, o, st) = run(&stream, cuts);
        assert_eq!(st, State::Active, "cuts {cuts:?}");
        assert_eq!(e, events, "events, cuts {cuts:?}");
        assert_eq!(o, out, "replies, cuts {cuts:?}");
    }
}

fn join_req(channel: u16) -> Vec<u8> {
    McsPdu::ChannelJoinRequest {
        initiator: USER,
        channel_id: channel,
    }
    .to_packet()
    .unwrap()
}

#[test]
fn client_can_send_input_and_dynamic_channel_pdus_once_active() {
    let packets = server_packets();
    let mut s = new_session();
    assert!(
        s.send_fast_path_input(&[]).is_err(),
        "before the Demand Active"
    );
    // Through the first Font Map (the first Active).
    let active_at = ACTIVE_AT;
    for p in &packets[..=active_at] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::Active);
    let (_, _) = drain(&mut s);

    let ev = [FastPathEvent::Mouse(PointerEvent {
        flags: PTRFLAGS_MOVE,
        x: 0x6f,
        y: 0x1ab,
    })];
    s.send_fast_path_input(&ev).unwrap();
    assert_eq!(
        s.poll_transmit().unwrap(),
        FastInputPdu::from_events(&ev).unwrap().encode().unwrap()
    );

    s.send_dvc(&DvcPdu::CapsResponse { version: 2 }).unwrap();
    assert_eq!(
        s.poll_transmit().unwrap(),
        request_on(
            DRDYNVC_CHANNEL,
            &channel::encode_chunks(&[0x50, 0, 2, 0], 1600).unwrap()[0]
        )
    );
    assert!(s.send_static_channel(9999, b"x").is_err());
    s.send_license_pdu(LicensePdu::from_error(&LicenseErrorMessage::valid_client()).unwrap())
        .unwrap();
    assert_eq!(
        s.poll_transmit().unwrap(),
        request_on(IO, &security_pdu(SEC_LICENSE_PKT, &hex(LICENSE_DECRYPTED)))
    );
}

#[test]
fn malformed_updates_fail_the_session() {
    let packets = server_packets();
    let active_at = ACTIVE_AT;
    for bad in [
        // An orders update that announces more orders than it holds.
        indication(
            IO,
            &data_pdu(PDUTYPE2_UPDATE, vec![0, 0, 0, 0, 9, 0, 0, 0, 0x49]),
        ),
        // A fast-path continuation without a first fragment.
        fast_path(&[(UpdateCode::Orders, Fragmentation::Last, &[1, 2])]),
        // A Demand Active while Active, with no Deactivate All.
        indication(IO, &hex(DEMAND_ACTIVE)),
    ] {
        let mut s = new_session();
        for p in &packets[..=active_at] {
            s.feed(p).unwrap();
        }
        assert!(s.feed(&bad).is_err());
        assert_eq!(s.state(), State::Failed);
    }
}

#[test]
fn licensing_garbage_is_passed_through_not_fatal() {
    let packets = server_packets();
    let mut s = new_session();
    for p in &packets[..9] {
        s.feed(p).unwrap();
    }
    // A security header with SEC_LICENSE_PKT and a truncated packet.
    let junk = security_pdu(SEC_LICENSE_PKT, &[0xff, 0x03, 0x10, 0x00]);
    s.feed(&indication(IO, &junk)).unwrap();
    let (events, _) = drain(&mut s);
    assert_eq!(events.last(), Some(&Event::GlobalChannelData(junk)));
    assert_eq!(s.state(), State::AwaitDemandActive);
}

// ---------------------------------------------------------------------------------------------
// The MCS message channel and the I/O channel's two kinds of PDU (review findings A2, A3)
// ---------------------------------------------------------------------------------------------

/// A session through the last Channel Join Confirm: in `AwaitDemandActive`, events drained.
fn joined_session() -> Session {
    let mut s = new_session();
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::AwaitDemandActive);
    drain(&mut s);
    s
}

fn multitransport_request() -> InitiateMultitransportRequest {
    InitiateMultitransportRequest {
        request_id: 0x0102_0304,
        requested_protocol: RequestedProtocol::UdpFecReliable,
        security_cookie: SecurityCookie([7; 16]),
    }
}

/// A Bandwidth Measure Payload whose Basic-header PDU is exactly `total` octets.
fn autodetect_payload_of(total: usize) -> AutoDetectRequest {
    let probe = AutoDetectRequest::BwPayload {
        sequence_number: 9,
        payload: Vec::new(),
    };
    let fixed = 4 + probe.encode().unwrap().len();
    AutoDetectRequest::BwPayload {
        sequence_number: 9,
        payload: vec![0x5A; total - fixed],
    }
}

/// A2: SC_MCS_MSGCHANNEL gives a channel the client asked for with CS_MCS_MSGCHANNEL; it is
/// joined between the I/O channel and the static channels (3.2.5.3.8) and the Initiate
/// Multitransport Request, Auto-Detect Request and Heartbeat reach their events from it
/// (2.2.15.1, 2.2.14.3, 2.2.16.1). Before this change the channel was never joined and its
/// traffic went to the static channel reassembler.
#[test]
fn message_channel_is_joined_and_its_pdus_are_routed() {
    let mut s = new_session();
    let packets = server_packets();
    for p in &packets[..3] {
        s.feed(p).unwrap();
    }
    drain(&mut s);
    // The join requests go out one per confirm: user, I/O, message, then the static channels.
    let mut joined = Vec::new();
    for p in &packets[3..9] {
        s.feed(p).unwrap();
        joined.extend(drain(&mut s).1);
    }
    assert_eq!(joined[..3], [join_req(1003), join_req(MSG), join_req(1004)]);
    assert_eq!(s.state(), State::AwaitDemandActive);

    let mut s = joined_session();
    let mt = multitransport_request();
    s.feed(&indication(
        MSG,
        &security_pdu(SEC_TRANSPORT_REQ, &mt.encode()),
    ))
    .unwrap();
    // A 4096-octet auto-detect PDU: its flags are 0x1000, equal to its length.
    let probe = autodetect_payload_of(4096);
    let pdu = security_pdu(SEC_AUTODETECT_REQ, &probe.encode().unwrap());
    assert_eq!(pdu.len(), 4096);
    s.feed(&indication(MSG, &pdu)).unwrap();
    let hb = HeartbeatPdu {
        period: 5,
        count1: 3,
        count2: 2,
    };
    s.feed(&indication(MSG, &security_pdu(SEC_HEARTBEAT, &hb.encode())))
        .unwrap();
    // A PDU with none of the three flags comes out whole as channel data.
    let other = security_pdu(0, &[1, 2, 3]);
    s.feed(&indication(MSG, &other)).unwrap();
    let (events, out) = drain(&mut s);
    assert_eq!(
        events,
        [
            Event::Multitransport(mt),
            Event::AutoDetect(probe),
            Event::Heartbeat(hb),
            Event::ChannelData {
                channel_id: MSG,
                data: other
            },
        ]
    );
    assert_eq!(out.len(), 0, "nothing is sent in reply");

    // The reply goes out on the message channel, where SEC_AUTODETECT_RSP is allowed.
    let rsp = AutoDetectResponse::RttResponse { sequence_number: 9 };
    s.send_autodetect_response(&rsp).unwrap();
    assert_eq!(
        s.poll_transmit().unwrap(),
        request_on(MSG, &security_pdu(SEC_AUTODETECT_RSP, &rsp.encode()))
    );
}

/// The three message-channel flags MUST NOT appear off the message channel (2.2.8.1.1.2.1), so
/// on the I/O channel they are not routed.
#[test]
fn message_channel_flags_on_the_io_channel_are_not_routed() {
    let mut s = joined_session();
    let hb = security_pdu(
        SEC_HEARTBEAT,
        &HeartbeatPdu {
            period: 5,
            count1: 3,
            count2: 2,
        }
        .encode(),
    );
    s.feed(&indication(IO, &hb)).unwrap();
    let mt = security_pdu(SEC_TRANSPORT_REQ, &multitransport_request().encode());
    s.feed(&indication(IO, &mt)).unwrap();
    let (events, _) = drain(&mut s);
    assert_eq!(
        events,
        [Event::GlobalChannelData(hb), Event::GlobalChannelData(mt)]
    );
}

/// A zero MCSChannelID means the channel MUST NOT be joined; a block without a request for it
/// is ignored; no block means no message channel. In each case no reply can be built for it.
#[test]
fn message_channel_is_not_joined_when_absent_zero_or_unrequested() {
    let rsp = AutoDetectResponse::RttResponse { sequence_number: 1 };
    let cases: [(Option<u16>, bool); 3] = [(None, true), (Some(0), true), (Some(MSG), false)];
    for (granted, requested) in cases {
        let mut cfg = config();
        if !requested {
            cfg.connect_initial = ConnectInitial::decode(&initial_dump()).unwrap();
        }
        let mut s = Session::new(cfg).unwrap();
        for p in [
            CONNECTION_CONFIRM.to_vec(),
            connect_response_with(granted),
            ATTACH_CONFIRM.to_vec(),
            JOIN_CONF_1007.to_vec(),
            JOIN_CONF_1003.to_vec(),
        ] {
            s.feed(&p).unwrap();
        }
        let (_, out) = drain(&mut s);
        assert!(!out.contains(&join_req(MSG)), "{granted:?} {requested}");
        assert_eq!(out.last(), Some(&join_req(1004)));
        assert!(s.send_autodetect_response(&rsp).is_err());
    }
}

/// A3: PDUs on the I/O channel that the old rule (first `u16` equals the length) took for share
/// PDUs: a 128-octet licensing PDU (`flags` 0x0080), a 1024-octet standard redirection PDU
/// (0x0400). Both now reach their events. (The 4096-octet auto-detect PDU of the review is on
/// the message channel, see the test above.)
#[test]
fn licensing_and_redirection_pdus_whose_flags_equal_their_length_are_not_share_pdus() {
    let mut s = joined_session();
    let lic = LicensePdu {
        msg_type: 0x01,
        flags: 3,
        body: vec![0x11; 120],
    };
    let wire = security_pdu(SEC_LICENSE_PKT, &lic.encode().unwrap());
    assert_eq!(wire.len(), 128);
    s.feed(&indication(IO, &wire)).unwrap();

    let sized = |lbi: usize| ServerRedirectionPacket {
        session_id: 5,
        load_balance_info: Some(Secret::new(vec![0x42; lbi])),
        ..ServerRedirectionPacket::default()
    };
    let base = sized(0).encode().unwrap().len() + 4;
    let packet = sized(1024 - base);
    let wire = security_pdu(SEC_REDIRECTION_PKT, &packet.encode().unwrap());
    assert_eq!(wire.len(), 1024);
    // 2.2.13.2.1: the Standard Security form MUST NOT be sent at encryption level none, so the
    // PDU is recognised as a security PDU (not taken for a share PDU) and then refused. It used to
    // be accepted as `Event::Redirect` here (review finding F7); the 1024-octet size is what this
    // test is about, and the recognition shows in the error.
    assert_eq!(
        s.feed(&indication(IO, &wire)),
        Err(Error::Invalid(
            "Standard Security Redirection PDU without encryption"
        ))
    );

    let (events, _) = drain(&mut s);
    assert_eq!(events, [Event::License(lic)]);
    assert_eq!(s.state(), State::Failed);
}

/// The other direction: a share PDU whose length is also a security flag value (a Data PDU of
/// 128 octets is 0x0080, `SEC_LICENSE_PKT`) is still a share PDU.
#[test]
fn a_share_pdu_whose_length_is_a_security_flag_is_still_a_share_pdu() {
    let mut s = new_session();
    for p in &server_packets()[..=ACTIVE_AT] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::Active);
    drain(&mut s);
    // An unknown pduType2 stays an opaque Share event, so its body can be any length.
    let header = data_pdu(0x3F, Vec::new()).len();
    let pdu = data_pdu(0x3F, vec![0xEE; 128 - header]);
    assert_eq!(pdu.len(), 128);
    s.feed(&indication(IO, &pdu)).unwrap();
    let (events, _) = drain(&mut s);
    assert!(matches!(
        events.as_slice(),
        [Event::Share(SharePdu::Data(_))]
    ));
}

/// A6: the default General capability set advertises what the session does and not salted MAC
/// generation, which belongs to Standard RDP Security.
#[test]
fn default_capabilities_do_not_advertise_salted_checksums() {
    use rdpkit::caps::CapabilitySet;
    let caps = default_capabilities(1024, 768);
    let general = caps
        .iter()
        .find_map(|c| match c {
            CapabilitySet::General(g) => Some(g),
            _ => None,
        })
        .unwrap();
    assert_eq!(general.extra_flags & 0x0010, 0, "ENC_SALTED_CHECKSUM");
    for (bit, name) in [
        (0x0001, "FASTPATH_OUTPUT_SUPPORTED"),
        (0x0004, "LONG_CREDENTIALS_SUPPORTED"),
        (0x0008, "AUTORECONNECT_SUPPORTED"),
        (0x0400, "NO_BITMAP_COMPRESSION_HDR"),
    ] {
        assert_ne!(general.extra_flags & bit, 0, "{name}");
    }
}

// ---------------------------------------------------------------------------------------------
// Standard RDP Security (MS-RDPBCGR 5.3): the whole client sequence against a test server
// ---------------------------------------------------------------------------------------------
//
// PROVENANCE. The stream is NOT captured from a server and no specification dump contains a
// complete Standard RDP Security connection (the specification publishes the key pairs of 4.8
// and 4.9 and an encrypted Client Info with no key to read it, see `docs/notes/security.md`). The
// peer here is `Srv`, built from this crate's own primitives: a proprietary certificate signed
// with the Terminal Services key whose private exponent 5.3.3.1.1 prints, over the 4.8 key pair
// (the private half of that pair is printed in 4.8), the server side of the key exchange
// (`RsaPrivateKey::decrypt_client_random`, `SecurityContext::new(Role::Server, ..)`), and the
// decrypted share PDUs and licensing dump the other tests in this file already use. It proves
// that the session and the primitives agree with each other, which catches wiring mistakes
// (who encrypts what, which key, in which order, with which header) but NOT a misreading of the
// specification that both sides share. A real server has not been tried.

use rdpkit::Error;
use rdpkit::info::{HeaderForm, Mac, SecurityExchange};
use rdpkit::input::decode_fast_path_events;
use rdpkit::security::SaltedCountMode;
use rdpkit::security::{
    EncryptionMethod, EncryptionPolicy, RSA_MAGIC, Role, RsaPrivateKey, SecurityContext,
    certificate_signing_block, terminal_services_signing_key,
};
use rdpkit::session::SecurityPolicy;
use rdpkit::x224::{ConnectionConfirm, NegData};

const SEC_EXCHANGE_PKT: u16 = 0x0001;
const SEC_ENCRYPT: u16 = 0x0008;
const SEC_SECURE_CHECKSUM: u16 = 0x0800;
const SEC_LICENSE_ENCRYPT: u16 = 0x0200;

const KEY_MODULUS: &str = "
37 a8 70 fe 9a b9 a8 54 cb 98 79 44 7a b9 eb 38 06 ea 26 a1 47 ea 19 70 5d f3 52 88 70 21 b5 9e
50 b4 e1 f5 1a d8 2d 51 4d 1a ad 79 7c 89 46 b0 cc 66 74 02 d8 28 5d 9d d7 ca fc 60 0f 38 f9 b3";
/// MS-RDPBCGR 4.8: the private exponent of that key pair.
const KEY_D: &str = "
c1 07 e7 d4 d3 38 8d 36 f5 9e 8b 96 0d 55 65 08 28 25 a3 2e c7 68 d6 44 85 2d 32 f6 72 a8 9b ba
5e 82 82 f0 5c 0c eb 6b 12 6a a7 45 15 ce 41 e0 03 e5 e6 6d df fd 58 61 0b 07 a4 7b b3 f3 71 94";
/// MS-RDPBCGR 5.3.3.1.1: the Terminal Services private exponent.
const TS_PRIVATE_EXPONENT: &str = "
87 a7 19 32 da 11 87 55 58 00 16 16 25 65 68 f8 24 3e e6 fa e9 67 49 94 cf 92 cc 33 99 e8 08 60
17 9a 12 9f 24 dd b1 24 99 c7 3a b8 0a 7b 0d dd 35 07 79 17 0b 51 9b b3 c7 10 01 13 e7 3f f3 5f";

fn client_random() -> [u8; 32] {
    core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(7).wrapping_add(0xA1))
}

fn server_random() -> [u8; 32] {
    core::array::from_fn(|i| u8::try_from(i).unwrap() ^ 0x5C)
}

/// A proprietary certificate (2.2.1.4.3.1.1.1) over the 4.8 public key, signed as 5.3.3.1.2 says.
/// `flip` damages one bit of the modulus after signing.
fn certificate(flip: bool) -> Vec<u8> {
    let mut c = Vec::new();
    for v in [1u32, 1, 1] {
        c.extend(v.to_le_bytes());
    }
    c.extend(6u16.to_le_bytes());
    c.extend(0x5cu16.to_le_bytes());
    for v in [RSA_MAGIC, 72, 512, 63, 0x0001_0001] {
        c.extend(v.to_le_bytes());
    }
    c.extend(hex(KEY_MODULUS));
    c.extend([0u8; 8]);
    let signed = c.clone();
    let ts = terminal_services_signing_key();
    let key = RsaPrivateKey::new(ts.modulus(), &hex(TS_PRIVATE_EXPONENT)).unwrap();
    let sig = key.private_op(&certificate_signing_block(&signed)).unwrap();
    c.extend(8u16.to_le_bytes());
    c.extend(72u16.to_le_bytes());
    c.extend(sig);
    c.extend([0u8; 8]);
    if flip {
        c[40] ^= 1;
    }
    c
}

/// The 4.1.4 Connect Response with the security block replaced and the message channel granted.
fn std_response(method: u32, level: u32, cert: &[u8], echo: Option<u32>) -> Vec<u8> {
    let rsp = ConnectResponse::decode(&response_dump()).unwrap();
    let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    for b in &mut gcc.blocks {
        match b {
            ServerBlock::Security(_) => {
                *b = ServerBlock::Security(ServerSecurityData {
                    encryption_method: method,
                    encryption_level: level,
                    server_random: server_random().to_vec(),
                    server_certificate: cert.to_vec(),
                });
            }
            ServerBlock::Core(c) => {
                if let Some(e) = echo {
                    c.client_requested_protocols = Some(e);
                }
            }
            _ => {}
        }
    }
    gcc.blocks.push(ServerBlock::Unknown(UnknownBlock {
        block_type: SC_MCS_MSGCHANNEL,
        data: MSG.to_le_bytes().to_vec(),
    }));
    ConnectResponse {
        user_data: gcc.encode().unwrap(),
        ..rsp
    }
    .encode()
    .unwrap()
}

/// What the test server recorded from the client.
#[derive(Debug)]
enum Got {
    Exchange {
        license_encrypt: bool,
    },
    Info(Box<InfoPacket>),
    Share(Box<SharePdu>),
    Channel(u16, Vec<u8>),
    FastInput {
        secure: bool,
        events: Vec<FastPathEvent>,
    },
}

/// The peer: answers the client's packets with what a server would send, using this crate's own
/// security primitives.
struct Srv {
    method: u32,
    level: u32,
    cert: Vec<u8>,
    private: RsaPrivateKey,
    ctx: Option<SecurityContext>,
    encrypted_license: bool,
    salted: bool,
    count_mode: SaltedCountMode,
    got: Vec<Got>,
    errors: Vec<Error>,
    /// `(version, padlen)` of every fast-path input PDU that carried `fipsInformation`.
    fast_fips: Vec<(u8, u8)>,
}

impl Srv {
    fn new(method: u32, level: u32) -> Self {
        Self {
            method,
            level,
            cert: certificate(false),
            private: RsaPrivateKey::new(&hex(KEY_MODULUS), &hex(KEY_D)).unwrap(),
            ctx: None,
            encrypted_license: false,
            salted: false,
            count_mode: SaltedCountMode::Cumulative,
            got: Vec::new(),
            errors: Vec::new(),
            fast_fips: Vec::new(),
        }
    }

    /// The user data behind the security header the level calls for: Low is a Basic header with
    /// nothing encrypted (2.2.1.13.1), Client Compatible and above is encrypted (5.3.6).
    fn wrap(&mut self, flags: u16, payload: &[u8]) -> Vec<u8> {
        if self.level == 1 {
            security_pdu(flags, payload)
        } else {
            self.ctx.as_mut().unwrap().protect(flags, payload).unwrap()
        }
    }

    fn io(&mut self, payload: &[u8]) -> Vec<u8> {
        let d = self.wrap(0, payload);
        indication(IO, &d)
    }

    fn on_client(&mut self, p: &[u8]) -> Vec<Vec<u8>> {
        if p[0].trailing_zeros() >= 2 {
            self.on_fast_input(p);
            return Vec::new();
        }
        if p[5] == 0xE0 {
            return vec![CONNECTION_CONFIRM.to_vec()];
        }
        if p[7] == 0x7f {
            return vec![std_response(self.method, self.level, &self.cert, None)];
        }
        match McsPdu::decode(&p[7..]).unwrap() {
            McsPdu::ErectDomainRequest { .. } => Vec::new(),
            McsPdu::AttachUserRequest => vec![ATTACH_CONFIRM.to_vec()],
            McsPdu::ChannelJoinRequest { channel_id, .. } => vec![join_confirm(channel_id)],
            McsPdu::SendData {
                channel_id,
                user_data,
                ..
            } => self.on_send_data(channel_id, &user_data),
            other => panic!("{other:?}"),
        }
    }

    fn on_send_data(&mut self, channel: u16, d: &[u8]) -> Vec<Vec<u8>> {
        let flags = u16::from_le_bytes([d[0], d[1]]);
        if channel == IO && flags & SEC_EXCHANGE_PKT != 0 {
            let ex = SecurityExchange::decode(d).unwrap();
            let cr = self
                .private
                .decrypt_client_random(&ex.encrypted_client_random)
                .unwrap();
            let method = EncryptionMethod::from_u32(self.method).unwrap();
            let mut ctx =
                SecurityContext::new(Role::Server, method, &cr, &server_random()).unwrap();
            ctx.set_salted_mac(self.salted);
            ctx.set_salted_count_mode(self.count_mode);
            self.ctx = Some(ctx);
            self.got.push(Got::Exchange {
                license_encrypt: ex.license_encrypt,
            });
            return Vec::new();
        }
        // Every client PDU after the exchange must be encrypted (5.3.6).
        let ctx = self.ctx.as_mut().expect("keys exist after the exchange");
        let (header, payload) = match ctx.unprotect_expecting(d, EncryptionPolicy::Required) {
            Ok(x) => x,
            Err(e) => {
                self.errors.push(e);
                return Vec::new();
            }
        };
        if channel != IO {
            self.got.push(Got::Channel(channel, payload));
            return Vec::new();
        }
        if header.flags & SEC_INFO_PKT != 0 {
            self.got
                .push(Got::Info(Box::new(InfoPacket::decode(&payload).unwrap())));
            return self.licensing_and_demand_active();
        }
        let pdu = SharePdu::decode(&payload).unwrap();
        let font_list =
            matches!(&pdu, SharePdu::Data(d) if matches!(d.body, DataBody::FontList(_)));
        self.got.push(Got::Share(Box::new(pdu)));
        if font_list {
            [
                SERVER_SYNC,
                SERVER_COOPERATE,
                SERVER_GRANTED,
                SERVER_FONTMAP,
            ]
            .iter()
            .map(|s| self.io(&hex(s)))
            .collect()
        } else {
            Vec::new()
        }
    }

    fn licensing_and_demand_active(&mut self) -> Vec<Vec<u8>> {
        let flags = SEC_LICENSE_PKT | SEC_LICENSE_ENCRYPT;
        let lic = hex(LICENSE_DECRYPTED);
        let data = if self.encrypted_license {
            self.ctx.as_mut().unwrap().protect(flags, &lic).unwrap()
        } else {
            security_pdu(flags, &lic)
        };
        vec![indication(IO, &data), self.io(&hex(DEMAND_ACTIVE))]
    }

    fn on_fast_input(&mut self, p: &[u8]) {
        let fips = self.method == 0x10;
        let (pdu, _) = FastInputPdu::decode(p, fips).unwrap();
        let sig = pdu
            .security
            .signature
            .expect("fast-path input must be encrypted");
        let mut flags = SEC_ENCRYPT;
        if pdu.security.secure_checksum {
            flags |= SEC_SECURE_CHECKSUM;
        }
        let mut wire = Vec::new();
        let mac = if let Some(f) = pdu.security.fips {
            self.fast_fips.push((f.version, f.pad_len));
            Mac::Fips {
                version: f.version,
                pad_len: f.pad_len,
                data_signature: sig,
            }
        } else {
            assert!(!fips, "FIPS session without fipsInformation");
            Mac::NonFips(sig)
        };
        SecurityHeader {
            flags,
            flags_hi: 0,
            mac,
        }
        .encode_into(&mut wire);
        wire.extend_from_slice(&pdu.events);
        let ctx = self.ctx.as_mut().unwrap();
        match ctx.unprotect_expecting(&wire, EncryptionPolicy::Required) {
            Ok((_, plain)) => self.got.push(Got::FastInput {
                secure: pdu.security.secure_checksum,
                events: decode_fast_path_events(&plain, usize::from(pdu.num_events)).unwrap(),
            }),
            Err(e) => self.errors.push(e),
        }
    }

    /// A fast-path output PDU carrying one pointer position update, encrypted when asked.
    fn fast_pointer(&mut self, encrypt: bool) -> Vec<u8> {
        let mut updates = Vec::new();
        Update {
            code: UpdateCode::PointerPosition,
            fragmentation: Fragmentation::Single,
            compression_flags: None,
            data: &[0x02, 0x01, 0x04, 0x03],
        }
        .encode_into(&mut updates)
        .unwrap();
        if !encrypt {
            return OutputPdu {
                security: Security::default(),
                updates,
            }
            .encode()
            .unwrap();
        }
        let wire = self.ctx.as_mut().unwrap().protect(0, &updates).unwrap();
        let form = if self.method == 0x10 {
            HeaderForm::Fips
        } else {
            HeaderForm::NonFips
        };
        let (h, cipher) = SecurityHeader::decode(&wire, form).unwrap();
        let (fips, signature) = match h.mac {
            Mac::NonFips(signature) => (None, signature),
            Mac::Fips {
                version,
                pad_len,
                data_signature,
            } => (Some(FipsInfo { version, pad_len }), data_signature),
            Mac::None => panic!(),
        };
        OutputPdu {
            security: Security {
                secure_checksum: h.flags & SEC_SECURE_CHECKSUM != 0,
                fips,
                signature: Some(signature),
            },
            updates: cipher.to_vec(),
        }
        .encode()
        .unwrap()
    }

    fn pointer_slow(&mut self) -> Vec<u8> {
        let body = PointerUpdate::Position(Point {
            x: 0x0102,
            y: 0x0304,
        })
        .encode()
        .unwrap();
        self.io(&data_pdu(PDUTYPE2_POINTER, body))
    }
}

impl Got {
    fn channel_message(&self) -> Option<(u16, Vec<u8>)> {
        match self {
            Got::Channel(c, d) => Some((*c, d.clone())),
            _ => None,
        }
    }
}

/// The session and its test server, joined by a byte pipe whose cuts the test chooses.
struct Harness {
    s: Session,
    srv: Srv,
    events: Vec<Event>,
    sent: Vec<Vec<u8>>,
    cuts: Vec<usize>,
    round: usize,
}

impl Harness {
    fn new(method: u32, level: u32, cuts: &[usize]) -> Self {
        Self::with_config(config(), method, level, cuts)
    }

    fn with_config(cfg: Config, method: u32, level: u32, cuts: &[usize]) -> Self {
        let mut s = Session::new(cfg).unwrap();
        s.set_client_info(credentials()).unwrap();
        Self {
            s,
            srv: Srv::new(method, level),
            events: Vec::new(),
            sent: Vec::new(),
            cuts: cuts.to_vec(),
            round: 0,
        }
    }

    fn feed_cut(&mut self, bytes: &[u8]) -> Result<(), Error> {
        let mut pos = 0;
        while pos < bytes.len() {
            let n = self.cuts[self.round % self.cuts.len()].min(bytes.len() - pos);
            self.round += 1;
            self.s.feed(&bytes[pos..pos + n])?;
            pos += n;
        }
        Ok(())
    }

    /// Exchange packets until neither side has anything more to say. The caller's random is
    /// supplied when the session asks for it.
    fn pump(&mut self) -> Result<(), Error> {
        let mut pending: Vec<Vec<u8>> = Vec::new();
        loop {
            while let Some(p) = self.s.poll_transmit() {
                pending.extend(self.srv.on_client(&p));
                self.sent.push(p);
            }
            let mut need = false;
            while let Some(e) = self.s.poll_event() {
                need |= e == Event::ClientRandomRequired;
                self.events.push(e);
            }
            if need {
                self.s.provide_client_random(client_random())?;
                continue;
            }
            if pending.is_empty() {
                return Ok(());
            }
            let bytes: Vec<u8> = pending.drain(..).flatten().collect();
            self.feed_cut(&bytes)?;
        }
    }

    /// Hand the session packets the test built and run the exchange on.
    fn deliver(&mut self, packets: &[Vec<u8>]) -> Result<(), Error> {
        let bytes: Vec<u8> = packets.concat();
        self.feed_cut(&bytes)?;
        self.pump()
    }

    fn active(method: u32, level: u32, cuts: &[usize]) -> Self {
        let mut h = Self::new(method, level, cuts);
        h.pump().unwrap();
        assert_eq!(h.s.state(), State::Active);
        h
    }

    fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.events)
    }
}

const SPLITS: [&[usize]; 3] = [&[usize::MAX], &[1], &[7, 3, 200]];

/// The full sequence for every method and level this session supports, whole, one octet at a time
/// and in odd cuts: the Security Exchange, the encrypted Client Info, licensing (clear and
/// encrypted), the capability exchange and finalization, then encrypted traffic in both
/// directions on the slow path, the static channels, the message channel and the fast path.
#[test]
fn standard_security_runs_the_whole_sequence_for_every_method_and_split() {
    // (method, level): 128-bit high, 128/56/40-bit client compatible, 128/40-bit low, FIPS.
    let cases = [(2, 3), (2, 2), (8, 2), (1, 2), (2, 1), (1, 1), (0x10, 4)];
    for (method, level) in cases {
        for cuts in SPLITS {
            for encrypted_license in [false, true] {
                let what =
                    format!("method {method} level {level} cuts {cuts:?} lic {encrypted_license}");
                let mut h = Harness::new(method, level, cuts);
                h.srv.encrypted_license = encrypted_license;
                h.pump().unwrap();
                assert_eq!(h.s.state(), State::Active, "{what}");
                assert!(h.s.is_encrypted());
                assert!(h.srv.errors.is_empty(), "{what}: {:?}", h.srv.errors);

                // The events, in order: the random was asked for once, the keys exist, and then
                // the ordinary sequence.
                let ev = h.take_events();
                let at = |e: &Event| ev.iter().position(|x| x == e).unwrap_or(usize::MAX);
                let established = Event::EncryptionEstablished {
                    method: EncryptionMethod::from_u32(method).unwrap(),
                    level,
                };
                assert_eq!(
                    ev.iter()
                        .filter(|e| **e == Event::ClientRandomRequired)
                        .count(),
                    1
                );
                assert!(at(&Event::ChannelsConnected) < at(&Event::ClientRandomRequired));
                assert!(
                    at(&Event::ClientRandomRequired) < at(&established),
                    "{what}"
                );
                assert!(at(&established) < at(&Event::ClientInfoSent), "{what}");
                assert!(
                    at(&Event::ClientInfoSent) < at(&Event::LicensingComplete),
                    "{what}"
                );
                assert!(at(&Event::LicensingComplete) < at(&Event::Active), "{what}");

                // The client's packets: the Security Exchange comes right after the last join and
                // sets SEC_LICENSE_ENCRYPT_SC as the 4.1.9 dump does; then the Client Info.
                let exchange_at = h
                    .sent
                    .iter()
                    .position(|p| {
                        matches!(McsPdu::decode(&p[7..]), Ok(McsPdu::SendData { user_data, .. })
                            if user_data[0] & 1 == 1)
                    })
                    .unwrap();
                assert_eq!(h.sent[exchange_at - 1], join_req(1006), "{what}");
                assert!(matches!(
                    h.srv.got[0],
                    Got::Exchange {
                        license_encrypt: true
                    }
                ));
                let McsPdu::SendData {
                    channel_id,
                    user_data,
                    ..
                } = McsPdu::decode(&h.sent[exchange_at][7..]).unwrap()
                else {
                    panic!()
                };
                assert_eq!(channel_id, IO);
                assert_eq!(user_data.len(), 4 + 4 + 64 + 8, "4.1.9 layout");
                let McsPdu::SendData {
                    user_data: info, ..
                } = McsPdu::decode(&h.sent[exchange_at + 1][7..]).unwrap()
                else {
                    panic!()
                };
                assert_eq!(
                    u16::from_le_bytes([info[0], info[1]]),
                    SEC_INFO_PKT | SEC_ENCRYPT,
                    "Client Info is encrypted (2.2.8.1.1.2.1)"
                );
                let utf16: Vec<u8> = PASSWORD.encode_utf16().flat_map(u16::to_le_bytes).collect();
                for p in &h.sent {
                    assert!(
                        !p.windows(utf16.len()).any(|w| w == utf16.as_slice()),
                        "the password crossed the wire in the clear"
                    );
                }
                let Got::Info(info) = &h.srv.got[1] else {
                    panic!("{:?}", h.srv.got[1])
                };
                assert_eq!(
                    (info.user_name.as_str(), info.password.expose()),
                    ("eltons", PASSWORD)
                );

                // Every other client PDU of the sequence decoded on the server side, and the
                // Confirm Active carries the default capabilities.
                let shares: Vec<&SharePdu> = h
                    .srv
                    .got
                    .iter()
                    .filter_map(|g| match g {
                        Got::Share(s) => Some(&**s),
                        _ => None,
                    })
                    .collect();
                assert_eq!(shares.len(), 5, "{what}");
                let SharePdu::ConfirmActive(c) = shares[0] else {
                    panic!()
                };
                // The Bitmap set names the desktop of the Demand Active (MS-RDPBCGR 2.2.7.1.2): 1280 by 1024 here.
                assert_eq!(c.capabilities, default_capabilities(1280, 1024));

                // Server traffic after Active.
                let mut packets = vec![h.srv.pointer_slow()];
                let chunk = channel::encode_chunks(b"hello, channel", 1600).unwrap();
                let wrapped = h.srv.wrap(0, &chunk[0]);
                packets.push(indication(PLAIN_CHANNEL, &wrapped));
                let hb = HeartbeatPdu {
                    period: 5,
                    count1: 3,
                    count2: 2,
                };
                let wrapped = h.srv.wrap(SEC_HEARTBEAT, &hb.encode());
                packets.push(indication(MSG, &wrapped));
                packets.push(h.srv.fast_pointer(true));
                let mut expected_pointers = 2;
                if level == 1 {
                    // At level Low the server need not encrypt fast-path output either.
                    packets.push(h.srv.fast_pointer(false));
                    expected_pointers += 1;
                }
                h.deliver(&packets).unwrap();
                let ev = h.take_events();
                let position = Event::Pointer(PointerUpdate::Position(Point {
                    x: 0x0102,
                    y: 0x0304,
                }));
                assert_eq!(
                    ev.iter().filter(|e| **e == position).count(),
                    expected_pointers,
                    "{what}"
                );
                assert!(ev.contains(&Event::ChannelData {
                    channel_id: PLAIN_CHANNEL,
                    data: b"hello, channel".to_vec()
                }));
                assert!(ev.contains(&Event::Heartbeat(hb)), "{what}");
                assert_eq!(ev.len(), expected_pointers + 2, "{what}: {ev:?}");

                // Client traffic after Active: fast-path input, a static channel message.
                let input = [FastPathEvent::Mouse(PointerEvent {
                    flags: PTRFLAGS_MOVE,
                    x: 0x6f,
                    y: 0x1ab,
                })];
                h.s.send_fast_path_input(&input).unwrap();
                h.s.send_static_channel(PLAIN_CHANNEL, b"client says hi")
                    .unwrap();
                h.pump().unwrap();
                assert!(h.srv.errors.is_empty(), "{what}: {:?}", h.srv.errors);
                let n = h.srv.got.len();
                assert!(
                    matches!(&h.srv.got[n - 2], Got::FastInput { secure: false, events } if *events == input),
                    "{what}"
                );
                assert_eq!(
                    h.srv.got[n - 1].channel_message(),
                    Some((
                        PLAIN_CHANNEL,
                        channel::encode_chunks_with(b"client says hi", 1600, true).unwrap()[0]
                            .clone()
                    ))
                );
            }
        }
    }
}

/// The client random is asked for, not invented: the session waits in `AwaitClientRandom`, holds
/// what arrives, and goes on when the random is given. A random given up front is not asked for.
/// Neither the random nor the keys appear in `Debug` output.
#[test]
fn standard_security_waits_for_the_client_random_and_does_not_leak_it() {
    let mut h = Harness::new(2, 3, &[usize::MAX]);
    // Run by hand up to the last Channel Join Confirm.
    let mut pending: Vec<Vec<u8>> = Vec::new();
    loop {
        while let Some(p) = h.s.poll_transmit() {
            pending.extend(h.srv.on_client(&p));
        }
        if pending.is_empty() {
            break;
        }
        let bytes: Vec<u8> = pending.drain(..).flatten().collect();
        h.s.feed(&bytes).unwrap();
        if h.s.state() == State::AwaitClientRandom {
            break;
        }
    }
    assert_eq!(h.s.state(), State::AwaitClientRandom);
    let mut events = Vec::new();
    while let Some(e) = h.s.poll_event() {
        events.push(e);
    }
    assert_eq!(events.last(), Some(&Event::ClientRandomRequired));
    assert!(!h.s.is_encrypted());
    assert!(
        h.s.poll_transmit().is_none(),
        "nothing is sent before the random"
    );

    // Octets that arrive meanwhile are held, not processed.
    h.s.feed(&[3, 0]).unwrap();
    assert_eq!(h.s.state(), State::AwaitClientRandom);
    // The session cannot send application data yet.
    assert!(h.s.send_protected(IO, 0, b"x").is_err());

    // Debug output redacts the random and the keys, before and after.
    let r = client_random();
    h.s.provide_client_random(r).unwrap();
    assert!(h.s.is_encrypted());
    // The two bytes held so far are an incomplete TPKT header; the rest of the stream continues.
    let dbg = format!("{:?}", h.s);
    let digits = |b: &[u8]| b.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
    assert!(!dbg.contains(&digits(&r[..8])), "client random in Debug");
    assert!(dbg.contains("redacted"));
    // A second random is refused, and so is one after the keys exist.
    assert!(h.s.provide_client_random(r).is_err());

    // Given up front, the random is never asked for.
    let mut h = Harness::new(2, 3, &[usize::MAX]);
    h.s.provide_client_random(client_random()).unwrap();
    h.pump().unwrap();
    assert_eq!(h.s.state(), State::Active);
    assert!(!h.events.contains(&Event::ClientRandomRequired));
    // Without Standard RDP Security (a plain session past the channel joins) a random is refused.
    let mut s = joined_session();
    assert!(s.provide_client_random(client_random()).is_err());
}

/// What the Connect Response may and may not say.
#[test]
fn standard_security_negotiation_is_checked() {
    let feed_response = |method: u32, level: u32, cert: Vec<u8>, policy: SecurityPolicy| {
        let mut s = Session::new(config()).unwrap();
        s.set_security_policy(policy).unwrap();
        s.feed(&CONNECTION_CONFIRM).unwrap();
        let r = s.feed(&std_response(method, level, &cert, None));
        (r, s.state())
    };
    let ok = certificate(false);
    let policy = SecurityPolicy::default();
    // The good case waits for the join sequence.
    assert_eq!(
        feed_response(2, 3, ok.clone(), policy),
        (Ok(()), State::AwaitAttachUserConfirm)
    );
    // A certificate whose signature does not verify (one bit of the modulus).
    let (r, st) = feed_response(2, 3, certificate(true), policy);
    assert_eq!(r, Err(Error::Invalid("proprietary certificate signature")));
    assert_eq!(st, State::Failed);
    // FIPS runs at level 4 and only there (5.3.6 pairs level 4 with FIPS).
    assert_eq!(
        feed_response(0x10, 4, ok.clone(), policy),
        (Ok(()), State::AwaitAttachUserConfirm)
    );
    for level in [1, 2, 3, 5] {
        let (r, st) = feed_response(0x10, level, ok.clone(), policy);
        assert_eq!(
            r,
            Err(Error::Invalid("encryption level does not fit the method")),
            "FIPS at level {level}"
        );
        assert_eq!(st, State::Failed);
    }
    // FIPS is a strong method: the weak-key refusal does not apply to it.
    let strong_only = SecurityPolicy {
        allow_weak_keys: false,
        ..policy
    };
    assert_eq!(feed_response(0x10, 4, ok.clone(), strong_only).0, Ok(()));
    // Method and level must agree (5.3.2), level 4 is FIPS only, level 3 is 128-bit only (5.3.6).
    for (m, l) in [
        (2, 0),
        (0, 2),
        (1, 3),
        (8, 3),
        (2, 4),
        (2, 5),
        (3, 2),
        (4, 2),
    ] {
        let (r, st) = feed_response(m, l, ok.clone(), policy);
        assert!(r.is_err(), "method {m} level {l}");
        assert_eq!(st, State::Failed);
    }
    // Weak keys refused when the policy says so; 128-bit still accepted.
    let strong = SecurityPolicy {
        allow_weak_keys: false,
        ..policy
    };
    assert!(feed_response(1, 2, ok.clone(), strong).0.is_err());
    assert!(feed_response(8, 2, ok.clone(), strong).0.is_err());
    assert_eq!(feed_response(2, 2, ok.clone(), strong).0, Ok(()));
    // A truncated or foreign certificate is an error, never a panic.
    for n in [0, 4, 20, 100] {
        assert!(feed_response(2, 3, ok[..n].to_vec(), policy).0.is_err());
    }
    // A server random of the wrong length cannot be built by the encoder, so the only inputs
    // left are the certificate and the method; a method the client did not offer is refused.
    let mut cfg = config();
    let mut req = ConferenceCreateRequest::decode(&cfg.connect_initial.user_data).unwrap();
    for b in &mut req.blocks {
        if let ClientBlock::Security(sec) = b {
            sec.encryption_methods = 0x02; // only 128-bit offered
        }
    }
    cfg.connect_initial.user_data = req.encode().unwrap();
    let mut s = Session::new(cfg).unwrap();
    s.feed(&CONNECTION_CONFIRM).unwrap();
    let r = s.feed(&std_response(1, 2, &ok, None));
    assert_eq!(
        r,
        Err(Error::Invalid("encryption method the client did not offer"))
    );
}

/// A server that selects no encryption: accepted by the default policy (as before Standard RDP
/// Security existed), refused when the policy requires encryption. TLS with an encryption method
/// is refused whatever the policy.
#[test]
fn security_policy_decides_about_a_server_that_selects_no_encryption() {
    let run = |policy: SecurityPolicy| {
        let mut s = Session::new(config()).unwrap();
        s.set_security_policy(policy).unwrap();
        s.feed(&CONNECTION_CONFIRM).unwrap();
        s.feed(&connect_response()).map(|()| s.state())
    };
    assert_eq!(
        run(SecurityPolicy::default()),
        Ok(State::AwaitAttachUserConfirm)
    );
    let strict = SecurityPolicy {
        require_encryption: true,
        ..SecurityPolicy::default()
    };
    assert_eq!(
        run(strict),
        Err(Error::Invalid(
            "server selected no encryption and the policy requires it"
        ))
    );
    // The policy cannot be changed once the negotiation started.
    let mut s = Session::new(config()).unwrap();
    s.feed(&CONNECTION_CONFIRM).unwrap();
    assert!(s.set_security_policy(strict).is_err());

    // TLS selected, and the response still names an encryption method.
    let mut cfg = config();
    cfg.connection_request.neg_req = Some(NegReq {
        flags: 0,
        requested_protocols: 1,
    });
    let mut s = Session::new(cfg).unwrap();
    s.feed(
        &ConnectionConfirm::with_neg_data(
            0,
            0x1234,
            NegData::Response {
                flags: 0,
                selected_protocol: 1,
            },
        )
        .encode()
        .unwrap(),
    )
    .unwrap();
    s.security_upgrade_done().unwrap();
    let r = s.feed(&std_response(2, 3, &certificate(false), Some(1)));
    assert_eq!(
        r,
        Err(Error::Invalid(
            "encryption method or level under Enhanced RDP Security"
        ))
    );
}

/// Failure cases once the keys exist: a wrong MAC, a replayed PDU, a PDU whose encryption was
/// stripped, fast path too. Each fails the session; none panics.
#[test]
fn standard_security_rejects_forgery_replay_and_stripped_encryption() {
    let fresh = || Harness::active(2, 3, &[usize::MAX]);

    // A wrong MAC: one bit of the signature in the security header.
    let mut h = fresh();
    let mut d = h.srv.wrap(0, &data_pdu(PDUTYPE2_POINTER, vec![0; 4]));
    d[4] ^= 0x01;
    assert_eq!(
        h.deliver(&[indication(IO, &d)]),
        Err(Error::Invalid("MAC signature"))
    );
    assert_eq!(h.s.state(), State::Failed);

    // A flipped ciphertext bit.
    let mut h = fresh();
    let body = PointerUpdate::Position(Point { x: 1, y: 2 })
        .encode()
        .unwrap();
    let mut d = h.srv.wrap(0, &data_pdu(PDUTYPE2_POINTER, body));
    let last = d.len() - 1;
    d[last] ^= 0x80;
    assert!(h.deliver(&[indication(IO, &d)]).is_err());
    assert_eq!(h.s.state(), State::Failed);

    // Replay: the same protected PDU twice. The second decrypts under an advanced RC4 state.
    let mut h = fresh();
    let body = PointerUpdate::Position(Point { x: 1, y: 2 })
        .encode()
        .unwrap();
    let d = h.srv.wrap(0, &data_pdu(PDUTYPE2_POINTER, body));
    let p = indication(IO, &d);
    h.deliver(std::slice::from_ref(&p)).unwrap();
    assert_eq!(h.s.state(), State::Active);
    assert!(h.deliver(&[p]).is_err());
    assert_eq!(h.s.state(), State::Failed);

    // Stripping SEC_ENCRYPT (and so the MAC) from a share PDU at level High: refused before any
    // payload is read, whatever the PDU says.
    let mut h = fresh();
    let stripped = security_pdu(0, &data_pdu(PDUTYPE2_POINTER, vec![0; 4]));
    assert_eq!(
        h.deliver(&[indication(IO, &stripped)]),
        Err(Error::Invalid("PDU must be encrypted"))
    );

    // A forged licensing flag does not turn a share PDU into a clear exempt one: the flag
    // exempts only licensing PDUs, and one after the licensing phase fails the session (review
    // finding F3; before it the payload became `GlobalChannelData`, silently, with no failure).
    let mut h = fresh();
    let forged = security_pdu(SEC_LICENSE_PKT, &data_pdu(PDUTYPE2_POINTER, vec![0; 4]));
    assert_eq!(
        h.deliver(&[indication(IO, &forged)]),
        Err(Error::Invalid("licensing PDU after the licensing phase"))
    );
    assert_eq!(h.s.state(), State::Failed);
    let ev = h.take_events();
    assert!(!ev.iter().any(|e| matches!(e, Event::Pointer(_))), "{ev:?}");

    // Static channel data and a Standard Security redirection PDU in the clear at level High.
    let mut h = fresh();
    let clear = security_pdu(0, &channel::encode_chunks(b"x", 1600).unwrap()[0]);
    assert!(h.deliver(&[indication(PLAIN_CHANNEL, &clear)]).is_err());
    let mut h = fresh();
    let r = security_pdu(
        SEC_REDIRECTION_PKT,
        &ServerRedirectionPacket {
            session_id: 5,
            ..ServerRedirectionPacket::default()
        }
        .encode()
        .unwrap(),
    );
    assert!(h.deliver(&[indication(IO, &r)]).is_err());
    // The same PDU at level Low is also refused: 2.2.8.1.1.2.1 says it is encrypted.
    let mut h = Harness::active(2, 1, &[usize::MAX]);
    assert!(h.deliver(&[indication(IO, &r)]).is_err());

    // Fast path: an unencrypted update at level High is refused, a damaged signature is refused.
    let mut h = fresh();
    let plain = h.srv.fast_pointer(false);
    assert_eq!(
        h.deliver(&[plain]),
        Err(Error::Invalid("fast-path update PDU must be encrypted"))
    );
    let mut h = fresh();
    let mut f = h.srv.fast_pointer(true);
    f[2] ^= 0x01; // the first octet of dataSignature (one-octet length form)
    assert_eq!(h.deliver(&[f]), Err(Error::Invalid("MAC signature")));
    // Replayed fast-path update.
    let mut h = fresh();
    let f = h.srv.fast_pointer(true);
    h.deliver(std::slice::from_ref(&f)).unwrap();
    assert!(h.deliver(&[f]).is_err());

    // A message-channel PDU in the clear is accepted at level High: the specification read does
    // not say it must be encrypted. It is no more authenticated than at level none.
    let mut h = fresh();
    let hb = HeartbeatPdu {
        period: 1,
        count1: 1,
        count2: 1,
    };
    h.deliver(&[indication(MSG, &security_pdu(SEC_HEARTBEAT, &hb.encode()))])
        .unwrap();
    assert!(h.take_events().contains(&Event::Heartbeat(hb)));
}

/// The client never sends application data in the clear once the keys exist: a Client Info the
/// caller builds itself goes through `send_protected`, and the server verifies it.
#[test]
fn standard_security_send_protected_encrypts_a_caller_built_pdu() {
    let mut h = Harness::active(2, 2, &[usize::MAX]);
    h.s.send_protected(PLAIN_CHANNEL, 0, b"caller built")
        .unwrap();
    h.pump().unwrap();
    assert_eq!(
        h.srv.got.last().unwrap().channel_message(),
        Some((PLAIN_CHANNEL, b"caller built".to_vec()))
    );
    assert_eq!(h.srv.errors.len(), 0);
}

/// Salted MAC generation (5.3.6.1.1) is used when both General capability sets advertise
/// `ENC_SALTED_CHECKSUM` and not otherwise. The server's Demand Active (the 4.1.12 dump) does
/// advertise it (`extraFlags` 0x041d). The decision is this crate's reading, unverified.
#[test]
fn standard_security_salted_mac_follows_the_capability_flags() {
    use rdpkit::caps::CapabilitySet;
    let mut caps = default_capabilities(1024, 768);
    for c in &mut caps {
        if let CapabilitySet::General(g) = c {
            g.extra_flags |= 0x0010;
        }
    }
    let mut cfg = config();
    cfg.capabilities = caps;
    let mut h = Harness::with_config(cfg, 2, 3, &[usize::MAX]);
    h.pump().unwrap();
    assert_eq!(h.s.state(), State::Active);
    assert!(h.srv.errors.is_empty(), "{:?}", h.srv.errors);
    // The first Confirm Active is already salted: its header carries SEC_SECURE_CHECKSUM.
    let salted_pdus = h
        .sent
        .iter()
        .filter_map(|p| match McsPdu::decode(p.get(7..)?).ok()? {
            McsPdu::SendData { user_data, .. } if user_data.len() > 2 => {
                Some(u16::from_le_bytes([user_data[0], user_data[1]]))
            }
            _ => None,
        })
        .filter(|f| f & SEC_SECURE_CHECKSUM != 0)
        .count();
    assert!(salted_pdus >= 5, "{salted_pdus}");
    let input = [FastPathEvent::Mouse(PointerEvent {
        flags: PTRFLAGS_MOVE,
        x: 1,
        y: 2,
    })];
    h.s.send_fast_path_input(&input).unwrap();
    h.pump().unwrap();
    assert!(h.srv.errors.is_empty(), "{:?}", h.srv.errors);
    assert!(
        matches!(h.srv.got.last(), Some(Got::FastInput { secure: true, events }) if *events == input)
    );
    // The default capabilities do not advertise it: not salted (checked in the main test, where
    // `secure: false`).
}

/// 5.3.7.1: the key of each stream is replaced after 4,096 packets. The session crosses the
/// boundary in both directions on the fast path; the server's context verifies every packet.
#[test]
fn standard_security_survives_the_key_update_in_both_directions() {
    let mut h = Harness::active(2, 3, &[usize::MAX]);
    let input = [FastPathEvent::Mouse(PointerEvent {
        flags: PTRFLAGS_MOVE,
        x: 3,
        y: 4,
    })];
    // The handshake used some packets on each stream already; 4,100 more cross the boundary.
    let mut got = 0;
    for _ in 0..4100 {
        h.s.send_fast_path_input(&input).unwrap();
        let p = h.s.poll_transmit().unwrap();
        h.srv.on_client(&p);
        let f = h.srv.fast_pointer(true);
        h.s.feed(&f).unwrap();
        got += 1;
    }
    assert!(h.srv.errors.is_empty(), "{:?}", h.srv.errors);
    let mut pointers = 0;
    while let Some(e) = h.s.poll_event() {
        pointers += usize::from(matches!(e, Event::Pointer(_)));
    }
    assert_eq!((pointers, got), (4100, 4100));
    assert_eq!(h.s.state(), State::Active);
}

// ---------------------------------------------------------------------------------------------
// Held input while the client random is awaited, skipping the Channel Join exchange, and the
// Multitransport Response
// ---------------------------------------------------------------------------------------------

/// A session in `AwaitClientRandom` (Standard RDP Security, every channel joined, no random yet).
fn awaiting_client_random() -> Harness {
    let mut h = Harness::new(2, 3, &[usize::MAX]);
    let mut pending: Vec<Vec<u8>> = Vec::new();
    loop {
        while let Some(p) = h.s.poll_transmit() {
            pending.extend(h.srv.on_client(&p));
        }
        if pending.is_empty() {
            break;
        }
        let bytes: Vec<u8> = pending.drain(..).flatten().collect();
        h.s.feed(&bytes).unwrap();
        if h.s.state() == State::AwaitClientRandom {
            break;
        }
    }
    assert_eq!(h.s.state(), State::AwaitClientRandom);
    h
}

/// The input held while the random is awaited is bounded (`MAX_HELD_AWAITING_CLIENT_RANDOM`): the
/// limit itself is accepted, one octet more fails the session with `TooLong`, whether it arrives
/// in one read or in pieces, and the failed session refuses the random afterwards.
#[test]
fn input_held_while_awaiting_the_client_random_is_bounded() {
    use rdpkit::session::MAX_HELD_AWAITING_CLIENT_RANDOM as LIMIT;
    // A TPKT header that promises a 65535-octet packet, then filler: never a whole packet.
    let filler = |n: usize| {
        let mut v = vec![3u8, 0, 0xff, 0xff];
        v.resize(n, 0);
        v
    };
    // Exactly the limit is held.
    let mut h = awaiting_client_random();
    for chunk in filler(LIMIT).chunks(1000) {
        h.s.feed(chunk).unwrap();
    }
    assert_eq!(h.s.state(), State::AwaitClientRandom);
    // One octet more is refused, in the same way however the octets arrive.
    let expect = Error::TooLong("input held awaiting the client random");
    assert_eq!(h.s.feed(&[0]).unwrap_err(), expect);
    assert_eq!(h.s.state(), State::Failed);
    assert!(h.s.feed(&[0]).is_err());
    assert!(h.s.provide_client_random(client_random()).is_err());
    let mut h = awaiting_client_random();
    assert_eq!(h.s.feed(&filler(LIMIT + 1)).unwrap_err(), expect);
    assert_eq!(h.s.state(), State::Failed);
    let mut h = awaiting_client_random();
    let mut err = None;
    for b in filler(LIMIT + 1) {
        if let Err(e) = h.s.feed(&[b]) {
            err = Some(e);
            break;
        }
    }
    assert_eq!(err, Some(expect));
}

/// Both flags set, `RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN` by the client (2.2.1.3.2) and
/// `RNS_UD_SC_SKIP_CHANNELJOIN_SUPPORTED` by the server (2.2.1.4.2): on the Attach User Confirm
/// every channel counts as joined and no Channel Join Request is sent (3.2.5.3.8). With only one
/// of the two the joins go out as usual.
#[test]
fn channel_join_is_skipped_only_when_both_sides_set_the_flag() {
    fn client_config(flag: bool) -> Config {
        let mut cfg = config();
        let mut req = ConferenceCreateRequest::decode(&cfg.connect_initial.user_data).unwrap();
        for b in &mut req.blocks {
            if let ClientBlock::Core(c) = b {
                let o = &mut c.optional;
                o.post_beta2_color_depth.get_or_insert(0xCA03);
                o.client_product_id.get_or_insert(1);
                o.serial_number.get_or_insert(0);
                o.high_color_depth.get_or_insert(0x0010);
                o.supported_color_depths.get_or_insert(2);
                let early = o.early_capability_flags.get_or_insert(0);
                *early = if flag {
                    *early | 0x0800
                } else {
                    *early & !0x0800
                };
            }
        }
        cfg.connect_initial.user_data = req.encode().unwrap();
        cfg
    }
    fn response(flag: bool) -> Vec<u8> {
        let rsp = ConnectResponse::decode(&connect_response()).unwrap();
        let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
        for b in &mut gcc.blocks {
            if let ServerBlock::Core(c) = b {
                c.client_requested_protocols = Some(0);
                c.early_capability_flags = Some(if flag { 0x08 } else { 0 });
            }
        }
        ConnectResponse {
            user_data: gcc.encode().unwrap(),
            ..rsp
        }
        .encode()
        .unwrap()
    }
    let all = [USER, IO, MSG, 1004, 1005, 1006];
    for (client, server) in [(true, true), (true, false), (false, true), (false, false)] {
        let mut s = Session::new(client_config(client)).unwrap();
        s.set_client_info(credentials()).unwrap();
        for p in [
            CONNECTION_CONFIRM.to_vec(),
            response(server),
            ATTACH_CONFIRM.to_vec(),
        ] {
            s.feed(&p).unwrap();
        }
        let (events, out) = drain(&mut s);
        let joined: Vec<u16> = events
            .iter()
            .filter_map(|e| match e {
                Event::ChannelJoined { channel_id } => Some(*channel_id),
                _ => None,
            })
            .collect();
        let joins = out.iter().filter(|p| **p == join_req(USER)).count();
        if client && server {
            assert_eq!(joined, all, "{client} {server}");
            assert!(events.contains(&Event::ChannelsConnected));
            assert!(out.iter().all(|p| !all.iter().any(|c| *p == join_req(*c))));
            assert_eq!(s.state(), State::AwaitDemandActive);
            // The sequence goes on: the Client Info was queued and the Demand Active is taken.
            assert!(events.contains(&Event::ClientInfoSent));
            s.feed(&indication(IO, &hex(DEMAND_ACTIVE))).unwrap();
            assert_eq!(s.state(), State::Finalizing);
        } else {
            assert!(joined.is_empty(), "{client} {server}");
            assert_eq!(joins, 1, "{client} {server}: the first join goes out");
            assert_eq!(s.state(), State::JoiningChannels);
        }
    }
}

/// The Initiate Multitransport Response (2.2.15.2) is sent on the message channel with
/// `SEC_TRANSPORT_RSP` in a Basic security header (no encryption), `requestId` echoed, then
/// `hrResponse`; both defined results encode; with Standard RDP Security it is encrypted; without
/// a message channel, or before the channels are joined, the call is refused.
#[test]
fn multitransport_response_goes_out_on_the_message_channel() {
    let mut s = joined_session();
    for result in [MultitransportResult::Abort, MultitransportResult::Ok] {
        let rsp = InitiateMultitransportResponse {
            request_id: multitransport_request().request_id,
            result,
        };
        s.send_multitransport_response(&rsp).unwrap();
        let body = rsp.encode();
        let hr: [u8; 4] = match result {
            MultitransportResult::Ok => [0; 4],
            MultitransportResult::Abort => 0x8000_4004u32.to_le_bytes(),
        };
        assert_eq!(body[..4], 0x0102_0304u32.to_le_bytes());
        assert_eq!(body[4..], hr);
        assert_eq!(
            s.poll_transmit().unwrap(),
            request_on(MSG, &security_pdu(SEC_TRANSPORT_RSP, &body))
        );
    }
    let rsp = InitiateMultitransportResponse {
        request_id: 1,
        result: MultitransportResult::Abort,
    };
    // No message channel granted.
    let mut cfg = config();
    cfg.connect_initial = ConnectInitial::decode(&initial_dump()).unwrap();
    let mut none = Session::new(cfg).unwrap();
    assert!(none.send_multitransport_response(&rsp).is_err());
    assert!(
        new_session().send_multitransport_response(&rsp).is_err(),
        "before the channels are joined"
    );

    // Under Standard RDP Security the PDU is encrypted: the server decrypts it with the flag set.
    let mut h = Harness::active(2, 3, &[usize::MAX]);
    h.s.send_multitransport_response(&rsp).unwrap();
    let p = h.s.poll_transmit().unwrap();
    let McsPdu::SendData {
        channel_id,
        user_data,
        ..
    } = McsPdu::decode(&p[7..]).unwrap()
    else {
        panic!("not a Send Data Request")
    };
    assert_eq!(channel_id, MSG);
    let (header, payload) = h
        .srv
        .ctx
        .as_mut()
        .unwrap()
        .unprotect_expecting(&user_data, EncryptionPolicy::Required)
        .unwrap();
    assert_ne!(header.flags & SEC_TRANSPORT_RSP, 0);
    assert_eq!(payload, rsp.encode());
}

// ---------------------------------------------------------------------------------------------
// Second review round (findings F1 to F8)
// ---------------------------------------------------------------------------------------------

/// Standard Security, every channel joined, the random given and the Client Info sent. The server
/// has seen the Security Exchange only (its keys exist, no packet of it was sent yet, so what it
/// builds next is what the session expects); the clear licensing PDU it would send is returned.
fn awaiting_demand_active() -> (Harness, Vec<u8>) {
    let mut h = awaiting_client_random();
    h.s.provide_client_random(client_random()).unwrap();
    let exchange = h.s.poll_transmit().unwrap();
    assert_eq!(h.srv.on_client(&exchange).len(), 0);
    assert_eq!(h.s.state(), State::AwaitDemandActive);
    let license = indication(
        IO,
        &security_pdu(
            SEC_LICENSE_PKT | SEC_LICENSE_ENCRYPT,
            &hex(LICENSE_DECRYPTED),
        ),
    );
    (h, license)
}

fn redirect_packet() -> ServerRedirectionPacket {
    ServerRedirectionPacket {
        session_id: 7,
        load_balance_info: Some(Secret::new(vec![0x42; 12])),
        ..ServerRedirectionPacket::default()
    }
}

/// F1. The 4.5 dump has the flags 0x0C00 (no `SEC_ENCRYPT`) with a 12-octet header and an
/// encrypted body, and 2.2.8.1.1.2.1 says `SEC_REDIRECTION_PKT` means the PDU is encrypted: the
/// session reads such a PDU as encrypted, with the plain and the salted MAC, at every level that
/// encrypts. Before the fix the session refused it with "PDU must be encrypted".
#[test]
fn f1_standard_redirection_without_sec_encrypt_is_read_as_the_encrypted_form() {
    for (salted, level) in [(false, 2), (true, 2), (true, 3), (false, 1)] {
        let mut h = Harness::new(2, level, &[usize::MAX]);
        h.srv.salted = salted;
        h.pump().unwrap();
        assert_eq!(h.s.state(), State::Active);
        h.take_events();
        // At level Low the server's own `wrap` sends clear; the redirection PDU is encrypted
        // regardless (2.2.8.1.1.2.1), so protect it here with the server's context.
        let packet = redirect_packet();
        let mut wire = h
            .srv
            .ctx
            .as_mut()
            .unwrap()
            .protect(SEC_REDIRECTION_PKT, &packet.encode().unwrap())
            .unwrap();
        let flags = u16::from_le_bytes([wire[0], wire[1]]) & !SEC_ENCRYPT;
        if salted {
            assert_eq!(flags, 0x0C00, "the flags of the 4.5 dump");
        }
        wire[..2].copy_from_slice(&flags.to_le_bytes());
        h.deliver(&[indication(IO, &wire)]).unwrap();
        assert_eq!(
            h.take_events(),
            [Event::Redirect(packet)],
            "salted={salted} level={level}"
        );
        assert_eq!(h.s.state(), State::Active);
    }
}

/// F3. The header flags are not covered by the MAC. ORing `SEC_LICENSE_PKT` or
/// `SEC_REDIRECTION_PKT` into a verified pointer update used to turn it into `GlobalChannelData`
/// (or, for a bare share PDU, nothing at all); now a PDU that does not decode as what its flag
/// says fails the session, while the licensing phase is still open and after it.
#[test]
fn f3_a_flag_ored_into_a_verified_pdu_fails_the_session() {
    let pointer = data_pdu(
        PDUTYPE2_POINTER,
        PointerUpdate::Position(Point { x: 1, y: 2 })
            .encode()
            .unwrap(),
    );
    for flag in [SEC_LICENSE_PKT, SEC_REDIRECTION_PKT] {
        let (mut h, _) = awaiting_demand_active();
        let forged = h.srv.wrap(flag, &pointer);
        assert!(h.s.feed(&indication(IO, &forged)).is_err(), "{flag:#x}");
        assert_eq!(h.s.state(), State::Failed);
        let mut events = Vec::new();
        while let Some(e) = h.s.poll_event() {
            events.push(e);
        }
        assert!(
            !events
                .iter()
                .any(|e| matches!(e, Event::GlobalChannelData(_) | Event::Pointer(_))),
            "{events:?}"
        );

        let mut h = Harness::active(2, 3, &[usize::MAX]);
        let forged = h.srv.wrap(flag, &pointer);
        assert!(h.deliver(&[indication(IO, &forged)]).is_err(), "{flag:#x}");
        assert_eq!(h.s.state(), State::Failed);
    }
    // Both flags on one PDU are ambiguous.
    let (mut h, _) = awaiting_demand_active();
    let both = h.srv.wrap(SEC_LICENSE_PKT | SEC_REDIRECTION_PKT, &pointer);
    assert_eq!(
        h.s.feed(&indication(IO, &both)),
        Err(Error::Invalid("licensing and redirection flags on one PDU"))
    );
    // A genuine licensing PDU and a genuine redirection PDU still pass while the phase is open.
    let (mut h, license) = awaiting_demand_active();
    let redirect = h
        .srv
        .wrap(SEC_REDIRECTION_PKT, &redirect_packet().encode().unwrap());
    h.s.feed(&indication(IO, &redirect)).unwrap();
    h.s.feed(&license).unwrap();
    let mut events = Vec::new();
    while let Some(e) = h.s.poll_event() {
        events.push(e);
    }
    assert!(events.contains(&Event::Redirect(redirect_packet())));
    assert!(events.contains(&Event::LicensingComplete));
    // After `STATUS_VALID_CLIENT` no licensing PDU may follow, not even a well-formed one.
    let again = h.srv.wrap(SEC_LICENSE_PKT, &hex(LICENSE_DECRYPTED));
    assert_eq!(
        h.s.feed(&indication(IO, &again)),
        Err(Error::Invalid("licensing PDU after the licensing phase"))
    );
}

/// F5. A caller error must not cost an encrypted session its RC4 stream: the checks come before
/// `protect`. Zero events, too many events and an over-long payload are refused and the session
/// carries on, the server still verifying every later packet. The limit itself is accepted.
#[test]
fn f5_caller_errors_are_refused_before_the_stream_moves() {
    let mut h = Harness::active(2, 3, &[usize::MAX]);
    let input = [FastPathEvent::Mouse(PointerEvent {
        flags: PTRFLAGS_MOVE,
        x: 5,
        y: 6,
    })];
    assert!(h.s.send_fast_path_input(&[]).is_err());
    assert_eq!(h.s.state(), State::Active);
    let many = vec![input[0]; 256];
    assert!(h.s.send_fast_path_input(&many).is_err());
    assert_eq!(h.s.state(), State::Active);
    assert!(h.s.poll_transmit().is_none(), "nothing was queued");

    // An over-long payload: 12 octets of security header plus the payload may be 16383.
    let limit = 16383 - 12;
    assert_eq!(
        h.s.send_protected(PLAIN_CHANNEL, 0, &vec![1; limit + 1]),
        Err(Error::TooLong("userData"))
    );
    assert_eq!(h.s.state(), State::Active);
    assert!(h.s.poll_transmit().is_none());
    h.s.send_protected(PLAIN_CHANNEL, 0, &vec![2; limit])
        .unwrap();
    h.s.send_fast_path_input(&input).unwrap();
    h.pump().unwrap();
    assert!(h.srv.errors.is_empty(), "{:?}", h.srv.errors);
    assert_eq!(h.s.state(), State::Active);
    let got: Vec<_> = h.srv.got.iter().rev().take(2).collect();
    assert!(matches!(got[0], Got::FastInput { events, .. } if *events == input));
    assert_eq!(
        got[1].channel_message().map(|(c, d)| (c, d.len())),
        Some((PLAIN_CHANNEL, limit))
    );
    // Without encryption the same limit applies (no header with flags 0).
    let mut s = joined_session();
    assert_eq!(
        s.send_protected(PLAIN_CHANNEL, 0, &vec![0; 16384]),
        Err(Error::TooLong("userData"))
    );
    s.send_protected(PLAIN_CHANNEL, 0, &vec![0; 16383]).unwrap();
}

/// F5. A failed session returns nothing more to send and drops its keys, whatever was queued.
#[test]
fn f5_a_failed_session_discards_what_it_queued_and_its_keys() {
    let mut h = Harness::active(2, 3, &[usize::MAX]);
    h.s.send_static_channel(PLAIN_CHANNEL, b"queued before the failure")
        .unwrap();
    let mut forged = h.srv.pointer_slow();
    let last = forged.len() - 1;
    forged[last] ^= 1;
    assert!(h.s.feed(&forged).is_err());
    assert_eq!(h.s.state(), State::Failed);
    assert!(h.s.poll_transmit().is_none(), "queued packets are dropped");
    assert!(!h.s.is_encrypted(), "the security context is dropped");
    assert!(h.s.send_protected(PLAIN_CHANNEL, 0, b"x").is_err());

    // No encryption: the Client Info (the password in the clear) is queued when the channels are
    // joined and goes with the failure.
    let mut s = new_session();
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    assert!(s.feed(&[0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    assert_eq!(s.state(), State::Failed);
    assert!(s.poll_transmit().is_none());
}

/// F6. `Debug` never shows the password: not in the pending Client Info, not in the queued
/// packets (the Client Info in the clear when no encryption is in force), at any state.
#[test]
fn f6_the_password_is_not_in_debug_output_at_any_state() {
    let utf16: Vec<u8> = PASSWORD.encode_utf16().flat_map(u16::to_le_bytes).collect();
    let list = |b: &[u8]| b.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
    let check = |s: &Session, what: &str| {
        for dbg in [format!("{s:?}"), format!("{s:#?}")] {
            assert!(!dbg.contains(PASSWORD), "{what}");
            assert!(!dbg.contains(&list(&utf16[..16])), "{what}: UTF-16 octets");
            assert!(
                !dbg.contains(&list(&PASSWORD.as_bytes()[..8])),
                "{what}: ASCII octets"
            );
        }
    };
    let mut s = new_session();
    check(&s, "new");
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::AwaitDemandActive);
    check(&s, "joined, Client Info queued in the clear");
    let (_, out) = drain(&mut s);
    assert!(
        out.iter()
            .any(|p| p.windows(utf16.len()).any(|w| w == utf16.as_slice())),
        "the clear-path Client Info really was in the queue"
    );
    let h = awaiting_client_random();
    check(&h.s, "awaiting the client random");
    let h = Harness::active(2, 3, &[usize::MAX]);
    check(&h.s, "encrypted and active");
    let mut s = new_session();
    s.feed(&[0xFF, 0xFF, 0xFF, 0xFF]).unwrap_err();
    check(&s, "failed");
    // The session's own redaction marks are still there.
    assert!(format!("{:?}", h.s).contains("redacted"));
}

/// F6. `provide_client_random_wiping` hands the random to the session and zeroes the caller's
/// array, on success and on refusal.
#[test]
fn f6_the_wiping_variant_zeroes_the_callers_random() {
    let mut h = Harness::new(2, 3, &[usize::MAX]);
    let mut random = client_random();
    h.s.provide_client_random_wiping(&mut random).unwrap();
    assert_eq!(random, [0; 32]);
    h.pump().unwrap();
    assert_eq!(h.s.state(), State::Active, "the session got the real value");
    assert_eq!(h.srv.errors.len(), 0);
    let mut again = client_random();
    assert!(h.s.provide_client_random_wiping(&mut again).is_err());
    assert_eq!(again, [0; 32]);
}

/// F7. The reassemblers for channels the server did not grant are capped; granted channels are
/// not counted, and a channel already known keeps working.
#[test]
fn f7_unknown_channel_reassemblers_are_bounded() {
    use rdpkit::session::MAX_UNKNOWN_CHANNELS;
    let chunk = channel::encode_chunks(b"x", 1600).unwrap()[0].clone();
    let mut s = joined_session();
    for i in 0..MAX_UNKNOWN_CHANNELS {
        let id = 2000 + u16::try_from(i).unwrap();
        s.feed(&indication(id, &chunk)).unwrap();
    }
    // The same unknown channel again, and a granted one, are fine.
    s.feed(&indication(2000, &chunk)).unwrap();
    s.feed(&indication(PLAIN_CHANNEL, &chunk)).unwrap();
    assert_eq!(s.state(), State::AwaitDemandActive);
    // One more unknown channel is refused.
    assert_eq!(
        s.feed(&indication(3000, &chunk)),
        Err(Error::TooLong("channels the server did not grant"))
    );
    assert_eq!(s.state(), State::Failed);
}

/// F7. The Standard Security Redirection PDU MUST NOT be sent at encryption level none
/// (2.2.13.2.1): refused, while the Enhanced form still reaches its event. A clear one under
/// encryption is refused too (the forgery test above).
#[test]
fn f7_a_clear_standard_redirection_pdu_is_refused() {
    let mut s = joined_session();
    let wire = security_pdu(SEC_REDIRECTION_PKT, &redirect_packet().encode().unwrap());
    assert_eq!(
        s.feed(&indication(IO, &wire)),
        Err(Error::Invalid(
            "Standard Security Redirection PDU without encryption"
        ))
    );
    let mut s = joined_session();
    s.feed(&indication(IO, &redirection())).unwrap();
    assert!(matches!(drain(&mut s).0.as_slice(), [Event::Redirect(_)]));
}

/// F4. With Standard RDP Security in force the Client Info carries `INFO_FORCE_ENCRYPTED_CS_PDU`
/// (2.2.1.11.1.1); without encryption it does not.
#[test]
fn f4_client_info_forces_encryption_when_it_is_in_force() {
    use rdpkit::info::INFO_FORCE_ENCRYPTED_CS_PDU;
    let h = Harness::active(2, 3, &[usize::MAX]);
    let Got::Info(info) = &h.srv.got[1] else {
        panic!("{:?}", h.srv.got[1])
    };
    assert_ne!(info.flags & INFO_FORCE_ENCRYPTED_CS_PDU, 0);
    // The caller's own flags stay.
    assert_eq!(
        info.flags & !INFO_FORCE_ENCRYPTED_CS_PDU,
        credentials().flags
    );

    let mut s = new_session();
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    let (_, out) = drain(&mut s);
    let info = out
        .iter()
        .find_map(|p| match McsPdu::decode(p.get(7..)?).ok()? {
            McsPdu::SendData { user_data, .. } if user_data.len() > 4 => {
                let flags = u16::from_le_bytes([user_data[0], user_data[1]]);
                (flags & SEC_INFO_PKT != 0).then(|| InfoPacket::decode(&user_data[4..]).unwrap())
            }
            _ => None,
        })
        .expect("a Client Info PDU");
    assert_eq!(info.flags & INFO_FORCE_ENCRYPTED_CS_PDU, 0);
}

/// F4. `require_requested_protocol`: off by default (3.3.5.3.2 states no MUST for the client),
/// when on a selected protocol outside the requested set fails the session; `PROTOCOL_RDP` is
/// always accepted by it (3.2.5.3.2), and a value of several flags is refused.
#[test]
fn f4_require_requested_protocol_checks_the_selection() {
    let run = |requested: Option<u32>, selected: u32, strict: bool| {
        let mut cfg = config();
        cfg.connection_request.neg_req = requested.map(|r| NegReq {
            flags: 0,
            requested_protocols: r,
        });
        let mut s = Session::new(cfg).unwrap();
        s.set_security_policy(SecurityPolicy {
            require_requested_protocol: strict,
            ..SecurityPolicy::default()
        })
        .unwrap();
        let confirm = ConnectionConfirm::with_neg_data(
            0,
            0x1234,
            NegData::Response {
                flags: 0,
                selected_protocol: selected,
            },
        )
        .encode()
        .unwrap();
        let r = s.feed(&confirm);
        (r, s.state())
    };
    let refused = Err(Error::Invalid(
        "server selected a protocol the client did not request",
    ));
    // Requested TLS; the server answers CredSSP.
    assert_eq!(
        run(Some(1), 2, false),
        (Ok(()), State::AwaitSecurityUpgrade)
    );
    assert_eq!(run(Some(1), 2, true), (refused, State::Failed));
    // A requested one passes, so does Standard RDP Security, two flags at once do not.
    assert_eq!(run(Some(3), 2, true), (Ok(()), State::AwaitSecurityUpgrade));
    assert_eq!(run(Some(1), 1, true), (Ok(()), State::AwaitSecurityUpgrade));
    assert_eq!(run(Some(1), 0, true), (Ok(()), State::AwaitConnectResponse));
    assert_eq!(run(Some(3), 3, true), (refused, State::Failed));
    // No negotiation requested (PROTOCOL_RDP only): any other selection is out of the set.
    assert_eq!(run(None, 1, true), (refused, State::Failed));
    assert_eq!(run(None, 1, false), (Ok(()), State::AwaitSecurityUpgrade));
}

/// F2. The salted `EncryptionCount` mode is wired through the session: with the client in
/// `SaltedOnly` and a server in the same mode the sequence completes; against a server in the
/// default mode the first salted packet (the Confirm Active, after the plain Client Info) fails
/// there. The default reproduces the existing behaviour.
#[test]
fn f2_the_session_applies_the_salted_count_mode() {
    use rdpkit::caps::CapabilitySet;
    let salted_config = || {
        let mut caps = default_capabilities(1024, 768);
        for c in &mut caps {
            if let CapabilitySet::General(g) = c {
                g.extra_flags |= 0x0010;
            }
        }
        let mut cfg = config();
        cfg.capabilities = caps;
        cfg
    };
    let run = |client: Option<SaltedCountMode>, server: SaltedCountMode| {
        let mut h = Harness::with_config(salted_config(), 2, 3, &[usize::MAX]);
        if let Some(mode) = client {
            h.s.set_salted_count_mode(mode);
        }
        h.srv.count_mode = server;
        h.pump().unwrap();
        h
    };
    for (client, server) in [
        (None, SaltedCountMode::Cumulative),
        (
            Some(SaltedCountMode::Cumulative),
            SaltedCountMode::Cumulative,
        ),
        (
            Some(SaltedCountMode::SaltedOnly),
            SaltedCountMode::SaltedOnly,
        ),
    ] {
        let h = run(client, server);
        assert!(
            h.srv.errors.is_empty(),
            "{client:?} {server:?}: {:?}",
            h.srv.errors
        );
        assert_eq!(h.s.state(), State::Active, "{client:?} {server:?}");
    }
    let h = run(
        Some(SaltedCountMode::SaltedOnly),
        SaltedCountMode::Cumulative,
    );
    assert!(
        !h.srv.errors.is_empty(),
        "modes differ: the server must refuse"
    );
    assert_eq!(h.s.state(), State::Finalizing);
}

/// FIPS (method 0x10, level 4) on the wire: every encrypted PDU carries the 16-octet FIPS header
/// (length 0x0010, version 1, padlen), the fast-path PDUs carry `fipsInformation`, and a packet
/// the peer altered fails the session rather than being read.
#[test]
fn fips_session_uses_the_fips_header_form_on_every_encrypted_pdu() {
    let mut h = Harness::new(0x10, 4, &[usize::MAX]);
    h.srv.encrypted_license = true;
    h.pump().unwrap();
    assert_eq!(h.s.state(), State::Active);
    assert!(h.srv.errors.is_empty(), "{:?}", h.srv.errors);
    // Client PDUs after the Security Exchange: the Client Info and the share PDUs under the FIPS
    // header (flags, flagsHi, length 0x0010, version 1, padlen, 8 octets of signature).
    let exchange_at = h
        .sent
        .iter()
        .position(|p| {
            matches!(McsPdu::decode(&p[7..]), Ok(McsPdu::SendData { user_data, .. })
                if user_data[0] & 1 == 1)
        })
        .unwrap();
    let mut seen = 0;
    for p in &h.sent[exchange_at + 1..] {
        let Ok(McsPdu::SendData { user_data, .. }) = McsPdu::decode(&p[7..]) else {
            continue;
        };
        assert_eq!(&user_data[4..6], &[0x10, 0], "length 0x0010");
        assert_eq!(user_data[6], 1, "TSFIPS_VERSION1");
        assert!(user_data[7] < 8, "padlen");
        assert_eq!((user_data.len() - 16) % 8, 0, "whole cipher blocks");
        assert_eq!(
            u16::from_le_bytes([user_data[0], user_data[1]]) & SEC_ENCRYPT,
            SEC_ENCRYPT
        );
        seen += 1;
    }
    assert!(seen >= 6, "{seen}");
    let Event::EncryptionEstablished { method, level } = h
        .events
        .iter()
        .find(|e| matches!(e, Event::EncryptionEstablished { .. }))
        .unwrap()
    else {
        panic!()
    };
    assert_eq!((*method, *level), (EncryptionMethod::Fips, 4));

    // Fast-path input carries `fipsInformation` with version 1 and a padlen that makes the events
    // a whole number of blocks; one event is 7 octets, two are 13.
    for n in 1..=3 {
        let input: Vec<FastPathEvent> = (0..n)
            .map(|i| {
                FastPathEvent::Mouse(PointerEvent {
                    flags: PTRFLAGS_MOVE,
                    x: 0x10 + i,
                    y: 0x20,
                })
            })
            .collect();
        h.s.send_fast_path_input(&input).unwrap();
        h.pump().unwrap();
        assert!(h.srv.errors.is_empty(), "{:?}", h.srv.errors);
        let Some(Got::FastInput { events, .. }) = h.srv.got.last() else {
            panic!()
        };
        assert_eq!(*events, input);
    }
    assert_eq!(h.srv.fast_fips.len(), 3);
    assert!(h.srv.fast_fips.iter().all(|(v, p)| *v == 1 && *p < 8));

    // Server fast-path output (FIPS form) and an encrypted slow-path PDU arrive; a corrupted one
    // fails the session.
    let ptr = h.srv.fast_pointer(true);
    let slow = h.srv.pointer_slow();
    h.deliver(&[ptr, slow]).unwrap();
    let position = Event::Pointer(PointerUpdate::Position(Point {
        x: 0x0102,
        y: 0x0304,
    }));
    assert_eq!(
        h.take_events().iter().filter(|e| **e == position).count(),
        2
    );
    let mut bad = h.srv.fast_pointer(true);
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(h.deliver(&[bad]).is_err());
    assert_eq!(h.s.state(), State::Failed);
}

/// The FIPS session refuses what the non-FIPS one does: a replayed server packet, a packet whose
/// encryption flag was stripped, and a server PDU sent in the non-FIPS header form.
#[test]
fn fips_session_rejects_replay_stripped_flag_and_the_wrong_header_form() {
    let fresh = || {
        let mut h = Harness::new(0x10, 4, &[usize::MAX]);
        h.pump().unwrap();
        assert_eq!(h.s.state(), State::Active);
        h
    };
    let ptr = |h: &mut Harness| h.srv.pointer_slow();
    // replay
    let mut h = fresh();
    let p = ptr(&mut h);
    h.deliver(std::slice::from_ref(&p)).unwrap();
    assert!(h.deliver(&[p]).is_err());
    assert_eq!(h.s.state(), State::Failed);
    // stripped SEC_ENCRYPT at an encryption level that requires it
    let mut h = fresh();
    let mut p = ptr(&mut h);
    p[indication(IO, &[]).len()] &= !SEC_ENCRYPT.to_le_bytes()[0];
    assert!(h.deliver(&[p]).is_err());
    assert_eq!(h.s.state(), State::Failed);
    // a 12-octet non-FIPS header is not a FIPS packet
    let mut h = fresh();
    let mut ctx = SecurityContext::new(
        Role::Server,
        EncryptionMethod::Bit128,
        &client_random(),
        &server_random(),
    )
    .unwrap();
    let body = data_pdu(PDUTYPE2_POINTER, vec![0; 8]);
    let wire = ctx.protect(0, &body).unwrap();
    assert!(h.deliver(&[indication(IO, &wire)]).is_err());
    assert_eq!(h.s.state(), State::Failed);
}

// ---- capability profiles -------------------------------------------------------------------------

/// The Confirm Active capability lists a session sends for `caps`, after the assembled server
/// stream ran it to `Active`.
fn confirmed_capabilities(
    caps: Vec<rdpkit::caps::CapabilitySet>,
) -> Vec<Vec<rdpkit::caps::CapabilitySet>> {
    let mut s = Session::new(Config {
        capabilities: caps,
        ..config()
    })
    .unwrap();
    s.set_client_info(credentials()).unwrap();
    s.feed(&server_packets().concat()).unwrap();
    assert_eq!(s.state(), State::Active);
    drain(&mut s)
        .1
        .iter()
        .filter_map(|p| {
            let McsPdu::SendData { user_data, .. } = McsPdu::decode(p.get(7..)?).ok()? else {
                return None;
            };
            match SharePdu::decode(&user_data).ok()? {
                SharePdu::ConfirmActive(c) => Some(c.capabilities),
                _ => None,
            }
        })
        .collect()
}

/// The sets of `list` that `default_capabilities` does not contain, encoded and in hex: what the
/// profile added or changed.
fn delta_hex(list: &[rdpkit::caps::CapabilitySet]) -> String {
    let base = default_capabilities(1024, 768);
    let mut octets = Vec::new();
    for set in list.iter().filter(|s| !base.contains(s)) {
        set.encode(&mut octets).unwrap();
    }
    spaced(&octets)
}

/// The set of `type` in `list`, encoded.
fn encoded_set(list: &[rdpkit::caps::CapabilitySet], cap_type: u16) -> Vec<u8> {
    let set = list.iter().find(|s| s.cap_type() == cap_type).unwrap();
    let mut b = Vec::new();
    set.encode(&mut b).unwrap();
    b
}

fn spaced(b: &[u8]) -> String {
    b.iter()
        .map(|o| format!("{o:02x}"))
        .collect::<Vec<_>>()
        .join(" ")
}

const NSCODEC_ENTRY: &str = "b9 1b 8d ca 0f 00 4f 15 58 9f ae 2d 1a 87 e2 d6 01 03 00 00 00 01";
const RFX_ENTRY_HEAD: &str = "12 2f 77 76 72 bd 63 44 af b3 b7 3c 9c 6f 78 86 03 31 00";
/// MS-RDPRFX 4.2.1, the 49 octets of the client capability container.
const RFX_CONTAINER: &str = "31 00 00 00 01 00 00 00 25 00 00 00 c0 cb 08 00 00 00 01 00 c1 cb 1d 00 00 00 \
     01 c0 cf 02 00 08 00 00 01 40 00 00 01 01 01 00 01 40 00 00 01 01 04";
const SURFACE_SET: &str = "1c 00 0c 00 12 00 00 00 00 00 00 00";

#[test]
fn bitmap_only_is_default_capabilities_and_every_profile_survives_the_session() {
    let sets_of = |p: &CapabilityProfile| p.build(1024, 768).unwrap();
    assert_eq!(
        sets_of(&CapabilityProfile::bitmap_only()),
        default_capabilities(1024, 768)
    );
    assert_eq!(delta_hex(&default_capabilities(1024, 768)), "");

    let orders = rdpkit::caps::Order::supporting(&[
        rdpkit::orders::neg_index::PATBLT,
        rdpkit::orders::neg_index::SCRBLT,
        rdpkit::orders::neg_index::MEMBLT,
    ]);
    let profiles = [
        CapabilityProfile::bitmap_only(),
        CapabilityProfile::bitmap_only().with_fast_path_input(false),
        CapabilityProfile::bitmap_only().with_fast_path_output(false),
        CapabilityProfile::bitmap_only().with_surface_commands(),
        CapabilityProfile::bitmap_only().with_stream_surface_bits(),
        CapabilityProfile::bitmap_only().with_bitmap_codecs(CodecSelection::nscodec_and_remotefx()),
        CapabilityProfile::bitmap_only().with_virtual_channel_chunk(1600),
        CapabilityProfile::bitmap_only().with_large_pointer(LargePointerSize::Up96),
        CapabilityProfile::bitmap_only().with_large_pointer(LargePointerSize::Up384),
        CapabilityProfile::bitmap_only().with_orders(orders),
        CapabilityProfile::bitmap_only()
            .with_stream_surface_bits()
            .with_bitmap_codecs(CodecSelection::nscodec_and_remotefx())
            .with_virtual_channel_chunk(16256)
            .with_large_pointer(LargePointerSize::Up384)
            .with_orders(orders),
    ];
    for profile in &profiles {
        let sets = sets_of(profile);
        // The list encodes and decodes to itself.
        let wire = rdpkit::caps::encode_list(&sets).unwrap();
        assert_eq!(
            rdpkit::caps::decode_list(&wire).unwrap(),
            sets,
            "{profile:?}"
        );
        // The session sends it unchanged, in both the activation and the reactivation of the
        // assembled stream, and the stream still reaches Active.
        let confirms = confirmed_capabilities(sets.clone());
        assert_eq!(confirms.len(), 2, "{profile:?}");
        for c in &confirms {
            assert_eq!(*c, sets, "{profile:?}");
        }
    }
}

#[test]
fn profile_capability_bytes_are_pinned() {
    let build = |p: CapabilityProfile| p.build(1024, 768).unwrap();

    // Surface commands: 2.2.7.2.9, SETSURFACEBITS 0x02 | FRAMEMARKER 0x10, reserved zero.
    let surface = build(CapabilityProfile::bitmap_only().with_surface_commands());
    assert_eq!(delta_hex(&surface), SURFACE_SET);
    // Stream Surface Bits adds 0x40.
    let stream = build(CapabilityProfile::bitmap_only().with_stream_surface_bits());
    assert_eq!(delta_hex(&stream), "1c 00 0c 00 52 00 00 00 00 00 00 00");

    // Bitmap codecs: implies surface commands; NSCodec first with codecID 1 and the three octets
    // of MS-RDPNSC 2.2.1 (derived); RemoteFX with the 4.2.1 container; the GUIDs are the page's
    // values with the first three components little-endian.
    let codecs = build(
        CapabilityProfile::bitmap_only().with_bitmap_codecs(CodecSelection::nscodec_and_remotefx()),
    );
    let rfx_entry = format!("{RFX_ENTRY_HEAD} {RFX_CONTAINER}");
    let entries = format!("02 {NSCODEC_ENTRY} {rfx_entry}");
    let body_len = 4 + entries.split_whitespace().count();
    assert_eq!(
        delta_hex(&codecs),
        format!("{SURFACE_SET} 1d 00 {body_len:02x} 00 {entries}")
    );
    // Only NSCodec, only RemoteFX.
    let only_ns = build(
        CapabilityProfile::bitmap_only().with_bitmap_codecs(CodecSelection {
            nscodec: Some(rdpkit::caps::NsCodecProperties {
                allow_dynamic_fidelity: true,
                allow_subsampling: true,
                color_loss_level: 3,
            }),
            remotefx: None,
        }),
    );
    assert_eq!(
        delta_hex(&only_ns),
        format!(
            "{SURFACE_SET} 1d 00 1b 00 01 b9 1b 8d ca 0f 00 4f 15 58 9f ae 2d 1a 87 e2 d6 01 03 00 01 01 03"
        )
    );
    // No codec chosen: no Bitmap Codecs set (surface commands remain).
    let none = build(
        CapabilityProfile::bitmap_only().with_bitmap_codecs(CodecSelection {
            nscodec: None,
            remotefx: None,
        }),
    );
    assert_eq!(delta_hex(&none), SURFACE_SET);

    // Large pointer: Multifragment Update (2.2.7.2.6) with the least MaxRequestSize 2.2.7.2.7
    // allows (38,055 and 608,299), then the Large Pointer set (flags are 2 octets).
    assert_eq!(
        delta_hex(&build(
            CapabilityProfile::bitmap_only().with_large_pointer(LargePointerSize::Up96)
        )),
        "1a 00 08 00 a7 94 00 00 1b 00 06 00 01 00"
    );
    assert_eq!(
        delta_hex(&build(
            CapabilityProfile::bitmap_only().with_large_pointer(LargePointerSize::Up384)
        )),
        "1a 00 08 00 2b 48 09 00 1b 00 06 00 03 00"
    );

    // Virtual Channel with VCChunkSize (2.2.7.1.10): flags 0, then the size.
    assert_eq!(
        delta_hex(&build(
            CapabilityProfile::bitmap_only().with_virtual_channel_chunk(1600)
        )),
        "14 00 0c 00 00 00 00 00 40 06 00 00"
    );

    // Fast-path input and output toggle one bit each.
    let no_input = build(CapabilityProfile::bitmap_only().with_fast_path_input(false));
    assert_eq!(encoded_set(&no_input, 0x000d)[4..6], [0x15, 0x00]);
    assert_eq!(
        encoded_set(&build(CapabilityProfile::bitmap_only()), 0x000d)[4..6],
        [0x35, 0x00]
    );
    let no_output = build(CapabilityProfile::bitmap_only().with_fast_path_output(false));
    assert_eq!(encoded_set(&no_output, 0x0001)[14..16], [0x0c, 0x04]);
    assert_eq!(
        encoded_set(&build(CapabilityProfile::bitmap_only()), 0x0001)[14..16],
        [0x0d, 0x04]
    );

    // Orders: the Order set the caller gave, a Revision 2 cache with the 4.1.13 cell sizes but
    // not persistent, and the 4.1.13 Glyph Cache set verbatim.
    let orders = rdpkit::caps::Order::supporting(&[rdpkit::orders::neg_index::MEMBLT]);
    let with_orders = build(CapabilityProfile::bitmap_only().with_orders(orders));
    assert_eq!(
        spaced(&encoded_set(&with_orders, 0x0013)),
        "13 00 28 00 02 00 00 03 78 00 00 00 78 00 00 00 fb 09 00 00 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00"
    );
    assert_eq!(
        spaced(&encoded_set(&with_orders, 0x0010)),
        "10 00 34 00 fe 00 04 00 fe 00 04 00 fe 00 08 00 fe 00 08 00 fe 00 10 00 fe 00 20 00 fe 00 40 00 \
         fe 00 80 00 fe 00 00 01 40 00 00 08 00 01 00 01 03 00 00 00"
    );
    let order_bytes = encoded_set(&with_orders, 0x0003);
    assert_eq!(order_bytes.len(), 88);
    // orderSupport starts after 4 + 16 octets of header, terminal descriptor, pad, granularity, pad,
    // level, fonts and flags; index 3 is MemBlt.
    let support = &order_bytes[36..][..32];
    assert_eq!(support[rdpkit::orders::neg_index::MEMBLT as usize], 1);
    assert_eq!(support.iter().map(|b| u32::from(*b)).sum::<u32>(), 1);
    let CapabilitySet::Order(back) = with_orders.iter().find(|s| s.cap_type() == 0x0003).unwrap()
    else {
        unreachable!()
    };
    let support = rdpkit::orders::OrderSupport::from_caps(back);
    assert_eq!(
        support.primary_type_allowed(rdpkit::orders::primary_type::MEMBLT),
        Some(true),
        "MemBlt"
    );
    assert_eq!(support.primary_type_allowed(0x00), Some(false), "DstBlt");
}

#[test]
fn profile_options_are_validated_before_anything_is_sent() {
    let p = CapabilityProfile::bitmap_only;
    // 2.2.7.2.9: surface commands need FASTPATH_OUTPUT_SUPPORTED.
    assert!(
        p().with_fast_path_output(false)
            .with_surface_commands()
            .build(1, 1)
            .is_err()
    );
    assert!(
        p().with_fast_path_output(false)
            .with_bitmap_codecs(CodecSelection::nscodec_and_remotefx())
            .build(1, 1)
            .is_err()
    );
    // 2.2.7.1.10: VCChunkSize is 1600 to 16256.
    for size in [0, 1599, 16257, u32::MAX] {
        assert!(
            p().with_virtual_channel_chunk(size).build(1, 1).is_err(),
            "{size}"
        );
    }
    for size in [1600, 16256] {
        assert!(
            p().with_virtual_channel_chunk(size).build(1, 1).is_ok(),
            "{size}"
        );
    }
    // MS-RDPNSC 2.2.1: colorLossLevel is 1 to 7.
    let bad_level = CodecSelection {
        nscodec: Some(rdpkit::caps::NsCodecProperties {
            allow_dynamic_fidelity: false,
            allow_subsampling: false,
            color_loss_level: 8,
        }),
        remotefx: None,
    };
    assert!(p().with_bitmap_codecs(bad_level).build(1, 1).is_err());
    // The desktop size reaches the Bitmap set.
    let sets = p().build(1920, 1080).unwrap();
    assert!(sets.iter().any(|s| matches!(
        s,
        CapabilitySet::Bitmap(b) if (b.desktop_width, b.desktop_height) == (1920, 1080)
    )));
}

// ---------------------------------------------------------------------------------------------
// X.509 server certificate chains (MS-RDPBCGR 2.2.1.4.3.1, 5.3.3.2, MS-RDPELE 2.2.1.4.2)
// ---------------------------------------------------------------------------------------------
//
// The public certificates below were generated for tests/x509.rs (Python `cryptography`, 1024-bit
// RSA keys, SHA-256; the 3072-bit pair for the unsupported-key case). Their private keys are not
// in the repository, so the test server cannot decrypt the Security Exchange: the tests compare
// the client's PDU with the RSA encryption they compute themselves under the leaf's public key.

use rdpkit::session::X509Trust;
use rdpkit::x509::{Certificate, ChainError};

const X509_ROOT: &str = concat!(
    "308201ee30820157a003020102020203e9300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c095465737420526f",
    "6f7430819f300d06092a864886f70d010101050003818d0030818902818100b8636525a703e2d86d917c456449e5c3a70936",
    "0c46eb96ed2899d78acfdcd009ccae9d76fff3edfde27d8e47be2750c9121c64a83b2d8433dbecbbb8b13ada19be5d35aa2e",
    "4103a0228d6c98cd52df65cb1239d510374249174203574272298bbfc41480661c264f346d79365b346e161870cbac62b691",
    "5b7010e5f516eb03030203010001a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff0404030201",
    "06300d06092a864886f70d01010b050003818100a4e67fbae7f02fb475f6693266ec8910b9502a0b7923f9593aef13021206",
    "a4e26c7887f0016ec991d34d68b5c6cbff1df4c8da651404e603890d75637e42e085fa71b237b9ac0fa5392ca5eca115a06f",
    "ecc8305ab64651e2d7fd107ea0b61137eabf8dcd76a982a24dae4f8967b5fd0a7c5fef860cce0eb6075b4033201a79ac"
);

const X509_INTER: &str = concat!(
    "308201f930820162a003020102020203ea300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3331303130",
    "313030303030305a303231143012060355040a0c0b7264706b69742074657374311a301806035504030c115465737420496e",
    "7465726d65646961746530819f300d06092a864886f70d010101050003818d0030818902818100dc42e5f3cf0c15d66384b6",
    "d72155b6cc09f75df67469b80d1bf960e227942b55dedd2538cc273bc84afc35d90b1203949d1d4b52d559a49bb284a63114",
    "a4e2978e683e55ca648df0350549e5fc1f21deafd6b2866428cf82928e7adac3c0e6825d245c52604cd10e32d3557a8fd02a",
    "776b5d9cf66bf12c7d140e64237ae0748b0203010001a326302430120603551d130101ff040830060101ff020101300e0603",
    "551d0f0101ff040403020106300d06092a864886f70d01010b0500038181004ee322a29f916d8b7bee24ba6292d2b7fbae8e",
    "49107f08da8235cba7e95a4b2be0c0cf91c9eda298d313064ba6012948d84950aedb0147d7febae37852dfc78c429e064896",
    "3863ca54dd0f3d19ba29b98093c13a9de9d45ed3fa5ca5b669a21d140d39fa377fbdfac31648596120b92897bceb34d40a43",
    "aba4d7216e69d29870"
);

const X509_LEAF: &str = concat!(
    "308202323082019ba003020102020203eb300d06092a864886f70d01010b0500303231143012060355040a0c0b7264706b69",
    "742074657374311a301806035504030c115465737420496e7465726d656469617465301e170d323630363031303030303030",
    "5a170d3237303630313030303030305a303131143012060355040a0c0b7264706b697420746573743119301706035504030c",
    "107264702e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100c9637b6e",
    "42dbdc933d85b49ab79d96b740835459115b1559867983da2bd3ee012d36a4e6dcfb7e98c4c3e3d2ac80d52d1c8b799d9b15",
    "dbebc8d3716dde506ab4a85cc3312848b8769a79f0c854171ff7c3f32e00ba4a2e2c4af4205d5c739c21be0b0701fa410448",
    "c4b7efeaed577a54343a6cb94a301f61f0421564c85d18310203010001a3583056300c0603551d130101ff04023000300e06",
    "03551d0f0101ff0404030205a030130603551d25040c300a06082b0601050507030130210603551d11041a30188210726470",
    "2e6578616d706c652e746573748704c0000207300d06092a864886f70d01010b05000381810096410fdcf600ad0eacafffc5",
    "59dbc2b01144f005e82cd5c08772a981274f4c6cf749c1d58aad25ed97be3a75ac2050435a7dd94259468826067e67705a69",
    "8e1a0e87d04cd971b2344595420b2c67946997b8686e0cd43667e8e06afcc46d451b7690f28c5c41c5e2f35c224ab276b726",
    "e41d044f7946eb2c55e93c2b10574c2d"
);

const X509_ROGUE_ROOT: &str = concat!(
    "308201ee30820157a003020102020203f0300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c095465737420526f6f74301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c095465737420526f",
    "6f7430819f300d06092a864886f70d010101050003818d0030818902818100adbe897c18af8eb7e30eb7d91299bf6484d4d7",
    "922debcf8e51337160fcebfcb7d4ec0c4a75e003c647ef066607c528c0f2bc0e21790819b91cd3c8f8b0fe15b4d10362743f",
    "f252e187a181c29c28a3f8b95fa53e97debfdb6836af469d581a52d8425ec87b54285bc47850e47955a944672f192371bd3d",
    "8be54a6880f875d8610203010001a3233021300f0603551d130101ff040530030101ff300e0603551d0f0101ff0404030201",
    "06300d06092a864886f70d01010b050003818100742d54232879ce26da04e2fd6ec6a1ef939833f6c6f37e3e4a1432bc4f8d",
    "b983caf19c45772dd931044485d36feb71543d162e9b1878efb3c95093b1563261c399481e92c0f67b6ab49145e34b319e3b",
    "561dac07bda944d69f063f32f2c9f730e60a0e436cda3989cc98460c3247714df00c195581ae8b4daa3b64cfa520f76e"
);

const X509_ROOT3072: &str = concat!(
    "308203f33082025ba003020102020203f5300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c09526f6f742033303732301e170d3236303130313030303030305a170d3336303130",
    "313030303030305a302a31143012060355040a0c0b7264706b697420746573743112301006035504030c09526f6f74203330",
    "3732308201a2300d06092a864886f70d01010105000382018f003082018a0282018100d0c1dcfd658569e006ccf0777fda95",
    "a0683cf052311d851d64d6eaa9326b339f2068f6540e88e7f35c51adbf8db415140ca44532c727d70c831ac4b5dacb392fee",
    "7f1ad34c2f3c2316b35134075af5a5aba008045782cd9b6a113c7e50da3bc8a140a319c058a48468c6289d8e51e44c1be4d1",
    "58ba41b8bd8ee40cac16c324262729774604ef8a8edc2975599cd5b174228f42b3b980a6f94baedfd15abf3c44efd6fe2f12",
    "16bdd034d93370277fec24f128c73f5c77f662e1b72ec1ac40a14cfe40e7104c23c38e2e295af741df867f281034555017a3",
    "9899c16f9b235e5d7d7ff0f2808e95e00c1e3f9c4c937ef33a9cc7f32022b23f0057771aba38246393fba2d685c133584aec",
    "8cad4f3102843b82c71556d00c619916b64877179780b193d0edcd59a326ef75280488a3d6a34a380115ab5dc2b32a111f5f",
    "a5d7441b706d4cc463c2002f57ad73e152bf45e6ad153d86771de574aeee00ed73d9f3e31c5fb2882188b995590a4b2ec829",
    "0f308c8896576a336277b8516653d3cba0b7c50203010001a3233021300f0603551d130101ff040530030101ff300e060355",
    "1d0f0101ff040403020106300d06092a864886f70d01010b0500038201810070f5dbd604ae4b3c91587a19190f91e0b8450d",
    "4fb1f804d65afce72c271a097111f1887b774687e72fc2343e253cc17422d99c5f58decbf8e838a60c2cd43279758cef398e",
    "ff4d40a2f6338735fc1287abdf5ec77156628c654a4ae7503b5d80693d735273a8bf3a2eba078d6e371421b78f9a68d43617",
    "e0502b65a23ebe68b4d5b66cc6b5b8497e2042a16fd022a416fb73889716a565874e0bc980f847ae679e2e23c84d71c836ab",
    "99a4289b28dd5815f1edffa47ed53f07d520e40f03ec3032af9a9bf6feaa3758b60f5daa78e6e7622c897d2b44b5cd928556",
    "37827bf8628d8c118c78f528eecc08ef47494d4d2e07d9023a45ae2818af6db21ce09b9c544c5a6a5190e4c1af0874bdcbd6",
    "462286381997daa34c7ac56a86281676c6274dd6df8b098d4d3b8d74056fa6fe6b33268229e4189aedd7a93c22d4e4adf8b1",
    "d658c672f625a99e8a9e2589fce39180c232305f02c56881c54bca8b182a71fb2411e0cdb1880970f0d030adbbce5e98db47",
    "415ef717830bcb90e7aeedab03d8b3"
);

const X509_LEAF_UNDER_3072: &str = concat!(
    "308203233082018ba003020102020203f6300d06092a864886f70d01010b0500302a31143012060355040a0c0b7264706b69",
    "7420746573743112301006035504030c09526f6f742033303732301e170d3236303630313030303030305a170d3237303630",
    "313030303030305a303731143012060355040a0c0b7264706b69742074657374311f301d06035504030c16756e6465723330",
    "37322e6578616d706c652e7465737430819f300d06092a864886f70d010101050003818d0030818902818100bb8c91003450",
    "198ced96b850f17a5c0f787ea3fa83a58df1a68c2cd750b8ef58a05ca57395ed84181d53c8fcb7c5f54284c6c6f21cd2fadf",
    "bbef695b568a446669acce410586e6a78b0069a072751926f0a177baa2ad9a981c5e3fed26f3090bf71fe9d83deb4f501b8e",
    "e0e0763ae2532d27c807750bef018dca7b638be583270203010001a34a3048300e0603551d0f0101ff0404030205a0301306",
    "03551d25040c300a06082b0601050507030130210603551d11041a301882107264702e6578616d706c652e746573748704c0",
    "000207300d06092a864886f70d01010b0500038201810007237dda14a0698d508873aa7e00086004d23588bf251b8d892125",
    "31cf82383884996e837e1fe19155a74b9270824829f364871baece8cd52159fa5e6fa85412917cf8db9ed1dcf14b99a8a671",
    "06a307cabd6c2e46494d9b46379547e19b583de2496f43a5d50fb3fbcc2c526772362419ae7acbd7bf5ed0a882ee783610c5",
    "78ad73b565dba287a25b6a7713d504713a805d5e45c14866e938fa65c42b8ea87bc02e829d4337d0b25197268ee55350657a",
    "d98c132341f084754e86f7105a16076d7b04e1096988140098f45341220f9b9eb3728ae999f4d2235bec4b57573621337324",
    "d74687c044226b2069026d1cea90e1855b9780b22d4ba22f4ce3ab5fb6e6567683a50d952423b6e7b40ed0587aaa02aa7363",
    "546c2c74d319c95544a6d82f132a2b61bf296b399220227c2c291bfd4c57fb33d1bc5a114d7dff92c9e4c4c2f864dd7270a6",
    "e3e68e0ceefa97ee5c415ba60f0ea82750c7cd56061e6ddf6a4bfa0ea193c67c2309dd3d819e4cddca004a0526bb63713e3d",
    "92e96e587d132e"
);

/// 2026-12-02T00:00:00Z, inside the validity of the chain above.
const X509_NOW: u64 = 1_796_169_600;
/// 2027-07-01, after the leaf expired.
const X509_AFTER: u64 = 1_814_400_000;
/// 2026-03-01, before the leaf started.
const X509_BEFORE: u64 = 1_772_323_200;

/// A `SERVER_CERTIFICATE` of version 2 (2.2.1.4.3.1, MS-RDPELE 2.2.1.4.2): `dwVersion`, the blob
/// count, `cbCert` + certificate for each, then `8 + 4n` octets of padding.
fn x509_wire(certs: &[Vec<u8>]) -> Vec<u8> {
    let mut v = 2u32.to_le_bytes().to_vec();
    v.extend_from_slice(&u32::try_from(certs.len()).unwrap().to_le_bytes());
    for c in certs {
        v.extend_from_slice(&u32::try_from(c.len()).unwrap().to_le_bytes());
        v.extend_from_slice(c);
    }
    v.resize(v.len() + 8 + 4 * certs.len(), 0);
    v
}

fn x509_chain(certs: &[&str]) -> Vec<u8> {
    x509_wire(&certs.iter().map(|c| hex(c)).collect::<Vec<_>>())
}

fn x509_anchors(anchors: &[&str], now_unix: u64) -> X509Trust {
    X509Trust::Anchors {
        anchors: anchors.iter().map(|a| hex(a)).collect(),
        now_unix,
    }
}

/// What a run against the X.509 test server produced.
struct X509Run {
    s: Session,
    result: Result<(), Error>,
    /// `encryptedClientRandom` of the client's Security Exchange PDU, if it got that far.
    exchange: Option<Vec<u8>>,
    events: Vec<Event>,
}

/// Drive a session with the standard test server up to the client's Security Exchange PDU, whose
/// certificate is `wire`. The server cannot decrypt that PDU (the leaf's private key is not held),
/// so the run stops when it appears and hands the PDU back.
fn drive_x509(trust: Option<X509Trust>, wire: Vec<u8>) -> X509Run {
    let mut s = Session::new(config()).unwrap();
    s.set_client_info(credentials()).unwrap();
    if let Some(t) = trust {
        s.set_x509_trust(t).unwrap();
    }
    s.provide_client_random(client_random()).unwrap();
    let mut srv = Srv::new(2, 3);
    srv.cert = wire;
    let mut pending: Vec<Vec<u8>> = Vec::new();
    let mut exchange = None;
    let mut result = Ok(());
    'run: loop {
        while let Some(p) = s.poll_transmit() {
            if p[0].trailing_zeros() < 2 && p[5] != 0xE0 && p[7] != 0x7f {
                if let Ok(McsPdu::SendData {
                    channel_id,
                    user_data,
                    ..
                }) = McsPdu::decode(&p[7..])
                {
                    let flags = u16::from_le_bytes([user_data[0], user_data[1]]);
                    if channel_id == IO && flags & SEC_EXCHANGE_PKT != 0 {
                        exchange = Some(
                            SecurityExchange::decode(&user_data)
                                .unwrap()
                                .encrypted_client_random,
                        );
                        break 'run;
                    }
                }
            }
            pending.extend(srv.on_client(&p));
        }
        if pending.is_empty() {
            break;
        }
        let bytes: Vec<u8> = pending.drain(..).flatten().collect();
        if let Err(e) = s.feed(&bytes) {
            result = Err(e);
            break;
        }
    }
    let mut events = Vec::new();
    while let Some(e) = s.poll_event() {
        events.push(e);
    }
    X509Run {
        s,
        result,
        exchange,
        events,
    }
}

fn x509_leaf_key() -> rdpkit::security::RsaPublicKey {
    let der = hex(X509_LEAF);
    Certificate::parse(&der).unwrap().public_key().unwrap()
}

/// A chain that validates against the caller's anchor and time: the session accepts it, reports
/// the subject, and the Security Exchange is the RSA encryption of the client random under the
/// leaf's public key (5.3.4.1).
#[test]
fn x509_chain_validated_against_anchors_keys_the_security_exchange() {
    let key = x509_leaf_key();
    let expected = key.public_op(&client_random()).unwrap();
    assert_eq!(expected.len(), 128);
    // Root first (the order of 5.3.3.2), and again without the root: the anchor supplies it.
    for chain in [
        vec![X509_ROOT, X509_INTER, X509_LEAF],
        vec![X509_INTER, X509_LEAF],
    ] {
        let r = drive_x509(
            Some(x509_anchors(&[X509_ROOT], X509_NOW)),
            x509_chain(&chain),
        );
        assert_eq!(r.result, Ok(()), "{chain:?}");
        assert_eq!(r.exchange.as_deref(), Some(expected.as_slice()));
        assert_eq!(r.s.x509_failure(), None);
        assert!(r.events.contains(&Event::ServerCertificate {
            summary: "O=rdpkit test, CN=rdp.example.test".into()
        }));
        // The session queued the exchange and derived its keys; the subject came first.
        let pos = |f: fn(&Event) -> bool| r.events.iter().position(f).unwrap();
        assert!(
            pos(|e| matches!(e, Event::ServerCertificate { .. }))
                < pos(|e| matches!(e, Event::EncryptionEstablished { .. }))
        );
    }
}

/// `AcceptUnverified` uses the key without any check (documented as unsafe): a chain under a
/// rogue root that `Anchors` refuses is accepted, and the key is still the leaf's.
#[test]
fn x509_accept_unverified_skips_validation_and_anchors_does_not() {
    let rogue = [X509_ROGUE_ROOT, X509_INTER, X509_LEAF];
    let r = drive_x509(Some(X509Trust::AcceptUnverified), x509_chain(&rogue));
    assert_eq!(r.result, Ok(()));
    assert_eq!(
        r.exchange.as_deref(),
        Some(
            x509_leaf_key()
                .public_op(&client_random())
                .unwrap()
                .as_slice()
        )
    );
    assert!(
        r.events
            .iter()
            .any(|e| matches!(e, Event::ServerCertificate { .. }))
    );
    // The same chain against the real root: the intermediate's signature does not verify.
    let r = drive_x509(
        Some(x509_anchors(&[X509_ROOT], X509_NOW)),
        x509_chain(&rogue),
    );
    assert_eq!(
        r.result,
        Err(Error::Invalid("X.509 certificate chain signature"))
    );
    assert!(matches!(
        r.s.x509_failure(),
        Some(ChainError::BadSignature { .. })
    ));
    assert_eq!(r.s.state(), State::Failed);
    assert!(r.exchange.is_none());
}

/// Refused by default, and every validation failure is a static, content-free error with the
/// detail behind `x509_failure`.
#[test]
fn x509_refusals_and_validation_failures_are_typed_and_carry_no_content() {
    let good = [X509_ROOT, X509_INTER, X509_LEAF];
    // Default: refused, whatever the chain.
    let r = drive_x509(None, x509_chain(&good));
    assert_eq!(
        r.result,
        Err(Error::Unsupported(
            "X.509 certificate chain (refused: no X509Trust set)"
        ))
    );
    assert_eq!(r.s.state(), State::Failed);
    assert!(r.exchange.is_none());
    let explicit = drive_x509(Some(X509Trust::Refuse), x509_chain(&good));
    assert_eq!(explicit.result, r.result);

    // (trust, chain, error, detail)
    let mut tampered = hex(X509_LEAF);
    *tampered.last_mut().unwrap() ^= 1; // the signatureValue's last octet
    let cases: Vec<(X509Trust, Vec<u8>, Error, ChainError)> = vec![
        (
            x509_anchors(&[], X509_NOW),
            x509_chain(&good),
            Error::Invalid("X.509 certificate chain: no trusted anchor"),
            ChainError::UntrustedRoot,
        ),
        (
            x509_anchors(&[X509_ROGUE_ROOT], X509_NOW),
            x509_chain(&good),
            Error::Invalid("X.509 certificate chain signature"),
            ChainError::BadSignature { index: 1 },
        ),
        (
            x509_anchors(&[X509_ROOT], X509_AFTER),
            x509_chain(&good),
            Error::Invalid("X.509 certificate expired"),
            ChainError::Expired { index: 2 },
        ),
        (
            x509_anchors(&[X509_ROOT], X509_BEFORE),
            x509_chain(&good),
            Error::Invalid("X.509 certificate not yet valid"),
            ChainError::NotYetValid { index: 2 },
        ),
        (
            x509_anchors(&[X509_ROOT], X509_NOW),
            x509_wire(&[hex(X509_ROOT), hex(X509_INTER), tampered]),
            Error::Invalid("X.509 certificate chain signature"),
            ChainError::BadSignature { index: 2 },
        ),
        // 2048 bits is the limit of `RsaPublicKey`: a 3072-bit issuer is an unsupported key,
        // not a bad signature.
        (
            x509_anchors(&[X509_ROOT3072], X509_NOW),
            x509_chain(&[X509_ROOT3072, X509_LEAF_UNDER_3072]),
            Error::Unsupported("RSA key above 2048 bits in the X.509 certificate chain"),
            ChainError::UnsupportedKey { index: 0 },
        ),
    ];
    for (i, (trust, wire, error, detail)) in cases.into_iter().enumerate() {
        let r = drive_x509(Some(trust), wire);
        assert_eq!(r.result, Err(error), "case {i}");
        assert_eq!(r.s.x509_failure(), Some(detail), "case {i}");
        assert_eq!(r.s.state(), State::Failed, "case {i}");
        assert!(r.exchange.is_none(), "case {i}");
        assert!(
            !r.events
                .iter()
                .any(|e| matches!(e, Event::ServerCertificate { .. })),
            "case {i}"
        );
        // The message is a fixed string: no octet of any certificate is in it.
        let text = format!("{error} {r:?}", r = r.s);
        assert!(!text.contains("rdp.example.test"), "case {i}");
    }

    // A server key above 2048 bits is unsupported even when nothing is validated.
    let r = drive_x509(
        Some(X509Trust::AcceptUnverified),
        x509_chain(&[X509_LEAF, X509_ROOT3072]),
    );
    assert!(
        matches!(r.result, Err(Error::Unsupported(_))),
        "{:?}",
        r.result
    );
    assert_eq!(r.s.state(), State::Failed);

    // A validation time that does not fit a signed 64-bit count is refused, not wrapped.
    let r = drive_x509(
        Some(x509_anchors(&[X509_ROOT], u64::MAX)),
        x509_chain(&good),
    );
    assert_eq!(
        r.result,
        Err(Error::Invalid("X.509 validation time out of range"))
    );
    // A container that does not parse is an error under both accepting policies.
    let wire = x509_chain(&good);
    for trust in [
        X509Trust::AcceptUnverified,
        x509_anchors(&[X509_ROOT], X509_NOW),
    ] {
        for n in [4usize, 8, 40, wire.len() / 2] {
            let r = drive_x509(Some(trust.clone()), wire[..n].to_vec());
            assert!(r.result.is_err(), "{n} octets");
            assert_eq!(r.s.state(), State::Failed);
        }
    }
}

/// The trust setting is taken before the negotiation, like the security policy, and the
/// proprietary certificate path is unchanged by it.
#[test]
fn x509_trust_is_set_before_the_negotiation_and_leaves_the_proprietary_form_alone() {
    let mut s = joined_session();
    assert_eq!(
        s.set_x509_trust(X509Trust::AcceptUnverified),
        Err(Error::Invalid("X.509 trust set after the negotiation"))
    );
    let mut s = Session::new(config()).unwrap();
    s.set_x509_trust(X509Trust::AcceptUnverified).unwrap();
    s.feed(&CONNECTION_CONFIRM).unwrap();
    s.feed(&std_response(2, 3, &certificate(false), None))
        .unwrap();
    assert_eq!(s.state(), State::AwaitAttachUserConfirm);
    assert!(
        !std::iter::from_fn(|| s.poll_event())
            .any(|e| matches!(e, Event::ServerCertificate { .. }))
    );
}

/// Audit (`docs/notes/audit-conn.md`), mutation: the comparison against `LEVEL_CLIENT_COMPATIBLE`
/// in the fast-path update handler made strict. At Client Compatible (level 2) and above the
/// server encrypts fast-path output (2.2.8.1.2); an update in the clear is refused at exactly
/// level 2 and still accepted at level 1 (Low).
#[test]
fn fast_path_update_in_the_clear_is_refused_from_client_compatible_up() {
    let mut h = Harness::active(2, 2, &[usize::MAX]);
    let plain = h.srv.fast_pointer(false);
    assert_eq!(
        h.deliver(&[plain]),
        Err(Error::Invalid("fast-path update PDU must be encrypted"))
    );
    let mut h = Harness::active(2, 2, &[usize::MAX]);
    let enc = h.srv.fast_pointer(true);
    h.deliver(&[enc]).unwrap();
    let mut h = Harness::active(2, 1, &[usize::MAX]);
    let plain = h.srv.fast_pointer(false);
    h.deliver(&[plain]).unwrap();
}

// ---- automatic reconnection with the cookie (MS-RDPBCGR 5.5, 2.2.4.2, 2.2.4.3) -----------------

fn arc_cookie() -> rdpkit::update::ArcScPrivatePacket {
    rdpkit::update::ArcScPrivatePacket {
        version: 1,
        logon_id: 2,
        arc_random_bits: core::array::from_fn(|i| 0xA0 + u8::try_from(i).unwrap()),
    }
}

/// HMAC-MD5 of 32 zero octets under `arc_cookie().arc_random_bits`, computed outside the crate
/// (Python `hmac` with MD5).
const ARC_VERIFIER_ZERO_RANDOM: &str = "5141c972ecb5cc6ce3a80e9d32d1a034";
/// The same key over `client_random()` of this file, computed the same way.
const ARC_VERIFIER_TEST_RANDOM: &str = "e0d9dff5402ba5b61b7e556239da5baf";

fn cookie_of(info: &InfoPacket) -> Option<&rdpkit::info::ArcCsPrivate> {
    match info.extra.as_ref()?.auto_reconnect.as_ref()? {
        rdpkit::info::ReconnectCookie::Present(c) => Some(c),
        rdpkit::info::ReconnectCookie::Absent => None,
    }
}

fn plain_client_info(out: &[Vec<u8>]) -> Option<InfoPacket> {
    out.iter()
        .find_map(|p| match McsPdu::decode(p.get(7..)?).ok()? {
            McsPdu::SendData { user_data, .. } if user_data.len() > 4 => {
                let flags = u16::from_le_bytes([user_data[0], user_data[1]]);
                (flags & SEC_INFO_PKT != 0).then(|| InfoPacket::decode(&user_data[4..]).unwrap())
            }
            _ => None,
        })
}

/// 5.5 step 4 under Enhanced RDP Security: no client random exists, so the verifier is the HMAC
/// over 32 zero octets, and the cookie rides in a Client Info whose optional chain is completed.
#[test]
fn reconnect_cookie_under_enhanced_security_uses_zero_client_random() {
    let mut s = new_session();
    s.set_reconnect_cookie(arc_cookie()).unwrap();
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    let (_, out) = drain(&mut s);
    let info = plain_client_info(&out).expect("a Client Info PDU");
    let c = cookie_of(&info).expect("the cookie is in the extended info");
    assert_eq!((c.version, c.logon_id), (1, 2));
    assert_eq!(c.security_verifier.to_vec(), hex(ARC_VERIFIER_ZERO_RANDOM));
    let ext = info.extra.as_ref().unwrap();
    assert!(ext.time_zone.is_some() && ext.client_session_id.is_some());
    assert!(ext.performance_flags.is_some());
}

/// Without `set_reconnect_cookie` the Client Info carries no cookie, and the cookie cannot be set
/// once the channels are joined.
#[test]
fn reconnect_cookie_is_absent_by_default_and_refused_late() {
    let mut s = new_session();
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    let (_, out) = drain(&mut s);
    let info = plain_client_info(&out).expect("a Client Info PDU");
    assert!(cookie_of(&info).is_none());
    assert!(s.set_reconnect_cookie(arc_cookie()).is_err());
}

/// Under Standard RDP Security the client random of the Security Exchange keys the verifier
/// (5.5 steps 3 and 4), for several methods; the server reads the cookie out of the encrypted
/// Client Info.
#[test]
fn reconnect_cookie_under_standard_security_uses_the_client_random() {
    for (method, level) in [(2, 3), (1, 2), (0x10, 4)] {
        let mut h = Harness::new(method, level, &[usize::MAX]);
        h.s.set_reconnect_cookie(arc_cookie()).unwrap();
        h.pump().unwrap();
        assert_eq!(h.s.state(), State::Active);
        let Got::Info(info) = &h.srv.got[1] else {
            panic!("no Client Info")
        };
        let c = cookie_of(info).expect("cookie");
        assert_eq!(
            c.security_verifier.to_vec(),
            hex(ARC_VERIFIER_TEST_RANDOM),
            "method {method}"
        );
        assert_ne!(c.security_verifier.to_vec(), hex(ARC_VERIFIER_ZERO_RANDOM));
    }
}

/// The cookie's random bits never reach `Debug`, of the packet or the session.
#[test]
fn reconnect_cookie_random_bits_are_redacted() {
    let c = arc_cookie();
    let dbg = format!("{c:?}");
    assert!(dbg.contains("redacted") && dbg.contains("logon_id"));
    assert!(!dbg.contains("160"));
    let mut s = new_session();
    s.set_reconnect_cookie(c).unwrap();
    let dbg = format!("{s:?}");
    assert!(!dbg.contains("160, 161"));
}

/// A failed session wipes the cookie and takes no new one.
#[test]
fn reconnect_cookie_is_refused_after_failure() {
    let mut s = new_session();
    assert!(s.feed(&[0xFF; 8]).is_err());
    assert!(s.set_reconnect_cookie(arc_cookie()).is_err());
}

/// The live "wrong cookie" case (`docs/notes/live-reconnect.md`): one flipped bit of `ArcRandomBits`
/// gives a different verifier, and the version and logon id are carried as the server gave them.
#[test]
fn reconnect_wrong_cookie_changes_the_verifier_and_keeps_the_ids() {
    let mut wrong = arc_cookie();
    wrong.arc_random_bits[0] ^= 1;
    let mut s = new_session();
    s.set_reconnect_cookie(wrong).unwrap();
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    let (_, out) = drain(&mut s);
    let info = plain_client_info(&out).expect("a Client Info PDU");
    let c = cookie_of(&info).expect("cookie");
    assert_eq!((c.version, c.logon_id), (1, 2));
    assert_ne!(c.security_verifier.to_vec(), hex(ARC_VERIFIER_ZERO_RANDOM));
}
