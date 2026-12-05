//! The `Session` beyond the connection sequence: the Early User Authorization Result after
//! `CredSSP` (`PROTOCOL_HYBRID_EX`), orderly disconnection (Shutdown Request and Denied, MCS
//! Disconnect Provider Ultimatum, Status Info) and network characteristics detection answered with
//! a clock the caller supplies.
//!
//! The server stream is assembled the way `tests/session_flow.rs` assembles it (the 4.1.x dumps plus
//! hand-built PDUs); the fixtures below are copied from there. DUMPS from the specification:
//! MS-RDPBCGR 4.2.1 (Shutdown Request, decrypted share PDU), 4.2.2 (Shutdown Request Denied,
//! decrypted share PDU) and 4.2.3 (Disconnect Provider Ultimatum, all nine octets). DERIVED, no dump:
//! the Early User Authorization Result octets, the Status Info PDU, every auto-detect exchange.

#![allow(
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    dead_code,
    unused_imports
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
use rdpkit::tunnel::{Subheader, TunnelClient, TunnelEvent, TunnelPdu};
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

fn join_req(channel: u16) -> Vec<u8> {
    McsPdu::ChannelJoinRequest {
        initiator: USER,
        channel_id: channel,
    }
    .to_packet()
    .unwrap()
}

use rdpkit::Error;
use rdpkit::gcc::ServerCoreData;
use rdpkit::redirect::{BwResultsKind, BwStartKind, BwStopKind, NetCharForm, RttRequestKind};
use rdpkit::session::{
    DisconnectReason, EarlyUserAuthorization, NetworkCharacteristics, PDUTYPE2_STATUS_INFO,
    PROTOCOL_HYBRID_EX, StatusInfo,
};
use rdpkit::x224::{ConnectionConfirm, NegData};

/// MS-RDPBCGR 4.2.3: the whole Disconnect Provider Ultimatum, `rn-user-requested`.
const ULTIMATUM_DUMP: [u8; 9] = [0x03, 0x00, 0x00, 0x09, 0x02, 0xf0, 0x80, 0x21, 0x80];
/// MS-RDPBCGR 4.2.1 decrypted `TS_SHUTDOWN_REQ_PDU`, with the `shareID` of this file's server
/// (0x000103ea) in place of the dump's 0x000203ea.
const SHUTDOWN_REQUEST: &str = "12 00 17 00 ef 03 ea 03 01 00 00 01 04 00 24 00 00 00";
/// MS-RDPBCGR 4.2.2 decrypted `TS_SHUTDOWN_DENIED_PDU`, verbatim.
const SHUTDOWN_DENIED: &str = "12 00 17 00 ea 03 ea 03 02 00 a6 02 12 00 25 00 00 00";

fn active_session() -> Session {
    let mut s = new_session();
    // Nine packets to the last join, two licensing, the Demand Active, four finalization PDUs.
    for p in &server_packets()[..16] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::Active);
    drain(&mut s);
    s
}

fn joined() -> Session {
    let mut s = new_session();
    for p in &server_packets()[..9] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::AwaitDemandActive);
    drain(&mut s);
    s
}

fn hybrid_ex_config() -> Config {
    let mut cfg = config();
    cfg.connection_request.neg_req = Some(NegReq {
        flags: 0,
        requested_protocols: PROTOCOL_HYBRID_EX,
    });
    cfg
}

fn confirm_selecting(protocol: u32) -> Vec<u8> {
    ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol: protocol,
        },
    )
    .encode()
    .unwrap()
}

/// The Connect Response of this file with the Server Core Data echoing `protocols`.
fn response_echoing(protocols: u32) -> Vec<u8> {
    let rsp = ConnectResponse::decode(&connect_response()).unwrap();
    let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    for b in &mut gcc.blocks {
        if let ServerBlock::Core(c) = b {
            *c = ServerCoreData {
                client_requested_protocols: Some(protocols),
                ..*c
            };
        }
    }
    ConnectResponse {
        user_data: gcc.encode().unwrap(),
        ..rsp
    }
    .encode()
    .unwrap()
}

/// A session that requested `PROTOCOL_HYBRID_EX`, got it selected, and finished `CredSSP`.
fn awaiting_authorization() -> Session {
    let mut s = Session::new(hybrid_ex_config()).unwrap();
    s.feed(&confirm_selecting(PROTOCOL_HYBRID_EX)).unwrap();
    assert_eq!(s.state(), State::AwaitSecurityUpgrade);
    s.security_upgrade_done().unwrap();
    s
}

// ---- row 3: Early User Authorization Result ------------------------------------------------------

#[test]
fn early_user_authorization_result_after_credssp() {
    // The PDU: four octets, little-endian, 0 and 5 (2.2.10.2). No dump exists; derived.
    assert_eq!(EarlyUserAuthorization::Success.encode(), [0, 0, 0, 0]);
    assert_eq!(EarlyUserAuthorization::AccessDenied.encode(), [5, 0, 0, 0]);
    for v in [
        EarlyUserAuthorization::Success,
        EarlyUserAuthorization::AccessDenied,
        EarlyUserAuthorization::Other(0x0102_0304),
    ] {
        assert_eq!(EarlyUserAuthorization::decode(&v.encode()), Ok(v));
    }
    assert_eq!(
        EarlyUserAuthorization::decode(&[0, 0, 0]),
        Err(Error::Truncated)
    );
    assert!(EarlyUserAuthorization::decode(&[0, 0, 0, 0, 0]).is_err());

    // The Connect Initial waits for the result: nothing but the Connection Request is sent.
    let mut s = awaiting_authorization();
    assert_eq!(s.state(), State::AwaitEarlyUserAuthorization);
    let (events, out) = drain(&mut s);
    assert_eq!(
        events,
        [Event::ConnectionConfirmed {
            selected_protocol: PROTOCOL_HYBRID_EX
        }]
    );
    assert_eq!(out.len(), 1, "no Connect Initial before the result");

    // One octet at a time: nothing happens until the fourth.
    for b in [0u8, 0, 0] {
        s.feed(&[b]).unwrap();
        assert_eq!(s.state(), State::AwaitEarlyUserAuthorization);
        assert_eq!(drain(&mut s), (vec![], vec![]));
    }
    s.feed(&[0]).unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
    let (events, out) = drain(&mut s);
    assert_eq!(
        events,
        [Event::EarlyUserAuthorization(
            EarlyUserAuthorization::Success
        )]
    );
    assert_eq!(out.len(), 1);
    let initial = ConnectInitial::decode(&out[0]).unwrap();
    let core = ConferenceCreateRequest::decode(&initial.user_data)
        .unwrap()
        .blocks
        .into_iter()
        .find_map(|b| match b {
            ClientBlock::Core(c) => Some(c),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        core.optional.server_selected_protocol,
        Some(PROTOCOL_HYBRID_EX)
    );
    // The connection goes on as it always did, the Server Core Data echoing the request.
    s.feed(&response_echoing(PROTOCOL_HYBRID_EX)).unwrap();
    assert_eq!(s.state(), State::AwaitAttachUserConfirm);

    // A result that arrives together with the octets after it: both are processed.
    let mut s = awaiting_authorization();
    drain(&mut s);
    let mut both = EarlyUserAuthorization::Success.encode().to_vec();
    both.extend_from_slice(&response_echoing(PROTOCOL_HYBRID_EX));
    s.feed(&both).unwrap();
    assert_eq!(s.state(), State::AwaitAttachUserConfirm);
}

#[test]
fn early_user_authorization_denial_fails_the_session_with_a_typed_event() {
    let mut s = awaiting_authorization();
    drain(&mut s);
    let err = s
        .feed(&EarlyUserAuthorization::AccessDenied.encode())
        .unwrap_err();
    assert_eq!(err, Error::Invalid("early user authorization denied"));
    assert_eq!(s.state(), State::Failed);
    let (events, out) = drain(&mut s);
    assert_eq!(
        events,
        [Event::EarlyUserAuthorization(
            EarlyUserAuthorization::AccessDenied
        )]
    );
    assert!(out.is_empty(), "no Connect Initial after a denial");
    assert!(s.feed(&[0, 0, 0, 0]).is_err());

    // A value the specification does not list is not success either.
    let mut s = awaiting_authorization();
    drain(&mut s);
    assert_eq!(
        s.feed(&[9, 0, 0, 0]).unwrap_err(),
        Error::Invalid("early user authorization result")
    );
    assert!(drain(&mut s).1.is_empty());

    // CredSSP alone (PROTOCOL_HYBRID, 2) has no such PDU: the Connect Initial goes out at once.
    let mut cfg = config();
    cfg.connection_request.neg_req = Some(NegReq {
        flags: 0,
        requested_protocols: 2,
    });
    let mut s = Session::new(cfg).unwrap();
    s.feed(&confirm_selecting(2)).unwrap();
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
}

// ---- row 4: orderly disconnect --------------------------------------------------------------------

#[test]
fn shutdown_and_disconnect_provider_ultimatum() {
    // The codec against the 4.2.3 dump, and every reason round-tripping.
    let user = McsPdu::DisconnectProviderUltimatum {
        reason: DisconnectReason::UserRequested,
    };
    assert_eq!(user.to_packet().unwrap(), ULTIMATUM_DUMP);
    assert_eq!(McsPdu::decode(&ULTIMATUM_DUMP[7..]).unwrap(), user);
    for reason in [
        DisconnectReason::DomainDisconnected,
        DisconnectReason::ProviderInitiated,
        DisconnectReason::TokenPurged,
        DisconnectReason::UserRequested,
        DisconnectReason::ChannelPurged,
    ] {
        let pdu = McsPdu::DisconnectProviderUltimatum { reason };
        assert_eq!(McsPdu::decode(&pdu.encode().unwrap()).unwrap(), pdu);
    }
    assert_eq!(
        McsPdu::DisconnectProviderUltimatum {
            reason: DisconnectReason::ProviderInitiated
        }
        .encode()
        .unwrap(),
        [0x20, 0x80]
    );
    assert!(McsPdu::decode(&[0x22, 0x80]).is_err(), "reason index 5");
    assert!(McsPdu::decode(&[0x21, 0x81]).is_err(), "padding bits");
    assert!(McsPdu::decode(&[0x21]).is_err());

    // Shutdown Request: the 4.2.1 share PDU on the I/O channel, from an active session only.
    let mut s = active_session();
    s.request_shutdown().unwrap();
    assert_eq!(
        s.poll_transmit().unwrap(),
        request_on(IO, &hex(SHUTDOWN_REQUEST))
    );
    assert!(joined().request_shutdown().is_err());

    // The server's answer, the 4.2.2 PDU verbatim (its uncompressedLength is 0x12, as the dump
    // shows, and is not checked).
    s.feed(&indication(IO, &hex(SHUTDOWN_DENIED))).unwrap();
    assert_eq!(drain(&mut s).0, [Event::ShutdownDenied]);
    assert_eq!(s.state(), State::Active);
    // A denied PDU with a body is malformed.
    let mut bad = hex(SHUTDOWN_DENIED);
    bad.push(0);
    bad[0] = 0x13;
    assert!(s.feed(&indication(IO, &bad)).is_err());

    // The user insists: the client sends the Ultimatum and is done.
    let mut s = active_session();
    s.request_shutdown().unwrap();
    s.feed(&indication(IO, &hex(SHUTDOWN_DENIED))).unwrap();
    s.disconnect().unwrap();
    assert_eq!(s.state(), State::Disconnected);
    let (_, out) = drain(&mut s);
    assert_eq!(out.last().unwrap(), &ULTIMATUM_DUMP.to_vec());
    assert!(s.feed(&[0]).is_err());
    assert!(s.request_shutdown().is_err());
    assert!(s.disconnect().is_err());

    // Before the MCS connection exists there is nothing to disconnect.
    assert!(Session::new(config()).unwrap().disconnect().is_err());
    // But from the middle of the connection sequence it is allowed.
    let mut s = joined();
    s.disconnect().unwrap();
    assert_eq!(drain(&mut s).1, [ULTIMATUM_DUMP.to_vec()]);
}

#[test]
fn a_server_ultimatum_is_an_orderly_end_not_a_fault() {
    for (reason, expected) in [
        (
            DisconnectReason::UserRequested,
            Some(DisconnectReason::UserRequested),
        ),
        (
            DisconnectReason::ProviderInitiated,
            Some(DisconnectReason::ProviderInitiated),
        ),
        // 3.1.5.1.2: a client ignores any other reason.
        (DisconnectReason::TokenPurged, None),
    ] {
        let pdu = McsPdu::DisconnectProviderUltimatum { reason }
            .to_packet()
            .unwrap();
        let mut s = active_session();
        // Octets after the Ultimatum in the same read are dropped, not parsed.
        let mut wire = pdu.clone();
        wire.extend_from_slice(&[0xFF; 5]);
        s.feed(&wire).unwrap();
        assert_eq!(s.state(), State::Disconnected, "not Failed");
        assert_eq!(drain(&mut s).0, [Event::Disconnected { reason: expected }]);
        assert_eq!(
            s.feed(&pdu).unwrap_err(),
            Error::Invalid("session disconnected")
        );
    }
    // The dump itself, split one octet at a time, during the join phase.
    let mut s = joined();
    for b in ULTIMATUM_DUMP {
        s.feed(&[b]).unwrap();
    }
    assert_eq!(
        drain(&mut s).0,
        [Event::Disconnected {
            reason: Some(DisconnectReason::UserRequested)
        }]
    );
    // A stray Ultimatum before the MCS connection exists is not accepted.
    let mut s = Session::new(config()).unwrap();
    assert!(s.feed(&ULTIMATUM_DUMP).is_err());
    assert_eq!(s.state(), State::Failed);
}

#[test]
fn status_info_is_a_typed_event_before_and_after_the_demand_active() {
    let status = |code: u32| {
        indication(
            IO,
            &data_pdu(PDUTYPE2_STATUS_INFO, code.to_le_bytes().to_vec()),
        )
    };
    // Before the Demand Active (the server is busy preparing the destination).
    let mut s = joined();
    s.feed(&status(0x501)).unwrap();
    s.feed(&status(0x7777_0000)).unwrap();
    let events = drain(&mut s).0;
    assert_eq!(
        events,
        [
            Event::StatusInfo(StatusInfo::VM_LOADING),
            Event::StatusInfo(StatusInfo(0x7777_0000))
        ]
    );
    assert_eq!(StatusInfo::VM_LOADING.name(), Some("TS_STATUS_VM_LOADING"));
    assert_eq!(StatusInfo(0x7777_0000).name(), None);
    // After it.
    let mut s = active_session();
    s.feed(&status(0x403)).unwrap();
    assert_eq!(
        drain(&mut s).0,
        [Event::StatusInfo(StatusInfo::BRINGING_SESSION_ONLINE)]
    );
    // A body that is not four octets fails the session when it is read as Status Info.
    let short = indication(IO, &data_pdu(PDUTYPE2_STATUS_INFO, vec![1, 2, 3]));
    assert!(s.feed(&short).is_err());
}

// ---- row 6: network characteristics detection -----------------------------------------------------

fn autodetect(req: &AutoDetectRequest) -> Vec<u8> {
    indication(
        MSG,
        &security_pdu(SEC_AUTODETECT_REQ, &req.encode().unwrap()),
    )
}

fn answer(rsp: &AutoDetectResponse) -> Vec<u8> {
    request_on(MSG, &security_pdu(SEC_AUTODETECT_RSP, &rsp.encode()))
}

fn answering() -> Session {
    let mut s = joined();
    s.set_autodetect_answers(true);
    s
}

#[test]
fn autodetect_rtt_and_bandwidth_are_answered() {
    // Off by default: the request is an event only, nothing is sent.
    let mut s = joined();
    let rtt = AutoDetectRequest::RttRequest {
        sequence_number: 1,
        kind: RttRequestKind::ConnectTime,
    };
    s.feed(&autodetect(&rtt)).unwrap();
    assert_eq!(drain(&mut s), (vec![Event::AutoDetect(rtt)], vec![]));

    // RTT: answered at once, the sequence number echoed (3.2.5.14).
    let mut s = answering();
    for (seq, kind) in [
        (5, RttRequestKind::ConnectTime),
        (6, RttRequestKind::Continuous),
    ] {
        s.feed(&autodetect(&AutoDetectRequest::RttRequest {
            sequence_number: seq,
            kind,
        }))
        .unwrap();
        let (events, out) = drain(&mut s);
        assert_eq!(events.len(), 1, "the request is still an event");
        assert_eq!(
            out,
            [answer(&AutoDetectResponse::RttResponse {
                sequence_number: seq
            })]
        );
    }

    // Connect-time bandwidth: payloads count their length plus the 8 header octets, the stop
    // message too; the delta is the caller's clock between start and stop.
    s.set_time_ms(1000);
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 6,
        kind: BwStartKind::ConnectTime,
    }))
    .unwrap();
    assert!(drain(&mut s).1.is_empty(), "the start is not answered");
    for len in [100, 50] {
        s.feed(&autodetect(&AutoDetectRequest::BwPayload {
            sequence_number: 6,
            payload: vec![0xA5; len],
        }))
        .unwrap();
    }
    s.set_time_ms(1250);
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 7,
        kind: BwStopKind::ConnectTime {
            payload: vec![0x5A; 30],
        },
    }))
    .unwrap();
    assert_eq!(
        drain(&mut s).1,
        [answer(&AutoDetectResponse::BwResults {
            sequence_number: 7,
            kind: BwResultsKind::ConnectTime,
            time_delta: 250,
            byte_count: (100 + 8) + (50 + 8) + (30 + 8),
        })]
    );
    // The measurement is over: a second stop is ignored.
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 8,
        kind: BwStopKind::Continuous,
    }))
    .unwrap();
    assert!(drain(&mut s).1.is_empty());
}

#[test]
fn continuous_bandwidth_counts_what_the_server_sends_after_the_start() {
    let mut s = answering();
    // Data before the start does not count.
    let chunk = channel::encode_chunks(&[1u8; 20], 1600).unwrap();
    assert_eq!(chunk.len(), 1);
    s.feed(&indication(PLAIN_CHANNEL, &chunk[0])).unwrap();

    s.set_time_ms(5000);
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 8,
        kind: BwStartKind::Continuous,
    }))
    .unwrap();
    // Static channel data counts whole; a message-channel PDU counts without its Basic header.
    s.feed(&indication(PLAIN_CHANNEL, &chunk[0])).unwrap();
    let hb = HeartbeatPdu {
        period: 5,
        count1: 3,
        count2: 2,
    };
    s.feed(&indication(MSG, &security_pdu(SEC_HEARTBEAT, &hb.encode())))
        .unwrap();
    // A second start clears the store first (step 4), and the start's own frame is not counted.
    s.set_time_ms(5100);
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 9,
        kind: BwStartKind::Continuous,
    }))
    .unwrap();
    s.feed(&indication(PLAIN_CHANNEL, &chunk[0])).unwrap();
    s.feed(&indication(MSG, &security_pdu(SEC_HEARTBEAT, &hb.encode())))
        .unwrap();
    s.set_time_ms(5400);
    // The stop message itself is not counted either.
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 10,
        kind: BwStopKind::Continuous,
    }))
    .unwrap();
    let (_, out) = drain(&mut s);
    assert_eq!(
        out,
        [answer(&AutoDetectResponse::BwResults {
            sequence_number: 10,
            kind: BwResultsKind::Continuous,
            time_delta: 300,
            byte_count: u32::try_from(chunk[0].len() + hb.encode().len()).unwrap(),
        })]
    );

    // A clock that ran backwards gives a delta of zero.
    s.set_time_ms(10);
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 11,
        kind: BwStartKind::Continuous,
    }))
    .unwrap();
    s.set_time_ms(5);
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 12,
        kind: BwStopKind::Continuous,
    }))
    .unwrap();
    assert_eq!(
        drain(&mut s).1,
        [answer(&AutoDetectResponse::BwResults {
            sequence_number: 12,
            kind: BwResultsKind::Continuous,
            time_delta: 0,
            byte_count: 0,
        })]
    );

    // The lossy-UDP form travels on a transport this crate does not have: no answer on this one.
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 13,
        kind: BwStartKind::LossyUdp,
    }))
    .unwrap();
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 13,
        kind: BwStopKind::LossyUdp,
    }))
    .unwrap();
    assert!(drain(&mut s).1.is_empty());
}

#[test]
fn network_characteristics_results_are_kept() {
    let mut s = joined();
    assert_eq!(
        s.network_characteristics(),
        NetworkCharacteristics::default()
    );
    let results = [
        NetCharForm::BandwidthAndAverageRtt {
            bandwidth: 5000,
            average_rtt: 40,
        },
        NetCharForm::BaseAndAverageRtt {
            base_rtt: 20,
            average_rtt: 44,
        },
        NetCharForm::All {
            base_rtt: 18,
            bandwidth: 7000,
            average_rtt: 41,
        },
    ];
    let expected = [
        NetworkCharacteristics {
            base_rtt: None,
            bandwidth: Some(5000),
            average_rtt: Some(40),
        },
        NetworkCharacteristics {
            base_rtt: Some(20),
            bandwidth: Some(5000),
            average_rtt: Some(44),
        },
        NetworkCharacteristics {
            base_rtt: Some(18),
            bandwidth: Some(7000),
            average_rtt: Some(41),
        },
    ];
    for (form, want) in results.into_iter().zip(expected) {
        let req = AutoDetectRequest::NetCharResult {
            sequence_number: 3,
            form,
        };
        s.feed(&autodetect(&req)).unwrap();
        // Kept whether or not the session answers; always an event; never a reply.
        assert_eq!(drain(&mut s), (vec![Event::AutoDetect(req)], vec![]));
        assert_eq!(s.network_characteristics(), want);
    }
}

// ---- open rows -----------------------------------------------------------------------------------

/// MS-RDPBCGR 3.2.5.14, 0x0114 and 0x0629, in an `RDP_TUNNEL_SUBHEADER` (MS-RDPEMT 2.2.1.1.1) on the
/// lossy tunnel. The caller of the `Session` owns the tunnel, so it is the `TunnelClient` of
/// `rdpkit::tunnel` that answers; the octets are DERIVED (no dump exists) and written out by hand.
/// `Session` shares its stores with a tunnel in the tests of the multitransport section below.
#[test]
fn autodetect_over_the_lossy_udp_tunnel_is_answered() {
    use rdpkit::redirect::SecurityCookie;
    use rdpkit::tunnel::{TunnelClient, TunnelEvent, TunnelKind};

    let (mut t, create) = TunnelClient::new(TunnelKind::Lossy, 7, SecurityCookie([9; 16])).unwrap();
    assert_eq!(&create[..4], [0x00, 0x18, 0x00, 0x04]);
    // MS-RDPEMT 4.2: the create response with S_OK.
    let ok = t.handle(0, &[0x01, 0x04, 0x00, 0x04, 0, 0, 0, 0]).unwrap();
    assert_eq!(ok.events, vec![TunnelEvent::Opened]);
    // Bandwidth Measure Start 0x0114, sequence 0x0102: header 4 + 6, no payload.
    let out = t
        .handle(
            1_000,
            &[0x02, 0, 0, 0x0A, 0x06, 0x00, 0x02, 0x01, 0x14, 0x01],
        )
        .unwrap();
    assert!(out.replies.is_empty() && out.events.is_empty());
    assert_eq!(t.sequence_number_store(), Some(0x0102));
    // 700 octets of data PDUs (4 octets of header each, not counted) while the timer runs.
    for n in [300usize, 400] {
        let mut pdu = vec![
            0x02,
            u8::try_from(n & 0xFF).unwrap(),
            u8::try_from(n >> 8).unwrap(),
            0x04,
        ];
        pdu.extend(vec![0xAA; n]);
        let out = t.handle(1_050, &pdu).unwrap();
        assert_eq!(out.events.len(), 1);
    }
    // Bandwidth Measure Stop 0x0629 with the stored sequence number, 250 ms after the Start.
    let out = t
        .handle(
            1_250,
            &[0x02, 0, 0, 0x0A, 0x06, 0x00, 0x02, 0x01, 0x29, 0x06],
        )
        .unwrap();
    // Results: header 4 + 14; headerLength 0x0E, type 1, the same sequence number, responseType
    // 0x000B, timeDelta 250, byteCount 700.
    assert_eq!(
        out.replies,
        vec![vec![
            0x02, 0x00, 0x00, 0x12, 0x0E, 0x01, 0x02, 0x01, 0x0B, 0x00, 0xFA, 0x00, 0x00, 0x00,
            0xBC, 0x02, 0x00, 0x00
        ]]
    );
}

#[test]
fn connect_time_autodetect_is_short_circuited_by_a_sync_on_reconnect() {
    // MS-RDPBCGR 3.2.5.14, requestType 0x1014: with previous values the client sends the Network
    // Characteristics Sync (2.2.14.2.3) instead of starting the timer. Octets written out from the
    // field table: headerLength 0x0E, headerTypeId 0x01, sequenceNumber, responseType 0x0018,
    // bandwidth (8000 kbit/s = 0x1F40), rtt (40 ms).
    let sync = [
        0x0E, 0x01, 0x09, 0x00, 0x18, 0x00, 0x40, 0x1F, 0x00, 0x00, 0x28, 0x00, 0x00, 0x00,
    ];
    let expected = request_on(MSG, &security_pdu(SEC_AUTODETECT_RSP, &sync));
    let start = autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 9,
        kind: BwStartKind::ConnectTime,
    });

    let mut s = answering();
    s.set_reconnect_network_characteristics(8000, 40);
    s.set_time_ms(1000);
    s.feed(&start).unwrap();
    let (events, out) = drain(&mut s);
    assert_eq!(events.len(), 1, "the Start is still an event");
    assert_eq!(out, std::slice::from_ref(&expected));
    // Short-circuited: no measurement is running, so the payload and Stop are not answered.
    s.feed(&autodetect(&AutoDetectRequest::BwPayload {
        sequence_number: 9,
        payload: vec![0xA5; 10],
    }))
    .unwrap();
    s.set_time_ms(1100);
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 10,
        kind: BwStopKind::ConnectTime {
            payload: vec![0x5A; 4],
        },
    }))
    .unwrap();
    assert!(drain(&mut s).1.is_empty());

    // Only the connect-time Start is short-circuited: a continuous Start is still measured.
    s.set_time_ms(2000);
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 11,
        kind: BwStartKind::Continuous,
    }))
    .unwrap();
    assert!(drain(&mut s).1.is_empty());
    s.set_time_ms(2300);
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 12,
        kind: BwStopKind::Continuous,
    }))
    .unwrap();
    assert_eq!(
        drain(&mut s).1,
        [answer(&AutoDetectResponse::BwResults {
            sequence_number: 12,
            kind: BwResultsKind::Continuous,
            time_delta: 300,
            byte_count: 0,
        })]
    );

    // Without previous values the connect-time Start is measured, not answered with a Sync.
    let mut s = answering();
    s.feed(&start).unwrap();
    assert!(drain(&mut s).1.is_empty());

    // With answering off nothing is sent whatever was supplied.
    let mut s = joined();
    s.set_reconnect_network_characteristics(8000, 40);
    s.feed(&start).unwrap();
    assert!(drain(&mut s).1.is_empty());

    // The values come from an earlier connection's results, kept by the caller.
    let mut old = joined();
    old.feed(&autodetect(&AutoDetectRequest::NetCharResult {
        sequence_number: 1,
        form: NetCharForm::All {
            base_rtt: 20,
            bandwidth: 8000,
            average_rtt: 40,
        },
    }))
    .unwrap();
    let nc = old.network_characteristics();
    let mut s = answering();
    s.set_reconnect_network_characteristics(nc.bandwidth.unwrap(), nc.average_rtt.unwrap());
    s.feed(&start).unwrap();
    assert_eq!(drain(&mut s).1, [expected]);
}

// ---- multitransport in the Session (MS-RDPBCGR 2.2.15.1, 2.2.15.2, 3.2.5.15, 3.2.5.14) ------------------

fn mt_request(id: u32, protocol: RequestedProtocol) -> InitiateMultitransportRequest {
    InitiateMultitransportRequest {
        request_id: id,
        requested_protocol: protocol,
        security_cookie: SecurityCookie([0x5C; 16]),
    }
}

fn feed_mt(s: &mut Session, r: &InitiateMultitransportRequest) {
    s.feed(&indication(
        MSG,
        &security_pdu(SEC_TRANSPORT_REQ, &r.encode()),
    ))
    .unwrap();
    assert_eq!(drain(s).0, vec![Event::Multitransport(*r)]);
}

fn mt_response(id: u32, hr: u32) -> Vec<u8> {
    let mut body = id.to_le_bytes().to_vec();
    body.extend_from_slice(&hr.to_le_bytes());
    request_on(MSG, &security_pdu(SEC_TRANSPORT_RSP, &body))
}

#[test]
fn multitransport_request_becomes_a_tunnel_and_a_response() {
    use rdpkit::tunnel::TunnelKind;

    let mut s = joined();
    let r = mt_request(0x0A0B_0C0D, RequestedProtocol::UdpFecLossy);
    assert!(s.multitransport_request(r.request_id).is_none());
    feed_mt(&mut s, &r);
    assert_eq!(s.multitransport_request(r.request_id), Some(&r));

    // The create request carries the request id and cookie of the PDU (2.2.15.1).
    let (tunnel, create) = s.accept_multitransport(r.request_id).unwrap();
    assert_eq!(tunnel.kind(), TunnelKind::Lossy);
    assert_eq!(
        TunnelPdu::decode(&create).unwrap(),
        TunnelPdu::CreateRequest {
            request_id: r.request_id,
            security_cookie: r.security_cookie
        }
    );
    assert!(s.accept_multitransport(r.request_id).is_err());
    assert!(drain(&mut s).1.is_empty(), "accepting sends nothing");

    // Without soft-sync a created channel needs no response (3.2.5.15.1); the request is finished.
    s.finish_multitransport(r.request_id, true).unwrap();
    assert!(drain(&mut s).1.is_empty());
    assert!(s.multitransport_request(r.request_id).is_none());
    assert!(s.finish_multitransport(r.request_id, true).is_err());

    // With soft-sync the response MUST go out either way: S_OK after success, E_ABORT after failure.
    s.set_multitransport_softsync(true);
    for (id, created, hr) in [(1, true, 0), (2, false, 0x8000_4004)] {
        feed_mt(&mut s, &mt_request(id, RequestedProtocol::UdpFecReliable));
        let (t, _) = s.accept_multitransport(id).unwrap();
        assert_eq!(t.kind(), TunnelKind::Reliable);
        s.finish_multitransport(id, created).unwrap();
        assert_eq!(drain(&mut s).1, [mt_response(id, hr)]);
    }
}

/// The first nine packets of this file's server, with `EXTENDED_CLIENT_DATA_SUPPORTED` in the
/// Connection Confirm and, when given, an `SC_MULTITRANSPORT` block in the Connect Response.
fn joined_with_multitransport(
    client_flags: Option<u32>,
    server_flags: Option<u32>,
    declared: Option<bool>,
) -> Session {
    let mut s = new_session();
    if let Some(f) = client_flags {
        s.set_multitransport_request(f).unwrap();
    }
    if let Some(d) = declared {
        s.set_multitransport_softsync(d);
    }
    let mut packets = server_packets();
    packets[0][12] = 0x01;
    if let Some(f) = server_flags {
        let rsp = ConnectResponse::decode(&packets[1]).unwrap();
        let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
        gcc.blocks.push(ServerBlock::Multitransport(f));
        packets[1] = ConnectResponse {
            user_data: gcc.encode().unwrap(),
            ..rsp
        }
        .encode()
        .unwrap();
    }
    for p in &packets[..9] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::AwaitDemandActive);
    drain(&mut s);
    s
}

/// Runs one accepted request to completion and returns what the session queued.
fn finish_one(s: &mut Session) -> Vec<Vec<u8>> {
    feed_mt(s, &mt_request(9, RequestedProtocol::UdpFecReliable));
    s.accept_multitransport(9).unwrap();
    s.finish_multitransport(9, true).unwrap();
    drain(s).1
}

#[test]
fn softsync_follows_both_sides_multitransport_flags_unless_the_caller_declares() {
    const SOFT: u32 = 0x200 | 0x01;
    // Both sides advertise SOFTSYNC_TCP_TO_UDP (2.2.1.3.8, 2.2.1.4.6): S_OK goes out unasked.
    let mut s = joined_with_multitransport(Some(SOFT), Some(SOFT), None);
    assert!(s.multitransport_sent());
    assert_eq!(s.server_multitransport_flags(), Some(SOFT));
    assert_eq!(finish_one(&mut s), [mt_response(9, 0)]);

    // The server lacks the flag, the client lacks it, or a block is missing: nothing is sent
    // after a created channel.
    for (c, sv) in [
        (Some(SOFT), Some(0x01)),
        (Some(0x01), Some(SOFT)),
        (Some(SOFT), None),
        (None, Some(SOFT)),
    ] {
        let mut s = joined_with_multitransport(c, sv, None);
        assert_eq!(s.server_multitransport_flags(), sv);
        assert!(finish_one(&mut s).is_empty(), "client {c:?} server {sv:?}");
    }

    // The caller's declaration wins in both directions.
    let mut s = joined_with_multitransport(Some(SOFT), Some(SOFT), Some(false));
    assert!(finish_one(&mut s).is_empty());
    let mut s = joined_with_multitransport(None, None, Some(true));
    assert_eq!(finish_one(&mut s), [mt_response(9, 0)]);
}

#[test]
fn a_refused_multitransport_request_sends_e_abort_and_forbids_a_tunnel() {
    let mut s = joined();
    let r = mt_request(77, RequestedProtocol::UdpFecReliable);
    feed_mt(&mut s, &r);
    s.refuse_multitransport(77).unwrap();
    assert_eq!(drain(&mut s).1, [mt_response(77, 0x8000_4004)]);
    // 3.2.5.15.2: no channel after a failure response; an id that is not pending is an error.
    assert!(s.accept_multitransport(77).is_err());
    assert!(s.refuse_multitransport(77).is_err());
    assert!(s.refuse_multitransport(78).is_err());
    assert!(drain(&mut s).1.is_empty());
    // The pending list is bounded: many requests never grow it without limit.
    for id in 0..100 {
        feed_mt(&mut s, &mt_request(id, RequestedProtocol::UdpFecLossy));
    }
    assert!(s.multitransport_request(0).is_none());
    assert!(s.multitransport_request(99).is_some());
}

fn tunnel_pdu(subs: Vec<Subheader>, payload: &[u8]) -> Vec<u8> {
    TunnelPdu::Data {
        subheaders: subs,
        payload: payload.to_vec(),
    }
    .encode()
    .unwrap()
}

fn lossy_results(seq: u16, delta: u32, bytes: u32) -> Vec<u8> {
    let mut v = vec![0x02, 0x00, 0x00, 0x12, 0x0E, 0x01];
    v.extend_from_slice(&seq.to_le_bytes());
    v.extend_from_slice(&[0x0B, 0x00]);
    v.extend_from_slice(&delta.to_le_bytes());
    v.extend_from_slice(&bytes.to_le_bytes());
    v
}

fn main_start(seq: u16) -> AutoDetectRequest {
    AutoDetectRequest::BwStart {
        sequence_number: seq,
        kind: BwStartKind::LossyUdp,
    }
}

fn main_stop(seq: u16) -> AutoDetectRequest {
    AutoDetectRequest::BwStop {
        sequence_number: seq,
        kind: BwStopKind::LossyUdp,
    }
}

fn open_lossy(s: &mut Session) -> TunnelClient {
    feed_mt(s, &mt_request(5, RequestedProtocol::UdpFecLossy));
    let (mut t, _) = s.accept_multitransport(5).unwrap();
    let out = s
        .handle_tunnel_datagram(&mut t, &[0x01, 0x04, 0x00, 0x04, 0, 0, 0, 0])
        .unwrap();
    assert_eq!(out.events, vec![TunnelEvent::Opened]);
    drain(s);
    t
}

#[test]
fn bandwidth_stores_are_shared_between_the_main_connection_and_the_lossy_tunnel() {
    // Start 0x0114 on the main connection stores the sequence number (3.2.1.18); the data that
    // arrives on the tunnel counts into the same byte count; a Stop 0x0629 on the main connection
    // with the stored number is answered in a tunnel subheader for the lossy tunnel (3.2.5.14),
    // and not on the main connection.
    let mut s = answering();
    let mut t = open_lossy(&mut s);
    s.set_time_ms(1_000);
    s.feed(&autodetect(&main_start(5))).unwrap();
    s.set_time_ms(1_050);
    s.handle_tunnel_datagram(&mut t, &tunnel_pdu(vec![], &[0xAA; 100]))
        .unwrap();
    s.set_time_ms(1_100);
    // A Stop with another number is not answered and the measurement goes on.
    s.feed(&autodetect(&main_stop(6))).unwrap();
    assert!(s.take_lossy_tunnel_datagrams().is_empty());
    s.handle_tunnel_datagram(&mut t, &tunnel_pdu(vec![], &[0xAA; 20]))
        .unwrap();
    s.set_time_ms(1_250);
    s.feed(&autodetect(&main_stop(5))).unwrap();
    assert_eq!(
        s.take_lossy_tunnel_datagrams(),
        [lossy_results(5, 250, 120)]
    );
    assert!(drain(&mut s).1.is_empty(), "nothing on the main connection");
    // The timer stopped and the count froze; a repeated Stop is answered again with the same values.
    s.set_time_ms(1_400);
    s.handle_tunnel_datagram(&mut t, &tunnel_pdu(vec![], &[0xAA; 999]))
        .unwrap();
    s.feed(&autodetect(&main_stop(5))).unwrap();
    assert_eq!(
        s.take_lossy_tunnel_datagrams(),
        [lossy_results(5, 250, 120)]
    );
    assert!(s.take_lossy_tunnel_datagrams().is_empty());
}

#[test]
fn a_start_on_the_tunnel_and_a_stop_on_the_main_connection_agree() {
    let mut s = answering();
    let mut t = open_lossy(&mut s);
    s.set_time_ms(2_000);
    s.handle_tunnel_datagram(
        &mut t,
        &tunnel_pdu(vec![Subheader::AutoDetectRequest(main_start(9))], &[]),
    )
    .unwrap();
    s.set_time_ms(2_300);
    s.feed(&autodetect(&main_stop(9))).unwrap();
    assert_eq!(s.take_lossy_tunnel_datagrams(), [lossy_results(9, 300, 0)]);
    // And the other way round: a Start on the main connection, a Stop on the tunnel.
    s.set_time_ms(3_000);
    s.feed(&autodetect(&main_start(11))).unwrap();
    s.set_time_ms(3_100);
    let out = s
        .handle_tunnel_datagram(
            &mut t,
            &tunnel_pdu(vec![Subheader::AutoDetectRequest(main_stop(11))], &[]),
        )
        .unwrap();
    assert_eq!(out.replies, [lossy_results(11, 100, 0)]);
    // Off by default: the session does not answer on its own unless the caller turned answers on.
    let mut quiet = joined();
    quiet.feed(&autodetect(&main_start(1))).unwrap();
    quiet.feed(&autodetect(&main_stop(1))).unwrap();
    assert!(quiet.take_lossy_tunnel_datagrams().is_empty());
}

/// Audit (`docs/notes/audit-conn.md`), mutation: `if self.bw_generation_if_continuous().is_some()`
/// negated in the fast-path output handler. A continuous bandwidth measurement counts the update
/// octets after the fast-path header (3.2.5.14, 0x0014 step 3); nothing counts without one.
#[test]
fn continuous_bandwidth_counts_fast_path_update_octets() {
    let mut s = active_session();
    s.set_autodetect_answers(true);
    let upd = [0x02, 0x01, 0x04, 0x03];
    let pdu = fast_path(&[(UpdateCode::PointerPosition, Fragmentation::Single, &upd)]);
    // Before the start: not counted.
    s.feed(&pdu).unwrap();
    s.set_time_ms(1000);
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 1,
        kind: BwStartKind::Continuous,
    }))
    .unwrap();
    s.feed(&pdu).unwrap();
    s.feed(&pdu).unwrap();
    s.set_time_ms(1200);
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 2,
        kind: BwStopKind::Continuous,
    }))
    .unwrap();
    // One update is a three-octet header (code and fragmentation, size) and its data.
    let one = u32::try_from(3 + upd.len()).unwrap();
    let (_, out) = drain(&mut s);
    assert_eq!(
        out,
        [answer(&AutoDetectResponse::BwResults {
            sequence_number: 2,
            kind: BwResultsKind::Continuous,
            time_delta: 200,
            byte_count: 2 * one,
        })]
    );
}

/// Audit (`docs/notes/audit-conn.md`), mutation: the session clock starting at 1 instead of 0. A
/// measurement started before the caller ever sets the time begins at zero.
#[test]
fn the_session_clock_starts_at_zero() {
    let mut s = answering();
    s.feed(&autodetect(&AutoDetectRequest::BwStart {
        sequence_number: 1,
        kind: BwStartKind::Continuous,
    }))
    .unwrap();
    s.set_time_ms(250);
    s.feed(&autodetect(&AutoDetectRequest::BwStop {
        sequence_number: 2,
        kind: BwStopKind::Continuous,
    }))
    .unwrap();
    assert_eq!(
        drain(&mut s).1,
        [answer(&AutoDetectResponse::BwResults {
            sequence_number: 2,
            kind: BwResultsKind::Continuous,
            time_delta: 250,
            byte_count: 0,
        })]
    );
}

/// Audit (`docs/notes/audit-conn.md`), mutation: `self.check_joined()?` deleted in
/// `send_static_channel`. The channel ids are known from the Connect Response on, but a message on
/// a channel that is not joined yet (here: after the Attach User Confirm and the first join) is
/// refused until the joins are done.
#[test]
fn a_known_static_channel_cannot_be_written_before_the_joins_are_done() {
    let mut s = new_session();
    for p in &server_packets()[..4] {
        s.feed(p).unwrap();
    }
    assert_ne!(s.state(), State::AwaitDemandActive);
    let channels = s.static_channels();
    assert!(
        !channels.is_empty(),
        "the ids are known after the Connect Response"
    );
    for (_, id) in &channels {
        assert!(s.send_static_channel(*id, b"early").is_err());
    }
    // After the joins the same call goes through.
    let mut s = joined();
    let channels = s.static_channels();
    for (_, id) in &channels {
        s.send_static_channel(*id, b"late").unwrap();
    }
}

/// Open row: what `docs/notes/live-input.md` lists as not verified against a real server (extended mouse buttons, the
/// horizontal wheel, Color, Position and Large pointer updates, an auto-reconnect with the cookie, a licence request, a
/// user-initiated logoff's Error Info). Fill in with a captured exchange when one exists; never delete.
#[test]
#[ignore = "not implemented: needs a live peer that sends these (docs/notes/live-input.md); the verified part of the live run is in that note"]
fn live_interactive_open_points_need_a_real_server() {}
