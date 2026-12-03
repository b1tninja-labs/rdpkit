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

use rdpkit::channel;
use rdpkit::display::parse_bitmap_update;
use rdpkit::dvc::{self, CapsRequest, DvcPdu};
use rdpkit::fastpath::{
    Fragmentation, InputPdu as FastInputPdu, OutputPdu, Security, Update, UpdateCode, fragment,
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
    InitiateMultitransportRequest, RequestedProtocol, SEC_AUTODETECT_REQ, SEC_AUTODETECT_RSP,
    SEC_HEARTBEAT, SEC_REDIRECTION_PKT, SEC_TRANSPORT_REQ, Secret, SecurityCookie,
    ServerRedirectionPacket, encode_unicode_string,
};
use rdpkit::session::{Config, Event, McsPdu, Session, State, client_info, default_capabilities};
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
        assert_eq!(c.capabilities, default_capabilities(1024, 768));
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
    s.feed(&indication(IO, &wire)).unwrap();

    let (events, _) = drain(&mut s);
    assert_eq!(events, [Event::License(lic), Event::Redirect(packet)]);
    assert_eq!(s.state(), State::AwaitDemandActive);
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
