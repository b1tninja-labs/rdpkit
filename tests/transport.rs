//! Row `rdp.transport`, the sans-I/O half: the client `Session` fed a recorded server byte stream.
//!
//! The server stream is assembled from the MS-RDPBCGR section 4 dumps: 4.1.2 (Connection Confirm),
//! 4.1.4 (Connect Response, with its security block set to "none"; the Standard RDP Security
//! path is tested in `session_flow.rs`), 4.1.7, 4.1.8.1.2 and 4.1.8.2.2 (confirms), and the decrypted share PDUs of 4.1.12
//! and 4.1.19 to 4.1.22 wrapped in Send Data Indications without a security header (the
//! `ENCRYPTION_LEVEL_NONE` case of 2.2.1.13.1). The expected client output is the 4.1.3 request, the
//! 4.1.5, 4.1.6 and 4.1.8.x dumps and the decrypted client PDUs of 4.1.13 to 4.1.16 and 4.1.18.
//! The socket half of the row stays open: see the ignored test at the bottom.

use rdpkit::Error;
use rdpkit::gcc::{
    ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse, ServerBlock,
    ServerSecurityData, with_server_selected_protocol,
};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, McsResult};
use rdpkit::preconnect::PreconnectionPdu;
use rdpkit::session::{Config, Event, McsPdu, Session, State};
use rdpkit::share::{ConfirmActive, SharePdu};
use rdpkit::x224::{ConnectionConfirm, ConnectionRequest, NegData, NegReq};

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
const LICENSING_LIKE: [u8; 8] = [0x80, 0x00, 0x00, 0x00, 0xff, 0x03, 0x10, 0x00];

fn x224_request() -> ConnectionRequest {
    // MS-RDPBCGR 4.1.1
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

fn confirm_active_dump() -> ConfirmActive {
    ConfirmActive::decode(&hex(CONFIRM_ACTIVE)).unwrap()
}

fn config() -> Config {
    let ca = confirm_active_dump();
    Config {
        connection_request: x224_request(),
        connect_initial: ConnectInitial::decode(&initial_dump()).unwrap(),
        capabilities: ca.capabilities,
        source_descriptor: ca.source_descriptor,
    }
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

fn request(data: &[u8]) -> Vec<u8> {
    McsPdu::SendData {
        indication: false,
        initiator: USER,
        channel_id: IO,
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

fn join_request(channel: u16) -> Vec<u8> {
    McsPdu::ChannelJoinRequest {
        initiator: USER,
        channel_id: channel,
    }
    .to_packet()
    .unwrap()
}

/// The 4.1.4 Connect Response with the security block replaced.
fn connect_response(method: u32, level: u32) -> Vec<u8> {
    let rsp = ConnectResponse::decode(&response_dump()).unwrap();
    let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    for b in &mut gcc.blocks {
        if let ServerBlock::Security(_) = b {
            *b = ServerBlock::Security(ServerSecurityData {
                encryption_method: method,
                encryption_level: level,
                server_random: if method == 0 {
                    Vec::new()
                } else {
                    vec![0x5a; 32]
                },
                server_certificate: if method == 0 {
                    Vec::new()
                } else {
                    vec![0xa5; 8]
                },
            });
        }
    }
    ConnectResponse {
        user_data: gcc.encode().unwrap(),
        ..rsp
    }
    .encode()
    .unwrap()
}

/// What the server sends, in order, as separate packets.
fn server_packets() -> Vec<Vec<u8>> {
    let mut v = vec![
        CONNECTION_CONFIRM.to_vec(),
        connect_response(0, 0),
        ATTACH_CONFIRM.to_vec(),
        JOIN_CONF_1007.to_vec(),
        JOIN_CONF_1003.to_vec(),
    ];
    v.extend([1004, 1005, 1006].map(join_confirm));
    // A licensing-like packet on the I/O channel: not a Demand Active, passed through.
    v.push(indication(IO, &LICENSING_LIKE));
    for s in [
        DEMAND_ACTIVE,
        SERVER_SYNC,
        SERVER_COOPERATE,
        SERVER_GRANTED,
        SERVER_FONTMAP,
    ] {
        v.push(indication(IO, &hex(s)));
    }
    v
}

/// What the client must send, in order, as separate packets.
fn expected_client_packets() -> Vec<Vec<u8>> {
    let mut v = vec![
        x224_request().encode().unwrap(),
        config().connect_initial.encode().unwrap(),
        ERECT_DOMAIN.to_vec(),
        ATTACH_USER.to_vec(),
        JOIN_REQ_1007.to_vec(),
        join_request(1003),
    ];
    v.extend([1004, 1005, 1006].map(join_request));
    let ca = ConfirmActive {
        pdu_source: USER,
        share_id: SHARE_ID,
        ..confirm_active_dump()
    };
    v.push(request(&ca.encode().unwrap()));
    for s in [
        CLIENT_SYNC,
        CLIENT_COOPERATE,
        CLIENT_REQUEST,
        CLIENT_FONTLIST,
    ] {
        let mut pdu = hex(s);
        if s == CLIENT_FONTLIST {
            // The 4.1.18 dump leaves `uncompressedLength` uninitialised (0xda3b, see
            // docs/notes/share.md); the session writes body + 4 = 12 like the other client dumps.
            pdu[12..14].copy_from_slice(&12u16.to_le_bytes());
        }
        v.push(request(&pdu));
    }
    v
}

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

/// Run the whole recorded stream through a fresh session, cut by `cuts` (cycled), and return
/// everything the session produced plus its final state.
fn run(stream: &[u8], cuts: &[usize]) -> (Vec<Event>, Vec<Vec<u8>>, State) {
    let mut s = Session::new(config()).unwrap();
    let (mut events, mut out) = (Vec::new(), Vec::new());
    let mut pos = 0;
    let mut round = 0;
    while pos < stream.len() {
        let n = cuts[round % cuts.len()].min(stream.len() - pos);
        s.feed(&stream[pos..pos + n]).unwrap();
        pos += n;
        round += 1;
        let (new_events, new_out) = drain(&mut s);
        events.extend(new_events);
        out.extend(new_out);
    }
    let (new_events, new_out) = drain(&mut s);
    events.extend(new_events);
    out.extend(new_out);
    (events, out, s.state())
}

#[test]
fn byte_stream_reassembly_reaches_active_state() {
    let stream: Vec<u8> = server_packets().concat();
    let total = stream.len();
    let (events, out, state) = run(&stream, &[total]);
    assert_eq!(state, State::Active);

    // The client replies are exactly the dumps and the decrypted client PDUs.
    let expected = expected_client_packets();
    assert_eq!(out.len(), expected.len());
    for (i, (got, want)) in out.iter().zip(&expected).enumerate() {
        assert_eq!(got, want, "client packet {i}");
    }

    // The events, in order.
    assert_eq!(
        events[0],
        Event::ConnectionConfirmed {
            selected_protocol: 0
        }
    );
    assert_eq!(
        events[1],
        Event::BasicSettingsExchanged {
            io_channel_id: IO,
            static_channel_ids: vec![1004, 1005, 1006],
        }
    );
    assert_eq!(events[2], Event::UserAttached { user_id: USER });
    let joined: Vec<_> = events
        .iter()
        .filter_map(|e| match e {
            Event::ChannelJoined { channel_id } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert_eq!(joined, [1007, 1003, 1004, 1005, 1006]);
    assert!(events.contains(&Event::ChannelsConnected));
    assert!(events.contains(&Event::GlobalChannelData(LICENSING_LIKE.to_vec())));
    assert!(events.contains(&Event::DemandActive { share_id: SHARE_ID }));
    assert_eq!(events.last(), Some(&Event::Active));
    assert_eq!(
        events.iter().filter(|e| matches!(e, Event::Active)).count(),
        1
    );
    let shares = events
        .iter()
        .filter(|e| matches!(e, Event::Share(SharePdu::Data(_))))
        .count();
    assert_eq!(shares, 4);

    // Every split gives identical events and replies: one octet at a time, small cuts, and
    // cuts that straddle packet boundaries.
    let splits: [&[usize]; 5] = [&[1], &[2], &[3, 5, 7], &[13, 1, 200], &[total - 1, 1]];
    for cuts in splits {
        let (e, o, st) = run(&stream, cuts);
        assert_eq!(st, State::Active, "cuts {cuts:?}");
        assert_eq!(e, events, "events, cuts {cuts:?}");
        assert_eq!(o, out, "replies, cuts {cuts:?}");
    }
}

#[test]
fn mcs_pdus_match_the_dumps() {
    let cases: [(McsPdu, &[u8]); 5] = [
        (
            McsPdu::ErectDomainRequest {
                sub_height: 0,
                sub_interval: 0,
            },
            &ERECT_DOMAIN,
        ),
        (McsPdu::AttachUserRequest, &ATTACH_USER),
        (
            McsPdu::AttachUserConfirm {
                result: McsResult::Successful,
                initiator: Some(1007),
            },
            &ATTACH_CONFIRM,
        ),
        (
            McsPdu::ChannelJoinRequest {
                initiator: 1007,
                channel_id: 1007,
            },
            &JOIN_REQ_1007,
        ),
        (
            McsPdu::ChannelJoinConfirm {
                result: McsResult::Successful,
                initiator: 1007,
                requested: 1003,
                channel_id: Some(1003),
            },
            &JOIN_CONF_1003,
        ),
    ];
    for (pdu, dump) in cases {
        assert_eq!(pdu.to_packet().unwrap(), dump, "{pdu:?}");
        assert_eq!(McsPdu::decode(&dump[7..]).unwrap(), pdu);
    }
    // 4.1.9 (Security Exchange) header: Send Data Request, 1007, channel 1003, high,
    // begin | end, length 80.
    let mut pdu = hex("64 00 06 03 eb 70 50");
    pdu.extend([0u8; 80]);
    assert_eq!(
        McsPdu::decode(&pdu).unwrap(),
        McsPdu::SendData {
            indication: false,
            initiator: 1007,
            channel_id: 1003,
            data_priority: 1,
            segmentation: 3,
            user_data: vec![0; 80],
        }
    );
    // 4.1.19 Send Data Indication header: initiator 1002, length 34.
    let mut pdu = hex("68 00 01 03 eb 70 22");
    pdu.extend([0u8; 34]);
    assert!(matches!(
        McsPdu::decode(&pdu).unwrap(),
        McsPdu::SendData {
            indication: true,
            initiator: 1002,
            channel_id: 1003,
            ..
        }
    ));
    // Long form of the PER length (359 = 0x0167).
    let long = McsPdu::SendData {
        indication: false,
        initiator: 1007,
        channel_id: 1003,
        data_priority: 1,
        segmentation: 3,
        user_data: vec![7; 359],
    };
    let bytes = long.encode().unwrap();
    assert_eq!(&bytes[6..8], [0x81, 0x67]);
    assert_eq!(McsPdu::decode(&bytes).unwrap(), long);
    // Anything else is refused, not misread; every truncation is an error.
    assert_eq!(
        McsPdu::decode(&[0x70, 0, 0]),
        Err(Error::Unsupported("DomainMCSPDU choice"))
    );
    for n in 0..bytes.len() {
        assert!(McsPdu::decode(&bytes[..n]).is_err());
    }
}

/// Was `standard_security_is_refused`, which fed method 2 and level 2 with a placeholder
/// certificate and expected `Unsupported("Standard RDP Security")`. The session now runs Standard
/// RDP Security (`session_flow::standard_security_*`), so what is refused here is a server whose
/// certificate does not parse (the placeholder), for the 128-bit method and for FIPS alike.
#[test]
fn standard_security_needs_a_usable_certificate() {
    let mut s = Session::new(config()).unwrap();
    s.feed(&CONNECTION_CONFIRM).unwrap();
    // 128-bit method, client compatible level; the placeholder certificate is 8 octets of 0xa5.
    let err = s.feed(&connect_response(2, 2)).unwrap_err();
    assert_eq!(err, Error::Invalid("certificate version"));
    assert_eq!(s.state(), State::Failed);
    assert!(s.feed(&[0]).is_err());

    let mut s = Session::new(config()).unwrap();
    s.feed(&CONNECTION_CONFIRM).unwrap();
    let err = s.feed(&connect_response(0x10, 4)).unwrap_err();
    assert_eq!(err, Error::Invalid("certificate version"));
    assert_eq!(s.state(), State::Failed);
}

#[test]
fn tls_selection_waits_for_the_caller() {
    let mut s = Session::new(config()).unwrap();
    let cc = ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol: 1,
        },
    )
    .encode()
    .unwrap();
    s.feed(&cc).unwrap();
    assert_eq!(s.state(), State::AwaitSecurityUpgrade);
    let (events, out) = drain(&mut s);
    assert_eq!(
        events,
        [Event::ConnectionConfirmed {
            selected_protocol: 1
        }]
    );
    assert_eq!(out.len(), 1, "only the Connection Request so far");
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
    // The Connect Initial carries the protocol the server selected (MS-RDPBCGR 2.2.1.3.2), not
    // the PROTOCOL_RDP the caller pre-encoded. Only that field differs from the caller's octets.
    let caller = config().connect_initial;
    let sent = drain(&mut s).1;
    assert_eq!(sent.len(), 1);
    let initial = ConnectInitial::decode(&sent[0]).unwrap();
    assert_ne!(initial.user_data, caller.user_data);
    assert_eq!(
        initial.user_data,
        with_server_selected_protocol(&caller.user_data, 1).unwrap()
    );
    let core = ConferenceCreateRequest::decode(&initial.user_data)
        .unwrap()
        .blocks
        .into_iter()
        .find_map(|b| match b {
            ClientBlock::Core(c) => Some(c),
            _ => None,
        })
        .unwrap();
    assert_eq!(core.optional.server_selected_protocol, Some(1));
    assert_eq!(
        ConnectInitial {
            user_data: caller.user_data.clone(),
            ..initial
        }
        .encode()
        .unwrap(),
        caller.encode().unwrap(),
        "nothing but serverSelectedProtocol changed"
    );
}

#[test]
fn bad_input_fails_the_session() {
    let mut s = Session::new(config()).unwrap();
    assert!(s.feed(&[0x04, 0x00, 0x00, 0x10]).is_err());
    assert_eq!(s.state(), State::Failed);

    // A Font Map before Granted Control is refused.
    let mut s = Session::new(config()).unwrap();
    let packets = server_packets();
    for p in &packets[..10] {
        // through the Demand Active

        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::Finalizing);
    assert!(s.send_input(rdpkit::input::InputPduData::default()).is_ok());
    assert!(s.feed(&packets[13]).is_err());
    assert_eq!(s.state(), State::Failed);
}

/// A session fed everything up to and including the Demand Active, in `Finalizing`.
fn finalizing_session() -> Session {
    let mut s = Session::new(config()).unwrap();
    for p in &server_packets()[..10] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::Finalizing);
    s
}

/// A4: MS-RDPBCGR 1.3.1.1 gives the server order Synchronize, Control (Cooperate), Control
/// (Granted Control), Font Map, each in response to or after the one before. Each PDU is
/// accepted once and only in that place; before this change they were accepted in any order and
/// repeated.
#[test]
fn server_finalization_pdus_are_accepted_only_in_order_and_once() {
    let packets = server_packets();
    let (sync, coop, granted, font) = (&packets[10], &packets[11], &packets[12], &packets[13]);

    let mut s = finalizing_session();
    for p in [sync, coop, granted, font] {
        s.feed(p).unwrap();
    }
    assert_eq!(s.state(), State::Active);

    // Every other order, a repeat or a missing PDU is refused at the first PDU out of turn.
    let bad: [&[&Vec<u8>]; 8] = [
        &[coop],
        &[granted],
        &[font],
        &[sync, sync],
        &[sync, granted],
        &[sync, coop, coop],
        &[sync, coop, font],
        &[sync, coop, granted, granted],
    ];
    for order in bad {
        let mut s = finalizing_session();
        let result = order.iter().try_for_each(|p| s.feed(p));
        assert!(
            result.is_err(),
            "accepted {} PDUs out of order",
            order.len()
        );
        assert_eq!(s.state(), State::Failed);
    }
}

/// A fresh Deactivation-Reactivation starts the order again.
#[test]
fn finalization_order_restarts_after_deactivate_all() {
    use rdpkit::redirect::DeactivateAll;
    use rdpkit::share::SERVER_CHANNEL_ID;
    let packets = server_packets();
    let mut s = finalizing_session();
    for p in &packets[10..14] {
        s.feed(p).unwrap();
    }
    s.feed(&indication(
        IO,
        &DeactivateAll::new(SERVER_CHANNEL_ID, SHARE_ID)
            .encode()
            .unwrap(),
    ))
    .unwrap();
    s.feed(&packets[9]).unwrap();
    assert!(
        s.feed(&packets[11]).is_err(),
        "Cooperate before Synchronize"
    );
}

fn response_with(edit: impl FnOnce(&mut Vec<ServerBlock>)) -> Vec<u8> {
    let rsp = ConnectResponse::decode(&connect_response(0, 0)).unwrap();
    let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    edit(&mut gcc.blocks);
    ConnectResponse {
        user_data: gcc.encode().unwrap(),
        ..rsp
    }
    .encode()
    .unwrap()
}

/// A5: the channelIdArray corresponds in position to the requested channels (2.2.1.4.4), and the
/// server echoes the requested protocols in the Server Core Data so that the client can tell the
/// negotiation was not tampered with (3.2.5.3.4).
#[test]
fn connect_response_is_checked_against_the_request() {
    use rdpkit::gcc::{ServerCoreData, ServerNetworkData};
    let feed_response = |response: &[u8]| {
        let mut s = Session::new(config()).unwrap();
        s.feed(&CONNECTION_CONFIRM).unwrap();
        s.feed(response).map(|()| s.state())
    };
    // The unmodified response: three channels requested, three granted.
    assert_eq!(
        feed_response(&connect_response(0, 0)),
        Ok(State::AwaitAttachUserConfirm)
    );
    // One identifier too many, one too few.
    for ids in [vec![1004, 1005, 1006, 1007], vec![1004, 1005]] {
        let r = response_with(|blocks| {
            for b in blocks {
                if let ServerBlock::Network(n) = b {
                    *n = ServerNetworkData {
                        mcs_channel_id: n.mcs_channel_id,
                        channel_ids: ids.clone(),
                    };
                }
            }
        });
        assert!(feed_response(&r).is_err(), "{} identifiers", ids.len());
    }
    // The echoed protocols differ from the request (which asked for PROTOCOL_RDP).
    let r = response_with(|blocks| {
        for b in blocks {
            if let ServerBlock::Core(c) = b {
                *c = ServerCoreData {
                    client_requested_protocols: Some(1),
                    ..*c
                };
            }
        }
    });
    assert_eq!(
        feed_response(&r),
        Err(Error::Invalid("clientRequestedProtocols"))
    );
    // Absent means PROTOCOL_RDP, which is what was asked.
    let r = response_with(|blocks| {
        for b in blocks {
            if let ServerBlock::Core(c) = b {
                c.client_requested_protocols = None;
                c.early_capability_flags = None;
            }
        }
    });
    assert_eq!(feed_response(&r), Ok(State::AwaitAttachUserConfirm));
}

#[test]
fn echoed_protocols_must_match_a_tls_request() {
    use rdpkit::gcc::ServerCoreData;
    let mut cfg = config();
    cfg.connection_request.neg_req = Some(NegReq {
        flags: 0,
        requested_protocols: 3,
    });
    let go = |echo: u32| {
        let mut s = Session::new(cfg.clone()).unwrap();
        let cc = ConnectionConfirm::with_neg_data(
            0,
            0x1234,
            NegData::Response {
                flags: 0,
                selected_protocol: 2,
            },
        )
        .encode()
        .unwrap();
        s.feed(&cc).unwrap();
        s.security_upgrade_done().unwrap();
        let r = response_with(|blocks| {
            for b in blocks {
                if let ServerBlock::Core(c) = b {
                    *c = ServerCoreData {
                        client_requested_protocols: Some(echo),
                        ..*c
                    };
                }
            }
        });
        s.feed(&r).map(|()| s.state())
    };
    assert_eq!(go(3), Ok(State::AwaitAttachUserConfirm));
    assert!(go(0).is_err());
    assert!(go(1).is_err());
}

#[test]
#[ignore = "not implemented: a bridge exists (scripts/hvsock_bridge.py) but the Windows guest served no RDP over a Hyper-V socket (docs/notes/live-hvsocket.md)"]
fn stream_reaches_active_session_over_hv_socket() {
    unimplemented!("rdp.transport: the Hyper-V socket route");
}

// ---- the pre-connection PDU (MS-RDPEPS) ahead of the Connection Request ---------------------------

/// MS-RDPEPS 4, third example: the Hyper-V pre-connection PDU (122 octets), verbatim; the same
/// octets as `tests/preconnect.rs::V2_HYPERV`.
const PRECONNECT_HYPERV: &str = "7a 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 \
    34 00 42 00 41 00 31 00 42 00 36 00 44 00 42 00 44 00 2d 00 38 00 39 00 41 00 43 00 2d 00 34 00 \
    36 00 33 00 30 00 2d 00 41 00 37 00 33 00 37 00 2d 00 43 00 34 00 42 00 43 00 43 00 33 00 42 00 \
    42 00 39 00 39 00 46 00 42 00 3b 00 45 00 6e 00 68 00 61 00 6e 00 63 00 65 00 64 00 4d 00 6f 00 \
    64 00 65 00 3d 00 31 00 00 00";
const VM_GUID: &str = "BA1B6DBD-89AC-4630-A737-C4BCC3BB99FB";

#[test]
fn preconnection_pdu_is_the_first_transmit_item_and_not_tpkt_framed() {
    let blob = hex(PRECONNECT_HYPERV);
    assert_eq!(blob.len(), 122);
    let mut s = Session::new(config()).unwrap();
    s.set_preconnection(&PreconnectionPdu::hyperv(VM_GUID, true).unwrap())
        .unwrap();
    let (_, out) = drain(&mut s);
    // Two separate items: the PDU, then the unchanged Connection Request as one whole TPKT.
    assert_eq!(out.len(), 2);
    assert_eq!(out[0], blob);
    assert_eq!(out[1], x224_request().encode().unwrap());
    // The first item is not a TPKT (version octet 3): its own cbSize is its length.
    assert_ne!(out[0][0], 3);
    assert_eq!(
        usize::try_from(u32::from_le_bytes([
            out[0][0], out[0][1], out[0][2], out[0][3]
        ]))
        .unwrap(),
        out[0].len()
    );
    assert_eq!(out[1][0], 3);
    assert_eq!(
        usize::from(u16::from_be_bytes([out[1][2], out[1][3]])),
        out[1].len()
    );
    // Nothing is expected back: the first octets fed are still the Connection Confirm, and the
    // session goes on to the Connect Initial as it would without the PDU.
    let cc = ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol: 0,
        },
    )
    .encode()
    .unwrap();
    s.feed(&cc).unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
    let (_, out) = drain(&mut s);
    assert_eq!(out.len(), 1);
    assert!(ConnectInitial::decode(&out[0]).is_ok());
}

#[test]
fn without_a_preconnection_pdu_the_first_item_is_the_connection_request() {
    let mut s = Session::new(config()).unwrap();
    let (_, out) = drain(&mut s);
    assert_eq!(out, [x224_request().encode().unwrap()]);
}

#[test]
fn a_v1_preconnection_pdu_is_sent_the_same_way() {
    let mut s = Session::new(config()).unwrap();
    let v1 = PreconnectionPdu::V1 { id: 0xEEC6_99EB };
    s.set_preconnection(&v1).unwrap();
    let (_, out) = drain(&mut s);
    // MS-RDPEPS 4, first example, verbatim.
    assert_eq!(
        out[0],
        hex("10 00 00 00 00 00 00 00 01 00 00 00 eb 99 c6 ee")
    );
    assert_eq!(out.len(), 2);
}

#[test]
fn the_preconnection_pdu_must_precede_everything_and_only_once() {
    let pdu = PreconnectionPdu::hyperv(VM_GUID, false).unwrap();
    // Twice.
    let mut s = Session::new(config()).unwrap();
    s.set_preconnection(&pdu).unwrap();
    assert!(matches!(s.set_preconnection(&pdu), Err(Error::Invalid(_))));
    assert_eq!(drain(&mut s).1.len(), 2, "the refused call queued nothing");
    // After the Connection Request was taken from the queue.
    let mut s = Session::new(config()).unwrap();
    assert!(s.poll_transmit().is_some());
    assert!(matches!(s.set_preconnection(&pdu), Err(Error::Invalid(_))));
    assert!(s.poll_transmit().is_none());
    // After the Connection Confirm, even with the queue full again.
    let mut s = Session::new(config()).unwrap();
    let cc = ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol: 0,
        },
    )
    .encode()
    .unwrap();
    s.feed(&cc).unwrap();
    assert!(matches!(s.set_preconnection(&pdu), Err(Error::Invalid(_))));
    // A blob that cannot be encoded is an error and queues nothing.
    let mut s = Session::new(config()).unwrap();
    let bad = PreconnectionPdu::V2 {
        id: 0,
        pcb: "a\0b".into(),
    };
    assert!(s.set_preconnection(&bad).is_err());
    assert_eq!(drain(&mut s).1.len(), 1);
}

#[test]
fn the_vm_guid_is_not_in_debug_output() {
    let mut s = Session::new(config()).unwrap();
    s.set_preconnection(&PreconnectionPdu::hyperv(VM_GUID, true).unwrap())
        .unwrap();
    assert!(!format!("{s:?}").contains("BA1B6DBD"));
}
