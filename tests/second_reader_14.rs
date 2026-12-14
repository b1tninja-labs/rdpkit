//! Second independent reading, part 14 (see `docs/notes/second-reader.md`): what the last round of
//! the server derived. The Initiate Multitransport Request and Response PDUs (MS-RDPBCGR 2.2.15.1,
//! 2.2.15.2), the Heartbeat PDU (2.2.16.1), the multitransport tunnel PDUs `TunnelServer` sends and
//! reads (MS-RDPEMT 2.2.1.1, 2.2.1.1.1, 2.2.2.1 to 2.2.2.3, 3.1.5.x, 3.2.5.1, 4.1, 4.2), the RDP 6.1
//! compression sender (MS-RDPEGDI 2.2.2.4.1, 2.2.2.4.1.1, 3.1.8.2.1, 3.1.8.2.2.2), the fast-path
//! output compression field (MS-RDPBCGR 2.2.9.1.2.1, 3.3.5.9.3, 3.2.5.9.3.1), the compressed
//! slow-path Share Data Header (2.2.8.1.1.1.2, 3.1.8.2.1) and the Auto-Detect request and response
//! PDUs of the connect-time phase and after it (2.2.14.1.1 to 2.2.14.1.5, 2.2.14.2.1 to 2.2.14.2.3,
//! 2.2.14.3, 2.2.14.4, 3.3.5.14).
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`, by
//! section reference: the search index of the store had a schema version the reader did not accept, so
//! no `openspecs_search` was used), not from the code or the module tests. Every expectation is a
//! hand-typed octet string or constant, with values different from the specification's dumps and from
//! `tests/server_session_transport.rs` and `tests/tunnel_server.rs`. The client's answers are typed by
//! hand and wrapped in an MCS Send Data Request; the RDP 6.1 level-1 receiver is written again here
//! from MS-RDPEGDI 2.2.2.4.1 and 3.1.8.2.1 (a history, an offset, `MatchOutputOffset` relative to the
//! output) so the sender is read by a decoder that is not the crate's.
//!
//! Since 2026-12-13 the sender chains level 2 when it shrinks the level-1 output. That stage is undone
//! with the crate's 64K MPPC decompressor; the level-1 octets under it are still the hand-typed ones.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty,
    clippy::unreadable_literal
)]

use rdpkit::bulk::{MppcDecompressor, MppcKind, Rdp6BitOrder, Rdp6Decompressor};
use rdpkit::caps::CapabilitySet;
use rdpkit::fastpath::UpdateCode;
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT, Password};
use rdpkit::mcs::ConnectInitial;
use rdpkit::redirect::{
    AutoDetectResponse, BwResultsKind, HeartbeatPdu, MultitransportResult, NetCharForm,
    RequestedProtocol, SOFTSYNC_TCP_TO_UDP, SecurityCookie, TRANSPORTTYPE_UDPFECL,
    TRANSPORTTYPE_UDPFECR,
};
use rdpkit::server_session::{
    MeasureKind, PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession, ServerState,
};
use rdpkit::session::{Config, Event, McsPdu, Session, State, client_info};
use rdpkit::tunnel::{
    MultitransportRequestData, Subheader, TunnelKind, TunnelPdu, TunnelServer, TunnelServerEvent,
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

/// MS-RDPBCGR 4.1.3: the Connect Initial the harness edits (channels rdpdr, cliprdr, rdpsnd).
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

fn edited_gcc(edit: impl FnOnce(&mut Vec<ClientBlock>)) -> Vec<u8> {
    let initial = ConnectInitial::decode(&initial_dump()).unwrap();
    let mut req = ConferenceCreateRequest::decode(&initial.user_data).unwrap();
    edit(&mut req.blocks);
    req.encode().unwrap()
}

fn client_config(user_data: Option<Vec<u8>>) -> Config {
    let mut initial = ConnectInitial::decode(&initial_dump()).unwrap();
    if let Some(u) = user_data {
        initial.user_data = u;
    }
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: b"Cookie: mstshash=zed\r\n".to_vec(),
            neg_req: Some(NegReq {
                flags: 0,
                requested_protocols: PROTOCOL_SSL,
            }),
            correlation_id: None,
        },
        connect_initial: initial,
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

struct Pair {
    client: Session,
    server: ServerSession,
    client_events: Vec<Event>,
    server_events: Vec<ServerEvent>,
}

impl Pair {
    fn with(config: Config, server: ServerConfig) -> Self {
        let mut client = Session::new(config).unwrap();
        client
            .set_client_info(client_info("DOM", "bob", Password::new("not-a-real-pw")))
            .unwrap();
        Self {
            client,
            server: ServerSession::new(server).unwrap(),
            client_events: Vec::new(),
            server_events: Vec::new(),
        }
    }

    fn drain_events(&mut self) {
        while let Some(e) = self.client.poll_event() {
            self.client_events.push(e);
        }
        while let Some(e) = self.server.poll_event() {
            self.server_events.push(e);
        }
    }

    fn run(&mut self) {
        loop {
            let mut moved = false;
            while let Some(p) = self.client.poll_transmit() {
                moved = true;
                self.server.feed(&p).unwrap();
            }
            while let Some(p) = self.server.poll_transmit() {
                moved = true;
                self.client.feed(&p).unwrap();
            }
            self.drain_events();
            if !moved {
                break;
            }
        }
    }

    fn through_security_upgrade(&mut self) {
        self.run();
        self.client.security_upgrade_done().unwrap();
        self.server.security_upgrade_done().unwrap();
        self.run();
    }

    /// Hand the octets the client would send on the message channel to the server.
    fn client_says(&mut self, flags: u16, body: &[u8]) {
        let mut user_data = flags.to_le_bytes().to_vec();
        user_data.extend_from_slice(&[0, 0]);
        user_data.extend_from_slice(body);
        let pk = McsPdu::SendData {
            indication: false,
            initiator: self.server.user_channel_id(),
            channel_id: self.server.message_channel_id(),
            data_priority: 1,
            segmentation: 3,
            user_data,
        }
        .to_packet()
        .unwrap();
        self.server.feed(&pk).unwrap();
        self.drain_events();
    }

    /// Everything the server queued, as (channel, user data).
    fn sent(&mut self) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        while let Some(pk) = self.server.poll_transmit() {
            out.push(indication(&pk));
        }
        out
    }
}

/// The user data of the Send Data Indication a server packet carries, with its channel id.
fn indication(pk: &[u8]) -> (u16, Vec<u8>) {
    let McsPdu::SendData {
        indication: true,
        channel_id,
        initiator,
        user_data,
        ..
    } = McsPdu::decode(&pk[7..]).unwrap()
    else {
        panic!("not a Send Data Indication")
    };
    assert_eq!(initiator, 1002, "the server channel id (3.3.5.15.1)");
    (channel_id, user_data)
}

const ALL_TRANSPORTS: u32 = TRANSPORTTYPE_UDPFECR | TRANSPORTTYPE_UDPFECL | SOFTSYNC_TCP_TO_UDP;

/// A client that asks for the message channel and multitransport, against a server that answers
/// with all of it. The client does not answer auto-detect requests by itself.
fn mt_pair() -> Pair {
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut p = Pair::with(
        client_config(Some(gcc)),
        ServerConfig {
            multitransport: Some(ALL_TRANSPORTS),
            share_id: 0x0C0D_0E0F,
            ..ServerConfig::default()
        },
    );
    p.client.set_multitransport_request(ALL_TRANSPORTS).unwrap();
    p
}

fn active_mt_pair() -> Pair {
    let mut p = mt_pair();
    p.through_security_upgrade();
    assert_eq!(p.server.state(), ServerState::Active);
    assert_eq!(p.client.state(), State::Active);
    p
}

fn held_mt_pair() -> Pair {
    let mut p = mt_pair();
    p.server.hold_for_connect_time_autodetect(true).unwrap();
    p.through_security_upgrade();
    assert_eq!(p.server.state(), ServerState::ConnectTimeAutoDetect);
    // Nothing was sent after the held licence.
    assert!(p.server.poll_transmit().is_none());
    p
}

const COOKIE_A: [u8; 16] = [
    0xC3, 0x5A, 0x91, 0x0F, 0x72, 0xE8, 0x24, 0xB6, 0x4D, 0x1E, 0x88, 0xA7, 0x03, 0xF9, 0x6B, 0xD2,
];
const COOKIE_B: [u8; 16] = [
    0x08, 0x19, 0x2A, 0x3B, 0x4C, 0x5D, 0x6E, 0x7F, 0x80, 0x91, 0xA2, 0xB3, 0xC4, 0xD5, 0xE6, 0xF7,
];

// =============================================================================================
// MS-RDPBCGR 2.2.15.1, 2.2.15.2, 3.3.5.15: multitransport initiation
// =============================================================================================

#[test]
fn the_initiate_multitransport_request_octets_of_2_2_15_1() {
    let mut p = active_mt_pair();
    // requestId 0x0A0B0C0D, UDPFECL (requestedProtocol 0x02: the protocol values of 2.2.15.1 are
    // 0x01 and 0x02, not the TRANSPORTTYPE bits of 2.2.1.4.6), the cookie of 16 octets.
    p.server
        .send_multitransport_request(
            0x0A0B_0C0D,
            RequestedProtocol::UdpFecLossy,
            SecurityCookie(COOKIE_A),
        )
        .unwrap();
    let sent = p.sent();
    assert_eq!(sent.len(), 1);
    let (channel, data) = &sent[0];
    // Only on the message channel (2.2.15.1), the initiator is the server channel (checked in
    // `indication`, 3.3.5.15.1).
    assert_eq!(*channel, p.server.message_channel_id());
    let mut want = vec![
        // Basic Security Header: flags SEC_TRANSPORT_REQ 0x0002 (not SEC_ENCRYPT), flagsHi.
        0x02, 0x00, 0x00, 0x00, // requestId
        0x0D, 0x0C, 0x0B, 0x0A, // requestedProtocol, reserved
        0x02, 0x00, 0x00, 0x00,
    ];
    want.extend_from_slice(&COOKIE_A);
    assert_eq!(*data, want);
    assert_eq!(want.len(), 4 + 24);
    // The client reads the same fields back.
    let mut pk = Vec::new();
    // (rebuild the packet the server sent: feed the same octets to the client)
    let rebuilt = McsPdu::SendData {
        indication: true,
        initiator: 1002,
        channel_id: *channel,
        data_priority: 0,
        segmentation: 3,
        user_data: data.clone(),
    }
    .to_packet()
    .unwrap();
    pk.extend_from_slice(&rebuilt);
    p.client.feed(&pk).unwrap();
    p.drain_events();
    let got = p
        .client_events
        .iter()
        .find_map(|e| match e {
            Event::Multitransport(r) => Some(*r),
            _ => None,
        })
        .expect("the client reports the request");
    assert_eq!(got.request_id, 0x0A0B_0C0D);
    assert_eq!(got.requested_protocol, RequestedProtocol::UdpFecLossy);
    assert_eq!(got.security_cookie, SecurityCookie(COOKIE_A));

    // The reliable protocol is 0x01.
    p.server
        .send_multitransport_request(
            0x0000_0101,
            RequestedProtocol::UdpFecReliable,
            SecurityCookie(COOKIE_B),
        )
        .unwrap();
    let (_, data) = &p.sent()[0];
    assert_eq!(&data[..4], &[0x02, 0x00, 0x00, 0x00]);
    assert_eq!(
        &data[4..12],
        &[0x01, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00]
    );
    assert_eq!(&data[12..], &COOKIE_B);
}

#[test]
fn at_most_one_request_per_sideband_channel_type() {
    // 3.3.5.15.1: a single request per type of sideband channel, so two at most.
    let mut p = active_mt_pair();
    let c = SecurityCookie(COOKIE_A);
    p.server
        .send_multitransport_request(50, RequestedProtocol::UdpFecReliable, c)
        .unwrap();
    assert!(
        p.server
            .send_multitransport_request(51, RequestedProtocol::UdpFecReliable, c)
            .is_err()
    );
    p.server
        .send_multitransport_request(52, RequestedProtocol::UdpFecLossy, c)
        .unwrap();
    assert!(
        p.server
            .send_multitransport_request(53, RequestedProtocol::UdpFecLossy, c)
            .is_err()
    );
    assert!(
        p.server
            .send_multitransport_request(54, RequestedProtocol::UdpFecReliable, c)
            .is_err()
    );
    // Two went out, nothing for the refused ones.
    assert_eq!(p.sent().len(), 2);
    assert_eq!(p.server.multitransport_requests().len(), 2);
}

#[test]
fn the_initiate_multitransport_response_is_read_from_its_octets() {
    let mut p = active_mt_pair();
    p.server
        .send_multitransport_request(
            0x0A0B_0C0D,
            RequestedProtocol::UdpFecLossy,
            SecurityCookie(COOKIE_A),
        )
        .unwrap();
    p.server
        .send_multitransport_request(
            0x0000_0101,
            RequestedProtocol::UdpFecReliable,
            SecurityCookie(COOKIE_B),
        )
        .unwrap();
    let _ = p.sent();
    // SEC_TRANSPORT_RSP (0x0004), requestId, hrResponse S_OK (0).
    p.client_says(0x0004, &[0x0D, 0x0C, 0x0B, 0x0A, 0x00, 0x00, 0x00, 0x00]);
    assert!(matches!(
        p.server_events.last(),
        Some(ServerEvent::MultitransportResponse {
            request_id: 0x0A0B_0C0D,
            result: MultitransportResult::Ok,
            requested_protocol: Some(RequestedProtocol::UdpFecLossy),
        })
    ));
    // S_OK leaves the request outstanding for the tunnel.
    assert_eq!(p.server.multitransport_requests().len(), 2);
    // E_ABORT (0x80004004) for the other one: no tunnel will come for it.
    p.client_says(0x0004, &[0x01, 0x01, 0x00, 0x00, 0x04, 0x40, 0x00, 0x80]);
    assert!(matches!(
        p.server_events.last(),
        Some(ServerEvent::MultitransportResponse {
            request_id: 0x0000_0101,
            result: MultitransportResult::Abort,
            requested_protocol: Some(RequestedProtocol::UdpFecReliable),
        })
    ));
    let left = p.server.multitransport_requests();
    assert_eq!(left.len(), 1);
    assert_eq!(left[0].request_id, 0x0A0B_0C0D);
    // An id nobody sent is reported without a protocol.
    p.client_says(0x0004, &[0x77, 0x00, 0x00, 0x00, 0x04, 0x40, 0x00, 0x80]);
    assert!(matches!(
        p.server_events.last(),
        Some(ServerEvent::MultitransportResponse {
            request_id: 0x77,
            result: MultitransportResult::Abort,
            requested_protocol: None,
        })
    ));
}

// =============================================================================================
// MS-RDPBCGR 2.2.16.1: the Heartbeat PDU
// =============================================================================================

#[test]
fn the_heartbeat_pdu_octets_of_2_2_16_1() {
    let mut p = active_mt_pair();
    p.server.send_heartbeat(0x1E, 0x07, 0x0B).unwrap();
    p.server.send_heartbeat(0xFF, 0x00, 0xFF).unwrap();
    let sent = p.sent();
    assert_eq!(sent.len(), 2);
    for (channel, _) in &sent {
        assert_eq!(*channel, p.server.message_channel_id());
    }
    // Basic Security Header with SEC_HEARTBEAT (0x4000), flagsHi 0; then reserved 0, period,
    // count1, count2. Not encrypted (SEC_ENCRYPT 0x0008 clear).
    assert_eq!(sent[0].1, [0x00, 0x40, 0x00, 0x00, 0x00, 0x1E, 0x07, 0x0B]);
    assert_eq!(sent[1].1, [0x00, 0x40, 0x00, 0x00, 0x00, 0xFF, 0x00, 0xFF]);
    // The client reads the three counters in the right places.
    let rebuilt = McsPdu::SendData {
        indication: true,
        initiator: 1002,
        channel_id: sent[0].0,
        data_priority: 0,
        segmentation: 3,
        user_data: sent[0].1.clone(),
    }
    .to_packet()
    .unwrap();
    p.client.feed(&rebuilt).unwrap();
    p.drain_events();
    assert!(p.client_events.iter().any(|e| matches!(
        e,
        Event::Heartbeat(HeartbeatPdu {
            period: 0x1E,
            count1: 0x07,
            count2: 0x0B
        })
    )));
}

// =============================================================================================
// MS-RDPEMT: the tunnel PDUs the server sends and reads
// =============================================================================================

fn store() -> Vec<MultitransportRequestData> {
    vec![
        MultitransportRequestData {
            request_id: 0x0A0B_0C0D,
            requested_protocol: RequestedProtocol::UdpFecLossy,
            security_cookie: SecurityCookie(COOKIE_A),
        },
        MultitransportRequestData {
            request_id: 0x0000_0101,
            requested_protocol: RequestedProtocol::UdpFecReliable,
            security_cookie: SecurityCookie(COOKIE_B),
        },
    ]
}

/// The octets of a Tunnel Create Request (2.2.2.1): Action and Flags 0x00, PayloadLength 24,
/// HeaderLength 4, RequestID, Reserved 0, SecurityCookie.
fn create_request(id: [u8; 4], cookie: &[u8; 16]) -> Vec<u8> {
    let mut v = vec![0x00, 0x18, 0x00, 0x04];
    v.extend_from_slice(&id);
    v.extend_from_slice(&[0, 0, 0, 0]);
    v.extend_from_slice(cookie);
    v
}

fn open_lossy() -> TunnelServer {
    let mut t = TunnelServer::new(TunnelKind::Lossy, &store());
    let out = t
        .handle(&create_request([0x0D, 0x0C, 0x0B, 0x0A], &COOKIE_A))
        .unwrap();
    assert_eq!(out.replies.len(), 1);
    t
}

fn open_reliable() -> TunnelServer {
    let mut t = TunnelServer::new(TunnelKind::Reliable, &store());
    t.handle(&create_request([0x01, 0x01, 0x00, 0x00], &COOKIE_B))
        .unwrap();
    t
}

#[test]
fn the_tunnel_create_request_is_read_and_answered_with_the_octets_of_2_2_2_1_and_2_2_2_2() {
    let mut t = TunnelServer::new(TunnelKind::Lossy, &store());
    let out = t
        .handle(&create_request([0x0D, 0x0C, 0x0B, 0x0A], &COOKIE_A))
        .unwrap();
    // Action 1 (create response), Flags 0, PayloadLength 4, HeaderLength 4, HrResponse S_OK.
    assert_eq!(out.replies, [vec![0x01, 0x04, 0x00, 0x04, 0, 0, 0, 0]]);
    assert_eq!(
        out.events,
        [TunnelServerEvent::Opened {
            request_id: 0x0A0B_0C0D,
            requested_protocol: RequestedProtocol::UdpFecLossy
        }]
    );
    assert!(t.is_open());
    assert_eq!(t.request().unwrap().request_id, 0x0A0B_0C0D);
    // The same octets decode as a response through the public decoder.
    assert!(matches!(
        TunnelPdu::decode(&out.replies[0]).unwrap(),
        TunnelPdu::CreateResponse { hr_response: 0 }
    ));
    // And the reliable tunnel takes the other request.
    let mut r = TunnelServer::new(TunnelKind::Reliable, &store());
    let out = r
        .handle(&create_request([0x01, 0x01, 0x00, 0x00], &COOKIE_B))
        .unwrap();
    assert_eq!(out.replies, [vec![0x01, 0x04, 0x00, 0x04, 0, 0, 0, 0]]);
    assert!(r.is_open());
}

#[test]
fn a_create_request_that_does_not_match_is_answered_with_an_unsuccessful_hresult() {
    // 3.2.5.1: RequestID and SecurityCookie MUST be identical; with no match the server closes or
    // sends an unsuccessful HRESULT. Every single octet of the cookie, the id and the wrong
    // tunnel kind are refused.
    for at in 0..16 {
        let mut cookie = COOKIE_A;
        cookie[at] ^= 0x01;
        let mut t = TunnelServer::new(TunnelKind::Lossy, &store());
        let out = t
            .handle(&create_request([0x0D, 0x0C, 0x0B, 0x0A], &cookie))
            .unwrap();
        assert!(!t.is_open(), "cookie octet {at}");
        assert_eq!(out.replies.len(), 1);
        let r = &out.replies[0];
        assert_eq!(&r[..4], &[0x01, 0x04, 0x00, 0x04]);
        // HRESULT severity bit: unsuccessful.
        assert!(
            i32::from_le_bytes([r[4], r[5], r[6], r[7]]) < 0,
            "octet {at}"
        );
        assert!(matches!(
            out.events[0],
            TunnelServerEvent::Refused {
                request_id: 0x0A0B_0C0D
            }
        ));
    }
    let mut t = TunnelServer::new(TunnelKind::Lossy, &store());
    t.handle(&create_request([0x0E, 0x0C, 0x0B, 0x0A], &COOKIE_A))
        .unwrap();
    assert!(!t.is_open());
    // Another request's id with this request's cookie.
    let mut t = TunnelServer::new(TunnelKind::Reliable, &store());
    t.handle(&create_request([0x01, 0x01, 0x00, 0x00], &COOKIE_A))
        .unwrap();
    assert!(!t.is_open());
    // After a refusal nothing is accepted any more.
    assert!(
        t.handle(&create_request([0x01, 0x01, 0x00, 0x00], &COOKIE_B))
            .is_err()
    );
    // An empty store opens nothing.
    let mut e = TunnelServer::new(TunnelKind::Reliable, &[]);
    e.handle(&create_request([0x01, 0x01, 0x00, 0x00], &COOKIE_B))
        .unwrap();
    assert!(!e.is_open());
}

#[test]
fn the_server_sends_and_accepts_nothing_before_the_create_request_matched() {
    // 3.1.5.5: the protocol MUST begin with the Tunnel Create Request; the server MUST NOT send any
    // data before the successful response.
    let mut t = TunnelServer::new(TunnelKind::Reliable, &store());
    assert!(t.encode_data(&[1, 2, 3]).is_err());
    assert!(t.bandwidth_start().is_err());
    assert!(t.bandwidth_stop().is_err());
    assert!(
        t.network_characteristics_result(NetCharForm::BaseAndAverageRtt {
            base_rtt: 1,
            average_rtt: 2
        })
        .is_err()
    );
    // Data from the client before the request: an error that leaves the tunnel usable.
    assert!(
        t.handle(&[0x02, 0x03, 0x00, 0x04, 0xAA, 0xBB, 0xCC])
            .is_err()
    );
    assert!(!t.is_open());
    let out = t
        .handle(&create_request([0x01, 0x01, 0x00, 0x00], &COOKIE_B))
        .unwrap();
    assert_eq!(out.replies.len(), 1);
    assert!(t.is_open());
    // A second Create Request on an open tunnel is not for a server in that phase.
    assert!(
        t.handle(&create_request([0x01, 0x01, 0x00, 0x00], &COOKIE_B))
            .is_err()
    );
}

#[test]
fn tunnel_data_pdus_carry_the_header_of_2_2_1_1() {
    let t = open_reliable();
    // Action 2 (data), Flags 0, PayloadLength 5, HeaderLength 4 (no subheaders), the payload.
    assert_eq!(
        t.encode_data(&[0xDE, 0xAD, 0xBE, 0xEF, 0x07]).unwrap(),
        [0x02, 0x05, 0x00, 0x04, 0xDE, 0xAD, 0xBE, 0xEF, 0x07]
    );
    // The two-octet PayloadLength is little-endian: 300 octets.
    let big = t.encode_data(&[0x5A; 300]).unwrap();
    assert_eq!(&big[..4], &[0x02, 0x2C, 0x01, 0x04]);
    assert_eq!(big.len(), 304);
    // The server reads data from the client: the payload is the HigherLayerData after the header.
    let mut r = open_reliable();
    let out = r
        .handle(&[0x02, 0x03, 0x00, 0x04, 0x10, 0x20, 0x30])
        .unwrap();
    assert_eq!(
        out.events,
        [TunnelServerEvent::Data(vec![0x10, 0x20, 0x30])]
    );
    assert!(out.replies.is_empty());
}

/// The sequence number of the subheader that follows a header of `header_len` octets.
fn seq_at(pdu: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([pdu[at], pdu[at + 1]])
}

#[test]
fn bandwidth_measure_start_and_stop_ride_in_subheaders_of_2_2_1_1_1() {
    // Reliable tunnel: requestType 0x0014 and 0x0429. Subheader = SubHeaderLength 6 (the whole
    // RDP_BW_START), SubHeaderType 0 (autodetect request), sequenceNumber, requestType; the tunnel
    // HeaderLength is 4 + 6 = 10 and PayloadLength 0.
    let mut t = open_reliable();
    let start = t.bandwidth_start().unwrap();
    assert_eq!(&start[..6], &[0x02, 0x00, 0x00, 0x0A, 0x06, 0x00]);
    assert_eq!(&start[8..], &[0x14, 0x00]);
    assert_eq!(start.len(), 10);
    let sn = seq_at(&start, 6);
    let stop = t.bandwidth_stop().unwrap();
    assert_eq!(&stop[..6], &[0x02, 0x00, 0x00, 0x0A, 0x06, 0x00]);
    assert_eq!(&stop[8..], &[0x29, 0x04]);
    assert_eq!(stop.len(), 10);
    let _ = sn;

    // Lossy tunnel: 0x0114 and 0x0629, and the Stop repeats the Start's sequence number (the
    // client compares it with the one it stored, 3.2.5.14).
    let mut l = open_lossy();
    let start = l.bandwidth_start().unwrap();
    assert_eq!(&start[..6], &[0x02, 0x00, 0x00, 0x0A, 0x06, 0x00]);
    assert_eq!(&start[8..], &[0x14, 0x01]);
    let stop = l.bandwidth_stop().unwrap();
    assert_eq!(&stop[..6], &[0x02, 0x00, 0x00, 0x0A, 0x06, 0x00]);
    assert_eq!(&stop[8..], &[0x29, 0x06]);
    assert_eq!(seq_at(&stop, 6), seq_at(&start, 6));
    // A second measurement uses a different sequence number.
    let again = l.bandwidth_start().unwrap();
    assert_ne!(seq_at(&again, 6), seq_at(&start, 6));
    // A Stop without a Start is refused.
    let mut f = open_reliable();
    assert!(f.bandwidth_stop().is_err());

    // The same octets read back through the public decoder.
    match TunnelPdu::decode(&start).unwrap() {
        TunnelPdu::Data {
            subheaders,
            payload,
        } => {
            assert!(payload.is_empty());
            assert_eq!(subheaders.len(), 1);
            assert!(matches!(subheaders[0], Subheader::AutoDetectRequest(_)));
        }
        other => panic!("{other:?}"),
    }
}

#[test]
fn bandwidth_measure_results_are_read_from_a_subheader_of_2_2_14_2_2() {
    let mut t = open_lossy();
    let start = t.bandwidth_start().unwrap();
    let sn = seq_at(&start, 6).to_le_bytes();
    // A reply: RDP_TUNNEL_HEADER (data, no payload, HeaderLength 4 + 14), then the 14-octet
    // RDP_BW_RESULTS: headerLength 0x0E, headerTypeId 1 (response), sequenceNumber, responseType
    // 0x000B, timeDelta 125, byteCount 62,500.
    let reply = |sn: [u8; 2], rt: [u8; 2]| {
        vec![
            0x02, 0x00, 0x00, 0x12, 0x0E, 0x01, sn[0], sn[1], rt[0], rt[1], 0x7D, 0x00, 0x00, 0x00,
            0x24, 0xF4, 0x00, 0x00,
        ]
    };
    // Another sequence number: ignored (a lossy answer may be late), no event.
    let wrong = [sn[0].wrapping_add(1), sn[1]];
    let out = t.handle(&reply(wrong, [0x0B, 0x00])).unwrap();
    assert!(out.events.is_empty());
    // The connect-time responseType 0x0003 does not belong in a tunnel.
    assert!(t.handle(&reply(sn, [0x03, 0x00])).is_err());
    // The right one: (62,500 * 8) / 125 = 4,000 kbit/s (3.3.5.14 step 3).
    let out = t.handle(&reply(sn, [0x0B, 0x00])).unwrap();
    assert_eq!(
        out.events,
        [TunnelServerEvent::BandwidthResults {
            sequence_number: u16::from_le_bytes(sn),
            time_delta: 125,
            byte_count: 62_500,
            bandwidth_kbps: Some(4000),
        }]
    );
    // The same results again are no longer the measurement in progress.
    let out = t.handle(&reply(sn, [0x0B, 0x00])).unwrap();
    assert!(out.events.is_empty());
    // A zero timeDelta gives no rate (no division by zero).
    let sn2 = seq_at(&t.bandwidth_start().unwrap(), 6).to_le_bytes();
    let mut zero = reply(sn2, [0x0B, 0x00]);
    zero[10..14].copy_from_slice(&[0, 0, 0, 0]);
    let out = t.handle(&zero).unwrap();
    assert!(matches!(
        out.events[0],
        TunnelServerEvent::BandwidthResults {
            time_delta: 0,
            bandwidth_kbps: None,
            ..
        }
    ));
    // Requests only a server sends are refused when a client sends them.
    let sneaky = [0x02, 0x00, 0x00, 0x0A, 0x06, 0x00, 0x00, 0x00, 0x14, 0x01];
    assert!(t.handle(&sneaky).is_err());
}

#[test]
fn network_characteristics_results_in_a_tunnel_have_the_lengths_of_2_2_14_1_5() {
    let mut t = open_reliable();
    // 0x08C0: baseRTT, bandwidth, averageRTT; headerLength 0x12; the tunnel HeaderLength is 4 + 18.
    let all = t
        .network_characteristics_result(NetCharForm::All {
            base_rtt: 23,
            bandwidth: 4000,
            average_rtt: 31,
        })
        .unwrap();
    assert_eq!(&all[..6], &[0x02, 0x00, 0x00, 0x16, 0x12, 0x00]);
    assert_eq!(&all[8..10], &[0xC0, 0x08]);
    assert_eq!(
        &all[10..],
        &[0x17, 0, 0, 0, 0xA0, 0x0F, 0, 0, 0x1F, 0, 0, 0]
    );
    let sn = seq_at(&all, 6);
    // 0x0840: baseRTT and averageRTT, headerLength 0x0E.
    let base = t
        .network_characteristics_result(NetCharForm::BaseAndAverageRtt {
            base_rtt: 5,
            average_rtt: 9,
        })
        .unwrap();
    assert_eq!(&base[..6], &[0x02, 0x00, 0x00, 0x12, 0x0E, 0x00]);
    assert_eq!(&base[8..10], &[0x40, 0x08]);
    assert_eq!(&base[10..], &[5, 0, 0, 0, 9, 0, 0, 0]);
    assert_eq!(seq_at(&base, 6), sn.wrapping_add(1));
    // 0x0880: bandwidth and averageRTT.
    let bw = t
        .network_characteristics_result(NetCharForm::BandwidthAndAverageRtt {
            bandwidth: 0x0001_0203,
            average_rtt: 77,
        })
        .unwrap();
    assert_eq!(&bw[..6], &[0x02, 0x00, 0x00, 0x12, 0x0E, 0x00]);
    assert_eq!(&bw[8..10], &[0x80, 0x08]);
    assert_eq!(&bw[10..], &[0x03, 0x02, 0x01, 0x00, 77, 0, 0, 0]);
}

// =============================================================================================
// MS-RDPBCGR 2.2.14: the Auto-Detect request and response PDUs
// =============================================================================================

/// The octets of an Auto-Detect Request PDU body after the 4 octets of the security header.
fn body_after_header(user_data: &[u8], flags: [u8; 2]) -> &[u8] {
    assert_eq!(
        &user_data[..2],
        &flags,
        "SEC_AUTODETECT_REQ in the Basic header"
    );
    assert_eq!(&user_data[2..4], &[0, 0], "flagsHi");
    &user_data[4..]
}

#[test]
fn connect_time_auto_detect_requests_have_the_octets_of_2_2_14_1() {
    let mut p = held_mt_pair();
    p.server.set_time_ms(5000);
    let pl1 = [0x6D, 0x01, 0xB8, 0x4F, 0x22, 0x90, 0xEE];
    let pl2 = [0xA5, 0x3C, 0x17];
    p.server.autodetect_rtt(MeasureKind::ConnectTime).unwrap();
    p.server
        .autodetect_bandwidth_start(MeasureKind::ConnectTime)
        .unwrap();
    p.server.autodetect_bandwidth_payload(pl1.to_vec()).unwrap();
    p.server.autodetect_bandwidth_stop(pl2.to_vec()).unwrap();
    let sent = p.sent();
    assert_eq!(sent.len(), 4);
    for (c, _) in &sent {
        assert_eq!(*c, p.server.message_channel_id());
    }
    let b: Vec<&[u8]> = sent
        .iter()
        .map(|(_, d)| body_after_header(d, [0x00, 0x10]))
        .collect();
    let s0 = u16::from_le_bytes([b[0][2], b[0][3]]);
    let s = |n: u16| s0.wrapping_add(n).to_le_bytes();
    // RTT Measure Request: headerLength 6, headerTypeId 0, sequenceNumber, requestType 0x1001.
    assert_eq!(b[0], [0x06, 0x00, s(0)[0], s(0)[1], 0x01, 0x10]);
    // Bandwidth Measure Start: requestType 0x1014.
    assert_eq!(b[1], [0x06, 0x00, s(1)[0], s(1)[1], 0x14, 0x10]);
    // Bandwidth Measure Payload: headerLength 8, requestType 0x0002, payloadLength, payload.
    let mut want = vec![0x08, 0x00, s(2)[0], s(2)[1], 0x02, 0x00, 0x07, 0x00];
    want.extend_from_slice(&pl1);
    assert_eq!(b[2], want.as_slice());
    // Bandwidth Measure Stop, connect-time: headerLength 8, requestType 0x002B, payloadLength > 0.
    let mut want = vec![0x08, 0x00, s(3)[0], s(3)[1], 0x2B, 0x00, 0x03, 0x00];
    want.extend_from_slice(&pl2);
    assert_eq!(b[3], want.as_slice());
    // A connect-time stop without payload is refused (payloadLength MUST be above zero).
    assert!(p.server.autodetect_bandwidth_stop(Vec::new()).is_err());
}

#[test]
fn continuous_auto_detect_requests_have_the_octets_of_2_2_14_1() {
    let mut p = active_mt_pair();
    p.server.set_time_ms(10);
    p.server.autodetect_rtt(MeasureKind::Continuous).unwrap();
    p.server
        .autodetect_bandwidth_start(MeasureKind::Continuous)
        .unwrap();
    // Payload messages belong to the connect-time phase (2.2.14.1.3, 2.2.14.2.2).
    assert!(
        p.server
            .autodetect_bandwidth_payload(vec![1, 2, 3])
            .is_err()
    );
    p.server.autodetect_bandwidth_stop(Vec::new()).unwrap();
    let sent = p.sent();
    assert_eq!(sent.len(), 3);
    let b: Vec<&[u8]> = sent
        .iter()
        .map(|(_, d)| body_after_header(d, [0x00, 0x10]))
        .collect();
    let s0 = u16::from_le_bytes([b[0][2], b[0][3]]);
    let s = |n: u16| s0.wrapping_add(n).to_le_bytes();
    assert_eq!(b[0], [0x06, 0x00, s(0)[0], s(0)[1], 0x01, 0x00]);
    assert_eq!(b[1], [0x06, 0x00, s(1)[0], s(1)[1], 0x14, 0x00]);
    // The refused payload used no sequence number; the stop carries no payloadLength (headerLength 6).
    assert_eq!(b[2], [0x06, 0x00, s(2)[0], s(2)[1], 0x29, 0x04]);
}

#[test]
fn auto_detect_responses_are_applied_and_the_result_message_is_built_from_them() {
    let mut p = held_mt_pair();
    p.server.set_time_ms(5000);
    p.server.autodetect_rtt(MeasureKind::ConnectTime).unwrap();
    p.server
        .autodetect_bandwidth_start(MeasureKind::ConnectTime)
        .unwrap();
    p.server.autodetect_bandwidth_payload(vec![9; 5]).unwrap();
    p.server.autodetect_bandwidth_stop(vec![8; 5]).unwrap();
    let sent = p.sent();
    let s0 = u16::from_le_bytes([sent[0].1[6], sent[0].1[7]]);
    let stop_seq = s0.wrapping_add(3);
    // RTT Measure Response (2.2.14.2.1): headerLength 6, headerTypeId 1, the request's sequence
    // number, responseType 0, 37 ms after the request.
    p.server.set_time_ms(5037);
    let s = s0.to_le_bytes();
    p.client_says(0x2000, &[0x06, 0x01, s[0], s[1], 0x00, 0x00]);
    assert!(matches!(
        p.server_events.last(),
        Some(ServerEvent::AutoDetectResponse(
            AutoDetectResponse::RttResponse { sequence_number }
        )) if *sequence_number == s0
    ));
    // Bandwidth Measure Results (2.2.14.2.2), responseType 0x0003, timeDelta 250, byteCount 31,250.
    let t = stop_seq.to_le_bytes();
    p.client_says(
        0x2000,
        &[
            0x0E, 0x01, t[0], t[1], 0x03, 0x00, 0xFA, 0x00, 0x00, 0x00, 0x12, 0x7A, 0x00, 0x00,
        ],
    );
    assert!(matches!(
        p.server_events.last(),
        Some(ServerEvent::AutoDetectResponse(
            AutoDetectResponse::BwResults {
                kind: BwResultsKind::ConnectTime,
                time_delta: 250,
                byte_count: 31_250,
                ..
            }
        ))
    ));
    // (31,250 * 8) / 250 = 1,000 kbit/s; the RTT sample is 37 ms (3.3.5.14).
    let n = p.server.network_characteristics();
    assert_eq!(n.base_rtt, Some(37));
    assert_eq!(n.average_rtt, Some(37));
    assert_eq!(n.bandwidth_kbps, Some(1000));
    // The Network Characteristics Result with all three fields: headerLength 0x12, requestType
    // 0x08C0, baseRTT, bandwidth, averageRTT.
    assert!(p.server.autodetect_send_result().unwrap());
    let sent = p.sent();
    let b = body_after_header(&sent[0].1, [0x00, 0x10]);
    let r = (stop_seq.wrapping_add(1)).to_le_bytes();
    assert_eq!(
        b,
        [
            0x12, 0x00, r[0], r[1], 0xC0, 0x08, 0x25, 0, 0, 0, 0xE8, 0x03, 0, 0, 0x25, 0, 0, 0
        ]
    );
    // Network Characteristics Sync (2.2.14.2.3): responseType 0x0018, bandwidth 2,500, rtt 12.
    p.client_says(
        0x2000,
        &[
            0x0E, 0x01, 0x7B, 0x00, 0x18, 0x00, 0xC4, 0x09, 0x00, 0x00, 0x0C, 0x00, 0x00, 0x00,
        ],
    );
    assert!(matches!(
        p.server_events.last(),
        Some(ServerEvent::AutoDetectResponse(
            AutoDetectResponse::NetCharSync {
                sequence_number: 0x7B,
                bandwidth: 2500,
                rtt: 12,
            }
        ))
    ));
    let n = p.server.network_characteristics();
    assert_eq!(
        (n.base_rtt, n.average_rtt, n.bandwidth_kbps),
        (Some(12), Some(12), Some(2500))
    );
    // The hold ends and the licence goes out followed by the Demand Active.
    p.server.finish_connect_time_autodetect().unwrap();
    assert!(p.server.finish_connect_time_autodetect().is_err());
    p.run();
    assert_eq!(p.server.state(), ServerState::Active);
}

#[test]
fn only_round_trip_times_give_the_base_and_average_form() {
    let mut p = active_mt_pair();
    p.server.set_time_ms(100);
    p.server.autodetect_rtt(MeasureKind::Continuous).unwrap();
    let first = p.sent();
    let s0 = u16::from_le_bytes([first[0].1[6], first[0].1[7]]);
    p.server.set_time_ms(119);
    let s = s0.to_le_bytes();
    p.client_says(0x2000, &[0x06, 0x01, s[0], s[1], 0x00, 0x00]);
    assert!(p.server.autodetect_send_result().unwrap());
    let sent = p.sent();
    let b = body_after_header(&sent[0].1, [0x00, 0x10]);
    let r = (s0.wrapping_add(1)).to_le_bytes();
    // 0x0840: baseRTT and averageRTT only, headerLength 0x0E.
    assert_eq!(
        b,
        [0x0E, 0x00, r[0], r[1], 0x40, 0x08, 19, 0, 0, 0, 19, 0, 0, 0]
    );
    // Continuous Bandwidth Measure Results use responseType 0x000B: timeDelta 500, byteCount 125,000.
    p.server
        .autodetect_bandwidth_start(MeasureKind::Continuous)
        .unwrap();
    p.server.autodetect_bandwidth_stop(Vec::new()).unwrap();
    let _ = p.sent();
    p.client_says(
        0x2000,
        &[
            0x0E, 0x01, 0x05, 0x00, 0x0B, 0x00, 0xF4, 0x01, 0x00, 0x00, 0x48, 0xE8, 0x01, 0x00,
        ],
    );
    assert!(matches!(
        p.server_events.last(),
        Some(ServerEvent::AutoDetectResponse(
            AutoDetectResponse::BwResults {
                kind: BwResultsKind::Continuous,
                time_delta: 500,
                byte_count: 125_000,
                ..
            }
        ))
    ));
    assert_eq!(
        p.server.network_characteristics().bandwidth_kbps,
        Some(2000)
    );
}

#[test]
fn nothing_is_sent_before_there_is_something_to_report() {
    // No average round-trip time yet: no result message (2.2.14.1.5 needs averageRTT in every form).
    let mut p = active_mt_pair();
    assert!(!p.server.autodetect_send_result().unwrap());
    assert!(p.sent().is_empty());
}

// =============================================================================================
// Bulk compression of the server's output
// =============================================================================================

fn caps_with_vc_flags(flags: u32) -> Vec<CapabilitySet> {
    let mut caps = rdpkit::session::default_capabilities(1024, 768);
    for c in &mut caps {
        if let CapabilitySet::VirtualChannel(v) = c {
            v.flags = flags;
        }
    }
    caps
}

/// A connection whose Client Info names compression type `t`, the server compressing.
fn compression_pair(t: u8) -> Pair {
    let mut config = client_config(None);
    config.capabilities = caps_with_vc_flags(1);
    let mut p = Pair::with(
        config,
        ServerConfig {
            share_id: 0x0C0D_0E0F,
            ..ServerConfig::default()
        },
    );
    let mut info = client_info("DOM", "bob", Password::new("not-a-real-pw"));
    info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
    p.client.set_client_info(info).unwrap();
    p.client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
    p.server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
    p.server.set_compression(true);
    p.through_security_upgrade();
    assert_eq!(p.server.state(), ServerState::Active);
    assert_eq!(p.server.compression_type(), Some(t));
    p
}

fn text(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog; "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

fn noise(n: usize) -> Vec<u8> {
    let mut x = 0x9E37_79B9u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            ((x >> 9) & 0xFF) as u8
        })
        .collect()
}

/// An RDP 6.1 level-1 receiver written from MS-RDPEGDI 2.2.2.4.1, 2.2.2.4.1.1 and 3.1.8.2.1: a
/// 2,000,000 octet history of zeros, `HistoryOffset` 0, `L1_PACKET_AT_FRONT` zeroes the history and
/// resets the offset, `MatchOutputOffset` is relative to the output of this packet, the matches may
/// read what the packet itself has just written, a block is smaller than 16,383 octets.
struct L1 {
    hist: Vec<u8>,
    off: usize,
    level2: MppcDecompressor,
}

impl L1 {
    fn new() -> Self {
        Self {
            hist: vec![0; 2_000_000],
            off: 0,
            level2: MppcDecompressor::new(MppcKind::Rdp5),
        }
    }

    /// The packet with its level-2 stage undone. Each packet goes through here once, in order.
    fn unchain(&mut self, p: &[u8]) -> Vec<u8> {
        if p[0] & 0x10 == 0 {
            assert_eq!(p[1], 0, "Level2ComprFlags");
            return p.to_vec();
        }
        let mut plain = vec![p[0] & !0x10, 0];
        self.level2.decompress(p[1], &p[2..], &mut plain).unwrap();
        plain
    }

    fn put(&mut self, out: &mut Vec<u8>, b: u8) {
        self.hist[self.off] = b;
        self.off += 1;
        out.push(b);
    }

    fn packet(&mut self, p: &[u8]) -> Vec<u8> {
        let p = &self.unchain(p)[..];
        let l1 = p[0];
        if l1 & 0x04 != 0 {
            self.hist.fill(0);
            self.off = 0;
        }
        let mut out = Vec::new();
        if l1 & 0x02 != 0 {
            assert_eq!(l1 & 0x01, 0);
            for &b in &p[2..] {
                self.put(&mut out, b);
            }
        } else {
            assert_eq!(l1 & 0x01, 1, "L1_COMPRESSED or L1_NO_COMPRESSION");
            let count = usize::from(u16::from_le_bytes([p[2], p[3]]));
            assert!(count >= 1, "L1_COMPRESSED holds at least one match");
            let details = &p[4..4 + count * 8];
            let mut lits = p[4 + count * 8..].iter();
            for m in details.chunks(8) {
                let len = usize::from(u16::from_le_bytes([m[0], m[1]]));
                let at = usize::from(u16::from_le_bytes([m[2], m[3]]));
                let src = u32::from_le_bytes([m[4], m[5], m[6], m[7]]) as usize;
                while out.len() < at {
                    let b = *lits.next().expect("literal for the gap");
                    self.put(&mut out, b);
                }
                assert_eq!(out.len(), at, "matches are in output order");
                assert!(src + len <= 2_000_000);
                for k in 0..len {
                    let b = self.hist[src + k];
                    self.put(&mut out, b);
                }
            }
            for &b in lits {
                self.put(&mut out, b);
            }
        }
        assert!(out.len() < 16_383, "a block is smaller than 16,383 octets");
        out
    }
}

/// The Share Data PDU of one slow-path update: the user data of the next server packet.
fn next_slow(p: &mut Pair) -> Vec<u8> {
    let (_, data) = indication(&p.server.poll_transmit().unwrap());
    data
}

const P18: &[u8] = b"ABCDEFGHIJKLMNOPQR";

#[test]
fn an_rdp_6_1_block_has_the_octets_of_2_2_2_4_1_and_the_share_data_header_of_2_2_8_1_1_1_2() {
    let mut p = compression_pair(3);
    // 18 distinct octets, five more, the same 18 again, three more: one match of 18 at output
    // offset 23 from history offset 0.
    let mut body = P18.to_vec();
    body.extend_from_slice(b"12345");
    body.extend_from_slice(P18);
    body.extend_from_slice(b"xyz");
    assert_eq!(body.len(), 44);
    p.server.send_slow_path_update(&body).unwrap();
    let wire = next_slow(&mut p);
    // The first block: no L1_PACKET_AT_FRONT (the history starts zeroed at offset 0, 3.1.8.2.1);
    // L1_COMPRESSED 0x01, Level2ComprFlags 0, MatchCount 1, RDP61_MATCH_DETAILS (MatchLength 18,
    // MatchOutputOffset 23, MatchHistoryOffset 0), then the 26 literals in output order.
    let mut level1 = vec![
        0x01, 0x00, 0x01, 0x00, 0x12, 0x00, 0x17, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    level1.extend_from_slice(P18);
    level1.extend_from_slice(b"12345");
    level1.extend_from_slice(b"xyz");
    assert_eq!(level1.len(), 38);
    // Share Control Header: totalLength the whole PDU, pduType 0x0017 (data PDU, version 1),
    // pduSource 1002; Share Data Header: shareID, pad1, streamID, uncompressedLength (not asserted,
    // see the open row about its value), pduType2 PDUTYPE2_UPDATE 0x02, compressedType
    // PACKET_COMPRESSED | type 3 = 0x23, compressedLength.
    let total = u8::try_from(wire.len()).unwrap();
    assert_eq!(&wire[..6], &[total, 0x00, 0x17, 0x00, 0xEA, 0x03]);
    assert_eq!(&wire[6..10], &[0x0F, 0x0E, 0x0D, 0x0C]);
    assert!(
        matches!(wire[11], 0x01 | 0x02 | 0x04),
        "STREAM_UNDEFINED only in the Server Synchronize"
    );
    assert_eq!(wire[14], 0x02);
    assert_eq!(wire[15], 0x23);
    // compressedLength: the specification says "the compressed length of the packet in bytes" and
    // does not say what is counted; the crate counts what follows the Share Data Header plus four
    // (as it counts uncompressedLength). Pinned as the crate's reading, unverified.
    assert_eq!(&wire[16..18], &[total - 18 + 4, 0]);
    let mut look = L1::new();
    assert_eq!(look.unchain(&wire[18..]), level1);
    assert!(wire.len() <= 18 + level1.len());
    assert_eq!(L1::new().packet(&wire[18..]), body);

    // The second block continues the history: P18 again then ten new octets. The match source is
    // any copy of P18 in the history (offset 0 or 23); the receiver decides.
    let mut dec = L1::new();
    assert_eq!(dec.packet(&wire[18..]), body);
    let mut second = P18.to_vec();
    second.extend_from_slice(b"QRSTUVWXYZ");
    p.server.send_slow_path_update(&second).unwrap();
    let wire = next_slow(&mut p);
    assert_eq!(wire[15], 0x23);
    let under = look.unchain(&wire[18..]);
    assert_eq!(under[0] & 0x07, 0x01, "no restart, compressed");
    assert_eq!(&under[2..4], &[1, 0], "one match");
    assert_eq!(
        &under[4..8],
        &[0x12, 0x00, 0x00, 0x00],
        "length 18 at output offset 0"
    );
    assert_eq!(under.len(), 4 + 8 + 10);
    assert_eq!(dec.packet(&wire[18..]), second);
}

#[test]
fn a_block_that_does_not_shrink_is_sent_as_it_is_and_the_next_one_restarts_the_history() {
    let mut p = compression_pair(3);
    let mut dec = L1::new();
    let a = text(900);
    p.server.send_slow_path_update(&a).unwrap();
    let w = next_slow(&mut p);
    assert_eq!(w[15], 0x23);
    assert_eq!(dec.packet(&w[18..]), a);
    // 300 octets of noise: no match of 16 octets, so no compression; MS-RDPBCGR 3.1.8.2: the
    // data is sent uncompressed. No compression bits, compressedLength 0, the body follows.
    let n = noise(300);
    p.server.send_slow_path_update(&n).unwrap();
    let w = next_slow(&mut p);
    assert_eq!(w[15], 0x00);
    assert_eq!(&w[16..18], &[0, 0]);
    assert_eq!(&w[18..], n.as_slice());
    // The receiver never saw it; the sender must not have it in its history either, so the next
    // block restarts both (L1_PACKET_AT_FRONT) and still decodes.
    let b = text(1200);
    p.server.send_slow_path_update(&b).unwrap();
    let w = next_slow(&mut p);
    assert_eq!(w[15], 0x23);
    assert_ne!(w[18] & 0x04, 0, "L1_PACKET_AT_FRONT after the unsent block");
    assert_eq!(dec.packet(&w[18..]), b);
    // And the one after continues the history without a restart.
    p.server.send_slow_path_update(&b).unwrap();
    let w = next_slow(&mut p);
    assert_eq!(w[18] & 0x04, 0);
    assert_eq!(dec.packet(&w[18..]), b);
}

#[test]
fn the_rdp_6_1_history_restarts_only_when_a_block_does_not_fit_in_2_000_000_octets() {
    let mut p = compression_pair(3);
    let mut dec = L1::new();
    let mut fronts = Vec::new();
    // 125 blocks of 16,000 octets fill the history exactly (2,000,000): the 125th still fits, the
    // 126th "exceeds" it and goes to offset 0 with L1_PACKET_AT_FRONT (3.1.8.2.1).
    for k in 0..130usize {
        let mut body = text(16_000);
        body.rotate_left((k * 7) % 45);
        p.server.send_slow_path_update(&body).unwrap();
        let w = next_slow(&mut p);
        assert_eq!(w[15], 0x23, "block {k}");
        if w[18] & 0x04 != 0 {
            fronts.push(k);
        }
        assert_eq!(dec.packet(&w[18..]), body, "block {k}");
    }
    assert_eq!(fronts, [125]);
}

#[test]
fn a_block_must_be_smaller_than_16383_octets() {
    // 3.1.8.2.1: any single block MUST be smaller than 16,383 octets: 16,382 is compressed, 16,383
    // is sent as it is.
    let mut p = compression_pair(3);
    let mut dec = L1::new();
    let a = text(16_382);
    p.server.send_slow_path_update(&a).unwrap();
    let w = next_slow(&mut p);
    assert_eq!(w[15], 0x23);
    assert_eq!(dec.packet(&w[18..]), a);
    // 16,383 is not smaller than the limit, so it is not compressed; as one slow-path PDU it is then
    // 16,401 octets, more than an MCS Send Data userData holds (T.125 length determinant, 16,383),
    // so the call fails and nothing is queued.
    let b = text(16_383);
    assert!(p.server.send_slow_path_update(&b).is_err());
    assert!(p.server.poll_transmit().is_none());
    // The next block still decodes against the receiver's history (the big one was never in it).
    let c = text(700);
    p.server.send_slow_path_update(&c).unwrap();
    let w = next_slow(&mut p);
    assert_eq!(w[15], 0x23);
    assert_eq!(dec.packet(&w[18..]), c);
}

#[test]
fn the_slow_path_share_data_header_of_every_compression_type() {
    for t in 0..=3u8 {
        let mut p = compression_pair(t);
        let body = text(600);
        p.server.send_slow_path_update(&body).unwrap();
        let w = next_slow(&mut p);
        // compressedType: the type in the low four bits and PACKET_COMPRESSED (0x20); no
        // PACKET_AT_FRONT or PACKET_FLUSHED on the first packet of a fresh history for 4.0 to
        // 6.0, where the first packet is the one that sets up the history.
        assert_eq!(w[15] & 0x0F, t, "type");
        assert_ne!(w[15] & 0x20, 0, "PACKET_COMPRESSED, type {t}");
        assert_eq!(
            usize::from(u16::from_le_bytes([w[0], w[1]])),
            w.len(),
            "totalLength, type {t}"
        );
        assert_eq!(
            usize::from(u16::from_le_bytes([w[16], w[17]])),
            w.len() - 18 + 4,
            "compressedLength, type {t}"
        );
        assert!(w.len() - 18 < body.len());
        // The receiver decodes it (the crate's decompressors, for the types whose bytes are not
        // typed here).
        let mut out = Vec::new();
        match t {
            0 => MppcDecompressor::new(MppcKind::Rdp4)
                .decompress(w[15], &w[18..], &mut out)
                .unwrap(),
            1 => MppcDecompressor::new(MppcKind::Rdp5)
                .decompress(w[15], &w[18..], &mut out)
                .unwrap(),
            2 => Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst)
                .decompress(w[15], &w[18..], &mut out)
                .unwrap(),
            _ => out = L1::new().packet(&w[18..]),
        }
        assert_eq!(out, body, "type {t}");
    }
}

#[test]
fn types_0_to_2_signal_a_flush_after_a_block_that_was_not_compressed() {
    // 3.1.8.2.1: PACKET_FLUSHED tells the decompressor to reinitialise its history; after data that
    // was not compressed the sender flushes, so the next compressed packet must carry it.
    for t in 0..=2u8 {
        let mut p = compression_pair(t);
        let mut dec_mppc = MppcDecompressor::new(if t == 0 {
            MppcKind::Rdp4
        } else {
            MppcKind::Rdp5
        });
        let mut dec6 = Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst);
        let mut feed = |flags: u8, data: &[u8]| {
            let mut out = Vec::new();
            if t == 2 {
                dec6.decompress(flags, data, &mut out).unwrap();
            } else {
                dec_mppc.decompress(flags, data, &mut out).unwrap();
            }
            out
        };
        let a = text(500);
        p.server.send_slow_path_update(&a).unwrap();
        let w = next_slow(&mut p);
        assert_eq!(feed(w[15], &w[18..]), a, "type {t}");
        p.server.send_slow_path_update(&noise(400)).unwrap();
        let w = next_slow(&mut p);
        assert_eq!(w[15], 0x00, "type {t}: plain");
        let b = text(700);
        p.server.send_slow_path_update(&b).unwrap();
        let w = next_slow(&mut p);
        assert_eq!(w[15] & 0x0F, t);
        assert_ne!(w[15] & 0x20, 0);
        assert_ne!(w[15] & 0x80, 0, "PACKET_FLUSHED, type {t}");
        assert_eq!(feed(w[15], &w[18..]), b, "type {t}");
    }
}

// ---- fast-path output compression (2.2.9.1.2.1) -------------------------------------------

const Q30: &[u8] = b"0123456789abcdefghijklmnopqrst";

#[test]
fn a_fast_path_update_over_fifty_octets_has_the_compression_field_of_2_2_9_1_2_1() {
    let mut p = compression_pair(3);
    let mut body = Q30.to_vec();
    body.extend_from_slice(Q30);
    assert_eq!(body.len(), 60);
    p.server
        .send_fast_path_update(UpdateCode::Bitmap, &body)
        .unwrap();
    let pk = p.server.poll_transmit().unwrap();
    // One update: updateCode 1 | fragmentation 0 << 4 | compression 2 << 6 = 0x81,
    // compressionFlags 0x23, then under level 2 the level-1 data: L1_COMPRESSED, Level2 0, one
    // match of 30 at output offset 30 from history offset 0, the 30 literals.
    let ups = fast_updates(&pk);
    assert_eq!(ups.len(), 1);
    assert_eq!((ups[0].0, ups[0].1), (0x81, Some(0x23)));
    let mut level1 = vec![
        0x01, 0x00, 0x01, 0x00, 0x1E, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    level1.extend_from_slice(Q30);
    assert_eq!(L1::new().unchain(&ups[0].2), level1);
    // The client reads the same octets (as a Palette update, whose body it hands out whole).
    let mut typed = pk.clone();
    typed[2] = 0x82;
    let mut q = compression_pair(3);
    q.client.feed(&typed).unwrap();
    q.drain_events();
    assert!(
        q.client_events
            .iter()
            .any(|e| matches!(e, Event::Palette(d) if *d == body)),
        "the client decompresses the typed update"
    );
}

#[test]
fn a_fast_path_update_of_fifty_octets_or_less_has_no_compression_field() {
    let mut p = compression_pair(3);
    let body: Vec<u8> = Q30.iter().chain(Q30[..20].iter()).copied().collect();
    assert_eq!(body.len(), 50);
    p.server
        .send_fast_path_update(UpdateCode::Bitmap, &body)
        .unwrap();
    // 3.3.5.9.3: compressed "if the size of the data payload exceeds 50 bytes": 50 is sent as it
    // is: updateHeader 0x01, size 50, the data.
    let mut want = vec![0x00, 0x37, 0x01, 0x32, 0x00];
    want.extend_from_slice(&body);
    assert_eq!(p.server.poll_transmit().unwrap(), want);
    // 51 octets: compressed (a match of 21 at output offset 30).
    let mut q = compression_pair(3);
    let body: Vec<u8> = Q30.iter().chain(Q30[..21].iter()).copied().collect();
    q.server
        .send_fast_path_update(UpdateCode::Bitmap, &body)
        .unwrap();
    let ups = fast_updates(&q.server.poll_transmit().unwrap());
    assert_eq!(ups.len(), 1);
    assert_eq!((ups[0].0, ups[0].1), (0x81, Some(0x23)));
    let mut level1 = vec![
        0x01, 0x00, 0x01, 0x00, 0x15, 0x00, 0x1E, 0x00, 0x00, 0x00, 0x00, 0x00,
    ];
    level1.extend_from_slice(Q30);
    assert_eq!(L1::new().unchain(&ups[0].2), level1);
}

/// The updates of a fast-path PDU read by hand: (updateHeader, compressionFlags, data).
fn fast_updates(pk: &[u8]) -> Vec<(u8, Option<u8>, Vec<u8>)> {
    assert_eq!(pk[0] & 0x03, 0, "fast path");
    assert_eq!(pk[0] & 0xC0, 0, "no security flags on a TLS connection");
    let (len, mut at) = if pk[1] & 0x80 != 0 {
        (usize::from(pk[1] & 0x7F) << 8 | usize::from(pk[2]), 3)
    } else {
        (usize::from(pk[1]), 2)
    };
    assert_eq!(
        len,
        pk.len(),
        "overall length (length1 and length2, big-endian)"
    );
    let mut out = Vec::new();
    while at < pk.len() {
        let hdr = pk[at];
        at += 1;
        let flags = if hdr >> 6 == 2 {
            at += 1;
            Some(pk[at - 1])
        } else {
            assert_eq!(hdr >> 6, 0);
            None
        };
        let size = usize::from(u16::from_le_bytes([pk[at], pk[at + 1]]));
        at += 2;
        out.push((hdr, flags, pk[at..at + size].to_vec()));
        at += size;
    }
    out
}

#[test]
fn every_fragment_of_a_compressed_fast_path_update_has_the_compression_field() {
    // 3.2.5.9.3.1: all fragments of an update carry the same updateCode and compression subfield.
    for t in 0..=3u8 {
        let mut p = compression_pair(t);
        let body = text(40_000);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &body)
            .unwrap();
        let mut all = Vec::new();
        while let Some(pk) = p.server.poll_transmit() {
            all.extend(fast_updates(&pk));
        }
        assert!(all.len() >= 3, "type {t}: {}", all.len());
        for (i, (hdr, flags, data)) in all.iter().enumerate() {
            assert_eq!(hdr & 0x0F, 1, "updateCode, type {t}");
            let frag = (hdr >> 4) & 3;
            let want = if i == 0 {
                2
            } else if i == all.len() - 1 {
                1
            } else {
                3
            };
            assert_eq!(frag, want, "fragmentation of piece {i}, type {t}");
            assert_eq!(hdr >> 6, 2, "FASTPATH_OUTPUT_COMPRESSION_USED, piece {i}");
            let f = flags.unwrap();
            assert_eq!(f & 0x0F, t);
            assert_ne!(f & 0x20, 0, "PACKET_COMPRESSED");
            assert!(data.len() < 16_000);
        }
        // Noise does not compress: the pieces still carry the field, with the bare type.
        let rnd = noise(40_000);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &rnd)
            .unwrap();
        let mut all = Vec::new();
        while let Some(pk) = p.server.poll_transmit() {
            all.extend(fast_updates(&pk));
        }
        assert!(all.len() >= 3);
        let mut joined = Vec::new();
        for (hdr, flags, data) in &all {
            assert_eq!(hdr >> 6, 2);
            assert_eq!(flags.unwrap() & 0x20, 0, "not compressed, type {t}");
            assert_eq!(flags.unwrap() & 0x0F, t);
            joined.extend_from_slice(data);
        }
        assert_eq!(joined, rnd);
    }
}
