//! The server connection driver's multitransport initiation, heartbeat and compressed fast-path and
//! RDP 6.1 output (`server_session`), against this crate's own client `Session` and against
//! hand-typed octets.
//!
//! Every end-to-end test is a self-consistency exchange: both ends share the crate's primitives and
//! the readings in `docs/notes/server-session.md`, so a misreading shared by both would pass. The
//! client `Session` does not decompress fast-path output, so the compressed fast-path and slow-path
//! updates are decoded here by hand with the bulk decompressors. Nothing was tried against a
//! Windows client.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::default_trait_access
)]

use rdpkit::bulk::{
    MppcDecompressor, MppcKind, Rdp6BitOrder, Rdp6Decompressor, Rdp61Level1Decompressor,
};
use rdpkit::caps::CapabilitySet;
use rdpkit::fastpath::{Fragmentation, OutputPdu, UpdateCode};
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT, Password};
use rdpkit::mcs::ConnectInitial;
use rdpkit::redirect::{
    HeartbeatPdu, InitiateMultitransportRequest, MultitransportResult, RequestedProtocol,
    SOFTSYNC_TCP_TO_UDP, SecurityCookie, TRANSPORTTYPE_UDPFECL, TRANSPORTTYPE_UDPFECR,
};
use rdpkit::server_session::{
    MeasureKind, PROTOCOL_SSL, ServerConfig, ServerEvent, ServerSession, ServerState,
};
use rdpkit::session::{Config, Event, McsPdu, Session, State, client_info};
use rdpkit::tunnel::{MultitransportRequestData, TunnelKind, TunnelServer, TunnelServerEvent};
use rdpkit::x224::{ConnectionRequest, NegReq};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

/// MS-RDPBCGR 4.1.3, 416 octets: the Connect Initial, with the channels rdpdr, cliprdr, rdpsnd.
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
            routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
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
    server_packets: Vec<Vec<u8>>,
}

impl Pair {
    fn with(config: Config, server: ServerConfig) -> Self {
        let mut client = Session::new(config).unwrap();
        client
            .set_client_info(client_info("DOM", "alice", Password::new("secret-X")))
            .unwrap();
        Self {
            client,
            server: ServerSession::new(server).unwrap(),
            client_events: Vec::new(),
            server_events: Vec::new(),
            server_packets: Vec::new(),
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
                self.server_packets.push(p.clone());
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

    fn assert_active(&self) {
        assert_eq!(self.client.state(), State::Active);
        assert_eq!(self.server.state(), ServerState::Active);
    }

    fn client_got(&self, f: impl Fn(&Event) -> bool) -> bool {
        self.client_events.iter().any(f)
    }

    fn server_got(&self, f: impl Fn(&ServerEvent) -> bool) -> bool {
        self.server_events.iter().any(f)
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
    assert_eq!(initiator, 1002, "the server channel id");
    (channel_id, user_data)
}

const ALL_TRANSPORTS: u32 = TRANSPORTTYPE_UDPFECR | TRANSPORTTYPE_UDPFECL | SOFTSYNC_TCP_TO_UDP;

/// A client that asks for the message channel and multitransport with `client_flags`, against a
/// server that answers with `server_flags`.
fn mt_pair(client_flags: u32, server_flags: Option<u32>) -> Pair {
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut p = Pair::with(
        client_config(Some(gcc)),
        ServerConfig {
            multitransport: server_flags,
            ..ServerConfig::default()
        },
    );
    p.client.set_autodetect_answers(true);
    p.client.set_multitransport_request(client_flags).unwrap();
    p
}

fn cookie(seed: u8) -> SecurityCookie {
    SecurityCookie(core::array::from_fn(|i| {
        seed.wrapping_add(u8::try_from(i).unwrap())
    }))
}

// ---------------------------------------------------------------------------------------------
// The heartbeat (MS-RDPBCGR 2.2.16.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_heartbeat_is_the_octets_of_2_2_16_1() {
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    // Not before the connection is active.
    assert!(p.server.send_heartbeat(5, 3, 2).is_err());
    p.through_security_upgrade();
    p.assert_active();
    p.server.send_heartbeat(5, 3, 2).unwrap();
    let pk = p.server.poll_transmit().unwrap();
    let (channel, data) = indication(&pk);
    assert_eq!(channel, p.server.message_channel_id());
    // Basic Security Header with SEC_HEARTBEAT (0x4000), then reserved, period, count1, count2.
    assert_eq!(data, [0x00, 0x40, 0x00, 0x00, 0x00, 0x05, 0x03, 0x02]);
    p.client.feed(&pk).unwrap();
    p.drain_events();
    assert!(p.client_got(|e| matches!(
        e,
        Event::Heartbeat(HeartbeatPdu {
            period: 5,
            count1: 3,
            count2: 2
        })
    )));
}

#[test]
fn the_heartbeat_needs_a_message_channel() {
    let mut p = Pair::with(client_config(None), ServerConfig::default());
    p.through_security_upgrade();
    p.assert_active();
    assert_eq!(p.server.message_channel_id(), 0);
    assert!(p.server.send_heartbeat(5, 3, 2).is_err());
    assert!(p.server.poll_transmit().is_none());
}

// ---------------------------------------------------------------------------------------------
// Multitransport initiation (2.2.15.1, 2.2.15.2, 3.3.5.15)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_initiate_multitransport_request_is_the_octets_of_2_2_15_1() {
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    p.through_security_upgrade();
    p.assert_active();
    p.server
        .send_multitransport_request(0x0102_0304, RequestedProtocol::UdpFecReliable, cookie(0x10))
        .unwrap();
    let pk = p.server.poll_transmit().unwrap();
    let (channel, data) = indication(&pk);
    assert_eq!(channel, p.server.message_channel_id());
    // SEC_TRANSPORT_REQ (0x0002) in a Basic Security Header, requestId, requestedProtocol 1,
    // reserved, then the 16 octets of the cookie.
    let mut want = vec![
        0x02, 0x00, 0x00, 0x00, 0x04, 0x03, 0x02, 0x01, 0x01, 0x00, 0x00, 0x00,
    ];
    want.extend(0x10u8..0x20);
    assert_eq!(data, want);
    // The lossy one asks for protocol 2.
    p.server
        .send_multitransport_request(9, RequestedProtocol::UdpFecLossy, cookie(0x80))
        .unwrap();
    let (_, data) = indication(&p.server.poll_transmit().unwrap());
    assert_eq!(&data[4..12], &[9, 0, 0, 0, 2, 0, 0, 0]);
}

#[test]
fn the_requests_are_remembered_and_their_cookie_is_not_in_debug() {
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    p.through_security_upgrade();
    p.server
        .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(0x21))
        .unwrap();
    let store = p.server.multitransport_requests();
    assert_eq!(
        store,
        [MultitransportRequestData {
            request_id: 1,
            requested_protocol: RequestedProtocol::UdpFecReliable,
            security_cookie: cookie(0x21),
        }]
    );
    let shown = format!(
        "{store:?} {:?} {:?}",
        p.server,
        TunnelServer::new(TunnelKind::Reliable, &store)
    );
    assert!(!shown.contains("33, 34"), "{shown}");
    assert!(shown.contains("redacted"));
}

#[test]
fn a_multitransport_request_is_checked_against_the_connect_response_and_the_store() {
    // Not before the Client Info.
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    assert!(
        p.server
            .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(1))
            .is_err()
    );
    p.through_security_upgrade();
    p.assert_active();
    p.server
        .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(1))
        .unwrap();
    // One request for each type of sideband channel (3.3.5.15.1): a second reliable one is
    // refused, and so is a repeated id.
    assert!(
        p.server
            .send_multitransport_request(2, RequestedProtocol::UdpFecReliable, cookie(2))
            .is_err()
    );
    assert!(
        p.server
            .send_multitransport_request(1, RequestedProtocol::UdpFecLossy, cookie(2))
            .is_err()
    );
    p.server
        .send_multitransport_request(2, RequestedProtocol::UdpFecLossy, cookie(2))
        .unwrap();
    // Two at most: both types are used.
    assert_eq!(p.server.multitransport_requests().len(), 2);

    // A type the server did not advertise.
    let mut q = mt_pair(ALL_TRANSPORTS, Some(TRANSPORTTYPE_UDPFECR));
    q.through_security_upgrade();
    q.assert_active();
    assert!(
        q.server
            .send_multitransport_request(1, RequestedProtocol::UdpFecLossy, cookie(1))
            .is_err()
    );
    q.server
        .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(1))
        .unwrap();

    // No SC_MULTITRANSPORT block went out: the server was not configured for one, or the client
    // sent no CS_MULTITRANSPORT.
    let mut r = mt_pair(ALL_TRANSPORTS, None);
    r.through_security_upgrade();
    assert!(
        r.server
            .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(1))
            .is_err()
    );
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut s = Pair::with(
        client_config(Some(gcc)),
        ServerConfig {
            multitransport: Some(ALL_TRANSPORTS),
            ..ServerConfig::default()
        },
    );
    s.through_security_upgrade();
    s.assert_active();
    assert!(
        s.server
            .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(1))
            .is_err()
    );
    // No message channel at all.
    let mut t = Pair::with(client_config(None), ServerConfig::default());
    t.through_security_upgrade();
    assert!(
        t.server
            .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(1))
            .is_err()
    );
}

#[test]
fn a_tunnel_is_set_up_through_the_clients_session_end_to_end() {
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    p.through_security_upgrade();
    p.assert_active();
    assert!(p.server.multitransport_softsync());
    p.server
        .send_multitransport_request(7, RequestedProtocol::UdpFecReliable, cookie(0x30))
        .unwrap();
    p.server
        .send_multitransport_request(8, RequestedProtocol::UdpFecLossy, cookie(0x40))
        .unwrap();
    p.run();
    // The client saw both requests with what the server sent.
    for (id, proto, seed) in [
        (7, RequestedProtocol::UdpFecReliable, 0x30),
        (8, RequestedProtocol::UdpFecLossy, 0x40),
    ] {
        assert!(p.client_got(|e| matches!(
            e,
            Event::Multitransport(InitiateMultitransportRequest {
                request_id, requested_protocol, security_cookie
            }) if *request_id == id && *requested_protocol == proto && *security_cookie == cookie(seed)
        )));
    }
    // The client creates each tunnel; the server end checks the Tunnel Create Request against its
    // store, answers it, and the main connection is told the request is used.
    for id in [7u32, 8] {
        let (mut client_tunnel, create) = p.client.accept_multitransport(id).unwrap();
        let mut tunnel = TunnelServer::new(
            p.server
                .multitransport_requests()
                .iter()
                .find(|r| r.request_id == id)
                .unwrap()
                .tunnel_kind(),
            &p.server.multitransport_requests(),
        );
        assert_eq!(client_tunnel.kind(), tunnel.kind());
        let out = tunnel.handle(&create).unwrap();
        assert!(matches!(
            out.events[..],
            [TunnelServerEvent::Opened { request_id, .. }] if request_id == id
        ));
        let opened = client_tunnel.handle(0, &out.replies[0]).unwrap();
        assert!(client_tunnel.is_open(), "{opened:?}");
        assert!(p.server.multitransport_tunnel_opened(id));
        assert!(!p.server.multitransport_tunnel_opened(id));
        p.client.finish_multitransport(id, true).unwrap();
    }
    p.run();
    // Soft-sync is on, so the client answered S_OK to both (2.2.15.2).
    for (id, proto) in [
        (7, RequestedProtocol::UdpFecReliable),
        (8, RequestedProtocol::UdpFecLossy),
    ] {
        assert!(p.server_got(|e| matches!(
            e,
            ServerEvent::MultitransportResponse { request_id, result: MultitransportResult::Ok, requested_protocol: Some(rp) }
                if *request_id == id && *rp == proto
        )));
    }
    assert!(p.server.multitransport_requests().is_empty());
    // A replay of the same create request finds nothing: the request was used.
    let (_, replay) =
        rdpkit::tunnel::TunnelClient::new(TunnelKind::Reliable, 7, cookie(0x30)).unwrap();
    let mut late = TunnelServer::new(TunnelKind::Reliable, &p.server.multitransport_requests());
    let out = late.handle(&replay).unwrap();
    assert!(matches!(
        out.events[..],
        [TunnelServerEvent::Refused { request_id: 7 }]
    ));
}

#[test]
fn a_refused_request_is_answered_e_abort_and_no_tunnel_matches_it_after() {
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    p.through_security_upgrade();
    p.assert_active();
    p.server
        .send_multitransport_request(5, RequestedProtocol::UdpFecLossy, cookie(0x50))
        .unwrap();
    p.run();
    p.client.refuse_multitransport(5).unwrap();
    p.run();
    assert!(p.server_got(|e| matches!(
        e,
        ServerEvent::MultitransportResponse {
            request_id: 5,
            result: MultitransportResult::Abort,
            requested_protocol: Some(RequestedProtocol::UdpFecLossy)
        }
    )));
    // The request is gone from the store, so a tunnel built after it refuses the client.
    assert!(p.server.multitransport_requests().is_empty());
    assert!(!p.server.multitransport_tunnel_opened(5));
}

#[test]
fn a_response_for_an_id_nobody_sent_is_an_event_without_a_protocol() {
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    p.through_security_upgrade();
    p.assert_active();
    // Hand the client a request the server never sent: it answers, the server sees an unknown id.
    let mut q = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    q.through_security_upgrade();
    q.server
        .send_multitransport_request(77, RequestedProtocol::UdpFecReliable, cookie(1))
        .unwrap();
    let pk = q.server.poll_transmit().unwrap();
    p.client.feed(&pk).unwrap();
    p.client.refuse_multitransport(77).unwrap();
    p.run();
    assert!(p.server_got(|e| matches!(
        e,
        ServerEvent::MultitransportResponse {
            request_id: 77,
            result: MultitransportResult::Abort,
            requested_protocol: None
        }
    )));
}

#[test]
fn soft_sync_follows_the_flag_in_the_connect_response() {
    let mut p = mt_pair(
        ALL_TRANSPORTS,
        Some(TRANSPORTTYPE_UDPFECR | TRANSPORTTYPE_UDPFECL),
    );
    p.through_security_upgrade();
    assert!(!p.server.multitransport_softsync());
    // Without the flag a successful tunnel needs no response from the client (3.2.5.15.1).
    p.server
        .send_multitransport_request(1, RequestedProtocol::UdpFecReliable, cookie(9))
        .unwrap();
    p.run();
    let (_, create) = p.client.accept_multitransport(1).unwrap();
    assert!(!create.is_empty());
    p.client.finish_multitransport(1, true).unwrap();
    p.run();
    assert!(!p.server_got(|e| matches!(e, ServerEvent::MultitransportResponse { .. })));
    // No block at all: not in force.
    let mut q = mt_pair(ALL_TRANSPORTS, None);
    q.through_security_upgrade();
    assert!(!q.server.multitransport_softsync());
    let mut r = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    r.through_security_upgrade();
    assert!(r.server.multitransport_softsync());
}

#[test]
fn a_request_sent_during_the_hold_goes_out_between_the_licence_and_the_demand_active() {
    let mut p = mt_pair(ALL_TRANSPORTS, Some(ALL_TRANSPORTS));
    p.server.hold_for_connect_time_autodetect(true).unwrap();
    p.through_security_upgrade();
    assert_eq!(p.server.state(), ServerState::ConnectTimeAutoDetect);
    p.server
        .send_multitransport_request(3, RequestedProtocol::UdpFecLossy, cookie(0x60))
        .unwrap();
    // The heartbeat waits for the Active state, message channel or not.
    assert!(p.server.send_heartbeat(5, 3, 2).is_err());
    // The same measurement can run in the hold; the request is kept back.
    p.server.set_time_ms(0);
    p.server.autodetect_rtt(MeasureKind::ConnectTime).unwrap();
    p.run();
    assert!(!p.client_got(|e| matches!(e, Event::Multitransport(_))));
    assert_eq!(p.server.multitransport_requests().len(), 1);
    p.server.finish_connect_time_autodetect().unwrap();
    p.run();
    p.assert_active();
    let tags: Vec<&str> = p
        .client_events
        .iter()
        .filter_map(|e| match e {
            Event::LicensingComplete => Some("licence"),
            Event::Multitransport(_) => Some("multitransport"),
            Event::DemandActive { .. } => Some("demand"),
            _ => None,
        })
        .collect();
    assert_eq!(tags, ["licence", "multitransport", "demand"]);
}

// ---------------------------------------------------------------------------------------------
// Compressed output: fast-path updates and RDP 6.1 (MS-RDPBCGR 3.1.8, 3.3.5.9.3; MS-RDPEGDI 3.1.8.2)
// ---------------------------------------------------------------------------------------------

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
fn compression_pair(t: Option<u8>) -> Pair {
    let mut config = client_config(None);
    config.capabilities = caps_with_vc_flags(1);
    let mut p = Pair::with(config, ServerConfig::default());
    let mut info = client_info("DOM", "alice", Password::new("secret-X"));
    if let Some(t) = t {
        info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
    }
    p.client.set_client_info(info).unwrap();
    p.client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
    p.server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
    p.server.set_compression(true);
    p.through_security_upgrade();
    p.assert_active();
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
    let mut x = 0x2545_F491u32;
    (0..n)
        .map(|_| {
            x ^= x << 13;
            x ^= x >> 17;
            x ^= x << 5;
            ((x >> 11) & 0xFF) as u8
        })
        .collect()
}

/// One decoded fast-path update.
struct Got {
    code: UpdateCode,
    fragmentation: Fragmentation,
    flags: Option<u8>,
    wire: Vec<u8>,
    plain: Vec<u8>,
}

/// The receiver's bulk decompressors, one history per type.
struct Receiver {
    mppc4: MppcDecompressor,
    mppc5: MppcDecompressor,
    rdp6: Rdp6Decompressor,
    rdp61: Rdp61Level1Decompressor,
}

impl Receiver {
    fn new() -> Self {
        Self {
            mppc4: MppcDecompressor::new(MppcKind::Rdp4),
            mppc5: MppcDecompressor::new(MppcKind::Rdp5),
            rdp6: Rdp6Decompressor::new(Rdp6BitOrder::MsbFirst),
            rdp61: Rdp61Level1Decompressor::new(),
        }
    }

    /// Undo what `flags` says was done to `data` (2.2.9.1.2.1: the same octet as `compressedType`).
    fn undo(&mut self, flags: Option<u8>, data: &[u8]) -> Vec<u8> {
        let Some(f) = flags else {
            return data.to_vec();
        };
        if f & 0x20 == 0 {
            return data.to_vec();
        }
        let mut out = Vec::new();
        match f & 0x0F {
            0 => self.mppc4.decompress(f, data, &mut out).unwrap(),
            1 => self.mppc5.decompress(f, data, &mut out).unwrap(),
            2 => self.rdp6.decompress(f, data, &mut out).unwrap(),
            3 => self.rdp61.decompress_packet(data, &mut out).unwrap(),
            other => panic!("compression type {other}"),
        }
        out
    }

    /// The updates of one Fast-Path Update PDU, decompressed.
    fn fast_path(&mut self, pk: &[u8]) -> Vec<Got> {
        let (pdu, used) = OutputPdu::decode(pk, false).unwrap();
        assert_eq!(used, pk.len());
        pdu.parse_updates()
            .unwrap()
            .into_iter()
            .map(|u| Got {
                code: u.code,
                fragmentation: u.fragmentation,
                flags: u.compression_flags,
                wire: u.data.to_vec(),
                plain: self.undo(u.compression_flags, u.data),
            })
            .collect()
    }
}

fn take_fast(p: &mut Pair, rx: &mut Receiver) -> Vec<Got> {
    let mut out = Vec::new();
    while let Some(pk) = p.server.poll_transmit() {
        out.extend(rx.fast_path(&pk));
    }
    out
}

#[test]
fn fast_path_updates_are_compressed_to_the_clients_level_over_fifty_octets() {
    for t in 0..=3u8 {
        let mut p = compression_pair(Some(t));
        assert_eq!(p.server.compression_type(), Some(t));
        let mut rx = Receiver::new();
        // At or under 50 octets (3.3.5.9.3): sent as it is, no compression field.
        let small = text(50);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &small)
            .unwrap();
        let got = take_fast(&mut p, &mut rx);
        assert_eq!(got.len(), 1);
        assert_eq!(got[0].flags, None, "type {t}");
        assert_eq!(got[0].wire, small);
        // Over 50 octets: the compression field is present and the receiver's history follows.
        for n in [120usize, 2000, 2000, 700] {
            let body = text(n);
            p.server
                .send_fast_path_update(UpdateCode::Bitmap, &body)
                .unwrap();
            let got = take_fast(&mut p, &mut rx);
            assert_eq!(got.len(), 1, "type {t} size {n}");
            let g = &got[0];
            assert_eq!(g.code, UpdateCode::Bitmap);
            assert_eq!(g.fragmentation, Fragmentation::Single);
            let f = g
                .flags
                .unwrap_or_else(|| panic!("type {t} size {n}: not compressed"));
            assert_eq!(f & 0x0F, t, "the compression type");
            assert_ne!(f & 0x20, 0, "PACKET_COMPRESSED");
            assert!(g.wire.len() < n, "type {t} size {n}: {}", g.wire.len());
            assert_eq!(g.plain, body, "type {t} size {n}");
        }
        // Data that does not get smaller goes out as it is, with no compression field; the
        // history restarts and the next update still decodes.
        let rnd = noise(300);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &rnd)
            .unwrap();
        let got = take_fast(&mut p, &mut rx);
        assert_eq!(got[0].flags, None, "type {t}");
        assert_eq!(got[0].wire, rnd);
        let body = text(1500);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &body)
            .unwrap();
        let got = take_fast(&mut p, &mut rx);
        assert_eq!(got[0].plain, body, "type {t} after the flush");
        assert_ne!(got[0].flags.unwrap() & 0x20, 0);
    }
}

#[test]
fn a_fragmented_fast_path_update_shares_one_compression_field() {
    for t in 0..=3u8 {
        let mut p = compression_pair(Some(t));
        let mut rx = Receiver::new();
        // Compressible: every fragment is compressed and the pieces join to the update.
        let body = text(40_000);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &body)
            .unwrap();
        let got = take_fast(&mut p, &mut rx);
        assert!(got.len() >= 3, "type {t}: {}", got.len());
        assert_eq!(got[0].fragmentation, Fragmentation::First);
        assert_eq!(got.last().unwrap().fragmentation, Fragmentation::Last);
        for g in &got[1..got.len() - 1] {
            assert_eq!(g.fragmentation, Fragmentation::Next);
        }
        assert!(got.iter().all(|g| g.flags.is_some_and(|f| f & 0x20 != 0)));
        let joined: Vec<u8> = got.iter().flat_map(|g| g.plain.clone()).collect();
        assert_eq!(joined, body, "type {t}");
        // Incompressible: the pieces carry the compression field with the bare type (no
        // PACKET_COMPRESSED), as every fragment of a sequence shares the field (3.2.5.9.3.1).
        let rnd = noise(40_000);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &rnd)
            .unwrap();
        let got = take_fast(&mut p, &mut rx);
        assert!(got.len() >= 3);
        for g in &got {
            assert_eq!(g.flags, Some(t), "type {t}");
            assert_eq!(g.wire, g.plain);
        }
        let joined: Vec<u8> = got.iter().flat_map(|g| g.plain.clone()).collect();
        assert_eq!(joined, rnd);
        // And the history survives for the next compressed update.
        let body = text(3000);
        p.server
            .send_fast_path_update(UpdateCode::Bitmap, &body)
            .unwrap();
        let got = take_fast(&mut p, &mut rx);
        assert_eq!(got[0].plain, body, "type {t}");
    }
}

#[test]
fn fast_path_output_is_not_compressed_unless_asked_and_allowed() {
    let body = text(2000);
    // Off in the server (the default): no compression field.
    let mut p = compression_pair(Some(1));
    p.server.set_compression(false);
    p.server
        .send_fast_path_update(UpdateCode::Bitmap, &body)
        .unwrap();
    let got = take_fast(&mut p, &mut Receiver::new());
    assert_eq!(got[0].flags, None);
    assert_eq!(got[0].wire, body);
    // No compression level in the Client Info.
    let mut q = compression_pair(None);
    assert_eq!(q.server.compression_type(), None);
    q.server
        .send_fast_path_update(UpdateCode::Bitmap, &body)
        .unwrap();
    let got = take_fast(&mut q, &mut Receiver::new());
    assert_eq!(got[0].flags, None);
    // A refused update (the client did not advertise fast-path output) leaves the history alone:
    // nothing is queued.
    let mut config = client_config(None);
    let mut caps = rdpkit::session::default_capabilities(1024, 768);
    for c in &mut caps {
        if let CapabilitySet::General(g) = c {
            g.extra_flags &= !1;
        }
    }
    config.capabilities = caps;
    let mut r = Pair::with(config, ServerConfig::default());
    let mut info = client_info("DOM", "alice", Password::new("secret-X"));
    info.flags |= INFO_COMPRESSION | (1 << INFO_COMPRESSION_TYPE_SHIFT);
    r.client.set_client_info(info).unwrap();
    r.server.set_compression(true);
    r.through_security_upgrade();
    assert!(
        r.server
            .send_fast_path_update(UpdateCode::Bitmap, &body)
            .is_err()
    );
    assert!(r.server.poll_transmit().is_none());
}

#[test]
fn rdp_6_1_blocks_are_the_octets_of_2_2_2_4_1() {
    let mut p = compression_pair(Some(3));
    let pattern = b"0123456789ABCDEFGHIJ";
    let body: Vec<u8> = pattern.iter().chain(pattern.iter()).copied().collect();
    p.server.send_slow_path_update(&body).unwrap();
    let (_, wire) = indication(&p.server.poll_transmit().unwrap());
    // The Share Data Header says type 3 with PACKET_COMPRESSED (0x23).
    assert_eq!(wire[15], 0x23);
    // Level1ComprFlags L1_COMPRESSED and L1_INNER_COMPRESSION, Level2ComprFlags
    // PACKET_COMPRESSED with PACKET_COMPR_TYPE_64K, then the level-2 data.
    assert_eq!(&wire[18..20], &[0x11, 0x21]);
    // Under level 2: MatchCount 1, one RDP61_MATCH_DETAILS (length 20 at output offset 20,
    // from history offset 0), then the 20 literals.
    let mut want = vec![0x01, 0x00, 0x14, 0x00, 0x14, 0x00, 0x00, 0x00, 0x00, 0x00];
    want.extend_from_slice(pattern);
    let mut level1 = Vec::new();
    MppcDecompressor::new(MppcKind::Rdp5)
        .decompress(wire[19], &wire[20..], &mut level1)
        .unwrap();
    assert_eq!(level1, want);
    assert!(wire.len() - 20 < want.len());
    assert_eq!(
        usize::from(u16::from_le_bytes([wire[16], wire[17]])),
        wire.len() - 18 + 4
    );
    let mut out = Vec::new();
    Rdp61Level1Decompressor::new()
        .decompress_packet(&wire[18..], &mut out)
        .unwrap();
    assert_eq!(out, body);
}

#[test]
fn the_rdp_6_1_history_wraps_with_l1_packet_at_front_and_restarts_after_an_unsent_block() {
    let mut p = compression_pair(Some(3));
    let mut dec = Rdp61Level1Decompressor::new();
    let mut fronts = 0;
    let mut compressed = 0;
    let mut after_noise = None;
    let mut want_front = false;
    // 2,000,000 octets of history fill after about 125 blocks of 16000, counted from the restart
    // after the unsent block.
    for i in 0..200usize {
        let mut body = text(16_000 + i % 7);
        body.rotate_left((i * 13) % 45);
        // One incompressible block in the middle goes out as it is, which makes the sender
        // forget its history: the next block restarts both.
        let noisy = i == 30;
        if noisy {
            body = noise(2000);
        }
        p.server.send_slow_path_update(&body).unwrap();
        let (_, wire) = indication(&p.server.poll_transmit().unwrap());
        let octet = wire[15];
        if octet == 0 {
            assert!(noisy, "block {i} was not compressed");
            assert_eq!(&wire[18..], body.as_slice());
            want_front = true;
            continue;
        }
        assert_eq!(octet, 0x23);
        let l1 = wire[18];
        assert_ne!(l1 & 0x01, 0, "L1_COMPRESSED");
        if l1 & 0x04 != 0 {
            fronts += 1;
        }
        if want_front {
            // The level-2 history was reset too, and says so (MS-RDPEGDI 3.1.8.2.1).
            assert_ne!(l1 & 0x10, 0, "L1_INNER_COMPRESSION");
            assert_ne!(wire[19] & 0x80, 0, "PACKET_FLUSHED at level 2");
            after_noise = Some(l1);
            want_front = false;
        }
        compressed += 1;
        let mut out = Vec::new();
        dec.decompress_packet(&wire[18..], &mut out).unwrap();
        assert_eq!(out, body, "block {i}");
    }
    assert_eq!(compressed, 199);
    assert_eq!(
        after_noise.map(|l| l & 0x04),
        Some(0x04),
        "the restart after the unsent block"
    );
    // The restart after the unsent block, and the wrap past 2,000,000 octets.
    assert!(fronts >= 2, "{fronts}");
}

#[test]
fn rdp_6_1_level_2_sends_the_level_1_output_as_it_is_when_it_expands_and_flushes() {
    let mut p = compression_pair(Some(3));
    let mut dec = Rdp61Level1Decompressor::new();
    let send = |p: &mut Pair, body: &[u8]| {
        p.server.send_slow_path_update(body).unwrap();
        indication(&p.server.poll_transmit().unwrap()).1
    };
    let mut decode = |wire: &[u8]| {
        let mut out = Vec::new();
        dec.decompress_packet(&wire[18..], &mut out).unwrap();
        out
    };
    let first = send(&mut p, &text(400));
    assert_eq!(first[18] & 0x10, 0x10, "level 2 on text");
    assert_eq!(decode(&first), text(400));
    // 128 distinct octets of 0x80 and above, twice: level 1 makes one match of it, and level 2
    // would take nine bits for each of the 128 literals, so level 2 passes level 1 on as it is,
    // without PACKET_COMPRESSED (MS-RDPEGDI 3.1.8.2.1). L1_INNER_COMPRESSION stays set, since
    // level 2 was called (3.1.8.2.2.2).
    let high: Vec<u8> = (0x80..=0xFF).chain(0x80..=0xFF).collect();
    let alone = send(&mut p, &high);
    assert_eq!(alone[15], 0x23);
    assert_eq!(&alone[18..20], &[0x11, 0x81]);
    // MatchCount 1, the eight octets of RDP61_MATCH_DETAILS and the 128 literals, unencoded.
    assert_eq!(&alone[20..22], &[0x01, 0x00]);
    assert_eq!(alone.len() - 20, 2 + 8 + 128);
    assert_eq!(decode(&alone), high);
    let after = send(&mut p, &text(400));
    assert_eq!(after[18] & 0x14, 0x10, "level 2, no level-1 restart");
    assert_eq!(after[19] & 0x80, 0x80, "PACKET_FLUSHED at level 2");
    assert_eq!(decode(&after), text(400));
}

#[test]
fn rdp_6_1_slow_path_and_channel_data_reach_the_client_through_its_decompressor() {
    let mut p = compression_pair(Some(3));
    let msg = text(30_000);
    p.server.send_channel("rdpdr", &msg).unwrap();
    p.server.send_channel("rdpdr", &msg).unwrap();
    p.run();
    let got: Vec<&Vec<u8>> = p
        .client_events
        .iter()
        .filter_map(|e| match e {
            Event::ChannelData { data, .. } => Some(data),
            _ => None,
        })
        .collect();
    assert_eq!(got.len(), 2);
    assert!(got.iter().all(|m| **m == msg));
    let wire: usize = p.server_packets.iter().map(Vec::len).sum();
    assert!(wire < 2 * 30_000 / 2, "{wire}");
}

#[test]
#[ignore = "not implemented: a multitransport tunnel and compressed output against a Windows client"]
fn a_live_multitransport_session_against_a_windows_client() {
    unimplemented!();
}

#[test]
fn the_client_session_reads_compressed_fast_path_updates() {
    // The server compresses fast-path output to the level the client advertised (types 0 to 3);
    // the client `Session` decompresses it through its own history and delivers the update body
    // unchanged. The updates are over fifty octets, so every one carries the compression field.
    for t in 0..=3u8 {
        let mut p = compression_pair(Some(t));
        assert_eq!(p.server.compression_type(), Some(t));
        let bodies = [
            text(120),
            text(2000),
            text(2000),
            noise(300),
            text(1500),
            text(700),
        ];
        for body in &bodies {
            p.server
                .send_fast_path_update(UpdateCode::Palette, body)
                .unwrap();
            while let Some(pk) = p.server.poll_transmit() {
                p.client.feed(&pk).unwrap();
            }
        }
        p.drain_events();
        let got: Vec<&Vec<u8>> = p
            .client_events
            .iter()
            .filter_map(|e| match e {
                Event::Palette(d) => Some(d),
                _ => None,
            })
            .collect();
        assert_eq!(got.len(), bodies.len(), "type {t}");
        for (g, b) in got.iter().zip(bodies.iter()) {
            assert_eq!(*g, b, "type {t}");
        }
    }
}
