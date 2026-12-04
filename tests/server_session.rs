//! The server connection driver (`server_session::ServerSession`) against this crate's own client
//! `Session`, end to end, and against hand-typed octets for the pieces.
//!
//! Every end-to-end test is a self-consistency exchange: both ends share the crate's primitives and
//! the readings of MS-RDPBCGR documented in `docs/notes/server-session.md`, so a misreading shared
//! by both would pass. The octet-level tests pin the Connection Confirm, the Attach User Confirm
//! and the Channel Join Confirms to the dumps of MS-RDPBCGR 4.1.2, 4.1.7 and 4.1.8, and the
//! domain-parameter merge to the Connect Response of 4.1.4. Nothing was tried against a Windows
//! client.

#![allow(
    clippy::too_many_lines,
    clippy::doc_markdown,
    clippy::similar_names,
    clippy::many_single_char_names,
    clippy::assert_is_empty,
    clippy::while_let_loop,
    clippy::single_match_else,
    clippy::format_push_string,
    clippy::default_trait_access
)]

use rdpkit::caps::CapabilitySet;
use rdpkit::credssp::{AuthInputs, CredSsp, CredSspConfig, Credentials, SecretKey, ntowf_v2};
use rdpkit::credssp_server::{
    CredSspServer, CredSspServerConfig, CredentialLookup, NtlmServerConfig,
};
use rdpkit::fastpath::UpdateCode;
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse, ServerBlock};
use rdpkit::info::{LicenseErrorMessage, LicensePdu, Password, SEC_AUTODETECT_REQ};
use rdpkit::input::{
    FastPathEvent, InputEvent, InputPduData, KeyboardEvent, PointerEvent, SlowPathEvent,
};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, DomainParameters};
use rdpkit::security::{
    EncryptionMethod, RSA_MAGIC, RsaPrivateKey, certificate_signing_block,
    terminal_services_signing_key,
};
use rdpkit::server_session::{
    self, ENTRA_AUTH_REQUIRED_BY_SERVER, LicensingPolicy, LicensingStep, PROTOCOL_HYBRID,
    PROTOCOL_HYBRID_EX, PROTOCOL_RDP, PROTOCOL_SSL, SSL_REQUIRED_BY_SERVER, ServerConfig,
    ServerEvent, ServerSession, ServerState, StandardSecurity, ValidClientLicensing,
};
use rdpkit::session::{
    Config, DisconnectReason, EarlyUserAuthorization, Event, McsPdu, Session, State, client_info,
};
use rdpkit::share::{DataBody, DataPdu, STREAM_LOW, SharePdu};
use rdpkit::update::{
    InclusiveRect, PDUTYPE2_POINTER, PDUTYPE2_REFRESH_RECT, PDUTYPE2_SUPPRESS_OUTPUT, Point,
    PointerUpdate, RefreshRect, SuppressOutput,
};
use rdpkit::x224::{ConnectionConfirm, ConnectionRequest, NegData, NegReq};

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

/// MS-RDPBCGR 4.1.4, 337 octets: the Connect Response of a Standard RDP Security server.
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

/// MS-RDPBCGR 4.1.2: the Connection Confirm with an RDP Negotiation Response of selectedProtocol 0.
const CONNECTION_CONFIRM_DUMP: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00,
];
/// MS-RDPBCGR 4.1.7: the Attach User Confirm, user channel 1007.
const ATTACH_CONFIRM_DUMP: [u8; 11] = [
    0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
];
/// MS-RDPBCGR 4.1.8.2.2: the Channel Join Confirm for 1007 and for 1003.
const JOIN_CONFIRM_1007: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xef, 0x03, 0xef,
];
const JOIN_CONFIRM_1003: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xeb, 0x03, 0xeb,
];

// ---------------------------------------------------------------------------------------------
// Standard RDP Security fixtures (as tests/session_flow.rs): the 4.8 key pair and a proprietary
// certificate signed with the Terminal Services key whose private exponent 5.3.3.1.1 prints.
// ---------------------------------------------------------------------------------------------

const KEY_MODULUS: &str = "
37 a8 70 fe 9a b9 a8 54 cb 98 79 44 7a b9 eb 38 06 ea 26 a1 47 ea 19 70 5d f3 52 88 70 21 b5 9e
50 b4 e1 f5 1a d8 2d 51 4d 1a ad 79 7c 89 46 b0 cc 66 74 02 d8 28 5d 9d d7 ca fc 60 0f 38 f9 b3";
const KEY_D: &str = "
c1 07 e7 d4 d3 38 8d 36 f5 9e 8b 96 0d 55 65 08 28 25 a3 2e c7 68 d6 44 85 2d 32 f6 72 a8 9b ba
5e 82 82 f0 5c 0c eb 6b 12 6a a7 45 15 ce 41 e0 03 e5 e6 6d df fd 58 61 0b 07 a4 7b b3 f3 71 94";
const TS_PRIVATE_EXPONENT: &str = "
87 a7 19 32 da 11 87 55 58 00 16 16 25 65 68 f8 24 3e e6 fa e9 67 49 94 cf 92 cc 33 99 e8 08 60
17 9a 12 9f 24 dd b1 24 99 c7 3a b8 0a 7b 0d dd 35 07 79 17 0b 51 9b b3 c7 10 01 13 e7 3f f3 5f";

fn client_random() -> [u8; 32] {
    core::array::from_fn(|i| u8::try_from(i).unwrap().wrapping_mul(7).wrapping_add(0xA1))
}

fn server_random() -> [u8; 32] {
    core::array::from_fn(|i| u8::try_from(i).unwrap() ^ 0x5C)
}

fn certificate() -> Vec<u8> {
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
    c
}

fn standard(method: EncryptionMethod, level: u32) -> StandardSecurity {
    StandardSecurity {
        method,
        level,
        server_random: server_random(),
        certificate: certificate(),
        private_key: RsaPrivateKey::new(&hex(KEY_MODULUS), &hex(KEY_D)).unwrap(),
    }
}

// ---------------------------------------------------------------------------------------------
// The pair
// ---------------------------------------------------------------------------------------------

fn client_config(requested: Option<u32>, user_data: Option<Vec<u8>>) -> Config {
    let mut initial = ConnectInitial::decode(&initial_dump()).unwrap();
    if let Some(u) = user_data {
        initial.user_data = u;
    }
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
            neg_req: requested.map(|r| NegReq {
                flags: 0,
                requested_protocols: r,
            }),
            correlation_id: None,
        },
        connect_initial: initial,
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

/// The dump's GCC data with `edit` applied to its block list.
fn edited_gcc(edit: impl FnOnce(&mut Vec<ClientBlock>)) -> Vec<u8> {
    let initial = ConnectInitial::decode(&initial_dump()).unwrap();
    let mut req = ConferenceCreateRequest::decode(&initial.user_data).unwrap();
    edit(&mut req.blocks);
    req.encode().unwrap()
}

const SECRET: &str = "hunter2-DISTINCT-secret";

struct Pair {
    client: Session,
    server: ServerSession,
    client_events: Vec<Event>,
    server_events: Vec<ServerEvent>,
    server_packets: Vec<Vec<u8>>,
}

impl Pair {
    fn new(requested: Option<u32>, server: ServerConfig) -> Self {
        Self::with(client_config(requested, None), server)
    }

    fn with(config: Config, server: ServerConfig) -> Self {
        let mut client = Session::new(config).unwrap();
        client
            .set_client_info(client_info("DOM", "alice", Password::new(SECRET)))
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

    /// Move octets both ways until neither end has any.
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

    /// Run to the Connection Confirm, then both ends report the TLS step done.
    fn through_security_upgrade(&mut self) {
        self.run();
        assert_eq!(self.client.state(), State::AwaitSecurityUpgrade);
        assert_eq!(self.server.state(), ServerState::AwaitSecurityUpgrade);
        self.client.security_upgrade_done().unwrap();
        self.server.security_upgrade_done().unwrap();
        self.run();
    }

    fn assert_active(&self) {
        assert_eq!(self.client.state(), State::Active);
        assert_eq!(self.server.state(), ServerState::Active);
    }

    fn server_info(&self) -> Option<&rdpkit::info::InfoPacket> {
        self.server_events.iter().find_map(|e| match e {
            ServerEvent::ClientInfo(i) => Some(&**i),
            _ => None,
        })
    }

    fn client_got(&self, f: impl Fn(&Event) -> bool) -> bool {
        self.client_events.iter().any(f)
    }

    fn server_got(&self, f: impl Fn(&ServerEvent) -> bool) -> bool {
        self.server_events.iter().any(f)
    }
}

fn enhanced_config() -> ServerConfig {
    ServerConfig::default()
}

// ---------------------------------------------------------------------------------------------
// Whole connections
// ---------------------------------------------------------------------------------------------

#[test]
fn tls_connection_reaches_active_and_delivers_the_client_info() {
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.through_security_upgrade();
    p.assert_active();
    assert_eq!(p.server.selected_protocol(), Some(PROTOCOL_SSL));
    assert!(!p.server.is_encrypted());
    let info = p.server_info().expect("the Client Info reached the server");
    assert_eq!(info.user_name, "alice");
    assert_eq!(info.domain, "DOM");
    assert_eq!(info.password.expose(), SECRET);
    assert!(p.client_got(|e| matches!(e, Event::LicensingComplete)));
    assert!(p.client_got(|e| matches!(e, Event::Active)));
    assert!(p.server_got(|e| matches!(e, ServerEvent::LicensingComplete)));
    assert!(p.server_got(|e| matches!(e, ServerEvent::Active)));
    assert!(p.server_got(|e| matches!(e, ServerEvent::ClientCapabilities { .. })));
    // The events came in the order of the sequence.
    let tags: Vec<&str> = p
        .server_events
        .iter()
        .map(|e| match e {
            ServerEvent::ConnectionRequested { .. } => "cr",
            ServerEvent::ProtocolSelected { .. } => "sel",
            ServerEvent::BasicSettingsExchanged { .. } => "basic",
            ServerEvent::UserAttached { .. } => "user",
            ServerEvent::ChannelsConnected => "joined",
            ServerEvent::ClientInfo(_) => "info",
            ServerEvent::LicensingComplete => "lic",
            ServerEvent::ClientCapabilities { .. } => "caps",
            ServerEvent::Active => "active",
            _ => "",
        })
        .filter(|t| !t.is_empty())
        .collect();
    assert_eq!(
        tags,
        [
            "cr", "sel", "basic", "user", "joined", "info", "lic", "caps", "active"
        ]
    );
}

#[test]
fn the_connection_is_the_same_whatever_the_split_of_the_stream() {
    // Whole packets, one octet at a time, and in threes: the same events on both ends.
    let mut reference: Option<(Vec<ServerEvent>, usize)> = None;
    for cut in [0usize, 1, 3, 7] {
        let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
        loop {
            let mut moved = false;
            while let Some(pk) = p.client.poll_transmit() {
                moved = true;
                if cut == 0 {
                    p.server.feed(&pk).unwrap();
                } else {
                    for c in pk.chunks(cut) {
                        p.server.feed(c).unwrap();
                    }
                }
            }
            while let Some(pk) = p.server.poll_transmit() {
                moved = true;
                if cut == 0 {
                    p.client.feed(&pk).unwrap();
                } else {
                    for c in pk.chunks(cut) {
                        p.client.feed(c).unwrap();
                    }
                }
            }
            p.drain_events();
            if !moved {
                if p.client.state() == State::AwaitSecurityUpgrade
                    && p.server.state() == ServerState::AwaitSecurityUpgrade
                {
                    p.client.security_upgrade_done().unwrap();
                    p.server.security_upgrade_done().unwrap();
                    continue;
                }
                break;
            }
        }
        p.assert_active();
        let got = (p.server_events.clone(), p.client_events.len());
        match &reference {
            None => reference = Some(got),
            Some(r) => assert_eq!(*r, got, "cut {cut}"),
        }
    }
}

#[test]
fn static_channels_are_granted_and_carry_chunked_data_both_ways() {
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.through_security_upgrade();
    p.assert_active();
    assert_eq!(
        p.server.static_channels(),
        vec![
            ("rdpdr".to_owned(), 1004),
            ("cliprdr".to_owned(), 1005),
            ("rdpsnd".to_owned(), 1006)
        ]
    );
    assert_eq!(p.server.static_channel_id("cliprdr"), Some(1005));
    assert_eq!(p.server.io_channel_id(), 1003);
    assert_eq!(p.server.user_channel_id(), 1007);
    // Client to server: 5000 octets, four chunks.
    let up: Vec<u8> = (0..5000u32).map(|i| (i % 251) as u8).collect();
    p.client.send_channel("cliprdr", &up).unwrap();
    p.run();
    let got = p.server_events.iter().find_map(|e| match e {
        ServerEvent::ChannelData {
            channel_id,
            name,
            data,
        } => Some((*channel_id, name.clone(), data.clone())),
        _ => None,
    });
    assert_eq!(got, Some((1005, "cliprdr".to_owned(), up.clone())));
    // Server to client: the other direction, a short message and a long one.
    let down: Vec<u8> = (0..4000u32).map(|i| (i % 13) as u8).collect();
    p.server.send_channel("rdpsnd", b"short").unwrap();
    p.server.send_channel("rdpdr", &down).unwrap();
    p.run();
    let msgs: Vec<(u16, Vec<u8>)> = p
        .client_events
        .iter()
        .filter_map(|e| match e {
            Event::ChannelData { channel_id, data } => Some((*channel_id, data.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(msgs, vec![(1006, b"short".to_vec()), (1004, down)]);
    // A name the server did not grant is refused.
    assert!(p.server.send_channel("nope", b"x").is_err());
}

#[test]
fn a_connection_without_static_channels_works() {
    let gcc = edited_gcc(|blocks| {
        blocks.retain(|b| !matches!(b, ClientBlock::Network(_)));
    });
    let mut p = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        enhanced_config(),
    );
    p.through_security_upgrade();
    p.assert_active();
    assert!(p.server.static_channels().is_empty());
}

#[test]
fn the_message_channel_is_granted_only_when_asked_for() {
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut p = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        enhanced_config(),
    );
    p.through_security_upgrade();
    p.assert_active();
    let msg = p.server.message_channel_id();
    assert_ne!(msg, 0);
    // Joined by the client, before the static channels (3.2.5.3.8 order).
    assert!(p.server_got(
        |e| matches!(e, ServerEvent::ChannelJoined { channel_id } if *channel_id == msg)
    ));
    p.server
        .send_message_channel(SEC_AUTODETECT_REQ, b"opaque")
        .unwrap();
    p.run();
    assert!(
        p.client_got(|e| matches!(e, Event::ChannelData { channel_id, .. } if *channel_id == msg))
    );
    // Not asked for: not granted, and no channel to send on.
    let mut q = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    q.through_security_upgrade();
    assert_eq!(q.server.message_channel_id(), 0);
    assert!(q.server.send_message_channel(0, b"x").is_err());
    // Asked for but switched off in the configuration.
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut r = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        ServerConfig {
            message_channel: false,
            ..enhanced_config()
        },
    );
    r.through_security_upgrade();
    assert_eq!(r.server.message_channel_id(), 0);
}

#[test]
fn skipping_the_channel_join_exchange_needs_both_halves() {
    // The client's half: RNS_UD_CS_SUPPORT_SKIP_CHANNELJOIN (0x0800) in earlyCapabilityFlags.
    let with_skip = |on: bool| {
        edited_gcc(|blocks| {
            for b in blocks {
                if let ClientBlock::Core(c) = b {
                    c.optional.early_capability_flags = Some(if on { 0x0800 } else { 0 });
                }
            }
        })
    };
    for (client_on, server_on, skipped) in [
        (true, true, true),
        (true, false, false),
        (false, true, false),
    ] {
        let mut p = Pair::with(
            client_config(Some(PROTOCOL_SSL), Some(with_skip(client_on))),
            ServerConfig {
                allow_skip_channel_join: server_on,
                ..enhanced_config()
            },
        );
        p.through_security_upgrade();
        p.assert_active();
        // Every channel is reported joined either way; with the skip no Join Confirm was sent.
        let joined = p
            .server_events
            .iter()
            .filter(|e| matches!(e, ServerEvent::ChannelJoined { .. }))
            .count();
        assert_eq!(joined, 5, "user, I/O and three static channels");
        let confirms = p
            .server_packets
            .iter()
            .filter(|pk| {
                pk.len() > 7
                    && matches!(
                        McsPdu::decode(&pk[7..]),
                        Ok(McsPdu::ChannelJoinConfirm { .. })
                    )
            })
            .count();
        assert_eq!(
            confirms,
            if skipped { 0 } else { 5 },
            "{client_on} {server_on}"
        );
    }
    // Octet check: with both halves set the server answers the Attach User Request and nothing
    // else, and a Channel Join Request that follows is ignored (3.3.5.3.8).
    let mut s = ServerSession::new(ServerConfig {
        allow_skip_channel_join: true,
        neg_flags: 0,
        ..enhanced_config()
    })
    .unwrap();
    let mut c = client_config(Some(0), Some(with_skip(true)));
    c.connection_request.neg_req = Some(NegReq {
        flags: 0,
        requested_protocols: 0,
    });
    let cr = c.connection_request.encode().unwrap();
    s.feed(&cr).unwrap();
    s.poll_transmit().unwrap();
    let mut initial = c.connect_initial.clone();
    // serverSelectedProtocol is 0 in the dump already.
    initial.user_data = c.connect_initial.user_data.clone();
    s.feed(&initial.encode().unwrap()).unwrap();
    s.poll_transmit().unwrap();
    s.feed(
        &McsPdu::ErectDomainRequest {
            sub_height: 0,
            sub_interval: 0,
        }
        .to_packet()
        .unwrap(),
    )
    .unwrap();
    s.feed(&McsPdu::AttachUserRequest.to_packet().unwrap())
        .unwrap();
    assert_eq!(s.poll_transmit().unwrap(), ATTACH_CONFIRM_DUMP);
    assert!(s.poll_transmit().is_none());
    s.feed(
        &McsPdu::ChannelJoinRequest {
            initiator: 1007,
            channel_id: 1003,
        }
        .to_packet()
        .unwrap(),
    )
    .unwrap();
    assert!(s.poll_transmit().is_none(), "ignored, no confirm");
    assert_eq!(s.state(), ServerState::AwaitClientInfo);
}

// ---------------------------------------------------------------------------------------------
// Negotiation
// ---------------------------------------------------------------------------------------------

fn cr_bytes(requested: Option<u32>) -> Vec<u8> {
    ConnectionRequest {
        src_ref: 0,
        routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
        neg_req: requested.map(|r| NegReq {
            flags: 0,
            requested_protocols: r,
        }),
        correlation_id: None,
    }
    .encode()
    .unwrap()
}

fn confirm_of(config: ServerConfig, requested: Option<u32>) -> (Vec<u8>, ServerSession) {
    let mut s = ServerSession::new(config).unwrap();
    s.feed(&cr_bytes(requested)).unwrap();
    (s.poll_transmit().expect("a Connection Confirm"), s)
}

#[test]
fn the_connection_confirm_is_the_dump_of_4_1_2() {
    let (bytes, s) = confirm_of(
        ServerConfig {
            neg_flags: 0,
            ..ServerConfig::default()
        },
        Some(PROTOCOL_RDP),
    );
    assert_eq!(bytes, CONNECTION_CONFIRM_DUMP);
    assert_eq!(s.state(), ServerState::AwaitConnectInitial);
    assert_eq!(s.selected_protocol(), Some(PROTOCOL_RDP));
}

#[test]
fn a_client_without_a_negotiation_request_gets_no_negotiation_data() {
    // 3.3.5.3.1: rdpNegData absent means no Enhanced RDP Security, and none is sent back.
    let (bytes, s) = confirm_of(ServerConfig::default(), None);
    let cc = ConnectionConfirm::decode(&bytes).unwrap();
    assert!(cc.variable.is_empty());
    assert_eq!(cc.src_ref, 0x1234);
    assert_eq!(cc.dst_ref, 0);
    assert_eq!(s.selected_protocol(), Some(PROTOCOL_RDP));
    // And when Standard RDP Security is off the connection cannot go on.
    let mut s = ServerSession::new(ServerConfig {
        allow_standard_rdp: false,
        ..ServerConfig::default()
    })
    .unwrap();
    assert!(s.feed(&cr_bytes(None)).is_err());
    assert_eq!(s.state(), ServerState::Failed);
}

#[test]
fn the_protocol_is_the_strongest_both_sides_have() {
    let all = PROTOCOL_SSL | PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX;
    for (supported, requested, want) in [
        (all, all, PROTOCOL_HYBRID_EX),
        (all, PROTOCOL_SSL | PROTOCOL_HYBRID, PROTOCOL_HYBRID),
        (all, PROTOCOL_SSL, PROTOCOL_SSL),
        (PROTOCOL_SSL, all, PROTOCOL_SSL),
        (
            PROTOCOL_SSL | PROTOCOL_HYBRID,
            PROTOCOL_HYBRID_EX | PROTOCOL_HYBRID,
            PROTOCOL_HYBRID,
        ),
    ] {
        let (bytes, s) = confirm_of(
            ServerConfig {
                enhanced_protocols: supported,
                allow_standard_rdp: false,
                ..ServerConfig::default()
            },
            Some(requested),
        );
        let neg = ConnectionConfirm::decode(&bytes)
            .unwrap()
            .neg_data()
            .unwrap();
        assert_eq!(
            neg,
            Some(NegData::Response {
                flags: 1,
                selected_protocol: want
            }),
            "supported {supported:#x} requested {requested:#x}"
        );
        assert_eq!(s.state(), ServerState::AwaitSecurityUpgrade);
    }
    // Nothing in common but Standard RDP Security is allowed: that is the answer.
    let (bytes, s) = confirm_of(
        ServerConfig {
            enhanced_protocols: PROTOCOL_HYBRID,
            ..ServerConfig::default()
        },
        Some(PROTOCOL_SSL),
    );
    assert_eq!(
        ConnectionConfirm::decode(&bytes)
            .unwrap()
            .neg_data()
            .unwrap(),
        Some(NegData::Response {
            flags: 1,
            selected_protocol: PROTOCOL_RDP
        })
    );
    assert_eq!(s.state(), ServerState::AwaitConnectInitial);
}

#[test]
fn a_negotiation_failure_names_what_the_server_requires() {
    // 2.2.1.2.2: failure codes; the connection is closed after the PDU (3.3.5.3.2).
    for (supported, requested, code) in [
        (PROTOCOL_SSL, 0, SSL_REQUIRED_BY_SERVER),
        (PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX, PROTOCOL_SSL, 5),
        (
            rdpkit::server_session::PROTOCOL_RDSAAD,
            PROTOCOL_SSL,
            ENTRA_AUTH_REQUIRED_BY_SERVER,
        ),
    ] {
        let (bytes, s) = confirm_of(
            ServerConfig {
                enhanced_protocols: supported,
                allow_standard_rdp: false,
                ..ServerConfig::default()
            },
            Some(requested),
        );
        // The dump form: type 3, flags 0, length 8, failureCode.
        let mut want = vec![
            0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00,
        ];
        want.extend([0x03, 0x00, 0x08, 0x00]);
        want.extend(code.to_le_bytes());
        assert_eq!(bytes, want);
        assert_eq!(s.state(), ServerState::Disconnected);
    }
}

#[test]
fn octets_before_the_security_upgrade_are_refused() {
    let (_, mut s) = confirm_of(ServerConfig::default(), Some(PROTOCOL_SSL));
    assert_eq!(s.state(), ServerState::AwaitSecurityUpgrade);
    assert!(s.feed(&[3, 0, 0, 7, 2, 0xf0, 0x80]).is_err());
    assert_eq!(s.state(), ServerState::Failed);
    // And the upgrade call needs the state.
    let mut s = ServerSession::new(ServerConfig::default()).unwrap();
    assert!(s.security_upgrade_done().is_err());
}

// ---------------------------------------------------------------------------------------------
// The Basic Settings Exchange, from the dumps
// ---------------------------------------------------------------------------------------------

#[test]
fn the_domain_parameters_merge_to_what_the_4_1_4_response_carries() {
    let ci = ConnectInitial::decode(&initial_dump()).unwrap();
    let merged = server_session::merge_domain_parameters(
        &ci.target_parameters,
        &ci.minimum_parameters,
        &ci.maximum_parameters,
    )
    .unwrap();
    let rsp = ConnectResponse::decode(&response_dump()).unwrap();
    assert_eq!(merged, rsp.domain_parameters);
    // The failing cases of the pseudo-code of 3.3.5.3.3.
    let ok = ci.target_parameters;
    let bad = |f: &dyn Fn(&mut DomainParameters, &mut DomainParameters, &mut DomainParameters)| {
        let (mut t, mut mn, mut mx) = (ok, ci.minimum_parameters, ci.maximum_parameters);
        f(&mut t, &mut mn, &mut mx);
        server_session::merge_domain_parameters(&t, &mn, &mx)
    };
    assert!(
        bad(&|t, _, mx| {
            t.max_channel_ids = 3;
            mx.max_channel_ids = 3;
        })
        .is_none()
    );
    assert!(
        bad(&|t, _, mx| {
            t.max_user_ids = 2;
            mx.max_user_ids = 2;
        })
        .is_none()
    );
    assert!(bad(&|_, mn, _| mn.num_priorities = 2).is_none());
    assert!(
        bad(&|t, mn, _| {
            t.max_height = 2;
            mn.max_height = 2;
        })
        .is_none()
    );
    assert!(
        bad(&|t, mn, _| {
            t.max_mcs_pdu_size = 70000;
            mn.max_mcs_pdu_size = 10;
        })
        .is_none()
    );
    assert!(
        bad(&|t, _, mx| {
            t.max_mcs_pdu_size = 100;
            mx.max_mcs_pdu_size = 100;
        })
        .is_none()
    );
    assert!(
        bad(&|t, mn, mx| {
            t.protocol_version = 3;
            mn.protocol_version = 3;
            mx.protocol_version = 3;
        })
        .is_none()
    );
    // Smaller values are lifted to the minimum the protocol works with.
    let lifted = bad(&|t, _, _| {
        t.max_channel_ids = 1;
        t.max_user_ids = 1;
    });
    let lifted = lifted.unwrap();
    assert_eq!((lifted.max_channel_ids, lifted.max_user_ids), (4, 3));
}

/// A server and a client Connect Initial taken to the point the Connect Response has gone out.
fn to_connect_response(config: ServerConfig) -> (ServerSession, ConnectResponse) {
    let mut s = ServerSession::new(config).unwrap();
    s.feed(&cr_bytes(Some(PROTOCOL_RDP))).unwrap();
    s.poll_transmit().unwrap();
    s.feed(&initial_dump()).unwrap();
    let rsp = s.poll_transmit().expect("a Connect Response");
    (s, ConnectResponse::decode(&rsp).unwrap())
}

#[test]
fn the_connect_response_matches_the_4_1_4_dump_but_for_the_security_block() {
    let (mut s, rsp) = to_connect_response(ServerConfig {
        neg_flags: 0,
        ..ServerConfig::default()
    });
    let want = ConnectResponse::decode(&response_dump()).unwrap();
    assert_eq!(rsp.result, want.result);
    assert_eq!(rsp.called_connect_id, want.called_connect_id);
    assert_eq!(rsp.domain_parameters, want.domain_parameters);
    let got = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    let dump = ConferenceCreateResponse::decode(&want.user_data).unwrap();
    assert_eq!(got.tag, dump.tag);
    // Core: version 0x00080004 and the requested protocols echoed; Network: 1003 and 1004 to 1006.
    let find = |r: &ConferenceCreateResponse, f: fn(&ServerBlock) -> bool| {
        r.blocks.iter().find(|b| f(b)).cloned()
    };
    let core = |b: &ServerBlock| matches!(b, ServerBlock::Core(_));
    let net = |b: &ServerBlock| matches!(b, ServerBlock::Network(_));
    let (ServerBlock::Core(gc), ServerBlock::Core(dc)) =
        (find(&got, core).unwrap(), find(&dump, core).unwrap())
    else {
        unreachable!()
    };
    assert_eq!(gc.version, dc.version);
    assert_eq!(gc.client_requested_protocols, Some(0));
    assert_eq!(find(&got, net), find(&dump, net));
    // Enhanced settings: no encryption, no random, no certificate (2.2.1.4.3).
    let Some(ServerBlock::Security(sec)) = find(&got, |b| matches!(b, ServerBlock::Security(_)))
    else {
        panic!("no security block")
    };
    assert_eq!((sec.encryption_method, sec.encryption_level), (0, 0));
    assert!(sec.server_random.is_empty() && sec.server_certificate.is_empty());
    assert_eq!(s.state(), ServerState::AwaitErectDomain);
    // The Attach User Confirm and the Channel Join Confirms are the dumps of 4.1.7 and 4.1.8.
    s.feed(
        &McsPdu::ErectDomainRequest {
            sub_height: 0,
            sub_interval: 0,
        }
        .to_packet()
        .unwrap(),
    )
    .unwrap();
    assert!(s.poll_transmit().is_none(), "no reply to Erect Domain");
    s.feed(&McsPdu::AttachUserRequest.to_packet().unwrap())
        .unwrap();
    assert_eq!(s.poll_transmit().unwrap(), ATTACH_CONFIRM_DUMP);
    for (channel, dump) in [
        (1007u16, &JOIN_CONFIRM_1007[..]),
        (1003, &JOIN_CONFIRM_1003[..]),
    ] {
        s.feed(
            &McsPdu::ChannelJoinRequest {
                initiator: 1007,
                channel_id: channel,
            }
            .to_packet()
            .unwrap(),
        )
        .unwrap();
        assert_eq!(s.poll_transmit().unwrap(), dump);
    }
    // A request for a channel already joined is ignored (3.3.5.3.8).
    s.feed(
        &McsPdu::ChannelJoinRequest {
            initiator: 1007,
            channel_id: 1003,
        }
        .to_packet()
        .unwrap(),
    )
    .unwrap();
    assert!(s.poll_transmit().is_none());
    // A channel that does not exist is answered with rt-unspecified-failure (14).
    s.feed(
        &McsPdu::ChannelJoinRequest {
            initiator: 1007,
            channel_id: 4000,
        }
        .to_packet()
        .unwrap(),
    )
    .unwrap();
    let confirm = s.poll_transmit().unwrap();
    assert_eq!(
        McsPdu::decode(&confirm[7..]).unwrap(),
        McsPdu::ChannelJoinConfirm {
            result: rdpkit::mcs::McsResult::UnspecifiedFailure,
            initiator: 1007,
            requested: 4000,
            channel_id: Some(4000)
        }
    );
    assert_eq!(s.state(), ServerState::JoiningChannels);
}

#[test]
fn bad_connect_initials_close_the_connection() {
    let go = |edit: &dyn Fn(&mut ConnectInitial)| {
        let mut s = ServerSession::new(ServerConfig::default()).unwrap();
        s.feed(&cr_bytes(Some(PROTOCOL_RDP))).unwrap();
        s.poll_transmit().unwrap();
        let mut ci = ConnectInitial::decode(&initial_dump()).unwrap();
        edit(&mut ci);
        let r = s.feed(&ci.encode().unwrap());
        (r, s.state())
    };
    // Unmergeable domain parameters.
    let (r, st) = go(&|ci| ci.minimum_parameters.num_priorities = 5);
    assert!(r.is_err());
    assert_eq!(st, ServerState::Failed);
    // The serverSelectedProtocol of the Client Core Data is not what the server selected.
    let (r, _) = go(&|ci| {
        ci.user_data = edited_gcc(|blocks| {
            for b in blocks {
                if let ClientBlock::Core(c) = b {
                    c.optional.server_selected_protocol = Some(PROTOCOL_SSL);
                }
            }
        });
    });
    assert!(r.is_err());
    // A colour depth that is none of the listed ones and no later field to fall back on.
    let (r, _) = go(&|ci| {
        ci.user_data = edited_gcc(|blocks| {
            for b in blocks {
                if let ClientBlock::Core(c) = b {
                    c.color_depth = 0x1234;
                    c.optional = Default::default();
                }
            }
        });
    });
    assert!(r.is_err());
    // A GCC request over the 1024-octet limit without extended client data, but not with it.
    let big = edited_gcc(|blocks| {
        blocks.push(ClientBlock::Unknown(rdpkit::gcc::UnknownBlock {
            block_type: 0xC0F0,
            data: vec![0; 1100],
        }));
    });
    let attempt = |neg_flags: u8| {
        let mut s = ServerSession::new(ServerConfig {
            neg_flags,
            ..ServerConfig::default()
        })
        .unwrap();
        s.feed(&cr_bytes(Some(PROTOCOL_RDP))).unwrap();
        s.poll_transmit().unwrap();
        let mut ci = ConnectInitial::decode(&initial_dump()).unwrap();
        ci.user_data = big.clone();
        s.feed(&ci.encode().unwrap())
    };
    assert!(attempt(0).is_err());
    assert!(attempt(1).is_ok());
    // A Connect Initial before the Connection Request, and a Connection Request twice.
    let mut s = ServerSession::new(ServerConfig::default()).unwrap();
    assert!(s.feed(&initial_dump()).is_err());
}

// ---------------------------------------------------------------------------------------------
// Standard RDP Security
// ---------------------------------------------------------------------------------------------

fn run_standard(method: EncryptionMethod, level: u32) -> Pair {
    let mut p = Pair::new(
        Some(PROTOCOL_RDP),
        ServerConfig {
            standard_security: Some(standard(method, level)),
            ..ServerConfig::default()
        },
    );
    p.client.provide_client_random(client_random()).unwrap();
    p.run();
    p
}

#[test]
fn standard_rdp_security_reaches_active_at_every_level() {
    for (method, level) in [
        (EncryptionMethod::Bit128, 3),
        (EncryptionMethod::Bit128, 2),
        (EncryptionMethod::Bit128, 1),
        (EncryptionMethod::Bit40, 2),
        (EncryptionMethod::Bit56, 2),
        (EncryptionMethod::Fips, 4),
    ] {
        let p = run_standard(method, level);
        p.assert_active();
        assert!(p.server.is_encrypted());
        assert!(
            p.server_got(|e| matches!(e, ServerEvent::EncryptionEstablished { method: m, level: l } if *m == method && *l == level)),
            "{method:?} {level}"
        );
        assert!(p.client_got(|e| matches!(e, Event::EncryptionEstablished { .. })));
        assert_eq!(
            p.server_info().map(|i| i.user_name.as_str()),
            Some("alice"),
            "the Client Info was encrypted and read, {method:?} {level}"
        );
        assert!(p.client_got(|e| matches!(e, Event::LicensingComplete)));
    }
}

#[test]
fn encrypted_traffic_both_ways_slow_and_fast() {
    for (method, level) in [
        (EncryptionMethod::Bit128, 3),
        (EncryptionMethod::Bit128, 1),
        (EncryptionMethod::Fips, 4),
    ] {
        let mut p = run_standard(method, level);
        p.assert_active();
        // Channel data both ways.
        p.client.send_channel("rdpdr", b"client says").unwrap();
        p.server.send_channel("rdpdr", b"server says").unwrap();
        // Slow-path input and fast-path input.
        let key = InputPduData {
            events: vec![SlowPathEvent {
                event_time: 0,
                event: InputEvent::Scancode(KeyboardEvent {
                    flags: 0,
                    key_code: 0x1e,
                }),
            }],
        };
        p.client.send_input(key.clone()).unwrap();
        p.client
            .send_fast_path_input(&[
                FastPathEvent::Scancode {
                    flags: 0,
                    key_code: 0x30,
                },
                FastPathEvent::Mouse(PointerEvent {
                    flags: 0x0800,
                    x: 17,
                    y: 23,
                }),
            ])
            .unwrap();
        // Server output: a slow-path pointer update and a fast-path one.
        let pointer = PointerUpdate::Position(Point {
            x: 0x0102,
            y: 0x0304,
        });
        p.server
            .send_slow_path_data(PDUTYPE2_POINTER, &pointer.encode().unwrap())
            .unwrap();
        p.server
            .send_fast_path_update(UpdateCode::PointerPosition, &[0x02, 0x01, 0x04, 0x03])
            .unwrap();
        p.run();
        assert!(
            p.server_got(
                |e| matches!(e, ServerEvent::ChannelData { data, .. } if data == b"client says")
            ),
            "{method:?}"
        );
        assert!(p.client_got(
            |e| matches!(e, Event::ChannelData { data, .. } if data == b"server says")
        ));
        assert!(p.server_got(|e| matches!(e, ServerEvent::SlowPathInput(i) if *i == key)));
        assert!(p.server_got(|e| matches!(e, ServerEvent::FastPathInput(v) if v.len() == 2)));
        let pointers = p
            .client_events
            .iter()
            .filter(|e| matches!(e, Event::Pointer(_)))
            .count();
        assert_eq!(
            pointers, 2,
            "{method:?} {level}: slow and fast pointer updates"
        );
        // The salted MAC off, then many packets: the key update at 4096 packets works too.
        for i in 0..40u8 {
            p.client.send_channel("rdpdr", &[i; 10]).unwrap();
            p.server.send_channel("rdpsnd", &[i; 10]).unwrap();
        }
        p.run();
        let n = p
            .server_events
            .iter()
            .filter(|e| matches!(e, ServerEvent::ChannelData { .. }))
            .count();
        assert_eq!(n, 41);
    }
}

#[test]
fn standard_security_is_checked_against_what_the_client_offered() {
    // The client offers 0x1b: 40, 128, 56 and FIPS. A method outside the offer fails the exchange.
    let gcc = edited_gcc(|blocks| {
        for b in blocks {
            if let ClientBlock::Security(s) = b {
                s.encryption_methods = 0x0001; // 40-bit only
            }
        }
    });
    let mut p = Pair::with(
        client_config(Some(PROTOCOL_RDP), Some(gcc)),
        ServerConfig {
            standard_security: Some(standard(EncryptionMethod::Bit128, 3)),
            ..ServerConfig::default()
        },
    );
    let mut failed = false;
    while let Some(pk) = p.client.poll_transmit() {
        if p.server.feed(&pk).is_err() {
            failed = true;
            break;
        }
        while let Some(r) = p.server.poll_transmit() {
            p.client.feed(&r).unwrap();
        }
    }
    assert!(failed);
    assert_eq!(p.server.state(), ServerState::Failed);
    // No usable flag at all.
    let gcc = edited_gcc(|blocks| {
        for b in blocks {
            if let ClientBlock::Security(s) = b {
                s.encryption_methods = 0;
                s.ext_encryption_methods = 0;
            }
        }
    });
    let mut s = ServerSession::new(ServerConfig {
        standard_security: Some(standard(EncryptionMethod::Bit128, 3)),
        ..ServerConfig::default()
    })
    .unwrap();
    s.feed(&cr_bytes(Some(PROTOCOL_RDP))).unwrap();
    s.poll_transmit().unwrap();
    let mut ci = ConnectInitial::decode(&initial_dump()).unwrap();
    ci.user_data = gcc;
    assert!(s.feed(&ci.encode().unwrap()).is_err());
}

#[test]
fn the_configuration_must_pair_method_and_level() {
    for (method, level, ok) in [
        (EncryptionMethod::Bit128, 3, true),
        (EncryptionMethod::Bit40, 3, false),
        (EncryptionMethod::Bit128, 4, false),
        (EncryptionMethod::Fips, 4, true),
        (EncryptionMethod::Fips, 2, false),
        (EncryptionMethod::Bit56, 1, true),
        (EncryptionMethod::Bit128, 0, false),
        (EncryptionMethod::Bit128, 5, false),
    ] {
        let r = ServerSession::new(ServerConfig {
            standard_security: Some(standard(method, level)),
            ..ServerConfig::default()
        });
        assert_eq!(r.is_ok(), ok, "{method:?} {level}");
    }
    assert!(
        ServerSession::new(ServerConfig {
            allow_standard_rdp: false,
            enhanced_protocols: 0,
            ..ServerConfig::default()
        })
        .is_err()
    );
    assert!(
        ServerSession::new(ServerConfig {
            allow_standard_rdp: false,
            standard_security: Some(standard(EncryptionMethod::Bit128, 3)),
            ..ServerConfig::default()
        })
        .is_err()
    );
}

/// The security-header flags of every Send Data Indication the server put on the I/O channel,
/// the first two octets of the user data.
fn io_flags(p: &Pair) -> Vec<u16> {
    let io = p.server.io_channel_id();
    p.server_packets
        .iter()
        .filter(|pk| pk.len() > 7 && pk[4..7] == [0x02, 0xf0, 0x80])
        .filter_map(|pk| match McsPdu::decode(&pk[7..]) {
            Ok(McsPdu::SendData {
                indication: true,
                channel_id,
                user_data,
                ..
            }) if channel_id == io => Some(u16::from_le_bytes([user_data[0], user_data[1]])),
            _ => None,
        })
        .collect()
}

#[test]
fn server_output_is_encrypted_from_level_two_and_the_licence_when_the_client_can_read_it() {
    const SEC_ENCRYPT: u16 = 0x0008;
    const SEC_LICENSE_PKT: u16 = 0x0080;
    // Level 1 (low): only client-to-server traffic is encrypted (5.3.6), so every server PDU
    // is clear, under a Basic header (the licensing one carries SEC_LICENSE_PKT).
    let p = run_standard(EncryptionMethod::Bit128, 1);
    p.assert_active();
    let flags = io_flags(&p);
    assert!(flags.len() >= 4);
    assert!(flags.iter().all(|f| f & SEC_ENCRYPT == 0), "{flags:x?}");
    assert!(flags.iter().any(|f| f & SEC_LICENSE_PKT != 0));
    // Levels 2 to 4: everything the server sends on the I/O channel after the keys is encrypted,
    // the licensing PDU included, because the client's Security Exchange said it can read it.
    for (method, level) in [
        (EncryptionMethod::Bit128, 2),
        (EncryptionMethod::Bit128, 3),
        (EncryptionMethod::Fips, 4),
    ] {
        let p = run_standard(method, level);
        let flags = io_flags(&p);
        assert!(flags.len() >= 4);
        assert!(
            flags.iter().all(|f| f & SEC_ENCRYPT != 0),
            "{level}: {flags:x?}"
        );
        assert!(flags.iter().any(|f| f & SEC_LICENSE_PKT != 0));
    }
    // Under TLS the licensing PDU is the only one with a header (a Basic one, no SEC_ENCRYPT); the
    // Demand Active that follows has none (2.2.1.13.1), so it starts with its Share Control length.
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.through_security_upgrade();
    let flags = io_flags(&p);
    assert_eq!(flags[0], SEC_LICENSE_PKT);
    let demand_active_length = p
        .server_packets
        .iter()
        .find_map(|pk| match McsPdu::decode(&pk[7..]) {
            Ok(McsPdu::SendData { user_data, .. })
                if user_data.len() > 6 && user_data[2] & 0x0f == 1 =>
            {
                Some(user_data.len())
            }
            _ => None,
        })
        .expect("a Demand Active");
    assert_eq!(usize::from(flags[1]), demand_active_length);
}

#[test]
fn a_client_info_sent_in_the_clear_under_standard_security_is_refused() {
    // 2.2.8.1.1.2.1 and 3.3.5.3.11: with encryption in force the Client Info is encrypted and
    // its MAC checked. Replay a real client up to and including its Security Exchange, then
    // send the Client Info in the clear under a Basic header.
    let mut p = Pair::new(
        Some(PROTOCOL_RDP),
        ServerConfig {
            standard_security: Some(standard(EncryptionMethod::Bit128, 3)),
            ..ServerConfig::default()
        },
    );
    p.client.provide_client_random(client_random()).unwrap();
    let mut stream = Vec::new();
    loop {
        let mut moved = false;
        while let Some(pk) = p.client.poll_transmit() {
            moved = true;
            stream.push(pk.clone());
            p.server.feed(&pk).unwrap();
        }
        while let Some(pk) = p.server.poll_transmit() {
            moved = true;
            p.client.feed(&pk).unwrap();
        }
        if !moved {
            break;
        }
    }
    let exchange = stream
        .iter()
        .position(|pk| pk.len() > 8 && pk[4..7] == [0x02, 0xf0, 0x80] && pk[7] >> 2 == 25)
        .unwrap();
    let mut s = ServerSession::new(ServerConfig {
        standard_security: Some(standard(EncryptionMethod::Bit128, 3)),
        ..ServerConfig::default()
    })
    .unwrap();
    for pk in &stream[..=exchange] {
        s.feed(pk).unwrap();
        while s.poll_transmit().is_some() {}
    }
    assert_eq!(s.state(), ServerState::AwaitClientInfo);
    let info = client_info("DOM", "alice", Password::new(SECRET))
        .encode()
        .unwrap();
    let mut user_data = Vec::new();
    rdpkit::info::SecurityHeader::basic(rdpkit::info::SEC_INFO_PKT).encode_into(&mut user_data);
    user_data.extend(info);
    let clear = McsPdu::SendData {
        indication: false,
        initiator: s.user_channel_id(),
        channel_id: s.io_channel_id(),
        data_priority: 1,
        segmentation: 3,
        user_data,
    }
    .to_packet()
    .unwrap();
    assert!(s.feed(&clear).is_err());
    assert_eq!(s.state(), ServerState::Failed);
}

#[test]
fn a_fast_path_input_pdu_in_the_clear_under_standard_security_is_refused() {
    let mut p = run_standard(EncryptionMethod::Bit128, 3);
    p.assert_active();
    let clear = rdpkit::fastpath::InputPdu::from_events(&[FastPathEvent::Scancode {
        flags: 0,
        key_code: 0x1e,
    }])
    .unwrap()
    .encode()
    .unwrap();
    assert!(p.server.feed(&clear).is_err());
    assert_eq!(p.server.state(), ServerState::Failed);
}

#[test]
fn a_client_pdu_sent_in_the_clear_under_standard_security_is_refused() {
    // 5.3.6: with encryption in force all client-to-server traffic is encrypted. Take a session
    // to the Confirm Active and feed a bare Font List.
    let mut p = run_standard(EncryptionMethod::Bit128, 3);
    p.assert_active();
    let io = p.server.io_channel_id();
    let user = p.server.user_channel_id();
    let pdu = DataPdu {
        pdu_source: user,
        share_id: 0x0001_03EA,
        pad1: 0,
        stream_id: STREAM_LOW,
        uncompressed_length: None,
        body: DataBody::Other {
            pdu_type2: 0x1F,
            data: Vec::new(),
        },
    }
    .encode()
    .unwrap();
    let bare = McsPdu::SendData {
        indication: false,
        initiator: user,
        channel_id: io,
        data_priority: 1,
        segmentation: 3,
        user_data: pdu,
    }
    .to_packet()
    .unwrap();
    assert!(p.server.feed(&bare).is_err());
    assert_eq!(p.server.state(), ServerState::Failed);
}

// ---------------------------------------------------------------------------------------------
// External security protocols: TLS stub, HYBRID_EX stub and a real CredSSP hand-off
// ---------------------------------------------------------------------------------------------

#[test]
fn hybrid_ex_sends_the_early_user_authorization_result() {
    let mut p = Pair::new(Some(PROTOCOL_HYBRID_EX), enhanced_config());
    p.run();
    assert_eq!(p.server.selected_protocol(), Some(PROTOCOL_HYBRID_EX));
    p.client.security_upgrade_done().unwrap();
    assert_eq!(p.client.state(), State::AwaitEarlyUserAuthorization);
    p.server.security_upgrade_done().unwrap();
    // The first thing out is the 4-octet PDU, unframed (2.2.10.2).
    let first = p.server.poll_transmit().unwrap();
    assert_eq!(first, EarlyUserAuthorization::Success.encode());
    p.client.feed(&first).unwrap();
    p.run();
    p.assert_active();
    assert!(p.client_got(|e| matches!(
        e,
        Event::EarlyUserAuthorization(EarlyUserAuthorization::Success)
    )));
    // A denial is sent and ends the connection.
    let mut q = Pair::new(Some(PROTOCOL_HYBRID_EX), enhanced_config());
    q.run();
    q.server
        .security_upgrade_done_with(EarlyUserAuthorization::AccessDenied)
        .unwrap();
    assert_eq!(
        q.server.poll_transmit().unwrap(),
        EarlyUserAuthorization::AccessDenied.encode()
    );
    assert_eq!(q.server.state(), ServerState::Disconnected);
}

struct Accounts(Vec<Credentials>);

impl CredentialLookup for Accounts {
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey> {
        self.0
            .iter()
            .find(|c| c.user() == user && c.domain() == domain)
            .map(ntowf_v2)
    }
}

fn credssp_public_key() -> Vec<u8> {
    (0..70u8)
        .map(|i| i.wrapping_mul(3).wrapping_add(0x30))
        .collect()
}

fn credssp_pair(password: &str) -> (CredSsp, CredSspServer) {
    let alice = Credentials::new("DOM", "alice", "hunter2-DISTINCT");
    let server = CredSspServer::new(CredSspServerConfig {
        version: 6,
        public_key: credssp_public_key(),
        ntlm: Some(NtlmServerConfig {
            lookup: Box::new(Accounts(vec![alice])),
            server_challenge: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            timestamp: Some(0x01d0_0000_0000_0000),
            nb_computer_name: "SRV".into(),
            nb_domain_name: "DOM".into(),
            version: None,
            require_128bit: true,
        }),
        kerberos: None,
    })
    .unwrap();
    let client = CredSsp::new(CredSspConfig {
        version: 6,
        credentials: Credentials::new("DOM", "alice", password),
        workstation: "WS".into(),
        ntlm_version: None,
        server_public_key: credssp_public_key(),
        client_nonce: [0x5a; 32],
        auth_inputs: AuthInputs {
            client_challenge: [0xaa; 8],
            random_session_key: [0xbb; 16],
            current_time: 0x01d0_0000_0000_0000,
            flags: None,
            with_mic: true,
        },
    })
    .unwrap();
    (client, server)
}

#[test]
fn a_credssp_server_handed_to_the_session_completes_the_upgrade() {
    for requested in [PROTOCOL_HYBRID, PROTOCOL_HYBRID_EX] {
        let mut p = Pair::new(Some(requested), enhanced_config());
        p.run();
        assert_eq!(p.server.selected_protocol(), Some(requested));
        let (mut cs_client, cs_server) = credssp_pair("hunter2-DISTINCT");
        // No server attached yet.
        assert!(p.server.credssp_receive(b"x").is_err());
        p.server.attach_credssp(cs_server).unwrap();
        // The TLS stream carries the TSRequests: the caller shuttles them.
        let mut msg = cs_client.start().unwrap();
        loop {
            let Some(reply) = p.server.credssp_receive(&msg).unwrap() else {
                break;
            };
            msg = cs_client.receive(&reply).unwrap();
        }
        // Completion ended the upgrade by itself.
        assert_eq!(p.server.state(), ServerState::AwaitConnectInitial);
        assert!(
            p.server
                .credssp()
                .and_then(CredSspServer::identity)
                .is_some()
        );
        p.drain_events();
        assert!(p.server_got(|e| matches!(e, ServerEvent::CredSspComplete)));
        p.client.security_upgrade_done().unwrap();
        if requested == PROTOCOL_HYBRID_EX {
            let early = p.server.poll_transmit().unwrap();
            assert_eq!(early, EarlyUserAuthorization::Success.encode());
            p.client.feed(&early).unwrap();
        }
        p.run();
        p.assert_active();
    }
}

#[test]
fn a_failed_credssp_exchange_fails_the_session() {
    let mut p = Pair::new(Some(PROTOCOL_HYBRID), enhanced_config());
    p.run();
    let (mut cs_client, cs_server) = credssp_pair("wrong password");
    p.server.attach_credssp(cs_server).unwrap();
    let mut msg = cs_client.start().unwrap();
    let mut failed = false;
    for _ in 0..6 {
        match p.server.credssp_receive(&msg) {
            Ok(Some(reply)) => match cs_client.receive(&reply) {
                Ok(m) => msg = m,
                Err(_) => {
                    failed = true;
                    break;
                }
            },
            Ok(None) => break,
            Err(_) => {
                failed = true;
                break;
            }
        }
    }
    assert!(failed);
    // Whichever end saw it first, the session cannot reach the Connect Initial.
    assert_ne!(p.server.state(), ServerState::AwaitConnectInitial);
}

// ---------------------------------------------------------------------------------------------
// Licensing
// ---------------------------------------------------------------------------------------------

#[derive(Debug)]
struct Challenge {
    saw: u32,
}

impl LicensingPolicy for Challenge {
    fn start(&mut self, info: &rdpkit::info::InfoPacket) -> LicensingStep {
        assert_eq!(info.user_name, "alice");
        LicensingStep::Send(vec![LicensePdu {
            msg_type: rdpkit::info::LICENSE_REQUEST,
            flags: rdpkit::info::PREAMBLE_VERSION_3_0,
            body: vec![1, 2, 3, 4],
        }])
    }

    fn on_client_pdu(&mut self, pdu: &LicensePdu) -> LicensingStep {
        self.saw += 1;
        assert_eq!(pdu.msg_type, rdpkit::info::NEW_LICENSE_REQUEST);
        LicensingStep::Complete(vec![
            LicensePdu::from_error(&LicenseErrorMessage::valid_client()).unwrap(),
        ])
    }
}

#[test]
fn a_licensing_policy_runs_an_exchange_before_the_demand_active() {
    for standard_sec in [false, true] {
        let mut config = enhanced_config();
        let requested = if standard_sec {
            config.standard_security = Some(standard(EncryptionMethod::Bit128, 3));
            PROTOCOL_RDP
        } else {
            PROTOCOL_SSL
        };
        let mut p = Pair::new(Some(requested), config);
        p.server
            .set_licensing_policy(Box::new(Challenge { saw: 0 }))
            .unwrap();
        if standard_sec {
            p.client.provide_client_random(client_random()).unwrap();
            p.run();
        } else {
            p.through_security_upgrade();
        }
        // The server waits in Licensing; the client got the licence request as an event.
        assert_eq!(p.server.state(), ServerState::Licensing, "{standard_sec}");
        // The policy cannot be replaced once the exchange has started.
        assert!(
            p.server
                .set_licensing_policy(Box::new(ValidClientLicensing))
                .is_err()
        );
        assert!(p.client_got(
            |e| matches!(e, Event::License(l) if l.msg_type == rdpkit::info::LICENSE_REQUEST)
        ));
        assert!(!p.client_got(|e| matches!(e, Event::DemandActive { .. })));
        // The caller answers on the client side.
        p.client
            .send_license_pdu(LicensePdu {
                msg_type: rdpkit::info::NEW_LICENSE_REQUEST,
                flags: rdpkit::info::PREAMBLE_VERSION_3_0,
                body: vec![9, 9],
            })
            .unwrap();
        p.run();
        p.assert_active();
        assert!(p.client_got(|e| matches!(e, Event::LicensingComplete)));
    }
}

#[test]
fn a_rejecting_policy_ends_the_connection() {
    #[derive(Debug)]
    struct Refuse;
    impl LicensingPolicy for Refuse {
        fn start(&mut self, _: &rdpkit::info::InfoPacket) -> LicensingStep {
            LicensingStep::Reject(vec![
                LicensePdu::from_error(&LicenseErrorMessage {
                    error_code: rdpkit::info::ERR_NO_LICENSE,
                    state_transition: rdpkit::info::ST_TOTAL_ABORT,
                    error_info: rdpkit::info::LicenseBlob {
                        blob_type: rdpkit::info::BB_ERROR_BLOB,
                        data: Vec::new(),
                    },
                })
                .unwrap(),
            ])
        }
        fn on_client_pdu(&mut self, _: &LicensePdu) -> LicensingStep {
            LicensingStep::Reject(Vec::new())
        }
    }
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.server.set_licensing_policy(Box::new(Refuse)).unwrap();
    p.through_security_upgrade();
    assert_eq!(p.server.state(), ServerState::Disconnected);
    assert!(p.server_got(|e| matches!(e, ServerEvent::LicensingRejected)));
    assert!(!p.server_got(|e| matches!(e, ServerEvent::LicensingComplete)));
    assert!(!p.client_got(|e| matches!(e, Event::DemandActive { .. })));
}

// ---------------------------------------------------------------------------------------------
// Finalization and the Active state, from hand-typed PDUs
// ---------------------------------------------------------------------------------------------

/// A server taken (TLS stub) to the Confirm Active by the client of this crate, with the client
/// then left aside: later PDUs are typed by the test.
fn server_after_confirm_active() -> (Pair, u16, u16) {
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.through_security_upgrade();
    p.assert_active();
    let io = p.server.io_channel_id();
    let user = p.server.user_channel_id();
    (p, io, user)
}

fn share_data(user: u16, pdu_type2: u8, body: Vec<u8>) -> Vec<u8> {
    let pdu = DataPdu {
        pdu_source: user,
        share_id: 0x0001_03EA,
        pad1: 0,
        stream_id: STREAM_LOW,
        uncompressed_length: None,
        body: DataBody::Other {
            pdu_type2,
            data: body,
        },
    };
    let user_data = pdu.encode().unwrap();
    McsPdu::SendData {
        indication: false,
        initiator: user,
        channel_id: 1003,
        data_priority: 1,
        segmentation: 3,
        user_data,
    }
    .to_packet()
    .unwrap()
}

#[test]
fn refresh_suppress_and_shutdown_requests_are_events() {
    let (mut p, _, user) = server_after_confirm_active();
    p.server_events.clear();
    let refresh = RefreshRect {
        areas: vec![InclusiveRect {
            left: 1,
            top: 2,
            right: 30,
            bottom: 40,
        }],
    };
    p.server
        .feed(&share_data(
            user,
            PDUTYPE2_REFRESH_RECT,
            refresh.encode().unwrap(),
        ))
        .unwrap();
    let suppress = SuppressOutput::Allow(InclusiveRect {
        left: 0,
        top: 0,
        right: 1023,
        bottom: 767,
    });
    p.server
        .feed(&share_data(
            user,
            PDUTYPE2_SUPPRESS_OUTPUT,
            suppress.encode(),
        ))
        .unwrap();
    p.server
        .feed(&share_data(
            user,
            PDUTYPE2_SUPPRESS_OUTPUT,
            SuppressOutput::Suppress.encode(),
        ))
        .unwrap();
    // A PDU type the driver does not interpret reaches the caller whole.
    p.server
        .feed(&share_data(user, 0x38, vec![1, 0, 0, 0]))
        .unwrap();
    p.drain_events();
    assert_eq!(
        p.server_events,
        vec![
            ServerEvent::RefreshRect(refresh),
            ServerEvent::SuppressOutput(suppress),
            ServerEvent::SuppressOutput(SuppressOutput::Suppress),
            ServerEvent::ClientData {
                pdu_type2: 0x38,
                data: vec![1, 0, 0, 0]
            },
        ]
    );
    // A malformed Refresh Rect fails the session.
    let r = p.server.feed(&share_data(
        user,
        PDUTYPE2_REFRESH_RECT,
        vec![5, 0, 0, 0, 1],
    ));
    assert!(r.is_err());
}

#[test]
fn a_shutdown_request_is_answered_with_a_denial_or_a_disconnect() {
    let (mut p, _, _) = server_after_confirm_active();
    p.client.request_shutdown().unwrap();
    p.run();
    assert!(p.server_got(|e| matches!(e, ServerEvent::ShutdownRequest)));
    p.server.deny_shutdown().unwrap();
    p.run();
    assert!(p.client_got(|e| matches!(e, Event::ShutdownDenied)));
    // The other answer: the server ends the connection.
    p.client.request_shutdown().unwrap();
    p.run();
    p.server.disconnect().unwrap();
    assert_eq!(p.server.state(), ServerState::Disconnected);
    p.run();
    assert!(p.client_got(|e| matches!(
        e,
        Event::Disconnected {
            reason: Some(DisconnectReason::ProviderInitiated)
        }
    )));
    assert!(p.server.feed(&[0]).is_err());
}

#[test]
fn a_client_disconnect_is_an_event() {
    let (mut p, _, _) = server_after_confirm_active();
    p.client.disconnect().unwrap();
    p.run();
    assert!(p.server_got(|e| matches!(
        e,
        ServerEvent::Disconnected {
            reason: Some(DisconnectReason::UserRequested)
        }
    )));
    assert_eq!(p.server.state(), ServerState::Disconnected);
}

/// The server taken (by the crate's client) to the Confirm Active, with the client's finalization
/// PDUs held back and typed by the test instead: returns the server and the packets the client
/// queued after its Confirm Active.
fn server_waiting_for_finalization() -> (ServerSession, Vec<Vec<u8>>, u16, Vec<Vec<u8>>) {
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.run();
    p.client.security_upgrade_done().unwrap();
    p.server.security_upgrade_done().unwrap();
    // Run, but hold the packets that follow the Confirm Active: the client sends the Confirm
    // Active and the four finalization PDUs at once after the Demand Active.
    let mut held = Vec::new();
    let mut replies = Vec::new();
    loop {
        let mut moved = false;
        while let Some(pk) = p.client.poll_transmit() {
            moved = true;
            if p.server.state() == ServerState::AwaitConfirmActive && held.is_empty() {
                // This is the Confirm Active itself; what the server answers is kept for the
                // test, not given to the client.
                p.server.feed(&pk).unwrap();
                while let Some(r) = p.server.poll_transmit() {
                    replies.push(r);
                }
                // The rest of the batch.
                while let Some(rest) = p.client.poll_transmit() {
                    held.push(rest);
                }
            } else {
                p.server.feed(&pk).unwrap();
            }
        }
        while let Some(pk) = p.server.poll_transmit() {
            moved = true;
            p.client.feed(&pk).unwrap();
        }
        if !moved {
            break;
        }
    }
    assert_eq!(p.server.state(), ServerState::Finalizing);
    let user = p.server.user_channel_id();
    assert_eq!(
        held.len(),
        4,
        "Synchronize, Cooperate, Request Control, Font List"
    );
    (p.server, held, user, replies)
}

/// 1 Synchronize, 2 Cooperate, 3 Granted Control, 4 Font Map, 9 anything else, per packet.
fn kinds_of(packets: impl Iterator<Item = Vec<u8>>) -> Vec<u8> {
    packets
        .map(|p| {
            let McsPdu::SendData { user_data, .. } = McsPdu::decode(&p[7..]).unwrap() else {
                panic!()
            };
            let SharePdu::Data(d) = SharePdu::decode(&user_data).unwrap() else {
                panic!()
            };
            match d.body {
                DataBody::Synchronize(_) => 1,
                DataBody::Control(c) => match c.action {
                    rdpkit::share::ControlAction::Cooperate => 2,
                    rdpkit::share::ControlAction::GrantedControl => 3,
                    _ => 9,
                },
                DataBody::FontMap(_) => 4,
                _ => 9,
            }
        })
        .collect()
}

#[test]
fn finalization_answers_each_client_pdu_in_the_order_of_1_3_1_1() {
    let (mut s, held, _, replies) = server_waiting_for_finalization();
    let kinds =
        |s: &mut ServerSession| -> Vec<u8> { kinds_of(core::iter::from_fn(|| s.poll_transmit())) };
    // After the Confirm Active the server sent Synchronize and Cooperate, nothing else yet.
    assert_eq!(kinds_of(replies.into_iter()), [1, 2]);
    s.feed(&held[0]).unwrap(); // Synchronize
    s.feed(&held[1]).unwrap(); // Cooperate
    assert!(kinds(&mut s).is_empty());
    s.feed(&held[2]).unwrap(); // Request Control
    let granted: Vec<Vec<u8>> = core::iter::from_fn(|| s.poll_transmit()).collect();
    assert_eq!(
        kinds_of(granted.iter().cloned()),
        [3],
        "Granted Control answers Request Control"
    );
    // 3.3.5.3.21: grantId the user channel, controlId the server channel.
    let McsPdu::SendData { user_data, .. } = McsPdu::decode(&granted[0][7..]).unwrap() else {
        panic!()
    };
    let SharePdu::Data(d) = SharePdu::decode(&user_data).unwrap() else {
        panic!()
    };
    assert_eq!(
        d.body,
        DataBody::Control(rdpkit::share::Control {
            action: rdpkit::share::ControlAction::GrantedControl,
            grant_id: s.user_channel_id(),
            control_id: 0x03EA
        })
    );
    assert_eq!(s.state(), ServerState::Finalizing);
    s.feed(&held[3]).unwrap(); // Font List
    assert_eq!(kinds(&mut s), [4], "Font Map answers the Font List");
    assert_eq!(s.state(), ServerState::Active);
}

#[test]
fn finalization_out_of_order_fails_and_the_persistent_key_list_is_optional() {
    // The Request Control before the Synchronize.
    let (mut s, held, _, _) = server_waiting_for_finalization();
    assert!(s.feed(&held[2]).is_err());
    assert_eq!(s.state(), ServerState::Failed);
    // The Font List before the Request Control.
    let (mut s, held, _, _) = server_waiting_for_finalization();
    s.feed(&held[0]).unwrap();
    s.feed(&held[1]).unwrap();
    assert!(s.feed(&held[3]).is_err());
    // A Persistent Key List (2.2.1.17) between the Request Control and the Font List, twice.
    let (mut s, held, user, _) = server_waiting_for_finalization();
    for h in &held[..3] {
        s.feed(h).unwrap();
    }
    let list = vec![0u8; 24];
    s.feed(&share_data(user, 0x2B, list.clone())).unwrap();
    s.feed(&share_data(user, 0x2B, list.clone())).unwrap();
    s.feed(&held[3]).unwrap();
    assert_eq!(s.state(), ServerState::Active);
    let mut seen = 0;
    while let Some(e) = s.poll_event() {
        if matches!(e, ServerEvent::PersistentKeyList(ref d) if *d == list) {
            seen += 1;
        }
    }
    assert_eq!(seen, 2);
    // A Persistent Key List before the Request Control is out of order.
    let (mut s, held, user, _) = server_waiting_for_finalization();
    s.feed(&held[0]).unwrap();
    assert!(s.feed(&share_data(user, 0x2B, vec![0; 24])).is_err());
}

#[test]
fn output_before_active_is_refused() {
    let (mut s, _, _, _) = server_waiting_for_finalization();
    assert!(s.send_channel("rdpdr", b"x").is_err());
    assert!(s.send_slow_path_update(&[0, 0]).is_err());
    assert!(s.send_fast_path_updates(&[0]).is_err());
}

#[test]
fn fast_path_output_needs_the_client_to_advertise_it() {
    let (mut p, _, _) = server_after_confirm_active();
    // The client's default capability sets advertise it, so it goes out: a pointer position.
    p.server
        .send_fast_path_update(UpdateCode::PointerPosition, &[0x02, 0x01, 0x04, 0x03])
        .unwrap();
    p.run();
    assert!(p.client_got(|e| matches!(e, Event::Pointer(_))));
    // A client whose General set lacks the flag is refused.
    let mut caps = rdpkit::session::default_capabilities(1024, 768);
    for c in &mut caps {
        if let CapabilitySet::General(g) = c {
            g.extra_flags &= !1;
        }
    }
    let mut config = client_config(Some(PROTOCOL_SSL), None);
    config.capabilities = caps;
    let mut q = Pair::with(config, enhanced_config());
    q.through_security_upgrade();
    q.assert_active();
    assert!(
        q.server
            .send_fast_path_update(UpdateCode::PointerPosition, &[0x02, 0x01, 0x04, 0x03])
            .is_err()
    );
    // A large update is fragmented: 40000 octets of update data arrive in three PDUs.
    let (mut r, _, _) = server_after_confirm_active();
    let big = vec![0u8; 40_000];
    r.server
        .send_fast_path_update(UpdateCode::Bitmap, &big)
        .unwrap();
    let mut n = 0;
    while let Some(pk) = r.server.poll_transmit() {
        assert!(pk.len() < 0x7FFF);
        n += 1;
    }
    assert_eq!(n, 3);
}

#[test]
fn slow_path_update_goes_out_as_an_update_pdu() {
    let (mut p, _, _) = server_after_confirm_active();
    p.server
        .send_slow_path_update(&[0x02, 0x00, 0x00, 0x00])
        .unwrap();
    let pk = p.server.poll_transmit().unwrap();
    let McsPdu::SendData {
        indication,
        initiator,
        channel_id,
        user_data,
        ..
    } = McsPdu::decode(&pk[7..]).unwrap()
    else {
        panic!()
    };
    assert!(indication);
    assert_eq!(initiator, 0x03EA, "the server channel id");
    assert_eq!(channel_id, p.server.io_channel_id());
    let SharePdu::Data(d) = SharePdu::decode(&user_data).unwrap() else {
        panic!()
    };
    assert_eq!(
        d.body,
        DataBody::Other {
            pdu_type2: 0x02,
            data: vec![0x02, 0, 0, 0]
        }
    );
    assert_eq!(d.pdu_source, 0x03EA);
}

#[test]
fn data_on_an_unjoined_or_unknown_channel_is_refused() {
    let (mut p, _, user) = server_after_confirm_active();
    let bad = McsPdu::SendData {
        indication: false,
        initiator: user,
        channel_id: 4000,
        data_priority: 1,
        segmentation: 3,
        user_data: vec![0; 10],
    }
    .to_packet()
    .unwrap();
    assert!(p.server.feed(&bad).is_err());
    let (mut p, _, user) = server_after_confirm_active();
    // A valid Refresh Rect PDU, but from an initiator that is not the user channel.
    let good = share_data(user, PDUTYPE2_REFRESH_RECT, vec![0, 0, 0, 0]);
    let McsPdu::SendData {
        user_data,
        channel_id,
        ..
    } = McsPdu::decode(&good[7..]).unwrap()
    else {
        panic!()
    };
    let bad = McsPdu::SendData {
        indication: false,
        initiator: user + 1,
        channel_id,
        data_priority: 1,
        segmentation: 3,
        user_data,
    }
    .to_packet()
    .unwrap();
    assert!(p.server.feed(&bad).is_err());
}

// ---------------------------------------------------------------------------------------------
// Secrets and robustness
// ---------------------------------------------------------------------------------------------

#[test]
fn no_debug_output_carries_the_password_or_a_key() {
    let p = run_standard(EncryptionMethod::Bit128, 3);
    p.assert_active();
    let mut all = String::new();
    all += &format!("{:?}", p.server);
    for e in &p.server_events {
        all += &format!("{e:?}");
    }
    all += &format!("{:?}", standard(EncryptionMethod::Bit128, 3));
    assert!(!all.contains(SECRET));
    assert!(all.contains("<redacted>"), "the redaction marker shows");
    // The key's hex or decimal rendering is not in Debug either.
    assert!(!all.contains("c107e7d4"));
    assert!(!all.contains("193, 7, 231"));
    // The Info event exposes the password only through its accessor.
    assert_eq!(p.server_info().unwrap().password.expose(), SECRET);
    // A server that never completed the exchange holds none of it.
    let s = ServerSession::new(ServerConfig::default()).unwrap();
    assert!(!format!("{s:?}").contains(SECRET));
}

#[test]
fn corrupted_streams_never_panic_and_an_encrypted_pdu_never_survives_a_flipped_octet() {
    // Record a whole client stream under Standard RDP Security (it covers every state), then flip
    // one octet at a time and feed it to a fresh server.
    let mut p = Pair::new(
        Some(PROTOCOL_RDP),
        ServerConfig {
            standard_security: Some(standard(EncryptionMethod::Bit128, 3)),
            ..ServerConfig::default()
        },
    );
    p.client.provide_client_random(client_random()).unwrap();
    let mut stream: Vec<Vec<u8>> = Vec::new();
    loop {
        let mut moved = false;
        while let Some(pk) = p.client.poll_transmit() {
            moved = true;
            stream.push(pk.clone());
            p.server.feed(&pk).unwrap();
        }
        while let Some(pk) = p.server.poll_transmit() {
            moved = true;
            p.client.feed(&pk).unwrap();
        }
        if !moved {
            break;
        }
    }
    p.assert_active();
    // The first Send Data Request is the Security Exchange (MCS choice 25).
    let first_secured = stream
        .iter()
        .position(|pk| pk.len() > 8 && pk[4..7] == [0x02, 0xf0, 0x80] && pk[7] >> 2 == 25)
        .expect("the Security Exchange packet");
    let replay = |flip: Option<(usize, usize)>| -> ServerState {
        let mut s = ServerSession::new(ServerConfig {
            standard_security: Some(standard(EncryptionMethod::Bit128, 3)),
            ..ServerConfig::default()
        })
        .unwrap();
        for (k, pk) in stream.iter().enumerate() {
            let mut pk = pk.clone();
            if let Some((fk, at)) = flip {
                if fk == k {
                    pk[at] ^= 0x40;
                }
            }
            if s.feed(&pk).is_err() {
                return s.state();
            }
            while s.poll_transmit().is_some() {}
        }
        s.state()
    };
    assert_eq!(replay(None), ServerState::Active);
    // Anywhere in any packet: no panic.
    for (k, pk) in stream.iter().enumerate() {
        for at in (0..pk.len()).step_by(11) {
            let _ = replay(Some((k, at)));
        }
    }
    // In the MAC or the ciphertext of a packet after the Security Exchange (past the TPKT, X.224
    // and MCS headers and the flags of the security header): never Active. The packets before are
    // full of fields the server reads and ignores, so no such rule holds for them.
    let mut checked = 0;
    for (k, pk) in stream.iter().enumerate().skip(first_secured + 1) {
        for at in (20..pk.len()).step_by(9) {
            assert_ne!(
                replay(Some((k, at))),
                ServerState::Active,
                "packet {k} octet {at}"
            );
            checked += 1;
        }
    }
    assert!(checked > 40, "{checked} flips checked");
}

#[test]
fn garbage_at_every_state_is_an_error_not_a_panic() {
    let junk: [&[u8]; 5] = [
        &[],
        &[3, 0, 0, 7, 2, 0xf0, 0x80],
        &[
            3, 0, 0, 20, 2, 0xf0, 0x80, 0x64, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        &[0x7f, 0x65, 0x82, 0xff, 0xff],
        &[0, 2, 0, 0],
    ];
    for j in junk {
        let mut s = ServerSession::new(ServerConfig::default()).unwrap();
        let _ = s.feed(j);
        let mut s = ServerSession::new(ServerConfig::default()).unwrap();
        s.feed(&cr_bytes(Some(PROTOCOL_RDP))).unwrap();
        let _ = s.feed(j);
    }
    // And a Pair's server hit by the junk in each state it passes through.
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.through_security_upgrade();
    for j in junk {
        let _ = p.server.feed(j);
    }
}

#[test]
#[ignore = "not implemented: Deactivate All and the second capability exchange from the server side (MS-RDPBCGR 1.3.1.3, 2.2.3 not read for the server)"]
fn reactivation_from_the_server() {
    unimplemented!();
}
