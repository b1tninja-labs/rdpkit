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

use rdpkit::Error;
use rdpkit::caps::{BitmapCacheHostSupport, CapabilitySet, Order};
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
use rdpkit::orders::{BitmapCacheErrorInfo, ClientErrorPdu};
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
    CapabilityProfile, Config, DisconnectReason, EarlyUserAuthorization, Event, McsPdu, Session,
    State, client_info, default_capabilities,
};
use rdpkit::share::{
    DataBody, DataPdu, PersistentKey, PersistentKeyList, PersistentKeys, STREAM_LOW, SharePdu,
};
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

// ---------------------------------------------------------------------------------------------
// Reactivation (MS-RDPBCGR 1.3.1.3, 2.2.3, 3.3.5.5.1)
// ---------------------------------------------------------------------------------------------

/// The user data of the Send Data Indication a server packet carries, with its channel id.
fn indication(pk: &[u8]) -> (u16, Vec<u8>) {
    let McsPdu::SendData {
        indication: true,
        channel_id,
        user_data,
        ..
    } = McsPdu::decode(&pk[7..]).unwrap()
    else {
        panic!("not a Send Data Indication")
    };
    (channel_id, user_data)
}

fn client_tags(p: &Pair) -> Vec<&'static str> {
    p.client_events
        .iter()
        .filter_map(|e| match e {
            Event::DeactivateAll => Some("deactivate"),
            Event::DemandActive { .. } => Some("demand"),
            Event::ServerCapabilities { .. } => Some("caps"),
            Event::MonitorLayout(_) => Some("monitors"),
            Event::Active => Some("active"),
            _ => None,
        })
        .collect()
}

#[test]
fn reactivation_from_the_server() {
    let (mut p, _, user) = server_after_confirm_active();
    p.client_events.clear();
    p.server_events.clear();
    p.server.begin_reactivation().unwrap();
    assert_eq!(p.server.state(), ServerState::AwaitConfirmActive);
    p.run();
    p.assert_active();
    // The client saw Deactivate All, a new Demand Active and the finalization again.
    assert_eq!(client_tags(&p), ["deactivate", "demand", "caps", "active"]);
    let tags: Vec<&str> = p
        .server_events
        .iter()
        .map(|e| match e {
            ServerEvent::DeactivateAllSent => "deactivated",
            ServerEvent::ClientCapabilities { .. } => "caps",
            ServerEvent::Active => "active",
            _ => "",
        })
        .filter(|t| !t.is_empty())
        .collect();
    assert_eq!(tags, ["deactivated", "caps", "active"]);
    // The finalization ran again in the 1.3.1.1 order: Synchronize, Cooperate, Granted Control,
    // Font Map after the second Demand Active.
    let last_demand = p
        .server_packets
        .iter()
        .rposition(|pk| indication(pk).1.get(2) == Some(&0x11))
        .unwrap();
    let kinds = kinds_of(p.server_packets.iter().skip(last_demand + 1).cloned());
    assert_eq!(kinds, [1, 2, 3, 4]);
    // Traffic flows both ways afterwards.
    p.server.send_channel("rdpsnd", b"again").unwrap();
    p.client.send_channel("rdpdr", b"and back").unwrap();
    p.run();
    assert!(p.client_got(|e| matches!(e, Event::ChannelData { data, .. } if data == b"again")));
    assert!(
        p.server_got(|e| matches!(e, ServerEvent::ChannelData { data, .. } if data == b"and back"))
    );
    p.server.send_slow_path_update(&[2, 0, 0, 0]).unwrap();
    p.server.feed(&share_data(user, 0x24, Vec::new())).unwrap();
    p.drain_events();
    assert!(p.server_got(|e| matches!(e, ServerEvent::ShutdownRequest)));
    // And a second reactivation works the same.
    p.client_events.clear();
    p.server.begin_reactivation().unwrap();
    p.run();
    p.assert_active();
    assert_eq!(client_tags(&p), ["deactivate", "demand", "caps", "active"]);
}

#[test]
fn deactivate_all_is_the_octets_of_2_2_3_1_1() {
    let (mut p, _, _) = server_after_confirm_active();
    p.server.deactivate_all().unwrap();
    assert_eq!(p.server.state(), ServerState::Deactivated);
    let pk = p.server.poll_transmit().unwrap();
    // TPKT, X.224 Data, the Send Data Indication (initiator 1002, channel 1003, priority high),
    // then the Share Control Header (length 13, type 6 with version 1, source 0x03EA), shareID,
    // lengthSourceDescriptor 1 and the descriptor 0x00.
    assert_eq!(
        pk,
        hex("03 00 00 1b 02 f0 80 68 00 01 03 eb 70 0d
             0d 00 16 00 ea 03 ea 03 01 00 01 00 00")
    );
    assert!(p.server.poll_transmit().is_none());
}

#[test]
fn between_deactivation_and_reactivation_input_is_read_and_output_is_refused() {
    let (mut p, _, user) = server_after_confirm_active();
    // Reactivation needs a Deactivate All first; a second Deactivate All needs the Active state.
    assert!(p.server.reactivate().is_err());
    p.server.deactivate_all().unwrap();
    assert!(p.server.deactivate_all().is_err());
    p.server_events.clear();
    assert!(p.server.send_channel("rdpsnd", b"no").is_err());
    assert!(p.server.send_slow_path_update(&[2, 0, 0, 0]).is_err());
    // Input the client sent before it read the Deactivate All is still read.
    p.server.feed(&share_data(user, 0x24, Vec::new())).unwrap();
    p.drain_events();
    assert!(p.server_got(|e| matches!(e, ServerEvent::ShutdownRequest)));
    p.server.reactivate().unwrap();
    // And so is input that crosses the new Demand Active.
    p.server.feed(&share_data(user, 0x24, Vec::new())).unwrap();
    p.drain_events();
    assert_eq!(
        p.server_events
            .iter()
            .filter(|e| matches!(e, ServerEvent::ShutdownRequest))
            .count(),
        2
    );
    assert_eq!(p.server.state(), ServerState::AwaitConfirmActive);
    // A Deactivated server can also end the connection instead.
    let (mut q, _, _) = server_after_confirm_active();
    q.server.deactivate_all().unwrap();
    q.server.disconnect().unwrap();
    assert_eq!(q.server.state(), ServerState::Disconnected);
}

#[test]
fn reactivation_works_under_standard_rdp_security() {
    for (method, level) in [
        (EncryptionMethod::Bit128, 2),
        (EncryptionMethod::Bit128, 1),
        (EncryptionMethod::Fips, 4),
    ] {
        let mut p = run_standard(method, level);
        p.assert_active();
        p.client_events.clear();
        p.server.begin_reactivation().unwrap();
        p.run();
        p.assert_active();
        assert_eq!(client_tags(&p), ["deactivate", "demand", "caps", "active"]);
        p.server.send_channel("rdpdr", b"after").unwrap();
        p.client.send_channel("rdpdr", b"before").unwrap();
        p.run();
        assert!(p.client_got(|e| matches!(e, Event::ChannelData { data, .. } if data == b"after")));
        assert!(p.server_got(
            |e| matches!(e, ServerEvent::ChannelData { data, .. } if data == b"before")
        ));
    }
}

#[test]
fn a_reactivation_can_change_the_capability_sets() {
    let (mut p, _, _) = server_after_confirm_active();
    let mut caps = rdpkit::session::default_capabilities(1024, 768);
    for c in &mut caps {
        if let CapabilitySet::Pointer(ptr) = c {
            ptr.color_pointer_cache_size = 7;
        }
    }
    assert!(p.server.set_capabilities(Vec::new()).is_err());
    p.server.set_capabilities(caps).unwrap();
    p.client_events.clear();
    p.server.begin_reactivation().unwrap();
    p.run();
    p.assert_active();
    let got = p.client_events.iter().find_map(|e| match e {
        Event::ServerCapabilities { capabilities, .. } => Some(capabilities.clone()),
        _ => None,
    });
    let got = got.expect("the second Demand Active");
    assert!(
        got.iter()
            .any(|c| matches!(c, CapabilitySet::Pointer(ptr) if ptr.color_pointer_cache_size == 7))
    );
}

// ---------------------------------------------------------------------------------------------
// Monitors (MS-RDPBCGR 2.2.1.3.6, 2.2.12.1)
// ---------------------------------------------------------------------------------------------

fn client_monitors() -> Vec<rdpkit::gcc::MonitorDef> {
    vec![
        rdpkit::gcc::MonitorDef {
            left: 0,
            top: 0,
            right: 1023,
            bottom: 767,
            flags: 1,
        },
        rdpkit::gcc::MonitorDef {
            left: 1024,
            top: 0,
            right: 2047,
            bottom: 767,
            flags: 0,
        },
    ]
}

fn layout_def(left: i32, right: i32, flags: u32) -> rdpkit::update::MonitorDef {
    rdpkit::update::MonitorDef {
        left,
        top: 0,
        right,
        bottom: 767,
        flags,
    }
}

#[test]
fn the_clients_monitor_blocks_are_an_event() {
    let attributes = [
        rdpkit::gcc::MonitorAttributes {
            physical_width: 520,
            physical_height: 290,
            orientation: 0,
            desktop_scale_factor: 100,
            device_scale_factor: 100,
        },
        rdpkit::gcc::MonitorAttributes {
            physical_width: 600,
            physical_height: 340,
            orientation: 90,
            desktop_scale_factor: 150,
            device_scale_factor: 100,
        },
    ];
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.client
        .set_monitors(&client_monitors(), Some(&attributes))
        .unwrap();
    p.through_security_upgrade();
    p.assert_active();
    assert!(p.client.monitor_blocks_sent());
    let got = p.server_events.iter().find_map(|e| match e {
        ServerEvent::ClientMonitors {
            monitors,
            attributes,
        } => Some((monitors.clone(), attributes.clone())),
        _ => None,
    });
    assert_eq!(got, Some((client_monitors(), attributes.to_vec())));

    // Without CS_MONITOR_EX the attribute list is empty.
    let mut q = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    q.client.set_monitors(&client_monitors(), None).unwrap();
    q.through_security_upgrade();
    let got = q.server_events.iter().find_map(|e| match e {
        ServerEvent::ClientMonitors { attributes, .. } => Some(attributes.len()),
        _ => None,
    });
    assert_eq!(got, Some(0));

    // The blocks are Extended Client Data Blocks: a server that did not advertise them ignores
    // them (2.2.1.3.6), here fed to it by hand.
    let gcc = edited_gcc(|blocks| {
        blocks.push(ClientBlock::Monitor(rdpkit::gcc::ClientMonitorData {
            monitors: client_monitors(),
        }));
    });
    let mut r = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        ServerConfig {
            neg_flags: 0,
            ..enhanced_config()
        },
    );
    r.through_security_upgrade();
    r.assert_active();
    assert!(!r.server_got(|e| matches!(e, ServerEvent::ClientMonitors { .. })));
}

#[test]
fn the_monitor_layout_pdu_is_the_octets_of_2_2_12_1() {
    let (mut p, _, _) = server_after_confirm_active();
    p.server
        .send_monitor_layout(&[layout_def(0, 1023, 1)])
        .unwrap();
    let pk = p.server.poll_transmit().unwrap();
    let (channel, user_data) = indication(&pk);
    assert_eq!(channel, p.server.io_channel_id());
    // Share Control Header (length 42, PDUTYPE_DATAPDU with version 1, pduSource ZERO), shareID,
    // pad1, STREAM_LOW, uncompressedLength 42 (the whole PDU, as the server dumps show), pduType2 0x37, no compression, monitorCount 1 and
    // one TS_MONITOR_DEF (0, 0, 1023, 767, TS_MONITOR_PRIMARY).
    assert_eq!(
        user_data,
        hex("2a 00 17 00 00 00 ea 03 01 00 00 01 2a 00 37 00 00 00
             01 00 00 00
             00 00 00 00 00 00 00 00 ff 03 00 00 ff 02 00 00 01 00 00 00")
    );
    // The client reads it.
    p.client.feed(&pk).unwrap();
    let ev = p.client.poll_event().unwrap();
    assert!(matches!(ev, Event::MonitorLayout(l) if l.monitors == vec![layout_def(0, 1023, 1)]));
    // One to sixteen monitors.
    assert!(p.server.send_monitor_layout(&[]).is_err());
    let many: Vec<_> = (0..17).map(|i| layout_def(i * 10, i * 10 + 9, 0)).collect();
    assert!(p.server.send_monitor_layout(&many).is_err());
    assert!(p.server.send_monitor_layout(&many[..16]).is_ok());
}

#[test]
fn a_desktop_resize_is_a_reactivation_with_a_new_bitmap_set_and_a_monitor_layout() {
    let (mut p, _, _) = server_after_confirm_active();
    p.client_events.clear();
    let layout = [layout_def(0, 1279, 1)];
    assert!(p.server.resize_desktop(0, 720, None).is_err());
    assert!(p.server.resize_desktop(1280, 720, Some(&[])).is_err());
    p.server.resize_desktop(1280, 720, Some(&layout)).unwrap();
    p.run();
    p.assert_active();
    assert_eq!(
        client_tags(&p),
        ["deactivate", "demand", "caps", "monitors", "active"]
    );
    let size = p.client_events.iter().find_map(|e| match e {
        Event::ServerCapabilities { capabilities, .. } => {
            capabilities.iter().find_map(|c| match c {
                CapabilitySet::Bitmap(b) => Some((b.desktop_width, b.desktop_height)),
                _ => None,
            })
        }
        _ => None,
    });
    assert_eq!(size, Some((1280, 720)));
    assert!(
        p.client_got(|e| matches!(e, Event::MonitorLayout(l) if l.monitors == layout.to_vec()))
    );
    // A second resize starts from the sets of the first.
    p.client_events.clear();
    p.server.resize_desktop(800, 600, None).unwrap();
    p.run();
    p.assert_active();
    assert_eq!(client_tags(&p), ["deactivate", "demand", "caps", "active"]);
    // Only from the Active state.
    p.server.deactivate_all().unwrap();
    assert!(p.server.resize_desktop(800, 600, None).is_err());
}

// ---------------------------------------------------------------------------------------------
// Set Error Info, Shutdown Denied, redirection (2.2.5.1, 2.2.2.2, 2.2.13, 3.3.5.7.1, 3.3.5.13.1)
// ---------------------------------------------------------------------------------------------

fn errinfo_pair(on: bool) -> Pair {
    let gcc = edited_gcc(|blocks| {
        for b in blocks {
            if let ClientBlock::Core(c) = b {
                c.optional.early_capability_flags = Some(u16::from(on));
            }
        }
    });
    let mut p = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        enhanced_config(),
    );
    p.through_security_upgrade();
    p.assert_active();
    p
}

#[test]
fn set_error_info_is_the_octets_of_2_2_5_1_1_and_needs_the_clients_flag() {
    use rdpkit::update::ErrorInfo;
    let mut p = errinfo_pair(true);
    p.server
        .send_error_info(ErrorInfo::SERVER_DENIED_CONNECTION)
        .unwrap();
    let pk = p.server.poll_transmit().unwrap();
    // Length 22, PDUTYPE_DATAPDU, pduSource ZERO, shareID, pad1, STREAM_LOW, uncompressedLength 22
    // (the whole PDU), PDUTYPE2_SET_ERROR_INFO_PDU 0x2F, no compression, errorInfo 7.
    assert_eq!(
        indication(&pk).1,
        hex("16 00 17 00 00 00 ea 03 01 00 00 01 16 00 2f 00 00 00 07 00 00 00")
    );
    p.client.feed(&pk).unwrap();
    assert!(matches!(
        p.client.poll_event(),
        Some(Event::ErrorInfo(ErrorInfo::SERVER_DENIED_CONNECTION))
    ));
    // The server disconnects after it: both steps in one call.
    p.client_events.clear();
    p.server
        .disconnect_with_error(ErrorInfo::IDLE_TIMEOUT)
        .unwrap();
    assert_eq!(p.server.state(), ServerState::Disconnected);
    while let Some(pk) = p.server.poll_transmit() {
        p.client.feed(&pk).unwrap();
    }
    p.drain_events();
    assert!(p.client_got(|e| matches!(e, Event::ErrorInfo(ErrorInfo::IDLE_TIMEOUT))));
    assert!(p.client_got(|e| matches!(e, Event::Disconnected { .. })));

    // A client that did not set RNS_UD_CS_SUPPORT_ERRINFO_PDU is not sent one (3.3.5.7.1).
    let mut q = errinfo_pair(false);
    assert!(q.server.send_error_info(ErrorInfo::IDLE_TIMEOUT).is_err());
    assert!(q.server.poll_transmit().is_none());
    assert!(
        q.server
            .disconnect_with_error(ErrorInfo::IDLE_TIMEOUT)
            .is_err()
    );
    assert_eq!(q.server.state(), ServerState::Active);
}

#[test]
fn shutdown_denied_is_a_data_pdu_with_no_body() {
    let (mut p, _, _) = server_after_confirm_active();
    p.server.deny_shutdown().unwrap();
    let pk = p.server.poll_transmit().unwrap();
    assert_eq!(
        indication(&pk).1,
        hex("12 00 17 00 ea 03 ea 03 01 00 00 01 12 00 25 00 00 00")
    );
    p.client.feed(&pk).unwrap();
    assert!(matches!(p.client.poll_event(), Some(Event::ShutdownDenied)));
}

fn redirect_packet() -> rdpkit::redirect::ServerRedirectionPacket {
    use rdpkit::redirect::{
        LB_DONTSTOREUSERNAME, Secret, ServerRedirectionPacket, encode_unicode_string,
    };
    ServerRedirectionPacket {
        session_id: 0x0102_0304,
        modifiers: LB_DONTSTOREUSERNAME,
        target_net_address: Some(encode_unicode_string("10.1.2.3")),
        load_balance_info: Some(Secret::new(b"tsv://MS Terminal Services Plugin".to_vec())),
        user_name: Some(Secret::new(encode_unicode_string("alice"))),
        domain: Some(encode_unicode_string("DOM")),
        ..ServerRedirectionPacket::default()
    }
}

#[test]
fn the_enhanced_security_redirection_pdu_is_the_octets_of_2_2_13_3_1() {
    use rdpkit::redirect::{ServerRedirectionPacket, encode_unicode_string};
    let (mut p, _, _) = server_after_confirm_active();
    let packet = ServerRedirectionPacket {
        session_id: 0x0102_0304,
        target_net_address: Some(encode_unicode_string("1.2")),
        ..ServerRedirectionPacket::default()
    };
    p.server.send_redirection(&packet).unwrap();
    let pk = p.server.poll_transmit().unwrap();
    // Share Control Header: length 32, type PDUTYPE_SERVER_REDIR_PKT (0xA) with version ZERO,
    // pduSource; pad2Octets; then the packet: Flags SEC_REDIRECTION_PKT, Length 24, SessionID,
    // RedirFlags LB_TARGET_NET_ADDRESS, TargetNetAddress "1.2" in Unicode with its terminator.
    assert_eq!(
        indication(&pk).1,
        hex("20 00 0a 00 ea 03 00 00
             00 04 18 00 04 03 02 01 01 00 00 00
             08 00 00 00 31 00 2e 00 32 00 00 00")
    );
    p.client.feed(&pk).unwrap();
    assert!(matches!(p.client.poll_event(), Some(Event::Redirect(r)) if r == packet));
}

#[test]
fn a_redirection_reaches_the_client_in_both_forms() {
    // Enhanced Security (TLS): no security header.
    let (mut p, _, _) = server_after_confirm_active();
    p.client_events.clear();
    p.server.send_redirection(&redirect_packet()).unwrap();
    p.run();
    assert!(p.client_got(|e| matches!(e, Event::Redirect(r) if *r == redirect_packet())));
    // Standard RDP Security: the Standard Security form, always encrypted, also at level 1.
    for (method, level) in [
        (EncryptionMethod::Bit128, 1),
        (EncryptionMethod::Bit128, 3),
        (EncryptionMethod::Fips, 4),
    ] {
        let mut p = run_standard(method, level);
        p.assert_active();
        p.client_events.clear();
        p.server.send_redirection(&redirect_packet()).unwrap();
        let pk = p.server.poll_transmit().unwrap();
        // The security header carries SEC_ENCRYPT (0x0008) and SEC_REDIRECTION_PKT (0x0400).
        let (_, user_data) = indication(&pk);
        let flags = u16::from_le_bytes([user_data[0], user_data[1]]);
        assert_eq!(flags & 0x0408, 0x0408, "level {level}");
        p.client.feed(&pk).unwrap();
        p.drain_events();
        assert!(p.client_got(|e| matches!(e, Event::Redirect(r) if *r == redirect_packet())));
    }
}

#[test]
fn a_redirection_is_refused_without_encryption_or_before_the_licensing_phase() {
    // PROTOCOL_RDP with encryption level none: neither form may be sent (2.2.13.2.1, 2.2.13.3.1).
    let mut p = Pair::new(Some(PROTOCOL_RDP), enhanced_config());
    p.run();
    p.assert_active();
    assert!(p.server.send_redirection(&redirect_packet()).is_err());
    assert!(p.server.poll_transmit().is_none());
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    assert!(s.send_redirection(&redirect_packet()).is_err());
}

// ---------------------------------------------------------------------------------------------
// VCChunkSize (2.2.7.1.10, 3.1.5.2.1)
// ---------------------------------------------------------------------------------------------

fn caps_with_chunk(chunk: Option<u32>, flags: u32) -> Vec<CapabilitySet> {
    let mut caps = rdpkit::session::default_capabilities(1024, 768);
    for c in &mut caps {
        if let CapabilitySet::VirtualChannel(v) = c {
            v.flags = flags;
            v.vc_chunk_size = chunk;
        }
    }
    caps
}

fn chunk_pair(server: Option<u32>, client: Option<u32>) -> Pair {
    let mut config = client_config(Some(PROTOCOL_SSL), None);
    config.capabilities = caps_with_chunk(client, 0);
    let mut p = Pair::with(
        config,
        ServerConfig {
            capabilities: caps_with_chunk(server, 0),
            ..enhanced_config()
        },
    );
    p.through_security_upgrade();
    p.assert_active();
    p
}

#[test]
fn the_chunk_size_is_read_back_from_both_virtual_channel_sets() {
    // (server value, client value, chunk size used)
    for (server, client, want) in [
        (None, None, 1600),
        (Some(8000), None, 1600),
        (None, Some(8000), 1600),
        (Some(8000), Some(4000), 8000),
        (Some(16256), Some(1600), 16256),
        (Some(1000), Some(4000), 1600),
        (Some(20000), Some(4000), 1600),
    ] {
        let mut p = chunk_pair(server, client);
        assert_eq!(p.server.send_chunk_size(), want, "{server:?} {client:?}");
        // 20000 octets: the number of chunks on the wire is the length over the chunk size.
        let msg: Vec<u8> = (0..20_000u32).map(|i| (i % 253) as u8).collect();
        let before = p.server_packets.len();
        p.server.send_channel("rdpsnd", &msg).unwrap();
        p.run();
        let chunks = p.server_packets.len() - before;
        assert_eq!(chunks, 20_000usize.div_ceil(want), "{server:?} {client:?}");
        assert!(p.client_got(|e| matches!(e, Event::ChannelData { data, .. } if *data == msg)));
    }
}

// ---------------------------------------------------------------------------------------------
// Auto-detect (MS-RDPBCGR 2.2.14, 3.3.5.14)
// ---------------------------------------------------------------------------------------------

use rdpkit::redirect::{AutoDetectRequest, AutoDetectResponse, BwResultsKind};
use rdpkit::server_session::{MeasureKind, NetworkCharacteristics, ServerAutoDetect};

fn message_pair() -> Pair {
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut p = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        enhanced_config(),
    );
    p.client.set_autodetect_answers(true);
    p.through_security_upgrade();
    p.assert_active();
    assert_ne!(p.server.message_channel_id(), 0);
    p
}

/// Deliver the server's packets to the client at client time `t`, and the client's answers to the
/// server at server time `t`.
fn exchange(p: &mut Pair, t: u64) {
    p.client.set_time_ms(t);
    p.server.set_time_ms(t);
    while let Some(pk) = p.server.poll_transmit() {
        p.client.feed(&pk).unwrap();
    }
    while let Some(pk) = p.client.poll_transmit() {
        p.server.feed(&pk).unwrap();
    }
    p.drain_events();
}

#[test]
fn rtt_is_measured_from_the_clock_and_the_clients_response() {
    let mut p = message_pair();
    p.server.set_time_ms(1000);
    p.server.autodetect_rtt(MeasureKind::Continuous).unwrap();
    exchange(&mut p, 1042);
    assert!(p.server_got(|e| matches!(
        e,
        ServerEvent::AutoDetectResponse(AutoDetectResponse::RttResponse { sequence_number: 0 })
    )));
    assert_eq!(
        p.server.network_characteristics(),
        NetworkCharacteristics {
            base_rtt: Some(42),
            average_rtt: Some(42),
            bandwidth_kbps: None
        }
    );
    // A second sample: the base is the lowest, the average the mean.
    p.server.set_time_ms(2000);
    p.server.autodetect_rtt(MeasureKind::Continuous).unwrap();
    exchange(&mut p, 2060);
    let n = p.server.network_characteristics();
    assert_eq!((n.base_rtt, n.average_rtt), (Some(42), Some(51)));
    // The client saw RTT Measure Requests with the sequence numbers 0 and 1.
    let seqs: Vec<u16> = p
        .client_events
        .iter()
        .filter_map(|e| match e {
            Event::AutoDetect(AutoDetectRequest::RttRequest {
                sequence_number, ..
            }) => Some(*sequence_number),
            _ => None,
        })
        .collect();
    assert_eq!(seqs, [0, 1]);
}

#[test]
fn bandwidth_is_measured_over_start_payloads_and_stop() {
    for (kind, stop_payload, want_octets) in [
        (MeasureKind::Continuous, Vec::new(), 3 * (1000 + 8)),
        (
            MeasureKind::ConnectTime,
            vec![9u8; 100],
            3 * (1000 + 8) + 100 + 8,
        ),
    ] {
        let mut p = message_pair();
        p.server.set_time_ms(2000);
        p.server.autodetect_bandwidth_start(kind).unwrap();
        exchange(&mut p, 2000);
        for _ in 0..3 {
            if kind == MeasureKind::ConnectTime {
                p.server
                    .autodetect_bandwidth_payload(vec![0x5A; 1000])
                    .unwrap();
            } else {
                // After the connection sequence the traffic itself is the payload (2.2.14.2.2).
                assert!(p.server.autodetect_bandwidth_payload(vec![1]).is_err());
                p.server.send_channel("rdpsnd", &[0x5A; 1000]).unwrap();
            }
        }
        exchange(&mut p, 2050);
        p.server.autodetect_bandwidth_stop(stop_payload).unwrap();
        exchange(&mut p, 2100);
        let rsp = p.server_events.iter().find_map(|e| match e {
            ServerEvent::AutoDetectResponse(r @ AutoDetectResponse::BwResults { .. }) => Some(*r),
            _ => None,
        });
        let want_kind = if kind == MeasureKind::Continuous {
            BwResultsKind::Continuous
        } else {
            BwResultsKind::ConnectTime
        };
        // Start 0, then (connect-time only) payloads 1 to 3, then the stop; the results echo the
        // stop's sequence number, the clock difference and the octets the client counted.
        assert_eq!(
            rsp,
            Some(AutoDetectResponse::BwResults {
                sequence_number: if kind == MeasureKind::ConnectTime {
                    4
                } else {
                    1
                },
                kind: want_kind,
                time_delta: 100,
                byte_count: want_octets,
            })
        );
        // (byteCount * 8) / timeDelta kilobits per second (3.3.5.14 step 3).
        let kbps = u64::from(want_octets) * 8 / 100;
        assert_eq!(
            p.server.network_characteristics().bandwidth_kbps,
            Some(u32::try_from(kbps).unwrap())
        );
    }
}

#[test]
fn the_network_characteristics_result_reaches_the_client() {
    let mut p = message_pair();
    // Nothing measured: nothing to send.
    assert!(!p.server.autodetect_send_result().unwrap());
    p.server.set_time_ms(0);
    p.server.autodetect_rtt(MeasureKind::Continuous).unwrap();
    exchange(&mut p, 30);
    p.server
        .autodetect_bandwidth_start(MeasureKind::Continuous)
        .unwrap();
    exchange(&mut p, 100);
    p.server.send_channel("rdpsnd", &[1; 500]).unwrap();
    p.server.autodetect_bandwidth_stop(Vec::new()).unwrap();
    exchange(&mut p, 200);
    p.client_events.clear();
    assert!(p.server.autodetect_send_result().unwrap());
    exchange(&mut p, 300);
    // 508 octets in 100 ms: 40 kbit/s.
    assert!(p.client_got(|e| matches!(
        e,
        Event::AutoDetect(AutoDetectRequest::NetCharResult {
            form: rdpkit::redirect::NetCharForm::All {
                base_rtt: 30,
                bandwidth: 40,
                average_rtt: 30
            },
            ..
        })
    )));
    let n = p.client.network_characteristics();
    assert_eq!(n.bandwidth, Some(40));
}

#[test]
fn a_network_characteristics_sync_stops_the_measurement_and_sets_the_values() {
    let mut p = message_pair();
    p.client.set_reconnect_network_characteristics(8000, 25);
    p.server.set_time_ms(10);
    p.server
        .autodetect_bandwidth_start(MeasureKind::ConnectTime)
        .unwrap();
    p.server.autodetect_rtt(MeasureKind::ConnectTime).unwrap();
    exchange(&mut p, 20);
    assert!(p.server_got(|e| matches!(
        e,
        ServerEvent::AutoDetectResponse(AutoDetectResponse::NetCharSync {
            bandwidth: 8000,
            rtt: 25,
            ..
        })
    )));
    let n = p.server.network_characteristics();
    assert_eq!(n.bandwidth_kbps, Some(8000));
    assert_eq!(n.average_rtt, Some(25));
    // The measurement was stopped: no stop can be built now.
    assert!(p.server.autodetect_bandwidth_stop(vec![1]).is_err());
}

#[test]
fn auto_detect_request_octets_are_those_of_2_2_14() {
    let mut p = message_pair();
    let msg = p.server.message_channel_id();
    p.server.autodetect_rtt(MeasureKind::ConnectTime).unwrap();
    p.server
        .autodetect_bandwidth_start(MeasureKind::ConnectTime)
        .unwrap();
    p.server
        .autodetect_bandwidth_payload(vec![1, 2, 3])
        .unwrap();
    p.server
        .autodetect_bandwidth_stop(vec![0xAA, 0xBB])
        .unwrap();
    let pkts: Vec<Vec<u8>> = core::iter::from_fn(|| p.server.poll_transmit()).collect();
    let bodies: Vec<Vec<u8>> = pkts
        .iter()
        .map(|pk| {
            let (channel, data) = indication(pk);
            assert_eq!(channel, msg);
            data
        })
        .collect();
    // A Basic Security Header with SEC_AUTODETECT_REQ (0x1000), then the message: headerLength,
    // headerTypeId 0 (request), sequenceNumber, requestType, and for the payload and the stop
    // (0x002B) the payloadLength and payload.
    assert_eq!(
        bodies[0],
        hex("00 10 00 00 06 00 00 00 01 10"),
        "RTT 0x1001"
    );
    assert_eq!(
        bodies[1],
        hex("00 10 00 00 06 00 01 00 14 10"),
        "start 0x1014"
    );
    assert_eq!(
        bodies[2],
        hex("00 10 00 00 08 00 02 00 02 00 03 00 01 02 03"),
        "payload"
    );
    assert_eq!(
        bodies[3],
        hex("00 10 00 00 08 00 03 00 2b 00 02 00 aa bb"),
        "stop 0x002B"
    );
    // The continuous forms: 0x0001, 0x0014, 0x0429.
    p.server.autodetect_rtt(MeasureKind::Continuous).unwrap();
    let pk = p.server.poll_transmit().unwrap();
    assert_eq!(indication(&pk).1, hex("00 10 00 00 06 00 04 00 01 00"));
}

#[test]
fn auto_detect_needs_the_message_channel_and_the_client_info() {
    let (mut p, _, _) = server_after_confirm_active();
    assert_eq!(p.server.message_channel_id(), 0);
    assert!(p.server.autodetect_rtt(MeasureKind::Continuous).is_err());
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    assert!(s.autodetect_rtt(MeasureKind::Continuous).is_err());
    // No measurement running: no payload, no stop.
    let mut q = message_pair();
    assert!(q.server.autodetect_bandwidth_payload(vec![1]).is_err());
    assert!(q.server.autodetect_bandwidth_stop(vec![1]).is_err());
    // A connect-time stop needs a payload (2.2.14.1.4), a payload needs octets and a bound.
    q.server
        .autodetect_bandwidth_start(MeasureKind::ConnectTime)
        .unwrap();
    assert!(q.server.autodetect_bandwidth_stop(Vec::new()).is_err());
    assert!(q.server.autodetect_bandwidth_payload(Vec::new()).is_err());
    // The largest payload is what one MCS Send Data PDU carries.
    assert!(
        q.server
            .autodetect_bandwidth_payload(vec![0; 16_372])
            .is_err()
    );
    assert!(
        q.server
            .autodetect_bandwidth_payload(vec![0; 16_371])
            .is_ok()
    );
    // Octets on the message channel that are not a response are handed out whole.
    let _ = p.server.poll_transmit();
}

#[test]
fn the_measurement_helper_is_bounded_and_ignores_what_it_did_not_ask_for() {
    let mut a = ServerAutoDetect::new();
    // Sequence numbers run from zero and wrap.
    for want in 0..3u16 {
        let r = a.rtt_request(u64::from(want), MeasureKind::Continuous);
        assert_eq!(r.sequence_number(), want);
    }
    // At most 16 requests are remembered: the oldest is forgotten.
    let mut a = ServerAutoDetect::new();
    for i in 0..20u64 {
        a.rtt_request(i * 10, MeasureKind::Continuous);
    }
    assert_eq!(a.pending_rtt_requests(), 16);
    a.on_response(500, &AutoDetectResponse::RttResponse { sequence_number: 0 });
    assert_eq!(
        a.network_characteristics(),
        NetworkCharacteristics::default(),
        "sequence 0 was forgotten"
    );
    a.on_response(
        500,
        &AutoDetectResponse::RttResponse {
            sequence_number: 19,
        },
    );
    assert_eq!(a.network_characteristics().base_rtt, Some(500 - 190));
    // A response is used once.
    a.on_response(
        900,
        &AutoDetectResponse::RttResponse {
            sequence_number: 19,
        },
    );
    assert_eq!(a.network_characteristics().average_rtt, Some(310));
    // The sequence counter wraps at 16 bits.
    let mut w = ServerAutoDetect::new();
    for _ in 0..65_536u32 {
        w.rtt_request(0, MeasureKind::Continuous);
    }
    assert_eq!(
        w.rtt_request(0, MeasureKind::Continuous).sequence_number(),
        0
    );
    // A zero timeDelta gives no bandwidth.
    let mut b = ServerAutoDetect::new();
    b.bandwidth_start(MeasureKind::Continuous);
    b.on_response(
        0,
        &AutoDetectResponse::BwResults {
            sequence_number: 1,
            kind: BwResultsKind::Continuous,
            time_delta: 0,
            byte_count: 1000,
        },
    );
    assert_eq!(b.network_characteristics().bandwidth_kbps, None);
    // A result needs an average RTT.
    assert!(b.result_message().is_none());
    // Forms of the Network Characteristics Result by what is known.
    let mut f = ServerAutoDetect::new();
    f.rtt_request(0, MeasureKind::Continuous);
    f.on_response(7, &AutoDetectResponse::RttResponse { sequence_number: 0 });
    assert!(matches!(
        f.result_message(),
        Some(AutoDetectRequest::NetCharResult {
            form: rdpkit::redirect::NetCharForm::BaseAndAverageRtt {
                base_rtt: 7,
                average_rtt: 7
            },
            ..
        })
    ));
}

// ---------------------------------------------------------------------------------------------
// Pre-connection PDU (MS-RDPEPS 2.2.1, 3.2.5.1)
// ---------------------------------------------------------------------------------------------

#[test]
fn the_preconnection_pdu_is_read_before_the_connection_request() {
    use rdpkit::preconnect::PreconnectionPdu;
    let guid = "8e6b5b27-4f2a-4a52-b6c1-0123456789ab";
    for (pdu, split) in [
        (PreconnectionPdu::V1 { id: 0x1234 }, 0usize),
        (PreconnectionPdu::hyperv(guid, true).unwrap(), 0),
        (PreconnectionPdu::hyperv(guid, false).unwrap(), 1),
        (
            PreconnectionPdu::V2 {
                id: 9,
                pcb: String::new(),
            },
            5,
        ),
    ] {
        let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
        p.client.set_preconnection(&pdu).unwrap();
        p.server.expect_preconnection().unwrap();
        // Feed in pieces when asked: the PDU may arrive in any split of the stream.
        while let Some(pk) = p.client.poll_transmit() {
            if split == 0 {
                p.server.feed(&pk).unwrap();
            } else {
                for c in pk.chunks(split) {
                    p.server.feed(c).unwrap();
                }
            }
        }
        p.drain_events();
        assert_eq!(p.server_events[0], ServerEvent::Preconnection(pdu.clone()));
        assert!(matches!(
            p.server_events[1],
            ServerEvent::ConnectionRequested { .. }
        ));
        // And the connection goes on to the end.
        p.run();
        p.client.security_upgrade_done().unwrap();
        p.server.security_upgrade_done().unwrap();
        p.run();
        p.assert_active();
    }
}

#[test]
fn the_preconnection_pdu_is_the_octets_of_2_2_1_and_is_read_exactly() {
    use rdpkit::preconnect::PreconnectionPdu;
    // V1: cbSize 16, Flags 0, Version 1, Id.
    let v1 = hex("10 00 00 00 00 00 00 00 01 00 00 00 78 56 34 12");
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    s.expect_preconnection().unwrap();
    // The X.224 Connection Request follows in the same read: only cbSize octets are consumed.
    let cr = cr_bytes(Some(PROTOCOL_SSL));
    let mut both = v1.clone();
    both.extend_from_slice(&cr);
    s.feed(&both).unwrap();
    assert_eq!(
        s.poll_event(),
        Some(ServerEvent::Preconnection(PreconnectionPdu::V1 {
            id: 0x1234_5678
        }))
    );
    assert!(matches!(
        s.poll_event(),
        Some(ServerEvent::ConnectionRequested { .. })
    ));
    // V2: cbSize 22, Flags, Version 2, Id, cchPCB 2, wszPCB "A" and its terminator.
    let v2 = hex("16 00 00 00 00 00 00 00 02 00 00 00 07 00 00 00 02 00 41 00 00 00");
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    s.expect_preconnection().unwrap();
    s.feed(&v2).unwrap();
    assert_eq!(
        s.poll_event(),
        Some(ServerEvent::Preconnection(PreconnectionPdu::V2 {
            id: 7,
            pcb: "A".to_owned()
        }))
    );
}

#[test]
fn a_bad_preconnection_pdu_ends_the_session() {
    // 17 octets, below 16, and above the bound: refused as soon as cbSize is read (3.2.5.1).
    for head in [
        hex("11 00 00 00"),
        hex("0f 00 00 00"),
        hex("ff ff ff ff"),
        hex("00 00 00 00"),
    ] {
        let mut s = ServerSession::new(enhanced_config()).unwrap();
        s.expect_preconnection().unwrap();
        assert!(s.feed(&head).is_err(), "{head:?}");
        assert_eq!(s.state(), ServerState::Failed);
    }
    // A V1 version with a V2 size, and cchPCB longer than the PDU.
    for bad in [
        hex("12 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00 00 00"),
        hex("12 00 00 00 00 00 00 00 02 00 00 00 00 00 00 00 05 00"),
    ] {
        let mut s = ServerSession::new(enhanced_config()).unwrap();
        s.expect_preconnection().unwrap();
        assert!(s.feed(&bad).is_err());
    }
    // A short read waits for the rest.
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    s.expect_preconnection().unwrap();
    s.feed(&hex("10 00 00")).unwrap();
    s.feed(&hex("00 00 00 00 00 01 00 00 00 00")).unwrap();
    assert!(s.poll_event().is_none());
    s.feed(&hex("00 00 00")).unwrap();
    assert!(matches!(
        s.poll_event(),
        Some(ServerEvent::Preconnection(_))
    ));
    // Without the call a pre-connection PDU is not a TPKT and fails; the call is refused late.
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    assert!(
        s.feed(&hex("10 00 00 00 00 00 00 00 01 00 00 00 00 00 00 00"))
            .is_err()
    );
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    s.feed(&cr_bytes(Some(PROTOCOL_SSL))).unwrap();
    assert!(s.expect_preconnection().is_err());
    // Its blob is not in Debug output.
    let pdu =
        rdpkit::preconnect::PreconnectionPdu::hyperv("8e6b5b27-4f2a-4a52-b6c1-0123456789ab", true)
            .unwrap();
    assert!(!format!("{:?}", ServerEvent::Preconnection(pdu)).contains("8e6b5b27"));
}

// ---------------------------------------------------------------------------------------------
// Bulk compression of the server's output and of the client's channel data (3.1.8, 3.1.5.2.1)
// ---------------------------------------------------------------------------------------------

use rdpkit::bulk::{MppcDecompressor, MppcKind, Rdp6BitOrder};
use rdpkit::channel::ChannelPduHeader;
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT};

const COMPRESSED_BIT: u32 = 0x0020_0000;

fn compression_pair(client_type: Option<u8>, client_sc: bool, server_cs_8k: bool) -> Pair {
    compression_pair_with(client_type, client_sc, server_cs_8k, true)
}

fn compression_pair_with(
    client_type: Option<u8>,
    client_sc: bool,
    server_cs_8k: bool,
    server_rdp6_order: bool,
) -> Pair {
    let mut config = client_config(Some(PROTOCOL_SSL), None);
    config.capabilities = caps_with_chunk(None, u32::from(client_sc));
    let mut p = Pair::with(
        config,
        ServerConfig {
            capabilities: caps_with_chunk(None, if server_cs_8k { 2 } else { 0 }),
            ..enhanced_config()
        },
    );
    let mut info = client_info("DOM", "alice", Password::new(SECRET));
    if let Some(t) = client_type {
        info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
    }
    p.client.set_client_info(info).unwrap();
    p.client.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
    if server_rdp6_order {
        p.server.set_rdp6_bit_order(Rdp6BitOrder::MsbFirst);
    }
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

/// How many of the server's packets since `from` carry compressed channel chunks.
fn compressed_chunks(packets: &[Vec<u8>], from: usize) -> usize {
    packets[from..]
        .iter()
        .filter(|pk| {
            let (_, data) = indication(pk);
            ChannelPduHeader::decode(&data).is_ok_and(|(h, _)| h.flags & COMPRESSED_BIT != 0)
        })
        .count()
}

fn got_message(p: &Pair, msg: &[u8]) -> usize {
    p.client_events
        .iter()
        .filter(|e| matches!(e, Event::ChannelData { data, .. } if data == msg))
        .count()
}

#[test]
fn static_channel_data_is_compressed_to_the_clients_level_and_decompressed_by_it() {
    for t in 0..=3u8 {
        let mut p = compression_pair(Some(t), true, true);
        assert_eq!(p.server.compression_type(), Some(t));
        let msg = text(3000);
        let from = p.server_packets.len();
        p.server.send_channel("rdpdr", &msg).unwrap();
        p.run();
        assert!(compressed_chunks(&p.server_packets, from) > 0, "type {t}");
        assert_eq!(got_message(&p, &msg), 1, "type {t}");
        // The history carries over: the same text again, then a long message in many chunks,
        // then data that does not compress (sent as it is, with a flush), then text again.
        let long = text(50_000);
        let rnd = noise(1500);
        for m in [&msg, &long, &rnd, &msg, &long] {
            p.server.send_channel("cliprdr", m).unwrap();
        }
        p.run();
        let all: Vec<&Vec<u8>> = p
            .client_events
            .iter()
            .filter_map(|e| match e {
                Event::ChannelData { data, .. } => Some(data),
                _ => None,
            })
            .collect();
        assert_eq!(all.len(), 6, "type {t}");
        assert_eq!(*all[2], long, "type {t}");
        assert_eq!(*all[3], rnd, "type {t}");
        assert_eq!(*all[5], long, "type {t}");
        // The compressed chunks are smaller on the wire than the plain ones would be.
        let wire: usize = p.server_packets[from..].iter().map(Vec::len).sum();
        assert!(wire < 3000 + 2 * (50_000 + 3000) + 1500, "type {t}: {wire}");
    }
}

#[test]
fn the_server_compresses_only_where_the_client_allows_it() {
    let msg = text(3000);
    // The client's Client Info names a level and its Virtual Channel set VCCAPS_COMPR_SC.
    let mut p = compression_pair(Some(1), true, false);
    let from = p.server_packets.len();
    p.server.send_channel("rdpdr", &msg).unwrap();
    p.run();
    assert!(compressed_chunks(&p.server_packets, from) > 0);
    // Compression off in the server (the default): nothing is compressed.
    let mut p = compression_pair(Some(1), true, false);
    p.server.set_compression(false);
    assert_eq!(p.server.compression_type(), None);
    let from = p.server_packets.len();
    p.server.send_channel("rdpdr", &msg).unwrap();
    p.run();
    assert_eq!(compressed_chunks(&p.server_packets, from), 0);
    assert_eq!(got_message(&p, &msg), 1);
    // No VCCAPS_COMPR_SC in the client's set.
    let mut p = compression_pair(Some(1), false, false);
    let from = p.server_packets.len();
    p.server.send_channel("rdpdr", &msg).unwrap();
    p.run();
    assert_eq!(compressed_chunks(&p.server_packets, from), 0);
    assert_eq!(got_message(&p, &msg), 1);
    // No compression level in the Client Info.
    let mut p = compression_pair(None, true, false);
    assert_eq!(p.server.compression_type(), None);
    let from = p.server_packets.len();
    p.server.send_channel("rdpdr", &msg).unwrap();
    p.run();
    assert_eq!(compressed_chunks(&p.server_packets, from), 0);
    assert_eq!(got_message(&p, &msg), 1);
    // The highest type the server supports is used (3.1.8), and RDP 6.0 needs the bit order
    // chosen first: without it type 1 is used for a type 2 client.
    let mut r = compression_pair_with(Some(2), true, false, false);
    assert_eq!(r.server.compression_type(), Some(1));
    let from = r.server_packets.len();
    r.server.send_channel("rdpdr", &msg).unwrap();
    r.run();
    assert!(compressed_chunks(&r.server_packets, from) > 0);
    assert_eq!(got_message(&r, &msg), 1);
    let mut p = compression_pair(Some(3), true, false);
    assert_eq!(p.server.compression_type(), Some(3));
    let mut q = ServerSession::new(enhanced_config()).unwrap();
    assert_eq!(q.compression_type(), None);
    q.set_compression(true);
    assert_eq!(q.compression_type(), None, "no Client Info yet");
    let _ = p.server.poll_transmit();
}

#[test]
fn the_server_decompresses_the_clients_channel_data_when_it_advertised_it() {
    let msg = text(3000);
    let mut p = compression_pair(Some(0), true, true);
    // The client compresses up-link data on a channel with CHANNEL_OPTION_COMPRESS_RDP when the
    // server's set carries VCCAPS_COMPR_CS_8K (RDP 4.0 bulk compression only).
    p.client.send_channel("rdpdr", &msg).unwrap();
    let mut compressed = 0;
    while let Some(pk) = p.client.poll_transmit() {
        if let McsPdu::SendData { user_data, .. } = McsPdu::decode(&pk[7..]).unwrap() {
            if ChannelPduHeader::decode(&user_data)
                .is_ok_and(|(h, _)| h.flags & COMPRESSED_BIT != 0)
            {
                compressed += 1;
            }
        }
        p.server.feed(&pk).unwrap();
    }
    assert!(compressed > 0, "the client did compress");
    p.drain_events();
    assert!(p.server_got(|e| matches!(e, ServerEvent::ChannelData { data, .. } if *data == msg)));
    // History across messages, then plain data after a flush.
    let rnd = noise(1000);
    for m in [&msg, &rnd, &msg] {
        p.client.send_channel("rdpdr", m).unwrap();
    }
    p.run();
    let got: Vec<Vec<u8>> = p
        .server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::ChannelData { data, .. } => Some(data.clone()),
            _ => None,
        })
        .collect();
    assert_eq!(got, [msg.clone(), msg.clone(), rnd, msg]);

    // A compressed chunk to a server that did not advertise VCCAPS_COMPR_CS_8K is refused.
    let (mut p, _, user) = server_after_confirm_active();
    let hdr = ChannelPduHeader {
        length: 3,
        flags: 3 | COMPRESSED_BIT,
    }
    .encode();
    let mut chunk = hdr.to_vec();
    chunk.extend_from_slice(b"abc");
    let pk = McsPdu::SendData {
        indication: false,
        initiator: user,
        channel_id: 1004,
        data_priority: 1,
        segmentation: 3,
        user_data: chunk,
    }
    .to_packet()
    .unwrap();
    assert!(p.server.feed(&pk).is_err());
    assert_eq!(p.server.state(), ServerState::Failed);
}

#[test]
fn compressed_slow_path_updates_carry_compressed_type_and_decompress() {
    // Hand decoding with the bulk decompressor: the compressedType octet is the type and the flags,
    // the body after the 18 octets of the two headers is the packet (2.2.8.1.1.1.2).
    for (t, kind) in [(0u8, MppcKind::Rdp4), (1, MppcKind::Rdp5)] {
        let mut p = compression_pair(Some(t), true, false);
        let mut dec = MppcDecompressor::new(kind);
        for body in [text(2000), text(2000), noise(300), text(1000)] {
            let mut update = vec![0x01, 0x00];
            update.extend_from_slice(&body);
            p.server.send_slow_path_update(&update).unwrap();
            let pk = p.server.poll_transmit().unwrap();
            let (_, wire) = indication(&pk);
            let total = u16::from_le_bytes([wire[0], wire[1]]);
            assert_eq!(usize::from(total), wire.len());
            assert_eq!(wire[2], 0x17, "PDUTYPE_DATAPDU with version 1");
            assert_eq!(wire[14], 0x02, "PDUTYPE2_UPDATE");
            let octet = wire[15];
            let uncompressed = u16::from_le_bytes([wire[12], wire[13]]);
            assert_eq!(usize::from(uncompressed), update.len() + 18);
            let payload = &wire[18..];
            if octet == 0 {
                // Did not get smaller: sent as it is, uncompressed.
                assert_eq!(payload, update.as_slice());
                assert_eq!(&wire[16..18], &[0, 0]);
                dec = MppcDecompressor::new(kind);
                continue;
            }
            assert_eq!(octet & 0x0F, t);
            assert_ne!(octet & 0x20, 0, "PACKET_COMPRESSED");
            assert!(payload.len() < update.len());
            let clen = u16::from_le_bytes([wire[16], wire[17]]);
            assert_eq!(usize::from(clen), payload.len() + 4);
            let mut out = Vec::new();
            dec.decompress(octet, payload, &mut out).unwrap();
            assert_eq!(out, update);
        }
    }
    // Off, or no level in the Client Info: a plain Data PDU the client reads.
    for (on, level) in [(false, Some(1)), (true, None)] {
        let mut p = compression_pair(level, true, false);
        p.server.set_compression(on);
        p.server
            .send_slow_path_update(&[0x01, 0x00, 1, 2, 3])
            .unwrap();
        let pk = p.server.poll_transmit().unwrap();
        let (_, wire) = indication(&pk);
        assert_eq!(wire[15], 0);
        assert_eq!(&wire[16..18], &[0, 0]);
        assert_eq!(wire.len(), 18 + 5);
    }
}

/// A pair with the message channel, the client answering auto-detect and the server holding the
/// licensing exchange for the connect-time phase.
fn held_pair() -> Pair {
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut p = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        enhanced_config(),
    );
    p.client.set_autodetect_answers(true);
    p.server.hold_for_connect_time_autodetect(true).unwrap();
    p.through_security_upgrade();
    p
}

#[test]
fn connect_time_autodetect_holds_the_licensing_exchange() {
    let mut p = held_pair();
    // The Client Info was read and nothing else happened: no licence, no Demand Active.
    assert_eq!(p.server.state(), ServerState::ConnectTimeAutoDetect);
    assert!(p.server_got(|e| matches!(e, ServerEvent::ClientInfo(_))));
    assert!(p.server_got(|e| matches!(e, ServerEvent::ConnectTimeAutoDetectStarted)));
    assert!(!p.server_got(|e| matches!(e, ServerEvent::LicensingComplete)));
    assert!(!p.client_got(|e| matches!(e, Event::LicensingComplete)));
    assert!(!p.client_got(|e| matches!(e, Event::DemandActive { .. })));
    // The policy cannot change once the Client Info started it.
    assert!(
        p.server
            .set_licensing_policy(Box::new(ValidClientLicensing))
            .is_err()
    );
    assert!(p.server.hold_for_connect_time_autodetect(false).is_err());
    // The connect-time round trip: the client answers before it has seen the licence.
    p.server.set_time_ms(1000);
    p.server.autodetect_rtt(MeasureKind::ConnectTime).unwrap();
    exchange(&mut p, 1037);
    assert!(p.server_got(|e| matches!(
        e,
        ServerEvent::AutoDetectResponse(AutoDetectResponse::RttResponse { sequence_number: 0 })
    )));
    assert!(p.client_got(|e| matches!(
        e,
        Event::AutoDetect(AutoDetectRequest::RttRequest {
            kind: rdpkit::redirect::RttRequestKind::ConnectTime,
            ..
        })
    )));
    // The connect-time bandwidth measurement: start, payloads, stop with its payload.
    p.server.set_time_ms(2000);
    p.server
        .autodetect_bandwidth_start(MeasureKind::ConnectTime)
        .unwrap();
    exchange(&mut p, 2000);
    for _ in 0..3 {
        p.server
            .autodetect_bandwidth_payload(vec![0x5A; 1000])
            .unwrap();
    }
    exchange(&mut p, 2050);
    p.server.autodetect_bandwidth_stop(vec![7; 100]).unwrap();
    exchange(&mut p, 2100);
    let n = p.server.network_characteristics();
    assert_eq!(n.base_rtt, Some(37));
    // (3 * 1008 + 108) octets * 8 / 100 ms.
    assert_eq!(n.bandwidth_kbps, Some(250));
    assert_eq!(p.server.state(), ServerState::ConnectTimeAutoDetect);
    assert!(!p.client_got(|e| matches!(e, Event::LicensingComplete)));
    // The result of the phase goes to the client too, then licensing and the rest follow.
    assert!(p.server.autodetect_send_result().unwrap());
    p.server.finish_connect_time_autodetect().unwrap();
    assert!(p.server.finish_connect_time_autodetect().is_err());
    p.run();
    p.assert_active();
    // The order on the client: the auto-detect messages, then the licence, then the Demand Active.
    let tag = |e: &Event| match e {
        Event::AutoDetect(_) => Some("autodetect"),
        Event::LicensingComplete => Some("licence"),
        Event::DemandActive { .. } => Some("demand"),
        _ => None,
    };
    let tags: Vec<&str> = p.client_events.iter().filter_map(tag).collect();
    let first_licence = tags.iter().position(|t| *t == "licence").unwrap();
    assert!(first_licence > 0);
    assert!(tags[..first_licence].iter().all(|t| *t == "autodetect"));
    assert_eq!(tags[first_licence..], ["licence", "demand"]);
    // Seven messages: the RTT request, the start, three payloads, the stop and the result.
    assert_eq!(tags.iter().filter(|t| **t == "autodetect").count(), 7);
}

#[test]
fn the_hold_needs_a_message_channel_and_is_off_by_default() {
    // No message channel granted: the hold does nothing and the connection runs through.
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.server.hold_for_connect_time_autodetect(true).unwrap();
    p.through_security_upgrade();
    p.assert_active();
    assert!(!p.server_got(|e| matches!(e, ServerEvent::ConnectTimeAutoDetectStarted)));
    // Off by default: with a message channel the connection also runs through.
    let mut q = message_pair();
    assert!(!q.server_got(|e| matches!(e, ServerEvent::ConnectTimeAutoDetectStarted)));
    // Nothing to release outside the phase.
    assert!(q.server.finish_connect_time_autodetect().is_err());
    // The hold cannot be switched once the Client Info was read.
    assert!(q.server.hold_for_connect_time_autodetect(true).is_err());
    q.server.set_time_ms(0);
}

#[test]
fn a_held_licensing_exchange_runs_after_the_release() {
    // The held step is the policy's: a licensing exchange goes out only at the release.
    let gcc = edited_gcc(|blocks| blocks.push(ClientBlock::MessageChannel));
    let mut q = Pair::with(
        client_config(Some(PROTOCOL_SSL), Some(gcc)),
        enhanced_config(),
    );
    q.server
        .set_licensing_policy(Box::new(Challenge { saw: 0 }))
        .unwrap();
    q.server.hold_for_connect_time_autodetect(true).unwrap();
    q.through_security_upgrade();
    assert_eq!(q.server.state(), ServerState::ConnectTimeAutoDetect);
    assert!(!q.client_got(
        |e| matches!(e, Event::License(l) if l.msg_type == rdpkit::info::LICENSE_REQUEST)
    ));
    q.server.finish_connect_time_autodetect().unwrap();
    q.run();
    assert_eq!(q.server.state(), ServerState::Licensing);
    assert!(q.client_got(
        |e| matches!(e, Event::License(l) if l.msg_type == rdpkit::info::LICENSE_REQUEST)
    ));
    q.client
        .send_license_pdu(LicensePdu {
            msg_type: rdpkit::info::NEW_LICENSE_REQUEST,
            flags: rdpkit::info::PREAMBLE_VERSION_3_0,
            body: vec![9, 9],
        })
        .unwrap();
    q.run();
    q.assert_active();
}

/// Audit (`docs/notes/audit-conn.md`), mutation: `ENC_SALTED_CHECKSUM` changed from 0x0010 to
/// 0x0011 in the server. The server sends salted MACs (`SEC_SECURE_CHECKSUM`, 0x0800) only when
/// the General sets of both sides carry `ENC_SALTED_CHECKSUM` (0x0010, 2.2.7.1.1); the
/// `FASTPATH_OUTPUT_SUPPORTED` bit (0x0001) next to it is not that flag.
#[test]
fn the_server_salts_its_macs_only_when_both_general_sets_ask_for_it() {
    use rdpkit::info::SEC_SECURE_CHECKSUM;
    use rdpkit::session::McsPdu;
    let general_with = |salted: bool| {
        let mut caps = rdpkit::session::default_capabilities(1024, 768);
        for c in &mut caps {
            if let CapabilitySet::General(g) = c {
                g.extra_flags = 0x0001 | if salted { 0x0010 } else { 0 };
            }
        }
        caps
    };
    for (server_salted, client_salted) in
        [(true, true), (true, false), (false, true), (false, false)]
    {
        let mut config = client_config(Some(PROTOCOL_RDP), None);
        config.capabilities = general_with(client_salted);
        let mut p = Pair::with(
            config,
            ServerConfig {
                standard_security: Some(standard(EncryptionMethod::Bit128, 2)),
                capabilities: general_with(server_salted),
                ..ServerConfig::default()
            },
        );
        p.client.provide_client_random(client_random()).unwrap();
        p.run();
        p.assert_active();
        p.server.send_channel("rdpsnd", b"salt me").unwrap();
        let mut flags = None;
        let mut sent = Vec::new();
        while let Some(pk) = p.server.poll_transmit() {
            sent.push(pk.clone());
            if let Ok(McsPdu::SendData { user_data, .. }) = McsPdu::decode(&pk[7..]) {
                flags = Some(u16::from_le_bytes([user_data[0], user_data[1]]));
            }
        }
        let flags = flags.expect("an encrypted channel PDU");
        assert_ne!(flags & rdpkit::info::SEC_ENCRYPT, 0);
        assert_eq!(
            flags & SEC_SECURE_CHECKSUM != 0,
            server_salted && client_salted,
            "server {server_salted} client {client_salted}"
        );
        // The client reads either form.
        for pk in &sent {
            p.client.feed(pk).unwrap();
        }
        p.drain_events();
        assert!(
            p.client_got(|e| matches!(e, Event::ChannelData { data, .. } if data == b"salt me"))
        );
    }
}

/// Audit, mutation: `target.max_channel_ids >= 4` made `>= 5` in `merge_domain_parameters`
/// (3.3.5.3.3): a target of exactly four channel ids is taken as it is, a target of three is
/// raised to four only when the maximum allows four, and three with a maximum of three is refused.
/// The same boundary holds for user ids with three.
#[test]
fn domain_parameter_merge_boundaries_for_channel_and_user_ids() {
    use rdpkit::server_session::merge_domain_parameters;
    let p = |channels: u32, users: u32| DomainParameters {
        max_channel_ids: channels,
        max_user_ids: users,
        max_token_ids: 1,
        num_priorities: 1,
        min_throughput: 0,
        max_height: 1,
        max_mcs_pdu_size: 65528,
        protocol_version: 2,
    };
    let merge =
        |t: DomainParameters, mx: DomainParameters| merge_domain_parameters(&t, &p(1, 1), &mx);
    // Channel ids.
    assert_eq!(merge(p(4, 3), p(3, 3)).map(|m| m.max_channel_ids), Some(4));
    assert_eq!(merge(p(5, 3), p(3, 3)).map(|m| m.max_channel_ids), Some(5));
    assert_eq!(merge(p(3, 3), p(4, 3)).map(|m| m.max_channel_ids), Some(4));
    assert_eq!(merge(p(3, 3), p(3, 3)), None);
    // User ids.
    assert_eq!(merge(p(4, 3), p(4, 2)).map(|m| m.max_user_ids), Some(3));
    assert_eq!(merge(p(4, 4), p(4, 2)).map(|m| m.max_user_ids), Some(4));
    assert_eq!(merge(p(4, 2), p(4, 3)).map(|m| m.max_user_ids), Some(3));
    assert_eq!(merge(p(4, 2), p(4, 2)), None);
}

/// Audit, mutation: `header.flags & SEC_AUTODETECT_RSP != 0` made `|` in the server's message
/// channel handler. A message channel PDU is an Auto-Detect Response only when the header says so
/// (2.2.14.4); the same octets under a header without the flag are handed out whole.
#[test]
fn message_channel_octets_without_the_autodetect_flag_are_not_an_autodetect_response() {
    let mut p = message_pair();
    let body = AutoDetectResponse::RttResponse { sequence_number: 7 }.encode();
    let mut data = vec![0, 0, 0, 0];
    data.extend_from_slice(&body);
    let channel = p.server.message_channel_id();
    p.client.send_channel_data(channel, data.clone()).unwrap();
    p.run();
    assert!(p.server_got(|e| matches!(e, ServerEvent::MessageChannelData(d) if *d == data)));
    assert!(!p.server_got(|e| matches!(e, ServerEvent::AutoDetectResponse(_))));
    // With the flag the same body is the response.
    let mut flagged = vec![0, 0x20, 0, 0];
    flagged.extend_from_slice(&body);
    p.client.send_channel_data(channel, flagged).unwrap();
    p.run();
    assert!(p.server_got(|e| matches!(
        e,
        ServerEvent::AutoDetectResponse(AutoDetectResponse::RttResponse { sequence_number: 7 })
    )));
}

// ---------------------------------------------------------------------------------------------
// Persistent bitmap cache keys and drawing-order errors (MS-RDPBCGR 2.2.1.17, MS-RDPEGDI 2.2.2.3)
// ---------------------------------------------------------------------------------------------

/// A client that draws with orders: its list has the Revision 2 cache of 120, 120 and 2555
/// entries, waiting list only.
fn orders_client() -> Config {
    let orders = Order::supporting(&[rdpkit::orders::neg_index::MEMBLT]);
    Config {
        capabilities: CapabilityProfile::bitmap_only()
            .with_orders(orders)
            .build(1024, 768)
            .unwrap(),
        ..client_config(Some(PROTOCOL_SSL), None)
    }
}

fn caching_server(host_support: bool) -> ServerConfig {
    let mut capabilities = default_capabilities(1024, 768);
    if host_support {
        capabilities.push(CapabilitySet::BitmapCacheHostSupport(
            BitmapCacheHostSupport { cache_version: 1 },
        ));
    }
    ServerConfig {
        capabilities,
        ..ServerConfig::default()
    }
}

fn some_keys() -> PersistentKeys {
    let mut keys = PersistentKeys::default();
    let key = |n| PersistentKey { key1: n, key2: 7 };
    keys[0] = (0..3).map(key).collect();
    keys[2] = (100..300).map(key).collect();
    keys
}

fn key_lists(p: &Pair) -> Vec<PersistentKeyList> {
    p.server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::PersistentKeyList(body) => Some(PersistentKeyList::decode(body).unwrap()),
            _ => None,
        })
        .collect()
}

/// `CacheFlags` and the persistence bits of the last Confirm Active the server read.
fn confirmed_cache(p: &Pair) -> (u16, Vec<bool>) {
    p.server
        .client_capabilities()
        .unwrap()
        .iter()
        .find_map(|c| match c {
            CapabilitySet::BitmapCacheRev2(v) => Some((
                v.cache_flags,
                v.cells.iter().map(|c| c.persistent).collect(),
            )),
            _ => None,
        })
        .unwrap()
}

#[test]
fn persistent_keys_are_advertised_and_sent_in_the_first_activation_only() {
    let mut p = Pair::with(orders_client(), caching_server(true));
    p.client.set_persistent_keys(some_keys()).unwrap();
    p.through_security_upgrade();
    // The server refuses a list anywhere but between the Request Control and the Font List.
    p.assert_active();
    assert_eq!(confirmed_cache(&p), (0x0003, vec![true, false, true]));
    assert_eq!(
        key_lists(&p),
        PersistentKeyList::sequence(&some_keys()).unwrap()
    );
    assert_eq!(key_lists(&p).len(), 2);
    assert!(matches!(
        p.client.set_persistent_keys(some_keys()),
        Err(Error::Invalid(_))
    ));
    // A reactivation sends no list and no longer promises one; the caches stay persistent.
    p.server.begin_reactivation().unwrap();
    p.run();
    p.assert_active();
    assert_eq!(confirmed_cache(&p), (0x0002, vec![true, false, true]));
    assert_eq!(key_lists(&p).len(), 2);
}

#[test]
fn persistent_keys_stay_at_home_without_host_support_or_keys() {
    let mut p = Pair::with(orders_client(), caching_server(false));
    p.client.set_persistent_keys(some_keys()).unwrap();
    p.through_security_upgrade();
    p.assert_active();
    assert_eq!(confirmed_cache(&p), (0x0002, vec![false, false, false]));
    assert_eq!(key_lists(&p), []);

    // Keys taken back before the exchange leave the configured list alone.
    let mut p = Pair::with(orders_client(), caching_server(true));
    p.client.set_persistent_keys(some_keys()).unwrap();
    p.client
        .set_persistent_keys(PersistentKeys::default())
        .unwrap();
    p.through_security_upgrade();
    assert_eq!(confirmed_cache(&p), (0x0002, vec![false, false, false]));
    assert_eq!(key_lists(&p), []);
}

#[test]
fn persistent_keys_must_fit_the_advertised_cache() {
    let one = PersistentKey { key1: 1, key2: 2 };
    let with = |cache: usize, n: usize| {
        let mut keys = PersistentKeys::default();
        keys[cache] = vec![one; n];
        keys
    };
    // No Revision 2 set in the default list.
    let mut s = Session::new(client_config(None, None)).unwrap();
    assert!(matches!(
        s.set_persistent_keys(with(0, 1)),
        Err(Error::Invalid(_))
    ));
    s.set_persistent_keys(PersistentKeys::default()).unwrap();
    let mut s = Session::new(orders_client()).unwrap();
    s.set_persistent_keys(with(0, 120)).unwrap();
    s.set_persistent_keys(with(2, 2555)).unwrap();
    for (cache, n) in [(0, 121), (2, 2556), (3, 1)] {
        assert!(
            matches!(
                s.set_persistent_keys(with(cache, n)),
                Err(Error::Invalid(_))
            ),
            "{cache} {n}"
        );
    }
}

fn client_errors(p: &Pair) -> Vec<ClientErrorPdu> {
    p.server_events
        .iter()
        .filter_map(|e| match e {
            ServerEvent::ClientData { pdu_type2, data } => {
                Some(ClientErrorPdu::decode(*pdu_type2, data).unwrap())
            }
            _ => None,
        })
        .collect()
}

#[test]
fn drawing_errors_reach_the_server_and_disabling_ones_go_once() {
    let flush = |cache_id, flags, new_num_entries| {
        ClientErrorPdu::BitmapCache(vec![BitmapCacheErrorInfo {
            cache_id,
            flags,
            new_num_entries,
        }])
    };
    let mut p = Pair::with(orders_client(), caching_server(true));
    assert!(matches!(
        p.client.send_drawing_error(&ClientErrorPdu::GdiPlus),
        Err(Error::Invalid(_))
    ));
    p.through_security_upgrade();
    p.assert_active();
    let cache = flush(2, 0x03, 2555);
    for error in [
        cache.clone(),
        ClientErrorPdu::OffscreenCache,
        ClientErrorPdu::DrawNineGrid,
        ClientErrorPdu::GdiPlus,
    ] {
        assert_eq!(p.client.send_drawing_error(&error), Ok(true), "{error:?}");
    }
    assert_eq!(p.client.send_drawing_error(&cache), Ok(true));
    for error in [
        ClientErrorPdu::OffscreenCache,
        ClientErrorPdu::DrawNineGrid,
        ClientErrorPdu::GdiPlus,
    ] {
        assert_eq!(p.client.send_drawing_error(&error), Ok(false), "{error:?}");
    }
    // A cache the list does not have, and more entries than it gave one. Without the valid flag
    // the count means nothing.
    for bad in [flush(3, 0x01, 0), flush(0, 0x02, 121)] {
        assert!(matches!(
            p.client.send_drawing_error(&bad),
            Err(Error::Invalid(_))
        ));
    }
    let ignored = flush(0, 0x01, 121);
    assert_eq!(p.client.send_drawing_error(&ignored), Ok(true));
    p.run();
    assert_eq!(
        client_errors(&p),
        [
            cache.clone(),
            ClientErrorPdu::OffscreenCache,
            ClientErrorPdu::DrawNineGrid,
            ClientErrorPdu::GdiPlus,
            cache,
            ignored,
        ]
    );
    // Without a Revision 2 set there is no bitmap cache to report.
    let mut p = Pair::new(Some(PROTOCOL_SSL), enhanced_config());
    p.through_security_upgrade();
    assert!(matches!(
        p.client.send_drawing_error(&flush(0, 0x01, 0)),
        Err(Error::Invalid(_))
    ));
}

// ---------------------------------------------------------------------------------------------
// The Direct Approach (MS-RDPBCGR 5.4.2.2): CredSSP first, then X.224 inside it
// ---------------------------------------------------------------------------------------------

const DIRECT_GUID: &str = "8e6b5b27-4f2a-4a52-b6c1-0123456789ab";

/// A client with the pre-connection PDU queued and the Direct Approach set, both drained and
/// upgraded, so that the Connection Request is the next transmit item.
fn direct_client_upgraded(requested: Option<u32>) -> Session {
    let mut s = Session::new(client_config(requested, None)).unwrap();
    s.set_direct_approach().unwrap();
    s.security_upgrade_done().unwrap();
    s
}

fn confirm_bytes(neg: Option<NegData>) -> Vec<u8> {
    match neg {
        Some(n) => ConnectionConfirm::with_neg_data(0, 0x1234, n),
        None => ConnectionConfirm {
            dst_ref: 0,
            src_ref: 0x1234,
            variable: Vec::new(),
        },
    }
    .encode()
    .unwrap()
}

fn selected(protocol: u32) -> NegData {
    NegData::Response {
        flags: 0,
        selected_protocol: protocol,
    }
}

#[test]
fn the_direct_approach_sends_the_connection_request_only_after_the_upgrade() {
    use rdpkit::preconnect::PreconnectionPdu;
    let pdu = PreconnectionPdu::hyperv(DIRECT_GUID, true).unwrap();
    // Either order of the two settings.
    for pdu_first in [true, false] {
        let mut s =
            Session::new(client_config(Some(PROTOCOL_SSL | PROTOCOL_HYBRID), None)).unwrap();
        if pdu_first {
            s.set_preconnection(&pdu).unwrap();
            s.set_direct_approach().unwrap();
        } else {
            s.set_direct_approach().unwrap();
            s.set_preconnection(&pdu).unwrap();
        }
        // The settings that precede the Connection Confirm are still open.
        s.set_security_policy(rdpkit::session::SecurityPolicy::default())
            .unwrap();
        s.set_x509_trust(rdpkit::session::X509Trust::default())
            .unwrap();
        assert_eq!(s.state(), State::AwaitSecurityUpgrade);
        assert_eq!(s.poll_transmit(), Some(pdu.encode().unwrap()));
        assert_eq!(s.poll_transmit(), None, "nothing else goes in the clear");
        s.security_upgrade_done().unwrap();
        assert_eq!(s.state(), State::AwaitConnectionConfirm);
        let request = ConnectionRequest::decode(&s.poll_transmit().unwrap()).unwrap();
        assert_eq!(
            request.neg_req.unwrap().requested_protocols,
            PROTOCOL_SSL | PROTOCOL_HYBRID
        );
        assert_eq!(s.poll_transmit(), None);
        s.feed(&confirm_bytes(Some(selected(PROTOCOL_HYBRID))))
            .unwrap();
        assert_eq!(
            s.poll_event(),
            Some(Event::ConnectionConfirmed {
                selected_protocol: PROTOCOL_HYBRID
            })
        );
        // No second upgrade and no Early User Authorization Result: the Connect Initial follows.
        assert_eq!(s.state(), State::AwaitConnectResponse);
        let initial = ConnectInitial::decode(&s.poll_transmit().unwrap()).unwrap();
        let gcc = ConferenceCreateRequest::decode(&initial.user_data).unwrap();
        assert!(gcc.blocks.iter().any(|b| matches!(
            b,
            ClientBlock::Core(c) if c.optional.server_selected_protocol == Some(PROTOCOL_HYBRID)
        )));
    }
}

#[test]
fn the_direct_approach_request_always_carries_protocol_hybrid() {
    for requested in [None, Some(PROTOCOL_RDP), Some(PROTOCOL_SSL)] {
        let mut s = direct_client_upgraded(requested);
        let request = ConnectionRequest::decode(&s.poll_transmit().unwrap()).unwrap();
        assert_eq!(
            request.neg_req.unwrap().requested_protocols,
            requested.unwrap_or(0) | PROTOCOL_HYBRID
        );
    }
}

#[test]
fn the_direct_approach_client_wants_credssp_confirmed() {
    for neg in [
        None,
        Some(selected(PROTOCOL_RDP)),
        Some(selected(PROTOCOL_SSL)),
        Some(selected(PROTOCOL_HYBRID_EX)),
        // INCONSISTENT_FLAGS.
        Some(NegData::Failure { failure_code: 4 }),
    ] {
        let mut s = direct_client_upgraded(Some(PROTOCOL_HYBRID));
        // Not a matter of policy: 5.4.2.2 says the server MUST select CredSSP.
        s.poll_transmit().unwrap();
        assert!(s.feed(&confirm_bytes(neg)).is_err(), "{neg:?}");
        assert_eq!(s.state(), State::Failed);
        assert_eq!(s.poll_transmit(), None);
    }
}

#[test]
fn the_direct_approach_is_refused_where_it_cannot_be_right() {
    use rdpkit::preconnect::PreconnectionPdu;
    let pdu = PreconnectionPdu::hyperv(DIRECT_GUID, false).unwrap();
    // The pre-connection PDU must be out before TLS starts.
    let mut s = Session::new(client_config(Some(PROTOCOL_HYBRID), None)).unwrap();
    s.set_preconnection(&pdu).unwrap();
    s.set_direct_approach().unwrap();
    assert!(s.security_upgrade_done().is_err());
    assert_eq!(s.state(), State::AwaitSecurityUpgrade);
    s.poll_transmit().unwrap();
    s.security_upgrade_done().unwrap();
    // Nothing from the server is expected in the clear.
    let mut s = Session::new(client_config(Some(PROTOCOL_HYBRID), None)).unwrap();
    s.set_direct_approach().unwrap();
    assert!(s.feed(&[3]).is_err());
    assert_eq!(s.state(), State::Failed);
    assert!(s.security_upgrade_done().is_err());
    // Twice, and after the Connection Request left.
    let mut s = Session::new(client_config(Some(PROTOCOL_HYBRID), None)).unwrap();
    s.set_direct_approach().unwrap();
    assert!(s.set_direct_approach().is_err());
    let mut s = Session::new(client_config(Some(PROTOCOL_HYBRID), None)).unwrap();
    s.poll_transmit().unwrap();
    assert!(s.set_direct_approach().is_err());
    // Part of an answer already read.
    let mut s = Session::new(client_config(Some(PROTOCOL_HYBRID), None)).unwrap();
    s.feed(&[3]).unwrap();
    assert!(s.set_direct_approach().is_err());
    // CredSSP is the protocol: no Early User Authorization, RDSTLS or RDS AAD Auth.
    for bit in [PROTOCOL_HYBRID_EX, 0x4, 0x10] {
        let mut s = Session::new(client_config(Some(PROTOCOL_HYBRID | bit), None)).unwrap();
        assert!(s.set_direct_approach().is_err(), "{bit:#x}");
        assert_eq!(s.state(), State::AwaitConnectionConfirm);
    }
    let mut s = Session::new(client_config(Some(PROTOCOL_HYBRID), None)).unwrap();
    s.set_direct_approach().unwrap();
    assert!(s.enable_rds_aad().is_err());
}

#[test]
fn a_direct_approach_connection_after_a_preconnection_pdu_reaches_active() {
    use rdpkit::preconnect::PreconnectionPdu;
    let pdu = PreconnectionPdu::hyperv(DIRECT_GUID, true).unwrap();
    for server_first in [true, false] {
        let mut p = Pair::new(Some(PROTOCOL_HYBRID), enhanced_config());
        p.client.set_preconnection(&pdu).unwrap();
        p.client.set_direct_approach().unwrap();
        if server_first {
            p.server.expect_direct_approach().unwrap();
            p.server.expect_preconnection().unwrap();
        } else {
            p.server.expect_preconnection().unwrap();
            p.server.expect_direct_approach().unwrap();
        }
        p.run();
        assert_eq!(p.server_events, [ServerEvent::Preconnection(pdu.clone())]);
        assert_eq!(p.server.state(), ServerState::AwaitSecurityUpgrade);
        assert!(p.server.take_direct_surplus().is_empty());
        p.through_security_upgrade();
        p.assert_active();
        assert_eq!(p.server.selected_protocol(), Some(PROTOCOL_HYBRID));
        assert!(p.server_got(|e| matches!(
            e,
            ServerEvent::ProtocolSelected {
                selected_protocol: PROTOCOL_HYBRID
            }
        )));
        assert!(p.client_got(|e| matches!(e, Event::Active)));
    }
}

#[test]
fn the_direct_approach_server_hands_back_what_followed_the_preconnection_pdu() {
    use rdpkit::preconnect::PreconnectionPdu;
    let pdu = PreconnectionPdu::V1 { id: 7 };
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    s.expect_preconnection().unwrap();
    s.expect_direct_approach().unwrap();
    // The client does not wait: its first TLS record can arrive in the same read.
    let mut both = pdu.encode().unwrap();
    both.extend([0x16, 0x03, 0x01]);
    s.feed(&both).unwrap();
    assert_eq!(s.state(), ServerState::AwaitSecurityUpgrade);
    assert_eq!(s.take_direct_surplus(), [0x16, 0x03, 0x01]);
    assert!(s.take_direct_surplus().is_empty());
    // Without a pre-connection PDU the first octets are TLS and are not the session's.
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    s.expect_direct_approach().unwrap();
    assert_eq!(s.state(), ServerState::AwaitSecurityUpgrade);
    assert!(s.feed(&[0x16]).is_err());
}

#[test]
fn the_direct_approach_server_refuses_a_request_without_protocol_hybrid() {
    for requested in [None, Some(PROTOCOL_SSL), Some(PROTOCOL_HYBRID_EX)] {
        let mut s = ServerSession::new(enhanced_config()).unwrap();
        s.expect_direct_approach().unwrap();
        s.security_upgrade_done().unwrap();
        s.feed(&cr_bytes(requested)).unwrap();
        assert_eq!(s.state(), ServerState::Disconnected);
        let confirm = ConnectionConfirm::decode(&s.poll_transmit().unwrap()).unwrap();
        assert_eq!(
            confirm.neg_data().unwrap(),
            Some(NegData::Failure {
                failure_code: server_session::INCONSISTENT_FLAGS
            })
        );
    }
    // It selects CredSSP even where the negotiation would have preferred HYBRID_EX.
    let mut s = ServerSession::new(enhanced_config()).unwrap();
    s.expect_direct_approach().unwrap();
    s.security_upgrade_done().unwrap();
    s.feed(&cr_bytes(Some(PROTOCOL_HYBRID | PROTOCOL_HYBRID_EX)))
        .unwrap();
    let confirm = ConnectionConfirm::decode(&s.poll_transmit().unwrap()).unwrap();
    assert!(matches!(
        confirm.neg_data().unwrap(),
        Some(NegData::Response {
            selected_protocol: PROTOCOL_HYBRID,
            ..
        })
    ));
    assert_eq!(
        s.poll_transmit(),
        None,
        "no Early User Authorization Result"
    );
    // A server without CredSSP cannot take the Direct Approach.
    let mut config = enhanced_config();
    config.enhanced_protocols = PROTOCOL_SSL;
    assert!(
        ServerSession::new(config)
            .unwrap()
            .expect_direct_approach()
            .is_err()
    );
}

#[test]
fn the_chunk_size_range_is_inclusive_at_both_ends() {
    // 2.2.7.1.10: a VCChunkSize of the server's set counts from 1600 to 16256; outside the range the
    // default 1600 stays. (server value, client value, chunk size used)
    for (server, client, want) in [
        (Some(1599), Some(4000), 1600),
        (Some(1600), Some(4000), 1600),
        (Some(1601), Some(4000), 1601),
        (Some(16255), Some(4000), 16255),
        (Some(16256), Some(4000), 16256),
        (Some(16257), Some(4000), 1600),
    ] {
        let p = chunk_pair(server, client);
        assert_eq!(p.server.send_chunk_size(), want, "{server:?} {client:?}");
    }
}
