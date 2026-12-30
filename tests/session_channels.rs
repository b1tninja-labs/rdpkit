//! Static virtual channels through the `Session` and the `ChannelHost`: requesting channels in the
//! Client Network Data, learning the assigned ids, sending and receiving chunked traffic, the RAIL
//! capability and Client Info side, and the drivers (`rdpsnd`, `rdpdr`, `rail`, `clip_session`,
//! `dvc_manager`) attached to their channels.
//!
//! The server stream is assembled the way `tests/session_lifecycle.rs` assembles it: the MS-RDPBCGR
//! 4.1.x dumps (Connection Confirm, Connect Initial and Response, Attach User Confirm, Channel Join
//! Confirms, the Demand Active and the finalization PDUs) with the Server Network Data replaced by
//! the ids each test grants, plus hand-built PDUs. The fixtures below are copied from there.
//! Nothing here is captured from a real server: the peer of each driver is the crate's own driver
//! in the server role, or an octet string built from its encoder, so the tests show that the two
//! ends agree, not that Windows agrees.

#![allow(
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::assert_is_empty,
    dead_code,
    unused_imports
)]

use rdpkit::Error;
use rdpkit::caps::{CAPSTYPE_RAIL, CAPSTYPE_WINDOW, CapabilitySet};
use rdpkit::channel::{
    self, CHANNEL_FLAG_FIRST, CHANNEL_FLAG_LAST, CHANNEL_FLAG_RESUME, CHANNEL_FLAG_SUSPEND,
    CHANNEL_PACKET_COMPRESSED, ChannelPduHeader, Reassembler,
};
use rdpkit::channel_host::{
    CLIPRDR_CHANNEL_OPTIONS, ChannelEndpoint, ChannelHost, ClipChannel, DEFAULT_CHANNEL_OPTIONS,
    DriveChannel, DvcChannel, HostError, RailChannel, SndChannel,
};
use rdpkit::clip::{CB_USE_LONG_FORMAT_NAMES, ClipPdu, LongFormatName};
use rdpkit::clip_session::{self, ClipSession, Role};
use rdpkit::dvc::{self, CapsRequest, DvcPdu, DvcReassembler, Sender as DvcSender};
use rdpkit::dvc_manager::{DvcHandler, DvcLimits, DvcManager};
use rdpkit::gcc::{
    ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse, ServerBlock, ServerNetworkData,
    ServerSecurityData,
};
use rdpkit::info::{
    INFO_HIDEF_RAIL_SUPPORTED, INFO_RAIL, InfoPacket, LicenseErrorMessage, Password, SEC_INFO_PKT,
    SEC_LICENSE_PKT, SecurityHeader,
};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, McsResult};
use rdpkit::rail::{
    self, ClientExec, ClientPdu as RailClientPdu, Handshake as RailHandshake, RailClient,
    RemoteProgramsCaps, ServerPdu as RailServerPdu, WString, WindowListCaps, level, window_level,
};
use rdpkit::rdpdr::{self, DriveBackend, NtStatus, OpenRequest, VersionInfo};
use rdpkit::rdpsnd::{self, AudioFormat, Formats, SndClient, SndPdu, Training};
use rdpkit::session::{CapabilityProfile, Config, Event, McsPdu, Session, State, client_info};
use rdpkit::share::{ConfirmActive, DemandActive, SharePdu};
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

/// MS-RDPBCGR 4.1.2, 19 octets.
const CONNECTION_CONFIRM: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00,
];

/// MS-RDPBCGR 4.1.7.
const ATTACH_CONFIRM: [u8; 11] = [
    0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
];

const JOIN_CONF_1007: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xef, 0x03, 0xef,
];

/// MS-RDPBCGR 4.1.8.2.2, channel 1003.
const JOIN_CONF_1003: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xeb, 0x03, 0xeb,
];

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

const LICENSE_DECRYPTED: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";

const USER: u16 = 1007;

const SERVER: u16 = 1002;

const IO: u16 = 1003;

const SHARE_ID: u32 = 0x0001_03ea;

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

fn security_pdu(flags: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    SecurityHeader::basic(flags).encode_into(&mut v);
    v.extend_from_slice(body);
    v
}

const PASSWORD: &str = "hunter2-not-a-real-secret";
const OPT_PRI_HIGH: u32 = 0x0800_0000;
const OPT_PRI_MED: u32 = 0x0400_0000;
const OPT_PRI_LOW: u32 = 0x0200_0000;
const OPT_COMPRESS: u32 = 0x0040_0000;

fn config() -> Config {
    Config {
        connection_request: x224_request(),
        connect_initial: ConnectInitial::decode(&initial_dump()).unwrap(),
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

fn credentials() -> InfoPacket {
    client_info("NTDEV", "eltons", Password::new(PASSWORD))
}

/// The 4.1.4 response with security none and the Server Network Data granting `ids`.
fn connect_response(ids: &[u16]) -> Vec<u8> {
    let rsp = ConnectResponse::decode(&response_dump()).unwrap();
    let mut gcc = ConferenceCreateResponse::decode(&rsp.user_data).unwrap();
    for b in &mut gcc.blocks {
        match b {
            ServerBlock::Security(_) => {
                *b = ServerBlock::Security(ServerSecurityData {
                    encryption_method: 0,
                    encryption_level: 0,
                    server_random: Vec::new(),
                    server_certificate: Vec::new(),
                });
            }
            ServerBlock::Network(_) => {
                *b = ServerBlock::Network(ServerNetworkData {
                    mcs_channel_id: IO,
                    channel_ids: ids.to_vec(),
                });
            }
            _ => {}
        }
    }
    ConnectResponse {
        user_data: gcc.encode().unwrap(),
        ..rsp
    }
    .encode()
    .unwrap()
}

/// The 4.1.13 Demand Active (the share PDU) with `extra` capability sets appended and, when
/// `vc_chunk` is given, the server's `VCChunkSize` set to it.
fn demand_active(extra: Vec<CapabilitySet>, vc_chunk: Option<u32>) -> Vec<u8> {
    let mut da = DemandActive::decode(&hex(DEMAND_ACTIVE)).unwrap();
    for c in &mut da.capabilities {
        if let CapabilitySet::VirtualChannel(v) = c {
            v.vc_chunk_size = vc_chunk;
        }
    }
    // The dump already carries empty RAIL and Window List sets (a server with no Remote
    // Programs); the tests decide what the server advertises.
    da.capabilities.retain(|c| {
        !matches!(c, CapabilitySet::Unknown { cap_type, .. }
            if *cap_type == CAPSTYPE_RAIL || *cap_type == CAPSTYPE_WINDOW)
    });
    da.capabilities.extend(extra);
    da.encode().unwrap()
}

fn unknown_set(encoded: &[u8]) -> CapabilitySet {
    CapabilitySet::Unknown {
        cap_type: u16::from_le_bytes([encoded[0], encoded[1]]),
        data: encoded[4..].to_vec(),
    }
}

/// The packets from the Connection Confirm to the last Channel Join Confirm.
fn join_packets(ids: &[u16]) -> Vec<Vec<u8>> {
    let mut v = vec![
        CONNECTION_CONFIRM.to_vec(),
        connect_response(ids),
        ATTACH_CONFIRM.to_vec(),
        JOIN_CONF_1007.to_vec(),
        JOIN_CONF_1003.to_vec(),
    ];
    v.extend(ids.iter().map(|id| join_confirm(*id)));
    v
}

/// The packets from licensing to the Font Map.
fn activation_packets(da: &[u8]) -> Vec<Vec<u8>> {
    let mut v = vec![indication(
        IO,
        &security_pdu(SEC_LICENSE_PKT, &hex(LICENSE_DECRYPTED)),
    )];
    v.push(indication(IO, da));
    for s in [
        SERVER_SYNC,
        SERVER_COOPERATE,
        SERVER_GRANTED,
        SERVER_FONTMAP,
    ] {
        v.push(indication(IO, &hex(s)));
    }
    v
}

/// What the client sent on a static channel: channel id, `dataPriority`, the reassembled message.
type Sent = (u16, u8, Vec<u8>);

struct H {
    s: Session,
    host: ChannelHost,
    events: Vec<Event>,
    sent: Vec<Vec<u8>>,
    rx: Vec<(u16, Reassembler)>,
    msgs: Vec<Sent>,
    now: u64,
}

impl H {
    fn new(s: Session, host: ChannelHost) -> Self {
        let mut h = Self {
            s,
            host,
            events: Vec::new(),
            sent: Vec::new(),
            rx: Vec::new(),
            msgs: Vec::new(),
            now: 0,
        };
        h.collect();
        h
    }

    fn feed(&mut self, p: &[u8]) {
        self.s.feed(p).unwrap();
        self.settle();
    }

    fn settle(&mut self) {
        while let Some(e) = self.s.poll_event() {
            let consumed = self
                .host
                .handle_event(&mut self.s, self.now, &e)
                .unwrap_or_else(|err| panic!("host: {err}"));
            if !consumed {
                self.events.push(e);
            }
        }
        self.collect();
    }

    fn pump(&mut self) {
        self.host.pump(&mut self.s).unwrap();
        self.collect();
    }

    /// Drain the session's output; reassemble what went out on static channels.
    fn collect(&mut self) {
        while let Some(p) = self.s.poll_transmit() {
            if p.first() == Some(&3) {
                if let Some(Ok(McsPdu::SendData {
                    channel_id,
                    data_priority,
                    user_data,
                    ..
                })) = p.get(7..).map(McsPdu::decode)
                {
                    if self.s.static_channel_name(channel_id).is_some() {
                        let at = if let Some(i) = self.rx.iter().position(|(c, _)| *c == channel_id)
                        {
                            i
                        } else {
                            self.rx.push((channel_id, Reassembler::new(1 << 20)));
                            self.rx.len() - 1
                        };
                        if let Some(m) = self.rx[at].1.push(&user_data).unwrap() {
                            self.msgs.push((channel_id, data_priority, m));
                        }
                    }
                }
            }
            self.sent.push(p);
        }
    }

    /// The messages the client sent on `name` since the last call.
    fn take(&mut self, name: &str) -> Vec<Vec<u8>> {
        let id = self.s.static_channel_id(name).unwrap();
        let (mine, rest): (Vec<Sent>, Vec<Sent>) = core::mem::take(&mut self.msgs)
            .into_iter()
            .partition(|(c, _, _)| *c == id);
        self.msgs = rest;
        mine.into_iter().map(|(_, _, m)| m).collect()
    }

    /// The server sends `msg` on channel `id`, cut into chunks of `chunk` octets.
    fn server_send(&mut self, id: u16, msg: &[u8], chunk: usize) {
        for c in channel::encode_chunks(msg, chunk).unwrap() {
            self.feed(&indication(id, &c));
        }
    }

    fn run(&mut self, packets: &[Vec<u8>]) {
        for p in packets {
            self.feed(p);
        }
    }

    fn confirm_active(&self) -> ConfirmActive {
        self.sent
            .iter()
            .find_map(|p| {
                let McsPdu::SendData { user_data, .. } = McsPdu::decode(p.get(7..)?).ok()? else {
                    return None;
                };
                match SharePdu::decode(&user_data).ok()? {
                    SharePdu::ConfirmActive(c) => Some(c),
                    _ => None,
                }
            })
            .expect("a Confirm Active was sent")
    }

    fn client_info(&self) -> InfoPacket {
        self.sent
            .iter()
            .find_map(|p| {
                let McsPdu::SendData { user_data, .. } = McsPdu::decode(p.get(7..)?).ok()? else {
                    return None;
                };
                let flags = u16::from_le_bytes([*user_data.first()?, *user_data.get(1)?]);
                (flags & SEC_INFO_PKT != 0).then(|| InfoPacket::decode(&user_data[4..]).unwrap())
            })
            .expect("a Client Info was sent")
    }

    /// The Connect Initial's `CS_NET` channels as (name, options).
    fn requested_channels(&self) -> Vec<(String, u32)> {
        let ci = ConnectInitial::decode(&self.sent[1]).unwrap();
        let req = ConferenceCreateRequest::decode(&ci.user_data).unwrap();
        let nets: Vec<_> = req
            .blocks
            .iter()
            .filter_map(|b| match b {
                ClientBlock::Network(n) => Some(n),
                _ => None,
            })
            .collect();
        assert_eq!(nets.len(), 1, "exactly one CS_NET block");
        nets[0]
            .channels
            .iter()
            .map(|c| {
                let end = c.name.iter().position(|b| *b == 0).unwrap();
                (
                    String::from_utf8(c.name[..end].to_vec()).unwrap(),
                    c.options,
                )
            })
            .collect()
    }
}

/// A session with the credentials set, and a plain host.
fn session() -> Session {
    let mut s = Session::new(config()).unwrap();
    s.set_client_info(credentials()).unwrap();
    s
}

/// A session that requested `channels` itself and ran to the last Channel Join Confirm.
fn joined(channels: &[(&str, u32)], ids: &[u16], da: &[u8]) -> H {
    let mut s = session();
    s.set_static_channels(channels).unwrap();
    let mut h = H::new(s, ChannelHost::new());
    h.run(&join_packets(ids));
    assert_eq!(h.s.state(), State::AwaitDemandActive);
    h.run(&activation_packets(da));
    assert_eq!(h.s.state(), State::Active);
    h
}

// ---- the client side of CS_NET and the join ---------------------------------------------------

#[test]
fn requested_channels_replace_the_cs_net_block_and_the_assigned_ids_are_learned() {
    let mut s = session();
    s.set_static_channels(&[("alpha", 0xC000_0000), ("beta", 0x8000_0000 | OPT_PRI_MED)])
        .unwrap();
    let mut h = H::new(s, ChannelHost::new());
    h.feed(&CONNECTION_CONFIRM);
    // The dump asked for rdpdr, cliprdr and rdpsnd; the setter replaced the list.
    assert_eq!(
        h.requested_channels(),
        vec![
            ("alpha".to_string(), 0xC000_0000),
            ("beta".to_string(), 0x8000_0000 | OPT_PRI_MED)
        ]
    );
    // Nothing is known until the Connect Response.
    assert_eq!(h.s.static_channel_id("alpha"), None);
    h.feed(&connect_response(&[1010, 1004]));
    assert_eq!(h.s.static_channel_id("alpha"), Some(1010));
    assert_eq!(h.s.static_channel_id("beta"), Some(1004));
    assert_eq!(h.s.static_channel_id("gamma"), None);
    assert_eq!(h.s.static_channel_name(1004).as_deref(), Some("beta"));
    assert_eq!(
        h.s.static_channels(),
        vec![("alpha".to_string(), 1010), ("beta".to_string(), 1004)]
    );
    assert!(h.events.iter().any(|e| matches!(
        e,
        Event::BasicSettingsExchanged { static_channel_ids, .. } if *static_channel_ids == vec![1010, 1004]
    )));
    // The Channel Join exchange: user, I/O, then the static channels in the server's order; each
    // request is only sent after the previous confirm.
    h.feed(&ATTACH_CONFIRM);
    h.feed(&JOIN_CONF_1007);
    h.feed(&JOIN_CONF_1003);
    h.feed(&join_confirm(1010));
    h.feed(&join_confirm(1004));
    assert_eq!(h.s.state(), State::AwaitDemandActive);
    let joined: Vec<u16> = h
        .events
        .iter()
        .filter_map(|e| match e {
            Event::ChannelJoined { channel_id } => Some(*channel_id),
            _ => None,
        })
        .collect();
    assert_eq!(joined, vec![1007, 1003, 1010, 1004]);
    // A confirm for a channel that was not asked for fails the session.
    let mut bad = H::new(
        {
            let mut s = session();
            s.set_static_channels(&[("alpha", 0)]).unwrap();
            s
        },
        ChannelHost::new(),
    );
    bad.run(&join_packets(&[1010])[..5]);
    assert!(bad.s.feed(&join_confirm(1011)).is_err());
}

#[test]
fn the_channel_list_is_validated_and_only_settable_before_the_connect_initial() {
    let mut s = session();
    for bad in ["", "toolongname", "sp ace", "caf\u{e9}", "nul\0x"] {
        assert_eq!(
            s.set_static_channels(&[(bad, 0)]),
            Err(Error::Invalid("static channel name")),
            "{bad:?}"
        );
    }
    assert_eq!(
        s.set_static_channels(&[("dup", 0), ("dup", 0)]),
        Err(Error::Invalid("static channel requested twice"))
    );
    let names: Vec<String> = (0..32).map(|i| format!("ch{i}")).collect();
    let many: Vec<(&str, u32)> = names.iter().map(|n| (n.as_str(), 0)).collect();
    assert!(s.set_static_channels(&many).is_err());
    assert!(s.set_static_channels(&many[..31]).is_ok());
    // CHANNEL_OPTION_COMPRESS is a request: it is accepted, and whether the session compresses
    // is decided against the server's Virtual Channel set when it sends.
    assert!(s.set_static_channels(&[("zip", OPT_COMPRESS)]).is_ok());
    // A refused call leaves the previous list in place.
    s.set_static_channels(&[("keep", 0)]).unwrap();
    assert!(
        s.set_static_channels(&[("zip", OPT_COMPRESS), ("zip", 0)])
            .is_err()
    );
    let mut h = H::new(s, ChannelHost::new());
    h.feed(&CONNECTION_CONFIRM);
    assert_eq!(h.requested_channels(), vec![("keep".to_string(), 0)]);
    // Too late now.
    assert!(h.s.set_static_channels(&[("late", 0)]).is_err());
    assert!(
        h.s.set_remote_programs(
            RemoteProgramsCaps {
                rail_support_level: level::SUPPORTED
            },
            WindowListCaps {
                wnd_support_level: window_level::SUPPORTED,
                num_icon_caches: 1,
                num_icon_cache_entries: 1
            },
            false
        )
        .is_err()
    );
}

#[test]
fn a_connect_response_with_another_number_of_channels_is_refused() {
    let mut s = session();
    s.set_static_channels(&[("alpha", 0), ("beta", 0)]).unwrap();
    let mut h = H::new(s, ChannelHost::new());
    h.feed(&CONNECTION_CONFIRM);
    assert!(h.s.feed(&connect_response(&[1004])).is_err());
}

// ---- sending and receiving -------------------------------------------------------------------

#[test]
fn send_channel_chunks_by_name_and_reassembles_what_the_server_sends() {
    let mut h = joined(
        &[("alpha", 0), ("beta", 0)],
        &[1004, 1005],
        &demand_active(vec![], None),
    );
    // Server to client: a message in six chunks arrives whole, on the right channel.
    let msg: Vec<u8> = (0..40u8).collect();
    for c in channel::encode_chunks(&msg, 8).unwrap() {
        h.feed(&indication(1005, &c));
    }
    let data: Vec<_> = h
        .events
        .iter()
        .filter_map(|e| match e {
            Event::ChannelData { channel_id, data } => Some((*channel_id, data.clone())),
            _ => None,
        })
        .collect();
    assert_eq!(data, vec![(1005, msg.clone())]);
    // Client to server: 4000 octets go out as 1600 + 1600 + 800, FIRST, middle, LAST, and the
    // chunked ones carry SHOW_PROTOCOL (3.1.5.2.1).
    let big: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
    h.s.send_channel("beta", &big).unwrap();
    let mut raw: Vec<Vec<u8>> = Vec::new();
    while let Some(p) = h.s.poll_transmit() {
        raw.push(p);
    }
    assert_eq!(raw.len(), 3);
    let mut flags = Vec::new();
    let mut total = Vec::new();
    for p in &raw {
        let McsPdu::SendData {
            channel_id,
            user_data,
            data_priority,
            ..
        } = McsPdu::decode(&p[7..]).unwrap()
        else {
            panic!("not a Send Data Request");
        };
        assert_eq!(channel_id, 1005);
        assert_eq!(data_priority, 1);
        let (hd, d) = ChannelPduHeader::decode(&user_data).unwrap();
        assert_eq!(hd.length, 4000);
        assert!(d.len() <= 1600);
        flags.push(hd.flags);
        total.extend_from_slice(d);
    }
    assert_eq!(total, big);
    assert_eq!(flags[0] & 3, CHANNEL_FLAG_FIRST);
    assert_eq!(flags[1] & 3, 0);
    assert_eq!(flags[2] & 3, CHANNEL_FLAG_LAST);
    // 3.1.5.2.1 says SHOW_PROTOCOL on every chunk; Windows Server 2025 ended a channel that got the flag
    // without having asked for the option, so it goes out only for a channel that asked
    // (`the_show_protocol_flag_follows_the_channel_option`).
    assert!(flags.iter().all(|f| f & 0x10 == 0));
    // A message that fits is one chunk with FIRST and LAST.
    h.s.send_channel("alpha", b"x").unwrap();
    let one = h.s.poll_transmit().unwrap();
    let McsPdu::SendData {
        channel_id,
        user_data,
        ..
    } = McsPdu::decode(&one[7..]).unwrap()
    else {
        panic!()
    };
    assert_eq!(channel_id, 1004);
    assert_eq!(
        ChannelPduHeader::decode(&user_data).unwrap().0.flags,
        CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST
    );
    // Unknown names and unjoined sessions are refused.
    assert!(h.s.send_channel("gamma", b"x").is_err());
    let mut early = session();
    assert!(early.send_channel("alpha", b"x").is_err());
}

#[test]
fn pre_chunked_traffic_is_checked_before_any_chunk_is_queued() {
    let mut h = joined(&[("alpha", 0)], &[1004], &demand_active(vec![], None));
    let good = channel::encode_chunks(&vec![7u8; 3000], 1600).unwrap();
    assert_eq!(good.len(), 2);
    // Too much data for the chunk size.
    let oversize = channel::encode_chunks(&vec![7u8; 3000], 3000).unwrap();
    assert_eq!(
        h.s.send_channel_chunks("alpha", &oversize),
        Err(Error::TooLong("channel chunk"))
    );
    // A chunk that claims compression: the whole call is refused, the good chunk first in the
    // list is not sent.
    let mut compressed = good[0].clone();
    compressed[4..8].copy_from_slice(
        &(ChannelPduHeader::decode(&good[0]).unwrap().0.flags | CHANNEL_PACKET_COMPRESSED)
            .to_le_bytes(),
    );
    assert_eq!(
        h.s.send_channel_chunks("alpha", &[good[1].clone(), compressed]),
        Err(Error::Unsupported("compressed channel chunk"))
    );
    assert_eq!(h.s.poll_transmit(), None);
    assert!(h.s.send_channel_chunks("alpha", &[vec![0; 3]]).is_err());
    assert!(h.s.send_channel_chunks("nope", &good).is_err());
    h.s.send_channel_chunks("alpha", &good).unwrap();
    assert!(h.s.poll_transmit().is_some());
    assert!(h.s.poll_transmit().is_some());
    assert_eq!(h.s.poll_transmit(), None);
}

#[test]
fn channel_options_choose_the_mcs_priority() {
    let mut h = joined(
        &[
            ("hi", OPT_PRI_HIGH),
            ("med", OPT_PRI_MED),
            ("lo", OPT_PRI_LOW),
            ("none", 0),
        ],
        &[1004, 1005, 1006, 1007],
        &demand_active(vec![], None),
    );
    for n in ["hi", "med", "lo", "none"] {
        h.s.send_channel(n, b"p").unwrap();
    }
    h.collect();
    let got: Vec<u8> = h.msgs.iter().map(|(_, p, _)| *p).collect();
    // T.125 DataPriority: top 0, high 1, medium 2, low 3; no option keeps the old `high`.
    assert_eq!(got, vec![1, 2, 3, 1]);
}

#[test]
fn the_send_chunk_size_follows_both_virtual_channel_capability_sets() {
    let with_client = |c: Option<u32>, server: Option<u32>| -> usize {
        let mut cfg = config();
        if let Some(c) = c {
            cfg.capabilities = CapabilityProfile::bitmap_only()
                .with_virtual_channel_chunk(c)
                .build(1024, 768)
                .unwrap();
        }
        let mut s = Session::new(cfg).unwrap();
        s.set_client_info(credentials()).unwrap();
        s.set_static_channels(&[("alpha", 0)]).unwrap();
        let mut h = H::new(s, ChannelHost::new());
        h.run(&join_packets(&[1004]));
        h.run(&activation_packets(&demand_active(vec![], server)));
        h.s.send_chunk_size()
    };
    assert_eq!(with_client(Some(4000), Some(4000)), 4000);
    assert_eq!(with_client(Some(1600), Some(16256)), 16256);
    // Only one side advertised a size: 1600.
    assert_eq!(with_client(None, Some(4000)), 1600);
    assert_eq!(with_client(Some(4000), None), 1600);
    assert_eq!(with_client(None, None), 1600);
    // A server value outside 1600..=16256 is not used.
    assert_eq!(with_client(Some(4000), Some(1599)), 1600);
    assert_eq!(with_client(Some(4000), Some(16257)), 1600);
    // The chunks on the wire are bounded by it.
    let mut cfg = config();
    cfg.capabilities = CapabilityProfile::bitmap_only()
        .with_virtual_channel_chunk(4000)
        .build(1024, 768)
        .unwrap();
    let mut s = Session::new(cfg).unwrap();
    s.set_client_info(credentials()).unwrap();
    s.set_static_channels(&[("alpha", 0)]).unwrap();
    let mut h = H::new(s, ChannelHost::new());
    h.run(&join_packets(&[1004]));
    h.run(&activation_packets(&demand_active(vec![], Some(4000))));
    h.s.send_channel("alpha", &vec![1u8; 9000]).unwrap();
    let mut sizes = Vec::new();
    while let Some(p) = h.s.poll_transmit() {
        let McsPdu::SendData { user_data, .. } = McsPdu::decode(&p[7..]).unwrap() else {
            panic!()
        };
        sizes.push(user_data.len() - 8);
    }
    assert_eq!(sizes, vec![4000, 4000, 1000]);
}

#[test]
fn suspend_and_resume_flags_are_tracked_and_compressed_chunks_fail() {
    let mut h = joined(&[("alpha", 0)], &[1004], &demand_active(vec![], None));
    assert!(!h.s.channels_suspended());
    let control = |flags: u32| {
        let mut v = ChannelPduHeader { length: 0, flags }.encode().to_vec();
        v.extend_from_slice(&[]);
        v
    };
    // A SUSPEND chunk with no data is control, not a message.
    h.feed(&indication(1004, &control(CHANNEL_FLAG_SUSPEND)));
    assert!(h.s.channels_suspended());
    assert!(
        h.events
            .iter()
            .all(|e| !matches!(e, Event::ChannelData { .. }))
    );
    h.feed(&indication(1004, &control(CHANNEL_FLAG_RESUME)));
    assert!(!h.s.channels_suspended());
    // Data still flows while suspended: the flag is informational.
    h.feed(&indication(1004, &control(CHANNEL_FLAG_SUSPEND)));
    for c in channel::encode_chunks(b"still here", 100).unwrap() {
        h.feed(&indication(1004, &c));
    }
    assert!(
        h.events
            .iter()
            .any(|e| matches!(e, Event::ChannelData { data, .. } if data == b"still here"))
    );
    // Bulk compression is refused (this end never advertised it).
    let mut compressed = ChannelPduHeader {
        length: 4,
        flags: CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | CHANNEL_PACKET_COMPRESSED,
    }
    .encode()
    .to_vec();
    compressed.extend_from_slice(&[1, 2, 3, 4]);
    assert_eq!(
        h.s.feed(&indication(1004, &compressed)),
        Err(Error::Unsupported("compressed channel chunk"))
    );
}

// ---- the ChannelHost -------------------------------------------------------------------------

fn pcm() -> AudioFormat {
    AudioFormat::pcm(2, 44100, 16).unwrap()
}

fn snd_client() -> SndChannel {
    SndChannel::new(
        SndClient::new(rdpsnd::Policy {
            formats: vec![pcm()],
            ..rdpsnd::Policy::default()
        })
        .unwrap(),
    )
}

fn clip_client() -> ClipChannel {
    ClipChannel::new(
        ClipSession::new(
            Role::Client,
            clip_session::Policy {
                general_flags: CB_USE_LONG_FORMAT_NAMES,
                ..clip_session::Policy::default()
            },
        )
        .unwrap(),
    )
}

/// Replies the server's side of each DVC with: the payload reversed.
struct Reverse;

impl DvcHandler for Reverse {
    fn open(&mut self, _channel_id: u32, _priority: u8) -> bool {
        true
    }
    fn message(&mut self, _channel_id: u32, data: &[u8]) -> Vec<Vec<u8>> {
        let mut v = data.to_vec();
        v.reverse();
        vec![v]
    }
    fn closed(&mut self, _channel_id: u32) {}
}

fn dvc_client() -> DvcChannel {
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(b"testdvc", Box::new(Reverse)).unwrap();
    DvcChannel::new(m)
}

fn host_of_three() -> ChannelHost {
    let mut host = ChannelHost::new();
    host.attach("RDPSND", Box::new(snd_client())).unwrap();
    host.attach("CLIPRDR", Box::new(clip_client())).unwrap();
    host.attach("drdynvc", Box::new(dvc_client())).unwrap();
    host
}

/// Run the clipboard exchange between the client behind `h` and `server` until quiet; return the
/// server's events.
fn clip_exchange(
    h: &mut H,
    server: &mut ClipSession,
    first: Vec<ClipPdu>,
) -> Vec<clip_session::Event> {
    let id = h.s.static_channel_id("CLIPRDR").unwrap();
    let mut events = Vec::new();
    let mut to_client = first;
    for _ in 0..6 {
        for pdu in to_client.drain(..) {
            h.server_send(id, &pdu.encode().unwrap(), 11);
        }
        for m in h.take("CLIPRDR") {
            let out = server.receive_bytes(&m).unwrap();
            events.extend(out.events);
            to_client.extend(out.send);
        }
        if to_client.is_empty() {
            break;
        }
    }
    events
}

#[test]
fn channel_names_go_out_in_lower_case_and_are_found_in_any_case() {
    // The names of the drivers, as the Connect Initial of MS-RDPBCGR 4.1.3 spells them.
    let mut host = ChannelHost::new();
    host.attach(SndChannel::NAME, Box::new(snd_client()))
        .unwrap();
    host.attach(ClipChannel::NAME, Box::new(clip_client()))
        .unwrap();
    assert_eq!(
        (SndChannel::NAME, ClipChannel::NAME, RailChannel::NAME),
        ("rdpsnd", "cliprdr", "rail")
    );
    assert_eq!(DriveChannel::<NoFiles>::NAME, "rdpdr");
    assert!(host.endpoint::<SndChannel>("RDPSND").is_some());
    assert!(host.endpoint_mut::<ClipChannel>("CLIPRDR").is_some());
    assert!(
        host.attach("CLIPRDR", Box::new(clip_client())).is_err(),
        "one channel under two spellings"
    );

    let mut s = session();
    assert!(
        s.set_static_channels(&[("cliprdr", 0), ("CLIPRDR", 0)])
            .is_err()
    );
    host.configure(&mut s).unwrap();
    let mut h = H::new(s, host);
    h.feed(&CONNECTION_CONFIRM);
    assert_eq!(
        h.requested_channels(),
        vec![
            ("rdpsnd".to_string(), DEFAULT_CHANNEL_OPTIONS),
            ("cliprdr".to_string(), CLIPRDR_CHANNEL_OPTIONS),
        ]
    );
    h.run(&join_packets(&[1004, 1005])[1..]);
    assert_eq!(h.s.static_channel_id("CLIPRDR"), Some(1005));
    assert_eq!(h.s.static_channel_id("RdpSnd"), Some(1004));
}

#[test]
fn a_caller_s_rail_channel_in_another_case_is_not_requested_twice() {
    let mut s = session();
    s.set_static_channels(&[("RAIL", 0)]).unwrap();
    s.set_remote_programs(rail_caps(), window_caps(), true)
        .unwrap();
    let mut h = H::new(s, ChannelHost::new());
    h.feed(&CONNECTION_CONFIRM);
    assert_eq!(h.requested_channels(), vec![("RAIL".to_string(), 0)]);
}

#[test]
fn two_static_channels_and_a_dynamic_channel_run_end_to_end_through_the_host() {
    let mut s = session();
    let host = host_of_three();
    host.configure(&mut s).unwrap();
    let mut h = H::new(s, host);

    h.feed(&CONNECTION_CONFIRM);
    // The host asked for its three channels, in attach order, with its options.
    assert_eq!(
        h.requested_channels(),
        vec![
            ("RDPSND".to_string(), DEFAULT_CHANNEL_OPTIONS),
            ("CLIPRDR".to_string(), CLIPRDR_CHANNEL_OPTIONS),
            ("drdynvc".to_string(), DEFAULT_CHANNEL_OPTIONS),
        ]
    );
    let ids = [1004, 1005, 1006];
    h.run(&join_packets(&ids)[1..]);
    assert_eq!(
        h.s.static_channels(),
        vec![
            ("RDPSND".to_string(), 1004),
            ("CLIPRDR".to_string(), 1005),
            ("drdynvc".to_string(), 1006)
        ]
    );
    h.run(&activation_packets(&demand_active(vec![], None)));
    assert_eq!(h.s.state(), State::Active);

    // ---- RDPSND: formats and training, the server's PDUs cut into 8-octet chunks.
    let snd = 1004;
    let formats = SndPdu::Formats(Formats {
        flags: 0,
        volume: 0,
        pitch: 0,
        dgram_port: 0,
        last_block_confirmed: 0,
        version: 8,
        formats: vec![pcm()],
    });
    h.server_send(snd, &formats.encode().unwrap(), 8);
    let replies: Vec<SndPdu> = h
        .take("RDPSND")
        .iter()
        .map(|m| SndPdu::decode(m).unwrap())
        .collect();
    assert!(
        matches!(&replies[0], SndPdu::Formats(f) if f.formats == vec![pcm()] && f.version == 8)
    );
    assert!(matches!(&replies[1], SndPdu::QualityMode(_)));
    let training = Training::new(0x1234, vec![1, 2, 3, 4, 5, 6, 7, 8]).unwrap();
    h.server_send(
        snd,
        &SndPdu::Training(training.clone()).encode().unwrap(),
        5,
    );
    let replies: Vec<SndPdu> = h
        .take("RDPSND")
        .iter()
        .map(|m| SndPdu::decode(m).unwrap())
        .collect();
    assert_eq!(replies, vec![SndPdu::Training(training.confirm())]);
    let events = h
        .host
        .endpoint_mut::<SndChannel>("RDPSND")
        .unwrap()
        .take_events();
    assert!(events.iter().any(|e| matches!(
        e,
        rdpsnd::Event::Negotiated {
            server_version: 8,
            ..
        }
    )));

    // ---- CLIPRDR: the initialization sequence, then a copy from the client.
    let mut server = ClipSession::new(
        Role::Server,
        clip_session::Policy {
            general_flags: CB_USE_LONG_FORMAT_NAMES,
            ..clip_session::Policy::default()
        },
    )
    .unwrap();
    let first = server.start().unwrap();
    let events = clip_exchange(&mut h, &mut server, first);
    assert!(
        events
            .iter()
            .any(|e| matches!(e, clip_session::Event::PeerCapabilities { .. }))
    );
    assert!(
        h.host
            .endpoint::<ClipChannel>("CLIPRDR")
            .unwrap()
            .session()
            .is_active()
    );
    // A local copy: the PDU goes through the adapter and the host's pump.
    {
        let ch = h.host.endpoint_mut::<ClipChannel>("CLIPRDR").unwrap();
        let pdu = ch
            .session_mut()
            .local_copy(&[LongFormatName {
                format_id: 13,
                name: String::new(),
            }])
            .unwrap();
        ch.send(&pdu).unwrap();
    }
    h.pump();
    let msgs = h.take("CLIPRDR");
    assert_eq!(msgs.len(), 1);
    let out = server.receive_bytes(&msgs[0]).unwrap();
    assert!(out.events.iter().any(
        |e| matches!(e, clip_session::Event::RemoteFormats(f) if f.len() == 1 && f[0].id == 13)
    ));

    // ---- drdynvc: capabilities, create, data both ways, close.
    let dvc_id = 1006;
    let caps = DvcPdu::CapsRequest(CapsRequest::V2([0x3333, 0x1111, 0x0a3d, 0x04a7]));
    h.server_send(dvc_id, &caps.encode().unwrap(), 4);
    let replies = h.take("drdynvc");
    assert_eq!(
        DvcPdu::decode(&replies[0], DvcSender::Client).unwrap(),
        DvcPdu::CapsResponse { version: 2 }
    );
    let create = DvcPdu::CreateRequest {
        channel_id: 3,
        priority: 0,
        name: b"testdvc".to_vec(),
    };
    h.server_send(dvc_id, &create.encode().unwrap(), 1600);
    let replies = h.take("drdynvc");
    assert_eq!(
        DvcPdu::decode(&replies[0], DvcSender::Client).unwrap(),
        DvcPdu::CreateResponse {
            channel_id: 3,
            status: 0
        }
    );
    // The server sends 40 octets in several DVC PDUs; the handler's reversed echo comes back.
    let payload: Vec<u8> = (1..=40).collect();
    for pdu in dvc::fragment(3, &payload, 16).unwrap() {
        h.server_send(dvc_id, &pdu.encode().unwrap(), 1600);
    }
    let mut back = DvcReassembler::new(3, 1 << 20);
    let mut echoed = None;
    for m in h.take("drdynvc") {
        let pdu = DvcPdu::decode(&m, DvcSender::Client).unwrap();
        if let Some(d) = back.push(&pdu).unwrap() {
            echoed = Some(d);
        }
    }
    let mut want = payload.clone();
    want.reverse();
    assert_eq!(echoed, Some(want));
    // A message the client starts.
    h.host
        .endpoint_mut::<DvcChannel>("drdynvc")
        .unwrap()
        .queue_message(3, b"from the client")
        .unwrap();
    h.pump();
    let msgs = h.take("drdynvc");
    assert_eq!(msgs.len(), 1);
    assert_eq!(
        DvcPdu::decode(&msgs[0], DvcSender::Client).unwrap(),
        DvcPdu::Data {
            channel_id: 3,
            data: b"from the client".to_vec()
        }
    );
    h.server_send(
        dvc_id,
        &DvcPdu::Close { channel_id: 3 }.encode().unwrap(),
        1600,
    );
    assert!(
        !h.host
            .endpoint::<DvcChannel>("drdynvc")
            .unwrap()
            .manager()
            .is_open(3)
    );

    // Everything the host owns was consumed: no raw channel data and no decoded DVC events
    // reached the caller, and nothing is left queued.
    assert!(h.events.iter().all(|e| !matches!(
        e,
        Event::ChannelData { .. } | Event::Dvc(_) | Event::DvcMessage { .. }
    )));
    assert_eq!(h.host.queued(), 0);
}

#[test]
fn a_channel_nobody_attached_is_left_to_the_caller_and_the_drdynvc_decoding_is_the_default() {
    let mut s = session();
    s.set_static_channels(&[("RDPSND", 0), ("other", 0), ("drdynvc", 0)])
        .unwrap();
    let mut host = ChannelHost::new();
    host.attach("RDPSND", Box::new(snd_client())).unwrap();
    let mut h = H::new(s, host);
    h.run(&join_packets(&[1004, 1005, 1006]));
    h.run(&activation_packets(&demand_active(vec![], None)));
    h.server_send(1005, b"opaque", 4);
    assert!(
        h.events.iter().any(
            |e| matches!(e, Event::ChannelData { channel_id: 1005, data } if data == b"opaque")
        )
    );
    // Without `set_raw_dvc` the session decodes drdynvc itself, as before.
    let caps = DvcPdu::CapsRequest(CapsRequest::V1);
    h.server_send(1006, &caps.encode().unwrap(), 1600);
    assert!(
        h.events
            .iter()
            .any(|e| matches!(e, Event::Dvc(DvcPdu::CapsRequest(_))))
    );
}

#[test]
fn the_host_validates_names_and_reports_a_driver_error_without_dropping_the_rest() {
    let mut host = ChannelHost::new();
    assert!(matches!(
        host.attach("", Box::new(snd_client())),
        Err(HostError::Attach(_))
    ));
    assert!(matches!(
        host.attach("waytoolong", Box::new(snd_client())),
        Err(HostError::Attach(_))
    ));
    host.attach("RDPSND", Box::new(snd_client())).unwrap();
    assert!(matches!(
        host.attach("RDPSND", Box::new(snd_client())),
        Err(HostError::Attach(_))
    ));
    assert!(host.endpoint::<ClipChannel>("RDPSND").is_none());
    assert!(host.endpoint::<SndChannel>("RDPSND").is_some());
    assert!(host.endpoint::<SndChannel>("nope").is_none());

    let mut s = session();
    host.configure(&mut s).unwrap();
    let mut h = H::new(s, host);
    h.run(&join_packets(&[1004]));
    h.run(&activation_packets(&demand_active(vec![], None)));
    // A Training PDU before the formats is a protocol error of the driver.
    let training = SndPdu::Training(Training::new(1, vec![0; 4]).unwrap());
    for c in channel::encode_chunks(&training.encode().unwrap(), 1600).unwrap() {
        h.s.feed(&indication(1004, &c)).unwrap();
    }
    let ev = h.s.poll_event().unwrap();
    assert!(matches!(ev, Event::ChannelData { .. }));
    let err = h.host.handle_event(&mut h.s, 0, &ev).unwrap_err();
    assert!(matches!(&err, HostError::Endpoint { channel, .. } if channel == "RDPSND"));
    assert!(err.to_string().contains("RDPSND"));
}

#[test]
fn output_waits_until_the_session_can_send_it() {
    let mut s = session();
    let mut host = ChannelHost::new();
    host.attach("CLIPRDR", Box::new(clip_client())).unwrap();
    host.configure(&mut s).unwrap();
    let mut h = H::new(s, host);
    // Queue a PDU on the adapter before anything is joined.
    h.host
        .endpoint_mut::<ClipChannel>("CLIPRDR")
        .unwrap()
        .send(&ClipPdu::MonitorReady)
        .unwrap();
    h.pump();
    assert!(h.msgs.is_empty());
    h.run(&join_packets(&[1004]));
    // The joined session can send now; the next pump delivers it.
    h.pump();
    assert_eq!(h.host.queued(), 0);
    let got = h.take("CLIPRDR");
    assert_eq!(got, vec![ClipPdu::MonitorReady.encode().unwrap()]);
}

// ---- RAIL ------------------------------------------------------------------------------------

fn rail_caps() -> RemoteProgramsCaps {
    RemoteProgramsCaps {
        rail_support_level: level::SUPPORTED | level::HANDSHAKE_EX_SUPPORTED,
    }
}

fn window_caps() -> WindowListCaps {
    WindowListCaps {
        wnd_support_level: window_level::SUPPORTED_EX,
        num_icon_caches: 3,
        num_icon_cache_entries: 12,
    }
}

#[test]
fn remote_programs_adds_the_channel_the_flags_and_the_capability_sets() {
    let server_rail = RemoteProgramsCaps {
        rail_support_level: level::SUPPORTED | level::SHELL_INTEGRATION_SUPPORTED,
    };
    let server_window = WindowListCaps {
        wnd_support_level: window_level::SUPPORTED,
        num_icon_caches: 2,
        num_icon_cache_entries: 5,
    };
    let da = demand_active(
        vec![
            unknown_set(&server_rail.encode().unwrap()),
            unknown_set(&server_window.encode().unwrap()),
        ],
        None,
    );
    // The caller's list has no RAIL channel: the session appends it.
    let mut s = session();
    s.set_static_channels(&[("other", 0)]).unwrap();
    s.set_remote_programs(rail_caps(), window_caps(), true)
        .unwrap();
    let mut h = H::new(s, ChannelHost::new());
    h.feed(&CONNECTION_CONFIRM);
    let requested = h.requested_channels();
    assert_eq!(requested.len(), 2);
    assert_eq!(requested[0], ("other".to_string(), 0));
    assert_eq!(requested[1].0, "rail");
    h.run(&join_packets(&[1004, 1005])[1..]);
    assert_eq!(h.s.static_channel_id("RAIL"), Some(1005));
    h.run(&activation_packets(&da));

    // INFO_RAIL and INFO_HIDEF_RAIL_SUPPORTED in the Client Info.
    let info = h.client_info();
    assert_eq!(info.flags & INFO_RAIL, INFO_RAIL);
    assert_eq!(
        info.flags & INFO_HIDEF_RAIL_SUPPORTED,
        INFO_HIDEF_RAIL_SUPPORTED
    );
    // Both sets in the Confirm Active: Remote Programs as asked, Window List as the minimum of
    // the two (3.2.5.1.4: icon caches never above the server's).
    let ca = h.confirm_active();
    let rail_set = ca
        .capabilities
        .iter()
        .filter(
            |c| matches!(c, CapabilitySet::Unknown { cap_type, .. } if *cap_type == CAPSTYPE_RAIL),
        )
        .count();
    assert_eq!(rail_set, 1);
    assert!(
        ca.capabilities
            .contains(&unknown_set(&rail_caps().encode().unwrap()))
    );
    let confirmed = WindowListCaps {
        wnd_support_level: window_level::SUPPORTED,
        num_icon_caches: 2,
        num_icon_cache_entries: 5,
    };
    assert!(
        ca.capabilities
            .contains(&unknown_set(&confirmed.encode().unwrap()))
    );
    // The server's sets are kept for the RAIL policy.
    assert_eq!(h.s.server_remote_programs(), Some(server_rail));
    assert_eq!(h.s.server_window_list(), Some(server_window));
}

#[test]
fn without_remote_programs_there_is_no_flag_no_channel_and_no_set() {
    let h = joined(&[("other", 0)], &[1004], &demand_active(vec![], None));
    assert_eq!(
        h.client_info().flags & (INFO_RAIL | INFO_HIDEF_RAIL_SUPPORTED),
        0
    );
    assert!(h
        .confirm_active()
        .capabilities
        .iter()
        .all(|c| !matches!(c, CapabilitySet::Unknown { cap_type, .. } if *cap_type == CAPSTYPE_RAIL || *cap_type == CAPSTYPE_WINDOW)));
    assert_eq!(h.s.static_channel_id("RAIL"), None);
    assert_eq!(h.s.server_remote_programs(), None);
    // Without the HiDef request only INFO_RAIL is set.
    let mut s = session();
    s.set_static_channels(&[("other", 0)]).unwrap();
    s.set_remote_programs(rail_caps(), window_caps(), false)
        .unwrap();
    let mut h = H::new(s, ChannelHost::new());
    h.run(&join_packets(&[1004, 1005]));
    h.run(&activation_packets(&demand_active(vec![], None)));
    let flags = h.client_info().flags;
    assert_eq!(flags & INFO_RAIL, INFO_RAIL);
    assert_eq!(flags & INFO_HIDEF_RAIL_SUPPORTED, 0);
    // The request is validated when it is made.
    let mut s = session();
    assert!(
        s.set_remote_programs(
            RemoteProgramsCaps {
                rail_support_level: 0x8000_0000 | level::SUPPORTED
            },
            window_caps(),
            false
        )
        .is_err()
    );
}

#[test]
fn rail_runs_through_the_host_handshake_and_execute() {
    let mut s = session();
    let mut host = ChannelHost::new();
    host.attach(
        "RAIL",
        Box::new(RailChannel::new(RailClient::new(rail::Policy {
            build_number: 7601,
            ..rail::Policy::default()
        }))),
    )
    .unwrap();
    host.configure(&mut s).unwrap();
    s.set_remote_programs(rail_caps(), window_caps(), false)
        .unwrap();
    let mut h = H::new(s, host);
    h.run(&join_packets(&[1004]));
    // The host started the client when the channels were joined.
    assert_eq!(
        h.host
            .endpoint::<RailChannel>("RAIL")
            .unwrap()
            .client()
            .state(),
        rail::ClientState::AwaitingHandshake
    );
    h.run(&activation_packets(&demand_active(vec![], None)));
    // The RAIL channel is the only one requested: the setter did not add a second.
    assert_eq!(h.requested_channels().len(), 1);

    let hs = RailServerPdu::Handshake(RailHandshake { build_number: 9600 });
    h.server_send(1004, &hs.encode().unwrap(), 3);
    let replies: Vec<RailClientPdu> = h
        .take("RAIL")
        .iter()
        .map(|m| RailClientPdu::decode(m).unwrap())
        .collect();
    assert!(matches!(&replies[0], RailClientPdu::Handshake(h) if h.build_number == 7601));
    assert!(matches!(&replies[1], RailClientPdu::Status(_)));
    let events = h
        .host
        .endpoint_mut::<RailChannel>("RAIL")
        .unwrap()
        .take_events();
    assert!(events.iter().any(|e| matches!(
        e,
        rail::Event::Handshake {
            build_number: 9600,
            ..
        }
    )));

    let exec = RailClientPdu::Exec(ClientExec {
        flags: 0,
        exe_or_file: WString::from_text("calc.exe"),
        working_dir: WString::from_text(""),
        arguments: WString::from_text(""),
    });
    h.host
        .endpoint_mut::<RailChannel>("RAIL")
        .unwrap()
        .send(0, &exec)
        .unwrap();
    h.pump();
    let sent = h.take("RAIL");
    assert_eq!(sent.len(), 1);
    assert_eq!(RailClientPdu::decode(&sent[0]).unwrap(), exec);
}

// ---- RDPDR -----------------------------------------------------------------------------------

struct NoFiles;

impl DriveBackend for NoFiles {
    type Handle = ();
    fn open(&mut self, _request: &OpenRequest) -> Result<(), NtStatus> {
        Err(NtStatus(0xC000_0022))
    }
    fn close(&mut self, _handle: (), _delete: bool) -> Result<(), NtStatus> {
        Ok(())
    }
    fn read(&mut self, _handle: &mut (), _offset: u64, _length: u32) -> Result<Vec<u8>, NtStatus> {
        Err(NtStatus(0xC000_0022))
    }
    fn write(
        &mut self,
        _handle: &mut (),
        _offset: rdpdr::WriteOffset,
        _data: &[u8],
    ) -> Result<u32, NtStatus> {
        Err(NtStatus(0xC000_0022))
    }
    fn device_control(
        &mut self,
        _handle: &mut (),
        _code: u32,
        _input: &[u8],
        _output_len: u32,
    ) -> Result<Vec<u8>, NtStatus> {
        Err(NtStatus(0xC000_0022))
    }
}

#[test]
fn device_redirection_answers_the_server_announce_through_the_host() {
    let mut s = session();
    let mut host = ChannelHost::new();
    let drdr = rdpdr::Session::new(
        NoFiles,
        rdpdr::Policy {
            computer_name: "CLIENT".into(),
            client_id: 7,
            ..rdpdr::Policy::default()
        },
        vec![],
    )
    .unwrap();
    host.attach("RDPDR", Box::new(DriveChannel::new(drdr)))
        .unwrap();
    host.configure(&mut s).unwrap();
    let mut h = H::new(s, host);
    h.run(&join_packets(&[1004]));
    h.run(&activation_packets(&demand_active(vec![], None)));
    let announce = rdpdr::Pdu::ServerAnnounce(VersionInfo {
        major: 1,
        minor: 12,
        client_id: 1,
    });
    h.server_send(1004, &announce.encode().unwrap(), 6);
    let replies: Vec<rdpdr::Pdu> = h
        .take("RDPDR")
        .iter()
        .map(|m| rdpdr::Pdu::decode(m).unwrap())
        .collect();
    assert!(matches!(&replies[0], rdpdr::Pdu::ClientIdConfirm(v) if v.minor == 12));
    assert!(matches!(&replies[1], rdpdr::Pdu::ClientName(_)));
    assert_eq!(
        h.host
            .endpoint::<DriveChannel<NoFiles>>("RDPDR")
            .unwrap()
            .session()
            .server_minor(),
        12
    );
}

// ---- static channel bulk compression and the Channel PDU Header (MS-RDPBCGR 3.1.5.2.1, 3.1.5.2.2,
// 3.1.8) ----------------------------------------------------------------------------------------
//
// The server's compressed chunks are made with the crate's own compressors, so the tests show that
// the session wires the decompressors into reassembly and the compressor into sending, not that a
// Windows server produces or accepts the same streams.

use rdpkit::bulk::{MppcCompressor, MppcDecompressor, MppcKind, Rdp6BitOrder, Rdp6Compressor};
use rdpkit::info::{INFO_COMPRESSION, INFO_COMPRESSION_TYPE_SHIFT};
use rdpkit::session::{VCCAPS_COMPR_CS_8K, VCCAPS_COMPR_SC};

const OPT_COMPRESS_RDP: u32 = 0x0080_0000;
const SHOW: u32 = rdpkit::channel::CHANNEL_FLAG_SHOW_PROTOCOL;

/// The 4.1.13 Demand Active with the server's Virtual Channel `flags` set to `flags`.
fn vc_demand_active(flags: u32) -> Vec<u8> {
    let mut da = DemandActive::decode(&hex(DEMAND_ACTIVE)).unwrap();
    for c in &mut da.capabilities {
        if let CapabilitySet::VirtualChannel(v) = c {
            v.flags = flags;
        }
    }
    da.capabilities.retain(|c| {
        !matches!(c, CapabilitySet::Unknown { cap_type, .. }
            if *cap_type == CAPSTYPE_RAIL || *cap_type == CAPSTYPE_WINDOW)
    });
    da.encode().unwrap()
}

/// A session that joined the channels `channels` (ids 1004, 1005) and is active. `max_type` is the
/// compression level the Client Info advertises, `own_sc` whether the Confirm Active carries
/// `VCCAPS_COMPR_SC`, `server_flags` the server's Virtual Channel `flags`. Output and events so
/// far are drained.
fn compression_session(
    max_type: Option<u8>,
    own_sc: bool,
    channels: &[(&str, u32)],
    server_flags: u32,
) -> Session {
    let mut cfg = config();
    if own_sc {
        cfg.capabilities = CapabilityProfile::bitmap_only()
            .with_virtual_channel_compression()
            .build(1024, 768)
            .unwrap();
    }
    let mut s = Session::new(cfg).unwrap();
    let mut info = credentials();
    if let Some(t) = max_type {
        info.flags |= INFO_COMPRESSION | (u32::from(t) << INFO_COMPRESSION_TYPE_SHIFT);
    }
    s.set_client_info(info).unwrap();
    s.set_static_channels(channels).unwrap();
    let ids = [1004u16, 1005];
    for p in join_packets(&ids[..channels.len()]) {
        s.feed(&p).unwrap();
    }
    for p in activation_packets(&vc_demand_active(server_flags)) {
        s.feed(&p).unwrap();
    }
    assert_eq!(s.state(), State::Active);
    while s.poll_transmit().is_some() {}
    while s.poll_event().is_some() {}
    s
}

fn drain_events(s: &mut Session) -> Vec<Event> {
    let mut v = Vec::new();
    while let Some(e) = s.poll_event() {
        v.push(e);
    }
    v
}

/// What the client sent on `channel`: each chunk's header and data, as it went on the wire.
fn sent_chunks(s: &mut Session, channel: u16) -> Vec<(ChannelPduHeader, Vec<u8>)> {
    let mut v = Vec::new();
    while let Some(p) = s.poll_transmit() {
        if p.first() != Some(&3) {
            continue;
        }
        if let Some(Ok(McsPdu::SendData {
            channel_id,
            user_data,
            ..
        })) = p.get(7..).map(McsPdu::decode)
        {
            if channel_id == channel {
                let (h, d) = ChannelPduHeader::decode(&user_data).unwrap();
                v.push((h, d.to_vec()));
            }
        }
    }
    v
}

fn data_of(chunks: &[(ChannelPduHeader, Vec<u8>)]) -> Vec<u8> {
    chunks.iter().flat_map(|(_, d)| d.iter().copied()).collect()
}

fn octet_of(flags: u32) -> u8 {
    u8::try_from((flags >> 16) & 0xFF).unwrap()
}

fn wire_chunk(length: usize, flags: u32, octet: u8, body: &[u8]) -> Vec<u8> {
    let mut v = ChannelPduHeader {
        length: u32::try_from(length).unwrap(),
        flags: flags | (u32::from(octet) << 16),
    }
    .encode()
    .to_vec();
    v.extend_from_slice(body);
    v
}

fn text(n: usize) -> Vec<u8> {
    b"the quick brown fox jumps over the lazy dog. "
        .iter()
        .copied()
        .cycle()
        .take(n)
        .collect()
}

#[test]
fn compressed_server_chunks_are_decompressed_and_reassembled_with_their_headers() {
    for (kind, ty) in [(MppcKind::Rdp4, 0u8), (MppcKind::Rdp5, 1u8)] {
        let mut s = compression_session(Some(1), true, &[("alpha", 0)], 0);
        s.set_channel_headers(true);
        let mut enc = MppcCompressor::new(kind);
        let msg = text(1800);
        let parts: Vec<&[u8]> = msg.chunks(700).collect();
        assert_eq!(parts.len(), 3);
        let flags_of = |i: usize| {
            let mut flags = SHOW;
            if i == 0 {
                flags |= CHANNEL_FLAG_FIRST;
            }
            if i == 2 {
                flags |= CHANNEL_FLAG_LAST;
            }
            flags
        };
        for (i, part) in parts.iter().enumerate() {
            let mut out = Vec::new();
            let octet = enc.compress(part, &mut out).unwrap();
            assert_eq!(octet & 0x0F, ty);
            assert!(octet & 0x20 != 0, "PACKET_COMPRESSED");
            assert!(out.len() < part.len(), "the chunk really is smaller");
            s.feed(&indication(
                1004,
                &wire_chunk(msg.len(), flags_of(i), octet, &out),
            ))
            .unwrap();
        }
        let events = drain_events(&mut s);
        let mut want = Vec::new();
        for (i, part) in parts.iter().enumerate() {
            want.push(Event::ChannelChunk {
                channel_id: 1004,
                header: ChannelPduHeader {
                    length: 1800,
                    flags: flags_of(i),
                },
                data: part.to_vec(),
            });
        }
        want.push(Event::ChannelData {
            channel_id: 1004,
            data: msg,
        });
        // The header events precede the message the last chunk completes.
        assert_eq!(events, want, "{kind:?}");
    }
}

#[test]
fn compression_types_ncrush_and_rdp61_and_their_gates() {
    let single = CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST;
    // RDP 6.0 needs the caller's bit packing.
    let msg = text(600);
    let mut enc = Rdp6Compressor::new(Rdp6BitOrder::LsbFirst);
    let mut body = Vec::new();
    let octet = enc.compress(&msg, &mut body).unwrap();
    assert_eq!(octet & 0x0F, 2);
    let chunk = wire_chunk(msg.len(), single, octet, &body);
    let mut s = compression_session(Some(2), true, &[("alpha", 0)], 0);
    assert_eq!(
        s.feed(&indication(1004, &chunk)),
        Err(Error::Unsupported("RDP 6.0 bit order not chosen"))
    );
    let mut s = compression_session(Some(2), true, &[("alpha", 0)], 0);
    s.set_rdp6_bit_order(Rdp6BitOrder::LsbFirst);
    s.feed(&indication(1004, &chunk)).unwrap();
    assert_eq!(
        drain_events(&mut s),
        vec![Event::ChannelData {
            channel_id: 1004,
            data: msg
        }]
    );

    // RDP 6.1: the RDP61_COMPRESSED_DATA of MS-RDPEGDI, here the literal (L1_NO_COMPRESSION) form.
    let mut s = compression_session(Some(3), true, &[("alpha", 0)], 0);
    let mut body = vec![0x02, 0x00];
    body.extend_from_slice(b"hello");
    s.feed(&indication(1004, &wire_chunk(5, single, 3 | 0x20, &body)))
        .unwrap();
    assert_eq!(
        drain_events(&mut s),
        vec![Event::ChannelData {
            channel_id: 1004,
            data: b"hello".to_vec()
        }]
    );
    // History flags on a type 3 chunk are refused rather than guessed at.
    let mut s = compression_session(Some(3), true, &[("alpha", 0)], 0);
    assert!(
        s.feed(&indication(1004, &wire_chunk(5, single, 3 | 0xA0, &body)))
            .is_err()
    );

    // A type above what the Client Info advertised is not what the server may use.
    let mut enc = MppcCompressor::new(MppcKind::Rdp5);
    let mut out = Vec::new();
    let octet = enc.compress(&text(300), &mut out).unwrap();
    let chunk = wire_chunk(300, single, octet, &out);
    let mut s = compression_session(Some(0), true, &[("alpha", 0)], 0);
    assert_eq!(
        s.feed(&indication(1004, &chunk)),
        Err(Error::Invalid(
            "channel compression type above the one advertised"
        ))
    );
    // Without VCCAPS_COMPR_SC in the Confirm Active, or without a level in the Client Info, the
    // server may not compress at all.
    let mut s = compression_session(Some(1), false, &[("alpha", 0)], 0);
    assert_eq!(
        s.feed(&indication(1004, &chunk)),
        Err(Error::Unsupported("compressed channel chunk"))
    );
    let mut s = compression_session(None, true, &[("alpha", 0)], 0);
    assert_eq!(
        s.feed(&indication(1004, &chunk)),
        Err(Error::Unsupported("compressed channel chunk"))
    );
    // The profile option is what sets the flag.
    let flags = |caps: Vec<CapabilitySet>| {
        caps.into_iter().find_map(|c| match c {
            CapabilitySet::VirtualChannel(v) => Some(v.flags),
            _ => None,
        })
    };
    assert_eq!(
        flags(
            CapabilityProfile::bitmap_only()
                .with_virtual_channel_compression()
                .build(1024, 768)
                .unwrap()
        ),
        Some(VCCAPS_COMPR_SC)
    );
    assert_eq!(
        flags(CapabilityProfile::bitmap_only().build(1024, 768).unwrap()),
        Some(0)
    );
}

#[test]
fn the_session_compresses_what_it_sends_when_the_channel_and_the_server_allow_it() {
    let msg = text(3000);
    let channels = [
        ("zip", OPT_COMPRESS),
        ("plain", 0),
        ("rdpc", OPT_COMPRESS_RDP),
    ];
    // CHANNEL_OPTION_COMPRESS and VCCAPS_COMPR_CS_8K: RDP 4.0 bulk compression, one history.
    let mut s = compression_session(None, false, &channels[..1], VCCAPS_COMPR_CS_8K);
    s.send_channel("zip", &msg).unwrap();
    let chunks = sent_chunks(&mut s, 1004);
    assert_eq!(chunks.len(), 2, "3000 octets at 1600 per chunk");
    let mut dec = MppcDecompressor::new(MppcKind::Rdp4);
    let mut joined = Vec::new();
    let mut wire = 0;
    for (h, d) in &chunks {
        assert_eq!(h.length, 3000, "length is the uncompressed length");
        assert!(h.flags & CHANNEL_PACKET_COMPRESSED != 0);
        assert_eq!(
            h.flags & rdpkit::channel::CHANNEL_COMPRESSION_TYPE_MASK,
            0,
            "type 8K"
        );
        assert!(d.len() < 1600);
        wire += d.len();
        dec.decompress(octet_of(h.flags), d, &mut joined).unwrap();
    }
    assert_eq!(joined, msg);
    assert!(wire < 3000);

    // The server did not offer client-to-server compression: the option is not acted on.
    let mut s = compression_session(None, false, &channels[..1], 0);
    s.send_channel("zip", &msg).unwrap();
    let chunks = sent_chunks(&mut s, 1004);
    assert!(chunks.iter().all(|(h, _)| octet_of(h.flags) == 0));
    assert_eq!(data_of(&chunks), msg);

    // A channel without the option is left alone even when the server offers it.
    let mut s = compression_session(None, false, &channels[1..2], VCCAPS_COMPR_CS_8K);
    s.send_channel("plain", &msg).unwrap();
    let chunks = sent_chunks(&mut s, 1004);
    assert!(chunks.iter().all(|(h, _)| octet_of(h.flags) == 0));
    assert_eq!(data_of(&chunks), msg);

    // COMPRESS_RDP follows the Client Info: compression advertised, it compresses; not, it does not.
    let mut s = compression_session(Some(1), false, &channels[2..], VCCAPS_COMPR_CS_8K);
    s.send_channel("rdpc", &msg).unwrap();
    assert!(
        sent_chunks(&mut s, 1004)
            .iter()
            .all(|(h, _)| h.flags & CHANNEL_PACKET_COMPRESSED != 0)
    );
    let mut s = compression_session(None, false, &channels[2..], VCCAPS_COMPR_CS_8K);
    s.send_channel("rdpc", &msg).unwrap();
    assert!(
        sent_chunks(&mut s, 1004)
            .iter()
            .all(|(h, _)| h.flags & CHANNEL_PACKET_COMPRESSED == 0)
    );
}

/// Data that does not shrink goes out as it is and the history is flushed, so the next compressed
/// chunk resynchronises the receiver (3.1.8.2: "results in a flush").
#[test]
fn data_that_would_grow_is_sent_plain_and_the_next_chunk_flushes() {
    let mut s = compression_session(None, false, &[("zip", OPT_COMPRESS)], VCCAPS_COMPR_CS_8K);
    // Octets of 0x80 and above cost nine bits each, and a linear congruential sequence does not
    // repeat three in a row, so the compressed form is longer than the data.
    let mut x = 12345u32;
    let noise: Vec<u8> = (0..200)
        .map(|_| {
            x = x.wrapping_mul(1_103_515_245).wrapping_add(12345);
            0x80 | u8::try_from((x >> 16) & 0x7F).unwrap()
        })
        .collect();
    s.send_channel("zip", &noise).unwrap();
    let first = sent_chunks(&mut s, 1004);
    assert_eq!(first.len(), 1);
    assert_eq!(octet_of(first[0].0.flags), 0, "not marked compressed");
    assert_eq!(first[0].1, noise);
    let msg = text(500);
    s.send_channel("zip", &msg).unwrap();
    let second = sent_chunks(&mut s, 1004);
    assert_eq!(second.len(), 1);
    let flags = second[0].0.flags;
    assert!(flags & CHANNEL_PACKET_COMPRESSED != 0);
    assert!(
        flags & rdpkit::channel::CHANNEL_PACKET_FLUSHED != 0,
        "history flushed"
    );
    // A receiver that saw the plain chunk and then this one reconstructs the text.
    let mut dec = MppcDecompressor::new(MppcKind::Rdp4);
    let mut out = Vec::new();
    dec.decompress(0, &first[0].1, &mut out).unwrap();
    assert_eq!(out, noise);
    let mut out = Vec::new();
    dec.decompress(octet_of(flags), &second[0].1, &mut out)
        .unwrap();
    assert_eq!(out, msg);
}

#[test]
fn show_protocol_hands_the_header_to_the_endpoint_when_asked() {
    let single = |flags: u32| {
        let mut v = ChannelPduHeader {
            length: 5,
            flags: CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | flags,
        }
        .encode()
        .to_vec();
        v.extend_from_slice(b"hello");
        v
    };
    let data = Event::ChannelData {
        channel_id: 1004,
        data: b"hello".to_vec(),
    };
    // Off by default: the endpoint of this crate gets the message and nothing else.
    let mut s = compression_session(None, false, &[("alpha", 0)], 0);
    s.feed(&indication(1004, &single(SHOW))).unwrap();
    assert_eq!(drain_events(&mut s), vec![data.clone()]);
    // On: the header follows only for a chunk that sets SHOW_PROTOCOL, ahead of the message.
    s.set_channel_headers(true);
    s.feed(&indication(1004, &single(SHOW))).unwrap();
    s.feed(&indication(1004, &single(0))).unwrap();
    assert_eq!(
        drain_events(&mut s),
        vec![
            Event::ChannelChunk {
                channel_id: 1004,
                header: ChannelPduHeader {
                    length: 5,
                    flags: CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | SHOW
                },
                data: b"hello".to_vec()
            },
            data.clone(),
            data
        ]
    );
}

#[test]
#[ignore = "not implemented: needs a captured session with a real server compressing static channel data"]
fn live_static_channel_compression() {}

/// MS-RDPBCGR 2.2.1.3.2: `RNS_UD_CS_SUPPORT_DYNVC_GFX_PROTOCOL` (0x0100) "requires that the client support network
/// characteristics detection" (`RNS_UD_CS_SUPPORT_NETCHAR_AUTODETECT`, 0x0080). A Windows Server 2025 does not create
/// the graphics channel for a client that leaves the first out (captured from Windows Server 2025, 2026-12-05), so the
/// host reports both flags exactly when the dynamic channel manager holds the graphics pipeline handler.
#[test]
fn the_host_asks_for_the_graphics_early_capability_flags_only_with_the_graphics_handler() {
    use rdpkit::egfx::{self, CapSet};
    use rdpkit::egfx_client::{EgfxClient, EgfxConfig};
    let mut none = ChannelHost::new();
    assert_eq!(none.early_capability_flags(), 0);
    none.attach("drdynvc", Box::new(dvc_client())).unwrap();
    assert_eq!(none.early_capability_flags(), 0);
    let mut host = ChannelHost::new();
    let client = EgfxClient::new(EgfxConfig::new(vec![CapSet::V8(0)]).unwrap());
    let mut m = DvcManager::new(DvcLimits::default());
    m.register(egfx::CHANNEL_NAME, client.handler_with_initial_messages())
        .unwrap();
    host.attach("drdynvc", Box::new(DvcChannel::new(m)))
        .unwrap();
    assert_eq!(host.early_capability_flags(), 0x0180);
}

#[test]
#[ignore = "not implemented: file copy through the clipboard, Wave Encrypt, drive writes and notifications, and why RDPDR and RDPSND start only together need a live server (docs/notes/live-channels.md)"]
fn live_clipboard_audio_and_drive_remaining() {}

/// A Windows Server 2025 took `CHANNEL_FLAG_SHOW_PROTOCOL` on the chunks of a message literally on a
/// channel whose definition did not ask for `CHANNEL_OPTION_SHOW_PROTOCOL`: an `RDPDR` completion of
/// 1720 octets sent as two chunks with the flag ended the channel (the server logged `Channel rdpdr has
/// been closed`, later requests failed with `The device is not connected`); the same completion
/// without the flag was served, as were 1700, 3000, 9000 and 1500000 octet files (captured from
/// Windows Server 2025, 2026-12-05, `docs/notes/live-channels.md`). The chunks carry the flag only for a
/// channel that asked for the option, on a message of one chunk too (the clipboard channel, which the
/// server's `rdpclip.exe` serves through the protocol header, was silent until its single-chunk messages
/// carried the flag).
#[test]
fn the_show_protocol_flag_follows_the_channel_option() {
    let mut h = joined(
        &[("plain", 0), ("show", 0xC020_0000)],
        &[1004, 1005],
        &demand_active(vec![], None),
    );
    let big: Vec<u8> = (0..4000u32).map(|i| (i % 251) as u8).collect();
    for (name, id, want) in [("plain", 1004u16, 0u32), ("show", 1005, 0x10)] {
        h.s.send_channel(name, &big).unwrap();
        let chunks = sent_chunks(&mut h.s, id);
        assert_eq!(chunks.len(), 3);
        assert!(
            chunks.iter().all(|(hd, _)| hd.flags & 0x10 == want),
            "{name}"
        );
        assert_eq!(chunks[0].0.flags & 3, CHANNEL_FLAG_FIRST);
        assert_eq!(chunks[2].0.flags & 3, CHANNEL_FLAG_LAST);
        assert_eq!(data_of(&chunks), big);
        h.s.send_channel(name, b"x").unwrap();
        let one = sent_chunks(&mut h.s, id);
        assert_eq!(
            one[0].0.flags,
            CHANNEL_FLAG_FIRST | CHANNEL_FLAG_LAST | want,
            "{name}: one chunk"
        );
    }
}
