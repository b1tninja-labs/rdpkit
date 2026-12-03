//! The trace recorder: redaction, determinism, bounds, comparison.
//!
//! The session stream is ASSEMBLED, not captured from a server. The fixture below is a trimmed
//! copy of `tests/session_flow.rs` (the same MS-RDPBCGR 4.1.x dumps and the same Standard RDP
//! Security test peer built from this crate's own primitives); see that file's header for the
//! provenance of every part.

#![allow(
    clippy::many_single_char_names,
    clippy::doc_markdown,
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::cast_possible_truncation,
    clippy::assert_is_empty
)]

use core::fmt::Write as _;
use rdpkit::Error;
use rdpkit::gcc::{
    CS_MCS_MSGCHANNEL, ClientBlock, ConferenceCreateRequest, ConferenceCreateResponse,
    SC_MCS_MSGCHANNEL, ServerBlock, ServerSecurityData, UnknownBlock,
};
use rdpkit::info::{
    InfoPacket, Password, SEC_INFO_PKT, SEC_LICENSE_PKT, SecurityExchange, SecurityHeader,
};
use rdpkit::mcs::{ConnectInitial, ConnectResponse, McsResult};
use rdpkit::preconnect::PreconnectionPdu;
use rdpkit::screen::Unsupported;
use rdpkit::security::{
    EncryptionMethod, EncryptionPolicy, RSA_MAGIC, Role, RsaPrivateKey, SecurityContext,
    certificate_signing_block, terminal_services_signing_key,
};
use rdpkit::session::{Config, Event, McsPdu, Session, State, client_info};
use rdpkit::share::{DataBody, SharePdu};
use rdpkit::trace::{
    Class, DEFAULT_MAX_RECORDS, KEEP_MAX, MAX_RAW_HEADER, Trace, TraceConfig, compare,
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
/// MS-RDPBCGR 4.1.7.
const ATTACH_CONFIRM: [u8; 11] = [
    0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
];
/// MS-RDPBCGR 4.1.8.1.2 (Join Confirm), channel 1007.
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

const LICENSE_DECRYPTED: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";

const PASSWORD: &str = "hunter2-not-a-real-secret";

const MSG: u16 = 1008;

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

fn security_pdu(flags: u16, body: &[u8]) -> Vec<u8> {
    let mut v = Vec::new();
    SecurityHeader::basic(flags).encode_into(&mut v);
    v.extend_from_slice(body);
    v
}

const SEC_EXCHANGE_PKT: u16 = 0x0001;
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

const GUID: &str = "5f8c2f1e-93a4-4b6d-8a17-c0ffee123456";
const USER_NAME: &str = "eltons";

/// The test peer: a trimmed `Srv` of `tests/session_flow.rs` (Standard RDP Security at level 3).
struct Srv {
    method: u32,
    cert: Vec<u8>,
    private: RsaPrivateKey,
    ctx: Option<SecurityContext>,
    errors: Vec<Error>,
}

impl Srv {
    fn new(method: u32) -> Self {
        Self {
            method,
            cert: certificate(false),
            private: RsaPrivateKey::new(&hex(KEY_MODULUS), &hex(KEY_D)).unwrap(),
            ctx: None,
            errors: Vec::new(),
        }
    }

    fn io(&mut self, payload: &[u8]) -> Vec<u8> {
        let d = self.ctx.as_mut().unwrap().protect(0, payload).unwrap();
        indication(IO, &d)
    }

    fn on_client(&mut self, p: &[u8]) -> Vec<Vec<u8>> {
        if p[5] == 0xE0 {
            return vec![CONNECTION_CONFIRM.to_vec()];
        }
        if p[7] == 0x7f {
            return vec![std_response(self.method, 3, &self.cert, None)];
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
            self.ctx =
                Some(SecurityContext::new(Role::Server, method, &cr, &server_random()).unwrap());
            return Vec::new();
        }
        let ctx = self.ctx.as_mut().expect("keys exist after the exchange");
        let (header, payload) = match ctx.unprotect_expecting(d, EncryptionPolicy::Required) {
            Ok(x) => x,
            Err(e) => {
                self.errors.push(e);
                return Vec::new();
            }
        };
        if channel != IO {
            return Vec::new();
        }
        if header.flags & SEC_INFO_PKT != 0 {
            return self.licensing_and_demand_active();
        }
        let pdu = SharePdu::decode(&payload).unwrap();
        let font_list =
            matches!(&pdu, SharePdu::Data(d) if matches!(d.body, DataBody::FontList(_)));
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
        let data = security_pdu(flags, &hex(LICENSE_DECRYPTED));
        vec![indication(IO, &data), self.io(&hex(DEMAND_ACTIVE))]
    }
}

/// The session, its peer and the trace that watches the byte pipe between them.
struct Run {
    s: Session,
    srv: Srv,
    trace: Trace,
    /// A second trace that is fed the pre-connection octets, which the contract forbids, to show
    /// that it still keeps nothing of them.
    misuse: Trace,
    cuts: Vec<usize>,
    round: usize,
    tick: u64,
    last_state: Option<State>,
    sent: Vec<Vec<u8>>,
    received: Vec<Vec<u8>>,
    events: Vec<Event>,
    preconnection: bool,
    first_tx: bool,
}

impl Run {
    fn new(cfg: TraceConfig, cuts: &[usize], preconnection: bool) -> Self {
        let mut s = Session::new(config()).unwrap();
        s.set_client_info(credentials()).unwrap();
        if preconnection {
            s.set_preconnection(&PreconnectionPdu::hyperv(GUID, false).unwrap())
                .unwrap();
        }
        Self {
            s,
            srv: Srv::new(2),
            trace: Trace::with_config(cfg),
            misuse: Trace::with_config(cfg),
            cuts: cuts.to_vec(),
            round: 0,
            tick: 0,
            last_state: None,
            sent: Vec::new(),
            received: Vec::new(),
            events: Vec::new(),
            preconnection,
            first_tx: true,
        }
    }

    fn step(&mut self) {
        self.tick += 3;
        self.trace.set_tick(self.tick);
        self.misuse.set_tick(self.tick);
    }

    fn state(&mut self) {
        let st = self.s.state();
        if self.last_state != Some(st) {
            self.last_state = Some(st);
            self.trace.record_state(st);
        }
    }

    fn feed_cut(&mut self, bytes: &[u8]) {
        let mut pos = 0;
        while pos < bytes.len() {
            let n = self.cuts[self.round % self.cuts.len()].min(bytes.len() - pos);
            self.round += 1;
            self.step();
            self.trace.record_rx(&bytes[pos..pos + n]);
            self.s.feed(&bytes[pos..pos + n]).unwrap();
            pos += n;
        }
    }

    fn pump(&mut self) {
        let mut pending: Vec<Vec<u8>> = Vec::new();
        loop {
            while let Some(p) = self.s.poll_transmit() {
                self.step();
                if self.first_tx && self.preconnection {
                    self.first_tx = false;
                    self.trace.record_preconnection(p.len());
                    self.misuse.record_tx(&p);
                    self.sent.push(p);
                    continue;
                }
                self.first_tx = false;
                self.trace.record_tx(&p);
                pending.extend(self.srv.on_client(&p));
                self.sent.push(p);
            }
            let mut need = false;
            while let Some(e) = self.s.poll_event() {
                need |= e == Event::ClientRandomRequired;
                self.trace.record_event(&e);
                self.events.push(e);
            }
            self.state();
            if need {
                self.s.provide_client_random(client_random()).unwrap();
                continue;
            }
            if pending.is_empty() {
                return;
            }
            let bytes: Vec<u8> = pending.drain(..).flatten().collect();
            self.received.push(bytes.clone());
            self.feed_cut(&bytes);
        }
    }
}

fn full_run(cfg: TraceConfig, cuts: &[usize], preconnection: bool) -> Run {
    let mut r = Run::new(cfg, cuts, preconnection);
    r.pump();
    assert_eq!(r.s.state(), State::Active);
    assert!(r.srv.errors.is_empty(), "{:?}", r.srv.errors);
    r
}

/// Everything the trace could show a reader: its stored octets, both renderings and `Debug`.
fn surface(t: &Trace) -> (Vec<u8>, String) {
    let mut text = t.render();
    text.push_str(&t.render_json());
    write!(text, "{t:?}").unwrap();
    for e in t.entries() {
        write!(text, "{e:?}").unwrap();
    }
    (t.stored_octets(), text)
}

fn contains(hay: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && hay.windows(needle.len()).any(|w| w == needle)
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn lower_hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut a, x| {
        write!(a, "{x:02x}").unwrap();
        a
    })
}

/// Secrets and their encodings: what must be found nowhere in the trace.
fn secrets(r: &Run) -> Vec<(String, Vec<u8>)> {
    let mut v: Vec<(String, Vec<u8>)> = vec![
        ("password ascii".into(), PASSWORD.as_bytes().to_vec()),
        ("password utf16le".into(), utf16le(PASSWORD)),
        ("user name ascii".into(), USER_NAME.as_bytes().to_vec()),
        ("user name utf16le".into(), utf16le(USER_NAME)),
        ("domain utf16le".into(), utf16le("NTDEV")),
        ("client random".into(), client_random().to_vec()),
        ("server random".into(), server_random().to_vec()),
        ("server certificate".into(), certificate(false)),
        ("certificate modulus".into(), hex(KEY_MODULUS)),
        ("vm guid ascii".into(), GUID.as_bytes().to_vec()),
        ("vm guid utf16le".into(), utf16le(GUID)),
        ("vm guid binary".into(), hex(&GUID.replace('-', "")[..32])),
        ("cookie".into(), b"mstshash=".to_vec()),
    ];
    // Every fourth 12-octet window past the first 16 octets of every packet: the Connect
    // Response (random, certificate), the Security Exchange (the RSA-encrypted client random),
    // the encrypted Client Info and the licensing PDU are all in there.
    let all: Vec<&Vec<u8>> = r.sent.iter().chain(r.received.iter()).collect();
    for (n, p) in all.iter().enumerate() {
        if p.len() < 40 {
            continue;
        }
        for (i, w) in p[16..].windows(12).enumerate() {
            let mut d = w.to_vec();
            d.sort_unstable();
            d.dedup();
            if d.len() > 4 && i % 4 == 0 {
                v.push((format!("window {i} of packet {n}"), w.to_vec()));
            }
        }
    }
    v
}

fn assert_no_secret(t: &Trace, label: &str, secrets: &[(String, Vec<u8>)]) {
    let (stored, text) = surface(t);
    let lower = text.to_lowercase();
    for (name, s) in secrets {
        assert!(
            !contains(&stored, s),
            "{label}: {name} in the stored octets"
        );
        assert!(
            !contains(text.as_bytes(), s),
            "{label}: {name} in the text rendering"
        );
        assert!(
            !lower.contains(&lower_hex(s)),
            "{label}: {name} in the text as hex"
        );
    }
}

/// In raw mode every stored octet is a framing-header octet: a prefix of the frame no longer than
/// that frame's header (TPKT only once Standard Security is in force), and for a frame the test
/// sent, equal to the octets it sent.
fn assert_raw_is_framing_only(r: &Run) {
    let protected_from = r
        .trace
        .entries()
        .find(|e| e.kind == "mcs.connect_response")
        .map(|e| e.seq)
        .unwrap();
    let mut tx = r.sent.iter().skip(1); // the pre-connection PDU is not a frame
    for e in r.trace.entries() {
        let framed = matches!(e.class, Class::Rx | Class::Tx);
        let limit = match e.kind.as_str() {
            _ if e.seq > protected_from && framed => 4,
            "x224.connection_request" | "x224.connection_confirm" => 11,
            "mcs.connect_initial" | "mcs.connect_response" => 7,
            k if k.starts_with("mcs.") => 8,
            _ => 15,
        };
        assert!(
            e.raw.len() <= limit,
            "{}: {} raw octets",
            e.kind,
            e.raw.len()
        );
        if e.class == Class::Tx && e.kind != "preconnection" {
            let p = tx.next().unwrap();
            assert_eq!(e.raw, p[..e.raw.len()], "{}", e.kind);
        }
        if !framed {
            assert!(e.raw.is_empty());
        }
    }
}

#[test]
fn a_full_standard_security_session_leaves_no_secret_in_the_trace() {
    for raw in [0, MAX_RAW_HEADER] {
        for cuts in [&[usize::MAX][..], &[1], &[7, 3, 200]] {
            let cfg = TraceConfig::new().with_raw_headers(raw);
            let r = full_run(cfg, cuts, true);
            let secrets = secrets(&r);
            assert!(secrets.len() > 100, "the window list is built");
            assert_no_secret(&r.trace, &format!("raw {raw} cuts {cuts:?}"), &secrets);
            assert_no_secret(
                &r.misuse,
                &format!("misuse raw {raw} cuts {cuts:?}"),
                &secrets,
            );
            if raw > 0 {
                assert_raw_is_framing_only(&r);
            }
            assert_eq!(r.trace.pending_octets(), 0, "the frame buffer is empty");
            assert_eq!(r.misuse.pending_octets(), 0);
            if raw == 0 {
                assert_eq!(r.trace.stored_octets(), Vec::<u8>::new());
            } else {
                assert!(!r.trace.stored_octets().is_empty());
            }
            // The misused pre-connection PDU was not framed, and counted as such.
            assert!(r.misuse.checkpoint().unframed_octets > 0);
            // The real trace saw only its length.
            assert!(
                r.trace
                    .entries()
                    .any(|e| e.kind == "preconnection" && e.len == Some(r.sent[0].len()))
            );
        }
    }
}

#[test]
fn the_trace_records_the_structure_a_lab_run_needs() {
    let r = full_run(TraceConfig::new(), &[usize::MAX], true);
    let t = &r.trace;
    let facts = t.facts();
    assert_eq!(facts["protocol.selected"], "0x0");
    assert_eq!(facts["encryption.method"], "Bit128");
    assert_eq!(facts["encryption.level"], "3");
    assert_eq!(facts["channel.name.1004"], "drdynvc");
    assert_eq!(facts["channel.io"], "1003");
    assert_eq!(facts["channel.message"], "1008");
    assert_eq!(facts["state.final"], "Active");
    // The typed capability values equal the event's.
    let caps = r
        .events
        .iter()
        .find_map(|e| match e {
            Event::ServerCapabilities { capabilities, .. } => Some(capabilities.clone()),
            _ => None,
        })
        .unwrap();
    let bitmap = caps
        .iter()
        .find_map(|c| match c {
            rdpkit::caps::CapabilitySet::Bitmap(b) => Some(*b),
            _ => None,
        })
        .unwrap();
    assert_eq!(
        facts["cap.Bitmap.desktop_width"],
        bitmap.desktop_width.to_string()
    );
    assert_eq!(
        facts["cap.Bitmap.preferred_bits_per_pixel"],
        bitmap.preferred_bits_per_pixel.to_string()
    );
    assert!(facts.contains_key("cap.General.extra_flags"));
    assert!(facts.contains_key("cap.Order.order_support"));
    assert!(facts.contains_key("cap.Input.input_flags"));
    assert!(facts.contains_key("cap.VirtualChannel.flags"));
    // The frame kinds in order: structural decoding named them.
    let kinds: Vec<&str> = t
        .entries()
        .filter(|e| matches!(e.class, Class::Rx | Class::Tx))
        .map(|e| e.kind.as_str())
        .collect();
    let at = |k: &str| kinds.iter().position(|x| *x == k).unwrap_or(usize::MAX);
    assert!(at("preconnection") < at("x224.connection_request"));
    assert!(at("x224.connection_request") < at("x224.connection_confirm"));
    assert!(at("x224.connection_confirm") < at("mcs.connect_initial"));
    assert!(at("mcs.connect_initial") < at("mcs.connect_response"));
    assert!(at("mcs.connect_response") < at("mcs.attach_user_confirm"));
    assert!(at("mcs.attach_user_confirm") < at("mcs.channel_join_confirm"));
    // Under Standard Security the payloads are not read: the Security Exchange and Client Info
    // are named from their plaintext header flags, the rest is "encrypted", and no share PDU
    // type is claimed.
    for k in ["sec.exchange", "sec.client_info", "sec.encrypted"] {
        assert!(kinds.contains(&k), "{k} in {kinds:?}");
    }
    assert!(t.entries().all(|e| !e.kind.starts_with("share.")));
    let c = t.checkpoint();
    assert_eq!(c.final_state.as_deref(), Some("Active"));
    assert_eq!(c.unframed_octets, 0);
    assert!(c.frames_rx > 10 && c.frames_tx > 8);
}

#[test]
fn the_send_data_header_agrees_with_the_decoder() {
    use rdpkit::trace::Val;
    let r = full_run(TraceConfig::new(), &[usize::MAX], false);
    let tx_sends: Vec<&Vec<u8>> = r
        .sent
        .iter()
        .filter(|p| matches!(McsPdu::decode(&p[7..]), Ok(McsPdu::SendData { .. })))
        .collect();
    assert!(tx_sends.len() >= 4);
    let entries: Vec<_> = r
        .trace
        .entries()
        .filter(|e| e.class == Class::Tx && e.fields.iter().any(|(k, _)| *k == "user_data_len"))
        .collect();
    assert_eq!(entries.len(), tx_sends.len());
    for (e, p) in entries.iter().zip(tx_sends) {
        let McsPdu::SendData {
            initiator,
            channel_id,
            user_data,
            ..
        } = McsPdu::decode(&p[7..]).unwrap()
        else {
            panic!()
        };
        let field = |k: &str| {
            e.fields
                .iter()
                .find(|(key, _)| *key == k)
                .map(|(_, v)| v.clone())
                .unwrap()
        };
        assert_eq!(field("initiator"), Val::Num(u64::from(initiator)));
        assert_eq!(field("channel"), Val::Num(u64::from(channel_id)));
        assert_eq!(field("user_data_len"), Val::Num(user_data.len() as u64));
    }
}

#[test]
fn the_x224_codes_agree_with_the_encoder() {
    let mut t = Trace::new();
    t.record_tx(&x224_request().encode().unwrap());
    t.record_rx(&CONNECTION_CONFIRM);
    let kinds: Vec<&str> = t.entries().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        ["x224.connection_request", "x224.connection_confirm"]
    );
    // The cookie is never read, only its length.
    let e = t.entries().next().unwrap();
    assert!(e.fields.iter().any(|(k, _)| *k == "routing_len"));
    assert!(!t.render().contains("mstshash"));
}

#[test]
fn render_is_deterministic_and_ticks_appear_only_when_given() {
    let a = full_run(TraceConfig::new(), &[7, 3, 200], true);
    let b = full_run(TraceConfig::new(), &[7, 3, 200], true);
    assert_eq!(a.trace.render(), b.trace.render());
    assert_eq!(a.trace.render_json(), b.trace.render_json());
    assert_eq!(a.trace.checkpoint(), b.trace.checkpoint());
    assert!(a.trace.render().contains(" t=3 "));
    assert!(a.trace.render().contains(" +3 "));
    // No tick, no time.
    let mut t = Trace::new();
    t.record_tx(&x224_request().encode().unwrap());
    t.record_rx(&CONNECTION_CONFIRM);
    t.record_state(State::AwaitConnectResponse);
    let text = t.render();
    assert!(!text.contains(" t="), "{text}");
    assert!(!t.render_json().contains("\"tick\""));
    // The renderings are well formed enough to split: braces balanced, one entry per line.
    let json = a.trace.render_json();
    assert_eq!(json.matches('{').count(), json.matches('}').count());
    assert_eq!(json.matches('[').count(), json.matches(']').count());
    assert!(json.starts_with("{\n\"version\":1,"));
    // A tick that goes backwards is ignored and counted.
    let mut t = Trace::new();
    t.set_tick(10);
    t.set_tick(4);
    t.record_state(State::Active);
    assert_eq!(t.checkpoint().tick_regressions, 1);
    assert_eq!(t.entries().next().unwrap().tick, Some(10));
}

/// The plain (no encryption) connection up to the channels joined, with or without the message
/// channel in the Connect Response.
fn plain_run(message_channel: bool) -> Trace {
    let mut s = Session::new(config()).unwrap();
    s.set_client_info(credentials()).unwrap();
    let mut t = Trace::new();
    let mut packets: Vec<Vec<u8>> = vec![
        CONNECTION_CONFIRM.to_vec(),
        connect_response_with(message_channel.then_some(MSG)),
        ATTACH_CONFIRM.to_vec(),
        JOIN_CONF_1007.to_vec(),
        JOIN_CONF_1003.to_vec(),
    ];
    let mut channels = vec![1004, 1005, 1006];
    if message_channel {
        channels.insert(0, MSG);
    }
    packets.extend(channels.into_iter().map(join_confirm));
    let mut last = None;
    let mut drain = |s: &mut Session, t: &mut Trace| {
        while let Some(p) = s.poll_transmit() {
            t.record_tx(&p);
        }
        while let Some(e) = s.poll_event() {
            t.record_event(&e);
        }
        if last != Some(s.state()) {
            last = Some(s.state());
            t.record_state(s.state());
        }
    };
    drain(&mut s, &mut t);
    for p in packets {
        t.record_rx(&p);
        s.feed(&p).unwrap();
        drain(&mut s, &mut t);
    }
    t
}

#[test]
fn compare_lists_exactly_where_two_session_variants_differ() {
    let with = plain_run(true);
    let without = plain_run(false);
    assert!(compare(&with, &with).is_empty());
    assert!(compare(&without, &plain_run(false)).is_empty());
    let diff = compare(&with, &without);
    let joined = diff.iter().fold(String::new(), |mut a, d| {
        writeln!(a, "{d}").unwrap();
        a
    });
    // The message channel fact and the join of that channel are the differences.
    assert!(
        diff.iter()
            .any(|d| d.section == "facts" && d.what == "channel.message" && d.right.is_none()),
        "{joined}"
    );
    let frames: Vec<(&str, Option<&str>, Option<&str>)> = diff
        .iter()
        .filter(|d| d.section == "frames")
        .map(|d| (d.what.as_str(), d.left.as_deref(), d.right.as_deref()))
        .collect();
    assert_eq!(
        frames,
        [
            (
                "only in left, token 17",
                Some("tx mcs.channel_join_request"),
                None
            ),
            (
                "only in left, token 18",
                Some("rx mcs.channel_join_confirm"),
                None
            ),
        ],
        "{joined}"
    );
    assert!(
        diff.iter()
            .all(|d| d.section == "frames" || d.section == "facts")
    );
    // What is the same does not appear: the protocol and the encryption.
    assert!(
        diff.iter()
            .all(|d| d.what != "protocol.selected" && d.what != "encryption.method"),
        "{joined}"
    );
    // The lists name the same thing from either side.
    let back = compare(&without, &with);
    assert_eq!(diff.len(), back.len(), "{joined}");
    // A change of a capability value shows up as a fact.
    let mut one = Trace::new();
    one.record_event(&Event::ServerCapabilities {
        capabilities: rdpkit::session::default_capabilities(1024, 768),
        session_id: 0,
    });
    let mut two = Trace::new();
    two.record_event(&Event::ServerCapabilities {
        capabilities: rdpkit::session::default_capabilities(1280, 800),
        session_id: 0,
    });
    let d = compare(&one, &two);
    assert!(d.iter().any(|d| d.section == "facts"
        && d.what == "cap.Bitmap.desktop_width"
        && d.left.as_deref() == Some("1024")
        && d.right.as_deref() == Some("1280")));
}

#[test]
fn the_record_bound_drops_old_entries_and_counts_them() {
    let cfg = TraceConfig::new().with_max_records(16);
    assert_eq!(cfg.max_records(), 16);
    assert_eq!(TraceConfig::new().with_max_records(1).max_records(), 16);
    assert_eq!(
        TraceConfig::new()
            .with_max_records(usize::MAX)
            .max_records(),
        65_536
    );
    assert_eq!(TraceConfig::new().max_records(), DEFAULT_MAX_RECORDS);
    assert_eq!(
        TraceConfig::new()
            .with_raw_headers(1000)
            .raw_header_octets(),
        MAX_RAW_HEADER
    );
    let mut t = Trace::with_config(cfg);
    for i in 0..1000u16 {
        t.record_state(if i % 2 == 0 {
            State::Active
        } else {
            State::Finalizing
        });
    }
    assert_eq!(t.entries().len(), 16);
    assert_eq!(t.dropped(), 984);
    let c = t.checkpoint();
    assert_eq!(
        (c.entries_recorded, c.entries_retained, c.entries_dropped),
        (1000, 16, 984)
    );
    assert_eq!(t.entries().next().unwrap().seq, 984);
    // The counters outlive the dropped entries.
    assert!(t.render().contains("count state.Active = 500"));
    // A hostile frame length is bounded: a TPKT announcing 65535 octets never holds more than
    // the kept prefix.
    let mut t = Trace::new();
    t.record_rx(&[3, 0, 0xff, 0xff, 2, 0xf0, 0x80]);
    for _ in 0..60 {
        t.record_rx(&[0xAA; 1000]);
        assert!(t.pending_octets() <= KEEP_MAX);
    }
    // The frame completes at its announced length, with an exact length and no payload kept.
    t.record_rx(&[0xAA; 5_535]);
    assert!(t.pending_octets() <= KEEP_MAX);
    assert!(t.entries().any(|e| e.len == Some(65_535)));
}

#[test]
fn handshake_octets_and_unframed_octets_are_length_only() {
    let mut t = Trace::new();
    t.record_state(State::AwaitSecurityUpgrade);
    t.record_tx(&[0x16, 3, 1, 0, 0xc8, 1, 0, 0, 0xc4]);
    t.record_rx(&[0x16, 3, 3, 0, 0x5a, 2]);
    // Whatever the octets are, a handshake chunk is a length.
    t.record_rx(&[3, 0, 0, 12, 2, 0xf0, 0x80, 0x64, 1, 2, 3, 4]);
    assert!(
        t.entries()
            .filter(|e| e.class != Class::State)
            .all(|e| e.kind == "handshake")
    );
    assert_eq!(t.checkpoint().octets_rx, 18);
    t.record_state(State::AwaitConnectResponse);
    t.record_tx(&[0x5a, 0, 0, 0, 1, 2, 3]);
    t.record_tx(&[3, 0, 0, 8, 2, 0xf0, 0x80, 0x28]);
    let kinds: Vec<&str> = t.entries().map(|e| e.kind.as_str()).collect();
    assert_eq!(
        kinds,
        [
            "AwaitSecurityUpgrade",
            "handshake",
            "handshake",
            "handshake",
            "AwaitConnectResponse",
            "unframed",
            "unframed"
        ]
    );
}

#[test]
fn fast_path_updates_are_counted_from_their_headers() {
    use rdpkit::fastpath::{Fragmentation, OutputPdu, Security, Update, UpdateCode};
    use rdpkit::trace::Val;
    let mut t = Trace::with_config(TraceConfig::new().with_raw_headers(16));
    // A fast-path frame needs a TPKT frame before it on the stream.
    t.record_rx(&CONNECTION_CONFIRM);
    let mut updates = Vec::new();
    for code in [
        UpdateCode::PointerPosition,
        UpdateCode::Bitmap,
        UpdateCode::Bitmap,
    ] {
        Update {
            code,
            fragmentation: Fragmentation::Single,
            compression_flags: None,
            data: &[0xAB, 0xCD, 0xEF, 0x01],
        }
        .encode_into(&mut updates)
        .unwrap();
    }
    let pdu = OutputPdu {
        security: Security::default(),
        updates,
    }
    .encode()
    .unwrap();
    t.record_rx(&pdu);
    let e = t.entries().last().unwrap();
    assert_eq!(e.kind, "fastpath.output");
    assert!(
        e.fields
            .iter()
            .any(|(k, v)| *k == "updates" && *v == Val::Num(3))
    );
    assert!(t.render().contains("count update.fastpath.Bitmap = 2"));
    // Raw mode keeps the header octets only (two here), not a payload octet.
    assert_eq!(e.raw, &pdu[..2]);
    assert!(!contains(&t.stored_octets(), &[0xAB, 0xCD, 0xEF]));
}

#[test]
fn errors_and_unsupported_counters_are_recorded_as_static_values() {
    let mut t = Trace::new();
    t.record_error(&Error::Unsupported("compressed share data PDU"));
    t.record_unsupported(&[(Unsupported::PrimaryOrder, 7), (Unsupported::EgfxAvc, 2)]);
    let text = t.render();
    assert!(text.contains(" note error"), "{text}");
    assert!(text.contains("compressed share data PDU"));
    assert!(text.contains("fact unsupported.PrimaryOrder = \"7\""));
    assert!(text.contains("fact unsupported.EgfxAvc = \"2\""));
    assert_eq!(t.checkpoint().errors, 1);
}

#[test]
fn random_streams_never_panic_and_never_exceed_the_bounds() {
    let mut x = 0x9E37_79B9_7F4A_7C15_u64;
    let mut next = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let states = [
        State::AwaitConnectionConfirm,
        State::AwaitSecurityUpgrade,
        State::AwaitConnectResponse,
        State::Active,
        State::Failed,
    ];
    for round in 0..300usize {
        let cfg = TraceConfig::new()
            .with_max_records(16 + (round % 40))
            .with_raw_headers(if round % 2 == 0 { 0 } else { 16 });
        let mut t = Trace::with_config(cfg);
        for _ in 0..200 {
            let r = next();
            let len = (next() % 400) as usize;
            let mut buf: Vec<u8> = (0..len).map(|_| next() as u8).collect();
            // Often start like a real frame so the framer goes deep.
            match r % 5 {
                0 if buf.len() >= 4 => {
                    buf[0] = 3;
                    buf[1] = 0;
                    let total = (next() % 700) as u16;
                    buf[2..4].copy_from_slice(&total.to_be_bytes());
                }
                1 if buf.len() >= 8 => {
                    buf[0] = 3;
                    buf[1] = 0;
                    buf[2] = 0;
                    buf[3] = (buf.len() as u8).max(8);
                    buf[4] = 2;
                    buf[5] = 0xf0;
                    buf[6] = 0x80;
                    buf[7] =
                        [0x64, 0x68, 0x7f, 0x65, 0x66, 0x6c, 0x2e, 0x3e][(next() % 8) as usize];
                }
                2 if buf.len() >= 7 => {
                    buf[0] = 3;
                    buf[1] = 0;
                    buf[2] = 0;
                    buf[3] = 7 + (next() % 30) as u8;
                    buf[5] = [0xe0, 0xd0, 0xf0][(next() % 3) as usize];
                }
                _ => {}
            }
            let mut pos = 0;
            while pos < buf.len() {
                let n = 1 + (next() % 50) as usize;
                let end = (pos + n).min(buf.len());
                if next() % 2 == 0 {
                    t.record_rx(&buf[pos..end]);
                } else {
                    t.record_tx(&buf[pos..end]);
                }
                pos = end;
                assert!(t.pending_octets() <= 2 * KEEP_MAX);
                assert!(t.entries().len() <= cfg.max_records());
            }
            if next() % 7 == 0 {
                t.record_state(states[(next() % 5) as usize]);
            }
            if next() % 11 == 0 {
                t.set_tick(next() % 1000);
            }
        }
        assert!(t.entries().len() <= cfg.max_records());
        let c = t.checkpoint();
        assert_eq!(
            c.entries_recorded,
            c.entries_dropped + c.entries_retained as u64
        );
        for e in t.entries() {
            assert!(e.raw.len() <= cfg.raw_header_octets());
            assert!(e.raw.len() <= 16);
        }
        let _ = (t.render(), t.render_json());
    }
}
