//! The whole path against an in-process server on a loopback socket: TCP, X.224, TLS (tlskit's own client against
//! tlskit's server test peers), `CredSSP` with NTLM (rdpkit's client against rdpkit's own `CredSspServer`), then the
//! session up to the active state and a rendered screen.
//!
//! What this proves: the tool's wiring and its trust decisions work end to end, and nothing secret goes on the wire
//! in the clear or into an output file. What it does not prove: interoperability with a real Windows server. Both
//! ends of every protocol here are written in this portfolio from the same specifications, so a shared
//! misreading would pass (`docs/unverified.md`). The server's TLS signing key is ECDSA P-256 because tlskit
//! signs nothing with RSA; a real Windows certificate is nearly always RSA, so that leg is covered only by
//! the key-extraction unit test in `src/trust.rs`.
//!
//! The RDP part after `CredSSP` is a script: one write of pre-assembled server PDUs, built the way the library's
//! `tests/session_flow.rs` builds its own (MS-RDPBCGR 4.1.2, 4.1.4 with the security block set to
//! none, 4.1.7, 4.1.8.x, 4.1.11, 4.1.12 and 4.1.19 to 4.1.22 vectors).

// A test server is a long script, and its names mirror the protocol's.
#![allow(
    clippy::too_many_lines,
    clippy::similar_names,
    clippy::needless_pass_by_value,
    clippy::assert_is_empty
)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::{Duration, Instant};

use rdpconnect::card::CardSource;
use rdpconnect::devices::SCARD_ID;
use rdpconnect::nla::der_sequence_len;
use rdpconnect::trust::{Fingerprint, Refusal};
use rdpconnect::{
    Credentials, Options, ScreenFormat, SharedRng, TrustPolicy, monotonic_ms, run, write_outputs,
};
use rdpkit::channel::Reassembler;
use rdpkit::credssp::{
    Credentials as NtlmCredentials, SecretKey, TsCredentials, TsPasswordCreds, ntowf_v2,
    subject_public_key,
};
use rdpkit::credssp_server::{
    CredSspServer, CredSspServerConfig, CredentialLookup, NtlmServerConfig,
};
use rdpkit::gcc::{ConferenceCreateResponse, ServerBlock, ServerSecurityData};
use rdpkit::info::{SEC_LICENSE_PKT, SecurityHeader};
use rdpkit::mcs::ConnectResponse;
use rdpkit::preconnect::{PreconnectionPdu, decode_size};
use rdpkit::rdpdr;
use rdpkit::rdpdr_server;
use rdpkit::scard::{
    Blocking, Bytes, Call, CardState, CardStatus, Charset, IoRequest, PendingToken,
    ReaderStateCall, ReaderStateReturn, Return, ScardCode, ScardContext, ScardDevice, ScardHandle,
    SmartCardBackend, TransmitResponse,
};
use rdpkit::scard_server::{ScardEvent, ScardServer, ScardServerPolicy, calls as card_calls};
use rdpkit::session::{EarlyUserAuthorization, McsPdu, State};
use rdpkit::share::{DataBody, DataPdu, SERVER_CHANNEL_ID};
use rdpkit::update::{
    ArcScPrivatePacket, LogonInfoExtended, PDUTYPE2_ARC_STATUS, PDUTYPE2_SAVE_SESSION_INFO,
    PDUTYPE2_UPDATE, SaveSessionInfo,
};
use rdpkit::x224::{ConnectionConfirm, ConnectionRequest, NegData};
use rdpkit::x509::Certificate;
use tlskit::Alert;
use tlskit::auth::SignatureScheme;
use tlskit::hash::Hash;
use tlskit::{ecdsa, p256, tls12, tls12_server, tls13};

const PASSWORD: &str = "rdpconnect-test-password-not-real";
const USER: &str = "rdpconnect-test-user";
const DOMAIN: &str = "LABDOM";

#[path = "../src/testcert.rs"]
mod testcert;
use testcert::{der_sign, self_signed};

// ---------------------------------------------------------------------------------------------------------------
// The scripted RDP part (as tests/session_flow.rs)
// ---------------------------------------------------------------------------------------------------------------

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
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

const ATTACH_CONFIRM: [u8; 11] = [
    0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
];
const JOIN_CONF_1007: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xef, 0x03, 0xef,
];
const JOIN_CONF_1003: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xeb, 0x03, 0xeb,
];
const SERVER: u16 = 1002;
const IO: u16 = 1003;
const SHARE_ID: u32 = 0x0001_03ea;
const LICENSE_DECRYPTED: &str = "ff 03 10 00 07 00 00 00 02 00 00 00 04 00 00 00";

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

/// The 4.1.4 response with security none and no static channels, echoing `requested` as the server core data's
/// `clientRequestedProtocols` (3.2.5.3.4: the client checks that nothing rewrote the negotiation).
fn connect_response(requested: u32, channels: &[u16]) -> Vec<u8> {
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
            ServerBlock::Network(n) => n.channel_ids = channels.to_vec(),
            ServerBlock::Core(c) => c.client_requested_protocols = Some(requested),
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

/// A Bitmap Update with one 2x1, 16-bit rectangle at the origin (derived, as in `tests/session_flow.rs`).
fn bitmap_update() -> Vec<u8> {
    let mut b = Vec::new();
    for w in [1u16, 1, 0, 0, 1, 0, 2, 1, 16, 0x0400, 4] {
        b.extend(w.to_le_bytes());
    }
    b.extend([0xAA, 0xBB, 0xCC, 0xDD]);
    b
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

/// Everything the server says after the security upgrade.
fn rdp_script(requested: u32, cards: bool, one_channel: bool) -> Vec<u8> {
    let mut licence = Vec::new();
    SecurityHeader::basic(SEC_LICENSE_PKT).encode_into(&mut licence);
    licence.extend(hex(LICENSE_DECRYPTED));
    let channel = cards || one_channel;
    let channels: &[u16] = if channel { &[CARD_CHANNEL] } else { &[] };
    [
        connect_response(requested, channels),
        ATTACH_CONFIRM.to_vec(),
        JOIN_CONF_1007.to_vec(),
        JOIN_CONF_1003.to_vec(),
        if channel {
            JOIN_CONF_1004.to_vec()
        } else {
            Vec::new()
        },
        indication(IO, &licence),
        indication(IO, &hex(DEMAND_ACTIVE)),
        indication(IO, &hex(SERVER_SYNC)),
        indication(IO, &hex(SERVER_COOPERATE)),
        indication(IO, &hex(SERVER_GRANTED)),
        indication(IO, &hex(SERVER_FONTMAP)),
        indication(IO, &data_pdu(PDUTYPE2_UPDATE, bitmap_update())),
    ]
    .concat()
}

// ---------------------------------------------------------------------------------------------------------------
// The server: tlskit's test peers and rdpkit's CredSspServer
// ---------------------------------------------------------------------------------------------------------------

#[derive(Clone, Copy, PartialEq, Eq)]
enum TlsVersion {
    V13,
    V12,
}

struct Ec13(p256::SecretKey, SharedRng);

impl tls13::Signer for Ec13 {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(der_sign(&self.0, content, &self.1.array::<32>().unwrap()))
    }
}

struct Ec12(p256::SecretKey, SharedRng);

impl tls12_server::Signer for Ec12 {
    fn kind(&self) -> tls12_server::SignerKind {
        tls12_server::SignerKind::Ecdsa
    }
    fn schemes(&self) -> &[SignatureScheme] {
        &[SignatureScheme::ECDSA_SECP256R1_SHA256]
    }
    fn sign(&mut self, _scheme: SignatureScheme, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(der_sign(&self.0, content, &self.1.array::<32>().unwrap()))
    }
}

struct Rng12(SharedRng);

impl tls12::Random for Rng12 {
    fn fill(&mut self, out: &mut [u8]) -> Result<(), tlskit::tls::RandomError> {
        tlskit::tls::Random::fill(&mut self.0, out)
    }
}

enum Tls {
    V13(Box<tls13::Server<Ec13>>),
    V12(Box<tls12_server::Server>),
}

impl Tls {
    fn new(
        version: TlsVersion,
        chain: Vec<u8>,
        signing_key: p256::SecretKey,
        rng: &SharedRng,
    ) -> Self {
        match version {
            TlsVersion::V13 => {
                let mut cfg = tls13::ServerConfig::default();
                cfg.certificate_chain = vec![chain];
                let mut inputs = tls13::ServerInputs::new(rng.array().unwrap());
                inputs.x25519_secret = Some(rng.array().unwrap());
                inputs.p256_secret = Some(rng.array().unwrap());
                inputs.p384_secret = Some(rng.array().unwrap());
                Self::V13(Box::new(
                    tls13::Server::new(cfg, inputs, Ec13(signing_key, rng.clone())).unwrap(),
                ))
            }
            TlsVersion::V12 => {
                let credential = tls12_server::Credential::ecdhe(
                    vec![chain],
                    Box::new(Ec12(signing_key, rng.clone())),
                );
                let cfg = tls12_server::ServerConfig::new(vec![credential]);
                Self::V12(Box::new(
                    tls12_server::Server::new(cfg, Box::new(Rng12(rng.clone()))).unwrap(),
                ))
            }
        }
    }

    fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        match self {
            Self::V13(s) => s.handle_input(data),
            Self::V12(s) => s.handle_input(data),
        }
        .map_err(|e| e.to_string())
    }

    fn take_output(&mut self) -> Vec<u8> {
        match self {
            Self::V13(s) => s.take_output(),
            Self::V12(s) => s.take_output(),
        }
    }

    /// Moves events into the buffers: application data, whether the handshake is complete, whether the peer closed.
    fn events(&mut self, plain: &mut Vec<u8>, established: &mut bool, closed: &mut bool) {
        match self {
            Self::V13(s) => {
                while let Some(e) = s.poll_event() {
                    match e {
                        tls13::Event::HandshakeComplete => *established = true,
                        tls13::Event::ApplicationData(d) => plain.extend(d),
                        tls13::Event::PeerClosed | tls13::Event::TruncatedClose => *closed = true,
                        _ => {}
                    }
                }
            }
            Self::V12(s) => {
                while let Some(e) = s.poll_event() {
                    match e {
                        tls12::Event::HandshakeComplete => *established = true,
                        tls12::Event::ApplicationData(d) => plain.extend(d),
                        tls12::Event::Closed | tls12::Event::TruncatedClose => *closed = true,
                        _ => {}
                    }
                }
            }
        }
    }

    fn send(&mut self, data: &[u8]) {
        match self {
            Self::V13(s) => s.send_application_data(data),
            Self::V12(s) => s.send_application_data(data),
        }
        .unwrap();
    }
}

struct Accounts(Vec<NtlmCredentials>);

impl CredentialLookup for Accounts {
    fn ntowf_v2(&self, user: &str, domain: &str) -> Option<SecretKey> {
        self.0
            .iter()
            .find(|c| c.user() == user && c.domain() == domain)
            .map(ntowf_v2)
    }
}

/// What the server is to do.
#[allow(clippy::struct_excessive_bools)] // independent switches of the test server
#[derive(Clone)]
struct Plan {
    version: TlsVersion,
    /// The protocol put in the Connection Confirm.
    selected: u32,
    /// For `HYBRID_EX`: the Early User Authorization Result to send after `CredSSP`.
    early_auth: Option<EarlyUserAuthorization>,
    /// Sign the handshake with a key that is not the certificate's.
    sign_with_other_key: bool,
    /// Answer the `ClientHello` with this fatal alert description instead of a handshake (a plaintext record).
    alert_to_hello: Option<u8>,
    /// After the first `CredSSP` request, make the server's own record layer fail (a record it cannot decrypt is fed
    /// to it) so that it sends a fatal alert in the middle of `CredSSP`, as Windows Server 2025 does.
    alert_in_credssp: bool,
    /// The Direct Approach behind a pre-connection PDU (MS-RDPBCGR 5.4.2.2, MS-RDPEPS): read the PDU in the clear,
    /// run TLS and `CredSSP` at once, and only then read the Connection Request, inside TLS.
    direct: bool,
    /// PDUs sent after the script, in the same write.
    tail: Vec<u8>,
    /// Grant one static channel and serve `RDPDR` on it with a smart card server (`CardPeer`) that ends the
    /// connection once its calls are answered.
    cards: bool,
    /// Accept one static channel and say nothing on it.
    one_channel: bool,
}

impl Plan {
    fn new(version: TlsVersion, selected: u32) -> Self {
        Self {
            version,
            selected,
            early_auth: None,
            sign_with_other_key: false,
            alert_to_hello: None,
            alert_in_credssp: false,
            direct: false,
            tail: Vec::new(),
            cards: false,
            one_channel: false,
        }
    }
}

#[derive(Default)]
struct Report {
    /// Every octet the server read from the TCP socket.
    raw_in: Vec<u8>,
    /// Application data decrypted by the server.
    plain_in: Vec<u8>,
    tls_established: bool,
    tls_error: Option<String>,
    credssp_done: bool,
    credssp_error: Option<String>,
    /// The `TSPasswordCreds` the client delegated: (domain, user, password) as UTF-16LE.
    delegated: Option<(Vec<u8>, Vec<u8>, Vec<u8>)>,
    /// `Plan::direct`: the PDU read in the clear.
    preconnection: Option<PreconnectionPdu>,
    /// `Plan::direct`: the `requestedProtocols` of the Connection Request read inside TLS.
    requested_inside_tls: Option<u32>,
    /// `Plan::cards`: the kinds of the devices announced and the returns the smart card calls got.
    devices: Vec<u32>,
    card_returns: Vec<Return>,
}

struct Server {
    addr: std::net::SocketAddr,
    cert_fingerprint: Fingerprint,
    handle: thread::JoinHandle<Report>,
}

fn utf16le(s: &str) -> Vec<u8> {
    s.encode_utf16().flat_map(u16::to_le_bytes).collect()
}

fn read_some(conn: &mut TcpStream, report: &mut Report) -> Option<Vec<u8>> {
    let mut buf = vec![0u8; 16 * 1024];
    match conn.read(&mut buf) {
        Ok(0) => None,
        Ok(n) => {
            report.raw_in.extend_from_slice(&buf[..n]);
            Some(buf[..n].to_vec())
        }
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ) =>
        {
            Some(Vec::new())
        }
        Err(_) => None,
    }
}

fn spawn_server(plan: Plan) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let rng = SharedRng::os();
    let cert_key = p256::SecretKey::from_random_octets(&rng.array::<32>().unwrap()).unwrap();
    let cert = self_signed(
        &cert_key,
        "rdpconnect loopback",
        &rng.array::<32>().unwrap(),
    );
    let cert_fingerprint = Fingerprint::of(&cert);
    // The tool must be able to parse what the test server presents; fail here, not as a puzzling refusal.
    Certificate::parse(&cert).expect("the hand-built certificate parses");
    // The pool is not Send (it is shared by Rc); the server thread draws from its own.
    let handle = thread::spawn(move || {
        let rng = SharedRng::os();
        serve(listener, &plan, &rng, cert_key, cert)
    });
    Server {
        addr,
        cert_fingerprint,
        handle,
    }
}

fn serve(
    listener: TcpListener,
    plan: &Plan,
    rng: &SharedRng,
    cert_key: p256::SecretKey,
    cert: Vec<u8>,
) -> Report {
    let mut report = Report::default();
    let (mut conn, _) = listener.accept().unwrap();
    conn.set_read_timeout(Some(Duration::from_millis(100)))
        .unwrap();
    let started = Instant::now();
    let overdue = || started.elapsed() > Duration::from_secs(40);

    // The Connection Request (one TPKT), or in the Direct Approach the pre-connection PDU (`cbSize` octets).
    let size = |b: &[u8]| {
        if plan.direct {
            decode_size(b).ok()
        } else {
            (b.len() >= 4).then(|| usize::from(u16::from_be_bytes([b[2], b[3]])))
        }
    };
    let mut request = Vec::new();
    while size(&request).is_none_or(|n| request.len() < n) {
        match read_some(&mut conn, &mut report) {
            Some(d) => request.extend(d),
            None => return report,
        }
        if overdue() {
            return report;
        }
    }
    // What the client sent behind the pre-connection PDU is the start of its TLS stream.
    let mut tls_early = Vec::new();
    let mut requested = 0;
    if plan.direct {
        tls_early = request.split_off(size(&request).unwrap());
        report.preconnection = PreconnectionPdu::decode(&request).ok();
    } else {
        requested = ConnectionRequest::decode(&request)
            .ok()
            .and_then(|r| r.neg_req)
            .map_or(0, |n| n.requested_protocols);
    }
    let confirm = ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol: plan.selected,
        },
    )
    .encode()
    .unwrap();
    if !plan.direct {
        conn.write_all(&confirm).unwrap();
    }
    if plan.selected == 0 {
        // Standard RDP Security: the client must refuse before sending anything more.
        while read_some(&mut conn, &mut report).is_some() && !overdue() {}
        return report;
    }

    // TLS. The signing key is the certificate's unless the plan says otherwise.
    let signing_key = if plan.sign_with_other_key {
        p256::SecretKey::from_random_octets(&rng.array::<32>().unwrap()).unwrap()
    } else {
        cert_key
    };
    let spki_key = {
        let c = Certificate::parse(&cert).unwrap();
        subject_public_key(c.spki).unwrap().to_vec()
    };
    let mut tls = Tls::new(plan.version, cert, signing_key, rng);
    let mut plain = Vec::new();
    let mut closed = false;
    while !report.tls_established {
        let d = if tls_early.is_empty() {
            let Some(d) = read_some(&mut conn, &mut report) else {
                return report;
            };
            d
        } else {
            std::mem::take(&mut tls_early)
        };
        if let Some(code) = plan.alert_to_hello {
            // content type 21 (alert), legacy version 3.3, length 2, level fatal, the description.
            conn.write_all(&[21, 3, 3, 0, 2, 2, code]).unwrap();
            while read_some(&mut conn, &mut report).is_some() && !overdue() {}
            return report;
        }
        if let Err(e) = tls.feed(&d) {
            let _ = conn.write_all(&tls.take_output());
            report.tls_error = Some(e);
            return report;
        }
        let _ = conn.write_all(&tls.take_output());
        tls.events(&mut plain, &mut report.tls_established, &mut closed);
        if overdue() {
            return report;
        }
    }

    // CredSSP, when the protocol selected has it.
    if plan.selected & 0x0a != 0 {
        let mut cs = CredSspServer::new(CredSspServerConfig {
            version: 6,
            public_key: spki_key,
            ntlm: Some(NtlmServerConfig {
                lookup: Box::new(Accounts(vec![NtlmCredentials::new(DOMAIN, USER, PASSWORD)])),
                server_challenge: rng.array().unwrap(),
                timestamp: Some(filetime()),
                nb_computer_name: "SRV".into(),
                nb_domain_name: DOMAIN.into(),
                version: None,
                require_128bit: true,
            }),
            kerberos: None,
        })
        .unwrap();
        loop {
            let Some(n) = der_sequence_len(&plain).ok().flatten() else {
                let Some(d) = read_some(&mut conn, &mut report) else {
                    report.credssp_error = Some("the client went away".into());
                    return report;
                };
                if let Err(e) = tls.feed(&d) {
                    report.tls_error = Some(e);
                    return report;
                }
                let _ = conn.write_all(&tls.take_output());
                tls.events(&mut plain, &mut report.tls_established, &mut closed);
                if closed || overdue() {
                    report.credssp_error = Some("closed or overdue".into());
                    return report;
                }
                continue;
            };
            let request: Vec<u8> = plain.drain(..n).collect();
            if plan.alert_in_credssp {
                // An application_data record with a body that is no AEAD output: the engine fails and queues an alert.
                let _ = tls.feed(
                    &[
                        23, 3, 3, 0, 24, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17,
                        18, 19, 20, 21, 22, 23, 24,
                    ][..],
                );
                let _ = conn.write_all(&tls.take_output());
                thread::sleep(Duration::from_millis(300));
                return report;
            }
            match cs.receive(&request) {
                Ok(Some(reply)) => {
                    tls.send(&reply);
                    let _ = conn.write_all(&tls.take_output());
                }
                Ok(None) => break,
                Err(e) => {
                    report.credssp_error = Some(e.to_string());
                    if let Some(rsp) = cs.error_response() {
                        tls.send(&rsp);
                        let _ = conn.write_all(&tls.take_output());
                    }
                    // Let the client read the error before the socket goes.
                    thread::sleep(Duration::from_millis(300));
                    return report;
                }
            }
        }
        report.credssp_done = true;
        let delegated = cs.credentials().expect("authInfo delegated");
        let pw = TsPasswordCreds::decode(&delegated.credentials).unwrap();
        report.delegated = Some((
            pw.domain_name.clone(),
            pw.user_name.clone(),
            pw.password.clone(),
        ));
        let _: &TsCredentials = delegated;
    }

    if plan.direct {
        // X.224 inside the security: the Connection Request first, then the confirm.
        while plain.len() < 4 || plain.len() < usize::from(u16::from_be_bytes([plain[2], plain[3]]))
        {
            let Some(d) = read_some(&mut conn, &mut report) else {
                return report;
            };
            if tls.feed(&d).is_err() || overdue() {
                return report;
            }
            tls.events(&mut plain, &mut report.tls_established, &mut closed);
        }
        let n = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
        let inside: Vec<u8> = plain.drain(..n).collect();
        requested = ConnectionRequest::decode(&inside)
            .ok()
            .and_then(|r| r.neg_req)
            .map_or(0, |n| n.requested_protocols);
        report.requested_inside_tls = Some(requested);
        tls.send(&confirm);
    }
    if let Some(result) = plan.early_auth {
        tls.send(&result.encode());
    }
    tls.send(
        &[
            rdp_script(requested, plan.cards, plan.one_channel),
            plan.tail.clone(),
        ]
        .concat(),
    );
    let _ = conn.write_all(&tls.take_output());
    let mut cards = plan.cards.then(CardPeer::new);
    if let Some(peer) = cards.as_mut() {
        for packet in peer.start() {
            tls.send(&packet);
        }
        let _ = conn.write_all(&tls.take_output());
    }

    // Read until the client goes.
    while !closed && !overdue() {
        let Some(d) = read_some(&mut conn, &mut report) else {
            break;
        };
        if tls.feed(&d).is_err() {
            break;
        }
        let _ = conn.write_all(&tls.take_output());
        tls.events(&mut plain, &mut report.tls_established, &mut closed);
        if let Some(peer) = cards.as_mut() {
            for packet in peer.serve(&mut plain) {
                tls.send(&packet);
            }
            let _ = conn.write_all(&tls.take_output());
            if peer.done {
                break;
            }
        }
    }
    if let Some(peer) = cards {
        report.devices = peer.devices;
        report.card_returns = peer.returns;
    }
    report.plain_in = plain;
    report
}

// ---------------------------------------------------------------------------------------------------------------
// The smart card server on `RDPDR`, and a backend that stands where this computer's readers would
// ---------------------------------------------------------------------------------------------------------------

const CARD_CHANNEL: u16 = 1004;
const JOIN_CONF_1004: [u8; 15] = [
    0x03, 0x00, 0x00, 0x0f, 0x02, 0xf0, 0x80, 0x3e, 0x00, 0x00, 0x06, 0x03, 0xec, 0x03, 0xec,
];
/// The reader the backend has, and octets of a command and an answer that no output file may hold.
const READER: &str = "Loopback Reader";
const APDU: &[u8] = &[0x00, 0x20, 0x00, 0x80, 0x04, 0x37, 0x31, 0x39, 0x35];
const ANSWER: &[u8] = &[0xC4, 0x9D, 0xE2, 0x5B, 0x90, 0x00];
const ASK: u32 = 3;

/// `rdpdr_server` and `scard_server` of the library: establish, wait for a status change without limit, connect,
/// transmit. Each call follows the answer of the one before.
struct CardPeer {
    server: rdpdr_server::Server,
    cards: ScardServer,
    reassembler: Reassembler,
    devices: Vec<u32>,
    returns: Vec<Return>,
    context: Option<ScardContext>,
    done: bool,
}

impl CardPeer {
    fn new() -> Self {
        Self {
            server: rdpdr_server::Server::new(rdpdr_server::ServerPolicy::default()).unwrap(),
            cards: ScardServer::new(SCARD_ID, ScardServerPolicy::default()).unwrap(),
            reassembler: Reassembler::new(1 << 20),
            devices: Vec::new(),
            returns: Vec::new(),
            context: None,
            done: false,
        }
    }

    fn wrap(pdus: &[Vec<u8>]) -> Vec<Vec<u8>> {
        pdus.iter()
            .flat_map(|p| rdpdr::encode_for_channel(p, 1600).unwrap())
            .map(|chunk| indication(CARD_CHANNEL, &chunk))
            .collect()
    }

    fn start(&mut self) -> Vec<Vec<u8>> {
        // The client announces its devices after the logon (`rdpdr::Policy::user_logged_on_pdu`).
        let mut pdus = self.server.start().unwrap().send;
        pdus.extend(self.server.user_logged_on().unwrap().send);
        Self::wrap(&pdus)
    }

    /// Takes the whole packets out of `plain` and answers what the card channel carries.
    fn serve(&mut self, plain: &mut Vec<u8>) -> Vec<Vec<u8>> {
        let mut send = Vec::new();
        while plain.len() >= 4 {
            let n = usize::from(u16::from_be_bytes([plain[2], plain[3]]));
            if n < 7 || plain.len() < n {
                break;
            }
            let packet: Vec<u8> = plain.drain(..n).collect();
            let Ok(McsPdu::SendData {
                channel_id: CARD_CHANNEL,
                user_data,
                ..
            }) = McsPdu::decode(&packet[7..])
            else {
                continue;
            };
            let Some(message) = self.reassembler.push(&user_data).unwrap() else {
                continue;
            };
            let out = self.server.receive(&message).unwrap();
            let mut pdus = out.send;
            for event in &out.events {
                if let rdpdr_server::ServerEvent::DeviceAnnounced { device, .. } = event {
                    self.devices.push(device.device_type);
                    if device.device_id == SCARD_ID {
                        pdus.extend(self.cards.open(&mut self.server, 0).unwrap().1.send);
                    }
                }
                let so = self.cards.on_event(&mut self.server, 0, event).unwrap();
                pdus.extend(so.send);
                for e in so.events {
                    match e {
                        ScardEvent::Opened { .. } => {
                            pdus.extend(self.call(card_calls::establish_context(2)));
                        }
                        ScardEvent::Reply { result, .. } => {
                            pdus.extend(self.next(result));
                        }
                        other => panic!("{other:?}"),
                    }
                }
            }
            send.extend(Self::wrap(&pdus));
        }
        send
    }

    fn call(&mut self, call: Call) -> Vec<Vec<u8>> {
        let (_, out) = self.cards.send(&mut self.server, 0, call).unwrap();
        out.send
    }

    fn next(&mut self, result: Return) -> Vec<Vec<u8>> {
        self.returns.push(result.clone());
        match result {
            Return::EstablishContext { context, .. } => {
                self.context = Some(context.clone());
                let ask = ReaderStateCall {
                    reader: READER.into(),
                    current_state: 0,
                    event_state: 0,
                    atr: Bytes::default(),
                };
                self.call(card_calls::get_status_change(
                    &context,
                    u32::MAX,
                    vec![ask],
                    Charset::Unicode,
                ))
            }
            Return::StatusChange { .. } => {
                let context = self.context.clone().unwrap();
                self.call(card_calls::connect(
                    &context,
                    READER,
                    2,
                    3,
                    Charset::Unicode,
                ))
            }
            Return::Connect { handle, .. } => {
                self.call(card_calls::transmit(&handle, 2, APDU, 256))
            }
            _ => {
                self.done = true;
                Vec::new()
            }
        }
    }
}

/// What the backend saw, shared with the test.
#[derive(Default)]
struct Seen {
    made: u32,
    sent: Vec<u8>,
    polls_while_held: u32,
}

struct LoopbackCards {
    seen: Arc<Mutex<Seen>>,
    held: Option<PendingToken>,
}

impl LoopbackCards {
    /// Answers the held status change on the third turn that asks.
    fn finished(device: &mut ScardDevice<Self>) -> Vec<(u32, Return)> {
        let backend = device.client_mut().backend_mut();
        let Some(token) = backend.held else {
            return Vec::new();
        };
        let mut seen = backend.seen.lock().unwrap();
        seen.polls_while_held += 1;
        if seen.polls_while_held < ASK {
            return Vec::new();
        }
        drop(seen);
        backend.held = None;
        let answer = Return::StatusChange {
            code: ScardCode::S_SUCCESS,
            readers: vec![ReaderStateReturn {
                current_state: 0,
                event_state: 0x22,
                atr: Bytes::from(&[0x3B, 0x00][..]),
            }],
        };
        device
            .completion_of(token)
            .map(|id| (id, answer))
            .into_iter()
            .collect()
    }
}

impl SmartCardBackend for LoopbackCards {
    fn establish_context(&mut self, _scope: u32) -> Result<ScardContext, ScardCode> {
        ScardContext::new(&[1, 2, 3, 4]).map_err(|_| ScardCode::E_NO_MEMORY)
    }
    fn release_context(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        Ok(())
    }
    fn cancel(&mut self, _c: &ScardContext) -> Result<(), ScardCode> {
        Ok(())
    }
    fn list_readers(&mut self, _c: &ScardContext, _g: &[String]) -> Result<Vec<String>, ScardCode> {
        Ok(vec![READER.into()])
    }
    fn get_status_change(
        &mut self,
        _c: &ScardContext,
        _t: u32,
        _r: &[ReaderStateCall],
    ) -> Result<Vec<ReaderStateReturn>, ScardCode> {
        Err(ScardCode::E_TIMEOUT)
    }
    fn get_status_change_deferred(
        &mut self,
        _c: &ScardContext,
        _t: u32,
        _r: &[ReaderStateCall],
    ) -> Blocking<Vec<ReaderStateReturn>> {
        Blocking::Pending
    }
    fn call_pending(&mut self, token: PendingToken) {
        self.held = Some(token);
    }
    fn connect(
        &mut self,
        c: &ScardContext,
        _reader: &str,
        _share: u32,
        _protocols: u32,
    ) -> Result<(ScardHandle, u32), ScardCode> {
        let handle =
            ScardHandle::new(c.clone(), &[9, 9, 9, 9]).map_err(|_| ScardCode::E_NO_MEMORY)?;
        Ok((handle, 2))
    }
    fn reconnect(&mut self, _h: &ScardHandle, _s: u32, _p: u32, _i: u32) -> Result<u32, ScardCode> {
        Ok(2)
    }
    fn disconnect(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Ok(())
    }
    fn begin_transaction(&mut self, _h: &ScardHandle) -> Result<(), ScardCode> {
        Ok(())
    }
    fn end_transaction(&mut self, _h: &ScardHandle, _d: u32) -> Result<(), ScardCode> {
        Ok(())
    }
    fn state(&mut self, _h: &ScardHandle) -> Result<CardState, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn status(&mut self, _h: &ScardHandle) -> Result<CardStatus, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn transmit(
        &mut self,
        _h: &ScardHandle,
        _pci: &IoRequest,
        send: &[u8],
        _recv_pci: Option<&IoRequest>,
    ) -> Result<TransmitResponse, ScardCode> {
        self.seen.lock().unwrap().sent = send.to_vec();
        Ok(TransmitResponse {
            recv_pci: None,
            data: Bytes::from(ANSWER),
        })
    }
    fn control(&mut self, _h: &ScardHandle, _code: u32, _i: &[u8]) -> Result<Vec<u8>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
    fn get_attrib(&mut self, _h: &ScardHandle, _id: u32) -> Result<Vec<u8>, ScardCode> {
        Err(ScardCode::E_UNSUPPORTED_FEATURE)
    }
}

fn card_source(seen: &Arc<Mutex<Seen>>) -> CardSource {
    let seen = Arc::clone(seen);
    CardSource::new(
        move || {
            seen.lock().unwrap().made += 1;
            LoopbackCards {
                seen: Arc::clone(&seen),
                held: None,
            }
        },
        LoopbackCards::finished,
    )
}

#[test]
fn the_host_readers_serve_the_servers_calls_and_their_buffers_are_not_written() {
    let mut plan = Plan::new(TlsVersion::V13, 2);
    plan.cards = true;
    let server = spawn_server(plan);
    let mut opts = options(
        TrustPolicy::Pin(vec![server.cert_fingerprint]),
        HYBRID_PROTOCOLS,
    );
    // The server ends the connection when it has its answers; this is the limit when it never does.
    opts.hold = Duration::from_secs(15);
    let seen = Arc::new(Mutex::new(Seen::default()));
    opts.channels.devices.host_smartcard = true;
    opts.channels.devices.card_source = Some(card_source(&seen));
    opts.channels.devices.trace = true;
    opts.channels.trace = true;
    opts.wire_trace = true;
    let out = go(&server, &opts);
    let report = server.handle.join().unwrap();

    assert_eq!(out.channels.requested, [rdpkit::rdpdr::CHANNEL_NAME]);
    // One smart card device (RDPDR_DTYP_SMARTCARD, 0x20).
    assert_eq!(report.devices, [0x20]);
    // Four answers, the held status change among them: it was collected with nothing arriving from the server.
    assert_eq!(report.card_returns.len(), 4, "{:?}", out.channels.errors);
    assert!(matches!(
        &report.card_returns[1],
        Return::StatusChange { code, readers } if code.is_success() && readers[0].event_state == 0x22
    ));
    let Return::Transmit { code, recv, .. } = &report.card_returns[3] else {
        panic!("{:?}", report.card_returns[3]);
    };
    assert!(code.is_success());
    assert!(matches!(recv, rdpkit::scard::Output::Data(d) if d.as_slice() == ANSWER));
    {
        let seen = seen.lock().unwrap();
        assert_eq!((seen.made, seen.polls_while_held), (1, ASK));
        assert_eq!(seen.sent, APDU);
    }

    // The trace names the calls and holds no octet of their buffers.
    let lines = &out.channels.devices.lines;
    assert!(
        lines.iter().any(|l| l.contains("SCARD_IOCTL_TRANSMIT")),
        "{lines:?}"
    );
    for l in lines {
        assert!(l.ends_with("put=(withheld)"), "{l}");
    }
    let dir = temp_dir("cards");
    let files = write_outputs(&out, &dir, ScreenFormat::None).unwrap();
    assert!(files.iter().any(|f| f.ends_with("device-trace.txt")));
    for f in &files {
        let text = std::fs::read(f).unwrap();
        for secret in [APDU, ANSWER] {
            let hex = secret
                .iter()
                .fold(String::new(), |s, b| format!("{s}{b:02x}"));
            assert!(!contains(&text, secret), "{}", f.display());
            assert!(!contains(&text, hex.as_bytes()), "{}", f.display());
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn a_card_source_redirects_nothing_unless_the_run_asks() {
    let server = spawn_server(Plan::new(TlsVersion::V13, 2));
    let mut opts = options(
        TrustPolicy::Pin(vec![server.cert_fingerprint]),
        HYBRID_PROTOCOLS,
    );
    let seen = Arc::new(Mutex::new(Seen::default()));
    opts.channels.devices.card_source = Some(card_source(&seen));
    let out = go(&server, &opts);
    let _ = server.handle.join().unwrap();
    assert_eq!(out.error, None, "{}", out.trace.render());
    assert!(out.channels.requested.is_empty());
    assert_eq!(seen.lock().unwrap().made, 0);
}

#[test]
fn the_plain_program_refuses_the_host_readers() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_rdpconnect"))
        .args(["--host", "127.0.0.1:1", "--out"])
        .arg(temp_dir("refused"))
        .arg("--host-smartcard")
        .output()
        .unwrap();
    let err = String::from_utf8_lossy(&out.stderr);
    assert_eq!(out.status.code(), Some(2), "{err}");
    assert!(err.contains("rdpconnect-pcsc"), "{err}");
}

fn filetime() -> u64 {
    rdpconnect::nla::filetime_now()
}

// ---------------------------------------------------------------------------------------------------------------
// The client side of each test
// ---------------------------------------------------------------------------------------------------------------

fn options(trust: TrustPolicy, protocols: u32) -> Options {
    let mut o = Options::new(Credentials::new(DOMAIN, USER, PASSWORD));
    o.hold = Duration::from_millis(300);
    o.connect_timeout = Duration::from_secs(40);
    o.trust = trust;
    o.protocols = protocols;
    o
}

fn go(server: &Server, opts: &Options) -> rdpconnect::Outcome {
    let stream = TcpStream::connect(server.addr).unwrap();
    let rng = SharedRng::os();
    let mut now = monotonic_ms();
    run(stream, opts, &rng, &mut now)
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("rdpconnect-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

const HYBRID_PROTOCOLS: u32 = 0x1 | 0x2;

/// The shared body of the success tests.
fn assert_active_over(version: TlsVersion, expect_name: &str) {
    let server = spawn_server(Plan::new(version, 2));
    let pin = server.cert_fingerprint;
    let opts = options(TrustPolicy::Pin(vec![pin]), HYBRID_PROTOCOLS);
    let out = go(&server, &opts);
    let report = server.handle.join().unwrap();

    assert_eq!(out.error, None, "{}", out.trace.render());
    assert!(out.reached_active);
    assert_eq!(out.final_state, State::Active);
    assert_eq!(out.selected_protocol, Some(2));
    assert_eq!(out.credssp_version, Some(6));
    assert_eq!(out.screen_errors, 0);
    assert_eq!(out.observed.leaf(), Some(pin));
    assert!(out.observed.accepted);
    assert_eq!(out.observed.refusal, None);
    let tls = out.tls.expect("TLS ran");
    assert_eq!(format!("{:?}", tls.version.unwrap()), expect_name);
    assert!(tls.cipher_suite.is_some());

    // The server saw the same fingerprint, finished the handshake and CredSSP, and was handed the account.
    assert!(
        report.tls_established && report.credssp_done,
        "{:?}",
        report.credssp_error
    );
    let (d, u, p) = report.delegated.clone().expect("credentials delegated");
    assert_eq!(
        (d, u, p),
        (utf16le(DOMAIN), utf16le(USER), utf16le(PASSWORD))
    );
    // The Connect Initial came through TLS as the first TPKT.
    assert_eq!(report.plain_in.first(), Some(&3));

    // The desktop size is the one in the Demand Active vector, and the bitmap landed at the origin.
    assert_eq!(out.screen.size(), Some((1280, 1024)));
    let ck = out.trace.checkpoint();
    assert_eq!(
        (ck.entries_dropped, ck.unframed_octets, ck.errors),
        (0, 0, 0)
    );

    // No secret was ever on the wire in the clear.
    for secret in [PASSWORD, USER, DOMAIN] {
        for form in [secret.as_bytes().to_vec(), utf16le(secret)] {
            assert!(!contains(&report.raw_in, &form), "{secret} on the wire");
        }
    }

    // Output files: written once, a PNG that reads back, no credential anywhere in them.
    let dir = temp_dir(expect_name);
    let files = write_outputs(&out, &dir, ScreenFormat::Both).unwrap();
    // trace.txt, trace.json, summary.txt, events.txt, screen.png and screen.ppm.
    assert_eq!(files.len(), 6);
    assert!(write_outputs(&out, &dir, ScreenFormat::Both).is_err());
    let png = std::fs::read(dir.join("screen.png")).unwrap();
    assert_eq!(&png[..8], &[0x89, b'P', b'N', b'G', 0x0d, 0x0a, 0x1a, 0x0a]);
    assert_eq!(u32::from_be_bytes(png[16..20].try_into().unwrap()), 1280);
    assert_eq!(u32::from_be_bytes(png[20..24].try_into().unwrap()), 1024);
    let ppm = std::fs::read(dir.join("screen.ppm")).unwrap();
    let header = b"P6\n1280 1024\n255\n";
    assert_eq!(&ppm[..header.len()], header);
    assert!(ppm[header.len()..header.len() + 3].iter().any(|&b| b != 0));
    let mut text = String::new();
    for f in &files {
        if f.extension().is_some_and(|e| e == "txt" || e == "json") {
            text.push_str(&std::fs::read_to_string(f).unwrap());
        }
    }
    for secret in [PASSWORD, USER, DOMAIN] {
        assert!(
            !text.contains(secret),
            "{secret} leaked into an output file"
        );
        assert!(!format!("{opts:?}").contains(secret));
    }
    assert!(text.contains("final_state: Active"));
    assert!(text.contains(&format!("certificate_sha256[0]: {pin}")));
    assert!(text.contains("credssp_version: 6"));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn tls13_credssp_session_reaches_active_and_renders() {
    assert_active_over(TlsVersion::V13, "Tls13");
}

#[test]
fn tls12_credssp_session_reaches_active_and_renders() {
    assert_active_over(TlsVersion::V12, "Tls12");
}

#[test]
fn tls_without_credssp_reaches_active() {
    let server = spawn_server(Plan::new(TlsVersion::V13, 1));
    let opts = options(
        TrustPolicy::Pin(vec![server.cert_fingerprint]),
        HYBRID_PROTOCOLS,
    );
    let out = go(&server, &opts);
    let report = server.handle.join().unwrap();
    assert_eq!(out.error, None, "{}", out.trace.render());
    assert!(out.reached_active);
    assert_eq!(out.selected_protocol, Some(1));
    assert_eq!(out.credssp_version, None);
    assert!(report.delegated.is_none());
}

#[test]
fn hybrid_ex_waits_for_the_early_user_authorization_result() {
    let mut plan = Plan::new(TlsVersion::V13, 8);
    plan.early_auth = Some(EarlyUserAuthorization::Success);
    let server = spawn_server(plan);
    let opts = options(
        TrustPolicy::Pin(vec![server.cert_fingerprint]),
        0x1 | 0x2 | 0x8,
    );
    let out = go(&server, &opts);
    let _ = server.handle.join().unwrap();
    assert_eq!(out.error, None, "{}", out.trace.render());
    assert!(out.reached_active);
    assert_eq!(out.selected_protocol, Some(8));
}

#[test]
fn a_denied_early_user_authorization_fails_the_run() {
    let mut plan = Plan::new(TlsVersion::V13, 8);
    plan.early_auth = Some(EarlyUserAuthorization::AccessDenied);
    let server = spawn_server(plan);
    let opts = options(
        TrustPolicy::Pin(vec![server.cert_fingerprint]),
        0x1 | 0x2 | 0x8,
    );
    let out = go(&server, &opts);
    let _ = server.handle.join().unwrap();
    assert!(!out.reached_active);
    assert!(out.error.as_deref().unwrap_or("").contains("session error"));
}

// ---------------------------------------------------------------------------------------------------------------
// The trust logic
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn a_wrong_fingerprint_is_refused_and_the_real_one_is_reported() {
    for version in [TlsVersion::V13, TlsVersion::V12] {
        let server = spawn_server(Plan::new(version, 2));
        let wrong = Fingerprint([0x5a; 32]);
        let opts = options(TrustPolicy::Pin(vec![wrong]), HYBRID_PROTOCOLS);
        let out = go(&server, &opts);
        let report = server.handle.join().unwrap();
        assert!(!out.reached_active);
        assert!(!out.observed.accepted);
        assert_eq!(out.observed.refusal, Some(Refusal::FingerprintMismatch));
        // The refusal went out as the typed alert, and the server sent none of its own.
        assert_eq!(out.tls_alerts.sent, Some(Alert::UnknownCa));
        assert_eq!(out.tls_alerts.received, None);
        assert_eq!(out.observed.leaf(), Some(server.cert_fingerprint));
        assert!(out.observed.leaf_public_key.is_empty());
        let err = out.error.as_deref().unwrap();
        assert!(err.contains("refused"), "{err}");
        // The server never got past the handshake, so no credential was sent, in any form.
        assert!(!report.credssp_done && report.delegated.is_none());
        for secret in [PASSWORD, USER] {
            assert!(!contains(&report.raw_in, secret.as_bytes()));
            assert!(!contains(&report.raw_in, &utf16le(secret)));
        }
        assert!(
            !report.plain_in.contains(&3),
            "no RDP octet reached the server"
        );
    }
}

#[test]
fn the_default_policy_refuses_and_says_which_fingerprint_it_saw() {
    let server = spawn_server(Plan::new(TlsVersion::V13, 2));
    let opts = options(TrustPolicy::default(), HYBRID_PROTOCOLS);
    let out = go(&server, &opts);
    let _ = server.handle.join().unwrap();
    assert!(!out.reached_active);
    assert_eq!(out.observed.refusal, Some(Refusal::NoPolicy));
    let report = rdpconnect::fingerprint_report(&out.observed).unwrap();
    assert!(
        report.contains(&server.cert_fingerprint.colon_hex()),
        "{report}"
    );
}

#[test]
fn insecure_trust_any_accepts_a_certificate_nobody_pinned() {
    for version in [TlsVersion::V13, TlsVersion::V12] {
        let server = spawn_server(Plan::new(version, 2));
        let opts = options(TrustPolicy::InsecureAny, HYBRID_PROTOCOLS);
        let out = go(&server, &opts);
        let _ = server.handle.join().unwrap();
        assert_eq!(out.error, None, "{}", out.trace.render());
        assert!(out.reached_active);
        // The accepted chain is the engine's own, and it is the certificate the server presented.
        assert_eq!(out.observed.chain, vec![server.cert_fingerprint]);
        assert_eq!(out.tls_alerts.received, None);
    }
}

/// The negotiated version, handed over by tlskit in `ServerAuth::version`, decides the signature rules. An ECDSA
/// P-256 key signing under the `ecdsa_secp384r1_sha384` scheme is valid in TLS 1.2 (the curve is not bound to the
/// scheme there) and refused in TLS 1.3 (it is), so the same octets give opposite verdicts by version alone. The
/// tool used to guess the version from the signed content; a guess cannot pass this test for both versions.
#[test]
fn the_version_tlskit_reports_decides_the_signature_rules() {
    use tlskit::auth::{Authenticator, ProtocolVersion, ServerAuth, Verdict};
    use tlskit::sha2::Sha384;

    let rng = SharedRng::os();
    let key = p256::SecretKey::from_random_octets(&rng.array::<32>().unwrap()).unwrap();
    let cert = self_signed(&key, "version test", &rng.array::<32>().unwrap());
    // Content that does NOT begin with 64 spaces, so a content-based guess says TLS 1.2; and a second content that
    // does, so a guess says TLS 1.3.
    for content in [vec![7u8; 100], [vec![0x20u8; 64], b"x".to_vec()].concat()] {
        let digest = Sha384::digest(&content);
        let sig =
            ecdsa::p256::sign_with_nonce(&key, digest.as_bytes(), &rng.array::<32>().unwrap())
                .unwrap();
        let sig = ecdsa::p256::encode_der(&sig).unwrap();
        for (version, accepted) in [
            (ProtocolVersion::Tls12, true),
            (ProtocolVersion::Tls13, false),
        ] {
            let (mut auth, seen) =
                rdpconnect::trust::PinAuthenticator::new(TrustPolicy::InsecureAny);
            let verdict = auth.authenticate_server(&ServerAuth::new(
                version,
                vec![&cert],
                SignatureScheme::ECDSA_SECP384R1_SHA384,
                &content,
                &sig,
            ));
            assert_eq!(
                matches!(verdict, Verdict::Accept(_)),
                accepted,
                "{version:?}"
            );
            assert_eq!(seen.borrow().accepted, accepted, "{version:?}");
            if !accepted {
                assert_eq!(seen.borrow().refusal, Some(Refusal::BadSignature));
            }
        }
    }
}

#[test]
fn an_alert_from_the_server_is_typed_in_the_error_and_the_summary() {
    for version in [TlsVersion::V13, TlsVersion::V12] {
        for (code, expect) in [
            (40u8, Alert::HandshakeFailure),
            // RDP servers send decryption_failed (21), which tlskit has no name for.
            (21, Alert::Unknown(21)),
        ] {
            let mut plan = Plan::new(version, 2);
            plan.alert_to_hello = Some(code);
            let server = spawn_server(plan);
            let out = go(
                &server,
                &options(TrustPolicy::InsecureAny, HYBRID_PROTOCOLS),
            );
            let _ = server.handle.join().unwrap();
            assert!(!out.reached_active);
            assert_eq!(out.tls_alerts.received, Some(expect));
            let err = out.error.as_deref().unwrap();
            assert!(
                err.contains("the server sent the TLS alert") && err.contains(&format!("({code})")),
                "{err}"
            );
            let text = rdpconnect::summary(&out);
            assert!(
                text.contains(&format!("tls_alert_received: {expect:?} ({code})")),
                "{text}"
            );
        }
    }
}

#[test]
fn a_handshake_signed_by_another_key_is_refused_even_under_trust_any_and_a_matching_pin() {
    for version in [TlsVersion::V13, TlsVersion::V12] {
        for pinned in [false, true] {
            let mut plan = Plan::new(version, 2);
            plan.sign_with_other_key = true;
            let server = spawn_server(plan);
            let trust = if pinned {
                TrustPolicy::Pin(vec![server.cert_fingerprint])
            } else {
                TrustPolicy::InsecureAny
            };
            let out = go(&server, &options(trust, HYBRID_PROTOCOLS));
            let report = server.handle.join().unwrap();
            assert!(!out.reached_active);
            assert_eq!(out.observed.refusal, Some(Refusal::BadSignature));
            assert_eq!(out.tls_alerts.sent, Some(Alert::DecryptError));
            assert!(!out.observed.accepted);
            assert!(!report.credssp_done);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------------
// Other refusals
// ---------------------------------------------------------------------------------------------------------------

#[test]
fn standard_rdp_security_is_refused_before_anything_is_sent() {
    let server = spawn_server(Plan::new(TlsVersion::V13, 0));
    let out = go(
        &server,
        &options(TrustPolicy::InsecureAny, HYBRID_PROTOCOLS),
    );
    let report = server.handle.join().unwrap();
    assert!(!out.reached_active);
    assert!(
        out.error
            .as_deref()
            .unwrap()
            .contains("Standard RDP Security")
    );
    // The server read the Connection Request and nothing after it.
    assert_eq!(report.raw_in[0], 3);
    let tpkt_len = usize::from(u16::from_be_bytes([report.raw_in[2], report.raw_in[3]]));
    assert_eq!(
        report.raw_in.len(),
        tpkt_len,
        "the client sent more than the Connection Request"
    );
}

#[test]
fn a_wrong_password_fails_credssp_and_leaks_nothing() {
    let server = spawn_server(Plan::new(TlsVersion::V13, 2));
    let mut opts = options(
        TrustPolicy::Pin(vec![server.cert_fingerprint]),
        HYBRID_PROTOCOLS,
    );
    opts.credentials = Credentials::new(DOMAIN, USER, "a-different-password-not-real");
    let out = go(&server, &opts);
    let report = server.handle.join().unwrap();
    assert!(!out.reached_active);
    let err = out.error.as_deref().unwrap();
    assert!(err.contains("CredSSP failed"), "{err}");
    assert!(report.credssp_error.is_some() && !report.credssp_done);
    for secret in ["a-different-password-not-real", PASSWORD, USER] {
        assert!(!err.contains(secret));
        assert!(!contains(&report.raw_in, secret.as_bytes()));
        assert!(!contains(&report.raw_in, &utf16le(secret)));
    }
    let text = format!("{}{}", out.trace.render(), rdpconnect::summary(&out));
    assert!(!text.contains("a-different-password-not-real"));
}

#[test]
fn a_server_that_closes_at_once_is_a_recorded_failure() {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (conn, _) = listener.accept().unwrap();
        drop(conn);
    });
    let stream = TcpStream::connect(addr).unwrap();
    let rng = SharedRng::os();
    let mut now = monotonic_ms();
    let out = run(
        stream,
        &options(TrustPolicy::InsecureAny, HYBRID_PROTOCOLS),
        &rng,
        &mut now,
    );
    t.join().unwrap();
    assert!(!out.reached_active);
    assert!(out.error.is_some());
    assert_eq!(out.final_state, State::AwaitConnectionConfirm);
}

#[test]
fn an_alert_that_ends_credssp_is_in_the_outcome_and_the_summary() {
    // Windows Server 2025 ended a TLS 1.3 connection with InternalError in the middle of CredSSP; the summary said
    // `tls_alert_received: none` because the alerts were read once, before CredSSP.
    let mut plan = Plan::new(TlsVersion::V13, 2);
    plan.alert_in_credssp = true;
    let server = spawn_server(plan);
    let pin = server.cert_fingerprint;
    let out = go(
        &server,
        &options(TrustPolicy::Pin(vec![pin]), HYBRID_PROTOCOLS),
    );
    let _ = server.handle.join().unwrap();
    assert!(!out.reached_active);
    let received = out.tls_alerts.received.expect("the alert is recorded");
    let err = out.error.as_deref().unwrap();
    assert!(err.contains("the server sent the TLS alert"), "{err}");
    let text = rdpconnect::summary(&out);
    assert!(
        text.contains(&format!(
            "tls_alert_received: {received:?} ({})",
            received.to_u8()
        )),
        "{text}"
    );
    assert!(!text.contains("tls_alert_received: none"), "{text}");
}

/// The extension code points of the `ClientHello` the tool sends, read from a socket that answers the Connection
/// Request with a Connection Confirm selecting `PROTOCOL_HYBRID` and then keeps the first TLS record.
fn client_hello_extensions(configure: impl FnOnce(&mut Options)) -> Vec<(u16, Vec<u8>)> {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let t = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        conn.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
        let mut buf = [0u8; 512];
        let _ = conn.read(&mut buf).unwrap();
        let confirm = ConnectionConfirm::with_neg_data(
            0,
            0x1234,
            NegData::Response {
                flags: 0,
                selected_protocol: 2,
            },
        )
        .encode()
        .unwrap();
        conn.write_all(&confirm).unwrap();
        let mut rec = Vec::new();
        while rec.len() < 5 || rec.len() < 5 + usize::from(u16::from_be_bytes([rec[3], rec[4]])) {
            let n = conn.read(&mut buf).unwrap();
            if n == 0 {
                break;
            }
            rec.extend_from_slice(&buf[..n]);
        }
        rec
    });
    let mut opts = options(TrustPolicy::InsecureAny, HYBRID_PROTOCOLS);
    opts.connect_timeout = Duration::from_secs(3);
    configure(&mut opts);
    let stream = TcpStream::connect(addr).unwrap();
    let rng = SharedRng::os();
    let mut now = monotonic_ms();
    let _ = run(stream, &opts, &rng, &mut now);
    let rec = t.join().unwrap();
    // record header (5), handshake header (4), legacy_version (2), random (32), session id, suites, compression.
    assert_eq!(rec[0], 22, "a handshake record");
    let hs = &rec[5..];
    let mut p = 4 + 2 + 32;
    p += 1 + usize::from(hs[p]);
    p += 2 + usize::from(u16::from_be_bytes([hs[p], hs[p + 1]]));
    p += 1 + usize::from(hs[p]);
    let total = usize::from(u16::from_be_bytes([hs[p], hs[p + 1]]));
    let mut ext = &hs[p + 2..p + 2 + total];
    let mut out = Vec::new();
    while !ext.is_empty() {
        let typ = u16::from_be_bytes([ext[0], ext[1]]);
        let len = usize::from(u16::from_be_bytes([ext[2], ext[3]]));
        out.push((typ, ext[4..4 + len].to_vec()));
        ext = &ext[4 + len..];
    }
    out
}

#[test]
fn the_tls13_client_hello_offers_psk_dhe_ke_because_windows_server_2025_requires_it() {
    // RFC 8446 4.2: psk_key_exchange_modes is extension 45; 4.2.9: ke_modes<1..255>, psk_dhe_ke is 1. A Windows
    // Server 2025 Schannel server completed the handshake of a hello without it and then sent InternalError on the
    // first CredSSP record (docs/notes/live-nla.md); with it the same exchange ran to the active state.
    let with = client_hello_extensions(|_| {});
    let modes: Vec<_> = with.iter().filter(|(t, _)| *t == 45).collect();
    assert_eq!(modes.len(), 1, "{with:?}");
    assert_eq!(modes[0].1, vec![1, 1], "one mode, psk_dhe_ke");
    // No server name was set, so no `server_name` goes out for the placeholder name (an IP literal).
    assert!(with.iter().all(|(t, _)| *t != 0), "{with:?}");
    // tlskit now offers it in every TLS 1.3 hello (commit 3cf9123), so the ticket switch no longer removes it; the
    // workaround in this tool is redundant but harmless. TLS 1.2 has no such extension.
    let off = client_hello_extensions(|o| o.request_tickets = false);
    let off_modes: Vec<_> = off.iter().filter(|(t, _)| *t == 45).collect();
    assert_eq!(off_modes.len(), 1, "{off:?}");
    assert_eq!(off_modes[0].1, vec![1, 1], "one mode, psk_dhe_ke");
    let t12 = client_hello_extensions(|o| o.tls12_only = true);
    assert!(t12.iter().all(|(t, _)| *t != 45), "{t12:?}");
}

#[test]
fn vmconnect_sends_the_preconnection_pdu_then_tls_and_credssp_then_x224() {
    const GUID: &str = "8e6b5b27-4f2a-4a52-b6c1-0123456789ab";
    for version in [TlsVersion::V13, TlsVersion::V12] {
        let mut plan = Plan::new(version, 2);
        plan.direct = true;
        let server = spawn_server(plan);
        let mut opts = options(TrustPolicy::Pin(vec![server.cert_fingerprint]), 2);
        let pdu = PreconnectionPdu::hyperv(GUID, true).unwrap();
        opts.vmconnect = Some(pdu.clone());
        let out = go(&server, &opts);
        let report = server.handle.join().unwrap();
        assert_eq!(out.error, None, "{}", out.trace.render());
        assert!(out.reached_active, "{}", out.trace.render());
        assert_eq!(out.selected_protocol, Some(2));
        assert_eq!(out.credssp_version, Some(6));
        assert!(report.credssp_done && report.delegated.is_some());
        assert_eq!(report.preconnection, Some(pdu.clone()));
        assert_eq!(report.requested_inside_tls, Some(2));
        // The PDU is the only thing in the clear, and the TLS record follows it.
        let clear = pdu.encode().unwrap();
        assert!(report.raw_in.starts_with(&clear));
        assert_eq!(report.raw_in.get(clear.len()), Some(&0x16));
        assert!(!contains(&report.raw_in, &utf16le(PASSWORD)));
        // The VM GUID is in no output of the tool.
        let trace = out.trace.render();
        assert!(trace.contains("preconnection"), "{trace}");
        assert!(!trace.contains("8e6b5b27") && !format!("{opts:?}").contains("8e6b5b27"));
    }
}

/// `--avc420-record` with `--reconnect`: each connection records into its own directory, so the second is not refused
/// by the index of the first.
#[test]
fn a_reconnection_records_each_connection_apart() {
    let info = SaveSessionInfo::Extended(LogonInfoExtended {
        auto_reconnect: Some(ArcScPrivatePacket {
            version: 1,
            logon_id: 1,
            arc_random_bits: [5; 16],
        }),
        logon_errors: None,
    });
    let mut plan = Plan::new(TlsVersion::V13, 2);
    // The one static channel is `drdynvc`, which the recording asks for.
    plan.one_channel = true;
    plan.tail = indication(
        IO,
        &data_pdu(PDUTYPE2_SAVE_SESSION_INFO, info.encode().unwrap()),
    );
    let first = spawn_server(plan);
    let mut plan = Plan::new(TlsVersion::V13, 2);
    plan.one_channel = true;
    let second = spawn_server(plan);
    let dir = temp_dir("avc-reconnect");
    let pins = vec![first.cert_fingerprint, second.cert_fingerprint];
    let mut opts = options(TrustPolicy::Pin(pins), HYBRID_PROTOCOLS);
    opts.channels.avc420_record = Some(dir.clone());
    let mut addrs = [first.addr, second.addr].into_iter();
    let mut connect = || TcpStream::connect(addrs.next().unwrap()).map_err(|e| e.to_string());
    let plan = rdpconnect::reconnect::ReconnectPlan {
        wait: Duration::ZERO,
        ..Default::default()
    };
    let out = rdpconnect::reconnect::run_plan(
        &mut connect,
        &opts,
        &plan,
        &SharedRng::os(),
        &mut monotonic_ms(),
    )
    .unwrap();
    let second_out = out.second.expect("a second run");
    assert_eq!(second_out.error, None, "{}", second_out.trace.render());
    first.handle.join().unwrap();
    second.handle.join().unwrap();
    assert!(dir.join("first").is_dir() && dir.join("second").is_dir());
    std::fs::remove_dir_all(&dir).unwrap();
}

/// MS-RDPBCGR 3.2.5.6.1: an Auto-Reconnect Status PDU discards the cookie; one issued after it is kept.
#[test]
fn a_failed_reconnection_discards_the_cookie() {
    let cookie = |logon_id| ArcScPrivatePacket {
        version: 1,
        logon_id,
        arc_random_bits: [5; 16],
    };
    let save = |logon_id| {
        let info = SaveSessionInfo::Extended(LogonInfoExtended {
            auto_reconnect: Some(cookie(logon_id)),
            logon_errors: None,
        });
        indication(
            IO,
            &data_pdu(PDUTYPE2_SAVE_SESSION_INFO, info.encode().unwrap()),
        )
    };
    let status = indication(IO, &data_pdu(PDUTYPE2_ARC_STATUS, vec![0; 4]));
    for (tail, refused, held) in [
        (save(1), false, Some(1)),
        ([save(1), status.clone()].concat(), true, None),
        ([status.clone(), save(2)].concat(), true, Some(2)),
    ] {
        let mut plan = Plan::new(TlsVersion::V13, 2);
        plan.tail = tail;
        let server = spawn_server(plan);
        let pin = server.cert_fingerprint;
        let out = go(
            &server,
            &options(TrustPolicy::Pin(vec![pin]), HYBRID_PROTOCOLS),
        );
        server.handle.join().unwrap();
        assert_eq!(out.error, None, "{}", out.trace.render());
        assert_eq!(out.cookie_refused, refused);
        assert_eq!(out.cookie.map(|c| c.logon_id), held);
    }
}

/// A server that answers the Connection Request with `selected` and, without any upgrade, the script.
fn serve_plain(selected: u32) -> (std::net::SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        // The Connection Request is the first thing the client sends; read it before answering.
        let _ = conn.read(&mut [0; 4096]).unwrap();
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
        let mut said = confirm;
        if selected == 0 {
            said.extend(rdp_script(0, false, false));
        }
        conn.write_all(&said).unwrap();
        let _ = conn.read_to_end(&mut Vec::new());
    });
    (addr, server)
}

/// Standard RDP Security over plain TCP (`--security rdp`). Encryption level none, because no server-side key exchange
/// is held to script: it is taken only with `--allow-no-encryption`.
#[test]
fn standard_security_over_plain_tcp_reaches_active_only_as_allowed() {
    let attempt = |selected: u32, allow_no_encryption: bool| {
        let (addr, server) = serve_plain(selected);
        let mut opts = options(TrustPolicy::Refuse, 0);
        opts.standard_security = true;
        opts.allow_no_encryption = allow_no_encryption;
        let stream = TcpStream::connect(addr).unwrap();
        let mut now = monotonic_ms();
        let out = run(stream, &opts, &SharedRng::os(), &mut now);
        server.join().unwrap();
        out
    };

    let out = attempt(0, true);
    assert_eq!(out.error, None, "{}", out.trace.render());
    assert!(out.reached_active);
    assert_eq!(out.screen.size(), Some((1280, 1024)));

    let out = attempt(0, false);
    assert!(
        !out.reached_active && out.error.is_some(),
        "level none taken"
    );

    // A server that answers with TLS was not asked for it.
    let out = attempt(1, true);
    assert!(!out.reached_active && out.error.is_some());
}
