//! The runner against an in-process fake server on a loopback socket.
//!
//! The library has no server side, so the server here is a SCRIPT: one write of a pre-assembled stream, built the
//! way `tests/session_flow.rs` assembles its own (MS-RDPBCGR 4.1.2, 4.1.4 with the security block set to none,
//! 4.1.7, 4.1.8.x, 4.1.11, 4.1.12 and 4.1.19 to 4.1.22 vectors; the bitmap update is derived there too). It proves
//! the runner's wiring (socket, trace, screen, files), not interoperability with a real server, and it runs with
//! encryption level none because the library holds no server-side key exchange to script Standard RDP Security.

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::thread;
use std::time::{Duration, Instant};

use labrun::{Options, inside_git_repo, run, screen_ppm, write_outputs};
use rdpkit::gcc::{ConferenceCreateResponse, ServerBlock, ServerSecurityData};
use rdpkit::info::{SEC_LICENSE_PKT, SecurityHeader};
use rdpkit::mcs::ConnectResponse;
use rdpkit::session::{McsPdu, State};
use rdpkit::share::{DataBody, DataPdu, SERVER_CHANNEL_ID};
use rdpkit::update::PDUTYPE2_UPDATE;
use rdpkit::x224::{ConnectionConfirm, NegData};

const PASSWORD: &str = "labrun-test-password-not-real";
const USER: &str = "labrun-test-user";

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

/// MS-RDPBCGR 4.1.2, 19 octets.
const CONNECTION_CONFIRM: [u8; 19] = [
    0x03, 0x00, 0x00, 0x13, 0x0e, 0xd0, 0x00, 0x00, 0x12, 0x34, 0x00, 0x02, 0x00, 0x08, 0x00, 0x00,
    0x00, 0x00, 0x00,
];
/// MS-RDPBCGR 4.1.7.
const ATTACH_CONFIRM: [u8; 11] = [
    0x03, 0x00, 0x00, 0x0b, 0x02, 0xf0, 0x80, 0x2e, 0x00, 0x00, 0x06,
];
/// MS-RDPBCGR 4.1.8.1.2, channel 1007, and 4.1.8.2.2, channel 1003.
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

/// The 4.1.4 response with security none and no static channels (the runner requests none).
fn connect_response() -> Vec<u8> {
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
            ServerBlock::Network(n) => n.channel_ids.clear(),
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

fn server_stream() -> Vec<u8> {
    let mut licence = Vec::new();
    SecurityHeader::basic(SEC_LICENSE_PKT).encode_into(&mut licence);
    licence.extend(hex(LICENSE_DECRYPTED));
    let packets = [
        CONNECTION_CONFIRM.to_vec(),
        connect_response(),
        ATTACH_CONFIRM.to_vec(),
        JOIN_CONF_1007.to_vec(),
        JOIN_CONF_1003.to_vec(),
        indication(IO, &licence),
        indication(IO, &hex(DEMAND_ACTIVE)),
        indication(IO, &hex(SERVER_SYNC)),
        indication(IO, &hex(SERVER_COOPERATE)),
        indication(IO, &hex(SERVER_GRANTED)),
        indication(IO, &hex(SERVER_FONTMAP)),
        indication(IO, &data_pdu(PDUTYPE2_UPDATE, bitmap_update())),
    ];
    packets.concat()
}

/// Serve `script` to the first client, then read until it closes. Returns the client's address to connect to.
fn serve(script: Vec<u8>) -> (TcpStream, thread::JoinHandle<Vec<u8>>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();
    let server = thread::spawn(move || {
        let (mut conn, _) = listener.accept().unwrap();
        // The Connection Request is the first thing the client sends; read it before answering.
        let mut seen = vec![0u8; 4096];
        let n = conn.read(&mut seen).unwrap();
        seen.truncate(n);
        if script.is_empty() {
            return seen; // close at once
        }
        conn.write_all(&script).unwrap();
        let mut rest = Vec::new();
        let _ = conn.read_to_end(&mut rest);
        seen.extend(rest);
        seen
    });
    (TcpStream::connect(addr).unwrap(), server)
}

fn clock() -> impl FnMut() -> u64 {
    let t0 = Instant::now();
    move || u64::try_from(t0.elapsed().as_millis()).unwrap()
}

fn options() -> Options {
    let mut o = Options::new(USER, PASSWORD, "LABDOM");
    o.hold = Duration::from_millis(300);
    o.connect_timeout = Duration::from_secs(10);
    o.allow_no_encryption = true;
    o
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("labrun-test-{}-{name}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    d
}

#[test]
fn a_scripted_server_session_reaches_active_and_renders_to_files() {
    let (stream, server) = serve(server_stream());
    let opts = options();
    let out = run(stream, &opts, [7; 32], &mut clock());
    assert_eq!(out.error, None, "{}", out.trace.render());
    assert!(out.reached_active);
    assert_eq!(out.final_state, State::Active);
    assert_eq!(out.screen_errors, 0);
    // The desktop size is the one in the Demand Active vector (1280x1024), and the bitmap landed at the origin.
    assert_eq!(out.screen.size(), Some((1280, 1024)));
    let ppm = screen_ppm(&out.screen).unwrap();
    let header = b"P6\n1280 1024\n255\n";
    assert_eq!(&ppm[..header.len()], header);
    assert_eq!(ppm.len(), header.len() + 1280 * 1024 * 3);
    assert!(ppm[header.len()..header.len() + 3].iter().any(|&b| b != 0));
    let ck = out.trace.checkpoint();
    assert_eq!(ck.entries_dropped, 0);
    assert_eq!(ck.unframed_octets, 0);
    assert_eq!(ck.errors, 0);

    // Files land in the directory, once.
    let dir = temp_dir("outputs");
    let files = write_outputs(&out, &dir).unwrap();
    assert_eq!(files.len(), 4);
    assert!(
        write_outputs(&out, &dir).is_err(),
        "a second run must not overwrite"
    );

    // No credential in any output file or in the Debug of the options.
    let mut text = String::new();
    for f in &files {
        let bytes = std::fs::read(f).unwrap();
        if f.extension().is_some_and(|e| e == "ppm") {
            continue;
        }
        text.push_str(&String::from_utf8(bytes).unwrap());
    }
    for secret in [PASSWORD, USER, "LABDOM"] {
        assert!(
            !text.contains(secret),
            "{secret} leaked into an output file"
        );
        assert!(!format!("{opts:?}").contains(secret));
    }
    assert!(text.contains("final_state: Active"));
    let _ = std::fs::remove_dir_all(&dir);

    // The client sent a TPKT-framed Connection Request first. (Level none sends the Client Info in the clear, so
    // the wire is not searched for the credentials here; the trace and the files are.)
    let sent = server.join().unwrap();
    assert_eq!(sent[0], 3);
}

#[test]
fn a_server_that_closes_at_once_is_a_recorded_failure_not_a_panic() {
    let (stream, server) = serve(Vec::new());
    let out = run(stream, &options(), [7; 32], &mut clock());
    let _ = server.join();
    assert!(!out.reached_active);
    assert!(out.closed_by_peer);
    assert!(out.error.is_some());
    assert_eq!(out.final_state, State::AwaitConnectionConfirm);
    assert!(out.trace.checkpoint().frames_tx >= 1);
}

#[test]
fn a_server_that_selects_tls_fails_the_run() {
    let confirm = ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol: 1,
        },
    )
    .encode()
    .unwrap();
    let (stream, server) = serve(confirm);
    // A TLS selection fails the policy of this runner (it requested PROTOCOL_RDP only).
    let out = run(stream, &options(), [7; 32], &mut clock());
    let _ = server.join();
    assert!(!out.reached_active);
    assert!(out.error.is_some());
}

#[test]
fn the_output_directory_guard_sees_a_git_directory() {
    let dir = temp_dir("guard");
    std::fs::create_dir_all(dir.join(".git")).unwrap();
    assert!(inside_git_repo(&dir));
    assert!(inside_git_repo(&dir.join("sub")));
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn os_randomness_differs_between_calls() {
    let a = labrun::os_random32().unwrap();
    let b = labrun::os_random32().unwrap();
    assert_ne!(a, b);
    assert_ne!(a, [0; 32]);
}
