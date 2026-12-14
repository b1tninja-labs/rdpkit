//! The whole console path against an in-process server on a loopback socket: pre-connection PDU, TLS (tlskit's server
//! test peer), `CredSSP` with SSPI `Negotiate` at **both** ends (the current user signing in to the current user), then
//! the Direct Approach against `rdpkit`'s `ServerSession`.
//!
//! What this does not prove: anything about a Hyper-V host. The `CredSSP` server here is a few lines of this file,
//! because `rdpkit`'s `CredSspServer` verifies NTLM from an account database (it would need the current user's
//! password hash), and it wants `pubKeyAuth` in the message that completes the mechanism, which an SSPI `Negotiate`
//! client does not send.

#![cfg(windows)]
#![allow(clippy::too_many_lines)]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;
use std::time::{Duration, Instant};

use rdpconnect::nla::der_sequence_len;
use rdpconnect::{Fingerprint, SharedRng};
use rdpkit::credssp::{
    TsCredentials, TsRequest, client_binding_hash, server_binding_hash, subject_public_key,
};
use rdpkit::input::{FastPathEvent, PointerEvent};
use rdpkit::preconnect::PreconnectionPdu;
use rdpkit::server_session::{ServerConfig, ServerEvent, ServerSession};
use rdpkit::x509::Certificate;
use rdpvm::console::{Console, Options, Stage};
use rdpvm::sspi::{ServerContext, ServerCredentials, accept_requirements};
use tlskit::auth::SignatureScheme;
use tlskit::hash::Hash;
use tlskit::sha2::Sha256;
use tlskit::{ecdsa, p256, tls13};

const GUID: &str = "8e6b5b27-4f2a-4a52-b6c1-0123456789ab";

// -- A self-signed P-256 certificate, by hand (as in rdpconnect's loopback) ------------------------------------------

fn tlv(tag: u8, content: &[u8]) -> Vec<u8> {
    let mut v = vec![tag];
    match content.len() {
        n if n < 0x80 => v.push(u8::try_from(n).unwrap()),
        n if n < 0x100 => v.extend([0x81, u8::try_from(n).unwrap()]),
        n => v.extend([
            0x82,
            u8::try_from(n >> 8).unwrap(),
            u8::try_from(n & 0xff).unwrap(),
        ]),
    }
    v.extend_from_slice(content);
    v
}

fn der_sign(key: &p256::SecretKey, content: &[u8]) -> Vec<u8> {
    let digest = Sha256::digest(content);
    let mut hash = [0u8; 32];
    hash.copy_from_slice(digest.as_bytes());
    let nonce = SharedRng::os().array::<32>().unwrap();
    let sig = ecdsa::p256::sign_with_nonce(key, &hash, &nonce).unwrap();
    ecdsa::p256::encode_der(&sig).unwrap()
}

fn self_signed(key: &p256::SecretKey) -> Vec<u8> {
    let name = tlv(
        0x30,
        &tlv(
            0x31,
            &tlv(
                0x30,
                &[tlv(0x06, &[0x55, 0x04, 0x03]), tlv(0x0c, b"rdpvm loopback")].concat(),
            ),
        ),
    );
    let algorithm = tlv(
        0x30,
        &tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x04, 0x03, 0x02]),
    );
    let key_algorithm = tlv(
        0x30,
        &[
            tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01]),
            tlv(0x06, &[0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07]),
        ]
        .concat(),
    );
    let mut point = vec![0u8];
    point.extend_from_slice(&key.public_key().to_sec1_uncompressed());
    let spki = tlv(0x30, &[key_algorithm, tlv(0x03, &point)].concat());
    let validity = tlv(
        0x30,
        &[tlv(0x17, b"260101000000Z"), tlv(0x17, b"360101000000Z")].concat(),
    );
    let tbs = tlv(
        0x30,
        &[
            tlv(0xa0, &tlv(0x02, &[2])),
            tlv(0x02, &[0x01, 0x23]),
            algorithm.clone(),
            name.clone(),
            validity,
            name,
            spki,
        ]
        .concat(),
    );
    let mut signature = vec![0u8];
    signature.extend(der_sign(key, &tbs));
    tlv(0x30, &[tbs, algorithm, tlv(0x03, &signature)].concat())
}

struct Signer(p256::SecretKey);

impl tls13::Signer for Signer {
    fn scheme(&self) -> SignatureScheme {
        SignatureScheme::ECDSA_SECP256R1_SHA256
    }
    fn sign(&mut self, content: &[u8]) -> tlskit::Result<Vec<u8>> {
        Ok(der_sign(&self.0, content))
    }
}

// -- The server ------------------------------------------------------------------------------------------------------

/// The socket and the TLS server engine.
struct Peer {
    conn: TcpStream,
    tls: tls13::Server<Signer>,
    plain: Vec<u8>,
    established: bool,
    closed: bool,
    started: Instant,
}

impl Peer {
    fn feed(&mut self, data: &[u8]) -> bool {
        let fed = self.tls.handle_input(data);
        let _ = self.conn.write_all(&self.tls.take_output());
        while let Some(event) = self.tls.poll_event() {
            match event {
                tls13::Event::HandshakeComplete => self.established = true,
                tls13::Event::ApplicationData(d) => self.plain.extend(d),
                tls13::Event::PeerClosed | tls13::Event::TruncatedClose => self.closed = true,
                _ => {}
            }
        }
        fed.is_ok()
    }

    /// One read; `false` when the client is gone.
    fn read(&mut self) -> bool {
        let mut buf = [0u8; 16 * 1024];
        if self.closed || self.started.elapsed() > Duration::from_secs(40) {
            return false;
        }
        match self.conn.read(&mut buf) {
            Ok(0) => false,
            Ok(n) => self.feed(&buf[..n]),
            Err(e) => matches!(
                e.kind(),
                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
            ),
        }
    }

    fn send(&mut self, data: &[u8]) {
        self.tls.send_application_data(data).unwrap();
        let _ = self.conn.write_all(&self.tls.take_output());
    }

    fn ts_request(&mut self) -> Option<TsRequest> {
        loop {
            if let Some(n) = der_sequence_len(&self.plain).unwrap() {
                let der: Vec<u8> = self.plain.drain(..n).collect();
                return Some(TsRequest::decode(&der).unwrap());
            }
            if !self.read() {
                return None;
            }
        }
    }
}

#[derive(Default)]
struct Report {
    preconnection: Option<PreconnectionPdu>,
    tls_established: bool,
    ts_requests: usize,
    delegated: Option<TsCredentials>,
    /// Whether the server's context was complete when the client's `pubKeyAuth` was opened.
    client_binding_verified: bool,
    active: bool,
    input: Vec<FastPathEvent>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Fault {
    None,
    /// Answer with the binding of another public key.
    WrongServerBinding,
}

fn serve(listener: &TcpListener, cert: &[u8], key: p256::SecretKey, fault: Fault) -> Report {
    let mut report = Report::default();
    let (conn, _) = listener.accept().unwrap();
    conn.set_read_timeout(Some(Duration::from_millis(50)))
        .unwrap();
    let public_key = subject_public_key(Certificate::parse(cert).unwrap().spki)
        .unwrap()
        .to_vec();

    let mut session = ServerSession::new(ServerConfig::default()).unwrap();
    session.expect_direct_approach().unwrap();
    session.expect_preconnection().unwrap();

    let rng = SharedRng::os();
    let tls = tls13::Server::new(
        tls13::ServerConfig {
            certificate_chain: vec![cert.to_vec()],
            ..tls13::ServerConfig::default()
        },
        tls13::ServerInputs {
            random: rng.array().unwrap(),
            x25519_secret: Some(rng.array().unwrap()),
            p256_secret: Some(rng.array().unwrap()),
            p384_secret: Some(rng.array().unwrap()),
        },
        Signer(key),
    )
    .unwrap();
    let mut peer = Peer {
        conn,
        tls,
        plain: Vec::new(),
        established: false,
        closed: false,
        started: Instant::now(),
    };

    // The pre-connection PDU, in the clear; its first four octets are its length.
    let mut first = Vec::new();
    while first.len() < 4
        || first.len() < u32::from_le_bytes(first[..4].try_into().unwrap()) as usize
    {
        let mut buf = [0u8; 4096];
        match peer.conn.read(&mut buf) {
            Ok(0) => return report,
            Ok(n) => first.extend_from_slice(&buf[..n]),
            Err(_) if peer.started.elapsed() < Duration::from_secs(20) => {}
            Err(_) => return report,
        }
    }
    session.feed(&first).unwrap();
    while let Some(event) = session.poll_event() {
        if let ServerEvent::Preconnection(pdu) = event {
            report.preconnection = Some(pdu);
        }
    }
    let early = session.take_direct_surplus();
    if !early.is_empty() {
        peer.feed(&early);
    }
    while !peer.established {
        if !peer.read() {
            return report;
        }
    }
    report.tls_established = true;

    // CredSSP, the server's side of MS-CSSP 3.1.5 with an SSPI acceptor.
    let mut context = ServerContext::new(
        ServerCredentials::current_user().unwrap(),
        accept_requirements::CREDSSP,
    );
    loop {
        let Some(request) = peer.ts_request() else {
            return report;
        };
        report.ts_requests += 1;
        let mut reply = TsRequest::new(6);
        if let Some(tokens) = &request.nego_tokens {
            let step = context.step(&tokens[0]).unwrap();
            if !step.token.is_empty() {
                reply.nego_tokens = Some(vec![step.token]);
            }
        }
        if let Some(sealed) = &request.pub_key_auth {
            let nonce = request.client_nonce.unwrap();
            let opened = context.decrypt_message(0, sealed).unwrap();
            assert!(context.is_complete());
            report.client_binding_verified =
                opened.data == client_binding_hash(&nonce, &public_key);
            let mut bound = public_key.clone();
            if fault == Fault::WrongServerBinding {
                bound[0] ^= 1;
            }
            reply.pub_key_auth = Some(
                context
                    .encrypt_message(0, &server_binding_hash(&nonce, &bound))
                    .unwrap(),
            );
        }
        if let Some(sealed) = &request.auth_info {
            let opened = context.decrypt_message(0, sealed).unwrap();
            report.delegated = Some(TsCredentials::decode(&opened.data).unwrap());
            break;
        }
        peer.send(&reply.encode().unwrap());
    }

    // The Direct Approach: the Connection Request comes now, inside TLS.
    session.security_upgrade_done().unwrap();
    loop {
        let plain = std::mem::take(&mut peer.plain);
        if !plain.is_empty() {
            session.feed(&plain).unwrap();
        }
        while let Some(packet) = session.poll_transmit() {
            peer.send(&packet);
        }
        while let Some(event) = session.poll_event() {
            match event {
                ServerEvent::Active => report.active = true,
                ServerEvent::FastPathInput(events) => report.input.extend(events),
                _ => {}
            }
        }
        if !peer.read() && peer.plain.is_empty() {
            return report;
        }
    }
}

struct Server {
    port: u16,
    fingerprint: Fingerprint,
    handle: thread::JoinHandle<Report>,
}

fn spawn(fault: Fault) -> Server {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let port = listener.local_addr().unwrap().port();
    let key = p256::SecretKey::from_random_octets(&SharedRng::os().array::<32>().unwrap()).unwrap();
    let cert = self_signed(&key);
    let fingerprint = Fingerprint::of(&cert);
    let handle = thread::spawn(move || serve(&listener, &cert, key, fault));
    Server {
        port,
        fingerprint,
        handle,
    }
}

fn options(server: &Server, pin: Option<Fingerprint>) -> Options {
    let mut options = Options::new("127.0.0.1", GUID);
    options.port = server.port;
    options.pin = pin;
    options.enhanced = true;
    options.timeout = Duration::from_secs(40);
    options
}

fn connect(options: &Options) -> (Result<Console, String>, Vec<Stage>) {
    let mut stages = Vec::new();
    let console = Console::connect(options, &mut |stage| stages.push(stage.clone()))
        .map_err(|e| e.to_string());
    (console, stages)
}

#[test]
fn the_current_user_reaches_active_and_sends_input() {
    let server = spawn(Fault::None);
    let (console, stages) = connect(&options(&server, Some(server.fingerprint)));
    let mut console = console.unwrap();
    assert_eq!(stages.last(), Some(&Stage::Active));
    assert!(
        stages.iter().any(|s| matches!(
            s,
            Stage::CredSspComplete { package, version: 6 } if package == "NTLM" || package == "Kerberos"
        )),
        "{stages:?}"
    );
    let update = console.poll().unwrap();
    assert!(!update.ended);
    assert_eq!(console.screen().size(), Some((1024, 768)));
    let moved = FastPathEvent::Mouse(PointerEvent {
        flags: rdpkit::input::PTRFLAGS_MOVE,
        x: 7,
        y: 9,
    });
    console.send_input(std::slice::from_ref(&moved)).unwrap();
    console.disconnect().unwrap();

    let report = server.handle.join().unwrap();
    assert_eq!(
        report.preconnection,
        Some(PreconnectionPdu::hyperv(GUID, true).unwrap())
    );
    assert!(report.client_binding_verified);
    // Nothing of the user's is delegated.
    assert_eq!(
        report.delegated,
        Some(TsCredentials::empty_password().unwrap())
    );
    assert!(report.active);
    assert_eq!(report.input, [moved]);
}

#[test]
fn without_a_pin_the_fingerprint_is_reported_and_nothing_is_authenticated() {
    let server = spawn(Fault::None);
    let (console, stages) = connect(&options(&server, None));
    let error = console.map(|_| ()).unwrap_err();
    assert!(error.contains("refused"), "{error}");
    assert_eq!(stages.last(), Some(&Stage::Certificate(server.fingerprint)));
    let report = server.handle.join().unwrap();
    assert_eq!((report.ts_requests, report.delegated), (0, None));
}

#[test]
fn a_certificate_that_is_not_the_pinned_one_is_refused_before_credssp() {
    let server = spawn(Fault::None);
    let other = Fingerprint::of(b"some other certificate");
    let (console, stages) = connect(&options(&server, Some(other)));
    let error = console.map(|_| ()).unwrap_err();
    assert!(error.contains("pinned"), "{error}");
    assert!(!stages.iter().any(|s| matches!(s, Stage::CredSsp { .. })));
    let report = server.handle.join().unwrap();
    assert_eq!((report.ts_requests, report.delegated), (0, None));
}

#[test]
fn a_server_bound_to_another_key_gets_no_auth_info() {
    let server = spawn(Fault::WrongServerBinding);
    let (console, _) = connect(&options(&server, Some(server.fingerprint)));
    let error = console.map(|_| ()).unwrap_err();
    assert!(error.contains("binding"), "{error}");
    let report = server.handle.join().unwrap();
    assert!(report.client_binding_verified);
    assert_eq!(report.delegated, None);
}
