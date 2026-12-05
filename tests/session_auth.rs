//! `PROTOCOL_RDSTLS` and `PROTOCOL_RDSAAD` through the `Session`: the protocol is added to the
//! `RDP_NEG_REQ`, accepted in the `RDP_NEG_RSP`, and after the caller's TLS step the session runs the
//! `rdstls::Client` or the `rdsaad::Client` and only then sends the Connect Initial (the Basic Settings
//! Exchange), as MS-RDPBCGR 5.4.5.3.1, 5.4.5.4.1 and 1.3.1.1 order it.
//!
//! The server's octets are built with the crate's own PDU encoders, so the tests show that the session
//! and the modules agree with each other and with the field tables, not that a Windows server agrees.
//! The Connect Initial is the MS-RDPBCGR 4.1.3 dump, as in `tests/session_channels.rs`.

#![allow(clippy::too_many_lines, clippy::assert_is_empty)]

use rdpkit::Error;
use rdpkit::gcc::{ClientBlock, ConferenceCreateRequest};

use rdpkit::mcs::ConnectInitial;
use rdpkit::rdsaad::{
    self, ALG_RS256, AssertionInputs, AuthRequest as AadRequest, AuthResult, ServerNonce,
    assemble_assertion,
};
use rdpkit::rdstls::{
    self, AuthRequest, AuthResponse, Capabilities, Credential, PasswordCreds, result,
};
use rdpkit::session::{
    Config, Event, PROTOCOL_RDSAAD, PROTOCOL_RDSTLS, RDSTLS_CERTIFICATE_MISMATCH,
    RDSTLS_PEER_CERTIFICATE_MISSING, Session, State,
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

const TLS: u32 = 1;

fn config(neg_req: Option<NegReq>) -> Config {
    Config {
        connection_request: ConnectionRequest {
            src_ref: 0,
            routing: b"Cookie: mstshash=eltons\r\n".to_vec(),
            neg_req,
            correlation_id: None,
        },
        connect_initial: ConnectInitial::decode(&initial_dump()).unwrap(),
        capabilities: Vec::new(),
        source_descriptor: b"MSTSC\0".to_vec(),
    }
}

fn session(requested: u32) -> Session {
    Session::new(config(Some(NegReq {
        flags: 0,
        requested_protocols: requested,
    })))
    .unwrap()
}

fn confirm(selected_protocol: u32) -> Vec<u8> {
    ConnectionConfirm::with_neg_data(
        0,
        0x1234,
        NegData::Response {
            flags: 0,
            selected_protocol,
        },
    )
    .encode()
    .unwrap()
}

fn creds() -> PasswordCreds {
    let utf16z = |s: &str| -> Vec<u8> {
        let mut v: Vec<u8> = s.encode_utf16().flat_map(u16::to_le_bytes).collect();
        v.extend_from_slice(&[0, 0]);
        v
    };
    PasswordCreds {
        redirection_guid: b"G\0U\0".to_vec(),
        user_name: utf16z("al"),
        domain: utf16z("D"),
        password: vec![0xDE, 0xAD, 0xBE, 0xEF, 0x01],
    }
}

fn drain(s: &mut Session) -> Vec<Vec<u8>> {
    let mut v = Vec::new();
    while let Some(p) = s.poll_transmit() {
        v.push(p);
    }
    v
}

fn events(s: &mut Session) -> Vec<Event> {
    let mut v = Vec::new();
    while let Some(e) = s.poll_event() {
        v.push(e);
    }
    v
}

/// The `serverSelectedProtocol` of the Client Core Data in a queued Connect Initial.
fn selected_in_connect_initial(packet: &[u8]) -> u32 {
    let ci = ConnectInitial::decode(packet).unwrap();
    let req = ConferenceCreateRequest::decode(&ci.user_data).unwrap();
    req.blocks
        .iter()
        .find_map(|b| match b {
            ClientBlock::Core(c) => c.optional.server_selected_protocol,
            _ => None,
        })
        .expect("a Core block with serverSelectedProtocol")
}

#[test]
fn rdstls_is_requested_selected_and_run_before_the_basic_settings() {
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    // The Connection Request carries both protocols.
    let cr = drain(&mut s);
    assert_eq!(cr.len(), 1);
    let req = ConnectionRequest::decode(&cr[0]).unwrap();
    assert_eq!(
        req.neg_req.unwrap().requested_protocols,
        TLS | PROTOCOL_RDSTLS
    );
    assert_eq!(req.routing, b"Cookie: mstshash=eltons\r\n");

    // The Connection Confirm selects RDSTLS: the caller does TLS and says so.
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    assert_eq!(s.state(), State::AwaitSecurityUpgrade);
    assert_eq!(
        events(&mut s),
        vec![Event::ConnectionConfirmed {
            selected_protocol: PROTOCOL_RDSTLS
        }]
    );
    assert!(
        drain(&mut s).is_empty(),
        "nothing is sent before the TLS step"
    );
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitRdstls);
    assert!(
        drain(&mut s).is_empty(),
        "the client answers the server's PDU"
    );

    // The server's Capabilities PDU, cut anywhere: the request goes out once it is whole.
    let caps = Capabilities::version_1().encode();
    s.feed(&caps[..3]).unwrap();
    s.feed(&caps[3..7]).unwrap();
    assert!(drain(&mut s).is_empty());
    s.feed(&caps[7..]).unwrap();
    let sent = drain(&mut s);
    assert_eq!(sent, vec![AuthRequest::Password(creds()).encode().unwrap()]);
    assert_eq!(s.state(), State::AwaitRdstls);
    // The octets are the TLS stream's, not a TPKT.
    assert_ne!(sent[0][0], 3);

    // The Authentication Response completes it, and the Connect Initial (the Basic Settings
    // Exchange) is the next thing the session sends.
    let ok = AuthResponse {
        result_code: result::SUCCESS,
    }
    .encode();
    s.feed(&ok[..4]).unwrap();
    assert_eq!(s.state(), State::AwaitRdstls);
    assert!(drain(&mut s).is_empty());
    s.feed(&ok[4..]).unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
    assert_eq!(events(&mut s), vec![Event::RdstlsAuthenticated]);
    let packets = drain(&mut s);
    assert_eq!(packets.len(), 1);
    assert_eq!(selected_in_connect_initial(&packets[0]), PROTOCOL_RDSTLS);
}

#[test]
fn rdstls_refusal_is_reported_and_final() {
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    drain(&mut s);
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    s.security_upgrade_done().unwrap();
    events(&mut s);
    s.feed(&Capabilities::version_1().encode()).unwrap();
    drain(&mut s);
    let refused = AuthResponse {
        result_code: result::LOGON_FAILURE,
    }
    .encode();
    assert_eq!(
        s.feed(&refused),
        Err(Error::Invalid("RDSTLS authentication refused"))
    );
    assert_eq!(s.state(), State::Failed);
    assert_eq!(
        events(&mut s),
        vec![Event::RdstlsRejected(result::LOGON_FAILURE)]
    );
    assert!(
        drain(&mut s).is_empty(),
        "no Connect Initial after a refusal"
    );
    assert!(s.feed(&[0]).is_err());
    // A bad server PDU fails the session too.
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    drain(&mut s);
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    s.security_upgrade_done().unwrap();
    assert!(s.feed(&[9, 9, 9, 9, 9, 9, 9, 9]).is_err());
    assert_eq!(s.state(), State::Failed);
}

#[test]
fn rdstls_octets_after_the_response_reach_the_next_layer_and_no_secret_is_printed() {
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    drain(&mut s);
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    s.security_upgrade_done().unwrap();
    let text = format!("{s:?}");
    assert!(!text.contains("222") && !text.contains("DEAD") && !text.contains("0xde"));
    s.feed(&Capabilities::version_1().encode()).unwrap();
    // The response and, in the same read, the start of a TPKT the next layer owns: the session
    // sends the Connect Initial and then treats those octets as the stream that follows.
    let mut tail = AuthResponse {
        result_code: result::SUCCESS,
    }
    .encode();
    tail.extend_from_slice(&[3, 0]);
    s.feed(&tail).unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
    assert!(
        s.feed(&[0, 5, 2]).is_err(),
        "the stray octets are not a Connect Response"
    );
}

#[test]
fn rds_aad_runs_between_tls_and_the_basic_settings_and_waits_for_the_assertion() {
    let mut s = session(TLS);
    s.enable_rds_aad().unwrap();
    let cr = drain(&mut s);
    let req = ConnectionRequest::decode(&cr[0]).unwrap();
    assert_eq!(
        req.neg_req.unwrap().requested_protocols,
        TLS | PROTOCOL_RDSAAD
    );
    s.feed(&confirm(PROTOCOL_RDSAAD)).unwrap();
    assert_eq!(s.state(), State::AwaitSecurityUpgrade);
    // The assertion cannot be given before the nonce, or before the TLS step.
    let placeholder = assemble_assertion("a.b", b"sig");
    assert!(s.provide_rds_aad_assertion(&placeholder).is_err());
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitRdsaad);
    assert!(s.provide_rds_aad_assertion(&placeholder).is_err());
    events(&mut s);

    // The Server Nonce PDU, cut in two.
    let nonce = ServerNonce {
        ts_nonce: "srv-nonce".into(),
    };
    let bytes = nonce.encode();
    s.feed(&bytes[..9]).unwrap();
    assert!(events(&mut s).is_empty());
    s.feed(&bytes[9..]).unwrap();
    assert_eq!(events(&mut s), vec![Event::RdsAadServerNonce(nonce)]);
    assert_eq!(s.state(), State::AwaitRdsaad);
    assert!(
        drain(&mut s).is_empty(),
        "the request is the caller's to build"
    );

    // The caller signs and the session queues the request, untouched.
    let inputs = AssertionInputs {
        timestamp: 1_700_000_000,
        access_token: "TOKEN-SECRET-abc".into(),
        resource_uri: "ms-device-service://termsrv.wvd.microsoft.com/name/host1/user_impersonation"
            .into(),
        server_nonce: "srv-nonce".into(),
        pop_jwk: r#"{"kty":"RSA","n":"AQAB","e":"AQAB"}"#.into(),
        aad_nonce: "aad-nonce".into(),
        kid: "k1".into(),
        alg: ALG_RS256.into(),
    };
    let assertion = assemble_assertion(&inputs.signing_input().unwrap(), b"signature");
    s.provide_rds_aad_assertion(&assertion).unwrap();
    let sent = drain(&mut s);
    assert_eq!(sent, vec![AadRequest { assertion }.encode()]);
    assert!(
        s.provide_rds_aad_assertion(&placeholder).is_err(),
        "only once"
    );
    assert!(!format!("{s:?}").contains("TOKEN-SECRET"));

    // S_OK: the Connect Initial goes out.
    let ok = AuthResult {
        code: rdsaad::result::S_OK,
    }
    .encode();
    s.feed(&ok[..10]).unwrap();
    assert!(drain(&mut s).is_empty());
    s.feed(&ok[10..]).unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
    assert_eq!(events(&mut s), vec![Event::RdsAadAuthenticated]);
    let packets = drain(&mut s);
    assert_eq!(packets.len(), 1);
    assert_eq!(selected_in_connect_initial(&packets[0]), PROTOCOL_RDSAAD);
}

#[test]
fn rds_aad_refusal_fails_the_session_without_a_connect_initial() {
    let mut s = session(TLS);
    s.enable_rds_aad().unwrap();
    drain(&mut s);
    s.feed(&confirm(PROTOCOL_RDSAAD)).unwrap();
    s.security_upgrade_done().unwrap();
    s.feed(
        &ServerNonce {
            ts_nonce: "n".into(),
        }
        .encode(),
    )
    .unwrap();
    s.provide_rds_aad_assertion(&assemble_assertion("a.b", b"x"))
        .unwrap();
    drain(&mut s);
    events(&mut s);
    let refused = AuthResult {
        code: rdsaad::result::E_ACCESSDENIED,
    }
    .encode();
    assert_eq!(
        s.feed(&refused),
        Err(Error::Invalid("RDS AAD Auth refused"))
    );
    assert_eq!(s.state(), State::Failed);
    assert_eq!(
        events(&mut s),
        vec![Event::RdsAadRejected(rdsaad::result::E_ACCESSDENIED)]
    );
    assert!(drain(&mut s).is_empty());
}

#[test]
fn selecting_these_protocols_needs_the_caller_to_have_enabled_them() {
    // No negotiation in the request: enabling creates one with just the new protocol.
    let mut s = Session::new(config(None)).unwrap();
    s.enable_rds_aad().unwrap();
    let req = ConnectionRequest::decode(&drain(&mut s)[0]).unwrap();
    assert_eq!(
        req.neg_req,
        Some(NegReq {
            flags: 0,
            requested_protocols: PROTOCOL_RDSAAD
        })
    );
    // Once the request is on the wire a new protocol cannot be added, but one already in it can.
    assert_eq!(
        s.enable_rdstls(Credential::Password(creds())),
        Err(Error::Invalid("Connection Request already sent"))
    );
    assert!(s.enable_rds_aad().is_ok());

    // A server that picks a protocol nobody enabled: the session refuses to go on.
    let mut s = session(TLS | PROTOCOL_RDSTLS | PROTOCOL_RDSAAD);
    drain(&mut s);
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    assert_eq!(
        s.security_upgrade_done(),
        Err(Error::Invalid("RDSTLS credential not set"))
    );
    assert_eq!(s.state(), State::AwaitSecurityUpgrade);
    // The caller can still supply it (the request already carried the bit).
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitRdstls);

    // A server that selects a protocol the client did not request fails the negotiation.
    let mut s = session(TLS);
    s.set_security_policy(rdpkit::session::SecurityPolicy {
        require_requested_protocol: true,
        ..Default::default()
    })
    .unwrap();
    drain(&mut s);
    assert!(s.feed(&confirm(PROTOCOL_RDSAAD)).is_err());

    // A pre-connection PDU in front does not stop the request from being edited.
    let mut s = session(TLS);
    s.set_preconnection(
        &rdpkit::preconnect::PreconnectionPdu::hyperv("12345678-1234-1234-1234-123456789abc", true)
            .unwrap(),
    )
    .unwrap();
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    let out = drain(&mut s);
    assert_eq!(out.len(), 2);
    assert_eq!(
        ConnectionRequest::decode(&out[1])
            .unwrap()
            .neg_req
            .unwrap()
            .requested_protocols,
        TLS | PROTOCOL_RDSTLS
    );
}

#[test]
fn octets_before_the_security_upgrade_still_fail_and_other_states_are_unaffected() {
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    drain(&mut s);
    // Octets in the same read as the confirm, after the TLS selection, are refused as before.
    let mut bytes = confirm(PROTOCOL_RDSTLS);
    bytes.extend_from_slice(&Capabilities::version_1().encode());
    assert!(s.feed(&bytes).is_err());
    assert_eq!(s.state(), State::Failed);
    // And the ordinary path (no protocol, no enabling) still sends the Connect Initial at once.
    let mut s = session(TLS);
    drain(&mut s);
    s.feed(&confirm(TLS)).unwrap();
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitConnectResponse);
    assert_eq!(drain(&mut s).len(), 1);
    let _ = (rdstls::RDSTLS_VERSION_1, rdsaad::MAX_MESSAGE);
}

// ---------------------------------------------------------------------------------------------
// The certificate check of MS-RDPBCGR 5.4.5.3.1 (the redirection packet's TargetCertificate against the
// certificate the server presents). The containers are built by hand from 2.2.13.1.2 and 2.2.13.1.2.1
// (type, encoding, length, data; each 32 bits little-endian) and carried as the Base64 (RFC 4648 section 4)
// text in Unicode that 2.2.13.1 describes. The "certificates" are short DER-looking octet strings: the
// session compares octets and parses no X.509.

/// A stand-in DER certificate.
const CERT: [u8; 5] = [0x30, 0x03, 0x02, 0x01, 0x05];
/// A different one, of the same length.
const OTHER: [u8; 5] = [0x30, 0x03, 0x02, 0x01, 0x06];
/// Elements: type 1 encoding 2 `ignored`, then type 32 encoding 1 `CERT`.
const TARGET_B64: &str = "AQAAAAIAAAAHAAAAaWdub3JlZCAAAAABAAAABQAAADADAgEF";
/// One element: type 32 encoding 1 `OTHER` (one padding character).
const OTHER_B64: &str = "IAAAAAEAAAAFAAAAMAMCAQY=";
/// One element: type 32 encoding 2 `CERT`: not DER, so no certificate in the container.
const NOT_DER_B64: &str = "IAAAAAIAAAAFAAAAMAMCAQU=";
/// One element: type 32 encoding 1 and the four octets 30 02 05 00 (two padding characters).
const FOUR_B64: &str = "IAAAAAEAAAAEAAAAMAIFAA==";

/// The text as the redirection packet carries it: UTF-16LE with a terminator.
fn field(b64: &str) -> Vec<u8> {
    let mut v: Vec<u8> = b64.encode_utf16().flat_map(u16::to_le_bytes).collect();
    v.extend_from_slice(&[0, 0]);
    v
}

/// A session with RDSTLS selected, waiting for the caller's TLS step, and the given certificates set.
fn rdstls_after_tls(target: Option<&[u8]>, peer: Option<&[u8]>) -> Session {
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    drain(&mut s);
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    events(&mut s);
    if let Some(t) = target {
        s.set_rdstls_target_certificate(t).unwrap();
    }
    if let Some(p) = peer {
        s.set_peer_certificate(p).unwrap();
    }
    s
}

#[test]
fn rdstls_certificate_comparison_with_the_target_certificate() {
    // The same certificate: RDSTLS runs, and the Connect Initial still waits for its result.
    let mut s = rdstls_after_tls(Some(&field(TARGET_B64)), Some(&CERT));
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitRdstls);
    s.feed(&Capabilities::version_1().encode()).unwrap();
    assert_eq!(
        drain(&mut s),
        vec![AuthRequest::Password(creds()).encode().unwrap()]
    );

    // The text may lack the terminator, and a different Base64 padding length parses too.
    let mut no_nul = field(TARGET_B64);
    no_nul.truncate(no_nul.len() - 2);
    let mut s = rdstls_after_tls(Some(&no_nul), Some(&CERT));
    s.security_upgrade_done().unwrap();
    let mut s = rdstls_after_tls(Some(&field(FOUR_B64)), Some(&[0x30, 0x02, 0x05, 0x00]));
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitRdstls);

    // A different certificate: a typed failure before the RDSTLS client runs, nothing is sent and
    // the server's Capabilities PDU is not read.
    let mut s = rdstls_after_tls(Some(&field(OTHER_B64)), Some(&CERT));
    assert_eq!(
        s.security_upgrade_done(),
        Err(Error::Invalid(RDSTLS_CERTIFICATE_MISMATCH))
    );
    assert_eq!(s.state(), State::Failed);
    assert_eq!(events(&mut s), vec![Event::RdstlsCertificateMismatch]);
    assert!(drain(&mut s).is_empty());
    assert!(s.feed(&Capabilities::version_1().encode()).is_err());
    assert!(
        drain(&mut s).is_empty(),
        "no RDSTLS request after a mismatch"
    );

    // A target certificate and no peer certificate: the comparison could not be made, which is a
    // failure and not a pass.
    let mut s = rdstls_after_tls(Some(&field(TARGET_B64)), None);
    assert_eq!(
        s.security_upgrade_done(),
        Err(Error::Invalid(RDSTLS_PEER_CERTIFICATE_MISSING))
    );
    assert_eq!(s.state(), State::Failed);

    // No target certificate (the redirection packet had none): nothing to compare.
    let mut s = rdstls_after_tls(None, Some(&OTHER));
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitRdstls);
    let mut s = rdstls_after_tls(None, None);
    s.security_upgrade_done().unwrap();
}

#[test]
fn rdstls_target_certificate_text_is_checked_when_it_is_set() {
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    let bad: [(&[u8], &str); 5] = [
        (b"x", "odd octet count"),
        (&field("AQAAAA"), "length not a multiple of four"),
        (&field("AQA*AAAA"), "character outside the alphabet"),
        (&field("AQAAA==="), "three padding characters"),
        (&field(NOT_DER_B64), "no element of type 32 and encoding 1"),
    ];
    for (text, why) in bad {
        assert!(
            matches!(
                s.set_rdstls_target_certificate(text),
                Err(Error::Invalid(_))
            ),
            "{why}"
        );
    }
    // A truncated container (the element length overruns).
    assert!(
        s.set_rdstls_target_certificate(&field("IAAAAAEAAAAFAAAA"))
            .is_err()
    );
    assert!(s.set_peer_certificate(&[]).is_err());
    assert!(
        s.set_peer_certificate(&vec![0u8; 64 * 1024 + 1].into_boxed_slice())
            .is_err()
    );
    // Nothing was kept from the refusals: the check stays off.
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    s.security_upgrade_done().unwrap();
    assert_eq!(s.state(), State::AwaitRdstls);
    // After the security step is over the certificates are refused.
    assert!(s.set_peer_certificate(&CERT).is_err());
    assert!(s.set_rdstls_target_certificate(&field(TARGET_B64)).is_err());
}

// ---------------------------------------------------------------------------------------------
// Audit (`docs/notes/audit-conn.md`): the size limits of the target certificate.

/// Base64 (RFC 4648 section 4) of `data`, with padding.
fn base64(data: &[u8]) -> String {
    const A: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut s = String::new();
    for c in data.chunks(3) {
        let n = (u32::from(c[0]) << 16)
            | (u32::from(*c.get(1).unwrap_or(&0)) << 8)
            | u32::from(*c.get(2).unwrap_or(&0));
        for i in 0..4 {
            if i <= c.len() {
                s.push(char::from(A[((n >> (18 - 6 * i)) & 63) as usize]));
            } else {
                s.push('=');
            }
        }
    }
    s
}

/// The `TargetCertificate` field (Base64 of a container with one DER element of `len` octets).
fn target_of_len(len: usize) -> Vec<u8> {
    let container = rdpkit::redirect::encode_certificate_container(&[
        rdpkit::redirect::CertificateMetaElement {
            element_type: rdpkit::redirect::ELEMENT_TYPE_CERTIFICATE,
            encoding: rdpkit::redirect::ENCODING_TYPE_ASN1_DER,
            data: vec![0x30; len],
        },
    ])
    .unwrap();
    field(&base64(&container))
}

/// Mutations: `der.is_empty() || der.len() > MAX_CERTIFICATE_DER` with `||` changed to `&&`, and
/// `MAX_CERTIFICATE_DER` changed from 64 KiB to `64 * 1023`. A certificate of zero octets is
/// refused, one of exactly 64 KiB is kept and one octet more is refused (the same limit as the
/// peer certificate).
#[test]
fn rdstls_target_certificate_size_limits() {
    let mut s = session(TLS);
    s.enable_rdstls(Credential::Password(creds())).unwrap();
    assert_eq!(
        s.set_rdstls_target_certificate(&target_of_len(0)),
        Err(Error::Invalid("TargetCertificate size"))
    );
    assert_eq!(
        s.set_rdstls_target_certificate(&target_of_len(64 * 1024 + 1)),
        Err(Error::Invalid("TargetCertificate size"))
    );
    s.set_rdstls_target_certificate(&target_of_len(64 * 1024))
        .unwrap();
    // The kept certificate is compared: a different peer certificate is a mismatch.
    s.feed(&confirm(PROTOCOL_RDSTLS)).unwrap();
    s.set_peer_certificate(&CERT).unwrap();
    assert_eq!(
        s.security_upgrade_done(),
        Err(Error::Invalid(RDSTLS_CERTIFICATE_MISMATCH))
    );
}
