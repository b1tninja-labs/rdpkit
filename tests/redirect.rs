//! Row `rdp.redirect`: server redirection, auto-detect, multitransport, heartbeat and deactivate
//! all. The redirection vectors are the decrypted packet of MS-RDPBCGR 4.5 and the user data of
//! 4.6, split at the password so both dumps share the fields the specification repeats. Vectors
//! marked DERIVED are built from the field tables of 2.2.14, 2.2.15, 2.2.16 and 2.2.3.1.1, which
//! have no dump.

use rdpkit::Error;
use rdpkit::redirect::{
    AutoDetectRequest, AutoDetectResponse, BwResultsKind, BwStartKind, BwStopKind,
    CertificateMetaElement, DeactivateAll, ELEMENT_TYPE_CERTIFICATE, ENCODING_TYPE_ASN1_DER,
    EnhancedServerRedirection, HeartbeatPdu, InitiateMultitransportRequest,
    InitiateMultitransportResponse, LB_CLIENT_TSV_URL, LB_NOREDIRECT, LB_PASSWORD,
    LB_PASSWORD_IS_PK_ENCRYPTED, LB_REDIRECTION_GUID, LB_TARGET_CERTIFICATE,
    MultitransportChannelData, MultitransportResult, MultitransportSide, NetCharForm,
    RequestedProtocol, RttRequestKind, Secret, SecurityCookie, ServerRedirectionPacket,
    certificate_der, decode_certificate_container, decode_unicode_string,
    encode_certificate_container, encode_unicode_string,
};

fn hex(s: &str) -> Vec<u8> {
    let digits: Vec<u8> = s
        .bytes()
        .filter(u8::is_ascii_hexdigit)
        .map(|c| u8::try_from((c as char).to_digit(16).unwrap()).unwrap())
        .collect();
    digits.chunks(2).map(|p| (p[0] << 4) | p[1]).collect()
}

// 4.5 / 4.6: Flags .. PasswordLength (identical in both dumps).
const HEAD: &str = "
00 04 04 02 02 00 00 00 1d 0b 00 00 46 00 00 00
32 00 30 00 30 00 31 00 3a 00 34 00 38 00 39 00
38 00 3a 00 32 00 62 00 3a 00 32 00 3a 00 39 00
64 00 65 00 37 00 3a 00 34 00 35 00 36 00 39 00
3a 00 66 00 62 00 33 00 39 00 3a 00 65 00 66 00
32 00 39 00 00 00 1c 00 00 00 61 00 64 00 6d 00
69 00 6e 00 69 00 73 00 74 00 72 00 61 00 74 00
6f 00 72 00 00 00 16 00 00 00 54 00 53 00 2d 00
53 00 54 00 52 00 45 00 53 00 53 00 31 00 00 00
78 00 00 00";

// 4.5 Password (120 octets).
const PASSWORD_45: &str = "
02 00 00 80 44 53 48 4c 06 6f 27 1b 29 10 f9 d9
58 fb 46 7d f9 e1 02 14 a2 15 aa 00 34 5c 76 a4
52 76 fd 04 d6 2d 85 8d 64 69 88 80 1b 8d 0e b0
b7 9b d3 d8 84 c6 10 a2 e9 b6 e0 06 99 5d 85 16
2d bf d8 f1 99 77 75 2d be e2 77 a6 3f 5e fb 86
ca ed 04 81 31 11 d3 b9 fc 32 ad 45 df ad ca b7
8d 02 6f 92 65 c6 d7 b4 68 cd f6 49 bc b8 88 87
6e 01 ce d0 95 fd 00 00";

// 4.6 Password (120 octets).
const PASSWORD_46: &str = "
02 00 00 80 44 53 48 4c 02 10 f3 e3 bf b1 37 95
28 80 b7 56 f3 7c 27 4a 43 cc 50 98 59 05 b5 6b
50 97 62 f8 cf c0 1b 6a 06 16 db b9 b1 ba 21 01
f4 ea 82 dc 37 17 65 7d be 58 ec 34 e9 33 07 12
c1 76 8d f5 bc a2 9f 2c ef 32 a7 a4 80 a9 05 f7
02 94 96 8d 95 b8 2c db 55 4a 78 08 eb 87 10 c7
8b a9 0a e6 44 ab ec 6b ee 42 bb 32 e7 b0 ef 3c
ae 45 73 a6 69 69 00 00";

// TargetFQDNLength .. Pad (identical in both dumps).
const TAIL: &str = "
5a 00 00 00
6a 00 69 00 61 00 7a 00 6f 00 75 00 2d 00 74 00
65 00 73 00 74 00 32 00 2e 00 74 00 73 00 2d 00
73 00 74 00 72 00 65 00 73 00 73 00 31 00 2e 00
6e 00 74 00 74 00 65 00 73 00 74 00 2e 00 6d 00
69 00 63 00 72 00 6f 00 73 00 6f 00 66 00 74 00
2e 00 63 00 6f 00 6d 00 00 00
1a 00 00 00
4a 00 49 00 41 00 5a 00 4f 00 55 00 2d 00 54 00
45 00 53 00 54 00 32 00 00 00
70 00 00 00 02 00 00 00 46 00 00 00
32 00 30 00 30 00 31 00 3a 00 34 00 38 00 39 00
38 00 3a 00 32 00 62 00 3a 00 32 00 3a 00 39 00
64 00 65 00 37 00 3a 00 34 00 35 00 36 00 39 00
3a 00 66 00 62 00 33 00 39 00 3a 00 65 00 66 00
32 00 39 00 00 00
1e 00 00 00
31 00 35 00 37 00 2e 00 35 00 39 00 2e 00 32 00
34 00 30 00 2e 00 31 00 34 00 34 00 00 00
c0 c0 c0 c0 c0 c0 c0 c0";

fn packet_bytes(password: &str) -> Vec<u8> {
    let mut v = hex(HEAD);
    v.extend(hex(password));
    v.extend(hex(TAIL));
    v
}

/// 4.5: the decrypted `RDP_SERVER_REDIRECTION_PACKET`, 516 octets.
fn standard_packet() -> Vec<u8> {
    packet_bytes(PASSWORD_45)
}

/// 4.6: the `userData` after the MCS header, 525 octets: share control header, `pad2Octets`,
/// packet, `pad1Octet`.
fn enhanced_pdu() -> Vec<u8> {
    let mut v = hex("0d 02 0a 00 ea 03 5f 59");
    v.extend(packet_bytes(PASSWORD_46));
    v.push(0x00);
    v
}

#[test]
fn dump_lengths_match_their_annotations() {
    assert_eq!(standard_packet().len(), 0x204);
    assert_eq!(enhanced_pdu().len(), 0x20d);
}

#[test]
fn standard_redirection_packet_decodes_and_round_trips() {
    let wire = standard_packet();
    let p = ServerRedirectionPacket::decode(&wire).unwrap();
    assert_eq!(p.session_id, 2);
    assert_eq!(p.redir_flags(), 0x0000_0b1d);
    assert_eq!(p.modifiers, 0);
    let s = |v: &Option<Vec<u8>>| decode_unicode_string(v.as_ref().unwrap()).unwrap();
    assert_eq!(
        s(&p.target_net_address),
        "2001:4898:2b:2:9de7:4569:fb39:ef29"
    );
    assert_eq!(
        decode_unicode_string(p.user_name.as_ref().unwrap().expose()).unwrap(),
        "administrator"
    );
    assert_eq!(s(&p.domain), "TS-STRESS1");
    assert_eq!(p.password.as_ref().unwrap().expose().len(), 120);
    assert_eq!(
        &p.password.as_ref().unwrap().expose()[..4],
        &[0x02, 0x00, 0x00, 0x80]
    );
    assert_eq!(
        s(&p.target_fqdn),
        "jiazou-test2.ts-stress1.nttest.microsoft.com"
    );
    assert_eq!(s(&p.target_netbios_name), "JIAZOU-TEST2");
    let addrs = p.target_net_addresses.as_ref().unwrap();
    assert_eq!(addrs.len(), 2);
    assert_eq!(
        decode_unicode_string(&addrs[0]).unwrap(),
        "2001:4898:2b:2:9de7:4569:fb39:ef29"
    );
    assert_eq!(decode_unicode_string(&addrs[1]).unwrap(), "157.59.240.144");
    assert_eq!(p.pad, Some([0xc0; 8]));
    assert!(p.load_balance_info.is_none() && p.target_certificate.is_none());
    assert_eq!(p.encode().unwrap(), wire);
}

#[test]
fn enhanced_redirection_pdu_decodes_and_round_trips() {
    let wire = enhanced_pdu();
    let e = EnhancedServerRedirection::decode(&wire).unwrap();
    assert_eq!(e.pdu_source, 0x03ea);
    assert_eq!(e.pad2, [0x5f, 0x59]);
    assert_eq!(e.pad1, Some(0));
    assert_eq!(e.packet.session_id, 2);
    assert_eq!(e.packet.redir_flags(), 0x0b1d);
    assert_eq!(e.packet.password.as_ref().unwrap().expose()[8], 0x02);
    assert_eq!(e.encode().unwrap(), wire);
    // The header must be type 10 with PDUVersion zero: pduType is 0x000a.
    assert_eq!(&wire[2..4], &[0x0a, 0x00]);
}

#[test]
fn enhanced_pdu_rejects_wrong_type_version_and_length() {
    let good = enhanced_pdu();
    let mut bad_type = good.clone();
    bad_type[2] = 0x07;
    assert_eq!(
        EnhancedServerRedirection::decode(&bad_type),
        Err(Error::Invalid("share control pduType"))
    );
    let mut bad_version = good.clone();
    bad_version[2] = 0x1a;
    assert!(matches!(
        EnhancedServerRedirection::decode(&bad_version),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        EnhancedServerRedirection::decode(&good[..good.len() - 1]),
        Err(Error::Truncated)
    );
    let mut extra = good;
    extra.push(0);
    assert!(matches!(
        EnhancedServerRedirection::decode(&extra),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn redirection_packet_rejects_malformed_input() {
    let good = standard_packet();
    // Flags other than SEC_REDIRECTION_PKT.
    let mut b = good.clone();
    b[1] = 0x08;
    assert_eq!(
        ServerRedirectionPacket::decode(&b),
        Err(Error::Invalid("redirection packet flags"))
    );
    // Length below the fixed head, and Length beyond the buffer.
    let mut b = good.clone();
    b[2] = 8;
    b[3] = 0;
    assert!(matches!(
        ServerRedirectionPacket::decode(&b),
        Err(Error::Invalid(_))
    ));
    assert_eq!(
        ServerRedirectionPacket::decode(&good[..good.len() - 1]),
        Err(Error::Truncated)
    );
    // A field length larger than the packet is truncation, never an allocation.
    let mut b = good.clone();
    b[12..16].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
    assert_eq!(ServerRedirectionPacket::decode(&b), Err(Error::Truncated));
    // An undefined RedirFlags bit (0x400) is refused, not skipped.
    let mut b = good.clone();
    b[8..12].copy_from_slice(&0x0000_0f1du32.to_le_bytes());
    assert!(matches!(
        ServerRedirectionPacket::decode(&b),
        Err(Error::Unsupported(_))
    ));
    // Leftover octets that are not an 8-octet Pad.
    let mut b = good.clone();
    b.truncate(b.len() - 3);
    let l = u16::try_from(b.len()).unwrap();
    b[2..4].copy_from_slice(&l.to_le_bytes());
    assert!(matches!(
        ServerRedirectionPacket::decode(&b),
        Err(Error::Invalid(_))
    ));
    // addressCount larger than the bytes allow.
    let mut p = ServerRedirectionPacket {
        target_net_addresses: Some(vec![encode_unicode_string("1.2.3.4")]),
        ..ServerRedirectionPacket::default()
    };
    let mut w = p.encode().unwrap();
    w[16..20].copy_from_slice(&0x4000_0000u32.to_le_bytes());
    assert!(matches!(
        ServerRedirectionPacket::decode(&w),
        Err(Error::Invalid(_))
    ));
    // Presence bits cannot be smuggled in through `modifiers`.
    p.modifiers = 0x1;
    assert!(matches!(p.encode(), Err(Error::Invalid(_))));
}

#[test]
fn every_optional_field_and_modifier_round_trips() {
    let p = ServerRedirectionPacket {
        session_id: 0xdead_beef,
        modifiers: LB_NOREDIRECT | LB_PASSWORD_IS_PK_ENCRYPTED,
        target_net_address: Some(encode_unicode_string("10.0.0.1")),
        load_balance_info: Some(Secret::new(b"Cookie: msts=1".to_vec())),
        user_name: Some(Secret::new(encode_unicode_string("u"))),
        domain: Some(encode_unicode_string("d")),
        password: Some(Secret::new(vec![1, 2, 3])),
        target_fqdn: Some(encode_unicode_string("h.example")),
        target_netbios_name: Some(encode_unicode_string("H")),
        tsv_url: Some(b"t".to_vec()),
        redirection_guid: Some(encode_unicode_string("AAAA")),
        target_certificate: Some(encode_unicode_string("AAAA")),
        target_net_addresses: Some(vec![]),
        pad: None,
    };
    let flags = p.redir_flags();
    for f in [
        LB_PASSWORD,
        LB_CLIENT_TSV_URL,
        LB_REDIRECTION_GUID,
        LB_TARGET_CERTIFICATE,
    ] {
        assert_ne!(flags & f, 0);
    }
    // Every presence bit (0x1, 0x2, 0x4, 0x8, 0x10, 0x100, 0x200, 0x800, 0x1000, 0x8000,
    // 0x10000) plus LB_NOREDIRECT (0x80) and LB_PASSWORD_IS_PK_ENCRYPTED (0x4000).
    assert_eq!(flags, 0x0001_db9f);
    let wire = p.encode().unwrap();
    assert_eq!(ServerRedirectionPacket::decode(&wire).unwrap(), p);
    // An empty field is present, not absent.
    let q = ServerRedirectionPacket {
        domain: Some(vec![]),
        ..ServerRedirectionPacket::default()
    };
    assert_eq!(
        ServerRedirectionPacket::decode(&q.encode().unwrap()).unwrap(),
        q
    );
}

#[test]
fn credential_like_fields_are_redacted_in_debug_and_display() {
    let pw = encode_unicode_string("hunter2xyzzy");
    let user = encode_unicode_string("zaphod-beeblebrox");
    let p = ServerRedirectionPacket {
        session_id: 7,
        user_name: Some(Secret::new(user)),
        password: Some(Secret::new(pw.clone())),
        load_balance_info: Some(Secret::new(b"Cookie: mstshash=tricia-mcmillan".to_vec())),
        ..ServerRedirectionPacket::default()
    };
    let e = EnhancedServerRedirection {
        pdu_source: 1,
        pad2: [0; 2],
        packet: p.clone(),
        pad1: None,
    };
    let cookie = SecurityCookie([0x5a; 16]);
    let m = InitiateMultitransportRequest {
        request_id: 1,
        requested_protocol: RequestedProtocol::UdpFecReliable,
        security_cookie: cookie,
    };
    let texts = [
        format!("{p:?}"),
        format!("{p:#?}"),
        format!("{p}"),
        format!("{e:?}"),
        format!("{:?}", p.password),
        format!("{}", p.password.as_ref().unwrap()),
        format!("{m:?}"),
        format!("{cookie}"),
    ];
    for t in &texts {
        for needle in [
            "hunter2",
            "zaphod",
            "tricia",
            "mstshash",
            "104, 0, 117",
            "90, 90",
            "0x5a",
            "5a5a",
        ] {
            assert!(!t.contains(needle), "{needle} leaked in {t}");
        }
    }
    assert!(texts[0].contains("redacted"));
    assert!(texts[6].contains("redacted"));
    // The content is still reachable on purpose.
    assert_eq!(p.password.unwrap().expose(), &pw[..]);
}

#[test]
fn certificate_container_round_trips_and_finds_the_der_element() {
    let elems = vec![
        CertificateMetaElement {
            element_type: 7,
            encoding: 9,
            data: vec![1],
        },
        CertificateMetaElement {
            element_type: ELEMENT_TYPE_CERTIFICATE,
            encoding: ENCODING_TYPE_ASN1_DER,
            data: vec![0x30, 0x03, 0x02, 0x01, 0x00],
        },
    ];
    let wire = encode_certificate_container(&elems).unwrap();
    assert_eq!(&wire[..12], &hex("07 00 00 00 09 00 00 00 01 00 00 00")[..]);
    let back = decode_certificate_container(&wire).unwrap();
    assert_eq!(back, elems);
    assert_eq!(
        certificate_der(&back),
        Some(&[0x30, 0x03, 0x02, 0x01, 0x00][..])
    );
    assert_eq!(
        decode_certificate_container(&wire[..wire.len() - 1]),
        Err(Error::Truncated)
    );
    assert_eq!(certificate_der(&elems[..1]), None);
}

// ---- Auto-Detect (DERIVED from 2.2.14.1 and 2.2.14.2) ----

#[test]
fn auto_detect_requests_have_the_specified_wire_forms() {
    let cases: Vec<(AutoDetectRequest, Vec<u8>)> = vec![
        (
            AutoDetectRequest::RttRequest {
                sequence_number: 0x0102,
                kind: RttRequestKind::ConnectTime,
            },
            hex("06 00 02 01 01 10"),
        ),
        (
            AutoDetectRequest::RttRequest {
                sequence_number: 1,
                kind: RttRequestKind::Continuous,
            },
            hex("06 00 01 00 01 00"),
        ),
        (
            AutoDetectRequest::BwStart {
                sequence_number: 2,
                kind: BwStartKind::ConnectTime,
            },
            hex("06 00 02 00 14 10"),
        ),
        (
            AutoDetectRequest::BwStart {
                sequence_number: 2,
                kind: BwStartKind::LossyUdp,
            },
            hex("06 00 02 00 14 01"),
        ),
        (
            AutoDetectRequest::BwPayload {
                sequence_number: 3,
                payload: vec![0xaa, 0xbb, 0xcc],
            },
            hex("08 00 03 00 02 00 03 00 aa bb cc"),
        ),
        (
            AutoDetectRequest::BwStop {
                sequence_number: 4,
                kind: BwStopKind::ConnectTime {
                    payload: vec![9, 8],
                },
            },
            hex("08 00 04 00 2b 00 02 00 09 08"),
        ),
        (
            AutoDetectRequest::BwStop {
                sequence_number: 4,
                kind: BwStopKind::Continuous,
            },
            hex("06 00 04 00 29 04"),
        ),
        (
            AutoDetectRequest::BwStop {
                sequence_number: 4,
                kind: BwStopKind::LossyUdp,
            },
            hex("06 00 04 00 29 06"),
        ),
        (
            AutoDetectRequest::NetCharResult {
                sequence_number: 5,
                form: NetCharForm::BaseAndAverageRtt {
                    base_rtt: 0x11,
                    average_rtt: 0x33,
                },
            },
            hex("0e 00 05 00 40 08 11 00 00 00 33 00 00 00"),
        ),
        (
            AutoDetectRequest::NetCharResult {
                sequence_number: 5,
                form: NetCharForm::BandwidthAndAverageRtt {
                    bandwidth: 0x22,
                    average_rtt: 0x33,
                },
            },
            hex("0e 00 05 00 80 08 22 00 00 00 33 00 00 00"),
        ),
        (
            AutoDetectRequest::NetCharResult {
                sequence_number: 5,
                form: NetCharForm::All {
                    base_rtt: 0x11,
                    bandwidth: 0x22,
                    average_rtt: 0x33,
                },
            },
            hex("12 00 05 00 c0 08 11 00 00 00 22 00 00 00 33 00 00 00"),
        ),
    ];
    for (msg, wire) in cases {
        assert_eq!(msg.encode().unwrap(), wire, "{msg:?}");
        assert_eq!(AutoDetectRequest::decode(&wire).unwrap(), msg);
        assert_eq!(
            msg.sequence_number(),
            u16::from_le_bytes([wire[2], wire[3]])
        );
    }
}

#[test]
fn auto_detect_requests_reject_bad_input() {
    // headerLength 8 on a 6-octet form, wrong type id, unknown type, trailing octet, empty stop.
    assert!(matches!(
        AutoDetectRequest::decode(&hex("08 00 01 00 01 00")),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        AutoDetectRequest::decode(&hex("06 01 01 00 01 00")),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        AutoDetectRequest::decode(&hex("06 00 01 00 99 99")),
        Err(Error::Unsupported(_))
    ));
    assert!(matches!(
        AutoDetectRequest::decode(&hex("06 00 01 00 01 00 00")),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        AutoDetectRequest::decode(&hex("08 00 04 00 2b 00 00 00")),
        Err(Error::Invalid(_))
    ));
    // payloadLength larger than the octets present.
    assert_eq!(
        AutoDetectRequest::decode(&hex("08 00 03 00 02 00 ff 7f 00")),
        Err(Error::Truncated)
    );
    assert_eq!(
        AutoDetectRequest::decode(&hex("06 00 01")),
        Err(Error::Truncated)
    );
    // A 6-octet header on the netchar form that needs 14.
    assert!(matches!(
        AutoDetectRequest::decode(&hex("06 00 05 00 40 08 00 00 00 00 00 00 00 00")),
        Err(Error::Invalid(_))
    ));
    let empty_stop = AutoDetectRequest::BwStop {
        sequence_number: 0,
        kind: BwStopKind::ConnectTime { payload: vec![] },
    };
    assert!(matches!(empty_stop.encode(), Err(Error::Invalid(_))));
    let huge = AutoDetectRequest::BwPayload {
        sequence_number: 0,
        payload: vec![0; 0x1_0000],
    };
    assert_eq!(huge.encode(), Err(Error::TooLong("bandwidth payload")));
}

#[test]
fn auto_detect_responses_have_the_specified_wire_forms() {
    let cases = [
        (
            AutoDetectResponse::RttResponse {
                sequence_number: 0x0102,
            },
            hex("06 01 02 01 00 00"),
        ),
        (
            AutoDetectResponse::BwResults {
                sequence_number: 6,
                kind: BwResultsKind::ConnectTime,
                time_delta: 0x64,
                byte_count: 0x1000,
            },
            hex("0e 01 06 00 03 00 64 00 00 00 00 10 00 00"),
        ),
        (
            AutoDetectResponse::BwResults {
                sequence_number: 6,
                kind: BwResultsKind::Continuous,
                time_delta: 1,
                byte_count: 2,
            },
            hex("0e 01 06 00 0b 00 01 00 00 00 02 00 00 00"),
        ),
        (
            AutoDetectResponse::NetCharSync {
                sequence_number: 7,
                bandwidth: 0xabc,
                rtt: 0x12,
            },
            hex("0e 01 07 00 18 00 bc 0a 00 00 12 00 00 00"),
        ),
    ];
    for (msg, wire) in cases {
        assert_eq!(msg.encode(), wire, "{msg:?}");
        assert_eq!(AutoDetectResponse::decode(&wire).unwrap(), msg);
    }
    // A request type id is not a response, and an RTT response must be 6 octets.
    assert!(matches!(
        AutoDetectResponse::decode(&hex("06 00 01 00 00 00")),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        AutoDetectResponse::decode(&hex("0e 01 01 00 00 00 00 00 00 00 00 00 00 00")),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        AutoDetectResponse::decode(&hex("06 01 01 00 77 00")),
        Err(Error::Unsupported(_))
    ));
}

// ---- Multitransport (DERIVED from 2.2.15, 2.2.1.3.8, 2.2.1.4.6) ----

#[test]
fn initiate_multitransport_request_round_trips() {
    let mut wire = hex("78 56 34 12 02 00 00 00");
    wire.extend(0u8..16);
    let m = InitiateMultitransportRequest::decode(&wire).unwrap();
    assert_eq!(m.request_id, 0x1234_5678);
    assert_eq!(m.requested_protocol, RequestedProtocol::UdpFecLossy);
    assert_eq!(m.security_cookie.0[15], 15);
    assert_eq!(m.encode(), wire);
    // reserved MUST be zero, protocol must be 1 or 2, the length is exact.
    let mut bad = wire.clone();
    bad[6] = 1;
    assert!(matches!(
        InitiateMultitransportRequest::decode(&bad),
        Err(Error::Invalid(_))
    ));
    let mut bad = wire.clone();
    bad[4] = 3;
    assert_eq!(
        InitiateMultitransportRequest::decode(&bad),
        Err(Error::Invalid("requestedProtocol"))
    );
    assert_eq!(
        InitiateMultitransportRequest::decode(&wire[..23]),
        Err(Error::Truncated)
    );
    let mut long = wire;
    long.push(0);
    assert!(matches!(
        InitiateMultitransportRequest::decode(&long),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn initiate_multitransport_response_carries_the_hresult() {
    let abort = hex("01 00 00 00 04 40 00 80");
    let r = InitiateMultitransportResponse::decode(&abort).unwrap();
    assert_eq!(r.request_id, 1);
    assert_eq!(r.result, MultitransportResult::Abort);
    assert_eq!(r.encode(), abort);
    let ok = hex("02 00 00 00 00 00 00 00");
    assert_eq!(
        InitiateMultitransportResponse::decode(&ok).unwrap().result,
        MultitransportResult::Ok
    );
    assert_eq!(
        InitiateMultitransportResponse::decode(&ok)
            .unwrap()
            .encode(),
        ok
    );
    assert_eq!(
        InitiateMultitransportResponse::decode(&hex("02 00 00 00 01 00 00 00")),
        Err(Error::Invalid("hrResponse"))
    );
    assert_eq!(
        InitiateMultitransportResponse::decode(&ok[..7]),
        Err(Error::Truncated)
    );
}

#[test]
fn multitransport_gcc_blocks_round_trip() {
    let client = hex("0a c0 08 00 05 01 00 00");
    let (side, d) = MultitransportChannelData::decode(&client).unwrap();
    assert_eq!(side, MultitransportSide::Client);
    assert_eq!(d.flags, 0x105);
    assert_eq!(d.encode(side), client);
    let server = hex("08 0c 08 00 01 02 00 00");
    let (side, d) = MultitransportChannelData::decode(&server).unwrap();
    assert_eq!(side, MultitransportSide::Server);
    assert_eq!(d.flags, 0x201);
    assert_eq!(d.encode(side), server);
    assert!(matches!(
        MultitransportChannelData::decode(&hex("01 c0 08 00 00 00 00 00")),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        MultitransportChannelData::decode(&hex("0a c0 0c 00 00 00 00 00")),
        Err(Error::Invalid(_))
    ));
}

// ---- Heartbeat and Deactivate All (DERIVED from 2.2.16.1 and 2.2.3.1.1) ----

#[test]
fn heartbeat_body_round_trips() {
    let h = HeartbeatPdu::decode(&hex("00 05 03 0a")).unwrap();
    assert_eq!((h.period, h.count1, h.count2), (5, 3, 10));
    assert_eq!(h.encode(), [0, 5, 3, 10]);
    assert_eq!(
        HeartbeatPdu::decode(&hex("01 05 03 0a")),
        Err(Error::Invalid("heartbeat reserved"))
    );
    assert_eq!(
        HeartbeatPdu::decode(&hex("00 05 03")),
        Err(Error::Truncated)
    );
    assert!(matches!(
        HeartbeatPdu::decode(&hex("00 05 03 0a 00")),
        Err(Error::Invalid(_))
    ));
}

#[test]
fn deactivate_all_round_trips() {
    let d = DeactivateAll::new(0x03ea, 0x0001_03ea);
    let wire = d.encode().unwrap();
    // totalLength 13, pduType 0x0016 (version 1, type 6), pduSource, shareID, length 1, 0x00.
    assert_eq!(wire, hex("0d 00 16 00 ea 03 ea 03 01 00 01 00 00"));
    assert_eq!(DeactivateAll::decode(&wire).unwrap(), d);
    // Wrong type, a descriptor length past the end, and a zero PDUVersion.
    let mut b = wire.clone();
    b[2] = 0x17;
    assert_eq!(
        DeactivateAll::decode(&b),
        Err(Error::Invalid("share control pduType"))
    );
    let mut b = wire.clone();
    b[10] = 9;
    assert_eq!(DeactivateAll::decode(&b), Err(Error::Truncated));
    let mut b = wire.clone();
    b[2] = 0x06;
    assert_eq!(
        DeactivateAll::decode(&b),
        Err(Error::Invalid("share control PDUVersion"))
    );
    assert_eq!(DeactivateAll::decode(&wire[..12]), Err(Error::Truncated));
}
