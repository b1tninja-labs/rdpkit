//! Second independent reading, part 9 (see `docs/notes/second-reader.md`): the camera (`camera`,
//! MS-RDPECAM), UDP transport (`udp`, MS-RDPEUDP; `udp2`, MS-RDPEUDP2), smart card (`scard`,
//! MS-RDPESC), printer and port (`rdpepc`, `rdpesp`), Plug and Play (`rdpepnp`), XPS (`rdpexps`),
//! audio input (`rdpeai`), geometry tracking (`rdpegt`), desktop composition (`rdpedc`), video
//! (`rdpev`, `rdpevor`) and gateway/credential (`tsgu`, `rdstls`, `rdsaad`) layouts.
//!
//! Written on 2026-12-04 from the specification text read in the same session (`openspecs_read`
//! of each protocol document, `rfc_read` of RFC 4648 for the base64url alphabet), not from the
//! code or from the module's own tests. Every expectation is a hand-written octet string or
//! constant, with values that differ from the specification's dumps and from the module's own test
//! file. Each item is decoded through the public API, its fields asserted, then re-encoded and
//! compared with the octets.

#![allow(clippy::too_many_lines, clippy::many_single_char_names)]

fn hex(s: &str) -> Vec<u8> {
    s.split_whitespace()
        .map(|b| u8::from_str_radix(b, 16).unwrap())
        .collect()
}

// =============================================================================================
// RDSTLS (MS-RDPBCGR 2.2.17)
// =============================================================================================

#[test]
fn rdstls_constants_match_2_2_17() {
    use rdpkit::rdstls::*;
    assert_eq!(RDSTLS_VERSION_1, 0x0001);
    assert_eq!(RDSTLS_TYPE_CAPABILITIES, 0x0001);
    assert_eq!(RDSTLS_TYPE_AUTHREQ, 0x0002);
    assert_eq!(RDSTLS_TYPE_AUTHRSP, 0x0004);
    assert_eq!(RDSTLS_DATA_CAPABILITIES, 0x0001);
    assert_eq!(RDSTLS_DATA_PASSWORD_CREDS, 0x0001);
    assert_eq!(RDSTLS_DATA_AUTORECONNECT_COOKIE, 0x0002);
    assert_eq!(RDSTLS_DATA_RESULT_CODE, 0x0001);
    assert_eq!(result::SUCCESS, 0x0000_0000);
    assert_eq!(result::ACCESS_DENIED, 0x0000_0005);
    assert_eq!(result::LOGON_FAILURE, 0x0000_052e);
    assert_eq!(result::INVALID_LOGON_HOURS, 0x0000_0530);
    assert_eq!(result::PASSWORD_EXPIRED, 0x0000_0532);
    assert_eq!(result::ACCOUNT_DISABLED, 0x0000_0533);
    assert_eq!(result::PASSWORD_MUST_CHANGE, 0x0000_0773);
    assert_eq!(result::ACCOUNT_LOCKED_OUT, 0x0000_0775);
}

#[test]
fn rdstls_pdu_layouts_2_2_17_1_to_4() {
    use rdpkit::rdstls::{AuthRequest, AuthResponse, AutoReconnect, Capabilities, PasswordCreds};
    // 2.2.17.1: Version, PduType, DataType, SupportedVersions.
    let caps = hex("01 00 01 00 01 00 01 00");
    assert_eq!(
        Capabilities::decode(&caps).unwrap(),
        Capabilities::version_1()
    );
    assert_eq!(Capabilities::version_1().encode(), caps);
    // 2.2.17.2: three counted fields of Unicode text with terminators and a counted password blob.
    let pw = hex("01 00 02 00 01 00 \
         04 00 47 00 00 00 \
         06 00 55 00 73 00 00 00 \
         04 00 44 00 00 00 \
         03 00 f1 f2 f3");
    let req = AuthRequest::decode(&pw).unwrap();
    assert_eq!(
        req,
        AuthRequest::Password(PasswordCreds {
            redirection_guid: vec![0x47, 0, 0, 0],
            user_name: vec![0x55, 0, 0x73, 0, 0, 0],
            domain: vec![0x44, 0, 0, 0],
            password: vec![0xf1, 0xf2, 0xf3],
        })
    );
    assert_eq!(req.encode().unwrap(), pw);
    // 2.2.17.3: SessionID (32 bits), AutoReconnectCookieLength, AutoReconnectCookie.
    let ar = hex("01 00 02 00 02 00 78 56 34 12 02 00 c1 c2");
    let req = AuthRequest::decode(&ar).unwrap();
    assert_eq!(
        req,
        AuthRequest::AutoReconnect(AutoReconnect {
            session_id: 0x1234_5678,
            cookie: vec![0xc1, 0xc2]
        })
    );
    assert_eq!(req.encode().unwrap(), ar);
    // 2.2.17.4: ResultCode is 32 bits after DataType.
    let rsp = hex("01 00 04 00 01 00 2e 05 00 00");
    let r = AuthResponse::decode(&rsp).unwrap();
    assert_eq!(r.result_code, 0x052e);
    assert!(!r.is_success());
    assert_eq!(r.encode(), rsp);
    assert!(
        AuthResponse::decode(&hex("01 00 04 00 01 00 00 00 00 00"))
            .unwrap()
            .is_success()
    );
}

// =============================================================================================
// RDS AAD Auth (MS-RDPBCGR 2.2.18)
// =============================================================================================

#[test]
fn rdsaad_result_values_match_2_2_18_3() {
    use rdpkit::rdsaad::result::*;
    assert_eq!(S_OK, 0x0000_0000);
    assert_eq!(SEC_E_INVALID_TOKEN, 0x8009_0308);
    assert_eq!(E_ACCESSDENIED, 0x8007_0005);
    assert_eq!(STATUS_LOGON_FAILURE, 0xD000_006D);
    assert_eq!(STATUS_NO_LOGON_SERVERS, 0xD000_005E);
    assert_eq!(STATUS_INVALID_LOGON_HOURS, 0xD000_006F);
    assert_eq!(STATUS_INVALID_WORKSTATION, 0xD000_0070);
    assert_eq!(STATUS_PASSWORD_EXPIRED, 0xD000_0071);
    assert_eq!(STATUS_ACCOUNT_DISABLED, 0xD000_0072);
}

#[test]
fn rdsaad_json_messages_2_2_18_1_to_3() {
    use rdpkit::rdsaad::{Assertion, AuthRequest, AuthResult, ServerNonce};
    // 2.2.18.1: {"ts_nonce":"<nonce_value>"}
    let nonce = br#"{"ts_nonce":"q-9Z_k"}"#;
    let n = ServerNonce::decode(nonce).unwrap();
    assert_eq!(n.ts_nonce, "q-9Z_k");
    assert_eq!(n.encode(), nonce);
    // 2.2.18.2: {"rdp_assertion":"<rdp_assertion_value>"}
    let req = br#"{"rdp_assertion":"aa.bb.cc"}"#;
    let r = AuthRequest::decode(req).unwrap();
    assert_eq!(r.assertion, Assertion::new("aa.bb.cc".into()));
    assert_eq!(r.assertion.as_str(), "aa.bb.cc");
    assert_eq!(r.encode(), req);
    // 2.2.18.3: {"authentication_result":"<error_code>"} with a 32-bit integer HRESULT; the
    // negative decimal 2.2.18.3's values print as hex is what an int32 renders as.
    let ok = br#"{"authentication_result":"0"}"#;
    assert_eq!(AuthResult::decode(ok).unwrap().code, 0);
    assert!(AuthResult::decode(ok).unwrap().is_success());
    for (text, code) in [
        ("-2146893048", 0x8009_0308u32),
        ("-2147024891", 0x8007_0005),
        ("-805306259", 0xD000_006D),
        ("-805306274", 0xD000_005E),
    ] {
        let msg = format!("{{\"authentication_result\":\"{text}\"}}");
        let r = AuthResult::decode(msg.as_bytes()).unwrap();
        assert_eq!(r.code, code, "{text}");
        assert!(!r.is_success());
        assert_eq!(r.encode(), msg.as_bytes());
    }
}

#[test]
fn rdsaad_base64url_matches_rfc_4648_section_5_and_10() {
    use rdpkit::rdsaad::{base64url_decode, base64url_encode};
    // RFC 4648 section 10 vectors, without padding (the URL alphabet may skip it, section 5).
    for (plain, enc) in [
        (&b""[..], ""),
        (b"f", "Zg"),
        (b"fo", "Zm8"),
        (b"foo", "Zm9v"),
        (b"foob", "Zm9vYg"),
        (b"fooba", "Zm9vYmE"),
        (b"foobar", "Zm9vYmFy"),
    ] {
        assert_eq!(base64url_encode(plain), enc);
        assert_eq!(base64url_decode(enc).unwrap(), plain);
    }
    // Table 2: values 62 and 63 are '-' and '_'.
    assert_eq!(base64url_encode(&[0xfb, 0xff, 0xbf]), "-_-_");
    assert_eq!(base64url_decode("-_-_").unwrap(), [0xfb, 0xff, 0xbf]);
    assert!(base64url_decode("+/+/").is_err());
}

// =============================================================================================
// MS-TSGU (RDGHTTP)
// =============================================================================================

#[test]
fn tsgu_constants_match_2_2_5_3() {
    use rdpkit::tsgu::*;
    assert_eq!(
        [
            PKT_TYPE_HANDSHAKE_REQUEST,
            PKT_TYPE_HANDSHAKE_RESPONSE,
            PKT_TYPE_EXTENDED_AUTH_MSG,
            PKT_TYPE_TUNNEL_CREATE,
            PKT_TYPE_TUNNEL_RESPONSE,
            PKT_TYPE_TUNNEL_AUTH,
            PKT_TYPE_TUNNEL_AUTH_RESPONSE,
            PKT_TYPE_CHANNEL_CREATE,
            PKT_TYPE_CHANNEL_RESPONSE,
            PKT_TYPE_DATA,
            PKT_TYPE_SERVICE_MESSAGE,
            PKT_TYPE_REAUTH_MESSAGE,
            PKT_TYPE_KEEPALIVE,
            PKT_TYPE_CLOSE_CHANNEL,
            PKT_TYPE_CLOSE_CHANNEL_RESPONSE
        ],
        [1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA, 0xB, 0xC, 0xD, 0x10, 0x11]
    );
    assert_eq!(HTTP_EXTENDED_AUTH_NONE, 0x00);
    assert_eq!(HTTP_EXTENDED_AUTH_SC, 0x01);
    assert_eq!(HTTP_EXTENDED_AUTH_PAA, 0x02);
    assert_eq!(HTTP_EXTENDED_AUTH_SSPI_NTLM, 0x04);
    assert_eq!(HTTP_CAPABILITY_TYPE_QUAR_SOH, 0x01);
    assert_eq!(HTTP_CAPABILITY_IDLE_TIMEOUT, 0x02);
    assert_eq!(HTTP_CAPABILITY_MESSAGING_CONSENT_SIGN, 0x04);
    assert_eq!(HTTP_CAPABILITY_MESSAGING_SERVICE_MSG, 0x08);
    assert_eq!(HTTP_CAPABILITY_REAUTH, 0x10);
    assert_eq!(HTTP_CAPABILITY_UDP_TRANSPORT, 0x20);
    assert_eq!(HTTP_TUNNEL_PACKET_FIELD_PAA_COOKIE, 0x1);
    assert_eq!(HTTP_TUNNEL_PACKET_FIELD_REAUTH, 0x2);
    assert_eq!(HTTP_TUNNEL_RESPONSE_FIELD_TUNNEL_ID, 0x1);
    assert_eq!(HTTP_TUNNEL_RESPONSE_FIELD_CAPS, 0x2);
    assert_eq!(HTTP_TUNNEL_RESPONSE_FIELD_SOH_REQ, 0x4);
    assert_eq!(HTTP_TUNNEL_RESPONSE_FIELD_CONSENT_MSG, 0x10);
    assert_eq!(HTTP_TUNNEL_AUTH_FIELD_SOH, 0x1);
    assert_eq!(HTTP_TUNNEL_AUTH_RESPONSE_FIELD_REDIR_FLAGS, 0x1);
    assert_eq!(HTTP_TUNNEL_AUTH_RESPONSE_FIELD_IDLE_TIMEOUT, 0x2);
    assert_eq!(HTTP_TUNNEL_AUTH_RESPONSE_FIELD_SOH_RESPONSE, 0x4);
    assert_eq!(HTTP_CHANNEL_RESPONSE_FIELD_CHANNELID, 0x1);
    assert_eq!(HTTP_CHANNEL_RESPONSE_FIELD_AUTHNCOOKIE, 0x2);
    assert_eq!(HTTP_CHANNEL_RESPONSE_FIELD_UDPPORT, 0x4);
    assert_eq!(E_PROXY_QUARANTINE_ACCESSDENIED, 0x8007_59ED);
    assert_eq!(HEADER_LEN, 8);
    assert_eq!(CHANNEL_PROTOCOL, 3);
    assert_eq!(MAX_RESOURCES, 50);
    assert_eq!(MAX_ALT_RESOURCES, 3);
}

#[test]
fn tsgu_packet_layouts_2_2_10() {
    use rdpkit::tsgu::{
        ChannelCreate, ChannelResponse, Opaque, Packet, SohRequest, TunnelAuth, TunnelAuthResponse,
        TunnelCreate, TunnelResponse,
    };
    let rt = |octets: &str| -> Packet {
        let b = hex(octets);
        let (p, n) = Packet::decode(&b).unwrap();
        assert_eq!(n, b.len());
        assert_eq!(p.encode().unwrap(), b);
        p
    };
    // 2.2.10.9 header: packetType, reserved, packetLength (the whole packet).
    // 2.2.10.10: verMajor, verMinor, clientVersion (zero), ExtendedAuth.
    assert_eq!(
        rt("01 00 00 00 0e 00 00 00 01 00 00 00 04 00"),
        Packet::HandshakeRequest {
            ver_major: 1,
            ver_minor: 0,
            extended_auth: 4
        }
    );
    // 2.2.10.11: errorCode first.
    assert_eq!(
        rt("02 00 00 00 12 00 00 00 00 00 00 00 01 00 00 00 04 00"),
        Packet::HandshakeResponse {
            error_code: 0,
            ver_major: 1,
            ver_minor: 0,
            extended_auth: 4
        }
    );
    // 2.2.10.7.
    assert_eq!(
        rt("03 00 00 00 11 00 00 00 0c 03 09 80 03 00 aa bb cc"),
        Packet::ExtendedAuth {
            error_code: 0x8009_030C,
            auth_blob: Opaque(vec![0xaa, 0xbb, 0xcc])
        }
    );
    // 2.2.10.18 and 2.2.10.19: capsFlags, fieldsPresent, reserved, then reauthTunnelContext
    // before the PAA cookie.
    assert_eq!(
        rt("04 00 00 00 1c 00 00 00 3f 00 00 00 03 00 00 00 \
            88 77 66 55 44 33 22 11 02 00 ab cd"),
        Packet::TunnelCreate(TunnelCreate {
            caps_flags: 0x3f,
            reauth_tunnel_context: Some(0x1122_3344_5566_7788),
            paa_cookie: Some(Opaque(vec![0xab, 0xcd])),
        })
    );
    // 2.2.10.20 and 2.2.10.21: serverVersion, statusCode, fieldsPresent, reserved; then
    // tunnelId, capsFlags, nonce and serverCert, consentMsg.
    assert_eq!(
        rt("05 00 00 00 34 00 00 00 01 00 00 00 00 00 17 00 00 00 \
            42 00 00 00 03 00 00 00 \
            a0 a1 a2 a3 a4 a5 a6 a7 a8 a9 aa ab ac ad ae af \
            02 00 43 00 04 00 6f 00 6b 00"),
        Packet::TunnelResponse(TunnelResponse {
            server_version: 1,
            status_code: 0,
            tunnel_id: Some(0x42),
            caps_flags: Some(3),
            soh_request: Some(SohRequest {
                nonce: [
                    0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7, 0xa8, 0xa9, 0xaa, 0xab, 0xac,
                    0xad, 0xae, 0xaf
                ],
                server_cert: vec![0x43, 0x00],
            }),
            consent_msg: Some(vec![0x6f, 0x00, 0x6b, 0x00]),
        })
    );
    // 2.2.10.14: fieldsPresent, cbClientName, clientName, then the SoH blob.
    assert_eq!(
        rt("06 00 00 00 15 00 00 00 01 00 04 00 50 00 43 00 03 00 01 02 03"),
        Packet::TunnelAuth(TunnelAuth {
            client_name: vec![0x50, 0x00, 0x43, 0x00],
            statement_of_health: Some(Opaque(vec![1, 2, 3])),
        })
    );
    // 2.2.10.16 and 2.2.10.17: errorCode, fieldsPresent, reserved; redirFlags, idleTimeout,
    // SoHResponse.
    assert_eq!(
        rt("07 00 00 00 1c 00 00 00 00 00 00 00 07 00 00 00 \
            00 00 00 80 1e 00 00 00 02 00 aa bb"),
        Packet::TunnelAuthResponse(TunnelAuthResponse {
            error_code: 0,
            redir_flags: Some(0x8000_0000),
            idle_timeout: Some(30),
            soh_response: Some(Opaque(vec![0xaa, 0xbb])),
        })
    );
    // 2.2.10.2 and 2.2.10.3: numResources, numAltResources, port, protocol (3), then the
    // resources and the alternative resources as counted strings.
    assert_eq!(
        rt("08 00 00 00 1c 00 00 00 02 01 3d 0d 03 00 \
            02 00 61 00 04 00 62 00 63 00 02 00 64 00"),
        Packet::ChannelCreate(ChannelCreate {
            port: 3389,
            protocol: 3,
            resources: vec![vec![0x61, 0], vec![0x62, 0, 0x63, 0]],
            alt_resources: vec![vec![0x64, 0]],
        })
    );
    // 2.2.10.4 and 2.2.10.5: errorCode, fieldsPresent, reserved; channelId, udpPort,
    // authnCookie.
    assert_eq!(
        rt("09 00 00 00 1a 00 00 00 00 00 00 00 07 00 00 00 99 00 00 00 3f 0d 02 00 ee ff"),
        Packet::ChannelResponse(ChannelResponse {
            error_code: 0,
            channel_id: Some(0x99),
            udp_port: Some(3391),
            authn_cookie: Some(Opaque(vec![0xee, 0xff])),
        })
    );
    // 2.2.10.6, 2.2.10.13, 2.2.10.12, 2.2.10.8, 2.2.10.23.
    assert_eq!(
        rt("0a 00 00 00 0d 00 00 00 03 00 d1 d2 d3"),
        Packet::Data(Opaque(vec![0xd1, 0xd2, 0xd3]))
    );
    assert_eq!(
        rt("0b 00 00 00 0c 00 00 00 02 00 41 42"),
        Packet::ServiceMessage(vec![0x41, 0x42])
    );
    assert_eq!(
        rt("0c 00 00 00 10 00 00 00 01 02 03 04 05 06 07 08"),
        Packet::ReauthMessage(0x0807_0605_0403_0201)
    );
    assert_eq!(rt("0d 00 00 00 08 00 00 00"), Packet::Keepalive);
    assert_eq!(
        rt("10 00 00 00 0c 00 00 00 02 00 00 00"),
        Packet::CloseChannel { status_code: 2 }
    );
    assert_eq!(
        rt("11 00 00 00 0c 00 00 00 05 00 00 00"),
        Packet::CloseChannelResponse { status_code: 5 }
    );
}

// =============================================================================================
// MS-RDPEGT
// =============================================================================================

#[test]
fn rdpegt_mapped_geometry_packet_layout_2_2_1_1() {
    use rdpkit::rdpegt::{GeometryUpdate, Pdu, Rect, Region};
    assert_eq!(rdpkit::rdpegt::VERSION, 1);
    assert_eq!(rdpkit::rdpegt::GEOMETRY_UPDATE, 1);
    assert_eq!(rdpkit::rdpegt::GEOMETRY_CLEAR, 2);
    assert_eq!(rdpkit::rdpegt::GEOMETRY_TYPE_REGION, 2);
    assert_eq!(rdpkit::rdpegt::FIXED_LEN, 72);
    // cbGeometryData 0x88, Version, MappingId, UpdateType 1, Flags 0, TopLevelId, tracked
    // Left Top Right Bottom, top-level Left Top Right Bottom, GeometryType 2,
    // cbGeometryBuffer 64, then RGNDATA (RGNDATAHEADER 32 octets with rcBound, two RECTs) and the
    // trailing reserved octet.
    let pdu = hex(
        "88 00 00 00 01 00 00 00 88 77 66 55 44 33 22 11 01 00 00 00 00 00 00 00 \
         ef be ad de 00 00 00 00 \
         10 00 00 00 20 00 00 00 10 01 00 00 20 02 00 00 \
         fb ff ff ff fa ff ff ff 00 04 00 00 00 03 00 00 \
         02 00 00 00 40 00 00 00 \
         20 00 00 00 01 00 00 00 02 00 00 00 00 00 00 00 \
         00 00 00 00 00 00 00 00 10 01 00 00 20 02 00 00 \
         01 00 00 00 02 00 00 00 03 00 00 00 04 00 00 00 \
         05 00 00 00 06 00 00 00 07 00 00 00 08 00 00 00 \
         00",
    );
    let p = Pdu::decode(&pdu).unwrap();
    assert_eq!(
        p,
        Pdu::Update(GeometryUpdate {
            mapping_id: 0x1122_3344_5566_7788,
            top_level_id: 0xDEAD_BEEF,
            tracked: Rect {
                left: 0x10,
                top: 0x20,
                right: 0x110,
                bottom: 0x220
            },
            top_level: Rect {
                left: -5,
                top: -6,
                right: 0x400,
                bottom: 0x300
            },
            region: Region {
                bound: Rect {
                    left: 0,
                    top: 0,
                    right: 0x110,
                    bottom: 0x220
                },
                rects: vec![
                    Rect {
                        left: 1,
                        top: 2,
                        right: 3,
                        bottom: 4
                    },
                    Rect {
                        left: 5,
                        top: 6,
                        right: 7,
                        bottom: 8
                    }
                ],
            },
        })
    );
    assert_eq!(p.encode().unwrap(), pdu);
    // GEOMETRY_CLEAR: only cbGeometryData (72), Version and MappingId are valid.
    let mut clear = hex("48 00 00 00 01 00 00 00 99 88 77 66 55 44 33 22 02 00 00 00");
    clear.resize(73, 0);
    assert_eq!(
        Pdu::decode(&clear).unwrap(),
        Pdu::Clear {
            mapping_id: 0x2233_4455_6677_8899
        }
    );
    assert_eq!(Pdu::decode(&clear).unwrap().encode().unwrap(), clear);
}

// =============================================================================================
// MS-RDPEDC
// =============================================================================================

#[test]
fn rdpedc_order_constants_and_layouts_2_2() {
    use rdpkit::rdpedc::*;
    // MS-RDPEGDI 2.2.2.2.1.3.1.1: class 2 in bits 0 and 1, orderType 0x0C in bits 2 to 7.
    assert_eq!(HEADER, 0x32);
    assert_eq!(OP_TOGGLE, 0x01);
    assert_eq!(OP_LSURFACE, 0x02);
    assert_eq!(OP_SURFOBJ, 0x03);
    assert_eq!(OP_ASSOC, 0x04);
    assert_eq!(OP_COMPREF_PENDING, 0x05);
    assert_eq!(OP_SWITCH_SURFOBJ, 0x06);
    assert_eq!(OP_FLUSH_COMPOSEONCE, 0x07);
    assert_eq!(HLSURF_COMPOSEONCE, 0x01);
    assert_eq!(HLSURF_REDIRECTION, 0x04);
    assert_eq!(CACHE_ID_DESTROY, 0x8000_0000);
    assert_eq!(
        [
            EventType::COMPOSITION_OFF.0,
            EventType::RESERVED_00.0,
            EventType::RESERVED_01.0,
            EventType::COMPOSITION_ON.0,
            EventType::DWM_DESK_ENTER.0,
            EventType::DWM_DESK_LEAVE.0
        ],
        [0, 1, 2, 3, 4, 5]
    );
    let rt = |octets: &str| -> Order {
        let b = hex(octets);
        let (o, n) = Order::decode(&b).unwrap();
        assert_eq!(n, b.len());
        assert_eq!(o.encode().unwrap(), b);
        o
    };
    // 2.2.1.1: size 1, eventType.
    assert_eq!(
        rt("32 01 01 00 05"),
        Order::Toggle(EventType::DWM_DESK_LEAVE)
    );
    // 2.2.2.1: size 0x22; fCreate, flags, hLsurface, width, height, hwnd, luid.
    assert_eq!(
        rt("32 02 22 00 01 05 88 77 66 55 44 33 22 11 \
            00 00 00 00 00 00 00 00 \
            ef be ad de 00 00 00 01 \
            00 00 00 00 00 00 00 00"),
        Order::LogicalSurface(LogicalSurface {
            create: true,
            flags: 5,
            h_lsurface: 0x1122_3344_5566_7788,
            width: 0,
            height: 0,
            hwnd: 0x0100_0000_DEAD_BEEF,
            luid: 0,
        })
    );
    // 2.2.2.2: size 0x16; cacheId (high bit set means destroy), surfaceBpp, flags, hSurf, cx, cy.
    assert_eq!(
        rt("32 03 16 00 09 00 00 80 20 00 \
            01 02 03 04 05 06 07 08 \
            40 06 00 00 b0 04 00 00"),
        Order::Surface(SurfaceObject {
            cache_id: 9,
            destroy: true,
            bpp: 32,
            flags: 0,
            h_surf: 0x0807_0605_0403_0201,
            cx: 1600,
            cy: 1200,
        })
    );
    // 2.2.2.3: size 0x11; fAssociate, hLSurface, hSurf.
    assert_eq!(
        rt("32 04 11 00 00 \
            11 11 11 11 11 11 11 11 22 22 22 22 22 22 22 22"),
        Order::Associate {
            associate: false,
            h_lsurface: 0x1111_1111_1111_1111,
            h_surf: 0x2222_2222_2222_2222,
        }
    );
    // 2.2.2.4: size 8; 2.2.3.1: size 4; 2.2.3.2: size 0x0c; cacheId then hLSurface.
    assert_eq!(
        rt("32 05 08 00 01 02 03 04 05 06 07 08"),
        Order::CompositorReferencePending {
            h_lsurface: 0x0807_0605_0403_0201
        }
    );
    assert_eq!(
        rt("32 06 04 00 2a 00 00 00"),
        Order::SwitchSurface { cache_id: 0x2a }
    );
    assert_eq!(
        rt("32 07 0c 00 2a 00 00 00 01 02 03 04 05 06 07 08"),
        Order::FlushComposeOnce {
            cache_id: 0x2a,
            h_lsurface: 0x0807_0605_0403_0201
        }
    );
}

// =============================================================================================
// MS-RDPEAI
// =============================================================================================

#[test]
fn rdpeai_constants_and_layouts_2_2() {
    use rdpkit::rdpeai::{self, Formats, Open, Pdu, Samples, WaveFormatExtensible};
    assert_eq!(rdpeai::CHANNEL_NAME, b"AUDIO_INPUT");
    assert_eq!(rdpeai::message_id::VERSION, 0x01);
    assert_eq!(rdpeai::message_id::FORMATS, 0x02);
    assert_eq!(rdpeai::message_id::OPEN, 0x03);
    assert_eq!(rdpeai::message_id::OPEN_REPLY, 0x04);
    assert_eq!(rdpeai::message_id::DATA_INCOMING, 0x05);
    assert_eq!(rdpeai::message_id::DATA, 0x06);
    assert_eq!(rdpeai::message_id::FORMAT_CHANGE, 0x07);
    assert_eq!(rdpeai::WAVE_FORMAT_EXTENSIBLE, 0xFFFE);
    assert_eq!(rdpeai::WAVEFORMAT_EXTENSIBLE_CB_SIZE, 22);
    // 2.2.2.3.1: {00000001-0000-0010-8000-00aa00389b71} in wire order.
    assert_eq!(
        rdpeai::KSDATAFORMAT_SUBTYPE_PCM,
        [
            1, 0, 0, 0, 0, 0, 0x10, 0, 0x80, 0, 0, 0xaa, 0, 0x38, 0x9b, 0x71
        ]
    );
    // The 18 speaker position bits.
    assert_eq!(rdpeai::CHANNEL_MASK_ALL, 0x0003_FFFF);
    let rt = |octets: &str| -> Pdu {
        let b = hex(octets);
        let p = Pdu::decode(&b).unwrap();
        assert_eq!(p.encode().unwrap(), b);
        p
    };
    assert_eq!(rt("01 02 00 00 00"), Pdu::Version(2));
    // 2.2.2.2: NumFormats, cbSizeFormatsPacket (the PDU less ExtraData, 1 + 4 + 4 + 36), the
    // AUDIO_FORMAT array, ExtraData.
    let Pdu::Formats(f) = rt("02 02 00 00 00 2d 00 00 00 \
         01 00 02 00 44 ac 00 00 10 b1 02 00 04 00 10 00 00 00 \
         06 00 01 00 40 1f 00 00 40 1f 00 00 01 00 08 00 00 00 \
         ee ef")
    else {
        panic!("not formats");
    };
    assert_eq!(f.cb_size_formats_packet, 45);
    assert_eq!(f.formats.len(), 2);
    assert_eq!(f.formats[0].samples_per_sec, 44100);
    assert_eq!(f.formats[0].avg_bytes_per_sec, 176_400);
    assert_eq!(f.formats[1].format_tag, 6);
    assert_eq!(f.extra_data, [0xee, 0xef]);
    let client = Formats::for_client(f.formats.clone()).unwrap();
    assert_eq!(client.cb_size_formats_packet, 45);
    // 2.2.2.3: FramesPerPacket, initialFormat, then the AUDIO_FORMAT fields of the capture format.
    let Pdu::Open(Open {
        frames_per_packet,
        initial_format,
        capture_format,
    }) = rt("03 40 01 00 00 01 00 00 00 \
         01 00 01 00 80 3e 00 00 00 7d 00 00 02 00 10 00 00 00")
    else {
        panic!("not open");
    };
    assert_eq!((frames_per_packet, initial_format), (320, 1));
    assert_eq!(capture_format.samples_per_sec, 16000);
    // WAVE_FORMAT_EXTENSIBLE: cbSize 22 and the WAVEFORMAT_EXTENSIBLE of 2.2.2.3.1.
    let Pdu::Open(o) = rt("03 80 02 00 00 00 00 00 00 \
         fe ff 02 00 44 ac 00 00 10 b1 02 00 04 00 10 00 16 00 \
         10 00 03 00 00 00 01 00 00 00 00 00 10 00 80 00 00 aa 00 38 9b 71")
    else {
        panic!("not open");
    };
    assert_eq!(
        o.extensible().unwrap(),
        Some(WaveFormatExtensible {
            valid_bits_or_samples_per_block: 16,
            channel_mask: 3,
            sub_format: rdpeai::KSDATAFORMAT_SUBTYPE_PCM,
        })
    );
    // 2.2.2.4 (an HRESULT), 2.2.3.1, 2.2.3.2, 2.2.4.1.
    assert_eq!(rt("04 05 40 00 80"), Pdu::OpenReply(0x8000_4005));
    assert_eq!(rt("05"), Pdu::DataIncoming);
    assert_eq!(
        rt("06 a1 a2 a3"),
        Pdu::Data(Samples(vec![0xa1, 0xa2, 0xa3]))
    );
    assert_eq!(rt("07 02 00 00 00"), Pdu::FormatChange(2));
}

// =============================================================================================
// MS-RDPEPC
// =============================================================================================

#[test]
fn rdpepc_printer_announce_and_cache_layouts_2_2_2() {
    use rdpkit::rdpdr::{DeviceAnnounce, Pdu, PrnCacheData, PrnUsingXps};
    use rdpkit::rdpepc::{PrinterAnnounce, flags};
    // 2.2.2.1 flags.
    assert_eq!(flags::ASCII, 0x01);
    assert_eq!(flags::DEFAULTPRINTER, 0x02);
    assert_eq!(flags::NETWORKPRINTER, 0x04);
    assert_eq!(flags::TSPRINTER, 0x08);
    assert_eq!(flags::XPSFORMAT, 0x10);
    // DEVICE_ANNOUNCE (RDPDR_DTYP_PRINT) then Flags, CodePage, PnPNameLen, DriverNameLen,
    // PrintNameLen, CachedFieldsLen, PnPName, DriverName (ASCII here), PrinterName, config.
    let list = hex("72 44 41 44 01 00 00 00 \
         04 00 00 00 03 00 00 00 50 52 4e 32 00 00 00 00 25 00 00 00 \
         03 00 00 00 00 00 00 00 00 00 00 00 03 00 00 00 08 00 00 00 02 00 00 00 \
         48 50 00 \
         4c 00 61 00 62 00 00 00 \
         c1 c2");
    let Pdu::DeviceListAnnounce(devs) = Pdu::decode(&list).unwrap() else {
        panic!("not a device list");
    };
    assert_eq!(
        Pdu::DeviceListAnnounce(devs.clone()).encode().unwrap(),
        list
    );
    let p = PrinterAnnounce::from_device_announce(&devs[0]).unwrap();
    assert_eq!(p.device_id, 3);
    assert_eq!(&p.preferred_dos_name, b"PRN2\0\0\0\0");
    assert_eq!(p.flags, flags::ASCII | flags::DEFAULTPRINTER);
    assert_eq!(p.driver_name, "HP");
    assert_eq!(p.printer_name, "Lab");
    assert_eq!(p.pnp_name, "");
    assert_eq!(p.cached_config, [0xc1, 0xc2]);
    let back: DeviceAnnounce = p.to_device_announce().unwrap();
    assert_eq!(back, devs[0]);
    // 2.2.2.2: component RDPDR_CTYP_PRN 0x5052, PacketId PAKID_PRN_USING_XPS 0x5543.
    let xps = hex("52 50 43 55 07 00 00 00 55 00 00 00");
    assert_eq!(
        Pdu::decode(&xps).unwrap(),
        Pdu::PrnUsingXps(PrnUsingXps {
            printer_id: 7,
            flags: 0x55
        })
    );
    assert_eq!(Pdu::decode(&xps).unwrap().encode().unwrap(), xps);
    // 2.2.2.3 to 2.2.2.6: PAKID_PRN_CACHE_DATA 0x5043, EventId 1 to 4.
    let rt = |octets: &str| -> PrnCacheData {
        let b = hex(octets);
        let Pdu::PrnCacheData(c) = Pdu::decode(&b).unwrap() else {
            panic!("not cache data");
        };
        assert_eq!(Pdu::PrnCacheData(c.clone()).encode().unwrap(), b);
        c
    };
    assert_eq!(
        rt("52 50 43 50 01 00 00 00 50 52 4e 39 00 00 00 00 \
            04 00 00 00 04 00 00 00 04 00 00 00 01 00 00 00 \
            50 00 00 00 44 00 00 00 51 00 00 00 99"),
        PrnCacheData::Add {
            port_dos_name: *b"PRN9\0\0\0\0",
            pnp_name: vec![0x50, 0, 0, 0],
            driver_name: vec![0x44, 0, 0, 0],
            printer_name: vec![0x51, 0, 0, 0],
            config_data: vec![0x99],
        }
    );
    assert_eq!(
        rt("52 50 43 50 02 00 00 00 04 00 00 00 02 00 00 00 51 00 00 00 aa bb"),
        PrnCacheData::Update {
            printer_name: vec![0x51, 0, 0, 0],
            config_data: vec![0xaa, 0xbb]
        }
    );
    assert_eq!(
        rt("52 50 43 50 03 00 00 00 04 00 00 00 51 00 00 00"),
        PrnCacheData::Delete {
            printer_name: vec![0x51, 0, 0, 0]
        }
    );
    assert_eq!(
        rt("52 50 43 50 04 00 00 00 04 00 00 00 06 00 00 00 \
            51 00 00 00 52 00 53 00 00 00"),
        PrnCacheData::Rename {
            old_name: vec![0x51, 0, 0, 0],
            new_name: vec![0x52, 0, 0x53, 0, 0, 0]
        }
    );
}

// =============================================================================================
// MS-RDPESP
// =============================================================================================

#[test]
fn rdpesp_ioctl_values_match_2_2_2_6() {
    use rdpkit::rdpesp::{ioctl, ioctl_info};
    macro_rules! table {
        ($($name:ident = $value:expr),* $(,)?) => {
            $(
                assert_eq!(ioctl::$name, $value, stringify!($name));
                assert_eq!(
                    ioctl_info($value).map(|i| i.name),
                    Some(stringify!($name)),
                    stringify!($name)
                );
            )*
        };
    }
    table! {
        IOCTL_SERIAL_SET_BAUD_RATE = 0x001B_0004,
        IOCTL_SERIAL_GET_BAUD_RATE = 0x001B_0050,
        IOCTL_SERIAL_SET_LINE_CONTROL = 0x001B_000C,
        IOCTL_SERIAL_GET_LINE_CONTROL = 0x001B_0054,
        IOCTL_SERIAL_SET_TIMEOUTS = 0x001B_001C,
        IOCTL_SERIAL_GET_TIMEOUTS = 0x001B_0020,
        IOCTL_SERIAL_SET_CHARS = 0x001B_005C, // swapped against the table, as a Windows Server 2025 sends them
        IOCTL_SERIAL_GET_CHARS = 0x001B_0058,
        IOCTL_SERIAL_SET_DTR = 0x001B_0024,
        IOCTL_SERIAL_CLR_DTR = 0x001B_0028,
        IOCTL_SERIAL_RESET_DEVICE = 0x001B_002C,
        IOCTL_SERIAL_SET_RTS = 0x001B_0030,
        IOCTL_SERIAL_CLR_RTS = 0x001B_0034,
        IOCTL_SERIAL_SET_XOFF = 0x001B_0038,
        IOCTL_SERIAL_SET_XON = 0x001B_003C,
        IOCTL_SERIAL_SET_BREAK_ON = 0x001B_0010,
        IOCTL_SERIAL_SET_BREAK_OFF = 0x001B_0014,
        IOCTL_SERIAL_SET_QUEUE_SIZE = 0x001B_0008,
        IOCTL_SERIAL_GET_WAIT_MASK = 0x001B_0040,
        IOCTL_SERIAL_SET_WAIT_MASK = 0x001B_0044,
        IOCTL_SERIAL_WAIT_ON_MASK = 0x001B_0048,
        IOCTL_SERIAL_IMMEDIATE_CHAR = 0x001B_0018,
        IOCTL_SERIAL_PURGE = 0x001B_004C,
        IOCTL_SERIAL_GET_HANDFLOW = 0x001B_0060,
        IOCTL_SERIAL_SET_HANDFLOW = 0x001B_0064,
        IOCTL_SERIAL_GET_MODEMSTATUS = 0x001B_0068,
        IOCTL_SERIAL_GET_DTRRTS = 0x001B_0078,
        IOCTL_SERIAL_GET_COMMSTATUS = 0x001B_006C,
        IOCTL_SERIAL_GET_PROPERTIES = 0x001B_0074,
        IOCTL_SERIAL_XOFF_COUNTER = 0x001B_0070,
        IOCTL_SERIAL_LSRMST_INSERT = 0x001B_007C,
        IOCTL_SERIAL_CONFIG_SIZE = 0x001B_0080,
        IOCTL_SERIAL_GET_STATS = 0x001B_008C,
        IOCTL_SERIAL_CLEAR_STATS = 0x001B_0090,
        IOCTL_SERIAL_GET_MODEM_CONTROL = 0x001B_0094,
        IOCTL_SERIAL_SET_MODEM_CONTROL = 0x001B_0098,
        IOCTL_SERIAL_SET_FIFO_CONTROL = 0x001B_009C,
        IOCTL_PAR_QUERY_INFORMATION = 0x0016_0004,
        IOCTL_PAR_SET_INFORMATION = 0x0016_0008,
        IOCTL_PAR_QUERY_DEVICE_ID = 0x0016_000C,
        IOCTL_PAR_QUERY_DEVICE_ID_SIZE = 0x0016_0010,
        IOCTL_IEEE1284_GET_MODE = 0x0016_0014,
        IOCTL_IEEE1284_NEGOTIATE = 0x0016_0018,
        IOCTL_PAR_SET_WRITE_ADDRESS = 0x0016_001C,
        IOCTL_PAR_SET_READ_ADDRESS = 0x0016_0020,
        IOCTL_PAR_GET_DEVICE_CAPS = 0x0016_0024,
        IOCTL_PAR_GET_DEFAULT_MODES = 0x0016_0028,
        IOCTL_PAR_QUERY_RAW_DEVICE_ID = 0x0016_0030,
        IOCTL_PAR_IS_PORT_FREE = 0x0016_0054,
    }
    assert_eq!(rdpkit::rdpesp::IOCTLS.len(), 49);
}

#[test]
fn rdpesp_port_announce_layout_2_2_2_1() {
    use rdpkit::rdpdr::Pdu;
    use rdpkit::rdpesp::{PortKind, decode_port_announce, port_announce};
    // DeviceType serial 1 / parallel 2, DeviceId, PreferredDosName, DeviceDataLength 0.
    let list = hex("72 44 41 44 02 00 00 00 \
         01 00 00 00 09 00 00 00 43 4f 4d 33 00 00 00 00 00 00 00 00 \
         02 00 00 00 0a 00 00 00 4c 50 54 32 00 00 00 00 00 00 00 00");
    let Pdu::DeviceListAnnounce(devs) = Pdu::decode(&list).unwrap() else {
        panic!("not a device list");
    };
    assert_eq!(
        decode_port_announce(&devs[0]).unwrap(),
        (PortKind::Serial, 9, "COM3".into())
    );
    assert_eq!(
        decode_port_announce(&devs[1]).unwrap(),
        (PortKind::Parallel, 10, "LPT2".into())
    );
    assert_eq!(port_announce(PortKind::Serial, 9, "COM3").unwrap(), devs[0]);
    assert_eq!(
        port_announce(PortKind::Parallel, 10, "LPT2").unwrap(),
        devs[1]
    );
}

// =============================================================================================
// MS-RDPECAM
// =============================================================================================

#[test]
fn camera_constants_match_2_2() {
    use rdpkit::camera::*;
    assert_eq!(ENUMERATOR_CHANNEL_NAME, b"RDCamera_Device_Enumerator");
    // 2.2.1 MessageId.
    assert_eq!(message_id::SUCCESS_RESPONSE, 0x01);
    assert_eq!(message_id::ERROR_RESPONSE, 0x02);
    assert_eq!(message_id::SELECT_VERSION_REQUEST, 0x03);
    assert_eq!(message_id::SELECT_VERSION_RESPONSE, 0x04);
    assert_eq!(message_id::DEVICE_ADDED, 0x05);
    assert_eq!(message_id::DEVICE_REMOVED, 0x06);
    assert_eq!(message_id::ACTIVATE_DEVICE, 0x07);
    assert_eq!(message_id::DEACTIVATE_DEVICE, 0x08);
    assert_eq!(message_id::STREAM_LIST_REQUEST, 0x09);
    assert_eq!(message_id::STREAM_LIST_RESPONSE, 0x0A);
    assert_eq!(message_id::MEDIA_TYPE_LIST_REQUEST, 0x0B);
    assert_eq!(message_id::MEDIA_TYPE_LIST_RESPONSE, 0x0C);
    assert_eq!(message_id::CURRENT_MEDIA_TYPE_REQUEST, 0x0D);
    assert_eq!(message_id::CURRENT_MEDIA_TYPE_RESPONSE, 0x0E);
    assert_eq!(message_id::START_STREAMS, 0x0F);
    assert_eq!(message_id::STOP_STREAMS, 0x10);
    assert_eq!(message_id::SAMPLE_REQUEST, 0x11);
    assert_eq!(message_id::SAMPLE_RESPONSE, 0x12);
    assert_eq!(message_id::SAMPLE_ERROR_RESPONSE, 0x13);
    assert_eq!(message_id::PROPERTY_LIST_REQUEST, 0x14);
    assert_eq!(message_id::PROPERTY_LIST_RESPONSE, 0x15);
    assert_eq!(message_id::PROPERTY_VALUE_REQUEST, 0x16);
    assert_eq!(message_id::PROPERTY_VALUE_RESPONSE, 0x17);
    assert_eq!(message_id::SET_PROPERTY_VALUE, 0x18);
    // 2.2.3.2 ErrorCode.
    assert_eq!(ErrorCode::UNEXPECTED_ERROR.0, 1);
    assert_eq!(ErrorCode::INVALID_MESSAGE.0, 2);
    assert_eq!(ErrorCode::NOT_INITIALIZED.0, 3);
    assert_eq!(ErrorCode::INVALID_REQUEST.0, 4);
    assert_eq!(ErrorCode::INVALID_STREAM_NUMBER.0, 5);
    assert_eq!(ErrorCode::INVALID_MEDIA_TYPE.0, 6);
    assert_eq!(ErrorCode::OUT_OF_MEMORY.0, 7);
    assert_eq!(ErrorCode::ITEM_NOT_FOUND.0, 8);
    assert_eq!(ErrorCode::SET_NOT_FOUND.0, 9);
    assert_eq!(ErrorCode::OPERATION_NOT_SUPPORTED.0, 10);
    // 2.2.3.6.1, 2.2.3.8.1, 2.2.3.17.1, 2.2.3.19.1.
    assert_eq!(FRAME_SOURCE_COLOR, 0x0001);
    assert_eq!(FRAME_SOURCE_INFRARED, 0x0002);
    assert_eq!(FRAME_SOURCE_CUSTOM, 0x0008);
    assert_eq!(STREAM_CATEGORY_CAPTURE, 0x01);
    assert_eq!(
        [
            Format::H264.0,
            Format::MJPG.0,
            Format::YUY2.0,
            Format::NV12.0,
            Format::I420.0,
            Format::RGB24.0,
            Format::RGB32.0
        ],
        [1, 2, 3, 4, 5, 6, 7]
    );
    assert_eq!(MEDIA_FLAG_DECODING_REQUIRED, 0x01);
    assert_eq!(MEDIA_FLAG_BOTTOM_UP_IMAGE, 0x02);
    assert_eq!(MEDIA_TYPE_SIZE, 26);
    assert_eq!(PROPERTY_SET_CAMERA_CONTROL, 0x01);
    assert_eq!(PROPERTY_SET_VIDEO_PROC_AMP, 0x02);
    assert_eq!(PROPERTY_CAP_MANUAL, 0x01);
    assert_eq!(PROPERTY_CAP_AUTO, 0x02);
    assert_eq!(PROPERTY_MODE_MANUAL, 0x01);
    assert_eq!(PROPERTY_MODE_AUTO, 0x02);
}

#[test]
fn camera_message_layouts_2_2() {
    use rdpkit::camera::{
        ErrorCode, MediaType, Message, Pdu, PropertyDescription, PropertyValue, StartStreamInfo,
        StreamDescription,
    };
    let rt = |octets: &str| -> Message {
        let b = hex(octets);
        let m = Message::decode(&b).unwrap();
        assert_eq!(m.encode().unwrap(), b);
        m
    };
    let pdu = |octets: &str| -> Pdu {
        let m = rt(octets);
        assert_eq!(m.version, 2);
        m.pdu
    };
    // The 26-octet MEDIA_TYPE_DESCRIPTION: Format, Width, Height, FrameRate (num, den), PixelAspectRatio
    // (num, den), Flags. YUY2 640x480 30/1, 1/1, BottomUpImage.
    let mt_hex = "03 80 02 00 00 e0 01 00 00 1e 00 00 00 01 00 00 00 01 00 00 00 01 00 00 00 02";
    let mt = MediaType {
        format: rdpkit::camera::Format::YUY2,
        width: 640,
        height: 480,
        frame_rate_numerator: 30,
        frame_rate_denominator: 1,
        pixel_aspect_ratio_numerator: 1,
        pixel_aspect_ratio_denominator: 1,
        flags: 2,
    };
    assert_eq!(pdu("02 03"), Pdu::SelectVersionRequest);
    assert_eq!(pdu("02 04"), Pdu::SelectVersionResponse);
    // 2.2.2.3: Unicode DeviceName then the ANSI VirtualChannelName, both null-terminated.
    assert_eq!(
        pdu("02 05 43 00 61 00 6d 00 00 00 63 61 6d 30 00"),
        Pdu::DeviceAdded {
            device_name: "Cam".into(),
            channel_name: "cam0".into()
        }
    );
    assert_eq!(
        pdu("02 06 63 61 6d 30 00"),
        Pdu::DeviceRemoved {
            channel_name: "cam0".into()
        }
    );
    assert_eq!(pdu("02 01"), Pdu::Success);
    assert_eq!(
        pdu("02 02 05 00 00 00"),
        Pdu::ErrorResponse {
            code: ErrorCode::INVALID_STREAM_NUMBER
        }
    );
    assert_eq!(pdu("02 07"), Pdu::ActivateDevice);
    assert_eq!(pdu("02 08"), Pdu::DeactivateDevice);
    assert_eq!(pdu("02 09"), Pdu::StreamListRequest);
    // 2.2.3.6.1: FrameSourceTypes (16 bits), StreamCategory, Selected, CanBeShared.
    assert_eq!(
        pdu("02 0a 01 00 01 01 01 02 00 01 00 00"),
        Pdu::StreamListResponse(vec![
            StreamDescription {
                frame_source_types: 1,
                stream_category: 1,
                selected: true,
                can_be_shared: true
            },
            StreamDescription {
                frame_source_types: 2,
                stream_category: 1,
                selected: false,
                can_be_shared: false
            },
        ])
    );
    assert_eq!(
        pdu("02 0b 03"),
        Pdu::MediaTypeListRequest { stream_index: 3 }
    );
    assert_eq!(
        pdu(&format!("02 0c {mt_hex}")),
        Pdu::MediaTypeListResponse(vec![mt])
    );
    assert_eq!(
        pdu("02 0d 00"),
        Pdu::CurrentMediaTypeRequest { stream_index: 0 }
    );
    assert_eq!(
        pdu(&format!("02 0e {mt_hex}")),
        Pdu::CurrentMediaTypeResponse(mt)
    );
    // 2.2.3.11.1: StreamIndex then the 26-octet media type.
    assert_eq!(
        pdu(&format!("02 0f 01 {mt_hex}")),
        Pdu::StartStreams(vec![StartStreamInfo {
            stream_index: 1,
            media_type: mt
        }])
    );
    assert_eq!(pdu("02 10"), Pdu::StopStreams);
    assert_eq!(pdu("02 11 01"), Pdu::SampleRequest { stream_index: 1 });
    assert_eq!(
        pdu("02 12 01 d1 d2"),
        Pdu::SampleResponse {
            stream_index: 1,
            sample: vec![0xd1, 0xd2]
        }
    );
    // 2.2.3.15: StreamIndex then a 32-bit ErrorCode.
    assert_eq!(
        pdu("02 13 01 06 00 00 00"),
        Pdu::SampleError {
            stream_index: 1,
            code: ErrorCode::INVALID_MEDIA_TYPE
        }
    );
    // 2.2.3.17.1: PropertySet, PropertyId, Capabilities, then four signed 32-bit values.
    assert_eq!(pdu("02 14"), Pdu::PropertyListRequest);
    assert_eq!(
        pdu("02 15 01 06 03 64 00 00 00 f4 01 00 00 0a 00 00 00 64 00 00 00"),
        Pdu::PropertyListResponse(vec![PropertyDescription {
            property_set: 1,
            property_id: 6,
            capabilities: 3,
            min_value: 100,
            max_value: 500,
            step: 10,
            default_value: 100
        }])
    );
    assert_eq!(
        pdu("02 16 02 05"),
        Pdu::PropertyValueRequest {
            property_set: 2,
            property_id: 5
        }
    );
    // 2.2.3.19.1: Mode then a signed 32-bit Value; 2.2.3.20 prefixes PropertySet and PropertyId.
    assert_eq!(
        pdu("02 17 01 fb ff ff ff"),
        Pdu::PropertyValueResponse(PropertyValue { mode: 1, value: -5 })
    );
    assert_eq!(
        pdu("02 18 02 02 02 00 00 00 00"),
        Pdu::SetPropertyValue {
            property_set: 2,
            property_id: 2,
            value: PropertyValue { mode: 2, value: 0 }
        }
    );
}

// =============================================================================================
// MS-RDPEUDP
// =============================================================================================

#[test]
fn udp_constants_match_2_2_2() {
    use rdpkit::udp::*;
    assert_eq!(FLAG_SYN, 0x0001);
    assert_eq!(FLAG_FIN, 0x0002);
    assert_eq!(FLAG_ACK, 0x0004);
    assert_eq!(FLAG_DATA, 0x0008);
    assert_eq!(FLAG_FEC, 0x0010);
    assert_eq!(FLAG_CN, 0x0020);
    assert_eq!(FLAG_CWR, 0x0040);
    assert_eq!(FLAG_SACK_OPTION, 0x0080);
    assert_eq!(FLAG_ACK_OF_ACKS, 0x0100);
    assert_eq!(FLAG_SYNLOSSY, 0x0200);
    assert_eq!(FLAG_ACKDELAYED, 0x0400);
    assert_eq!(FLAG_CORRELATION_ID, 0x0800);
    assert_eq!(FLAG_SYNEX, 0x1000);
    assert_eq!(SYNEX_VERSION_INFO_VALID, 0x0001);
    assert_eq!(PROTOCOL_VERSION_1, 0x0001);
    assert_eq!(PROTOCOL_VERSION_2, 0x0002);
    assert_eq!(PROTOCOL_VERSION_3, 0x0101);
    assert_eq!((MTU_MIN, MTU_MAX), (1132, 1232));
    assert_eq!(MAX_ACK_VECTOR_BYTES, 2048);
}

#[test]
fn udp_datagram_layouts_2_2_2_network_byte_order() {
    use rdpkit::udp::{
        self, Datagram, Header, Payload, SynData, SynEx, VectorState, decode_ack_vector,
        encode_ack_vector,
    };
    // SYN with SYNLOSSY, CORRELATION_ID and SYNEX (0x1a01): RDPUDP_FEC_HEADER (big-endian),
    // RDPUDP_SYNDATA_PAYLOAD, the correlation id and 16 reserved octets, RDPUDP_SYNDATAEX_PAYLOAD
    // (uSynExFlags, uUdpVer 0x0101, cookieHash).
    let mut syn = hex("ff ff ff ff 02 00 1a 01 \
         00 00 01 00 04 b0 04 7e \
         a1 02 03 04 05 06 07 08 09 0a 0b 0c 0e 0f 10 11 \
         00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 00 \
         00 01 01 01");
    syn.extend(0xC0u8..=0xDF);
    let d = Datagram::decode(&syn).unwrap();
    assert_eq!(
        d,
        Datagram {
            header: Header {
                sn_source_ack: 0xFFFF_FFFF,
                receive_window: 0x0200,
                flags: 0x1A01
            },
            syn: Some(SynData {
                initial_sequence_number: 0x100,
                up_stream_mtu: 1200,
                down_stream_mtu: 1150
            }),
            ack_vector: None,
            ack_of_acks: None,
            correlation_id: Some([
                0xa1, 2, 3, 4, 5, 6, 7, 8, 9, 0x0a, 0x0b, 0x0c, 0x0e, 0x0f, 0x10, 0x11
            ]),
            synex: Some(SynEx {
                version: Some(0x0101),
                cookie_hash: Some(core::array::from_fn(|i| 0xC0 + u8::try_from(i).unwrap())),
            }),
            payload: Payload::None,
        }
    );
    assert_eq!(d.encode().unwrap(), syn);
    // Data datagram (DATA | ACK = 0x000c): the ACK vector header (uAckVectorSize 3, three
    // elements, padding to a DWORD), then RDPUDP_SOURCE_PAYLOAD_HEADER and the payload.
    let data = hex("00 00 00 07 01 00 00 0c \
         00 03 02 c1 03 00 00 00 \
         00 00 00 11 00 00 00 11 aa bb");
    let d = Datagram::decode(&data).unwrap();
    assert_eq!(d.header.sn_source_ack, 7);
    assert_eq!(d.header.receive_window, 256);
    assert_eq!(d.ack_vector.as_deref(), Some(&[0x02, 0xc1, 0x03][..]));
    assert_eq!(
        d.payload,
        Payload::Source {
            sn_coded: 0x11,
            sn_source_start: 0x11,
            data: vec![0xaa, 0xbb]
        }
    );
    assert_eq!(d.encode().unwrap(), data);
    // Elements: the two high bits are the state (0 received, 3 not yet received), the low six
    // bits the length less one (live reading, `docs/notes/live-udp.md`).
    assert_eq!(
        decode_ack_vector(&[0x02, 0xc1, 0x03]).unwrap(),
        vec![
            (VectorState::Received, 3),
            (VectorState::NotYetReceived, 2),
            (VectorState::Received, 4)
        ]
    );
    assert_eq!(
        encode_ack_vector(&[
            (VectorState::Received, 3),
            (VectorState::NotYetReceived, 2),
            (VectorState::Received, 4)
        ]),
        [0x02, 0xc1, 0x03]
    );
    // FEC (DATA | FEC = 0x0018): RDPUDP_FEC_PAYLOAD_HEADER with snCoded, snSourceStart, uRange,
    // uFecIndex and two octets of padding.
    let fec = hex("00 00 00 08 01 00 00 18 \
         00 00 00 20 00 00 00 1e 02 05 00 00 11 22 33");
    let d = Datagram::decode(&fec).unwrap();
    assert_eq!(
        d.payload,
        Payload::Fec {
            sn_coded: 0x20,
            sn_source_start: 0x1e,
            range: 2,
            fec_index: 5,
            data: vec![0x11, 0x22, 0x33]
        }
    );
    assert_eq!(d.encode().unwrap(), fec);
    // ACK | ACK_OF_ACKS (0x0104): the ACK vector header, then RDPUDP_ACK_OF_ACKVECTOR_HEADER.
    let aoa = hex("00 00 00 09 01 00 01 04 00 01 03 00 00 00 00 30");
    let d = Datagram::decode(&aoa).unwrap();
    assert_eq!(d.ack_vector.as_deref(), Some(&[0x03][..]));
    assert_eq!(d.ack_of_acks, Some(0x30));
    assert_eq!(d.encode().unwrap(), aoa);
    // The correlation identifier must not start with 0x00 or 0xF4 and must not hold 0x0D.
    let mut id = [0x41u8; 16];
    assert!(udp::correlation_id_is_valid(&id));
    id[0] = 0xF4;
    assert!(!udp::correlation_id_is_valid(&id));
    id[0] = 0x41;
    id[9] = 0x0D;
    assert!(!udp::correlation_id_is_valid(&id));
}

// =============================================================================================
// MS-RDPEUDP2
// =============================================================================================

#[test]
fn udp2_constants_and_layouts_2_2_1() {
    use rdpkit::udp2::{self, Ack, AckVec, DataPayload, DelayAckInfo, Packet};
    assert_eq!(udp2::FLAG_ACK, 0x001);
    assert_eq!(udp2::FLAG_DATA, 0x004);
    assert_eq!(udp2::FLAG_ACKVEC, 0x008);
    assert_eq!(udp2::FLAG_AOA, 0x010);
    assert_eq!(udp2::FLAG_OVERHEADSIZE, 0x040);
    assert_eq!(udp2::FLAG_DELAYACKINFO, 0x100);
    // Header: Flags in bits 0 to 11 (0x155) and LogWindowSize 9 in bits 12 to 15, little-endian;
    // then in the order of the 2.2.1 bitmap: ACK (SeqNum, receivedTS in 3 octets, sendAckTimeGap,
    // numDelayedAcks in the low nibble and delayAckTimeScale in the high, the additions),
    // OverheadSize, DelayAckInfo (MaxDelayedAcks, 16-bit timeout), AckOfAcks, DataHeader and
    // DataBody (ChannelSeqNum, data).
    let all = hex("55 91 \
         34 12 ef cd ab 05 32 11 22 \
         40 \
         08 64 00 \
         02 01 \
         07 08 \
         09 0a d1 d2 d3");
    let p = Packet::decode(&all).unwrap();
    assert_eq!(p.log_window_size, 9);
    assert_eq!(
        p.ack,
        Some(Ack {
            seq_num: 0x1234,
            received_ts: 0x00AB_CDEF,
            send_ack_time_gap: 5,
            delay_ack_time_scale: 3,
            delay_ack_time_additions: vec![0x11, 0x22],
        })
    );
    assert_eq!(p.overhead_size, Some(0x40));
    assert_eq!(
        p.delay_ack_info,
        Some(DelayAckInfo {
            max_delayed_acks: 8,
            delayed_ack_timeout_ms: 100
        })
    );
    assert_eq!(p.ack_of_acks, Some(0x0102));
    assert_eq!(
        p.data,
        Some(DataPayload {
            seq_num: 0x0807,
            channel_seq_num: 0x0a09,
            data: vec![0xd1, 0xd2, 0xd3]
        })
    );
    assert!(p.ack_vec.is_none());
    assert_eq!(p.flags(), 0x155);
    assert_eq!(p.encode().unwrap(), all);
    // ACKVEC (0x008) with LogWindowSize 4: BaseSeqNum, codedAckVecSize in the low 7 bits and
    // TimeStampPresent in the high bit, TimeStamp (3 octets), SendAckTimeGapInMs, then the
    // run-length bytes (0xc5 is five received, 0x83 is three not received).
    let vec = hex("08 40 00 01 82 01 02 03 0a c5 83");
    let p = Packet::decode(&vec).unwrap();
    assert_eq!(p.log_window_size, 4);
    assert_eq!(
        p.ack_vec,
        Some(AckVec {
            base_seq_num: 0x0100,
            timestamp: Some((0x0003_0201, 0x0a)),
            coded: vec![0xc5, 0x83],
        })
    );
    assert_eq!(
        udp2::decode_ack_vector_states(&[0xc5, 0x83]),
        [true, true, true, true, true, false, false, false]
    );
    assert_eq!(p.encode().unwrap(), vec);
}

// =============================================================================================
// MS-RDPESC (constants only; the NDR call and return bodies were not re-read, see the notes)
// =============================================================================================

#[test]
fn scard_ioctl_codes_match_3_1_4() {
    use rdpkit::scard::ioctl;
    macro_rules! table {
        ($($name:ident = $value:expr),* $(,)?) => {
            $( assert_eq!(ioctl::$name, $value, stringify!($name)); )*
        };
    }
    table! {
        SCARD_IOCTL_ESTABLISHCONTEXT = 0x0009_0014,
        SCARD_IOCTL_RELEASECONTEXT = 0x0009_0018,
        SCARD_IOCTL_ISVALIDCONTEXT = 0x0009_001C,
        SCARD_IOCTL_LISTREADERGROUPSA = 0x0009_0020,
        SCARD_IOCTL_LISTREADERGROUPSW = 0x0009_0024,
        SCARD_IOCTL_LISTREADERSA = 0x0009_0028,
        SCARD_IOCTL_LISTREADERSW = 0x0009_002C,
        SCARD_IOCTL_INTRODUCEREADERGROUPA = 0x0009_0050,
        SCARD_IOCTL_INTRODUCEREADERGROUPW = 0x0009_0054,
        SCARD_IOCTL_FORGETREADERGROUPA = 0x0009_0058,
        SCARD_IOCTL_FORGETREADERGROUPW = 0x0009_005C,
        SCARD_IOCTL_INTRODUCEREADERA = 0x0009_0060,
        SCARD_IOCTL_INTRODUCEREADERW = 0x0009_0064,
        SCARD_IOCTL_FORGETREADERA = 0x0009_0068,
        SCARD_IOCTL_FORGETREADERW = 0x0009_006C,
        SCARD_IOCTL_ADDREADERTOGROUPA = 0x0009_0070,
        SCARD_IOCTL_ADDREADERTOGROUPW = 0x0009_0074,
        SCARD_IOCTL_REMOVEREADERFROMGROUPA = 0x0009_0078,
        SCARD_IOCTL_REMOVEREADERFROMGROUPW = 0x0009_007C,
        SCARD_IOCTL_LOCATECARDSA = 0x0009_0098,
        SCARD_IOCTL_LOCATECARDSW = 0x0009_009C,
        SCARD_IOCTL_GETSTATUSCHANGEA = 0x0009_00A0,
        SCARD_IOCTL_GETSTATUSCHANGEW = 0x0009_00A4,
        SCARD_IOCTL_CANCEL = 0x0009_00A8,
        SCARD_IOCTL_CONNECTA = 0x0009_00AC,
        SCARD_IOCTL_CONNECTW = 0x0009_00B0,
        SCARD_IOCTL_RECONNECT = 0x0009_00B4,
        SCARD_IOCTL_DISCONNECT = 0x0009_00B8,
        SCARD_IOCTL_BEGINTRANSACTION = 0x0009_00BC,
        SCARD_IOCTL_ENDTRANSACTION = 0x0009_00C0,
        SCARD_IOCTL_STATE = 0x0009_00C4,
        SCARD_IOCTL_STATUSA = 0x0009_00C8,
        SCARD_IOCTL_STATUSW = 0x0009_00CC,
        SCARD_IOCTL_TRANSMIT = 0x0009_00D0,
        SCARD_IOCTL_CONTROL = 0x0009_00D4,
        SCARD_IOCTL_GETATTRIB = 0x0009_00D8,
        SCARD_IOCTL_SETATTRIB = 0x0009_00DC,
        SCARD_IOCTL_ACCESSSTARTEDEVENT = 0x0009_00E0,
        SCARD_IOCTL_RELEASETARTEDEVENT = 0x0009_00E4,
        SCARD_IOCTL_LOCATECARDSBYATRA = 0x0009_00E8,
        SCARD_IOCTL_LOCATECARDSBYATRW = 0x0009_00EC,
        SCARD_IOCTL_READCACHEA = 0x0009_00F0,
        SCARD_IOCTL_READCACHEW = 0x0009_00F4,
        SCARD_IOCTL_WRITECACHEA = 0x0009_00F8,
        SCARD_IOCTL_WRITECACHEW = 0x0009_00FC,
        SCARD_IOCTL_GETTRANSMITCOUNT = 0x0009_0100,
        SCARD_IOCTL_GETREADERICON = 0x0009_0104,
        SCARD_IOCTL_GETDEVICETYPEID = 0x0009_0108,
    }
    assert_eq!(ioctl::ALL.len(), 47);
}

#[test]
fn scard_return_codes_match_2_2_8() {
    use rdpkit::scard::ScardCode;
    macro_rules! table {
        ($($name:ident = $value:expr),* $(,)?) => {
            $(
                assert_eq!(ScardCode::$name.0, $value, stringify!($name));
                assert_eq!(
                    ScardCode($value).name(),
                    Some(concat!("SCARD_", stringify!($name)))
                );
            )*
        };
    }
    table! {
        S_SUCCESS = 0x0000_0000,
        F_INTERNAL_ERROR = 0x8010_0001,
        E_CANCELLED = 0x8010_0002,
        E_INVALID_HANDLE = 0x8010_0003,
        E_INVALID_PARAMETER = 0x8010_0004,
        E_INVALID_TARGET = 0x8010_0005,
        E_NO_MEMORY = 0x8010_0006,
        F_WAITED_TOO_LONG = 0x8010_0007,
        E_INSUFFICIENT_BUFFER = 0x8010_0008,
        E_UNKNOWN_READER = 0x8010_0009,
        E_TIMEOUT = 0x8010_000A,
        E_SHARING_VIOLATION = 0x8010_000B,
        E_NO_SMARTCARD = 0x8010_000C,
        E_UNKNOWN_CARD = 0x8010_000D,
        E_CANT_DISPOSE = 0x8010_000E,
        E_PROTO_MISMATCH = 0x8010_000F,
        E_NOT_READY = 0x8010_0010,
        E_INVALID_VALUE = 0x8010_0011,
        E_SYSTEM_CANCELLED = 0x8010_0012,
        F_COMM_ERROR = 0x8010_0013,
        F_UNKNOWN_ERROR = 0x8010_0014,
        E_INVALID_ATR = 0x8010_0015,
        E_NOT_TRANSACTED = 0x8010_0016,
        E_READER_UNAVAILABLE = 0x8010_0017,
        P_SHUTDOWN = 0x8010_0018,
        E_PCI_TOO_SMALL = 0x8010_0019,
        E_ICC_INSTALLATION = 0x8010_0020,
        E_ICC_CREATEORDER = 0x8010_0021,
        E_UNSUPPORTED_FEATURE = 0x8010_0022,
        E_DIR_NOT_FOUND = 0x8010_0023,
        E_FILE_NOT_FOUND = 0x8010_0024,
        E_NO_DIR = 0x8010_0025,
        E_READER_UNSUPPORTED = 0x8010_001A,
        E_DUPLICATE_READER = 0x8010_001B,
        E_CARD_UNSUPPORTED = 0x8010_001C,
        E_NO_SERVICE = 0x8010_001D,
        E_SERVICE_STOPPED = 0x8010_001E,
        E_UNEXPECTED = 0x8010_001F,
        E_NO_FILE = 0x8010_0026,
        E_NO_ACCESS = 0x8010_0027,
        E_WRITE_TOO_MANY = 0x8010_0028,
        E_BAD_SEEK = 0x8010_0029,
        E_INVALID_CHV = 0x8010_002A,
        E_UNKNOWN_RES_MSG = 0x8010_002B,
        E_NO_SUCH_CERTIFICATE = 0x8010_002C,
        E_CERTIFICATE_UNAVAILABLE = 0x8010_002D,
        E_NO_READERS_AVAILABLE = 0x8010_002E,
        E_COMM_DATA_LOST = 0x8010_002F,
        E_NO_KEY_CONTAINER = 0x8010_0030,
        E_SERVER_TOO_BUSY = 0x8010_0031,
        E_PIN_CACHE_EXPIRED = 0x8010_0032,
        E_NO_PIN_CACHE = 0x8010_0033,
        E_READ_ONLY_CARD = 0x8010_0034,
        W_UNSUPPORTED_CARD = 0x8010_0065,
        W_UNRESPONSIVE_CARD = 0x8010_0066,
        W_UNPOWERED_CARD = 0x8010_0067,
        W_RESET_CARD = 0x8010_0068,
        W_REMOVED_CARD = 0x8010_0069,
        W_SECURITY_VIOLATION = 0x8010_006A,
        W_WRONG_CHV = 0x8010_006B,
        W_CHV_BLOCKED = 0x8010_006C,
        W_EOF = 0x8010_006D,
        W_CANCELLED_BY_USER = 0x8010_006E,
        W_CARD_NOT_AUTHENTICATED = 0x8010_006F,
        W_CACHE_ITEM_NOT_FOUND = 0x8010_0070,
        W_CACHE_ITEM_STALE = 0x8010_0071,
        W_CACHE_ITEM_TOO_BIG = 0x8010_0072,
    }
    assert_eq!(ScardCode::TABLE.len(), 67);
}

#[test]
fn scard_state_protocol_and_share_constants_match_2_2_5_to_2_2_7() {
    use rdpkit::scard::{reader_state::*, value::*};
    assert_eq!(SCARD_STATE_UNAWARE, 0x0000);
    assert_eq!(SCARD_STATE_IGNORE, 0x0001);
    assert_eq!(SCARD_STATE_CHANGED, 0x0002);
    assert_eq!(SCARD_STATE_UNKNOWN, 0x0004);
    assert_eq!(SCARD_STATE_UNAVAILABLE, 0x0008);
    assert_eq!(SCARD_STATE_EMPTY, 0x0010);
    assert_eq!(SCARD_STATE_PRESENT, 0x0020);
    assert_eq!(SCARD_STATE_ATRMATCH, 0x0040);
    assert_eq!(SCARD_STATE_EXCLUSIVE, 0x0080);
    assert_eq!(SCARD_STATE_INUSE, 0x0100);
    assert_eq!(SCARD_STATE_MUTE, 0x0200);
    assert_eq!(SCARD_STATE_UNPOWERED, 0x0400);
    assert_eq!(SCARD_PROTOCOL_UNDEFINED, 0);
    assert_eq!(SCARD_PROTOCOL_T0, 1);
    assert_eq!(SCARD_PROTOCOL_T1, 2);
    assert_eq!(SCARD_PROTOCOL_TX, 3);
    assert_eq!(SCARD_PROTOCOL_RAW, 0x0001_0000);
    assert_eq!(SCARD_PROTOCOL_DEFAULT, 0x8000_0000);
    assert_eq!(SCARD_SHARE_EXCLUSIVE, 1);
    assert_eq!(SCARD_SHARE_SHARED, 2);
    assert_eq!(SCARD_SHARE_DIRECT, 3);
}
