//! MS-TSGU over the HTTP transport (2.2.10, 3.3.5, 3.7.5, 4.2.1). The specification has no octet
//! dump for these packets, so the vectors are derived from the field tables; the byte order and
//! the meaning of `packetLength` are readings (`docs/notes/tsgu.md`).

use rdpkit::Error;
use rdpkit::tsgu::{
    ChannelCreate, ChannelResponse, Client, ClientConfig, E_PROXY_QUARANTINE_ACCESSDENIED, Event,
    HTTP_CAPABILITY_IDLE_TIMEOUT, HTTP_CAPABILITY_TYPE_QUAR_SOH, HTTP_EXTENDED_AUTH_PAA,
    HTTP_EXTENDED_AUTH_SSPI_NTLM, Opaque, Packet, SEC_E_LOGON_DENIED, SohRequest, State,
    TunnelAuth, TunnelAuthResponse, TunnelCreate, TunnelResponse, utf16le, utf16le_z,
};

fn cfg() -> ClientConfig {
    ClientConfig {
        version: (1, 0),
        extended_auth: 0,
        caps_flags: 0x3F,
        paa_cookie: None,
        reauth_tunnel_context: None,
        client_name: "RDG-Client1".into(),
        resources: vec!["host1".into()],
        alt_resources: vec![],
        port: 3389,
    }
}

fn enc(p: &Packet) -> Vec<u8> {
    p.encode().unwrap()
}

fn hs_resp(ext: u16) -> Packet {
    Packet::HandshakeResponse {
        error_code: 0,
        ver_major: 1,
        ver_minor: 0,
        extended_auth: ext,
    }
}

fn tunnel_ok(caps: u32) -> Packet {
    Packet::TunnelResponse(TunnelResponse {
        server_version: 1,
        status_code: 0,
        tunnel_id: Some(6),
        caps_flags: Some(caps),
        ..TunnelResponse::default()
    })
}

fn auth_ok() -> Packet {
    Packet::TunnelAuthResponse(TunnelAuthResponse {
        error_code: 0,
        redir_flags: Some(0),
        idle_timeout: Some(30),
        ..TunnelAuthResponse::default()
    })
}

fn chan_ok() -> Packet {
    Packet::ChannelResponse(ChannelResponse {
        error_code: 0,
        channel_id: Some(1),
        udp_port: Some(3391),
        authn_cookie: Some(Opaque(vec![7; 20])),
    })
}

/// Drive a client to `Connected` over the 4.2.1 sequence.
fn connected(caps: u32) -> Client {
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(0))).unwrap();
    c.feed(&enc(&tunnel_ok(caps))).unwrap();
    c.authorize_tunnel(None).unwrap();
    c.feed(&enc(&auth_ok())).unwrap();
    c.feed(&enc(&chan_ok())).unwrap();
    assert_eq!(c.state(), State::Connected);
    c
}

#[test]
fn header_and_handshake_octets() {
    let hello = Packet::HandshakeRequest {
        ver_major: 1,
        ver_minor: 0,
        extended_auth: 0,
    };
    assert_eq!(
        enc(&hello),
        [0x01, 0, 0, 0, 0x0e, 0, 0, 0, 0x01, 0x00, 0, 0, 0, 0]
    );
    assert_eq!(
        enc(&hs_resp(HTTP_EXTENDED_AUTH_PAA | 1)),
        [0x02, 0, 0, 0, 0x12, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 3, 0]
    );
    assert_eq!(Packet::decode(&enc(&hello)).unwrap(), (hello, 14));
    assert_eq!(enc(&Packet::Keepalive), [0x0d, 0, 0, 0, 8, 0, 0, 0]);
    assert_eq!(
        enc(&Packet::CloseChannel { status_code: 0x4CA }),
        [0x10, 0, 0, 0, 12, 0, 0, 0, 0xCA, 4, 0, 0]
    );
}

#[test]
fn every_packet_round_trips() {
    let packets = vec![
        Packet::HandshakeRequest {
            ver_major: 1,
            ver_minor: 0,
            extended_auth: 7,
        },
        hs_resp(4),
        Packet::ExtendedAuth {
            error_code: 0,
            auth_blob: Opaque(vec![1, 2, 3]),
        },
        Packet::TunnelCreate(TunnelCreate {
            caps_flags: 0x3F,
            ..TunnelCreate::default()
        }),
        Packet::TunnelCreate(TunnelCreate {
            caps_flags: 1,
            reauth_tunnel_context: Some(0x0102_0304_0506_0708),
            paa_cookie: Some(Opaque(vec![5; 9])),
        }),
        tunnel_ok(0x3F),
        Packet::TunnelResponse(TunnelResponse {
            server_version: 1,
            status_code: 0,
            tunnel_id: Some(1),
            caps_flags: Some(1),
            soh_request: Some(SohRequest {
                nonce: [9; 16],
                server_cert: utf16le("cert"),
            }),
            consent_msg: Some(utf16le("hello")),
        }),
        Packet::TunnelAuth(TunnelAuth {
            client_name: utf16le("RDG-Client1"),
            statement_of_health: None,
        }),
        Packet::TunnelAuth(TunnelAuth {
            client_name: utf16le("c"),
            statement_of_health: Some(Opaque(vec![0xEE; 40])),
        }),
        auth_ok(),
        Packet::TunnelAuthResponse(TunnelAuthResponse {
            error_code: 0,
            redir_flags: Some(0x8000_0000),
            idle_timeout: Some(5),
            soh_response: Some(Opaque(vec![1])),
        }),
        Packet::ChannelCreate(ChannelCreate {
            port: 3389,
            protocol: 3,
            resources: vec![utf16le("a"), utf16le("bb")],
            alt_resources: vec![utf16le("c")],
        }),
        chan_ok(),
        Packet::ChannelResponse(ChannelResponse {
            error_code: 0x8007_59DA,
            ..ChannelResponse::default()
        }),
        Packet::Data(Opaque(vec![0x03, 0, 0, 7])),
        Packet::ServiceMessage(utf16le("maintenance")),
        Packet::ReauthMessage(u64::MAX - 1),
        Packet::Keepalive,
        Packet::CloseChannel { status_code: 0 },
        Packet::CloseChannelResponse { status_code: 0x4CA },
    ];
    for p in packets {
        let b = enc(&p);
        assert_eq!(Packet::decode(&b).unwrap(), (p.clone(), b.len()), "{p:?}");
        // Cut anywhere: wait for more, never misread.
        for n in 0..b.len() {
            assert_eq!(
                Packet::decode(&b[..n]),
                Err(Error::Truncated),
                "{p:?} cut {n}"
            );
        }
        // Two back to back decode one at a time.
        let mut two = b.clone();
        two.extend_from_slice(&b);
        assert_eq!(Packet::decode(&two).unwrap().1, b.len());
    }
}

#[test]
fn field_presence_follows_the_flags() {
    // The 4.2.1 tunnel response: tunnelId and capsFlags only.
    let b = enc(&tunnel_ok(0x3F));
    assert_eq!(b.len(), 8 + 10 + 8);
    assert_eq!(&b[8 + 6..8 + 8], &[0x03, 0]); // fieldsPresent = TUNNEL_ID | CAPS
    // The 4.2.1 tunnel create: fieldsPresent zero, nothing appended.
    let t = enc(&Packet::TunnelCreate(TunnelCreate {
        caps_flags: 0x3F,
        ..TunnelCreate::default()
    }));
    assert_eq!(t, [4, 0, 0, 0, 16, 0, 0, 0, 0x3F, 0, 0, 0, 0, 0, 0, 0]);
    // Channel response flags: CHANNELID 1, AUTHNCOOKIE 2, UDPPORT 4; the optional part is laid out
    // channelId, udpPort, authnCookie.
    let b = enc(&chan_ok());
    assert_eq!(&b[12..14], &[7, 0]);
    assert_eq!(&b[16..20], &[1, 0, 0, 0]);
    assert_eq!(&b[20..22], &[0x3F, 0x0D]); // 3391 = 0x0D3F
    assert_eq!(&b[22..24], &[20, 0]);
    // A flag whose field is missing is a short body, not a default.
    let mut bad = enc(&tunnel_ok(1));
    bad.truncate(bad.len() - 4);
    let len = u32::try_from(bad.len()).unwrap();
    bad[4..8].copy_from_slice(&len.to_le_bytes());
    assert!(matches!(Packet::decode(&bad), Err(Error::Invalid(_))));
}

#[test]
fn framing_errors() {
    assert_eq!(
        Packet::decode(&[1, 0, 0, 0, 14, 0, 0]),
        Err(Error::Truncated)
    );
    assert!(matches!(
        Packet::decode(&[1, 0, 0, 0, 7, 0, 0, 0]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        Packet::decode(&[1, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0x7F]),
        Err(Error::Invalid(_))
    ));
    assert!(matches!(
        Packet::decode(&[0x63, 0, 0, 0, 8, 0, 0, 0]),
        Err(Error::Unsupported(_))
    ));
    // Trailing octets inside a packet's own length are refused.
    let mut b = enc(&Packet::Keepalive);
    b.push(0);
    b[4] = 9;
    assert!(matches!(Packet::decode(&b), Err(Error::Invalid(_))));
    // A blob length that runs past the packet.
    let mut b = enc(&Packet::Data(Opaque(vec![1, 2])));
    b[8] = 9;
    assert!(matches!(Packet::decode(&b), Err(Error::Invalid(_))));
}

#[test]
fn channel_create_limits() {
    let ok = |n: usize, alt: usize, protocol: u16| {
        Packet::ChannelCreate(ChannelCreate {
            port: 1,
            protocol,
            resources: vec![utf16le("a"); n],
            alt_resources: vec![utf16le("b"); alt],
        })
        .encode()
    };
    assert!(ok(1, 0, 3).is_ok());
    assert!(ok(50, 3, 3).is_ok());
    assert!(ok(0, 0, 3).is_err());
    assert!(ok(51, 0, 3).is_err());
    assert!(ok(1, 4, 3).is_err());
    assert!(ok(1, 0, 2).is_err());
    // The same limits hold on decode.
    let mut b = ok(1, 0, 3).unwrap();
    b[8] = 0;
    assert!(matches!(Packet::decode(&b), Err(Error::Invalid(_))));
    let mut b = ok(1, 0, 3).unwrap();
    b[8 + 4] = 4;
    assert!(matches!(Packet::decode(&b), Err(Error::Invalid(_))));
    // The client refuses an impossible configuration up front.
    let mut c = cfg();
    c.resources.clear();
    assert!(Client::new(c).is_err());
    let mut c = cfg();
    c.client_name = "x".repeat(300);
    assert!(Client::new(c).is_err());
}

#[test]
fn client_runs_the_4_2_1_sequence() {
    let mut c = Client::new(cfg()).unwrap();
    let hello = c.start().unwrap();
    assert_eq!(
        Packet::decode(&hello).unwrap().0,
        Packet::HandshakeRequest {
            ver_major: 1,
            ver_minor: 0,
            extended_auth: 0
        }
    );
    let out = c.feed(&enc(&hs_resp(HTTP_EXTENDED_AUTH_PAA | 1))).unwrap();
    assert!(matches!(
        out.events[0],
        Event::Handshake {
            extended_auth: 3,
            ..
        }
    ));
    assert_eq!(
        Packet::decode(&out.send).unwrap().0,
        Packet::TunnelCreate(TunnelCreate {
            caps_flags: 0x3F,
            ..TunnelCreate::default()
        })
    );
    let out = c.feed(&enc(&tunnel_ok(0x3F))).unwrap();
    assert!(matches!(
        &out.events[0],
        Event::TunnelCreated(i) if i.tunnel_id == Some(6) && i.negotiated_caps == 0x3F
    ));
    assert_eq!(c.state(), State::AwaitAuthorize);
    assert_eq!(out.send, Vec::<u8>::new());

    let auth = c.authorize_tunnel(Some(vec![1, 2, 3])).unwrap();
    // The statement of health is sent because QUAR_SOH (bit 0) is in the negotiated set.
    let (Packet::TunnelAuth(a), _) = Packet::decode(&auth).unwrap() else {
        panic!()
    };
    // 4.2.1 has cbClientName 22 for "RDG-Client1" (no terminator); a Windows gateway refuses that with E_UNEXPECTED and wants
    // the terminator counted (`live_gateway_wire_conventions`), so the client sends 24.
    assert_eq!(a.client_name.len(), 24);
    assert_eq!(a.statement_of_health, Some(Opaque(vec![1, 2, 3])));

    let out = c.feed(&enc(&auth_ok())).unwrap();
    let Event::TunnelAuthorized(info) = &out.events[0] else {
        panic!()
    };
    assert_eq!(info.idle_timeout, 30); // the idle timeout bit (2) is in 0x3F, so it is taken
    let (Packet::ChannelCreate(cc), _) = Packet::decode(&out.send).unwrap() else {
        panic!()
    };
    assert_eq!(cc.port, 3389);
    assert_eq!(cc.protocol, 3);
    assert_eq!(cc.resources, vec![utf16le_z("host1")]);

    let out = c.feed(&enc(&chan_ok())).unwrap();
    assert!(matches!(
        &out.events[0],
        Event::ChannelCreated(i) if i.channel_id == Some(1) && i.udp_port == Some(3391)
    ));
    assert_eq!(c.state(), State::Connected);
}

#[test]
fn negotiated_caps_gate_idle_timeout_and_soh() {
    // Idle timeout negotiated: taken from the packet. SoH not negotiated: not sent, response dropped.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(0))).unwrap();
    c.feed(&enc(&tunnel_ok(HTTP_CAPABILITY_IDLE_TIMEOUT)))
        .unwrap();
    let auth = c.authorize_tunnel(Some(vec![9; 4])).unwrap();
    let (Packet::TunnelAuth(a), _) = Packet::decode(&auth).unwrap() else {
        panic!()
    };
    assert_eq!(a.statement_of_health, None);
    let resp = Packet::TunnelAuthResponse(TunnelAuthResponse {
        error_code: 0,
        redir_flags: Some(1),
        idle_timeout: Some(30),
        soh_response: Some(Opaque(vec![1])),
    });
    let out = c.feed(&enc(&resp)).unwrap();
    let Event::TunnelAuthorized(i) = &out.events[0] else {
        panic!()
    };
    assert_eq!(
        (i.idle_timeout, i.redir_flags, i.soh_response.clone()),
        (30, Some(1), None)
    );

    // The reverse: SoH negotiated, idle timeout not.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(0))).unwrap();
    c.feed(&enc(&tunnel_ok(HTTP_CAPABILITY_TYPE_QUAR_SOH)))
        .unwrap();
    let out = c.feed(&[]).unwrap();
    assert_eq!(out.events, Vec::<Event>::new());
    c.authorize_tunnel(Some(vec![9])).unwrap();
    let out = c.feed(&enc(&resp)).unwrap();
    let Event::TunnelAuthorized(i) = &out.events[0] else {
        panic!()
    };
    assert_eq!(
        (i.idle_timeout, i.soh_response.clone()),
        (0, Some(Opaque(vec![1])))
    );
}

#[test]
fn quarantine_denial_is_reported_then_ends_the_protocol() {
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(0))).unwrap();
    c.feed(&enc(&tunnel_ok(0))).unwrap();
    c.authorize_tunnel(None).unwrap();
    let denied = Packet::TunnelAuthResponse(TunnelAuthResponse {
        error_code: E_PROXY_QUARANTINE_ACCESSDENIED,
        ..TunnelAuthResponse::default()
    });
    let out = c.feed(&enc(&denied)).unwrap();
    assert!(
        matches!(&out.events[0], Event::TunnelAuthorized(i) if i.error_code == E_PROXY_QUARANTINE_ACCESSDENIED)
    );
    assert!(out.send.is_empty(), "no channel is requested");
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn server_refusals_end_the_protocol_at_each_step() {
    // Handshake errorCode.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    let bad = Packet::HandshakeResponse {
        error_code: 0x8007_59F9,
        ver_major: 1,
        ver_minor: 0,
        extended_auth: 0,
    };
    assert_eq!(
        c.feed(&enc(&bad)).unwrap().events,
        vec![Event::Failed(0x8007_59F9)]
    );
    assert_eq!(c.state(), State::Failed);
    // A higher server version than offered.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    let hi = Packet::HandshakeResponse {
        error_code: 0,
        ver_major: 2,
        ver_minor: 0,
        extended_auth: 0,
    };
    assert_eq!(c.feed(&enc(&hi)).unwrap().events, vec![Event::Failed(0)]);
    // Tunnel statusCode.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(0))).unwrap();
    let t = Packet::TunnelResponse(TunnelResponse {
        status_code: 0x8007_59DB,
        ..TunnelResponse::default()
    });
    assert_eq!(
        c.feed(&enc(&t)).unwrap().events,
        vec![Event::Failed(0x8007_59DB)]
    );
    // Authorization errorCode other than success or quarantine.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(0))).unwrap();
    c.feed(&enc(&tunnel_ok(0))).unwrap();
    c.authorize_tunnel(None).unwrap();
    let a = Packet::TunnelAuthResponse(TunnelAuthResponse {
        error_code: 0x8007_59DB,
        ..Default::default()
    });
    assert_eq!(
        c.feed(&enc(&a)).unwrap().events,
        vec![Event::Failed(0x8007_59DB)]
    );
    // Channel errorCode.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(0))).unwrap();
    c.feed(&enc(&tunnel_ok(0))).unwrap();
    c.authorize_tunnel(None).unwrap();
    c.feed(&enc(&auth_ok())).unwrap();
    let ch = Packet::ChannelResponse(ChannelResponse {
        error_code: 0x8007_59DA,
        ..Default::default()
    });
    assert_eq!(
        c.feed(&enc(&ch)).unwrap().events,
        vec![Event::Failed(0x8007_59DA)]
    );
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn ntlm_extended_authentication_phase() {
    let mut cfg = cfg();
    cfg.extended_auth = HTTP_EXTENDED_AUTH_SSPI_NTLM;
    let mut c = Client::new(cfg.clone()).unwrap();
    let hello = c.start().unwrap();
    assert_eq!(&hello[12..14], &[4, 0]);
    // The server must echo the NTLM bit (3.3.5.3.2).
    let mut other = Client::new(cfg).unwrap();
    other.start().unwrap();
    assert_eq!(
        other.feed(&enc(&hs_resp(0))).unwrap().events,
        vec![Event::Failed(0)]
    );

    let out = c
        .feed(&enc(&hs_resp(HTTP_EXTENDED_AUTH_SSPI_NTLM)))
        .unwrap();
    assert!(matches!(out.events[0], Event::Handshake { .. }));
    assert!(out.send.is_empty(), "no tunnel until the NTLM phase ends");
    assert_eq!(c.state(), State::AwaitExtendedAuthStart);
    let first = c.send_extended_auth(b"NTLMSSP-1").unwrap();
    assert_eq!(
        Packet::decode(&first).unwrap().0,
        Packet::ExtendedAuth {
            error_code: 0,
            auth_blob: Opaque(b"NTLMSSP-1".to_vec())
        }
    );
    // A challenge reaches the caller.
    let chal = Packet::ExtendedAuth {
        error_code: 0,
        auth_blob: Opaque(b"NTLMSSP-2".to_vec()),
    };
    let out = c.feed(&enc(&chal)).unwrap();
    assert_eq!(
        out.events,
        vec![Event::ExtendedAuth(Opaque(b"NTLMSSP-2".to_vec()))]
    );
    c.send_extended_auth(b"NTLMSSP-3").unwrap();
    // The server's empty success message ends the phase and the tunnel request goes out.
    let done = Packet::ExtendedAuth {
        error_code: 0,
        auth_blob: Opaque(vec![]),
    };
    let out = c.feed(&enc(&done)).unwrap();
    assert!(matches!(
        Packet::decode(&out.send).unwrap().0,
        Packet::TunnelCreate(_)
    ));
    assert_eq!(c.state(), State::AwaitTunnelResponse);

    // A logon denial ends it.
    let mut c = Client::new(ClientConfig {
        extended_auth: HTTP_EXTENDED_AUTH_SSPI_NTLM,
        ..cfg_clone()
    })
    .unwrap();
    c.start().unwrap();
    c.feed(&enc(&hs_resp(HTTP_EXTENDED_AUTH_SSPI_NTLM)))
        .unwrap();
    c.send_extended_auth(b"x").unwrap();
    let denied = Packet::ExtendedAuth {
        error_code: SEC_E_LOGON_DENIED,
        auth_blob: Opaque(vec![]),
    };
    assert_eq!(
        c.feed(&enc(&denied)).unwrap().events,
        vec![Event::Failed(SEC_E_LOGON_DENIED)]
    );
}

fn cfg_clone() -> ClientConfig {
    cfg()
}

#[test]
fn pluggable_authentication_cookie_is_sent_and_never_printed() {
    let mut cfg = cfg();
    cfg.paa_cookie = Some(vec![0xC0, 0xC1, 0xC2]);
    let text = format!("{cfg:?}");
    assert!(text.contains("redacted") && !text.contains("192"));
    let mut c = Client::new(cfg).unwrap();
    c.start().unwrap();
    let out = c.feed(&enc(&hs_resp(HTTP_EXTENDED_AUTH_PAA))).unwrap();
    let (Packet::TunnelCreate(t), _) = Packet::decode(&out.send).unwrap() else {
        panic!()
    };
    assert_eq!(t.paa_cookie, Some(Opaque(vec![0xC0, 0xC1, 0xC2])));
    assert_eq!(t.reauth_tunnel_context, None);
    assert!(!format!("{t:?}").contains("192"));
}

#[test]
fn data_keepalive_service_and_reauth_while_connected() {
    let mut c = connected(0);
    // Large data splits into packets of at most 65535 octets.
    let big = vec![0x55u8; 70_000];
    let bytes = c.send_data(&big).unwrap();
    let (p1, n1) = Packet::decode(&bytes).unwrap();
    let (p2, n2) = Packet::decode(&bytes[n1..]).unwrap();
    assert_eq!(n1 + n2, bytes.len());
    let (Packet::Data(d1), Packet::Data(d2)) = (p1, p2) else {
        panic!()
    };
    assert_eq!((d1.0.len(), d2.0.len()), (65_535, 70_000 - 65_535));
    assert_eq!(c.keepalive().unwrap(), enc(&Packet::Keepalive));

    // Several packets in one read, and one split across reads.
    let mut stream = enc(&Packet::Data(Opaque(vec![1, 2, 3])));
    stream.extend_from_slice(&enc(&Packet::ServiceMessage(utf16le("hi"))));
    stream.extend_from_slice(&enc(&Packet::ReauthMessage(77)));
    stream.extend_from_slice(&enc(&Packet::Keepalive));
    let (a, b) = stream.split_at(13);
    let mut events = c.feed(a).unwrap().events;
    events.extend(c.feed(b).unwrap().events);
    assert_eq!(
        events,
        vec![
            Event::Data(Opaque(vec![1, 2, 3])),
            Event::ServiceMessage(utf16le("hi")),
            Event::Reauth(77),
            Event::Keepalive,
        ]
    );
}

#[test]
fn client_initiated_close_discards_data_until_the_response() {
    let mut c = connected(0);
    let close = c.close().unwrap();
    assert_eq!(
        Packet::decode(&close).unwrap().0,
        Packet::CloseChannel { status_code: 0 }
    );
    assert_eq!(c.state(), State::Closing);
    assert!(c.send_data(b"x").is_err(), "no data after Close Channel");
    let mut s = enc(&Packet::Data(Opaque(vec![1])));
    s.extend_from_slice(&enc(&Packet::ServiceMessage(utf16le("x"))));
    s.extend_from_slice(&enc(&Packet::CloseChannelResponse { status_code: 0x4CA }));
    let out = c.feed(&s).unwrap();
    assert_eq!(
        out.events,
        vec![Event::ServiceMessage(utf16le("x")), Event::Closed(0x4CA)]
    );
    assert_eq!(c.state(), State::Closed);
}

#[test]
fn server_initiated_close_is_answered() {
    let mut c = connected(0);
    let out = c
        .feed(&enc(&Packet::CloseChannel { status_code: 0x4D4 }))
        .unwrap();
    assert_eq!(out.events, vec![Event::ServerClosed(0x4D4)]);
    assert!(matches!(
        Packet::decode(&out.send).unwrap().0,
        Packet::CloseChannelResponse { .. }
    ));
    assert_eq!(c.state(), State::Closed);
    assert!(c.feed(&[0]).is_err());
}

#[test]
fn out_of_sequence_packets_and_calls_are_errors() {
    let mut c = Client::new(cfg()).unwrap();
    assert!(c.feed(&enc(&Packet::Keepalive)).is_err(), "before start");
    assert!(c.send_data(b"x").is_err());
    assert!(c.authorize_tunnel(None).is_err());
    c.start().unwrap();
    assert!(c.start().is_err());
    // Data before the channel exists.
    assert!(matches!(
        c.feed(&enc(&Packet::Data(Opaque(vec![1])))),
        Err(Error::Invalid(_))
    ));
    assert_eq!(c.state(), State::Failed);
    // Garbage and an absurd length fail the client at once.
    let mut c = Client::new(cfg()).unwrap();
    c.start().unwrap();
    assert!(c.feed(&[2, 0, 0, 0, 0xFF, 0xFF, 0xFF, 0xFF]).is_err());
    assert_eq!(c.state(), State::Failed);
}

#[test]
fn no_secret_reaches_debug_output() {
    let p = Packet::Data(Opaque(vec![0xAB; 5]));
    assert_eq!(format!("{p:?}"), "Data(<5 octets>)");
    let t = Packet::TunnelAuth(TunnelAuth {
        client_name: utf16le("n"),
        statement_of_health: Some(Opaque(vec![0xAB; 5])),
    });
    assert!(!format!("{t:?}").contains("171"));
    let r = Packet::ChannelResponse(ChannelResponse {
        authn_cookie: Some(Opaque(vec![0xAB; 5])),
        ..ChannelResponse::default()
    });
    assert!(format!("{r:?}").contains("<5 octets>"));
    let e = Packet::decode(&[0x63, 0, 0, 0, 8, 0, 0, 0]).unwrap_err();
    assert!(!format!("{e}").contains("63"));
}

/// The RPC transport lives in `rdpkit::tsgu_rpc` (over `rdpkit::rpce` and `rdpkit::ndr`); the full vectors
/// and the client are in `tests/tsgu_rpc.rs` and `tests/rpce.rs`. This is the 4.1.1 request, as the
/// roadmap row names it from the HTTP transport's file.
#[test]
fn rpc_transport_tsg_packets() {
    use rdpkit::tsgu_rpc::{Call, TsgPacket, VersionCaps};
    let p = TsgPacket::VersionCaps(VersionCaps::new(1));
    let b = Call::CreateTunnel { packet: p.clone() }.encode().unwrap();
    assert_eq!(&b[..8], &[0x43, 0x56, 0, 0, 0x43, 0x56, 0, 0]);
    assert_eq!(
        Call::decode(1, &b).unwrap(),
        Call::CreateTunnel { packet: p }
    );
}

/// The RDGUDP packets live in `rdpkit::rdgudp`; the full vectors and the client are in
/// `tests/rdgudp.rs`. This is the `CONNECT_PKT` of 4.3.1.
#[test]
fn rdgudp_side_channel_packets() {
    use rdpkit::rdgudp::{AasynData, ConnectPkt, Packet};
    let c = ConnectPkt {
        port: 3389,
        syn: AasynData {
            up_stream_mtu: 1500,
            down_stream_mtu: 1500,
            lossy: true,
            send_isn: -1,
        },
        authn_cookie: Opaque(vec![1, 2]),
    };
    let b = Packet::Connect(c.clone()).encode().unwrap();
    assert_eq!(&b[..4], &[1, 0, 18, 0]);
    assert_eq!(Packet::decode(&b).unwrap(), Packet::Connect(c));
}

fn unhex(s: &str) -> Vec<u8> {
    let s: String = s.split_whitespace().collect();
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
        .collect()
}

/// Every octet string below was read off the wire between this crate's client (`rdpconnect`'s `rdgprobe`) and the RD
/// Gateway role of a Windows Server 2025 Datacenter evaluation guest (build 26100) on 2026-12-06, over the HTTP
/// transport; `docs/notes/live-gateway.md` has the session. The server's packets must decode to the values the gateway
/// meant, and the client's packets are the ones the gateway accepted.
#[test]
#[allow(clippy::too_many_lines)]
fn live_gateway_wire_conventions() {
    // Handshake: the client's request (verMajor 1, verMinor 0, clientVersion 0, ExtendedAuth 0); the gateway's response
    // names ExtendedAuth 7 (PAA, smart card and NTLM). Little-endian, and packetLength counts the 8 octet header.
    let hs = unhex("010000000e000000 010000000000");
    assert_eq!(
        enc(&Packet::HandshakeRequest {
            ver_major: 1,
            ver_minor: 0,
            extended_auth: 0
        }),
        hs
    );
    let resp = unhex("0200000012000000 00000000010000000700");
    assert_eq!(Packet::decode(&resp).unwrap(), (hs_resp(7), 18));

    // Tunnel creation without optional fields: capsFlags 0x1f, fieldsPresent 0, reserved 0.
    let create = unhex("0400000010000000 1f00000000000000");
    assert_eq!(
        enc(&Packet::TunnelCreate(TunnelCreate {
            caps_flags: 0x1f,
            ..TunnelCreate::default()
        })),
        create
    );
    // The response: serverVersion 0, statusCode 0, fieldsPresent 3 (tunnelId, capsFlags in that order), reserved 0.
    let tr = unhex("050000001a000000 0000 00000000 0300 0000 01000000 1f000000");
    let (Packet::TunnelResponse(t), used) = Packet::decode(&tr).unwrap() else {
        panic!()
    };
    assert_eq!(used, 26);
    assert_eq!(
        (t.status_code, t.tunnel_id, t.caps_flags),
        (0, Some(1), Some(0x1f))
    );
    assert!(t.soh_request.is_none() && t.consent_msg.is_none());

    // The authorization carries clientName once. The gateway answered E_UNEXPECTED (0x8000ffff) to a name without the
    // terminator and accepted this one: cbClientName counts the terminating NUL (9 characters, 18 octets).
    let auth = unhex("060000001e000000 0000 1200 520044004700500052004f00420045000000");
    assert_eq!(
        enc(&Packet::TunnelAuth(TunnelAuth {
            client_name: utf16le_z("RDGPROBE"),
            statement_of_health: None
        })),
        auth
    );
    let (Packet::TunnelAuthResponse(r), _) =
        Packet::decode(&unhex("0700000010000000 ffff0080 0000 0000")).unwrap()
    else {
        panic!()
    };
    assert_eq!(r.error_code, 0x8000_FFFF);
    // The accepted answer: errorCode 0, fieldsPresent 3 (redirFlags, idleTimeout), HTTP_TUNNEL_REDIR_ENABLE_ALL.
    let ok = unhex("0700000018000000 00000000 0300 0000 00000080 00000000");
    let (Packet::TunnelAuthResponse(r), _) = Packet::decode(&ok).unwrap() else {
        panic!()
    };
    assert_eq!(
        (r.error_code, r.redir_flags, r.idle_timeout),
        (0, Some(0x8000_0000), Some(0))
    );

    // Channel creation: numResources 1, numAltResources 0, port 3389, protocol 3, the name with its terminator (the
    // gateway reset the connection on the same packet without the terminator).
    let cc = unhex(
        "0800000030000000 01 00 3d0d 0300 2000 3100390032002e003100360038002e003100340030002e003200320031000000",
    );
    assert_eq!(
        enc(&Packet::ChannelCreate(ChannelCreate {
            port: 3389,
            protocol: 3,
            resources: vec![utf16le_z("192.168.140.221")],
            alt_resources: vec![],
        })),
        cc
    );
    // The channel response: fieldsPresent 7, channelId, udpPort, then cbLen and the 1407 octets of cookie. The cookie
    // is a credential for the UDP side channel and is not kept here; a zero filler of the same length stands in.
    let mut chan = unhex("09000000 97050000 00000000 0700 0000 01000000 3f0d 7f05");
    chan.extend_from_slice(&[0u8; 1407]);
    let (Packet::ChannelResponse(c), used) = Packet::decode(&chan).unwrap() else {
        panic!()
    };
    assert_eq!(used, 0x597);
    assert_eq!(
        (c.error_code, c.channel_id, c.udp_port),
        (0, Some(1), Some(3391))
    );
    assert_eq!(c.authn_cookie.as_ref().map(|k| k.0.len()), Some(1407));
    assert_eq!(enc(&Packet::ChannelResponse(c)), chan);
    // A refusal: E_PROXY_TS_CONNECTFAILED (0x800759dd), no optional fields.
    let (Packet::ChannelResponse(c), _) =
        Packet::decode(&unhex("0900000010000000 dd590780 0000 0000")).unwrap()
    else {
        panic!()
    };
    assert_eq!((c.error_code, c.channel_id), (0x8007_59DD, None));

    // Data (cbDataLen then the data: an X.224 Connection Request and the gateway's Confirm), close and its response.
    let data = unhex("0a0000001d000000 1300 030000130ee000000000000100080003000000");
    assert_eq!(enc(&Packet::Data(Opaque(data[10..].to_vec()))), data);
    let confirm = unhex("0a0000001d000000 1300 030000130ed00000123400022f080002000000");
    assert_eq!(
        Packet::decode(&confirm).unwrap().0,
        Packet::Data(Opaque(confirm[10..].to_vec()))
    );
    assert_eq!(
        enc(&Packet::CloseChannel { status_code: 0 }),
        unhex("100000000c000000 00000000")
    );
    assert_eq!(
        Packet::decode(&unhex("110000000c000000 00000000"))
            .unwrap()
            .0,
        Packet::CloseChannelResponse { status_code: 0 }
    );

    // The client machine, fed the gateway's octets, writes the octets the gateway accepted.
    let mut c = Client::new(ClientConfig {
        version: (1, 0),
        extended_auth: 0,
        caps_flags: 0x1f,
        paa_cookie: None,
        reauth_tunnel_context: None,
        client_name: "RDGPROBE".into(),
        resources: vec!["192.168.140.221".into()],
        alt_resources: vec![],
        port: 3389,
    })
    .unwrap();
    assert_eq!(c.start().unwrap(), hs);
    assert_eq!(c.feed(&resp).unwrap().send, create);
    c.feed(&tr).unwrap();
    assert_eq!(c.authorize_tunnel(None).unwrap(), auth);
    assert_eq!(c.feed(&ok).unwrap().send, cc);
    c.feed(&chan).unwrap();
    assert_eq!(c.state(), State::Connected);
    assert_eq!(c.send_data(&data[10..]).unwrap(), data);
    assert!(matches!(
        c.feed(&confirm).unwrap().events[..],
        [Event::Data(_)]
    ));
    assert_eq!(c.close().unwrap(), unhex("100000000c000000 00000000"));
    let out = c.feed(&unhex("110000000c000000 00000000")).unwrap();
    assert_eq!(out.events, vec![Event::Closed(0)]);
}

/// What a native-mode gateway (no pluggable authentication) answered to the experiments of `rdgprobe`: a handshake that
/// asks for `ExtendedAuth` PAA is refused in the handshake response itself with `E_UNEXPECTED` (the version and
/// `ExtendedAuth` 7 fields as always); a tunnel creation with a cookie is refused with
/// `E_PROXY_UNSUPPORTED_AUTHENTICATION_METHOD` (0x800759f9) whether `fieldsPresent` is 1 (cookie only) or 3
/// (`reauthTunnelContext` 0 and the cookie); a creation naming only a reauthentication context 0 is refused with
/// `E_INVALIDARG`. So the gateway reads bit 0x1 as the cookie and bit 0x2 as the reauthentication context, as
/// 2.2.5.3.6 has them. That is not the pluggable-authentication mode itself, which no gateway here could be put in.
#[test]
fn native_mode_gateway_refusals_of_the_authentication_experiments() {
    let r = unhex("0200000012000000 ffff0080 01 00 0000 0700");
    let mut c = Client::new(ClientConfig {
        extended_auth: HTTP_EXTENDED_AUTH_PAA,
        ..cfg()
    })
    .unwrap();
    c.start().unwrap();
    assert!(matches!(
        c.feed(&r).unwrap().events[..],
        [Event::Failed(0x8000_FFFF)]
    ));

    // The cookie alone: the client's packet is capsFlags, fieldsPresent 1, reserved, cbLen and the cookie.
    let mut c = Client::new(ClientConfig {
        paa_cookie: Some(b"DUMMYCOOKIE".to_vec()),
        caps_flags: 0x1f,
        ..cfg()
    })
    .unwrap();
    c.start().unwrap();
    let sent = c.feed(&enc(&hs_resp(7))).unwrap().send;
    assert_eq!(
        sent,
        unhex("040000001d000000 1f000000 0100 0000 0b00 44554d4d59434f4f4b4945")
    );
    let refusal = unhex("0500000012000000 0000 f9590780 0000 0000");
    assert!(matches!(
        c.feed(&refusal).unwrap().events[..],
        [Event::Failed(0x8007_59F9)]
    ));
    // Reauthentication context 0 alone is E_INVALIDARG.
    let (Packet::TunnelResponse(t), _) =
        Packet::decode(&unhex("0500000012000000 0000 57000780 0000 0000")).unwrap()
    else {
        panic!()
    };
    assert_eq!(t.status_code, 0x8007_0057);
}

#[test]
#[ignore = "not implemented, not settled: a handshake asking for NTLM extended authentication is answered E_UNEXPECTED by the Windows gateway tried, and the SSPI_NTLM scheme in the HTTP request is refused (401 in the header, a reset in the URL), so the end of the phase was never seen"]
fn live_ntlm_extended_authentication() {}

#[test]
#[ignore = "not implemented: 3.7.5.2 step 1 says fieldsPresent 2 for PAA while 2.2.5.3.6 gives the PAA cookie 0x1; only a gateway can settle it"]
fn paa_tunnel_create_fields_present_reading() {}
